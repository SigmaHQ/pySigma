import re
import string
from abc import ABC, abstractmethod
from collections import ChainMap, defaultdict
from contextlib import contextmanager
from itertools import pairwise
from typing import Any, Callable, ClassVar, Iterator, Sequence, cast

from typing import Self

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conversion.state import ConversionState
from sigma.correlations import (
    CorrelationConditionAND,
    CorrelationConditionItem,
    CorrelationConditionNOT,
    CorrelationConditionOR,
    SigmaCorrelationCondition,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationFieldAliases,
    SigmaCorrelationRule,
    SigmaCorrelationTimespan,
    SigmaCorrelationType,
    SigmaCorrelationTypeLiteral,
    SigmaExtendedCorrelationCondition,
    SigmaRuleReference,
)
from sigma.exceptions import (
    SigmaBackendError,
    SigmaConversionError,
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaValueError,
)
from sigma.policy import SigmaPolicy
from sigma.policy.regex_check import regex_check_scope
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.rule.detection import EmptySigmaDetections, SigmaDetection, SigmaDetectionItem
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaQueryExpression,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SigmaTimestampPart,
    SigmaType,
    SpecialChars,
    TimestampPart,
)


class Backend(ABC):
    """
    Base class for Sigma conversion backends. A backend is made up from the following elements:

    * Some metadata about the properties of the backend.
    * A processing pipeline stored in backend_processing_pipeline that is applied to each Sigma
      rule that is converted by the backend. This is the location where you add generic
      transformations that should be applied to all Sigma rules before conversion.
    * An additional processing pipeline can be passed to the constructor and is applied after
      the backend pipeline. This one is configured by the user to implement transformations
      required in the environment (e.g. field renaming).
    * If collect_errors is set to True, exceptions will not be thrown, but collected in (sigma_rule, exception)
      tuples in the errors property.
    * The method convert is the entry point for a conversion of a rule set. By default it converts
      each rule and invokes the finalization step for the whole set of converted rules. There are better
      locations to implement backend functionality.
    * convert_rule converts a single rule. By default it converts all conditions and invokes the rule
      finalization.
    * convert_condition is the entry point for conversion of a rule condition into a query. It dispatches
      to the condition element classes.
    * convert_condition_* methods must be implemented and handle the conversion of condition elements. The
      result might be an intermediate representation which is finalized by finalize_query.
    * finalize_query finalizes the conversion result of a converted rule condition. By default it simply
      passes the generated queries.
    * finalize_output_<format> finalizes the conversion result of a whole rule set in the specified format.
      By default finalize_output_default is called and outputs a list of all queries. Further formats can be
      implemented in similar methods. The default format can be specified in the class variable default_format.

    Implementation of a backend:

    1. Implement conversion of condition elements in convert_condition_*. The output can be an intermediate
       or the final query representation.
    2. If required, implement a per-query finalization step in finalize_query. Each Sigma rule condition
       results in a query. This can embed the generated query into other structures (e.g. boilerplate code,
       prefix/postfix query parts) or convert the intermediate into a final query representation.
    3. If required, implement a finalization step working on all generated queries in finalize. This can
       embed the queries into other data structures (e.g. JSON or XML containers for import into the target
       system) or perform the conversion of an intermediate to the final query representation.

    Some hints and conventions:

    * Use processing pipelines to apply transformations instead of implementing transformations in the backend
      itself. Implement generic transformations if they aren't too backend-specific.
    * Use TextQueryBackend as base class for backends that output text-based queries.
    * Use intermediate representations for queries and query sets for formats that require state information,
      e.g. if the target query language results in a different structure than given by the condition.
    """

    name: ClassVar[str] = "Base backend"  # A descriptive name of the backend
    formats: ClassVar[dict[str, str]] = (
        {  # Output formats provided by the backend as name -> description mapping. The name should match to finalize_output_<name>.
            "default": "Default output format",
        }
    )
    requires_pipeline: ClassVar[bool] = (
        False  # Does the backend requires that a processing pipeline is provided?
    )

    # Backends can offer different methods of correlation query generation. That are described by
    # correlation_methods:
    correlation_methods: ClassVar[dict[str, str] | None] = None
    # The following class variable defines the default method that should be chosen if none is provided.
    default_correlation_method: ClassVar[str] = "default"

    processing_pipeline: ProcessingPipeline | None
    last_processing_pipeline: ProcessingPipeline
    backend_processing_pipeline: ClassVar[ProcessingPipeline] = ProcessingPipeline()
    output_format_processing_pipeline: ClassVar[dict[str, ProcessingPipeline]] = defaultdict(
        ProcessingPipeline
    )
    default_format: ClassVar[str] = "default"
    collect_errors: bool = False
    errors: list[tuple[SigmaRule | SigmaCorrelationRule, SigmaError]]

    # Perform finalization on all queries used in a correl
    finalize_correlation_subqueries = False

    # in-expressions
    convert_or_as_in: ClassVar[bool] = False  # Convert OR as in-expression
    convert_and_as_in: ClassVar[bool] = False  # Convert AND as in-expression
    in_expressions_allow_wildcards: ClassVar[bool] = (
        False  # Values in list can contain wildcards. If set to False (default) only plain values are converted into in-expressions.
    )
    in_expressions_allow_cased: ClassVar[bool] = (
        False  # In-expression can match case-sensitive values (cased modifier). If set to False (default) such values are converted into separate conditions.
    )

    # not exists: convert as "not exists-expression" or as dedicated expression
    explicit_not_exists_expression: ClassVar[bool] = False

    # use not_eq_token, not_eq_expression, etc. to implement != as a separate expression instead of not_token in ConditionNOT
    convert_not_as_not_eq: ClassVar[bool] = False

    # Return value for empty AND and OR expressions
    empty_or_expression: ClassVar[str | None] = (
        None  # Value returned when OR expression has no arguments
    )
    empty_and_expression: ClassVar[str | None] = (
        None  # Value returned when AND expression has no arguments
    )

    def __init__(
        self,
        processing_pipeline: ProcessingPipeline | None = None,
        collect_errors: bool = False,
        **backend_options: dict[str, Any],
    ):
        self.processing_pipeline: ProcessingPipeline | None = processing_pipeline
        self.errors = []
        self.collect_errors: bool = collect_errors
        self.backend_options: dict[str, dict[str, Any]] = backend_options

    def init_processing_pipeline(self, output_format: str | None = None) -> None:
        """
        Initialize the processing pipeline by combining backend, processing, and output format pipelines.
        """
        self.last_processing_pipeline = (
            self.backend_processing_pipeline
            + self.processing_pipeline
            + self.output_format_processing_pipeline[output_format or self.default_format]
        )
        self.last_processing_pipeline.vars.update(
            {"backend_" + key: value for key, value in self.backend_options.items()}
        )
        self.last_processing_pipeline.vars["backend"] = self.name
        self.last_processing_pipeline.vars["output_format"] = output_format or self.default_format

    def convert(
        self,
        rule_collection: SigmaCollection,
        output_format: str | None = None,
        correlation_method: str | None = None,
        callback: (
            Callable[[SigmaRule | SigmaCorrelationRule, str | None, int, Any, Any], Any] | None
        ) = None,
    ) -> Any:
        """
        Convert a Sigma ruleset into the target data structure. Usually the result are one or
        multiple queries, but might also be some arbitrary data structure required for further
        processing.

        Args:
            rule_collection: Collection of Sigma rules to convert
            output_format: The output format to use for conversion
            correlation_method: Method to use for correlation rule conversion
            callback: Optional callback function called for each condition conversion.
                     Receives (rule, output_format, index, cond, result) parameters and
                     returns a potentially modified result. The returned value replaces
                     the original conversion result. Return None to skip the result.
                     Called for every iteration, even when result is None.

        Returns:
            Converted data structure (usually queries)
        """
        self.init_processing_pipeline(output_format)
        rule_collection.resolve_rule_references()
        queries = [
            query
            for rule in rule_collection.rules
            for query in (
                self.convert_rule(rule, output_format or self.default_format, callback)
                if isinstance(rule, SigmaRule)
                else self.convert_correlation_rule(
                    rule, output_format or self.default_format, correlation_method, callback
                )
            )
        ]
        return self.finalize(queries, output_format or self.default_format)

    def _pipeline_policy(self) -> SigmaPolicy | None:
        """Policy of the processing pipeline used for the conversion, None if there is none yet."""
        pipeline: ProcessingPipeline | None = getattr(self, "last_processing_pipeline", None)
        return None if pipeline is None else pipeline.resolve_policy()

    def convert_rule(
        self,
        rule: SigmaRule,
        output_format: str | None = None,
        callback: (
            Callable[[SigmaRule | SigmaCorrelationRule, str | None, int, Any, Any], Any] | None
        ) = None,
    ) -> list[Any]:
        """
        Convert a single Sigma rule into the target data structure (usually query, see above).

        Args:
            rule: The Sigma rule to convert
            output_format: The output format to use for conversion
            callback: Optional callback function called for each condition conversion.
                     Receives (rule, output_format, index, cond, result) parameters and
                     returns a potentially modified result. The returned value replaces
                     the original conversion result. Return None to skip the result.
                     Called for every iteration, even when result is None.

        Returns:
            List of converted queries
        """
        try:
            # Initialize processing pipeline if not already done
            if (
                not hasattr(self, "last_processing_pipeline")
                or self.last_processing_pipeline is None
            ):
                self.init_processing_pipeline(output_format)

            error_state = "applying processing pipeline on"
            # 1. Apply transformations. They can create regular expressions, e.g. from placeholders.
            with regex_check_scope(self.last_processing_pipeline.resolve_policy()):
                self.last_processing_pipeline.apply(rule)

            # 2. Convert conditions
            error_state = "converting"
            states: list[ConversionState] = [
                ConversionState(processing_state=dict(self.last_processing_pipeline.state))
                for _ in rule.detection.parsed_condition
            ]
            queries = []
            for index, cond in enumerate(rule.detection.parsed_condition):
                state = states[index]
                result = self.convert_condition(cond.parsed, state)
                if result is not None:
                    result = self.finish_query(rule, result, state)
                if callback is not None:
                    result = callback(rule, output_format, index, cond, result)
                if result is not None:
                    queries.append(result)

            error_state = "finalizing query for"
            # 3. Postprocess generated query. Queries of rules referenced by a correlation rule are
            # embedded into the correlation query unfinalized, unless the backend requests
            # otherwise. If such a rule is also output on its own (generate: true), that output
            # is finalized like any other rule.
            finalize_embedded = self.finalize_correlation_subqueries or not rule._backreferences
            finalized_queries = (
                [
                    self.finalize_query(
                        rule,
                        query,
                        index,
                        states[index],
                        output_format or self.default_format,
                    )
                    for index, query in enumerate(queries)
                ]
                if finalize_embedded or rule._output
                else queries
            )
            rule.set_conversion_result(finalized_queries if finalize_embedded else queries)
            rule.set_conversion_states(states)
            if rule._output:
                return finalized_queries
            else:
                return []
        except SigmaError as e:
            if e.source is None:  # add location of converted rule if error doesn't carry one
                e.source = rule.source
            if self.collect_errors:
                self.errors.append((rule, e))
                return []
            else:
                raise e
        except (
            Exception
        ) as e:  # enrich all other exceptions with Sigma-specific context information
            msg = f" (while {error_state} rule {str(rule.source)})"
            if len(e.args) > 0 and isinstance(e.args[0], str):
                e.args = (e.args[0] + msg,) + e.args[1:]
            else:  # no message that can be extended, e.g. a KeyError with a non-string key
                e.add_note(msg.strip())
            raise

    def _format_template(
        self: Self,
        template: str,
        **kwargs: str | int | float | list[str] | SigmaCorrelationRule | None,
    ) -> str:
        """
        Ensure all template's variables are properly populated before generating the output.

        :param template: Templated string to format.
        :type cond: str
        :param kwargs: List of parameters to populate the template.
        :type kwargs: str | int | float | list[str] | SigmaCorrelationRule | None
        :return: Templated string
        :rtype: str
        """
        variables: list[tuple[str, str | int | float | list[str] | SigmaCorrelationRule | None]] = [
            (parsed_template[1], kwargs.get(parsed_template[1]))
            for parsed_template in string.Formatter().parse(template)
            if parsed_template[1]
        ]

        for variable_name, variable_value in variables:
            if variable_name == "referenced_rules" and variable_value is None:
                raise SigmaBackendError(
                    "Backend doesn't define referenced rule expression but uses it in correlation query template"
                )

        return template.format(**kwargs)

    def decide_convert_condition_as_in_expression(
        self, cond: ConditionOR | ConditionAND, state: ConversionState
    ) -> bool:
        """
        Decide if an OR or AND expression should be converted as "field in (value list)" or as plain expression.

        :param cond: Condition that is converted for which the decision has to be made.
        :type cond: ConditionOR | ConditionAND
        :param state: Current conversion state.
        :type state: ConversionState
        :return: True if in-expression should be generated, else False
        :rtype: bool
        """
        # Check if conversion of condition type is enabled
        if (
            not self.convert_or_as_in
            and isinstance(cond, ConditionOR)
            or not self.convert_and_as_in
            and isinstance(cond, ConditionAND)
        ):
            return False

        # Check if more than one argument is present
        # if len(cond.args <= 1):
        #    return False

        # All arguments of the given condition must reference a field
        if not all((isinstance(arg, ConditionFieldEqualsValueExpression) for arg in cond.args)):
            return False
        # After the check it can be assumed that all arguments are of type ConditionFieldEqualsValueExpression
        args = cast(list[ConditionFieldEqualsValueExpression], cond.args)

        # Build a set of all fields appearing in condition arguments
        fields = {arg.field for arg in args}
        # All arguments must reference the same field
        if len(fields) != 1:
            return False

        # All argument values must be strings or numbers
        if not all([isinstance(arg.value, (SigmaString, SigmaNumber)) for arg in args]):
            return False

        # The in-expression doesn't distinguish case-sensitive (cased modifier) from other values. Use it
        # for them only if the backend allows it and never for a mix of both.
        cased = [isinstance(arg.value, SigmaCasedString) for arg in args]
        if any(cased) and not (self.in_expressions_allow_cased and all(cased)):
            return False

        # SigmaTimestampPart is a SigmaNumber, but must be compared with a part of the field value. An
        # in-expression would compare it with the whole field value.
        if any(isinstance(arg.value, SigmaTimestampPart) for arg in args):
            return False

        # Check for plain strings if wildcards are not allowed for string expressions.
        if not self.in_expressions_allow_wildcards and any(
            [arg.value.contains_special() for arg in args if isinstance(arg.value, SigmaString)]
        ):
            return False

        # All checks passed, expression can be converted to in-expression
        return True

    @abstractmethod
    def convert_condition_as_in_expression(
        self, cond: ConditionOR | ConditionAND, state: ConversionState
    ) -> Any:
        """Conversion of OR or AND conditions into "field in (value list)" expressions."""

    @abstractmethod
    def convert_condition_or(self, cond: ConditionOR, state: ConversionState) -> Any:
        """Conversion of OR conditions."""

    @abstractmethod
    def convert_condition_and(self, cond: ConditionAND, state: ConversionState) -> Any:
        """Conversion of AND conditions."""

    @abstractmethod
    def convert_condition_not(self, cond: ConditionNOT, state: ConversionState) -> Any:
        """Conversion of NOT conditions."""

    @abstractmethod
    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field = string value expressions"""

    @abstractmethod
    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field = cased string value expressions"""

    @abstractmethod
    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field = number value expressions"""

    @abstractmethod
    def convert_condition_field_eq_val_timestamp_part(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field = timestamp part value expressions"""

    @abstractmethod
    def convert_condition_field_eq_val_bool(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field = boolean value expressions"""

    @abstractmethod
    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field matches regular expression value expressions"""

    @abstractmethod
    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field matches CIDR expression value expressions"""

    @abstractmethod
    def convert_condition_field_compare_op_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field matches regular expression value expressions"""

    @abstractmethod
    def convert_condition_field_eq_field(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field equals another field expressions."""

    @abstractmethod
    def convert_condition_field_eq_val_null(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field is null expression value expressions"""

    @abstractmethod
    def convert_condition_field_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field exists expressions"""

    @abstractmethod
    def convert_condition_field_not_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of field not exists expressions"""

    def convert_condition_field_eq_val_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Dispatch conversion of field exists expressions to appropriate method."""
        if (
            self.explicit_not_exists_expression
        ):  # Call distinguished methods if there is an explicit expression for field existence and non-existence.
            if cond.value:
                return self.convert_condition_field_exists(cond, state)
            else:
                return self.convert_condition_field_not_exists(cond, state)
        else:  # If there are no distinguished expressions for field (non-)existence in the target query language, just negate the expression if necessary.
            if cond.value:
                return self.convert_condition_field_exists(cond, state)
            else:
                return self.convert_condition_not(
                    ConditionNOT(
                        [ConditionFieldEqualsValueExpression(cond.field, SigmaExists(True))],
                        cond.source,
                    ),
                    state,
                )

    @abstractmethod
    def convert_condition_field_eq_query_expr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of query expressions bound to a field."""

    def convert_condition_field_eq_expansion(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """
        Convert each value of the expansion with the field from the containing condition and OR-link
        all converted subconditions.
        """
        # This method is only called with a SigmaExpansion as value
        expansion = cast(SigmaExpansion, cond.value)
        or_cond = ConditionOR(
            [
                ConditionFieldEqualsValueExpression(cond.field, value, cond.source)
                for value in expansion.values
            ],
            cond.source,
        )
        return self.convert_condition_or(or_cond, state)

    def convert_condition_field_eq_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Conversion dispatcher of field = value conditions. Dispatches to value-specific methods."""
        match cond.value:
            case SigmaCasedString():
                return self.convert_condition_field_eq_val_str_case_sensitive(cond, state)
            case SigmaString():
                return self.convert_condition_field_eq_val_str(cond, state)
            case SigmaTimestampPart():
                return self.convert_condition_field_eq_val_timestamp_part(cond, state)
            case SigmaNumber():
                return self.convert_condition_field_eq_val_num(cond, state)
            case SigmaBool():
                return self.convert_condition_field_eq_val_bool(cond, state)
            case SigmaRegularExpression():
                return self.convert_condition_field_eq_val_re(cond, state)
            case SigmaCIDRExpression():
                return self.convert_condition_field_eq_val_cidr(cond, state)
            case SigmaCompareExpression():
                return self.convert_condition_field_compare_op_val(cond, state)
            case SigmaFieldReference():
                return self.convert_condition_field_eq_field(cond, state)
            case SigmaNull():
                return self.convert_condition_field_eq_val_null(cond, state)
            case SigmaQueryExpression():
                return self.convert_condition_field_eq_query_expr(cond, state)
            case SigmaExists():
                return self.convert_condition_field_eq_val_exists(cond, state)
            case SigmaExpansion():
                return self.convert_condition_field_eq_expansion(cond, state)
            case _:  # pragma: no cover
                raise TypeError(
                    "Unexpected value type class in condition parse tree: "
                    + cond.value.__class__.__name__
                )

    @abstractmethod
    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of string-only conditions."""

    @abstractmethod
    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of number-only conditions."""

    @abstractmethod
    def convert_condition_val_re(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of regexp-only conditions."""

    @abstractmethod
    def convert_condition_query_expr(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Any:
        """Conversion of query expressions without field association."""

    def convert_condition_val_expansion(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Any:
        """
        Convert each value of the expansion as value-only condition and OR-link all converted
        subconditions.
        """
        # This method is only called with a SigmaExpansion as value
        expansion = cast(SigmaExpansion, cond.value)
        or_cond = ConditionOR(
            [ConditionValueExpression(value) for value in expansion.values],
            cond.source,
        )
        return self.convert_condition_or(or_cond, state)

    def convert_condition_val(self, cond: ConditionValueExpression, state: ConversionState) -> Any:
        """Conversion of value-only conditions."""
        match cond.value:
            case SigmaString():
                return self.convert_condition_val_str(cond, state)
            case SigmaNumber():
                return self.convert_condition_val_num(cond, state)
            case SigmaBool():
                raise SigmaValueError(
                    "Boolean values can't appear as standalone value without a field name."
                )
            case SigmaRegularExpression():
                return self.convert_condition_val_re(cond, state)
            case SigmaCIDRExpression():
                raise SigmaValueError(
                    "CIDR values can't appear as standalone value without a field name."
                )
            case SigmaQueryExpression():
                return self.convert_condition_query_expr(cond, state)
            case SigmaExpansion():
                return self.convert_condition_val_expansion(cond, state)
            case _:
                raise SigmaValueError(
                    f"Values of type {cond.value.__class__.__name__} can't appear as standalone "
                    + "value without a field name.",
                    source=cond.source,
                )

    def convert_condition(
        self,
        cond: ConditionItem | ConditionFieldEqualsValueExpression | ConditionValueExpression | None,
        state: ConversionState,
    ) -> Any:
        """
        Convert query of Sigma rule into target data structure (usually query, see above).
        Dispatches to methods (see above) specialized on specific condition parse tree node objects.

        The state mainly contains the deferred list, which is used to collect query parts that are not
        directly integrated into the generated query, but added at a postponed stage of the conversion
        process after the conversion of the condition to a query is finished. This is done in the
        finalize_query method and must be implemented individually.
        """
        match cond:
            case ConditionOR():
                if self.decide_convert_condition_as_in_expression(cond, state):
                    return self.convert_condition_as_in_expression(cond, state)
                else:
                    return self.convert_condition_or(cond, state)
            case ConditionAND():
                if self.decide_convert_condition_as_in_expression(cond, state):
                    return self.convert_condition_as_in_expression(cond, state)
                else:
                    return self.convert_condition_and(cond, state)
            case ConditionNOT():
                return self.convert_condition_not(cond, state)
            case ConditionFieldEqualsValueExpression():
                return self.convert_condition_field_eq_val(cond, state)
            case ConditionValueExpression():
                return self.convert_condition_val(cond, state)
            case None:
                return None
            case _:  # pragma: no cover
                raise TypeError(
                    "Unexpected data type in condition parse tree: " + cond.__class__.__name__
                )

    def convert_correlation_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str | None = None,
        callback: (
            Callable[[SigmaRule | SigmaCorrelationRule, str | None, int, Any, Any], Any] | None
        ) = None,
    ) -> list[Any]:
        """
        Convert a correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The correlation rule to be converted.
            output_format (str | None): The desired output format. Defaults to None.
            method (str | None): The correlation method to be used. Defaults to None.
            callback: Optional callback function called for each query conversion.
                     Receives (rule, output_format, index, query, result) parameters and
                     returns a potentially modified result. The returned value replaces
                     the original conversion result. Return None to skip the result.
                     Called for every iteration, even when result is None.

        Returns:
            Any: The converted data structure.

        Raises:
            SigmaFeatureNotSupportedByBackendError: If the conversion for the given correlation rule
                type is not supported by the backend.
        """
        try:
            return self._convert_correlation_rule(rule, output_format, method, callback)
        except SigmaError as e:
            if e.source is None:  # add location of converted rule if error doesn't carry one
                e.source = rule.source
            if self.collect_errors:
                self.errors.append((rule, e))
                return []
            else:
                raise e

    def _convert_correlation_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None,
        method: str | None,
        callback: (
            Callable[[SigmaRule | SigmaCorrelationRule, str | None, int, Any, Any], Any] | None
        ),
    ) -> list[Any]:
        """Conversion of correlation rule, see convert_correlation_rule()."""
        if self.correlation_methods is None:
            raise SigmaFeatureNotSupportedByBackendError(
                "Backend does not support correlation rules."
            )
        method = method or self.default_correlation_method
        if method not in self.correlation_methods:
            raise SigmaConversionError(
                rule,
                rule.source,
                f"Correlation method '{method}' is not supported by backend '{self.name}'.",
            )
        for referenced in rule.flatten_rules(include_correlations=False):
            if isinstance(referenced, SigmaRule) and isinstance(
                referenced.detection, EmptySigmaDetections
            ):
                raise SigmaConversionError(
                    rule,
                    rule.source,
                    f"Referenced rule '{referenced.title}' has an invalid detection.",
                )

        self.last_processing_pipeline.apply(rule)

        # Determine which conversion method to use based on type and condition type
        from sigma.correlations import SigmaExtendedCorrelationCondition

        correlation_methods = {
            SigmaCorrelationType.EVENT_COUNT: self.convert_correlation_event_count_rule,
            SigmaCorrelationType.VALUE_COUNT: self.convert_correlation_value_count_rule,
            SigmaCorrelationType.VALUE_SUM: self.convert_correlation_value_sum_rule,
            SigmaCorrelationType.VALUE_AVG: self.convert_correlation_value_avg_rule,
            SigmaCorrelationType.VALUE_PERCENTILE: self.convert_correlation_value_percentile_rule,
            SigmaCorrelationType.VALUE_MEDIAN: self.convert_correlation_value_median_rule,
        }

        # For temporal types, choose extended or regular method based on condition type
        if rule.type == SigmaCorrelationType.TEMPORAL:
            if isinstance(rule.condition, SigmaExtendedCorrelationCondition):
                correlation_methods[SigmaCorrelationType.TEMPORAL] = (
                    self.convert_correlation_extended_temporal_rule
                )
            else:
                correlation_methods[SigmaCorrelationType.TEMPORAL] = (
                    self.convert_correlation_temporal_rule
                )
        elif rule.type == SigmaCorrelationType.TEMPORAL_ORDERED:
            if isinstance(rule.condition, SigmaExtendedCorrelationCondition):
                correlation_methods[SigmaCorrelationType.TEMPORAL_ORDERED] = (
                    self.convert_correlation_extended_temporal_ordered_rule
                )
            else:
                correlation_methods[SigmaCorrelationType.TEMPORAL_ORDERED] = (
                    self.convert_correlation_temporal_ordered_rule
                )

        if rule.type not in correlation_methods:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Conversion of correlation rule type {rule.type} is not implemented."
            )

        # Convert the correlation rule depending on its type
        raw_queries = correlation_methods[rule.type](rule, output_format, method)

        states = [
            ConversionState(processing_state=dict(self.last_processing_pipeline.state))
            for _ in raw_queries
        ]

        # Finish queries and apply callback
        queries = []
        for index, query in enumerate(raw_queries):
            state = states[index]
            result = query
            if result is not None:
                result = self.finish_query(rule, result, state)
            if callback is not None:
                result = callback(rule, output_format, index, query, result)
            if result is not None:
                queries.append(result)

        # Apply the finalization step
        finalized_queries = [
            self.finalize_query(
                rule,
                query,
                index,
                states[index],
                output_format or self.default_format,
            )
            for index, query in enumerate(queries)
        ]
        rule.set_conversion_result(finalized_queries)
        rule.set_conversion_states(states)
        if rule._output:
            return finalized_queries
        else:
            return []

    @abstractmethod
    def convert_correlation_event_count_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert an event count correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The event count correlation rule to be converted.
            output_format (str | None): The output format for the conversion. Defaults to None.
            method (str | None): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """

    @abstractmethod
    def convert_correlation_value_count_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a value count correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The value count correlation rule to be converted.
            output_format (str | None): The output format for the conversion. Defaults to None.
            method (str | None): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """

    @abstractmethod
    def convert_correlation_temporal_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a temporal correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The temporal correlation rule to be converted.
            output_format (str | None): The output format for the conversion. Defaults to None.
            method (str | None): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """

    @abstractmethod
    def convert_correlation_temporal_ordered_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert an ordered temporal correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The ordered temporal correlation rule to be converted.
            output_format (str | None): The output format for the conversion. Defaults to None.
            method (str | None): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """

    @abstractmethod
    def convert_correlation_extended_temporal_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert an extended temporal correlation rule into the target data structure (usually query).
        Extended temporal correlation rules support boolean conditions with 'and', 'or', and 'not'
        operators for combining rule references.

        Args:
            rule (SigmaCorrelationRule): The extended temporal correlation rule to be converted.
            output_format (str | None): The output format for the conversion. Defaults to None.
            method (str | None): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """

    @abstractmethod
    def convert_correlation_extended_temporal_ordered_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert an extended ordered temporal correlation rule into the target data structure (usually query).
        Extended temporal ordered correlation rules support boolean conditions with 'and', 'or', and 'not'
        operators while maintaining the ordering requirement for non-negated rules.

        Args:
            rule (SigmaCorrelationRule): The extended ordered temporal correlation rule to be converted.
            output_format (str | None): The output format for the conversion. Defaults to None.
            method (str | None): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """

    @abstractmethod
    def convert_correlation_value_sum_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a value sum correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The value sum correlation rule to be converted.
            output_format (str | None): The output format for the conversion. Defaults to None.
            method (str | None): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """

    @abstractmethod
    def convert_correlation_value_avg_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a value average correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The value average correlation rule to be converted.
            output_format (str | None): The output format for the conversion. Defaults to None.
            method (str | None): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """

    @abstractmethod
    def convert_correlation_value_percentile_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a value percentile correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The value percentile correlation rule to be converted.
            output_format (str | None): The output format for the conversion. Defaults to None.
            method (str | None): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """

    @abstractmethod
    def convert_correlation_value_median_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a value median correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The value median correlation rule to be converted.
            output_format (str | None): The output format for the conversion. Defaults to None.
            method (str | None): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """

    def finish_query(
        self, rule: SigmaRule | SigmaCorrelationRule, query: Any, state: ConversionState
    ) -> Any:
        """
        Finish the query. This is the place where final not format-specific adjustments to the query
        are made, e.g. appending deferred query parts or selection of fields.

        Args:
            rule (SigmaRule | SigmaCorrelationRule): The rule associated with the query.
            query (Any): The query to be finished.

        Returns:
            Any: The finished query.
        """
        return query

    def finalize_query(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
        query: Any,
        index: int,
        state: ConversionState,
        output_format: str,
    ) -> Any:
        """
        Finalize query. Dispatches to format-specific method. The index parameter enumerates generated queries if the
        conversion of a Sigma rule results in multiple queries.

        This is the place where syntactic elements of the target format for the specific query are added,
        e.g. adding query metadata.
        """
        if output_format not in self.formats:
            raise SigmaBackendError(
                f"Unknown output format '{output_format}', "
                f"must be one of: {', '.join(self.formats.keys())}"
            )
        backend_query = self.__getattribute__("finalize_query_" + output_format)(
            rule, query, index, state
        )
        return self.last_processing_pipeline.postprocess_query(rule, backend_query)

    def finalize_query_default(
        self, rule: SigmaRule, query: Any, index: int, state: ConversionState
    ) -> Any:
        """
        Finalize conversion result of a query. Handling of deferred query parts must be implemented by overriding
        this method.
        """
        return query

    def finalize(self, queries: list[Any], output_format: str) -> Any:
        """Finalize output. Dispatches to format-specific method."""
        if output_format not in self.formats:
            raise SigmaBackendError(
                f"Unknown output format '{output_format}', "
                f"must be one of: {', '.join(self.formats.keys())}"
            )
        output = self.__getattribute__("finalize_output_" + output_format)(queries)
        return self.last_processing_pipeline.finalize(output)

    def finalize_output_default(self, queries: list[Any]) -> Any:
        """
        Default finalization.

        This is the place where syntactic elements of the target format for the whole output are added,
        e.g. putting individual queries into a XML file.
        """
        return queries


class TextQueryBackend(Backend):
    """
    Backend base for backends generating text-based queries. The behavior can be defined by various
    class variables. If this is not sufficient, the respective methods can be implemented with more
    complex transformations.
    """

    # Operator precedence: tuple of Condition{AND,OR,NOT} in order of precedence.
    # The backend generates grouping if required
    precedence: ClassVar[tuple[type[ConditionItem], type[ConditionItem], type[ConditionItem]]] = (
        ConditionNOT,
        ConditionAND,
        ConditionOR,
    )
    group_expression: ClassVar[str | None] = (
        None  # Expression for precedence override grouping as format string with {expr} placeholder
    )
    parenthesize: bool = (
        False  # Reflect parse tree by putting parenthesis around all expressions - use this for target systems without strict precedence rules.
    )

    # Generated query tokens
    token_separator: str = " "  # separator inserted between all boolean operators
    or_token: ClassVar[str]
    and_token: ClassVar[str]
    not_token: ClassVar[str]
    eq_token: ClassVar[str]  # Token inserted between field and value (without separator)
    not_eq_token: ClassVar[str | None] = (
        None  # Token inserted between field and value (without separator) if using not_eq_expression over not_token
    )
    eq_expression: ClassVar[str] = (
        "{field}{backend.eq_token}{value}"  # Expression for field = value
    )
    not_eq_expression: ClassVar[str] = (
        "{field}{backend.not_eq_token}{value}"  # Expression for field != value
    )

    # Query structure
    # The generated query can be embedded into further structures. One common example are data
    # source commands that are prepended to the matching condition and specify data repositories or
    # tables from which the data is queried.
    # This is specified as format string that contains the following placeholders:
    # * {query}: The generated query
    # * {rule}: The Sigma rule from which the query was generated
    # * {state}: Conversion state at the end of query generation. This state is initialized with the
    #   pipeline state.
    query_expression: ClassVar[str] = "{query}"
    # The following dict defines default values for the conversion state. They are used if
    # the respective state is not set.
    state_defaults: ClassVar[dict[str, str]] = dict()

    # String output
    ## Fields
    ### Quoting
    field_quote: ClassVar[str | None] = (
        None  # Character used to quote field characters if field_quote_pattern matches (or not, depending on field_quote_pattern_negation). No field name quoting is done if not set.
    )
    field_quote_pattern: ClassVar[re.Pattern[str] | None] = (
        None  # Quote field names if this pattern (doesn't) matches, depending on field_quote_pattern_negation. Field name is always quoted if pattern is not set.
    )
    field_quote_pattern_negation: ClassVar[bool] = (
        True  # Negate field_quote_pattern result. Field name is quoted if pattern doesn't matches if set to True (default).
    )

    ### Escaping
    field_escape: ClassVar[str | None] = (
        None  # Character to escape particular parts defined in field_escape_pattern.
    )
    field_escape_quote: ClassVar[bool] = True  # Escape quote string defined in field_quote
    field_escape_pattern: ClassVar[re.Pattern[str] | None] = (
        None  # All matches of this pattern are prepended with the string contained in field_escape.
    )

    # Characters to escape in addition in regular expression representation of string (regex
    # template variable) to default escaping characters.
    add_escaped_re: ClassVar[str] = ""

    ## Values
    ### String quoting
    str_quote: ClassVar[str] = ""  # string quoting character (added as escaping character)
    str_quote_pattern: ClassVar[re.Pattern[str] | None] = (
        None  # Quote string values that match (or don't match) this pattern
    )
    str_quote_pattern_negation: ClassVar[bool] = True  # Negate str_quote_pattern result
    ### String escaping and filtering
    escape_char: ClassVar[str | None] = (
        None  # Escaping character for special characters inside string
    )
    wildcard_multi: ClassVar[str | None] = None  # Character used as multi-character wildcard
    wildcard_single: ClassVar[str | None] = None  # Character used as single-character wildcard
    add_escaped: ClassVar[str] = ""  # Characters quoted in addition to wildcards and string quote
    escape_escape_char: ClassVar[bool] = (
        True  # Escape the escaping character itself. If it is not escaped, an escaping character at the end of a value or in front of an escaped character changes the meaning of the following character, e.g. it unescapes a string quote. Set this to False only if the target query language doesn't interpret the escaping character in front of itself.
    )
    filter_chars: ClassVar[str] = ""  # Characters filtered
    ### Booleans
    bool_values: ClassVar[dict[bool, str | None]] = {  # Values to which boolean values are mapped.
        True: None,
        False: None,
    }

    # String matching operators. if none is appropriate eq_token (or not_eq_token) is used.
    startswith_expression: ClassVar[str | None] = None
    not_startswith_expression: ClassVar[str | None] = None
    startswith_expression_allow_special: ClassVar[bool] = False
    endswith_expression: ClassVar[str | None] = None
    not_endswith_expression: ClassVar[str | None] = None
    endswith_expression_allow_special: ClassVar[bool] = False
    contains_expression: ClassVar[str | None] = None
    not_contains_expression: ClassVar[str | None] = None
    contains_expression_allow_special: ClassVar[bool] = False
    wildcard_match_expression: ClassVar[str | None] = (
        None  # Special expression if wildcards can't be matched with the eq_token operator.
    )

    # Regular expressions
    # Regular expression query as format string with placeholders {field}, {regex}, {flag_x} where x
    # is one of the flags shortcuts supported by Sigma (currently i, m and s) and refers to the
    # token stored in the class variable re_flags.
    re_expression: ClassVar[str | None] = None
    not_re_expression: ClassVar[str | None] = None
    re_escape_char: ClassVar[str] = "\\"  # Character used for escaping in regular expressions
    re_escape: ClassVar[list[str]] = []  # List of strings that are escaped
    re_escape_escape_char: bool = True  # If True, the escape character is also escaped
    re_flag_prefix: bool = (
        True  # If True, the flags are prepended as (?x) group at the beginning of the regular expression, e.g. (?i). If this is not supported by the target, it should be set to False.
    )
    # Mapping from SigmaRegularExpressionFlag values to static string templates that are used in
    # flag_x placeholders in re_expression template.
    # By default, i, m and s are defined. If a flag is not supported by the target query language,
    # remove it from re_flags or don't define it to ensure proper error handling in case of appearance.
    re_flags: dict[SigmaRegularExpressionFlag, str] = SigmaRegularExpression.sigma_to_re_flag

    # Case sensitive string matching expression. String is quoted/escaped like a normal string.
    # Placeholders {field} and {value} are replaced with field name and quoted/escaped string.
    # {regex} contains the value expressed as regular expression.
    case_sensitive_match_expression: ClassVar[str | None] = None
    # Case sensitive string matching operators similar to standard string matching. If not provided,
    # case_sensitive_match_expression is used.
    case_sensitive_startswith_expression: ClassVar[str | None] = None
    case_sensitive_not_startswith_expression: ClassVar[str | None] = None
    case_sensitive_startswith_expression_allow_special: ClassVar[bool] = False
    case_sensitive_endswith_expression: ClassVar[str | None] = None
    case_sensitive_not_endswith_expression: ClassVar[str | None] = None
    case_sensitive_endswith_expression_allow_special: ClassVar[bool] = False
    case_sensitive_contains_expression: ClassVar[str | None] = None
    case_sensitive_not_contains_expression: ClassVar[str | None] = None
    case_sensitive_contains_expression_allow_special: ClassVar[bool] = False

    # CIDR expressions: define CIDR matching if backend has native support. Else pySigma expands
    # CIDR values into string wildcard matches.
    cidr_expression: ClassVar[str | None] = (
        None  # CIDR expression query as format string with placeholders {field}, {value} (the whole CIDR value), {network} (network part only), {prefixlen} (length of network mask prefix) and {netmask} (CIDR network mask only)
    )
    not_cidr_expression: ClassVar[str | None] = None

    # Numeric comparison operators
    compare_op_expression: ClassVar[str | None] = (
        None  # Compare operation query as format string with placeholders {field}, {operator} and {value}
    )
    compare_operators: ClassVar[dict[CompareOperators, str] | None] = (
        None  # Mapping between CompareOperators elements and strings used as replacement for {operator} in compare_op_expression
    )

    # Expression for comparing two event fields
    # Field comparison expression with the placeholders {field1} and {field2} corresponding to left field and right value side of Sigma detection item
    field_equals_field_expression: ClassVar[str | None] = None
    field_equals_field_startswith_expression: ClassVar[str | None] = None
    field_equals_field_endswith_expression: ClassVar[str | None] = None
    field_equals_field_contains_expression: ClassVar[str | None] = None

    field_timestamp_part_expression: ClassVar[str | None] = None
    """Expression for timestamp part modifiers like |minute, |day, etc."""

    timestamp_part_mapping: ClassVar[dict[TimestampPart, str] | None] = None
    """Mapping to map a TimestampPart enum value to it's string representation of the target SIEM. Example value: '%M' for minute."""

    field_equals_field_escaping_quoting: tuple[bool, bool] = (
        True,
        True,
    )  # If regular field-escaping/quoting is applied to field1 and field2. A custom escaping/quoting can be implemented in the convert_condition_field_eq_field_escape_and_quote method.

    # Null/None expressions
    field_null_expression: ClassVar[str | None] = (
        None  # Expression for field has null value as format string with {field} placeholder for field name
    )

    # Field existence condition expressions.
    field_exists_expression: ClassVar[str | None] = (
        None  # Expression for field existence as format string with {field} placeholder for field name
    )
    field_not_exists_expression: ClassVar[str | None] = (
        None  # Expression for field non-existence as format string with {field} placeholder for field name. If not set, field_exists_expression is negated with boolean NOT.
    )

    # Field value in list, e.g. "field in (value list)" or "field containsall (value list)"
    field_in_list_expression: ClassVar[str | None] = (
        None  # Expression for field in list of values as format string with placeholders {field}, {op} and {list}
    )
    or_in_operator: ClassVar[str | None] = (
        None  # Operator used to convert OR into in-expressions. Must be set if convert_or_as_in is set
    )
    and_in_operator: ClassVar[str | None] = (
        None  # Operator used to convert AND into in-expressions. Must be set if convert_and_as_in is set
    )
    list_separator: ClassVar[str | None] = None  # List element separator

    # Value not bound to a field
    unbound_value_str_expression: ClassVar[str | None] = (
        None  # Expression for string value not bound to a field as format string with placeholder {value} and {regex} (value as regular expression)
    )
    unbound_value_num_expression: ClassVar[str | None] = (
        None  # Expression for number value not bound to a field as format string with placeholder {value} and {regex} (value as regular expression)
    )
    unbound_value_re_expression: ClassVar[str | None] = (
        None  # Expression for regular expression not bound to a field as format string with placeholder {value} and {flag_x} as described for re_expression
    )

    # Query finalization: appending and concatenating deferred query part
    deferred_start: ClassVar[str | None] = (
        None  # String used as separator between main query and deferred parts
    )
    deferred_separator: ClassVar[str | None] = (
        None  # String used to join multiple deferred query parts
    )
    deferred_only_query: ClassVar[str] = (
        ""  # String used as query if final query only contains deferred expression
    )

    ### Correlation rule templates
    ## Correlation query frame
    # The correlation query frame is the basic structure of a correlation query for each correlation
    # type. It contains the following placeholders:
    # * {search} is the search expression generated by the correlation query search phase.
    # * {typing} is the event typing expression generated by the correlation query typing phase.
    # * {aggregate} is the aggregation expression generated by the correlation query aggregation
    #   phase.
    # * {condition} is the condition expression generated by the correlation query condition phase.
    # If a correlation query template for a specific correlation type is not defined, the default correlation query template is used.
    default_correlation_query: ClassVar[dict[str, str] | None] = None
    event_count_correlation_query: ClassVar[dict[str, str] | None] = None
    value_count_correlation_query: ClassVar[dict[str, str] | None] = None
    temporal_correlation_query: ClassVar[dict[str, str] | None] = None
    temporal_ordered_correlation_query: ClassVar[dict[str, str] | None] = None
    temporal_extended_correlation_query: ClassVar[dict[str, str] | None] = None
    temporal_ordered_extended_correlation_query: ClassVar[dict[str, str] | None] = None
    value_sum_correlation_query: ClassVar[dict[str, str] | None] = None
    value_avg_correlation_query: ClassVar[dict[str, str] | None] = None
    value_percentile_correlation_query: ClassVar[dict[str, str] | None] = None
    value_median_correlation_query: ClassVar[dict[str, str] | None] = None

    ## Correlation query search phase
    # The first step of a correlation query is to match events described by the referred Sigma
    # rules. A main difference is made between single and multiple rule searches.
    # A single rule search expression defines the search expression emitted if only one rule is
    # referred by the correlation rule. It contains the following placeholders:
    # * {rule} is the referred Sigma rule.
    # * {ruleid} is the rule name or if not available the id of the rule.
    # * {query} is the query generated from the referred Sigma rule.
    # * {normalization} is the expression that normalizes the rule field names to unified alias
    #   field names that can be later used for aggregation. The expression is defined by
    #   correlation_search_field_normalization_expression defined below.
    correlation_search_single_rule_expression: ClassVar[str | None] = None
    # If no single rule query expression is defined, the multi query template expressions below are
    # used and must be suitable for this purpose.

    # A multiple rule search expression defines the search expression emitted if multiple rules are
    # referred by the correlation rule. This is split into the expression for the query itself:
    correlation_search_multi_rule_expression: ClassVar[str | None] = None
    # This template contains only one placeholder {queries} which contains the queries generated
    # from single queries joined with a query separator:
    # * A query template for each query generated from the referred Sigma rules similar to the
    #   search_single_rule_expression defined above:
    correlation_search_multi_rule_query_expression: ClassVar[str | None] = None
    #   Usually the expression must contain some an expression that marks the matched event type as
    #   such, e.g. by using the rule name or uuid.
    # * A joiner string that is put between each search_multi_rule_query_expression:
    correlation_search_multi_rule_query_expression_joiner: ClassVar[str | None] = None
    ## Correlation query typing phase (optional)
    # Event typing expression. In some query languages the initial search query only allows basic
    # boolean expressions without the possibility to mark the matched events with a type, which is
    # especially required by temporal correlation rules to distinguish between the different matched
    # event types.
    # This is the template for the event typing expression that is used to mark the matched events.
    # It contains only a {queries} placeholder that is replaced by the result of joining
    # typing_rule_query_expression with typing_rule_query_expression_joiner defined afterwards.
    typing_expression: ClassVar[str | None] = None
    # This is the template for the event typing expression for each query generated from the
    # referred Sigma rules. It contains the following placeholders:
    # * {rule} is the referred Sigma rule.
    # * {ruleid} is the rule name or if not available the id of the rule.
    # * {query} is the query generated from the referred Sigma rule.
    typing_rule_query_expression: ClassVar[str | None] = None
    # String that is used to join the event typing expressions for each rule query referred by the
    # correlation rule:
    typing_rule_query_expression_joiner: ClassVar[str | None] = None

    # Event field normalization expression. This is used to normalize field names in events matched
    # by the Sigma rules referred by the correlation rule. This is a dictionary mapping from
    # correlation_method names to format strings hat can contain the following placeholders:
    # * {alias} is the field name to which the event field names are normalized and that is used as
    #   group-by field in the aggregation phase.
    # * {field} is the field name from the rule that is normalized.
    # The expression is generated for each Sigma rule referred by the correlation rule and each
    # alias field definition that contains a field definition for the Sigma rule for which the
    # normalization expression is generated. All such generated expressions are joined with the
    # correlation_search_field_normalization_expression_joiner and the result is passed as
    # {normalization} to the correlation_search_*_rule_expression.
    correlation_search_field_normalization_expression: ClassVar[str | None] = None
    correlation_search_field_normalization_expression_joiner: ClassVar[str | None] = None

    ## Correlation query aggregation phase
    # All of the following class variables are dictionaries of mappings from
    # correlation_method names to format strings with the following placeholders:
    # * {rule} contains the whole correlation rule object.
    # * {referenced_rules} contains the Sigma rules that are referred by the correlation rule.
    # * {field} contains the field specified in the condition.
    # * {timespan} contains the timespan converted into the target format by the convert_timespan
    #   method.
    # * {groupby} contains the group by expression generated by the groupby_* templates below.
    # * {search} contains the search expression generated by the correlation query search phase.
    event_count_aggregation_expression: ClassVar[dict[str, str] | None] = (
        None  # Expression for event count correlation rules
    )
    value_count_aggregation_expression: ClassVar[dict[str, str] | None] = (
        None  # Expression for value count correlation rules
    )
    temporal_aggregation_expression: ClassVar[dict[str, str] | None] = (
        None  # Expression for temporal correlation rules
    )
    temporal_ordered_aggregation_expression: ClassVar[dict[str, str] | None] = (
        None  # Expression for ordered temporal correlation rules
    )
    temporal_extended_aggregation_expression: ClassVar[dict[str, str] | None] = (
        None  # Expression for extended temporal correlation rules
    )
    temporal_ordered_extended_aggregation_expression: ClassVar[dict[str, str] | None] = (
        None  # Expression for extended ordered temporal correlation rules
    )
    value_sum_aggregation_expression: ClassVar[dict[str, str] | None] = (
        None  # Expression for value sum correlation rules
    )
    value_avg_aggregation_expression: ClassVar[dict[str, str] | None] = (
        None  # Expression for value average correlation rules
    )
    value_percentile_aggregation_expression: ClassVar[dict[str, str] | None] = (
        None  # Expression for value percentile correlation rules
    )
    value_median_aggregation_expression: ClassVar[dict[str, str] | None] = (
        None  # Expression for value median correlation rules
    )

    # Mapping from Sigma timespan to target format timespan specification. This can be:
    # * A dictionary mapping Sigma timespan specifications to target format timespan specifications,
    #   e.g. the Sigma timespan specifier "m" to "min".
    # * None if the target query language uses the same timespan specification as Sigma or expects
    #   seconds (see timespan_seconds) or a custom timespan conversion is implemented in the method
    #   convert_timespan.
    # The mapping can be incomplete. Non-existent timespan specifiers will be passed as-is if no
    # mapping is defined for them.
    timespan_mapping: ClassVar[dict[str, str] | None] = None
    timespan_seconds: ClassVar[bool] = (
        False  # If True, timespan is converted to seconds instead of using a more readable timespan specification like 5m.
    )

    # Expression for a referenced rule as format string with {ruleid} placeholder that is replaced
    # with the rule name or id similar to the search query expression.
    referenced_rules_expression: ClassVar[dict[str, str] | None] = None
    # All referenced rules expressions are joined with the following joiner:
    referenced_rules_expression_joiner: ClassVar[dict[str, str] | None] = None
    # Rule names/ids matching this pattern are inserted into referenced_rules_expression as-is.
    # All other names/ids are escaped and quoted like string values.
    referenced_rules_plain_ruleid_pattern: ClassVar[re.Pattern[str]] = re.compile(
        r"^[A-Za-z0-9_.\-]+$"
    )

    # The following class variables defined the templates for the group by expression.
    # First an expression frame is defined:
    groupby_expression: ClassVar[dict[str, str] | None] = None
    # This expression only contains the {fields} placeholder that is replaced by the result of
    # groupby_field_expression for each group by field joined by groupby_field_expression_joiner. The expression template
    # itself can only contain a {field} placeholder for a single field name.
    groupby_field_expression: ClassVar[dict[str, str] | None] = None
    groupby_field_expression_joiner: ClassVar[dict[str, str] | None] = None
    # Groupy by expression in the case that no fields were provided in the correlation rule:
    groupby_expression_nofield: ClassVar[dict[str, str] | None] = None

    # The following class variables defined the templates for the correlation fields expression, which are collecetd from
    # referenced rules and then appended to the correlation rule.
    # First an expression frame is defined:
    correlation_fields_expression: ClassVar[dict[str, str] | None] = None
    # This expression only contains the {fields} placeholder that is replaced by the result of
    # correlation_fields_field_expression for each group by field joined by correlation_fields_field_expression_joiner. The expression template
    # itself can only contain a {field} placeholder for a single field name.
    correlation_fields_field_expression: ClassVar[dict[str, str] | None] = None
    correlation_fields_field_expression_joiner: ClassVar[dict[str, str] | None] = None

    ## Correlation query condition phase
    # The final correlation query phase adds a final filter that filters the aggregated events
    # according to the given conditions. The following class variables define the templates for the
    # different correlation rule types and correlation methods (dict keys).
    # Each template gets the following placeholders:
    # * {op} is the condition operator mapped according o correlation_condition_mapping.
    # * {count} is the value specified in the condition.
    # * {field} is the field specified in the condition.
    # * {referenced_rules} contains the Sigma rules that are referred by the correlation rule. This
    #   expression is generated by the referenced_rules_expression template in combination with the
    #   referenced_rules_expression_joiner defined above.
    # For extended conditions, the template also gets:
    # * {extended_condition} is the parsed extended condition expression with rule references
    #   replaced by appropriate query fragments.
    event_count_condition_expression: ClassVar[dict[str, str] | None] = None
    value_count_condition_expression: ClassVar[dict[str, str] | None] = None
    temporal_condition_expression: ClassVar[dict[str, str] | None] = None
    temporal_ordered_condition_expression: ClassVar[dict[str, str] | None] = None
    temporal_extended_condition_expression: ClassVar[dict[str, str] | None] = None
    temporal_ordered_extended_condition_expression: ClassVar[dict[str, str] | None] = None
    value_sum_condition_expression: ClassVar[dict[str, str] | None] = None
    value_avg_condition_expression: ClassVar[dict[str, str] | None] = None
    value_percentile_condition_expression: ClassVar[dict[str, str] | None] = None
    value_median_condition_expression: ClassVar[dict[str, str] | None] = None
    # The following mapping defines the mapping from Sigma correlation condition operators like
    # "lt", "gte" into the operatpors expected by the target query language.
    correlation_condition_mapping: ClassVar[dict[SigmaCorrelationConditionOperator, str | None]] = {
        SigmaCorrelationConditionOperator.LT: "<",
        SigmaCorrelationConditionOperator.LTE: "<=",
        SigmaCorrelationConditionOperator.GT: ">",
        SigmaCorrelationConditionOperator.GTE: ">=",
        SigmaCorrelationConditionOperator.EQ: "==",
        SigmaCorrelationConditionOperator.NEQ: "!=",
    }

    def __new__(cls: type[Self], *args: Any, **kwargs: Any) -> Self:
        c = super().__new__(cls)
        cls.explicit_not_exists_expression = cls.field_not_exists_expression is not None
        return c

    def negated_expressions(self) -> dict[str, str | None]:
        """
        Return the expression templates and tokens that are used instead of the regular ones
        while a negated condition is converted with convert_not_as_not_eq. String matching
        expressions that have no negated counterpart (e.g. wildcard_match_expression) are negated
        with the not_token if the backend defines one.
        """
        not_token: str | None = getattr(self, "not_token", None)

        def negate(expression: str | None) -> str | None:
            if expression is None or not_token is None:
                return None
            return not_token + self.token_separator + expression

        # The default not_eq_expression only works if a not_eq_token is defined.
        not_eq_usable = (
            self.not_eq_token is not None or "{backend.not_eq_token}" not in self.not_eq_expression
        )
        return {
            "eq_token": self.not_eq_token if self.not_eq_token is not None else self.eq_token,
            "eq_expression": (
                self.not_eq_expression if not_eq_usable else negate(self.eq_expression)
            ),
            "re_expression": self.not_re_expression,
            "cidr_expression": self.not_cidr_expression,
            "startswith_expression": self.not_startswith_expression,
            "endswith_expression": self.not_endswith_expression,
            "contains_expression": self.not_contains_expression,
            "wildcard_match_expression": negate(self.wildcard_match_expression),
            "case_sensitive_match_expression": negate(self.case_sensitive_match_expression),
            "case_sensitive_startswith_expression": self.case_sensitive_not_startswith_expression,
            "case_sensitive_endswith_expression": self.case_sensitive_not_endswith_expression,
            "case_sensitive_contains_expression": self.case_sensitive_not_contains_expression,
        }

    @contextmanager
    def not_equals_context_manager(self, use_negated_expressions: bool = False) -> Iterator[None]:
        """
        Context manager to temporarily swap expressions with their negated versions, see
        negated_expressions().

        The expressions are swapped in the backend object and not in its class, so that other
        backend objects of the same class are not affected, e.g. if they are used in another
        thread.
        """
        instance_attributes = vars(self)
        if not use_negated_expressions or instance_attributes.get(
            "_negated_expressions_active", False
        ):
            yield
            return

        negated_expressions = self.negated_expressions()
        original_expressions = {
            name: instance_attributes[name]
            for name in negated_expressions
            if name in instance_attributes
        }
        try:
            instance_attributes["_negated_expressions_active"] = True
            instance_attributes.update(negated_expressions)
            yield
        finally:
            for name in negated_expressions:
                if name in original_expressions:
                    instance_attributes[name] = original_expressions[name]
                else:
                    instance_attributes.pop(name, None)
            instance_attributes.pop("_negated_expressions_active", None)

    def expand_cidr_condition(self, cond: ConditionFieldEqualsValueExpression) -> ConditionOR:
        """
        Expand a field matches CIDR condition into an OR condition of string wildcard matches on
        the network prefixes. This is used if the backend has no native CIDR support.
        """
        return ConditionOR(
            [
                ConditionFieldEqualsValueExpression(cond.field, SigmaString(network))
                for network in cast(SigmaCIDRExpression, cond.value).expand()
            ],
            cond.source,
        )

    def expands_cidr_conditions(self) -> bool:
        """
        Return True if CIDR conditions are expanded into string wildcard matches by
        convert_condition_field_eq_val_cidr of this class. This is the case if the backend defines
        no native CIDR expression and doesn't implement its own conversion of CIDR conditions.
        """
        return (
            self.cidr_expression is None
            and type(self).convert_condition_field_eq_val_cidr
            is TextQueryBackend.convert_condition_field_eq_val_cidr
        )

    def converts_to_or_condition(
        self,
        cond: (
            ConditionItem
            | ConditionFieldEqualsValueExpression
            | ConditionValueExpression
            | CorrelationConditionItem
            | SigmaRuleReference
            | None
        ),
    ) -> bool:
        """
        Return True if the given condition is not an OR condition itself, but its conversion
        results in multiple expressions linked with OR. Such a condition must be grouped like an
        OR condition if it is contained in an AND or NOT condition. This is the case for:

        * conditions with a SigmaExpansion value, which is generated by modifiers like windash or
          base64offset.
        * CIDR conditions that are expanded into more than one string wildcard match, because the
          backend has no native CIDR expression and the patterns are not converted into an
          in-expression. Backends that override convert_condition_field_eq_val_cidr convert CIDR
          conditions on their own and are not affected by this. Such a backend must override this
          method if its CIDR conversion results in multiple expressions linked with OR.
        """
        if not isinstance(cond, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
            return False
        if isinstance(cond.value, SigmaExpansion):
            return True
        if (
            isinstance(cond, ConditionFieldEqualsValueExpression)
            and isinstance(cond.value, SigmaCIDRExpression)
            and self.expands_cidr_conditions()
        ):
            expanded_cond = self.expand_cidr_condition(cond)
            return len(
                expanded_cond.args
            ) > 1 and not self.decide_convert_condition_as_in_expression(
                expanded_cond, ConversionState()
            )
        return False

    def compare_precedence(
        self,
        outer: ConditionItem | CorrelationConditionItem,
        inner: (
            ConditionItem
            | ConditionFieldEqualsValueExpression
            | ConditionValueExpression
            | CorrelationConditionItem
            | SigmaRuleReference
            | None
        ),
    ) -> bool:
        """
        Compare precedence of outer and inner condition items. Return True if precedence of
        enclosing condition item (outer) is lower than the contained (inner) condition item.
        In this case, no additional grouping is required.

        This method works for both regular Sigma rule conditions and extended correlation conditions
        by mapping correlation condition classes to their regular condition equivalents.
        """
        # Handle parenthesize mode
        if self.parenthesize and not isinstance(
            inner,
            (ConditionFieldEqualsValueExpression, ConditionValueExpression, SigmaRuleReference),
        ):  # if parenthesize is set, parenthesis are generally put around everything.
            return False

        # Map correlation condition classes to regular condition classes for unified precedence handling
        precedence_map: dict[Any, Any] = {
            CorrelationConditionNOT: ConditionNOT,
            CorrelationConditionAND: ConditionAND,
            CorrelationConditionOR: ConditionOR,
        }

        outer_class = precedence_map.get(outer.__class__, outer.__class__)

        # Determine inner class based on type
        if isinstance(inner, SigmaRuleReference):
            # Rule references have highest precedence (like field expressions)
            idx_inner = -1
        elif isinstance(
            inner, (ConditionFieldEqualsValueExpression, ConditionValueExpression)
        ) and self.converts_to_or_condition(inner):
            # Special case: conditions that are converted into OR-linked expressions, e.g. a
            # SigmaExpansion value or a CIDR expression expanded into multiple patterns
            inner_class: type[
                ConditionItem
                | CorrelationConditionItem
                | ConditionFieldEqualsValueExpression
                | ConditionValueExpression
                | None
            ] = ConditionOR
            try:
                idx_inner = self.precedence.index(inner_class)
            except ValueError:
                idx_inner = -1
        else:
            inner_class = precedence_map.get(inner.__class__, inner.__class__)
            try:
                idx_inner = self.precedence.index(inner_class)
            except ValueError:  # ConditionItem not in precedence tuple or None
                idx_inner = -1  # Assume precedence of inner condition item is higher than the outer

        return idx_inner <= self.precedence.index(outer_class)

    def convert_condition_group(
        self,
        cond: ConditionItem | ConditionFieldEqualsValueExpression | ConditionValueExpression | None,
        state: ConversionState,
    ) -> str | DeferredQueryExpression | None:
        """Group condition item."""
        expr = self.convert_condition(cond, state)
        if isinstance(expr, DeferredQueryExpression):
            return expr
        if expr is None:
            return None
        if self.group_expression is None:
            raise SigmaFeatureNotSupportedByBackendError(
                "Group expressions are not supported by the backend"
            )
        return self.group_expression.format(expr=expr)

    def convert_condition_or(
        self, cond: ConditionOR, state: ConversionState
    ) -> str | DeferredQueryExpression | None:
        """Conversion of OR conditions."""
        try:
            if (
                self.token_separator == self.or_token
            ):  # don't repeat the same thing triple times if separator equals or token
                joiner = self.or_token
            else:
                joiner = self.token_separator + self.or_token + self.token_separator

            converted_args = [
                (
                    self.convert_condition(arg, state)
                    if self.compare_precedence(cond, arg)
                    else self.convert_condition_group(arg, state)
                )
                for arg in cond.args
            ]
            state.add_combined_deferred_expressions(converted_args)
            args = [
                converted
                for converted in converted_args
                if converted is not None and not isinstance(converted, DeferredQueryExpression)
            ]

            if len(args) == 0:
                deferred_args = [
                    converted
                    for converted in converted_args
                    if isinstance(converted, DeferredQueryExpression)
                ]
                if len(deferred_args) == 1:
                    # Only one deferred argument: pass it to the parent, so the rule is still
                    # finished as deferred-only query instead of being dropped.
                    return deferred_args[0]
                elif len(deferred_args) > 1:
                    # Deferred expressions are applied as additional filters on the result of
                    # the main query, which can only express an AND of them. Dropping the OR
                    # would silently drop the whole rule.
                    raise SigmaFeatureNotSupportedByBackendError(
                        "OR condition consisting only of deferred query expressions (e.g."
                        " regular expressions or field references that are applied after the"
                        " main query) is not supported by the backend",
                        source=cond.source,
                    )
                return self.empty_or_expression
            else:
                return joiner.join(args)
        except TypeError:  # pragma: no cover
            raise SigmaFeatureNotSupportedByBackendError(
                "Operator 'or' not supported by the backend"
            )

    def convert_condition_as_in_expression(
        self, cond: ConditionOR | ConditionAND, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field in value list conditions."""
        if self.field_in_list_expression is None or self.list_separator is None:
            raise SigmaFeatureNotSupportedByBackendError(
                "Field in list expressions are not supported by the backend"
            )
        if not all(
            isinstance(arg, ConditionFieldEqualsValueExpression) for arg in cond.args
        ):  # All arguments must be field equals value expressions, legitimates casts below
            raise TypeError(
                "Field in list expression requires all arguments to be ConditionFieldEqualsValueExpression"
            )
        field_name = cast(ConditionFieldEqualsValueExpression, cond.args[0]).field
        if {cast(ConditionFieldEqualsValueExpression, arg).field for arg in cond.args} != {
            field_name
        }:
            raise ValueError("Field in list expression requires all fields to be the same")

        return self.field_in_list_expression.format(
            field=self.escape_and_quote_field(
                field_name
            ),  # The assumption that the field is the same for all argument is valid because this is checked before
            op=(self.or_in_operator if isinstance(cond, ConditionOR) else self.and_in_operator),
            list=self.list_separator.join(
                [
                    (
                        self.convert_value_str(val, state)
                        if isinstance(
                            val := cast(ConditionFieldEqualsValueExpression, arg).value, SigmaString
                        )  # string escaping and quoting
                        else self.convert_value_num(cast(SigmaNumber, val), state)
                    )  # value is number
                    for arg in cond.args
                ]
            ),
        )

    def convert_condition_and(
        self, cond: ConditionAND, state: ConversionState
    ) -> str | DeferredQueryExpression | None:
        """Conversion of AND conditions."""
        try:
            if (
                self.token_separator == self.and_token
            ):  # don't repeat the same thing triple times if separator equals and token
                joiner = self.and_token
            else:
                joiner = self.token_separator + self.and_token + self.token_separator

            converted_args = [
                (
                    self.convert_condition(arg, state)
                    if self.compare_precedence(cond, arg)
                    else self.convert_condition_group(arg, state)
                )
                for arg in cond.args
            ]
            state.add_combined_deferred_expressions(converted_args)
            args = [
                converted
                for converted in converted_args
                if converted is not None and not isinstance(converted, DeferredQueryExpression)
            ]

            if len(args) == 0:
                deferred_args = [
                    converted
                    for converted in converted_args
                    if isinstance(converted, DeferredQueryExpression)
                ]
                if deferred_args:
                    # All arguments were deferred: they are already recorded in the conversion
                    # state. Pass a deferred expression to the parent, so the rule is still
                    # finished as deferred-only query instead of being dropped.
                    return deferred_args[-1]
                return self.empty_and_expression
            else:
                return joiner.join(args)
        except TypeError:  # pragma: no cover
            raise SigmaFeatureNotSupportedByBackendError(
                "Operator 'and' not supported by the backend"
            )

    def convert_condition_not(
        self, cond: ConditionNOT, state: ConversionState
    ) -> str | DeferredQueryExpression | None:
        """Conversion of NOT conditions."""
        arg = cond.args[0]
        if arg is None:
            return None
        try:
            if self.convert_not_as_not_eq:
                return self.convert_condition_not_as_not_eq(cond, state)
            elif arg.__class__ in self.precedence or self.converts_to_or_condition(
                arg
            ):  # group if AND or OR condition or a condition converted into an OR is negated
                combined_deferred_count = len(state.combined_deferred)
                converted_group: str | DeferredQueryExpression | None = (
                    self.convert_condition_group(arg, state)
                )
                if len(state.combined_deferred) > combined_deferred_count:
                    # Deferred expressions are applied as additional filters on the result of
                    # the main query. Below a negated AND/OR this changes the meaning of the
                    # condition (the negation would only apply to the main query part), and
                    # an AND/OR of deferred expressions can't be negated as a whole.
                    raise SigmaFeatureNotSupportedByBackendError(
                        "Negation of an AND/OR condition containing deferred query expressions"
                        " (e.g. regular expressions or field references that are applied after"
                        " the main query) is not supported by the backend",
                        source=cond.source,
                    )
                if isinstance(converted_group, DeferredQueryExpression):
                    # The group itself converted to a single deferred expression, e.g. the inner
                    # "not sel" of "not (not sel)" (ConditionNOT is part of self.precedence, so a
                    # negated NOT is handled by this branch): negate it in place.
                    return converted_group.negate()
                if converted_group is None:
                    return converted_group
                return self.not_token + self.token_separator + converted_group
            else:
                expr = self.convert_condition(arg, state)
                if isinstance(
                    expr, DeferredQueryExpression
                ):  # negate deferred expression and pass it to parent
                    return expr.negate()
                else:  # convert negated expression to string
                    return self.not_token + self.token_separator + expr
        except TypeError:  # pragma: no cover
            raise SigmaFeatureNotSupportedByBackendError(
                "Operator 'not' not supported by the backend"
            )

    def convert_condition_not_as_not_eq(
        self, cond: ConditionNOT, state: ConversionState
    ) -> str | DeferredQueryExpression | None:
        """
        Conversion of NOT conditions if convert_not_as_not_eq is set. The negation is not
        converted into a not_token in front of the negated condition, but is moved to the
        expressions the condition consists of:

        * Negated AND and OR conditions are converted according to De Morgan's laws into an OR
          or AND of the negated arguments. The same applies to conditions that are converted
          into an OR (see converts_to_or_condition).
        * A double negation is removed.
        * Field value expressions are converted with the negated expressions of the backend
          (not_eq_expression, not_startswith_expression, etc., see negated_expressions).
        * Expressions without a negated counterpart are negated with the not_token.
        """
        arg = cond.args[0]
        if isinstance(arg, ConditionNOT):  # double negation
            inner = arg.args[0]
            if inner.__class__ in (ConditionAND, ConditionOR) or self.converts_to_or_condition(
                inner
            ):  # the parent expects an expression with the precedence of a NOT
                return self.convert_condition_group(inner, state)
            return self.convert_condition(inner, state)
        elif isinstance(arg, ConditionAND):
            return self.convert_negated_condition_arguments(ConditionOR, arg.args, cond, state)
        elif isinstance(arg, ConditionOR):
            return self.convert_negated_condition_arguments(ConditionAND, arg.args, cond, state)
        elif isinstance(
            arg, (ConditionFieldEqualsValueExpression, ConditionValueExpression)
        ) and isinstance(arg.value, SigmaExpansion):
            # A SigmaExpansion is converted into an OR of its values.
            return self.convert_negated_condition_arguments(
                ConditionAND,
                [
                    (
                        ConditionFieldEqualsValueExpression(arg.field, value, arg.source)
                        if isinstance(arg, ConditionFieldEqualsValueExpression)
                        else ConditionValueExpression(value, arg.source)
                    )
                    for value in arg.value.values
                ],
                cond,
                state,
            )
        elif (
            isinstance(arg, ConditionFieldEqualsValueExpression)
            and isinstance(arg.value, SigmaCIDRExpression)
            and self.expands_cidr_conditions()
        ):  # No native CIDR support: the CIDR is expanded into an OR of string matches.
            return self.convert_negated_condition_arguments(
                ConditionAND, self.expand_cidr_condition(arg).args, cond, state
            )
        elif (
            isinstance(arg, ConditionFieldEqualsValueExpression)
            and isinstance(arg.value, SigmaExists)
            and self.explicit_not_exists_expression
        ):  # Backend has expressions for field existence and non-existence: use the other one.
            return self.convert_condition(
                ConditionFieldEqualsValueExpression(
                    arg.field, SigmaExists(not arg.value.exists), arg.source
                ),
                state,
            )

        negated_expression = isinstance(
            arg, ConditionFieldEqualsValueExpression
        ) and self.has_negated_expression(arg.value)
        with self.not_equals_context_manager(use_negated_expressions=negated_expression):
            expr = self.convert_condition(arg, state)
        if isinstance(expr, DeferredQueryExpression):
            return expr.negate()
        elif expr is None or negated_expression:
            return expr
        else:  # no negated expression available: negate the expression
            not_token: str | None = getattr(self, "not_token", None)
            if not_token is None:
                raise SigmaFeatureNotSupportedByBackendError(
                    "Negation of this condition is not supported by the backend",
                    source=cond.source,
                )
            if self.converts_to_or_condition(arg):  # OR generated by the conversion of the backend
                if self.group_expression is None:
                    raise SigmaFeatureNotSupportedByBackendError(
                        "Group expressions are not supported by the backend", source=cond.source
                    )
                expr = self.group_expression.format(expr=expr)
            return not_token + self.token_separator + expr

    def has_negated_expression(self, value: SigmaType) -> bool:
        """
        Return True if the conversion of a field value expression with the given value uses one
        of the expressions or tokens that are swapped by not_equals_context_manager.
        """
        if isinstance(value, SigmaString):
            return True
        if isinstance(value, SigmaRegularExpression):
            return self.not_re_expression is not None
        if isinstance(value, SigmaCIDRExpression):
            return self.not_cidr_expression is not None
        if isinstance(value, (SigmaNumber, SigmaBool)):  # converted with the eq_token
            return self.not_eq_token is not None
        return False

    def convert_negated_condition_arguments(
        self,
        condition_class: type[ConditionAND] | type[ConditionOR],
        args: Sequence[
            ConditionItem | ConditionFieldEqualsValueExpression | ConditionValueExpression | None
        ],
        cond: ConditionNOT,
        state: ConversionState,
    ) -> str | DeferredQueryExpression | None:
        """
        Negate each of the given condition arguments, link them with the given condition class
        and convert the result as group. This implements De Morgan's laws for the conversion of
        negated AND and OR conditions with convert_not_as_not_eq.
        """
        negated_args: list[Any] = [
            ConditionNOT([arg], cond.source) for arg in args if arg is not None
        ]
        if len(negated_args) == 1:
            return self.convert_condition(negated_args[0], state)

        combined_deferred_count = len(state.combined_deferred)
        converted_group = self.convert_condition_group(
            condition_class(negated_args, cond.source), state
        )
        if len(state.combined_deferred) > combined_deferred_count:
            raise SigmaFeatureNotSupportedByBackendError(
                "Negation of an AND/OR condition containing deferred query expressions"
                " (e.g. regular expressions or field references that are applied after"
                " the main query) is not supported by the backend",
                source=cond.source,
            )
        return converted_group

    def escape_and_quote_field(self, field_name: str) -> str:
        """
        Escape field name by prepending pattern matches of field_escape_pattern with field_escape
        string. If field_escape_quote is set to True (default) and field escaping string is defined
        in field_escape, all instances of the field quoting character are escaped before quoting.
        The field escaping string itself is escaped too, so that it can't change the meaning of a
        following escaped or quoting character.

        Quote field name with field_quote if field_quote_pattern (doesn't) matches the original
        (unescaped) field name. If field_quote_pattern_negation is set to True (default) the pattern matching
        result is negated, which is the default behavior. In this case the field name is quoted if
        the pattern doesn't match the whole field name. If it is set to False, the field name is
        quoted if the pattern matches at the beginning of the field name.

        A field name that contains the field quoting character and gets quoted raises a
        SigmaValueError if the quoting character can't be escaped.
        """
        if self.field_escape:  # field name escaping
            if (
                self.field_escape_pattern is not None
            ):  # Match all occurrences of field_escape_pattern if defined and initialize match position set with result.
                match_positions = {
                    match.start() for match in self.field_escape_pattern.finditer(field_name)
                }
            else:
                match_positions = set()

            # Add positions of the escape string itself to match position set
            re_escape = re.compile(re.escape(self.field_escape))
            match_positions.update((match.start() for match in re_escape.finditer(field_name)))

            if (
                self.field_escape_quote and self.field_quote
            ):  # Add positions of quote string to match position set
                re_quote = re.compile(re.escape(self.field_quote))
                match_positions.update((match.start() for match in re_quote.finditer(field_name)))

            if len(match_positions) > 0:  # found matches, escape them
                indices = [0, *sorted(match_positions), len(field_name)]
                escaped_field_name = self.field_escape.join(
                    field_name[first_index:second_index]
                    for (first_index, second_index) in pairwise(indices)
                )
            else:  # no matches, just pass original field name without escaping
                escaped_field_name = field_name
        else:
            escaped_field_name = field_name

        if self.field_quote is not None:  # Field quoting
            if self.field_quote_pattern is not None:  # Match field quote pattern...
                quote = self.match_quote_pattern(
                    self.field_quote_pattern, self.field_quote_pattern_negation, escaped_field_name
                )
            else:
                quote = True

            if quote:  #  ...and quote if pattern (doesn't) matches
                if (
                    self.field_quote != ""
                    and self.field_quote in field_name
                    and not (self.field_escape and self.field_escape_quote)
                ):
                    raise SigmaValueError(
                        f"Field name '{field_name}' contains the field quote {self.field_quote} "
                        "that can't be escaped by the backend."
                    )
                return self.field_quote + escaped_field_name + self.field_quote
        return escaped_field_name

    @staticmethod
    def match_quote_pattern(pattern: re.Pattern[str], negation: bool, value: str) -> bool:
        """
        Decide with a field_quote_pattern or str_quote_pattern if a value has to be quoted.

        With negation the pattern describes values that need no quoting and must match the whole
        value. A pattern like ^\\w+$ would otherwise accept a value with a trailing line break,
        and a pattern without end anchor each value with a harmless beginning. Without negation
        the pattern describes values that need quoting and a match at the beginning of the value
        is sufficient.
        """
        if negation:
            return pattern.fullmatch(value) is None
        else:
            return pattern.match(value) is not None

    def decide_string_quoting(self, s: SigmaString) -> bool:
        """
        Decide if string is quoted based on the pattern in the class attribute str_quote_pattern. If
        this matches (or doesn't match the whole string if str_quote_pattern_negation is set to
        True), the string is quoted.
        """
        if self.str_quote == "":  # No quoting if quoting string is empty.
            return False

        if self.str_quote_pattern is None:  # Always quote if pattern is not set.
            return True
        else:
            return self.match_quote_pattern(
                self.str_quote_pattern, self.str_quote_pattern_negation, str(s)
            )

    def quote_string(self, s: str) -> str:
        """Put quotes around string."""
        return self.str_quote + s + self.str_quote

    def convert_value_str(self, s: SigmaString, state: ConversionState) -> str:
        """
        Convert a SigmaString into a plain string which can be used in query.

        The wildcards, the string quote, the characters from add_escaped and (unless
        escape_escape_char is disabled) the escaping character itself are escaped. A value that
        contains the string quote can't be converted if the backend defines no escaping
        character, because it would end the string in the query.
        """
        add_escaped = self.str_quote + self.add_escaped
        if self.escape_escape_char and self.escape_char is not None:
            add_escaped += self.escape_char
        converted = s.convert(
            self.escape_char,
            self.wildcard_multi,
            self.wildcard_single,
            add_escaped,
            self.filter_chars,
        )
        if self.escape_char is None and self.str_quote != "" and self.str_quote in converted:
            raise SigmaValueError(
                f"String value contains the string quote {self.str_quote} that can't be escaped "
                "by the backend."
            )
        if self.decide_string_quoting(s):
            return self.quote_string(converted)
        else:
            return converted

    def convert_value_num(self, value: SigmaNumber, state: ConversionState) -> str:
        """Convert a number into a query value.

        A leading minus is escaped when the backend lists ``-`` in ``add_escaped``
        and has an ``escape_char``. Query languages that treat a leading ``-`` as
        NOT otherwise turn a negative number into a negation. Comparison
        operators keep the minus unescaped.
        """
        text = str(value)
        if text.startswith("-") and self.escape_char and "-" in self.add_escaped:
            return self.escape_char + text
        return text

    def convert_condition_field_eq_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """
        Conversion dispatcher of field = value conditions. Negated conditions are handled by
        convert_condition_not.
        """
        return cast(
            str | DeferredQueryExpression,
            super().convert_condition_field_eq_val(cond, state),
        )

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field = string value expressions"""
        cond_value = cond.value
        if not isinstance(cond_value, SigmaString):
            raise TypeError(f"Expected SigmaString for cond.value, got {type(cond_value)}")
        try:
            if (  # Check conditions for usage of 'startswith' operator
                self.startswith_expression
                is not None  # 'startswith' operator is defined in backend
                and cond_value.endswith(SpecialChars.WILDCARD_MULTI)  # String ends with wildcard
                and (
                    self.startswith_expression_allow_special
                    or not cond_value[:-1].contains_special()
                )  # Remainder of string doesn't contains special characters or it's allowed
            ):
                expr = (
                    self.startswith_expression
                )  # If all conditions are fulfilled, use 'startswith' operator instead of equal token
                value = cond_value[:-1]
            elif (  # Same as above but for 'endswith' operator: string starts with wildcard and doesn't contains further special characters
                self.endswith_expression is not None
                and cond_value.startswith(SpecialChars.WILDCARD_MULTI)
                and (
                    self.endswith_expression_allow_special or not cond_value[1:].contains_special()
                )
            ):
                expr = self.endswith_expression
                value = cond_value[1:]
            elif (  # contains: string starts and ends with wildcard
                self.contains_expression is not None
                and cond_value.startswith(SpecialChars.WILDCARD_MULTI)
                and cond_value.endswith(SpecialChars.WILDCARD_MULTI)
                and (
                    self.contains_expression_allow_special
                    or not cond_value[1:-1].contains_special()
                )
            ):
                expr = self.contains_expression
                value = cond_value[1:-1]
            elif (  # wildcard match expression: string contains wildcard
                self.wildcard_match_expression is not None and cond_value.contains_special()
            ):
                expr = self.wildcard_match_expression
                value = cond_value
            else:
                expr = self.eq_expression
                value = cond_value
            return expr.format(
                field=self.escape_and_quote_field(cond.field),
                value=self.convert_value_str(value, state),
                regex=self.convert_value_re(value.to_regex(self.add_escaped_re), state),
                backend=self,
            )
        except TypeError:  # pragma: no cover
            raise SigmaFeatureNotSupportedByBackendError(
                "Field equals string value expressions with strings are not supported by the backend."
            )

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of case-sensitive field = string value expressions"""
        cond_value = cond.value
        if not isinstance(cond_value, SigmaString):
            raise TypeError(f"Expected SigmaString for cond.value, got {type(cond_value)}")
        try:
            if (  # Check conditions for usage of 'startswith' operator
                self.case_sensitive_startswith_expression
                is not None  # 'startswith' operator is defined in backend
                and cond_value.endswith(SpecialChars.WILDCARD_MULTI)  # String ends with wildcard
                and (
                    self.case_sensitive_startswith_expression_allow_special
                    or not cond_value[:-1].contains_special()
                )  # Remainder of string doesn't contains special characters or it's allowed
            ):
                expr = (
                    self.case_sensitive_startswith_expression
                )  # If all conditions are fulfilled, use 'startswith' operator instead of equal token
                value = cond_value[:-1]
            elif (  # Same as above but for 'endswith' operator: string starts with wildcard and doesn't contains further special characters
                self.case_sensitive_endswith_expression is not None
                and cond_value.startswith(SpecialChars.WILDCARD_MULTI)
                and (
                    self.case_sensitive_endswith_expression_allow_special
                    or not cond_value[1:].contains_special()
                )
            ):
                expr = self.case_sensitive_endswith_expression
                value = cond_value[1:]
            elif (  # contains: string starts and ends with wildcard
                self.case_sensitive_contains_expression is not None
                and cond_value.startswith(SpecialChars.WILDCARD_MULTI)
                and cond_value.endswith(SpecialChars.WILDCARD_MULTI)
                and (
                    self.case_sensitive_contains_expression_allow_special
                    or not cond_value[1:-1].contains_special()
                )
            ):
                expr = self.case_sensitive_contains_expression
                value = cond_value[1:-1]
            elif self.case_sensitive_match_expression is not None:
                expr = self.case_sensitive_match_expression
                value = cond_value
            else:
                raise SigmaFeatureNotSupportedByBackendError(
                    "Case-sensitive string matching is not supported by backend."
                )
            return expr.format(
                field=self.escape_and_quote_field(cond.field),
                value=self.convert_value_str(value, state),
                regex=self.convert_value_re(value.to_regex(self.add_escaped_re), state),
            )
        except TypeError:  # pragma: no cover
            raise SigmaFeatureNotSupportedByBackendError(
                "Case-sensitive field equals string value expressions with strings are not supported by the backend."
            )

    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field = number value expressions"""
        try:
            return (
                self.escape_and_quote_field(cond.field)
                + self.eq_token
                + self.convert_value_num(cast(SigmaNumber, cond.value), state)
            )
        except TypeError:  # pragma: no cover
            raise SigmaFeatureNotSupportedByBackendError(
                "Field equals numeric value expressions are not supported by the backend."
            )

    def convert_condition_field_eq_val_timestamp_part(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field = timestamp part value expressions"""
        if isinstance(self.field_timestamp_part_expression, str) and isinstance(
            self.timestamp_part_mapping, dict
        ):
            if isinstance(cond.value, SigmaTimestampPart):
                return (
                    self.field_timestamp_part_expression.format(
                        field=self.escape_and_quote_field(cond.field),
                        timestamp_part=self.timestamp_part_mapping[cond.value.timestamp_part],
                    )
                    + self.eq_token
                    + str(cond.value)
                )
            else:
                raise ValueError(
                    f"Wrong type for cond.value. Expected SigmaTimestampPart, got {type(cond.value)}"
                )
        else:
            raise SigmaFeatureNotSupportedByBackendError(
                "Field equals timestamp part value expressions are not supported by the backend."
            )

    def convert_condition_field_eq_val_bool(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field = bool value expressions"""
        if not isinstance(cond.value, SigmaBool):
            raise TypeError(f"Expected SigmaBool for cond.value, got {type(cond.value)}")
        bool_token = self.bool_values[cond.value.boolean]
        if bool_token is None:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Boolean value {cond.value.boolean} not supported by the backend."
            )

        return self.escape_and_quote_field(cond.field) + self.eq_token + bool_token

    def convert_value_re(
        self, r: SigmaRegularExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Convert regular expression into string representation used in query."""
        return r.escape(
            self.re_escape,
            self.re_escape_char,
            self.re_escape_escape_char,
            self.re_flag_prefix,
        )

    def get_flag_template(self, r: SigmaRegularExpression) -> dict[str, str]:
        """Return the flag_x template variables used for regular expression templates as dict that
        maps flag_x template variable names to the static template if flag is set in regular
        expression r or an empty string if flag is not set."""
        try:
            return {
                f"flag_{c}": (self.re_flags[flag] if flag in r.flags else "")
                for flag, c in SigmaRegularExpression.sigma_to_re_flag.items()
            }
        except KeyError as e:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Regular expression flag {e.args[0].name} not supported by the backend."
            )

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field matches regular expression value expressions."""
        cond_value = cond.value
        if not isinstance(cond_value, SigmaRegularExpression):
            raise TypeError(
                f"Expected SigmaRegularExpression for cond.value, got {type(cond_value)}"
            )
        if not isinstance(self.re_expression, str):
            raise SigmaFeatureNotSupportedByBackendError(
                "Regular expression template is not supported by the backend."
            )
        flag_kwargs = self.get_flag_template(cond_value)
        return self.re_expression.format(
            field=self.escape_and_quote_field(cond.field),
            regex=self.convert_value_re(cond_value, state),
            **flag_kwargs,
        )

    def convert_condition_field_eq_val_re_contains(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of value-only regular expressions."""
        cond_value = cond.value
        if not isinstance(cond_value, SigmaRegularExpression):
            raise TypeError(
                f"Expected SigmaRegularExpression for cond.value, got {type(cond_value)}"
            )
        if not isinstance(self.re_expression, str):
            raise SigmaFeatureNotSupportedByBackendError(
                "Regular expression template is not supported by the backend."
            )
        flag_kwargs = self.get_flag_template(cond_value)
        return self.re_expression.format(
            field=self.escape_and_quote_field(cond.field),
            regex=self.convert_value_re(cond_value, state),
            **flag_kwargs,
        )

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field matches CIDR value expressions."""
        cidr = cond.value
        if not isinstance(cidr, SigmaCIDRExpression):
            raise TypeError(f"Expected SigmaCIDRExpression for cond.value, got {type(cidr)}")

        if (
            self.cidr_expression is not None
        ):  # native CIDR support from backend with expression templates.
            return self.cidr_expression.format(
                field=self.escape_and_quote_field(cond.field),
                value=str(cidr.network),
                network=cidr.network.network_address,
                prefixlen=cidr.network.prefixlen,
                netmask=cidr.network.netmask,
            )
        else:  # No native CIDR support: expand into string wildcard matches on prefixes.
            return self.convert_condition(self.expand_cidr_condition(cond), state)

    def convert_condition_field_compare_op_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of numeric comparison operations into queries."""
        if not isinstance(self.compare_op_expression, str) or not isinstance(
            self.compare_operators, dict
        ):
            raise SigmaFeatureNotSupportedByBackendError(
                "Comparison operations are not supported by the backend."
            )

        cond_value = cond.value
        if not isinstance(cond_value, SigmaCompareExpression):
            raise TypeError(
                f"Expected SigmaCompareExpression for cond.value, got {type(cond_value)}"
            )

        if (
            isinstance(cond.value, SigmaCompareExpression)
            and cond.value.number
            and isinstance(cond.value.number, SigmaTimestampPart)
            and self.field_timestamp_part_expression
            and self.timestamp_part_mapping
        ):
            return (
                self.field_timestamp_part_expression.format(
                    field=self.escape_and_quote_field(cond.field),
                    timestamp_part=self.timestamp_part_mapping[cond.value.number.timestamp_part],
                )
                + self.compare_operators[cond_value.op]
                + str(cond.value.number)
            )
        else:
            return self.compare_op_expression.format(
                field=self.escape_and_quote_field(cond.field),
                operator=self.compare_operators[cond_value.op],
                value=cond_value.number,
            )

    def convert_condition_field_eq_field_escape_and_quote(
        self, field1: str, field2: str
    ) -> tuple[str, str]:
        """Escape and quote field names of a field-quals-field expression."""
        return (
            (
                self.escape_and_quote_field(field1)
                if self.field_equals_field_escaping_quoting[0]
                else field1
            ),
            (
                self.escape_and_quote_field(field2)
                if self.field_equals_field_escaping_quoting[1]
                else field2
            ),
        )

    def convert_condition_field_eq_field(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of comparison of two fields."""
        cond_value = cond.value
        if not isinstance(cond_value, SigmaFieldReference):
            raise TypeError(f"Expected SigmaFieldReference for cond.value, got {type(cond_value)}")
        field1, field2 = self.convert_condition_field_eq_field_escape_and_quote(
            cond.field, cond_value.field
        )
        if cond_value.starts_with and cond_value.ends_with:
            if self.field_equals_field_contains_expression is None:
                raise SigmaFeatureNotSupportedByBackendError(
                    "Field reference contains expression is not supported by backend."
                )
            return self.field_equals_field_contains_expression.format(
                field1=field1,
                field2=field2,
            )
        elif cond_value.starts_with:
            if self.field_equals_field_startswith_expression is None:
                raise SigmaFeatureNotSupportedByBackendError(
                    "Field reference startswith expression is not supported by backend."
                )
            return self.field_equals_field_startswith_expression.format(
                field1=field1,
                field2=field2,
            )
        elif cond_value.ends_with:
            if self.field_equals_field_endswith_expression is None:
                raise SigmaFeatureNotSupportedByBackendError(
                    "Field reference endswith expression is not supported by backend."
                )
            return self.field_equals_field_endswith_expression.format(
                field1=field1,
                field2=field2,
            )
        else:
            if self.field_equals_field_expression is None:
                raise SigmaFeatureNotSupportedByBackendError(
                    "Field reference expression is not supported by backend."
                )
            return self.field_equals_field_expression.format(
                field1=field1,
                field2=field2,
            )

    def convert_condition_field_eq_val_null(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field is null expression value expressions"""
        if self.field_null_expression is not None:
            return self.field_null_expression.format(field=self.escape_and_quote_field(cond.field))
        else:
            raise SigmaFeatureNotSupportedByBackendError(
                "Field null expressions are not supported by the backend."
            )

    def convert_condition_field_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field exists expressions"""
        if self.field_exists_expression is not None:
            return self.field_exists_expression.format(
                field=self.escape_and_quote_field(cond.field)
            )
        else:
            raise SigmaFeatureNotSupportedByBackendError(
                "Field exists expressions are not supported by the backend."
            )

    def convert_condition_field_not_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field not exists expressions"""
        if self.field_not_exists_expression is not None:
            return self.field_not_exists_expression.format(
                field=self.escape_and_quote_field(cond.field)
            )
        else:
            raise SigmaFeatureNotSupportedByBackendError(
                "Field not exists expressions are not supported by the backend."
            )

    def convert_condition_field_eq_query_expr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field is null expression value expressions"""
        if isinstance(cond.value, SigmaQueryExpression):
            return cond.value.finalize(
                field=self.escape_and_quote_field(cond.field),
                policy=self._pipeline_policy(),
            )
        else:
            raise TypeError(f"Expected SigmaQueryExpression for cond.value, got {type(cond.value)}")

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of value-only strings."""
        cond_value = cond.value
        if not isinstance(cond_value, SigmaString):
            raise TypeError(f"Expected SigmaString for cond.value, got {type(cond_value)}")
        if not isinstance(self.unbound_value_str_expression, str):
            raise SigmaFeatureNotSupportedByBackendError(
                "String value expressions are not supported by the backend."
            )
        return self.unbound_value_str_expression.format(
            value=self.convert_value_str(cond_value, state),
            regex=self.convert_value_re(cond_value.to_regex(self.add_escaped_re), state),
        )

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of value-only numbers."""
        if self.unbound_value_num_expression is not None:
            return self.unbound_value_num_expression.format(
                value=self.convert_value_num(cast(SigmaNumber, cond.value), state)
            )
        else:
            raise SigmaFeatureNotSupportedByBackendError(
                "Numeric value expressions are not supported by the backend."
            )

    def convert_condition_val_re(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of value-only regular expressions."""
        cond_value = cond.value
        if not isinstance(cond_value, SigmaRegularExpression):
            raise TypeError(
                f"Expected SigmaRegularExpression for cond.value, got {type(cond_value)}"
            )
        if not isinstance(self.unbound_value_re_expression, str):
            raise SigmaFeatureNotSupportedByBackendError(
                "Regular expression template is not supported by the backend."
            )
        flag_kwargs = self.get_flag_template(cond_value)
        return self.unbound_value_re_expression.format(
            value=self.convert_value_re(cond_value, state), **flag_kwargs
        )

    def convert_condition_query_expr(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of value-only plain query expressions."""
        cond_value = cond.value
        if not isinstance(cond_value, SigmaQueryExpression):
            raise TypeError(f"Expected SigmaQueryExpression for cond.value, got {type(cond_value)}")
        return cond_value.finalize(policy=self._pipeline_policy())

    def convert_condition(
        self,
        cond: ConditionItem | ConditionFieldEqualsValueExpression | ConditionValueExpression | None,
        state: ConversionState,
    ) -> str | DeferredQueryExpression:
        return cast(str | DeferredQueryExpression, super().convert_condition(cond, state))

    # Correlation query conversion
    # The following methods are used to convert Sigma correlation rules into queries. The conversion
    # starts with the convert_correlation_rule method that calls correlation type specific methods
    # which itself call convert_correlation_rule_from_template that dispatches to the three
    # correlation query phases: search, aggregation and condition.
    def convert_correlation_rule_from_template(
        self,
        rule: SigmaCorrelationRule,
        correlation_type: SigmaCorrelationTypeLiteral,
        method: str,
    ) -> list[str]:
        template = (
            getattr(self, f"{correlation_type}_correlation_query") or self.default_correlation_query
        )
        if template is None:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Correlation rule type '{correlation_type}' is not supported by backend."
            )

        if method not in template:
            raise SigmaConversionError(
                rule,
                rule.source,
                f"Correlation method '{method}' is not supported by backend for correlation type '{correlation_type}'.",
            )

        search = self.convert_correlation_search(rule)
        return [
            template[method].format(
                search=search,
                typing=self.convert_correlation_typing(rule),
                timespan=self.convert_timespan(rule.timespan, method),
                aggregate=self.convert_correlation_aggregation_from_template(
                    rule, correlation_type, method, search
                ),
                condition=self.convert_correlation_condition_from_template(
                    rule.condition, rule.referenced_rules, correlation_type, method
                ),
                groupby=self.convert_correlation_aggregation_groupby_from_template(
                    rule.group_by, method
                ),
            )
        ]

    def convert_correlation_event_count_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        return self.convert_correlation_rule_from_template(rule, "event_count", method)

    def convert_correlation_value_count_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        return self.convert_correlation_rule_from_template(rule, "value_count", method)

    def convert_correlation_temporal_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        return self.convert_correlation_rule_from_template(rule, "temporal", method)

    def convert_correlation_temporal_ordered_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        return self.convert_correlation_rule_from_template(rule, "temporal_ordered", method)

    def convert_correlation_extended_temporal_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        # Use temporal_extended templates for extended temporal rules
        return self.convert_correlation_rule_from_template(rule, "temporal_extended", method)

    def convert_correlation_extended_temporal_ordered_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        # Use temporal_ordered_extended templates for extended temporal ordered rules
        return self.convert_correlation_rule_from_template(
            rule, "temporal_ordered_extended", method
        )

    def convert_correlation_value_sum_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        return self.convert_correlation_rule_from_template(rule, "value_sum", method)

    def convert_correlation_value_avg_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        return self.convert_correlation_rule_from_template(rule, "value_avg", method)

    def convert_correlation_value_percentile_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        return self.convert_correlation_rule_from_template(rule, "value_percentile", method)

    def convert_correlation_value_median_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str = "default",
    ) -> list[str]:
        return self.convert_correlation_rule_from_template(rule, "value_median", method)

    def check_correlation_referenced_queries_length(self, rule: SigmaCorrelationRule) -> None:
        """
        Raise a conversion error if the converted queries of the rules referenced by the
        correlation rule exceed max_correlation_query_length characters in total. The limit is
        taken from the policy of the processing pipeline of the backend. Correlation rules can
        reference other correlation rules, whose queries are embedded into the referencing query,
        so the query size can double with each nesting level.
        """
        max_length = self.last_processing_pipeline.resolve_policy().max_correlation_query_length
        if max_length is None:
            return
        total_length = sum(
            len(str(query))
            for rule_reference in rule.referenced_rules
            for query in rule_reference.rule.get_conversion_result()
        )
        if total_length > max_length:
            raise SigmaConversionError(
                rule,
                rule.source,
                f"Queries of the rules referenced by the correlation rule exceed the maximum total "
                f"length of {max_length} characters.",
            )

    # Implementation of the search phase of the correlation query.
    def convert_correlation_search(
        self,
        rule: SigmaCorrelationRule,
        **kwargs: dict[str, Any],
    ) -> str:
        self.check_correlation_referenced_queries_length(rule)
        if (  # if the correlation rule refers only a single rule and this rule results only in a single query
            len(rule.referenced_rules) == 1
            and len(
                queries := (
                    (rule_reference := rule.referenced_rules[0]).rule
                ).get_conversion_result()
            )
            == 1
            and self.correlation_search_single_rule_expression is not None
        ):
            return self.correlation_search_single_rule_expression.format(
                rule=rule_reference,
                query=queries[0],
                normalization=self.convert_correlation_search_field_normalization_expression(
                    rule.aliases, rule_reference
                ),
                **kwargs,
            )
        else:
            if (
                self.correlation_search_multi_rule_expression is None
                or self.correlation_search_multi_rule_query_expression is None
                or self.correlation_search_multi_rule_query_expression_joiner is None
            ):
                raise SigmaFeatureNotSupportedByBackendError(
                    "Multi-rule correlation search expressions are not supported by the backend."
                )
            return self.correlation_search_multi_rule_expression.format(
                queries=self.correlation_search_multi_rule_query_expression_joiner.join(
                    (
                        self.correlation_search_multi_rule_query_expression.format(
                            rule=rule_reference.rule,
                            ruleid=self.convert_correlation_ruleid(
                                rule_reference.rule.name or rule_reference.rule.id,
                                self.correlation_search_multi_rule_query_expression,
                            ),
                            query=self.convert_correlation_search_multi_rule_query_postprocess(
                                query
                            ),
                            normalization=self.convert_correlation_search_field_normalization_expression(
                                rule.aliases,
                                rule_reference,
                            ),
                        )
                        for rule_reference in rule.referenced_rules
                        for query in rule_reference.rule.get_conversion_result()
                    )
                ),
                **kwargs,
            )

    def convert_correlation_search_multi_rule_query_postprocess(
        self,
        query: str,
    ) -> str:
        """This function is called for each query in the multi-rule correlation search phase. It can be used to postprocess the query before it is joined with the other queries."""
        return query

    def convert_correlation_ruleid(self, ruleid: str | object | None, template: str) -> str:
        """Convert rule identifier into a safe template value."""
        if ruleid is None:
            return ""

        converted_ruleid = self.convert_value_str(SigmaString(str(ruleid)), ConversionState())

        # If the template already surrounds {ruleid} with the configured quote character,
        # remove outer quotes to avoid duplicated quoting while keeping escaping intact.
        if self.str_quote and f"{self.str_quote}{{ruleid}}{self.str_quote}" in template:
            if converted_ruleid.startswith(self.str_quote) and converted_ruleid.endswith(
                self.str_quote
            ):
                return converted_ruleid[len(self.str_quote) : -len(self.str_quote)]

        return converted_ruleid

    def convert_correlation_fieldref(self, fieldref: str | list[str] | None) -> str:
        """Convert correlation field reference into escaped/quoted field representation."""
        if fieldref is None:
            return ""
        if isinstance(fieldref, list):
            return ", ".join(self.escape_and_quote_field(field) for field in fieldref)
        return self.escape_and_quote_field(fieldref)

    def convert_correlation_search_field_normalization_expression(
        self,
        aliases: SigmaCorrelationFieldAliases,
        rule_reference: SigmaRuleReference,
    ) -> str:
        if len(aliases) == 0:
            return ""
        elif (
            self.correlation_search_field_normalization_expression is None
            or self.correlation_search_field_normalization_expression_joiner is None
        ):
            raise SigmaFeatureNotSupportedByBackendError(
                "Correlation field normalization is not supported by backend."
            )
        else:
            return self.correlation_search_field_normalization_expression_joiner.join(
                (
                    self.correlation_search_field_normalization_expression.format(
                        alias=self.escape_and_quote_field(alias.alias),
                        field=self.escape_and_quote_field(field),
                    )
                    for alias in aliases
                    if (field := alias.field_of(rule_reference.rule)) is not None
                )
            )

    # Implementation of the typing phase of the correlation query.
    def convert_correlation_typing(self, rule: SigmaCorrelationRule) -> str:
        if self.typing_expression is None:
            return ""
        else:
            self.check_correlation_referenced_queries_length(rule)
            if (
                self.typing_expression is None
                or self.typing_rule_query_expression is None
                or self.typing_rule_query_expression_joiner is None
            ):
                raise SigmaFeatureNotSupportedByBackendError(
                    "Typing rule query expressions are not supported by the backend."
                )
            return self.typing_expression.format(
                queries=self.typing_rule_query_expression_joiner.join(
                    (
                        self.typing_rule_query_expression.format(
                            rule=rule_reference.rule,
                            ruleid=self.convert_correlation_ruleid(
                                rule_reference.rule.name or rule_reference.rule.id,
                                self.typing_rule_query_expression,
                            ),
                            query=self.convert_correlation_typing_query_postprocess(query),
                        )
                        for rule_reference in rule.referenced_rules
                        for query in rule_reference.rule.get_conversion_result()
                    )
                )
            )

    def convert_correlation_typing_query_postprocess(
        self,
        query: str,
    ) -> str:
        """This function is called for each query in the typing phase of the correlation query. It can be used to postprocess the query before it is joined with the other queries."""
        return query

    # Implementation of the aggregation phase of the correlation query.
    def convert_correlation_aggregation_from_template(
        self,
        rule: SigmaCorrelationRule,
        correlation_type: SigmaCorrelationTypeLiteral,
        method: str,
        search: str,
    ) -> str:
        templates: dict[str, str] = getattr(self, f"{correlation_type}_aggregation_expression")
        if templates is None:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Correlation type '{correlation_type}' is not supported by backend."
            )

        # Validate that percentile is specified for value_percentile correlation type
        from sigma.correlations import SigmaCorrelationCondition

        if (
            correlation_type == "value_percentile"
            and isinstance(rule.condition, SigmaCorrelationCondition)
            and rule.condition.percentile is None
        ):
            raise SigmaConversionError(
                rule,
                rule.source,
                "Percentile must be specified in condition for value_percentile correlation type",
            )

        template = templates[method]
        return self._format_template(
            template,
            rule=rule,
            referenced_rules=self.convert_referenced_rules(rule.referenced_rules, method),
            field=(
                self.convert_correlation_fieldref(rule.condition.fieldref)
                if isinstance(rule.condition, SigmaCorrelationCondition)
                else ""
            ),
            fields=self.convert_correlation_aggregation_fields_from_template(
                rule.fields, rule.referenced_rules, rule.group_by, method
            ),
            timespan=self.convert_timespan(rule.timespan, method),
            groupby=self.convert_correlation_aggregation_groupby_from_template(
                rule.group_by, method
            ),
            search=search,
            percentile=(
                rule.condition.percentile
                if isinstance(rule.condition, SigmaCorrelationCondition)
                and rule.condition.percentile is not None
                else ""
            ),
        )

    def convert_correlation_aggregation_fields_from_template(
        self,
        correlation_rule_fields: list[str],
        referenced_rules: list[SigmaRuleReference],
        group_by: list[str] | None,
        method: str,
    ) -> str:
        if self.correlation_fields_expression is None:
            return ""
        else:
            all_fields = []
            referenced_rules_fields = []
            # Include fields from referenced rules
            for rl in referenced_rules:
                for fld in rl.rule.fields:
                    referenced_rules_fields.append(fld)
            # Include fields from the correlation rule
            for fld in referenced_rules_fields + correlation_rule_fields:
                # Exclude groupby fields and keep only unique fields (remove duplicates)
                if (group_by is None or fld not in group_by) and fld not in all_fields:
                    all_fields.append(fld)
            if (
                len(all_fields) == 0
                or self.correlation_fields_field_expression is None
                or self.correlation_fields_field_expression_joiner is None
            ):
                return ""
            return self.correlation_fields_expression[method].format(
                fields=self.correlation_fields_field_expression_joiner[method].join(
                    (
                        self.correlation_fields_field_expression[method].format(
                            field=self.escape_and_quote_field(field)
                        )
                        for field in all_fields
                    )
                )
            )

    def convert_correlation_aggregation_groupby_from_template(
        self, group_by: list[str] | None, method: str
    ) -> str:
        if group_by is None:
            if self.groupby_expression_nofield is None:
                return ""
            else:
                return self.groupby_expression_nofield[method]
        else:
            if (
                self.groupby_expression is None
                or self.groupby_field_expression is None
                or self.groupby_field_expression_joiner is None
            ):
                raise SigmaFeatureNotSupportedByBackendError(
                    "Group by expressions are not supported by the backend."
                )
            return self.groupby_expression[method].format(
                fields=self.groupby_field_expression_joiner[method].join(
                    (
                        self.groupby_field_expression[method].format(
                            field=self.escape_and_quote_field(field)
                        )
                        for field in group_by
                    )
                )
            )

    def convert_referenced_rules(
        self, referenced_rules: list[SigmaRuleReference], method: str
    ) -> str | None:
        if (
            self.referenced_rules_expression is None
            or self.referenced_rules_expression_joiner is None
        ):
            return None
        template = self.referenced_rules_expression[method]

        return self.referenced_rules_expression_joiner[method].join(
            (
                template.format(
                    ruleid=self.convert_referenced_ruleid(
                        rule_reference.rule.name or rule_reference.rule.id, template
                    )
                )
                for rule_reference in referenced_rules
            )
        )

    def convert_referenced_ruleid(self, ruleid: str | object | None, template: str) -> str:
        """
        Convert the name or identifier of a referenced rule for an expression that refers to the
        rule. Names and identifiers matching referenced_rules_plain_ruleid_pattern are inserted
        as-is, all others are escaped and quoted like string values.
        """
        ruleid_str = str(ruleid)
        if self.referenced_rules_plain_ruleid_pattern.fullmatch(ruleid_str):
            return ruleid_str
        return self.convert_correlation_ruleid(ruleid_str, template)

    # Implementation of the condition phase of the correlation query.
    def convert_correlation_condition_from_template(
        self,
        cond: SigmaCorrelationCondition | SigmaExtendedCorrelationCondition,
        referenced_rules: list[SigmaRuleReference],
        correlation_type: SigmaCorrelationTypeLiteral,
        method: str,
    ) -> str:
        templates: dict[str, str] = getattr(self, f"{correlation_type}_condition_expression")
        if templates is None or self.correlation_condition_mapping is None:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Correlation type '{correlation_type}' is not supported by backend."
            )
        template = templates[method]

        # Only basic conditions have these attributes
        if isinstance(cond, SigmaCorrelationCondition):
            return self._format_template(
                template,
                field=self.convert_correlation_fieldref(cond.fieldref),
                op=self.correlation_condition_mapping[cond.op],
                count=cond.count,
                referenced_rules=self.convert_referenced_rules(referenced_rules, method),
            )
        else:
            # Extended conditions - convert parse tree to query expression
            extended_condition = self.convert_extended_correlation_condition(cond.parsed, method)
            return self._format_template(
                template,
                extended_condition=extended_condition,
                referenced_rules=self.convert_referenced_rules(referenced_rules, method),
            )

    # Extended correlation condition conversion
    # The following methods convert the parse tree of extended correlation conditions into
    # the target query language. They use the same precedence rules as regular conditions.
    extended_correlation_condition_rule_reference_expression: ClassVar[dict[str, str] | None] = (
        None  # Expression for a rule reference in extended correlation conditions with {ruleid} placeholder
    )

    def convert_extended_correlation_condition(
        self,
        cond: CorrelationConditionItem | SigmaRuleReference,
        method: str,
    ) -> str:
        """
        Convert extended correlation condition parse tree item to target query language expression.
        This is the entry method similar to convert_condition for regular Sigma rule conditions.
        """
        if isinstance(cond, SigmaRuleReference):
            return self.convert_extended_correlation_condition_rule_reference(cond, method)
        elif isinstance(cond, CorrelationConditionAND):
            return self.convert_extended_correlation_condition_and(cond, method)
        elif isinstance(cond, CorrelationConditionOR):
            return self.convert_extended_correlation_condition_or(cond, method)
        elif isinstance(cond, CorrelationConditionNOT):
            return self.convert_extended_correlation_condition_not(cond, method)
        else:
            raise TypeError(
                f"Unexpected correlation condition item type: {cond.__class__.__name__}"
            )

    def convert_extended_correlation_condition_group(
        self,
        cond: CorrelationConditionItem | SigmaRuleReference,
        method: str,
    ) -> str:
        """Group extended correlation condition item if required by precedence rules."""
        expr = self.convert_extended_correlation_condition(cond, method)
        if self.group_expression is None:
            return expr
        return self.group_expression.format(expr=expr)

    def convert_extended_correlation_condition_and(
        self, cond: CorrelationConditionItem, method: str
    ) -> str:
        """Convert AND operator in extended correlation condition."""
        try:
            args = [
                (
                    self.convert_extended_correlation_condition_group(arg, method)
                    if isinstance(arg, CorrelationConditionItem)
                    and not self.compare_precedence(cond, arg)
                    else self.convert_extended_correlation_condition(arg, method)
                )
                for arg in cond.args
            ]
            return self.and_token.join(
                [
                    f"{self.token_separator}{arg}{self.token_separator}"
                    for arg in args
                    if arg is not None
                ]
            ).strip()
        except TypeError:
            raise SigmaFeatureNotSupportedByBackendError(
                "Extended correlation condition AND operator conversion is not supported."
            )

    def convert_extended_correlation_condition_or(
        self, cond: CorrelationConditionItem, method: str
    ) -> str:
        """Convert OR operator in extended correlation condition."""
        try:
            args = [
                (
                    self.convert_extended_correlation_condition_group(arg, method)
                    if isinstance(arg, CorrelationConditionItem)
                    and not self.compare_precedence(cond, arg)
                    else self.convert_extended_correlation_condition(arg, method)
                )
                for arg in cond.args
            ]
            return self.or_token.join(
                [
                    f"{self.token_separator}{arg}{self.token_separator}"
                    for arg in args
                    if arg is not None
                ]
            ).strip()
        except TypeError:
            raise SigmaFeatureNotSupportedByBackendError(
                "Extended correlation condition OR operator conversion is not supported."
            )

    def convert_extended_correlation_condition_not(
        self, cond: CorrelationConditionItem, method: str
    ) -> str:
        """Convert NOT operator in extended correlation condition."""
        try:
            if len(cond.args) != 1:
                raise ValueError(
                    f"NOT operator in extended correlation condition must have exactly one argument, got {len(cond.args)}"
                )
            arg = cond.args[0]
            if isinstance(arg, CorrelationConditionItem):
                expr = self.convert_extended_correlation_condition_group(arg, method)
            else:
                expr = self.convert_extended_correlation_condition(arg, method)

            return self.not_token + self.token_separator + expr
        except TypeError:
            raise SigmaFeatureNotSupportedByBackendError(
                "Extended correlation condition NOT operator conversion is not supported."
            )

    def convert_extended_correlation_condition_rule_reference(
        self, cond: SigmaRuleReference, method: str
    ) -> str:
        """Convert rule reference in extended correlation condition."""
        if (
            self.extended_correlation_condition_rule_reference_expression is None
            or method not in self.extended_correlation_condition_rule_reference_expression
        ):
            raise SigmaFeatureNotSupportedByBackendError(
                "Extended correlation condition rule reference conversion is not supported by backend."
            )

        template = self.extended_correlation_condition_rule_reference_expression[method]
        # If rule has been resolved, use its name or id, otherwise use the reference string
        if hasattr(cond, "rule"):
            ruleid = cond.rule.name or cond.rule.id
        else:
            ruleid = cond.reference
        return template.format(ruleid=self.convert_referenced_ruleid(ruleid, template))

    def convert_timespan(
        self,
        timespan: SigmaCorrelationTimespan,
        output_format: str | None = None,
        method: str | None = None,
    ) -> str:
        if self.timespan_seconds:  # return timespan in seconds
            return str(timespan.seconds)
        elif (
            self.timespan_mapping is not None and timespan.unit in self.timespan_mapping
        ):  # return timespan converted with mapping
            return str(timespan.count) + self.timespan_mapping[timespan.unit]
        else:  # return timespan as is
            return timespan.spec

    def finish_query(
        self, rule: SigmaRule | SigmaCorrelationRule, query: Any, state: ConversionState
    ) -> Any:
        """
        Finish query by appending deferred query parts to the main conversion result as specified
        with deferred_start and deferred_separator.
        """
        conversion_state = ChainMap(state.processing_state, self.state_defaults)  # type: ignore

        if state.has_deferred():
            if self.deferred_start is None or self.deferred_separator is None:
                raise SigmaFeatureNotSupportedByBackendError(
                    "Deferred query parts are not supported by the backend."
                )
            if isinstance(query, DeferredQueryExpression):
                query = self.deferred_only_query
            query = (
                self.query_expression.format(
                    query=query,
                    rule=rule,
                    state=conversion_state,
                )
                + self.deferred_start
                + self.deferred_separator.join(
                    (
                        deferred_expression.finalize_expression()
                        for deferred_expression in state.deferred
                    )
                )
            )
        else:
            query = self.query_expression.format(
                query=query,
                rule=rule,
                state=conversion_state,
            )

        return super().finish_query(rule, query, state)

    def finalize_query(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
        query: str | DeferredQueryExpression,
        index: int,
        state: ConversionState,
        output_format: str,
    ) -> str | DeferredQueryExpression:
        """
        Finalize query by calling the parent implementation. Deferred query processing
        is now handled in finish_query method.
        """
        return cast(
            str | DeferredQueryExpression,
            super().finalize_query(rule, query, index, state, output_format),
        )
