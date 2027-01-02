from __future__ import annotations

from abc import abstractmethod
from dataclasses import dataclass, field
import json
from typing import Any, Type, TYPE_CHECKING
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaConfigurationError, SigmaTransformationError
from sigma.policy.regex_engine import RegexPattern
import sigma.processing.postprocessing
from sigma.processing.templates import TemplateBase, format_simple_template
from sigma.processing.transformations import Transformation
from sigma.rule import SigmaRule

if TYPE_CHECKING:
    from sigma.policy import SigmaPolicy
    from sigma.policy.regex_engine import RegexEngine
    from sigma.processing.pipeline import QueryPostprocessingItem, ProcessingPipeline


@dataclass
class QueryPostprocessingTransformation(Transformation):
    """Query post processing transformation base class."""

    processing_item: "QueryPostprocessingItem" | None = field(
        init=False, compare=False, default=None
    )

    @abstractmethod
    def apply(self, rule: SigmaRule | SigmaCorrelationRule, query: Any) -> Any:
        """Applies post-processing transformation to arbitrary typed query.

        Record the processing item on the rule so later ``processing_item_applied`` conditions
        can match it.

        :param pipeline: Processing pipeline this transformation was contained.
        :type pipeline: sigma.processing.pipeline.ProcessingPipeline
        :param rule: Sigma rule that is associated with the generated query.
        :type rule: SigmaRule
        :param query: Query that should be transformed.
        :type query: Any
        :return: Transformed query.
        :rtype: Any
        """
        self.processing_item_applied(rule)

    def _max_query_size(self) -> int | None:
        """Query size limit of the effective policy."""
        from sigma.policy import default_policy

        policy = self._pipeline.resolve_policy() if self._pipeline is not None else default_policy
        return policy.max_query_size


@dataclass
class EmbedQueryTransformation(QueryPostprocessingTransformation):
    """Embeds a query between a given prefix and suffix. Only applicable to string queries."""

    prefix: str = ""
    suffix: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.prefix, str) or not isinstance(self.suffix, str):
            raise SigmaConfigurationError("Query embedding prefix and suffix must be strings.")

    def apply(self, rule: SigmaRule | SigmaCorrelationRule, query: Any) -> Any:
        super().apply(rule, query)
        if isinstance(query, str):
            return self.prefix + query + self.suffix
        raise TypeError("Query must be a string for EmbedQueryTransformation.")


@dataclass
class QuerySimpleTemplateTransformation(QueryPostprocessingTransformation):
    """
    Replace query with template that can refer to the following placeholders:

    * query: the postprocessed query.
    * rule: data of the Sigma rule including all its attributes like `rule.title`.
    * pipeline: data of the Sigma processing pipeline where this transformation is applied
      including all current state information in pipeline.state.

    All variables contain only plain data and no Python objects of pySigma.

    The Python format string syntax (str.format()) is used. Field lookups are sandboxed: access
    to underscore-prefixed attributes (e.g. ``__globals__``) is denied and format specifications
    with excessive widths or precisions are rejected.
    """

    template: str

    def __post_init__(self) -> None:
        if not isinstance(self.template, str):
            raise SigmaConfigurationError("Simple query template must be a string.")

    def apply(self, rule: SigmaRule | SigmaCorrelationRule, query: Any) -> Any:
        super().apply(rule, query)
        return format_simple_template(
            self.template,
            max_output_size=self._max_query_size(),
            policy=None if self._pipeline is None else self._pipeline.resolve_policy(),
            query=query,
            rule=rule,
            pipeline=self._pipeline,
        )


@dataclass
class QueryTemplateTransformation(QueryPostprocessingTransformation, TemplateBase):
    """Apply Jinja2 template provided as template object variable to a query. The following
    variables are available in the context:

    * query: the postprocessed query.
    * rule: data of the Sigma rule including all its attributes like rule.title.
    * pipeline: data of the Sigma processing pipeline where this transformation is applied
      including all current state information in pipeline.state.

    All variables contain only plain data and no Python objects of pySigma.

    if *path* is given, *template* is considered as a relative path to a template file below the
    specified path. If it is not provided, the template is specified as plain string. *autoescape*
    controls the Jinja2 HTML/XML auto-escaping.

    if *vars* is given, it should point to a Python file containing helper functions and variables
    to be made available in the Jinja2 template context. See TemplateBase for details on the format.
    """

    def _template_size_limit(self, policy: "SigmaPolicy") -> int | None:
        return policy.max_query_size

    def apply(self, rule: SigmaRule | SigmaCorrelationRule, query: Any) -> Any:
        super().apply(rule, query)
        return self.render_template(query=query, rule=rule, pipeline=self._pipeline)


@dataclass
class EmbedQueryInJSONTransformation(QueryPostprocessingTransformation):
    """Embeds a query into a JSON structure defined as string. the placeholder value %QUERY% is
    replaced with the query."""

    json_template: str

    def _replace_placeholder(
        self, v: dict[str, Any] | list[Any] | str | int | float, query: str
    ) -> dict[str, Any] | list[Any] | str | int | float:
        if isinstance(v, dict):
            return {k: self._replace_placeholder(v, query) for k, v in v.items()}
        elif isinstance(v, list):
            return [self._replace_placeholder(i, query) for i in v]
        elif isinstance(v, str) and v == "%QUERY%":
            return query
        else:
            return v

    @classmethod
    def _count_placeholders(cls, v: Any) -> int:
        if isinstance(v, dict):
            return sum(cls._count_placeholders(i) for i in v.values())
        elif isinstance(v, list):
            return sum(cls._count_placeholders(i) for i in v)
        return int(isinstance(v, str) and v == "%QUERY%")

    def __post_init__(self) -> None:
        try:
            self.parsed_json = json.loads(self.json_template)
        except (TypeError, ValueError) as e:
            raise SigmaConfigurationError(f"JSON template is invalid: {e}") from e
        except RecursionError:
            raise SigmaConfigurationError(
                "JSON template is nested too deeply to be parsed"
            ) from None
        self.placeholder_count = self._count_placeholders(self.parsed_json)

    def apply(self, rule: SigmaRule | SigmaCorrelationRule, query: Any) -> Any:
        super().apply(rule, query)
        max_query_size = self._max_query_size()
        if (
            max_query_size is not None
            and isinstance(query, str)
            and self.placeholder_count * len(query) > max_query_size
        ):  # each placeholder is replaced by the whole query
            raise SigmaTransformationError(
                f"Query embedded into JSON exceeds the size limit of {max_query_size} characters."
            )
        return json.dumps(self._replace_placeholder(self.parsed_json, query))


@dataclass
class ReplaceQueryTransformation(QueryPostprocessingTransformation):
    """Replace query part specified by regular expression with a given string."""

    pattern: str
    replacement: str

    def __post_init__(self) -> None:
        engine = self.resolve_regex_engine()
        try:
            self.compile_regex(self.pattern)
        except engine.error as e:
            raise SigmaConfigurationError(
                f"Regular expression '{self.pattern}' is invalid: {str(e)}"
            ) from e

    def apply(self, rule: SigmaRule | SigmaCorrelationRule, query: Any) -> Any:
        super().apply(rule, query)
        max_query_size = self._max_query_size()
        if max_query_size is None or not isinstance(query, str):
            return self.regex_sub(self.pattern, self.replacement, query)

        # Expand the replacement match by match and stop as soon as the result would exceed the
        # size limit instead of building the whole result first.
        size = len(query)

        def replace(match: Any) -> str:
            nonlocal size
            replacement: str = match.expand(self.replacement)
            size += len(replacement) - (match.end() - match.start())
            if size > max_query_size:
                raise SigmaTransformationError(
                    f"Replaced query exceeds the size limit of {max_query_size} characters."
                )
            return replacement

        return self.regex_sub(self.pattern, replace, query)


@dataclass
class NestedQueryPostprocessingTransformation(QueryPostprocessingTransformation):
    """Applies a list of query postprocessing transformations to the query in a nested manner."""

    items: list["QueryPostprocessingItem"]
    _nested_pipeline: "ProcessingPipeline" = field(init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        from sigma.processing.pipeline import (
            ProcessingPipeline,
        )  # TODO: move to top-level after restructuring code

        self._nested_pipeline = ProcessingPipeline(postprocessing_items=self.items)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "NestedQueryPostprocessingTransformation":
        from sigma.processing.pipeline import QueryPostprocessingItem

        try:
            return NestedQueryPostprocessingTransformation(
                items=[QueryPostprocessingItem.from_dict(item) for item in d["items"]]
            )
        except KeyError:
            raise SigmaConfigurationError(
                "Nested post-processing transformation requires an 'items' key."
            )

    def apply(self, rule: SigmaRule | SigmaCorrelationRule, query: Any) -> Any:
        super().apply(rule, query)
        if self._pipeline is not None:  # nested items are subject to the policy of the pipeline
            self._nested_pipeline.policy = self._pipeline.policy
            self._nested_pipeline._regex_work_parent = self._pipeline
        query = self._nested_pipeline.postprocess_query(rule, query)
        if self._pipeline is not None:
            self._pipeline.applied_ids.update(self._nested_pipeline.applied_ids)
        return query


query_postprocessing_transformations: dict[str, Type[QueryPostprocessingTransformation]] = {
    "embed": EmbedQueryTransformation,
    "simple_template": QuerySimpleTemplateTransformation,
    "template": QueryTemplateTransformation,
    "json": EmbedQueryInJSONTransformation,
    "replace": ReplaceQueryTransformation,
    "nest": NestedQueryPostprocessingTransformation,
}
