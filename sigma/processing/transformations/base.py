from __future__ import annotations

from abc import ABC, abstractmethod
import dataclasses
import threading
import types
from typing import ClassVar, Any, Iterable, cast, Union, get_type_hints, TYPE_CHECKING
from dataclasses import dataclass, field, replace
from sigma.conditions import ConditionAND, ConditionOR
from sigma.modifiers import SigmaBase64OffsetModifier, SigmaFieldReferenceModifier
from sigma.correlations import SigmaCorrelationCondition, SigmaCorrelationRule
from sigma.processing.regex import ProcessingRegularExpressionMixin
from sigma.rule import SigmaRule, SigmaDetection, SigmaDetectionItem
from sigma.exceptions import (
    SigmaConfigurationError,
    SigmaError,
    SigmaTransformationError,
)
from sigma.types import (
    SigmaExpansion,
    SigmaString,
    SigmaType,
    SigmaFieldReference,
    SigmaRegularExpression,
    SpecialChars,
)

if TYPE_CHECKING:
    from sigma.processing.pipeline import ProcessingItemBase, ProcessingItem, ProcessingPipeline
    from sigma.conditions import SigmaCondition


### Base Classes ###
@dataclass
class Transformation(ProcessingRegularExpressionMixin, ABC):
    """
    Base class for processing steps used in pipelines. Override `apply` with transformation that is
    applied to the whole rule.
    """

    processing_item: "ProcessingItemBase" | None = field(init=False, compare=False, default=None)

    _pipeline: "ProcessingPipeline" | None = field(init=False, compare=False, default=None)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Transformation":
        try:
            return cls(**d)
        except TypeError as e:
            raise SigmaConfigurationError("Error in instantiation of transformation: " + str(e))

    def set_pipeline(self, pipeline: "ProcessingPipeline") -> None:
        if self._pipeline is None:
            self._pipeline = pipeline
        else:
            raise SigmaTransformationError("Pipeline for transformation was already set.")

    def _clear_pipeline(self) -> None:
        self._pipeline = None

    def set_processing_item(self, processing_item: "ProcessingItemBase") -> None:
        self.processing_item = processing_item

    def processing_item_applied(
        self,
        d: (
            SigmaRule
            | SigmaDetection
            | SigmaDetectionItem
            | "SigmaCondition"
            | SigmaCorrelationRule
        ),
    ) -> None:
        """Mark detection item or detection as applied."""
        if self.processing_item is not None:
            d.add_applied_processing_item(self.processing_item)


@dataclass
class PreprocessingTransformation(Transformation, ABC):
    """
    Intermediate base class for preprocessing transformations.
    """

    @abstractmethod
    def apply(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
    ) -> None:
        """Apply transformation on Sigma rule."""
        self.processing_item_applied(rule)


def _string_length(value: SigmaString) -> int:
    """Number of characters of a string value, special characters count as one character."""
    length = 0
    for part in value.s:
        length += len(part) if type(part) is str else 1
    return length


def _values_size(values: Iterable[SigmaType]) -> tuple[int, int]:
    """
    Return the number of values and their total string length. The length of SigmaString values
    and the pattern length of regular expressions is counted, other value types count as one
    element without length.
    """
    elements = 0
    length = 0
    for value in values:
        value_type = type(value)
        if value_type is SigmaString:  # fast path for the most frequent case
            elements += 1
            length += _string_length(cast(SigmaString, value))
        elif isinstance(value, SigmaExpansion):
            e, l = _values_size(value.values)
            elements += e
            length += l
        else:
            elements += 1
            if isinstance(value, SigmaString):
                length += _string_length(value)
            elif isinstance(value, SigmaRegularExpression):
                length += _string_length(value.regexp)
    return elements, length


def _detection_size(detection: SigmaDetection | SigmaDetectionItem) -> tuple[int, int]:
    """
    Return the size of a detection or detection item as number of elements (detection items and
    values) and total string length of its values.
    """
    if isinstance(detection, SigmaDetection):
        elements = 0
        length = 0
        for item in detection.detection_items:
            e, l = _detection_size(item)
            elements += e
            length += l
        return elements, length
    e, l = _values_size(detection.value)
    return e + 1, l


# The budget of a transformation is kept per thread, so that threads that (unsupported, but
# possible) share a transformation instance don't reset or use each other's budget.
_active_budgets = threading.local()


@dataclass
class RuleGrowthBudget:
    """
    Tracks the size of a rule while a transformation is applied to it and raises a
    SigmaTransformationError if the transformation grows it beyond the given limits. A rule that
    is already larger than a limit may keep its size but not grow further.
    """

    elements: int
    string_length: int
    max_elements: int | None
    max_string_length: int | None

    @classmethod
    def for_rule(
        cls, rule: SigmaRule, max_elements: int | None, max_string_length: int | None
    ) -> "RuleGrowthBudget":
        elements = 0
        length = 0
        for detection in rule.detection.detections.values():
            e, l = _detection_size(detection)
            elements += e
            length += l
        return cls(
            elements,
            length,
            None if max_elements is None else max(max_elements, elements),
            None if max_string_length is None else max(max_string_length, length),
        )

    def check(self, elements: int = 0, string_length: int = 0) -> None:
        """Raise if growing the rule by the given amounts would exceed a limit."""
        if self.max_elements is not None and self.elements + elements > self.max_elements:
            raise SigmaTransformationError(
                "Transformation grows rule beyond the limit of "
                f"{self.max_elements} detection items and values"
            )
        if (
            self.max_string_length is not None
            and self.string_length + string_length > self.max_string_length
        ):
            raise SigmaTransformationError(
                "Transformation grows rule beyond the limit of "
                f"{self.max_string_length} characters in string values"
            )

    def update(
        self,
        before: tuple[int, int],
        after: SigmaDetection | SigmaDetectionItem,
    ) -> None:
        """Account the change of a detection item from size before to the detection after."""
        elements, length = _detection_size(after)
        self.check(elements - before[0], length - before[1])
        self.elements += elements - before[0]
        self.string_length += length - before[1]


@dataclass
class DetectionItemTransformation(PreprocessingTransformation):
    """
    Iterates over all detection items of a Sigma rule and calls the apply_detection_item method
    for each of them if the detection item condition associated with the processing item evaluates
    to true. It also takes care to recurse into detections nested into detections.

    The apply_detection_item method can directly change the detection or return a replacement
    object, which can be a SigmaDetection or a SigmaDetectionItem.

    The processing item is automatically added to the applied items of the detection items if a
    replacement value was returned. In the other case the apply_detection_item method must take
    care of this to make conditional decisions in the processing pipeline working. This can be
    done with the detection_item_applied() method.

    A detection item transformation also marks the item as unconvertible to plain data types.
    """

    processing_item: "ProcessingItem" | None = field(init=False, compare=False, default=None)

    @property
    def _budget(self) -> RuleGrowthBudget | None:
        """Rule growth budget of the rule currently transformed by this thread, if any."""
        budgets: dict[int, RuleGrowthBudget] | None = getattr(_active_budgets, "budgets", None)
        return None if budgets is None else budgets.get(id(self))

    @_budget.setter
    def _budget(self, budget: RuleGrowthBudget | None) -> None:
        budgets: dict[int, RuleGrowthBudget] = _active_budgets.__dict__.setdefault("budgets", {})
        if budget is None:
            budgets.pop(id(self), None)
        else:
            budgets[id(self)] = budget

    def _growth_limits(self) -> tuple[int | None, int | None]:
        """
        Return the limits for the number of detection items and values and for the total length of
        string values of a rule from the effective policy (None means unlimited).
        """
        from sigma.policy import default_policy

        policy = default_policy if self._pipeline is None else self._pipeline.resolve_policy()
        return policy.max_rule_elements, policy.max_rule_string_length

    @abstractmethod
    def apply_detection_item(
        self, detection_item: SigmaDetectionItem
    ) -> (SigmaDetection | SigmaDetectionItem) | None:
        """Apply transformation on detection item."""

    def _size_before(self, detection_item: SigmaDetectionItem) -> tuple[int, int] | None:
        """Size of a detection item before the transformation if the rule growth is tracked."""
        if self._budget is None:
            return None
        return _detection_size(detection_item)

    def _track_growth(
        self,
        before: tuple[int, int] | None,
        after: SigmaDetection | SigmaDetectionItem,
    ) -> None:
        """Account the growth of a transformed detection item in the rule growth budget."""
        if self._budget is not None and before is not None:
            self._budget.update(before, after)

    def apply_detection(self, detection: SigmaDetection) -> None:
        for i, detection_item in enumerate(detection.detection_items):
            if isinstance(detection_item, SigmaDetection):  # recurse into nested detection items
                self.apply_detection(detection_item)
            else:
                if self.processing_item is None or self.processing_item.match_detection_item(
                    detection_item
                ):
                    before = self._size_before(detection_item)
                    if (r := self.apply_detection_item(detection_item)) is not None:
                        if isinstance(r, SigmaDetectionItem):
                            r.disable_conversion_to_plain()
                        detection.detection_items[i] = r
                        self.processing_item_applied(r)
                    self._track_growth(before, detection.detection_items[i])

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        super().apply(rule)
        if isinstance(rule, SigmaRule):
            previous = self._budget
            max_elements, max_string_length = self._growth_limits()
            self._budget = (
                None
                if max_elements is None and max_string_length is None
                else RuleGrowthBudget.for_rule(rule, max_elements, max_string_length)
            )
            try:
                for detection in rule.detection.detections.values():
                    self.apply_detection(detection)
            finally:
                self._budget = previous


@dataclass(kw_only=True)
class FieldMappingTransformationBase(DetectionItemTransformation):
    """
    Transformation that is applied to detection items and additionally the field list of a Sigma
    rule.
    """

    strict: bool = field(default=False)

    @abstractmethod
    def apply_field_name(self, field: str | None) -> None | str | list[str]:
        """
        Map a field name to one or multiple field names. The result is used in detection items, references
        as well as in the field list of the Sigma rule. If the result is None, the field name is
        passed through unchanged (unless strict mode is enabled). If the result is an empty list,
        the field name is dropped from the transformed result.
        """

    def _add_wildcards_to_value(self, value: SigmaString) -> SigmaString:
        """
        Add wildcards around a SigmaString value if they're not already present.

        This is used when mapping keyword searches (None field) to a specific field
        to preserve the keyword search semantics (substring matching).

        :param value: SigmaString value to wrap with wildcards
        :return: SigmaString with wildcards added at start and end if not present
        """
        if not value.startswith(SpecialChars.WILDCARD_MULTI):
            value = SpecialChars.WILDCARD_MULTI + value
        if not value.endswith(SpecialChars.WILDCARD_MULTI):
            value = value + SpecialChars.WILDCARD_MULTI
        return value

    def _apply_field_name(self, field: str) -> list[str]:
        """
        Evaluate field name conditions and perform transformation with apply_field_name() method if
        condition matches, else return original value.
        """
        result = self.apply_field_name(field)
        if result is not None and (
            self.processing_item is None or self.processing_item.match_field_name(field)
        ):
            if isinstance(result, str):
                result = [result]
            if self.processing_item is not None and self._pipeline is not None:
                self._pipeline.track_field_processing_items(
                    field, result, self.processing_item.identifier
                )
            return result
        elif (
            result is None
            and self.strict
            and (self.processing_item is None or self.processing_item.match_field_name(field))
        ):
            raise SigmaTransformationError(
                f"Field '{field}' does not have a mapping in strict mode."
            )
        else:
            return [field]

    @staticmethod
    def _sync_original_value(detection_item: SigmaDetectionItem) -> None:
        """
        Update the original value of a detection item whose value list was replaced.

        The original value of a field reference is the name of the referenced field. It is only
        used if applying the modifiers to it results in the same detection item again. In all
        other cases conversion is disabled to prevent to_plain() from producing wrong output.
        """
        if SigmaFieldReferenceModifier in detection_item.modifiers:
            original_value: list[SigmaType] = []
            try:
                for value in detection_item.value:
                    if isinstance(value, SigmaFieldReference):
                        name = SigmaString(value.field)
                        if name.to_plain() != value.field:  # parsing changed it, take it literally
                            name = SigmaString.from_str(value.field)
                        original_value.append(name)
                restored = SigmaDetectionItem(
                    detection_item.field,
                    detection_item.modifiers,
                    original_value,
                    policy=detection_item.policy,
                )
            except (SigmaError, TypeError, UnicodeError):  # not a valid value for the modifiers
                restored = None
            if (
                restored is not None
                and restored.value == detection_item.value
                and restored.value_linking == detection_item.value_linking
                and restored.negated == detection_item.negated
            ):
                detection_item.original_value = original_value
                return
        detection_item.disable_conversion_to_plain()

    def apply_detection(self, detection: SigmaDetection) -> None:
        for i, detection_item in enumerate(detection.detection_items):
            if isinstance(detection_item, SigmaDetection):  # recurse into nested detection items
                self.apply_detection(detection_item)
            else:
                # Save a reference to the value list *before* the transformation so we can
                # detect whether the transformation replaced it with a new list object.
                # Field-only renames keep the same list instance; value-modifying operations
                # (e.g. keyword-to-field mapping that adds wildcards, field-reference remapping)
                # always assign a new list to detection_item.value.
                value_before = detection_item.value
                if self.processing_item is None or self.processing_item.match_detection_item(
                    detection_item
                ):
                    before = self._size_before(detection_item)
                    if (r := self.apply_detection_item(detection_item)) is not None:
                        if isinstance(r, SigmaDetectionItem):
                            # Without a field name the item can't be converted, and the part after a
                            # pipe would be parsed as modifier.
                            if SigmaFieldReferenceModifier in r.modifiers and (
                                not r.field or "|" in r.field
                            ):
                                r.disable_conversion_to_plain()
                            elif r.value is not value_before:
                                # The value list was replaced, so original_value is no longer in
                                # sync with the current values.
                                self._sync_original_value(r)
                        detection.detection_items[i] = r
                        self.processing_item_applied(r)
                    self._track_growth(before, detection.detection_items[i])

    def _map_field_list(self, fields: list[str], keep: set[str] | None = None) -> list[str]:
        """
        Map a list of field names, keeping the names contained in keep. The result may not grow
        beyond the max_rule_elements entries of the effective policy.
        """
        max_elements = self._growth_limits()[0]
        limit = None if max_elements is None else max(max_elements, len(fields))
        result: list[str] = []
        for field in fields:
            if keep is not None and field in keep:
                result.append(field)
            else:
                result.extend(self._apply_field_name(field))
            if limit is not None and len(result) > limit:
                raise SigmaTransformationError(
                    f"Field name mapping grows field list beyond the limit of {limit} entries"
                )
        return result

    def apply(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
    ) -> None:
        """Apply field name transformations to Sigma rule field names listed in 'fields' attribute."""
        rule.fields = self._map_field_list(rule.fields)
        if isinstance(rule, SigmaCorrelationRule):
            if rule.group_by is not None:
                # first iterate over aliases, map the field names contained in them and keep track
                # of aliases used later in grouping list and shouldn't be mapped.
                aliases = set()
                for alias in rule.aliases:
                    aliases.add(alias.alias)
                    for rule_reference, field_name in alias.mapping.items():
                        mapped_field_name = self._apply_field_name(field_name)
                        if len(mapped_field_name) > 1:
                            raise SigmaConfigurationError(
                                "Field name mapping transformation can't be applied to correlation rule alias mapping because it results in multiple field names."
                            )
                        alias.mapping[rule_reference] = mapped_field_name[0]

                # now iterate over grouping list and map field names if not contained in aliases
                rule.group_by = self._map_field_list(rule.group_by, aliases)

            # finally map the field name in the condition
            if (
                isinstance(rule.condition, SigmaCorrelationCondition)
                and rule.condition is not None
                and (fieldref := rule.condition.fieldref) is not None
            ):
                if isinstance(fieldref, list):
                    mapped_fields = []
                    for field in fieldref:
                        mapped_field = self._apply_field_name(field)
                        if len(mapped_field) > 1:
                            raise SigmaConfigurationError(
                                "Field name mapping transformation can't be applied to correlation rule condition field reference because it results in multiple field names."
                            )
                        mapped_fields.append(mapped_field[0])
                    rule.condition.fieldref = mapped_fields
                else:
                    mapped_field = self._apply_field_name(fieldref)
                    if len(mapped_field) > 1:
                        raise SigmaConfigurationError(
                            "Field name mapping transformation can't be applied to correlation rule condition field reference because it results in multiple field names."
                        )
                    rule.condition.fieldref = mapped_field[0]

        return super().apply(rule)

    def apply_detection_item(
        self, detection_item: SigmaDetectionItem
    ) -> (SigmaDetection | SigmaDetectionItem) | None:
        """Apply field name transformations to field references in detection item values."""
        new_values: list[SigmaType] = []
        fieldref_match = False
        fieldref_changed = False
        for value in detection_item.value:
            if isinstance(value, SigmaFieldReference) and (
                self.processing_item is None or self.processing_item.match_field_in_value(value)
            ):
                mapped_fields = self._apply_field_name(value.field)
                new_values.extend(
                    (replace(value, field=mapped_field) for mapped_field in mapped_fields)
                )
                fieldref_match = True
                fieldref_changed = fieldref_changed or mapped_fields != [value.field]
                if self._budget is not None:
                    self._budget.check(len(new_values) - len(detection_item.value))
            else:
                new_values.append(value)

        if fieldref_changed:  # replace value only if a referenced field name was changed
            detection_item.value = new_values
        if fieldref_match:
            result: SigmaDetectionItem | SigmaDetection = detection_item

        field = detection_item.field
        mapping = self.apply_field_name(field)
        field_match = False
        if mapping is not None and (
            self.processing_item is None or self.processing_item.match_field_name(field)
        ):
            field_match = True
            # If mapping from None (keyword) to a field, add wildcards to preserve keyword semantics
            if field is None and isinstance(mapping, (str, list)):
                # Wrap string values with wildcards to maintain keyword search behavior
                new_values = []
                for value in detection_item.value:
                    if isinstance(value, SigmaString):
                        value = self._add_wildcards_to_value(value)
                    new_values.append(value)
                detection_item.value = new_values

            if isinstance(mapping, str):  # 1:1 mapping, map field name of detection item directly
                detection_item.field = mapping
                self.processing_item_applied(detection_item)
                result = detection_item
            else:
                if self._budget is not None:
                    elements, length = _detection_size(detection_item)
                    self._budget.check(elements * (len(mapping) - 1), length * (len(mapping) - 1))
                result = SigmaDetection(
                    [
                        dataclasses.replace(detection_item, field=field, auto_modifiers=False)
                        for field in mapping
                    ],
                    # A negated item must match none of the mapped fields.
                    item_linking=ConditionAND if detection_item.negated else ConditionOR,
                )
        if field_match or fieldref_match:  # field name was changed or field reference was mapped
            if self._pipeline is not None and mapping is not None:
                self._pipeline.field_mappings.add_mapping(field, mapping)
            return result
        return None  # no replacement was made


@dataclass
class ValueTransformation(DetectionItemTransformation):
    """
    Iterates over all values in all detection items of a Sigma rule and call apply_value method
    for each of them. The apply_value method can return a single value or a list of values which
    are inserted into the value list or None if the original value should be passed through. An
    empty list should be returned by apply_value to drop the value from the transformed results.
    """

    # Set by subclasses that rewrite strings, which would break base64 encoded values.
    skip_base64offset: ClassVar[bool] = False

    def __post_init__(self) -> None:
        argtypes = list(
            get_type_hints(self.apply_value).values()
        )  # get type annotations of apply_value method
        try:  # try to extract type annotation of first argument and derive accepted types
            argtype = argtypes[1]
            if (
                hasattr(argtype, "__origin__")
                and argtype.__origin__ is Union
                or isinstance(argtype, types.UnionType)
            ):  # if annotation is an union the list of types is contained in __args__
                self.value_types = argtype.__args__
            else:
                self.value_types = argtype
        except IndexError:  # No type annotation found
            self.value_types = None

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetectionItem | None:
        """Call apply_value for each value and integrate results into value list."""
        results: list[SigmaType] = []
        modified = False
        grown_elements = 0  # growth of the value list so far, checked against the rule budget
        grown_length = 0
        skip_expansions = (
            self.skip_base64offset and SigmaBase64OffsetModifier in detection_item.modifiers
        )
        for value in detection_item.value:
            if skip_expansions and isinstance(value, SigmaExpansion):
                results.append(value)
            elif self.value_types is None or isinstance(
                value, self.value_types
            ):  # run replacement if no type annotation is defined or matching to type of value
                res = self.apply_value(detection_item.field, value)
                if res is None:  # no value returned: drop value
                    results.append(value)
                    continue
                elif isinstance(res, Iterable) and not isinstance(res, SigmaType):
                    res = list(res)
                    results.extend(res)
                    modified = True
                else:
                    res = [res]
                    results.append(res[0])
                    modified = True
                if self._budget is not None:
                    new_elements, new_length = _values_size(res)
                    old_elements, old_length = _values_size([value])
                    grown_elements += new_elements - old_elements
                    grown_length += new_length - old_length
                    self._budget.check(grown_elements, grown_length)
            else:  # pass original value if type doesn't matches to apply_value argument type annotation
                results.append(value)
        if modified:
            detection_item.value = results
            return detection_item
        return None  # no replacement was made

    def apply_detection(self, detection: SigmaDetection) -> None:
        for i, detection_item in enumerate(detection.detection_items):
            if isinstance(detection_item, SigmaDetection):  # recurse into nested detection items
                self.apply_detection(detection_item)
            else:
                if self.processing_item is None or self.processing_item.match_detection_item(
                    detection_item
                ):
                    before = self._size_before(detection_item)
                    if (r := self.apply_detection_item(detection_item)) is not None:
                        if isinstance(r, SigmaDetectionItem):
                            # Update original_value to stay in sync with the new transformed
                            # values so that to_plain() / to_dict() can still serialize this
                            # detection item. Unlike FieldMappingTransformation (which may add
                            # wildcards to values making round-tripping incorrect),
                            # ValueTransformation operates on the values directly and the new
                            # values serve as the serializable original.
                            r.original_value = r.value.copy()
                        detection.detection_items[i] = r
                        self.processing_item_applied(r)
                    self._track_growth(before, detection.detection_items[i])

    @abstractmethod
    def apply_value(
        self, field: str | None, val: SigmaType
    ) -> (SigmaType | Iterable[SigmaType]) | None:
        """
        Perform a value transformation. This method can return:

        * None to drop the value
        * a single SigmaType object which replaces the original value.
        * an iterable of SigmaType objects. These objects are used as replacement for the
          original value.

        The type annotation of the val argument is used to skip incompatible values.
        """

    def apply_value_to_expansion(
        self, field: str | None, expansion: SigmaExpansion
    ) -> SigmaExpansion | list[SigmaType] | None:
        """
        Call apply_value for each value of an expansion, as generated by the windash modifier. The
        results remain an expansion and therefore stay OR-linked.
        Returns None if no value was changed.
        """
        results: list[SigmaType] = []
        modified = False
        for value in expansion.values:
            res = self.apply_value(field, value)
            if res is None:
                results.append(value)
                continue
            new_values = [res] if isinstance(res, SigmaType) else list(res)
            modified = (
                modified
                or len(new_values) != 1
                or type(new_values[0]) is not type(value)
                or new_values[0] != value
            )
            results.extend(new_values)
        if not modified:
            return None
        return SigmaExpansion(results) if results else []


class StringValueTransformation(ValueTransformation):
    """
    Base class for transformations that operate on SigmaString values. Values encoded by the
    base64offset modifier are left unchanged.
    """

    skip_base64offset: ClassVar[bool] = True

    def apply_value(
        self, field: str | None, val: SigmaType
    ) -> (SigmaType | list[SigmaType]) | None:
        if isinstance(val, SigmaExpansion):
            return self.apply_value_to_expansion(field, val)
        if isinstance(val, SigmaString):
            return self.apply_string_value(field, val)
        return None

    @abstractmethod
    def apply_string_value(
        self, field: str | None, val: SigmaString
    ) -> (SigmaType | list[SigmaType]) | None:
        """
        Perform a value transformation. This method can return:

        * None to drop the value
        * a single SigmaType object which replaces the original value.
        * a list of SigmaType objects. These objects are used as replacement for the
          original value.
        """


@dataclass
class ConditionTransformation(PreprocessingTransformation):
    """
    Iterates over all rule conditions and calls the apply_condition method for each condition. Automatically
    takes care of marking condition as applied by processing item.
    """

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        super().apply(rule)
        if isinstance(rule, SigmaRule):
            changed = False
            for condition in rule.detection.parsed_condition:
                condition_before = condition.condition
                self.apply_condition(condition)
                if condition.condition != condition_before:
                    changed = True
                    self.processing_item_applied(condition)
            if changed:
                # Keep the exported conditions in sync without mutating the caller's input list.
                rule.detection.condition = [
                    cond.condition for cond in rule.detection.parsed_condition
                ]

    @abstractmethod
    def apply_condition(self, cond: "SigmaCondition") -> None:
        "This method is invoked for each condition and can change it."
