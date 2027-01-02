"""Conversion of the objects passed to templates into plain data.

Templates in processing pipelines are untrusted input. They must never get access to live pySigma
objects, because each public attribute or method reachable from such an object is a potential way
out of the template sandbox. Everything that is passed to a template therefore goes through
:func:`to_template_data`, whose result is a copy that consists only of plain data types.
"""

from __future__ import annotations

import datetime
from collections.abc import Mapping
from enum import Enum
from pathlib import PurePath
from typing import Any
from uuid import UUID

from markupsafe import Markup

from sigma.conditions import ConditionOR
from sigma.correlations import (
    SigmaCorrelationCondition,
    SigmaCorrelationRule,
    SigmaExtendedCorrelationCondition,
    SigmaRuleReference,
)
from sigma.exceptions import SigmaRuleLocation, SigmaValueError
from sigma.modifiers import reverse_modifier_mapping
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.rule.attributes import SigmaRelated, SigmaRuleTag
from sigma.rule.base import SigmaRuleBase
from sigma.types import (
    SigmaCompareExpression,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaType,
)

# Immutable types that are passed to templates as they are. Only exact types are accepted, because
# a subclass can add arbitrary attributes and methods.
_SCALAR_TYPES: frozenset[type] = frozenset(
    {
        type(None),
        bool,
        int,
        float,
        complex,
        str,
        Markup,  # string that is not escaped again by autoescaping
        bytes,
        datetime.date,
        datetime.datetime,
        datetime.time,
        datetime.timedelta,
        UUID,
    }
)

# Already converted containers by their id, as tuple of the original and the converted object. The
# reference to the original ensures that its id isn't reused while the memo exists.
_Memo = dict[int, tuple[Any, Any]]


class TemplateString(str):
    """
    String with additional data attributes. It is used for values that have a canonical string
    representation as well as parts that are useful in templates, e.g. ``{{ rule.level }}``
    (``high``) and ``{{ rule.level.name }}`` (``HIGH``). The attributes contain only plain data.
    """

    def __new__(cls, value: str, /, **attributes: str | int | float | None) -> "TemplateString":
        instance = super().__new__(cls, value)
        instance.__dict__.update(attributes)
        return instance


def to_template_data(value: Any) -> Any:
    """
    Return a copy of *value* that consists only of plain data and can be passed to a template:

    * Sigma rules, correlation rules and processing pipelines are converted into dicts containing
      their data attributes.
    * Mappings, lists, tuples and sets are copied recursively into the corresponding builtin type.
    * Numbers, strings, dates, UUIDs etc. are passed unchanged.
    * Enumeration values, tags, locations and paths are converted into a :class:`TemplateString`.
    * Each other object is converted into its string representation.
    """
    return _convert(value, {})


def _convert(value: Any, memo: _Memo) -> Any:
    """Convert *value*. The *memo* keeps shared containers shared and handles containers that
    contain themselves."""
    if type(value) in _SCALAR_TYPES or type(value) is TemplateString:
        return value
    if isinstance(value, Enum):
        return _enum(value)
    # Subclasses of the scalar types are reduced to the builtin type.
    if isinstance(value, str):
        return str.__str__(value)
    if isinstance(value, int):
        return int.__int__(value)
    if isinstance(value, float):
        return float.__float__(value)

    if id(value) in memo:
        return memo[id(value)][1]
    if isinstance(value, list):
        items: list[Any] = []
        memo[id(value)] = (value, items)
        items.extend(_convert(v, memo) for v in value)
        return items
    if isinstance(value, tuple):
        return tuple(_convert(v, memo) for v in value)
    if isinstance(value, frozenset):
        return frozenset(_convert(v, memo) for v in value)
    if isinstance(value, set):
        return {_convert(v, memo) for v in value}

    if isinstance(value, (Mapping, SigmaRule, SigmaCorrelationRule, ProcessingPipeline)):
        mapping: dict[Any, Any] = {}
        memo[id(value)] = (value, mapping)
        if isinstance(value, SigmaRule):
            mapping.update(_rule(value, memo))
        elif isinstance(value, SigmaCorrelationRule):
            mapping.update(_correlation_rule(value, memo))
        elif isinstance(value, ProcessingPipeline):
            mapping.update(_pipeline(value, memo))
        else:
            mapping.update((_convert(k, memo), _convert(v, memo)) for k, v in value.items())
        return mapping

    if isinstance(value, SigmaRuleTag):
        return TemplateString(str(value), namespace=str(value.namespace), name=str(value.name))
    if isinstance(value, SigmaRuleLocation):
        return _location(value)
    if isinstance(value, PurePath):
        return _path(value)
    return str.__str__(str(value))  # __str__ of the object can return a subclass of str


def _attributes(obj: Any, names: tuple[str, ...], memo: _Memo) -> dict[str, Any]:
    """Convert the attributes *names* of *obj* into a dict."""
    return {name: _convert(getattr(obj, name), memo) for name in names}


def _enum(value: Enum) -> TemplateString:
    return TemplateString(
        str(value),
        name=value.name,
        value=value.value if type(value.value) in (int, float, str) else str(value.value),
    )


def _location(location: SigmaRuleLocation) -> TemplateString:
    result = TemplateString(str(location), line=location.line, char=location.char)
    result.__dict__["path"] = _path(location.path)
    return result


def _path(path: PurePath) -> TemplateString:
    return TemplateString(
        str(path), name=path.name, stem=path.stem, suffix=path.suffix, parent=str(path.parent)
    )


def _rule_base(rule: SigmaRuleBase, memo: _Memo) -> dict[str, Any]:
    """Data that Sigma rules and correlation rules have in common."""
    data = _attributes(
        rule,
        (
            "title",
            "id",
            "name",
            "taxonomy",
            "status",
            "description",
            "license",
            "references",
            "tags",
            "author",
            "date",
            "modified",
            "fields",
            "falsepositives",
            "level",
            "scope",
            "errors",
            "source",
            "custom_attributes",
        ),
        memo,
    )
    data["related"] = (
        {"related": [_attributes(item, ("id", "type"), memo) for item in rule.related.related]}
        if isinstance(rule.related, SigmaRelated)
        else _convert(rule.related, memo)
    )
    return data


def _rule(rule: SigmaRule, memo: _Memo) -> dict[str, Any]:
    return {
        **_rule_base(rule, memo),
        "applied_processing_items": _convert(rule.applied_processing_items, memo),
        "logsource": _attributes(
            rule.logsource,
            ("category", "product", "service", "definition", "custom_attributes"),
            memo,
        ),
        "detection": {
            "detections": {
                str(name): _detection(detection, memo)
                for name, detection in rule.detection.detections.items()
            },
            "condition": _convert(rule.detection.condition, memo),
        },
    }


def _linking(linking: Any) -> str:
    return "or" if linking is ConditionOR else "and"


def _detection(detection: SigmaDetection | SigmaDetectionItem, memo: _Memo) -> dict[str, Any]:
    if isinstance(detection, SigmaDetection):
        return {
            "detection_items": [_detection(item, memo) for item in detection.detection_items],
            "item_linking": _linking(detection.item_linking),
        }
    return {
        "field": _convert(detection.field, memo),
        "modifiers": [
            reverse_modifier_mapping.get(modifier.__name__, modifier.__name__)
            for modifier in detection.modifiers
        ],
        "value": [_detection_value(value, memo) for value in detection.value],
        "value_linking": _linking(detection.value_linking),
        "negated": detection.negated,
    }


def _detection_value(value: SigmaType, memo: _Memo) -> Any:
    if isinstance(value, SigmaExpansion):
        return [_detection_value(v, memo) for v in value.values]
    if isinstance(value, SigmaCompareExpression):  # the operator is one of the modifiers
        return _detection_value(value.number, memo)
    if isinstance(value, SigmaFieldReference):
        return str(value.field)
    try:
        return _convert(value.to_plain(), memo)
    except SigmaValueError:  # The type has no representation as plain value in a Sigma rule.
        return str(value)


def _correlation_rule(rule: SigmaCorrelationRule, memo: _Memo) -> dict[str, Any]:
    condition: Any = rule.condition
    if isinstance(condition, SigmaCorrelationCondition):
        condition = {
            **_attributes(condition, ("count", "fieldref", "percentile"), memo),
            "op": TemplateString(condition.op.name.lower(), name=condition.op.name),
        }
    elif isinstance(condition, SigmaExtendedCorrelationCondition):
        condition = {"expression": str(condition.expression)}
    return {
        **_rule_base(rule, memo),
        **_attributes(rule, ("type", "generate", "group_by", "applied_processing_items"), memo),
        "rules": None if rule.rules is None else [_reference(ref, memo) for ref in rule.rules],
        "referenced_rules": [_reference(ref, memo) for ref in rule.referenced_rules],
        "timespan": _attributes(rule.timespan, ("spec", "seconds", "count", "unit"), memo),
        "aliases": rule.aliases.to_dict(),
        "condition": condition,
    }


def _reference(reference: SigmaRuleReference, memo: _Memo) -> dict[str, Any]:
    """Convert a rule reference. Only the common attributes of the referenced rule are included.
    Following the references of nested correlation rules could grow the data exponentially."""
    rule = getattr(reference, "rule", None)  # not set before the reference is resolved
    return {
        "reference": str(reference.reference),
        "rule": None if rule is None else _rule_base(rule, memo),
    }


def _pipeline(pipeline: ProcessingPipeline, memo: _Memo) -> dict[str, Any]:
    """Convert the state of a pipeline. The processing items, finalizers and the policy are
    intentionally left out, they are configuration and not data for templates."""
    return _attributes(
        pipeline,
        (
            "name",
            "priority",
            "allowed_backends",
            "vars",
            "state",
            "applied",
            "applied_ids",
            "field_name_applied_ids",
            "field_mappings",
        ),
        memo,
    )
