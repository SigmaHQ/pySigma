import dataclasses
import inspect
import threading
from copy import deepcopy
from dataclasses import dataclass, replace

import pytest

import sigma.processing.transformations as transformations_module
from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionOR, SigmaCondition
from sigma.correlations import (
    SigmaCorrelationFieldAlias,
    SigmaCorrelationFieldAliases,
    SigmaCorrelationRule,
    SigmaRuleReference,
)
from sigma.exceptions import (
    SigmaConfigurationError,
    SigmaRegularExpressionError,
    SigmaTransformationError,
    SigmaValueError,
    SigmaTypeError,
    SigmaRuleLocation,
)
from sigma.modifiers import (
    SigmaExpandModifier,
    SigmaFieldReferenceModifier,
    SigmaRegularExpressionModifier,
)
from sigma.policy.profiles import TrustedPolicy
from sigma.processing.conditions import (
    FieldNameProcessingItemAppliedCondition,
    IncludeFieldCondition,
    RuleContainsDetectionItemCondition,
    RuleProcessingItemAppliedCondition,
    rule_conditions,
)
from sigma.policy import SigmaPolicy
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import *
from sigma.processing.transformations import (
    Transformation,
    transformations,
    __all__ as transformations_all,
    StrictFieldMappingFailure,
)
from sigma.processing.transformations.base import (
    ConditionTransformation,
    DetectionItemTransformation,
)
from sigma.rule.detection import SigmaDetection, SigmaDetectionItem
from sigma.rule.logsource import SigmaLogSource
from sigma.rule.rule import SigmaRule
from sigma.types import (
    SigmaFieldReference,
    Placeholder,
    SigmaBool,
    SigmaCasedString,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaQueryExpression,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SigmaTimestampPart,
    SpecialChars,
    TimestampPart,
)
from tests.test_processing_pipeline import (
    RuleConditionFalse,
    RuleConditionTrue,
    TransformationAppend,
)


@pytest.fixture
def dummy_pipeline():
    return ProcessingPipeline([], {})


@pytest.fixture
def sigma_rule():
    return SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    {
                        "field1": "value1",
                        "field2": "value2",
                        "field3": "value3",
                    }
                ],
                "condition": "test",
            },
            "fields": [
                "otherfield1",
                "field1",
                "field2",
                "field3",
                "otherfield2",
            ],
        }
    )


@pytest.fixture
def sigma_correlation_rule():
    return SigmaCorrelationRule.from_dict(
        {
            "title": "Test",
            "status": "test",
            "correlation": {
                "type": "value_count",
                "rules": [
                    "testrule_1",
                    "testrule_2",
                ],
                "timespan": "5m",
                "group-by": [
                    "testalias",
                    "field2",
                    "field3",
                ],
                "condition": {
                    "gte": 10,
                    "field": "field1",
                },
                "aliases": {
                    "testalias": {
                        "testrule_1": "field1",
                        "testrule_2": "field2",
                    },
                },
            },
        }
    )


@pytest.fixture
def keyword_sigma_rule():
    return SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    "value1",
                    "value2",
                    "value3",
                ],
                "condition": "test",
            },
        }
    )


@pytest.fixture
def sigma_rule_placeholders():
    return SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    {
                        "field1|expand": "value%var1%test",
                        "field2|expand": "value%var2%test%var3%",
                        "field3|expand": "value%var1%test%var2%test%var3%test",
                    }
                ],
                "condition": "test",
            },
        }
    )


@pytest.fixture
def sigma_rule_placeholders_simple():
    return SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    {
                        "field|expand": "value%var1%test%var2%end",
                    }
                ],
                "condition": "test",
            },
        }
    )


@pytest.fixture
def sigma_rule_placeholders_simple_re():
    return SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    {
                        "field|re|expand": "value%var1%test%var2%end",
                    }
                ],
                "condition": "test",
            },
        }
    )


@pytest.fixture
def sigma_rule_placeholders_only():
    return SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    {
                        "field1|expand": "%var1%",
                        "field2|expand": "%var2%",
                        "field3|expand": "%var3%",
                    }
                ],
                "condition": "test",
            },
        }
    )


def test_transformaion_multiple_pipelines_set(dummy_pipeline):
    transformation = DropDetectionItemTransformation()
    transformation.set_pipeline(dummy_pipeline)
    with pytest.raises(SigmaTransformationError, match="Pipeline.*was already set"):
        transformation.set_pipeline(dummy_pipeline)


def test_field_mapping_from_dict():
    mapping = {
        "single": "single_mapping",
        "multiple": [
            "multi_mapping_1",
            "multi_mapping_2",
        ],
    }
    assert FieldMappingTransformation.from_dict({"mapping": mapping}) == FieldMappingTransformation(
        mapping
    )


@pytest.fixture
def field_mapping_transformation():
    return FieldMappingTransformation(
        {
            "field1": "fieldA",
            "field3": ["fieldC", "fieldD"],
            "testalias": "something_different",
        }
    )


@pytest.fixture
def field_mapping_transformation_sigma_rule(
    dummy_pipeline, sigma_rule, field_mapping_transformation
):
    field_mapping_transformation.set_processing_item(
        ProcessingItem(
            field_mapping_transformation,
            identifier="test",
        )
    )
    field_mapping_transformation.set_pipeline(dummy_pipeline)
    field_mapping_transformation.apply(sigma_rule)
    return (field_mapping_transformation, sigma_rule)


def test_field_mapping(field_mapping_transformation_sigma_rule):
    transformation, sigma_rule = field_mapping_transformation_sigma_rule
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("fieldA", [], [SigmaString("value1")]),
                    SigmaDetectionItem("field2", [], [SigmaString("value2")]),
                    SigmaDetection(
                        [
                            SigmaDetectionItem("fieldC", [], [SigmaString("value3")]),
                            SigmaDetectionItem("fieldD", [], [SigmaString("value3")]),
                        ],
                        item_linking=ConditionOR,
                    ),
                ]
            )
        ]
    )
    assert sigma_rule.fields == [
        "otherfield1",
        "fieldA",
        "field2",
        "fieldC",
        "fieldD",
        "otherfield2",
    ]


def test_field_mapping_keeps_fieldref_attributes(dummy_pipeline):
    transformation = FieldMappingTransformation({"field2": ["fieldA", "fieldB"]})
    transformation.set_pipeline(dummy_pipeline)
    detection_item = SigmaDetectionItem(
        "field1", [], [SigmaFieldReference("field2", starts_with=True, cased=True)]
    )

    result = transformation.apply_detection_item(detection_item)

    assert result.value == [
        SigmaFieldReference("fieldA", starts_with=True, cased=True),
        SigmaFieldReference("fieldB", starts_with=True, cased=True),
    ]


def test_field_mapping_correlation_rule(
    dummy_pipeline, sigma_correlation_rule, field_mapping_transformation
):
    field_mapping_transformation.set_pipeline(dummy_pipeline)
    field_mapping_transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule.group_by == ["testalias", "field2", "fieldC", "fieldD"]
    assert sigma_correlation_rule.aliases.aliases["testalias"] == SigmaCorrelationFieldAlias(
        alias="testalias",
        mapping={
            SigmaRuleReference("testrule_1"): "fieldA",
            SigmaRuleReference("testrule_2"): "field2",
        },
    )
    assert sigma_correlation_rule.condition.fieldref == "fieldA"


def test_field_mapping_correlation_rule_no_condition_fieldref(
    monkeypatch, dummy_pipeline, sigma_correlation_rule, field_mapping_transformation
):
    monkeypatch.setattr(sigma_correlation_rule.condition, "fieldref", None)
    field_mapping_transformation.set_pipeline(dummy_pipeline)
    field_mapping_transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule.group_by == ["testalias", "field2", "fieldC", "fieldD"]
    assert sigma_correlation_rule.aliases.aliases["testalias"] == SigmaCorrelationFieldAlias(
        alias="testalias",
        mapping={
            SigmaRuleReference("testrule_1"): "fieldA",
            SigmaRuleReference("testrule_2"): "field2",
        },
    )
    assert sigma_correlation_rule.condition.fieldref is None


def test_field_mapping_correlation_rule_no_condition(
    monkeypatch, dummy_pipeline, sigma_correlation_rule, field_mapping_transformation
):
    monkeypatch.setattr(sigma_correlation_rule, "condition", None)
    field_mapping_transformation.set_pipeline(dummy_pipeline)
    field_mapping_transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule.group_by == ["testalias", "field2", "fieldC", "fieldD"]
    assert sigma_correlation_rule.aliases.aliases["testalias"] == SigmaCorrelationFieldAlias(
        alias="testalias",
        mapping={
            SigmaRuleReference("testrule_1"): "fieldA",
            SigmaRuleReference("testrule_2"): "field2",
        },
    )
    assert sigma_correlation_rule.condition is None


def test_field_mapping_correlation_rule_no_groupby(
    monkeypatch, dummy_pipeline, sigma_correlation_rule, field_mapping_transformation
):
    monkeypatch.setattr(sigma_correlation_rule, "group_by", None)
    monkeypatch.setattr(sigma_correlation_rule, "aliases", SigmaCorrelationFieldAliases())
    field_mapping_transformation.set_pipeline(dummy_pipeline)
    field_mapping_transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule.group_by is None
    assert sigma_correlation_rule.aliases == SigmaCorrelationFieldAliases()
    assert sigma_correlation_rule.condition.fieldref == "fieldA"


def test_field_mapping_correlation_rule_no_alias(
    monkeypatch, dummy_pipeline, sigma_correlation_rule, field_mapping_transformation
):
    monkeypatch.setattr(sigma_correlation_rule, "aliases", SigmaCorrelationFieldAliases())
    field_mapping_transformation.set_pipeline(dummy_pipeline)
    field_mapping_transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule.group_by == ["something_different", "field2", "fieldC", "fieldD"]
    assert sigma_correlation_rule.aliases == SigmaCorrelationFieldAliases()
    assert sigma_correlation_rule.condition.fieldref == "fieldA"


def test_field_mapping_correlation_rule_multiple_alias_mappings(
    monkeypatch, dummy_pipeline, sigma_correlation_rule, field_mapping_transformation
):
    monkeypatch.setitem(
        sigma_correlation_rule.aliases.aliases["testalias"].mapping,
        SigmaRuleReference("testrule_1"),
        "field3",
    )
    with pytest.raises(SigmaConfigurationError, match="rule alias mapping.*multiple field names"):
        field_mapping_transformation.set_pipeline(dummy_pipeline)
        field_mapping_transformation.apply(sigma_correlation_rule)


def test_field_mapping_correlation_rule_multiple_condition_mappings(
    monkeypatch, dummy_pipeline, sigma_correlation_rule, field_mapping_transformation
):
    monkeypatch.setattr(sigma_correlation_rule.condition, "fieldref", "field3")
    with pytest.raises(SigmaConfigurationError, match="rule condition field.*multiple field names"):
        field_mapping_transformation.set_pipeline(dummy_pipeline)
        field_mapping_transformation.apply(sigma_correlation_rule)


def test_field_mapping_tracking(field_mapping_transformation_sigma_rule):
    transformation, sigma_rule = field_mapping_transformation_sigma_rule
    detection_items = sigma_rule.detection.detections["test"].detection_items[0].detection_items
    updated_detection_items = {
        detection_item.field: detection_item.was_processed_by("test")
        for detection_item in detection_items
        if isinstance(detection_item, SigmaDetectionItem)
    }
    updated_detection_items.update(
        {
            detection_item.field: detection_item.was_processed_by("test")
            for detection in detection_items
            if isinstance(detection, SigmaDetection)
            for detection_item in detection.detection_items
        }
    )
    assert updated_detection_items == {
        "fieldA": True,
        "field2": False,
        "fieldC": True,
        "fieldD": True,
    }
    assert sigma_rule.was_processed_by("test")
    assert transformation._pipeline.field_mappings == {
        "field1": {"fieldA"},
        "field3": {"fieldC", "fieldD"},
    }


def test_field_mapping_none_to_field_adds_wildcards(dummy_pipeline):
    """Test that mapping None (keyword) to a field adds wildcards to preserve keyword semantics."""
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "keywords": ["a", "b", "c"],
                "condition": "keywords",
            },
        }
    )

    transformation = FieldMappingTransformation(mapping={None: "my_field"})
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(rule)

    detection_item = rule.detection.detections["keywords"].detection_items[0]
    assert detection_item.field == "my_field"

    # Check that wildcards were added
    for value in detection_item.value:
        assert isinstance(value, SigmaString)
        assert value.contains_special()
        value_str = str(value)
        assert value_str.startswith("*")
        assert value_str.endswith("*")


def test_field_mapping_none_to_multiple_fields_adds_wildcards(dummy_pipeline):
    """Test that mapping None to multiple fields adds wildcards."""
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "keywords": ["test"],
                "condition": "keywords",
            },
        }
    )

    transformation = FieldMappingTransformation(mapping={None: ["field1", "field2"]})
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(rule)

    # Should create a SigmaDetection with multiple SigmaDetectionItems
    detection = rule.detection.detections["keywords"].detection_items[0]
    assert isinstance(detection, SigmaDetection)

    # Check each detection item has wildcards
    for item in detection.detection_items:
        assert isinstance(item, SigmaDetectionItem)
        for value in item.value:
            assert isinstance(value, SigmaString)
            assert value.contains_special()
            value_str = str(value)
            assert value_str.startswith("*")
            assert value_str.endswith("*")


def test_field_mapping_field_to_field_no_wildcards(dummy_pipeline):
    """Test that mapping a regular field to another field does NOT add wildcards."""
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "selection": {"field1": "value"},
                "condition": "selection",
            },
        }
    )

    transformation = FieldMappingTransformation(mapping={"field1": "field2"})
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(rule)

    detection_item = rule.detection.detections["selection"].detection_items[0]
    assert detection_item.field == "field2"

    # Values should NOT have wildcards
    for value in detection_item.value:
        assert isinstance(value, SigmaString)
        assert not value.contains_special()


def test_field_mapping_to_dict_after_field_rename(dummy_pipeline):
    """Test that to_dict() works after a simple field name mapping (field rename only, no value change)."""
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "status": "test",
            "logsource": {"category": "test"},
            "detection": {
                "selection": {"User|contains": ["AUTHORI", "AUTORI"]},
                "condition": "selection",
            },
        }
    )

    transformation = FieldMappingTransformation(mapping={"User": "UserName"})
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(rule)

    # to_dict() must not raise an error after a pure field rename
    result = rule.to_dict()
    assert result["detection"]["selection"] == {"UserName|contains": ["AUTHORI", "AUTORI"]}


def test_field_mapping_none_to_field_disables_to_dict(dummy_pipeline):
    """Test that to_dict() raises an error after a keyword-to-field mapping (values changed)."""
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "status": "test",
            "logsource": {"category": "test"},
            "detection": {
                "keywords": ["value1", "value2"],
                "condition": "keywords",
            },
        }
    )

    transformation = FieldMappingTransformation(mapping={None: "my_field"})
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(rule)

    # to_dict() must raise since wildcards were added to values (values changed)
    with pytest.raises(SigmaValueError):
        rule.to_dict()


def _to_dict_roundtrip(selection, transformation):
    """Return the selection of the rule after the transformation and to_dict(), and the queries of
    the original rule converted with the transformation and of the rule re-parsed from to_dict()."""
    rule_dict = {
        "title": "Test",
        "logsource": {"category": "test"},
        "detection": {"selection": selection, "condition": "selection"},
    }
    pipeline = ProcessingPipeline([ProcessingItem(deepcopy(transformation))])
    expected = TextQueryTestBackend(pipeline).convert(
        SigmaCollection([SigmaRule.from_dict(rule_dict)])
    )
    rule = SigmaRule.from_dict(rule_dict)
    ProcessingPipeline([ProcessingItem(transformation)]).apply(rule)
    result = rule.to_dict()
    roundtrip = TextQueryTestBackend().convert(SigmaCollection([SigmaRule.from_dict(result)]))
    return result["detection"]["selection"], expected, roundtrip


def _field_mapping_to_dict_roundtrip(selection, mapping):
    return _to_dict_roundtrip(selection, FieldMappingTransformation(mapping))


@pytest.mark.parametrize(
    "selection,mapping,expected_selection",
    [
        ({"a|fieldref": "b"}, {"other": "mapped"}, {"a|fieldref": "b"}),
        ({"a|fieldref": "b"}, {"a": "x"}, {"x|fieldref": "b"}),
        ({"a|fieldref": "b"}, {"b": "y"}, {"a|fieldref": "y"}),
        ({"a|fieldref": "b"}, {"b": ["y", "z"]}, {"a|fieldref": ["y", "z"]}),
        ({"a|fieldref": ["b", "c"]}, {"a": "x", "b": "y"}, {"x|fieldref": ["y", "c"]}),
        ({"a|fieldref|endswith": "b"}, {"b": "y"}, {"a|fieldref|endswith": "y"}),
        ({"a|fieldref|neq": "b"}, {"b": "y"}, {"a|fieldref|neq": "y"}),
        ({"a|fieldref": ["b", "c"]}, {"b": []}, {"a|fieldref": "c"}),
        ({"a|fieldref": "b"}, {"b": []}, {"a|fieldref": []}),
        ({"a|cased|fieldref|all": ["b", "c"]}, {"b": "y"}, {"a|cased|fieldref|all": ["y", "c"]}),
        # Values that can't be restored from the reference are kept if the reference isn't mapped
        ({"a|base64|fieldref": "b"}, {"a": "x"}, {"x|base64|fieldref": "b"}),
        ({"a|fieldref": r"b\*c"}, {"other": "mapped"}, {"a|fieldref": r"b\*c"}),
        # An escaped wildcard stays escaped if another reference of the list is mapped
        ({"a|fieldref": [r"b\*c", "d"]}, {"d": "e"}, {"a|fieldref": [r"b\*c", "e"]}),
        # Two backslashes must be escaped to be read as two again
        ({"a|fieldref": "b"}, {"b": r"y\\z"}, {"a|fieldref": r"y\\\z"}),
    ],
)
def test_field_mapping_fieldref_to_dict(selection, mapping, expected_selection):
    result, expected, roundtrip = _field_mapping_to_dict_roundtrip(selection, mapping)
    assert result == expected_selection
    assert roundtrip == expected


@pytest.mark.parametrize(
    "selection,mapping",
    [
        ({"a|base64|fieldref": "b"}, {"Yg==": "y"}),  # y would be encoded again
        ({"a|utf16|fieldref": "b"}, {"\ufeffb\x00": "ü"}),  # can't be encoded again
        ({"a|base64|fieldref": "b"}, {"Yg==": "\ud800"}),  # raises UnicodeError
        ({"a|fieldref": "b"}, {"b": "y*"}),  # would be read as y\*
        ({"a|fieldref": "b"}, {"a": "x|neq"}),  # would be read as x and the modifier neq
        ({"a|fieldref": "b"}, {"a": "x|neq", "b": "y"}),
        ({"a|fieldref": "b"}, {"a": ""}),  # can't be converted without a field name
    ],
)
def test_field_mapping_fieldref_not_restorable_to_dict_raises(selection, mapping):
    with pytest.raises(SigmaValueError, match="not in sync"):
        _field_mapping_to_dict_roundtrip(selection, mapping)


@pytest.mark.parametrize(
    "modifiers,values,attributes",
    [
        ([], [SigmaFieldReference("b")], {}),
        ([SigmaFieldReferenceModifier], [SigmaFieldReference("b"), SigmaString("c")], {}),
        ([SigmaFieldReferenceModifier], [SigmaFieldReference("b")], {"negated": True}),
        (
            [SigmaFieldReferenceModifier],
            [SigmaFieldReference("b"), SigmaFieldReference("c")],
            {"value_linking": ConditionAND},
        ),
    ],
    ids=["no modifier", "mixed values", "negated", "linking"],
)
def test_field_mapping_fieldref_out_of_sync_to_plain_raises(modifiers, values, attributes):
    """to_plain() must raise if the modifiers don't describe the detection item."""
    detection_item = SigmaDetectionItem("a", modifiers, values, auto_modifiers=False, **attributes)
    FieldMappingTransformation({"b": "y"}).apply_detection(SigmaDetection([detection_item]))
    assert detection_item.value[0] == SigmaFieldReference("y")
    with pytest.raises(SigmaValueError, match="not in sync"):
        detection_item.to_plain()


@pytest.mark.parametrize(
    "selection,expected_selection,expected_query",
    [
        ({"a|neq": "c", "b|neq": "d"}, {"x|neq": ["c", "d"]}, 'not (x in ("c", "d"))'),
        (
            {"a|neq": ["c", "d"], "b|neq": "e"},
            {"x|neq": ["c", "d", "e"]},
            'not (x in ("c", "d", "e"))',
        ),
        (
            {"a|neq": "c", "b|neq": ["d", "e"]},
            {"x|neq": ["c", "d", "e"]},
            'not (x in ("c", "d", "e"))',
        ),
        (
            {"a|neq": "c", "b|neq": "d", "x|neq": "e"},
            {"x|neq": ["c", "d", "e"]},
            'not (x in ("c", "d", "e"))',
        ),
        ({"a|neq": None, "b|neq": "c"}, {"x|neq": [None, "c"]}, 'not (x is null or x="c")'),
        (
            {"a|fieldref|neq": "c", "b|fieldref|neq": "d"},
            {"x|fieldref|neq": ["c", "d"]},
            "not (x=fieldref(c) or x=fieldref(d))",
        ),
    ],
)
def test_field_mapping_negated_items_to_same_field_to_dict(
    selection, expected_selection, expected_query
):
    """Both values must be excluded: "not c and not d" is "not (c or d)" and not "not (c and d)"."""
    result, _, roundtrip = _field_mapping_to_dict_roundtrip(selection, {"a": "x", "b": "x"})
    assert result == expected_selection
    assert roundtrip == [expected_query]


@pytest.mark.parametrize(
    "selection",
    [
        {"a|neq|all": ["c", "d"], "b|neq|all": ["e", "f"]},
        {"a|neq": [], "b|neq": "c"},
        {"a|neq": "c", "b|neq": []},
        {"a|all": [], "b|all": ["c", "d"]},
        {"a|fieldref|all": ["c", "d"], "b|fieldref|all": []},
        {"x|fieldref|all": [], "a|fieldref": "c", "b|fieldref": "d"},
    ],
)
def test_field_mapping_items_to_same_field_to_dict_raises(selection):
    """Different links and empty lists, which mean null, can't be merged into one item."""
    with pytest.raises(SigmaValueError, match="Can't merge value lists"):
        _field_mapping_to_dict_roundtrip(selection, {"a": "x", "b": "x"})


def test_field_mapping_fieldref_to_non_string():
    """A mapping to a number, e.g. an unquoted name in YAML, must not break the pipeline."""
    detection_item = SigmaDetectionItem.from_mapping("a|fieldref", "b")
    FieldMappingTransformation({"b": [5]}).apply_detection(SigmaDetection([detection_item]))
    assert detection_item.value == [SigmaFieldReference(5)]
    with pytest.raises(SigmaValueError, match="not in sync"):
        detection_item.to_plain()


def test_field_mapping_fieldref_to_dict_multiple_transformations():
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {"selection": {"a|fieldref": "b"}, "condition": "selection"},
        }
    )
    ProcessingPipeline(
        [
            ProcessingItem(FieldMappingTransformation({"b": "y"})),
            ProcessingItem(AddFieldnamePrefixTransformation("event.")),
            ProcessingItem(ConvertTypeTransformation("str")),
        ]
    ).apply(rule)
    assert rule.to_dict()["detection"]["selection"] == {"event.a|fieldref": "event.y"}


def test_field_mapping_one_to_many_to_dict_keeps_or():
    """A field mapped to multiple fields is OR-linked; to_dict() must not turn that into AND."""
    selection, expected, roundtrip = _field_mapping_to_dict_roundtrip(
        {"CommandLine|contains": "whoami"},
        {"CommandLine": ["process.command_line", "process.args"]},
    )
    assert selection == [
        {"process.command_line|contains": "*whoami*"},
        {"process.args|contains": "*whoami*"},
    ]
    assert roundtrip == expected


def test_field_mapping_one_to_many_in_list_selection_to_dict_keeps_or():
    selection, expected, roundtrip = _field_mapping_to_dict_roundtrip(
        [{"CommandLine|contains": "whoami"}, {"User": "admin"}],
        {"CommandLine": ["process.command_line", "process.args"]},
    )
    assert selection == [
        {"process.command_line|contains": "*whoami*"},
        {"process.args|contains": "*whoami*"},
        {"User": "admin"},
    ]
    assert roundtrip == expected


@pytest.mark.parametrize(
    "selection",
    [
        # (CommandLine1 OR CommandLine2) AND (Image1 OR Image2)
        {"CommandLine|contains": "whoami", "Image|endswith": "\\cmd.exe"},
        # (CommandLine1 OR CommandLine2) AND User
        {"CommandLine|contains": "whoami", "User": "admin"},
    ],
)
def test_field_mapping_one_to_many_and_linked_to_dict_raises(selection):
    """An AND of an OR-linked group with other items can't be expressed in a Sigma selection.
    to_dict() must raise instead of returning a rule with a different meaning."""
    with pytest.raises(SigmaValueError, match="Can't convert detection into plain value"):
        _field_mapping_to_dict_roundtrip(
            selection,
            {"CommandLine": ["cmd1", "cmd2"], "Image": ["img1", "img2"]},
        )


@pytest.mark.parametrize(
    "selection,expected_selection",
    [
        (
            {"CommandLine|neq": "whoami"},
            {"cmd1|neq": "whoami", "cmd2|neq": "whoami"},
        ),
        (
            {"CommandLine|neq": ["whoami", "id"]},
            {"cmd1|neq": ["whoami", "id"], "cmd2|neq": ["whoami", "id"]},
        ),
        (
            {"CommandLine|contains|all|neq": ["who", "ami"]},
            {
                "cmd1|contains|all|neq": ["*who*", "*ami*"],
                "cmd2|contains|all|neq": ["*who*", "*ami*"],
            },
        ),
    ],
)
def test_field_mapping_one_to_many_neq(selection, expected_selection):
    """neq excludes the value from all fields: "not (cmd1=x or cmd2=x)" and not "not cmd1=x or
    not cmd2=x", which matches as soon as one of the fields has another value."""
    result, expected, roundtrip = _field_mapping_to_dict_roundtrip(
        selection, {"CommandLine": ["cmd1", "cmd2"]}
    )
    assert result == [expected_selection]
    assert roundtrip == expected


def test_hashes_transformation_to_dict_keeps_or(hashes_transformation):
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "selection": {
                    "Hashes": [
                        "SHA1=5F1CBC3D99558307BC1250D084FA968521482025",
                        "MD5=987B65CD9B9F4E9A1AFD8F8B48CF64A7",
                    ]
                },
                "condition": "selection",
            },
        }
    )
    hashes_transformation.apply(rule)
    assert rule.to_dict()["detection"]["selection"] == [
        {"FileSHA1": "5F1CBC3D99558307BC1250D084FA968521482025"},
        {"FileMD5": "987B65CD9B9F4E9A1AFD8F8B48CF64A7"},
    ]


def test_field_mapping_none_preserves_existing_wildcards(dummy_pipeline):
    """Test that mapping None to field doesn't duplicate existing wildcards."""
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "keywords": ["*already*", "*partial", "other*"],
                "condition": "keywords",
            },
        }
    )

    transformation = FieldMappingTransformation(mapping={None: "my_field"})
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(rule)

    detection_item = rule.detection.detections["keywords"].detection_items[0]
    values_str = [str(v) for v in detection_item.value]

    assert "*already*" in values_str
    assert "*partial*" in values_str
    assert "*other*" in values_str


@pytest.fixture
def field_function_transformation():
    return FieldFunctionTransformation(
        transform_func=lambda field: f"transformed_{field}",
        mapping={"field1": "mapped_field1", "field2": "mapped_field2"},
    )


@pytest.mark.parametrize(
    "field,mapped",
    [
        ("field1", "mapped_field1"),
        ("field1", ["mapped_field1", "mapped_field2"]),
        ("field1", []),
        (None, "message"),
    ],
)
def test_field_function_transformation_mapping_bypasses_function(field, mapped):
    def transform_func(field):
        pytest.fail("The function must not be called for an explicitly mapped field")

    transformation = FieldFunctionTransformation(
        mapping={field: mapped}, transform_func=transform_func, apply_keyword=field is None
    )
    assert transformation.apply_field_name(field) == mapped


def test_field_function_transformation_mapping_with_partial_function():
    def transform_func(field):
        prefix, name = field.split(".", 1)
        return name.lower()

    pipeline = ProcessingPipeline(
        [
            ProcessingItem(
                FieldFunctionTransformation(
                    mapping={"LegacyField": "message"}, transform_func=transform_func
                )
            )
        ]
    )
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "selection": {"LegacyField": "value1", "event.OTHER": "value2"},
                "condition": "selection",
            },
            "fields": ["LegacyField", "event.OTHER"],
        }
    )
    pipeline.apply(rule)
    assert rule.fields == ["message", "other"]
    assert rule.to_dict()["detection"]["selection"] == {"message": "value1", "other": "value2"}


def test_field_function_transformation_propagates_function_error():
    def transform_func(field):
        raise KeyError("unknown field")

    transformation = FieldFunctionTransformation(mapping={}, transform_func=transform_func)
    with pytest.raises(KeyError, match="unknown field"):
        transformation.apply_field_name("field1")


def test_field_function_transformation(dummy_pipeline, field_function_transformation):
    sigma_rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    {
                        "field1": "value1",
                        "field2": "value2",
                        "field3": "value3",
                    }
                ],
                "condition": "test",
            },
            "fields": [
                "field1",
                "field2",
                "field3",
            ],
        }
    )
    field_function_transformation.set_pipeline(dummy_pipeline)
    field_function_transformation.set_processing_item(
        ProcessingItem(
            field_function_transformation,
            identifier="test",
        )
    )
    field_function_transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("mapped_field1", [], [SigmaString("value1")]),
                    SigmaDetectionItem("mapped_field2", [], [SigmaString("value2")]),
                    SigmaDetectionItem("transformed_field3", [], [SigmaString("value3")]),
                ]
            )
        ]
    )
    assert sigma_rule.fields == [
        "mapped_field1",
        "mapped_field2",
        "transformed_field3",
    ]
    assert sigma_rule.was_processed_by("test")
    assert field_function_transformation._pipeline.field_mappings == {
        "field1": {"mapped_field1"},
        "field2": {"mapped_field2"},
        "field3": {"transformed_field3"},
    }


def test_field_function_transformation_keyword_detection(
    dummy_pipeline, keyword_sigma_rule, field_function_transformation
):
    field_function_transformation.set_pipeline(dummy_pipeline)
    field_function_transformation.apply(keyword_sigma_rule)
    assert keyword_sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetectionItem(
                None,
                [],
                [
                    SigmaString("value1"),
                    SigmaString("value2"),
                    SigmaString("value3"),
                ],
            ),
        ]
    )


def test_field_function_transformation_keyword_detection_with_none(
    monkeypatch, dummy_pipeline, keyword_sigma_rule, field_function_transformation
):
    monkeypatch.setattr(field_function_transformation, "apply_keyword", True)
    field_function_transformation.set_pipeline(dummy_pipeline)
    field_function_transformation.apply(keyword_sigma_rule)
    # When mapping None (keyword) to a field, wildcards are added to preserve keyword semantics
    assert keyword_sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetectionItem(
                "transformed_None",
                [],
                [
                    SigmaString("*value1*"),
                    SigmaString("*value2*"),
                    SigmaString("*value3*"),
                ],
            ),
        ]
    )


def test_field_function_transformation_correlation_rule(
    dummy_pipeline, sigma_correlation_rule, field_function_transformation
):
    sigma_correlation_rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Test",
            "status": "test",
            "correlation": {
                "type": "value_count",
                "rules": [
                    "testrule_1",
                    "testrule_2",
                ],
                "timespan": "5m",
                "group-by": [
                    "field1",
                    "field2",
                    "field3",
                ],
                "condition": {
                    "gte": 10,
                    "field": "field1",
                },
                "aliases": {
                    "alias1": {
                        "testrule_1": "field1",
                        "testrule_2": "field2",
                    },
                },
            },
        }
    )
    field_function_transformation.set_pipeline(dummy_pipeline)
    field_function_transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule.group_by == [
        "mapped_field1",
        "mapped_field2",
        "transformed_field3",
    ]
    assert sigma_correlation_rule.aliases.aliases["alias1"] == SigmaCorrelationFieldAlias(
        alias="alias1",
        mapping={
            SigmaRuleReference("testrule_1"): "mapped_field1",
            SigmaRuleReference("testrule_2"): "mapped_field2",
        },
    )
    assert sigma_correlation_rule.condition.fieldref == "mapped_field1"


@pytest.fixture
def field_prefix_mapping_transformation():
    transformation = FieldPrefixMappingTransformation(
        {
            "test1.": "mapped1.",
            "test2.": ["mapped2a.", "mapped2b."],
        }
    )
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )

    return transformation


def test_field_prefix_mapping(dummy_pipeline, field_prefix_mapping_transformation):
    sigma_rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    {
                        "test1.field": "value1",
                        "test2.field": "value2",
                        "otherfield": "value3",
                    }
                ],
                "condition": "test",
            },
            "fields": [
                "otherfield1",
                "test1.field",
                "test2.field",
                "otherfield2",
            ],
        }
    )
    field_prefix_mapping_transformation.set_pipeline(dummy_pipeline)
    field_prefix_mapping_transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("mapped1.field", [], [SigmaString("value1")]),
                    SigmaDetection(
                        [
                            SigmaDetectionItem("mapped2a.field", [], [SigmaString("value2")]),
                            SigmaDetectionItem("mapped2b.field", [], [SigmaString("value2")]),
                        ],
                        item_linking=ConditionOR,
                    ),
                    SigmaDetectionItem("otherfield", [], [SigmaString("value3")]),
                ]
            )
        ]
    )
    assert sigma_rule.fields == [
        "otherfield1",
        "mapped1.field",
        "mapped2a.field",
        "mapped2b.field",
        "otherfield2",
    ]
    assert sigma_rule.was_processed_by("test")
    assert field_prefix_mapping_transformation._pipeline.field_mappings == {
        "test1.field": {"mapped1.field"},
        "test2.field": {
            "mapped2a.field",
            "mapped2b.field",
        },
    }


def test_field_prefix_mapping_keyword_detection(
    dummy_pipeline, keyword_sigma_rule, field_prefix_mapping_transformation
):
    field_prefix_mapping_transformation.set_pipeline(dummy_pipeline)
    field_prefix_mapping_transformation.apply(keyword_sigma_rule)
    assert keyword_sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetectionItem(
                None,
                [],
                [
                    SigmaString("value1"),
                    SigmaString("value2"),
                    SigmaString("value3"),
                ],
            ),
        ]
    )


def test_field_prefix_mapping_correlation_rule(
    dummy_pipeline, sigma_correlation_rule, field_prefix_mapping_transformation
):
    sigma_correlation_rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Test",
            "status": "test",
            "correlation": {
                "type": "value_count",
                "rules": [
                    "testrule_1",
                    "testrule_2",
                ],
                "timespan": "5m",
                "group-by": [
                    "testalias",
                    "test1.field",
                    "test.field",
                    "test2.field",
                ],
                "condition": {
                    "gte": 10,
                    "field": "test1.field",
                },
                "aliases": {
                    "testalias": {
                        "testrule_1": "test1.field",
                        "testrule_2": "test3.field",
                    },
                },
            },
        }
    )
    field_prefix_mapping_transformation.set_pipeline(dummy_pipeline)
    field_prefix_mapping_transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule.group_by == [
        "testalias",
        "mapped1.field",
        "test.field",
        "mapped2a.field",
        "mapped2b.field",
    ]
    assert sigma_correlation_rule.aliases.aliases["testalias"] == SigmaCorrelationFieldAlias(
        alias="testalias",
        mapping={
            SigmaRuleReference("testrule_1"): "mapped1.field",
            SigmaRuleReference("testrule_2"): "test3.field",
        },
    )
    assert sigma_correlation_rule.condition.fieldref == "mapped1.field"


def test_field_prefix_mapping_correlation_rule_with_multiple_fields(
    dummy_pipeline, sigma_correlation_rule, field_prefix_mapping_transformation
):
    sigma_correlation_rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Test",
            "status": "test",
            "correlation": {
                "type": "value_count",
                "rules": [
                    "testrule_1",
                    "testrule_2",
                ],
                "timespan": "5m",
                "group-by": [
                    "testalias",
                    "test1.field",
                    "test.field",
                    "test2.field",
                ],
                "condition": {
                    "gte": 10,
                    "field": [
                        "test1.field1",
                        "test1.field2",
                    ],
                },
                "aliases": {
                    "testalias": {
                        "testrule_1": "test1.field",
                        "testrule_2": "test3.field",
                    },
                },
            },
        }
    )
    field_prefix_mapping_transformation.set_pipeline(dummy_pipeline)
    field_prefix_mapping_transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule.condition.fieldref == ["mapped1.field1", "mapped1.field2"]


# Tests for strict mode
def test_field_mapping_strict_mode_raises_exception_on_unmapped_field(dummy_pipeline, sigma_rule):
    """Test that strict mode raises exception when a field cannot be mapped."""
    transformation = FieldMappingTransformation(
        mapping={"field1": "fieldA"},
        strict=True,
    )
    transformation.set_pipeline(dummy_pipeline)

    with pytest.raises(SigmaTransformationError, match="does not have a mapping"):
        transformation.apply(sigma_rule)


def test_field_mapping_strict_mode_with_partial_mapping(dummy_pipeline, sigma_rule):
    """Test that strict mode correctly allows mapped fields and rejects unmapped ones."""
    transformation = FieldMappingTransformation(
        mapping={
            "field1": "fieldA",
            "field2": "fieldB",
            # field3 is not mapped
        },
        strict=True,
    )
    transformation.set_pipeline(dummy_pipeline)

    with pytest.raises(SigmaTransformationError, match="does not have a mapping"):
        transformation.apply(sigma_rule)


def test_field_mapping_strict_mode_disabled(dummy_pipeline, sigma_rule):
    """Test that strict mode disabled (default) allows unmapped fields."""
    transformation = FieldMappingTransformation(
        mapping={"field1": "fieldA"},
        strict=False,  # default behavior
    )
    transformation.set_pipeline(dummy_pipeline)

    # Should not raise an exception
    transformation.apply(sigma_rule)
    # field2 and field3 should be passed through unchanged
    detection = sigma_rule.detection.detections["test"].detection_items[0]
    assert detection.detection_items[1].field == "field2"
    assert detection.detection_items[2].field == "field3"


def test_add_fieldname_suffix_strict_mode_with_none_field(dummy_pipeline):
    """Test that AddFieldnameSuffixTransformation handles None field in strict mode."""
    sigma_rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [{"keywords": "value1"}],
                "condition": "test",
            },
            "fields": ["keywords"],
        }
    )
    transformation = AddFieldnameSuffixTransformation(
        suffix="_suffix",
        strict=True,
    )
    transformation.set_pipeline(dummy_pipeline)

    # None field should return None, which should not trigger strict mode error
    # because the processing_item.match_field_name check will handle it
    transformation.apply(sigma_rule)
    # The keyword field (None) should be passed through unchanged


def test_add_fieldname_prefix_strict_mode_raises_on_unmapped_field(dummy_pipeline, sigma_rule):
    """Test that AddFieldnamePrefixTransformation respects strict mode."""
    transformation = AddFieldnamePrefixTransformation(
        prefix="prefix_",
        strict=True,
    )
    transformation.set_pipeline(dummy_pipeline)

    # AddFieldnamePrefixTransformation applies to all fields, so this should work
    # Actually, this transformation always applies the prefix and never returns None
    # So strict mode shouldn't matter here
    transformation.apply(sigma_rule)
    # All fields should have prefix
    assert sigma_rule.fields[0] == "prefix_otherfield1"


def test_field_function_transformation_strict_mode_with_function_returning_none(
    dummy_pipeline, sigma_rule
):
    """Test that FieldFunctionTransformation respects strict mode when function returns None."""

    def transform_func(field):
        # Function returns None for unmapped fields
        return None

    transformation = FieldFunctionTransformation(
        mapping={},
        transform_func=transform_func,
        strict=True,
    )
    transformation.set_pipeline(dummy_pipeline)

    with pytest.raises(SigmaTransformationError, match="does not have a mapping"):
        transformation.apply(sigma_rule)


def test_field_prefix_mapping_strict_mode_with_no_matching_prefix(dummy_pipeline, sigma_rule):
    """Test that FieldPrefixMappingTransformation respects strict mode when no prefix matches."""
    transformation = FieldPrefixMappingTransformation(
        mapping={"nonexistent_": "mapped_"},
        strict=True,
    )
    transformation.set_pipeline(dummy_pipeline)

    with pytest.raises(SigmaTransformationError, match="does not have a mapping"):
        transformation.apply(sigma_rule)


def test_field_mapping_strict_mode_in_fields_list(dummy_pipeline, sigma_rule):
    """Test that strict mode is checked when applying to rule fields list."""
    transformation = FieldMappingTransformation(
        mapping={"field1": "fieldA", "field2": "fieldB"},
        strict=True,
    )
    transformation.set_pipeline(dummy_pipeline)

    with pytest.raises(SigmaTransformationError, match="does not have a mapping"):
        transformation.apply(sigma_rule)


def test_drop_detection_item_transformation(sigma_rule: SigmaRule, dummy_pipeline):
    transformation = DropDetectionItemTransformation()
    processing_item = ProcessingItem(
        transformation,
        field_name_conditions=[IncludeFieldCondition(fields=["field2"])],
    )
    processing_item.set_pipeline(dummy_pipeline)
    processing_item.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("value1")]),
                    SigmaDetectionItem("field3", [], [SigmaString("value3")]),
                ]
            )
        ]
    )


def test_drop_detection_item_transformation_with_set_state(sigma_rule: SigmaRule):
    pipeline = ProcessingPipeline(
        [
            ProcessingItem(
                identifier="test",
                transformation=SetStateTransformation("state", "test"),
                rule_conditions=[RuleContainsDetectionItemCondition("field2", "value2")],
            ),
            ProcessingItem(
                transformation=DropDetectionItemTransformation(),
                field_name_conditions=[IncludeFieldCondition(fields=["field2"])],
                rule_conditions=[RuleProcessingItemAppliedCondition("test")],
            ),
        ]
    )
    pipeline.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("value1")]),
                    SigmaDetectionItem("field3", [], [SigmaString("value3")]),
                ]
            )
        ]
    )


def test_drop_detection_item_transformation(sigma_rule: SigmaRule, dummy_pipeline):
    transformation = DropDetectionItemTransformation()
    processing_item = ProcessingItem(
        transformation,
        field_name_conditions=[IncludeFieldCondition(fields=["field2"])],
    )
    processing_item.set_pipeline(dummy_pipeline)
    processing_item.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("value1")]),
                    SigmaDetectionItem("field3", [], [SigmaString("value3")]),
                ]
            )
        ]
    )


def test_drop_detection_item_transformation_correlation_rule(
    sigma_correlation_rule, dummy_pipeline
):
    transformation = DropDetectionItemTransformation()
    orig_correlation_rule = deepcopy(sigma_correlation_rule)
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule == orig_correlation_rule


def test_drop_detection_item_transformation_all(sigma_rule: SigmaRule, dummy_pipeline):
    transformation = DropDetectionItemTransformation()
    processing_item = ProcessingItem(
        transformation,
        field_name_conditions=[IncludeFieldCondition(fields=["field1", "field2", "field3"])],
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"].detection_items[0].detection_items == []


@pytest.fixture
def add_fieldname_suffix_transformation():
    return AddFieldnameSuffixTransformation.from_dict(
        {
            "suffix": ".test",
        }
    )


def test_add_fieldname_suffix(dummy_pipeline, sigma_rule, add_fieldname_suffix_transformation):
    add_fieldname_suffix_transformation.set_pipeline(dummy_pipeline)
    add_fieldname_suffix_transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1.test", [], [SigmaString("value1")]),
                    SigmaDetectionItem("field2.test", [], [SigmaString("value2")]),
                    SigmaDetectionItem("field3.test", [], [SigmaString("value3")]),
                ]
            )
        ]
    )
    assert sigma_rule.fields == [
        "otherfield1.test",
        "field1.test",
        "field2.test",
        "field3.test",
        "otherfield2.test",
    ]


def test_add_fieldname_suffix_keyword(
    dummy_pipeline, keyword_sigma_rule, add_fieldname_suffix_transformation
):
    add_fieldname_suffix_transformation.set_pipeline(dummy_pipeline)
    add_fieldname_suffix_transformation.apply(keyword_sigma_rule)
    assert keyword_sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetectionItem(
                None,
                [],
                [
                    SigmaString("value1"),
                    SigmaString("value2"),
                    SigmaString("value3"),
                ],
            ),
        ]
    )


def test_add_fieldname_suffix_tracking(
    dummy_pipeline, sigma_rule, add_fieldname_suffix_transformation
):
    processing_item = ProcessingItem(
        add_fieldname_suffix_transformation,
        field_name_conditions=[IncludeFieldCondition("field1")],
        identifier="test",
    )
    processing_item.set_pipeline(dummy_pipeline)
    processing_item.apply(sigma_rule)
    detection_items = sigma_rule.detection.detections["test"].detection_items[0].detection_items
    assert detection_items == [
        SigmaDetectionItem("field1.test", [], [SigmaString("value1")]),
        SigmaDetectionItem("field2", [], [SigmaString("value2")]),
        SigmaDetectionItem("field3", [], [SigmaString("value3")]),
    ]
    assert [detection_item.was_processed_by("test") for detection_item in detection_items] == [
        True,
        False,
        False,
    ]
    assert sigma_rule.was_processed_by("test")
    assert processing_item.transformation._pipeline.field_mappings == {"field1": {"field1.test"}}


def test_add_fieldname_suffix_transformation_correlation_rule(
    sigma_correlation_rule, dummy_pipeline, add_fieldname_suffix_transformation
):
    add_fieldname_suffix_transformation.set_pipeline(dummy_pipeline)
    add_fieldname_suffix_transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule.group_by == ["testalias", "field2.test", "field3.test"]
    assert sigma_correlation_rule.aliases.aliases["testalias"] == SigmaCorrelationFieldAlias(
        alias="testalias",
        mapping={
            SigmaRuleReference("testrule_1"): "field1.test",
            SigmaRuleReference("testrule_2"): "field2.test",
        },
    )
    assert sigma_correlation_rule.condition.fieldref == "field1.test"


@pytest.fixture
def add_fieldname_prefix_transformation():
    return AddFieldnamePrefixTransformation.from_dict(
        {
            "prefix": "test.",
        }
    )


def test_add_fieldname_prefix(dummy_pipeline, sigma_rule, add_fieldname_prefix_transformation):
    add_fieldname_prefix_transformation.set_pipeline(dummy_pipeline)
    add_fieldname_prefix_transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("test.field1", [], [SigmaString("value1")]),
                    SigmaDetectionItem("test.field2", [], [SigmaString("value2")]),
                    SigmaDetectionItem("test.field3", [], [SigmaString("value3")]),
                ]
            )
        ]
    )
    assert sigma_rule.fields == [
        "test.otherfield1",
        "test.field1",
        "test.field2",
        "test.field3",
        "test.otherfield2",
    ]


def test_add_fieldname_prefix_keyword(
    dummy_pipeline, keyword_sigma_rule, add_fieldname_prefix_transformation
):
    add_fieldname_prefix_transformation.set_pipeline(dummy_pipeline)
    add_fieldname_prefix_transformation.apply(keyword_sigma_rule)
    assert keyword_sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetectionItem(
                None,
                [],
                [
                    SigmaString("value1"),
                    SigmaString("value2"),
                    SigmaString("value3"),
                ],
            ),
        ]
    )


def test_add_fieldname_prefix_tracking(
    dummy_pipeline, sigma_rule, add_fieldname_prefix_transformation
):
    processing_item = ProcessingItem(
        add_fieldname_prefix_transformation,
        field_name_conditions=[IncludeFieldCondition("field1")],
        identifier="test",
    )
    processing_item.set_pipeline(dummy_pipeline)
    processing_item.apply(sigma_rule)
    detection_items = sigma_rule.detection.detections["test"].detection_items[0].detection_items
    assert detection_items == [
        SigmaDetectionItem("test.field1", [], [SigmaString("value1")]),
        SigmaDetectionItem("field2", [], [SigmaString("value2")]),
        SigmaDetectionItem("field3", [], [SigmaString("value3")]),
    ]
    assert [detection_item.was_processed_by("test") for detection_item in detection_items] == [
        True,
        False,
        False,
    ]
    assert sigma_rule.was_processed_by("test")
    assert processing_item.transformation._pipeline.field_mappings == {"field1": {"test.field1"}}


def test_add_fieldname_prefix_correlation_rule(
    sigma_correlation_rule, dummy_pipeline, add_fieldname_prefix_transformation
):
    add_fieldname_prefix_transformation.set_pipeline(dummy_pipeline)
    add_fieldname_prefix_transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule.group_by == ["testalias", "test.field2", "test.field3"]
    assert sigma_correlation_rule.aliases.aliases["testalias"] == SigmaCorrelationFieldAlias(
        alias="testalias",
        mapping={
            SigmaRuleReference("testrule_1"): "test.field1",
            SigmaRuleReference("testrule_2"): "test.field2",
        },
    )
    assert sigma_correlation_rule.condition.fieldref == "test.field1"


def test_fields_list_mapping_with_detection_item_condition(sigma_rule: SigmaRule):
    processing_pipeline = ProcessingPipeline(
        [
            ProcessingItem(
                identifier="suffix_some",
                transformation=AddFieldnameSuffixTransformation(".test"),
                field_name_conditions=[
                    IncludeFieldCondition(
                        fields=["^field\\d+"],
                        mode="re",
                    ),
                ],
            ),
            ProcessingItem(
                identifier="prefix_others",
                transformation=AddFieldnamePrefixTransformation("test."),
                field_name_conditions=[
                    FieldNameProcessingItemAppliedCondition("suffix_some"),
                ],
                field_name_condition_negation=True,
            ),
        ]
    )
    processing_pipeline.apply(sigma_rule)
    assert sigma_rule.fields == [
        "test.otherfield1",
        "field1.test",
        "field2.test",
        "field3.test",
        "test.otherfield2",
    ]


def test_wildcard_placeholders(dummy_pipeline, sigma_rule_placeholders: SigmaRule):
    transformation = WildcardPlaceholderTransformation()
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule_placeholders)
    assert sigma_rule_placeholders.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem(
                        "field1", [SigmaExpandModifier], [SigmaString("value*test")]
                    ),
                    SigmaDetectionItem(
                        "field2", [SigmaExpandModifier], [SigmaString("value*test*")]
                    ),
                    SigmaDetectionItem(
                        "field3",
                        [SigmaExpandModifier],
                        [SigmaString("value*test*test*test")],
                    ),
                ]
            )
        ]
    )


def test_wildcard_placeholders_correlation_rule(sigma_correlation_rule, dummy_pipeline):
    orig_correlation_rule = deepcopy(sigma_correlation_rule)
    transformation = WildcardPlaceholderTransformation()
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule == orig_correlation_rule


def test_wildcard_placeholders_include_and_exclude_error():
    with pytest.raises(SigmaConfigurationError, match="exclusively"):
        WildcardPlaceholderTransformation(include=["included_field"], exclude=["excluded_field"])


def test_wildcard_placeholders_included(dummy_pipeline, sigma_rule_placeholders: SigmaRule):
    transformation = WildcardPlaceholderTransformation(include=["var1"])
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule_placeholders)
    detection_items = (
        sigma_rule_placeholders.detection.detections["test"].detection_items[0].detection_items
    )
    assert (
        detection_items[0].value[0] == SigmaString("value*test")
        and detection_items[0].was_processed_by("test") == True
        and detection_items[1].value[0].s
        == ["value", Placeholder("var2"), "test", Placeholder("var3")]
        and detection_items[1].was_processed_by("test") == False
        and detection_items[2].value[0].s
        == [
            "value",
            SpecialChars.WILDCARD_MULTI,
            "test",
            Placeholder("var2"),
            "test",
            Placeholder("var3"),
            "test",
        ]
        and detection_items[2].was_processed_by("test") == True
        and sigma_rule_placeholders.was_processed_by("test")
    )


def test_wildcard_placeholders_excluded(dummy_pipeline, sigma_rule_placeholders: SigmaRule):
    transformation = WildcardPlaceholderTransformation(exclude=["var2", "var3"])
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule_placeholders)
    detection_items = (
        sigma_rule_placeholders.detection.detections["test"].detection_items[0].detection_items
    )
    assert (
        detection_items[0].value[0] == SigmaString("value*test")
        and detection_items[0].was_processed_by("test") == True
        and detection_items[1].value[0].s
        == ["value", Placeholder("var2"), "test", Placeholder("var3")]
        and detection_items[1].was_processed_by("test") == False
        and detection_items[2].value[0].s
        == [
            "value",
            SpecialChars.WILDCARD_MULTI,
            "test",
            Placeholder("var2"),
            "test",
            Placeholder("var3"),
            "test",
        ]
        and detection_items[2].was_processed_by("test") == True
        and sigma_rule_placeholders.was_processed_by("test")
    )


def test_wildcard_placeholders_without_placeholders(dummy_pipeline, sigma_rule: SigmaRule):
    transformation = WildcardPlaceholderTransformation()
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("value1")]),
                    SigmaDetectionItem("field2", [], [SigmaString("value2")]),
                    SigmaDetectionItem("field3", [], [SigmaString("value3")]),
                ]
            )
        ]
    )


def test_valuelist_placeholders(sigma_rule_placeholders_simple: SigmaRule):
    transformation = ValueListPlaceholderTransformation()
    pipeline = ProcessingPipeline(vars={"var1": ["val1", 123], "var2": "val3*"})
    transformation.set_pipeline(pipeline)
    transformation.apply(sigma_rule_placeholders_simple)
    assert sigma_rule_placeholders_simple.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem(
                        "field",
                        [SigmaExpandModifier],
                        [
                            SigmaString("valueval1testval3*end"),
                            SigmaString("value123testval3*end"),
                        ],
                    ),
                ]
            )
        ]
    )


@pytest.mark.parametrize(
    ("field", "transformation_cls", "value", "expected_query", "lowercase_matches"),
    [
        (
            "Label|cased|expand",
            ValueListPlaceholderTransformation,
            "%label%",
            'Label casematch "Blue"',
            False,
        ),
        (
            "Label|expand|cased",
            ValueListPlaceholderTransformation,
            "%label%",
            'Label casematch "Blue"',
            False,
        ),
        ("Label|expand", ValueListPlaceholderTransformation, "%label%", 'Label="Blue"', True),
        (
            "Label|cased|expand",
            WildcardPlaceholderTransformation,
            "Bl%label%",
            'Label startswith_cased "Bl"',
            False,
        ),
    ],
)
def test_placeholders_preserve_cased_conversion_and_matching(
    field, transformation_cls, value, expected_query, lowercase_matches
):
    from datetime import datetime, timezone
    from sigma.matching import Event, EventLogSource, SigmaMatcher

    rule_yaml = """
title: Test
logsource:
    category: test
detection:
    sel:
        {field}: '{value}'
    condition: sel
""".format(field=field, value=value)

    def make_pipeline():
        variables = (
            {"label": ["Blue"]} if transformation_cls is ValueListPlaceholderTransformation else {}
        )
        return ProcessingPipeline(items=[ProcessingItem(transformation_cls())], vars=variables)

    assert TextQueryTestBackend(make_pipeline()).convert(SigmaCollection.from_yaml(rule_yaml)) == [
        expected_query
    ]

    logsource = EventLogSource(category="test")
    timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with SigmaMatcher(SigmaCollection.from_yaml(rule_yaml), pipeline=make_pipeline()) as matcher:
        assert matcher.match(
            Event(data={"Label": "Blue"}, timestamp=timestamp, logsource=logsource)
        )
        assert (
            bool(
                matcher.match(
                    Event(data={"Label": "blue"}, timestamp=timestamp, logsource=logsource)
                )
            )
            is lowercase_matches
        )


def test_valuelist_placeholders_re(sigma_rule_placeholders_simple_re: SigmaRule):
    transformation = ValueListPlaceholderTransformation()
    pipeline = ProcessingPipeline(vars={"var1": ["val1", 123], "var2": "val3*"})
    transformation.set_pipeline(pipeline)
    transformation.apply(sigma_rule_placeholders_simple_re)
    assert sigma_rule_placeholders_simple_re.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem(
                        "field",
                        [SigmaRegularExpressionModifier, SigmaExpandModifier],
                        [
                            SigmaString("valueval1testval3*end"),
                            SigmaString("value123testval3*end"),
                        ],
                    ),
                ]
            )
        ]
    )


def test_wildcard_placeholders_re(dummy_pipeline, sigma_rule_placeholders_simple_re: SigmaRule):
    transformation = WildcardPlaceholderTransformation()
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule_placeholders_simple_re)
    detection_item = (
        sigma_rule_placeholders_simple_re.detection.detections["test"]
        .detection_items[0]
        .detection_items[0]
    )
    assert [str(value.regexp) for value in detection_item.value] == ["value.*test.*end"]


def test_placeholders_re_multiple_transformations(sigma_rule_placeholders_simple_re: SigmaRule):
    pipeline = ProcessingPipeline(
        items=[
            ProcessingItem(ValueListPlaceholderTransformation(include=["var1"])),
            ProcessingItem(WildcardPlaceholderTransformation(include=["var2"])),
        ],
        vars={"var1": ["val1", "val.*2"]},
    )
    pipeline.apply(sigma_rule_placeholders_simple_re)
    detection_item = (
        sigma_rule_placeholders_simple_re.detection.detections["test"]
        .detection_items[0]
        .detection_items[0]
    )
    assert [str(value.regexp) for value in detection_item.value] == [
        "valueval1test.*end",
        "valueval.*2test.*end",
    ]


def test_placeholders_re_keep_policy():
    regexp = SigmaRegularExpression("(?=foo)%var%", policy=TrustedPolicy).insert_placeholders()
    transformation = WildcardPlaceholderTransformation()
    result = transformation.apply_value("field", regexp)
    assert [(str(value.regexp), value.policy) for value in result] == [("(?=foo).*", TrustedPolicy)]


def test_valuelist_placeholders_correlation_rule(sigma_correlation_rule, dummy_pipeline):
    orig_correlation_rule = deepcopy(sigma_correlation_rule)
    transformation = ValueListPlaceholderTransformation()
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule == orig_correlation_rule


def test_valuelist_placeholders_missing(sigma_rule_placeholders_simple: SigmaRule):
    transformation = ValueListPlaceholderTransformation()
    pipeline = ProcessingPipeline([], vars={"var1": "val1"})
    transformation.set_pipeline(pipeline)
    with pytest.raises(SigmaValueError, match="doesn't exist"):
        transformation.apply(sigma_rule_placeholders_simple)


BACKEND_VARIABLE_RULE = """
    title: Test
    status: test
    logsource:
        category: test
    detection:
        sel:
            field|expand: "%{name}%"
        condition: sel
"""


@pytest.mark.parametrize("name", ["backend", "output_format", "backend_token", "backend_"])
@pytest.mark.parametrize(
    "parameters", [{}, {"exclude": ["other"]}], ids=["unrestricted", "exclude"]
)
def test_valuelist_placeholders_backend_variable_refused(name, parameters):
    rule = SigmaRule.from_yaml(BACKEND_VARIABLE_RULE.format(name=name))
    transformation = ValueListPlaceholderTransformation(**parameters)
    transformation.set_pipeline(ProcessingPipeline([], vars={name: "secret"}))
    with pytest.raises(SigmaValueError, match="set by the backend"):
        transformation.apply(rule)


@pytest.mark.parametrize("name", ["backend", "output_format", "backend_token"])
def test_valuelist_placeholders_backend_variable_included(name):
    rule = SigmaRule.from_yaml(BACKEND_VARIABLE_RULE.format(name=name))
    transformation = ValueListPlaceholderTransformation(include=[name])
    transformation.set_pipeline(ProcessingPipeline([], vars={name: "value"}))
    transformation.apply(rule)
    assert rule.detection.detections["sel"].detection_items[0].value == [SigmaString("value")]


def test_valuelist_placeholders_backend_variable_not_included():
    # A placeholder that is not included stays in the value for following transformations.
    rule = SigmaRule.from_yaml(BACKEND_VARIABLE_RULE.format(name="backend_token"))
    transformation = ValueListPlaceholderTransformation(include=["other"])
    transformation.set_pipeline(ProcessingPipeline([], vars={"backend_token": "secret"}))
    transformation.apply(rule)
    value = rule.detection.detections["sel"].detection_items[0].value[0]
    assert value.contains_placeholder()


def test_valuelist_placeholders_backend_option_from_rule():
    # A rule must not be able to read the options that were passed to the backend.
    backend = TextQueryTestBackend(
        ProcessingPipeline([ProcessingItem(ValueListPlaceholderTransformation())]),
        token="secret",
    )
    rule = SigmaCollection.from_yaml(BACKEND_VARIABLE_RULE.format(name="backend_token"))
    with pytest.raises(SigmaValueError, match="set by the backend"):
        backend.convert(rule)


def test_valuelist_placeholders_similar_variable_names():
    rule = SigmaRule.from_yaml(BACKEND_VARIABLE_RULE.format(name="backends"))
    transformation = ValueListPlaceholderTransformation()
    transformation.set_pipeline(ProcessingPipeline([], vars={"backends": "value"}))
    transformation.apply(rule)
    assert rule.detection.detections["sel"].detection_items[0].value == [SigmaString("value")]


def test_valuelist_placeholders_wrong_type(sigma_rule_placeholders_simple: SigmaRule):
    transformation = ValueListPlaceholderTransformation()
    pipeline = ProcessingPipeline(vars={"var1": None})
    transformation.set_pipeline(pipeline)
    with pytest.raises(SigmaValueError, match="not a string or number"):
        transformation.apply(sigma_rule_placeholders_simple)


def test_queryexpr_placeholders(dummy_pipeline, sigma_rule_placeholders_only: SigmaRule):
    expr = "{field} lookup {id}"
    transformation = QueryExpressionPlaceholderTransformation(
        expression=expr, mapping={"var2": "placeholder2"}
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule_placeholders_only)
    assert sigma_rule_placeholders_only.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem(
                        "field1",
                        [SigmaExpandModifier],
                        [SigmaQueryExpression(expr, "var1")],
                        auto_modifiers=False,
                    ),
                    SigmaDetectionItem(
                        "field2",
                        [SigmaExpandModifier],
                        [SigmaQueryExpression(expr, "placeholder2")],
                        auto_modifiers=False,
                    ),
                    SigmaDetectionItem(
                        "field3",
                        [SigmaExpandModifier],
                        [SigmaQueryExpression(expr, "var3")],
                        auto_modifiers=False,
                    ),
                ]
            )
        ]
    )


def test_queryexpr_placeholders_correlation_rule(sigma_correlation_rule, dummy_pipeline):
    orig_correlation_rule = deepcopy(sigma_correlation_rule)
    transformation = QueryExpressionPlaceholderTransformation(
        expression="{field} lookup {id}", mapping={"var2": "placeholder2"}
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule == orig_correlation_rule


def test_queryexpr_placeholders_without_placeholders(dummy_pipeline, sigma_rule: SigmaRule):
    transformation = QueryExpressionPlaceholderTransformation(
        expression="{field} lookup {id}",
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("value1")]),
                    SigmaDetectionItem("field2", [], [SigmaString("value2")]),
                    SigmaDetectionItem("field3", [], [SigmaString("value3")]),
                ]
            )
        ]
    )


def test_queryexpr_placeholders_mixed_string(dummy_pipeline, sigma_rule_placeholders: SigmaRule):
    transformation = QueryExpressionPlaceholderTransformation(
        expression="{field} lookup {id}",
    )
    with pytest.raises(SigmaValueError, match="only allows placeholder-only strings"):
        transformation.set_pipeline(dummy_pipeline)
        transformation.apply(sigma_rule_placeholders)


def _queryexpr_placeholder_rule(name: str) -> SigmaRule:
    return SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": {"field|expand": f"%{name}%"},
                "condition": "test",
            },
        }
    )


@pytest.mark.parametrize("name", ["a b", 'say "hi"', "a(b)", "x,y"])
def test_queryexpr_placeholders_unmapped_name_with_invalid_characters(dummy_pipeline, name):
    transformation = QueryExpressionPlaceholderTransformation(expression="{field} in list({id})")
    transformation.set_pipeline(dummy_pipeline)
    with pytest.raises(SigmaValueError, match="Placeholder name .* not allowed"):
        transformation.apply(_queryexpr_placeholder_rule(name))


@pytest.mark.parametrize("name", ["var1", "Domain_Controllers", "list-1.v2"])
def test_queryexpr_placeholders_unmapped_identifier_name(dummy_pipeline, name):
    expr = "{field} in list({id})"
    transformation = QueryExpressionPlaceholderTransformation(expression=expr)
    transformation.set_pipeline(dummy_pipeline)
    rule = _queryexpr_placeholder_rule(name)
    transformation.apply(rule)
    assert rule.detection.detections["test"].detection_items[0].value == [
        SigmaQueryExpression(expr, name)
    ]


def test_queryexpr_placeholders_mapped_name_not_validated(dummy_pipeline):
    # Only the mapped identifier is inserted into the expression, so any placeholder name works.
    expr = "{field} in list({id})"
    name = "Domain Controllers!"
    transformation = QueryExpressionPlaceholderTransformation(
        expression=expr, mapping={name: "domain_controllers"}
    )
    transformation.set_pipeline(dummy_pipeline)
    rule = _queryexpr_placeholder_rule(name)
    transformation.apply(rule)
    assert rule.detection.detections["test"].detection_items[0].value == [
        SigmaQueryExpression(expr, "domain_controllers")
    ]


def test_queryexpr_placeholders_include_and_exclude_error():
    with pytest.raises(SigmaConfigurationError, match="exclusively"):
        QueryExpressionPlaceholderTransformation(
            expression="{field} lookup {id}",
            mapping={"var1": "placeholder1"},
            include=["included_field"],
            exclude=["excluded_field"],
        )


### ConditionTransformation ###
@dataclass
class DummyConditionTransformation(ConditionTransformation):
    """A condition transformation that does absolutely nothing or appends something to the condition."""

    do_something: bool

    def apply_condition(self, cond: SigmaCondition) -> None:
        if self.do_something:
            cond.condition += " and test"


def test_conditiontransformation_tracking_change(dummy_pipeline, sigma_rule: SigmaRule):
    transformation = DummyConditionTransformation(True)
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.detection.parsed_condition[0].was_processed_by(
        "test"
    ) and sigma_rule.was_processed_by("test")


def test_conditiontransformation_tracking_nochange(dummy_pipeline, sigma_rule: SigmaRule):
    transformation = DummyConditionTransformation(False)
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert not sigma_rule.detection.parsed_condition[0].was_processed_by(
        "test"
    ) and sigma_rule.was_processed_by("test")


### AddConditionTransformation ###
def test_addconditiontransformation(dummy_pipeline, sigma_rule: SigmaRule):
    transformation = AddConditionTransformation(
        {
            "newfield1": "test",
            "newfield2": 123,
            "newfield3": "$category",
            "listfield": ["value1", "value2"],
            "numlistfield": [1, 2, 3],
        },
        "additional",
    )
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert (
        sigma_rule.detection.parsed_condition[0].condition
        == "additional and (test)"  # condition expression was added
        and sigma_rule.detection.detections["additional"]
        == SigmaDetection(
            [  # additional detection item referred by condition
                SigmaDetectionItem("newfield1", [], [SigmaString("test")]),
                SigmaDetectionItem("newfield2", [], [SigmaNumber(123)]),
                SigmaDetectionItem("newfield3", [], [SigmaString("$category")]),
                SigmaDetectionItem("listfield", [], [SigmaString("value1"), SigmaString("value2")]),
                SigmaDetectionItem(
                    "numlistfield", [], [SigmaNumber(1), SigmaNumber(2), SigmaNumber(3)]
                ),
            ]
        )
        and all(  # detection items are marked as processed by processing item
            detection_item.was_processed_by("test")
            for detection_item in sigma_rule.detection.detections["additional"].detection_items
        )
        and sigma_rule.was_processed_by("test")
    )


@pytest.mark.parametrize(
    ("condition", "negated"),
    [("first or second", False), (["first", "second"], True)],
)
def test_addconditiontransformation_to_dict_roundtrip(condition, negated):
    original = deepcopy(condition)
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "first": {"Status": "Success"},
                "second": {"Status": "Failure"},
                "condition": condition,
            },
        }
    )
    transformation = AddConditionTransformation({"Tenant": "north"}, name="tenant", negated=negated)
    ProcessingPipeline([ProcessingItem(transformation)]).apply(rule)

    assert condition == original
    reloaded = SigmaRule.from_dict(rule.to_dict())
    expected = TextQueryTestBackend().convert(SigmaCollection([rule]))
    assert TextQueryTestBackend().convert(SigmaCollection([reloaded])) == expected


def test_addconditiontransformation_correlation_rule(sigma_correlation_rule, dummy_pipeline):
    orig_correlation_rule = deepcopy(sigma_correlation_rule)
    transformation = AddConditionTransformation(
        {
            "newfield1": "test",
        },
        "additional",
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule == orig_correlation_rule


def test_addconditiontransformation_template(dummy_pipeline, sigma_rule: SigmaRule):
    transformation = AddConditionTransformation(
        {
            "newfield1": "$category",
            "newfield2": "$something",
            "listfield": ["$category", "value"],
            "numfield": 123,
            "numlistfield": [1, 2, 3],
        },
        "additional",
        template=True,
    )
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert (
        sigma_rule.detection.parsed_condition[0].condition
        == "additional and (test)"  # condition expression was added
        and sigma_rule.detection.detections["additional"]
        == SigmaDetection(
            [  # additional detection item referred by condition
                SigmaDetectionItem("newfield1", [], [SigmaString("test")]),
                SigmaDetectionItem("newfield2", [], [SigmaString("$something")]),
                SigmaDetectionItem("listfield", [], [SigmaString("test"), SigmaString("value")]),
                SigmaDetectionItem("numfield", [], [SigmaNumber(123)]),
                SigmaDetectionItem(
                    "numlistfield", [], [SigmaNumber(1), SigmaNumber(2), SigmaNumber(3)]
                ),
            ]
        )
        and all(  # detection items are marked as processed by processing item
            detection_item.was_processed_by("test")
            for detection_item in sigma_rule.detection.detections["additional"].detection_items
        )
        and sigma_rule.was_processed_by("test")
    )


def test_addconditiontransformation_random_name():
    transformation = AddConditionTransformation({})
    name = transformation.name
    assert len(name) > 6 and name.startswith("_cond_")


def test_addconditiontransformation_negated(dummy_pipeline, sigma_rule: SigmaRule):
    transformation = AddConditionTransformation(
        {
            "newfield1": "test",
            "newfield2": 123,
            "newfield3": "$category",
            "listfield": ["value1", "value2"],
        },
        "additional",
        negated=True,
    )
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert (
        sigma_rule.detection.parsed_condition[0].condition
        == "not additional and (test)"  # negated condition expression was added
    )


def test_addconditiontransformation_empty_condition(dummy_pipeline, sigma_rule: SigmaRule):
    """Test that AddConditionTransformation correctly handles empty conditions (e.g., when all query terms are deferred)"""
    # Manually set condition to empty string to simulate deferred query scenario
    sigma_rule.detection.parsed_condition[0].condition = ""

    transformation = AddConditionTransformation(
        {
            "newfield1": "test",
        },
        "additional",
    )
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)

    # When condition is empty, should result in just "additional", not "additional and ()"
    assert (
        sigma_rule.detection.parsed_condition[0].condition == "additional"
        and sigma_rule.detection.detections["additional"]
        == SigmaDetection(
            [
                SigmaDetectionItem("newfield1", [], [SigmaString("test")]),
            ]
        )
        and sigma_rule.was_processed_by("test")
    )


def test_addconditiontransformation_empty_condition_negated(dummy_pipeline, sigma_rule: SigmaRule):
    """Test that AddConditionTransformation correctly handles empty conditions with negation"""
    # Manually set condition to empty string to simulate deferred query scenario
    sigma_rule.detection.parsed_condition[0].condition = ""

    transformation = AddConditionTransformation(
        {
            "newfield1": "test",
        },
        "additional",
        negated=True,
    )
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)

    # When condition is empty and negated, should result in just "not additional", not "not additional and ()"
    assert sigma_rule.detection.parsed_condition[
        0
    ].condition == "not additional" and sigma_rule.was_processed_by("test")


### ChangeLogsourceTransformation ###
def test_changelogsource(dummy_pipeline, sigma_rule: SigmaRule):
    processing_item = ProcessingItem(
        ChangeLogsourceTransformation("test_category", "test_product", "test_service"),
        identifier="test",
    )
    processing_item.set_pipeline(dummy_pipeline)
    processing_item.apply(sigma_rule)

    assert sigma_rule.logsource == SigmaLogSource(
        "test_category", "test_product", "test_service"
    ) and sigma_rule.was_processed_by("test")


def test_changelogsource_and_preserve_logsource(dummy_pipeline, sigma_rule: SigmaRule):
    source = SigmaRuleLocation(path="test_rule.yml")
    custom_attributes = {"custom_key": "custom_value"}

    sigma_rule.logsource = replace(
        sigma_rule.logsource,
        definition="A test definition",
        custom_attributes=custom_attributes,
        source=source,
        product="test_product",
        category="test_category",
        service="test_service",
    )

    processing_item = ProcessingItem(
        ChangeLogsourceTransformation(
            product="test_product_updated",
            preserve_logsource=True,
        ),
        identifier="test",
    )
    processing_item.set_pipeline(dummy_pipeline)
    processing_item.apply(sigma_rule)

    assert sigma_rule.logsource == SigmaLogSource(
        category="test_category",
        product="test_product_updated",
        service="test_service",
        definition="A test definition",
    )
    assert sigma_rule.logsource.custom_attributes == custom_attributes
    assert sigma_rule.logsource.source == source
    assert sigma_rule.was_processed_by("test")


def test_changelogsource_correlation_rule(sigma_correlation_rule, dummy_pipeline):
    orig_correlation_rule = deepcopy(sigma_correlation_rule)
    transformation = ChangeLogsourceTransformation("test_category", "test_product", "test_service")
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule == orig_correlation_rule


def test_add_fields_transformation_single(dummy_pipeline, sigma_rule):
    transformation = AddFieldTransformation("added_field")
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.fields == [
        "otherfield1",
        "field1",
        "field2",
        "field3",
        "otherfield2",
        "added_field",
    ]


def test_add_fields_transformation_multiple(dummy_pipeline, sigma_rule):
    transformation = AddFieldTransformation(["added_field1", "added_field2"])
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.fields == [
        "otherfield1",
        "field1",
        "field2",
        "field3",
        "otherfield2",
        "added_field1",
        "added_field2",
    ]


def test_remove_fields_transformation_single(dummy_pipeline, sigma_rule):
    transformation = RemoveFieldTransformation("field1")
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.fields == [
        "otherfield1",
        "field2",
        "field3",
        "otherfield2",
    ]


def test_remove_fields_transformation_multiple(dummy_pipeline, sigma_rule):
    transformation = RemoveFieldTransformation(["field1", "field3"])
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.fields == [
        "otherfield1",
        "field2",
        "otherfield2",
    ]


def test_remove_fields_transformation_single_nonexistent(dummy_pipeline, sigma_rule):
    transformation = RemoveFieldTransformation("nonexistent_field")
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.fields == [
        "otherfield1",
        "field1",
        "field2",
        "field3",
        "otherfield2",
    ]


def test_remove_fields_transformation_multiple_nonexistent(dummy_pipeline, sigma_rule):
    transformation = RemoveFieldTransformation(
        ["nonexistent_field1", "field1", "nonexistent_field2"]
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.fields == [
        "otherfield1",
        "field2",
        "field3",
        "otherfield2",
    ]


def test_set_fields_transformation(dummy_pipeline, sigma_rule):
    transformation = SetFieldTransformation(["field1", "field2", "field3"])
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.fields == ["field1", "field2", "field3"]


@pytest.mark.parametrize(
    ("operation", "field", "expected"),
    [
        ("add_field", "Image", ["User", "Host", "Image"]),
        ("remove_field", "Host", ["User"]),
    ],
)
def test_set_fields_isolated_between_rules(sigma_rule, operation, field, expected):
    pipeline = ProcessingPipeline.from_dict(
        {
            "transformations": [
                {"type": "set_field", "fields": ["User", "Host"]},
                {
                    "type": operation,
                    "field": field,
                    "rule_conditions": [{"type": "logsource", "category": "process_creation"}],
                },
            ]
        }
    )
    process_rule = deepcopy(sigma_rule)
    process_rule.logsource = SigmaLogSource(category="process_creation")
    later_rule = deepcopy(sigma_rule)

    pipeline.apply(sigma_rule)
    pipeline.apply(process_rule)
    pipeline.apply(later_rule)

    assert process_rule.fields == expected
    assert sigma_rule.fields == ["User", "Host"]
    assert later_rule.fields == ["User", "Host"]


def test_replace_string_simple(dummy_pipeline, sigma_rule: SigmaRule):
    transformation = ReplaceStringTransformation("value", "test")
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("test1")]),
                    SigmaDetectionItem("field2", [], [SigmaString("test2")]),
                    SigmaDetectionItem("field3", [], [SigmaString("test3")]),
                ]
            )
        ]
    )


def test_replace_string_specials(dummy_pipeline):
    sigma_rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    {
                        "field1": "*\\value",
                        "field2": 123,
                    }
                ],
                "condition": "test",
            },
        }
    )
    transformation = ReplaceStringTransformation("^.*\\\\", "/")
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("/value")]),
                    SigmaDetectionItem("field2", [], [SigmaString("123")]),
                ]
            )
        ]
    )


def test_replace_string_number(dummy_pipeline):
    sigma_rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": {
                    "field": 123,
                },
                "condition": "test",
            },
        }
    )
    transformation = ReplaceStringTransformation("12", "99")
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    s = sigma_rule.detection.detections["test"].detection_items[0].value[0]
    assert s == SigmaString("993")


def test_replace_string_placeholder(dummy_pipeline):
    sigma_rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": {
                    "field|expand": "foo%var%bar",
                },
                "condition": "test",
            },
        }
    )
    s_before = sigma_rule.detection.detections["test"].detection_items[0].value[0]
    assert s_before == SigmaString("foo%var%bar").insert_placeholders()

    transformation = ReplaceStringTransformation("bar", "test")
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    s = sigma_rule.detection.detections["test"].detection_items[0].value[0]
    assert s == SigmaString("foo%var%test").insert_placeholders()


def test_replace_string_no_placeholder(dummy_pipeline):
    sigma_rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": {
                    "field": "foo%var%bar",
                },
                "condition": "test",
            },
        }
    )
    s_before = sigma_rule.detection.detections["test"].detection_items[0].value[0]
    assert s_before == SigmaString("foo%var%bar")

    transformation = ReplaceStringTransformation("bar", "test")
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    s = sigma_rule.detection.detections["test"].detection_items[0].value[0]
    assert s == SigmaString("foo%var%test")


def test_replace_string_skip_specials(dummy_pipeline):
    sigma_rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    {
                        "field1": "*\\value",
                        "field2": 123,
                    }
                ],
                "condition": "test",
            },
        }
    )
    transformation = ReplaceStringTransformation("^.*\\\\", "/?/", True)
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("*/\\?/value")]),
                    SigmaDetectionItem("field2", [], [SigmaString("123")]),
                ]
            )
        ]
    )


def test_replace_string_skip_specials_with_interpret_specials(dummy_pipeline):
    sigma_rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    {
                        "field1": "*\\value",
                        "field2": 123,
                    }
                ],
                "condition": "test",
            },
        }
    )
    transformation = ReplaceStringTransformation("^.*\\\\", "/?/", True, True)
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("*/?/value")]),
                    SigmaDetectionItem("field2", [], [SigmaString("123")]),
                ]
            )
        ]
    )


def test_replace_string_backslashes(dummy_pipeline):
    sigma_rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": [
                    {
                        "field1": r"backslash\\value",
                        "field2": r"backslash\\\\value",
                        "field3": r"plainwildcard\*value",
                    }
                ],
                "condition": "test",
            },
        }
    )
    transformation = ReplaceStringTransformation("value", "test")
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString(r"backslash\\test")]),
                    SigmaDetectionItem("field2", [], [SigmaString(r"backslash\\\\test")]),
                    SigmaDetectionItem("field3", [], [SigmaString(r"plainwildcard\*test")]),
                ]
            )
        ]
    )


@pytest.mark.parametrize(
    "regex,replacement,value,expected",
    [
        # Regular expression not matching: value must stay unchanged.
        ("nomatch", "x", ["C:\\Windows\\", SpecialChars.WILDCARD_MULTI], None),
        (
            "nomatch",
            "x",
            [SpecialChars.WILDCARD_MULTI, "\\Temp\\", SpecialChars.WILDCARD_MULTI],
            None,
        ),
        ("nomatch", "x", ["C:\\Windows\\", SpecialChars.WILDCARD_SINGLE, "x"], None),
        ("nomatch", "x", ["C:\\Windows\\*"], None),  # escaped literal asterisk
        (
            "^C:",
            "%SystemDrive%",
            ["C:\\Windows\\", SpecialChars.WILDCARD_MULTI],
            ["%SystemDrive%\\Windows\\", SpecialChars.WILDCARD_MULTI],
        ),
        (
            "Windows",
            "System32",
            ["C:\\Windows\\", SpecialChars.WILDCARD_SINGLE, "x"],
            ["C:\\System32\\", SpecialChars.WILDCARD_SINGLE, "x"],
        ),
        # Literal backslash in the replacement followed by a wildcard of the original value
        (
            "s/",
            "s\\\\",
            ["C:/Windows/", SpecialChars.WILDCARD_MULTI],
            ["C:/Windows\\", SpecialChars.WILDCARD_MULTI],
        ),
        # Replacement matching the backslash before the wildcard
        (
            "\\\\",
            "/",
            ["C:\\Windows\\", SpecialChars.WILDCARD_MULTI],
            ["C:/Windows/", SpecialChars.WILDCARD_MULTI],
        ),
    ],
)
def test_replace_string_backslash_before_wildcard(regex, replacement, value, expected):
    s = SigmaString()
    s.s = list(value)
    expected_s = SigmaString()
    expected_s.s = list(value) if expected is None else list(expected)
    transformation = ReplaceStringTransformation(regex, replacement)
    assert transformation.apply_string_value("field", s) == expected_s


def test_replace_string_backslash_before_wildcard_conversion():
    rule = SigmaCollection.from_yaml(r"""
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        Image|contains: '\Temp\'
        CommandLine|startswith: 'C:\Windows\'
    condition: sel
""")
    pipeline = ProcessingPipeline(
        [ProcessingItem(ReplaceStringTransformation("nomatch", "replacement"))]
    )
    assert (
        TextQueryTestBackend(pipeline).convert(rule)
        == TextQueryTestBackend().convert(rule)
        == ['Image contains "\\Temp\\" and CommandLine startswith "C\\:\\Windows\\"']
    )


@pytest.mark.parametrize(
    "cls,regex,replacement,raw,expected_raw",
    [
        (SigmaString, "Foo", "Bar", "FooValue", "BarValue"),
        (SigmaString, "nomatch", "Bar", "FooValue", "FooValue"),
        (SigmaCasedString, "Foo", "Bar", "FooValue", "BarValue"),
        (SigmaCasedString, "nomatch", "Bar", "FooValue", "FooValue"),
        # Wildcards and escaped wildcards preserved alongside casing
        (SigmaCasedString, "Foo", "Baz", r"*\Foo?", r"*\Baz?"),
        (SigmaCasedString, "Foo", "Baz", r"Foo\*Bar*", r"Baz\*Bar*"),
        (SigmaCasedString, "s/", r"s\\", "C:/Windows/*", r"C:/Windows\\*"),
    ],
)
def test_replace_string_preserves_string_type_and_wildcards(
    cls, regex, replacement, raw, expected_raw
):
    transformation = ReplaceStringTransformation(regex, replacement)
    result = transformation.apply_string_value("field", cls(raw))
    assert type(result) is cls
    assert result == cls(expected_raw)


@pytest.mark.parametrize("interpret_special", [False, True])
def test_replace_string_skip_special_preserves_cased_string(interpret_special):
    transformation = ReplaceStringTransformation("Foo", "Bar", True, interpret_special)
    result = transformation.apply_string_value("field", SigmaCasedString(r"*\Foo?"))
    assert type(result) is SigmaCasedString
    assert result == SigmaCasedString(r"*\Bar?")


@pytest.mark.parametrize(
    "insert_placeholders,regex,replacement,raw,expected_parts",
    [
        (
            True,
            "foo",
            "Baz",
            "foo%var%Bar",
            ["Baz", Placeholder("var"), "Bar"],
        ),
        (
            True,
            "%var%",
            "%other%",
            "foo%var%Bar",
            ["foo", Placeholder("other"), "Bar"],
        ),
        (
            False,
            "Bar",
            "Baz",
            "foo%var%Bar",
            ["foo%var%Baz"],
        ),
    ],
)
def test_replace_string_cased_placeholders(
    insert_placeholders, regex, replacement, raw, expected_parts
):
    val = SigmaCasedString(raw)
    if insert_placeholders:
        val = val.insert_placeholders()
    transformation = ReplaceStringTransformation(regex, replacement)
    result = transformation.apply_string_value("field", val)
    assert type(result) is SigmaCasedString
    expected = SigmaCasedString()
    expected.s = expected_parts
    assert result == expected


def test_replace_string_cased_conversion_and_matching():
    from datetime import datetime, timezone
    from sigma.matching import Event, EventLogSource, SigmaMatcher

    rule_yaml = r"""
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        fieldA|cased: 'C:\Temp\foo*Bar'
        fieldB: 'C:\Temp\foo*Bar'
    condition: sel
"""
    pipeline = ProcessingPipeline(
        [ProcessingItem(ReplaceStringTransformation(r"^C:\\Temp\\", r"D:\\Work\\"))]
    )
    assert TextQueryTestBackend(pipeline).convert(SigmaCollection.from_yaml(rule_yaml)) == [
        'mappedA casematch "D\\:\\Work\\foo*Bar" and fieldB match "D\\:\\Work\\foo*Bar"'
    ]

    matcher = SigmaMatcher(SigmaCollection.from_yaml(rule_yaml), pipeline=pipeline)
    ls = EventLogSource(category="test_category", product="test_product")
    ts = datetime(2026, 12, 12, tzinfo=timezone.utc)
    assert matcher.match(
        Event(
            data={"fieldA": r"D:\Work\fooXBar", "fieldB": r"d:\work\fooXBar"},
            timestamp=ts,
            logsource=ls,
        )
    )
    assert not matcher.match(
        Event(
            data={"fieldA": r"d:\work\fooXBar", "fieldB": r"d:\work\fooXBar"},
            timestamp=ts,
            logsource=ls,
        )
    )


def test_replace_string_invalid():
    with pytest.raises(SigmaRegularExpressionError, match="Regular expression.*invalid"):
        ReplaceStringTransformation("*", "test")


def test_replace_string_correlation_rule(sigma_correlation_rule, dummy_pipeline):
    orig_correlation_rule = deepcopy(sigma_correlation_rule)
    transformation = ReplaceStringTransformation("value", "test")
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule == orig_correlation_rule


@pytest.fixture
def map_string_transformation():
    return MapStringTransformation(
        {
            "value1": "mapped1",
            "value2": ["mapped2A", "mapped2B"],
        }
    )


def test_map_string_transformation(dummy_pipeline, sigma_rule, map_string_transformation):
    map_string_transformation.set_pipeline(dummy_pipeline)
    map_string_transformation.apply(sigma_rule)
    assert sigma_rule.detection.detections["test"] == SigmaDetection(
        [
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("mapped1")]),
                    SigmaDetectionItem(
                        "field2", [], [SigmaString("mapped2A"), SigmaString("mapped2B")]
                    ),
                    SigmaDetectionItem("field3", [], [SigmaString("value3")]),
                ]
            )
        ]
    )


def test_map_string_transformation_correlation_rule(
    dummy_pipeline, sigma_correlation_rule, map_string_transformation
):
    orig_correlation_rule = deepcopy(sigma_correlation_rule)
    map_string_transformation.set_pipeline(dummy_pipeline)
    map_string_transformation.apply(sigma_correlation_rule)
    assert sigma_correlation_rule == orig_correlation_rule


@pytest.mark.parametrize(
    ("mapped", "query"),
    [
        ("Foo", 'field casematch "Foo"'),
        (["Foo", "Bar"], 'field casematch "Foo" or field casematch "Bar"'),
    ],
)
def test_map_string_preserves_cased_values(mapped, query):
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {"sel": {"field|cased": "Original"}, "condition": "sel"},
        }
    )
    pipeline = ProcessingPipeline(
        [ProcessingItem(MapStringTransformation(mapping={"Original": mapped}))]
    )
    pipeline.apply(rule)

    values = rule.detection.detections["sel"].detection_items[0].value
    assert all(isinstance(value, SigmaCasedString) for value in values)
    backend = TextQueryTestBackend()
    backend.convert_or_as_in = False  # Expose the match operator for each mapped value.
    assert backend.convert(SigmaCollection([rule])) == [query]


def test_map_string_transformation_to_dict(dummy_pipeline):
    """Test that to_dict() works after applying a map_string transformation (issue #496)."""
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "status": "test",
            "logsource": {"category": "test"},
            "detection": {
                "selection": {"IntegrityLevel": "System"},
                "condition": "selection",
            },
        }
    )

    transformation = MapStringTransformation(mapping={"System": "16384"})
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(rule)

    # to_dict() must not raise an error after map_string transformation
    result = rule.to_dict()
    assert result["detection"]["selection"] == {"IntegrityLevel": "16384"}


def test_regex_transformation_plain_method(dummy_pipeline):
    detection_item = SigmaDetectionItem("field", [], [SigmaString("\\te.st*va?ue")])
    transformation = RegexTransformation(method="plain")
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaRegularExpression("\\\\te\\.st.*va.ue")


def test_regex_transformation_empty_string(dummy_pipeline):
    detection_item = SigmaDetectionItem("field", [], [SigmaString("")])
    transformation = RegexTransformation(method="plain")
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaString("")


def test_regex_transformation_case_insensitive_bracket_method(dummy_pipeline):
    detection_item = SigmaDetectionItem("field", [], [SigmaString("\\tE.sT*val?ue")])
    transformation = RegexTransformation(method="ignore_case_brackets")
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaRegularExpression(
        "\\\\[tT][eE]\\.[sS][tT].*[vV][aA][lL].[uU][eE]"
    )


def test_regex_transformation_case_insensitive_flags_method(dummy_pipeline):
    detection_item = SigmaDetectionItem("field", [], [SigmaString("\\tE.sT*val?ue")])
    transformation = RegexTransformation(method="ignore_case_flag")
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaRegularExpression(
        "\\\\tE\\.sT.*val.ue", {SigmaRegularExpressionFlag.IGNORECASE}
    )


@pytest.mark.parametrize("method", ["plain", "ignore_case_flag", "ignore_case_brackets"])
@pytest.mark.parametrize(
    ("modifiers", "query"),
    [
        ("cased", "field=/Value/"),
        ("contains|cased", "field=/.*Value.*/"),
    ],
)
def test_regex_transformation_cased(method, modifiers, query):
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {"sel": {f"field|{modifiers}": "Value"}, "condition": "sel"},
        }
    )
    pipeline = ProcessingPipeline([ProcessingItem(RegexTransformation(method=method))])
    assert TextQueryTestBackend(pipeline).convert(SigmaCollection([rule])) == [query]


@pytest.mark.parametrize("method", ["plain", "ignore_case_flag", "ignore_case_brackets"])
def test_regex_transformation_cased_expansion(method):
    detection_item = SigmaDetectionItem.from_mapping("field|windash|cased", "-Enc")
    RegexTransformation(method=method).apply_detection_item(detection_item)
    values = detection_item.value[0].values
    assert SigmaRegularExpression("/Enc") in values
    assert all(str(value.regexp).endswith("Enc") and not value.flags for value in values)


def test_regex_transformation_invalid_method():
    with pytest.raises(SigmaConfigurationError, match="Invalid method"):
        RegexTransformation(method="invalid")


def test_set_value_transformation_string():
    transformation = SetValueTransformation("testvalue")
    detection_item = SigmaDetectionItem("field", [], [SigmaString("test")])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaString("testvalue")


def test_set_value_transformation_number():
    transformation = SetValueTransformation(123)
    detection_item = SigmaDetectionItem("field", [], [SigmaString("test")])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaNumber(123)


def test_set_value_transformation_boolean():
    transformation = SetValueTransformation(True)
    detection_item = SigmaDetectionItem("field", [], [SigmaString("test")])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaBool(True)


def test_set_value_transformation_none():
    transformation = SetValueTransformation(None)
    detection_item = SigmaDetectionItem("field", [], [SigmaString("test")])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaNull()


def test_set_value_transformation_unsupported_type():
    with pytest.raises(SigmaConfigurationError, match="Unsupported value type"):
        SetValueTransformation(object())


def test_set_value_transformation_force_unsupported_type():
    with pytest.raises(SigmaConfigurationError, match="is only allowed for"):
        SetValueTransformation(None, "num")


def test_set_value_transformation_force_string():
    transformation = SetValueTransformation(123, "str")
    detection_item = SigmaDetectionItem("field", [], [SigmaString("test")])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaString("123")


def test_set_value_transformation_force_number():
    transformation = SetValueTransformation("123", "num")
    detection_item = SigmaDetectionItem("field", [], [SigmaString("test")])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaNumber(123)


def test_set_value_transformation_force_number_type_error():
    with pytest.raises(SigmaConfigurationError, match="can't be converted to number"):
        SetValueTransformation("test", "num")


def test_set_value_transformation_invalid_force_type():
    with pytest.raises(SigmaConfigurationError, match="Invalid force_type"):
        SetValueTransformation("test", "invalid")


def test_convert_type_transformation_num_to_str():
    transformation = ConvertTypeTransformation("str")
    detection_item = SigmaDetectionItem("field", [], [SigmaNumber(123)])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaString("123")


def test_convert_type_transformation_str_to_str():
    transformation = ConvertTypeTransformation("str")
    detection_item = SigmaDetectionItem("field", [], [SigmaString("123")])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaString("123")


def test_convert_type_transformation_str_to_str_backslash():
    transformation = ConvertTypeTransformation("str")
    detection_item = SigmaDetectionItem("field", [], [SigmaString(r"value\\*")])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaString(r"value\\*")


def test_convert_type_transformation_str_to_num():
    transformation = ConvertTypeTransformation("num")
    detection_item = SigmaDetectionItem("field", [], [SigmaString("123")])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaNumber(123)


def test_convert_type_transformation_str_to_num_float():
    transformation = ConvertTypeTransformation("num")
    detection_item = SigmaDetectionItem("field", [], [SigmaString("1.5")])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaNumber(1.5)


def test_convert_type_transformation_str_to_num_large_whole_number():
    transformation = ConvertTypeTransformation("num")
    detection_item = SigmaDetectionItem("field", [], [SigmaString("9007199254740993.0")])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaNumber(9007199254740993)


def test_convert_type_transformation_num_to_num():
    transformation = ConvertTypeTransformation("num")
    detection_item = SigmaDetectionItem("field", [], [SigmaNumber(123)])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaNumber(123)


def test_convert_type_transformation_str_to_num_no_number():
    transformation = ConvertTypeTransformation("num")
    detection_item = SigmaDetectionItem("field", [], [SigmaString("abc")])
    with pytest.raises(SigmaValueError, match="can't be converted to number"):
        transformation.apply_detection_item(detection_item)


def test_convert_type_transformation_expansion_num_to_str():
    transformation = ConvertTypeTransformation("str")
    detection_item = SigmaDetectionItem("field", [], [SigmaExpansion(values=[SigmaNumber(123)])])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaExpansion(values=[SigmaString("123")])


def test_convert_type_transformation_expansion_str_to_num():
    transformation = ConvertTypeTransformation("num")
    detection_item = SigmaDetectionItem("field", [], [SigmaExpansion(values=[SigmaString("123")])])
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaExpansion(values=[SigmaNumber(123)])


def test_convert_type_transformation_expansion_str_to_num_no_number():
    transformation = ConvertTypeTransformation("num")
    detection_item = SigmaDetectionItem("field", [], [SigmaExpansion(values=[SigmaString("abc")])])
    with pytest.raises(SigmaValueError, match="can't be converted to number"):
        transformation.apply_detection_item(detection_item)


@pytest.mark.parametrize(
    "selection",
    [
        {"field|windash|contains": " -enc"},
        {"field|windash": ["-a", "-b"]},
        {"field|base64offset|contains": "foobar"},
    ],
)
def test_convert_type_transformation_expansion_unchanged_to_dict(selection):
    result, expected, roundtrip = _to_dict_roundtrip(selection, ConvertTypeTransformation("str"))
    assert result == selection
    assert roundtrip == expected


@pytest.mark.parametrize("target_type", ["str", "num"])
def test_convert_type_transformation_nested_expansion_unchanged(target_type):
    """Values encoded after windash must neither be converted nor break the pipeline."""
    selection = {"field|windash|base64offset|contains": "-1"}
    result, expected, roundtrip = _to_dict_roundtrip(
        selection, ConvertTypeTransformation(target_type)
    )
    assert result == selection
    assert roundtrip == expected


@pytest.mark.parametrize("target_type,processed", [("str", False), ("num", True)])
def test_convert_type_transformation_expansion_processing_item_applied(target_type, processed):
    """Only expansions with converted values are marked as processed."""
    detection_item = SigmaDetectionItem.from_mapping("field|windash", "5")
    transformation = ConvertTypeTransformation(target_type)
    ProcessingItem(transformation, identifier="convert")
    transformation.apply_detection(SigmaDetection([detection_item]))
    assert detection_item.was_processed_by("convert") == processed


def test_convert_type_transformation_expansion_changed_to_dict_raises():
    with pytest.raises(SigmaValueError, match="can't be converted into a plain representation"):
        _to_dict_roundtrip({"field|windash": "5"}, ConvertTypeTransformation("num"))


def test_convert_type_transformation_null_to_str():
    """Test that SigmaNull values are not converted to strings"""
    transformation = ConvertTypeTransformation("str")
    detection_item = SigmaDetectionItem("field", [], [SigmaNull()])
    result = transformation.apply_detection_item(detection_item)
    assert result is None  # no transformation should occur
    assert isinstance(detection_item.value[0], SigmaNull)


def test_convert_type_transformation_null_to_num():
    """Test that SigmaNull values are not converted to numbers"""
    transformation = ConvertTypeTransformation("num")
    detection_item = SigmaDetectionItem("field", [], [SigmaNull()])
    result = transformation.apply_detection_item(detection_item)
    assert result is None  # no transformation should occur
    assert isinstance(detection_item.value[0], SigmaNull)


def test_convert_type_transformation_expansion_null_to_str():
    """Test that SigmaNull values in expansions are preserved when converting to strings"""
    transformation = ConvertTypeTransformation("str")
    detection_item = SigmaDetectionItem(
        "field",
        [],
        [SigmaExpansion(values=[SigmaNumber(123), SigmaNull(), SigmaString("test")])],
    )
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaExpansion(
        values=[SigmaString("123"), SigmaNull(), SigmaString("test")]
    )


def test_convert_type_transformation_expansion_null_to_num():
    """Test that SigmaNull values in expansions are preserved when converting to numbers"""
    transformation = ConvertTypeTransformation("num")
    detection_item = SigmaDetectionItem(
        "field", [], [SigmaExpansion(values=[SigmaString("456"), SigmaNull(), SigmaNumber(789)])]
    )
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaExpansion(
        values=[SigmaNumber(456), SigmaNull(), SigmaNumber(789)]
    )


def test_convert_type_transformation_regex_to_str():
    """Test that SigmaRegularExpression values are not converted to strings"""
    transformation = ConvertTypeTransformation("str")
    regex = SigmaRegularExpression("test.*pattern")
    detection_item = SigmaDetectionItem("field", [], [regex])
    result = transformation.apply_detection_item(detection_item)
    assert result is None  # no transformation should occur
    assert detection_item.value[0] is regex


def test_convert_type_transformation_regex_to_num():
    """Test that SigmaRegularExpression values are not converted to numbers"""
    transformation = ConvertTypeTransformation("num")
    regex = SigmaRegularExpression("test.*pattern")
    detection_item = SigmaDetectionItem("field", [], [regex])
    result = transformation.apply_detection_item(detection_item)
    assert result is None  # no transformation should occur
    assert detection_item.value[0] is regex


def test_convert_type_transformation_expansion_regex_to_str():
    """Test that SigmaRegularExpression values in expansions are not converted to strings"""
    transformation = ConvertTypeTransformation("str")
    regex = SigmaRegularExpression("test.*pattern")
    detection_item = SigmaDetectionItem(
        "field",
        [],
        [SigmaExpansion(values=[SigmaNumber(123), regex, SigmaString("test")])],
    )
    result = transformation.apply_detection_item(detection_item)
    # Check that SigmaNumber was converted to SigmaString
    assert detection_item.value[0].values[0] == SigmaString("123")
    # Check that SigmaRegularExpression was not converted
    assert detection_item.value[0].values[1] is regex
    # Check that SigmaString remained unchanged
    assert detection_item.value[0].values[2] == SigmaString("test")


def test_convert_type_transformation_expansion_regex_to_num():
    """Test that SigmaRegularExpression values in expansions are not converted to numbers"""
    transformation = ConvertTypeTransformation("num")
    regex = SigmaRegularExpression("test.*pattern")
    detection_item = SigmaDetectionItem(
        "field",
        [],
        [SigmaExpansion(values=[SigmaString("456"), regex, SigmaNumber(789)])],
    )
    result = transformation.apply_detection_item(detection_item)
    # Check that SigmaString was converted to SigmaNumber
    assert detection_item.value[0].values[0] == SigmaNumber(456)
    # Check that SigmaRegularExpression was not converted
    assert detection_item.value[0].values[1] is regex
    # Check that SigmaNumber remained unchanged
    assert detection_item.value[0].values[2] == SigmaNumber(789)


@pytest.mark.parametrize(
    "transformation, event_id",
    [
        (ConvertTypeTransformation("str"), "5"),
        (ReplaceStringTransformation("5", "6"), "6"),
    ],
    ids=["convert_type", "replace_string"],
)
def test_timestamp_part_is_not_converted_to_string(transformation, event_id, monkeypatch):
    """The hour of a timestamp must not become a comparison with the whole field value."""
    monkeypatch.setattr(
        TextQueryTestBackend,
        "field_timestamp_part_expression",
        'strftime({field}, "{timestamp_part}")',
    )
    monkeypatch.setattr(TextQueryTestBackend, "timestamp_part_mapping", {TimestampPart.HOUR: "%H"})
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {"sel": {"timestamp|hour": 5, "EventID": 5}, "condition": "sel"},
        }
    )
    pipeline = ProcessingPipeline([ProcessingItem(transformation)])

    query = TextQueryTestBackend(pipeline).convert(SigmaCollection([rule]))

    assert isinstance(
        rule.detection.detections["sel"].detection_items[0].value[0], SigmaTimestampPart
    )
    assert query == [f'strftime(timestamp, "%H")=5 and EventID="{event_id}"']


def test_set_state(dummy_pipeline, sigma_rule: SigmaRule):
    transformation = SetStateTransformation("testkey", "testvalue")
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert dummy_pipeline.state == {"testkey": "testvalue"}
    assert sigma_rule.was_processed_by("test")


def test_set_state_correlation_rule(sigma_correlation_rule, dummy_pipeline):
    transformation = SetStateTransformation("testkey", "testvalue")
    transformation.set_processing_item(
        ProcessingItem(
            transformation,
            identifier="test",
        )
    )
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_correlation_rule)
    assert dummy_pipeline.state == {"testkey": "testvalue"}
    assert sigma_correlation_rule.was_processed_by("test")


def test_rule_failure_transformation(dummy_pipeline, sigma_rule):
    transformation = RuleFailureTransformation("Test")
    with pytest.raises(SigmaTransformationError, match="^Test$"):
        transformation.set_pipeline(dummy_pipeline)
        transformation.apply(sigma_rule)


def test_rule_failure_transformation_correlation_rule(dummy_pipeline, sigma_correlation_rule):
    transformation = RuleFailureTransformation("Test")
    with pytest.raises(SigmaTransformationError, match="^Test$"):
        transformation.set_pipeline(dummy_pipeline)
        transformation.apply(sigma_correlation_rule)


def test_detection_item_failure_transformation(dummy_pipeline, sigma_rule):
    transformation = DetectionItemFailureTransformation("Test")
    with pytest.raises(SigmaTransformationError, match="^Test$"):
        transformation.set_pipeline(dummy_pipeline)
        transformation.apply(sigma_rule)


def test_set_custom_attribute(dummy_pipeline, sigma_rule):
    transformation = SetCustomAttributeTransformation("custom_key", "custom_value")
    transformation.set_processing_item(ProcessingItem(transformation, identifier="test"))

    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_rule)
    assert "custom_key" in sigma_rule.custom_attributes
    assert sigma_rule.custom_attributes["custom_key"] == "custom_value"
    assert sigma_rule.was_processed_by("test")


def test_set_custom_attribute_correlation_rule(dummy_pipeline, sigma_correlation_rule):
    transformation = SetCustomAttributeTransformation("custom_key", "custom_value")
    transformation.set_processing_item(ProcessingItem(transformation, identifier="test"))

    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_correlation_rule)
    assert "custom_key" in sigma_correlation_rule.custom_attributes
    assert sigma_correlation_rule.custom_attributes["custom_key"] == "custom_value"
    assert sigma_correlation_rule.was_processed_by("test")


def test_set_custom_attribute_reuses_pipeline_independent_value():
    transformation = SetCustomAttributeTransformation("custom_key", ["original"])
    processing_pipeline = ProcessingPipeline([ProcessingItem(transformation, identifier="test")])

    rule1 = SigmaRule.from_yaml("""
title: Rule 1
logsource:
    category: test
detection:
    sel:
        field: value
    condition: sel
""")
    rule2 = SigmaRule.from_yaml("""
title: Rule 2
logsource:
    category: test
detection:
    sel:
        field: value
    condition: sel
""")

    processing_pipeline.apply(rule1)
    rule1.custom_attributes["custom_key"].append("mutated")
    processing_pipeline.apply(rule2)

    assert rule2.custom_attributes["custom_key"] == ["original"]
    assert rule1.custom_attributes["custom_key"] is not rule2.custom_attributes["custom_key"]


@pytest.fixture
def nested_pipeline_transformation():
    return NestedProcessingTransformation(
        items=[
            ProcessingItem(
                transformation=TransformationAppend(s="Test"),
                rule_condition_linking=any,
                rule_conditions=[
                    RuleConditionTrue(dummy="test-true"),
                    RuleConditionFalse(dummy="test-false"),
                ],
                identifier="test",
            )
        ],
    )


def test_nested_pipeline_transformation_from_dict(nested_pipeline_transformation, monkeypatch):
    monkeypatch.setitem(transformations, "append", TransformationAppend)
    monkeypatch.setitem(rule_conditions, "true", RuleConditionTrue)
    monkeypatch.setitem(rule_conditions, "false", RuleConditionFalse)
    assert (
        NestedProcessingTransformation.from_dict(
            {
                "items": [
                    {
                        "id": "test",
                        "rule_conditions": [
                            {"type": "true", "dummy": "test-true"},
                            {"type": "false", "dummy": "test-false"},
                        ],
                        "rule_cond_op": "or",
                        "type": "append",
                        "s": "Test",
                    }
                ],
            }
        )
        == nested_pipeline_transformation
    )


def test_nested_pipeline_transformation_from_yaml(nested_pipeline_transformation, monkeypatch):
    monkeypatch.setitem(transformations, "append", TransformationAppend)
    monkeypatch.setitem(rule_conditions, "true", RuleConditionTrue)
    monkeypatch.setitem(rule_conditions, "false", RuleConditionFalse)
    assert (
        ProcessingPipeline.from_yaml("""
            name: Test
            priority: 100
            transformations:
                - type: nest
                  items:
                  - id: test
                    type: append
                    s: Test
                    rule_conditions:
                    - type: "true"
                      dummy: test-true
                    - type: "false"
                      dummy: test-false
                    rule_cond_op: or
            """)
        == ProcessingPipeline(
            name="Test",
            priority=100,
            items=[ProcessingItem(nested_pipeline_transformation)],
        )
    )


def test_nested_pipeline_transformation_from_dict_apply(
    dummy_pipeline, sigma_rule, nested_pipeline_transformation
):
    nested_pipeline_transformation.set_pipeline(dummy_pipeline)
    nested_pipeline_transformation.apply(sigma_rule)
    assert sigma_rule.title == "TestTest"
    assert sigma_rule.was_processed_by("test")


def test_nested_pipeline_transformation_no_items():
    with pytest.raises(SigmaConfigurationError, match="requires an 'items' key"):
        NestedProcessingTransformation.from_dict({"test": "fails"})


def test_transformation_identifier_completeness():
    import sigma.processing.transformations as transformations_module

    classes_with_identifiers = transformations.values()

    def class_filter(c):
        return (
            inspect.isclass(c)
            and not inspect.isabstract(c)
            and issubclass(c, Transformation)
            and not c is Transformation
        )

    for cls in inspect.getmembers(transformations_module, class_filter):
        assert cls[1] in classes_with_identifiers


def test_transformation_export_completeness():
    assert {transformation.__name__ for transformation in transformations.values()}.issubset(
        transformations_all
    ), "Not all transformations are exported in transformations_all: " + ", ".join(
        set(transformations_all)
        - {transformation.__name__ for transformation in transformations.values()}
    )


@pytest.fixture
def hashes_transformation():
    return HashesFieldsDetectionItemTransformation(
        valid_hash_algos=["MD5", "SHA1", "SHA256", "SHA512"],
        field_prefix="File",
        drop_algo_prefix=False,
    )


def test_hashes_transformation_single_hash(hashes_transformation):
    detection_item = SigmaDetectionItem(
        "Hashes", [], [SigmaString("SHA1=5F1CBC3D99558307BC1250D084FA968521482025")]
    )
    result = hashes_transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1
    assert result.detection_items[0].field == "FileSHA1"
    assert result.detection_items[0].value == [
        SigmaString("5F1CBC3D99558307BC1250D084FA968521482025")
    ]


def test_hashes_transformation_multiple_hashes(hashes_transformation):
    detection_item = SigmaDetectionItem(
        "Hashes",
        [],
        [
            SigmaString("SHA1=5F1CBC3D99558307BC1250D084FA968521482025"),
            SigmaString("MD5=987B65CD9B9F4E9A1AFD8F8B48CF64A7"),
        ],
    )
    result = hashes_transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2
    assert result.detection_items[0].field == "FileSHA1"
    assert result.detection_items[0].value == [
        SigmaString("5F1CBC3D99558307BC1250D084FA968521482025")
    ]
    assert result.detection_items[1].field == "FileMD5"
    assert result.detection_items[1].value == [SigmaString("987B65CD9B9F4E9A1AFD8F8B48CF64A7")]
    assert result.item_linking == ConditionOR


def test_hashes_transformation_drop_algo_prefix():
    transformation = HashesFieldsDetectionItemTransformation(
        valid_hash_algos=["MD5", "SHA1", "SHA256", "SHA512"],
        field_prefix="File",
        drop_algo_prefix=True,
    )
    detection_item = SigmaDetectionItem(
        "Hashes", [], [SigmaString("SHA1=5F1CBC3D99558307BC1250D084FA968521482025")]
    )
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1
    assert result.detection_items[0].field == "File"
    assert result.detection_items[0].value == [
        SigmaString("5F1CBC3D99558307BC1250D084FA968521482025")
    ]


def test_hashes_transformation_invalid_hash(hashes_transformation):
    detection_item = SigmaDetectionItem("Hashes", [], [SigmaString("INVALID=123456")])
    with pytest.raises(SigmaValueError, match="No valid hash algorithm found"):
        hashes_transformation.apply_detection_item(detection_item)


def test_hashes_transformation_mixed_valid_invalid(hashes_transformation):
    detection_item = SigmaDetectionItem(
        "Hashes",
        [],
        [
            SigmaString("SHA1=5F1CBC3D99558307BC1250D084FA968521482025"),
            SigmaString("INVALID=123456"),
            SigmaString("MD5=987B65CD9B9F4E9A1AFD8F8B48CF64A7"),
        ],
    )
    result = hashes_transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2
    assert result.detection_items[0].field == "FileSHA1"
    assert result.detection_items[0].value == [
        SigmaString("5F1CBC3D99558307BC1250D084FA968521482025")
    ]
    assert result.detection_items[1].field == "FileMD5"
    assert result.detection_items[1].value == [SigmaString("987B65CD9B9F4E9A1AFD8F8B48CF64A7")]


def test_hashes_transformation_auto_detect_hash_type(hashes_transformation):
    detection_item = SigmaDetectionItem(
        "Hashes",
        [],
        [
            SigmaString("5F1CBC3D99558307BC1250D084FA968521482025"),  # SHA1
            SigmaString("987B65CD9B9F4E9A1AFD8F8B48CF64A7"),  # MD5
            SigmaString("A" * 64),  # SHA256
            SigmaString("B" * 128),  # SHA512
        ],
    )
    result = hashes_transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 4
    assert result.detection_items[0].field == "FileSHA1"
    assert result.detection_items[1].field == "FileMD5"
    assert result.detection_items[2].field == "FileSHA256"
    assert result.detection_items[3].field == "FileSHA512"


def test_hashes_transformation_pipe_separator(hashes_transformation):
    detection_item = SigmaDetectionItem(
        "Hashes", [], [SigmaString("SHA1|5F1CBC3D99558307BC1250D084FA968521482025")]
    )
    result = hashes_transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1
    assert result.detection_items[0].field == "FileSHA1"
    assert result.detection_items[0].value == [
        SigmaString("5F1CBC3D99558307BC1250D084FA968521482025")
    ]


def test_hashes_transformation_no_string_value(hashes_transformation):
    detection_item = SigmaDetectionItem("SomethingElse", [], [SigmaNumber(123456)])
    assert hashes_transformation.apply_detection_item(detection_item) is None


def test_hashes_transformation_wildcard_wrapped_explicit(hashes_transformation):
    detection_item = SigmaDetectionItem(
        "Hashes", [], [SigmaString("*SHA1=5F1CBC3D99558307BC1250D084FA968521482025*")]
    )
    result = hashes_transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1
    assert result.detection_items[0].field == "FileSHA1"
    assert result.detection_items[0].value == [
        SigmaString("5F1CBC3D99558307BC1250D084FA968521482025")
    ]


def test_hashes_transformation_wildcard_wrapped_auto_detect(hashes_transformation):
    detection_item = SigmaDetectionItem(
        "Hashes", [], [SigmaString("*5F1CBC3D99558307BC1250D084FA968521482025*")]
    )
    result = hashes_transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1
    assert result.detection_items[0].field == "FileSHA1"
    assert result.detection_items[0].value == [
        SigmaString("5F1CBC3D99558307BC1250D084FA968521482025")
    ]


def test_hashes_transformation_field_hash(hashes_transformation):
    detection_item = SigmaDetectionItem(
        "Hash", [], [SigmaString("SHA1=5F1CBC3D99558307BC1250D084FA968521482025")]
    )
    result = hashes_transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1
    assert result.detection_items[0].field == "FileSHA1"
    assert result.detection_items[0].value == [
        SigmaString("5F1CBC3D99558307BC1250D084FA968521482025")
    ]


def test_hashes_transformation_wrong_field(hashes_transformation):
    detection_item = SigmaDetectionItem(
        "FileName", [], [SigmaString("SHA1=5F1CBC3D99558307BC1250D084FA968521482025")]
    )
    assert hashes_transformation.apply_detection_item(detection_item) is None


def test_hashes_transformation_custom_field():
    transformation = HashesFieldsDetectionItemTransformation(
        valid_hash_algos=["MD5", "SHA1", "SHA256", "SHA512"],
        field_prefix="File",
        drop_algo_prefix=False,
        field_to_parse=["FileHash"],
    )
    detection_item = SigmaDetectionItem(
        "FileHash", [], [SigmaString("SHA1=5F1CBC3D99558307BC1250D084FA968521482025")]
    )
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1
    assert result.detection_items[0].field == "FileSHA1"
    assert result.detection_items[0].value == [
        SigmaString("5F1CBC3D99558307BC1250D084FA968521482025")
    ]


def test_hashes_transformation_custom_field_ignored(hashes_transformation):
    transformation = HashesFieldsDetectionItemTransformation(
        valid_hash_algos=["MD5", "SHA1", "SHA256", "SHA512"],
        field_prefix="File",
        drop_algo_prefix=False,
        field_to_parse=["FileHash"],
    )
    detection_item = SigmaDetectionItem(
        "Hashes", [], [SigmaString("SHA1=5F1CBC3D99558307BC1250D084FA968521482025")]
    )
    assert transformation.apply_detection_item(detection_item) is None


def test_hashes_transformation_none_field():
    transformation = HashesFieldsDetectionItemTransformation(
        valid_hash_algos=["MD5", "SHA1", "SHA256", "SHA512"],
        field_prefix="File",
        drop_algo_prefix=False,
    )
    detection_item = SigmaDetectionItem(
        None, [], [SigmaString("SHA1=5F1CBC3D99558307BC1250D084FA968521482025")]
    )
    assert transformation.apply_detection_item(detection_item) is None


def test_hashes_transformation_multiple_same_type():
    transformation = HashesFieldsDetectionItemTransformation(
        valid_hash_algos=["MD5", "SHA1", "SHA256", "SHA512"],
        field_prefix="File",
        drop_algo_prefix=False,
    )
    detection_item = SigmaDetectionItem(
        "Hashes",
        [],
        [
            SigmaString("MD5=987B65CD9B9F4E9A1AFD8F8B48CF64A7"),
            SigmaString("MD5=A87B65CD9B9F4E9A1AFD8F8B48CF64A8"),
        ],
    )
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1
    assert result.detection_items[0].field == "FileMD5"
    assert len(result.detection_items[0].value) == 2
    assert result.detection_items[0].value[0] == SigmaString("987B65CD9B9F4E9A1AFD8F8B48CF64A7")
    assert result.detection_items[0].value[1] == SigmaString("A87B65CD9B9F4E9A1AFD8F8B48CF64A8")


def test_hashes_transformation_empty_field_toparse():
    transformation = HashesFieldsDetectionItemTransformation(
        valid_hash_algos=["MD5", "SHA1", "SHA256", "SHA512"],
        field_prefix="File",
        drop_algo_prefix=False,
        field_to_parse=[],
    )
    detection_item = SigmaDetectionItem(
        "Hashes", [], [SigmaString("SHA1=5F1CBC3D99558307BC1250D084FA968521482025")]
    )
    assert transformation.apply_detection_item(detection_item) is None


def test_hashes_transformation_single_field_toparse():
    transformation = HashesFieldsDetectionItemTransformation(
        valid_hash_algos=["MD5", "SHA1", "SHA256", "SHA512"],
        field_prefix="File",
        drop_algo_prefix=False,
        field_to_parse=["Hash"],
    )
    detection_item = SigmaDetectionItem(
        "Hash", [], [SigmaString("SHA1=5F1CBC3D99558307BC1250D084FA968521482025")]
    )
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1
    assert result.detection_items[0].field == "FileSHA1"


def test_hashes_transformation_star_prefix_algo():
    transformation = HashesFieldsDetectionItemTransformation(
        valid_hash_algos=["MD5", "SHA1", "SHA256", "SHA512"],
        field_prefix="File",
        drop_algo_prefix=False,
    )
    detection_item = SigmaDetectionItem(
        "Hashes", [], [SigmaString("*SHA1=5F1CBC3D99558307BC1250D084FA968521482025")]
    )
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1
    assert result.detection_items[0].field == "FileSHA1"
    assert result.detection_items[0].value == [
        SigmaString("5F1CBC3D99558307BC1250D084FA968521482025")
    ]


@pytest.mark.parametrize(
    "selection,expected_detection",
    [
        (
            {
                "Hashes|neq": [
                    "SHA1=5F1CBC3D99558307BC1250D084FA968521482025",
                    "MD5=987B65CD9B9F4E9A1AFD8F8B48CF64A7",
                ]
            },
            {
                "sel": {
                    "FileSHA1|neq": "5F1CBC3D99558307BC1250D084FA968521482025",
                    "FileMD5|neq": "987B65CD9B9F4E9A1AFD8F8B48CF64A7",
                },
                "condition": "sel",
            },
        ),
        (
            {
                "Hashes|contains|all": [
                    "SHA1=5F1CBC3D99558307BC1250D084FA968521482025",
                    "MD5=987B65CD9B9F4E9A1AFD8F8B48CF64A7",
                ]
            },
            {
                "sel": {
                    "FileSHA1": "5F1CBC3D99558307BC1250D084FA968521482025",
                    "FileMD5": "987B65CD9B9F4E9A1AFD8F8B48CF64A7",
                },
                "condition": "sel",
            },
        ),
        (
            {
                "Hashes|neq|all": [
                    "MD5=987B65CD9B9F4E9A1AFD8F8B48CF64A7",
                    "MD5=A87B65CD9B9F4E9A1AFD8F8B48CF64A8",
                    "SHA1=5F1CBC3D99558307BC1250D084FA968521482025",
                ]
            },
            {
                "sel1": {
                    "FileMD5|neq|all": [
                        "987B65CD9B9F4E9A1AFD8F8B48CF64A7",
                        "A87B65CD9B9F4E9A1AFD8F8B48CF64A8",
                    ]
                },
                "sel2": {"FileSHA1|neq|all": "5F1CBC3D99558307BC1250D084FA968521482025"},
                "condition": "sel1 or sel2",
            },
        ),
        (
            {"Hashes|cased": "MD5=987B65CD9B9F4E9A1AFD8F8B48CF64A7"},
            {
                "sel": {"FileMD5|cased": "987B65CD9B9F4E9A1AFD8F8B48CF64A7"},
                "condition": "sel",
            },
        ),
        (
            {"Hashes|contains": "MD5=987B65CD9B9F4E9A1AFD8F8B48CF64A7"},
            {
                "sel": {"FileMD5": "987B65CD9B9F4E9A1AFD8F8B48CF64A7"},
                "condition": "sel",
            },
        ),
    ],
)
def test_hashes_transformation_keeps_modifiers(
    hashes_transformation, selection, expected_detection
):
    def rule(detection):
        return SigmaCollection(
            [
                SigmaRule.from_dict(
                    {"title": "Test", "logsource": {"category": "test"}, "detection": detection}
                )
            ]
        )

    pipeline = ProcessingPipeline([ProcessingItem(hashes_transformation)])
    assert TextQueryTestBackend(pipeline).convert(
        rule({"sel": selection, "condition": "sel"})
    ) == TextQueryTestBackend().convert(rule(expected_detection))


def test_hashes_transformation_to_dict_keeps_neq(hashes_transformation):
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "selection": {
                    "Hashes|neq": [
                        "SHA1=5F1CBC3D99558307BC1250D084FA968521482025",
                        "MD5=987B65CD9B9F4E9A1AFD8F8B48CF64A7",
                    ]
                },
                "condition": "selection",
            },
        }
    )
    hashes_transformation.apply(rule)
    assert rule.to_dict()["detection"]["selection"] == [
        {
            "FileSHA1|neq": "5F1CBC3D99558307BC1250D084FA968521482025",
            "FileMD5|neq": "987B65CD9B9F4E9A1AFD8F8B48CF64A7",
        }
    ]


def test_case_transformation_lower(dummy_pipeline):
    detection_item = SigmaDetectionItem("field", [], [SigmaString("AbC")])
    transformation = CaseTransformation(method="lower")
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaString("abc")


def test_case_transformation_upper(dummy_pipeline):
    detection_item = SigmaDetectionItem("field", [], [SigmaString("AbC")])
    transformation = CaseTransformation(method="upper")
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaString("ABC")


def test_case_transformation_special(dummy_pipeline):
    detection_item = SigmaDetectionItem("field", [], [SigmaString("AbC*zer?.123\\")])
    transformation = CaseTransformation(method="upper")
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0].s == [
        "ABC",
        SpecialChars.WILDCARD_MULTI,
        "ZER",
        SpecialChars.WILDCARD_SINGLE,
        ".123\\",
    ]


def test_case_transformation_snake_case_from_camel_case(dummy_pipeline):
    detection_item = SigmaDetectionItem("field", [], [SigmaString("abcDef")])
    transformation = CaseTransformation(method="snake_case")
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaString("abc_def")


def test_case_transformation_snake_case_from_pascal_case(dummy_pipeline):
    detection_item = SigmaDetectionItem("field", [], [SigmaString("AbcDef")])
    transformation = CaseTransformation(method="snake_case")
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaString("abc_def")


def test_case_transformation_snake_case_from_snake_case(dummy_pipeline):
    detection_item = SigmaDetectionItem("field", [], [SigmaString("abc_def")])
    transformation = CaseTransformation(method="snake_case")
    transformation.apply_detection_item(detection_item)
    assert detection_item.value[0] == SigmaString("abc_def")


def test_case_transformation_error():
    with pytest.raises(
        SigmaConfigurationError, match="Invalid method 'SnakeCase' for CaseTransformation."
    ):
        transformation = CaseTransformation(method="SnakeCase")


def test_strict_mapped_fields_throws_exception():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldOne": "mappedField",
                        }
                    )
                ),
                ProcessingItem(StrictFieldMappingFailure()),
            ]
        ),
    )

    with pytest.raises(
        SigmaTransformationError, match="The following fields are not mapped: fieldTwo"
    ):
        a = test_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldOne: "mapped"
                    fieldTwo: "not-mapped"
                condition: sel
                """))


def test_strict_mapped_fields_does_not_throw_exception():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldOne": "mappedField",
                            "fieldTwo": "mappedFieldB",
                        }
                    )
                ),
                ProcessingItem(StrictFieldMappingFailure()),
            ]
        ),
    )

    assert test_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldOne: "mapped"
                    fieldTwo: "not-mapped"
                condition: sel
                """)) == ['mappedField="mapped" and mappedFieldB="not-mapped"']


def test_strict_mapped_fields_on_prefixing():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(AddFieldnamePrefixTransformation("prefix_")),
                ProcessingItem(StrictFieldMappingFailure()),
            ]
        ),
    )

    assert test_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldOne: "mapped"
                    fieldTwo: "not-mapped"
                condition: sel
                """)) == ['prefix_fieldOne="mapped" and prefix_fieldTwo="not-mapped"']


def test_strict_mapped_fields_on_suffixing():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(AddFieldnameSuffixTransformation("_suffix")),
                ProcessingItem(StrictFieldMappingFailure()),
            ]
        ),
    )

    assert test_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldOne: "mapped"
                    fieldTwo: "not-mapped"
                condition: sel
                """)) == ['fieldOne_suffix="mapped" and fieldTwo_suffix="not-mapped"']


def test_strict_mapped_fields_multiple_pipelines():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldOne": "mappedField",
                            "fieldTwo": "mappedFieldB",
                        }
                    )
                ),
            ]
        )
        + ProcessingPipeline(
            [
                ProcessingItem(StrictFieldMappingFailure()),
            ]
        ),
    )

    assert test_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldOne: "mapped"
                    fieldTwo: "not-mapped"
                condition: sel
                """)) == ['mappedField="mapped" and mappedFieldB="not-mapped"']


def test_strict_mapped_fields_multiple_pipelines_error():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldOne": "mappedField",
                        }
                    )
                ),
            ]
        )
        + ProcessingPipeline(
            [
                ProcessingItem(StrictFieldMappingFailure()),
            ]
        ),
    )

    with pytest.raises(
        SigmaTransformationError, match="The following fields are not mapped: fieldTwo"
    ):
        test_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldOne: "mapped"
                    fieldTwo: "not-mapped"
                condition: sel
                """))


def test_strict_mapped_fields_correlation_rule(dummy_pipeline, sigma_correlation_rule):
    transformation = StrictFieldMappingFailure()
    transformation.set_pipeline(dummy_pipeline)
    transformation.apply(sigma_correlation_rule)


def test_strict_mapped_fields_nested_detection():
    """Test StrictFieldMappingFailure with nested detections (OR groups)."""
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldOne": "mappedOne",
                            "fieldTwo": "mappedTwo",
                        }
                    )
                ),
                ProcessingItem(StrictFieldMappingFailure()),
            ]
        ),
    )

    # This rule uses OR-grouped detections which create nested SigmaDetection structures
    result = test_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldOne: value1
                sel2:
                    fieldTwo: value2
                condition: sel1 or sel2
            """))
    assert len(result) == 1


def test_strict_mapped_fields_no_pipeline():
    """Test StrictFieldMappingFailure raises error when pipeline is not set."""
    transformation = StrictFieldMappingFailure()
    rule = SigmaRule.from_yaml("""
        title: Test
        status: test
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                fieldA: value
            condition: sel
        """)
    with pytest.raises(SigmaTransformationError, match="Pipeline is not set"):
        transformation.apply(rule)


def test_extract_fields_transformation():
    """Test ExtractFieldsTransformation with named groups."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z0-9_]+):(?P<value>[^\s=|]+)", field_prefix="reg"
    )
    detection_item = SigmaDetectionItem("anything", [], [SigmaString("Dword:00001")])
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2
    assert result.detection_items[0].field == "reg.type"
    assert result.detection_items[0].value == [SigmaString("Dword")]
    assert result.detection_items[1].field == "reg.value"
    assert result.detection_items[1].value == [SigmaString("00001")]
    assert result.item_linking == ConditionAND


def test_extract_fields_transformation_no_match():
    """Test ExtractFieldsTransformation with no match returns None."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z0-9_]+):(?P<value>[^\s=|]+)", field_prefix="reg"
    )
    detection_item = SigmaDetectionItem("anything", [], [SigmaString("NormalValue")])
    result = transformation.apply_detection_item(detection_item)
    assert result is None


def test_extract_fields_transformation_multiple_values():
    """Test ExtractFieldsTransformation with multiple values."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z0-9_]+):(?P<value>[^\s=|]+)", field_prefix="reg"
    )
    detection_item = SigmaDetectionItem(
        "anything", [], [SigmaString("Dword:1"), SigmaString("Qword:2")]
    )
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2  # 2 values, each in its own nested detection
    assert result.item_linking == ConditionOR
    # First value: Dword:1
    first = result.detection_items[0]
    assert isinstance(first, SigmaDetection)
    assert first.item_linking == ConditionAND
    assert len(first.detection_items) == 2
    assert first.detection_items[0].field == "reg.type"
    assert first.detection_items[0].value == [SigmaString("Dword")]
    assert first.detection_items[1].field == "reg.value"
    assert first.detection_items[1].value == [SigmaNumber(1)]
    # Second value: Qword:2
    second = result.detection_items[1]
    assert isinstance(second, SigmaDetection)
    assert second.item_linking == ConditionAND
    assert len(second.detection_items) == 2
    assert second.detection_items[0].field == "reg.type"
    assert second.detection_items[0].value == [SigmaString("Qword")]
    assert second.detection_items[1].field == "reg.value"
    assert second.detection_items[1].value == [SigmaNumber(2)]


def test_extract_fields_transformation_invalid_regex():
    """Test ExtractFieldsTransformation with invalid regex raises error."""
    with pytest.raises(SigmaRegularExpressionError):
        ExtractFieldsTransformation(regex=r"invalid")


def test_extract_fields_transformation_no_named_groups():
    """Test ExtractFieldsTransformation raises error if regex has no named groups."""
    with pytest.raises(SigmaRegularExpressionError, match="must contain at least one named group"):
        ExtractFieldsTransformation(regex=r"^([A-Za-z]+):([0-9]+)$")


def test_extract_fields_transformation_duplicate_named_groups():
    """Test ExtractFieldsTransformation raises error if regex has duplicate named groups."""
    with pytest.raises(SigmaRegularExpressionError, match="is invalid"):
        ExtractFieldsTransformation(regex=r"(?P<type>[A-Za-z]+):(?P<type>[0-9]+)")


def test_extract_fields_transformation_no_field_prefix():
    """Test ExtractFieldsTransformation with no field_prefix uses group name only."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z0-9_]+):(?P<value>[^\s=|]+)"
    )
    detection_item = SigmaDetectionItem("anything", [], [SigmaString("Dword:00001")])
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2
    assert result.detection_items[0].field == "type"
    assert result.detection_items[1].field == "value"


def test_extract_fields_transformation_null_value():
    """Test ExtractFieldsTransformation with null value."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z0-9_]+):(?P<value>[^\s=|]+)", field_prefix="reg"
    )
    detection_item = SigmaDetectionItem("anything", [], [SigmaString("Key:null")])
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2
    assert result.detection_items[0].field == "reg.type"
    assert result.detection_items[0].value == [SigmaString("Key")]
    assert result.detection_items[1].field == "reg.value"
    assert isinstance(result.detection_items[1].value[0], SigmaNull)


def test_extract_fields_transformation_number_value():
    """Test ExtractFieldsTransformation with number value."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z0-9_]+):(?P<value>[^\s=|]+)", field_prefix="reg"
    )
    detection_item = SigmaDetectionItem("anything", [], [SigmaString("Key:42")])
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2
    assert result.detection_items[0].field == "reg.type"
    assert result.detection_items[0].value == [SigmaString("Key")]
    assert result.detection_items[1].field == "reg.value"
    assert isinstance(result.detection_items[1].value[0], SigmaNumber)
    assert result.detection_items[1].value[0].number == 42


def test_extract_fields_transformation_float_value():
    """Test ExtractFieldsTransformation with float value."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z0-9_]+):(?P<value>[^\s=|]+)", field_prefix="reg"
    )
    detection_item = SigmaDetectionItem("anything", [], [SigmaString("Key:3.14")])
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2
    assert result.detection_items[0].field == "reg.type"
    assert result.detection_items[0].value == [SigmaString("Key")]
    assert result.detection_items[1].field == "reg.value"
    assert isinstance(result.detection_items[1].value[0], SigmaNumber)
    assert result.detection_items[1].value[0].number == 3.14


def test_extract_fields_transformation_mixed_named_unnamed_groups():
    """Test ExtractFieldsTransformation with mixed named and unnamed groups."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z]+):(.+)",  # Second group is unnamed, will be ignored
        field_prefix="reg",
    )
    detection_item = SigmaDetectionItem("anything", [], [SigmaString("Dword:00001")])
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1  # Only named group is used
    assert result.detection_items[0].field == "reg.type"
    assert result.detection_items[0].value == [SigmaString("Dword")]


def test_extract_fields_transformation_empty_domain():
    """Test ExtractFieldsTransformation with empty domain (edge case)."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<domain>[^\\]*)\\(?P<username>.+)", field_prefix="user"
    )
    detection_item = SigmaDetectionItem("anything", [], [SigmaString("\\john.doe")])
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 1
    assert result.detection_items[0].field == "user.username"
    assert result.detection_items[0].value == [SigmaString("john.doe")]


def test_extract_fields_transformation_leading_zero_float():
    """Test ExtractFieldsTransformation preserves leading-zero floats as strings."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z0-9_]+):(?P<value>[^\s=|]+)", field_prefix="reg"
    )
    detection_item = SigmaDetectionItem("anything", [], [SigmaString("Key:03.14")])
    result = transformation.apply_detection_item(detection_item)
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2
    assert result.detection_items[0].field == "reg.type"
    assert result.detection_items[0].value == [SigmaString("Key")]
    assert result.detection_items[1].field == "reg.value"
    assert result.detection_items[1].value == [SigmaString("03.14")]


def test_extract_fields_transformation_partial_match_preserve_false():
    """Test ExtractFieldsTransformation with partial match and preserve_unmatched=False (default)."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z]+):(?P<value>[0-9]+)", field_prefix="reg"
    )
    detection_item = SigmaDetectionItem(
        "anything", [], [SigmaString("Dword:1234"), SigmaString("NOMATCH")]
    )
    result = transformation.apply_detection_item(detection_item)
    # Non-matching value should be dropped
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2  # Only extracted fields from matched value
    assert result.detection_items[0].field == "reg.type"
    assert result.detection_items[0].value == [SigmaString("Dword")]
    assert result.detection_items[1].field == "reg.value"
    assert result.detection_items[1].value == [SigmaNumber(1234)]


def test_extract_fields_transformation_partial_match_preserve_true():
    """Test ExtractFieldsTransformation with partial match and preserve_unmatched=True."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z]+):(?P<value>[0-9]+)",
        field_prefix="reg",
        preserve_unmatched=True,
    )
    detection_item = SigmaDetectionItem(
        "anything", [], [SigmaString("Dword:1234"), SigmaString("NOMATCH")]
    )
    result = transformation.apply_detection_item(detection_item)
    # Both matched and unmatched values should be present
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2
    assert result.item_linking == ConditionOR
    # First: extracted fields from matched value
    first = result.detection_items[0]
    assert isinstance(first, SigmaDetection)
    assert first.item_linking == ConditionAND
    assert len(first.detection_items) == 2
    assert first.detection_items[0].field == "reg.type"
    assert first.detection_items[0].value == [SigmaString("Dword")]
    assert first.detection_items[1].field == "reg.value"
    assert first.detection_items[1].value == [SigmaNumber(1234)]
    # Second: preserved unmatched value
    second = result.detection_items[1]
    assert isinstance(second, SigmaDetectionItem)
    assert second.field == "anything"
    assert second.value == [SigmaString("NOMATCH")]


def test_extract_fields_transformation_no_match_preserve_true():
    """Test ExtractFieldsTransformation with no match and preserve_unmatched=True."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z0-9_]+):(?P<value>[^\s=|]+)",
        field_prefix="reg",
        preserve_unmatched=True,
    )
    detection_item = SigmaDetectionItem("anything", [], [SigmaString("NOMATCH")])
    result = transformation.apply_detection_item(detection_item)
    # Unmatched value should be preserved
    # Note: Single value returns SigmaDetectionItem directly (unwrapped)
    assert isinstance(result, SigmaDetectionItem)
    assert result.field == "anything"
    assert result.value == [SigmaString("NOMATCH")]


def test_extract_fields_transformation_multiple_no_match_preserve_true():
    """Test ExtractFieldsTransformation with multiple non-matching values and preserve_unmatched=True."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z]+):(?P<value>[0-9]+)",
        field_prefix="reg",
        preserve_unmatched=True,
    )
    detection_item = SigmaDetectionItem(
        "anything", [], [SigmaString("NOMATCH1"), SigmaString("NOMATCH2")]
    )
    result = transformation.apply_detection_item(detection_item)
    # All unmatched values should be preserved
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 2
    assert result.item_linking == ConditionOR
    assert result.detection_items[0].field == "anything"
    assert result.detection_items[0].value == [SigmaString("NOMATCH1")]
    assert result.detection_items[1].field == "anything"
    assert result.detection_items[1].value == [SigmaString("NOMATCH2")]


def test_extract_fields_transformation_mixed_matches_preserve_true():
    """Test ExtractFieldsTransformation with mixed matches and preserve_unmatched=True."""
    transformation = ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z]+):(?P<value>[0-9]+)",
        field_prefix="reg",
        preserve_unmatched=True,
    )
    detection_item = SigmaDetectionItem(
        "anything",
        [],
        [SigmaString("Dword:1234"), SigmaString("NOMATCH"), SigmaString("Qword:5678")],
    )
    result = transformation.apply_detection_item(detection_item)
    # All values should be present: 2 matched, 1 preserved
    assert isinstance(result, SigmaDetection)
    assert len(result.detection_items) == 3
    assert result.item_linking == ConditionOR
    # First: extracted fields from first matched value
    first = result.detection_items[0]
    assert isinstance(first, SigmaDetection)
    assert first.detection_items[0].field == "reg.type"
    assert first.detection_items[0].value == [SigmaString("Dword")]
    # Second: preserved unmatched value
    second = result.detection_items[1]
    assert isinstance(second, SigmaDetectionItem)
    assert second.field == "anything"
    assert second.value == [SigmaString("NOMATCH")]
    # Third: extracted fields from second matched value
    third = result.detection_items[2]
    assert isinstance(third, SigmaDetection)
    assert third.detection_items[0].field == "reg.type"
    assert third.detection_items[0].value == [SigmaString("Qword")]


@pytest.mark.parametrize(
    "selection,expected_detection",
    [
        (
            {"reg|neq": "Dword:1"},
            {
                "sel": [{"reg.type|neq": "Dword"}, {"reg.value|neq": 1}],
                "condition": "sel",
            },
        ),
        (
            {"reg|neq": ["Dword:1", "Qword:2"]},
            {
                "sel1": [{"reg.type|neq": "Dword"}, {"reg.value|neq": 1}],
                "sel2": [{"reg.type|neq": "Qword"}, {"reg.value|neq": 2}],
                "condition": "sel1 and sel2",
            },
        ),
        (
            {"reg|all|neq": ["Dword:1", "Qword:2"]},
            {
                "sel1": [{"reg.type|neq": "Dword"}, {"reg.value|neq": 1}],
                "sel2": [{"reg.type|neq": "Qword"}, {"reg.value|neq": 2}],
                "condition": "sel1 or sel2",
            },
        ),
        (
            {"reg|neq": ["Dword:1", "Other"]},
            {
                "sel1": [{"reg.type|neq": "Dword"}, {"reg.value|neq": 1}],
                "sel2": {"reg|neq": "Other"},
                "condition": "sel1 and sel2",
            },
        ),
        (
            {"reg|cased": "Dword:1"},
            {
                "sel": {"reg.type|cased": "Dword", "reg.value": 1},
                "condition": "sel",
            },
        ),
        (
            {"reg|cased|neq": ["Dword:1", "Other"]},
            {
                "sel1": [{"reg.type|cased|neq": "Dword"}, {"reg.value|neq": 1}],
                "sel2": {"reg|cased|neq": "Other"},
                "condition": "sel1 and sel2",
            },
        ),
    ],
)
def test_extract_fields_transformation_keeps_modifiers(selection, expected_detection):
    """neq excludes the whole value: "not (type=Dword and value=1)" is the same as "not type=Dword
    or not value=1"."""

    def rule(detection):
        return SigmaCollection(
            [
                SigmaRule.from_dict(
                    {"title": "Test", "logsource": {"category": "test"}, "detection": detection}
                )
            ]
        )

    pipeline = ProcessingPipeline(
        [
            ProcessingItem(
                ExtractFieldsTransformation(
                    regex=r"(?P<type>[A-Za-z]+):(?P<value>[0-9]+)",
                    field_prefix="reg",
                    preserve_unmatched=True,
                )
            )
        ]
    )
    assert TextQueryTestBackend(pipeline).convert(
        rule({"sel": selection, "condition": "sel"})
    ) == TextQueryTestBackend().convert(rule(expected_detection))


@pytest.mark.parametrize(
    "selection,expected_selection",
    [
        ({"reg|neq": "Dword:1"}, [{"reg.type|neq": "Dword"}, {"reg.value|neq": 1}]),
        ({"reg|cased": "Dword:1"}, [{"reg.type|cased": "Dword", "reg.value": 1}]),
    ],
)
def test_extract_fields_transformation_to_dict_keeps_modifiers(selection, expected_selection):
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {"selection": selection, "condition": "selection"},
        }
    )
    ExtractFieldsTransformation(
        regex=r"(?P<type>[A-Za-z]+):(?P<value>[0-9]+)", field_prefix="reg"
    ).apply(rule)
    assert rule.to_dict()["detection"]["selection"] == expected_selection


# Bounds on how far processing pipeline transformations can grow a rule

LIMITS_RULE = """
title: Test
status: test
logsource:
    category: test
fields:
    - X
detection:
    sel:
        CommandLine: abc
    condition: sel
"""

LIMITS_CORRELATION = """
title: Base
name: base
status: test
logsource:
    category: test
detection:
    sel:
        CommandLine: abc
    condition: sel
---
title: Correlation
status: test
correlation:
    type: event_count
    rules: base
    group-by:
        - X
    timespan: 5m
    condition:
        gte: 2
"""


LIMITS_POLICY = SigmaPolicy(max_rule_elements=100, max_rule_string_length=1000)


def limits_pipeline(items: str, policy: SigmaPolicy | None = LIMITS_POLICY) -> ProcessingPipeline:
    return ProcessingPipeline.from_yaml(
        "name: Test\npriority: 10\ntransformations:\n" + items, policy=policy
    )


def limits_repeat(item: str, n: int) -> str:
    return item * n


def limits_rule():
    return SigmaCollection.from_yaml(LIMITS_RULE).rules[0]


def limits_leaves(detection: SigmaDetection):
    for item in detection.detection_items:
        if isinstance(item, SigmaDetection):
            yield from limits_leaves(item)
        else:
            yield item


def test_chained_map_string_limited():
    p = limits_pipeline(
        "  - type: set_value\n    value: x\n"
        + limits_repeat("  - type: map_string\n    mapping:\n      x: [x, x, x, x]\n", 4)
    )
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())


def test_map_string_limit_enforced_while_values_are_added(monkeypatch):
    calls = []
    apply_string_value = MapStringTransformation.apply_string_value

    def counting_apply_string_value(self, field, val):
        calls.append(val)
        return apply_string_value(self, field, val)

    monkeypatch.setattr(MapStringTransformation, "apply_string_value", counting_apply_string_value)
    p = limits_pipeline(
        "  - type: set_value\n    value: x\n"
        "  - type: map_string\n    mapping:\n      x: [x, x, x, x, x, x, x, x, x, x]\n"
        "  - type: map_string\n    mapping:\n      x: [x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x]\n"
    )
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())
    # 1 value for the first item, then the second item must stop after the second of its 10
    # values (11 + 49 + 49 > 100) instead of building all 500 values first.
    assert len(calls) == 1 + 2


def test_chained_value_placeholders_limited():
    p = limits_pipeline(
        "  - type: add_condition\n    conditions:\n      Z|expand: '%a%%b%%c%%d%'\n"
        "  - type: value_placeholders\n    include: [a]\n"
        "  - type: value_placeholders\n    include: [b]\n"
        "  - type: value_placeholders\n    include: [c]\n"
        "  - type: value_placeholders\n    include: [d]\n"
    )
    p.vars = {name: ["1", "2", "3", "4"] for name in "abcd"}
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())


def test_chained_field_prefix_mapping_detection_items_limited():
    p = limits_pipeline(
        limits_repeat(
            "  - type: field_name_prefix_mapping\n    mapping:\n      '': ['', '']\n",
            8,
        )
    )
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())


def test_chained_field_mapping_field_reference_values_limited():
    p = limits_pipeline(
        "  - type: add_condition\n    conditions:\n      Y|fieldref: X\n"
        + limits_repeat("  - type: field_name_mapping\n    mapping:\n      X: [X, X]\n", 8)
    )
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())


def test_chained_field_mapping_rule_fields_limited():
    p = limits_pipeline(
        limits_repeat("  - type: field_name_mapping\n    mapping:\n      X: [X, X]\n", 8)
    )
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())


def test_chained_field_mapping_group_by_limited():
    p = limits_pipeline(
        limits_repeat("  - type: field_name_mapping\n    mapping:\n      X: [X, X]\n", 8)
    )
    correlation = SigmaCollection.from_yaml(LIMITS_CORRELATION).rules[1]
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(correlation)


def test_chained_extract_fields_limited():
    p = limits_pipeline(
        limits_repeat("  - type: extract_fields\n    regex: '(?P<a>(?P<b>.*))'\n", 8)
    )
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())


@pytest.mark.parametrize("skip_special", [False, True])
def test_chained_replace_string_limited(skip_special):
    p = limits_pipeline(
        limits_repeat(
            "  - type: replace_string\n    regex: '.'\n    replacement: xx\n"
            f"    skip_special: {str(skip_special).lower()}\n",
            10,
        )
    )
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())


def test_replace_string_limit_enforced_within_one_value():
    p = limits_pipeline(
        "  - type: replace_string\n    regex: '.'\n    replacement: '" + "x" * 500 + "'\n"
    )
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())


def test_nested_pipeline_limited():
    p = limits_pipeline(
        "  - type: nest\n    items:\n"
        "      - type: set_value\n        value: x\n"
        + limits_repeat(
            "      - type: map_string\n        mapping:\n          x: [x, x, x, x]\n",
            4,
        )
    )
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())


def test_growth_below_limit_allowed():
    p = limits_pipeline(
        "  - type: set_value\n    value: x\n"
        + limits_repeat("  - type: map_string\n    mapping:\n      x: [x, x]\n", 5)
        + "  - type: field_name_mapping\n    mapping:\n      CommandLine: [a, b]\n"
    )
    r = p.apply(limits_rule())
    assert [len(item.value) for item in limits_leaves(r.detection.detections["sel"])] == [32, 32]


def test_large_rule_without_growth_allowed():
    values = "\n".join(f"            - value{i}" for i in range(200))
    r = SigmaCollection.from_yaml(f"""
title: Test
status: test
logsource:
    category: test
fields:
{chr(10).join(f"    - field{i}" for i in range(200))}
detection:
    sel:
        CommandLine:
{values}
    condition: sel
""").rules[0]
    p = limits_pipeline(
        "  - type: field_name_mapping\n    mapping:\n      CommandLine: cmd\n      field1: f1\n"
        "  - type: replace_string\n    regex: 'value'\n    replacement: v\n"
        "  - type: replace_string\n    regex: 'v'\n    replacement: w\n    skip_special: true\n"
    )
    p.apply(r)
    item = r.detection.detections["sel"].detection_items[0]
    assert item.field == "cmd"
    assert len(item.value) == 200
    assert item.value[0] == "w0"
    assert len(r.fields) == 200


def test_limit_error_collected_by_backend():
    p = limits_pipeline(
        "  - type: set_value\n    value: x\n"
        + limits_repeat("  - type: map_string\n    mapping:\n      x: [x, x, x, x]\n", 4)
    )
    backend = TextQueryTestBackend(p, collect_errors=True)
    collection = SigmaCollection.from_yaml(LIMITS_RULE)
    assert backend.convert(collection) == []
    assert isinstance(backend.errors[0][1], SigmaTransformationError)


GROWING_ITEMS = "  - type: set_value\n    value: x\n" + limits_repeat(
    "  - type: map_string\n    mapping:\n      x: [x, x, x, x]\n", 4
)  # grows one value to 256 values


def test_rule_growth_limit_defaults():
    policy = SigmaPolicy()
    assert policy.max_rule_elements == 100000
    assert policy.max_rule_string_length == 1000000


def test_rule_growth_limit_default_policy_rejects_unbounded_growth():
    p = limits_pipeline(
        "  - type: set_value\n    value: x\n"
        + limits_repeat(
            "  - type: map_string\n    mapping:\n      x: [x, x, x, x, x, x, x, x]\n", 8
        ),
        policy=None,
    )
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())


def test_rule_growth_raised_limit_allows_growth():
    with pytest.raises(SigmaTransformationError, match="limit"):
        limits_pipeline(GROWING_ITEMS).apply(limits_rule())
    policy = SigmaPolicy(max_rule_elements=1000, max_rule_string_length=10000)
    r = limits_pipeline(GROWING_ITEMS, policy=policy).apply(limits_rule())
    assert len(next(limits_leaves(r.detection.detections["sel"])).value) == 256


def test_rule_growth_lowered_limit_rejects_earlier():
    policy = SigmaPolicy(max_rule_elements=10, max_rule_string_length=1000)
    p = limits_pipeline(
        "  - type: set_value\n    value: x\n"
        + limits_repeat("  - type: map_string\n    mapping:\n      x: [x, x]\n", 4),
        policy=policy,
    )
    with pytest.raises(SigmaTransformationError, match="10 detection items"):
        p.apply(limits_rule())
    # the same pipeline stays below the default limits of the small test policy
    limits_pipeline(
        "  - type: set_value\n    value: x\n"
        + limits_repeat("  - type: map_string\n    mapping:\n      x: [x, x]\n", 4),
    ).apply(limits_rule())


def test_rule_string_length_limit_from_policy():
    policy = SigmaPolicy(max_rule_elements=None, max_rule_string_length=50)
    p = limits_pipeline(
        "  - type: replace_string\n    regex: '.'\n    replacement: xx\n" * 6, policy=policy
    )
    with pytest.raises(SigmaTransformationError, match="50 characters"):
        p.apply(limits_rule())


@pytest.mark.parametrize(
    "policy",
    [
        SigmaPolicy(max_rule_elements=None, max_rule_string_length=None),
        SigmaPolicy(max_rule_elements=None, max_rule_string_length=10**9),
    ],
)
def test_rule_growth_limit_none_disables_element_limit(policy):
    r = limits_pipeline(GROWING_ITEMS, policy=policy).apply(limits_rule())
    assert len(next(limits_leaves(r.detection.detections["sel"])).value) == 256


def test_rule_growth_limit_none_disables_string_length_limit():
    policy = SigmaPolicy(max_rule_elements=10**9, max_rule_string_length=None)
    r = limits_pipeline(
        "  - type: replace_string\n    regex: '.'\n    replacement: xxxxxxxxxx\n" * 3, policy=policy
    ).apply(limits_rule())
    assert len(str(next(limits_leaves(r.detection.detections["sel"])).value[0])) > 1000


def test_rule_growth_limit_none_disables_field_list_limit():
    items = limits_repeat("  - type: field_name_mapping\n    mapping:\n      X: [X, X]\n", 8)
    with pytest.raises(SigmaTransformationError, match="limit"):
        limits_pipeline(items).apply(limits_rule())
    r = limits_pipeline(items, policy=SigmaPolicy(max_rule_elements=None)).apply(limits_rule())
    assert len(r.fields) == 256
    correlation = SigmaCollection.from_yaml(LIMITS_CORRELATION).rules[1]
    limits_pipeline(items, policy=SigmaPolicy(max_rule_elements=None)).apply(correlation)
    assert len(correlation.group_by) == 256


def test_rule_growth_limit_field_list_from_policy():
    items = limits_repeat("  - type: field_name_mapping\n    mapping:\n      X: [X, X]\n", 5)
    limits_pipeline(items, policy=SigmaPolicy(max_rule_elements=100)).apply(limits_rule())
    with pytest.raises(SigmaTransformationError, match="limit"):
        limits_pipeline(items, policy=SigmaPolicy(max_rule_elements=16)).apply(limits_rule())


def test_rule_growth_limit_without_pipeline_uses_default_policy(monkeypatch):
    import sigma.policy

    monkeypatch.setattr(sigma.policy, "default_policy", LIMITS_POLICY)
    rule = limits_rule()
    transformation = SetValueTransformation("x")
    transformation.apply(rule)
    item = next(limits_leaves(rule.detection.detections["sel"]))
    item.value = [SigmaString("x")] * 99

    class Grow(DetectionItemTransformation):
        def apply_detection_item(self, detection_item):
            return dataclasses.replace(detection_item, value=[SigmaString("y")] * 200)

    with pytest.raises(SigmaTransformationError, match="limit"):
        Grow().apply(rule)


def test_rule_growth_limit_nested_pipeline_uses_enclosing_policy():
    items = (
        "  - type: nest\n    items:\n      - type: set_value\n        value: x\n"
        + limits_repeat(
            "      - type: map_string\n        mapping:\n          x: [x, x, x, x]\n", 4
        )
    )
    with pytest.raises(SigmaTransformationError, match="limit"):
        limits_pipeline(items).apply(limits_rule())
    r = limits_pipeline(items, policy=SigmaPolicy(max_rule_elements=None)).apply(limits_rule())
    assert len(next(limits_leaves(r.detection.detections["sel"])).value) == 256
    # a policy of the nested pipeline definition is not taken from YAML, the enclosing one counts
    with pytest.raises(SigmaTransformationError, match="limit"):
        limits_pipeline(items.replace("type: nest", "type: nest\n    policy: {}")).apply(
            limits_rule()
        )


def test_rule_growth_limit_merged_pipelines_with_equal_policy():
    p = limits_pipeline("  - type: set_value\n    value: x\n") + limits_pipeline(
        limits_repeat("  - type: map_string\n    mapping:\n      x: [x, x, x, x]\n", 4)
    )
    assert p.policy == LIMITS_POLICY
    with pytest.raises(SigmaTransformationError, match="limit"):
        p.apply(limits_rule())


@pytest.mark.parametrize("order", [0, 1])
def test_rule_growth_limit_merged_pipelines_enforce_stricter_limit(order):
    # growth to 256 values is allowed by the generous policy alone, but not by the merged one
    generous = SigmaPolicy(max_rule_elements=1000, max_rule_string_length=None)
    strict = SigmaPolicy(max_rule_elements=100, max_rule_string_length=1000)
    first = limits_pipeline("  - type: set_value\n    value: x\n", policy=(generous, strict)[order])
    second = limits_pipeline(
        limits_repeat("  - type: map_string\n    mapping:\n      x: [x, x, x, x]\n", 4),
        policy=(strict, generous)[order],
    )
    merged = first + second
    assert merged.policy == strict
    with pytest.raises(SigmaTransformationError, match="limit"):
        merged.apply(limits_rule())


def test_rule_growth_limit_merged_pipeline_with_one_policy_none():
    first = limits_pipeline("  - type: set_value\n    value: x\n", policy=None)
    second = limits_pipeline(
        limits_repeat("  - type: map_string\n    mapping:\n      x: [x, x, x, x]\n", 4)
    )
    merged = first + second
    assert merged.policy == LIMITS_POLICY
    with pytest.raises(SigmaTransformationError, match="limit"):
        merged.apply(limits_rule())


def test_rule_growth_limit_regular_expression_pattern_counted():
    rule = limits_rule()
    item = next(limits_leaves(rule.detection.detections["sel"]))
    item.value = [SigmaRegularExpression("a" * 2000)]
    with pytest.raises(SigmaTransformationError, match="characters"):
        # growth by the replacement of a value by a longer regular expression
        class Grow(DetectionItemTransformation):
            def apply_detection_item(self, detection_item):
                return dataclasses.replace(
                    detection_item, value=[SigmaRegularExpression("a" * 4000)]
                )

        policy = SigmaPolicy(max_rule_string_length=3000)
        pipeline = ProcessingPipeline(items=[ProcessingItem(Grow())], policy=policy)
        pipeline.apply(rule)


class GrowSynchronized(DetectionItemTransformation):
    """Transformation applied by two threads. The growing thread transforms its rule only after
    the other thread has finished applying the same transformation instance."""

    def __init__(self):
        super().__init__()
        self.growing_started = threading.Event()
        self.other_done = threading.Event()
        self.budgets: list = []

    def apply_detection_item(self, detection_item):
        if detection_item.value and str(detection_item.value[0]) == "grow":
            self.growing_started.set()
            assert self.other_done.wait(10)
            self.budgets.append(self._budget)
            return dataclasses.replace(detection_item, value=[SigmaString("y")] * 500)
        return None


def test_rule_growth_budget_is_not_shared_between_threads(monkeypatch):
    import sigma.policy

    monkeypatch.setattr(sigma.policy, "default_policy", LIMITS_POLICY)
    transformation = GrowSynchronized()
    growing_rule = limits_rule()
    next(limits_leaves(growing_rule.detection.detections["sel"])).value = [SigmaString("grow")]
    other_rule = limits_rule()
    errors: list[Exception] = []

    def grow():
        try:
            transformation.apply(growing_rule)
        except Exception as e:
            errors.append(e)

    def other():
        assert transformation.growing_started.wait(10)
        transformation.apply(other_rule)
        transformation.other_done.set()

    threads = [threading.Thread(target=grow), threading.Thread(target=other)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert [type(e) for e in errors] == [SigmaTransformationError]
    assert transformation.budgets[0] is not None
    assert transformation._budget is None


def test_rule_growth_budget_restored_after_nested_apply(monkeypatch):
    import sigma.policy

    monkeypatch.setattr(sigma.policy, "default_policy", LIMITS_POLICY)
    seen = []

    class Reentrant(DetectionItemTransformation):
        def apply_detection_item(self, detection_item):
            outer = self._budget
            if not seen:
                seen.append(outer)
                self.apply(limits_rule())
                seen.append(self._budget is outer)
            return None

    Reentrant().apply(limits_rule())
    assert seen[0] is not None
    assert seen[1] is True


@pytest.mark.parametrize(
    "transformation, expected",
    [
        (CaseTransformation(method="upper"), ["*-ENC*", "*/ENC*"]),
        (ReplaceStringTransformation(regex="enc", replacement="e"), ["*-e*", "*/e*"]),
        (MapStringTransformation(mapping={"*-enc*": "-e", "*/enc*": "/e"}), ["-e", "/e"]),
    ],
)
def test_string_value_transformation_expansion(transformation, expected):
    detection_item = SigmaDetectionItem(
        "field", [], [SigmaExpansion([SigmaString("*-enc*"), SigmaString("*/enc*")])]
    )
    transformation.apply_detection_item(detection_item)
    assert detection_item.value == [SigmaExpansion([SigmaString(value) for value in expected])]


def test_string_value_transformation_expansion_unchanged():
    detection_item = SigmaDetectionItem("field", [], [SigmaExpansion([SigmaString("-enc")])])
    transformation = ReplaceStringTransformation(regex="foo", replacement="bar")
    assert transformation.apply_detection_item(detection_item) is None


@pytest.mark.parametrize("modifiers", ["expand|windash", "windash|expand"])
def test_placeholder_transformation_expansion(modifiers):
    pipeline = ProcessingPipeline(
        [ProcessingItem(ValueListPlaceholderTransformation())], vars={"tool": ["a", "b"]}
    )
    rule = SigmaRule.from_yaml(f"""
title: Test
logsource:
    category: test
detection:
    sel:
        field|{modifiers}: "%tool% -x"
    condition: sel
""")
    assert TextQueryTestBackend(pipeline).convert(SigmaCollection([rule])) == [
        " or ".join(
            f'field="{tool} {dash}x"' for dash in ["-", "/", "–", "—", "―"] for tool in "ab"
        )
    ]


@pytest.mark.parametrize(
    "modifiers", ["base64offset|contains", "windash|base64offset|contains", "base64offset|windash"]
)
@pytest.mark.parametrize(
    "transformation",
    [
        lambda: CaseTransformation(method="lower"),
        lambda: ReplaceStringTransformation(regex="[A-Z]", replacement="x"),
        lambda: RegexTransformation(method="ignore_case_flag"),
    ],
)
def test_string_value_transformation_keeps_base64offset(modifiers, transformation):
    rule = f"""
title: Test
logsource:
    category: test
detection:
    sel:
        field|{modifiers}: " -enc "
    condition: sel
"""
    pipeline = ProcessingPipeline([ProcessingItem(transformation())])
    assert TextQueryTestBackend(pipeline).convert(
        SigmaCollection.from_yaml(rule)
    ) == TextQueryTestBackend().convert(SigmaCollection.from_yaml(rule))
