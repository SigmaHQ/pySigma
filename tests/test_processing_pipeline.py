import pytest
import yaml
from copy import deepcopy
from dataclasses import dataclass
import re
from textwrap import dedent
from sigma.processing.condition_expressions import ConditionAND, ConditionIdentifier, ConditionNOT
from sigma.processing.finalization import ConcatenateQueriesFinalizer, JSONFinalizer
from sigma.processing.pipeline import (
    ProcessingPipeline,
    ProcessingItem,
    QueryPostprocessingItem,
    SigmaPipelineParsingError,
)
from sigma.processing.transformations import transformations
from sigma.processing.conditions import (
    DetectionItemProcessingItemAppliedCondition,
    FieldNameProcessingCondition,
    field_name_conditions,
    IncludeFieldCondition,
    LogsourceCondition,
    rule_conditions,
    RuleProcessingCondition,
    detection_item_conditions,
    DetectionItemProcessingCondition,
    FieldNameProcessingItemAppliedCondition,
)
from sigma.processing.postprocessing import EmbedQueryTransformation
from sigma.processing.transformations import (
    SetStateTransformation,
    PreprocessingTransformation,
    FieldMappingTransformation,
    AddFieldnamePrefixTransformation,
    FieldFunctionTransformation,
)
from sigma.rule import SigmaRule, SigmaDetectionItem
from sigma.exceptions import (
    SigmaConfigurationError,
    SigmaError,
    SigmaPipelineConditionError,
    SigmaSecurityError,
    SigmaTypeError,
)
from sigma.processing.finalization import TemplateFinalizer
from sigma.processing.postprocessing import QueryTemplateTransformation
from sigma.policy import SigmaPolicy
from sigma.types import SigmaString, SigmaFieldReference


@dataclass
class RuleConditionTrue(RuleProcessingCondition):
    dummy: str

    def match(self, rule: SigmaRule) -> bool:
        return True


@dataclass
class RuleConditionFalse(RuleProcessingCondition):
    dummy: str

    def match(self, rule: SigmaRule) -> bool:
        return False


@dataclass
class DetectionItemConditionTrue(DetectionItemProcessingCondition):
    dummy: str

    def match(self, detection_item: SigmaDetectionItem) -> bool:
        return True


@dataclass
class DetectionItemConditionFalse(DetectionItemProcessingCondition):
    dummy: str

    def match(self, detection_item: SigmaDetectionItem) -> bool:
        return False


@dataclass
class FieldNameConditionTrue(FieldNameProcessingCondition):
    dummy: str

    def match_field_name(self, field_name: str) -> bool:
        return True


@dataclass
class FieldNameConditionFalse(FieldNameProcessingCondition):
    dummy: str

    def match_field_name(self, field_name: str) -> bool:
        return False


@dataclass
class FieldNameConditionTrue(FieldNameProcessingCondition):
    dummy: str

    def match_field_name(self, field_name: str) -> bool:
        return True


@dataclass
class FieldNameConditionFalse(FieldNameProcessingCondition):
    dummy: str

    def match_field_name(self, field_name: str) -> bool:
        return False


@dataclass
class TransformationPrepend(PreprocessingTransformation):
    s: str

    def apply(self, rule: SigmaRule) -> SigmaRule:
        super().apply(rule)
        rule.title = self.s + rule.title
        return rule


@dataclass
class TransformationAppend(PreprocessingTransformation):
    s: str

    def apply(self, rule: SigmaRule) -> SigmaRule:
        super().apply(rule)
        rule.title += self.s
        return rule


@pytest.fixture(autouse=True)
def inject_test_classes(monkeypatch):
    monkeypatch.setitem(rule_conditions, "true", RuleConditionTrue)
    monkeypatch.setitem(rule_conditions, "false", RuleConditionFalse)
    monkeypatch.setitem(detection_item_conditions, "true", DetectionItemConditionTrue)
    monkeypatch.setitem(detection_item_conditions, "false", DetectionItemConditionFalse)
    monkeypatch.setitem(field_name_conditions, "true", FieldNameConditionTrue)
    monkeypatch.setitem(field_name_conditions, "false", FieldNameConditionFalse)
    monkeypatch.setitem(transformations, "prepend", TransformationPrepend)
    monkeypatch.setitem(transformations, "append", TransformationAppend)


@pytest.fixture
def sigma_rule():
    return SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {
                "test": {"field": "value"},
                "condition": "test",
            },
        }
    )


@pytest.fixture
def detection_item():
    return SigmaDetectionItem("field", [], [SigmaString("value")])


@pytest.fixture
def processing_item_dict():
    return {
        "id": "test",
        "rule_conditions": [
            {"type": "true", "dummy": "test-true"},
            {"type": "false", "dummy": "test-false"},
        ],
        "rule_cond_op": "or",
        "detection_item_conditions": [
            {"type": "true", "dummy": "test-true"},
            {"type": "false", "dummy": "test-false"},
        ],
        "detection_item_cond_op": "or",
        "field_name_conditions": [
            {"type": "true", "dummy": "test-true"},
            {"type": "false", "dummy": "test-false"},
        ],
        "field_name_cond_op": "or",
        "type": "append",
        "s": "Test",
    }


@pytest.fixture
def processing_item_with_condition_expr_dict():
    return {
        "id": "test",
        "rule_conditions": {
            "cond1": {"type": "true", "dummy": "test-true"},
            "cond2": {"type": "false", "dummy": "test-false"},
        },
        "rule_cond_expr": "cond1 and not cond2",
        "detection_item_conditions": {
            "cond1": {"type": "true", "dummy": "test-true"},
            "cond2": {"type": "false", "dummy": "test-false"},
        },
        "detection_item_cond_expr": "cond1 and not cond2",
        "field_name_conditions": {
            "cond1": {"type": "true", "dummy": "test-true"},
            "cond2": {"type": "false", "dummy": "test-false"},
        },
        "field_name_cond_expr": "cond1 and not cond2",
        "type": "append",
        "s": "Test",
    }


@pytest.fixture
def processing_item_dict_with_error():
    return {
        "id": "test",
        "rule_conditions": [
            {"type": "true", "dummy": "test-true"},
            {"dummy": "test-false"},
        ],
        "rule_cond_op": "or",
        "type": "append",
        "s": "Test",
    }


@pytest.fixture
def processing_item():
    return ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        rule_condition_linking=any,
        rule_conditions=[
            RuleConditionTrue(dummy="test-true"),
            RuleConditionFalse(dummy="test-false"),
        ],
        detection_item_condition_linking=any,
        detection_item_conditions=[
            DetectionItemConditionTrue(dummy="test-true"),
            DetectionItemConditionFalse(dummy="test-false"),
        ],
        field_name_condition_linking=any,
        field_name_conditions=[
            FieldNameConditionTrue(dummy="test-true"),
            FieldNameConditionFalse(dummy="test-false"),
        ],
        identifier="test",
    )


@pytest.fixture
def processing_item_with_condition_expr():
    return ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        rule_conditions={
            "cond1": RuleConditionTrue(dummy="test-true"),
            "cond2": RuleConditionFalse(dummy="test-false"),
        },
        rule_condition_expression=ConditionAND(
            0, ConditionIdentifier(0, "cond1"), ConditionNOT(10, ConditionIdentifier(14, "cond2"))
        ),
        detection_item_conditions={
            "cond1": DetectionItemConditionTrue(dummy="test-true"),
            "cond2": DetectionItemConditionFalse(dummy="test-false"),
        },
        detection_item_condition_expression=ConditionAND(
            0, ConditionIdentifier(0, "cond1"), ConditionNOT(10, ConditionIdentifier(14, "cond2"))
        ),
        field_name_conditions={
            "cond1": FieldNameConditionTrue(dummy="test-true"),
            "cond2": FieldNameConditionFalse(dummy="test-false"),
        },
        field_name_condition_expression=ConditionAND(
            0, ConditionIdentifier(0, "cond1"), ConditionNOT(10, ConditionIdentifier(14, "cond2"))
        ),
        identifier="test",
    )


@pytest.fixture
def postprocessing_item_dict():
    return {
        "id": "test",
        "rule_conditions": [
            {"type": "true", "dummy": "test-true"},
            {"type": "false", "dummy": "test-false"},
        ],
        "rule_cond_op": "or",
        "type": "embed",
        "prefix": "[ ",
        "suffix": " ]",
    }


@pytest.fixture
def postprocessing_item():
    return QueryPostprocessingItem(
        transformation=EmbedQueryTransformation(prefix="[ ", suffix=" ]"),
        rule_condition_linking=any,
        rule_conditions=[
            RuleConditionTrue(dummy="test-true"),
            RuleConditionFalse(dummy="test-false"),
        ],
        identifier="test",
    )


@pytest.fixture
def processing_pipeline_vars():
    return {
        "test_string": "abc",
        "test_number": 123,
    }


@pytest.fixture
def dummy_processing_pipeline():
    return ProcessingPipeline(items=[], vars=dict())


def test_processingitem_fromdict(processing_item_dict, processing_item):
    assert ProcessingItem.from_dict(processing_item_dict) == processing_item


def test_processingitem_fromdict_with_condition_expr(
    processing_item_with_condition_expr_dict, processing_item_with_condition_expr, sigma_rule
):
    assert (
        ProcessingItem.from_dict(processing_item_with_condition_expr_dict)
        == processing_item_with_condition_expr
    )


def test_processingitem_condition_expr_unreferenced_rule_condition():
    with pytest.raises(SigmaPipelineConditionError, match="Rule condition.*contains unreferenced"):
        ProcessingItem(
            transformation=TransformationAppend(s="Test"),
            rule_conditions={
                "cond1": RuleConditionTrue(dummy="test-true"),
                "cond2": RuleConditionFalse(dummy="test-false"),
                "cond3": RuleConditionTrue(dummy="test-unreferenced"),
            },
            rule_condition_expression=ConditionAND(
                0,
                ConditionIdentifier(0, "cond1"),
                ConditionNOT(10, ConditionIdentifier(14, "cond2")),
            ),
            identifier="test",
        )


def test_processingitem_condition_expr_unreferenced_detection_item_condition():
    with pytest.raises(
        SigmaPipelineConditionError, match="Detection item condition.*contains unreferenced"
    ):
        ProcessingItem(
            transformation=TransformationAppend(s="Test"),
            detection_item_conditions={
                "cond1": DetectionItemConditionTrue(dummy="test-true"),
                "cond2": DetectionItemConditionFalse(dummy="test-false"),
                "cond3": DetectionItemConditionTrue(dummy="test-unreferenced"),
            },
            detection_item_condition_expression=ConditionAND(
                0,
                ConditionIdentifier(0, "cond1"),
                ConditionNOT(10, ConditionIdentifier(14, "cond2")),
            ),
            identifier="test",
        )


def test_processingitem_condition_expr_unreferenced_field_name_condition():
    with pytest.raises(
        SigmaPipelineConditionError, match="Field name condition.*contains unreferenced"
    ):
        ProcessingItem(
            transformation=TransformationAppend(s="Test"),
            field_name_conditions={
                "cond1": FieldNameConditionTrue(dummy="test-true"),
                "cond2": FieldNameConditionFalse(dummy="test-false"),
                "cond3": FieldNameConditionTrue(dummy="test-unreferenced"),
            },
            field_name_condition_expression=ConditionAND(
                0,
                ConditionIdentifier(0, "cond1"),
                ConditionNOT(10, ConditionIdentifier(14, "cond2")),
            ),
            identifier="test",
        )


def test_processingitem_default_linking():
    processing_item = ProcessingItem(transformation=TransformationAppend(s="Test"))
    assert processing_item.rule_condition_linking == all
    assert processing_item.detection_item_condition_linking == all
    assert processing_item.field_name_condition_linking == all


def test_processingitem_fromdict_without_id(processing_item_dict, processing_item):
    del processing_item_dict["id"]
    item1 = ProcessingItem.from_dict(processing_item_dict)
    item2 = ProcessingItem.from_dict(processing_item_dict)

    # Should generate deterministic identifiers when no ID is provided
    assert item1.identifier is not None
    assert item2.identifier is not None
    assert item1.identifier == item2.identifier
    assert len(item1.identifier) == 16  # SHA256 hash truncated to 16 chars


def test_processingitem_fromdict_missing_condition_type():
    with pytest.raises(SigmaConfigurationError, match="Missing condition type.*2"):
        ProcessingItem.from_dict(
            {
                "id": "test",
                "rule_conditions": [
                    {"type": "true", "dummy": "test-true"},
                    {"dummy": "test-missing"},
                ],
                "rule_cond_op": "or",
                "type": "append",
                "s": "Test",
            }
        )


def test_processingitem_fromdict_unknown_condition_type():
    with pytest.raises(SigmaConfigurationError, match="Unknown condition type.*2"):
        ProcessingItem.from_dict(
            {
                "id": "test",
                "rule_conditions": [
                    {"type": "true", "dummy": "test-true"},
                    {"type": "unknown", "dummy": "test-false"},
                ],
                "rule_cond_op": "or",
                "type": "append",
                "s": "Test",
            }
        )


def test_processingitem_fromdict_unknown_parameter():
    with pytest.raises(SigmaConfigurationError, match="Error in condition.*2"):
        ProcessingItem.from_dict(
            {
                "id": "test",
                "rule_conditions": [
                    {"type": "true", "dummy": "test-true"},
                    {"type": "false", "unknown": "test-false"},
                ],
                "rule_cond_op": "or",
                "type": "append",
                "s": "Test",
            }
        ) == ProcessingItem(
            rule_conditions=[
                RuleConditionTrue(dummy="test-true"),
                RuleConditionFalse(dummy="test-false"),
            ],
            rule_condition_linking=any,
            transformation=TransformationAppend(s="Test"),
        )


def test_processingitem_fromdict_missing_transformation_type():
    with pytest.raises(SigmaConfigurationError, match="Missing transformation type"):
        ProcessingItem.from_dict(
            {
                "id": "test",
                "rule_conditions": [
                    {"type": "true", "dummy": "test-true"},
                    {"type": "false", "dummy": "test-false"},
                ],
                "rule_cond_op": "or",
                "s": "Test",
            }
        )


def test_processingitem_fromdict_unknown_transformation_type():
    with pytest.raises(SigmaConfigurationError, match="Unknown transformation type"):
        ProcessingItem.from_dict(
            {
                "id": "test",
                "rule_conditions": [
                    {"type": "true", "dummy": "test-true"},
                    {"type": "false", "dummy": "test-false"},
                ],
                "rule_cond_op": "or",
                "type": "unknown",
                "s": "Test",
            }
        )


def test_processingitem_fromdict_unknown_transformation_parameter():
    with pytest.raises(SigmaConfigurationError, match="Error in transformation"):
        ProcessingItem.from_dict(
            {
                "id": "test",
                "rule_conditions": [
                    {"type": "true", "dummy": "test-true"},
                    {"type": "false", "dummy": "test-false"},
                ],
                "rule_cond_op": "or",
                "type": "append",
                "unknown": "Test",
            }
        )


def test_processingitem_apply(processing_item, sigma_rule):
    applied = processing_item.apply(sigma_rule)
    assert applied and sigma_rule.title == "TestTest"


def test_processingitem_apply_condition_expr(processing_item_with_condition_expr, sigma_rule):
    applied = processing_item_with_condition_expr.apply(sigma_rule)
    assert applied and sigma_rule.title == "TestTest"


def test_processingitem_apply_condition_expr(processing_item_with_condition_expr, sigma_rule):
    applied = processing_item_with_condition_expr.apply(sigma_rule)
    assert applied and sigma_rule.title == "TestTest"


def test_processingitem_apply_notapplied_all_with_false(sigma_rule):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        rule_condition_linking=all,
        rule_conditions=[
            RuleConditionTrue(dummy="test-true"),
            RuleConditionFalse(dummy="test-false"),
        ],
    )
    applied = processing_item.apply(sigma_rule)
    assert not applied and sigma_rule.title == "Test"


def test_processingitem_apply_negated_true(sigma_rule):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        rule_condition_negation=True,
        rule_conditions=[
            RuleConditionTrue(dummy="test-true"),
        ],
    )
    applied = processing_item.apply(sigma_rule)
    assert not applied and sigma_rule.title == "Test"


def test_processingitem_apply_negated_false(sigma_rule):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        rule_condition_negation=True,
        rule_conditions=[
            RuleConditionFalse(dummy="test-false"),
        ],
    )
    applied = processing_item.apply(sigma_rule)
    assert applied and sigma_rule.title == "TestTest"


def test_processingitem_apply_notapplied_all_with_false(sigma_rule):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        rule_condition_linking=all,
        rule_conditions=[
            RuleConditionTrue(dummy="test-true"),
            RuleConditionFalse(dummy="test-false"),
        ],
    )
    applied = processing_item.apply(sigma_rule)
    assert not applied and sigma_rule.title == "Test"


def test_processingitem_match_detection_item(detection_item):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        detection_item_condition_linking=any,
        detection_item_conditions=[
            DetectionItemConditionTrue(dummy="test-true"),
            DetectionItemConditionFalse(dummy="test-false"),
        ],
    )
    assert processing_item.match_detection_item(detection_item) == True


def test_processingitem_match_detection_item_dict_detections(detection_item):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        detection_item_conditions={
            "cond1": DetectionItemConditionTrue(dummy="test-true"),
            "cond2": DetectionItemConditionFalse(dummy="test-false"),
        },
        detection_item_condition_linking=any,
    )
    assert processing_item.match_detection_item(detection_item) == True


def test_processingitem_match_detection_item_dict_detections(detection_item):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        detection_item_conditions={
            "cond1": DetectionItemConditionTrue(dummy="test-true"),
            "cond2": DetectionItemConditionFalse(dummy="test-false"),
        },
        detection_item_condition_linking=any,
    )
    assert processing_item.match_detection_item(detection_item) == True


def test_processingitem_match_detection_item_all_with_false(detection_item):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        detection_item_condition_linking=all,
        detection_item_conditions=[
            DetectionItemConditionTrue(dummy="test-true"),
            DetectionItemConditionFalse(dummy="test-false"),
        ],
    )
    assert processing_item.match_detection_item(detection_item) == False


def test_processingitem_match_detection_item_any_without_true(detection_item):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        detection_item_condition_linking=any,
        detection_item_conditions=[
            DetectionItemConditionFalse(dummy="test-true"),
            DetectionItemConditionFalse(dummy="test-false"),
        ],
    )
    assert processing_item.match_detection_item(detection_item) == False


def test_processingitem_match_detection_item_negated_true(detection_item):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        detection_item_condition_negation=True,
        detection_item_conditions=[
            DetectionItemConditionTrue(dummy="test-true"),
        ],
    )
    assert processing_item.match_detection_item(detection_item) == False


def test_processingitem_match_detection_item_negated_false(detection_item):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        detection_item_condition_negation=True,
        detection_item_conditions=[
            DetectionItemConditionFalse(dummy="test-false"),
        ],
    )
    assert processing_item.match_detection_item(detection_item)


def test_processingitem_match_detection_item_with_expression_false(detection_item):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        detection_item_conditions={
            "cond1": DetectionItemConditionTrue(dummy="test-true"),
            "cond2": DetectionItemConditionTrue(dummy="test-false"),
        },
        detection_item_condition_expression=ConditionAND(
            0, ConditionIdentifier(0, "cond1"), ConditionNOT(10, ConditionIdentifier(14, "cond2"))
        ),
    )
    assert not processing_item.match_detection_item(detection_item)


def test_processingitem_match_field_name():
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        field_name_conditions=[
            FieldNameConditionTrue(dummy="test-true"),
            FieldNameConditionFalse(dummy="test-false"),
        ],
        field_name_condition_linking=any,
    )
    assert processing_item.match_field_name("field") == True


def test_processingitem_match_field_name_dict_fields():
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        field_name_conditions={
            "cond1": FieldNameConditionTrue(dummy="test-true"),
            "cond2": FieldNameConditionFalse(dummy="test-false"),
        },
        field_name_condition_linking=any,
    )
    assert processing_item.match_field_name("field") == True


def test_processingitem_match_field_name_with_expression():
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        field_name_conditions={
            "cond1": FieldNameConditionTrue(dummy="test-true"),
            "cond2": FieldNameConditionFalse(dummy="test-false"),
        },
        field_name_condition_expression=ConditionAND(
            0, ConditionIdentifier(0, "cond1"), ConditionNOT(10, ConditionIdentifier(14, "cond2"))
        ),
    )
    assert processing_item.match_field_name("field") == True


def test_processingitem_match_field_name_with_expression_false():
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        field_name_conditions={
            "cond1": FieldNameConditionTrue(dummy="test-true"),
            "cond2": FieldNameConditionTrue(dummy="test-false"),
        },
        field_name_condition_expression=ConditionAND(
            0, ConditionIdentifier(0, "cond1"), ConditionNOT(10, ConditionIdentifier(14, "cond2"))
        ),
    )
    assert not processing_item.match_field_name("field")


def test_processingitem_match_field_in_value_no_condition():
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        field_name_conditions=[FieldNameConditionTrue(dummy="test-true")],
        field_name_condition_linking=any,
    )
    processing_item.field_name_condition_expression = None
    processing_item.field_name_condition_linking = None
    with pytest.raises(SigmaPipelineConditionError, match="No field name condition"):
        processing_item.match_field_in_value(SigmaFieldReference("field"))


def test_processingitem_rule_condition_no_list_or_dict():
    with pytest.raises(SigmaTypeError, match="Rule conditions"):
        ProcessingItem(
            rule_conditions=LogsourceCondition(category="test"),
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_detection_item_condition_no_list_or_dict():
    with pytest.raises(SigmaTypeError, match="Detection item conditions"):
        ProcessingItem(
            detection_item_conditions=DetectionItemProcessingItemAppliedCondition("test"),
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_field_name_condition_no_list_or_dict():
    with pytest.raises(SigmaTypeError, match="Field name conditions"):
        ProcessingItem(
            field_name_conditions=IncludeFieldCondition(fields=["test"]),
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_wrong_rule_condition():
    with pytest.raises(SigmaTypeError, match="RuleProcessingCondition"):
        ProcessingItem(
            rule_conditions=[IncludeFieldCondition(fields=["testfield"])],
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_wrong_rule_condition_dict():
    with pytest.raises(SigmaTypeError, match="RuleProcessingCondition"):
        ProcessingItem(
            rule_conditions={"cond": IncludeFieldCondition(fields=["testfield"])},
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_rule_condition_linking_with_expr():
    with pytest.raises(
        SigmaConfigurationError, match="Rule condition expression is mutually exclusive"
    ):
        ProcessingItem(
            rule_condition_linking=any,
            rule_conditions=[
                RuleConditionTrue(dummy="test-true"),
                RuleConditionFalse(dummy="test-false"),
            ],
            rule_condition_expression="cond1 or cond2",
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_detection_item_condition_linking_with_expr():
    with pytest.raises(
        SigmaConfigurationError, match="Detection item condition expression is mutually exclusive"
    ):
        ProcessingItem(
            detection_item_condition_linking=any,
            detection_item_conditions=[
                DetectionItemConditionTrue(dummy="test-true"),
                DetectionItemConditionFalse(dummy="test-false"),
            ],
            detection_item_condition_expression="cond1 or cond2",
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_field_name_condition_linking_with_expr():
    with pytest.raises(SigmaConfigurationError, match="must be provided as mapping"):
        ProcessingItem(
            field_name_condition_linking=any,
            field_name_conditions=[
                FieldNameProcessingItemAppliedCondition("test"),
                FieldNameProcessingItemAppliedCondition("test"),
            ],
            detection_item_condition_expression="cond1 or cond2",
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_rule_condition_expr_with_list():
    with pytest.raises(SigmaConfigurationError, match="mapping from identifiers to conditions"):
        ProcessingItem(
            rule_conditions=[
                RuleConditionTrue(dummy="test-true"),
                RuleConditionFalse(dummy="test-false"),
            ],
            rule_condition_expression="cond1 or cond2",
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_detecton_item_condition_expr_with_list():
    with pytest.raises(SigmaConfigurationError, match="mapping from identifiers to conditions"):
        ProcessingItem(
            detection_item_conditions=[
                DetectionItemConditionTrue(dummy="test-true"),
                DetectionItemConditionFalse(dummy="test-false"),
            ],
            detection_item_condition_expression="cond1 or cond2",
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_wrong_detection_item_condition():
    with pytest.raises(SigmaTypeError, match="DetectionItemProcessingCondition"):
        ProcessingItem(
            detection_item_conditions=[IncludeFieldCondition(fields=["testfield"])],
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_wrong_detection_item_condition_dict():
    with pytest.raises(SigmaTypeError, match="DetectionItemProcessingCondition"):
        ProcessingItem(
            detection_item_conditions={"cond": IncludeFieldCondition(fields=["testfield"])},
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_wrong_field_name_condition():
    with pytest.raises(SigmaTypeError, match="FieldNameProcessingCondition"):
        ProcessingItem(
            field_name_conditions=[LogsourceCondition(category="test")],
            transformation=SetStateTransformation("test", True),
        )


def test_processingitem_wrong_field_name_condition_dict():
    with pytest.raises(SigmaTypeError, match="FieldNameProcessingCondition"):
        ProcessingItem(
            field_name_conditions={"cond": LogsourceCondition(category="test")},
            transformation=SetStateTransformation("test", True),
        )


def test_postprocessingitem_fromdict(postprocessing_item_dict, postprocessing_item):
    assert QueryPostprocessingItem.from_dict(postprocessing_item_dict) == postprocessing_item


@pytest.mark.parametrize("depth", [1, 2])
def test_processingpipeline_nested_postprocessing_fromyaml(sigma_rule, depth):
    item = {"type": "embed", "prefix": "[", "suffix": "]"}
    for _ in range(depth):
        item = {"type": "nest", "items": [item]}
    pipeline = ProcessingPipeline.from_yaml(yaml.safe_dump({"postprocessing": [item]}))
    pipeline.apply(sigma_rule)

    assert pipeline.postprocess_query(sigma_rule, "field=value") == "[field=value]"


@pytest.mark.parametrize("include_mapping", [False, True])
def test_processingpipeline_nested_postprocessing_typed_items(sigma_rule, include_mapping):
    child = QueryPostprocessingItem(EmbedQueryTransformation("[", "]"))
    children = [child]
    if include_mapping:
        children.append({"type": "embed", "prefix": "after:"})
    pipeline = ProcessingPipeline.from_dict(
        {"postprocessing": [{"type": "nest", "items": children}]}
    )
    pipeline.apply(sigma_rule)

    assert pipeline.postprocessing_items[0].transformation.items[0] is child
    expected = "after:[field=value]" if include_mapping else "[field=value]"
    assert pipeline.postprocess_query(sigma_rule, "field=value") == expected


@pytest.mark.parametrize("condition_on", ["outer", "inner"])
@pytest.mark.parametrize("matches", [False, True])
def test_processingpipeline_nested_postprocessing_conditions(sigma_rule, condition_on, matches):
    child = {"id": "inner", "type": "embed", "prefix": "[", "suffix": "]"}
    outer = {"id": "outer", "type": "nest", "items": [child]}
    conditioned = outer if condition_on == "outer" else child
    conditioned["rule_conditions"] = [
        {"type": "logsource", "category": "test" if matches else "other"}
    ]
    pipeline = ProcessingPipeline.from_dict({"postprocessing": [outer]})
    pipeline.apply(sigma_rule)

    expected = "[field=value]" if matches else "field=value"
    assert pipeline.postprocess_query(sigma_rule, "field=value") == expected
    assert sigma_rule.was_processed_by("outer") is (condition_on == "inner" or matches)
    assert sigma_rule.was_processed_by("inner") is matches


@pytest.mark.parametrize("depth", [1, 2])
@pytest.mark.parametrize("allow_template_vars", [False, True])
def test_processingpipeline_nested_postprocessing_options(depth, allow_template_vars):
    from sigma.policy import SigmaPolicy
    from sigma.policy.regex_engine import RE2RegexEngine

    item = {
        "type": "template",
        "template": "{{ query }}",
        "allow_template_vars": not allow_template_vars,
        "vars_allowed_paths": ["ignored"],
    }
    for _ in range(depth):
        item = {
            "type": "nest",
            "items": [item],
            "allow_template_vars": not allow_template_vars,
            "vars_allowed_paths": ["ignored"],
        }
    policy = SigmaPolicy(
        regex_engine=RE2RegexEngine(),
        vars_allowed_paths=("trusted",),
        allow_template_vars=allow_template_vars,
        allow_jinja_templates=True,
    )
    pipeline = ProcessingPipeline.from_dict({"postprocessing": [item]}, policy=policy)
    transformation = pipeline.postprocessing_items[0].transformation
    for _ in range(depth):
        transformation = transformation.items[0].transformation

    assert transformation.vars is None
    assert transformation.policy is not None
    assert transformation.policy.allow_template_vars is allow_template_vars
    assert transformation.policy.vars_allowed_paths == ("trusted",)


def test_processingpipeline_nested_postprocessing_empty(sigma_rule):
    pipeline = ProcessingPipeline.from_dict({"postprocessing": [{"type": "nest", "items": []}]})
    pipeline.apply(sigma_rule)

    assert pipeline.postprocess_query(sigma_rule, "field=value") == "field=value"


@pytest.mark.parametrize("child", [42, "invalid", None])
def test_processingpipeline_nested_postprocessing_invalid_child(child):
    with pytest.raises(SigmaConfigurationError, match="Each item in a postprocessing pipeline"):
        ProcessingPipeline.from_dict({"postprocessing": [{"type": "nest", "items": [child]}]})


def test_processingpipeline_nested_postprocessing_missing_items():
    with pytest.raises(SigmaConfigurationError, match="items"):
        ProcessingPipeline.from_dict({"postprocessing": [{"type": "nest"}]})


def test_processingpipeline_nested_postprocessing_unknown_parameter():
    with pytest.raises(SigmaConfigurationError, match="unexpected keyword argument"):
        ProcessingPipeline.from_dict(
            {"postprocessing": [{"type": "nest", "items": [], "invalid": True}]}
        )


def test_postprocessingitem_apply(postprocessing_item: QueryPostprocessingItem, sigma_rule):
    postprocessing_item.apply(sigma_rule, "field=value") == "[ field=value ]"


def test_postprocessingitem_apply_false_condition(
    postprocessing_item: QueryPostprocessingItem, sigma_rule, monkeypatch
):
    monkeypatch.setattr(postprocessing_item, "rule_conditions", [RuleConditionFalse(dummy="test")])
    assert postprocessing_item.apply(sigma_rule, "field=value") == (
        "field=value",
        False,
    )


def test_postprocessingitem_condition_not_list():
    with pytest.raises(SigmaTypeError, match="must be provided as list"):
        QueryPostprocessingItem(
            transformation=EmbedQueryTransformation(prefix="[ ", suffix=" ]"),
            rule_conditions=RuleConditionTrue(dummy="test-true"),
            identifier="test",
        )


def test_postprocessingitem_wrong_condition_type():
    with pytest.raises(SigmaTypeError, match="is not a RuleProcessingCondition"):
        QueryPostprocessingItem(
            transformation=EmbedQueryTransformation(prefix="[ ", suffix=" ]"),
            rule_conditions=[DetectionItemConditionTrue(dummy="test-true")],
            identifier="test",
        )


def test_processingpipeline_fromdict(
    processing_item_dict,
    processing_item,
    postprocessing_item_dict,
    postprocessing_item,
    processing_pipeline_vars,
):
    assert ProcessingPipeline.from_dict(
        {
            "name": "Test",
            "priority": 10,
            "transformations": [processing_item_dict],
            "postprocessing": [postprocessing_item_dict],
            "finalizers": [
                {
                    "type": "concat",
                    "prefix": "('",
                    "separator": "', '",
                    "suffix": "')",
                }
            ],
            "vars": processing_pipeline_vars,
        }
    ) == ProcessingPipeline(
        name="Test",
        priority=10,
        items=[processing_item],
        postprocessing_items=[postprocessing_item],
        finalizers=[ConcatenateQueriesFinalizer(prefix="('", separator="', '", suffix="')")],
        vars=processing_pipeline_vars,
    )


def test_processingpipeline_fromyaml(
    processing_item_dict, processing_item, postprocessing_item, processing_pipeline_vars
):
    assert (
        ProcessingPipeline.from_yaml("""
        name: Test
        priority: 10
        allowed_backends:
            - test-a
            - test-b
        transformations:
            - id: test
              rule_conditions:
                  - type: "true"
                    dummy: test-true
                  - type: "false"
                    dummy: test-false
              rule_cond_op: or
              detection_item_conditions:
                  - type: "true"
                    dummy: test-true
                  - type: "false"
                    dummy: test-false
              detection_item_cond_op: or
              field_name_conditions:
                  - type: "true"
                    dummy: test-true
                  - type: "false"
                    dummy: test-false
              field_name_cond_op: or
              type: append
              s: Test
        postprocessing:
            - id: test
              type: embed
              prefix: "[ "
              suffix: " ]"
              rule_conditions:
                  - type: "true"
                    dummy: test-true
                  - type: "false"
                    dummy: test-false
              rule_cond_op: or
        finalizers:
            - type: concat
              prefix: "('"
              separator: "', '"
              suffix: "')"
        vars:
            test_string: abc
            test_number: 123
    """)
        == ProcessingPipeline(
            name="Test",
            priority=10,
            items=[processing_item],
            postprocessing_items=[postprocessing_item],
            finalizers=[ConcatenateQueriesFinalizer(prefix="('", separator="', '", suffix="')")],
            vars=processing_pipeline_vars,
            allowed_backends={"test-a", "test-b"},
        )
    )


def test_processingpipeline_fromyaml_invalid(
    processing_item_dict, processing_item, postprocessing_item, processing_pipeline_vars
):
    with pytest.raises(
        SigmaPipelineParsingError, match="Error in parsing of a Sigma processing pipeline"
    ):
        ProcessingPipeline.from_yaml("""
                {not a yaml
            """)


@pytest.mark.parametrize(
    "pipeline_yaml",
    [
        "name: 'unterminated",
        "name: test\n\tpriority: 10",
        "name: !!python/object:os.system test",
    ],
    ids=["scanner-error", "tab-indentation", "unknown-tag"],
)
def test_processingpipeline_fromyaml_invalid_yaml(pipeline_yaml):
    with pytest.raises(
        SigmaPipelineParsingError, match="Error in parsing of a Sigma processing pipeline"
    ):
        ProcessingPipeline.from_yaml(pipeline_yaml)


@pytest.mark.parametrize(
    "pipeline_yaml", ["", "- name: test", "test"], ids=["empty", "list", "string"]
)
def test_processingpipeline_fromyaml_not_a_mapping(pipeline_yaml):
    with pytest.raises(SigmaConfigurationError, match="Processing pipeline must be a mapping"):
        ProcessingPipeline.from_yaml(pipeline_yaml)


@pytest.mark.parametrize("section", ["transformations", "postprocessing", "finalizers"])
@pytest.mark.parametrize("value", [None, "test", {"type": "test"}], ids=["null", "string", "map"])
def test_processingpipeline_fromdict_section_not_a_list(section, value):
    with pytest.raises(
        SigmaConfigurationError, match=f"Processing pipeline {section} must be a list"
    ):
        ProcessingPipeline.from_dict({section: value})


@pytest.mark.parametrize("section", ["transformations", "postprocessing"])
@pytest.mark.parametrize(
    "item", [None, "drop_detection_item", ["x"]], ids=["null", "string", "list"]
)
def test_processingpipeline_fromdict_item_not_a_mapping(section, item):
    with pytest.raises(
        SigmaConfigurationError,
        match="Error in processing rule 1: Processing item must be a mapping",
    ):
        ProcessingPipeline.from_dict({section: [item]})


def test_processingpipeline_fromdict_nested_item_not_a_mapping():
    with pytest.raises(
        SigmaConfigurationError,
        match="Error in transformation: Processing item must be a mapping",
    ):
        ProcessingPipeline.from_dict({"transformations": [{"type": "nest", "items": ["x"]}]})


def test_processingpipeline_fromdict_finalizer_not_a_mapping():
    with pytest.raises(SigmaConfigurationError, match="Finalizer must be a mapping"):
        ProcessingPipeline.from_dict({"finalizers": ["concat"]})


def test_processingpipeline_fromyaml_unknown(
    processing_item_dict, processing_item, postprocessing_item, processing_pipeline_vars
):
    with pytest.raises(SigmaConfigurationError, match="Unknown keys \['transformation'\]"):
        ProcessingPipeline.from_yaml("""
        name: unknown
        priority: 10
        transformation:
        - id: test
          type: test
          method: test
            """)


def test_processingpipeline_fromyaml_alias_bomb_rejected():
    lines = ["vars:", "  v0: &v0 [x]"]
    lines += [f"  v{i}: &v{i} [*v{i-1}, *v{i-1}]" for i in range(1, 20)]
    lines.append("transformations: []")

    with pytest.raises(SigmaConfigurationError, match="YAML aliases expand"):
        ProcessingPipeline.from_yaml("\n".join(lines))


def test_processingpipeline_fromdict_error(processing_item_dict_with_error):
    with pytest.raises(SigmaConfigurationError, match="Error in processing rule 1:.*2"):
        ProcessingPipeline.from_dict(
            {
                "transformations": [processing_item_dict_with_error],
            }
        )


def test_processingpipeline_error_direct_transformations(sigma_rule):
    """Common error: passing transformations directly instead wrapped in ProcessingItem objects. This should raise an error."""
    with pytest.raises(TypeError, match="must be a ProcessingItem"):
        ProcessingPipeline(
            items=[
                TransformationPrepend(s="Pre"),
                TransformationAppend(s="Appended"),
            ]
        )


def test_processingpipeline_error_direct_postprocessing(sigma_rule):
    """Common error: passing transformations directly instead wrapped in QueryPostprocessingItem objects. This should raise an error."""
    with pytest.raises(TypeError, match="must be a QueryPostprocessingItem"):
        ProcessingPipeline(
            postprocessing_items=[
                EmbedQueryTransformation(prefix="[ "),
                EmbedQueryTransformation(suffix=" ]"),
            ]
        )


def test_processingpipeline_wrong_finalizer(sigma_rule):
    with pytest.raises(TypeError, match="must be a Finalizer"):
        ProcessingPipeline(
            finalizers=[
                EmbedQueryTransformation(prefix="[ "),
                EmbedQueryTransformation(suffix=" ]"),
            ]
        )


def test_processingpipeline_apply(sigma_rule):
    pipeline = ProcessingPipeline(
        items=[
            ProcessingItem(transformation=TransformationPrepend(s="Pre"), identifier="pre"),
            ProcessingItem(transformation=TransformationAppend(s="Appended"), identifier="append"),
        ]
    )
    result_rule = pipeline.apply(sigma_rule)
    assert (
        result_rule.title == "PreTestAppended"
        and pipeline.applied == [True, True]
        and pipeline.applied_ids == {"pre", "append"}
    )


def test_processingpipeline_apply_partial(sigma_rule):
    pipeline = ProcessingPipeline(
        items=[
            ProcessingItem(
                transformation=TransformationPrepend(s="Pre"),
                rule_conditions=[RuleConditionFalse(dummy="test")],
                identifier="pre",
            ),
            ProcessingItem(transformation=TransformationAppend(s="Appended"), identifier="append"),
        ]
    )
    result_rule = pipeline.apply(sigma_rule)
    assert (
        result_rule.title == "TestAppended"
        and pipeline.applied == [False, True]
        and pipeline.applied_ids == {"append"}
    )


def test_procesingpipeline_postprocess(sigma_rule):
    pipeline = ProcessingPipeline(
        postprocessing_items=[
            QueryPostprocessingItem(
                transformation=EmbedQueryTransformation(prefix="[ "),
                identifier="add_query_prefix",
            ),
            QueryPostprocessingItem(
                transformation=EmbedQueryTransformation(suffix=" ]"),
                identifier="add_query_suffix",
            ),
        ]
    )
    assert pipeline.postprocess_query(sigma_rule, "field=value") == "[ field=value ]"
    assert pipeline.applied_ids == {"add_query_prefix", "add_query_suffix"}


def test_procesingpipeline_postprocess_partial(sigma_rule):
    pipeline = ProcessingPipeline(
        postprocessing_items=[
            QueryPostprocessingItem(
                transformation=EmbedQueryTransformation(prefix="[ ", suffix=" ]"),
                rule_conditions=[RuleConditionTrue("test")],
                identifier="add_brackets",
            ),
            QueryPostprocessingItem(
                transformation=EmbedQueryTransformation(prefix="query"),
                rule_conditions=[RuleConditionFalse("test")],
                identifier="add_query_keyword",
            ),
        ]
    )
    assert pipeline.postprocess_query(sigma_rule, "field=value") == "[ field=value ]"
    assert pipeline.applied_ids == {"add_brackets"}


def test_processingpipeline_finalize():
    pipeline = ProcessingPipeline(
        finalizers=[
            ConcatenateQueriesFinalizer(separator="', '", prefix="('", suffix="')"),
            JSONFinalizer(),
        ]
    )
    assert (
        pipeline.finalize(['field1="value1"', 'field2="value2"'])
        == """\"('field1=\\"value1\\"', 'field2=\\"value2\\"')\""""
    )


def test_processingpipeline_field_processing_item_tracking():
    pipeline = ProcessingPipeline()
    pipeline.track_field_processing_items("field1", ["fieldA", "fieldB"], "processing_item_1")
    pipeline.track_field_processing_items(
        "fieldA", ["fieldA", "fieldC", "fieldD"], "processing_item_2"
    )
    pipeline.track_field_processing_items("fieldB", ["fieldD", "fieldE"], "processing_item_3")
    pipeline.track_field_processing_items("fieldE", ["fieldF"], None)
    assert pipeline.field_name_applied_ids == {
        "fieldA": {"processing_item_1", "processing_item_2"},
        "fieldC": {"processing_item_1", "processing_item_2"},
        "fieldD": {"processing_item_1", "processing_item_3"},
        "fieldF": {"processing_item_1", "processing_item_3"},
    }
    assert pipeline.field_was_processed_by("fieldF", "processing_item_3") == True
    assert pipeline.field_was_processed_by("fieldF", "processing_item_2") == False
    assert pipeline.field_was_processed_by("nonexistingfield", "processing_item_2") == False
    assert pipeline.field_was_processed_by(None, "processing_item_3") == False


@pytest.fixture(scope="module")
def processing_pipeline_with_field_name_condition():
    return ProcessingPipeline(
        items=[
            ProcessingItem(  # Field mappings
                identifier="field_mapping",
                transformation=FieldMappingTransformation(
                    {
                        "fieldA": "mappedA",
                    }
                ),
            ),
            ProcessingItem(  # Prepend each field that was not processed by previous field mapping transformation with "winlog.event_data."
                identifier="prefix",
                transformation=AddFieldnamePrefixTransformation("prefix."),
                field_name_conditions=[
                    FieldNameProcessingItemAppliedCondition("field_mapping"),
                ],
                field_name_condition_negation=True,
                field_name_condition_linking=any,
            ),
        ]
    )


def test_processingpipeline_field_name_condition_tracking_in_field_list(
    processing_pipeline_with_field_name_condition,
):
    rule = processing_pipeline_with_field_name_condition.apply(SigmaRule.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
            fields:
                - fieldA
                - fieldB
        """))
    assert rule.fields == ["mappedA", "prefix.fieldB"]


def test_processingpipeline_field_name_condition_tracking_in_detection_item(
    processing_pipeline_with_field_name_condition,
):
    rule = processing_pipeline_with_field_name_condition.apply(SigmaRule.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """))
    detection_items = rule.detection.detections["sel"].detection_items
    detection_item_fields = [detection_item.field for detection_item in detection_items]
    assert detection_item_fields == ["mappedA", "prefix.fieldB"]


def test_processingpipeline_concatenation():
    p1 = ProcessingPipeline(
        items=[
            ProcessingItem(
                transformation=TransformationPrepend(s="Pre"),
                identifier="pre",
            ),
        ],
        postprocessing_items=[
            QueryPostprocessingItem(
                EmbedQueryTransformation(prefix="[ "),
            )
        ],
        finalizers=[ConcatenateQueriesFinalizer()],
        vars={
            "a": 1,
            "b": 2,
        },
    )
    p2 = ProcessingPipeline(
        items=[
            ProcessingItem(
                transformation=TransformationAppend(s="Append"),
                identifier="append",
            ),
        ],
        postprocessing_items=[
            QueryPostprocessingItem(
                EmbedQueryTransformation(suffix=" ]"),
            ),
        ],
        finalizers=[JSONFinalizer()],
        vars={
            "b": 3,
            "c": 4,
        },
    )
    assert p1 + p2 == ProcessingPipeline(
        items=[
            ProcessingItem(
                transformation=TransformationPrepend(s="Pre"),
                identifier="pre",
            ),
            ProcessingItem(
                transformation=TransformationAppend(s="Append"),
                identifier="append",
            ),
        ],
        postprocessing_items=[
            QueryPostprocessingItem(EmbedQueryTransformation(prefix="[ ")),
            QueryPostprocessingItem(EmbedQueryTransformation(suffix=" ]")),
        ],
        finalizers=[
            ConcatenateQueriesFinalizer(),
            JSONFinalizer(),
        ],
        vars={
            "a": 1,
            "b": 3,
            "c": 4,
        },
    )


def test_processingpipeline_sum():
    ps = [
        ProcessingPipeline(
            items=[
                ProcessingItem(
                    transformation=TransformationPrepend(s="Pre"),
                    identifier="pre",
                ),
            ],
            postprocessing_items=[
                QueryPostprocessingItem(EmbedQueryTransformation(prefix="[ ")),
            ],
            finalizers=[
                ConcatenateQueriesFinalizer(),
            ],
            vars={
                "a": 1,
                "b": 2,
            },
        ),
        ProcessingPipeline(
            items=[
                ProcessingItem(
                    transformation=TransformationAppend(s="Append"),
                    identifier="append",
                ),
            ],
            finalizers=[
                JSONFinalizer(),
            ],
            vars={
                "b": 3,
                "c": 4,
            },
        ),
        ProcessingPipeline(
            items=[
                ProcessingItem(
                    transformation=TransformationAppend(s="AppendAnother"),
                    identifier="append_another",
                ),
            ],
            postprocessing_items=[
                QueryPostprocessingItem(EmbedQueryTransformation(suffix=" ]")),
            ],
            vars={"c": 5, "d": 6},
        ),
    ]
    assert sum(ps) == ProcessingPipeline(
        items=[
            ProcessingItem(
                transformation=TransformationPrepend(s="Pre"),
                identifier="pre",
            ),
            ProcessingItem(
                transformation=TransformationAppend(s="Append"),
                identifier="append",
            ),
            ProcessingItem(
                transformation=TransformationAppend(s="AppendAnother"),
                identifier="append_another",
            ),
        ],
        postprocessing_items=[
            QueryPostprocessingItem(EmbedQueryTransformation(prefix="[ ")),
            QueryPostprocessingItem(EmbedQueryTransformation(suffix=" ]")),
        ],
        finalizers=[
            ConcatenateQueriesFinalizer(),
            JSONFinalizer(),
        ],
        vars={
            "a": 1,
            "b": 3,
            "c": 5,
            "d": 6,
        },
    )


def test_processingpipeline_null_concatenation():
    p = ProcessingPipeline(
        items=[
            ProcessingItem(
                transformation=TransformationPrepend(s="Pre"),
                identifier="pre",
            ),
        ],
        vars={
            "a": 1,
            "b": 2,
        },
    )
    assert p + None == p


def test_processingpipeline_invalid_concatenation():
    with pytest.raises(TypeError):
        (
            ProcessingPipeline(
                items=[
                    ProcessingItem(
                        transformation=TransformationAppend(s="Append"),
                        identifier="append",
                    ),
                ],
            )
            + 3
        )


def test_processingpipeline_invalid_concatenation_left():
    with pytest.raises(TypeError):
        3 + ProcessingPipeline(
            items=[
                ProcessingItem(
                    transformation=TransformationAppend(s="Append"),
                    identifier="append",
                ),
            ],
        )


def test_processingpipeline_concatenation_different_vars_allowed_paths():
    """Merging pipelines from different directories should combine vars_allowed_paths."""
    from sigma.policy import SigmaPolicy

    p1 = ProcessingPipeline(policy=SigmaPolicy(vars_allowed_paths=("/dir/a",)))
    p2 = ProcessingPipeline(policy=SigmaPolicy(vars_allowed_paths=("/dir/b",)))
    merged = p1 + p2
    assert merged.policy is not None
    assert set(merged.policy.vars_allowed_paths) == {"/dir/a", "/dir/b"}


def test_processingpipeline_concatenation_incompatible_policy():
    """Merging pipelines with incompatible non-path policy fields should raise SigmaPolicyError."""
    from sigma.exceptions import SigmaPolicyError
    from sigma.policy import SigmaPolicy

    p1 = ProcessingPipeline(policy=SigmaPolicy(allow_template_vars=True))
    p2 = ProcessingPipeline(policy=SigmaPolicy(allow_template_vars=False))
    with pytest.raises(SigmaPolicyError):
        p1 + p2


def test_processingitem_match_detection_item_with_field_name_condition_expression(detection_item):
    processing_item = ProcessingItem(
        transformation=TransformationAppend(s="Test"),
        field_name_conditions={
            "cond1": FieldNameConditionTrue(dummy="test-true"),
            "cond2": FieldNameConditionFalse(dummy="test-false"),
        },
        field_name_condition_expression=ConditionAND(
            0, ConditionIdentifier(0, "cond1"), ConditionNOT(10, ConditionIdentifier(14, "cond2"))
        ),
    )
    assert processing_item.match_detection_item(detection_item) == True


def test_processingpipeline_empty_items_list():
    """Test that empty processing items list does not raise error during initialization."""
    # This validates that all([]) returning True does not cause validation to be skipped
    pipeline = ProcessingPipeline(items=[])
    assert pipeline.items == []


def test_processingpipeline_empty_postprocessing_items_list():
    """Test that empty postprocessing items list does not raise error during initialization."""
    # This validates that all([]) returning True does not cause validation to be skipped
    pipeline = ProcessingPipeline(postprocessing_items=[])
    assert pipeline.postprocessing_items == []


def test_processingpipeline_empty_finalizers_list():
    """Test that empty finalizers list does not raise error during initialization."""
    # This validates that all([]) returning True does not cause validation to be skipped
    pipeline = ProcessingPipeline(finalizers=[])
    assert pipeline.finalizers == []


def test_processingpipeline_all_empty_lists():
    """Test that a pipeline with all empty lists can be created without errors."""
    # This validates that all([]) returning True does not cause validation to be skipped
    pipeline = ProcessingPipeline(items=[], postprocessing_items=[], finalizers=[])
    assert pipeline.items == []
    assert pipeline.postprocessing_items == []
    assert pipeline.finalizers == []


def test_processingpipeline_fromdict_missing_finalizer_type():
    """Test that finalizer missing 'type' attribute raises SigmaConfigurationError."""
    with pytest.raises(SigmaConfigurationError, match="Finalizer type must be specified"):
        ProcessingPipeline.from_dict(
            {
                "finalizers": [{"prefix": "test"}],
            }
        )


@pytest.mark.parametrize(
    "finalizer",
    [
        {"type": "concat", "separator": "|"},
        {"type": "template", "template": "{{ queries | join('|') }}"},
        {"type": "nested", "finalizers": [{"type": "concat", "separator": "|"}]},
        {
            "type": "nested",
            "finalizers": [
                {"type": "nested", "finalizers": [{"type": "concat", "separator": "|"}]}
            ],
        },
    ],
    ids=["concat", "template", "nested", "recursive-nested"],
)
def test_processingpipeline_fromdict_preserves_finalizer_configuration(finalizer):
    config = {"finalizers": [finalizer]}
    original = deepcopy(config)

    for _ in range(2):
        pipeline = ProcessingPipeline.from_dict(
            config, policy=SigmaPolicy(allow_jinja_templates=True)
        )
        assert pipeline.finalize(["first query", "second query"]) == "first query|second query"

    assert config == original


def test_processingpipeline_fromdict_unknown_finalizer_type():
    """Test that unknown finalizer type raises SigmaConfigurationError."""
    with pytest.raises(SigmaConfigurationError, match="Finalizer.*is unknown"):
        ProcessingPipeline.from_dict(
            {
                "finalizers": [{"type": "nonexistent_type"}],
            }
        )


def test_processingpipeline_fromdict_postprocessing_error():
    """Test that error in postprocessing item is wrapped with context."""
    with pytest.raises(SigmaConfigurationError, match="Error in processing rule 1"):
        ProcessingPipeline.from_dict(
            {
                "postprocessing": [{"type": "unknown_postprocessing"}],
            }
        )


def test_processingitem_set_pipeline_twice():
    """Test that setting pipeline twice on a ProcessingItem raises error."""
    from sigma.processing.transformations import FieldMappingTransformation
    from sigma.exceptions import SigmaProcessingItemError

    item = ProcessingItem(FieldMappingTransformation({"fieldA": "mappedA"}))
    pipeline = ProcessingPipeline()
    item.set_pipeline(pipeline)
    with pytest.raises(SigmaProcessingItemError, match="Pipeline.*already set"):
        item.set_pipeline(pipeline)


SIMPLE_RULE = """
title: Test
status: test
logsource:
    category: test
detection:
    sel:
        field: value
    condition: sel
"""


@pytest.mark.parametrize(
    "pipeline",
    [
        "postprocessing:\n  - type: json\n    json_template: '{'\n",
        "postprocessing:\n  - type: json\n    json_template: '" + "[" * 100000 + "'\n",
        "postprocessing:\n  - type: template\n    template: '{% for %}'\n",
        "postprocessing:\n  - type: simple_template\n    template: 5\n",
        "postprocessing:\n  - type: embed\n    prefix: 5\n",
        "postprocessing:\n  - type: [embed]\n",
        "finalizers:\n  - type: template\n    template: '{% for %}'\n",
        "finalizers:\n  - type: concat\n    separator: 5\n",
        "finalizers:\n  - type: yaml\n    indent: abc\n",
        "finalizers:\n  - type: [concat]\n",
        "transformations:\n  - id: [1, 2]\n    type: add_field\n    field: a\n",
        "transformations:\n  - type: [add_field]\n    field: a\n",
        "transformations:\n  - type: field_name_mapping\n    mapping: [a, b]\n",
        "transformations:\n  - type: field_name_mapping\n    mapping: {field: {x: y}}\n",
        "transformations:\n  - type: add_field\n    field: a\n    rule_conditions: [foo]\n",
        "transformations:\n  - type: add_field\n    field: a\n    rule_conditions: [{type: [tag]}]\n",
        "transformations:\n  - type: add_field\n    field: a\n    rule_conditions: [{type: tag, tag: 5}]\n",
        "transformations:\n  - type: add_field\n    field: a\n    rule_cond_expr: 5\n"
        "    rule_conditions: {a: {type: is_sigma_rule}}\n",
        "transformations:\n  - type: add_field\n    field: a\n    rule_cond_expr: '"
        + "not " * 5000
        + "a'\n    rule_conditions: {a: {type: is_sigma_rule}}\n",
        "vars: [1, 2]\n",
        "priority: abc\n",
        "priority: true\n",
        "name: [a]\n",
        "allowed_backends: 5\n",
        "allowed_backends: backend\n",
        "allowed_backends: [5]\n",
    ],
    ids=lambda pipeline: pipeline[:60],
)
def test_processingpipeline_invalid_definition_is_sigma_error(pipeline):
    """Invalid definitions are reported as configuration errors when the pipeline is loaded."""
    with pytest.raises(SigmaConfigurationError):
        ProcessingPipeline.from_yaml(pipeline, policy=SigmaPolicy(allow_jinja_templates=True))


JINJA_TEMPLATE = {"type": "template", "template": "[{{ query or queries }}]"}
JINJA_TEMPLATE_DEFINITIONS = {
    "postprocessing": {"postprocessing": [JINJA_TEMPLATE]},
    "nested postprocessing": {
        "postprocessing": [{"type": "nest", "items": [{"type": "nest", "items": [JINJA_TEMPLATE]}]}]
    },
    "finalizer": {"finalizers": [JINJA_TEMPLATE]},
    "nested finalizer": {
        "finalizers": [
            {"type": "nested", "finalizers": [{"type": "nested", "finalizers": [JINJA_TEMPLATE]}]}
        ]
    },
}


@pytest.mark.parametrize(
    "definition", JINJA_TEMPLATE_DEFINITIONS.values(), ids=JINJA_TEMPLATE_DEFINITIONS.keys()
)
@pytest.mark.parametrize(
    "policy",
    [None, SigmaPolicy(), SigmaPolicy(allow_external_sources=True, allow_template_vars=True)],
    ids=["default", "policy", "other opt-ins"],
)
def test_processingpipeline_jinja_templates_disabled_by_default(definition, policy):
    with pytest.raises(SigmaSecurityError, match="allow_jinja_templates=True"):
        ProcessingPipeline.from_dict(definition, policy=policy)
    with pytest.raises(SigmaSecurityError, match="allow_jinja_templates=True"):
        ProcessingPipeline.from_yaml(yaml.safe_dump(definition), policy=policy)


@pytest.mark.parametrize(
    "definition", JINJA_TEMPLATE_DEFINITIONS.values(), ids=JINJA_TEMPLATE_DEFINITIONS.keys()
)
def test_processingpipeline_jinja_templates_enabled_by_policy(definition):
    pipeline = ProcessingPipeline.from_yaml(
        yaml.safe_dump(definition), policy=SigmaPolicy(allow_jinja_templates=True)
    )
    rule = SigmaRule.from_yaml(SIMPLE_RULE)
    pipeline.apply(rule)
    if "postprocessing" in definition:
        assert pipeline.postprocess_query(rule, "query") == "[query]"
    else:
        assert pipeline.finalize(["query"]) == "[['query']]"


@pytest.mark.parametrize("value", [True, "yes", 1])
def test_processingpipeline_jinja_templates_not_enabled_by_definition(value):
    # A pipeline definition can't enable templates for itself.
    item = {**JINJA_TEMPLATE, "allow_jinja_templates": value}
    for definition in (
        {"postprocessing": [item]},
        {"finalizers": [item]},
        {"postprocessing": [JINJA_TEMPLATE], "allow_jinja_templates": value},
        {"postprocessing": [JINJA_TEMPLATE], "policy": {"allow_jinja_templates": value}},
    ):
        with pytest.raises(SigmaError):
            ProcessingPipeline.from_dict(definition)


def test_processingpipeline_jinja_templates_policy_must_be_true():
    with pytest.raises(SigmaSecurityError, match="allow_jinja_templates=True"):
        ProcessingPipeline.from_dict(
            {"postprocessing": [JINJA_TEMPLATE]}, policy=SigmaPolicy(allow_jinja_templates="no")
        )


def test_processingpipeline_jinja_templates_items_from_dict():
    with pytest.raises(SigmaSecurityError, match="allow_jinja_templates=True"):
        QueryPostprocessingItem.from_dict(JINJA_TEMPLATE)
    item = QueryPostprocessingItem.from_dict(
        JINJA_TEMPLATE, policy=SigmaPolicy(allow_jinja_templates=True)
    )
    assert isinstance(item.transformation, QueryTemplateTransformation)


def test_processingpipeline_jinja_templates_from_code_not_restricted():
    # The opt-in applies to pipeline definitions. Pipelines built by code, e.g. of a backend, can
    # use templates without it.
    pipeline = ProcessingPipeline(
        postprocessing_items=[
            QueryPostprocessingItem(QueryTemplateTransformation("[{{ query }}]"))
        ],
        finalizers=[TemplateFinalizer("{{ queries|join(',') }}")],
    )
    rule = SigmaRule.from_yaml(SIMPLE_RULE)
    pipeline.apply(rule)
    assert pipeline.postprocess_query(rule, "query") == "[query]"
    assert pipeline.finalize(["a", "b"]) == "a,b"


def test_processingpipeline_jinja_templates_other_templates_not_restricted():
    pipeline = ProcessingPipeline.from_dict(
        {"postprocessing": [{"type": "simple_template", "template": "[{query}]"}]}
    )
    assert pipeline.postprocess_query(SigmaRule.from_yaml(SIMPLE_RULE), "query") == "[query]"


def test_processingpipeline_jinja_templates_policies_not_merged():
    from sigma.exceptions import SigmaPolicyError

    with pytest.raises(SigmaPolicyError):
        _ = ProcessingPipeline(policy=SigmaPolicy(allow_jinja_templates=True)) + (
            ProcessingPipeline(policy=SigmaPolicy())
        )


def test_processingpipeline_simple_template_invalid_format():
    pipeline = ProcessingPipeline.from_yaml(
        "postprocessing:\n  - type: simple_template\n    template: '{query:zz}'\n"
    )
    with pytest.raises(SigmaConfigurationError, match="Invalid simple template"):
        pipeline.postprocess_query(SigmaRule.from_yaml(SIMPLE_RULE), "query")


def test_processingpipeline_simple_template_unknown_field():
    pipeline = ProcessingPipeline.from_yaml(
        "postprocessing:\n  - type: simple_template\n    template: '{unknown}'\n"
    )
    with pytest.raises(SigmaConfigurationError, match="Invalid simple template"):
        pipeline.postprocess_query(SigmaRule.from_yaml(SIMPLE_RULE), "query")


def test_processingpipeline_nested_items_loaded_with_policy(monkeypatch, tmp_path):
    """Items of a nested pipeline get the policy the pipeline is loaded with."""
    from sigma.policy import SigmaPolicy
    from sigma.processing.transformations import FilePlaceholderTransformation

    monkeypatch.delenv("PYSIGMA_ALLOW_EXTERNAL_SOURCES", raising=False)
    values = tmp_path / "values.txt"
    values.write_text("value1\nvalue2\n")
    policy = SigmaPolicy(allow_external_sources=True)
    pipeline = ProcessingPipeline.from_dict(
        {
            "transformations": [
                {"type": "nest", "items": [{"type": "file_placeholders", "path": str(values)}]}
            ]
        },
        policy=policy,
    )
    nested = pipeline.items[0].transformation._nested_pipeline.items[0].transformation
    assert isinstance(nested, FilePlaceholderTransformation)
    assert nested.policy is policy
    rule = SigmaRule.from_yaml(SIMPLE_RULE.replace("field: value", "field|expand: '%var%'"))
    pipeline.apply(rule)
    assert rule.detection.detections["sel"].detection_items[0].value == [
        SigmaString("value1"),
        SigmaString("value2"),
    ]


def test_processingpipeline_nested_items_policy_keys_stripped(monkeypatch, tmp_path):
    """A nested item can't enable external sources by itself."""
    from sigma.exceptions import SigmaSecurityError

    monkeypatch.delenv("PYSIGMA_ALLOW_EXTERNAL_SOURCES", raising=False)
    values = tmp_path / "values.txt"
    values.write_text("value\n")
    pipeline = ProcessingPipeline.from_dict(
        {
            "transformations": [
                {
                    "type": "nest",
                    "items": [
                        {
                            "type": "file_placeholders",
                            "path": str(values),
                            "allow_external_sources": True,
                            "policy": None,
                        }
                    ],
                }
            ]
        }
    )
    rule = SigmaRule.from_yaml(SIMPLE_RULE.replace("field: value", "field|expand: '%var%'"))
    with pytest.raises(SigmaSecurityError, match="disabled by default"):
        pipeline.apply(rule)
