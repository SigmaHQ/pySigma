import pytest
from sigma.rule import SigmaRule
from sigma.validators.core.condition import (
    AllOfThemConditionIssue,
    AllOfThemConditionValidator,
    DanglingDetectionIssue,
    DanglingConditionIssue,
    DanglingDetectionValidator,
    DanglingConditionValidator,
    ThemConditionWithSingleDetectionIssue,
    ThemConditionWithSingleDetectionValidator,
)
from .test_correlations import correlation_rule


def test_validator_dangling_condition():
    validator = DanglingConditionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        selection:
            field1: val1
        filter_main_1:
            field1: val1
        filter_main_optional_1:
            field2: val2
        condition: selection and not 1 of filter_main_* and not 1 of filter_optional_*
    """)
    assert validator.validate(rule) == [DanglingConditionIssue([rule], "filter_optional_*")]


@pytest.mark.parametrize(
    ("condition", "missing"),
    [
        ("selection", []),
        ("missing_selection", ["missing_selection"]),
        ("selection and not excluded", ["excluded"]),
        (["excluded", "excluded or 1 of optional_*"], ["excluded", "optional_*"]),
    ],
)
def test_dangling_condition_direct_references(condition, missing):
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {"selection": {"field": "value"}, "condition": condition},
        }
    )
    issues = DanglingConditionValidator().validate(rule)
    assert sorted(issue.condition_name for issue in issues) == missing


def test_validator_dangling_detection():
    validator = DanglingDetectionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        referenced1:
            field1: val1
        referenced2:
            field2: val2
        referenced3:
            field3: val3
        unreferenced:
            field4: val4
        condition: (referenced1 or referenced2) and referenced3
    """)
    assert validator.validate(rule) == [DanglingDetectionIssue([rule], "unreferenced")]


def test_validator_dangling_detection_correlation_rule(correlation_rule):
    validator = DanglingDetectionValidator()
    assert validator.validate(correlation_rule) == []


def test_validator_dangling_detection_valid():
    validator = DanglingDetectionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        referenced1:
            field1: val1
        referenced2:
            field2: val2
        referenced3:
            field3: val3
        condition: (referenced1 or referenced2) and referenced3
    """)
    assert validator.validate(rule) == []


def test_validator_dangling_condition_valid():
    validator = DanglingConditionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        referenced1:
            field1: val1
        referenced2:
            field2: val2
        referenced3:
            field3: val3
        condition: (referenced1 or referenced2) and referenced3
    """)
    assert validator.validate(rule) == []


def test_validator_dangling_detection_valid_x_of_wildcard():
    validator = DanglingDetectionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        referenced1:
            field1: val1
        referenced2:
            field2: val2
        referenced3:
            field3: val3
        condition: 1 of referenced*
    """)
    assert validator.validate(rule) == []


def test_validator_dangling_condition_valid_x_of_wildcard():
    validator = DanglingConditionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        referenced1:
            field1: val1
        referenced2:
            field2: val2
        referenced3:
            field3: val3
        condition: 1 of referenced*
    """)
    assert validator.validate(rule) == []


def test_validator_dangling_detection_valid_x_of_them():
    validator = DanglingDetectionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        referenced1:
            field1: val1
        referenced2:
            field2: val2
        referenced3:
            field3: val3
        condition: 1 of them
    """)
    assert validator.validate(rule) == []


def test_validator_dangling_condition_valid_x_of_them():
    validator = DanglingConditionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        referenced1:
            field1: val1
        referenced2:
            field2: val2
        referenced3:
            field3: val3
        condition: 1 of them
    """)
    assert validator.validate(rule) == []


def test_validator_them_condition_with_single_detection():
    validator = ThemConditionWithSingleDetectionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        selection:
            field1: val1
        condition: 1 of them
    """)
    assert validator.validate(rule) == [ThemConditionWithSingleDetectionIssue([rule])]


def test_validator_them_condition_with_multiple_detection():
    validator = ThemConditionWithSingleDetectionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        selection1:
            field1: val1
        selection2:
            field2: val2
        condition: 1 of them
    """)
    assert validator.validate(rule) == []


def test_validator_them_condition_correlation_rule(correlation_rule):
    validator = ThemConditionWithSingleDetectionValidator()
    assert validator.validate(correlation_rule) == []


def test_validator_all_of_them():
    validator = AllOfThemConditionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        selection1:
            field1: val1
        selection2:
            field2: val2
        condition: all of them
    """)
    assert validator.validate(rule) == [AllOfThemConditionIssue([rule])]


def test_validator_all_of_them_valid():
    validator = AllOfThemConditionValidator()
    rule = SigmaRule.from_yaml("""
    title: Test
    status: test
    logsource:
        category: test
    detection:
        selection1:
            field1: val1
        selection2:
            field2: val2
        condition: all of selection*
    """)
    assert validator.validate(rule) == []


def test_validator_all_of_them_correlation_rule(correlation_rule):
    validator = AllOfThemConditionValidator()
    assert validator.validate(correlation_rule) == []
