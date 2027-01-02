import re

import pytest
from sigma.policy import SigmaPolicy
from sigma.policy.profiles import SafePolicy, TrustedPolicy
from pyparsing import ParseResults
from sigma.conditions import (
    matches_selector_pattern,
    ConditionItem,
    SigmaCondition,
    ConditionAND,
    ConditionOR,
    ConditionNOT,
    ConditionIdentifier,
    ConditionSelector,
    ConditionFieldEqualsValueExpression,
    ConditionValueExpression,
)
from sigma.rule import SigmaDetections, SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import SigmaString, SigmaNumber, SigmaNull, SigmaRegularExpression
from sigma.exceptions import SigmaConditionError


@pytest.fixture
def sigma_simple_detections():
    return SigmaDetections(
        {
            "detection1": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], [SigmaString("val1")]),
                ]
            ),
            "detection2": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], [SigmaString("val2")]),
                ]
            ),
            "detection3": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], [SigmaString("val3")]),
                ]
            ),
            "detection_4": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], [SigmaString("val4")]),
                ]
            ),
            "other": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], [SigmaString("other")]),
                ]
            ),
        },
        condition=["any of them"],
    )


@pytest.fixture
def sigma_detections():
    return SigmaDetections(
        {
            "keywords": SigmaDetection(
                [  # expected result: OR across values
                    SigmaDetectionItem(
                        None,
                        [],
                        [
                            SigmaString("keyword1"),
                            SigmaNumber(123),
                        ],
                    ),
                ]
            ),
            "keyword-list": SigmaDetection(
                [  # expected result: OR across values inside a detection item, AND of detection items
                    SigmaDetectionItem(
                        None,
                        [],
                        [
                            SigmaString("keyword1"),
                            SigmaString("keyword2"),
                        ],
                    ),
                    SigmaDetectionItem(
                        None,
                        [],
                        [
                            SigmaString("keyword3"),
                            SigmaString("keyword4"),
                        ],
                    ),
                ]
            ),
            "field-value": SigmaDetection(
                [  # expected result: AND of key=value pairs
                    SigmaDetectionItem("field1", [], [SigmaString("value1")]),
                    SigmaDetectionItem("field2", [], [SigmaNumber(123)]),
                    SigmaDetectionItem("field3", [], [SigmaNull()]),
                ]
            ),
            "field-valuelist": SigmaDetection(
                [  # expected result: each key results in "in" expression (or expanded to OR on demand), AND of key-expressions
                    SigmaDetectionItem(
                        "field1",
                        [],
                        [
                            SigmaString("value1-1"),
                            SigmaNumber(123),
                        ],
                    ),
                    SigmaDetectionItem(
                        "field2",
                        [],
                        [
                            SigmaString("value2-1"),
                            SigmaNumber(234),
                        ],
                    ),
                ]
            ),
            "field-valuelist-wildcards": SigmaDetection(
                [  # expected result: ORed key=value expressions, no "in" expression
                    SigmaDetectionItem(
                        "field",
                        [],
                        [
                            SigmaString("simple-value"),
                            SigmaString("*wildcards*"),
                        ],
                    ),
                ]
            ),
            "field-valuelist-regex": SigmaDetection(
                [  # expected result: ORed key=value expressions, no "in" expression
                    SigmaDetectionItem(
                        "field",
                        [],
                        [
                            SigmaString("simple-value"),
                            SigmaRegularExpression("reg.*ex"),
                        ],
                    ),
                ]
            ),
            "empty-field": SigmaDetection(
                [  # expected result: field match against null value
                    SigmaDetectionItem("field", [], [])
                ]
            ),
        },
        condition=["any of them"],
    )


@pytest.fixture
def sigma_invalid_detections():
    return SigmaDetections(
        {
            "null-keyword": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], []),
                ]
            ),
        },
        condition=["any of them"],
    )


@pytest.fixture
def sigma_underscore_detections():
    return SigmaDetections(
        {
            "detection_1": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], [SigmaString("val1")]),
                ]
            ),
            "detection_2": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], [SigmaString("val2")]),
                ]
            ),
            "_detection_3": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], [SigmaString("val3")]),
                ]
            ),
        },
        condition=["any of them"],
    )


def test_or(sigma_simple_detections):
    assert SigmaCondition(
        "detection1 or detection2", sigma_simple_detections
    ).parsed == ConditionOR(
        [
            ConditionValueExpression(SigmaString("val1")),
            ConditionValueExpression(SigmaString("val2")),
        ]
    )


def test_and(sigma_simple_detections):
    assert SigmaCondition(
        "detection1 and detection2", sigma_simple_detections
    ).parsed == ConditionAND(
        [
            ConditionValueExpression(SigmaString("val1")),
            ConditionValueExpression(SigmaString("val2")),
        ]
    )


def test_not(sigma_simple_detections):
    assert SigmaCondition("not detection1", sigma_simple_detections).parsed == ConditionNOT(
        [ConditionValueExpression(SigmaString("val1"))]
    )


@pytest.fixture
def sigma_operator_prefixed_detections():
    return SigmaDetections(
        {
            name: SigmaDetection([SigmaDetectionItem(None, [], [SigmaString(name)])])
            for name in ("sel", "notsel", "not-sel", "android", "order_filter")
        },
        condition=["any of them"],
    )


@pytest.mark.parametrize(
    "condition,expected",
    [
        ("notsel", ConditionValueExpression(SigmaString("notsel"))),
        ("not-sel", ConditionValueExpression(SigmaString("not-sel"))),
        ("android", ConditionValueExpression(SigmaString("android"))),
        ("order_filter", ConditionValueExpression(SigmaString("order_filter"))),
        (
            "sel and notsel",
            ConditionAND(
                [
                    ConditionValueExpression(SigmaString("sel")),
                    ConditionValueExpression(SigmaString("notsel")),
                ]
            ),
        ),
        (
            "sel or not notsel",
            ConditionOR(
                [
                    ConditionValueExpression(SigmaString("sel")),
                    ConditionNOT([ConditionValueExpression(SigmaString("notsel"))]),
                ]
            ),
        ),
        (
            "not(sel)",
            ConditionNOT([ConditionValueExpression(SigmaString("sel"))]),
        ),
    ],
)
def test_identifier_starting_with_operator_name(
    condition, expected, sigma_operator_prefixed_detections
):
    """Identifiers that start with not/and/or must not be split into operator + identifier."""
    assert SigmaCondition(condition, sigma_operator_prefixed_detections).parsed == expected


@pytest.mark.parametrize("condition", ["sel andnotsel", "sel ornotsel"])
def test_operator_glued_to_identifier_is_error(condition, sigma_operator_prefixed_detections):
    with pytest.raises(SigmaConditionError):
        SigmaCondition(condition, sigma_operator_prefixed_detections).parsed


def test_3or(sigma_simple_detections):
    assert SigmaCondition(
        "detection1 or detection2 or detection3", sigma_simple_detections
    ).parsed == ConditionOR(
        [
            ConditionValueExpression(SigmaString("val1")),
            ConditionValueExpression(SigmaString("val2")),
            ConditionValueExpression(SigmaString("val3")),
        ]
    )


def test_precedence(sigma_simple_detections):
    assert SigmaCondition(
        "detection1 and not detection2 or not detection3 and detection_4",
        sigma_simple_detections,
    ).parsed == ConditionOR(
        [
            ConditionAND(
                [
                    ConditionValueExpression(SigmaString("val1")),
                    ConditionNOT([ConditionValueExpression(SigmaString("val2"))]),
                ]
            ),
            ConditionAND(
                [
                    ConditionNOT([ConditionValueExpression(SigmaString("val3"))]),
                    ConditionValueExpression(SigmaString("val4")),
                ]
            ),
        ]
    )


def test_boolean_operands_are_not_left_wrapped_in_parse_results(sigma_simple_detections):
    """
    pyparsing wraps a higher-precedence sub-expression -- a negated term, or a
    parenthesized group -- in its own ParseResults when it becomes an operand of a
    boolean operator. Those wrappers have to be unwrapped before they are stored as
    condition arguments, because postprocess() calls a method on every argument and
    ParseResults answers an unknown attribute with an empty string instead of
    raising AttributeError, which fails with a confusing type error.
    """
    parsed = SigmaCondition(
        "(detection1 or not detection2) and not (detection3 or detection_4)",
        sigma_simple_detections,
    ).parse(False)

    def operands(item):
        for arg in getattr(item, "args", None) or ():
            yield arg
            yield from operands(arg)

    wrapped = [arg for arg in operands(parsed) if isinstance(arg, ParseResults)]
    assert not wrapped, f"operands left wrapped in ParseResults: {wrapped}"


def test_precedence_parent_chain_condition_classes(sigma_simple_detections):
    parsed: ConditionItem = SigmaCondition(
        "detection1 and not detection2 or not detection3 and detection_4",
        sigma_simple_detections,
    ).parsed
    assert (
        parsed.args[0].args[0].parent_chain_condition_classes() == [ConditionAND, ConditionOR]
        and parsed.args[0].args[1].args[0].parent_chain_condition_classes()  # detection1
        == [ConditionNOT, ConditionAND, ConditionOR]
        and parsed.args[1].args[0].args[0].parent_chain_condition_classes()  # detection2
        == [ConditionNOT, ConditionAND, ConditionOR]
        and parsed.args[1].args[1].parent_chain_condition_classes()  # detection3
        == [ConditionAND, ConditionOR]  # detection_4
    )


def test_precedence_parent_chain_condition_classes_contains(sigma_simple_detections):
    assert (
        SigmaCondition(
            "detection1 and not detection2 or not detection3 and detection_4",
            sigma_simple_detections,
        )
        .parsed.args[0]
        .args[0]
        .parent_condition_chain_contains(ConditionOR)
    )


def test_precedence_parent_chain_condition_classes_not_contains(
    sigma_simple_detections,
):
    assert (
        not SigmaCondition(
            "detection1 and not detection2 or not detection3 and detection_4",
            sigma_simple_detections,
        )
        .parsed.args[0]
        .args[0]
        .parent_condition_chain_contains(ConditionNOT)
    )


def test_precedence_parenthesis(sigma_simple_detections):
    assert SigmaCondition(
        "(detection1 or not detection2) and not (detection3 or detection_4)",
        sigma_simple_detections,
    ).parsed == ConditionAND(
        [
            ConditionOR(
                [
                    ConditionValueExpression(SigmaString("val1")),
                    ConditionNOT([ConditionValueExpression(SigmaString("val2"))]),
                ]
            ),
            ConditionNOT(
                [
                    ConditionOR(
                        [
                            ConditionValueExpression(SigmaString("val3")),
                            ConditionValueExpression(SigmaString("val4")),
                        ]
                    )
                ]
            ),
        ]
    )


def test_precedence_parenthesis_parent_chain_condition_classes(sigma_simple_detections):
    assert SigmaCondition(
        "(detection1 or not detection2) and not (detection3 or detection_4)",
        sigma_simple_detections,
    ).parsed.args[1].args[0].args[0].parent_chain_condition_classes() == [
        ConditionOR,
        ConditionNOT,
        ConditionAND,
    ]


def test_selector_1(sigma_simple_detections):
    assert SigmaCondition("1 of detection*", sigma_simple_detections).parsed == ConditionOR(
        [
            ConditionValueExpression(SigmaString("val1")),
            ConditionValueExpression(SigmaString("val2")),
            ConditionValueExpression(SigmaString("val3")),
            ConditionValueExpression(SigmaString("val4")),
        ]
    )


def test_selector_1_parent_chain_classes(sigma_simple_detections):
    assert SigmaCondition("1 of detection*", sigma_simple_detections).parsed.args[
        0
    ].parent_chain_classes() == [
        SigmaDetectionItem,
        SigmaDetection,
        ConditionIdentifier,
        ConditionOR,
    ]


def test_selector_1_of_them(sigma_simple_detections):
    assert SigmaCondition("1 of them", sigma_simple_detections).parsed == ConditionOR(
        [
            ConditionValueExpression(SigmaString("val1")),
            ConditionValueExpression(SigmaString("val2")),
            ConditionValueExpression(SigmaString("val3")),
            ConditionValueExpression(SigmaString("val4")),
            ConditionValueExpression(SigmaString("other")),
        ]
    )


def test_selector_any(sigma_simple_detections):
    assert SigmaCondition("any of detection*", sigma_simple_detections).parsed == ConditionOR(
        [
            ConditionValueExpression(SigmaString("val1")),
            ConditionValueExpression(SigmaString("val2")),
            ConditionValueExpression(SigmaString("val3")),
            ConditionValueExpression(SigmaString("val4")),
        ]
    )


def test_selector_any_of_them(sigma_simple_detections):
    assert SigmaCondition("any of them", sigma_simple_detections).parsed == ConditionOR(
        [
            ConditionValueExpression(SigmaString("val1")),
            ConditionValueExpression(SigmaString("val2")),
            ConditionValueExpression(SigmaString("val3")),
            ConditionValueExpression(SigmaString("val4")),
            ConditionValueExpression(SigmaString("other")),
        ]
    )


def test_selector_all(sigma_simple_detections):
    assert SigmaCondition("all of detection*", sigma_simple_detections).parsed == ConditionAND(
        [
            ConditionValueExpression(SigmaString("val1")),
            ConditionValueExpression(SigmaString("val2")),
            ConditionValueExpression(SigmaString("val3")),
            ConditionValueExpression(SigmaString("val4")),
        ]
    )


def test_selector_all_of_them(sigma_simple_detections):
    assert SigmaCondition("all of them", sigma_simple_detections).parsed == ConditionAND(
        [
            ConditionValueExpression(SigmaString("val1")),
            ConditionValueExpression(SigmaString("val2")),
            ConditionValueExpression(SigmaString("val3")),
            ConditionValueExpression(SigmaString("val4")),
            ConditionValueExpression(SigmaString("other")),
        ]
    )


def test_selector_underscore_filter(sigma_underscore_detections):
    assert SigmaCondition("any of them", sigma_underscore_detections).parsed == ConditionOR(
        [
            ConditionValueExpression(SigmaString("val1")),
            ConditionValueExpression(SigmaString("val2")),
        ]
    )


def test_selector_invalid_quantifier(sigma_simple_detections):
    with pytest.raises(SigmaConditionError, match="Invalid quantifier"):
        ConditionSelector("invalid", "them")


@pytest.mark.parametrize(
    "quantifier,cond_class",
    [("1", ConditionOR), ("any", ConditionOR), ("all", ConditionAND)],
)
def test_selector_pattern_with_dash(quantifier, cond_class, sigma_detections):
    """Identifiers may contain dashes, so selector patterns must accept them too."""
    assert SigmaCondition(
        f"{quantifier} of field-valuelist-*", sigma_detections
    ).parsed == cond_class(
        [
            ConditionOR(
                [
                    ConditionFieldEqualsValueExpression("field", SigmaString("simple-value")),
                    ConditionFieldEqualsValueExpression("field", SigmaString("*wildcards*")),
                ]
            ),
            ConditionOR(
                [
                    ConditionFieldEqualsValueExpression("field", SigmaString("simple-value")),
                    ConditionFieldEqualsValueExpression("field", SigmaRegularExpression("reg.*ex")),
                ]
            ),
        ]
    )


def test_keyword_detection(sigma_detections):
    assert SigmaCondition("keywords", sigma_detections).parsed == ConditionOR(
        [
            ConditionValueExpression(SigmaString("keyword1")),
            ConditionValueExpression(SigmaNumber(123)),
        ]
    )


def test_multiple_keyword_detection(sigma_detections):
    assert SigmaCondition("keyword-list", sigma_detections).parsed == ConditionAND(
        [
            ConditionOR(
                [
                    ConditionValueExpression(SigmaString("keyword1")),
                    ConditionValueExpression(SigmaString("keyword2")),
                ]
            ),
            ConditionOR(
                [
                    ConditionValueExpression(SigmaString("keyword3")),
                    ConditionValueExpression(SigmaString("keyword4")),
                ]
            ),
        ]
    )


def test_field_value_detection(sigma_detections):
    assert SigmaCondition("field-value", sigma_detections).parsed == ConditionAND(
        [
            ConditionFieldEqualsValueExpression("field1", SigmaString("value1")),
            ConditionFieldEqualsValueExpression("field2", SigmaNumber(123)),
            ConditionFieldEqualsValueExpression("field3", SigmaNull()),
        ]
    )


def test_field_valuelist_with_wildcards_detection(sigma_detections):
    assert SigmaCondition("field-valuelist-wildcards", sigma_detections).parsed == ConditionOR(
        [
            ConditionFieldEqualsValueExpression("field", SigmaString("simple-value")),
            ConditionFieldEqualsValueExpression("field", SigmaString("*wildcards*")),
        ]
    )


def test_field_valuelist_with_regex_detection(sigma_detections):
    assert SigmaCondition("field-valuelist-regex", sigma_detections).parsed == ConditionOR(
        [
            ConditionFieldEqualsValueExpression("field", SigmaString("simple-value")),
            ConditionFieldEqualsValueExpression("field", SigmaRegularExpression("reg.*ex")),
        ]
    )


def test_field_valuelist_with_regex_detection_parent_condition_chain(sigma_detections):
    assert SigmaCondition("field-valuelist-regex", sigma_detections).parsed.args[
        0
    ].parent_chain_classes() == [ConditionOR, SigmaDetection, ConditionIdentifier]


def test_empty_field_detection(sigma_detections):
    assert SigmaCondition(
        "empty-field", sigma_detections
    ).parsed == ConditionFieldEqualsValueExpression("field", SigmaNull())


def test_undefined_identifier(sigma_simple_detections):
    with pytest.raises(SigmaConditionError):
        SigmaCondition("detection", sigma_simple_detections).parsed


@pytest.mark.parametrize(
    "condition",
    [
        "1 of nomatch*",
        "any of nomatch*",
        "all of nomatch*",
        "detection1 and 1 of nomatch*",
        "detection1 or all of nomatch*",
        "detection1 and not 1 of nomatch*",
    ],
)
def test_selector_no_matching_detection(condition, sigma_simple_detections):
    with pytest.raises(SigmaConditionError, match="of nomatch\\*' doesn't match any detection"):
        SigmaCondition(condition, sigma_simple_detections).parsed


def test_selector_them_only_underscore_detections():
    detections = SigmaDetections(
        {
            "_detection": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], [SigmaString("val1")]),
                ]
            ),
        },
        condition=["1 of them"],
    )
    with pytest.raises(SigmaConditionError, match="'1 of them' doesn't match any detection"):
        SigmaCondition("1 of them", detections).parsed


def test_selector_no_matching_detection_unparsed(sigma_simple_detections):
    """Without postprocessing the selector is kept, so validators can still inspect it."""
    assert isinstance(
        SigmaCondition("1 of nomatch*", sigma_simple_detections).parse(False), ConditionSelector
    )


def test_null_keyword(sigma_invalid_detections):
    with pytest.raises(SigmaConditionError):
        SigmaCondition("null-keyword", sigma_invalid_detections).parsed


@pytest.mark.parametrize(
    "condition",
    [
        "detection1 and",
        "detection1 and (detection2 OR detection3)",
        "detection1 and not (detection2 OR detection3)",
    ],
)
def test_invalid_conditions(condition, sigma_simple_detections):
    with pytest.raises(SigmaConditionError):
        SigmaCondition(condition, sigma_simple_detections).parsed


def test_deprecated_pipe_syntax(sigma_simple_detections):
    with pytest.raises(SigmaConditionError, match="deprecated"):
        SigmaCondition("detection | count() by src_ip > 50", sigma_simple_detections).parsed


def test_and_condition_has_parent(sigma_simple_detections):
    """
    Non-regression test related to issue #64
    """
    rule = SigmaRule.from_yaml("""
title: rule
id: cafecafe-0499-4d3f-9670-55cfc950e2dc
status: stable
level: critical
description: rule
logsource:
  product: Windows
detection:
  selection:
    Somefield: 'Somevalue'
    Someotherfield: 'someothervalue'
  selection2:
    Thirdfield: 'thirdvalue'
  condition: selection or selection2
""")
    or_condition = rule.detection.parsed_condition[0].parsed
    assert or_condition.args[0].parent != None
    assert or_condition.args[0].parent.parent == or_condition


def test_selector_no_wildcard_exact_match_no_prefix_collision():
    # "1 of selection" must resolve to exactly the "selection" detection,
    # not also match a prefix-sibling like "selection_extra".
    from sigma.collection import SigmaCollection

    rule = SigmaCollection.from_yaml("""
        title: Test
        logsource:
            category: test
        detection:
            selection:
                fieldA: valueA
            selection_extra:
                fieldB: valueB
            condition: 1 of selection
        """).rules[0]
    parsed = rule.detection.parsed_condition[0].parse()
    # Before the fix this is an OR over both detections; after, a single condition.
    from sigma.conditions import ConditionOR

    assert not isinstance(parsed, ConditionOR)


def condition_size_rule(values: int, references: int, policy: SigmaPolicy | None = None):
    value_list = ", ".join(["a"] * values)
    condition = " or ".join(["sel"] * references)
    return SigmaRule.from_yaml(
        f"""
title: Test
logsource:
    category: test
detection:
    sel:
        field: [{value_list}]
    condition: {condition}
""",
        policy=policy,
    )


def test_condition_tree_size_limit():
    # The advisory case: many references to a detection with many values.
    rule = condition_size_rule(1000, 300)
    with pytest.raises(SigmaConditionError, match="more than 50000 condition nodes"):
        rule.detection.parsed_condition[0].parsed
    rule = condition_size_rule(1000, 100)
    with pytest.raises(SigmaConditionError, match="more than 50000 condition nodes"):
        rule.detection.parsed_condition[0].parsed


def test_condition_tree_size_limit_from_policy():
    rule = condition_size_rule(100, 20, SigmaPolicy(max_condition_nodes=1000))
    with pytest.raises(SigmaConditionError, match="more than 1000 condition nodes"):
        rule.detection.parsed_condition[0].parsed


def test_condition_tree_size_limit_disabled_by_policy():
    rule = condition_size_rule(1000, 300, SigmaPolicy(max_condition_nodes=None))
    assert isinstance(rule.detection.parsed_condition[0].parsed, ConditionOR)


def test_condition_tree_size_limit_condition_list():
    # The limit applies to all conditions of a rule together.
    rule = SigmaRule.from_yaml(
        """
title: Test
logsource:
    category: test
detection:
    sel:
        field: [%s]
    condition:
        - sel or sel or sel
        - sel or sel or sel
        - sel or sel or sel
        - sel or sel or sel
""" % ", ".join(["a"] * 100),
        policy=SigmaPolicy(max_condition_nodes=1000),
    )
    with pytest.raises(SigmaConditionError, match="more than 1000 condition nodes"):
        rule.detection.parsed_condition[0].parsed


def test_condition_tree_size_limit_selector():
    rule = SigmaRule.from_yaml(
        """
title: Test
logsource:
    category: test
detection:
    sel1:
        field: [a, b, c, d, e, f, g, h, i, j]
    sel2:
        field: [a, b, c, d, e, f, g, h, i, j]
    sel3:
        field: [a, b, c, d, e, f, g, h, i, j]
    condition: 1 of sel* and all of sel* and sel1 and sel2
""",
        policy=SigmaPolicy(max_condition_nodes=50),
    )
    with pytest.raises(SigmaConditionError, match="more than 50 condition nodes"):
        rule.detection.parsed_condition[0].parsed


def test_condition_tree_size_below_limit():
    rule = condition_size_rule(100, 10)
    assert isinstance(rule.detection.parsed_condition[0].parsed, ConditionOR)


def test_condition_tree_size_single_reference_to_large_detection():
    # A single reference doesn't multiply the values of a detection, e.g. a large list of IOCs.
    rule = condition_size_rule(120_000, 1)
    assert rule.detection.parsed_condition[0].parsed is not None


def test_condition_tree_size_distinct_large_detections():
    # Referencing different detections doesn't multiply anything, also with a selector.
    values = ", ".join(["a"] * 60_000)
    rule = SigmaRule.from_yaml(f"""
title: Test
logsource:
    category: test
detection:
    sel1:
        field: [{values}]
    sel2:
        field: [{values}]
    sel3:
        field: [a, b]
    condition: 1 of sel* or not sel3
""")
    assert rule.detection.parsed_condition[0].parsed is not None


def test_condition_tree_size_many_conditions():
    # Accounting all conditions of a rule must not take quadratic time.
    count = 1500
    detections = "".join(f"    sel{i}:\n        field: v{i}\n" for i in range(count))
    conditions = "".join(f"        - sel{i}\n" for i in range(count))
    rule = SigmaRule.from_yaml(
        f"title: Test\nlogsource:\n    category: test\ndetection:\n{detections}"
        f"    condition:\n{conditions}"
    )
    assert all(condition.parsed is not None for condition in rule.detection.parsed_condition)


def test_selector_pattern_over_regex_engine_limit(sigma_simple_detections):
    """A selector whose pattern the regex engine rejects raises a SigmaConditionError."""
    pattern = "s*" * 2100  # 6,300 characters after each * became .*
    with pytest.raises(SigmaConditionError) as excinfo:
        SigmaCondition(f"1 of {pattern}", sigma_simple_detections).parsed
    assert str(excinfo.value) == (
        f"Selector pattern '{pattern}' is invalid: pattern is 6300 characters long, longer than "
        "the limit of 4096 characters (max_pattern_length)"
    )
    assert excinfo.value.__cause__ is not None


def test_selector_pattern_over_regex_engine_limit_names_rule_file(tmp_path):
    """The error for a rejected selector pattern names the file the rule was loaded from."""
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaRuleLocation

    pattern = "s*" * 2100
    path = tmp_path / "rule.yml"
    path.write_text(
        "title: Test\nname: test\nlogsource:\n    category: test\n"
        f"detection:\n    sel:\n        field: value\n    condition: 1 of {pattern}\n",
        encoding="utf-8",
    )
    rule = SigmaCollection.load_ruleset([path]).rules[0]
    with pytest.raises(SigmaConditionError) as excinfo:
        rule.detection.parsed_condition[0].parsed
    assert excinfo.value.source == SigmaRuleLocation(path)
    assert str(excinfo.value) == (
        f"Selector pattern '{pattern}' is invalid: pattern is 6300 characters long, longer than "
        f"the limit of 4096 characters (max_pattern_length) in {path.resolve()}"
    )


@pytest.mark.parametrize(
    "pattern, identifier, expected",
    [
        ("sel", "sel", True),
        ("sel", "sel1", False),
        ("sel*", "sel", True),
        ("sel*", "sel_a-1", True),
        ("sel*", "xsel", False),
        ("*sel", "my_sel", True),
        ("*sel", "sel_a", False),
        ("*", "", True),
        ("*", "anything", True),
        ("**", "anything", True),
        ("a*b", "ab", True),
        ("a*b", "axxb", True),
        ("a*b", "a", False),
        ("aa*aa", "aaa", False),  # prefix and suffix must not overlap
        ("a*b*c", "a_b_c", True),
        ("a*b*c", "acb", False),
        ("a*bb*b", "abbb", True),
        ("a*bb*b", "abb", False),
        ("*a*a*", "xaxax", True),
        ("*a*a*", "xax", False),
        ("sel*", "sel\nx", False),  # like "." in a regular expression, "*" matches no line break
        ("*", "a\n", False),
    ],
)
def test_matches_selector_pattern(pattern, identifier, expected):
    assert matches_selector_pattern(pattern, identifier) == expected
    # This is what the regular expression matches that was used before.
    assert (re.fullmatch(pattern.replace("*", ".*"), identifier) is not None) == expected


@pytest.mark.parametrize("policy", [SafePolicy, TrustedPolicy])
def test_selector_with_many_wildcards_is_resolved_fast(policy):
    # As regular expression a.*a.*a.*a.*a.*a.*a.*a.*b this took minutes with the Python engine.
    name = "a" * 150
    rule = SigmaRule.from_yaml(
        f"""
title: Test
logsource:
    category: test
detection:
    {name}:
        field: value
    b:
        field: value
    condition: 1 of {'a*' * 8}b or 1 of {'a*' * 8}
""",
        policy=policy,
    )
    with pytest.raises(SigmaConditionError, match="doesn't match any detection"):
        rule.detection.parsed_condition[0].parsed
    rule.detection.condition = ["1 of " + "a*" * 8]
    rule.detection.__post_init__()
    assert rule.detection.parsed_condition[0].parsed is not None


def test_selector_created_in_code_with_regular_expression(sigma_simple_detections):
    # Patterns with other characters than those of parsed conditions are still regular expressions.
    detections = list(sigma_simple_detections.detections)
    selector = ConditionSelector(["1", "[a-z0-9_]+"])
    resolved = [
        item.identifier for item in selector.resolve_referenced_detections(sigma_simple_detections)
    ]
    assert resolved == [name for name in detections if re.fullmatch("[a-z0-9_]+", name)]
    assert resolved != []
