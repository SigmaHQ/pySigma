import sys

import pytest
from sigma.collection import SigmaCollection
from sigma.correlations import (
    SigmaCorrelationCondition,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationFieldAliases,
    SigmaCorrelationRule,
    SigmaCorrelationTimespan,
    SigmaCorrelationType,
    SigmaRuleReference,
)
from sigma.exceptions import (
    SigmaCorrelationConditionError,
    SigmaCorrelationRuleError,
    SigmaCorrelationTypeError,
    SigmaRuleNotFoundError,
    SigmaRuleLocation,
    SigmaTimespanError,
)


@pytest.fixture
def rule_collection():
    return SigmaCollection.from_yaml("""
title: Failed login
name: failed_login
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4625
    condition: selection
        """)


@pytest.fixture
def correlation_rule():
    return SigmaCorrelationRule.from_dict(
        {
            "title": "Valid correlation",
            "correlation": {
                "type": "event_count",
                "rules": "failed_login",
                "group-by": "user",
                "timespan": "10m",
                "condition": {"gte": 10},
            },
        }
    )


def test_correlation_valid_1(correlation_rule):
    rule = correlation_rule
    assert isinstance(rule, SigmaCorrelationRule)
    assert rule.title == "Valid correlation"
    assert rule.type == SigmaCorrelationType.EVENT_COUNT
    assert rule.rules == [SigmaRuleReference("failed_login")]
    assert rule.generate == False
    assert rule.group_by == ["user"]
    assert rule.timespan == SigmaCorrelationTimespan("10m")
    assert rule.condition == SigmaCorrelationCondition(
        op=SigmaCorrelationConditionOperator.GTE, count=10
    )


def test_correlation_valid_2():
    rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Valid correlation",
            "correlation": {
                "type": "temporal",
                "rules": ["event_a", "event_b"],
                "group-by": ["source", "user"],
                "timespan": "1h",
                "aliases": {
                    "source": {
                        "event_a": "source_ip",
                        "event_b": "source_address",
                    },
                    "user": {
                        "event_a": "username",
                        "event_b": "user_name",
                    },
                },
            },
        }
    )
    assert isinstance(rule, SigmaCorrelationRule)
    assert rule.title == "Valid correlation"
    assert rule.type == SigmaCorrelationType.TEMPORAL
    assert rule.rules == [
        SigmaRuleReference("event_a"),
        SigmaRuleReference("event_b"),
    ]
    assert rule.group_by == ["source", "user"]
    assert rule.timespan == SigmaCorrelationTimespan("1h")
    assert rule.condition == SigmaCorrelationCondition(SigmaCorrelationConditionOperator.GTE, 2)
    assert len(rule.aliases.aliases) == 2
    assert rule.aliases.aliases["source"].mapping == {
        SigmaRuleReference("event_a"): "source_ip",
        SigmaRuleReference("event_b"): "source_address",
    }
    assert rule.aliases.aliases["user"].mapping == {
        SigmaRuleReference("event_a"): "username",
        SigmaRuleReference("event_b"): "user_name",
    }


def test_correlation_valid_1_from_yaml():
    rule = SigmaCorrelationRule.from_yaml("""
title: Valid correlation
correlation:
    type: event_count
    rules: failed_login
    group-by: user
    timespan: 10m
    condition:
        gte: 10
""")
    assert isinstance(rule, SigmaCorrelationRule)
    assert rule.title == "Valid correlation"
    assert rule.type == SigmaCorrelationType.EVENT_COUNT
    assert rule.rules == [SigmaRuleReference("failed_login")]
    assert rule.group_by == ["user"]
    assert rule.timespan == SigmaCorrelationTimespan("10m")
    assert rule.condition == SigmaCorrelationCondition(
        op=SigmaCorrelationConditionOperator.GTE, count=10
    )


def test_correlation_valid_2_from_yaml():
    rule = SigmaCorrelationRule.from_yaml("""
title: Valid correlation
correlation:
    type: temporal
    rules:
        - event_a
        - event_b
    group-by:
        - source
        - user
    aliases:
        source:
            event_a: source_ip
            event_b: source_address
        user:
            event_a: username
            event_b: user_name
    timespan: 1h
""")
    assert isinstance(rule, SigmaCorrelationRule)
    assert rule.title == "Valid correlation"
    assert rule.type == SigmaCorrelationType.TEMPORAL
    assert rule.rules == [SigmaRuleReference("event_a"), SigmaRuleReference("event_b")]
    assert rule.group_by == ["source", "user"]
    assert rule.timespan == SigmaCorrelationTimespan("1h")
    assert rule.condition == SigmaCorrelationCondition(SigmaCorrelationConditionOperator.GTE, 2)
    assert len(rule.aliases.aliases) == 2
    assert rule.aliases.aliases["source"].mapping == {
        SigmaRuleReference("event_a"): "source_ip",
        SigmaRuleReference("event_b"): "source_address",
    }
    assert rule.aliases.aliases["user"].mapping == {
        SigmaRuleReference("event_a"): "username",
        SigmaRuleReference("event_b"): "user_name",
    }


def test_correlation_wrong_type():
    with pytest.raises(
        SigmaCorrelationTypeError, match="'test' is no valid Sigma correlation type"
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid correlation type",
                "correlation": {
                    "type": "test",
                    "rules": "failed_login",
                    "group-by": ["user"],
                    "timespan": "10m",
                    "condition": {"gte": 10},
                },
            }
        )


@pytest.mark.parametrize("bad_correlation", [None, "not-a-dict", 123, []])
def test_correlation_field_not_a_dict_raises(bad_correlation):
    with pytest.raises(SigmaCorrelationRuleError, match="'correlation' field must be a dict"):
        SigmaCorrelationRule.from_dict(
            {"title": "Invalid correlation", "correlation": bad_correlation}
        )


@pytest.mark.parametrize("bad_correlation", [None, "not-a-dict", 123, []])
def test_correlation_field_not_a_dict_collect_errors(bad_correlation):
    rule = SigmaCorrelationRule.from_dict(
        {"title": "Invalid correlation", "correlation": bad_correlation},
        collect_errors=True,
    )
    assert any("'correlation' field must be a dict" in str(error) for error in rule.errors)


def test_correlation_without_type():
    with pytest.raises(SigmaCorrelationTypeError, match="Sigma correlation rule without type"):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid correlation type",
                "correlation": {
                    "rules": "failed_login",
                    "group-by": ["user"],
                    "timespan": "10m",
                    "condition": {"gte": 10},
                },
            }
        )


def test_correlation_invalid_rule_reference():
    with pytest.raises(
        SigmaCorrelationRuleError, match="Rule reference must be plain string or list."
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid rule reference",
                "correlation": {
                    "type": "event_count",
                    "rules": {"test": "test"},
                    "group-by": ["user"],
                    "timespan": "10m",
                    "condition": {"gte": 10},
                },
            }
        )


def correlation_rule_dict(**correlation):
    """Valid event_count correlation rule dict with the given correlation items replaced."""
    return {
        "title": "Correlation",
        "correlation": {
            "type": "event_count",
            "rules": "failed_login",
            "group-by": ["user"],
            "timespan": "10m",
            "condition": {"gte": 10},
            **correlation,
        },
    }


@pytest.mark.parametrize("correlation_type", [5, True, ["event_count"], {"a": "b"}])
def test_correlation_non_string_type(correlation_type):
    with pytest.raises(SigmaCorrelationTypeError, match="is no valid Sigma correlation type"):
        SigmaCorrelationRule.from_dict(correlation_rule_dict(type=correlation_type))


@pytest.mark.parametrize("correlation_type", [5, ["event_count"]])
def test_correlation_non_string_type_collect_errors(correlation_type):
    rule = SigmaCorrelationRule.from_dict(
        correlation_rule_dict(type=correlation_type), collect_errors=True
    )
    assert [error.__class__ for error in rule.errors] == [SigmaCorrelationTypeError]


@pytest.mark.parametrize("rule_ref", [0, None, {"a": "b"}, ["failed_login"]])
def test_correlation_non_string_rule_reference(rule_ref):
    with pytest.raises(SigmaCorrelationRuleError, match="must be a rule identifier or name string"):
        SigmaCorrelationRule.from_dict(correlation_rule_dict(rules=["failed_login", rule_ref]))


def test_correlation_non_string_rule_reference_collect_errors(rule_collection):
    rule = SigmaCorrelationRule.from_dict(
        correlation_rule_dict(rules=["failed_login", 0, {"a": "b"}]), collect_errors=True
    )
    assert [error.__class__ for error in rule.errors] == [SigmaCorrelationRuleError] * 2
    assert rule.rules == [SigmaRuleReference("failed_login")]
    # The remaining references can still be resolved.
    rule.resolve_rule_references(rule_collection)
    assert rule.rules[0].rule is rule_collection["failed_login"]


def test_correlation_integer_rule_reference_not_resolved_by_position():
    """An integer rule reference must not silently reference the rule at that list position."""
    with pytest.raises(SigmaCorrelationRuleError, match="must be a rule identifier or name string"):
        SigmaCollection.from_yaml("""
title: Failed login
name: failed_login
logsource:
    product: windows
detection:
    selection:
        EventID: 4625
    condition: selection
---
title: Correlation
correlation:
    type: event_count
    rules:
        - 0
    group-by: user
    timespan: 10m
    condition:
        gte: 10
""")


@pytest.mark.parametrize(
    "condition,message",
    [
        ({"gte": 10, "lte": 20}, "must have exactly one condition item"),
        ({"gte": "test"}, "is no valid Sigma correlation condition count"),
    ],
)
def test_correlation_invalid_condition_collect_errors(condition, message):
    rule = SigmaCorrelationRule.from_dict(
        correlation_rule_dict(condition=condition), collect_errors=True
    )
    assert len(rule.errors) == 1
    assert isinstance(rule.errors[0], SigmaCorrelationConditionError)
    assert message in str(rule.errors[0])


def test_correlation_alias_invalid_mapping_collect_errors():
    rule = SigmaCorrelationRule.from_dict(
        correlation_rule_dict(aliases={"user": "username"}), collect_errors=True
    )
    assert len(rule.errors) == 1
    assert isinstance(rule.errors[0], SigmaCorrelationRuleError)
    assert "field alias mapping must be a dict" in str(rule.errors[0])
    assert len(rule.aliases) == 0


def test_correlation_without_rule_reference():
    with pytest.raises(
        SigmaCorrelationRuleError, match="Sigma correlation rule without rule references"
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid rule reference",
                "correlation": {
                    "type": "event_count",
                    "group-by": ["user"],
                    "timespan": "10m",
                    "condition": {"gte": 10},
                },
            }
        )


def test_correlation_without_rules_requires_extended_condition():
    """Test that rules=None requires an extended correlation condition."""
    with pytest.raises(
        SigmaCorrelationRuleError,
        match="Sigma correlation rule without rules list requires an extended correlation condition",
    ):
        SigmaCorrelationRule(
            title="Invalid correlation",
            type=SigmaCorrelationType.EVENT_COUNT,
            rules=None,
            timespan=SigmaCorrelationTimespan("10m"),
            condition=SigmaCorrelationCondition(SigmaCorrelationConditionOperator.GTE, 10),
        )


def test_correlation_invalid_group_by():
    with pytest.raises(
        SigmaCorrelationRuleError,
        match="Sigma correlation group-by definition must be string or list",
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid group-by",
                "correlation": {
                    "type": "event_count",
                    "rules": "failed_login",
                    "group-by": {"test": "test"},
                    "timespan": "10m",
                    "condition": {"gte": 10},
                },
            }
        )


def test_correlation_invalid_timespan():
    with pytest.raises(SigmaTimespanError, match="Timespan '10' is invalid."):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid time span",
                "correlation": {
                    "type": "event_count",
                    "rules": "failed_login",
                    "group-by": ["user"],
                    "timespan": "10",
                    "condition": {"gte": 10},
                },
            }
        )


def test_correlation_timespan():
    timespan = SigmaCorrelationTimespan("10m")
    assert isinstance(timespan, SigmaCorrelationTimespan)
    assert timespan.count == 10
    assert timespan.unit == "m"
    assert timespan.seconds == 600


@pytest.mark.parametrize(
    ("spec", "count", "unit", "seconds"),
    [
        ("30s", 30, "s", 30),
        ("10m", 10, "m", 600),
        ("2h", 2, "h", 7200),
        ("3d", 3, "d", 259200),
        ("4w", 4, "w", 2419200),
        ("5M", 5, "M", 13148730),
        ("6y", 6, "y", 189341712),
    ],
)
def test_correlation_timespan_units(spec, count, unit, seconds):
    timespan = SigmaCorrelationTimespan(spec)
    assert timespan.count == count
    assert timespan.unit == unit
    assert timespan.seconds == seconds


@pytest.mark.parametrize(
    "spec",
    [
        "-10m",  # negative count
        "+10m",  # sign is not part of the specification
        " 10m",  # leading whitespace
        "10m ",  # trailing whitespace
        "1_0m",  # Python integer literal underscore separator
        "\u0661\u0662m",  # non-ASCII digits
        "10x",  # unknown unit
        "10",  # unit missing
        "m",  # count missing
        "",  # empty
        10,  # not a string
    ],
)
def test_correlation_invalid_timespan_spec(spec):
    with pytest.raises(SigmaTimespanError, match="is invalid"):
        SigmaCorrelationTimespan(spec)


@pytest.mark.parametrize("spec", ["0s", "0m", "00h"])
def test_correlation_zero_timespan(spec):
    with pytest.raises(SigmaTimespanError, match="must be greater than zero"):
        SigmaCorrelationTimespan(spec)


def test_correlation_negative_timespan_rule():
    with pytest.raises(SigmaTimespanError, match="Timespan '-5m' is invalid."):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Negative time span",
                "correlation": {
                    "type": "event_count",
                    "rules": "failed_login",
                    "group-by": ["user"],
                    "timespan": "-5m",
                    "condition": {"gte": 10},
                },
            }
        )


def test_correlation_without_timespan():
    with pytest.raises(SigmaCorrelationRuleError, match="Sigma correlation rule without timespan"):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid time span",
                "correlation": {
                    "type": "event_count",
                    "rules": "failed_login",
                    "group-by": ["user"],
                    "condition": {"gte": 10},
                },
            }
        )


def test_correlation_invalid_condition():
    with pytest.raises(
        SigmaCorrelationRuleError,
        match="Extended conditions \\(string\\) can only be used with temporal",
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid condition",
                "correlation": {
                    "type": "event_count",
                    "rules": "failed_login",
                    "group-by": ["user"],
                    "timespan": "10m",
                    "condition": "test",
                },
            }
        )


def test_correlation_without_condition():
    with pytest.raises(SigmaCorrelationRuleError, match="Sigma correlation rule without condition"):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid condition",
                "correlation": {
                    "type": "event_count",
                    "rules": "failed_login",
                    "group-by": ["user"],
                    "timespan": "10m",
                },
            }
        )


def test_correlation_without_condition_post_init_check():
    with pytest.raises(SigmaCorrelationRuleError, match="Sigma correlation rule without condition"):
        SigmaCorrelationRule(
            type=SigmaCorrelationType.EVENT_COUNT,
            rules=[SigmaRuleReference("failed_login")],
            timespan=600,
            group_by=["user"],
            condition=None,
        )


def test_value_count_correlation_without_condition_field():
    with pytest.raises(
        SigmaCorrelationRuleError, match="Value count correlation rule without field reference"
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Missing field in condition",
                "correlation": {
                    "type": "value_count",
                    "rules": "failed_login",
                    "group-by": ["user"],
                    "timespan": "10m",
                    "condition": {"gte": 10},
                },
            }
        )


def test_correlation_to_dict():
    rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Valid correlation",
            "correlation": {
                "type": "event_count",
                "rules": "failed_login",
                "group-by": "user",
                "timespan": "10m",
                "aliases": {"user": {"failed_login": "username"}},
                "condition": {"gte": 10},
            },
        }
    )
    assert rule.to_dict() == {
        "title": "Valid correlation",
        "correlation": {
            "type": "event_count",
            "rules": ["failed_login"],
            "group-by": ["user"],
            "timespan": "10m",
            "aliases": {"user": {"failed_login": "username"}},
            "condition": {"gte": 10},
        },
    }


def test_correlation_invalid_alias():
    with pytest.raises(
        SigmaCorrelationRuleError, match="Sigma correlation aliases definition must be a dict"
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid alias",
                "correlation": {
                    "type": "event_count",
                    "rules": "failed_login",
                    "group-by": ["user"],
                    "timespan": "10m",
                    "aliases": "test",
                    "condition": {"gte": 10},
                },
            }
        )


def test_correlation_alias_invalid_mapping():
    with pytest.raises(
        SigmaCorrelationRuleError, match="Sigma correlation field alias mapping must be a dict"
    ):
        SigmaCorrelationFieldAliases.from_dict(
            {"test": "test"},
        )


def test_correlation_condition():
    cond = SigmaCorrelationCondition.from_dict({"gte": 10})
    assert isinstance(cond, SigmaCorrelationCondition)
    assert cond.op == SigmaCorrelationConditionOperator.GTE
    assert cond.count == 10


def test_correlation_neq_condition():
    cond = SigmaCorrelationCondition.from_dict({"neq": 10})
    assert isinstance(cond, SigmaCorrelationCondition)
    assert cond.op == SigmaCorrelationConditionOperator.NEQ
    assert cond.count == 10


def test_correlation_condition_with_field():
    cond = SigmaCorrelationCondition.from_dict({"field": "test", "gte": 10})
    assert isinstance(cond, SigmaCorrelationCondition)
    assert cond.op == SigmaCorrelationConditionOperator.GTE
    assert cond.count == 10
    assert cond.fieldref == "test"


def test_correlation_condition_with_field_to_dict():
    assert SigmaCorrelationCondition(
        op=SigmaCorrelationConditionOperator.GTE, count=10, fieldref="test"
    ).to_dict() == {"field": "test", "gte": 10}


def test_correlation_condition_invalid_multicond():
    with pytest.raises(
        SigmaCorrelationConditionError,
        match="Sigma correlation condition must have exactly one condition item",
    ):
        SigmaCorrelationCondition.from_dict({"gte": 10, "lte": 20})


def test_correlation_condition_invalid_item():
    with pytest.raises(
        SigmaCorrelationConditionError,
        match="Sigma correlation condition contains invalid items: test.*",
    ):
        SigmaCorrelationCondition.from_dict({"gte": 10, "test1": 20, "test2": 30})


@pytest.mark.parametrize("value", ["test", "inf", "nan", None])
def test_correlation_condition_invalid_count(value):
    with pytest.raises(
        SigmaCorrelationConditionError,
        match=f"'{value}' is no valid Sigma correlation condition count",
    ):
        SigmaCorrelationCondition.from_dict({"gte": value})


@pytest.mark.parametrize(
    "value,expected,expected_type",
    [
        (0.5, 0.5, float),
        (10, 10, int),
        (10.0, 10, int),
        ("10", 10, int),
        ("10.5", 10.5, float),
        (2**53 + 1, 2**53 + 1, int),
    ],
)
def test_correlation_condition_count_types(value, expected, expected_type):
    count = SigmaCorrelationCondition.from_dict({"gte": value}).count
    assert count == expected
    assert type(count) is expected_type


@pytest.mark.parametrize("count", [float("inf"), float("-inf")])
def test_correlation_condition_non_finite_count(count):
    with pytest.raises(
        SigmaCorrelationConditionError,
        match="is no valid Sigma correlation condition count",
    ):
        SigmaCorrelationCondition.from_dict({"gte": count})


def test_correlation_condition_to_dict():
    cond = SigmaCorrelationCondition.from_dict({"gte": 10})
    assert cond.to_dict() == {"gte": 10}
    cond = SigmaCorrelationCondition.from_dict({"gt": 0.5, "field": "bytes_out"})
    assert cond.to_dict() == {"gt": 0.5, "field": "bytes_out"}


def test_correlation_resolve_rule_references(rule_collection, correlation_rule):
    correlation_rule.resolve_rule_references(rule_collection)
    rule = rule_collection["failed_login"]
    assert correlation_rule.rules[0].rule == rule
    assert rule.referenced_by(correlation_rule)


def test_correlation_resolve_rule_references_invalid_reference(correlation_rule):
    with pytest.raises(
        SigmaRuleNotFoundError, match="Rule 'failed_login' not found in rule collection"
    ):
        correlation_rule.resolve_rule_references(SigmaCollection([]))


def test_correlation_rule_generate():
    assert (
        SigmaCorrelationRule.from_dict(
            {
                "title": "Valid correlation",
                "correlation": {
                    "type": "event_count",
                    "rules": "failed_login",
                    "generate": True,
                    "group-by": "user",
                    "timespan": "10m",
                    "condition": {"gte": 10},
                },
            }
        ).generate
        == True
    )


@pytest.mark.parametrize("generate", [True, False])
def test_correlation_rule_generate_to_dict(generate):
    rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Valid correlation",
            "correlation": {
                "type": "event_count",
                "rules": "failed_login",
                "generate": generate,
                "group-by": "user",
                "timespan": "10m",
                "condition": {"gte": 10},
            },
        }
    )
    rule_dict = rule.to_dict()
    assert ("generate" in rule_dict["correlation"]) is generate
    assert SigmaCorrelationRule.from_dict(rule_dict).generate is generate


def test_correlation_invalid_generate():
    with pytest.raises(
        SigmaCorrelationRuleError, match="Sigma correlation generate definition must be a boolean"
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Valid correlation",
                "correlation": {
                    "type": "event_count",
                    "rules": "failed_login",
                    "generate": "test",
                    "group-by": "user",
                    "timespan": "10m",
                    "condition": {"gte": 10},
                },
            }
        )


@pytest.fixture
def nested_correlation_rule():
    rules = """
title: Top level correlation
id: fab710f8-8b2a-4d7a-a8ec-4cd46d728f12
name: test_correlation
status: experimental
correlation:
    type: temporal_ordered
    rules:
        - rule_a
        - rule_b
        - nested_correlation
    group-by:
        - User
    timespan: 10m
---
title: Nested correlation
id: fda46cab-e5fe-4287-96d2-238433ad8ed7
name: nested_correlation
correlation:
    type: event_count
    rules:
        - rule_c
        - rule_d
    group-by:
        - User
    timespan: 10m
    condition:
        gte: 10
---
title: Rule A
id: 2d0179f5-8e57-4875-8888-7b18b4458af1
name: rule_a
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Rule B
id: e15bb313-747c-4c9f-aa26-20980b5494cc
name: rule_b
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 2
    condition: selection
---
title: Rule C
id: d5a68ab4-3d4e-4a54-a82f-d89f600cedff
name: rule_c
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 3
    condition: selection
---
title: Rule D
id: 906bab7a-9dd4-48df-8fea-449dbc74979c
name: rule_d
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4
    condition: selection
"""
    return SigmaCollection.from_yaml(rules)


def test_correlation_reference_flattening(nested_correlation_rule):
    flattened_rule_ids = [
        rule.name for rule in nested_correlation_rule["test_correlation"].flatten_rules()
    ]
    assert flattened_rule_ids == ["rule_a", "rule_b", "nested_correlation", "rule_c", "rule_d"]


def test_correlation_reference_flattening_without_correlations(nested_correlation_rule):
    flattened_rule_ids = [
        rule.name
        for rule in nested_correlation_rule["test_correlation"].flatten_rules(
            include_correlations=False
        )
    ]
    assert flattened_rule_ids == ["rule_a", "rule_b", "rule_c", "rule_d"]


def _layered_correlation_rules(layers: int, width: int) -> SigmaCollection:
    """Each correlation rule refers to all rules of the next layer, the last layer to one rule."""
    documents = [
        {
            "title": "Base",
            "name": "base",
            "logsource": {"category": "test"},
            "detection": {"sel": {"field": "value"}, "condition": "sel"},
        }
    ]
    for layer in range(layers):
        last = layer == layers - 1
        documents.extend(
            {
                "title": f"Layer {layer} rule {i}",
                "name": f"c{layer}_{i}",
                "correlation": {
                    "type": "temporal",
                    "rules": ["base"] if last else [f"c{layer + 1}_{j}" for j in range(width)],
                    "group-by": ["user"],
                    "timespan": "5m",
                },
            }
            for i in range(width)
        )
    return SigmaCollection.from_dicts(documents)


def test_correlation_reference_flattening_shared_rules():
    """Shared rules are returned once and in the order of their first reference."""
    rule = _layered_correlation_rules(3, 2)["c0_0"]
    assert [r.name for r in rule.flatten_rules()] == ["c1_0", "c2_0", "base", "c2_1", "c1_1"]
    assert [r.name for r in rule.flatten_rules(include_correlations=False)] == ["base"]


def test_correlation_reference_flattening_visits_shared_rules_once(monkeypatch):
    """The effort must not grow exponentially with the nesting depth (denial of service)."""
    layers = 12
    rule = _layered_correlation_rules(layers, 2)["c0_0"]
    accesses = 0
    get_attribute = SigmaRuleReference.__getattribute__

    def count_rule_access(self, name):
        nonlocal accesses
        if name == "rule":
            accesses += 1
        return get_attribute(self, name)

    monkeypatch.setattr(SigmaRuleReference, "__getattribute__", count_rule_access)
    flattened = rule.flatten_rules()
    monkeypatch.undo()
    assert len(flattened) == 2 * (layers - 1) + 1
    # Two references of each correlation rule, except for one in each rule of the last layer
    assert accesses == 2 + 4 * (layers - 2) + 2


def test_correlation_reference_flattening_long_chain():
    """A chain of correlation rules can be longer than the recursion limit."""
    rules = [
        SigmaCorrelationRule(
            title=str(i),
            type=SigmaCorrelationType.TEMPORAL,
            rules=[],
            timespan=SigmaCorrelationTimespan("5m"),
        )
        for i in range(sys.getrecursionlimit() + 100)
    ]
    for rule, referenced in zip(rules, rules[1:]):
        reference = SigmaRuleReference(referenced.title)
        reference.rule = referenced
        rule.referenced_rules = [reference]
    assert [r.title for r in rules[0].flatten_rules()] == [r.title for r in rules[1:]]


# Tests for new correlation types field validation
def test_value_sum_without_field_reference():
    with pytest.raises(
        SigmaCorrelationRuleError, match="Value sum correlation rule without field reference"
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Test",
                "correlation": {
                    "type": "value_sum",
                    "rules": "test_rule",
                    "timespan": "10m",
                    "condition": {"gte": 1000},  # Missing field
                },
            }
        )


def test_value_avg_without_field_reference():
    with pytest.raises(
        SigmaCorrelationRuleError, match="Value avg correlation rule without field reference"
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Test",
                "correlation": {
                    "type": "value_avg",
                    "rules": "test_rule",
                    "timespan": "10m",
                    "condition": {"gte": 100},  # Missing field
                },
            }
        )


def test_value_percentile_without_field_reference():
    with pytest.raises(
        SigmaCorrelationRuleError, match="Value percentile correlation rule without field reference"
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Test",
                "correlation": {
                    "type": "value_percentile",
                    "rules": "test_rule",
                    "timespan": "10m",
                    "condition": {"gte": 95},  # Missing field
                },
            }
        )


def test_temporal_correlation_with_extended_condition():
    """Test that temporal correlation can use an extended condition (string)."""
    rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Temporal with extended condition",
            "correlation": {
                "type": "temporal",
                "rules": ["rule_a", "rule_b"],
                "group-by": ["user"],
                "timespan": "5m",
                "condition": "rule_a and not rule_b",
            },
        }
    )
    assert rule.type == SigmaCorrelationType.TEMPORAL
    from sigma.correlations import SigmaExtendedCorrelationCondition

    assert isinstance(rule.condition, SigmaExtendedCorrelationCondition)
    assert rule.condition.expression == "rule_a and not rule_b"


def test_temporal_ordered_correlation_with_extended_condition():
    """Test that temporal_ordered correlation can use an extended condition (string)."""
    rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Temporal ordered with extended condition",
            "correlation": {
                "type": "temporal_ordered",
                "rules": ["rule_a", "rule_b", "rule_c"],
                "group-by": ["user"],
                "timespan": "30s",
                "condition": "rule_a and not rule_b and rule_c",
            },
        }
    )
    assert rule.type == SigmaCorrelationType.TEMPORAL_ORDERED
    from sigma.correlations import SigmaExtendedCorrelationCondition

    assert isinstance(rule.condition, SigmaExtendedCorrelationCondition)
    assert rule.condition.expression == "rule_a and not rule_b and rule_c"


def test_extended_condition_requires_temporal_type():
    """Test that extended conditions (string) can only be used with temporal types."""
    with pytest.raises(
        SigmaCorrelationRuleError,
        match="Extended conditions \\(string\\) can only be used with temporal",
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid extended condition",
                "correlation": {
                    "type": "event_count",
                    "rules": ["rule_a", "rule_b"],
                    "group-by": ["user"],
                    "timespan": "5m",
                    "condition": "rule_a and rule_b",
                },
            }
        )


def test_temporal_correlation_with_basic_condition():
    """Test that temporal correlation still works with basic dict condition."""
    rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Temporal with basic condition",
            "correlation": {
                "type": "temporal",
                "rules": ["rule_a", "rule_b"],
                "group-by": ["user"],
                "timespan": "5m",
                "condition": {"gte": 1},
            },
        }
    )
    from sigma.correlations import SigmaCorrelationCondition

    assert isinstance(rule.condition, SigmaCorrelationCondition)
    assert rule.type == SigmaCorrelationType.TEMPORAL
    assert rule.condition.op == SigmaCorrelationConditionOperator.GTE
    assert rule.condition.count == 1


def test_extended_condition_serialization():
    """Test that extended condition is properly serialized to dict."""
    rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Extended condition serialization test",
            "correlation": {
                "type": "temporal",
                "rules": ["rule_a", "rule_b"],
                "group-by": ["user"],
                "timespan": "5m",
                "condition": "rule_a and not rule_b",
            },
        }
    )

    rule_dict = rule.to_dict()
    assert rule_dict["correlation"]["condition"] == "rule_a and not rule_b"
    assert isinstance(rule_dict["correlation"]["condition"], str)


def test_basic_condition_serialization():
    """Test that basic dict conditions are still properly serialized."""
    rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Event Count Correlation",
            "correlation": {
                "type": "event_count",
                "rules": ["rule_a", "rule_b"],
                "group-by": ["user"],
                "timespan": "5m",
                "condition": {"gte": 2},
            },
        }
    )
    rule_dict = rule.to_dict()
    assert rule_dict["correlation"]["condition"] == {"gte": 2}
    assert isinstance(rule_dict["correlation"]["condition"], dict)


def test_extended_condition_complex():
    """Test complex extended condition with multiple operators."""
    rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Complex Extended Condition",
            "correlation": {
                "type": "temporal",
                "rules": ["rule_a", "rule_b", "rule_c", "rule_d"],
                "group-by": ["user", "host"],
                "timespan": "10m",
                "condition": "(rule_a or rule_b) and not (rule_c or rule_d)",
            },
        }
    )
    from sigma.correlations import SigmaExtendedCorrelationCondition

    assert isinstance(rule.condition, SigmaExtendedCorrelationCondition)
    assert rule.condition.expression == "(rule_a or rule_b) and not (rule_c or rule_d)"


def test_extended_condition_unreferenced_rule():
    """Test that unreferenced rules in extended condition raise an error."""
    with pytest.raises(
        SigmaCorrelationConditionError,
        match="Rules defined but not referenced in extended condition: rule_c",
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Unreferenced rule",
                "correlation": {
                    "type": "temporal",
                    "rules": ["rule_a", "rule_b", "rule_c"],
                    "group-by": ["user"],
                    "timespan": "5m",
                    "condition": "rule_a and rule_b",
                },
            }
        )


def test_extended_condition_invalid_syntax():
    """Test that invalid syntax in extended condition raises an error."""
    with pytest.raises(
        SigmaCorrelationConditionError,
        match="Failed to parse extended condition expression",
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Invalid syntax",
                "correlation": {
                    "type": "temporal",
                    "rules": ["rule_a", "rule_b"],
                    "group-by": ["user"],
                    "timespan": "5m",
                    "condition": "rule_a and and rule_b",  # Invalid syntax
                },
            }
        )


def test_extended_condition_multiple_unreferenced_rules():
    """Test error message when multiple rules are not referenced."""
    with pytest.raises(
        SigmaCorrelationConditionError,
        match="Rules defined but not referenced in extended condition: rule_c, rule_d",
    ):
        SigmaCorrelationRule.from_dict(
            {
                "title": "Multiple missing rule references",
                "correlation": {
                    "type": "temporal",
                    "rules": ["rule_a", "rule_b", "rule_c", "rule_d"],
                    "group-by": ["user"],
                    "timespan": "5m",
                    "condition": "rule_a and rule_b",  # rule_c and rule_d are missing
                },
            }
        )


def test_extended_condition_undefined_rule_direct_constructor():
    """Test that rules referenced in condition but not in rules list raise an error when using constructor directly."""
    from sigma.correlations import SigmaExtendedCorrelationCondition

    with pytest.raises(
        SigmaCorrelationConditionError,
        match="Rules referenced in extended condition but not defined in rules list: rule_c",
    ):
        SigmaCorrelationRule(
            title="Undefined rule in condition",
            type=SigmaCorrelationType.TEMPORAL,
            rules=[SigmaRuleReference("rule_a"), SigmaRuleReference("rule_b")],
            timespan=SigmaCorrelationTimespan("5m"),
            group_by=["user"],
            condition=SigmaExtendedCorrelationCondition("rule_a and rule_b and rule_c"),
        )


def test_extended_condition_multiple_undefined_rules_direct_constructor():
    """Test error message when multiple rules referenced in condition are not defined using constructor."""
    from sigma.correlations import SigmaExtendedCorrelationCondition

    with pytest.raises(
        SigmaCorrelationConditionError,
        match="Rules referenced in extended condition but not defined in rules list: rule_c, rule_d",
    ):
        SigmaCorrelationRule(
            title="Multiple undefined rules in condition",
            type=SigmaCorrelationType.TEMPORAL,
            rules=[SigmaRuleReference("rule_a"), SigmaRuleReference("rule_b")],
            timespan=SigmaCorrelationTimespan("5m"),
            group_by=["user"],
            condition=SigmaExtendedCorrelationCondition("rule_a and (rule_b or rule_c) and rule_d"),
        )


def test_extended_condition_rules_match():
    """Test successful case where rules list matches extended condition references."""
    rule = SigmaCorrelationRule.from_dict(
        {
            "title": "Matching rules",
            "correlation": {
                "type": "temporal",
                "rules": ["rule_a", "rule_b", "rule_c"],
                "group-by": ["user"],
                "timespan": "5m",
                "condition": "rule_a and (rule_b or rule_c)",
            },
        }
    )
    from sigma.correlations import SigmaExtendedCorrelationCondition

    assert isinstance(rule.condition, SigmaExtendedCorrelationCondition)
    assert rule.condition.expression == "rule_a and (rule_b or rule_c)"
    assert len(rule.rules) == 3
    assert set(r.reference for r in rule.rules) == {"rule_a", "rule_b", "rule_c"}


# Tests for SigmaExtendedCorrelationCondition parsing
def test_extended_condition_parse_simple_identifier():
    """Test parsing a simple rule identifier."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="rule_a")
    assert cond.expression == "rule_a"
    assert cond._parsed is not None
    # Simple identifier should be a SigmaRuleReference
    assert isinstance(cond._parsed, SigmaRuleReference)
    assert cond._parsed.reference == "rule_a"
    assert set(cond.get_referenced_rules()) == {"rule_a"}


def test_extended_condition_parse_basic_and():
    """Test parsing basic AND expression."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionAND,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="rule_a and rule_b")
    assert cond.expression == "rule_a and rule_b"
    assert cond._parsed is not None
    # Binary AND should be a CorrelationConditionAND object
    assert isinstance(cond._parsed, CorrelationConditionAND)
    assert len(cond._parsed.args) == 2
    assert isinstance(cond._parsed.args[0], SigmaRuleReference)
    assert cond._parsed.args[0].reference == "rule_a"
    assert isinstance(cond._parsed.args[1], SigmaRuleReference)
    assert cond._parsed.args[1].reference == "rule_b"
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b"}


def test_extended_condition_parse_basic_or():
    """Test parsing basic OR expression."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionOR,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="rule_a or rule_b")
    assert cond.expression == "rule_a or rule_b"
    assert cond._parsed is not None
    # Binary OR should be a CorrelationConditionOR object
    assert isinstance(cond._parsed, CorrelationConditionOR)
    assert len(cond._parsed.args) == 2
    assert isinstance(cond._parsed.args[0], SigmaRuleReference)
    assert cond._parsed.args[0].reference == "rule_a"
    assert isinstance(cond._parsed.args[1], SigmaRuleReference)
    assert cond._parsed.args[1].reference == "rule_b"
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b"}


def test_extended_condition_parse_basic_not():
    """Test parsing basic NOT expression."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionNOT,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="not rule_a")
    assert cond.expression == "not rule_a"
    assert cond._parsed is not None
    # Unary NOT should be a CorrelationConditionNOT object
    assert isinstance(cond._parsed, CorrelationConditionNOT)
    assert len(cond._parsed.args) == 1
    assert isinstance(cond._parsed.args[0], SigmaRuleReference)
    assert cond._parsed.args[0].reference == "rule_a"
    assert set(cond.get_referenced_rules()) == {"rule_a"}


def test_extended_condition_parse_multiple_and():
    """Test parsing multiple AND operations."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionAND,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="rule_a and rule_b and rule_c")
    assert cond.expression == "rule_a and rule_b and rule_c"
    assert cond._parsed is not None
    # Left-associative AND with 3 operands: all args in flat list
    assert isinstance(cond._parsed, CorrelationConditionAND)
    assert len(cond._parsed.args) == 3
    assert all(isinstance(arg, SigmaRuleReference) for arg in cond._parsed.args)
    assert cond._parsed.args[0].reference == "rule_a"
    assert cond._parsed.args[1].reference == "rule_b"
    assert cond._parsed.args[2].reference == "rule_c"
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b", "rule_c"}


def test_extended_condition_parse_multiple_or():
    """Test parsing multiple OR operations."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionOR,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="rule_a or rule_b or rule_c")
    assert cond.expression == "rule_a or rule_b or rule_c"
    assert cond._parsed is not None
    # Left-associative OR with 3 operands: all args in flat list
    assert isinstance(cond._parsed, CorrelationConditionOR)
    assert len(cond._parsed.args) == 3
    assert all(isinstance(arg, SigmaRuleReference) for arg in cond._parsed.args)
    assert cond._parsed.args[0].reference == "rule_a"
    assert cond._parsed.args[1].reference == "rule_b"
    assert cond._parsed.args[2].reference == "rule_c"
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b", "rule_c"}


def test_extended_condition_parse_precedence_and_or():
    """Test that AND has higher precedence than OR (rule_a and rule_b or rule_c = (rule_a and rule_b) or rule_c)."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionOR,
        CorrelationConditionAND,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="rule_a and rule_b or rule_c")
    assert cond.expression == "rule_a and rule_b or rule_c"
    assert cond._parsed is not None
    # AND binds tighter than OR: OR(AND(rule_a, rule_b), rule_c)
    assert isinstance(cond._parsed, CorrelationConditionOR)
    assert len(cond._parsed.args) == 2
    # First arg should be AND
    assert isinstance(cond._parsed.args[0], CorrelationConditionAND)
    assert len(cond._parsed.args[0].args) == 2
    assert cond._parsed.args[0].args[0].reference == "rule_a"
    assert cond._parsed.args[0].args[1].reference == "rule_b"
    # Second arg is rule_c
    assert isinstance(cond._parsed.args[1], SigmaRuleReference)
    assert cond._parsed.args[1].reference == "rule_c"
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b", "rule_c"}


def test_extended_condition_parse_precedence_or_and():
    """Test that AND has higher precedence than OR (rule_a or rule_b and rule_c = rule_a or (rule_b and rule_c))."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionOR,
        CorrelationConditionAND,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="rule_a or rule_b and rule_c")
    assert cond.expression == "rule_a or rule_b and rule_c"
    assert cond._parsed is not None
    # AND binds tighter than OR: OR(rule_a, AND(rule_b, rule_c))
    assert isinstance(cond._parsed, CorrelationConditionOR)
    assert len(cond._parsed.args) == 2
    # First arg is rule_a
    assert isinstance(cond._parsed.args[0], SigmaRuleReference)
    assert cond._parsed.args[0].reference == "rule_a"
    # Second arg should be AND
    assert isinstance(cond._parsed.args[1], CorrelationConditionAND)
    assert len(cond._parsed.args[1].args) == 2
    assert cond._parsed.args[1].args[0].reference == "rule_b"
    assert cond._parsed.args[1].args[1].reference == "rule_c"
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b", "rule_c"}


def test_extended_condition_parse_precedence_not_and():
    """Test that NOT has higher precedence than AND (not rule_a and rule_b = (not rule_a) and rule_b)."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionAND,
        CorrelationConditionNOT,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="not rule_a and rule_b")
    assert cond.expression == "not rule_a and rule_b"
    assert cond._parsed is not None
    # NOT binds tighter than AND: AND(NOT(rule_a), rule_b)
    assert isinstance(cond._parsed, CorrelationConditionAND)
    assert len(cond._parsed.args) == 2
    # First arg should be NOT
    assert isinstance(cond._parsed.args[0], CorrelationConditionNOT)
    assert len(cond._parsed.args[0].args) == 1
    assert isinstance(cond._parsed.args[0].args[0], SigmaRuleReference)
    assert cond._parsed.args[0].args[0].reference == "rule_a"
    # Second arg is rule_b
    assert isinstance(cond._parsed.args[1], SigmaRuleReference)
    assert cond._parsed.args[1].reference == "rule_b"
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b"}


def test_extended_condition_parse_parentheses_or_and():
    """Test explicit grouping with parentheses overrides default precedence."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionAND,
        CorrelationConditionOR,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="(rule_a or rule_b) and rule_c")
    assert cond.expression == "(rule_a or rule_b) and rule_c"
    assert cond._parsed is not None
    # Parentheses force OR to bind first: AND(OR(rule_a, rule_b), rule_c)
    assert isinstance(cond._parsed, CorrelationConditionAND)
    assert len(cond._parsed.args) == 2
    # First arg should be OR (grouped by parentheses)
    assert isinstance(cond._parsed.args[0], CorrelationConditionOR)
    assert len(cond._parsed.args[0].args) == 2
    assert cond._parsed.args[0].args[0].reference == "rule_a"
    assert cond._parsed.args[0].args[1].reference == "rule_b"
    # Second arg is rule_c
    assert isinstance(cond._parsed.args[1], SigmaRuleReference)
    assert cond._parsed.args[1].reference == "rule_c"
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b", "rule_c"}


def test_extended_condition_parse_parentheses_not():
    """Test parentheses with NOT operator."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionNOT,
        CorrelationConditionOR,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="not (rule_a or rule_b)")
    assert cond.expression == "not (rule_a or rule_b)"
    assert cond._parsed is not None
    # NOT of grouped OR: NOT(OR(rule_a, rule_b))
    assert isinstance(cond._parsed, CorrelationConditionNOT)
    assert len(cond._parsed.args) == 1
    # Arg should be OR
    assert isinstance(cond._parsed.args[0], CorrelationConditionOR)
    assert len(cond._parsed.args[0].args) == 2
    assert cond._parsed.args[0].args[0].reference == "rule_a"
    assert cond._parsed.args[0].args[1].reference == "rule_b"
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b"}


def test_extended_condition_parse_complex_nested():
    """Test complex nested expression with multiple operators and grouping."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionAND,
        CorrelationConditionOR,
        CorrelationConditionNOT,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(
        expression="(rule_a or rule_b) and not (rule_c or rule_d)"
    )
    assert cond.expression == "(rule_a or rule_b) and not (rule_c or rule_d)"
    assert cond._parsed is not None
    # Complex: AND(OR(rule_a, rule_b), NOT(OR(rule_c, rule_d)))
    assert isinstance(cond._parsed, CorrelationConditionAND)
    assert len(cond._parsed.args) == 2
    # First arg: OR(rule_a, rule_b)
    assert isinstance(cond._parsed.args[0], CorrelationConditionOR)
    assert len(cond._parsed.args[0].args) == 2
    assert cond._parsed.args[0].args[0].reference == "rule_a"
    assert cond._parsed.args[0].args[1].reference == "rule_b"
    # Second arg: NOT(OR(rule_c, rule_d))
    assert isinstance(cond._parsed.args[1], CorrelationConditionNOT)
    assert len(cond._parsed.args[1].args) == 1
    assert isinstance(cond._parsed.args[1].args[0], CorrelationConditionOR)
    assert len(cond._parsed.args[1].args[0].args) == 2
    assert cond._parsed.args[1].args[0].args[0].reference == "rule_c"
    assert cond._parsed.args[1].args[0].args[1].reference == "rule_d"
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b", "rule_c", "rule_d"}


def test_extended_condition_parse_complex_mixed():
    """Test complex mixed expression with all operators."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionAND,
        CorrelationConditionItem,
    )

    cond = SigmaExtendedCorrelationCondition(
        expression="rule_a and (rule_b or not rule_c) and rule_d"
    )
    assert cond.expression == "rule_a and (rule_b or not rule_c) and rule_d"
    assert cond._parsed is not None
    # Complex mixed expression should parse into proper tree structure
    assert isinstance(cond._parsed, CorrelationConditionItem)
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b", "rule_c", "rule_d"}


def test_extended_condition_parse_underscore_identifiers():
    """Test parsing rule identifiers with underscores."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionItem,
    )

    cond = SigmaExtendedCorrelationCondition(expression="rule_a_1 and rule_b_2 or not rule_c_3")
    assert cond.expression == "rule_a_1 and rule_b_2 or not rule_c_3"
    assert cond._parsed is not None
    # Should parse into proper tree structure with underscore identifiers
    assert isinstance(cond._parsed, CorrelationConditionItem)
    assert set(cond.get_referenced_rules()) == {"rule_a_1", "rule_b_2", "rule_c_3"}


def test_extended_condition_parse_multiple_nots():
    """Test multiple NOT operators in sequence."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionAND,
        CorrelationConditionNOT,
        SigmaRuleReference,
    )

    cond = SigmaExtendedCorrelationCondition(expression="not rule_a and not rule_b")
    assert cond.expression == "not rule_a and not rule_b"
    assert cond._parsed is not None
    # Multiple NOTs: AND(NOT(rule_a), NOT(rule_b))
    assert isinstance(cond._parsed, CorrelationConditionAND)
    assert len(cond._parsed.args) == 2
    # First arg: NOT(rule_a)
    assert isinstance(cond._parsed.args[0], CorrelationConditionNOT)
    assert len(cond._parsed.args[0].args) == 1
    assert isinstance(cond._parsed.args[0].args[0], SigmaRuleReference)
    assert cond._parsed.args[0].args[0].reference == "rule_a"
    # Second arg: NOT(rule_b)
    assert isinstance(cond._parsed.args[1], CorrelationConditionNOT)
    assert len(cond._parsed.args[1].args) == 1
    assert isinstance(cond._parsed.args[1].args[0], SigmaRuleReference)
    assert cond._parsed.args[1].args[0].reference == "rule_b"
    assert set(cond.get_referenced_rules()) == {"rule_a", "rule_b"}


def test_extended_condition_parse_deeply_nested():
    """Test deeply nested expression with multiple levels of grouping."""
    from sigma.correlations import (
        SigmaExtendedCorrelationCondition,
        CorrelationConditionItem,
    )

    cond = SigmaExtendedCorrelationCondition(
        expression="((rule_a and rule_b) or (rule_c and rule_d)) and not (rule_e or rule_f)"
    )
    assert (
        cond.expression == "((rule_a and rule_b) or (rule_c and rule_d)) and not (rule_e or rule_f)"
    )
    assert cond._parsed is not None
    # Should parse into proper nested tree structure
    assert isinstance(cond._parsed, CorrelationConditionItem)
    assert set(cond.get_referenced_rules()) == {
        "rule_a",
        "rule_b",
        "rule_c",
        "rule_d",
        "rule_e",
        "rule_f",
    }


@pytest.mark.parametrize("percentile", ["not_a_number", None, [], {}, float("inf"), float("-inf")])
def test_correlation_condition_invalid_percentile(percentile):
    """Test that invalid percentile value raises error."""
    source = SigmaRuleLocation("correlation.yml")
    with pytest.raises(SigmaCorrelationConditionError, match="no valid.*percentile") as exc:
        SigmaCorrelationCondition.from_dict(
            {"gte": 10, "field": "testfield", "percentile": percentile}, source=source
        )
    assert exc.value.source is source


@pytest.mark.parametrize("percentile", [None, [], {}, float("inf"), float("-inf")])
@pytest.mark.parametrize("collect_errors", [False, True])
def test_correlation_invalid_percentile_error_handling(percentile, collect_errors):
    rule_dict = correlation_rule_dict(
        type="value_percentile",
        condition={"gte": 10, "field": "testfield", "percentile": percentile},
    )
    if collect_errors:
        rule = SigmaCorrelationRule.from_dict(rule_dict, collect_errors=True)
        assert len(rule.errors) == 1
        assert isinstance(rule.errors[0], SigmaCorrelationConditionError)
        assert "no valid Sigma correlation condition percentile" in str(rule.errors[0])
    else:
        with pytest.raises(SigmaCorrelationConditionError, match="no valid.*percentile"):
            SigmaCorrelationRule.from_dict(rule_dict)


def test_correlation_invalid_percentile_collection_continues(rule_collection):
    invalid_rule = correlation_rule_dict(
        type="value_percentile",
        condition={"gte": 10, "field": "testfield", "percentile": None},
    )
    collection = SigmaCollection.from_dicts(
        [invalid_rule, rule_collection.rules[0].to_dict()], collect_errors=True
    )
    assert len(collection.rules) == 2
    assert len(collection.errors) == 1
    assert isinstance(collection.errors[0], SigmaCorrelationConditionError)
    healthy_rule = next(rule for rule in collection.rules if rule.name == "failed_login")
    assert healthy_rule.errors == []


@pytest.mark.parametrize(
    "correlation_type",
    ["value_count", "value_sum", "value_avg", "value_median", "value_percentile"],
)
def test_correlation_invalid_aggregate_condition_collect_errors(correlation_type):
    rule = SigmaCorrelationRule.from_dict(
        correlation_rule_dict(
            type=correlation_type, condition={"gte": "invalid", "field": "testfield"}
        ),
        collect_errors=True,
    )
    assert len(rule.errors) == 1
    assert isinstance(rule.errors[0], SigmaCorrelationConditionError)
    assert "no valid Sigma correlation condition count" in str(rule.errors[0])


@pytest.mark.parametrize(
    "percentile,expected", [(None, None), (0, 0), (50, 50), (100, 100), ("95", 95)]
)
def test_correlation_condition_valid_percentile(percentile, expected):
    condition = {"gte": 10, "field": "testfield"}
    if percentile is not None:
        condition["percentile"] = percentile
    assert SigmaCorrelationCondition.from_dict(condition).percentile == expected


def test_correlation_condition_to_dict_with_percentile():
    """Test condition to_dict includes percentile when set."""
    cond = SigmaCorrelationCondition(
        op=SigmaCorrelationConditionOperator.GTE, count=10, fieldref="field1", percentile=95
    )
    d = cond.to_dict()
    assert d["percentile"] == 95
    assert d["field"] == "field1"
    assert d["gte"] == 10


def test_correlation_condition_non_dict_non_string():
    """Test that correlation with non-dict/non-string condition raises error."""
    with pytest.raises(SigmaCorrelationRuleError, match="must be a dict or string"):
        SigmaCorrelationRule.from_yaml("""
title: Test correlation
status: test
correlation:
    type: event_count
    rules:
        - test_rule
    timespan: 5m
    condition:
        - invalid
        - list_condition
        """)


def test_correlation_extended_condition_wrong_type_collect_errors():
    """collect_errors=True must return the error instead of raising an UnboundLocalError
    when an extended (string) condition is used with a non-temporal correlation type."""
    rule = SigmaCorrelationRule.from_yaml(
        """
title: Test correlation
status: test
correlation:
    type: event_count
    rules:
        - test_rule
    timespan: 5m
    condition: "count() > 5"
        """,
        collect_errors=True,
    )
    assert {error.__class__ for error in rule.errors} == {SigmaCorrelationRuleError}


def test_correlation_extended_condition_wrong_type_raises():
    """Without collect_errors the error is raised instead of silently swallowed."""
    with pytest.raises(SigmaCorrelationRuleError, match="only be used with temporal"):
        SigmaCorrelationRule.from_yaml("""
title: Test correlation
status: test
correlation:
    type: event_count
    rules:
        - test_rule
    timespan: 5m
    condition: "count() > 5"
        """)


def test_correlation_flatten_rules_without_correlations_deeply_nested():
    def correlation(name, rule):
        return {
            "title": name,
            "name": name,
            "correlation": {
                "type": "event_count",
                "rules": [rule],
                "group-by": ["user"],
                "timespan": "1m",
                "condition": {"gte": 1},
            },
        }

    rules = SigmaCollection.from_dicts(
        [
            {
                "title": "base",
                "name": "base",
                "logsource": {"category": "test"},
                "detection": {"selection": {"field": "value"}, "condition": "selection"},
            },
            correlation("level_1", "base"),
            correlation("level_2", "level_1"),
            correlation("level_3", "level_2"),
        ]
    )
    rules.resolve_rule_references()

    flattened = rules["level_3"].flatten_rules(include_correlations=False)

    assert [rule.name for rule in flattened] == ["base"]


CORRELATION_RULES = """
title: Correlation
name: correlation
correlation:
    type: {type}
    rules: base_rule
    group-by: user
    timespan: {timespan}
    {extra}
---
title: Base rule
name: base_rule
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
"""


@pytest.mark.parametrize(
    "parameters, error_class, message",
    [
        (  # the checks of the rule as a whole
            {"type": "value_count", "extra": "condition: {gte: 10}"},
            SigmaCorrelationRuleError,
            "Value count correlation rule without field reference",
        ),
        (
            {"type": "temporal", "extra": "condition: other_rule and another_rule"},
            SigmaCorrelationConditionError,
            "Rules defined but not referenced in extended condition: base_rule",
        ),
        (
            {"type": "event_count", "extra": "condition: {gte: 10}\n    aliases: [user]"},
            SigmaCorrelationRuleError,
            "Sigma correlation aliases definition must be a dict",
        ),
        (
            {"type": "event_count", "timespan": "1" * 5000 + "m", "extra": "condition: {gte: 1}"},
            SigmaTimespanError,
            "the count has too many digits",
        ),
    ],
)
def test_correlation_errors_are_collected(parameters, error_class, message):
    rules = CORRELATION_RULES.format(**{"timespan": "5m", **parameters})
    with pytest.raises(error_class, match=message):
        SigmaCollection.from_yaml(rules)
    with pytest.raises(error_class, match=message):
        SigmaCorrelationRule.from_yaml(rules.split("---")[0])

    collection = SigmaCollection.from_yaml(rules, collect_errors=True)
    assert [type(error) for error in collection.errors] == [error_class]
    assert message in str(collection.errors[0])
    assert sorted(rule.title for rule in collection) == ["Base rule", "Correlation"]
    assert [rule.title for rule in collection if rule.errors] == ["Correlation"]

    rule = SigmaCorrelationRule.from_yaml(rules.split("---")[0], collect_errors=True)
    assert [type(error) for error in rule.errors] == [error_class]
    assert rule.name == "correlation"
    assert isinstance(rule.aliases, SigmaCorrelationFieldAliases)


def test_correlation_condition_invalid_items_not_strings():
    with pytest.raises(SigmaCorrelationConditionError, match="condition contains invalid items: 1"):
        SigmaCorrelationCondition.from_dict({"gte": 10, 1: "x"})


@pytest.mark.parametrize("document", [["a", "b"], "text", 42, None])
def test_correlation_from_dict_not_a_mapping(document):
    with pytest.raises(SigmaCorrelationRuleError, match="Sigma rule must be a mapping, got"):
        SigmaCorrelationRule.from_dict(document)
    rule = SigmaCorrelationRule.from_dict(document, collect_errors=True)
    assert [type(error) for error in rule.errors] == [SigmaCorrelationRuleError]


def test_correlation_from_yaml_not_a_mapping():
    with pytest.raises(SigmaCorrelationRuleError, match="Sigma rule must be a mapping, got list"):
        SigmaCorrelationRule.from_yaml("- a\n- b")
