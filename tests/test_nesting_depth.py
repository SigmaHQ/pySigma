"""Tests for the limits of the nesting depth of conditions and YAML documents.

The number of levels at which a parser runs out of stack depends on its version, so tests that
could reach that point only check the type of the error and not its message.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.conditions import SigmaCondition
from sigma.conditions import condition as condition_parser
from sigma.conditions import condition_depth
from sigma.exceptions import (
    SigmaConditionError,
    SigmaError,
    SigmaRuleLocation,
)
from sigma.policy import SigmaPolicy
from sigma.policy.regex_engine import PythonRegexEngine
from sigma.rule import SigmaRule

SOURCE = SigmaRuleLocation(Path("rule.yml"))
YAML_DEPTH_ERROR = "YAML structure is nested more than 50 levels deep"
GOOD_QUERY = 'field="good"'


def nested_and(levels: int, term: str = "sel") -> str:
    condition = term
    for _ in range(levels):
        condition = f"({condition} and {term})"
    return condition


def nested_and_or(levels: int, term: str = "sel") -> str:
    condition = term
    for i in range(levels):
        condition = f"({condition} {'and' if i % 2 else 'or'} {term})"
    return condition


def nested_not(levels: int, term: str = "sel") -> str:
    return "not (" * levels + term + ")" * levels


def bare_not(levels: int, term: str = "sel") -> str:
    return "not " * levels + term


CONDITION_SHAPES = [nested_and, nested_and_or, nested_not, bare_not]


def rule_yaml(
    condition: str = "sel", value: str = "bad", extra: str = "", detection: str | None = None
) -> str:
    return (
        "title: Test\nlogsource: {category: test}\ndetection:\n"
        f"  sel: {detection or f'{{field: {value}}}'}\n  condition: {condition}\n{extra}"
    )


GOOD_RULE = rule_yaml(value="good")


def correlation_yaml(condition: str = "a and b", extra: str = "") -> str:
    return (
        "title: Correlation\ncorrelation:\n  type: temporal\n  group-by: [user]\n"
        f"  timespan: 5m\n  condition: {condition}\n{extra}"
    )


def filter_yaml(condition: str = "f", detection: str = "{field: x}", extra: str = "") -> str:
    return (
        "title: Filter\nlogsource: {category: test}\nfilter:\n  rules: any\n"
        f"  f: {detection}\n  condition: {condition}\n{extra}"
    )


def join(*documents: str) -> str:
    return "---\n".join(documents)


def lists(levels: int, value: Any = "x") -> Any:
    for _ in range(levels):
        value = [value]
    return value


def flow_lists(levels: int, value: str = "x") -> str:
    return "[" * levels + value + "]" * levels


def make_condition(condition: str, policy: SigmaPolicy | None = None) -> SigmaCondition:
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {"sel": {"field": "value"}, "condition": condition},
        },
        source=SOURCE,
        policy=policy,
    )
    return rule.detection.parsed_condition[0]


def convert(collection: SigmaCollection) -> tuple[list[Any], list[SigmaError]]:
    """Convert the rules that were loaded without errors, collecting conversion errors."""
    backend = TextQueryTestBackend(collect_errors=True)
    queries = backend.convert(
        SigmaCollection([rule for rule in collection.rules if not rule.errors])
    )
    return queries, [error for _, error in backend.errors]


# Conditions of rules


@pytest.mark.parametrize("levels", [51, 200, 1500])
@pytest.mark.parametrize("shape", CONDITION_SHAPES)
@pytest.mark.parametrize("postprocess", [True, False])
def test_deep_condition_rejected(
    shape: Callable[[int], str], levels: int, postprocess: bool
) -> None:
    condition = make_condition(shape(levels))
    for _ in range(2):  # a rejected condition is rejected again when it is read again
        with pytest.raises(SigmaConditionError) as excinfo:
            condition.parse(postprocess)
        assert excinfo.value.source == SOURCE


@pytest.mark.parametrize("shape", CONDITION_SHAPES)
def test_condition_depth_limit_is_exact(shape: Callable[[int], str]) -> None:
    policy = SigmaPolicy(max_condition_depth=3)
    assert make_condition(shape(3), policy).parsed is not None
    with pytest.raises(SigmaConditionError) as excinfo:
        make_condition(shape(4), policy).parsed
    assert excinfo.value == SigmaConditionError(
        "Condition is nested more than 3 levels deep", source=SOURCE
    )


def test_condition_depth_limit_disabled() -> None:
    assert make_condition(nested_and(4), SigmaPolicy(max_condition_depth=None)).parsed is not None


def test_condition_depth_limit_applies_to_cached_parse_tree() -> None:
    condition = nested_and(4, "sel")
    unlimited = SigmaPolicy(max_condition_depth=None)
    assert make_condition(condition, unlimited).parsed is not None  # is cached now
    with pytest.raises(SigmaConditionError, match="nested more than 3 levels deep"):
        make_condition(condition, SigmaPolicy(max_condition_depth=3)).parsed
    assert make_condition(condition, unlimited).parsed is not None


@pytest.mark.parametrize(
    "condition,depth",
    [
        ("sel", 0),
        ("((sel))", 0),
        ("1 of sel*", 0),
        ("not sel", 1),
        ("sel and sel and sel and sel", 1),
        ("sel or sel and not sel", 3),
        ("sel and (sel or not 1 of sel*) and sel", 3),
    ],
)
def test_condition_depth(condition: str, depth: int) -> None:
    assert condition_depth(make_condition(condition).parse(False)) == depth


def test_long_flat_condition_accepted() -> None:
    assert make_condition(" and ".join(["sel"] * 1000)).parsed is not None


def test_condition_too_deep_for_parser(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    pyparsing 3.3.3 parses nested conditions without recursion, others raise RecursionError. The
    parser is replaced to get the same error with every version.
    """

    class ExhaustedParser:
        def parse_string(self, *args: Any, **kwargs: Any) -> Any:
            raise RecursionError("maximum recursion depth exceeded")

    condition = make_condition("sel and not (sel or sel)")
    with monkeypatch.context() as patch:
        patch.setattr("sigma.conditions.condition", ExhaustedParser())
        for _ in range(2):
            with pytest.raises(SigmaConditionError) as excinfo:
                condition.parsed
            assert excinfo.value == SigmaConditionError(
                "Condition is nested too deeply to be parsed", source=SOURCE
            )
    assert condition.parsed is not None  # the failure wasn't cached


def test_deep_condition_collected_and_other_rules_converted() -> None:
    collection = SigmaCollection.from_yaml(
        join(rule_yaml(nested_and(200)), GOOD_RULE), collect_errors=True, source=SOURCE
    )
    assert collection.errors == []
    queries, errors = convert(collection)
    assert queries == [GOOD_QUERY]
    assert [type(error) for error in errors] == [SigmaConditionError]
    assert errors[0].source == SOURCE


def rule_with_conditions(*conditions: str) -> SigmaRule:
    return SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {"sel": {"field": "value"}, "condition": list(conditions)},
        }
    )


def test_deep_second_condition_doesnt_affect_first() -> None:
    """Reading the first condition also looks at the other conditions of the rule."""
    first, second = rule_with_conditions("sel", nested_and(200)).detection.parsed_condition
    assert first.parsed is not None
    with pytest.raises(SigmaConditionError):
        second.parsed


def test_second_condition_too_deep_for_parser_doesnt_affect_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """See test_condition_too_deep_for_parser. Only the second condition exhausts the parser."""
    second_condition = "sel or not (sel and sel)"

    class PartlyExhaustedParser:
        def parse_string(self, text: str, **kwargs: Any) -> Any:
            if text == second_condition:
                raise RecursionError("maximum recursion depth exceeded")
            return condition_parser.parse_string(text, **kwargs)

    monkeypatch.setattr("sigma.conditions.condition", PartlyExhaustedParser())
    first, second = rule_with_conditions("sel", second_condition).detection.parsed_condition
    assert first.parsed is not None
    with pytest.raises(SigmaConditionError, match="nested too deeply to be parsed"):
        second.parsed


def test_many_filters_collected_and_other_rules_converted() -> None:
    collection = SigmaCollection.from_yaml(
        join(
            rule_yaml(),
            GOOD_RULE.replace("category: test", "category: other"),
            *[filter_yaml("not f")] * 200,
        ),
        collect_errors=True,
    )
    assert collection.errors == []
    queries, errors = convert(collection)
    assert queries == [GOOD_QUERY]
    assert [type(error) for error in errors] == [SigmaConditionError]


def test_each_filter_adds_one_level() -> None:
    # Applying a filter copies the policy it was parsed with, which RE2RegexEngine doesn't support.
    policy = SigmaPolicy(regex_engine=PythonRegexEngine(), max_condition_depth=3)

    def parse(filters: int) -> Any:
        collection = SigmaCollection.from_yaml(
            join(rule_yaml(), *[filter_yaml()] * filters),
            policy=policy,
        )
        rule = collection.rules[0]
        assert isinstance(rule, SigmaRule)
        return rule.detection.parsed_condition[0].parsed

    assert parse(3) is not None
    with pytest.raises(SigmaConditionError, match="nested more than 3 levels deep"):
        parse(4)
