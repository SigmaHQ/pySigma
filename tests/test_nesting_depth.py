"""Tests for the limits of the nesting depth of conditions and YAML documents.

The number of levels at which a parser runs out of stack depends on its version, so tests that
could reach that point only check the type of the error and not its message.
"""

import copy
import dataclasses
import inspect
import pickle
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.conditions import SigmaCondition
from sigma.conditions import condition as condition_parser
from sigma.conditions import condition_depth
from sigma.correlations import (
    CorrelationConditionItem,
    SigmaCorrelationCondition,
    SigmaCorrelationRule,
    SigmaExtendedCorrelationCondition,
)
from sigma.exceptions import (
    SigmaCollectionError,
    SigmaConditionError,
    SigmaCorrelationConditionError,
    SigmaCorrelationRuleError,
    SigmaDetectionError,
    SigmaError,
    SigmaFilterError,
    SigmaPipelineParsingError,
    SigmaRuleLocation,
    SigmaValidatorConfigurationParsingError,
)
from sigma.filters import SigmaFilter
from sigma.policy import SigmaPolicy
from sigma.policy.regex_engine import PythonRegexEngine
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.rule.base import check_alias_expansion
from sigma.validation import SigmaValidator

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


def load_correlation_condition(
    condition: str, policy: SigmaPolicy | None = None
) -> SigmaExtendedCorrelationCondition:
    rule = SigmaCorrelationRule.from_dict(
        yaml.safe_load(correlation_yaml(condition)), source=SOURCE, policy=policy
    )
    assert isinstance(rule.condition, SigmaExtendedCorrelationCondition)
    return rule.condition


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
    # Every pyparsing version can parse 51 levels of "not" without parentheses.
    condition = make_condition(bare_not(51), SigmaPolicy(max_condition_depth=None))
    parsed = condition.parse(False)
    assert condition_depth(parsed) == 51
    assert condition.parsed is not None


def test_correlation_condition_depth_limit_disabled() -> None:
    policy = SigmaPolicy(max_condition_depth=None)
    condition = load_correlation_condition(bare_not(51, "a"), policy)
    assert condition.get_referenced_rules() == ["a"]


def test_policy_doesnt_affect_equality_of_correlation_conditions() -> None:
    policies = [None, SigmaPolicy(max_condition_depth=3), SigmaPolicy(max_condition_depth=None)]
    conditions = [load_correlation_condition("a and b", policy) for policy in policies]
    assert conditions[0] == conditions[1] == conditions[2]
    assert conditions[0] != load_correlation_condition("a or b")


def test_correlation_rule_loaded_with_policy_can_be_copied() -> None:
    """A policy with the default regex engine can't be copied, so it must not be kept."""
    collection = SigmaCollection.from_yaml(
        correlation_yaml(), resolve_references=False, policy=SigmaPolicy(max_condition_depth=1)
    )
    rule = collection.rules[0]
    for copied in (copy.deepcopy(rule), pickle.loads(pickle.dumps(rule))):
        assert copied == rule
        assert copied is not rule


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
        ("not sel and not not sel", 3),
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
    Some pyparsing versions parse nested conditions without recursion, others raise RecursionError. The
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


# Conditions of correlation rules


@pytest.mark.parametrize("levels", [51, 200, 1500])
@pytest.mark.parametrize("shape", CONDITION_SHAPES)
def test_deep_correlation_condition_rejected(shape: Callable[..., str], levels: int) -> None:
    with pytest.raises(SigmaCorrelationConditionError) as excinfo:
        load_correlation_condition(shape(levels, "a"))
    assert excinfo.value.source == SOURCE
    with pytest.raises(SigmaCorrelationConditionError):
        SigmaCorrelationRule.from_yaml(correlation_yaml(shape(levels, "a")))


@pytest.mark.parametrize("shape", CONDITION_SHAPES)
def test_correlation_condition_depth_limit_is_exact(shape: Callable[..., str]) -> None:
    policy = SigmaPolicy(max_condition_depth=3)
    condition = load_correlation_condition(shape(3, "a"), policy)
    assert condition.get_referenced_rules() == ["a"]
    with pytest.raises(SigmaCorrelationConditionError) as excinfo:
        load_correlation_condition(shape(4, "a"), policy)
    assert excinfo.value == SigmaCorrelationConditionError(
        "Extended condition expression is nested more than 3 levels deep", source=SOURCE
    )


def test_correlation_condition_too_deep_for_parser(monkeypatch: pytest.MonkeyPatch) -> None:
    """See test_condition_too_deep_for_parser."""

    class ExhaustedParser:
        def parse_string(self, *args: Any, **kwargs: Any) -> Any:
            raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr("sigma.correlations.infix_notation", lambda *args: ExhaustedParser())
    with pytest.raises(SigmaCorrelationConditionError) as excinfo:
        SigmaExtendedCorrelationCondition("a and b", source=SOURCE)
    assert excinfo.value == SigmaCorrelationConditionError(
        "Extended condition expression is nested too deeply to be parsed", source=SOURCE
    )


def test_deep_correlation_condition_collected_and_other_rules_converted() -> None:
    named = [rule_yaml(value=name, extra=f"name: {name}\n") for name in ("a", "b")]
    collection = SigmaCollection.from_yaml(
        join(*named, correlation_yaml(nested_and(1500, "a")), GOOD_RULE),
        collect_errors=True,
        source=SOURCE,
    )
    assert [type(error) for error in collection.errors] == [SigmaCorrelationConditionError]
    assert collection.errors[0].source == SOURCE
    assert convert(collection) == (['field="a"', 'field="b"', GOOD_QUERY], [])


def test_correlation_condition_depth_limit_from_collection_policy() -> None:
    rules = [rule_yaml(value=name, extra=f"name: {name}\n") for name in ("a", "b")]
    text = join(*rules, correlation_yaml("a and (b or not a)"))
    assert SigmaCollection.from_yaml(text, policy=SigmaPolicy(max_condition_depth=3)).errors == []
    with pytest.raises(SigmaCorrelationConditionError, match="nested more than 2 levels deep"):
        SigmaCollection.from_yaml(text, policy=SigmaPolicy(max_condition_depth=2))


def test_deep_correlation_condition_not_kept_in_rule() -> None:
    rule = SigmaCorrelationRule.from_yaml(
        correlation_yaml("not not a"),
        collect_errors=True,
        policy=SigmaPolicy(max_condition_depth=1),
    )
    assert rule.errors == [
        SigmaCorrelationConditionError(
            "Extended condition expression is nested more than 1 levels deep"
        )
    ]
    assert isinstance(rule.condition, SigmaCorrelationCondition)


def test_depth_of_correlation_condition_created_in_python_not_limited() -> None:
    # Every pyparsing version can parse 51 levels of "not" without parentheses.
    condition = SigmaExtendedCorrelationCondition(bare_not(51, "a"))
    assert condition_depth(condition.parsed, (CorrelationConditionItem,)) == 51


# The depth limit must not change how SigmaExtendedCorrelationCondition is used and subclassed


def test_extended_correlation_condition_public_signature() -> None:
    cls = SigmaExtendedCorrelationCondition
    assert list(inspect.signature(cls).parameters) == ["expression", "source"]
    assert list(inspect.signature(cls.__post_init__).parameters) == ["self"]
    assert cls.__match_args__ == ("expression", "source")
    assert [field.name for field in dataclasses.fields(cls)] == ["expression", "source", "_parsed"]
    assert not hasattr(cls("a"), "policy")


def test_extended_correlation_condition_subclass_with_post_init() -> None:
    @dataclasses.dataclass
    class Condition(SigmaExtendedCorrelationCondition):
        def __post_init__(self) -> None:
            super().__post_init__()
            self.names = self.get_referenced_rules()

    assert Condition("a and not b").names == ["a", "b"]


@pytest.mark.parametrize("name", ["extra", "policy"])
def test_extended_correlation_condition_subclass_with_positional_field(name: str) -> None:
    subclass = dataclasses.make_dataclass(
        "Condition",
        [(name, str, dataclasses.field(default="default"))],
        bases=(SigmaExtendedCorrelationCondition,),
    )
    condition = subclass("a and b", SOURCE, "own")
    assert (condition.source, getattr(condition, name)) == (SOURCE, "own")
    assert condition.get_referenced_rules() == ["a", "b"]


def test_replace_on_correlation_condition_loaded_without_limit() -> None:
    condition = load_correlation_condition(bare_not(51, "a"), SigmaPolicy(max_condition_depth=None))
    replaced = dataclasses.replace(condition, source=None)
    assert replaced.source is None
    assert replaced == condition


# Chains of correlation rules


def test_long_chain_of_correlation_rules_loaded_in_reference_order() -> None:
    count = 1500
    documents: list[dict[str, Any]] = [
        {
            "title": f"Rule {i}",
            "name": f"r{i}",
            "correlation": {
                "type": "event_count",
                "rules": [f"r{i - 1}"],
                "timespan": "5m",
                "condition": {"gte": 1},
            },
        }
        for i in range(count, 0, -1)  # every rule before the one it refers to
    ]
    documents.append({**yaml.safe_load(GOOD_RULE), "name": "r0"})
    collection = SigmaCollection.from_dicts(documents)
    assert [rule.name for rule in collection.rules] == [f"r{i}" for i in range(count + 1)]
    queries, errors = convert(collection)
    assert len(queries) == 1
    assert errors == []


def test_references_of_referenced_rule_keep_their_order() -> None:
    def correlation(name: str, *rules: str) -> str:
        return (
            f"title: Correlation\nname: {name}\ncorrelation: {{type: temporal, "
            f"rules: [{', '.join(rules)}], timespan: 5m}}\n"
        )

    rules = [rule_yaml(extra=f"name: {name}\n") for name in ("r1", "r2")]
    collection = SigmaCollection.from_yaml(
        join(correlation("outer", "inner"), correlation("inner", "r1", "r2"), *rules)
    )
    assert [rule.name for rule in collection.rules] == ["r1", "r2", "inner", "outer"]


# YAML documents


def block_mappings(levels: int) -> str:
    return "\n".join(" " * i + "k:" for i in range(levels)) + " v\n"


def alias_lists(levels: int) -> str:
    """Key with nested lists that are built from aliases, the last one has the given depth."""
    lines = ["aliases:", "  - &l1 [x]"]
    lines += [f"  - &l{i} [*l{i - 1}]" for i in range(2, levels)]
    return "\n".join(lines) + "\n"


# Function that returns a rule document with the given depth, which is at least 4.
DOCUMENTS = {
    "detection": lambda depth: rule_yaml(detection=flow_lists(depth - 3, "{field: good}")),
    "unknown key": lambda depth: GOOD_RULE + f"custom: {flow_lists(depth - 1)}\n",
    "block style": lambda depth: GOOD_RULE + block_mappings(depth),
    "aliases": lambda depth: GOOD_RULE + alias_lists(depth - 1),
}


@pytest.mark.parametrize("document", DOCUMENTS.values(), ids=DOCUMENTS.keys())
def test_yaml_at_depth_limit_accepted(document: Callable[[int], str]) -> None:
    collection = SigmaCollection.from_yaml(document(50))
    assert convert(collection) == ([GOOD_QUERY], [])
    assert convert(SigmaCollection([SigmaRule.from_yaml(document(50))])) == ([GOOD_QUERY], [])


@pytest.mark.parametrize("document", DOCUMENTS.values(), ids=DOCUMENTS.keys())
def test_yaml_over_depth_limit_rejected(document: Callable[[int], str]) -> None:
    text = join(document(51), GOOD_RULE)
    with pytest.raises(SigmaCollectionError) as excinfo:
        SigmaCollection.from_yaml(text, source=SOURCE)
    expected = SigmaCollectionError(YAML_DEPTH_ERROR, source=SOURCE)
    assert excinfo.value == expected
    collection = SigmaCollection.from_yaml(text, collect_errors=True, source=SOURCE)
    assert collection.errors == [expected]
    assert convert(collection) == ([GOOD_QUERY], [])


def test_deep_value_rejected() -> None:
    detection = f"{{field: {flow_lists(48)}}}"  # below the document, detection and sel
    with pytest.raises(SigmaCollectionError, match=YAML_DEPTH_ERROR):
        SigmaCollection.from_yaml(rule_yaml(detection=detection))


@pytest.mark.parametrize("levels", [50, 1200])
@pytest.mark.parametrize(
    "rule_class,document,error_class",
    [
        (SigmaRule, GOOD_RULE, SigmaError),
        (SigmaCorrelationRule, correlation_yaml(), SigmaCorrelationRuleError),
        (SigmaFilter, filter_yaml(), SigmaFilterError),
    ],
    ids=["rule", "correlation", "filter"],
)
def test_deep_document_rejected_by_rule_classes(
    rule_class: type[Any], document: str, error_class: type[SigmaError], levels: int
) -> None:
    parsed = yaml.safe_load(document)
    assert rule_class.from_dict({**parsed, "custom": lists(49)}).errors == []
    deep = {**parsed, "custom": lists(levels)}
    with pytest.raises(error_class) as excinfo:
        rule_class.from_dict(deep, source=SOURCE)
    assert excinfo.value == error_class(YAML_DEPTH_ERROR, source=SOURCE)
    rule = rule_class.from_dict(deep, collect_errors=True, source=SOURCE)
    assert rule.errors == [error_class(YAML_DEPTH_ERROR, source=SOURCE)]
    assert rule.custom_attributes == {}


@pytest.mark.parametrize("rule_class", [SigmaRule, SigmaCorrelationRule, SigmaFilter])
def test_deep_document_rejected_by_from_yaml_of_rule_classes(rule_class: type[Any]) -> None:
    text = {
        SigmaRule: GOOD_RULE,
        SigmaCorrelationRule: correlation_yaml(),
        SigmaFilter: filter_yaml(),
    }[rule_class] + "custom: "
    assert rule_class.from_yaml(text + flow_lists(49)).errors == []
    with pytest.raises(SigmaError, match=YAML_DEPTH_ERROR):
        rule_class.from_yaml(text + flow_lists(50))
    rule = rule_class.from_yaml(text + flow_lists(50), collect_errors=True)
    assert [str(error) for error in rule.errors] == [YAML_DEPTH_ERROR]


@pytest.mark.parametrize("levels", [50, 1200])
def test_deep_detection_rejected_as_detection_error(levels: int) -> None:
    rule = yaml.safe_load(GOOD_RULE)
    rule["detection"]["sel"] = lists(levels, {"field": "value"})
    with pytest.raises(SigmaDetectionError, match=YAML_DEPTH_ERROR):
        SigmaRule.from_dict(rule)


@pytest.mark.parametrize("levels", [49, 200])
def test_deep_filter_detection_rejected(levels: int) -> None:
    text = join(GOOD_RULE, filter_yaml(detection=flow_lists(levels, "{field: x}")))
    with pytest.raises(SigmaCollectionError, match=YAML_DEPTH_ERROR):
        SigmaCollection.from_yaml(text)
    collection = SigmaCollection.from_yaml(text, collect_errors=True)
    assert collection.errors == [SigmaCollectionError(YAML_DEPTH_ERROR)]
    assert convert(collection) == ([GOOD_QUERY], [])


@pytest.mark.parametrize("levels", [50, 1200])
def test_deep_document_rejected_by_from_dicts(levels: int) -> None:
    documents = [
        {**yaml.safe_load(GOOD_RULE), "custom": lists(levels)},
        yaml.safe_load(GOOD_RULE),
    ]
    with pytest.raises(SigmaCollectionError, match=YAML_DEPTH_ERROR):
        SigmaCollection.from_dicts(documents)
    collection = SigmaCollection.from_dicts(documents, collect_errors=True)
    assert collection.errors == [SigmaCollectionError(YAML_DEPTH_ERROR)]
    assert convert(collection) == ([GOOD_QUERY], [])


# Lists in the document, and chained merge keys, which the parser also resolves with recursion.
TOO_DEEP_FOR_YAML_PARSER = {
    "lists": f"custom: {flow_lists(1200)}\n",
    "merge keys": (
        "aliases:\n  - &m0 {k: v}\n"
        + "".join(f"  - &m{i}\n    <<: *m{i - 1}\n" for i in range(1, 1200))
        + "<<: *m1199\n"
    ),
}


@pytest.mark.parametrize(
    "extra", TOO_DEEP_FOR_YAML_PARSER.values(), ids=TOO_DEEP_FOR_YAML_PARSER.keys()
)
def test_yaml_too_deep_for_parser(extra: str) -> None:
    text = join(GOOD_RULE + extra, GOOD_RULE)
    expected = SigmaCollectionError("YAML is nested too deeply to be parsed", source=SOURCE)
    with pytest.raises(SigmaCollectionError) as excinfo:
        SigmaCollection.from_yaml(text, source=SOURCE)
    assert excinfo.value == expected
    collection = SigmaCollection.from_yaml(text, collect_errors=True, source=SOURCE)
    assert collection.errors == [expected]
    assert collection.rules == []


@pytest.mark.parametrize("levels", [50, 1200])
def test_load_ruleset_loads_other_files(tmp_path: Path, levels: int) -> None:
    bad, good = tmp_path / "bad.yml", tmp_path / "good.yml"
    bad.write_text(GOOD_RULE + f"custom: {flow_lists(levels)}\n", encoding="utf-8")
    good.write_text(GOOD_RULE, encoding="utf-8")
    with pytest.raises(SigmaCollectionError) as excinfo:
        SigmaCollection.load_ruleset([bad, good])
    assert excinfo.value.source == SigmaRuleLocation(bad)
    collection = SigmaCollection.load_ruleset([bad, good], collect_errors=True)
    assert [type(error) for error in collection.errors] == [SigmaCollectionError]
    assert collection.errors[0].source == SigmaRuleLocation(bad)
    assert convert(collection) == ([GOOD_QUERY], [])


@pytest.mark.parametrize(
    "container",
    [list, tuple, lambda x: {"k": x[0]}, frozenset],
    ids=["list", "tuple", "dict", "frozenset"],
)
def test_nesting_depth_of_all_containers(container: Callable[[list[Any]], Any]) -> None:
    obj: Any = "x"
    for _ in range(4):
        obj = container([obj])
    check_alias_expansion(obj, policy=SigmaPolicy(max_yaml_depth=4))
    with pytest.raises(SigmaError, match="YAML structure is nested more than 3 levels deep"):
        check_alias_expansion(obj, policy=SigmaPolicy(max_yaml_depth=3))


def test_nesting_depth_of_shared_container_counts_deepest_use() -> None:
    shared = lists(2)
    for obj in ([shared, [[shared]]], [[[shared]], shared]):  # three lists around the shared one
        check_alias_expansion(obj, policy=SigmaPolicy(max_yaml_depth=5))
        with pytest.raises(SigmaError, match="nested more than 4 levels deep"):
            check_alias_expansion(obj, policy=SigmaPolicy(max_yaml_depth=4))


def test_nesting_depth_check_disabled() -> None:
    assert check_alias_expansion(lists(5000), limit_depth=False) == 5001
    assert check_alias_expansion(lists(5000), policy=SigmaPolicy(max_yaml_depth=None)) == 5001


def _document(kind: str, value: Any) -> dict[str, Any]:
    """Valid document of the given kind with an additional value."""
    yaml_str = {
        "rule": GOOD_RULE,
        "correlation": correlation_yaml(),
        "filter": filter_yaml(),
        "pipeline": "name: Test",
        "validator": "validators: []",
    }[kind]
    document: dict[str, Any] = yaml.safe_load(yaml_str)
    document["vars" if kind == "pipeline" else "custom"] = {"value": value}
    return document


LOADERS: dict[str, Callable[[dict[str, Any], SigmaPolicy | None], Any]] = {
    "rule": lambda d, p: SigmaRule.from_dict(d, policy=p),
    "correlation": lambda d, p: SigmaCorrelationRule.from_dict(d, policy=p),
    "filter": lambda d, p: SigmaFilter.from_dict(d, policy=p),
    "pipeline": lambda d, p: ProcessingPipeline.from_dict(d, policy=p),
    "validator": lambda d, p: SigmaValidator.from_dict(d, {}, policy=p),
}


@pytest.mark.parametrize("kind", LOADERS)
def test_yaml_depth_limit_from_policy(kind: str) -> None:
    load = LOADERS[kind]
    load(_document(kind, lists(58)), SigmaPolicy(max_yaml_depth=60))
    load(_document(kind, lists(70)), SigmaPolicy(max_yaml_depth=None))
    with pytest.raises(SigmaError, match="nested more than 60 levels deep"):
        load(_document(kind, lists(59)), SigmaPolicy(max_yaml_depth=60))
    with pytest.raises(SigmaError, match=YAML_DEPTH_ERROR):
        load(_document(kind, lists(58)), None)


@pytest.mark.parametrize("kind", LOADERS)
def test_alias_expansion_limit_from_policy(kind: str) -> None:
    load = LOADERS[kind]
    aliased = [["x"] * 99] * 200  # the aliases add about 20,000 nodes
    load(_document(kind, aliased), SigmaPolicy(max_alias_expansion=30_000))
    load(_document(kind, aliased), SigmaPolicy(max_alias_expansion=None))
    with pytest.raises(SigmaError, match="YAML aliases expand to too many nodes"):
        load(_document(kind, aliased), None)
    with pytest.raises(SigmaError, match="YAML aliases expand to too many nodes"):
        load(_document(kind, [["x"] * 9] * 20), SigmaPolicy(max_alias_expansion=100))


def test_yaml_limits_of_collection_from_policy() -> None:
    detection = {"sel": {"field": "good"}, "condition": "sel"}
    document = {**yaml.safe_load(GOOD_RULE), "detection": detection, "custom": lists(59)}
    policy = SigmaPolicy(max_yaml_depth=60)
    assert len(SigmaCollection.from_dicts([document], policy=policy)) == 1
    with pytest.raises(SigmaCollectionError, match=YAML_DEPTH_ERROR):
        SigmaCollection.from_dicts([document])
    document["custom"] = lists(60)
    with pytest.raises(SigmaCollectionError, match="nested more than 60 levels deep"):
        SigmaCollection.from_dicts([document], policy=policy)


def test_deep_pipeline_rejected() -> None:
    """Pipeline definitions pass through the same check of the parsed document."""
    with pytest.raises(SigmaError, match=YAML_DEPTH_ERROR):
        ProcessingPipeline.from_dict({"name": "Test", "vars": {"v": lists(49)}})


def test_pipeline_too_deep_for_parser() -> None:
    with pytest.raises(SigmaPipelineParsingError, match="nested too deeply to be parsed"):
        ProcessingPipeline.from_yaml(f"vars: {flow_lists(1000)}")


def test_validator_configuration_too_deep_for_parser() -> None:
    with pytest.raises(
        SigmaValidatorConfigurationParsingError, match="nested too deeply to be parsed"
    ):
        SigmaValidator.from_yaml(f"validators: {flow_lists(1000)}", {})
