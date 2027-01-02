import copy

import pytest

from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import (
    SigmaCorrelationRuleError,
    SigmaDetectionError,
    SigmaError,
    SigmaFilterError,
    SigmaRuleLocation,
)
from sigma.filters import SigmaFilter
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.rule.base import check_lone_surrogates

MESSAGE = "Text {text!r} contains the lone surrogate U+{code}, which can't be encoded as UTF-8"

RULE = r"""
title: {title}
logsource:
    category: test
detection:
    sel:
        {item}
    condition: sel
"""
GOOD_RULE = RULE.format(title="Good rule", item="field: value")


def rule_dict(detection: dict, **attributes: object) -> dict:
    return {
        "title": "Test",
        "logsource": {"category": "test"},
        "detection": detection,
        **attributes,
    }


@pytest.mark.parametrize(
    "item",
    [
        r'field: "a\uD800"',
        r'field|re: "a\uD800"',
        r'field|base64: "a\uD800"',
        r'field|base64offset|contains: "a\uD800"',
        r'field|wide: "a\uD800"',
        r'field|utf16: "a\uD800"',
        r'field|utf16be: "a\uD800"',
        r'field: ["b", "a\uD800"]',
        r'"a\uD800": value',
    ],
)
def test_collection_yaml(item):
    bad_rule = RULE.format(title="Bad rule", item=item)
    expected = MESSAGE.format(text="a\ud800", code="D800")

    with pytest.raises(SigmaDetectionError) as error:
        SigmaCollection.from_yaml(bad_rule)
    assert str(error.value) == expected

    # The remaining rules are still loaded if errors are collected.
    collection = SigmaCollection.from_yaml(bad_rule + "---" + GOOD_RULE, collect_errors=True)
    assert [str(e) for e in collection.errors] == [expected]
    assert [rule.title for rule in collection if not rule.errors] == ["Good rule"]


def test_load_ruleset(tmp_path):
    bad_file = tmp_path / "bad.yml"
    bad_file.write_text(RULE.format(title="Bad rule", item=r'field|re: "a\uD800"'))
    (tmp_path / "good.yml").write_text(GOOD_RULE)

    collection = SigmaCollection.load_ruleset([tmp_path], collect_errors=True)
    assert [rule.title for rule in collection if not rule.errors] == ["Good rule"]
    assert [type(e) for e in collection.errors] == [SigmaDetectionError]
    assert collection.errors[0].source == SigmaRuleLocation(bad_file)


def test_detection_name():
    with pytest.raises(SigmaDetectionError, match="lone surrogate"):
        SigmaRule.from_dict(rule_dict({"sel\ud800": {"field": "a"}, "condition": "1 of them"}))


@pytest.mark.parametrize(
    "attributes",
    [
        {"title": "a\udfff"},
        {"fields": ["b", "a\udfff"]},
        {"tags": ["a\udfff"]},
        {"custom": {"nested": [{"key": "a\udfff"}]}},
        {"a\udfff": "custom"},
    ],
)
def test_other_attributes(attributes):
    rule = rule_dict({"sel": {"field": "a"}, "condition": "sel"}, **attributes)
    with pytest.raises(SigmaError) as error:
        SigmaRule.from_dict(rule)
    assert str(error.value) == MESSAGE.format(text="a\udfff", code="DFFF")


@pytest.mark.parametrize("action", ["global", "repeat"])
def test_collection_actions(action):
    good = rule_dict({"sel": {"field": "a"}, "condition": "sel"})
    bad = {"action": action, "detection": {"sel": {"field": "a\ud800"}}}
    documents = [bad, good] if action == "global" else [good, bad]
    with pytest.raises(SigmaDetectionError, match="lone surrogate"):
        SigmaCollection.from_dicts(copy.deepcopy(documents))
    collection = SigmaCollection.from_dicts(documents, collect_errors=True)
    assert [type(e) for e in collection.errors] == [SigmaDetectionError]


def test_correlation_rule():
    rule = {
        "title": "Correlation",
        "correlation": {
            "type": "event_count",
            "rules": ["a"],
            "group-by": ["user\ud800"],
            "timespan": "5m",
            "condition": {"gte": 10},
        },
    }
    with pytest.raises(SigmaCorrelationRuleError, match="lone surrogate"):
        SigmaCorrelationRule.from_dict(rule)
    errors = SigmaCorrelationRule.from_dict(rule, collect_errors=True).errors
    assert [type(e) for e in errors] == [SigmaCorrelationRuleError]


def test_filter():
    sigma_filter = {
        "title": "Filter",
        "logsource": {"category": "test"},
        "filter": {"rules": "any", "sel": {"field": "a\ud800"}, "condition": "not sel"},
    }
    with pytest.raises(SigmaFilterError, match="lone surrogate"):
        SigmaFilter.from_dict(sigma_filter)
    errors = SigmaFilter.from_dict(sigma_filter, collect_errors=True).errors
    assert [type(e) for e in errors] == [SigmaFilterError]


@pytest.mark.parametrize(
    "bad_filter",
    [
        r"""
title: Bad filter
logsource:
    category: test
filter:
    rules: any
    sel:
        field: "a\uD800"
    condition: not sel
""",
        r"""
title: "Bad filter\uD800"
logsource:
    category: other
filter:
    rules: other_rule
    sel:
        field: value
    condition: not sel
""",
    ],
)
def test_rejected_filter_is_not_applied(bad_filter, tmp_path):
    (tmp_path / "filter.yml").write_text(bad_filter)
    (tmp_path / "good.yml").write_text(GOOD_RULE)
    for collection in (
        SigmaCollection.from_yaml(GOOD_RULE + "---" + bad_filter, collect_errors=True),
        SigmaCollection.load_ruleset([tmp_path], collect_errors=True),
    ):
        assert [type(e) for e in collection.errors] == [SigmaFilterError]
        assert TextQueryTestBackend().convert(collection) == ['field="value"']


def test_filter_next_to_rejected_rule():
    good_filter = """
title: Filter
logsource:
    category: test
filter:
    rules: any
    excluded:
        user: admin
    condition: not excluded
"""
    bad_rule = RULE.format(title="Bad rule", item=r'field: "a\uD800"')
    collection = SigmaCollection.from_yaml(
        "---".join([bad_rule, GOOD_RULE, good_filter]), collect_errors=True
    )
    assert [type(e) for e in collection.errors] == [SigmaDetectionError]
    valid_rules = SigmaCollection([rule for rule in collection if not rule.errors])
    assert TextQueryTestBackend().convert(valid_rules) == ['field="value" and not user="admin"']


@pytest.mark.parametrize(
    "transformation",
    [
        {"type": "replace_string", "regex": "a", "replacement": "b"},
        {
            "type": "field_name_suffix",
            "suffix": ".x",
            "detection_item_conditions": [{"type": "match_string", "cond": "any", "pattern": "a"}],
        },
    ],
)
def test_regex_in_pipeline_gets_no_surrogate(transformation):
    """These steps match rule text with the regex engine while the rule is converted."""
    collection = SigmaCollection.from_yaml(
        RULE.format(title="Bad rule", item=r'field: "a\uD800"') + "---" + GOOD_RULE,
        collect_errors=True,
    )
    valid_rules = SigmaCollection([rule for rule in collection if not rule.errors])
    pipeline = ProcessingPipeline.from_dict(
        {"name": "Test", "priority": 10, "transformations": [transformation]}
    )
    assert len(TextQueryTestBackend(pipeline).convert(valid_rules)) == 1


def test_character_outside_basic_multilingual_plane_accepted():
    rule = SigmaRule.from_yaml(RULE.format(title="Test", item=r'field|re: "\U0001F600"'))
    assert str(rule.detection.detections["sel"].detection_items[0].value[0].regexp) == "\U0001f600"


@pytest.mark.parametrize("before", [1000, 1])
def test_long_text_is_shortened_in_message(before):
    with pytest.raises(SigmaError) as error:
        check_lone_surrogates("a" * before + "\ud800" + "b" * 1000)
    text = "a" * min(before, 20) + "\ud800" + "b" * 20
    assert str(error.value) == MESSAGE.format(text=text, code="D800")


def test_set_and_string_subclass():
    class CustomString(str):
        pass

    for value in ({"a\ud800"}, frozenset({"a\ud800"}), CustomString("a\ud800")):
        with pytest.raises(SigmaError, match="lone surrogate"):
            check_lone_surrogates({"key": value})


def test_repeated_long_string_is_searched_once(monkeypatch):
    searched = []

    class CountingPattern:
        def search(self, text):
            searched.append(text)

    monkeypatch.setattr("sigma.rule.base._LONE_SURROGATE_RE", CountingPattern())
    long_text = "a" * 1000
    check_lone_surrogates([long_text] * 50 + [{long_text: 1} for _ in range(50)])
    assert searched == [long_text]


def test_aliases_are_checked_first():
    """The alias check bounds the size of what the check for lone surrogates walks."""
    shared = ["a\ud800"] * 200
    rule = rule_dict({"sel": {"field": [shared] * 200}, "condition": "sel"})
    with pytest.raises(SigmaDetectionError, match="YAML aliases expand"):
        SigmaRule.from_dict(rule)


def test_shared_and_recursive_structures_are_visited_once():
    level: list = ["a"]
    for _ in range(100):  # 2^100 elements if every reference was followed
        level = [level, level]
    level.append(level)
    check_lone_surrogates(level)
    level.append({("tuple", "a\ud800"): "value"})
    with pytest.raises(SigmaError, match="lone surrogate"):
        check_lone_surrogates(level)
