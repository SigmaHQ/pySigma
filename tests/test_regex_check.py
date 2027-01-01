"""Limits for the total effort of checking the regular expressions of rules."""

from datetime import datetime, timezone

import pytest

from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaRegularExpressionError
from sigma.filters import SigmaFilter
from sigma.matching import Event, EventLogSource, SigmaMatcher
from sigma.policy import SigmaPolicy
from sigma.policy.regex_check import regex_check_scope
from sigma.policy.regex_engine import PythonRegexEngine, RE2RegexEngine
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import ValueListPlaceholderTransformation
from sigma.rule import SigmaRule
from sigma.types import SigmaRegularExpression, SigmaString

LIMIT_ERROR = "max_regex_program_size"


def large(number: int) -> str:
    """Distinct patterns with a program of about 2,000 instructions, more than a cheap one has."""
    return f"a{{1,{900 + number}}}"


def rule(*patterns: str, title: str = "Test") -> dict:
    return {
        "title": title,
        "logsource": {"category": "test"},
        "detection": {"sel": {"field|re": list(patterns)}, "condition": "sel"},
    }


@pytest.fixture
def compiled(monkeypatch) -> list[str]:
    """Patterns that are compiled with the full memory budget."""
    patterns: list[str] = []
    original = RE2RegexEngine._compile_limited

    def compile_limited(self, pattern):
        patterns.append(pattern)
        return original(self, pattern)

    monkeypatch.setattr(RE2RegexEngine, "_compile_limited", compile_limited)
    return patterns


def test_check_returns_size_of_large_patterns_only():
    engine = RE2RegexEngine()
    assert engine.check("foo.*bar") == 0
    assert engine.check(large(0)) > 1000
    assert PythonRegexEngine().check(large(0)) == 0


def test_check_without_budget_left():
    engine = RE2RegexEngine()
    assert engine.check("foo.*bar", budget=0) == 0
    with pytest.raises(engine.error, match=LIMIT_ERROR):
        engine.check(large(0), budget=0)
    with pytest.raises(engine.error) as error:  # the actual error is reported
        engine.check("a(", budget=0)
    assert LIMIT_ERROR not in str(error.value)


def test_check_with_small_max_mem():
    engine = RE2RegexEngine(max_mem=8 * 1024)
    assert engine.check("foo.*bar") == 0
    with pytest.raises(engine.error, match="max_mem"):
        engine.check(large(0))


def test_aliased_patterns_are_compiled_once(compiled):
    """YAML aliases add uses of a pattern to a rule without increasing its size noticeably."""
    patterns = "".join(f"      - '{large(i)}'\n" for i in range(3))
    aliases = "".join(f"    field{i}|re: *patterns\n" for i in range(20))
    SigmaCollection.from_yaml(f"""
title: Test
logsource:
  category: test
detection:
  sel:
    field|re: &patterns
{patterns}{aliases}  condition: sel
""")
    assert compiled == [large(i) for i in range(3)]


def test_repeated_patterns_are_compiled_once(compiled):
    repeat = [{"action": "repeat", "title": f"Repeat {i}"} for i in range(20)]
    collection = SigmaCollection.from_dicts([rule(large(0)), *repeat])
    assert len(collection) == 21
    assert compiled == [large(0)]


def test_rejected_patterns_are_compiled_once(compiled):
    rejected = "a{1,1000}" * 50
    repeat = [{"action": "repeat", "title": f"Repeat {i}"} for i in range(20)]
    collection = SigmaCollection.from_dicts([rule(rejected), *repeat], collect_errors=True)
    assert len(collection.errors) == 21
    assert all("max_mem" in str(error) for error in collection.errors)
    assert len(compiled) == 1


def test_limit_applies_to_collection():
    """Large patterns over the limit are rejected, all other rules of the collection are loaded."""
    policy = SigmaPolicy(max_regex_program_size=3000)
    collection = SigmaCollection.from_dicts(
        [
            rule(large(0), title="First"),
            rule(large(1), title="Second"),
            rule(large(2), title="Over the limit"),
            rule(large(0), title="Already checked"),
            rule("foo.*bar", title="Small"),
        ],
        collect_errors=True,
        policy=policy,
    )
    assert [r.title for r in collection if r.errors] == ["Over the limit"]
    (error,) = collection.errors
    assert isinstance(error, SigmaRegularExpressionError)
    assert LIMIT_ERROR in str(error)


def test_limit_is_reset_for_each_collection():
    policy = SigmaPolicy(max_regex_program_size=1)
    for i in range(3):
        assert len(SigmaCollection.from_dicts([rule(large(i))], policy=policy)) == 1
    with pytest.raises(SigmaRegularExpressionError, match=LIMIT_ERROR):
        SigmaCollection.from_dicts([rule(large(0), large(1))], policy=policy)
    assert len(SigmaCollection.from_dicts([rule(large(0))], policy=policy)) == 1


def test_limit_applies_to_single_rule_and_filter():
    policy = SigmaPolicy(max_regex_program_size=1)
    with pytest.raises(SigmaRegularExpressionError, match=LIMIT_ERROR):
        SigmaRule.from_dict(rule(large(0), large(1)), policy=policy)
    sigma_filter = {
        "title": "Filter",
        "logsource": {"category": "test"},
        "filter": {
            "rules": "any",
            "sel": {"field|re": [large(0), large(1)]},
            "condition": "not sel",
        },
    }
    with pytest.raises(SigmaRegularExpressionError, match=LIMIT_ERROR):
        SigmaFilter.from_dict(sigma_filter, policy=policy)


def test_limit_disabled():
    policy = SigmaPolicy(max_regex_program_size=None)
    patterns = [large(i) for i in range(5)]
    assert len(SigmaCollection.from_dicts([rule(*patterns)], policy=policy)) == 1


def test_limit_applies_to_patterns_created_by_pipeline():
    """Replacing placeholders while a rule is converted creates new patterns."""
    values = [large(i) for i in range(3)]
    sigma_rule = rule()
    sigma_rule["detection"]["sel"] = {"field|re|expand": "x%values%"}

    def convert(limit):
        pipeline = ProcessingPipeline(
            items=[ProcessingItem(ValueListPlaceholderTransformation())],
            vars={"values": values},
            policy=SigmaPolicy(max_regex_program_size=limit),
        )
        return TextQueryTestBackend(pipeline).convert(SigmaCollection.from_dicts([sigma_rule]))

    assert len(convert(None)) == 1
    with pytest.raises(SigmaRegularExpressionError, match=LIMIT_ERROR):
        convert(1)


def test_nested_scope_uses_outer_limit():
    with regex_check_scope(SigmaPolicy(max_regex_program_size=1)):
        SigmaRegularExpression(large(0))
        with regex_check_scope(SigmaPolicy(max_regex_program_size=None)):
            with pytest.raises(SigmaRegularExpressionError, match=LIMIT_ERROR):
                SigmaRegularExpression(large(1))
    SigmaRegularExpression(large(1))


def test_long_string_is_converted():
    """The pattern length limit is for regular expressions, not for strings in a query."""
    value = "b" * 10_000
    sigma_rule = rule()
    sigma_rule["detection"]["sel"] = {"field": value, "other|contains": value}
    (query,) = TextQueryTestBackend().convert(SigmaCollection.from_dicts([sigma_rule]))
    assert query.count(value) == 2


def test_string_to_regex_is_valid():
    regex = SigmaString("a*b?c.(d)[e]|\\\\f").to_regex()
    regex.compile()
    assert str(regex.regexp) == r"a.*b.c\.\(d\)\[e\]\|\\f"


def test_matcher_compiles_shared_patterns_once(monkeypatch):
    sigma_rule = rule()
    sigma_rule["detection"]["sel"] = {f"field{i}|re": large(0) for i in range(20)}
    collection = SigmaCollection.from_dicts([sigma_rule, rule(large(0))])
    compiled = []
    original = RE2RegexEngine.compile

    def compile_pattern(self, pattern, flags=0):
        compiled.append(pattern)
        return original(self, pattern, flags)

    monkeypatch.setattr(RE2RegexEngine, "compile", compile_pattern)
    matcher = SigmaMatcher(collection)
    event = Event(
        timestamp=datetime.now(tz=timezone.utc),
        logsource=EventLogSource(category="test"),
        data={"field": "aaa"},
    )
    assert len(matcher.match(event)) == 1
    assert compiled == [large(0)]
