"""Tests for the SigmaPolicy / regex engine infrastructure."""

from __future__ import annotations

import re
import time
import pytest

import sigma
from sigma.policy import SigmaPolicy, default_policy, stricter_limit
from sigma.policy.profiles import SafePolicy, TrustedPolicy
from sigma.policy.regex_engine import PythonRegexEngine, RE2RegexEngine
from sigma.exceptions import SigmaPolicyError


def test_python_engine_compile_and_match() -> None:
    engine = PythonRegexEngine()
    pat = engine.compile(r"foo.*bar")
    assert pat.search("fooXbar")
    assert not pat.search("bazqux")


def test_python_engine_error_type() -> None:
    engine = PythonRegexEngine()
    assert engine.error is re.error


def test_re2_engine_compile_and_match() -> None:
    engine = RE2RegexEngine()
    pat = engine.compile(r"foo.*bar")
    assert pat.search("fooXbar")
    assert not pat.search("bazqux")


def test_re2_engine_fullmatch() -> None:
    engine = RE2RegexEngine()
    pat = engine.compile(r"selection_.*")
    assert pat.fullmatch("selection_main")
    assert not pat.fullmatch("filter_main")


def test_re2_engine_sub() -> None:
    engine = RE2RegexEngine()
    pat = engine.compile(r"ERROR")
    assert pat.sub("WARN", "ERROR in log") == "WARN in log"


def test_redos_poc_completes_instantly_with_safe_policy() -> None:
    """A catastrophically-backtracking pattern must complete in << 1 s under RE2."""
    engine = RE2RegexEngine()
    # 10 stars separated by 'a': 'aa*a*a*a*a*a*a*a*a*a*b' → re2 compiles & matches fine
    pattern = "a" + "a*" * 9 + "b"
    identifier = "a" * 40  # no trailing 'b' — worst case for Python re backtracking
    pat = engine.compile(pattern)
    start = time.monotonic()
    result = pat.fullmatch(identifier)
    elapsed = time.monotonic() - start
    assert result is None  # does not match
    assert elapsed < 0.5, f"RE2 took too long ({elapsed:.3f}s) — ReDoS not mitigated"


def test_default_policy_is_safe_policy() -> None:
    assert default_policy is SafePolicy


def test_default_policy_uses_re2_engine() -> None:
    assert isinstance(default_policy.regex_engine, RE2RegexEngine)


def test_set_default_policy_to_trusted(monkeypatch: pytest.MonkeyPatch) -> None:
    import sigma.policy

    monkeypatch.setattr(sigma.policy, "default_policy", TrustedPolicy)
    from sigma.policy import default_policy as updated_policy

    assert updated_policy is TrustedPolicy
    assert isinstance(updated_policy.regex_engine, PythonRegexEngine)


def test_processing_pipeline_stores_policy() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p = ProcessingPipeline(policy=TrustedPolicy)
    assert p.policy is TrustedPolicy


def test_processing_pipeline_default_policy_is_none() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p = ProcessingPipeline()
    assert p.policy is None


def test_processing_pipeline_from_yaml_accepts_policy() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    yaml_str = """
name: test
transformations: []
"""
    p = ProcessingPipeline.from_yaml(yaml_str, policy=TrustedPolicy)
    assert p.policy is TrustedPolicy


def test_processing_pipeline_add_preserves_policy() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(policy=TrustedPolicy)
    p2 = ProcessingPipeline()
    merged = p1 + p2
    assert merged.policy is TrustedPolicy


def test_processing_pipeline_add_raises_on_policy_mismatch() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(policy=TrustedPolicy)
    p2 = ProcessingPipeline(policy=SafePolicy)
    with pytest.raises(SigmaPolicyError):
        _ = p1 + p2


def test_match_string_condition_uses_pipeline_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    """MatchStringCondition must compile with pipeline's policy engine, not the global."""
    from sigma.processing.conditions.values import MatchStringCondition
    from sigma.processing.pipeline import ProcessingPipeline, ProcessingItem
    from sigma.processing.transformations.state import SetStateTransformation

    # Build a processing item with TrustedPolicy so the compiled _re uses Python re
    item = ProcessingItem(
        transformation=SetStateTransformation(key="x", val="y"),
        policy=TrustedPolicy,
    )
    cond = MatchStringCondition(cond="any", pattern=r"foo.*")
    cond.set_pipeline(
        ProcessingPipeline(
            items=[item],
            policy=TrustedPolicy,
        )
    )
    compiled = cond.compile_regex(cond.pattern)
    # Python re patterns have a specific type
    assert isinstance(compiled, re.Pattern)


FIELD_NAME_CONDITION_PIPELINE = """
name: field name condition
priority: 10
transformations:
  - id: prefix
    type: field_name_prefix
    prefix: "x."
    field_name_conditions:
      - type: {condition_type}
        mode: re
        fields:
          - 'a+b$'
"""


@pytest.mark.parametrize("condition_type", ["include_fields", "exclude_fields"])
def test_field_name_condition_uses_pipeline_policy(
    monkeypatch: pytest.MonkeyPatch, condition_type: str
) -> None:
    """Field name regexes must be matched with the pipeline's policy engine, not the global."""
    from sigma.processing.pipeline import ProcessingPipeline

    monkeypatch.setattr(sigma.policy, "default_policy", TrustedPolicy)
    pipeline = ProcessingPipeline.from_yaml(
        FIELD_NAME_CONDITION_PIPELINE.format(condition_type=condition_type), policy=SafePolicy
    )
    cond = pipeline.items[0].field_name_conditions[0]
    assert cond.match_field_name("aab") is (condition_type == "include_fields")
    assert cond.match_field_name("aac") is (condition_type == "exclude_fields")
    assert cond.patterns
    assert not any(isinstance(pattern, re.Pattern) for pattern in cond.patterns)


def test_field_name_condition_uses_trusted_pipeline_policy() -> None:
    """A pipeline with an explicit Python regex policy also governs field name regexes."""
    from sigma.processing.pipeline import ProcessingPipeline

    pipeline = ProcessingPipeline.from_yaml(
        FIELD_NAME_CONDITION_PIPELINE.format(condition_type="include_fields"),
        policy=TrustedPolicy,
    )
    cond = pipeline.items[0].field_name_conditions[0]
    assert cond.match_field_name("aab")
    assert all(isinstance(pattern, re.Pattern) for pattern in cond.patterns)


def test_nested_pipeline_uses_enclosing_pipeline_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Items of a nested pipeline use the policy of the enclosing pipeline."""
    from sigma.processing.pipeline import ProcessingPipeline

    monkeypatch.setattr(sigma.policy, "default_policy", TrustedPolicy)
    pipeline = ProcessingPipeline.from_yaml(
        """
name: nested field name condition
priority: 10
transformations:
  - id: outer
    type: nest
    items:
      - id: inner
        type: field_name_prefix
        prefix: "x."
        field_name_conditions:
          - type: include_fields
            mode: re
            fields:
              - 'a+b$'
""",
        policy=SafePolicy,
    )
    nested_pipeline = pipeline.items[0].transformation._nested_pipeline
    assert nested_pipeline.policy is SafePolicy
    cond = nested_pipeline.items[0].field_name_conditions[0]
    assert cond.match_field_name("aab")
    assert not any(isinstance(pattern, re.Pattern) for pattern in cond.patterns)


NESTED_TWICE_PIPELINE = """
name: twice nested field name condition
priority: 10
transformations:
  - id: outer
    type: nest
    items:
      - id: middle
        type: nest
        items:
          - id: inner
            type: field_name_prefix
            prefix: "x."
            field_name_conditions:
              - type: include_fields
                mode: re
                fields:
                  - 'a+b$'
"""


def _innermost_field_name_condition(pipeline):
    middle = pipeline.items[0].transformation._nested_pipeline
    inner = middle.items[0].transformation._nested_pipeline
    return inner, inner.items[0].field_name_conditions[0]


def test_twice_nested_pipeline_uses_enclosing_pipeline_policy(
    monkeypatch: pytest.MonkeyPatch, sigma_rule_aab
) -> None:
    """The enclosing pipeline's policy reaches pipelines nested at any depth."""
    from sigma.processing.pipeline import ProcessingPipeline

    monkeypatch.setattr(sigma.policy, "default_policy", TrustedPolicy)
    pipeline = ProcessingPipeline.from_yaml(NESTED_TWICE_PIPELINE, policy=SafePolicy)
    pipeline.apply(sigma_rule_aab)
    inner, cond = _innermost_field_name_condition(pipeline)
    assert inner.policy is SafePolicy
    assert sigma_rule_aab.detection.detections["sel"].detection_items[0].field == "x.aab"
    assert not any(isinstance(pattern, re.Pattern) for pattern in cond.patterns)


def test_merged_pipeline_nested_uses_merged_policy(
    monkeypatch: pytest.MonkeyPatch, sigma_rule_aab
) -> None:
    """A nest transformation keeps using the policy after pipelines are merged."""
    from sigma.processing.pipeline import ProcessingPipeline

    monkeypatch.setattr(sigma.policy, "default_policy", TrustedPolicy)
    merged = ProcessingPipeline(policy=SafePolicy) + ProcessingPipeline.from_yaml(
        NESTED_TWICE_PIPELINE, policy=SafePolicy
    )
    merged.apply(sigma_rule_aab)
    inner, cond = _innermost_field_name_condition(merged)
    assert inner.policy is SafePolicy
    assert not any(isinstance(pattern, re.Pattern) for pattern in cond.patterns)


@pytest.fixture
def sigma_rule_aab():
    from sigma.rule import SigmaRule

    return SigmaRule.from_yaml("""
title: Test
status: test
logsource:
    category: test
detection:
    sel:
        aab: value
    condition: sel
""")


def test_field_name_condition_invalid_regex_for_pipeline_engine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A field name regex the pipeline's engine cannot compile raises a configuration error."""
    from sigma.exceptions import SigmaConfigurationError
    from sigma.processing.pipeline import ProcessingPipeline

    monkeypatch.setattr(sigma.policy, "default_policy", TrustedPolicy)
    pipeline = ProcessingPipeline.from_yaml(
        FIELD_NAME_CONDITION_PIPELINE.format(condition_type="include_fields").replace(
            "'a+b$'", "'(?=a)a+b$'"
        ),
        policy=SafePolicy,
    )
    cond = pipeline.items[0].field_name_conditions[0]
    with pytest.raises(SigmaConfigurationError, match="field name condition is invalid"):
        cond.match_field_name("aab")


SIMPLE_RULE = """
title: Test
status: test
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
"""


SIMPLE_FILTER_RULE = """
title: Test Filter
status: test
logsource:
    category: test
filter:
    rules: any
    selection:
        field: value
    condition: selection
"""


def test_sigma_rule_from_yaml_accepts_policy() -> None:
    from sigma.rule import SigmaRule

    rule = SigmaRule.from_yaml(SIMPLE_RULE, policy=TrustedPolicy)
    assert rule.policy is TrustedPolicy


def test_sigma_rule_policy_propagates_to_detections() -> None:
    from sigma.rule import SigmaRule

    rule = SigmaRule.from_yaml(SIMPLE_RULE, policy=TrustedPolicy)
    assert rule.detection.policy is TrustedPolicy


def test_sigma_collection_from_yaml_accepts_policy() -> None:
    from sigma.collection import SigmaCollection

    coll = SigmaCollection.from_yaml(SIMPLE_RULE, policy=TrustedPolicy)
    assert coll.rules[0].policy is TrustedPolicy  # type: ignore[union-attr]


def test_condition_selector_uses_detections_policy() -> None:
    """ConditionSelector.resolve_referenced_detections should use the detections' policy."""
    from sigma.conditions import ConditionSelector
    from sigma.rule import SigmaRule

    rule_yaml = """
title: Test
status: test
logsource:
    category: test
detection:
    selection_a:
        field: value1
    selection_b:
        field: value2
    condition: 1 of selection_*
"""
    rule = SigmaRule.from_yaml(rule_yaml, policy=TrustedPolicy)
    # Parse the condition — this will call resolve_referenced_detections
    parsed = rule.detection.parsed_condition[0].parse()
    assert parsed is not None


def test_sigma_filter_from_yaml_propagates_policy_to_global_filter() -> None:
    from sigma.filters import SigmaFilter

    sigma_filter = SigmaFilter.from_yaml(SIMPLE_FILTER_RULE, policy=TrustedPolicy)
    assert sigma_filter.filter.policy is TrustedPolicy


def test_sigma_collection_filter_path_propagates_policy_to_global_filter() -> None:
    from sigma.collection import SigmaCollection

    coll = SigmaCollection.from_yaml(
        SIMPLE_FILTER_RULE,
        collect_filters=True,
        resolve_references=False,
        policy=TrustedPolicy,
    )
    assert len(coll.filters) == 1
    assert coll.filters[0].filter.policy is TrustedPolicy


lookahead_rule_yaml = """
title: Test
status: test
logsource:
    category: test
detection:
    selection:
        field|re|i: 'foo(?=bar)'
    condition: selection
"""


def test_re_modifier_uses_rule_policy() -> None:
    """Regular expressions of |re detection items are compiled with the policy of the rule."""
    from sigma.collection import SigmaCollection
    from sigma.rule import SigmaRule
    from sigma.types import SigmaRegularExpression

    rule = SigmaRule.from_yaml(lookahead_rule_yaml, policy=TrustedPolicy)
    value = rule.detection.detections["selection"].detection_items[0].value[0]
    assert isinstance(value, SigmaRegularExpression)
    assert value.policy is TrustedPolicy

    collection = SigmaCollection.from_yaml(lookahead_rule_yaml, policy=TrustedPolicy)
    assert len(collection.rules) == 1


def test_re_modifier_default_policy_rejects_lookahead() -> None:
    from sigma.exceptions import SigmaRegularExpressionError
    from sigma.rule import SigmaRule

    with pytest.raises(SigmaRegularExpressionError):
        SigmaRule.from_yaml(lookahead_rule_yaml)


@pytest.mark.parametrize(
    "a, b, expected",
    [(100, 500, 100), (500, 100, 100), (None, 500, 500), (500, None, 500), (None, None, None)],
)
def test_stricter_limit(a: int | None, b: int | None, expected: int | None) -> None:
    assert stricter_limit(a, b) == expected


def test_policy_limit_fields() -> None:
    assert SigmaPolicy.limit_fields == ("max_query_size", "max_output_size")


@pytest.mark.parametrize("name", ["max_query_size", "max_output_size"])
@pytest.mark.parametrize(
    "a, b, expected",
    [(100, 500, 100), (500, 100, 100), (None, 500, 500), (500, None, 500), (None, None, None)],
)
def test_processing_pipeline_add_uses_stricter_limit(
    name: str, a: int | None, b: int | None, expected: int | None
) -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(policy=SigmaPolicy(**{name: a}))
    p2 = ProcessingPipeline(policy=SigmaPolicy(**{name: b}))
    assert getattr((p1 + p2).policy, name) == expected
    p1 = ProcessingPipeline(policy=SigmaPolicy(**{name: a}))
    p2 = ProcessingPipeline(policy=SigmaPolicy(**{name: b}))
    assert getattr((p2 + p1).policy, name) == expected


def test_processing_pipeline_add_stricter_limits_are_independent() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    def pipelines() -> tuple[ProcessingPipeline, ProcessingPipeline]:
        return (
            ProcessingPipeline(policy=SigmaPolicy(max_query_size=100, max_output_size=5000)),
            ProcessingPipeline(policy=SigmaPolicy(max_query_size=500, max_output_size=1000)),
        )

    p1, p2 = pipelines()
    merged = p1 + p2
    assert (merged.policy.max_query_size, merged.policy.max_output_size) == (100, 1000)
    p1, p2 = pipelines()
    merged = p2 + p1
    assert (merged.policy.max_query_size, merged.policy.max_output_size) == (100, 1000)


def test_processing_pipeline_add_equal_limits_unchanged() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    policy = SigmaPolicy(max_query_size=100, max_output_size=None)
    merged = ProcessingPipeline(policy=policy) + ProcessingPipeline(
        policy=SigmaPolicy(max_query_size=100, max_output_size=None)
    )
    assert merged.policy == policy


def test_processing_pipeline_add_one_policy_none_keeps_limits() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    policy = SigmaPolicy(max_query_size=100, max_output_size=200)
    assert (ProcessingPipeline(policy=policy) + ProcessingPipeline()).policy is policy
    assert (ProcessingPipeline() + ProcessingPipeline(policy=policy)).policy is policy


def test_processing_pipeline_add_does_not_modify_operand_policies() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    pol1 = SigmaPolicy(max_query_size=100)
    pol2 = SigmaPolicy(max_query_size=500)
    _ = ProcessingPipeline(policy=pol1) + ProcessingPipeline(policy=pol2)
    assert pol1.max_query_size == 100
    assert pol2.max_query_size == 500


def test_processing_pipeline_add_stricter_limit_with_vars_allowed_paths() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(policy=SigmaPolicy(max_query_size=100, vars_allowed_paths=("/a",)))
    p2 = ProcessingPipeline(policy=SigmaPolicy(max_query_size=None, vars_allowed_paths=("/b",)))
    merged = p1 + p2
    assert merged.policy.max_query_size == 100
    assert set(merged.policy.vars_allowed_paths) == {"/a", "/b"}


@pytest.mark.parametrize(
    "kwargs",
    [
        {"allow_template_vars": True},
        {"allow_external_sources": True},
        {"regex_engine": PythonRegexEngine()},
    ],
)
def test_processing_pipeline_add_other_policy_differences_still_raise_with_limits(
    kwargs: dict,
) -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(policy=SigmaPolicy(max_query_size=100, **kwargs))
    p2 = ProcessingPipeline(policy=SigmaPolicy(max_query_size=500))
    with pytest.raises(SigmaPolicyError):
        _ = p1 + p2
    p1 = ProcessingPipeline(policy=SigmaPolicy(max_query_size=100, **kwargs))
    p2 = ProcessingPipeline(policy=SigmaPolicy(max_query_size=500))
    with pytest.raises(SigmaPolicyError):
        _ = p2 + p1


def _limit_collection():
    from sigma.collection import SigmaCollection

    return SigmaCollection.from_yaml("""
title: Test Title
status: test
logsource:
    category: test
detection:
    sel:
        fieldA: value
    condition: sel
""")


def _query_postprocessing_pipeline(policy: SigmaPolicy | None):
    from sigma.processing.pipeline import ProcessingPipeline

    return ProcessingPipeline.from_yaml(
        "postprocessing:\n  - type: simple_template\n    template: '{query}{query}'\n",
        policy=policy,
    )


def _convert(pipeline):
    from sigma.backends.test import TextQueryTestBackend

    return TextQueryTestBackend(pipeline).convert(_limit_collection())


@pytest.mark.parametrize("smaller_first", [True, False])
def test_merged_pipeline_enforces_smaller_max_query_size(smaller_first: bool) -> None:
    from sigma.exceptions import SigmaTransformationError

    # Query 'mappedA="value"' has 15 characters, doubled 30.
    def pipelines():
        return (
            _query_postprocessing_pipeline(SigmaPolicy(max_query_size=20)),
            _query_postprocessing_pipeline(SigmaPolicy(max_query_size=None)),
        )

    strict, lax = pipelines()
    merged = strict + lax if smaller_first else lax + strict
    with pytest.raises(SigmaTransformationError, match="size limit"):
        _convert(merged)


@pytest.mark.parametrize("smaller_first", [True, False])
def test_merged_pipeline_enforces_smaller_max_output_size(smaller_first: bool) -> None:
    from sigma.exceptions import SigmaTransformationError
    from sigma.processing.pipeline import ProcessingPipeline

    def pipeline(limit):
        return ProcessingPipeline.from_yaml(
            "finalizers:\n  - type: concat\n    prefix: '" + "x" * 50 + "'\n",
            policy=SigmaPolicy(max_output_size=limit),
        )

    strict, lax = pipeline(20), pipeline(1000)
    merged = strict + lax if smaller_first else lax + strict
    with pytest.raises(SigmaTransformationError, match="size limit"):
        _convert(merged)
