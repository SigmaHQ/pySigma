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


RULE_GROWTH_LIMITS = ("max_rule_elements", "max_rule_string_length")
RULE_EXPANSION_LIMITS = (
    "max_collection_expansion",
    "max_condition_nodes",
    "max_condition_depth",
    "max_correlation_query_length",
    "max_modifier_growth",
)
OUTPUT_LIMITS = ("max_query_size", "max_output_size")
ALL_LIMITS = (
    RULE_GROWTH_LIMITS
    + RULE_EXPANSION_LIMITS
    + OUTPUT_LIMITS
    + (
        "max_regex_program_size",
        "max_yaml_depth",
        "max_alias_expansion",
        "alias_expansion_chars_per_node",
        "max_placeholder_expansions",
        "max_windash_dashes",
        "max_json_indent",
        "max_format_spec_number",
        "max_external_response_size",
        "max_total_modifier_growth",
    )
)


def test_rule_growth_limit_defaults_in_profiles() -> None:
    for policy in (SigmaPolicy(), SafePolicy, TrustedPolicy, default_policy):
        assert policy.max_rule_elements == 100_000
        assert policy.max_rule_string_length == 1_000_000


def test_rule_expansion_limit_defaults_in_profiles() -> None:
    for policy in (SigmaPolicy(), SafePolicy, TrustedPolicy, default_policy):
        assert policy.max_collection_expansion == 500_000
        assert policy.max_condition_nodes == 50_000
        assert policy.max_condition_depth == 50
        assert policy.max_correlation_query_length == 10_000_000
        assert policy.max_modifier_growth == 100_000
        assert policy.max_total_modifier_growth == 1_000_000


def test_output_limit_defaults_in_profiles() -> None:
    for policy in (SigmaPolicy(), SafePolicy, TrustedPolicy, default_policy):
        assert policy.max_query_size == 10_000_000
        assert policy.max_output_size == 100_000_000


@pytest.mark.parametrize("value", [None, 1, 5_000_000])
def test_output_limit_accepts_positive_integers_and_none(value: int | None) -> None:
    policy = SigmaPolicy(max_query_size=value, max_output_size=value)
    assert policy.max_query_size == value
    assert policy.max_output_size == value


@pytest.mark.parametrize("value", [None, 1, 5_000_000])
def test_rule_growth_limit_accepts_positive_integers_and_none(value: int | None) -> None:
    policy = SigmaPolicy(max_rule_elements=value, max_rule_string_length=value)
    assert policy.max_rule_elements == value
    assert policy.max_rule_string_length == value


@pytest.mark.parametrize("value", [None, 1, 5_000_000])
def test_rule_expansion_limit_accepts_positive_integers_and_none(value: int | None) -> None:
    policy = SigmaPolicy(**{name: value for name in RULE_EXPANSION_LIMITS})  # type: ignore[arg-type]
    for name in RULE_EXPANSION_LIMITS:
        assert getattr(policy, name) == value


@pytest.mark.parametrize("value", [0, -1, True, False, 1.5, "10"])
@pytest.mark.parametrize("name", ALL_LIMITS)
def test_limit_rejects_invalid_values(name: str, value: object) -> None:
    with pytest.raises(SigmaPolicyError, match=name):
        SigmaPolicy(**{name: value})  # type: ignore[arg-type]


def test_processing_pipeline_add_keeps_equal_rule_growth_limits() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    policy = SigmaPolicy(max_rule_elements=None, max_rule_string_length=10)
    merged = ProcessingPipeline(policy=policy) + ProcessingPipeline(
        policy=SigmaPolicy(max_rule_elements=None, max_rule_string_length=10)
    )
    assert merged.policy == policy
    assert (ProcessingPipeline(policy=policy) + ProcessingPipeline()).policy == policy


def test_processing_pipeline_add_keeps_equal_rule_expansion_limits() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    policy = SigmaPolicy(max_collection_expansion=None, max_modifier_growth=10)
    merged = ProcessingPipeline(policy=policy) + ProcessingPipeline(
        policy=SigmaPolicy(max_collection_expansion=None, max_modifier_growth=10)
    )
    assert merged.policy == policy
    assert (ProcessingPipeline(policy=policy) + ProcessingPipeline()).policy == policy


@pytest.mark.parametrize(
    "a,b,expected",
    [(None, None, None), (None, 500, 500), (500, None, 500), (100, 500, 100), (500, 100, 100)],
)
def test_stricter_limit(a: int | None, b: int | None, expected: int | None) -> None:
    assert stricter_limit(a, b) == expected


def test_policy_new_fields_keep_positional_arguments() -> None:
    engine = PythonRegexEngine()
    policy = SigmaPolicy(engine, True, ("/x",), True, 1, 2, 3, 4, 5, 6, 7, 8)
    assert policy == SigmaPolicy(
        regex_engine=engine,
        allow_template_vars=True,
        vars_allowed_paths=("/x",),
        allow_external_sources=True,
        max_rule_elements=1,
        max_rule_string_length=2,
        max_collection_expansion=3,
        max_condition_nodes=4,
        max_correlation_query_length=5,
        max_modifier_growth=6,
        max_query_size=7,
        max_output_size=8,
    )
    assert policy.max_condition_depth == 50


def test_policy_limit_fields() -> None:
    assert SigmaPolicy.limit_fields == ALL_LIMITS
    assert len(set(SigmaPolicy.limit_fields)) == 19


@pytest.mark.parametrize(
    "a,b,expected",
    [(None, None, None), (None, 500, 500), (100, None, 100), (100, 500, 100), (7, 7, 7)],
)
@pytest.mark.parametrize("name", ALL_LIMITS)
def test_processing_pipeline_add_uses_stricter_limit(
    name: str, a: int | None, b: int | None, expected: int | None
) -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(policy=SigmaPolicy(**{name: a}))  # type: ignore[arg-type]
    p2 = ProcessingPipeline(policy=SigmaPolicy(**{name: b}))  # type: ignore[arg-type]
    for merged in (p1 + p2, p2 + p1):  # independent of the order
        assert getattr(merged.policy, name) == expected
        for other in set(ALL_LIMITS) - {name}:  # other limits keep their defaults
            assert getattr(merged.policy, other) == getattr(SigmaPolicy(), other)


def test_processing_pipeline_add_stricter_limits_are_independent() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(policy=SigmaPolicy(max_rule_elements=10, max_rule_string_length=None))
    p2 = ProcessingPipeline(policy=SigmaPolicy(max_rule_elements=None, max_rule_string_length=20))
    for merged in (p1 + p2, p2 + p1):
        assert merged.policy == SigmaPolicy(max_rule_elements=10, max_rule_string_length=20)
        assert merged.policy.regex_engine == p1.policy.regex_engine  # type: ignore[union-attr]


def test_processing_pipeline_add_stricter_rule_expansion_limits_are_independent() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(
        policy=SigmaPolicy(
            max_collection_expansion=10,
            max_condition_nodes=None,
            max_correlation_query_length=30,
            max_modifier_growth=None,
        )
    )
    p2 = ProcessingPipeline(
        policy=SigmaPolicy(
            max_collection_expansion=None,
            max_condition_nodes=20,
            max_correlation_query_length=40,
            max_modifier_growth=50,
        )
    )
    expected = SigmaPolicy(
        max_collection_expansion=10,
        max_condition_nodes=20,
        max_correlation_query_length=30,
        max_modifier_growth=50,
    )
    for merged in (p1 + p2, p2 + p1):
        assert merged.policy == expected


def test_processing_pipeline_add_stricter_limits_of_all_groups_are_independent() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(
        policy=SigmaPolicy(
            max_rule_elements=10,
            max_rule_string_length=None,
            max_collection_expansion=None,
            max_condition_nodes=30,
            max_correlation_query_length=40,
            max_modifier_growth=None,
        )
    )
    p2 = ProcessingPipeline(
        policy=SigmaPolicy(
            max_rule_elements=None,
            max_rule_string_length=20,
            max_collection_expansion=50,
            max_condition_nodes=300,
            max_correlation_query_length=None,
            max_modifier_growth=60,
        )
    )
    expected = SigmaPolicy(
        max_rule_elements=10,
        max_rule_string_length=20,
        max_collection_expansion=50,
        max_condition_nodes=30,
        max_correlation_query_length=40,
        max_modifier_growth=60,
    )
    for merged in (p1 + p2, p2 + p1):
        assert merged.policy == expected


def test_processing_pipeline_add_stricter_output_limits_are_independent() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(policy=SigmaPolicy(max_query_size=100, max_output_size=5000))
    p2 = ProcessingPipeline(policy=SigmaPolicy(max_query_size=500, max_output_size=None))
    expected = SigmaPolicy(max_query_size=100, max_output_size=5000)
    for merged in (p1 + p2, p2 + p1):
        assert merged.policy == expected


def test_processing_pipeline_add_stricter_limit_with_one_policy_none() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    policy = SigmaPolicy(max_condition_nodes=10)
    assert (ProcessingPipeline(policy=policy) + ProcessingPipeline()).policy == policy
    assert (ProcessingPipeline() + ProcessingPipeline(policy=policy)).policy == policy


def test_processing_pipeline_add_stricter_limit_with_vars_allowed_paths() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(
        policy=SigmaPolicy(max_rule_elements=10, max_condition_nodes=10, vars_allowed_paths=("/a",))
    )
    p2 = ProcessingPipeline(
        policy=SigmaPolicy(max_rule_elements=20, max_condition_nodes=20, vars_allowed_paths=("/b",))
    )
    merged = (p1 + p2).policy
    assert merged is not None
    assert merged.max_rule_elements == 10
    assert merged.max_condition_nodes == 10
    assert merged.vars_allowed_paths == ("/a", "/b")


def test_processing_pipeline_add_does_not_change_operand_policies() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    policy1 = SigmaPolicy(max_modifier_growth=10)
    policy2 = SigmaPolicy(max_modifier_growth=20)
    _ = ProcessingPipeline(policy=policy1) + ProcessingPipeline(policy=policy2)
    assert policy1.max_modifier_growth == 10
    assert policy2.max_modifier_growth == 20


def test_processing_pipeline_add_other_policy_differences_still_raise_with_limits() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    with pytest.raises(SigmaPolicyError):
        ProcessingPipeline(
            policy=SigmaPolicy(allow_external_sources=True, max_rule_elements=10)
        ) + ProcessingPipeline(policy=SigmaPolicy(max_rule_elements=20))
    with pytest.raises(SigmaPolicyError):
        ProcessingPipeline(
            policy=SigmaPolicy(allow_external_sources=True, max_condition_nodes=10)
        ) + ProcessingPipeline(policy=SigmaPolicy(max_condition_nodes=20))
    with pytest.raises(SigmaPolicyError):
        _ = ProcessingPipeline(policy=TrustedPolicy) + ProcessingPipeline(
            policy=SigmaPolicy(max_rule_elements=20)
        )
    with pytest.raises(SigmaPolicyError):
        _ = ProcessingPipeline(policy=TrustedPolicy) + ProcessingPipeline(
            policy=SigmaPolicy(max_condition_nodes=20)
        )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"allow_template_vars": True},
        {"allow_external_sources": True},
        {"regex_engine": PythonRegexEngine()},
    ],
)
def test_processing_pipeline_add_other_policy_differences_still_raise_with_output_limits(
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


# Limits of the RE2 regex engine on pattern length and compile memory.

_LOAD_REGEX_RULE = """
import resource

limit = 512 * 1024 * 1024
resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

import sys
from sigma.exceptions import SigmaRegularExpressionError
from sigma.rule import SigmaRule

pattern = sys.argv[1] * int(sys.argv[2])
try:
    SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {"sel": {"field|re": pattern}, "condition": "sel"},
        }
    )
except SigmaRegularExpressionError as error:
    print(f"{type(error).__name__}: {error}")
else:
    print("loaded")
"""


def _load_regex_rule_in_child(unit: str, count: int) -> str:
    """
    Load a rule whose |re value is *unit* repeated *count* times in a child process limited to
    512 MiB of address space and 20 seconds, and return what the child printed.
    """
    import subprocess
    import sys

    pytest.importorskip("resource")
    result = subprocess.run(
        [sys.executable, "-c", _LOAD_REGEX_RULE, unit, str(count)],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_re2_engine_limits_compile_time_of_counted_repetitions() -> None:
    pattern = "a{1,1000}" * 300
    assert _load_regex_rule_in_child("a{1,1000}", 300) == (
        f"SigmaRegularExpressionError: Regular expression '{pattern}' is invalid: pattern needs "
        "more memory to compile than the limit of 524288 bytes (max_mem)\n"
    )


def test_re2_engine_limits_pattern_length_before_compiling() -> None:
    pattern = "a{1,1000}" * 6000
    assert _load_regex_rule_in_child("a{1,1000}", 6000) == (
        f"SigmaRegularExpressionError: Regular expression '{pattern}' is invalid: pattern is "
        "54000 characters long, longer than the limit of 4096 characters (max_pattern_length)\n"
    )


def test_re2_engine_default_limits() -> None:
    engine = RE2RegexEngine()
    assert (engine.max_mem, engine.max_pattern_length) == (512 * 1024, 4096)


@pytest.mark.parametrize("pattern", [".{1000,}", r"\p{Lu}{3,30}"])
def test_re2_engine_compiles_common_patterns_at_default_limits(pattern: str) -> None:
    assert RE2RegexEngine().compile(pattern).search("ABC" * 400)


@pytest.mark.parametrize(
    "pattern,flags",
    [("a" * 4096, 0), ("a" * 4092, re.IGNORECASE), ("a" * 4091, re.IGNORECASE | re.DOTALL)],
)
def test_re2_engine_compiles_pattern_of_maximum_length(pattern: str, flags: int) -> None:
    assert RE2RegexEngine().compile(pattern, flags).fullmatch("a" * len(pattern))


@pytest.mark.parametrize(
    "pattern,flags",
    [("a" * 4097, 0), ("a" * 4093, re.IGNORECASE), ("a" * 4092, re.IGNORECASE | re.DOTALL)],
)
def test_re2_engine_rejects_pattern_over_maximum_length(pattern: str, flags: int) -> None:
    engine = RE2RegexEngine()
    with pytest.raises(engine.error) as excinfo:
        engine.compile(pattern, flags)
    assert excinfo.value.args == (
        "pattern is 4097 characters long, longer than the limit of 4096 characters "
        "(max_pattern_length)",
    )


def test_re2_engine_rejects_pattern_over_memory_budget() -> None:
    engine = RE2RegexEngine(max_mem=16 * 1024)
    with pytest.raises(engine.error) as excinfo:
        engine.compile("a{1,1000}")
    assert excinfo.value.args == (
        "pattern needs more memory to compile than the limit of 16384 bytes (max_mem)",
    )
    assert excinfo.value.__cause__ is not None  # RE2's own error stays chained


def test_re2_engine_keeps_other_errors() -> None:
    engine = RE2RegexEngine()
    with pytest.raises(engine.error) as excinfo:
        engine.compile("(")
    assert excinfo.value.args == (b"missing ): (",)


def test_re2_engine_higher_limits_compile_larger_pattern() -> None:
    engine = RE2RegexEngine(max_mem=8 * 1024 * 1024, max_pattern_length=5000)
    assert engine.compile("a{1,1000}" * 2 + "b" * 4900).search("a" * 1500 + "b" * 4900)


@pytest.mark.parametrize(
    "name,minimum,exponent,value",
    [
        (name, minimum, exponent, value)
        for name, minimum, exponent in [("max_mem", 4096, 62), ("max_pattern_length", 1, 63)]
        for value in [0, -1, 2**exponent, 2**63, True, 1.5, "1", None]
    ],
)
def test_re2_engine_rejects_invalid_limit(
    name: str, minimum: int, exponent: int, value: object
) -> None:
    with pytest.raises(SigmaPolicyError) as excinfo:
        RE2RegexEngine(**{name: value})  # type: ignore[arg-type]
    assert str(excinfo.value) == (
        f"RE2RegexEngine setting {name} must be an integer of at least {minimum} and less than "
        f"2**{exponent}."
    )


@pytest.mark.parametrize("value", [1, 2, 700, 4095])
def test_re2_engine_rejects_max_mem_below_minimum(value: int) -> None:
    # RE2 gives two thirds of max_mem to the compiler: for 1 that is 0 bytes, which RE2 treats
    # as no budget, and from 2 to about 850 not even ".*" compiles.
    with pytest.raises(SigmaPolicyError) as excinfo:
        RE2RegexEngine(max_mem=value)
    assert str(excinfo.value) == (
        "RE2RegexEngine setting max_mem must be an integer of at least 4096 and less than 2**62."
    )


@pytest.mark.parametrize(
    "pattern,flags,text",
    [
        (".*", 0, "anything"),
        (".*", re.IGNORECASE | re.DOTALL, "any\nthing"),
        ("[0-9a-f]{32}", 0, "d41d8cd98f00b204e9800998ecf8427e"),
        (r"^[A-Za-z0-9+/]{20,}={0,2}$", 0, "QUJDREVGR0hJSktMTU5PUFFSU1RV"),
    ],
)
def test_re2_engine_compiles_short_patterns_at_minimum_max_mem(
    pattern: str, flags: int, text: str
) -> None:
    assert RE2RegexEngine(max_mem=4096).compile(pattern, flags).fullmatch(text)


def test_re2_engine_minimum_max_mem_is_a_budget() -> None:
    engine = RE2RegexEngine(max_mem=4096)
    with pytest.raises(engine.error) as excinfo:
        engine.compile("a{1,1000}")
    assert excinfo.value.args == (
        "pattern needs more memory to compile than the limit of 4096 bytes (max_mem)",
    )


def test_re2_engine_accepts_largest_limits() -> None:
    engine = RE2RegexEngine(max_mem=2**62 - 1, max_pattern_length=2**63 - 1)
    assert engine.compile("a{1,1000}").fullmatch("a" * 1000)


@pytest.mark.parametrize("max_mem", [2**62 - 1, 2**62, 2**63 - 1])
def test_re2_engine_accepted_max_mem_is_a_budget(max_mem: int) -> None:
    # 150,000 instructions: more than the fixed number of about 100,000 that RE2 allows when it
    # has no budget, which it falls back to from max_mem=2**62 on, and more than 512 KiB allow.
    pattern = "a{1000}" * 150
    default_engine = RE2RegexEngine()
    with pytest.raises(default_engine.error):
        default_engine.compile(pattern)
    try:
        engine = RE2RegexEngine(max_mem=max_mem)
    except SigmaPolicyError:
        assert max_mem >= 2**62  # rejected rather than given RE2's fixed limit
    else:
        assert engine.compile(pattern).fullmatch("a" * 150_000)


def test_re2_engine_equality_includes_limits() -> None:
    assert RE2RegexEngine() == RE2RegexEngine(max_mem=512 * 1024, max_pattern_length=4096)
    assert hash(RE2RegexEngine()) == hash(RE2RegexEngine(512 * 1024, 4096))
    assert RE2RegexEngine(max_mem=8192) != RE2RegexEngine()
    assert RE2RegexEngine(max_pattern_length=100) != RE2RegexEngine()
    assert RE2RegexEngine(max_mem=8192) != RE2RegexEngine(max_pattern_length=8192)
    assert RE2RegexEngine() != PythonRegexEngine()
    engines = {RE2RegexEngine(), RE2RegexEngine(), RE2RegexEngine(max_mem=8192)}
    assert engines == {RE2RegexEngine(), RE2RegexEngine(max_mem=8192)}
    assert SafePolicy == SigmaPolicy()


def test_processing_pipeline_add_rejects_different_re2_limits() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(policy=SigmaPolicy(regex_engine=RE2RegexEngine(max_mem=8192)))
    p2 = ProcessingPipeline(policy=SigmaPolicy(regex_engine=RE2RegexEngine()))
    with pytest.raises(SigmaPolicyError) as excinfo:
        p1 + p2
    assert str(excinfo.value) == (
        "Processing pipelines with different SigmaPolicy objects can't be merged."
    )


def test_processing_pipeline_add_merges_equal_re2_limits() -> None:
    from sigma.processing.pipeline import ProcessingPipeline

    p1 = ProcessingPipeline(policy=SigmaPolicy(regex_engine=RE2RegexEngine(max_mem=8192)))
    p2 = ProcessingPipeline(policy=SigmaPolicy(regex_engine=RE2RegexEngine(max_mem=8192)))
    assert (p1 + p2).policy == SigmaPolicy(regex_engine=RE2RegexEngine(max_mem=8192))


def test_re2_engine_rejected_pattern_writes_nothing_to_stderr(
    capfd: pytest.CaptureFixture[str],
) -> None:
    # A thousand Unicode letters need far more than 512 KiB, and more than RE2's own default of
    # 8 MiB too, so RE2 rejects the first pattern quickly even without the engine's budget.
    engine = RE2RegexEngine()
    for pattern in (r"\pL{1000}", "a" * 5000):
        with pytest.raises(engine.error):
            engine.compile(pattern)
    assert capfd.readouterr() == ("", "")


def test_re2_engine_search_over_memory_budget_writes_nothing_to_stderr(
    capfd: pytest.CaptureFixture[str],
) -> None:
    import random

    # The fast matching method (a DFA, a table of states built while searching) of this pattern
    # needs about 2**21 states, far more than fit into the budget, so RE2 runs out of memory for
    # it during the search and falls back to a slower method.
    pattern = RE2RegexEngine().compile("[ab]*a[ab]{20}")
    rng = random.Random(1)
    text = "".join(rng.choice("ab") for _ in range(200_000))
    assert pattern.search(text)
    assert capfd.readouterr() == ("", "")
