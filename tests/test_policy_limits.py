"""Tests that limits outside of the rule growth and output limits are read from the policy."""

from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import (
    SigmaConfigurationError,
    SigmaError,
    SigmaModifiedError,
    SigmaValueError,
)
from sigma.policy import SigmaPolicy
from sigma.processing.finalization import JSONFinalizer
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    QueryExpressionPlaceholderTransformation,
    ValueListPlaceholderTransformation,
)
from sigma.processing.transformations.external import (
    CommandPlaceholderTransformation,
    HTTPPlaceholderTransformation,
)
from sigma.rule import SigmaRule
from sigma.rule.base import check_alias_expansion
from sigma.types import SigmaString


def rule(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "title": "Test",
        "logsource": {"category": "test"},
        "detection": {"sel": item, "condition": "sel"},
    }


def convert(pipeline: ProcessingPipeline, item: dict[str, Any]) -> Any:
    return TextQueryTestBackend(pipeline).convert(SigmaCollection.from_dicts([rule(item)]))


def test_alias_expansion_chars_per_node() -> None:
    aliased = ["x" * 1000] * 100  # every use counts as 1 node and 10 nodes for the characters

    def check(chars: int | None) -> None:
        check_alias_expansion(
            aliased,
            policy=SigmaPolicy(max_alias_expansion=500, alias_expansion_chars_per_node=chars),
        )

    with pytest.raises(SigmaError, match="YAML aliases expand to too many nodes"):
        check(100)
    check(1000)
    check(None)


def test_max_placeholder_expansions() -> None:
    def run(limit: int | None, modifier: str = "") -> Any:
        pipeline = ProcessingPipeline(
            items=[ProcessingItem(ValueListPlaceholderTransformation())],
            vars={"a": [str(i) for i in range(30)], "b": [str(i) for i in range(10)]},
            policy=SigmaPolicy(max_placeholder_expansions=limit),
        )
        return convert(pipeline, {f"field{modifier}|expand": "%a%-%b%"})

    for modifier in ("", "|re"):
        assert run(300, modifier)[0].count("29-9") == 1
        assert run(None, modifier)[0].count("29-9") == 1
        with pytest.raises(SigmaValueError, match="exceeds maximum of 299 items"):
            run(299, modifier)


def test_max_placeholder_expansions_default_without_policy() -> None:
    string = SigmaString("%a%").insert_placeholders()
    assert len(string.replace_placeholders(lambda p: iter(["x"] * 200))) == 200
    with pytest.raises(SigmaValueError, match="exceeds maximum of 200 items"):
        string.replace_placeholders(lambda p: iter(["x"] * 201))
    assert (
        len(string.replace_placeholders(lambda p: iter(["x"] * 201), limit_expansions=False)) == 201
    )


def test_max_windash_dashes() -> None:
    def load(dashes: int, limit: int | None) -> int:
        value = " ".join(f"-{chr(ord('a') + i)}" for i in range(dashes))
        sigma_rule = SigmaRule.from_dict(
            rule({"field|windash": value}), policy=SigmaPolicy(max_windash_dashes=limit)
        )
        (expansion,) = sigma_rule.detection.detections["sel"].detection_items[0].value
        return len(expansion.values)

    assert load(1, 1) == 5
    assert load(4, 4) == 625  # more than max_placeholder_expansions
    assert load(4, None) == 625
    with pytest.raises(SigmaModifiedError, match="at most 1 dash occurrences"):
        load(2, 1)
    with pytest.raises(SigmaModifiedError, match="at most 3 dash occurrences"):
        load(4, 3)


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("indent", [20, " " * 20])
def test_max_json_indent(indent: int | str, nested: bool) -> None:
    finalizer: dict[str, Any] = {"type": "json", "indent": indent}
    if nested:
        finalizer = {"type": "nested", "finalizers": [finalizer]}
    definition = {"finalizers": [finalizer]}
    for limit in (20, None):
        pipeline = ProcessingPipeline.from_dict(definition, SigmaPolicy(max_json_indent=limit))
        assert "\n" + " " * 20 + '"' in convert(pipeline, {"field": "x"})
    for policy in (None, SigmaPolicy(max_json_indent=19)):  # rejected when it is loaded
        with pytest.raises(SigmaConfigurationError, match="max_json_indent"):
            ProcessingPipeline.from_dict(definition, policy)


def test_max_json_indent_of_finalizer_created_in_python() -> None:
    with pytest.raises(SigmaConfigurationError, match="max_json_indent"):
        JSONFinalizer(indent=17).apply(["x"])


def test_max_format_spec_number_simple_template() -> None:
    definition = {"postprocessing": [{"type": "simple_template", "template": "{query:>1500}"}]}

    def run(policy: SigmaPolicy | None) -> Any:
        return convert(ProcessingPipeline.from_dict(definition, policy), {"field": "x"})

    assert len(run(SigmaPolicy(max_format_spec_number=1500))[0]) == 1500
    assert len(run(SigmaPolicy(max_format_spec_number=None))[0]) == 1500
    with pytest.raises(SigmaConfigurationError, match="exceeds the allowed size limit of 1000"):
        run(None)


@pytest.mark.parametrize("item", [{"field|expand": "%a%"}, {"|expand": "%a%"}])
def test_max_format_spec_number_query_expression(item: dict[str, Any]) -> None:
    def run(limit: int | None) -> Any:
        transformation = QueryExpressionPlaceholderTransformation(expression="{id:>1500}")
        return convert(
            ProcessingPipeline(
                items=[ProcessingItem(transformation)],
                policy=SigmaPolicy(max_format_spec_number=limit),
            ),
            item,
        )

    assert " " * 1499 + "a" in run(1500)[0]
    assert " " * 1499 + "a" in run(None)[0]
    with pytest.raises(SigmaConfigurationError, match="exceeds the allowed size limit of 1000"):
        run(1000)


def external_policy(limit: int | None) -> SigmaPolicy:
    return SigmaPolicy(allow_external_sources=True, max_external_response_size=limit)


def http_values(policy: SigmaPolicy, max_body_size: int | None = None) -> list[str]:
    response = MagicMock()
    response.__enter__.return_value = response
    response.iter_content.return_value = [b"x" * 50] * 4
    response.headers = {}
    with patch("requests.request", return_value=response):
        return HTTPPlaceholderTransformation(
            url="http://example.com/", policy=policy, max_body_size=max_body_size
        )._get_values()


def command_values(policy: SigmaPolicy, max_stdout: int | None = None) -> list[str]:
    result = MagicMock(returncode=0, stdout="x" * 200)
    with patch("subprocess.run", return_value=result):
        return CommandPlaceholderTransformation(
            cmd="test", policy=policy, max_stdout=max_stdout
        )._get_values()


@pytest.mark.parametrize("get_values", [http_values, command_values])
def test_max_external_response_size(get_values: Any) -> None:
    expected = ["x" * 200]
    assert get_values(external_policy(200)) == expected
    assert get_values(external_policy(None)) == expected
    with pytest.raises(SigmaValueError, match=r"\(199 bytes\)"):
        get_values(external_policy(199))
    # The parameter of the transformation replaces the limit of the policy.
    assert get_values(external_policy(10), 200) == expected
    with pytest.raises(SigmaValueError, match=r"\(100 bytes\)"):
        get_values(external_policy(200), 100)


def regex_pipeline(limit: int | None, items: list[dict[str, Any]]) -> ProcessingPipeline:
    return ProcessingPipeline.from_dict(
        {"transformations": items}, policy=SigmaPolicy(max_regex_work=limit)
    )


def work(pattern: str, string: str, min_size: int = 1) -> int:
    """Work of one search of the string with the pattern."""
    from sigma.policy import default_policy
    from sigma.processing.regex import regex_work

    return regex_work(default_policy.regex_engine.compile(pattern), string, min_size)


REPLACE = {"type": "replace_string", "regex": "b", "replacement": "c"}
REPLACE_WORK = work("b", "a" * 100, 250)


def test_regex_work() -> None:
    assert REPLACE_WORK == 100 * 250
    assert work("b", "a" * 100) < REPLACE_WORK
    assert work("b[bc]{500}d", "a" * 100) > REPLACE_WORK
    assert work("b", "") == 0


@pytest.mark.parametrize(
    "item,single_work",
    [
        (REPLACE, REPLACE_WORK),
        ({**REPLACE, "skip_special": True}, 2 * work("b", "a" * 100)),
        ({"type": "extract_fields", "regex": "(?P<name>b)"}, work("(?P<name>b)", "a" * 100)),
        (
            {
                "type": "case",
                "detection_item_conditions": [
                    {"type": "match_string", "cond": "any", "pattern": "b"}
                ],
            },
            work("b", "a" * 100),
        ),
        ({"type": "nest", "items": [REPLACE]}, REPLACE_WORK),
        ({"type": "nest", "items": [{"type": "nest", "items": [REPLACE]}]}, REPLACE_WORK),
    ],
    ids=["replace", "replace_skip_special", "extract_fields", "match_string", "nest", "nest_nest"],
)
def test_max_regex_work(item: dict[str, Any], single_work: int) -> None:
    value = {"field": "a" * 100}
    # Three items search the value three times, which exceeds a limit that allows two searches.
    with pytest.raises(SigmaError, match="max_regex_work"):
        convert(regex_pipeline(single_work * 2, [item] * 3), value)
    convert(regex_pipeline(single_work * 3, [item] * 3), value)
    convert(regex_pipeline(None, [item] * 3), value)


def test_max_regex_work_include_fields() -> None:
    item = {
        "type": "field_name_prefix",
        "prefix": "p_",
        "field_name_conditions": [{"type": "include_fields", "fields": ["b"], "mode": "re"}],
    }
    with pytest.raises(SigmaError, match="max_regex_work"):
        convert(regex_pipeline(50, [item]), {"a" * 100: "value"})
    convert(regex_pipeline(500_000, [item]), {"a" * 100: "value"})


def test_max_regex_work_counts_pattern_size() -> None:
    large = {**REPLACE, "regex": "b[bc]{500}d"}
    value = {"field": "a" * 100}
    convert(regex_pipeline(REPLACE_WORK, [REPLACE]), value)
    with pytest.raises(SigmaError, match="max_regex_work"):
        convert(regex_pipeline(REPLACE_WORK, [large]), value)


def test_max_regex_work_is_reset_for_each_rule() -> None:
    pipeline = regex_pipeline(REPLACE_WORK, [REPLACE])
    rules = SigmaCollection.from_dicts([rule({"field": "a" * 100}) for _ in range(10)])
    assert len(TextQueryTestBackend(pipeline).convert(rules)) == 10


def test_max_regex_work_postprocessing() -> None:
    def pipeline(limit: int | None, nested: bool = False) -> ProcessingPipeline:
        item: dict[str, Any] = {"type": "replace", "pattern": "b", "replacement": "c"}
        if nested:
            item = {"type": "nest", "items": [item]}
        return ProcessingPipeline.from_dict(
            {"postprocessing": [item] * 3}, policy=SigmaPolicy(max_regex_work=limit)
        )

    sigma_rule = SigmaRule.from_dict(rule({"field": "value"}))
    query = "a" * 100
    single_work = work("b", query)
    for nested in (False, True):
        with pytest.raises(SigmaError, match="max_regex_work"):
            pipeline(single_work * 2, nested).postprocess_query(sigma_rule, query)
        limited = pipeline(single_work * 3, nested)
        # The work is counted per rule, also if the pipeline wasn't applied to the rule before.
        for _ in range(3):
            other_rule = SigmaRule.from_dict(rule({"field": "value"}))
            assert limited.postprocess_query(other_rule, query) == query
        with pytest.raises(SigmaError, match="max_regex_work"):
            limited.postprocess_query(other_rule, query)
        assert pipeline(None, nested).postprocess_query(sigma_rule, query) == query


def test_regex_work_without_pipeline() -> None:
    """A transformation that isn't part of a pipeline has no budget."""
    from sigma.processing.transformations import ReplaceStringTransformation

    transformation = ReplaceStringTransformation("b", "c")
    assert transformation.apply_value("field", SigmaString("a" * 100)) == SigmaString("a" * 100)
