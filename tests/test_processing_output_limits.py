"""Policy-level size limits of query postprocessing, finalizer and placeholder expression output."""

import tracemalloc

import pytest

from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaConfigurationError, SigmaTransformationError
from sigma.policy import SigmaPolicy
from sigma.processing.pipeline import ProcessingPipeline

# All limits default to 10 MB per query and 100 MB per finalized output. The sizes below are chosen
# so that the unbounded behaviour produces some tens of megabytes, which is above the limit but
# still harmless for the test process.


@pytest.fixture
def rule_collection():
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


def convert(pipeline: ProcessingPipeline, rule_collection):
    return TextQueryTestBackend(pipeline).convert(rule_collection)


def postprocessing_pipeline(item: str, count: int = 1) -> str:
    return "postprocessing:\n" + item * count


def test_chained_simple_template_output_limited(rule_collection):
    pipeline = ProcessingPipeline.from_yaml(
        postprocessing_pipeline("  - type: simple_template\n    template: '{query}{query}'\n", 22)
    )
    with pytest.raises(SigmaTransformationError, match="size limit"):
        convert(pipeline, rule_collection)


def test_simple_template_repeated_field_output_limited(rule_collection):
    # One item repeating the query many times on an input just below the limit.
    pipeline = ProcessingPipeline.from_yaml(
        postprocessing_pipeline(
            "  - type: simple_template\n    template: '{query:>1000}'\n"
            + "  - type: simple_template\n    template: '"
            + "{query}" * 30
            + "'\n"
        ),
        policy=SigmaPolicy(max_query_size=10_000),
    )
    with pytest.raises(SigmaTransformationError, match="size limit"):
        convert(pipeline, rule_collection)


def test_chained_json_postprocessing_output_limited(rule_collection):
    pipeline = ProcessingPipeline.from_yaml(
        postprocessing_pipeline(
            '  - type: json\n    json_template: \'["%QUERY%","%QUERY%","%QUERY%","%QUERY%"]\'\n',
            8,
        )
    )
    with pytest.raises(SigmaTransformationError, match="size limit"):
        convert(pipeline, rule_collection)


def test_chained_replace_output_limited(rule_collection):
    pipeline = ProcessingPipeline.from_yaml(
        postprocessing_pipeline(
            "  - type: replace\n    pattern: '(?s)(.+)'\n    replacement: '\\1\\1'\n", 22
        )
    )
    with pytest.raises(SigmaTransformationError, match="size limit"):
        convert(pipeline, rule_collection)


def test_replace_stops_before_building_oversized_output(rule_collection):
    # The second item would multiply a query of 1 MB by 20. The size limit must stop it while
    # replacing and not only after the whole output was built.
    pipeline = ProcessingPipeline.from_yaml(
        postprocessing_pipeline(
            "  - type: embed\n    prefix: '" + "B" * 1_000_000 + "'\n"
            "  - type: replace\n    pattern: 'B{1000}'\n    replacement: '" + "A" * 20_000 + "'\n"
        ),
        # The pattern of 1,000 characters on a query of 1 MB would exceed the default of the
        # regular expression budget, which is not what this test is about.
        policy=SigmaPolicy(max_query_size=2_000_000, max_regex_work=None),
    )
    tracemalloc.start()
    try:
        with pytest.raises(SigmaTransformationError, match="size limit"):
            convert(pipeline, rule_collection)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 10_000_000


def test_replace_backreferences(rule_collection):
    pipeline = ProcessingPipeline.from_yaml(
        postprocessing_pipeline(
            "  - type: replace\n    pattern: '^(\\w+)=(.*)$'\n    replacement: '\\2 in \\1'\n"
        )
    )
    assert convert(pipeline, rule_collection) == ['"value" in mappedA']


def test_query_size_limit_configurable(rule_collection):
    item = "  - type: simple_template\n    template: '{query}{query}'\n"
    pipeline = ProcessingPipeline.from_yaml(
        postprocessing_pipeline(item, 4), policy=SigmaPolicy(max_query_size=100)
    )
    with pytest.raises(SigmaTransformationError, match="size limit"):
        convert(pipeline, rule_collection)
    pipeline = ProcessingPipeline.from_yaml(
        postprocessing_pipeline(item, 4), policy=SigmaPolicy(max_query_size=None)
    )
    assert convert(pipeline, rule_collection) == ['mappedA="value"' * 16]


def test_nested_postprocessing_uses_pipeline_limit(rule_collection):
    pipeline = ProcessingPipeline.from_yaml(
        "postprocessing:\n  - type: nest\n    items:\n"
        + "      - type: simple_template\n        template: '{query}{query}'\n" * 4,
        policy=SigmaPolicy(max_query_size=100),
    )
    with pytest.raises(SigmaTransformationError, match="size limit"):
        convert(pipeline, rule_collection)


def test_concat_finalizer_on_string_output(rule_collection):
    pipeline = ProcessingPipeline.from_yaml("""
finalizers:
  - type: concat
    separator: '|'
  - type: concat
    separator: 'XXXXXXXXXX'
    prefix: '<'
    suffix: '>'
""")
    backend = TextQueryTestBackend(pipeline)
    assert backend.convert(rule_collection) == '<mappedA="value">'


def test_chained_json_finalizer_output_limited(rule_collection):
    pipeline = ProcessingPipeline.from_yaml(
        "finalizers:\n  - type: concat\n    prefix: '"
        + "\\" * 200_000
        + "'\n"
        + "  - type: json\n" * 8,
        policy=SigmaPolicy(max_output_size=5_000_000),
    )
    with pytest.raises(SigmaTransformationError, match="size limit"):
        convert(pipeline, rule_collection)


@pytest.mark.parametrize("indent", [10_000_000, -1, "x" * 1000, 1.5, True])
def test_json_finalizer_indent_limited(indent):
    with pytest.raises(SigmaConfigurationError, match="indent"):
        ProcessingPipeline.from_dict({"finalizers": [{"type": "json", "indent": indent}]})


@pytest.mark.parametrize("indent", [None, 0, 2, 4, "\t"])
def test_json_finalizer_indent_allowed(indent, rule_collection):
    pipeline = ProcessingPipeline.from_dict({"finalizers": [{"type": "json", "indent": indent}]})
    assert "mappedA" in convert(pipeline, rule_collection)


def query_expression_pipeline(expression: str) -> str:
    return f"""
transformations:
  - type: add_condition
    conditions:
      'fieldB|expand': '%placeholder%'
  - type: query_expression_placeholders
    expression: '{expression}'
"""


@pytest.mark.parametrize(
    "expression", ["{id:>20000000}", "{field:x<20000000}", "{id:>{id}}", "{id!r:^20000000}"]
)
def test_query_expression_format_width_limited(expression, rule_collection):
    pipeline = ProcessingPipeline.from_yaml(
        query_expression_pipeline(expression) + "    mapping:\n      placeholder: '20000000'\n"
    )
    with pytest.raises(SigmaConfigurationError, match="size limit"):
        convert(pipeline, rule_collection)


def test_query_expression_legitimate_usage(rule_collection):
    pipeline = ProcessingPipeline.from_yaml(query_expression_pipeline("{field} in list({id:>4})"))
    assert convert(pipeline, rule_collection) == ['fieldB in list(placeholder) and mappedA="value"']


# Jinja templates: with the policy-level limits alone the *result* of a template is checked after it
# was rendered. The memory used while rendering is not limited (see docs/guides/sigma_policy.rst).


def test_jinja_postprocessing_template_output_rejected_after_rendering(rule_collection):
    pipeline = ProcessingPipeline.from_dict(
        {"postprocessing": [{"type": "template", "template": "{{ query.ljust(5000000) }}"}]},
        policy=SigmaPolicy(max_query_size=1_000_000, allow_jinja_templates=True),
    )
    with pytest.raises(SigmaTransformationError, match="size limit"):
        convert(pipeline, rule_collection)


def test_jinja_postprocessing_template_output_within_limit(rule_collection):
    pipeline = ProcessingPipeline.from_dict(
        {"postprocessing": [{"type": "template", "template": "{{ query.ljust(100) }}|"}]},
        policy=SigmaPolicy(max_query_size=1_000, allow_jinja_templates=True),
    )
    assert convert(pipeline, rule_collection) == ['mappedA="value"' + " " * 85 + "|"]


def test_jinja_finalizer_template_output_rejected_after_rendering(rule_collection):
    pipeline = ProcessingPipeline.from_dict(
        {"finalizers": [{"type": "template", "template": "{{ queries[0].ljust(200000000) }}"}]},
        policy=SigmaPolicy(allow_jinja_templates=True),
    )
    with pytest.raises(SigmaTransformationError, match="size limit"):
        convert(pipeline, rule_collection)


def test_jinja_template_from_file_output_rejected_after_rendering(tmp_path, rule_collection):
    (tmp_path / "large.j2").write_text("{{ query.ljust(20000000) }}")
    pipeline = ProcessingPipeline.from_yaml(
        f"postprocessing:\n  - type: template\n    template: large.j2\n    path: '{tmp_path}'\n",
        source_path=str(tmp_path / "pipeline.yml"),
        policy=SigmaPolicy(allow_jinja_templates=True),
    )
    with pytest.raises(SigmaTransformationError, match="size limit"):
        convert(pipeline, rule_collection)
