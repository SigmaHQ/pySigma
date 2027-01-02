import pytest
import os
from copy import deepcopy
from sigma.exceptions import SigmaConfigurationError, SigmaSecurityError, SigmaTransformationError
from sigma.policy import SigmaPolicy
from sigma.policy.regex_engine import RE2RegexEngine
from sigma.processing.finalization import (
    ConcatenateQueriesFinalizer,
    NestedFinalizer,
    TemplateFinalizer,
)
from .test_processing_transformations import dummy_pipeline, sigma_rule

_ALLOW_VARS_POLICY = SigmaPolicy(
    regex_engine=RE2RegexEngine(), allow_template_vars=True, allow_jinja_templates=True
)


def test_finalization_multiple_pipeline_set(dummy_pipeline):
    finalizer = ConcatenateQueriesFinalizer()
    finalizer.set_pipeline(dummy_pipeline)
    with pytest.raises(SigmaTransformationError, match="Pipeline.*already set"):
        finalizer.set_pipeline(dummy_pipeline)


def test_concatenate_queries_tranformation(dummy_pipeline):
    transformation = ConcatenateQueriesFinalizer(separator="', '", prefix="('", suffix="')")
    transformation.set_pipeline(dummy_pipeline)
    assert (
        transformation.apply(['field1="value1"', 'field2="value2"'])
        == """('field1="value1"', 'field2="value2"')"""
    )


def test_template_transformation(dummy_pipeline):
    dummy_pipeline.state["setting"] = "value"
    transformation = TemplateFinalizer("""
[config]
setting = {{ pipeline.state.setting }}

[queries]{% for query in queries %}
query{{ loop.index }} = {{ query }}{% endfor %}
""")
    transformation.set_pipeline(dummy_pipeline)
    assert (
        transformation.apply(
            [
                "fieldA=val1",
                "fieldB=val2",
                "fieldC=val3",
            ],
        )
        == """
[config]
setting = value

[queries]
query1 = fieldA=val1
query2 = fieldB=val2
query3 = fieldC=val3"""
    )


def test_template_transformation_from_file(dummy_pipeline):
    dummy_pipeline.state["setting"] = "value"
    transformation = TemplateFinalizer(template="finalize.j2", path="tests/files")
    transformation.set_pipeline(dummy_pipeline)
    assert (
        transformation.apply(
            [
                "fieldA=val1",
                "fieldB=val2",
                "fieldC=val3",
            ],
        )
        == """[config]
setting = value

[queries]
query1 = fieldA=val1
query2 = fieldB=val2
query3 = fieldC=val3"""
    )


@pytest.fixture
def nested_finalizer(dummy_pipeline):
    nested_finalizer = NestedFinalizer(
        finalizers=[
            ConcatenateQueriesFinalizer(separator="', '", prefix="('", suffix="')"),
            TemplateFinalizer("allOf({{ queries }})"),
        ]
    )
    nested_finalizer.set_pipeline(dummy_pipeline)
    return nested_finalizer


def test_nested_finalizer_from_dict(nested_finalizer):
    NestedFinalizer.from_dict(
        {
            "finalizers": [
                {
                    "type": "concat",
                    "separator": "', '",
                    "prefix": "('",
                    "suffix": "')",
                },
                {
                    "type": "template",
                    "template": "allOf({{ queries }})",
                },
            ]
        },
        policy=SigmaPolicy(allow_jinja_templates=True),
    ) == nested_finalizer


def test_nested_finalizer_no_finalizers():
    with pytest.raises(
        SigmaConfigurationError, match="Nested finalizer requires a 'finalizers' key."
    ):
        NestedFinalizer.from_dict({})


@pytest.mark.parametrize("recursive", [False, True])
def test_nested_finalizer_from_dict_preserves_configuration(recursive):
    finalizer = {"type": "concat", "separator": "|"}
    if recursive:
        finalizer = {"type": "nested", "finalizers": [finalizer]}
    config = {"finalizers": [finalizer]}
    original = deepcopy(config)

    for _ in range(2):
        nested = NestedFinalizer.from_dict(config)
        assert nested.apply(["first query", "second query"]) == "first query|second query"

    assert config == original


@pytest.mark.parametrize("nested", [False, True])
def test_finalizer_rejected_policy_overrides_preserve_configuration(nested):
    from sigma.processing.pipeline import ProcessingPipeline

    finalizer = {
        "type": "template",
        "template": "{{ queries }}",
        "vars": "tests/files/template_vars.py",
        "allow_template_vars": True,
        "allow_external_sources": True,
        "restrict_template_path": False,
        "policy": {"allow_template_vars": True},
    }
    if nested:
        finalizer = {"type": "nested", "finalizers": [finalizer]}
    config = {"finalizers": [finalizer]}
    original = deepcopy(config)

    for _ in range(2):
        with pytest.raises(SigmaSecurityError, match="disabled by default for security reasons"):
            ProcessingPipeline.from_dict(config)

    assert config == original


def test_nested_finalizer_no_type():
    with pytest.raises(SigmaConfigurationError, match="Finalizer type not specified"):
        NestedFinalizer.from_dict({"finalizers": [{"foo": "bar"}]})


def test_nested_finalizer_unknown_type():
    with pytest.raises(SigmaConfigurationError, match="Finalizer 'nonexistent_type' is unknown"):
        NestedFinalizer.from_dict({"finalizers": [{"type": "nonexistent_type"}]})


@pytest.mark.parametrize("finalizers", [None, "concat", {"type": "concat"}])
def test_nested_finalizer_finalizers_not_a_list(finalizers):
    with pytest.raises(
        SigmaConfigurationError, match="Nested finalizer 'finalizers' must be a list"
    ):
        NestedFinalizer.from_dict({"finalizers": finalizers})


def test_nested_finalizer_finalizer_not_a_mapping():
    with pytest.raises(SigmaConfigurationError, match="Finalizer must be a mapping"):
        NestedFinalizer.from_dict({"finalizers": ["concat"]})


def test_nested_finalizer_apply(nested_finalizer):
    assert (
        nested_finalizer.apply(
            [
                "fieldA=val1",
                "fieldB=val2",
                "fieldC=val3",
            ],
        )
        == """allOf(('fieldA=val1', 'fieldB=val2', 'fieldC=val3'))"""
    )


def test_template_finalizer_with_vars(dummy_pipeline):
    """Test finalizer with custom vars from Python file."""
    transformation = TemplateFinalizer(
        template='value = {{ parse_json(\'{"key": "value"}\').key }}',
        vars="tests/files/template_vars.py",
        policy=_ALLOW_VARS_POLICY,
    )
    transformation.set_pipeline(dummy_pipeline)
    assert transformation.apply(["query1", "query2"]) == "value = value"


def test_template_finalizer_with_vars_and_queries(dummy_pipeline):
    """Test finalizer with custom vars and query iteration."""
    transformation = TemplateFinalizer(
        template="{% for query in queries %}{{ parse_json('{\"index\": ' ~ loop.index ~ '}').index }}{% if not loop.last %}, {% endif %}{% endfor %}",
        vars="tests/files/template_vars.py",
        policy=_ALLOW_VARS_POLICY,
    )
    transformation.set_pipeline(dummy_pipeline)
    assert transformation.apply(["query1", "query2", "query3"]) == "1, 2, 3"


def test_template_finalizer_with_json_helper(dummy_pipeline):
    """Test finalizer with JSON parsing helper."""
    transformation = TemplateFinalizer(
        template='{{ parse_json(\'{"queries": ["q1", "q2"]}\').queries | join(", ") }}',
        vars="tests/files/template_vars.py",
        policy=_ALLOW_VARS_POLICY,
    )
    transformation.set_pipeline(dummy_pipeline)
    assert transformation.apply(["query1", "query2"]) == "q1, q2"


def test_template_finalizer_with_invalid_vars_file(dummy_pipeline):
    """Test that missing 'vars' dict raises appropriate error."""
    with pytest.raises(ValueError, match="must define a 'vars' dictionary"):
        TemplateFinalizer(
            template="test",
            vars="tests/files/invalid_template_vars.py",
            policy=_ALLOW_VARS_POLICY,
        )


def test_template_finalizer_from_dict_with_vars(dummy_pipeline):
    """Test that vars parameter works when loading from pipeline dict with policy."""
    from sigma.processing.pipeline import ProcessingPipeline

    pipeline = ProcessingPipeline.from_dict(
        {
            "finalizers": [
                {
                    "type": "template",
                    "template": 'value = {{ parse_json(\'{"key": "value"}\').key }}',
                    "vars": "tests/files/template_vars.py",
                }
            ]
        },
        policy=_ALLOW_VARS_POLICY,
    )
    assert pipeline.finalize(["query1", "query2"]) == "value = value"


def test_finalizer_from_dict_invalid_params():
    """Test that invalid parameters in Finalizer.from_dict raise SigmaConfigurationError."""
    with pytest.raises(SigmaConfigurationError, match="Error in instantiation of finalizer"):
        ConcatenateQueriesFinalizer.from_dict({"invalid_param": "value"})


def test_yaml_finalizer_custom_indent(dummy_pipeline):
    """Test YAMLFinalizer with custom indent parameter."""
    from sigma.processing.finalization import YAMLFinalizer

    finalizer = YAMLFinalizer(indent=4)
    finalizer.set_pipeline(dummy_pipeline)
    result = finalizer.apply(["query1", "query2"])
    assert "query1" in result
    assert "query2" in result


def test_yaml_finalizer_default_indent(dummy_pipeline):
    """Test YAMLFinalizer with default indent."""
    from sigma.processing.finalization import YAMLFinalizer

    finalizer = YAMLFinalizer()
    finalizer.set_pipeline(dummy_pipeline)
    result = finalizer.apply(["query1", "query2"])
    assert "query1" in result


def test_json_finalizer_custom_indent(dummy_pipeline):
    """Test JSONFinalizer with custom indent parameter."""
    from sigma.processing.finalization import JSONFinalizer

    finalizer = JSONFinalizer(indent=2)
    finalizer.set_pipeline(dummy_pipeline)
    result = finalizer.apply(["query1", "query2"])
    import json

    assert json.loads(result) == ["query1", "query2"]


def test_template_finalizer_with_nonexistent_vars_file():
    """Test that a non-existent vars file raises ValueError."""
    with pytest.raises(ValueError, match="Could not load vars file"):
        TemplateFinalizer(
            template="test", vars="/nonexistent/path/vars.py", policy=_ALLOW_VARS_POLICY
        )


def test_template_finalizer_vars_blocked_by_default():
    """Test that vars usage without allow_template_vars raises SigmaSecurityError."""
    with pytest.raises(SigmaSecurityError, match="disabled by default for security reasons"):
        TemplateFinalizer(
            template="test",
            vars="tests/files/template_vars.py",
        )


def test_template_finalizer_vars_blocked_by_default_from_dict():
    """Test that vars usage from dict without allow_template_vars raises SigmaSecurityError."""
    with pytest.raises(SigmaSecurityError, match="disabled by default for security reasons"):
        TemplateFinalizer.from_dict(
            {
                "template": "test",
                "vars": "tests/files/template_vars.py",
            }
        )


def test_template_finalizer_vars_allowed_via_env(dummy_pipeline, monkeypatch):
    """Test that vars usage is allowed when env var is set."""
    monkeypatch.setenv("PYSIGMA_ALLOW_VARS_EXECUTION", "1")
    transformation = TemplateFinalizer(
        template='value = {{ parse_json(\'{"key": "value"}\').key }}',
        vars="tests/files/template_vars.py",
    )
    transformation.set_pipeline(dummy_pipeline)
    assert transformation.apply(["query1", "query2"]) == "value = value"


def test_template_finalizer_no_vars_no_error(dummy_pipeline):
    """Test that templates without vars work normally without allow_template_vars."""
    transformation = TemplateFinalizer(template="{{ queries | join(', ') }}")
    transformation.set_pipeline(dummy_pipeline)
    assert transformation.apply(["q1", "q2"]) == "q1, q2"


def test_template_finalizer_vars_allowed_path(dummy_pipeline):
    """Test that vars file under an allowed base path is accepted."""
    policy = SigmaPolicy(
        regex_engine=RE2RegexEngine(),
        allow_template_vars=True,
        vars_allowed_paths=(os.path.realpath("tests/files"),),
    )
    transformation = TemplateFinalizer(
        template='value = {{ parse_json(\'{"key": "value"}\').key }}',
        vars="tests/files/template_vars.py",
        policy=policy,
    )
    transformation.set_pipeline(dummy_pipeline)
    assert transformation.apply(["query1"]) == "value = value"


def test_template_finalizer_vars_blocked_by_path_allowlist(dummy_pipeline):
    """Test that vars file outside allowed base paths raises SigmaSecurityError."""
    policy = SigmaPolicy(
        regex_engine=RE2RegexEngine(),
        allow_template_vars=True,
        vars_allowed_paths=("/some/other/directory",),
    )
    with pytest.raises(SigmaSecurityError, match="outside the allowed base directories"):
        TemplateFinalizer(
            template="test",
            vars="tests/files/template_vars.py",
            policy=policy,
        )


def test_template_finalizer_vars_allowed_paths_stripped_from_yaml(dummy_pipeline):
    """Test that vars_allowed_paths specified in YAML is stripped."""
    from sigma.processing.pipeline import ProcessingPipeline

    with pytest.raises(SigmaSecurityError, match="disabled by default for security reasons"):
        ProcessingPipeline.from_yaml("""
            finalizers:
              - type: template
                template: "{{ queries | join(', ') }}"
                vars: "tests/files/template_vars.py"
                vars_allowed_paths:
                  - "tests/files"
            """)


def test_template_finalizer_vars_source_path_default_allowed(dummy_pipeline):
    """Test that from_yaml with source_path defaults vars_allowed_paths to that directory."""
    from sigma.processing.pipeline import ProcessingPipeline

    pipeline = ProcessingPipeline.from_yaml(
        "finalizers:\n"
        "  - type: template\n"
        "    template: \"{{ queries | join(', ') }}\"\n"
        '    vars: "tests/files/template_vars.py"\n',
        source_path="tests/files/pipeline.yml",
        policy=_ALLOW_VARS_POLICY,
    )
    assert pipeline.finalizers[0].j2template.globals["parse_json"] is not None


def test_template_finalizer_vars_source_path_blocks_outside(dummy_pipeline):
    """Test that from_yaml with source_path blocks vars files outside the source directory."""
    from sigma.processing.pipeline import ProcessingPipeline

    with pytest.raises(SigmaSecurityError, match="outside the allowed base directories"):
        ProcessingPipeline.from_yaml(
            """
finalizers:
  - type: template
    template: "test"
    vars: "tests/files/template_vars.py"
            """,
            source_path="some/other/dir/pipeline.yml",
            policy=_ALLOW_VARS_POLICY,
        )


def test_template_finalizer_vars_explicit_allowed_paths_not_overridden(dummy_pipeline):
    """Test that explicit vars_allowed_paths is not overridden by source_path."""
    from sigma.processing.pipeline import ProcessingPipeline

    policy = SigmaPolicy(
        regex_engine=RE2RegexEngine(),
        allow_template_vars=True,
        allow_jinja_templates=True,
        vars_allowed_paths=(os.path.realpath("tests/files"),),
    )
    pipeline = ProcessingPipeline.from_yaml(
        "finalizers:\n"
        "  - type: template\n"
        "    template: \"{{ queries | join(', ') }}\"\n"
        '    vars: "tests/files/template_vars.py"\n',
        source_path="some/other/dir/pipeline.yml",
        policy=policy,
    )
    assert pipeline.finalizers[0].j2template.globals["parse_json"] is not None
