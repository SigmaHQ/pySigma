"""Regression tests for template sandbox escapes from untrusted processing pipelines."""

import dataclasses
import os
import platform

import pytest
from jinja2.exceptions import SecurityError, TemplateNotFound, UndefinedError

from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import (
    SigmaConfigurationError,
    SigmaSecurityError,
    SigmaTransformationError,
)
from sigma.policy import SigmaPolicy
from sigma.processing.finalization import TemplateFinalizer
from sigma.processing.pipeline import ProcessingPipeline
from sigma.processing.postprocessing import QueryTemplateTransformation
from sigma.rule import SigmaRule


@pytest.fixture(autouse=True)
def jinja_templates_allowed(monkeypatch):
    """
    Jinja2 templates in pipeline definitions are an opt-in of the policy. The tests of this module
    are about the restrictions that apply to templates once they are allowed, therefore the
    default policy allows them here. Policies that a test creates itself must allow them as well.
    """
    import sigma.policy

    monkeypatch.setattr(
        sigma.policy,
        "default_policy",
        dataclasses.replace(sigma.policy.default_policy, allow_jinja_templates=True),
    )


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


def nested_command_template(marker: str) -> str:
    return (
        "{{ pipeline.from_yaml(\"transformations: [{type: command_placeholders, cmd: 'touch "
        + marker
        + "'}]\", allow_external_sources=true).items[0].transformation"
        ".placeholder_replacements(none) }}"
    )


def indirect_context_call_postprocessing_template(marker: str) -> str:
    """Context.call gadget in a postprocessing template (GHSA bypass).

    Traverses pipeline → postprocessing_items[0].transformation.j2template to reach
    a Jinja Template, calls new_context() to obtain a Context, then uses Context.call
    to invoke a blocked pySigma classmethod without triggering the direct is_safe_callable
    check on that classmethod.
    """
    marker_escaped = str(marker).replace("\\", "\\\\")
    payload = "transformations: [{type: command_placeholders, cmd: 'touch " + marker_escaped + "'}]"
    return (
        "{% set j2t = pipeline.postprocessing_items[0].transformation.j2template %}"
        "{% set ctx = j2t.new_context() %}"
        '{{ ctx.call(pipeline.from_yaml, "' + payload + '", allow_external_sources=true) }}'
    )


def indirect_context_call_finalizer_template(marker: str) -> str:
    """Context.call gadget in a finalizer template (GHSA bypass).

    Same gadget as the postprocessing variant but reaches j2template via
    pipeline.finalizers[0].j2template instead.
    """
    marker_escaped = str(marker).replace("\\", "\\\\")
    payload = "transformations: [{type: command_placeholders, cmd: 'touch " + marker_escaped + "'}]"
    return (
        "{% set j2t = pipeline.finalizers[0].j2template %}"
        "{% set ctx = j2t.new_context() %}"
        '{{ ctx.call(pipeline.from_yaml, "' + payload + '", allow_external_sources=true) }}'
    )


@pytest.mark.parametrize("section", ["finalizers", "postprocessing"])
def test_template_pipeline_classmethod_call_blocked(tmp_path, rule_collection, section):
    marker = tmp_path / "pwned"
    pipeline = ProcessingPipeline.from_dict(
        {
            section: [
                {
                    "type": "template",
                    "template": nested_command_template(str(marker).replace("\\", "\\\\")),
                }
            ]
        }
    )
    # The template only gets the data of the pipeline, which has no methods.
    with pytest.raises(UndefinedError, match="no attribute 'from_yaml'"):
        convert(pipeline, rule_collection)
    assert not marker.exists()


def test_indirect_context_call_postprocessing_blocked(tmp_path, rule_collection):
    """Regression: Context.call gadget must not be reachable in postprocessing."""
    marker = tmp_path / "pwned"
    pipeline = ProcessingPipeline.from_dict(
        {
            "postprocessing": [
                {
                    "type": "template",
                    "template": indirect_context_call_postprocessing_template(
                        str(marker).replace("\\", "\\\\")
                    ),
                }
            ]
        }
    )
    with pytest.raises(UndefinedError, match="no attribute 'postprocessing_items'"):
        convert(pipeline, rule_collection)
    assert not marker.exists()


def test_indirect_context_call_finalizer_blocked(tmp_path, rule_collection):
    """Regression: Context.call gadget must not be reachable in finalizers."""
    marker = tmp_path / "pwned"
    pipeline = ProcessingPipeline.from_dict(
        {
            "finalizers": [
                {
                    "type": "template",
                    "template": indirect_context_call_finalizer_template(
                        str(marker).replace("\\", "\\\\")
                    ),
                }
            ]
        }
    )
    with pytest.raises(UndefinedError, match="no attribute 'finalizers'"):
        convert(pipeline, rule_collection)
    assert not marker.exists()


@pytest.mark.parametrize(
    "template",
    [
        "{{ rule.to_dict() }}",
        "{{ pipeline.field_was_processed_by('fieldA', 'x') }}",
        "{{ pipeline.apply(rule) }}",
        "{{ rule.source.path.write_text('x') }}",
    ],
)
def test_template_live_object_methods_not_available(rule_collection, template):
    pipeline = ProcessingPipeline.from_dict(
        {"postprocessing": [{"type": "template", "template": template}]}
    )
    with pytest.raises(UndefinedError):
        convert(pipeline, rule_collection)


@pytest.mark.parametrize(
    "template",
    [
        "{{ rule.__class__.from_yaml }}",
        "{{ rule.title.__class__.__mro__ }}",
        "{{ rule.status.__new__.__globals__ }}",  # string type defined by pySigma
        "{{ (rule.status | attr('__class__')).__mro__ }}",
        "{{ '{0.__class__.__mro__}'.format(rule.status) }}",
    ],
)
def test_template_internal_attributes_of_data_blocked(rule_collection, template):
    pipeline = ProcessingPipeline.from_dict(
        {"postprocessing": [{"type": "template", "template": template}]}
    )
    with pytest.raises(SecurityError):
        convert(pipeline, rule_collection)


@pytest.mark.parametrize("section", ["postprocessing", "finalizers"])
def test_template_callable_smuggled_into_stdlib_sort_blocked(rule_collection, section):
    """``list.sort(key=...)`` calls its key argument internally, bypassing the call check of the
    sandbox. There must be no bound method of a pySigma object that can be passed to it.
    """
    template = "{{ ['x'].sort(key=pipeline.resolve_policy) }}"
    pipeline = ProcessingPipeline.from_dict({section: [{"type": "template", "template": template}]})
    with pytest.raises(UndefinedError, match="no attribute 'resolve_policy'"):
        convert(pipeline, rule_collection)


def test_template_callable_of_rule_source_smuggled_into_sort_blocked(tmp_path):
    rule_path = tmp_path / "rule.yml"
    rule = (
        "title: Test\nlogsource:\n  category: test\n"
        "detection:\n  sel:\n    fieldA: value\n  condition: sel\n"
    )
    rule_path.write_text(rule)
    pipeline = ProcessingPipeline.from_dict(
        {
            "postprocessing": [
                {
                    "type": "template",
                    "template": "{{ ['pwned'].sort(key=rule.source.path.write_text) }}",
                }
            ]
        }
    )
    with pytest.raises(UndefinedError, match="no attribute 'write_text'"):
        convert(pipeline, SigmaCollection.load_ruleset([rule_path]))
    assert rule_path.read_text() == rule


def test_template_legitimate_usage(rule_collection):
    pipeline = ProcessingPipeline.from_dict(
        {
            "vars": {"index": "main"},
            "postprocessing": [
                {
                    "type": "template",
                    "template": "{{ rule.title | upper }}|{{ query.replace('mappedA', 'f') }}|"
                    "{{ pipeline.vars.get('index') }}|{{ 'a,b'.split(',') | join('+') }}|"
                    "{% for i in range(2) %}{{ loop.index }}{% endfor %}",
                }
            ],
        }
    )
    assert convert(pipeline, rule_collection) == ['TEST TITLE|f="value"|main|a+b|12']


def test_template_finalizer_legitimate_usage(rule_collection):
    pipeline = ProcessingPipeline.from_dict(
        {
            "finalizers": [
                {"type": "template", "template": "{{ queries | join(' OR ') | lower }}"}
            ],
        }
    )
    assert convert(pipeline, rule_collection) == 'mappeda="value"'


@pytest.fixture
def secret_dir(tmp_path):
    d = tmp_path / "secret"
    d.mkdir()
    (d / "creds").write_text("SECRET=hunter2\n")
    return d


@pytest.fixture
def pipeline_dir(tmp_path):
    d = tmp_path / "pipelines"
    (d / "templates").mkdir(parents=True)
    (d / "templates" / "tpl.j2").write_text("tpl:{{ query }}")
    return d


@pytest.mark.parametrize("section", ["finalizers", "postprocessing"])
def test_template_path_without_base_dir_blocked(secret_dir, section):
    with pytest.raises(SigmaSecurityError, match="no allowed base directory"):
        ProcessingPipeline.from_yaml(
            f"{section}:\n  - type: template\n    path: {secret_dir}\n    template: creds\n"
        )


def test_template_path_outside_pipeline_dir_blocked(secret_dir, pipeline_dir):
    with pytest.raises(SigmaSecurityError, match="outside the allowed base directories"):
        ProcessingPipeline.from_yaml(
            f"postprocessing:\n  - type: template\n    path: {secret_dir}\n    template: creds\n",
            source_path=str(pipeline_dir / "pipeline.yml"),
        )


def test_template_path_restriction_not_overridable_from_yaml(secret_dir):
    with pytest.raises(SigmaSecurityError):
        ProcessingPipeline.from_yaml(
            "postprocessing:\n  - type: template\n"
            f"    path: {secret_dir}\n    template: creds\n    restrict_template_path: false\n"
        )


@pytest.mark.skipif(platform.system() == "Windows", reason="Symlink test not supported on Windows")
def test_template_path_symlink_escape_blocked(secret_dir, pipeline_dir, rule_collection):
    os.symlink(secret_dir / "creds", pipeline_dir / "templates" / "link.j2")
    with pytest.raises(Exception, match="link.j2"):
        ProcessingPipeline.from_yaml(
            "postprocessing:\n  - type: template\n"
            f"    path: {pipeline_dir / 'templates'}\n    template: link.j2\n",
            source_path=str(pipeline_dir / "pipeline.yml"),
        )


def test_template_path_below_pipeline_dir_allowed(pipeline_dir, rule_collection):
    pipeline = ProcessingPipeline.from_yaml(
        "postprocessing:\n  - type: template\n"
        f"    path: {pipeline_dir / 'templates'}\n    template: tpl.j2\n",
        source_path=str(pipeline_dir / "pipeline.yml"),
    )
    assert convert(pipeline, rule_collection) == ['tpl:mappedA="value"']


@pytest.mark.parametrize(
    "path,template",
    [
        ("templates", ".env"),
        (".", ".env"),
        (".", ".git/config"),
        ("templates", ".hidden/tpl.j2"),
    ],
)
def test_template_hidden_file_blocked(pipeline_dir, path, template):
    (pipeline_dir / ".env").write_text("SECRET=hunter2\n")
    (pipeline_dir / "templates" / ".env").write_text("SECRET=hunter2\n")
    (pipeline_dir / ".git").mkdir()
    (pipeline_dir / ".git" / "config").write_text("url = https://user:hunter2@example.com\n")
    (pipeline_dir / "templates" / ".hidden").mkdir()
    (pipeline_dir / "templates" / ".hidden" / "tpl.j2").write_text("SECRET=hunter2\n")
    with pytest.raises(SigmaConfigurationError, match="Template") as exc_info:
        ProcessingPipeline.from_yaml(
            "postprocessing:\n  - type: template\n"
            f"    path: {pipeline_dir / path}\n    template: {template}\n",
            source_path=str(pipeline_dir / "pipeline.yml"),
        )
    assert "hunter2" not in str(exc_info.value)


def test_template_hidden_directory_blocked(pipeline_dir):
    (pipeline_dir / ".git").mkdir()
    (pipeline_dir / ".git" / "config").write_text("url = https://user:hunter2@example.com\n")
    with pytest.raises(SigmaSecurityError, match="hidden directory"):
        ProcessingPipeline.from_yaml(
            "postprocessing:\n  - type: template\n"
            f"    path: {pipeline_dir / '.git'}\n    template: config\n",
            source_path=str(pipeline_dir / "pipeline.yml"),
        )


@pytest.mark.skipif(platform.system() == "Windows", reason="Symlink test not supported on Windows")
def test_template_symlink_to_hidden_file_blocked(pipeline_dir):
    (pipeline_dir / ".env").write_text("SECRET=hunter2\n")
    os.symlink(pipeline_dir / ".env", pipeline_dir / "templates" / "link.j2")
    with pytest.raises(SigmaConfigurationError, match="link.j2"):
        ProcessingPipeline.from_yaml(
            "postprocessing:\n  - type: template\n"
            f"    path: {pipeline_dir / 'templates'}\n    template: link.j2\n",
            source_path=str(pipeline_dir / "pipeline.yml"),
        )


def test_template_include_of_hidden_file_blocked(pipeline_dir, rule_collection):
    (pipeline_dir / "templates" / ".env").write_text("SECRET=hunter2\n")
    (pipeline_dir / "templates" / "include.j2").write_text("{% include '.env' %}")
    pipeline = ProcessingPipeline.from_yaml(
        "postprocessing:\n  - type: template\n"
        f"    path: {pipeline_dir / 'templates'}\n    template: include.j2\n",
        source_path=str(pipeline_dir / "pipeline.yml"),
    )
    with pytest.raises(TemplateNotFound):
        convert(pipeline, rule_collection)


def test_template_below_hidden_pipeline_dir_allowed(tmp_path, rule_collection):
    # Only the part of the path below the allowed base directory is checked.
    pipeline_dir = tmp_path / ".config" / "pipelines"
    (pipeline_dir / "templates").mkdir(parents=True)
    (pipeline_dir / "templates" / "tpl.j2").write_text("tpl:{{ query }}")
    pipeline = ProcessingPipeline.from_yaml(
        "postprocessing:\n  - type: template\n"
        f"    path: {pipeline_dir / 'templates'}\n    template: tpl.j2\n",
        source_path=str(pipeline_dir / "pipeline.yml"),
    )
    assert convert(pipeline, rule_collection) == ['tpl:mappedA="value"']


def test_template_hidden_file_allowed_with_external_sources_opt_in(pipeline_dir, rule_collection):
    from sigma.policy import SigmaPolicy

    (pipeline_dir / "templates" / ".tpl.j2").write_text("hidden:{{ query }}")
    pipeline = ProcessingPipeline.from_yaml(
        "postprocessing:\n  - type: template\n"
        f"    path: {pipeline_dir / 'templates'}\n    template: .tpl.j2\n",
        policy=SigmaPolicy(allow_jinja_templates=True, allow_external_sources=True),
    )
    assert convert(pipeline, rule_collection) == ['hidden:mappedA="value"']


def test_template_path_allowed_with_external_sources_opt_in(secret_dir, rule_collection):
    from sigma.policy import SigmaPolicy
    from sigma.policy.regex_engine import RE2RegexEngine

    policy = SigmaPolicy(
        allow_jinja_templates=True, regex_engine=RE2RegexEngine(), allow_external_sources=True
    )
    pipeline = ProcessingPipeline.from_yaml(
        f"postprocessing:\n  - type: template\n    path: {secret_dir}\n    template: creds\n",
        policy=policy,
    )
    assert convert(pipeline, rule_collection) == ["SECRET=hunter2"]


@pytest.mark.parametrize(
    "template, error, match",
    [
        (  # methods of the pipeline object aren't available
            "{pipeline.set_pipeline.__globals__[os].environ[PS_SECRET]}",
            SigmaConfigurationError,
            "no attribute 'set_pipeline'",
        ),
        (  # the string type of the status is defined by pySigma
            "{rule.status.__new__.__globals__}",
            SigmaSecurityError,
            "unsafe",
        ),
    ],
)
def test_simple_template_globals_traversal_blocked(
    rule_collection, monkeypatch, template, error, match
):
    monkeypatch.setenv("PS_SECRET", "envsecret42")
    pipeline = ProcessingPipeline.from_dict(
        {"postprocessing": [{"type": "simple_template", "template": template}]}
    )
    with pytest.raises(error, match=match):
        convert(pipeline, rule_collection)


def test_simple_template_huge_format_spec_blocked(rule_collection):
    pipeline = ProcessingPipeline.from_yaml(
        "postprocessing:\n  - type: simple_template\n" '    template: "{query:>999999999}"\n'
    )
    with pytest.raises(SigmaConfigurationError, match="size limit"):
        convert(pipeline, rule_collection)


def test_simple_template_legitimate_usage(rule_collection):
    pipeline = ProcessingPipeline.from_yaml(
        "vars:\n  index: main\n"
        "postprocessing:\n  - type: simple_template\n"
        '    template: "[{rule.title}] {query} ({pipeline.vars[index]}) {rule.title:>12.4}"\n',
    )
    assert convert(pipeline, rule_collection) == [
        '[Test Title] mappedA="value" (main)         Test'
    ]


@pytest.fixture
def vars_pipeline(tmp_path):
    """Create a pipeline with a trusted vars file and an untrusted template."""
    from sigma.policy import SigmaPolicy

    def create(vars_source, template, **kwargs):
        vars_file = tmp_path / "helpers.py"
        vars_file.write_text(vars_source)
        return ProcessingPipeline.from_dict(
            {
                "postprocessing": [
                    {"type": "template", "template": template, "vars": str(vars_file), **kwargs}
                ]
            },
            policy=SigmaPolicy(
                allow_jinja_templates=True,
                allow_template_vars=True,
                vars_allowed_paths=(str(tmp_path),),
            ),
        )

    return create


@pytest.mark.parametrize(
    "source, kind",
    [
        ("import re\nvars = {'x': re}", "module"),
        ("vars = {'x': str}", "class"),
        ("from pathlib import Path\nvars = {'x': Path}", "class"),
    ],
)
def test_template_vars_module_and_class_exports_refused(vars_pipeline, source, kind):
    with pytest.raises(SigmaSecurityError, match=f"exports the {kind} 'x'"):
        vars_pipeline(source, "{{ query }}")


def test_template_vars_returned_object_not_accessible(vars_pipeline, rule_collection, tmp_path):
    marker = tmp_path / "pwned"
    source = (
        "from pathlib import Path\n"
        f"vars = {{'conf_file': lambda title: Path({str(tmp_path)!r}) / title}}\n"
    )
    pipeline = vars_pipeline(source, "{{ conf_file('pwned').write_text('x') }}")
    with pytest.raises(UndefinedError, match="no attribute 'write_text'"):
        convert(pipeline, rule_collection)
    assert not marker.exists()
    # The path itself is still usable.
    pipeline = vars_pipeline(source, "{{ conf_file('a.conf').name }}")
    assert convert(pipeline, rule_collection) == ["a.conf"]


@pytest.mark.parametrize(
    "template",
    [
        "{{ get_module().enum.sys.modules.os.getcwd() }}",
        "{{ get_modules()[0].enum.sys.modules.os.getcwd() }}",
        "{{ module_list[0].enum.sys.modules.os.getcwd() }}",
        "{{ get_class().format('{0.__globals__}', lipsum) }}",
        "{{ partial.func.enum }}",
        "{{ helper.module.enum }}",
    ],
)
def test_template_vars_indirect_objects_not_accessible(vars_pipeline, rule_collection, template):
    source = """
import functools
import re

class Helper:
    module = re

def get_class():
    return str

vars = {
    "get_module": lambda: re,
    "get_modules": lambda: [re],
    "module_list": [re],
    "get_class": get_class,
    "partial": functools.partial(re.compile, "x"),
    "helper": Helper(),
}
"""
    pipeline = vars_pipeline(source, template)
    if "get_class" in template:  # the class is a plain string, format() of it does nothing
        assert convert(pipeline, rule_collection) == ["<class 'str'>"]
    else:
        with pytest.raises(UndefinedError):
            convert(pipeline, rule_collection)


def test_template_vars_function_internals_blocked(vars_pipeline, rule_collection):
    pipeline = vars_pipeline("vars = {'f': lambda: 1}", "{{ f.__closure__[0].cell_contents }}")
    with pytest.raises(SecurityError):
        convert(pipeline, rule_collection)


@pytest.mark.parametrize("marker", ["unsafe", "alters_data"])
def test_template_vars_unsafe_functions_stay_blocked(vars_pipeline, rule_collection, marker):
    decorator = {
        "unsafe": "f = unsafe(f)",
        "alters_data": "f.alters_data = True",
    }[marker]
    source = (
        "from jinja2.sandbox import unsafe\n"
        f"def f():\n    return 1\n{decorator}\nvars = {{'f': f}}\n"
    )
    with pytest.raises(SecurityError, match="not safely callable"):
        convert(vars_pipeline(source, "{{ f() }}"), rule_collection)


@pytest.mark.parametrize(
    "template, expected",
    [
        ("{{ data.key }}|{{ numbers | sum }}", "value|3"),
        ("{{ add(1, b=2) }}", "3"),
        ("{{ gen() | join(',') }}|{{ keys() | join(',') }}|{{ rng() | join(',') }}", "0,1|a|0,1"),
        ("{{ title() }}", "Test Title"),
        ("{{ callable_object('x') }}", "Test Title x"),
        ("{{ query_of(rule) }}", "Test Title"),
        ("{% for x in numbers %}{{ add(x, 1) }}{% endfor %}", "23"),
    ],
)
def test_template_vars_legitimate_usage(vars_pipeline, rule_collection, template, expected):
    source = """
from jinja2 import pass_context

@pass_context
def title(context):
    return context["rule"]["title"]

class CallableObject:
    @pass_context
    def __call__(self, context, arg):
        return context["rule"]["title"] + " " + arg

vars = {
    "data": {"key": "value"},
    "numbers": [1, 2],
    "add": lambda a, b: a + b,
    "gen": lambda: (i for i in range(2)),
    "keys": lambda: {"a": 1}.keys(),
    "rng": lambda: range(2),
    "title": title,
    "callable_object": CallableObject(),
    "query_of": lambda rule: rule["title"],
}
"""
    assert convert(vars_pipeline(source, template), rule_collection) == [expected]


def test_template_vars_markup_is_not_escaped_again(vars_pipeline, rule_collection):
    source = (
        "from markupsafe import Markup\n"
        "vars = {'markup': lambda: Markup('<b>'), 'text': lambda: '<b>'}\n"
    )
    pipeline = vars_pipeline(source, "{{ markup() }}{{ text() }}", autoescape=True)
    assert convert(pipeline, rule_collection) == ["<b>&lt;b&gt;"]


@pytest.mark.parametrize(
    "template",
    [
        "{% macro m(p) %}{{ p.write_text('x') }}{% endmacro %}{{ callback(m) }}",
        "{% macro m(p) %}{{ p.write_text('x') }}{% endmacro %}{{ callback(fn=m) }}",
        "{% macro m() %}{{ kwargs.path.write_text('x') }}{% endmacro %}{{ callback_kwargs(m) }}",
        "{% macro m(p) %}{{ (p | list)[0].write_text('x') }}{% endmacro %}{{ callback_generator(m) }}",
        "{% call(p) callback() %}{{ p.write_text('x') }}{% endcall %}",
        "{% set l = [] %}{% set _ = callback(l.append) %}{{ l[0].write_text('x') }}",
        "{% set l = [] %}{% set _ = store(l) %}{{ l[0].write_text('x') }}",
        "{% set l = [] %}{% set _ = store(into=l) %}{{ l[0].write_text('x') }}",
        "{% set l = [[]] %}{% set _ = store(l[0]) %}{{ l[0][0].write_text('x') }}",
        "{% set d = {'l': []} %}{% set _ = store_result(d.get) %}{{ d.l[0].write_text('x') }}",
        "{% set n = namespace(l=[]) %}{% set _ = store(n.l) %}{{ n.l[0].write_text('x') }}",
        "{% set l = [] %}{% set _ = store_context() %}{{ l[0].write_text('x') }}",
        "{% macro m(p) %}{{ p.write_text('x') }}{% endmacro %}{{ callback_context() }}",
    ],
)
def test_template_vars_objects_not_leaked_by_arguments(
    vars_pipeline, rule_collection, tmp_path, template
):
    """Functions of a vars file must not pass objects to callables or containers of a template."""
    marker = tmp_path / "pwned"
    source = f"""
from pathlib import Path
from jinja2 import pass_context

PATH = Path({str(marker)!r})

def callback(fn=None, caller=None):
    return (fn or caller)(PATH)

def store(into):
    into.append(PATH)

@pass_context
def store_context(context):
    context["l"].append(PATH)

@pass_context
def callback_context(context):
    return context["m"](PATH)

vars = {{
    "callback": callback,
    "callback_kwargs": lambda fn: fn(path=PATH),
    "callback_generator": lambda fn: fn(p for p in [PATH]),
    "store": store,
    "store_result": lambda fn: fn("l").append(PATH),
    "store_context": store_context,
    "callback_context": callback_context,
}}
"""
    with pytest.raises(UndefinedError):
        convert(vars_pipeline(source, template), rule_collection)
    assert not marker.exists()


@pytest.mark.parametrize(
    "template, expected",
    [
        ("{% macro m(x) %}<{{ x }}>{% endmacro %}{{ each([1, 2], m) }}", "<1><2>"),
        ("{% call(x) each([1, 2]) %}<{{ x }}>{% endcall %}", "<1><2>"),
        ("{{ total([1, 2] | map('int')) }}|{{ total({'a': 3}.values()) }}", "3|3"),
        ("{{ is_undefined(missing) }}", "True"),
        ("{% set x = [1] %}{{ context_var('x') }}", "[1]"),
        ("{{ context_var('rule').title }}", "Test Title"),
        ("{{ level(rule) }}", "TEST"),
        ("{% set l = [1] %}{% set _ = extend(l) %}{{ l }}{{ extend(l) }}", "[1][1, 2]"),
    ],
)
def test_template_vars_argument_usage(vars_pipeline, rule_collection, template, expected):
    source = """
from jinja2 import Undefined, pass_context

def each(items, fn=None, caller=None):
    return "".join((fn or caller)(item) for item in items)

def extend(items):
    items.append(2)
    return items

@pass_context
def context_var(context, name):
    return context[name]

vars = {
    "each": each,
    "extend": extend,
    "total": lambda items: sum(items),
    "is_undefined": lambda value: isinstance(value, Undefined),
    "context_var": context_var,
    "level": lambda rule: rule["status"].name,
}
"""
    assert convert(vars_pipeline(source, template), rule_collection) == [expected]


def test_template_vars_context_keeps_autoescape(vars_pipeline, rule_collection):
    source = (
        "from jinja2 import pass_context\n"
        "@pass_context\n"
        "def autoescape(context):\n"
        "    return context.eval_ctx.autoescape\n"
        "vars = {'autoescape': autoescape}\n"
    )
    pipeline = vars_pipeline(source, "{{ autoescape() }}", autoescape=True)
    assert convert(pipeline, rule_collection) == ["True"]


# Resource limits of templates

LIMITED_POLICY = SigmaPolicy(
    allow_jinja_templates=True, max_query_size=1000, max_template_operations=10_000
)
OPERATION_LIMITED_POLICY = SigmaPolicy(allow_jinja_templates=True, max_template_operations=10_000)
NESTED_LISTS = (
    "{% set a = [1,1,1,1,1,1,1,1,1,1] %}{% set b = [a,a,a,a,a,a,a,a,a,a] %}"
    "{% set c = [b,b,b,b,b,b,b,b,b,b] %}{% set d = [c,c,c,c,c,c,c,c,c,c] %}"
    "{% set e = [d,d,d,d,d,d,d,d,d,d] %}"
)
NESTED_TUPLES = NESTED_LISTS.replace("[", "(").replace("]", ")")


def doubling(statement: str) -> str:
    """Template that executes a statement 20 times, which doubles the string ns.a."""
    return (
        "{% set ns = namespace(a='A') %}{% for i in range(20) %}"
        + statement
        + "{% endfor %}{{ ns.a|length }}"
    )


def render(template: str, policy: SigmaPolicy | None = None, **parameters) -> str:
    """Render a template as query postprocessing of a rule."""
    pipeline = ProcessingPipeline.from_dict(
        {"postprocessing": [{"type": "template", "template": template, **parameters}]},
        policy=policy,
    )
    rules = SigmaCollection.from_yaml("""
        title: Test Title
        status: test
        logsource:
            category: test
        detection:
            sel:
                fieldA: value
            condition: sel
    """)
    return TextQueryTestBackend(pipeline).convert(rules)[0]


@pytest.mark.parametrize(
    "template",
    [
        "{{ 'A' * 100000 }}",
        "{{ 100000 * 'A' }}",
        "{{ ([1] * 100000)|length }}",
        "{{ ((1, 2) * 100000)|length }}",
        doubling("{% set ns.a = ns.a ~ ns.a %}"),
        doubling("{% set ns.a = ns.a + ns.a %}"),
        doubling("{% set ns.a = '%s%s' % (ns.a, ns.a) %}"),
        doubling("{% set ns.a = '{}{}'.format(ns.a, ns.a) %}"),
        doubling("{% set ns.a = [ns.a, ns.a]|join %}"),
        "{% macro d(s) %}{{ s }}{{ s }}{% endmacro %}" + doubling("{% set ns.a = d(ns.a) %}"),
        doubling("{% set ns.a %}{{ ns.a }}{{ ns.a }}{% endset %}"),
        "{% for i in range(1000) %}" + "x" * 100 + "{% endfor %}",
        "{% for i in range(1000) %}{% set x %}" + "x" * 100 + "{% endset %}{% endfor %}",
        "{% for i in range(5000) %}{{ 12345678901234567890 }}{% endfor %}",
        "{% for i in range(5000) %}{{ 1.5 }}{% endfor %}",
        "{{ 'a'.center(100000) }}",
        "{{ 'a'.ljust(100000) }}",
        "{{ 'a'.rjust(100000) }}",
        "{{ 'a'.zfill(100000) }}",
        "{{ '\\t\\t'.expandtabs(100000) }}",
        "{{ '\\t\\t'.expandtabs(tabsize=100000) }}",
        "{{ 'aaaa'.replace('a', 'b' * 5000) }}",
        "{{ 'aaaa'.replace('', 'b' * 5000) }}",
        "{{ ('b' * 5000).join('aaaa') }}",
        "{{ ('b' * 50).join(range(1000)|map('string')) }}",
        "{{ 'x'|center(100000) }}",
        "{{ 'x'|center(width=100000) }}",
        "{{ 'a\\nb\\nc'|indent(100000) }}",
        "{{ 'a\\nb\\nc'|indent('x' * 5000) }}",
        "{{ 'aaaa'|replace('a', 'b' * 5000) }}",
        "{{ range(1000)|join('b' * 20) }}",
        "{{ range(1000)|map('string')|join('b' * 20) }}",
        "{{ range(10)|batch(100000, 'x')|list|length }}",
        "{{ ('a ' * 100)|wordwrap(1, wrapstring='b' * 500) }}",
        "{{ ['a']|map('center', 100000)|list }}",
        "{{ ('a'|attr('center'))(100000) }}",
        "{{ '%1000d%1000d%1000d%1000d%1000d%1000d%1000d%1000d%1000d%1000d%1000d' % "
        "(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1) }}",
        "{% set l = [1] %}{% for i in range(20) %}{% set _ = l.extend(l) %}{% endfor %}",
        "{% set l = [] %}{% for i in range(5000) %}{% set _ = l.append(i) %}{% endfor %}",
        "{% set l = [] %}{% for i in range(500) %}"
        "{% set _ = l.append([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]) %}{% endfor %}",
        "{% set d = {} %}{% for i in range(5000) %}{% set _ = d.update({i: i}) %}{% endfor %}",
        "{% set s = 'A' * 5000 %}{% for i in range(100) %}{% set x = s[1:] %}{% endfor %}",
    ],
)
def test_template_size_limit(template):
    with pytest.raises(SigmaTransformationError, match="size limit"):
        render(template, LIMITED_POLICY)


@pytest.mark.parametrize(
    "template",
    [
        "{% for a in range(1000) %}{% for b in range(1000) %}{% endfor %}{% endfor %}",
        "{% for i in range(1000) %}{{ range(1000)|sum }}{% endfor %}",
        "{% for i in range(1000) %}{{ range(1000)|list|length }}{% endfor %}",
        "{% for i in range(1000) %}{{ range(1000)|map('string')|list|length }}{% endfor %}",
        "{% set l = range(1000)|list %}{% for i in range(1000) %}"
        "{% if 5 in l %}{% endif %}{% endfor %}",
        "{% set l = range(1000)|list %}{% for i in range(1000) %}{{ l.index(5) }}{% endfor %}",
        "{% set l = range(1000)|list %}{% for i in range(1000) %}"
        "{{ loop.changed(l) }}{% endfor %}",
        "{% macro m() %}{% endmacro %}{% for i in range(100000) %}{{ m() }}{% endfor %}",
        "{% for i in range(100000) %}{{ i is odd }}{% endfor %}",
        "{% for i in range(100000) %}{{ i + 1 }}{% endfor %}",
        "{{ [1]|slice(100000)|list|length }}",
        NESTED_LISTS + "{{ e }}",
        NESTED_LISTS + "{{ e|string|length }}",
        NESTED_LISTS + "{{ e|tojson|length }}",
        NESTED_LISTS + "{{ e|join(',')|length }}",
        NESTED_LISTS + "{{ e|sort|length }}",
        NESTED_LISTS + "{{ (e ~ '')|length }}",
        NESTED_LISTS + "{{ ('%s' % [e])|length }}",
        NESTED_LISTS + "{{ '{}'.format(e)|length }}",
        NESTED_LISTS + "{{ '{x}'.format_map({'x': e})|length }}",
        NESTED_LISTS + "{{ '%s'|format(e)|length }}",
        NESTED_LISTS + "{% if e == [1] %}{% endif %}",
        NESTED_LISTS + "{% if [1] in e %}{% endif %}",
        NESTED_LISTS + "{{ e is eq([1]) }}",
        NESTED_LISTS + "{{ e.count(1) }}",
        NESTED_LISTS + "{{ [e].index(1) }}",
        NESTED_TUPLES + "{{ {e: 1}|length }}",
        NESTED_TUPLES + "{{ {1: 1}[e] }}",
        NESTED_TUPLES + "{{ {1: 1}.get(e) }}",
        NESTED_TUPLES + "{{ dict([(e, 1)])|length }}",
    ],
)
def test_template_operation_limit(template):
    with pytest.raises(SigmaTransformationError, match="limit of 10000 operations"):
        render(template, OPERATION_LIMITED_POLICY)


@pytest.mark.parametrize(
    "template",
    [
        "{% macro m(n) %}{{ m(n + 1) }}{% endmacro %}{{ m(0) }}",
        "{% for x in [1] recursive %}{{ loop(range(100000)) }}{% endfor %}",
        "{% for x in [1] recursive %}{% for y in loop(range(100000)) %}{% endfor %}{% endfor %}",
    ],
)
def test_template_recursion_limit(template):
    with pytest.raises(SigmaTransformationError, match="recursion depth|operations"):
        render(template, LIMITED_POLICY)


@pytest.mark.parametrize(
    "template",
    [
        "{{ 2 ** 100000 }}",
        "{{ (2 ** 100000)|string|length }}",
        "{{ 7 ** 7 ** 7 ** 7 ** 7 ** 7 }}",
        "{% set x = 2 ** 10000 %}{{ (x * x) % 7 }}",
        "{% set ns = namespace(x=3) %}{% for i in range(30) %}{% set ns.x = ns.x * ns.x %}"
        "{% endfor %}",
    ],
)
def test_template_integer_limit(template):
    with pytest.raises(SigmaTransformationError, match="integer of more than"):
        render(template)


@pytest.mark.parametrize(
    "template",
    [
        "{{ '%100000d' % 1 }}",
        "{{ '%.100000f' % 1 }}",
        "{{ '%(a)100000d' % {'a': 1} }}",
        "{{ '%99999999999999999999999999999999999999d' % 1 }}",
        "{{ '%*d' % (100000, 1) }}",
        "{{ '%.*f' % (100000, 1) }}",
        "{{ '%100000d'|format(1) }}",
        "{{ '{:>100000}'.format(1) }}",
        "{{ '{:>{}}'.format(1, 100000) }}",
        "{{ '{a:>100000}'.format_map({'a': 1}) }}",
        "{{ {'a': 1}|tojson(100000) }}",
        "{{ {'a': 1}|tojson(indent=100000) }}",
    ],
)
def test_template_format_specification_limit(template):
    with pytest.raises(SigmaConfigurationError, match="Format specification|indentation"):
        render(template)


def test_template_lipsum_not_available():
    with pytest.raises(UndefinedError, match="lipsum"):
        render("{{ lipsum(5) }}")


@pytest.mark.parametrize(
    "template,error",
    [
        ("{{ 2 ** 100000 }}", "integer of more than"),
        ("{{ 'x'|center(2000000) }}", "size limit"),
        ("{{ ('x'|center(2000000))|length }}", "size limit"),
        ("{{ 'x' * 2000000 }}", "size limit"),
        ("{% set x = 'x'|center(2000000) %}", "size limit"),
        ("{% if 'x'|center(2000000) is string %}{% endif %}", "size limit"),
        ("{% autoescape 'x'|center(2000000) %}{% endautoescape %}", "size limit"),
        (
            "{% for a in range(1000) %}{% for b in range(1000) %}{% endfor %}{% endfor %}",
            "operations",
        ),
    ],
)
def test_template_not_evaluated_when_loaded(template, error):
    # Jinja2 evaluates constant expressions when it compiles a template by default. That would
    # take place before any limit applies and the result would not be counted as created value.
    pipeline = ProcessingPipeline.from_dict(
        {
            "postprocessing": [{"type": "template", "template": template}],
            "finalizers": [{"type": "template", "template": template}],
        },
        policy=LIMITED_POLICY,
    )
    transformation = pipeline.postprocessing_items[0].transformation
    assert transformation.j2template.environment.budget is None
    rules = SigmaCollection.from_yaml("""
        title: Test Title
        status: test
        logsource:
            category: test
        detection:
            sel:
                fieldA: value
            condition: sel
    """)
    with pytest.raises(SigmaTransformationError, match=error):
        TextQueryTestBackend(pipeline).convert(rules)
    assert transformation.j2template.environment.budget is None


@pytest.mark.parametrize(
    "template,expected",
    [
        (
            "{% for x in [1, 2, 3] %}{{ loop.index }}/{{ loop.length }}"
            "{% if not loop.last %},{% endif %}{% endfor %}",
            "1/3,2/3,3/3",
        ),
        ("{% for x in [1, 2, 3]|map('string') %}{{ loop.revindex }}{% endfor %}", "321"),
        ("{% for x in 'abc' if x != 'b' %}{{ x }}{% else %}-{% endfor %}", "ac"),
        ("{% for x in [] %}{{ x }}{% else %}empty{% endfor %}", "empty"),
        ("{% for x in undefined_name %}{{ x }}{% else %}empty{% endfor %}", "empty"),
        (
            "{% for x in [[1, [2]], [3]] recursive %}{% if x is iterable %}({{ loop(x) }})"
            "{% else %}{{ x }}{% endif %}{% endfor %}",
            "(1(2))(3)",
        ),
        ("{% for k, v in {'a': 1, 'b': 2}.items() %}{{ k }}={{ v }};{% endfor %}", "a=1;b=2;"),
        ("{% for x in [3, 1] %}{{ loop.cycle('a', 'b') }}{{ loop.previtem }}{% endfor %}", "ab3"),
        (
            "{{ '%05d' % 42 }}|{{ '{:>5}'.format('a') }}|{{ '%s-%s'|format('a', 'b') }}|"
            "{{ '{a}'.format_map({'a': 1}) }}|{{ '100%% %d' % 5 }}|{{ '%(a)s' % {'a': 'x'} }}",
            "00042|    a|a-b|1|100% 5|x",
        ),
        (
            "{{ 2 ** 10 }}|{{ 7 // 2 }}|{{ 7 % 3 }}|{{ 'ab' * 2 }}|{{ [1] + [2] }}|{{ 1.5 * 2 }}|"
            "{{ 'a' ~ 1 ~ none }}|{{ 7 / 2 }}|{{ 5 - 7 }}|{{ 2 ** -1 }}|{{ 0 ** 100000 }}|"
            "{{ 2.0 ** 0.5 > 1.4 }}|{{ '' * 1000000000 }}",
            "1024|3|1|abab|[1, 2]|3.0|a1None|3.5|-2|0.5|0|True|",
        ),
        (
            "{{ 'abcdef'[1:3] }}|{{ [1, 2, 3][::-1] }}|{{ 1 < 2 <= 2 }}|{{ 'a' in 'abc' }}|"
            "{{ (1, 2)[0] }}|{{ {'a': {'b': 2}}.a.b }}|{{ 'x' not in ['y'] }}|"
            "{% set k = 'a' %}{{ {k: 1, (1, 2): 2}[k] }}|{{ {(1, 2): 3}[(1, 2)] }}|"
            "{{ dict([('a', 4)], b=5) }}",
            "bc|[3, 2, 1]|True|True|1|2|True|1|3|{'a': 4, 'b': 5}",
        ),
        (
            "{% set l = [] %}{% for i in range(3) %}{% set _ = l.append(i) %}{% endfor %}"
            "{% set _ = l.extend(range(3, 5)|map('int')) %}{{ l }}{{ ','.join(l|map('string')) }}",
            "[0, 1, 2, 3, 4]0,1,2,3,4",
        ),
        (
            "{{ 'a b'|center(7) }}|{{ 'x\\ny'|indent(2) }}|{{ [3, 1, 2]|sort|join(',') }}|"
            "{{ {'a': 1}|tojson(2) }}|{{ 'abc'|replace('b', 'x') }}|"
            "{{ [1, 2, 3, 4]|batch(3, 0)|list }}|{{ [1, 2, 3]|slice(2)|list }}|"
            "{{ 'a-b'.split('-')|first }}|{{ [1, 2]|length }}|{{ 'ab'|list }}|{{ x|default('d') }}",
            '  a b  |x\n  y|1,2,3|{\n  "a": 1\n}|axc|[[1, 2, 3], [4, 0, 0]]|[[1, 2], [3]]|'
            "a|2|['a', 'b']|d",
        ),
        (
            "{{ 1 is odd }}|{{ none is none }}|{{ 'a' is in ['a'] }}|{{ x is defined }}|"
            "{{ 4 is divisibleby 2 }}|{{ [1, 2, 3]|select('odd')|list }}|"
            "{{ [{'a': 1}, {'a': 2}]|selectattr('a', 'eq', 2)|map(attribute='a')|first }}",
            "True|True|True|False|True|[1, 3]|2",
        ),
        (
            "{% macro m(a, b='x') %}{{ a }}{{ b }}{{ caller() if caller else '' }}{% endmacro %}"
            "{{ m(1) }}{% call m(2, b='y') %}!{% endcall %}"
            "{% filter upper %}abc{% endfilter %}{% set s %}x{{ 1 }}{% endset %}{{ s }}",
            "1x2y!ABCx1",
        ),
        (
            "{{ rule.title }}|{{ query }}|{{ rule.tags }}|{{ rule.level }}",
            'Test Title|mappedA="value"|[]|None',
        ),
    ],
)
def test_template_limits_keep_template_features(template, expected):
    assert render(template) == expected
    assert render(
        template,
        SigmaPolicy(allow_jinja_templates=True, max_template_operations=None, max_query_size=None),
    ) == (expected)


def test_template_limits_keep_autoescape():
    template = "{{ '<b>' }}|{{ '<b>'|safe }}|{{ '<' ~ '>' }}|{{ ['<'] }}|{{ '{}'.format('<') }}"
    assert render(template, autoescape=True) == ("&lt;b&gt;|<b>|&lt;&gt;|[&#39;&lt;&#39;]|&lt;")
    assert render(template) == "<b>|<b>|<>|['<']|<"


def test_template_limits_large_finalizer_output():
    # A template that processes many queries in the usual way stays far below the limits.
    finalizer = TemplateFinalizer(
        "{% macro line(query, number) %}{{ number }}/{{ queries|length }}: "
        "{{ query|upper|trim }}{% endmacro %}"
        "{% for query in queries %}{{ line(query, loop.index) }}\n{% endfor %}"
        "{{ queries|join(' OR ')|length }}"
    )
    finalizer.set_pipeline(ProcessingPipeline())
    queries = [f"field{i}=value{i}" * 10 for i in range(20_000)]
    lines = finalizer.apply(queries).splitlines()
    assert len(lines) == 20_001
    assert lines[0] == "1/20000: " + queries[0].upper()
    assert lines[-1] == str(sum(map(len, queries)) + 4 * 19_999)


def test_template_limits_disabled_by_policy():
    loops = "{% for a in range(300) %}{% for b in range(300) %}{% endfor %}{% endfor %}ok"
    with pytest.raises(SigmaTransformationError, match="operations"):
        render(loops, LIMITED_POLICY)
    assert (
        render(loops, SigmaPolicy(allow_jinja_templates=True, max_template_operations=None)) == "ok"
    )
    assert render(loops) == "ok"

    large = "{{ ('A' * 200000)|length }}"
    with pytest.raises(SigmaTransformationError, match="size limit"):
        render(large, LIMITED_POLICY)
    assert render(large, SigmaPolicy(allow_jinja_templates=True, max_query_size=None)) == "200000"
    assert render(large) == "200000"


def test_template_finalizer_size_limit_from_output_size(rule_collection):
    def finalize(policy):
        pipeline = ProcessingPipeline.from_dict(
            {"finalizers": [{"type": "template", "template": "{{ ('A' * 20000)|length }}"}]},
            policy=policy,
        )
        return convert(pipeline, rule_collection)

    assert finalize(SigmaPolicy(allow_jinja_templates=True, max_query_size=100)) == "20000"
    with pytest.raises(SigmaTransformationError, match="size limit"):
        finalize(SigmaPolicy(allow_jinja_templates=True, max_output_size=1000))


def test_template_budget_is_per_rendering():
    # Each query gets the whole budget, it isn't used up by the queries before.
    template = "{% for i in range(6000) %}{% endfor %}{{ query }}"
    pipeline = ProcessingPipeline.from_dict(
        {"postprocessing": [{"type": "template", "template": template}]}, policy=LIMITED_POLICY
    )
    transformation = pipeline.postprocessing_items[0].transformation
    rule = SigmaRule.from_yaml("""
        title: Test
        status: test
        logsource:
            category: test
        detection:
            sel:
                field: value
            condition: sel
    """)
    assert [transformation.apply(rule, f"query{i}") for i in range(3)] == [
        "query0",
        "query1",
        "query2",
    ]


def test_template_environment_without_rendering_budget():
    # Code that uses the template object directly is not limited.
    transformation = QueryTemplateTransformation("{{ ('A' * 200000)|center(300000)|length }}")
    assert transformation.j2template.render() == "300000"
