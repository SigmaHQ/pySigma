"""Regression tests for template sandbox escapes from untrusted processing pipelines."""

import os
import platform

import pytest
from jinja2.exceptions import SecurityError, TemplateNotFound, UndefinedError

from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaConfigurationError, SigmaSecurityError
from sigma.processing.pipeline import ProcessingPipeline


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
        policy=SigmaPolicy(allow_external_sources=True),
    )
    assert convert(pipeline, rule_collection) == ['hidden:mappedA="value"']


def test_template_path_allowed_with_external_sources_opt_in(secret_dir, rule_collection):
    from sigma.policy import SigmaPolicy
    from sigma.policy.regex_engine import RE2RegexEngine

    policy = SigmaPolicy(regex_engine=RE2RegexEngine(), allow_external_sources=True)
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
            policy=SigmaPolicy(allow_template_vars=True, vars_allowed_paths=(str(tmp_path),)),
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
