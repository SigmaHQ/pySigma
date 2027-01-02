from collections.abc import ItemsView, Iterator, KeysView, ValuesView
from dataclasses import dataclass
import importlib.util
import os
import re
import sys
from types import ModuleType
from typing import Any, Callable, TYPE_CHECKING

from jinja2.sandbox import SandboxedEnvironment, SandboxedFormatter
from jinja2 import Environment, FileSystemLoader, StrictUndefined, TemplateNotFound
from jinja2.exceptions import SecurityError, UndefinedError
from jinja2.nodes import EvalContext
from jinja2.runtime import Context, Undefined

from sigma.exceptions import (
    SigmaConfigurationError,
    SigmaError,
    SigmaSecurityError,
    SigmaTransformationError,
)
from sigma.processing.template_sandbox import (
    CHARACTER_BUDGET_FACTOR,
    LimitedSandboxedEnvironment,
    TemplateBudget,
)

if TYPE_CHECKING:
    from sigma.policy import SigmaPolicy

PYSIGMA_ALLOW_VARS_EXECUTION_ENV = "PYSIGMA_ALLOW_VARS_EXECUTION"

# Attributes that Jinja2 uses to mark functions: the first one is set by pass_context,
# pass_eval_context and pass_environment, the others declare a function as unsafe for the sandbox.
_JINJA_FUNCTION_MARKERS = ("jinja_pass_arg", "unsafe_callable", "alters_data")


def _to_data(value: Any) -> Any:
    """Convert *value* into plain data. Lazy iterables become lists."""
    from sigma.processing.template_data import to_template_data

    if isinstance(value, (Iterator, KeysView, ValuesView, ItemsView, range)):
        value = list(value)
    return to_template_data(value)


def _argument_from_template(value: Any) -> Any:
    """
    Convert an argument that a template passes to an exported function, so that the function can't
    give objects to the template by means of this argument:

    * Callables, e.g. macros, are wrapped and get only plain data as their arguments.
    * Containers are copied. Objects that the function stores in them don't get into the template.
    * The same applies to the content of a context that Jinja2 passes to the function.
    """
    if isinstance(value, (Undefined, EvalContext, Environment)):
        return value
    if isinstance(value, Context):
        context = type(value)(
            value.environment,
            {k: _argument_from_template(v) for k, v in value.get_all().items()},
            value.name,
            {},
        )
        context.eval_ctx = value.eval_ctx
        return context
    if callable(value):

        def callback(*args: Any, **kwargs: Any) -> Any:
            # The result can be a container of the template as well.
            return _argument_from_template(
                value(*map(_to_data, args), **{k: _to_data(v) for k, v in kwargs.items()})
            )

        return callback
    return _to_data(value)


def _export_to_template(name: str, value: Any) -> Any:
    """
    Convert the export *name* of a template vars file into an object that can be used by untrusted
    templates without giving access to anything else than the export itself.

    Functions are wrapped, so that a template gets only plain data from them, as their result as
    well as by means of callables and containers passed as arguments. Values are converted into
    plain data. Modules and classes are refused, because a template could reach arbitrary code from
    them.
    """
    if isinstance(value, (ModuleType, type)):
        kind = "module" if isinstance(value, ModuleType) else "class"
        raise SigmaSecurityError(
            f"Template vars file exports the {kind} '{name}'. Modules and classes can't be "
            "exported to templates, export a function that returns the required data instead."
        )
    if not callable(value):
        return _to_data(value)

    def call(*args: Any, **kwargs: Any) -> Any:
        return _to_data(
            value(
                *map(_argument_from_template, args),
                **{k: _argument_from_template(v) for k, v in kwargs.items()},
            )
        )

    for marker in _JINJA_FUNCTION_MARKERS:
        for source in (value, value.__call__):  # a callable object can have a marked __call__
            if hasattr(source, marker):
                setattr(call, marker, getattr(source, marker))
                break
    return call


def _hidden_path_component(path: str, base: str) -> str | None:
    """Return the first component of *path* below the directory *base* that is hidden, i.e. its
    name begins with a dot, or None if there is none."""
    for component in os.path.relpath(path, base).split(os.sep):
        if component.startswith(".") and component not in (".", ".."):
            return component
    return None


class _ConfinedFileSystemLoader(FileSystemLoader):
    """File system loader that refuses templates that resolve (e.g. via symbolic links) to a
    location outside of the search path, and hidden files and files in hidden directories below
    the search path (e.g. ``.env`` or ``.git/config``). A template file is rendered into the
    output, so a pipeline must not be able to choose such files as its template."""

    def get_source(
        self, environment: Environment, template: str
    ) -> tuple[str, str, Callable[[], bool]]:
        source, filename, uptodate = super().get_source(environment, template)
        real_filename = os.path.realpath(filename)
        bases = [
            base
            for base in map(os.path.realpath, self.searchpath)
            if real_filename.startswith(base + os.sep)
        ]
        if not bases:
            raise TemplateNotFound(
                template, f"Template '{template}' is outside of the template directory."
            )
        if all(_hidden_path_component(real_filename, base) for base in bases):
            raise TemplateNotFound(
                template,
                f"Template '{template}' is a hidden file or in a hidden directory, which is "
                "not allowed.",
            )
        return source, filename, uptodate


def check_jinja_templates_allowed(policy: "SigmaPolicy | None") -> None:
    """
    Raise a SigmaSecurityError if *policy* (default: the global default policy) doesn't allow
    Jinja2 templates in processing pipeline definitions. Called when a ``template`` query
    postprocessing item or finalizer is loaded from YAML or a dictionary. Template objects that
    are created by Python code are not restricted.
    """
    import sigma.policy

    if (policy or sigma.policy.default_policy).allow_jinja_templates is not True:
        raise SigmaSecurityError(
            "Jinja2 templates in processing pipeline definitions are disabled by default for "
            "security reasons: a template can read the data of rules and the pipeline, render "
            "files from the template path and consume considerable resources. To enable them, "
            "set allow_jinja_templates=True in the SigmaPolicy used for the pipeline."
        )


class _SigmaSimpleTemplateFormatter(SandboxedFormatter):
    """str.format()-compatible formatter used for simple templates. Field lookups are routed
    through the Jinja2 sandbox (no underscore-prefixed attributes) and format specifications with
    large widths or precisions are rejected."""

    def __init__(
        self, max_output_size: int | None = None, policy: "SigmaPolicy | None" = None
    ) -> None:
        super().__init__(SandboxedEnvironment(undefined=StrictUndefined))
        from sigma.policy import default_policy

        self.max_output_size = max_output_size
        self.max_format_spec_number = (policy or default_policy).max_format_spec_number
        self.output_size = 0

    def format_field(self, value: Any, format_spec: str) -> Any:
        limit = self.max_format_spec_number
        if limit is not None and any(
            int(number) > limit for number in re.findall(r"\d+", format_spec)
        ):
            raise SigmaConfigurationError(
                f"Format specification '{format_spec}' exceeds the allowed size limit of "
                f"{limit}."
            )
        result = super().format_field(value, format_spec)
        self.output_size += len(result)
        if self.max_output_size is not None and self.output_size > self.max_output_size:
            raise SigmaTransformationError(
                f"Formatted template exceeds the size limit of {self.max_output_size} characters."
            )
        return result


def format_simple_template(
    template: str,
    max_output_size: int | None = None,
    policy: "SigmaPolicy | None" = None,
    **kwargs: Any,
) -> str:
    """Render a str.format() template in a sandboxed way. If *max_output_size* is given, the
    formatted fields must not exceed this number of characters. The widths and precisions of format
    specifications are limited by the policy (default: global default policy). The arguments are
    converted into plain data before they are passed to the template."""
    from sigma.processing.template_data import to_template_data

    try:
        return _SigmaSimpleTemplateFormatter(max_output_size, policy).format(
            template, **{name: to_template_data(value) for name, value in kwargs.items()}
        )
    except SecurityError as e:
        raise SigmaSecurityError(f"Access denied in simple template: {e}") from e
    except UndefinedError as e:
        raise SigmaConfigurationError(f"Undefined value in simple template: {e}") from e
    except SigmaError:
        raise
    except (ValueError, LookupError, TypeError) as e:  # invalid format string or unknown field
        raise SigmaConfigurationError(f"Invalid simple template: {e}") from e


@dataclass
class TemplateBase:
    """Base class for Jinja template postprocessors and finalizers.

    If *vars* is provided, it should point to a Python file containing helper functions
    and variables to be made available in the Jinja2 template context. The Python file
    should define a dictionary named 'vars' containing the functions/variables to export.

    **Security warning:** The *vars* feature executes arbitrary Python code from the
    specified file. It is disabled by default and must be explicitly enabled via the
    ``SigmaPolicy.allow_template_vars`` or by setting the environment variable
    ``PYSIGMA_ALLOW_VARS_EXECUTION=1``.

    When enabled, the resolved vars file path is checked against
    ``SigmaPolicy.vars_allowed_paths``. The file must reside under (or in a subdirectory
    of) one of the listed base directories. If ``vars_allowed_paths`` is ``None`` no path
    restriction is applied.

    Templates in pipelines that are loaded from YAML or dictionaries must be enabled with
    ``SigmaPolicy.allow_jinja_templates``, otherwise loading such a pipeline fails with a
    ``SigmaSecurityError``. Template objects created by Python code don't need this.

    Templates are rendered by :meth:`render_template`, which passes only plain data to the
    template, see :func:`sigma.processing.template_data.to_template_data`. Live pySigma objects
    are never accessible from a template. In addition, templates are rendered in the Jinja2
    sandbox, which denies the access to internal attributes of the data.

    The resources a template consumes are limited, see
    :mod:`sigma.processing.template_sandbox`: one rendering may execute at most
    ``SigmaPolicy.max_template_operations`` operations and create at most ten times the
    characters that its result is allowed to have (``max_query_size`` or ``max_output_size`` of
    the policy). Nothing is evaluated when the template is loaded. These limits mitigate
    templates that consume excessive CPU time or memory, but they are not a complete protection.
    The ``lipsum`` function of Jinja2 is not available.

    The exports of an opted-in vars file are restricted in the same way: templates can call
    exported functions, but get only plain data as their result. The functions get copies of the
    arguments, and macros passed as arguments receive only plain data. Exported values are
    converted into plain data. Exported modules and classes are refused with a ``SigmaSecurityError``.

    If *restrict_template_path* is set (the default for pipelines loaded from YAML or
    dictionaries unless ``SigmaPolicy.allow_external_sources`` is enabled), the template
    directory *path* must resolve to a location below one of ``vars_allowed_paths`` (by
    default the directory of the pipeline file), and template files resolving outside of it
    (e.g. via symbolic links) are refused. Hidden files and directories (names that begin with a
    dot, e.g. ``.env`` or ``.git``) are refused as template directory and as template file.
    Apart from that, a pipeline can render each file below the allowed directories as a template
    into its output, so these directories shouldn't contain confidential files.

    Example Python vars file:
        def format_price(amount, currency='€'):
            return f'{amount:.2f}{currency}'

        vars = {
            'format_price': format_price,
        }
    """

    template: str
    path: str | None = None
    autoescape: bool = False
    vars: str | None = None
    policy: "SigmaPolicy | None" = None
    restrict_template_path: bool = False

    def __post_init__(self) -> None:
        env = LimitedSandboxedEnvironment(autoescape=self.autoescape)
        if self.path is None:
            self.j2template = env.from_string(self.template)
        else:
            if self.restrict_template_path:
                self._check_template_path(self.path)
                env.loader = _ConfinedFileSystemLoader(self.path)
            else:
                env.loader = FileSystemLoader(self.path)
            self.j2template = env.get_template(self.template)

        # Load custom variables/functions from Python file if provided
        if self.vars is not None:
            if not self._vars_execution_allowed():
                raise SigmaSecurityError(
                    "The 'vars' feature executes Python code from an external file and is "
                    "disabled by default for security reasons. To enable it, set "
                    "allow_template_vars=True in the SigmaPolicy used for the pipeline or set the environment "
                    f"variable {PYSIGMA_ALLOW_VARS_EXECUTION_ENV}=1."
                )
            custom_vars = self._load_vars_from_file(self.vars)
            self.j2template.globals.update(
                {name: _export_to_template(name, value) for name, value in custom_vars.items()}
            )

    def _template_policy(self) -> "SigmaPolicy":
        """Policy that limits the rendering: the one of the pipeline, else the own one or the
        global default."""
        from sigma.policy import default_policy

        pipeline = getattr(self, "_pipeline", None)
        if pipeline is not None:
            policy: "SigmaPolicy" = pipeline.resolve_policy()
            return policy
        return self.policy or default_policy

    def _template_size_limit(self, policy: "SigmaPolicy") -> int | None:
        """Size limit of the result of the template. Overridden by the classes that know what
        the template is used for."""
        return policy.max_output_size

    def render_template(self, **variables: Any) -> str:
        """Render the template with *variables* converted into plain data."""
        from sigma.processing.template_data import to_template_data

        policy = self._template_policy()
        size_limit = self._template_size_limit(policy)
        template_environment = self.j2template.environment
        environment = (
            template_environment
            if isinstance(template_environment, LimitedSandboxedEnvironment)
            else None
        )
        if environment is not None:
            previous_budget = environment.budget
            environment.budget = TemplateBudget(
                max_operations=policy.max_template_operations,
                max_characters=(
                    None if size_limit is None else size_limit * CHARACTER_BUDGET_FACTOR
                ),
                max_format_spec_number=policy.max_format_spec_number,
                max_json_indent=policy.max_json_indent,
            )
        try:
            return self.j2template.render(
                {name: to_template_data(value) for name, value in variables.items()}
            )
        except RecursionError as e:
            raise SigmaTransformationError("Template exceeds the maximum recursion depth.") from e
        finally:
            if environment is not None:
                environment.budget = previous_budget

    def _check_template_path(self, path: str) -> None:
        """Template directories from untrusted pipeline definitions must reside below one of the
        allowed base directories (by default the directory of the pipeline file)."""
        real_path = os.path.realpath(path)
        vars_allowed_paths = self.policy.vars_allowed_paths if self.policy is not None else None
        if vars_allowed_paths is None:
            raise SigmaSecurityError(
                f"Template path '{path}' is not allowed because no allowed base directory is "
                "known. Load the pipeline with source_path or policy.vars_allowed_paths, or pass "
                "a policy with allow_external_sources=True to allow arbitrary template directories."
            )
        real_bases = [os.path.realpath(base) for base in vars_allowed_paths]
        matching_bases = [
            base for base in real_bases if real_path == base or real_path.startswith(base + os.sep)
        ]
        if not matching_bases:
            raise SigmaSecurityError(
                f"Template path '{real_path}' is outside the allowed base directories: "
                f"{', '.join(real_bases)}"
            )
        hidden = [_hidden_path_component(real_path, base) for base in matching_bases]
        if all(hidden):
            raise SigmaSecurityError(
                f"Template path '{real_path}' is not allowed because '{hidden[0]}' is a hidden "
                "directory."
            )

    def _vars_execution_allowed(self) -> bool:
        """Check if vars execution is allowed via policy or environment variable."""
        if self.policy is not None and self.policy.allow_template_vars:
            return True
        return os.environ.get(PYSIGMA_ALLOW_VARS_EXECUTION_ENV, "").lower() in ("1", "true")

    def _load_vars_from_file(self, vars_path: str) -> Any:
        """Load variables and functions from a Python file.

        The Python file should define a dictionary named 'vars' containing
        the functions/variables to make available in templates.

        :param vars_path: Path to the Python file
        :return: Dictionary of variables to add to template globals
        """
        vars_path = os.path.realpath(vars_path)
        vars_allowed_paths = self.policy.vars_allowed_paths if self.policy is not None else None

        if vars_allowed_paths is not None:
            if not any(
                vars_path.startswith(os.path.realpath(base) + os.sep)
                or vars_path == os.path.realpath(base)
                for base in vars_allowed_paths
            ):
                raise SigmaSecurityError(
                    f"Vars file '{vars_path}' is outside the allowed base directories: "
                    f"{', '.join(os.path.realpath(p) for p in vars_allowed_paths)}"
                )

        try:
            spec = importlib.util.spec_from_file_location("template_vars", vars_path)
        except (FileNotFoundError, OSError) as e:
            raise ValueError(f"Could not load vars file: {vars_path}") from e

        if spec is None or spec.loader is None:
            raise ValueError(f"Could not load vars file: {vars_path}")

        module_name = f"_pysigma_template_vars_{id(spec)}"
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module

        try:
            spec.loader.exec_module(module)
        except FileNotFoundError as e:
            raise ValueError(f"Could not load vars file: {vars_path}") from e
        finally:
            sys.modules.pop(module_name, None)

        if not hasattr(module, "vars"):
            raise ValueError(f"Vars file {vars_path} must define a 'vars' dictionary")

        return module.vars
