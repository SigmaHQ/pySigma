from __future__ import annotations

from abc import abstractmethod
from dataclasses import dataclass, field
import json
from typing import Any, Type, TYPE_CHECKING

import yaml
from jinja2.exceptions import TemplateError
from sigma.exceptions import SigmaConfigurationError, SigmaError, SigmaTransformationError

from sigma.processing.templates import TemplateBase, check_jinja_templates_allowed

if TYPE_CHECKING:
    from sigma.processing.pipeline import ProcessingPipeline
    from sigma.policy import SigmaPolicy


@dataclass
class Finalizer:
    """Conversion output transformation base class."""

    _pipeline: "ProcessingPipeline" | None = field(init=False, compare=False, default=None)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finalizer":
        try:
            return cls(**d)
        except SigmaError:
            raise
        except (TypeError, ValueError, RecursionError, TemplateError) as e:
            raise SigmaConfigurationError("Error in instantiation of finalizer: " + str(e)) from e

    def set_pipeline(self, pipeline: "ProcessingPipeline") -> None:
        if self._pipeline is None:
            self._pipeline = pipeline
        else:
            raise SigmaTransformationError("Pipeline for finalizer was already set.")

    def check_policy(self, policy: "SigmaPolicy") -> None:
        """
        Raise an error if a setting of the finalizer exceeds a limit of the policy. Called when a
        pipeline definition is loaded, so that the error isn't only reported after the conversion.
        """

    def _max_output_size(self) -> int | None:
        """Output size limit of the effective policy."""
        from sigma.policy import default_policy

        policy = self._pipeline.resolve_policy() if self._pipeline is not None else default_policy
        return policy.max_output_size

    @abstractmethod
    def apply(self, queries: list[Any]) -> Any:
        """Finalize output by applying a transformation to the list of generated and postprocessed queries.

        :param queries: List of converted and postprocessed queries that should be finalized.
        :type queries: list[Any]
        :return: Output that can be used in further processing of the conversion result.
        :rtype: Any
        """


@dataclass
class ConcatenateQueriesFinalizer(Finalizer):
    """Concatenate queries with a given separator and embed result within a prefix or suffix
    string. A single string (e.g. the output of a previous finalizer) is handled as one query."""

    separator: str = "\n"
    prefix: str = ""
    suffix: str = ""

    def __post_init__(self) -> None:
        for name in ("separator", "prefix", "suffix"):
            if not isinstance(getattr(self, name), str):
                raise SigmaConfigurationError(f"Concatenation finalizer {name} must be a string.")

    def apply(self, queries: list[str] | str) -> str:
        if isinstance(queries, str):
            queries = [queries]
        max_output_size = self._max_output_size()
        if max_output_size is not None:
            size = (
                len(self.prefix)
                + len(self.suffix)
                + sum(len(str(query)) for query in queries)
                + len(self.separator) * max(len(queries) - 1, 0)
            )
            if size > max_output_size:
                raise SigmaTransformationError(
                    f"Concatenated output exceeds the size limit of {max_output_size} characters."
                )
        return self.prefix + self.separator.join(queries) + self.suffix


@dataclass
class JSONFinalizer(Finalizer):
    """Serialize queries as JSON. *indent* is the number of spaces or the string used for
    indentation of pretty-printed output. The number or the length of the string is limited to
    max_json_indent of the policy (default 16)."""

    indent: int | str | None = None

    def __post_init__(self) -> None:
        if not (
            self.indent is None
            or (
                isinstance(self.indent, int)
                and not isinstance(self.indent, bool)
                and self.indent >= 0
            )
            or isinstance(self.indent, str)
        ):
            raise SigmaConfigurationError(
                "JSON finalizer indent must be a non-negative integer or a string."
            )

    def check_policy(self, policy: "SigmaPolicy") -> None:
        limit = policy.max_json_indent
        if limit is None or self.indent is None:
            return
        size = len(self.indent) if isinstance(self.indent, str) else self.indent
        if size > limit:
            raise SigmaConfigurationError(
                f"JSON finalizer indent must be an integer between 0 and {limit} or a string of at "
                f"most {limit} characters (max_json_indent)."
            )

    def apply(self, queries: list[Any]) -> str:
        from sigma.policy import default_policy

        self.check_policy(
            default_policy if self._pipeline is None else self._pipeline.resolve_policy()
        )
        return json.dumps(queries, indent=self.indent)


@dataclass
class YAMLFinalizer(Finalizer):
    indent: int | None = None

    def __post_init__(self) -> None:
        if self.indent is not None and (
            not isinstance(self.indent, int) or isinstance(self.indent, bool)
        ):
            raise SigmaConfigurationError("YAML finalizer indent must be an integer.")

    def apply(self, queries: list[Any]) -> str:
        return yaml.safe_dump(queries, indent=self.indent)


@dataclass
class TemplateFinalizer(Finalizer, TemplateBase):
    """Apply Jinja2 template provided as template object variable to the queries. The following
    variables are available in the context:

    * queries: all post-processed queries generated by the backend.
    * pipeline: data of the Sigma processing pipeline where this transformation is applied
      including all current state information in pipeline.state.

    All variables contain only plain data and no Python objects of pySigma.

    if *path* is given, *template* is considered as a relative path to a template file below the
    specified path. If it is not provided, the template is specified as plain string. *autoescape*
    controls the Jinja2 HTML/XML auto-escaping.

    if *vars* is given, it should point to a Python file containing helper functions and variables
    to be made available in the Jinja2 template context. See TemplateBase for details on the format.
    """

    def apply(self, queries: list[Any]) -> str:
        return self.render_template(queries=queries, pipeline=self._pipeline)


@dataclass
class NestedFinalizer(Finalizer):
    """Apply a list of finalizers to the queries in a nested fashion."""

    finalizers: list[Finalizer]
    _nested_pipeline: "ProcessingPipeline" = field(init=False, compare=False)

    def __post_init__(self) -> None:
        from sigma.processing.pipeline import (
            ProcessingPipeline,
        )  # TODO: move to top after restructuring code.

        self._nested_pipeline = ProcessingPipeline(finalizers=self.finalizers)

    @classmethod
    def from_dict(
        cls,
        d: dict[str, Any],
        policy: "SigmaPolicy | None" = None,
    ) -> "NestedFinalizer":
        if "finalizers" not in d:
            raise SigmaConfigurationError("Nested finalizer requires a 'finalizers' key.")
        if not isinstance(d["finalizers"], list):
            raise SigmaConfigurationError(
                "Nested finalizer 'finalizers' must be a list, not "
                + type(d["finalizers"]).__name__
            )
        fs: list[Finalizer] = []
        for finalizer in d["finalizers"]:
            if not isinstance(finalizer, dict):
                raise SigmaConfigurationError(
                    f"Finalizer must be a mapping, not {type(finalizer).__name__}"
                )
            finalizer = finalizer.copy()
            finalizer.pop("allow_template_vars", None)  # Strip untrusted YAML value
            finalizer.pop("vars_allowed_paths", None)  # Strip untrusted YAML value
            finalizer.pop("allow_external_sources", None)  # Strip untrusted YAML value
            finalizer.pop("restrict_template_path", None)  # Strip untrusted YAML value
            finalizer.pop("policy", None)  # Strip untrusted YAML value
            try:
                finalizer_type = finalizer.pop("type")
            except KeyError:
                raise SigmaConfigurationError("Finalizer type not specified for: " + str(finalizer))

            try:
                finalizer_cls = finalizers[finalizer_type]
            except (KeyError, TypeError):  # TypeError: the type is not hashable, e.g. a list
                raise SigmaConfigurationError(f"Finalizer '{finalizer_type}' is unknown")
            import sigma as _sigma

            effective_policy = policy or _sigma.policy.default_policy
            if issubclass(finalizer_cls, TemplateBase):
                check_jinja_templates_allowed(policy)
                finalizer["policy"] = policy
                finalizer["restrict_template_path"] = not effective_policy.allow_external_sources
                fs.append(finalizer_cls.from_dict(finalizer))
            elif finalizer_cls is cls:
                fs.append(
                    cls.from_dict(
                        finalizer,
                        policy=policy,
                    )
                )
            else:
                fs.append(finalizer_cls.from_dict(finalizer))
        return cls(finalizers=fs)

    def check_policy(self, policy: "SigmaPolicy") -> None:
        for finalizer in self.finalizers:
            finalizer.check_policy(policy)

    def apply(self, queries: list[Any]) -> Any:
        if self._pipeline is not None:  # nested finalizers are subject to the pipeline's policy
            self._nested_pipeline.policy = self._pipeline.policy
        return self._nested_pipeline.finalize(queries)


finalizers: dict[str, Type[Finalizer]] = {
    "concat": ConcatenateQueriesFinalizer,
    "json": JSONFinalizer,
    "yaml": YAMLFinalizer,
    "template": TemplateFinalizer,
    "nested": NestedFinalizer,
}
