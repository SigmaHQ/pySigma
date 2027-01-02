from __future__ import annotations

from typing import Any, ClassVar
from dataclasses import dataclass, field, replace

from sigma.exceptions import SigmaPolicyError, SigmaTransformationError
from sigma.policy.regex_engine import RE2RegexEngine, RegexEngine


def stricter_limit(a: int | None, b: int | None) -> int | None:
    """
    Return the stricter one of two optional limits: the smaller value, where None (limit
    disabled) counts as infinity.
    """
    if a is None:
        return b
    if b is None:
        return a
    return min(a, b)


@dataclass
class SigmaPolicy:
    """Carries regex and security-related runtime settings for pySigma.

    Instances can be attached to a processing pipeline or passed to pipeline factory
    methods to control behavior such as regex selection, template vars execution and
    external source access.

    *max_rule_elements* limits the number of detection items and values and
    *max_rule_string_length* the total length of the string values a detection item
    transformation may grow a rule to. *max_collection_expansion* limits the nodes that the
    ``global`` and ``repeat`` collection actions add to a collection, *max_condition_nodes* the
    condition tree nodes that multiple references to detections add to a rule,
    *max_condition_depth* the nesting depth of the condition of a rule or correlation rule,
    *max_correlation_query_length* the total length of the queries referenced by a correlation
    rule and *max_modifier_growth* the characters that the modifiers of a detection item add to
    its values. *max_query_size* limits the length of a query produced by a query postprocessing
    item and *max_output_size* the length of the output produced by a finalizer.
    *max_regex_program_size* limits the total size of the large regular expressions in a
    collection of rules. *max_yaml_depth* limits the nesting depth of a YAML document and
    *max_alias_expansion* the nodes that the aliases of a YAML document add to it, where a string
    counts as one more node for each *alias_expansion_chars_per_node* characters.
    *max_placeholder_expansions* limits the values created by replacing the placeholders of one
    value, *max_windash_dashes* the dashes that the ``windash`` modifier expands in one value,
    *max_json_indent* the indentation of the ``json`` finalizer, *max_format_spec_number* the
    widths and precisions in simple templates and query expressions and
    *max_external_response_size* the bytes loaded from a file, an HTTP endpoint or a command.
    *max_regex_work* limits the work that the regular expressions of a processing pipeline spend
    on one rule and its queries, counted as searched characters multiplied by the size of the
    compiled pattern. *max_template_operations* limits the operations (loop iterations, calls,
    filters, operators) that one rendering of a Jinja2 template may execute. ``None`` disables a
    limit.

    *allow_jinja_templates* enables Jinja2 templates (``template`` query postprocessing and
    finalizer) in processing pipelines that are loaded from YAML or dictionaries.

    *allow_external_sources* enables all placeholder transformations that load data from
    external sources and lifts the restriction of template paths. *allow_file_sources*,
    *allow_http_sources* and *allow_command_sources* enable only the transformations that read
    local files, request HTTP endpoints or run commands.
    """

    regex_engine: RegexEngine = field(default_factory=RE2RegexEngine)
    allow_template_vars: bool = False
    vars_allowed_paths: tuple[str, ...] | None = None
    allow_external_sources: bool = False
    max_rule_elements: int | None = 100_000
    max_rule_string_length: int | None = 1_000_000
    max_collection_expansion: int | None = 500_000
    max_condition_nodes: int | None = 50_000
    max_correlation_query_length: int | None = 10_000_000
    max_modifier_growth: int | None = 100_000
    max_query_size: int | None = 10_000_000
    max_output_size: int | None = 100_000_000
    # New fields go to the end, so that positional arguments keep their meaning.
    max_regex_program_size: int | None = 250_000
    max_condition_depth: int | None = 50
    max_yaml_depth: int | None = 50
    max_alias_expansion: int | None = 10_000
    alias_expansion_chars_per_node: int | None = 100
    max_placeholder_expansions: int | None = 200
    max_windash_dashes: int | None = 3
    max_json_indent: int | None = 16
    max_format_spec_number: int | None = 1000
    max_external_response_size: int | None = 10 * 1024 * 1024
    max_regex_work: int | None = 500_000_000
    max_template_operations: int | None = 10_000_000
    allow_file_sources: bool = False
    allow_http_sources: bool = False
    allow_command_sources: bool = False
    allow_jinja_templates: bool = False

    #: Names of the numeric limit fields. If two policies are combined, the stricter (smaller)
    #: value of each of these fields is used, see with_stricter_limits. Add new limit fields here.
    limit_fields: ClassVar[tuple[str, ...]] = (
        "max_rule_elements",
        "max_rule_string_length",
        "max_collection_expansion",
        "max_condition_nodes",
        "max_condition_depth",
        "max_correlation_query_length",
        "max_modifier_growth",
        "max_query_size",
        "max_output_size",
        "max_regex_program_size",
        "max_yaml_depth",
        "max_alias_expansion",
        "alias_expansion_chars_per_node",
        "max_placeholder_expansions",
        "max_windash_dashes",
        "max_json_indent",
        "max_format_spec_number",
        "max_external_response_size",
        "max_regex_work",
        "max_template_operations",
    )

    def with_stricter_limits(self, other: SigmaPolicy) -> SigmaPolicy:
        """
        Return a copy of this policy where each limit (see limit_fields) is the stricter one of
        the limits of this and the other policy. All other settings are taken from this policy.
        """
        limits: dict[str, Any] = {
            name: stricter_limit(getattr(self, name), getattr(other, name))
            for name in self.limit_fields
        }
        return replace(self, **limits)

    def __post_init__(self) -> None:
        for name in self.limit_fields:
            value = getattr(self, name)
            if value is not None and (
                not isinstance(value, int) or isinstance(value, bool) or value <= 0
            ):
                raise SigmaPolicyError(f"Policy setting {name} must be a positive integer or None.")


def check_output_size(value: Any, limit: int | None, description: str = "Output") -> None:
    """Raise a SigmaTransformationError if *value* is a string longer than *limit*."""
    if limit is not None and isinstance(value, (str, bytes)) and len(value) > limit:
        raise SigmaTransformationError(
            f"{description} exceeds the size limit of {limit} characters."
        )


from sigma.policy.profiles import SafePolicy  # noqa: E402

default_policy: SigmaPolicy = SafePolicy
