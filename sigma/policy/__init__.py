from __future__ import annotations

from dataclasses import dataclass, field

from sigma.exceptions import SigmaPolicyError
from sigma.policy.regex_engine import RE2RegexEngine, RegexEngine


@dataclass
class SigmaPolicy:
    """Carries regex and security-related runtime settings for pySigma.

    Instances can be attached to a processing pipeline or passed to pipeline factory
    methods to control behavior such as regex selection, template vars execution and
    external source access.

    *max_rule_elements* limits the number of detection items and values and
    *max_rule_string_length* the total length of the string values a detection item
    transformation may grow a rule to. ``None`` disables a limit.
    """

    regex_engine: RegexEngine = field(default_factory=RE2RegexEngine)
    allow_template_vars: bool = False
    vars_allowed_paths: tuple[str, ...] | None = None
    allow_external_sources: bool = False
    max_rule_elements: int | None = 100_000
    max_rule_string_length: int | None = 1_000_000

    def __post_init__(self) -> None:
        for name in ("max_rule_elements", "max_rule_string_length"):
            value = getattr(self, name)
            if value is not None and (
                not isinstance(value, int) or isinstance(value, bool) or value <= 0
            ):
                raise SigmaPolicyError(f"Policy setting {name} must be a positive integer or None.")


from sigma.policy.profiles import SafePolicy  # noqa: E402

default_policy: SigmaPolicy = SafePolicy
