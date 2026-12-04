from __future__ import annotations

from typing import Any, ClassVar
from dataclasses import dataclass, field, replace

from sigma.exceptions import SigmaTransformationError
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

    *max_query_size* limits the length of a query produced by a query postprocessing item and
    *max_output_size* the length of the output produced by a finalizer. ``None`` disables a limit.
    """

    regex_engine: RegexEngine = field(default_factory=RE2RegexEngine)
    allow_template_vars: bool = False
    vars_allowed_paths: tuple[str, ...] | None = None
    allow_external_sources: bool = False
    max_query_size: int | None = 10_000_000
    max_output_size: int | None = 100_000_000

    #: Names of the numeric limit fields. If two policies are combined, the stricter (smaller)
    #: value of each of these fields is used, see with_stricter_limits. Add new limit fields here.
    limit_fields: ClassVar[tuple[str, ...]] = ("max_query_size", "max_output_size")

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


def check_output_size(value: Any, limit: int | None, description: str = "Output") -> None:
    """Raise a SigmaTransformationError if *value* is a string longer than *limit*."""
    if limit is not None and isinstance(value, (str, bytes)) and len(value) > limit:
        raise SigmaTransformationError(
            f"{description} exceeds the size limit of {limit} characters."
        )


from sigma.policy.profiles import SafePolicy  # noqa: E402

default_policy: SigmaPolicy = SafePolicy
