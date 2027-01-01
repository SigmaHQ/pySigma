from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import Any, Mapping, Protocol, cast

from sigma.exceptions import SigmaPolicyError


class RegexPattern(Protocol):
    """Protocol for compiled regex objects from Python ``re`` and Google RE2."""

    groupindex: Mapping[str, int]

    def match(self, string: str, *args: Any, **kwargs: Any) -> Any: ...

    def fullmatch(self, string: str, *args: Any, **kwargs: Any) -> Any: ...

    def search(self, string: str, *args: Any, **kwargs: Any) -> Any: ...

    def sub(self, repl: Any, string: str, *args: Any, **kwargs: Any) -> str: ...

    def finditer(self, string: str, *args: Any, **kwargs: Any) -> Any: ...


class RegexEngine(ABC):
    """Strategy base class for regex engine implementations."""

    def __eq__(self, other: object) -> bool:
        return type(self) is type(other)

    def __hash__(self) -> int:
        return hash(type(self))

    @abstractmethod
    def compile(self, pattern: str, flags: int = 0) -> RegexPattern:
        """Compile a regex pattern and return a compiled pattern object."""

    def check(self, pattern: str, flags: int = 0, budget: int | None = None) -> int:
        """
        Raise :attr:`error` if the engine rejects the pattern. Return the size that counts against
        the max_regex_program_size limit of the policy, or 0 if compiling the pattern is cheap.
        *budget* is the rest of this limit, None means no limit. An engine that supports the limit
        rejects patterns that aren't cheap if nothing is left. This default implementation compiles
        the pattern and doesn't support the limit.
        """
        self.compile(pattern, flags)
        return 0

    @property
    @abstractmethod
    def error(self) -> type[Exception]:
        """The exception type raised for invalid regex patterns."""


class PythonRegexEngine(RegexEngine):
    """Regex engine backed by Python's built-in re module.

    Python's re module backtracks, so a pattern can take a very long time to match. This engine
    has neither of the limits of :class:`RE2RegexEngine` on pattern length and compile memory.
    """

    def compile(self, pattern: str, flags: int = 0) -> RegexPattern:
        return cast(RegexPattern, re.compile(pattern, flags))

    @property
    def error(self) -> type[re.error]:
        return re.error


# The limits of max_mem that RE2RegexEngine accepts. RE2 gives two thirds of max_mem to compiling
# the pattern, computed as max_mem * 2 / 3 in a signed 64-bit integer, and treats a share of 0
# bytes or less as no budget at all, allowing a fixed number of about 100,000 instructions instead.
# That happens for max_mem=1 (a share of 0) and from 2**62 on, where max_mem * 2 overflows to a
# negative number. Budgets below about 850 bytes reject even ``.*``; 4 KiB compiles ``.*`` and
# short patterns like ``[0-9a-f]{32}`` with room to spare.
_MIN_MAX_MEM = 4 * 1024
_MAX_MAX_MEM_EXPONENT = 62  # max_mem must be less than 2**62

# max_pattern_length is only compared with the length of a pattern here and never reaches RE2,
# so its upper limit is just that of a signed 64-bit integer.
_MAX_PATTERN_LENGTH_EXPONENT = 63

# Patterns that compile with this memory budget are cheap and aren't counted by
# RE2RegexEngine.check. It allows programs of roughly 1,000 instructions, which compile in about a
# millisecond at most. The time grows with the square of the size: patterns that need the default
# budget of 512 KiB can take half a second. 99% of the patterns in the SigmaHQ rules have
# programs of about 100 instructions or less.
_CHEAP_MAX_MEM = 16 * 1024


def _check_limit(name: str, value: object, minimum: int, exponent: int) -> int:
    """
    Return *value* if it is an integer of at least *minimum* and less than 2 to the power
    *exponent*, else raise SigmaPolicyError.
    """
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value < 2**exponent:
        raise SigmaPolicyError(
            f"RE2RegexEngine setting {name} must be an integer of at least {minimum} and less "
            f"than 2**{exponent}."
        )
    return value


class RE2RegexEngine(RegexEngine):
    """DoS-safe regex engine backed by Google RE2 (no backtracking).

    RE2 matches in time linear in the length of the searched text, but compiling a pattern can
    still take a lot of time and memory, for example for many counted repetitions like
    ``a{1,1000}``. Two limits bound that for each pattern:

    * *max_pattern_length* (default 4,096 characters) is the longest pattern the engine compiles,
      counted after the inline flags (like ``(?i)``) are added. RE2 uses memory in proportion to
      the pattern length before it checks its memory budget, so only this limit bounds that
      memory.
    * *max_mem* (default 512 KiB, ``512 * 1024`` bytes) is the memory budget RE2 may use for
      one compiled pattern. It bounds the compile time and the size of the compiled pattern.
      RE2's own default is 8 MiB. Accepted values are from 4,096 (4 KiB) to 2**62 - 1: RE2 gives
      two thirds of the budget to the compiler and treats a share of 0 bytes (for a budget of 1)
      as no budget at all, as it does for 2**62 and more, where its calculation of the share
      overflows. Budgets below about 850 bytes reject even ``.*``. A search with a pattern that
      has many counted repetitions can run more slowly, because RE2 falls back to a slower
      matching method when the memory for its faster one runs out.

    The limits apply to each pattern on its own. The policy setting max_regex_program_size limits
    the total size of the large patterns in a collection of rules, see :meth:`check`.

    A pattern over either limit is rejected as invalid: :meth:`compile` raises :attr:`error`.
    *max_mem* must be an integer of at least 4,096 and less than 2**62, and *max_pattern_length*
    one of at least 1 and less than 2**63, otherwise a :class:`~sigma.exceptions.SigmaPolicyError`
    is raised. Two engines are only equal if their limits are equal.
    """

    def __init__(self, max_mem: int = 512 * 1024, max_pattern_length: int = 4096) -> None:
        self._max_mem = _check_limit("max_mem", max_mem, _MIN_MAX_MEM, _MAX_MAX_MEM_EXPONENT)
        self._max_pattern_length = _check_limit(
            "max_pattern_length", max_pattern_length, 1, _MAX_PATTERN_LENGTH_EXPONENT
        )
        try:
            import re2  # type: ignore[import-untyped]

            self._re2 = re2
        except ImportError as exc:
            raise ImportError(
                "The 'google-re2' package is required for RE2RegexEngine (SafePolicy). "
                "Install it with: pip install google-re2"
            ) from exc

    @property
    def max_mem(self) -> int:
        """Memory budget in bytes that RE2 may use for one compiled pattern."""
        return self._max_mem

    @property
    def max_pattern_length(self) -> int:
        """Longest pattern in characters (including inline flags) that is compiled."""
        return self._max_pattern_length

    def __eq__(self, other: object) -> bool:
        return (
            type(self) is type(other)
            and isinstance(other, RE2RegexEngine)
            and self._max_mem == other._max_mem
            and self._max_pattern_length == other._max_pattern_length
        )

    def __hash__(self) -> int:
        return hash((type(self), self._max_mem, self._max_pattern_length))

    def _prepare(self, pattern: str, flags: int) -> str:
        """Add the flags to the pattern and reject it if it is too long."""
        # RE2's Python binding doesn't accept Python re int-flags as a positional arg;
        # embed them as inline flags instead, which RE2 supports natively.
        import re

        flag_map = {re.IGNORECASE: "i", re.MULTILINE: "m", re.DOTALL: "s"}
        prefix = "".join(v for k, v in flag_map.items() if int(flags) & int(k))
        if prefix:
            pattern = f"(?{prefix})" + pattern
        if len(pattern) > self._max_pattern_length:
            raise self._re2.error(
                f"pattern is {len(pattern)} characters long, longer than the limit of "
                f"{self._max_pattern_length} characters (max_pattern_length)"
            )
        return pattern

    def _compile(self, pattern: str, max_mem: int) -> Any:
        """Compile a prepared pattern with the given memory budget."""
        options = self._re2.Options()
        options.max_mem = max_mem
        # A low memory budget would otherwise make RE2 write a line to stderr for each search
        # that exceeds it.
        options.log_errors = False
        return self._re2.compile(pattern, options)

    @staticmethod
    def _is_too_large(exc: Exception) -> bool:
        """Return True if RE2 rejected a pattern because of its memory budget."""
        message = exc.args[0] if exc.args else ""
        if isinstance(message, bytes):
            message = message.decode("utf-8", errors="replace")
        return isinstance(message, str) and message.startswith("pattern too large")

    def _compile_limited(self, pattern: str) -> Any:
        """Compile a prepared pattern with the memory budget of this engine."""
        try:
            return self._compile(pattern, self._max_mem)
        except self._re2.error as exc:
            if self._is_too_large(exc):
                raise self._re2.error(
                    "pattern needs more memory to compile than the limit of "
                    f"{self._max_mem} bytes (max_mem)"
                ) from exc
            raise

    def compile(self, pattern: str, flags: int = 0) -> RegexPattern:
        return cast(RegexPattern, self._compile_limited(self._prepare(pattern, flags)))

    def check(self, pattern: str, flags: int = 0, budget: int | None = None) -> int:
        """
        Raise :attr:`error` if the pattern is invalid or exceeds a limit. Return the number of
        instructions of its compiled program, or 0 if it is small. If *budget* is 0, only small
        patterns are accepted.
        """
        prepared = self._prepare(pattern, flags)
        if self._max_mem <= _CHEAP_MAX_MEM:
            self._compile_limited(prepared)
            return 0
        try:
            self._compile(prepared, _CHEAP_MAX_MEM)
            return 0
        except self._re2.error as exc:
            if not self._is_too_large(exc):
                raise
        if budget is not None and budget <= 0:
            raise self._re2.error(
                "the large regular expressions checked together with this one exceed the limit "
                "for their total size (max_regex_program_size)"
            )
        return int(self._compile_limited(prepared).programsize)

    @property
    def error(self) -> type[Exception]:
        return self._re2.error  # type: ignore[no-any-return]
