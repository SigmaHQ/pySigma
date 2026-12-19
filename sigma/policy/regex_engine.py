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


def _check_limit(name: str, value: object) -> int:
    """Return *value* if it is a valid RE2RegexEngine limit, else raise SigmaPolicyError."""
    if not isinstance(value, int) or isinstance(value, bool) or not 0 < value < 2**63:
        raise SigmaPolicyError(
            f"RE2RegexEngine setting {name} must be an integer greater than 0 and less than 2**63."
        )
    return value


class RE2RegexEngine(RegexEngine):
    """DoS-safe regex engine backed by Google RE2 (no backtracking).

    RE2 matches in time linear in the length of the searched text, but compiling a pattern can
    still take a lot of time and memory, for example for many counted repetitions like
    ``a{1,1000}``. Two limits bound that:

    * *max_pattern_length* (default 4,096 characters) is the longest pattern the engine compiles,
      counted after the inline flags (like ``(?i)``) are added. RE2 uses memory in proportion to
      the pattern length before it checks its memory budget, so only this limit bounds that
      memory.
    * *max_mem* (default 512 KiB, ``512 * 1024`` bytes) is the memory budget RE2 may use for
      one compiled pattern. It bounds the compile time and the size of the compiled program.
      RE2's own default is 8 MiB. A search with a pattern close to the budget can run more slowly,
      because RE2 falls back to a slower matching method when its faster one runs out of memory.

    A pattern over either limit is rejected as invalid: :meth:`compile` raises :attr:`error`.
    Both limits must be integers greater than 0 and less than 2**63, otherwise a
    :class:`~sigma.exceptions.SigmaPolicyError` is raised. Two engines are only equal if their
    limits are equal.
    """

    def __init__(self, max_mem: int = 512 * 1024, max_pattern_length: int = 4096) -> None:
        self._max_mem = _check_limit("max_mem", max_mem)
        self._max_pattern_length = _check_limit("max_pattern_length", max_pattern_length)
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
        """Memory budget in bytes that RE2 may use to compile one pattern."""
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

    def compile(self, pattern: str, flags: int = 0) -> RegexPattern:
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
        options = self._re2.Options()
        options.max_mem = self._max_mem
        # A low memory budget would otherwise make RE2 write a line to stderr for each search
        # that exceeds it.
        options.log_errors = False
        try:
            return cast(RegexPattern, self._re2.compile(pattern, options))
        except self._re2.error as exc:
            message = exc.args[0] if exc.args else ""
            if isinstance(message, bytes):
                message = message.decode("utf-8", errors="replace")
            if isinstance(message, str) and message.startswith("pattern too large"):
                raise self._re2.error(
                    "pattern needs more memory to compile than the limit of "
                    f"{self._max_mem} bytes (max_mem)"
                ) from exc
            raise

    @property
    def error(self) -> type[Exception]:
        return self._re2.error  # type: ignore[no-any-return]
