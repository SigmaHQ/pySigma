"""Limits the effort of checking the regular expressions of a collection of rules."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sigma.policy import SigmaPolicy
    from sigma.policy.regex_engine import RegexEngine


class RegexCheckScope:
    """
    Checks regular expressions and remembers the results, so that each distinct pattern is compiled
    only once, no matter how often YAML aliases or the ``repeat`` collection action use it. The
    total size of the large patterns is limited by *budget*, None means no limit.
    """

    def __init__(self, budget: int | None) -> None:
        self.budget = budget
        # Error message for each checked pattern, None for a valid one.
        self._checked: dict[tuple[RegexEngine, str, int], str | None] = {}

    def check(self, engine: RegexEngine, pattern: str, flags: int) -> None:
        """Raise the error of the engine if it rejects the pattern or the budget is used up."""
        key = (engine, pattern, int(flags))
        if key in self._checked:
            message = self._checked[key]
            if message is not None:
                raise engine.error(message)
            return
        try:
            size = engine.check(pattern, flags, self.budget)
        except engine.error as error:
            self._checked[key] = str(error)
            raise
        self._checked[key] = None
        if self.budget is not None:
            self.budget = max(0, self.budget - size)


_active_scope: ContextVar[RegexCheckScope | None] = ContextVar("regex_check_scope", default=None)


@contextmanager
def regex_check_scope(policy: SigmaPolicy | None = None) -> Iterator[None]:
    """
    Check all regular expressions within this context together, with the limit
    max_regex_program_size of the policy (default: the global default policy). Within another
    scope this has no effect, the outer scope and its limit stay active.
    """
    from sigma.policy import default_policy

    if _active_scope.get() is not None:
        yield
        return
    token = _active_scope.set(RegexCheckScope((policy or default_policy).max_regex_program_size))
    try:
        yield
    finally:
        _active_scope.reset(token)


def check_regex(engine: RegexEngine, pattern: str, flags: int = 0) -> None:
    """
    Raise the error of the engine if it rejects the pattern. Uses the active regex_check_scope.
    Outside of a scope only the limits of the engine for a single pattern apply.
    """
    scope = _active_scope.get()
    if scope is None:
        engine.check(pattern, flags)
    else:
        scope.check(engine, pattern, flags)
