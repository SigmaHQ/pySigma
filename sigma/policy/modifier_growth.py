"""Limits the characters that the modifiers of all detection items of parsed rules add."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sigma.policy import SigmaPolicy


class ModifierGrowthScope:
    """
    Counts the characters that modifiers add to the values of detection items. The limit of a
    single detection item (max_modifier_growth of the policy) doesn't limit a rule with many
    detection items that each stay just below it. *budget* is the total number of characters
    that may be added within the scope, None means no limit.
    """

    def __init__(self, budget: int | None) -> None:
        self.budget = budget
        self.used = 0

    def exceeded_by(self, growth: int) -> bool:
        """Check if the given growth of a further detection item exceeds the budget."""
        return self.budget is not None and self.used + growth > self.budget

    def add(self, growth: int) -> None:
        """Count the growth of the values of a detection item."""
        self.used += max(0, growth)


_active_scope: ContextVar[ModifierGrowthScope | None] = ContextVar(
    "modifier_growth_scope", default=None
)


@contextmanager
def modifier_growth_scope(policy: SigmaPolicy | None = None) -> Iterator[None]:
    """
    Limit the characters that the modifiers of all detection items add within this context
    together to max_total_modifier_growth of the policy (default: the global default policy).
    Within another scope this has no effect, the outer scope and its limit stay active.
    """
    from sigma.policy import default_policy

    if _active_scope.get() is not None:
        yield
        return
    token = _active_scope.set(
        ModifierGrowthScope((policy or default_policy).max_total_modifier_growth)
    )
    try:
        yield
    finally:
        _active_scope.reset(token)


def active_modifier_growth_scope() -> ModifierGrowthScope | None:
    """
    Return the active scope or None outside of a scope, where only the limit of the single
    detection item applies.
    """
    return _active_scope.get()
