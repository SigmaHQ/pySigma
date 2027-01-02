from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sigma.matching.compiler import CompiledMatcher, MatchCompiler
from sigma.matching.event import Event
from sigma.matching.match import SigmaMatch

if TYPE_CHECKING:
    from sigma.rule.rule import SigmaRule


class SigmaRuleMatcher:
    """Evaluates a single SigmaRule against events using a precompiled matcher."""

    def __init__(self, rule: SigmaRule, compiler: MatchCompiler) -> None:
        self.rule = rule
        self._flat_matcher: CompiledMatcher
        self._matcher: CompiledMatcher
        self._flat_matcher, self._matcher = compiler.compile_rule_variants(rule)
        # Only rules with keywords search the raw log.
        self._uses_raw: bool = getattr(self._matcher, "uses_raw", True)

    def matches(self, event: Event) -> SigmaMatch | None:
        """Return a SigmaMatch if the event matches this rule, else None."""
        # The raw log is built from the event data if the event has none. This is expensive and
        # fails for event data that can't be serialized, so it is only done if it is needed.
        raw = event.get_raw() if self._uses_raw else None
        flat = event._flat_cache  # avoid the method call for each rule
        if flat is None:
            flat = event.is_flat()
        matcher = self._flat_matcher if flat else self._matcher
        if matcher(event.data, raw):
            return SigmaMatch(
                rule=self.rule,
                events=[event],
                timestamp=event.timestamp,
            )
        return None
