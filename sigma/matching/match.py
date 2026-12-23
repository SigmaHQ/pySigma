from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from sigma.matching.event import Event
    from sigma.rule.base import SigmaRuleBase


@dataclass
class SigmaMatch:
    """Result of a successful Sigma rule match against one or more events."""

    rule: SigmaRuleBase
    events: list[Event]
    timestamp: datetime
    group_values: dict[str, Any] | None = None


@dataclass
class SigmaMatchError:
    """Error of a rule that was collected by :class:`~sigma.matching.SigmaMatcher` in
    ``collect_errors`` mode instead of being raised.

    * ``phase`` is ``"compile"`` if the processing pipeline couldn't be applied to the rule or
      the rule couldn't be compiled. The rule is not evaluated at all.
    * ``phase`` is ``"match"`` if evaluating the rule (or the correlation rule receiving its
      matches) raised an error. Only the first error of a rule is recorded, the rule is still
      evaluated for further events.
    """

    rule: SigmaRuleBase
    error: Exception
    phase: Literal["compile", "match"]
