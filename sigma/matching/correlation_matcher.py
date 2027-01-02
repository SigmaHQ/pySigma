from __future__ import annotations

import warnings
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from itertools import islice, product
from math import isfinite, prod
from statistics import median
from typing import Any
from uuid import UUID

from sigma.correlations import (
    CorrelationConditionAND,
    CorrelationConditionItem,
    CorrelationConditionNOT,
    CorrelationConditionOR,
    SigmaCorrelationCondition,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationRule,
    SigmaCorrelationType,
    SigmaExtendedCorrelationCondition,
    SigmaRuleReference,
)
from sigma.exceptions import SigmaConfigurationError
from sigma.matching.compiler import _to_number, field_values
from sigma.matching.event import Event
from sigma.matching.match import SigmaMatch
from sigma.matching.state import CorrelationStateBudget, SlidingWindowState, normalize_timestamp


def reference_key(reference: str) -> str:
    """Normalized key of a rule reference: rule ids in canonical form, names unchanged."""
    try:
        return str(UUID(reference))
    except ValueError:
        return reference


def rule_keys(rule: Any) -> set[str]:
    """Keys under which a rule can be referenced by correlation rules: its name and its id."""
    keys: set[str] = set()
    name = getattr(rule, "name", None)
    if name:
        keys.add(name)
    rule_id = getattr(rule, "id", None)
    if rule_id is not None:
        keys.add(str(rule_id))
    return keys


def _fired_rules(matches: list[SigmaMatch]) -> set[str]:
    """Keys (names and ids) of the rules of the matches."""
    return {key for m in matches for key in rule_keys(m.rule)}


def required_state_entries(rule: SigmaCorrelationRule) -> int:
    """
    Number of entries per group that the state must be able to hold so that the condition of a
    correlation rule is evaluated correctly.

    The state keeps at most ``max_state`` entries per group, so counts are capped. A condition
    like ``gte: 5`` can only fire if at least 5 entries can be kept, and ``lte: 5`` or ``eq: 5``
    can only be told apart from higher counts if at least 6 entries can be kept. Temporal rules
    need one entry for each referenced rule. The result of value aggregations (sum, average etc.)
    is not bound to a number of entries, they are evaluated on the entries that were kept and
    return ``0`` here, like temporal rules with extended conditions.
    """
    condition = rule.condition
    if rule.type in (SigmaCorrelationType.EVENT_COUNT, SigmaCorrelationType.VALUE_COUNT):
        if not isinstance(condition, SigmaCorrelationCondition):
            return 0
        if condition.op in (
            SigmaCorrelationConditionOperator.GTE,
            SigmaCorrelationConditionOperator.LT,
        ):
            return int(condition.count)
        return int(condition.count) + 1
    if rule.type in (SigmaCorrelationType.TEMPORAL, SigmaCorrelationType.TEMPORAL_ORDERED):
        if rule.rules:
            return len({reference_key(ref.reference) for ref in rule.rules})
    return 0


def _utcnow() -> datetime:
    """The current time, which is the default clock of the matchers."""
    return datetime.now(timezone.utc)


def _match_timestamp(match: SigmaMatch) -> Any:
    """Timestamp of a match for ordering, naive timestamps are treated as UTC."""
    return normalize_timestamp(match.timestamp)


class SigmaCorrelationRuleMatcher:
    """Evaluates a SigmaCorrelationRule by tracking matches from referenced base rules."""

    def __init__(
        self,
        rule: SigmaCorrelationRule,
        max_state: int | None = None,
        max_events_per_match: int | None = 100,
        max_groups: int | None = None,
        max_groups_per_event: int | None = None,
        max_timestamp_ahead: timedelta | None = None,
        clock: Callable[[], datetime] | None = None,
        budget: CorrelationStateBudget | None = None,
    ) -> None:
        """
        Args:
            rule: the correlation rule.
            max_state: maximum number of entries in the correlation state per group.
            max_events_per_match: maximum number of events stored in a correlation match.
            max_groups: maximum number of groups kept in the correlation state.
            max_groups_per_event: maximum number of groups that one match is added to.
            max_timestamp_ahead: if set, the timestamps of matches are checked against the
                current time: a match can't remove entries from the state that are still in the
                time window of the current time, and matches with a timestamp that is more than
                this time span ahead are counted in :attr:`future_matches`. None (the default)
                trusts the timestamps.
            clock: returns the current time (default: the system time). Pass the time of the
                events for events that aren't processed when they occur.
            budget: limit for the total number of entries that the state shares with the states
                of other correlation rules.
        """
        required = required_state_entries(rule)
        if max_state is not None and required > max_state:
            raise SigmaConfigurationError(
                f"Correlation rule '{rule.name or rule.title}' (id {rule.id}) needs a state of at "
                f"least {required} entries per group to evaluate its condition, but the limit "
                f"max_correlation_state is {max_state}. The rule would never fire or return wrong "
                "results. Increase the limit or use None to disable it."
            )
        if budget is not None and budget.max_entries is not None and required > budget.max_entries:
            raise SigmaConfigurationError(
                f"Correlation rule '{rule.name or rule.title}' (id {rule.id}) needs a state of at "
                f"least {required} entries per group to evaluate its condition, but the limit "
                f"max_correlation_entries is {budget.max_entries}. The rule would never fire or "
                "return wrong results. Increase the limit or use None to disable it."
            )
        if max_timestamp_ahead is not None and max_timestamp_ahead < timedelta(0):
            raise SigmaConfigurationError(
                f"max_timestamp_ahead must not be negative, but it is {max_timestamp_ahead!r}"
            )
        self.rule = rule
        self.max_events_per_match = max_events_per_match
        self.max_groups_per_event = max_groups_per_event
        self.max_timestamp_ahead = max_timestamp_ahead
        self.clock = clock
        self.truncated_matches = 0
        """Number of matches that belonged to more groups than ``max_groups_per_event``."""
        self.future_matches = 0
        """Number of matches with a timestamp more than ``max_timestamp_ahead`` ahead."""
        self._state = SlidingWindowState(
            window_seconds=rule.timespan.seconds,
            max_entries=max_state,
            max_groups=max_groups,
            budget=budget,
        )
        # Track which base rules are relevant (referenced by name or id)
        self._rule_names: set[str] = set()
        if rule.rules:
            for ref in rule.rules:
                self._rule_names.add(reference_key(ref.reference))
        elif isinstance(rule.condition, SigmaExtendedCorrelationCondition):
            for name in rule.condition.get_referenced_rules():
                self._rule_names.add(reference_key(name))

    def receive_match(self, match: SigmaMatch, source_rule_name: str) -> list[SigmaMatch]:
        """Process an incoming match from a base rule and return correlation matches if any."""
        result: list[SigmaMatch] = []
        latest = self._current_time(match)
        for group_key in self._extract_group_keys(match):
            self._state.add(group_key, match, latest)
            window_matches = self._state.get_window(group_key, match.timestamp, latest)
            result.extend(self._evaluate(window_matches, group_key, match.timestamp))
        return result

    def _current_time(self, match: SigmaMatch) -> datetime | None:
        """
        The current time if the timestamps of matches are checked against it, else None. A match
        with a timestamp that is too far ahead of it is counted, with a warning for the first.
        """
        if self.max_timestamp_ahead is None:
            return None
        latest = normalize_timestamp((self.clock or _utcnow)())
        if normalize_timestamp(match.timestamp) - latest > self.max_timestamp_ahead:
            self.future_matches += 1
            if self.future_matches == 1:
                warnings.warn(
                    f"The correlation rule '{self.rule.name or self.rule.title}' received a "
                    f"match with the timestamp {match.timestamp}, which is more than "
                    f"{self.max_timestamp_ahead} after the current time. Such matches don't "
                    "remove entries that are in the time window of the current time.",
                    RuntimeWarning,
                    stacklevel=4,
                )
        return latest

    def expire(self, now: datetime | None = None) -> int:
        """
        Remove the entries of all groups that are before the time window of ``now`` (default:
        the current time of the clock). Return the number of removed entries.

        ``now`` must be a trustworthy time, not the timestamp of an event.
        """
        return self._state.expire(now if now is not None else (self.clock or _utcnow)())

    def _extract_group_keys(self, match: SigmaMatch) -> list[tuple[Any, ...]]:
        """Extract group-by field values from match events.

        A match belongs to multiple groups if a group-by field has multiple values (lists): one
        group for each combination of the values. The number of combinations is the product of
        the numbers of values, so they are never built as a whole. At most
        ``max_groups_per_event`` groups are returned, further ones are dropped (counted in
        :attr:`truncated_matches`, with a warning).
        """
        if not self.rule.group_by:
            return [()]

        values: list[list[Any]] = []
        event = match.events[0] if match.events else None
        if event is None:
            return [tuple(None for _ in self.rule.group_by)]

        for field_name in self.rule.group_by:
            # Check aliases
            resolved_field = self._resolve_alias(field_name, match)
            # Distinct values yield distinct combinations.
            values.append(list(dict.fromkeys(field_values(event.data, resolved_field))) or [None])
        limit = self.max_groups_per_event
        if limit is not None and prod(len(field) for field in values) > limit:
            self.truncated_matches += 1
            if self.truncated_matches == 1:
                warnings.warn(
                    f"An event belongs to more than {limit} groups of the correlation rule "
                    f"'{self.rule.name or self.rule.title}', further groups are dropped.",
                    RuntimeWarning,
                    stacklevel=4,
                )
        return list(islice(product(*values), limit))

    def _resolve_alias(self, field_name: str, match: SigmaMatch) -> str:
        """Resolve field alias to actual field name based on source rule."""
        if field_name in self.rule.aliases.aliases:
            alias = self.rule.aliases.aliases[field_name]
            # Try to find mapping for the source rule
            for ref, mapped_field in alias.mapping.items():
                if hasattr(ref, "rule") and ref.rule is match.rule:
                    return mapped_field
        return field_name

    def _evaluate(
        self,
        window_matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
    ) -> list[SigmaMatch]:
        """Evaluate the correlation condition against current window state."""
        ctype = self.rule.type
        condition = self.rule.condition

        if ctype == SigmaCorrelationType.EVENT_COUNT:
            return self._eval_event_count(window_matches, group_key, now, condition)
        elif ctype == SigmaCorrelationType.VALUE_COUNT:
            return self._eval_value_count(window_matches, group_key, now, condition)
        elif ctype == SigmaCorrelationType.TEMPORAL:
            return self._eval_temporal(window_matches, group_key, now)
        elif ctype == SigmaCorrelationType.TEMPORAL_ORDERED:
            return self._eval_temporal_ordered(window_matches, group_key, now)
        elif ctype == SigmaCorrelationType.VALUE_SUM:
            return self._eval_value_aggregate(window_matches, group_key, now, condition, "sum")
        elif ctype == SigmaCorrelationType.VALUE_AVG:
            return self._eval_value_aggregate(window_matches, group_key, now, condition, "avg")
        elif ctype == SigmaCorrelationType.VALUE_MEDIAN:
            return self._eval_value_aggregate(window_matches, group_key, now, condition, "median")
        elif ctype == SigmaCorrelationType.VALUE_PERCENTILE:
            return self._eval_value_aggregate(
                window_matches, group_key, now, condition, "percentile"
            )
        return []

    def _compare(
        self, op: SigmaCorrelationConditionOperator, value: Any, threshold: int | float
    ) -> bool:
        """Compare a value against a threshold using the given operator."""
        if value is None:
            return False
        op_map = {
            SigmaCorrelationConditionOperator.LT: lambda a, b: a < b,
            SigmaCorrelationConditionOperator.LTE: lambda a, b: a <= b,
            SigmaCorrelationConditionOperator.GT: lambda a, b: a > b,
            SigmaCorrelationConditionOperator.GTE: lambda a, b: a >= b,
            SigmaCorrelationConditionOperator.EQ: lambda a, b: a == b,
            SigmaCorrelationConditionOperator.NEQ: lambda a, b: a != b,
        }
        return bool(op_map[op](value, threshold))

    def _collect_events(self, matches: list[SigmaMatch]) -> list[Event]:
        """Collect events from matches, respecting the max_events_per_match limit."""
        events: list[Event] = []
        limit = self.max_events_per_match
        if limit is None:
            for m in matches:
                events.extend(m.events)
        else:
            for m in matches:
                for e in m.events:
                    if len(events) >= limit:
                        return events
                    events.append(e)
        return events

    def _make_group_values(self, group_key: tuple[Any, ...]) -> dict[str, Any] | None:
        if not self.rule.group_by:
            return None
        return dict(zip(self.rule.group_by, group_key))

    def _eval_event_count(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
        condition: Any,
    ) -> list[SigmaMatch]:
        if not isinstance(condition, SigmaCorrelationCondition):
            return []
        count = len(matches)
        if self._compare(condition.op, count, condition.count):
            return [
                SigmaMatch(
                    rule=self.rule,
                    events=self._collect_events(matches),
                    timestamp=now,
                    group_values=self._make_group_values(group_key),
                )
            ]
        return []

    def _eval_value_count(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
        condition: Any,
    ) -> list[SigmaMatch]:
        if not isinstance(condition, SigmaCorrelationCondition):
            return []
        field_ref = condition.fieldref
        if field_ref is None:
            return []
        # Count complete field combinations, not the individual values of each field.
        fields = [field_ref] if isinstance(field_ref, str) else field_ref
        values: set[tuple[Any, ...]] = set()
        for m in matches:
            for e in m.events:
                values.update(product(*(field_values(e.data, name) for name in fields)))
        if self._compare(condition.op, len(values), condition.count):
            return [
                SigmaMatch(
                    rule=self.rule,
                    events=self._collect_events(matches),
                    timestamp=now,
                    group_values=self._make_group_values(group_key),
                )
            ]
        return []

    def _eval_extended_expr(
        self, node: CorrelationConditionItem | SigmaRuleReference, fired_rules: set[str]
    ) -> bool:
        """Recursively evaluate a boolean extended correlation condition expression."""
        if isinstance(node, SigmaRuleReference):
            return reference_key(node.reference) in fired_rules
        elif isinstance(node, CorrelationConditionAND):
            return all(self._eval_extended_expr(arg, fired_rules) for arg in node.args)
        elif isinstance(node, CorrelationConditionOR):
            return any(self._eval_extended_expr(arg, fired_rules) for arg in node.args)
        elif isinstance(node, CorrelationConditionNOT):
            return not self._eval_extended_expr(node.args[0], fired_rules)
        return False

    def _eval_ordered_extended_expr(
        self,
        node: CorrelationConditionItem | SigmaRuleReference,
        rule_timestamps: dict[str, list[datetime]],
        after: datetime | None = None,
    ) -> tuple[bool, datetime | None]:
        """Evaluate a boolean expression with ordering constraints.

        Return the earliest completion at or after ``after``, or None for a satisfied
        expression without a positive match. AND passes the previous operand's completion
        to the next operand; OR chooses the earliest valid alternative. Negated expressions
        are evaluated over the whole window, independent of the preceding positive match.
        """
        if isinstance(node, SigmaRuleReference):
            timestamps = rule_timestamps.get(reference_key(node.reference), [])
            index = bisect_left(timestamps, after) if after is not None else 0
            if index < len(timestamps):
                return True, timestamps[index]
            return False, None
        elif isinstance(node, CorrelationConditionAND):
            last_ts = None
            for arg in node.args:
                ok, ts = self._eval_ordered_extended_expr(arg, rule_timestamps, after)
                if not ok:
                    return False, None
                if ts is not None:
                    after = last_ts = ts
            return True, last_ts
        elif isinstance(node, CorrelationConditionOR):
            earliest = None
            for arg in node.args:
                ok, ts = self._eval_ordered_extended_expr(arg, rule_timestamps, after)
                if ok:
                    if ts is None:
                        return True, None
                    if earliest is None or ts < earliest:
                        earliest = ts
            return earliest is not None, earliest
        elif isinstance(node, CorrelationConditionNOT):
            ok, _ = self._eval_ordered_extended_expr(node.args[0], rule_timestamps)
            return not ok, None
        return False, None

    def _eval_temporal(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
    ) -> list[SigmaMatch]:
        """All referenced rules must fire within the time window."""
        if isinstance(self.rule.condition, SigmaExtendedCorrelationCondition):
            fired_rules = _fired_rules(matches)
            if self._eval_extended_expr(self.rule.condition.parsed, fired_rules):
                return [
                    SigmaMatch(
                        rule=self.rule,
                        events=self._collect_events(matches),
                        timestamp=now,
                        group_values=self._make_group_values(group_key),
                    )
                ]
            return []
        if self._rule_names and self._rule_names.issubset(_fired_rules(matches)):
            return [
                SigmaMatch(
                    rule=self.rule,
                    events=self._collect_events(matches),
                    timestamp=now,
                    group_values=self._make_group_values(group_key),
                )
            ]
        return []

    def _eval_temporal_ordered(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
    ) -> list[SigmaMatch]:
        """All referenced rules must fire in order within the time window."""
        if isinstance(self.rule.condition, SigmaExtendedCorrelationCondition):
            rule_timestamps: dict[str, list[datetime]] = defaultdict(list)
            for m in sorted(matches, key=_match_timestamp):
                for key in rule_keys(m.rule):
                    rule_timestamps[key].append(_match_timestamp(m))
            ok, _ = self._eval_ordered_extended_expr(self.rule.condition.parsed, rule_timestamps)
            if ok:
                return [
                    SigmaMatch(
                        rule=self.rule,
                        events=self._collect_events(matches),
                        timestamp=now,
                        group_values=self._make_group_values(group_key),
                    )
                ]
            return []
        if not self.rule.rules:
            return []
        expected_order = [reference_key(ref.reference) for ref in self.rule.rules]
        # Find first occurrence of each in order
        seen_idx = 0
        for m in sorted(matches, key=_match_timestamp):
            if expected_order[seen_idx] in rule_keys(m.rule):
                seen_idx += 1
                if seen_idx >= len(expected_order):
                    return [
                        SigmaMatch(
                            rule=self.rule,
                            events=self._collect_events(matches),
                            timestamp=now,
                            group_values=self._make_group_values(group_key),
                        )
                    ]
        return []

    def _eval_value_aggregate(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
        condition: Any,
        agg_type: str,
    ) -> list[SigmaMatch]:
        if not isinstance(condition, SigmaCorrelationCondition):
            return []
        field_ref = condition.fieldref
        if field_ref is None:
            return []

        # Values that aren't finite numbers are skipped like missing values. A single "nan" or
        # "inf" in an event would otherwise decide the result for the whole time window.
        values: list[float] = []
        for m in matches:
            for e in m.events:
                for val in field_values(e.data, field_ref):  # type: ignore[arg-type]
                    val = _to_number(val)
                    if isinstance(val, str):
                        continue
                    try:
                        number = float(val)
                    except (ValueError, TypeError, OverflowError):
                        continue
                    if isfinite(number):
                        values.append(number)

        if not values:
            return []

        if agg_type == "sum":
            result = sum(values)
        elif agg_type == "avg":
            result = sum(values) / len(values)
        elif agg_type == "median":
            result = median(values)
        elif agg_type == "percentile":
            percentile = condition.percentile if condition.percentile is not None else 95
            sorted_vals = sorted(values)
            idx = int(len(sorted_vals) * percentile / 100)
            idx = min(idx, len(sorted_vals) - 1)
            result = sorted_vals[idx]
        else:
            return []

        if self._compare(condition.op, result, condition.count):
            return [
                SigmaMatch(
                    rule=self.rule,
                    events=self._collect_events(matches),
                    timestamp=now,
                    group_values=self._make_group_values(group_key),
                )
            ]
        return []
