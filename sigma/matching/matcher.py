from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from time import perf_counter
from typing import Any, Iterable, Self, TypeVar

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule, SigmaExtendedCorrelationCondition
from sigma.exceptions import SigmaConfigurationError, SigmaFeatureNotSupportedByBackendError
from sigma.matching.compiler import MatchCompiler
from sigma.matching.correlation_matcher import (
    SigmaCorrelationRuleMatcher,
    reference_key,
    rule_keys,
)
from sigma.matching.event import Event, EventLogSource
from sigma.matching.match import SigmaMatch, SigmaMatchError
from sigma.matching.rule_matcher import SigmaRuleMatcher
from sigma.matching.state import CorrelationStateBudget, CorrelationStateStatistics
from sigma.policy import SigmaPolicy
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule.base import SigmaRuleBase
from sigma.rule.logsource import SigmaLogSource
from sigma.rule.rule import SigmaRule

_T = TypeVar("_T")


def _timed(
    timings: dict[int, SigmaRuleTiming],
    rule: SigmaRuleBase,
    evaluate: Callable[..., _T],
    *args: Any,
) -> _T:
    """Call ``evaluate`` with the arguments and record the time as an evaluation of the rule."""
    start = perf_counter()
    try:
        return evaluate(*args)
    finally:
        seconds = perf_counter() - start
        timing = timings.get(id(rule))
        if timing is None:
            timing = timings[id(rule)] = SigmaRuleTiming(rule)
        timing.add(seconds)


def _check_limit(name: str, value: Any) -> None:
    """Check that a limit is a positive integer or None (no limit)."""
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise SigmaConfigurationError(
            f"{name} must be a positive integer or None (no limit), not {value!r}"
        )


@dataclass
class SigmaRuleTiming:
    """Time that :class:`SigmaMatcher` spent evaluating a rule, measured with ``rule_timing``."""

    rule: SigmaRuleBase
    """The rule or correlation rule."""
    evaluations: int = 0
    """Number of events the rule was evaluated for, or matches a correlation rule received."""
    total_seconds: float = 0.0
    """Time spent in all evaluations."""
    max_seconds: float = 0.0
    """Time of the slowest evaluation."""

    def add(self, seconds: float) -> None:
        """Count an evaluation that took the given time."""
        self.evaluations += 1
        self.total_seconds += seconds
        if seconds > self.max_seconds:
            self.max_seconds = seconds


class SigmaMatcher:
    """
    Orchestrator that matches events against a collection of Sigma rules.

    Manages logsource dispatch, threading, and correlation.
    """

    def __init__(
        self,
        collection: SigmaCollection,
        pipeline: ProcessingPipeline | None = None,
        max_workers: int | None = None,
        max_events_per_match: int | None = 100,
        max_correlation_state: int | None = 10_000,
        policy: SigmaPolicy | None = None,
        collect_errors: bool = False,
        max_correlation_groups: int | None = 100_000,
        max_correlation_groups_per_event: int | None = 1000,
        max_correlation_entries: int | None = 1_000_000,
        max_timestamp_ahead: timedelta | None = timedelta(minutes=5),
        clock: Callable[[], datetime] | None = None,
        max_regex_size_per_rule: int | None = 10_000,
        rule_timing: bool = False,
    ) -> None:
        """
        Args:
            collection: rules to match.
            pipeline: processing pipeline applied to the rules before matching.
            max_workers: currently unused.
            max_events_per_match: maximum number of events stored in a correlation match.
            max_correlation_state: maximum number of entries in the correlation state per group.
            max_correlation_groups: maximum number of groups (distinct group-by values) kept per
                correlation rule.
            max_correlation_groups_per_event: maximum number of groups of a correlation rule
                that one event is added to. An event belongs to multiple groups if its group-by
                fields contain lists.
            max_correlation_entries: maximum number of entries in the correlation state of all
                groups and correlation rules together.
            max_timestamp_ahead: the timestamps of events are checked against the current time
                for correlation rules: an event can't remove entries from the correlation state
                that are still in the time window of the current time, and events with a
                timestamp that is more than this time span ahead are reported. None trusts the
                timestamps of events.
            clock: returns the current time for ``max_timestamp_ahead`` and
                :meth:`expire_correlation_state` (default: the system time). Pass the time of
                the events if they aren't matched when they occur, e.g. for recorded events.
            max_regex_size_per_rule: maximum total size of the regular expressions of a rule,
                counted in instructions of their compiled programs. Regular expressions are
                ``|re`` values and strings with wildcards, except strings that only start or
                end with ``*``. It bounds the time that one rule needs to match an event. Only
                the RE2 engine reports sizes, other engines aren't limited.
            rule_timing: measure the time spent evaluating each rule, see :attr:`rule_timings`.
            policy: Sigma policy with the regular expression engine (default: pipeline policy or
                the global default policy).
            collect_errors: isolate errors per rule instead of raising them: rules that can't
                be processed or compiled are skipped, errors raised while evaluating a rule
                don't prevent the evaluation of the other rules. The errors are collected in
                :attr:`errors`.
        """
        _check_limit("max_correlation_state", max_correlation_state)
        _check_limit("max_correlation_groups", max_correlation_groups)
        _check_limit("max_correlation_groups_per_event", max_correlation_groups_per_event)
        _check_limit("max_correlation_entries", max_correlation_entries)
        _check_limit("max_regex_size_per_rule", max_regex_size_per_rule)
        if max_timestamp_ahead is not None and (
            not isinstance(max_timestamp_ahead, timedelta) or max_timestamp_ahead < timedelta(0)
        ):
            raise SigmaConfigurationError(
                "max_timestamp_ahead must be a timedelta that is not negative or None (event "
                f"timestamps are trusted), not {max_timestamp_ahead!r}"
            )
        self._correlation_budget = CorrelationStateBudget(max_correlation_entries)
        self._timings: dict[int, SigmaRuleTiming] | None = {} if rule_timing else None
        self.collect_errors = collect_errors
        self.errors: list[SigmaMatchError] = []
        """Errors collected in ``collect_errors`` mode."""
        self._failed_rules: set[int] = set()  # ids of rules with a recorded match error

        # Policy resolution: explicit policy > pipeline policy > global default policy.
        if policy is None and pipeline is not None:
            policy = pipeline.policy
        self._compiler = MatchCompiler(
            policy=policy, max_regex_size_per_rule=max_regex_size_per_rule
        )

        # Apply pipeline if provided
        rules = list(collection.rules)
        if pipeline is not None:
            applied = []
            for rule in rules:
                try:
                    pipeline.apply(rule)
                except Exception as error:
                    self._handle_compile_error(rule, error)
                    continue
                applied.append(rule)
            rules = applied

        # Build dispatch table and correlation matchers
        self._dispatch: dict[tuple[str | None, str | None, str | None], list[SigmaRuleMatcher]] = (
            defaultdict(list)
        )
        self._all_rule_matchers: list[SigmaRuleMatcher] = []
        # Map rule name or id -> list of correlation matchers that reference it
        self._correlation_map: dict[str, list[SigmaCorrelationRuleMatcher]] = defaultdict(list)
        self._correlation_matchers: list[SigmaCorrelationRuleMatcher] = []

        # Correlation rules only receive the matches of detection rules. A correlation rule that
        # references another correlation rule would never fire.
        correlation_keys = {
            key
            for rule in rules
            if isinstance(rule, SigmaCorrelationRule)
            for key in rule_keys(rule)
        }

        for rule in rules:
            if isinstance(rule, SigmaRule):
                try:
                    rm = SigmaRuleMatcher(rule, self._compiler)
                except Exception as error:
                    self._handle_compile_error(rule, error)
                    continue
                self._all_rule_matchers.append(rm)
                key = (
                    rule.logsource.category,
                    rule.logsource.product,
                    rule.logsource.service,
                )
                self._dispatch[key].append(rm)
            elif isinstance(rule, SigmaCorrelationRule):
                references: list[str] = []
                if rule.rules:
                    references = [ref.reference for ref in rule.rules]
                elif isinstance(rule.condition, SigmaExtendedCorrelationCondition):
                    references = rule.condition.get_referenced_rules()
                reference_keys = list(dict.fromkeys(reference_key(r) for r in references))
                try:
                    for reference in reference_keys:
                        if reference in correlation_keys:
                            raise SigmaFeatureNotSupportedByBackendError(
                                f"Matching: correlation rule '{rule.name or rule.title}' "
                                f"references the correlation rule '{reference}', which is not "
                                "supported",
                                source=rule.source,
                            )
                    cm = SigmaCorrelationRuleMatcher(
                        rule,
                        max_state=max_correlation_state,
                        max_events_per_match=max_events_per_match,
                        max_groups=max_correlation_groups,
                        max_groups_per_event=max_correlation_groups_per_event,
                        max_timestamp_ahead=max_timestamp_ahead,
                        clock=clock,
                        budget=self._correlation_budget,
                    )
                except (SigmaConfigurationError, SigmaFeatureNotSupportedByBackendError) as error:
                    self._handle_compile_error(rule, error)
                    continue
                self._correlation_matchers.append(cm)
                for reference in reference_keys:
                    self._correlation_map[reference].append(cm)

    def _handle_compile_error(
        self, rule: SigmaRule | SigmaCorrelationRule, error: Exception
    ) -> None:
        if not self.collect_errors:
            raise error
        self.errors.append(SigmaMatchError(rule=rule, error=error, phase="compile"))

    def _handle_match_error(self, rule: SigmaRule | SigmaCorrelationRule, error: Exception) -> None:
        if not self.collect_errors:
            raise error
        if id(rule) not in self._failed_rules:
            self._failed_rules.add(id(rule))
            self.errors.append(SigmaMatchError(rule=rule, error=error, phase="match"))

    @property
    def correlation_state_statistics(self) -> CorrelationStateStatistics:
        """
        Size of the correlation state and number of entries, groups and matches affected by the
        limits ``max_correlation_state``, ``max_correlation_groups``,
        ``max_correlation_groups_per_event``, ``max_correlation_entries`` and
        ``max_timestamp_ahead``, summed over all correlation rules.
        """
        total = CorrelationStateStatistics()
        for cm in self._correlation_matchers:
            total = total + replace(
                cm._state.statistics,
                truncated_matches=cm.truncated_matches,
                future_matches=cm.future_matches,
            )
        return total

    def expire_correlation_state(self, now: datetime | None = None) -> int:
        """
        Remove all entries from the correlation state that are before the time window of their
        correlation rule at the time ``now`` (default: the current time of the clock), and the
        groups that have no entries left. Return the number of removed entries.

        An event only removes old entries of its own groups. A group that receives no further
        events keeps its entries until a limit removes it. Call this method from time to time to
        free this memory earlier. ``now`` must be a trustworthy time and not the timestamp of an
        event, because it removes entries of all groups. For recorded events it is the time of
        the recording, not the system time.
        """
        return sum(cm.expire(now) for cm in self._correlation_matchers)

    @property
    def rule_timings(self) -> list[SigmaRuleTiming]:
        """
        Time spent evaluating each rule and correlation rule, the rule with the highest total
        time first. Empty unless the matcher was created with ``rule_timing=True``. Rules that
        weren't evaluated yet are not contained.
        """
        if self._timings is None:
            return []
        return sorted(self._timings.values(), key=lambda t: t.total_seconds, reverse=True)

    @property
    def rule_matchers(self) -> list[SigmaRuleMatcher]:
        """Matchers of all (non-correlation) rules of the collection in collection order."""
        return list(self._all_rule_matchers)

    def match(self, event: Event) -> list[SigmaMatch]:
        """Match a single event against all relevant rules. Returns list of matches."""
        matchers = self.get_matchers(event.logsource)
        matches: list[SigmaMatch] = []
        timings = self._timings

        for rm in matchers:
            try:
                if timings is not None:
                    result = _timed(timings, rm.rule, rm.matches, event)
                else:
                    result = rm.matches(event)
            except Exception as error:
                self._handle_match_error(rm.rule, error)
                continue
            if result is not None:
                matches.append(result)

        # Route matches to correlation matchers
        correlation_matches: list[SigmaMatch] = []
        for m in matches:
            # A rule can be referenced by its name or its id, each correlation rule receives a
            # match only once.
            received: set[int] = set()
            for key in sorted(rule_keys(m.rule)):
                for cm in self._correlation_map.get(key, []):
                    if id(cm) not in received:
                        received.add(id(cm))
                        try:
                            if timings is not None:
                                correlation_matches.extend(
                                    _timed(timings, cm.rule, cm.receive_match, m, key)
                                )
                            else:
                                correlation_matches.extend(cm.receive_match(m, key))
                        except Exception as error:
                            self._handle_match_error(cm.rule, error)
            if received:
                # The correlation state keeps the event. Its raw log can be built again from
                # the event data, so the copy isn't kept with it.
                event._raw_cache = None

        matches.extend(correlation_matches)
        return matches

    def bulk_match(self, events: Iterable[Event]) -> list[SigmaMatch]:
        """Match multiple events, returning all matches. Processes sequentially for ordering."""
        all_matches: list[SigmaMatch] = []
        for event in events:
            all_matches.extend(self.match(event))
        return all_matches

    def get_matchers(self, logsource: EventLogSource) -> list[SigmaRuleMatcher]:
        """
        Return the matchers of all rules whose log source contains the given event log source.

        This is the log source routing used by :meth:`match`. It can be used to determine which
        rules are evaluated for events of a log source, and it can be overridden by subclasses to
        customize the routing, e.g. to assign events to multiple log sources or to evaluate all
        rules regardless of their log source. Correlation rules are not returned, they receive the
        matches of their referenced rules in :meth:`match`.

        An empty log source (no category, product and service) is contained by no rule log source,
        so no matchers are returned for it.
        """
        if logsource.as_tuple() == (None, None, None):
            return []
        result: list[SigmaRuleMatcher] = []
        event_ls = SigmaLogSource(
            category=logsource.category,
            product=logsource.product,
            service=logsource.service,
        )
        for key, matchers in self._dispatch.items():
            rule_ls = SigmaLogSource(
                category=key[0],
                product=key[1],
                service=key[2],
            )
            if event_ls in rule_ls:
                result.extend(matchers)
        return result

    def close(self) -> None:
        """Clean up resources."""
        pass

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()
