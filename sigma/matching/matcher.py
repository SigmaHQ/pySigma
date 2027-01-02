from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from typing import Any, Iterable, Self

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
from sigma.matching.state import CorrelationStateStatistics
from sigma.policy import SigmaPolicy
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule.logsource import SigmaLogSource
from sigma.rule.rule import SigmaRule


def _check_limit(name: str, value: Any) -> None:
    """Check that a limit is a positive integer or None (no limit)."""
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise SigmaConfigurationError(
            f"{name} must be a positive integer or None (no limit), not {value!r}"
        )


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
        self.collect_errors = collect_errors
        self.errors: list[SigmaMatchError] = []
        """Errors collected in ``collect_errors`` mode."""
        self._failed_rules: set[int] = set()  # ids of rules with a recorded match error

        # Policy resolution: explicit policy > pipeline policy > global default policy.
        if policy is None and pipeline is not None:
            policy = pipeline.policy
        self._compiler = MatchCompiler(policy=policy)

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
        limits ``max_correlation_state``, ``max_correlation_groups`` and
        ``max_correlation_groups_per_event``, summed over all correlation rules.
        """
        total = CorrelationStateStatistics()
        for cm in self._correlation_matchers:
            total = total + replace(cm._state.statistics, truncated_matches=cm.truncated_matches)
        return total

    @property
    def rule_matchers(self) -> list[SigmaRuleMatcher]:
        """Matchers of all (non-correlation) rules of the collection in collection order."""
        return list(self._all_rule_matchers)

    def match(self, event: Event) -> list[SigmaMatch]:
        """Match a single event against all relevant rules. Returns list of matches."""
        matchers = self.get_matchers(event.logsource)
        matches: list[SigmaMatch] = []

        for rm in matchers:
            try:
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
                            correlation_matches.extend(cm.receive_match(m, key))
                        except Exception as error:
                            self._handle_match_error(cm.rule, error)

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
