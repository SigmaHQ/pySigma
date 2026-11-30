from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable, Self

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule, SigmaExtendedCorrelationCondition
from sigma.matching.compiler import MatchCompiler
from sigma.matching.correlation_matcher import SigmaCorrelationRuleMatcher
from sigma.matching.event import Event, EventLogSource
from sigma.matching.match import SigmaMatch
from sigma.matching.rule_matcher import SigmaRuleMatcher
from sigma.policy import SigmaPolicy
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule.logsource import SigmaLogSource
from sigma.rule.rule import SigmaRule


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
        max_correlation_state: int | None = None,
        policy: SigmaPolicy | None = None,
        strict: bool = False,
    ) -> None:
        """
        Args:
            collection: rules to match.
            pipeline: processing pipeline applied to the rules before matching.
            max_workers: currently unused.
            max_events_per_match: maximum number of events stored in a correlation match.
            max_correlation_state: maximum number of entries in the correlation state per group.
            policy: Sigma policy with the regular expression engine (default: pipeline policy or
                the global default policy).
            strict: raise a :class:`~sigma.exceptions.SigmaFeatureNotSupportedByBackendError`
                for rules with detection items that can't be matched instead of compiling them
                to expressions that never match.
        """
        # Policy resolution: explicit policy > pipeline policy > global default policy.
        if policy is None and pipeline is not None:
            policy = pipeline.policy
        self._compiler = MatchCompiler(policy=policy, strict=strict)

        # Apply pipeline if provided
        if pipeline is not None:
            for rule in collection.rules:
                pipeline.apply(rule)

        # Build dispatch table and correlation matchers
        self._dispatch: dict[tuple[str | None, str | None, str | None], list[SigmaRuleMatcher]] = (
            defaultdict(list)
        )
        self._all_rule_matchers: list[SigmaRuleMatcher] = []
        # Map rule name -> list of correlation matchers that reference it
        self._correlation_map: dict[str, list[SigmaCorrelationRuleMatcher]] = defaultdict(list)
        self._correlation_matchers: list[SigmaCorrelationRuleMatcher] = []

        for rule in collection.rules:
            if isinstance(rule, SigmaRule):
                rm = SigmaRuleMatcher(rule, self._compiler)
                self._all_rule_matchers.append(rm)
                key = (
                    rule.logsource.category,
                    rule.logsource.product,
                    rule.logsource.service,
                )
                self._dispatch[key].append(rm)
            elif isinstance(rule, SigmaCorrelationRule):
                cm = SigmaCorrelationRuleMatcher(
                    rule,
                    max_state=max_correlation_state,
                    max_events_per_match=max_events_per_match,
                )
                self._correlation_matchers.append(cm)
                if rule.rules:
                    for ref in rule.rules:
                        self._correlation_map[ref.reference].append(cm)
                elif isinstance(rule.condition, SigmaExtendedCorrelationCondition):
                    for name in rule.condition.get_referenced_rules():
                        self._correlation_map[name].append(cm)

    @property
    def rule_matchers(self) -> list[SigmaRuleMatcher]:
        """Matchers of all (non-correlation) rules of the collection in collection order."""
        return list(self._all_rule_matchers)

    def match(self, event: Event) -> list[SigmaMatch]:
        """Match a single event against all relevant rules. Returns list of matches."""
        matchers = self.get_matchers(event.logsource)
        matches: list[SigmaMatch] = []

        for rm in matchers:
            result = rm.matches(event)
            if result is not None:
                matches.append(result)

        # Route matches to correlation matchers
        correlation_matches: list[SigmaMatch] = []
        for m in matches:
            rule_name = getattr(m.rule, "name", None)
            if rule_name and rule_name in self._correlation_map:
                for cm in self._correlation_map[rule_name]:
                    correlation_matches.extend(cm.receive_match(m, rule_name))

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
