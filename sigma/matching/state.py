from __future__ import annotations

import warnings
from bisect import bisect_left, bisect_right
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from itertools import islice
from typing import Any

from sigma.matching.match import SigmaMatch


def _timestamp(entry: tuple[datetime, SigmaMatch]) -> datetime:
    return entry[0]


def normalize_timestamp(timestamp: datetime) -> datetime:
    """Timestamps without time zone are treated as UTC, so they can be compared with others."""
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)
    return timestamp


@dataclass(frozen=True)
class CorrelationStateStatistics:
    """Size of a correlation state and number of entries and groups removed because of limits."""

    groups: int = 0
    """Current number of groups."""
    entries: int = 0
    """Current number of entries in all groups."""
    evicted_entries: int = 0
    """Entries removed because a group exceeded ``max_correlation_state``."""
    evicted_groups: int = 0
    """Groups removed because the number of groups exceeded ``max_correlation_groups``."""
    evicted_live_groups: int = 0
    """Removed groups that still had entries within the time window (possibly lost detections)."""
    truncated_matches: int = 0
    """Matches that belonged to more groups than ``max_correlation_groups_per_event`` and were
    only added to the first of them (possibly lost detections)."""

    def __add__(self, other: CorrelationStateStatistics) -> CorrelationStateStatistics:
        return CorrelationStateStatistics(
            self.groups + other.groups,
            self.entries + other.entries,
            self.evicted_entries + other.evicted_entries,
            self.evicted_groups + other.evicted_groups,
            self.evicted_live_groups + other.evicted_live_groups,
            self.truncated_matches + other.truncated_matches,
        )


class _Group:
    """Entries of a correlation group ordered by timestamp."""

    __slots__ = ("entries",)

    def __init__(self) -> None:
        self.entries: list[tuple[datetime, SigmaMatch]] = []


class SlidingWindowState:
    """
    Manages sliding time window state for correlation rules.

    The entries of a group are kept ordered by timestamp. They are only evicted when the group
    receives a new match: all entries before the time window of this match are removed. Matches of
    one group never remove entries of another group, except by the ``max_groups`` limit.

    The number of entries per group is limited by ``max_entries``. Before a match is added, the
    entries before its time window are removed, so advancing time always frees space and every
    match is evaluated, also after a pause longer than the time window. If the group still
    exceeds the limit after adding the match, an entry other than the new one is removed (counted
    in :attr:`evicted_entries`): the entry farthest after the end of the time window of the new
    match, or else the oldest entry. This keeps the entries that are relevant for the current
    match. A match with a timestamp far in the future removes the entries before its window like
    in an unlimited state, the limits don't change that.

    The number of groups is limited by ``max_groups``. If a new group exceeds the limit, the least
    recently updated of the first ``expired_group_scan`` groups whose entries are all before the
    time window of the new match is removed. If there is none, the least recently updated group is
    removed although it has entries in the window (counted in :attr:`evicted_live_groups`, with a
    warning). All removed groups are counted in :attr:`evicted_groups`.

    Entries with a timestamp after the end of the time window of the current match are not part of
    its window. Timestamps without time zone are treated as UTC.
    """

    expired_group_scan = 8

    def __init__(
        self,
        window_seconds: int,
        max_entries: int | None = None,
        max_groups: int | None = None,
    ) -> None:
        self.window_seconds = window_seconds
        self.max_entries = max_entries
        self.max_groups = max_groups
        self.evicted_groups = 0
        """Number of groups removed because the number of groups exceeded ``max_groups``."""
        self.evicted_live_groups = 0
        """Number of removed groups that still had entries within the time window."""
        self.evicted_entries = 0
        """Number of entries removed because the entries of a group exceeded ``max_entries``."""
        self._warned_entries = False
        # group_key -> group, ordered by last update
        self._state: OrderedDict[tuple[Any, ...], _Group] = OrderedDict()

    _normalize = staticmethod(normalize_timestamp)

    @property
    def statistics(self) -> CorrelationStateStatistics:
        """Current size of the state and the numbers of removed entries and groups."""
        return CorrelationStateStatistics(
            groups=len(self._state),
            entries=sum(len(group.entries) for group in self._state.values()),
            evicted_entries=self.evicted_entries,
            evicted_groups=self.evicted_groups,
            evicted_live_groups=self.evicted_live_groups,
        )

    def _window_start(self, now: datetime) -> datetime:
        try:
            return now - timedelta(seconds=self.window_seconds)
        except OverflowError:
            return datetime.min.replace(tzinfo=now.tzinfo)

    def _window_end(self, now: datetime) -> datetime:
        try:
            return now + timedelta(seconds=self.window_seconds)
        except OverflowError:
            return datetime.max.replace(tzinfo=now.tzinfo)

    def _warn_entries(self) -> None:
        if not self._warned_entries:
            self._warned_entries = True
            warnings.warn(
                f"Correlation state exceeded {self.max_entries} entries per group, entries are "
                "removed.",
                RuntimeWarning,
                stacklevel=5,
            )

    def add(self, group_key: tuple[Any, ...], match: SigmaMatch) -> None:
        """Add a match to the state for the given group key."""
        now = self._normalize(match.timestamp)
        group = self._state.get(group_key)
        if group is None:
            self._add_group(group_key, now)
            group = self._state[group_key] = _Group()
        else:
            self._state.move_to_end(group_key)
        entries = group.entries
        # Expire first: entries before the window of the new match are not part of any window of
        # it or later matches, so they must never count against the limit.
        expired = bisect_left(entries, self._window_start(now), key=_timestamp)
        if expired:
            del entries[:expired]
        index = bisect_right(entries, now, key=_timestamp)
        entries.insert(index, (now, match))
        if self.max_entries is not None and len(entries) > self.max_entries:
            # All remaining entries are not before the window, so only entries after it are
            # preferred for removal. The new entry is never removed.
            last = -1 if index != len(entries) - 1 else -2
            if entries[last][0] > self._window_end(now):
                del entries[last]
            else:
                del entries[0 if index != 0 else 1]
            self.evicted_entries += 1
            self._warn_entries()

    def _add_group(self, group_key: tuple[Any, ...], now: datetime) -> None:
        """Make room for a new group if the number of groups reached ``max_groups``."""
        if self.max_groups is None or len(self._state) < self.max_groups:
            return
        start = self._window_start(now)
        victim = None
        for key, group in islice(self._state.items(), self.expired_group_scan):
            if not group.entries or group.entries[-1][0] < start:
                victim = key
                break
        if victim is None:
            victim = next(iter(self._state))
            self.evicted_live_groups += 1
            count = self.evicted_live_groups
            if count == 1 or count % 1000 == 0:
                warnings.warn(
                    f"Correlation state exceeded {self.max_groups} groups, {count} groups with "
                    "entries in the time window were removed.",
                    RuntimeWarning,
                    stacklevel=5,
                )
        del self._state[victim]
        self.evicted_groups += 1

    def get_window(self, group_key: tuple[Any, ...], now: datetime) -> list[SigmaMatch]:
        """Get all matches within the time window for the given group key."""
        now = self._normalize(now)
        self._evict_group(group_key, now)
        group = self._state.get(group_key)
        if group is None:
            return []
        end = bisect_right(group.entries, self._window_end(now), key=_timestamp)
        return [match for _, match in group.entries[:end]]

    def _evict_group(self, group_key: tuple[Any, ...], now: datetime) -> None:
        """Remove entries before the time window of ``now`` from the given group."""
        group = self._state.get(group_key)
        if group is None:
            return
        start = bisect_left(group.entries, self._window_start(self._normalize(now)), key=_timestamp)
        if start:
            del group.entries[:start]
        if not group.entries:
            del self._state[group_key]

    def evict(self) -> None:
        """Remove empty groups."""
        empty_keys = [k for k, v in self._state.items() if not v.entries]
        for k in empty_keys:
            del self._state[k]
