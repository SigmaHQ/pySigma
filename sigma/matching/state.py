from __future__ import annotations

import warnings
from bisect import bisect_left, bisect_right, insort
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from itertools import islice
from typing import Any

from sigma.matching.match import SigmaMatch


def _timestamp(entry: tuple[datetime, SigmaMatch]) -> datetime:
    return entry[0]


class _Group:
    """Entries of a correlation group ordered by timestamp."""

    __slots__ = ("entries", "rejected", "consecutive_rejected")

    def __init__(self) -> None:
        self.entries: list[tuple[datetime, SigmaMatch]] = []
        self.rejected = 0
        """Number of matches of the group that were rejected as outliers."""
        self.consecutive_rejected = 0


class SlidingWindowState:
    """
    Manages sliding time window state for correlation rules.

    The entries of a group are kept ordered by timestamp. They are only evicted when the group
    receives a new match: all entries before the time window of this match are removed. Matches of
    one group never remove entries of another group, except by the ``max_groups`` limit.

    The number of entries per group is limited by ``max_entries``. Before a match is added, the
    entries before its time window are removed, so advancing time always frees space. If the group
    is still full and the match is more than the time window after the newest entry of the group,
    it is rejected as an outlier (counted in :attr:`dropped_entries` and per group), so a burst of
    future timestamps can't push out the entries of the current window. After
    ``max_consecutive_rejections`` consecutive rejections in a group, the next such match is
    accepted as advanced time. Otherwise, if the group exceeds the limit, the entry farthest
    outside of the window of the new match is removed (counted in :attr:`evicted_entries`);
    entries within the window are only removed if no entry is outside of it.

    The number of groups is limited by ``max_groups``. If a new group exceeds the limit, the least
    recently updated of the first ``expired_group_scan`` groups whose entries are all before the
    time window of the new match is removed. If there is none, the least recently updated group is
    removed although it has entries in the window (counted in :attr:`evicted_live_groups`, with a
    warning). All removed groups are counted in :attr:`evicted_groups`.

    Entries with a timestamp after the end of the time window of the current match are not part of
    its window. Timestamps without time zone are treated as UTC.
    """

    expired_group_scan = 8
    max_consecutive_rejections = 3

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
        self.dropped_entries = 0
        """Number of matches not added because their timestamp was an outlier of a full group."""
        self._warned_entries = False
        # group_key -> group, ordered by last update
        self._state: OrderedDict[tuple[Any, ...], _Group] = OrderedDict()

    @staticmethod
    def _normalize(timestamp: datetime) -> datetime:
        if timestamp.tzinfo is None:
            return timestamp.replace(tzinfo=timezone.utc)
        return timestamp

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
                "removed or dropped.",
                RuntimeWarning,
                stacklevel=4,
            )

    def add(self, group_key: tuple[Any, ...], match: SigmaMatch) -> bool:
        """
        Add a match to the state for the given group key. Returns False if the match was dropped.
        """
        now = self._normalize(match.timestamp)
        group = self._state.get(group_key)
        if group is None:
            self._add_group(group_key, now)
            group = self._state[group_key] = _Group()
        else:
            self._state.move_to_end(group_key)
        entries = group.entries
        if (
            self.max_entries is not None
            and len(entries) >= self.max_entries
            and now > self._window_end(entries[-1][0])
            and group.consecutive_rejected < self.max_consecutive_rejections
        ):
            # Entries before the window of an outlier are not removed, all entries are earlier.
            group.consecutive_rejected += 1
            group.rejected += 1
            self.dropped_entries += 1
            self._warn_entries()
            return False
        group.consecutive_rejected = 0
        expired = bisect_left(entries, self._window_start(now), key=_timestamp)
        if expired:
            del entries[:expired]
        insort(entries, (now, match), key=_timestamp)
        if self.max_entries is not None and len(entries) > self.max_entries:
            start = self._window_start(now)
            end = self._window_end(now)
            before = timedelta(0)
            if entries[0][0] < start:
                before = start - entries[0][0]
            after = timedelta(0)
            if entries[-1][0] > end:
                after = entries[-1][0] - end
            if after > before:
                del entries[-1]
            else:
                del entries[0]
            self.evicted_entries += 1
            self._warn_entries()
        return True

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
                    stacklevel=4,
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
