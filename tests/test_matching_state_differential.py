"""
Differential tests of the sliding window correlation state against the original implementation.

The expected results were generated once by running the scenarios below against the state
implementation of pySigma 2.3.0 (a deque per group without outlier handling) with ``run_scenario``.
Each result string contains for each event the number of matches of the correlation rule.
The sliding window state with limits must behave identically for all scenarios that don't exceed
the limits (and for the scenarios where the limit is reached by in-order events), see
``DIFFERENT_FROM_ORIGINAL`` for the deliberate differences.
"""

from datetime import datetime, timedelta, timezone

import pytest

from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource, SigmaMatcher

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)

_BASE_RULES = """
title: A
name: a
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        kind: a
    condition: selection
---
title: B
name: b
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        kind: b
    condition: selection
---
title: Correlation
name: corr
status: test
correlation:
    type: {type}
    rules:
        - {rules}
    group-by:
        - user
    timespan: 1m
    condition:
        {condition}
"""


def _rule_yaml(correlation: str) -> str:
    kind, _, condition = correlation.partition(":")
    if kind in ("temporal", "temporal_ordered"):
        yaml = _BASE_RULES.format(type=kind, rules="a\n        - b", condition="")
        return yaml.replace("    condition:\n        \n", "")
    op, _, count = condition.partition("=")
    field = "\n        field: val" if kind == "value_count" else ""
    return _BASE_RULES.format(type=kind, rules="a", condition=f"{op}: {count}{field}")


# (offset in seconds, naive timestamp?) of each event, the kind of the event is a or b
_IN_ORDER = [(10 * i, False) for i in range(21)]
SCENARIOS: dict[str, dict] = {
    "in_order": {"events": _IN_ORDER},
    "naive": {"events": [(t, True) for t, _ in _IN_ORDER]},
    "mixed_naive_aware": {"events": [(10 * i, i % 2 == 0) for i in range(21)]},
    "equal_timestamps": {"events": [(0, False)] * 6},
    "boundaries": {
        "events": [(t, False) for t in (0, 59.999, 60, 60, 120, 120.001, 180, 181, 181, 241)]
    },
    "out_of_order": {
        "events": [(t, False) for t in (0, 30, 10, 20, 50, 40, 70, 5, 65, 35, 100, 90)]
    },
    "out_of_order_beyond_window": {"events": [(t, False) for t in (0, 100, 20, 30, 40, 50, 60)]},
    "limit_reached_in_order": {
        "max_state": 5,
        "events": [(t, False) for t in range(0, 40, 4)],
    },
    "pause_with_full_group": {
        "max_state": 5,
        "events": [(t, False) for t in (0, 1, 2, 3, 4, 200, 201, 202, 203, 204, 205)],
    },
}

CORRELATIONS = [
    "event_count:gte=1",
    "event_count:gte=2",
    "event_count:gte=3",
    "event_count:gt=2",
    "event_count:lte=2",
    "event_count:lt=2",
    "event_count:eq=2",
    "value_count:gte=2",
    "value_count:eq=2",
    "temporal:",
    "temporal_ordered:",
]


def run_scenario(scenario: str, correlation: str) -> str:
    """Per event the number of correlation matches, or the name of the raised exception."""
    spec = SCENARIOS[scenario]
    kwargs = {}
    if "max_state" in spec:
        kwargs["max_correlation_state"] = spec["max_state"]
    matcher = SigmaMatcher(SigmaCollection.from_yaml(_rule_yaml(correlation)), **kwargs)
    result = ""
    for i, (offset, naive) in enumerate(spec["events"]):
        timestamp = T0 + timedelta(seconds=offset)
        if naive:
            timestamp = timestamp.replace(tzinfo=None)
        event = Event(
            timestamp=timestamp,
            logsource=EventLogSource(category="test", product="test"),
            data={"kind": "ab"[(i % 3) == 0], "user": "u", "val": i % 4},
        )
        try:
            matches = matcher.match(event)
        except Exception as e:
            return result + type(e).__name__
        result += str(sum(m.rule.name == "corr" for m in matches))
    return result


# Generated with run_scenario on pySigma 2.3.0 (state.py of pub/main).
EXPECTED: dict[tuple[str, str], str] = {
    ("in_order", "event_count:gte=1"): "011011011011011011011",
    ("in_order", "event_count:gte=2"): "001011011011011011011",
    ("in_order", "event_count:gte=3"): "000011011011011011011",
    ("in_order", "event_count:gt=2"): "000011011011011011011",
    ("in_order", "event_count:lte=2"): "011000000000000000000",
    ("in_order", "event_count:lt=2"): "010000000000000000000",
    ("in_order", "event_count:eq=2"): "001000000000000000000",
    ("in_order", "value_count:gte=2"): "001011011011011011011",
    ("in_order", "value_count:eq=2"): "001000000000000000000",
    ("in_order", "temporal:"): "011111111111111111111",
    ("in_order", "temporal_ordered:"): "000111111111111111111",
    ("naive", "event_count:gte=1"): "011011011011011011011",
    ("naive", "event_count:gte=2"): "001011011011011011011",
    ("naive", "event_count:gte=3"): "000011011011011011011",
    ("naive", "event_count:gt=2"): "000011011011011011011",
    ("naive", "event_count:lte=2"): "011000000000000000000",
    ("naive", "event_count:lt=2"): "010000000000000000000",
    ("naive", "event_count:eq=2"): "001000000000000000000",
    ("naive", "value_count:gte=2"): "001011011011011011011",
    ("naive", "value_count:eq=2"): "001000000000000000000",
    ("naive", "temporal:"): "011111111111111111111",
    ("naive", "temporal_ordered:"): "000111111111111111111",
    ("mixed_naive_aware", "event_count:gte=1"): "01TypeError",
    ("mixed_naive_aware", "event_count:gte=2"): "00TypeError",
    ("mixed_naive_aware", "event_count:gte=3"): "00TypeError",
    ("mixed_naive_aware", "event_count:gt=2"): "00TypeError",
    ("mixed_naive_aware", "event_count:lte=2"): "01TypeError",
    ("mixed_naive_aware", "event_count:lt=2"): "01TypeError",
    ("mixed_naive_aware", "event_count:eq=2"): "00TypeError",
    ("mixed_naive_aware", "value_count:gte=2"): "00TypeError",
    ("mixed_naive_aware", "value_count:eq=2"): "00TypeError",
    ("mixed_naive_aware", "temporal:"): "0TypeError",
    ("mixed_naive_aware", "temporal_ordered:"): "0TypeError",
    ("equal_timestamps", "event_count:gte=1"): "011011",
    ("equal_timestamps", "event_count:gte=2"): "001011",
    ("equal_timestamps", "event_count:gte=3"): "000011",
    ("equal_timestamps", "event_count:gt=2"): "000011",
    ("equal_timestamps", "event_count:lte=2"): "011000",
    ("equal_timestamps", "event_count:lt=2"): "010000",
    ("equal_timestamps", "event_count:eq=2"): "001000",
    ("equal_timestamps", "value_count:gte=2"): "001011",
    ("equal_timestamps", "value_count:eq=2"): "001000",
    ("equal_timestamps", "temporal:"): "011111",
    ("equal_timestamps", "temporal_ordered:"): "000111",
    ("boundaries", "event_count:gte=1"): "0110110110",
    ("boundaries", "event_count:gte=2"): "0010110010",
    ("boundaries", "event_count:gte=3"): "0000000000",
    ("boundaries", "event_count:gt=2"): "0000000000",
    ("boundaries", "event_count:lte=2"): "0110110110",
    ("boundaries", "event_count:lt=2"): "0100000100",
    ("boundaries", "event_count:eq=2"): "0010110010",
    ("boundaries", "value_count:gte=2"): "0010110010",
    ("boundaries", "value_count:eq=2"): "0010110010",
    ("boundaries", "temporal:"): "0111101111",
    ("boundaries", "temporal_ordered:"): "0001101001",
    ("out_of_order", "event_count:gte=1"): "011011011011",
    ("out_of_order", "event_count:gte=2"): "001011011011",
    ("out_of_order", "event_count:gte=3"): "000011011011",
    ("out_of_order", "event_count:gt=2"): "000011011011",
    ("out_of_order", "event_count:lte=2"): "011000000000",
    ("out_of_order", "event_count:lt=2"): "010000000000",
    ("out_of_order", "event_count:eq=2"): "001000000000",
    ("out_of_order", "value_count:gte=2"): "001011011011",
    ("out_of_order", "value_count:eq=2"): "001000000000",
    ("out_of_order", "temporal:"): "011111111111",
    ("out_of_order", "temporal_ordered:"): "000111111111",
    ("out_of_order_beyond_window", "event_count:gte=1"): "0110110",
    ("out_of_order_beyond_window", "event_count:gte=2"): "0010110",
    ("out_of_order_beyond_window", "event_count:gte=3"): "0000110",
    ("out_of_order_beyond_window", "event_count:gt=2"): "0000110",
    ("out_of_order_beyond_window", "event_count:lte=2"): "0110000",
    ("out_of_order_beyond_window", "event_count:lt=2"): "0100000",
    ("out_of_order_beyond_window", "event_count:eq=2"): "0010000",
    ("out_of_order_beyond_window", "value_count:gte=2"): "0010110",
    ("out_of_order_beyond_window", "value_count:eq=2"): "0010000",
    ("out_of_order_beyond_window", "temporal:"): "0001111",
    ("out_of_order_beyond_window", "temporal_ordered:"): "0001111",
    ("limit_reached_in_order", "event_count:gte=1"): "0110110110",
    ("limit_reached_in_order", "event_count:gte=2"): "0010110110",
    ("limit_reached_in_order", "event_count:gte=3"): "0000110110",
    ("limit_reached_in_order", "event_count:gt=2"): "0000110110",
    ("limit_reached_in_order", "event_count:lte=2"): "0110000000",
    ("limit_reached_in_order", "event_count:lt=2"): "0100000000",
    ("limit_reached_in_order", "event_count:eq=2"): "0010000000",
    ("limit_reached_in_order", "value_count:gte=2"): "0010110110",
    ("limit_reached_in_order", "value_count:eq=2"): "0010000000",
    ("limit_reached_in_order", "temporal:"): "0111111111",
    ("limit_reached_in_order", "temporal_ordered:"): "0001111111",
    ("pause_with_full_group", "event_count:gte=1"): "01101101101",
    ("pause_with_full_group", "event_count:gte=2"): "00101001101",
    ("pause_with_full_group", "event_count:gte=3"): "00001000101",
    ("pause_with_full_group", "event_count:gt=2"): "00001000101",
    ("pause_with_full_group", "event_count:lte=2"): "01100101000",
    ("pause_with_full_group", "event_count:lt=2"): "01000100000",
    ("pause_with_full_group", "event_count:eq=2"): "00100001000",
    ("pause_with_full_group", "value_count:gte=2"): "00101001101",
    ("pause_with_full_group", "value_count:eq=2"): "00100001000",
    ("pause_with_full_group", "temporal:"): "01111011111",
    ("pause_with_full_group", "temporal_ordered:"): "00011011111",
}

# Scenarios in which the new implementation differs deliberately from the original one:
# - mixed_naive_aware: the original raises TypeError when comparing naive and aware timestamps, now
#   naive timestamps are UTC, so the result is the one of the all-aware ``in_order`` scenario.
# - out_of_order_beyond_window: the original counts an entry with a timestamp 100 s (in the
#   future of the event at 20 s) in the window [-40 s, 80 s] of the later event at 20 s, the new
#   implementation doesn't.
DIFFERENT_FROM_ORIGINAL: dict[tuple[str, str], str] = {
    ("mixed_naive_aware", "event_count:gte=1"): "011011011011011011011",
    ("mixed_naive_aware", "event_count:gte=2"): "001011011011011011011",
    ("mixed_naive_aware", "event_count:gte=3"): "000011011011011011011",
    ("mixed_naive_aware", "event_count:gt=2"): "000011011011011011011",
    ("mixed_naive_aware", "event_count:lte=2"): "011000000000000000000",
    ("mixed_naive_aware", "event_count:lt=2"): "010000000000000000000",
    ("mixed_naive_aware", "event_count:eq=2"): "001000000000000000000",
    ("mixed_naive_aware", "value_count:gte=2"): "001011011011011011011",
    ("mixed_naive_aware", "value_count:eq=2"): "001000000000000000000",
    ("mixed_naive_aware", "temporal:"): "011111111111111111111",
    ("mixed_naive_aware", "temporal_ordered:"): "000111111111111111111",
    ("out_of_order_beyond_window", "event_count:gte=2"): "0000110",
    ("out_of_order_beyond_window", "event_count:lt=2"): "0110000",
    ("out_of_order_beyond_window", "event_count:eq=2"): "0000000",
    ("out_of_order_beyond_window", "value_count:gte=2"): "0000110",
    ("out_of_order_beyond_window", "value_count:eq=2"): "0000000",
}


@pytest.mark.parametrize("correlation", CORRELATIONS)
def test_mixed_naive_aware_equals_aware(correlation):
    assert run_scenario("mixed_naive_aware", correlation) == run_scenario("in_order", correlation)


@pytest.mark.filterwarnings("ignore::RuntimeWarning")
@pytest.mark.parametrize("scenario", list(SCENARIOS))
@pytest.mark.parametrize("correlation", CORRELATIONS)
def test_identical_to_original(scenario, correlation):
    key = (scenario, correlation)
    result = run_scenario(scenario, correlation)
    if key in DIFFERENT_FROM_ORIGINAL:
        assert result == DIFFERENT_FROM_ORIGINAL[key]
    else:
        assert result == EXPECTED[key]
