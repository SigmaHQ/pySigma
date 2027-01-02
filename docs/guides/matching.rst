Matching Events Against Rules
==============================

The ``sigma.matching`` module allows you to evaluate log events directly against Sigma rules in
Python, without converting rules to a query language first. It is useful for testing, rapid
prototyping, and offline analysis where query-language conversion is not required.

.. admonition:: Performance Note

   pySigma's matching engine is **not designed for high-throughput production workloads**. It is a
   pure-Python interpreter optimised for correctness and ease of use. If your use case demands
   performant, production-grade event matching, consider the Rust-based Sigma engine
   `rsigma <https://github.com/timescale/rsigma>`_, which is purpose-built for speed.

Overview
--------

The matching pipeline has three layers:

1. **Event** — wraps a raw log record with a timestamp and logsource descriptor.
2. **SigmaMatcher** — orchestrates matching: routes events to the right rules and handles
   correlation rule state.
3. **SigmaMatch** — the result returned when a rule fires.

Quick Start
-----------

Load a rule collection, construct a :class:`~sigma.matching.SigmaMatcher`, and call
:meth:`~sigma.matching.SigmaMatcher.match` for each incoming event:

.. code-block:: python

    from datetime import datetime, timezone
    from sigma.collection import SigmaCollection
    from sigma.matching import Event, EventLogSource, SigmaMatcher

    rules_yaml = """
    title: Suspicious PowerShell Encoded Command
    status: test
    logsource:
        category: process_creation
        product: windows
    detection:
        selection:
            CommandLine|contains: '-EncodedCommand'
        condition: selection
    """

    collection = SigmaCollection.from_yaml(rules_yaml)
    matcher = SigmaMatcher(collection)

    event = Event(
        timestamp=datetime.now(timezone.utc),
        logsource=EventLogSource(category="process_creation", product="windows"),
        data={
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -EncodedCommand dABlAHMAdAA=",
        },
    )

    matches = matcher.match(event)
    for m in matches:
        print(f"Rule fired: {m.rule.title}")

Creating Events
---------------

An :class:`~sigma.matching.Event` carries three required fields:

* ``timestamp`` — a timezone-aware :class:`datetime` indicating when the event occurred.
* ``logsource`` — an :class:`~sigma.matching.EventLogSource` with optional ``category``,
  ``product``, and ``service`` fields that mirror the Sigma rule ``logsource`` block.
* ``data`` — a ``dict[str, Any]`` containing the parsed event fields.

Event data can contain nested objects and lists. A dotted field name in a rule, e.g.
``process.name``, matches a top-level key with that name as well as nested objects
(``{"process": {"name": ...}}``). If a field contains a list, a comparison matches if it matches
one of the list elements, e.g. ``tags: admin`` matches ``{"tags": ["user", "admin"]}``. Lists of
objects are searched as well: ``users.name: bob`` matches
``{"users": [{"name": "alice"}, {"name": "bob"}]}``. Events without nested objects and lists are
matched with a faster code path.

The ``exists`` modifier checks whether a field is present, independently of its value.
For example, ``tags|exists: true`` matches ``{"tags": []}`` and ``{"tags": None}``.
For nested paths, ``users.tags|exists: true`` matches if at least one object in ``users``
contains ``tags``, even if its value is an empty list. Conversely, ``exists: false`` only
matches if the field is absent from every object along the path. An empty ``users`` list
does not contain a ``users.tags`` field.

Field values do not have to be typed. Events parsed from XML or text, like Windows event logs,
usually carry every value as a string, so numeric values in rules (``EventID: 4688``) and the
``|lt``, ``|lte``, ``|gt`` and ``|gte`` modifiers also match numeric strings like ``"4688"``, and
boolean values match the strings ``"true"`` and ``"false"``. A numeric string is a decimal number
in ASCII digits with an optional sign, fraction and exponent, and it can be surrounded by
whitespace: ``" 4688"``, ``"4688.0"`` and ``"4.688e3"`` are numbers, while ``"4_688"``, ``"nan"``
and ``"inf"`` are not. A value that can't be compared with a number, like ``"many"`` or an object,
doesn't match the ``|lt``, ``|lte``, ``|gt`` and ``|gte`` modifiers.

Subclasses of ``dict`` and ``list`` are handled like nested objects and lists. Other containers,
like tuples, are matched as a single value.

An optional ``raw`` string can be supplied when keyword (field-less) detection items need to
search the raw log text:

.. code-block:: python

    event = Event(
        timestamp=datetime.now(timezone.utc),
        logsource=EventLogSource(product="windows", service="security"),
        data={"EventID": 4625, "TargetUserName": "Administrator"},
        raw="...original log line...",
    )

Field references (``fieldref`` modifier) only match if both fields exist and aren't ``None``.
Like other values, the two fields are compared as strings and case-insensitively. Use
``field|cased|fieldref: other`` for a case-sensitive comparison.

Nested paths and lists are supported on both sides of a field reference. For example,
``actor.name|fieldref: target.name`` matches
``{"actor": {"name": "alice"}, "target": {"name": "alice"}}``. If either field contains a list,
the comparison matches when any pair of source and target values matches, including values in
lists of objects. A literal dotted key takes precedence over a nested path with the same name,
as with other field comparisons. Missing fields, ``None`` values and empty lists do not supply
a matching pair.

If ``raw`` is omitted, the matcher falls back to a JSON serialisation of ``data`` for keyword
searches. The values in it are not escaped, so keywords with backslashes, quotes or non-ASCII
characters are found. Values that JSON can't represent, like ``datetime`` objects, are contained
as their string representation. The serialisation is only created if a rule with keywords is
evaluated for the event.

Keyword searches are case-insensitive by default. Use a field-less ``|cased`` item to search
case-sensitively, including when the value contains wildcards:

.. code-block:: yaml

    detection:
        selection:
            '|cased': 'Sensitive*Label'
        condition: selection

This matches ``prefix SensitiveLabel suffix`` but not ``prefix sensitivelabel suffix``. The
same case-sensitivity applies to keyword searches in the JSON fallback when ``raw`` is omitted.

A field that is missing in ``data`` or has the value ``None`` doesn't match any value
comparison: ``field: ''`` only matches an empty string, and string, regular expression and
numeric comparisons don't match. Use ``field: null`` to match events without the field. Negated
conditions (``not selection`` or the ``neq`` modifier) match events without the field.

Logsource Routing
-----------------

:class:`~sigma.matching.SigmaMatcher` dispatches each event only to rules whose ``logsource``
block is *contained by* the event's logsource. This mirrors how Sigma logsource matching works:
a rule with ``product: windows`` will fire for an event with both ``product: windows`` and
``service: security``, but not the other way around.

.. code-block:: python

    # This event matches rules that require only `product: windows`
    # as well as rules that require both `product: windows, service: security`.
    event = Event(
        timestamp=datetime.now(timezone.utc),
        logsource=EventLogSource(product="windows", service="security"),
        data={"EventID": 4624},
    )

:meth:`~sigma.matching.SigmaMatcher.get_matchers` returns the rule matchers that are evaluated
for events of a log source. An event with an empty log source is not routed to any rule. The
routing can be customized by overriding this method in a subclass, e.g. to evaluate all rules
(available as :attr:`~sigma.matching.SigmaMatcher.rule_matchers`) regardless of their log source:

.. code-block:: python

    from sigma.matching import EventLogSource, SigmaMatcher, SigmaRuleMatcher

    class AllRulesMatcher(SigmaMatcher):
        def get_matchers(self, logsource: EventLogSource) -> list[SigmaRuleMatcher]:
            return self.rule_matchers

Applying a Processing Pipeline
-------------------------------

Pass a :class:`~sigma.processing.pipeline.ProcessingPipeline` to
:class:`~sigma.matching.SigmaMatcher` to apply field-name mappings or other transformations
before matching:

.. code-block:: python

    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import FieldMappingTransformation
    from sigma.processing.conditions import LogsourceCondition

    pipeline = ProcessingPipeline(
        items=[
            ProcessingItem(FieldMappingTransformation({"CommandLine": "process.command_line"})),
        ]
    )

    matcher = SigmaMatcher(collection, pipeline=pipeline)

    event = Event(
        timestamp=datetime.now(timezone.utc),
        logsource=EventLogSource(category="process_creation", product="windows"),
        data={"process.command_line": "powershell.exe -EncodedCommand dABlAHMAdAA="},
    )

    matches = matcher.match(event)

Rules with placeholders (values with the ``expand`` modifier, e.g. ``User|expand: '%admins%'``)
can only be matched after the placeholders were replaced by a processing pipeline, e.g. with the
``value_placeholders`` transformation (values from the pipeline variables) or the
``wildcard_placeholders`` transformation (match any value). Compiling a rule with unhandled
placeholders raises a :class:`~sigma.exceptions.SigmaPlaceholderError`.

Both transformations preserve the ``cased`` modifier. If ``value_placeholders`` expands
``%label%`` to ``Blue``, the selection ``Label|cased|expand: '%label%'`` matches ``Blue``
but rejects ``blue``. With ``wildcard_placeholders``, the literal text around the wildcard
remains case-sensitive.

Regular Expressions and Security Policy
---------------------------------------

All regular expressions used during matching (``|re`` values as well as wildcard strings) are
compiled with the regex engine of the active :class:`~sigma.policy.SigmaPolicy`. The wildcards
``*`` and ``?`` in strings and keywords also match line breaks, while ``.`` in ``|re`` values only
does so with the ``s`` sub-modifier. The policy is
resolved in this order: the ``policy`` argument of :class:`~sigma.matching.SigmaMatcher`, the
policy attached to the ``pipeline``, then the global default policy. By default this is
``SafePolicy``, which uses the linear-time RE2 engine. This protects matching workers against
catastrophic backtracking caused by untrusted rules.

The RE2 engine also limits the length of a pattern and the memory used to compile it (see the
``regex_engine`` setting in :doc:`sigma_policy`). These limits apply to the patterns built from
wildcard strings as well as to ``|re`` values, so a very long wildcard string is rejected as an
invalid regular expression.

RE2 matches in time linear in the length of the text, but the time also grows with the size of
the pattern. A pattern with counted repetitions (``[ab]{500}``) or many wildcards can force RE2
to use a slower matching method, which needs roughly 5 nanoseconds for each character of an event
value and each instruction of the compiled pattern. A rule of a few hundred bytes can contain
patterns with tens of thousands of instructions. The matcher therefore limits the total size of
the regular expressions of each rule with ``max_regex_size_per_rule`` (default ``10000``
instructions). A rule over the limit raises a
:class:`~sigma.exceptions.SigmaRegularExpressionError` when the matcher is constructed, or is
skipped with ``collect_errors=True``.

* Counted are ``|re`` values and strings with wildcards. A pattern that a rule uses multiple
  times counts once.
* Strings whose only wildcards are a ``*`` at the start and the end (like the values of
  ``contains``, ``startswith`` and ``endswith``) search a fixed text and are not counted, so
  rules with long value lists are not affected.
* The largest rule of the SigmaHQ rule repository has about 8,000 instructions (a ``|re`` value
  with ``.{1000,}``), all but 9 of about 3,800 rules stay below 1,000. Use a lower limit like
  ``max_regex_size_per_rule=1000`` for rules from sources that are not trustworthy, and ``None``
  for no limit.
* The limit bounds the worst case, it doesn't remove it: with the default, one rule can need
  about 50 milliseconds per kilobyte of an event value that was built for its pattern. Only RE2
  reports the size of a compiled pattern, patterns of the Python ``re`` engine are not limited.

To find the rules that take the most time, create the matcher with ``rule_timing=True``.
:attr:`~sigma.matching.SigmaMatcher.rule_timings` then returns a
:class:`~sigma.matching.SigmaRuleTiming` for each evaluated rule and correlation rule with the
number of evaluations, their total time and the time of the slowest one, ordered by total time:

.. code-block:: python

    matcher = SigmaMatcher(collection, rule_timing=True)
    for event in event_stream:
        matcher.match(event)
    for timing in matcher.rule_timings[:10]:
        print(f"{timing.rule.title}: {timing.total_seconds:.3f} s, "
              f"slowest evaluation {timing.max_seconds * 1000:.1f} ms")

RE2 does not support backreferences or lookaround assertions. Rules using these constructs
raise an error when the matcher is constructed under ``SafePolicy``. Only for trusted rule sets,
the Python ``re`` engine can be selected explicitly. The patterns for wildcard strings are built
in a way that doesn't backtrack with this engine, so the time to match them doesn't depend on
the content of an event. This does not apply to ``|re`` values: with the Python ``re`` engine, a
long event value can take very long to match against a regular expression that is prone to
backtracking, even if the rule is trustworthy.

.. code-block:: python

    from sigma.policy.profiles import TrustedPolicy

    matcher = SigmaMatcher(collection, policy=TrustedPolicy)

See :doc:`sigma_policy` for details.

Unsupported Detection Items
---------------------------

Some detection items can't be evaluated by the matcher, e.g. timestamp part modifiers
(``|minute``, ``|hour``, ...), query expressions created by processing pipelines or ``null`` as
keyword. Instead of compiling them to expressions that never match, which would silently produce
false negatives, :class:`~sigma.matching.SigmaMatcher` (and
:class:`~sigma.matching.compiler.MatchCompiler`) raise a
:class:`~sigma.exceptions.SigmaFeatureNotSupportedByBackendError` with the location of the rule.

The same error is raised for a correlation rule that references another correlation rule.
Correlation rules only receive the matches of detection rules, so such a rule would never fire.

Bulk Matching
-------------

When processing a stream or batch of events, use
:meth:`~sigma.matching.SigmaMatcher.bulk_match` to iterate over all events and collect every
:class:`~sigma.matching.SigmaMatch` in one call:

.. code-block:: python

    events = [
        Event(
            timestamp=datetime(2024, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
            logsource=EventLogSource(category="process_creation", product="windows"),
            data={"CommandLine": "cmd.exe /c whoami"},
        ),
        Event(
            timestamp=datetime(2024, 1, 1, 12, 0, 5, tzinfo=timezone.utc),
            logsource=EventLogSource(category="process_creation", product="windows"),
            data={"CommandLine": "powershell.exe -EncodedCommand dABlAHMAdAA="},
        ),
    ]

    all_matches = matcher.bulk_match(events)
    print(f"{len(all_matches)} match(es) found")

Working with Matches
--------------------

Each :class:`~sigma.matching.SigmaMatch` exposes:

* ``rule`` — the :class:`~sigma.rule.rule.SigmaRule` (or correlation rule) that fired.
* ``events`` — the list of :class:`~sigma.matching.Event` objects that caused the match.
* ``timestamp`` — the timestamp of the triggering event.
* ``group_values`` — for correlation rules, the ``group-by`` field values that formed the
  matching group (``None`` for plain rules).

.. code-block:: python

    for m in matches:
        print(f"Rule   : {m.rule.title}")
        print(f"At     : {m.timestamp}")
        print(f"Events : {len(m.events)}")
        if m.group_values:
            print(f"Group  : {m.group_values}")

Error Handling
--------------

By default, errors are raised: a rule that can't be processed by the pipeline or compiled
aborts the creation of the :class:`~sigma.matching.SigmaMatcher`, and an error raised while
evaluating a rule aborts the matching of the
event. With ``collect_errors=True``, errors are isolated per rule: rules that can't be compiled
are skipped, and an error while evaluating a rule doesn't affect the other rules. The errors are
collected as :class:`~sigma.matching.SigmaMatchError` objects in
:attr:`~sigma.matching.SigmaMatcher.errors` (for errors while matching, only the first error of
each rule is recorded):

.. code-block:: python

    matcher = SigmaMatcher(collection, collect_errors=True)
    matches = matcher.match(event)
    for error in matcher.errors:
        print(f"{error.rule.title} ({error.phase}): {error.error}")

Using as a Context Manager
--------------------------

:class:`~sigma.matching.SigmaMatcher` implements the context manager protocol, which is useful
when integrating with resource-managed environments:

.. code-block:: python

    with SigmaMatcher(collection) as matcher:
        for event in event_stream:
            for m in matcher.match(event):
                handle_match(m)

Correlation Rules
-----------------

Correlation rules are handled transparently. When a base rule fires, the resulting
:class:`~sigma.matching.SigmaMatch` is forwarded internally to any
:class:`~sigma.matching.SigmaCorrelationRuleMatcher` that references that base rule by name or
by id.
The correlation matcher maintains a sliding time window and emits a new
:class:`~sigma.matching.SigmaMatch` whenever its condition is satisfied.

If the base rules use different field names for the same value, define an alias in
``correlation.aliases`` and use it in ``group-by``. For example, mapping ``user`` to
``TargetUserName`` for one rule and ``User`` for another groups events by username.
The resulting ``group_values`` uses the alias ``user`` as the key.

The fields in ``group-by`` and ``condition.field`` are resolved like the fields of detection items:
``source.ip`` also finds the value in ``{"source": {"ip": ...}}``. If a ``group-by`` field contains
a list, the event belongs to the group of each distinct element. If ``condition.field`` contains a
list, ``value_count`` counts its distinct elements, while the numeric aggregations (``value_sum``,
``value_avg``, ``value_median`` and ``value_percentile``) use every element, including duplicates.
Objects and lists within lists are treated like a missing value. The numeric aggregations skip
values that aren't finite numbers, like ``"nan"`` or ``"inf"``, so that a single event can't
decide the result for the whole time window.

For extended ``temporal_ordered`` conditions, positive operands of ``and`` must match in
timestamp order, including operands within parentheses. Repeated events can provide a later
valid occurrence: ``failed_logon and successful_logon`` matches a failure followed by a
success even if another success occurred before that failure. An ``or`` expression uses any
alternative that satisfies the surrounding order. Equal timestamps are allowed. Negated
sub-expressions are checked against the whole window and do not advance the positive sequence.

.. code-block:: python

    rules_yaml = """
    ---
    title: Failed Logon
    name: failed_logon
    status: test
    logsource:
        product: windows
        service: security
    detection:
        selection:
            EventID: 4625
        condition: selection
    ---
    title: Brute Force Detection
    name: brute_force
    status: test
    type: event_count
    rules:
        failed_logon: '*'
    group-by:
        - TargetUserName
    timespan: 5m
    condition:
        gte: 10
    """

    collection = SigmaCollection.from_yaml(rules_yaml)
    matcher = SigmaMatcher(collection)

    for event in event_stream:
        for m in matcher.match(event):
            if m.rule.name == "brute_force":
                print(f"Brute force against: {m.group_values}")

For ``value_count`` correlations, ``condition.field`` can be a single field name or a list of
field names. A list counts distinct combinations: ``field: [TargetDomainName, TargetUserName]``
counts the same user in two domains as two values, while repeated events with the same domain
and user count only once. An event contributes a combination only if all its fields are present
and aren't ``None``. Empty strings, zero and ``False`` are still values. Counts are kept separate
for each ``group-by`` group and only include events in the correlation's time window.

For ``value_percentile`` correlations, ``condition.percentile`` defaults to ``95`` only
when omitted. An explicit ``0`` selects the smallest numeric value in the current group
and time window; ``100`` selects the largest.

Five constructor parameters control memory use for correlation state:

* ``max_events_per_match`` (default ``100``) — caps the number of events stored per
  correlation match to avoid unbounded memory growth on high-cardinality rules. It only limits
  the output, not the state.
* ``max_correlation_state`` (default ``10000``) — limits the number of entries retained in the
  sliding window per group key. Entries before the time window of a new match are removed
  first, so the limit is only applied to entries that are still relevant and every match is
  evaluated, also after a pause longer than the timespan. If the group still exceeds the limit,
  the entry farthest after the end of the time window of the new match is removed, otherwise the
  oldest entry. The new entry is always kept. Set it to ``None`` for no limit.
* ``max_correlation_groups`` (default ``100000``) — limits the number of group keys retained per
  correlation rule. When a new group exceeds the limit, a least recently updated group whose
  entries are all outside of the time window is removed, or, if there is none, the least recently
  updated group. Set it to ``None`` for no limit.

* ``max_correlation_groups_per_event`` (default ``1000``) — limits the number of groups of a
  correlation rule that one event is added to. An event belongs to one group for each
  combination of the values of its ``group-by`` fields, so a few lists in one event can result in
  millions of groups. Further groups are dropped with a warning and the event is counted as
  ``truncated_matches`` in the statistics. Set it to ``None`` for no limit.
* ``max_correlation_entries`` (default ``1000000``) — limits the number of entries of all groups
  and all correlation rules together. The limits above apply to each group and each correlation
  rule on their own and allow far more entries than memory can hold. When a new entry exceeds
  this limit, whole groups are removed until the state is 1 % below it: groups of the
  correlation rule with the most entries, chosen like for ``max_correlation_groups``. The group
  of the new entry is kept. A group can't hold more entries than this limit, even if
  ``max_correlation_state`` is higher. Set it to ``None`` for no limit.

The last four limits must be positive integers or ``None``, otherwise the constructor raises a
:class:`~sigma.exceptions.SigmaConfigurationError`.

A limit can make a rule unusable: ``gte: 1500`` can never fire if only 1000 entries are kept per
group, and a condition like ``lte: 1500`` or ``eq: 1500`` can't be told apart from higher counts.
The constructor therefore rejects correlation rules with ``event_count`` and ``value_count``
conditions that need more entries than ``max_correlation_state`` (``gte: N`` and ``lt: N`` need
``N`` entries, ``gt``, ``lte``, ``eq`` and ``neq`` need ``N + 1``) and ``temporal`` and
``temporal_ordered`` rules that reference more rules than entries can be kept. The same applies
to ``max_correlation_entries``. With
``collect_errors=True`` the rule is skipped and the error is collected. Increase the limit or set
it to ``None`` for such rules. Value aggregations (``value_sum``, ``value_avg``,
``value_median``, ``value_percentile``) and extended temporal conditions are not bound to a
number of entries and are not checked: they are evaluated on the entries that were kept.

Entries of a group that are outside of the time window are removed when the group receives a new
match. A match never removes the state of another group, so groups that don't receive further
matches keep their entries until a limit removes them. Call
:meth:`~sigma.matching.SigmaMatcher.expire_correlation_state` from time to time in a long-running
process to remove them earlier. It removes all entries that are before the time window of their
correlation rule at the current time and returns their number. Entries with a timestamp after
the end of the time window of a match are not part of its window. Timestamps without time zone
are treated as UTC, naive and aware timestamps can be mixed.

The timestamp of an event is set by its source and is not trustworthy: an event with a timestamp
in the future would remove all entries of its group, and the matches that were counted so far
would be lost. The matcher therefore compares the timestamps with the current time:

* An event only removes the entries that are also before the time window of the current time.
  An event with a timestamp in the future is still evaluated in the time window of its own
  timestamp, and its entry is kept for later events.
* Events with a timestamp that is more than ``max_timestamp_ahead`` (default 5 minutes) after the
  current time are counted as ``future_matches`` in the statistics, and the first one of each
  correlation rule causes a ``RuntimeWarning``. This tolerance for clocks that are not
  synchronized only decides what is reported.
* The current time is the system time. Events that are matched long after they occurred, like
  recorded events, have timestamps before it and are handled as before: their timestamps alone
  decide. To protect the correlation state for such events as well, pass the time up to which
  events were read as ``clock``. The same applies to ``expire_correlation_state``, which must not
  be called with the system time for recorded events.
* ``max_timestamp_ahead=None`` trusts the timestamps of events and doesn't use the clock.

.. code-block:: python

    position = [first_timestamp]  # time of the recording
    matcher = SigmaMatcher(collection, clock=lambda: position[0])
    for event in recorded_events:
        position[0] = received_at(event)  # a trustworthy time, not the timestamp of the event
        matcher.match(event)

The size of the state and the removals caused by the limits are available as
``matcher.correlation_state_statistics`` (a :class:`~sigma.matching.CorrelationStateStatistics`
with ``groups``, ``entries``, ``evicted_entries``, ``evicted_groups``, ``evicted_live_groups``,
counting groups removed although they had entries within the time window,
``truncated_matches``, counting events that belonged to more groups than
``max_correlation_groups_per_event``, and ``future_matches``). A ``RuntimeWarning`` is emitted
when the entry limit of a group is first reached, when groups with entries in the time window
are removed, when an event first exceeds the number of groups per event and when a correlation
rule first receives an event with a timestamp too far in the future.

.. warning::

   The limits are a protection against resource exhaustion and have known trade-offs:

   * **Detections can be suppressed by state eviction.** An attacker who can send events that
     create many distinct group keys can evict the state of a group that is waiting for further
     matches (e.g. a victim with 9 of 10 failed logons). With ``max_correlation_groups=100000``
     and a timespan of 5 minutes about 333 events per second are enough to evict every group
     with entries in the time window. ``max_correlation_groups_per_event`` keeps a single event
     with lists in its group-by fields from doing the same, but an event that exceeds it is not
     counted in the groups that were dropped. Watch ``evicted_live_groups``,
     ``truncated_matches`` and the warnings, size the
     limits for the expected cardinality of the group-by fields, and choose group-by fields the
     attacker can't choose freely where possible. ``max_correlation_entries`` removes groups in
     the same way when many events fill the state.
   * **Timestamps are only checked against the clock.** An event with a timestamp far in the
     future removes the entries of its group if ``max_timestamp_ahead`` is ``None``, or if the
     events are matched long after they occurred and no ``clock`` with their time is passed.
     Entries with a timestamp in the future stay in their group until a limit removes them.
   * **The memory bound counts entries, not bytes.** The state holds at most
     ``max_correlation_entries`` entries, and each entry references the matched event. An event
     that belongs to multiple groups is referenced by each of them. The size of events isn't
     limited by the matcher, and ``max_events_per_match`` only limits the output of a match.
   * **The time per event grows with the size of a group.** Each match evaluates the entries of
     its group in the time window again, which takes up to a few milliseconds for a group with
     10,000 entries. A lower ``max_correlation_state`` bounds this time, and ``rule_timing``
     shows the correlation rules that need it.
