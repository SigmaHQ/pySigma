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

If ``raw`` is omitted, the matcher falls back to a JSON serialisation of ``data`` for keyword
searches.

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

    from sigma.processing.pipeline import ProcessingPipeline
    from sigma.processing.transformations import FieldMappingTransformation
    from sigma.processing.conditions import LogsourceCondition

    pipeline = ProcessingPipeline(
        transformations=[
            FieldMappingTransformation({"CommandLine": "process.command_line"}),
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

RE2 does not support backreferences or lookaround assertions. Rules using these constructs
raise an error when the matcher is constructed under ``SafePolicy``. Only for trusted rule sets,
the Python ``re`` engine can be selected explicitly:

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
evaluating a rule (e.g. comparing a string event value with a number) aborts the matching of the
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

Three constructor parameters control memory use for correlation state:

* ``max_events_per_match`` (default ``100``) — caps the number of events stored per
  correlation match to avoid unbounded memory growth on high-cardinality rules.
* ``max_correlation_state`` (default ``10000``) — limits the number of entries retained in the
  sliding window per group key. Entries before the time window of a new match are removed
  first. If the group is still full and the match is more than the timespan after the newest
  entry, it is rejected as an outlier, up to three times in a row, after which the time of the
  group is considered advanced. Otherwise the entry farthest outside of the time window of the
  new match is removed, entries within the window only if no other entry is left. Set it to
  ``None`` for no limit.
* ``max_correlation_groups`` (default ``100000``) — limits the number of group keys retained per
  correlation rule. When a new group exceeds the limit, a least recently updated group whose
  entries are all outside of the time window is removed, or, if there is none, the least recently
  updated group. Set it to ``None`` for no limit.

The correlation state counts removals caused by these limits in ``evicted_entries``,
``dropped_entries``, ``evicted_groups`` and ``evicted_live_groups`` (groups removed although they
had entries within the time window). A ``RuntimeWarning`` is emitted when the entry limit is first
reached and when groups with entries in the time window are removed.

Entries of a group that are outside of the time window are removed when the group receives a new
match. A match never removes the state of another group, so groups that don't receive further
matches are only removed by the ``max_correlation_groups`` limit.
