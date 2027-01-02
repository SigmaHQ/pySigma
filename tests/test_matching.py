"""Tests for the sigma.matching module."""

import warnings
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaConfigurationError
from sigma.matching import (
    CorrelationStateStatistics,
    Event,
    EventLogSource,
    SigmaMatch,
    SigmaMatcher,
    SigmaRuleMatcher,
)
from sigma.types import CompareOperators, SigmaCompareExpression, SigmaNumber


@pytest.fixture
def simple_rule_yaml():
    return """
title: Test Rule
name: test_rule
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: "mimikatz"
    condition: selection
"""


@pytest.fixture
def simple_collection(simple_rule_yaml):
    return SigmaCollection.from_yaml(simple_rule_yaml)


class TestEvent:
    def test_event_creation(self):
        event = Event(
            timestamp=datetime.now(tz=timezone.utc),
            logsource=EventLogSource(category="process_creation", product="windows"),
            data={"CommandLine": "mimikatz.exe"},
        )
        assert event.data["CommandLine"] == "mimikatz.exe"

    def test_event_get_raw_with_raw(self):
        event = Event(
            timestamp=datetime.now(tz=timezone.utc),
            logsource=EventLogSource(),
            data={"key": "val"},
            raw="raw log line",
        )
        assert event.get_raw() == "raw log line"

    def test_event_get_raw_without_raw(self):
        event = Event(
            timestamp=datetime.now(tz=timezone.utc),
            logsource=EventLogSource(),
            data={"key": "val"},
        )
        assert '"key"' in event.get_raw()


class TestNestedFieldsAndLists:
    def _matches(self, detection: str, data: dict) -> bool:
        yaml_str = f"""
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
{detection}
"""
        with SigmaMatcher(SigmaCollection.from_yaml(yaml_str)) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="test", product="test"),
                data=data,
            )
            return len(matcher.match(event)) == 1

    @staticmethod
    def _selection(item: str, condition: str = "selection") -> str:
        return f"""    selection:
        {item}
    condition: {condition}"""

    def test_nested_field(self):
        detection = self._selection("process.name|endswith: '\\\\cmd.exe'")
        assert self._matches(detection, {"process": {"name": "C:\\Windows\\cmd.exe"}})
        assert not self._matches(detection, {"process": {"name": "C:\\Windows\\calc.exe"}})
        assert not self._matches(detection, {"process": "cmd.exe"})

    def test_flat_dotted_field(self):
        detection = self._selection("process.name: cmd.exe")
        assert self._matches(detection, {"process.name": "cmd.exe"})

    def test_nested_field_with_dotted_key(self):
        detection = self._selection("a.b.c: value")
        assert self._matches(detection, {"a.b": {"c": "value"}})
        assert self._matches(detection, {"a": {"b.c": "value"}})

    def test_list_value(self):
        detection = self._selection("tags: b")
        assert self._matches(detection, {"tags": ["a", "b"]})
        assert not self._matches(detection, {"tags": ["a", "c"]})
        assert not self._matches(detection, {"tags": []})

    def test_list_of_nested_objects(self):
        detection = self._selection("users.name: bob")
        assert self._matches(detection, {"users": [{"name": "alice"}, {"name": "bob"}]})
        assert not self._matches(detection, {"users": [{"name": "alice"}, {"id": 1}]})

    def test_nested_lists(self):
        detection = self._selection("hosts.addresses|cidr: 10.0.0.0/8")
        data = {"hosts": [{"addresses": ["192.168.1.1"]}, {"addresses": ["10.1.2.3", "::1"]}]}
        assert self._matches(detection, data)

    @pytest.mark.parametrize(
        "item",
        ["ports: 443", "ports|gt: 1000", "ports|re: '^44'", "ports|contains: '44'"],
    )
    def test_list_value_types(self, item):
        assert self._matches(self._selection(item), {"ports": [80, 443, 8443]})

    def test_negated_list(self):
        detection = self._selection("tags: b", "not selection")
        assert not self._matches(detection, {"tags": ["a", "b"]})
        assert self._matches(detection, {"tags": ["a", "c"]})

    def test_nested_null_and_exists(self):
        assert self._matches(self._selection("process.parent: null"), {"process": {}})
        assert not self._matches(
            self._selection("process.parent: null"), {"process": {"parent": "x"}}
        )
        assert self._matches(
            self._selection("process.parent|exists: true"), {"process": {"parent": "x"}}
        )
        assert not self._matches(self._selection("process.parent|exists: true"), {"process": {}})

    @pytest.mark.parametrize("exists", [True, False])
    @pytest.mark.parametrize("negate", [False, True])
    @pytest.mark.parametrize(
        ("field", "data", "present"),
        [
            ("tags", {"tags": []}, True),
            ("tags", {"tags": [None]}, True),
            ("tags", {"tags": ["admin"]}, True),
            ("tags", {"tags": None}, True),
            ("tags", {"tags": ""}, True),
            ("tags", {"tags": False}, True),
            ("tags", {"tags": 0}, True),
            ("tags", {"tags": {}}, True),
            ("tags", {}, False),
            ("process.tags", {"process": {"tags": []}}, True),
            ("process.tags", {"process": {"tags": None}}, True),
            ("process.tags", {"process": {}}, False),
            ("process.tags", {"process": []}, False),
            ("process.tags", {"process": [{"tags": []}]}, True),
            ("process.tags", {"process": [{}, {"tags": []}]}, True),
            ("process.tags", {"process": [{"tags": []}, {}]}, True),
            ("process.tags", {"process": [{}, {"other": []}]}, False),
            ("process.tags", {"process.tags": []}, True),
            ("process.tags", {"process.tags": [], "process": {}}, True),
            ("a.b.c", {"a.b": {"c": []}}, True),
            ("a.b.c", {"a": {"b.c": []}}, True),
            ("a.b.c", {"a": [{"b": [{"c": []}]}]}, True),
        ],
    )
    def test_exists_checks_presence_not_list_elements(self, field, data, present, exists, negate):
        condition = "not selection" if negate else "selection"
        detection = self._selection(f"{field}|exists: {str(exists).lower()}", condition)
        expected = (present == exists) != negate
        assert self._matches(detection, data) is expected

    def test_field_reference_with_list(self):
        detection = self._selection("names|fieldref: user")
        assert self._matches(detection, {"names": ["alice", "bob"], "user": "bob"})
        assert not self._matches(detection, {"names": ["alice"], "user": "bob"})

    @pytest.mark.parametrize(
        "data, expected",
        [
            ({"actor.name": "alice", "target.name": "alice"}, True),
            ({"actor.name": "alice", "target": {"name": "alice"}}, True),
            ({"actor": {"name": "alice"}, "target": {"name": "alice"}}, True),
            ({"actor": {"name": "alice"}, "target.name": "alice"}, True),
            ({"actor.name": "alice", "target.name": ["bob", "alice"]}, True),
            ({"actor.name": ["bob", "alice"], "target.name": ["carol", "alice"]}, True),
            ({"actor.name": "alice", "target": [{"name": "bob"}, {"name": "alice"}]}, True),
            ({"actor": [{"name": "alice"}], "target": [{"name": "alice"}]}, True),
            ({"actor": {"name": "alice"}, "target": {"name": "bob"}}, False),
            ({"actor.name": ["alice"], "target.name": ["bob"]}, False),
            ({"actor.name": "alice", "target": {"name": []}}, False),
            ({"actor.name": "alice", "target": {"name": None}}, False),
            ({"actor.name": "alice", "target": {}}, False),
            ({"actor": {}, "target": {"name": "alice"}}, False),
            ({"actor": {"name": None}, "target": {"name": None}}, False),
            (
                {"actor.name": "alice", "target.name": "bob", "target": {"name": "alice"}},
                False,
            ),
            (
                {"actor.name": "alice", "target.name": "alice", "target": {"name": "bob"}},
                True,
            ),
        ],
    )
    def test_field_reference_target(self, data, expected):
        from copy import deepcopy

        original = deepcopy(data)
        item = "actor.name|fieldref: target.name"
        assert self._matches(self._selection(item), data) is expected
        assert self._matches(self._selection(item, "not selection"), data) is not expected
        assert data == original

    @pytest.mark.parametrize(
        "modifiers, value",
        [
            ("fieldref", "ALICE"),
            ("fieldref|contains", "prefix ALICE suffix"),
            ("fieldref|startswith", "ALICE suffix"),
            ("fieldref|endswith", "prefix ALICE"),
        ],
    )
    @pytest.mark.parametrize("cased", [False, True])
    def test_nested_reference_modifiers(self, modifiers, value, cased):
        prefix = "cased|" if cased else ""
        detection = self._selection(f"actor.name|{prefix}{modifiers}: target.name")
        assert (
            self._matches(detection, {"actor": {"name": value}, "target": {"name": "alice"}})
            is not cased
        )
        assert self._matches(detection, {"actor": {"name": value}, "target": {"name": "ALICE"}})
        assert not self._matches(detection, {"actor": {"name": value}, "target": {"name": "bob"}})

    @pytest.mark.parametrize(
        "data, expected",
        [
            ({"actor.name": "alice", "target.user": {"name": "alice"}}, True),
            ({"actor.name": "alice", "target": {"user.name": "alice"}}, True),
            ({"actor": {"name": ["bob", "alice"]}}, True),
            ({"actor": {"name": [None]}}, False),
        ],
    )
    def test_reference_target_dotted_keys_or_self(self, data, expected):
        target = "target.user.name" if "target" in data or "target.user" in data else "actor.name"
        assert self._matches(self._selection(f"actor.name|fieldref: {target}"), data) is expected

    @pytest.mark.parametrize("source, target", [("items", "items.name"), ("items.name", "items")])
    @pytest.mark.parametrize(
        "data, expected",
        [
            ({"items": ["alice", {"name": "alice"}]}, True),
            ({"items": ["bob", {"name": "alice"}]}, False),
            ({"items": [None, {"name": None}]}, False),
            ({"items": []}, False),
        ],
    )
    def test_reference_overlapping_paths(self, source, target, data, expected):
        item = f"{source}|fieldref: {target}"
        assert self._matches(self._selection(item), data) is expected
        assert self._matches(self._selection(item, "not selection"), data) is not expected

    @pytest.mark.parametrize("nested", [False, True])
    def test_expanded_field_references(self, nested):
        from sigma.matching.compiler import MatchCompiler
        from sigma.rule import SigmaRule
        from sigma.types import SigmaExpansion, SigmaFieldReference

        rule = SigmaRule.from_dict(
            {
                "title": "Expanded references",
                "logsource": {"product": "test"},
                "detection": {"selection": {"actor.name": "placeholder"}, "condition": "selection"},
            }
        )
        rule.detection["selection"].detection_items[0].value = [
            SigmaExpansion([SigmaFieldReference("target.name"), SigmaFieldReference("other.name")])
        ]
        matcher = SigmaRuleMatcher(rule, MatchCompiler())
        data = (
            {"actor": {"name": "alice"}, "target": {"name": "bob"}, "other": {"name": "alice"}}
            if nested
            else {"actor.name": "alice", "target.name": "bob", "other.name": "alice"}
        )
        event = Event(
            datetime(2026, 1, 1, tzinfo=timezone.utc), EventLogSource(product="test"), data
        )
        assert matcher.matches(event) is not None

    def test_list_and_nested_in_one_rule(self):
        detection = """    selection:
        process.name: cmd.exe
        process.args|contains: '/c'
    condition: selection"""
        assert self._matches(detection, {"process": {"name": "cmd.exe", "args": ["/q", "/c"]}})
        assert not self._matches(detection, {"process": {"name": "cmd.exe", "args": ["/q"]}})


class TestSigmaMatcher:
    def test_basic_match(self, simple_collection):
        with SigmaMatcher(simple_collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="process_creation", product="windows"),
                data={"CommandLine": "C:\\tools\\mimikatz.exe"},
            )
            matches = matcher.match(event)
            assert len(matches) == 1
            assert matches[0].rule.name == "test_rule"

    def test_no_match(self, simple_collection):
        with SigmaMatcher(simple_collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="process_creation", product="windows"),
                data={"CommandLine": "notepad.exe"},
            )
            matches = matcher.match(event)
            assert len(matches) == 0

    def test_logsource_mismatch(self, simple_collection):
        with SigmaMatcher(simple_collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="network_connection", product="windows"),
                data={"CommandLine": "mimikatz.exe"},
            )
            matches = matcher.match(event)
            assert len(matches) == 0

    def test_bulk_match(self, simple_collection):
        with SigmaMatcher(simple_collection) as matcher:
            events = [
                Event(
                    timestamp=datetime.now(tz=timezone.utc),
                    logsource=EventLogSource(category="process_creation", product="windows"),
                    data={"CommandLine": "mimikatz.exe"},
                ),
                Event(
                    timestamp=datetime.now(tz=timezone.utc),
                    logsource=EventLogSource(category="process_creation", product="windows"),
                    data={"CommandLine": "notepad.exe"},
                ),
            ]
            matches = matcher.bulk_match(events)
            assert len(matches) == 1

    def test_get_matchers(self, simple_collection):
        matcher = SigmaMatcher(simple_collection)
        matchers = matcher.get_matchers(
            EventLogSource(category="process_creation", product="windows", service="sysmon")
        )
        assert [m.rule.name for m in matchers] == ["test_rule"]
        assert matcher.get_matchers(EventLogSource(product="windows")) == []
        assert (
            matcher.get_matchers(EventLogSource(category="network_connection", product="windows"))
            == []
        )

    def test_get_matchers_empty_logsource(self, simple_collection):
        with SigmaMatcher(simple_collection) as matcher:
            assert matcher.get_matchers(EventLogSource()) == []
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(),
                data={"CommandLine": "mimikatz.exe"},
            )
            assert matcher.match(event) == []

    def test_rule_matchers(self, simple_collection):
        matcher = SigmaMatcher(simple_collection)
        assert [m.rule.name for m in matcher.rule_matchers] == ["test_rule"]
        matcher.rule_matchers.clear()  # returns a copy
        assert len(matcher.rule_matchers) == 1

    def test_get_matchers_override(self, simple_collection):
        class AllRulesMatcher(SigmaMatcher):
            def get_matchers(self, logsource: EventLogSource) -> list[SigmaRuleMatcher]:
                return self.rule_matchers

        with AllRulesMatcher(simple_collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(),
                data={"CommandLine": "mimikatz.exe"},
            )
            assert [m.rule.name for m in matcher.match(event)] == ["test_rule"]


class TestCollectErrors:
    RULES = """
title: Numeric
name: numeric
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        count|lt: 5
    condition: selection
---
title: Plain
name: plain
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        user: admin
    condition: selection
"""

    @staticmethod
    def _event(data):
        return Event(
            timestamp=datetime.now(tz=timezone.utc),
            logsource=EventLogSource(category="test", product="test"),
            data=data,
        )

    @staticmethod
    def _failing_pipeline():
        from sigma.processing.conditions import IncludeFieldCondition
        from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
        from sigma.processing.transformations import DetectionItemFailureTransformation

        return ProcessingPipeline(
            items=[
                ProcessingItem(
                    DetectionItemFailureTransformation("count is not supported"),
                    field_name_conditions=[IncludeFieldCondition(fields=["count"])],
                )
            ]
        )

    @staticmethod
    def _fail_for_count(matcher, count):
        """Let the rule "numeric" raise a TypeError for events with this value of count."""
        rule_matcher = next(rm for rm in matcher._all_rule_matchers if rm.rule.name == "numeric")
        matches = rule_matcher.matches

        def failing_matches(event):
            if event.data.get("count") == count:
                raise TypeError("evaluation failed")
            return matches(event)

        rule_matcher.matches = failing_matches

    def test_match_error_raised_by_default(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.RULES))
        self._fail_for_count(matcher, "many")
        with pytest.raises(TypeError):
            matcher.match(self._event({"count": "many", "user": "admin"}))

    def test_match_error_collected(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.RULES), collect_errors=True)
        self._fail_for_count(matcher, "many")
        for _ in range(2):
            matches = matcher.match(self._event({"count": "many", "user": "admin"}))
            assert [m.rule.name for m in matches] == ["plain"]
        assert len(matcher.errors) == 1  # only the first error of a rule is recorded
        error = matcher.errors[0]
        assert error.rule.name == "numeric"
        assert error.phase == "match"
        assert isinstance(error.error, TypeError)
        # The rule is still evaluated for further events
        assert {m.rule.name for m in matcher.match(self._event({"count": 1}))} == {"numeric"}

    def test_compile_error_raised_by_default(self):
        from sigma.exceptions import SigmaTransformationError

        with pytest.raises(SigmaTransformationError):
            SigmaMatcher(SigmaCollection.from_yaml(self.RULES), pipeline=self._failing_pipeline())

    def test_compile_error_collected(self):
        from sigma.exceptions import SigmaTransformationError

        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(self.RULES),
            pipeline=self._failing_pipeline(),
            collect_errors=True,
        )
        assert [rm.rule.name for rm in matcher.rule_matchers] == ["plain"]
        assert len(matcher.errors) == 1
        assert matcher.errors[0].rule.name == "numeric"
        assert matcher.errors[0].phase == "compile"
        assert isinstance(matcher.errors[0].error, SigmaTransformationError)
        matches = matcher.match(self._event({"count": 1, "user": "admin"}))
        assert [m.rule.name for m in matches] == ["plain"]

    def test_correlation_error_collected(self):
        rules = self.RULES + """---
title: Correlation
name: correlation
status: test
correlation:
    type: event_count
    rules:
        - plain
    timespan: 5m
    condition:
        gte: 1
"""
        matcher = SigmaMatcher(SigmaCollection.from_yaml(rules), collect_errors=True)

        def fail(match, rule_name):
            raise RuntimeError("correlation failed")

        matcher._correlation_matchers[0].receive_match = fail
        matches = matcher.match(self._event({"count": 10, "user": "admin"}))
        assert [m.rule.name for m in matches] == ["plain"]
        assert [(e.rule.name, e.phase) for e in matcher.errors] == [("correlation", "match")]


class TestLiteralWildcards:
    """Escaped wildcard characters in values without wildcards are matched as plain characters."""

    def _match(self, detection: str, data: dict, raw: str | None = None) -> bool:
        rules = SigmaCollection.from_yaml(f"""
title: Test
logsource:
    product: test
detection:
    selection:
        {detection}
    condition: selection
""")
        event = Event(
            timestamp=datetime.now(tz=timezone.utc),
            logsource=EventLogSource(product="test"),
            data=data,
            raw=raw,
        )
        return bool(SigmaMatcher(rules).match(event))

    @pytest.mark.parametrize("modifier", ["", "|cased"])
    @pytest.mark.parametrize("char", ["*", "?"])
    def test_field_value(self, modifier, char):
        detection = rf"field{modifier}: 'a\{char}b'"
        assert self._match(detection, {"field": f"a{char}b"})
        assert not self._match(detection, {"field": f"a\\{char}b"})
        assert not self._match(detection, {"field": "aXb"})

    def test_backslashes_and_literal_wildcard(self):
        detection = r"ShareName: '\\\\\*\\IPC$'"  # plain string \\*\IPC$
        assert self._match(detection, {"ShareName": r"\\*\IPC$"})
        assert not self._match(detection, {"ShareName": r"\\\*\IPC$"})
        assert not self._match(detection, {"ShareName": r"\\host\IPC$"})

    @pytest.mark.parametrize("char", ["*", "?"])
    def test_keyword(self, char):
        detection = rf"- 'a\{char}b'"
        assert self._match(detection, {}, raw=f"x A{char}B x")
        assert not self._match(detection, {}, raw=f"x a\\{char}b x")
        assert not self._match(detection, {}, raw="x aXb x")


class TestCasedKeywords:
    @pytest.mark.parametrize("policy_name", ["SafePolicy", "TrustedPolicy"])
    @pytest.mark.parametrize("cased", [False, True])
    @pytest.mark.parametrize("use_raw", [False, True])
    @pytest.mark.parametrize("nested", [False, True])
    @pytest.mark.parametrize(
        "pattern, text",
        [
            ("SensitiveLabel", "SensitiveLabel"),
            ("Sensitive*Label", "Sensitive\nLabel"),
            ("Sensitive?Label", "Sensitive-Label"),
            (r"Sensitive\*Label", "Sensitive*Label"),
            (r"Sensitive\?Label", "Sensitive?Label"),
        ],
    )
    def test_keyword_case_sensitivity(self, pattern, text, nested, use_raw, cased, policy_name):
        from sigma.policy import profiles

        key = "|cased" if cased else ""
        rules = SigmaCollection.from_yaml(f"""
title: Cased keyword
logsource:
    product: test
detection:
    selection:
        '{key}': '{pattern}'
    condition: selection
""")
        with SigmaMatcher(rules, policy=getattr(profiles, policy_name)) as matcher:

            def matches(raw):
                data = {"message": "unrelated" if use_raw else raw}
                if nested:
                    data["nested"] = {}
                event = Event(
                    timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
                    logsource=EventLogSource(product="test"),
                    data=data,
                    raw=raw if use_raw else None,
                )
                return bool(matcher.match(event))

            assert matches(f"prefix {text} suffix")
            assert matches(f"prefix {text.lower()} suffix") is not cased
            assert not matches("unrelated")


class TestCompilerTypes:
    """Test various Sigma types compile correctly."""

    def _match(self, yaml_str: str, data: dict, logsource: EventLogSource | None = None):
        collection = SigmaCollection.from_yaml(yaml_str)
        ls = logsource or EventLogSource(category="test", product="test")
        with SigmaMatcher(collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=ls,
                data=data,
            )
            return matcher.match(event)

    def test_plain_string(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: "value"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "value"})) == 1
        assert len(self._match(yaml_str, {"field": "VALUE"})) == 1  # case insensitive
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_wildcard(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|contains: "test"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "this is a test string"})) == 1
        assert len(self._match(yaml_str, {"field": "no match here"})) == 0

    def test_number(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: 42
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": 42})) == 1
        assert len(self._match(yaml_str, {"field": 43})) == 0

    def test_null(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: null
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": None})) == 1
        assert len(self._match(yaml_str, {"other": "val"})) == 1  # field not present = None
        assert len(self._match(yaml_str, {"field": "something"})) == 0

    def test_boolean(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: true
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": True})) == 1
        assert len(self._match(yaml_str, {"field": False})) == 0

    def test_number_string_value(self):
        # Events parsed from XML or text (e.g. Windows event logs) carry numbers as strings.
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: 42
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "42"})) == 1
        assert len(self._match(yaml_str, {"field": 42.0})) == 1
        assert len(self._match(yaml_str, {"field": "43"})) == 0
        assert len(self._match(yaml_str, {"field": "42abc"})) == 0
        assert len(self._match(yaml_str, {"field": True})) == 0
        assert len(self._match(yaml_str, {"other": 42})) == 0

    def test_boolean_string_value(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: true
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "true"})) == 1
        assert len(self._match(yaml_str, {"field": "True"})) == 1
        assert len(self._match(yaml_str, {"field": "false"})) == 0
        assert len(self._match(yaml_str, {"field": 1})) == 0
        assert len(self._match(yaml_str, {"other": True})) == 0

    def test_boolean_false_string_value(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: false
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": False})) == 1
        assert len(self._match(yaml_str, {"field": "false"})) == 1
        assert len(self._match(yaml_str, {"field": "true"})) == 0
        assert len(self._match(yaml_str, {"other": False})) == 0

    def test_regex(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|re: "^test\\\\d+"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "test123"})) == 1
        assert len(self._match(yaml_str, {"field": "notest"})) == 0

    def test_cidr(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|cidr: "192.168.1.0/24"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "192.168.1.50"})) == 1
        assert len(self._match(yaml_str, {"field": "10.0.0.1"})) == 0

    def test_compare_gt(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|gt: 10
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": 15})) == 1
        assert len(self._match(yaml_str, {"field": 5})) == 0

    def test_compare_string_value(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|gt: 10
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "15"})) == 1
        assert len(self._match(yaml_str, {"field": "10.5"})) == 1
        assert len(self._match(yaml_str, {"field": "5"})) == 0
        assert len(self._match(yaml_str, {"field": None})) == 0
        assert len(self._match(yaml_str, {"field": True})) == 0

    @pytest.mark.parametrize("value", ["9007199254740993", "9007199254740993.0"])
    def test_large_whole_number_string_value(self, value):
        # 2**53 + 1 is not representable as float and must not be rounded to 2**53.
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        Bytes{modifier}: 9007199254740992
    condition: selection
"""
        assert len(self._match(yaml_str.format(modifier="|gt"), {"Bytes": value})) == 1
        assert len(self._match(yaml_str.format(modifier="|lte"), {"Bytes": value})) == 0
        assert len(self._match(yaml_str.format(modifier=""), {"Bytes": value})) == 0

    def test_large_whole_number_rule_value(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        Bytes: 9007199254740993
    condition: selection
"""
        assert len(self._match(yaml_str, {"Bytes": 9007199254740993})) == 1
        assert len(self._match(yaml_str, {"Bytes": "9007199254740993"})) == 1
        assert len(self._match(yaml_str, {"Bytes": 9007199254740992})) == 0

    def test_compare_missing_field(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|lt: 10
    condition: selection
"""
        assert len(self._match(yaml_str, {"other": 1})) == 0
        assert len(self._match(yaml_str, {"field": "5"})) == 1

    def test_compare_neq(self):
        # The neq modifier negates the detection item, so a NEQ compare expression only comes
        # from code. It must be the exact negation of number equality.
        collection = SigmaCollection.from_yaml("""
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: 10
    condition: selection
""")
        detection_item = collection.rules[0].detection.detections["selection"].detection_items[0]
        detection_item.value = [SigmaCompareExpression(SigmaNumber(10), CompareOperators.NEQ)]
        with SigmaMatcher(collection) as matcher:

            def matches(data: dict) -> bool:
                event = Event(
                    timestamp=datetime.now(tz=timezone.utc),
                    logsource=EventLogSource(category="test", product="test"),
                    data=data,
                )
                return len(matcher.match(event)) == 1

            assert matches({"field": 5})
            assert matches({"field": "abc"})
            assert not matches({"field": 10})
            assert not matches({"field": "10"})

    def test_condition_and(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    sel1:
        field1: "a"
    sel2:
        field2: "b"
    condition: sel1 and sel2
"""
        assert len(self._match(yaml_str, {"field1": "a", "field2": "b"})) == 1
        assert len(self._match(yaml_str, {"field1": "a", "field2": "c"})) == 0

    def test_condition_or(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    sel1:
        field1: "a"
    sel2:
        field2: "b"
    condition: sel1 or sel2
"""
        assert len(self._match(yaml_str, {"field1": "a"})) == 1
        assert len(self._match(yaml_str, {"field2": "b"})) == 1
        assert len(self._match(yaml_str, {"field3": "c"})) == 0

    def test_condition_not(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    sel:
        field: "a"
    condition: not sel
"""
        assert len(self._match(yaml_str, {"field": "b"})) == 1
        assert len(self._match(yaml_str, {"field": "a"})) == 0

    def test_keyword(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    keywords:
        - "suspicious"
    condition: keywords
"""
        assert len(self._match(yaml_str, {"msg": "this is suspicious activity"})) == 1
        assert len(self._match(yaml_str, {"msg": "normal activity"})) == 0

    @pytest.mark.parametrize(
        "keyword, value",
        [
            (r"C:\new\\*.exe", r"run C:\new\tool.exe"),
            (r"\\\\server\share", r"open \\server\share"),
            ('"param1"="a"', 'call "param1"="a" end'),
            ("müller", "User Müller"),
            ("a😀b", "a😀b"),
            ("tab\there", "tab\there"),
            ("bell\x07", "bell\x07"),
            ("a?b", "a\nb"),
        ],
    )
    @pytest.mark.parametrize("nested", [False, True])
    def test_keyword_without_raw_escaped_characters(self, keyword, value, nested):
        """Keywords are searched in the values and not in their JSON escape sequences."""
        rules = SigmaCollection.from_dicts(
            [
                {
                    "title": "Test",
                    "logsource": {"product": "test"},
                    "detection": {"keywords": [keyword], "condition": "keywords"},
                }
            ]
        )
        with SigmaMatcher(rules) as matcher:

            def matches(value):
                return bool(
                    matcher.match(
                        Event(
                            timestamp=datetime.now(tz=timezone.utc),
                            logsource=EventLogSource(product="test"),
                            data={"msg": {"text": [value]} if nested else value},
                        )
                    )
                )

            assert matches(value)
            assert not matches("other")


class TestMissingFields:
    """Missing fields and fields with null values don't match value comparisons."""

    def _matches(self, detection: str, data: dict) -> bool:
        yaml_str = f"""
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
{detection}
"""
        with SigmaMatcher(SigmaCollection.from_yaml(yaml_str)) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="test", product="test"),
                data=data,
            )
            return len(matcher.match(event)) == 1

    @pytest.mark.parametrize(
        "selection",
        [
            "field: ''",
            "field|cased: ''",
            "field|contains: ''",
            "field|re: '^$'",
            "field|re: '.*'",
            "field|lt: 1",
            "field|lte: 0",
            "field|gt: -1",
        ],
    )
    def test_missing_field_does_not_match(self, selection):
        detection = f"""    selection:
        {selection}
    condition: selection"""
        assert not self._matches(detection, {"other": "x"})
        assert not self._matches(detection, {"field": None})

    def test_empty_string_matches_empty_value(self):
        detection = """    selection:
        field: ''
    condition: selection"""
        assert self._matches(detection, {"field": ""})

    def test_null_value_is_not_the_string_none(self):
        detection = """    selection:
        field: 'none'
    condition: selection"""
        assert not self._matches(detection, {"field": None})
        assert self._matches(detection, {"field": "None"})

    def test_null_matches_missing_field(self):
        detection = """    selection:
        field: null
    condition: selection"""
        assert self._matches(detection, {"other": "x"})
        assert self._matches(detection, {"field": None})
        assert not self._matches(detection, {"field": ""})

    def test_negated_selection_matches_missing_field(self):
        detection = """    selection:
        field: 'value'
    condition: not selection"""
        assert self._matches(detection, {"other": "x"})
        assert not self._matches(detection, {"field": "value"})


class TestCorrelation:
    def test_event_count(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: "trigger"
    condition: selection
---
title: Correlation
name: correlation_rule
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - src_ip
    timespan: 5m
    condition:
        gte: 3
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            # First two events - no correlation match yet
            for i in range(2):
                matches = matcher.match(
                    Event(
                        timestamp=now, logsource=ls, data={"field": "trigger", "src_ip": "1.2.3.4"}
                    )
                )
                # Should have base rule match but no correlation yet
                assert any(m.rule.name == "base_rule" for m in matches)
                assert not any(m.rule.name == "correlation_rule" for m in matches)

            # Third event triggers correlation
            matches = matcher.match(
                Event(timestamp=now, logsource=ls, data={"field": "trigger", "src_ip": "1.2.3.4"})
            )
            assert any(m.rule.name == "correlation_rule" for m in matches)

    def test_value_count(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "login"
    condition: selection
---
title: Value Count Correlation
name: vc_corr
status: test
correlation:
    type: value_count
    rules:
        - base_rule
    group-by:
        - src_ip
    timespan: 5m
    condition:
        gte: 3
        field: user
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            # Two distinct users – no correlation yet
            for user in ("alice", "bob"):
                matches = matcher.match(
                    Event(
                        timestamp=now,
                        logsource=ls,
                        data={"event": "login", "src_ip": "1.2.3.4", "user": user},
                    )
                )
                assert any(m.rule.name == "base_rule" for m in matches)
                assert not any(m.rule.name == "vc_corr" for m in matches)

            # Duplicate user does not increase distinct count
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "login", "src_ip": "1.2.3.4", "user": "alice"},
                )
            )
            assert not any(m.rule.name == "vc_corr" for m in matches)

            # Third distinct user triggers correlation
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "login", "src_ip": "1.2.3.4", "user": "charlie"},
                )
            )
            assert any(m.rule.name == "vc_corr" for m in matches)

    @pytest.mark.parametrize("collect_errors", [False, True])
    @pytest.mark.parametrize(
        ("fields", "expected"),
        [
            ("user", [False, False, False, False, False, False, True]),
            (["user"], [False, False, False, False, False, False, True]),
            (["domain", "user"], [False, False, False, False, False, True, False]),
            (["domain", "user", "device"], [False, False, False, False, True, False, False]),
        ],
    )
    def test_value_count_field_combinations(self, fields, expected, collect_errors):
        collection = SigmaCollection.from_dicts(
            [
                {
                    "title": "Login",
                    "name": "login",
                    "logsource": {"category": "test", "product": "test"},
                    "detection": {"selection": {"event": "login"}, "condition": "selection"},
                },
                {
                    "title": "Two distinct accounts",
                    "name": "distinct_accounts",
                    "correlation": {
                        "type": "value_count",
                        "rules": ["login"],
                        "group-by": ["src_ip"],
                        "timespan": "5m",
                        "condition": {"eq": 2, "field": fields},
                    },
                },
            ]
        )
        events = [
            (0, {"domain": "A", "device": "host-1"}),
            (1, {"domain": "A", "user": None, "device": "host-1"}),
            (2, {"domain": "A", "user": "alice", "device": "host-1"}),
            (3, {"domain": "A", "user": "alice", "device": "host-1"}),
            (4, {"domain": "A", "user": "alice", "device": "host-2"}),
            (5, {"domain": "B", "user": "alice", "device": "host-1"}),
            (6, {"domain": "A", "user": "bob", "device": "host-1"}),
            (307, {"domain": "A", "user": "alice", "device": "host-1"}),
            (308, {"user": "alice", "device": "host-1"}),
            (309, {"domain": None, "user": "alice", "device": "host-1"}),
            (310, {"domain": "A", "user": "bob", "device": "host-1", "src_ip": "other"}),
            (311, {"domain": False, "user": 0, "device": ""}),
            (312, {"domain": "A", "user": None, "device": "host-1"}),
        ]
        expected = [*expected, False, False, False, False, True, True]
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        with SigmaMatcher(collection, collect_errors=collect_errors) as matcher:
            for (offset, data), should_match in zip(events, expected, strict=True):
                event = Event(
                    timestamp=now + timedelta(seconds=offset),
                    logsource=EventLogSource(category="test", product="test"),
                    data={"event": "login", "src_ip": "source", **data},
                )
                matches = matcher.match(event)
                correlations = [m for m in matches if m.rule.name == "distinct_accounts"]
                assert bool(correlations) is should_match, (offset, data)
                if correlations:
                    assert correlations[0].group_values == {"src_ip": "source"}
                assert not matcher.errors

    def test_temporal(self):
        yaml_str = """
title: Login Rule
name: login_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "login"
    condition: selection
---
title: Access Rule
name: access_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "access"
    condition: selection
---
title: Temporal Correlation
name: temporal_corr
status: test
correlation:
    type: temporal
    rules:
        - login_rule
        - access_rule
    group-by:
        - user
    timespan: 5m
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            # Only login fires for bob – no temporal match
            matches = matcher.match(
                Event(timestamp=now, logsource=ls, data={"event": "login", "user": "bob"})
            )
            assert any(m.rule.name == "login_rule" for m in matches)
            assert not any(m.rule.name == "temporal_corr" for m in matches)

            # Both rules fire for alice within the window – temporal match fires
            matcher.match(
                Event(timestamp=now, logsource=ls, data={"event": "login", "user": "alice"})
            )
            matches = matcher.match(
                Event(timestamp=now, logsource=ls, data={"event": "access", "user": "alice"})
            )
            assert any(m.rule.name == "access_rule" for m in matches)
            assert any(m.rule.name == "temporal_corr" for m in matches)

    def test_temporal_ordered(self):
        yaml_str = """
title: Login Rule
name: login_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "login"
    condition: selection
---
title: Access Rule
name: access_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "access"
    condition: selection
---
title: Ordered Temporal Correlation
name: ordered_corr
status: test
correlation:
    type: temporal_ordered
    rules:
        - login_rule
        - access_rule
    group-by:
        - user
    timespan: 5m
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        t1 = datetime.now(tz=timezone.utc)
        t2 = t1 + timedelta(seconds=30)
        ls = EventLogSource(category="test", product="test")

        with SigmaMatcher(collection) as matcher:
            # Correct order for alice: login then access
            matcher.match(
                Event(timestamp=t1, logsource=ls, data={"event": "login", "user": "alice"})
            )
            matches = matcher.match(
                Event(timestamp=t2, logsource=ls, data={"event": "access", "user": "alice"})
            )
            assert any(m.rule.name == "ordered_corr" for m in matches)

        with SigmaMatcher(collection) as matcher:
            # Wrong order for bob: access then login – should not fire
            matcher.match(
                Event(timestamp=t1, logsource=ls, data={"event": "access", "user": "bob"})
            )
            matches = matcher.match(
                Event(timestamp=t2, logsource=ls, data={"event": "login", "user": "bob"})
            )
            assert not any(m.rule.name == "ordered_corr" for m in matches)

    def test_value_sum(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "transfer"
    condition: selection
---
title: Value Sum Correlation
name: vs_corr
status: test
correlation:
    type: value_sum
    rules:
        - base_rule
    group-by:
        - src_ip
    timespan: 5m
    condition:
        gte: 100
        field: bytes
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            for bytes_val in (40, 40):
                matches = matcher.match(
                    Event(
                        timestamp=now,
                        logsource=ls,
                        data={"event": "transfer", "src_ip": "1.2.3.4", "bytes": bytes_val},
                    )
                )
                assert not any(m.rule.name == "vs_corr" for m in matches)

            # Sum reaches 110 >= 100
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "transfer", "src_ip": "1.2.3.4", "bytes": 30},
                )
            )
            assert any(m.rule.name == "vs_corr" for m in matches)

    def test_value_avg(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "metric"
    condition: selection
---
title: Value Avg Correlation
name: avg_corr
status: test
correlation:
    type: value_avg
    rules:
        - base_rule
    group-by:
        - host
    timespan: 5m
    condition:
        gte: 20
        field: value
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            for val in (5, 5):
                matches = matcher.match(
                    Event(
                        timestamp=now,
                        logsource=ls,
                        data={"event": "metric", "host": "srv1", "value": val},
                    )
                )
                assert not any(m.rule.name == "avg_corr" for m in matches)

            # Average becomes (5+5+50)/3 = 20 >= 20
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "metric", "host": "srv1", "value": 50},
                )
            )
            assert any(m.rule.name == "avg_corr" for m in matches)

    def test_value_median(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "metric"
    condition: selection
---
title: Value Median Correlation
name: med_corr
status: test
correlation:
    type: value_median
    rules:
        - base_rule
    group-by:
        - host
    timespan: 5m
    condition:
        gte: 30
        field: value
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            for val in (10, 40):
                matches = matcher.match(
                    Event(
                        timestamp=now,
                        logsource=ls,
                        data={"event": "metric", "host": "srv1", "value": val},
                    )
                )
                assert not any(m.rule.name == "med_corr" for m in matches)

            # Median of [10, 30, 40] = 30 >= 30
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "metric", "host": "srv1", "value": 30},
                )
            )
            assert any(m.rule.name == "med_corr" for m in matches)

    def test_value_percentile(self):
        yaml_str = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "metric"
    condition: selection
---
title: Value Percentile Correlation
name: pct_corr
status: test
correlation:
    type: value_percentile
    rules:
        - base_rule
    group-by:
        - host
    timespan: 5m
    condition:
        gte: 40
        field: value
        percentile: 90
"""
        collection = SigmaCollection.from_yaml(yaml_str)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            ls = EventLogSource(category="test", product="test")

            for val in (10, 20, 30):
                matches = matcher.match(
                    Event(
                        timestamp=now,
                        logsource=ls,
                        data={"event": "metric", "host": "srv1", "value": val},
                    )
                )
                assert not any(m.rule.name == "pct_corr" for m in matches)

            # 90th percentile of [10,20,30,40]: idx=int(4*0.9)=3, val=40 >= 40
            matches = matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "metric", "host": "srv1", "value": 40},
                )
            )
            assert any(m.rule.name == "pct_corr" for m in matches)

    @pytest.mark.parametrize("collect_errors", [False, True])
    @pytest.mark.parametrize(
        "percentile,threshold,expected",
        [
            (None, 40, True),
            (0, 0, True),
            (0, 40, False),
            (50, 30, True),
            (90, 40, True),
            (95, 40, True),
            (100, 40, True),
        ],
    )
    def test_value_percentile_configuration(self, percentile, threshold, expected, collect_errors):
        percentile_line = "" if percentile is None else f"        percentile: {percentile}\n"
        collection = SigmaCollection.from_yaml(f"""
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: metric
    condition: selection
---
title: Value Percentile Correlation
name: pct_corr
status: test
correlation:
    type: value_percentile
    rules:
        - base_rule
    group-by:
        - host
    timespan: 5m
    condition:
        eq: {threshold}
        field: value
{percentile_line}""")
        with SigmaMatcher(collection, collect_errors=collect_errors) as matcher:
            now = datetime(2026, 1, 1, tzinfo=timezone.utc)
            ls = EventLogSource(category="test", product="test")
            matcher.match(
                Event(
                    timestamp=now,
                    logsource=ls,
                    data={"event": "metric", "host": "srv2", "value": -100},
                )
            )
            for value in (30, 0, 40, 20):
                matches = matcher.match(
                    Event(
                        timestamp=now,
                        logsource=ls,
                        data={"event": "metric", "host": "srv1", "value": value},
                    )
                )
            correlations = [m for m in matches if m.rule.name == "pct_corr"]
            assert bool(correlations) is expected
            if expected:
                assert correlations[0].group_values == {"host": "srv1"}

            # The previous observations must not influence a new window.
            matches = matcher.match(
                Event(
                    timestamp=now + timedelta(minutes=6),
                    logsource=ls,
                    data={"event": "metric", "host": "srv1", "value": 50},
                )
            )
            assert not any(m.rule.name == "pct_corr" for m in matches)
            assert not matcher.errors


class TestCorrelationNestedFields:
    """Correlation fields are resolved like the fields of detection items."""

    @staticmethod
    def _correlate(correlation: dict, events: list[dict]) -> list[list[dict | None]]:
        """Return the group values of the correlation matches for each event."""
        collection = SigmaCollection.from_dicts(
            [
                {
                    "title": "Login",
                    "name": "login",
                    "logsource": {"category": "test"},
                    "detection": {"selection": {"event.type": "login"}, "condition": "selection"},
                },
                {
                    "title": "Correlation",
                    "name": "correlation",
                    "correlation": {"rules": ["login"], "timespan": "5m", **correlation},
                },
            ]
        )
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        logsource = EventLogSource(category="test")
        with SigmaMatcher(collection) as matcher:
            return [
                [
                    m.group_values
                    for m in matcher.match(
                        Event(
                            now + timedelta(seconds=i),
                            logsource,
                            {"event": {"type": "login"}, **e},
                        )
                    )
                    if m.rule.name == "correlation"
                ]
                for i, e in enumerate(events)
            ]

    def test_group_by(self):
        correlation = {
            "type": "event_count",
            "group-by": ["source.ip"],
            "condition": {"gte": 2},
        }
        events = [
            {"source": {"ip": "10.0.0.1"}},
            {"source": {"ip": "10.0.0.2"}},
            {"source.ip": "10.0.0.1"},
        ]
        assert self._correlate(correlation, events) == [[], [], [{"source.ip": "10.0.0.1"}]]

    def test_group_by_list(self):
        """An event belongs to the group of each distinct list element."""
        correlation = {
            "type": "event_count",
            "group-by": ["users.name"],
            "condition": {"gte": 2},
        }
        events = [
            {"users": [{"name": "alice"}, {"name": "bob"}, {"name": "alice"}]},
            {"users": {"name": ["bob", None]}},
            {"users": []},
            {"users": {"name": None}},
        ]
        assert self._correlate(correlation, events) == [
            [],
            [{"users.name": "bob"}],
            [],
            [{"users.name": None}],
        ]

    def test_group_by_format_switch_in_window(self):
        """Groups continue when events switch from nested lists to flat keys within the window."""
        correlation = {
            "type": "event_count",
            "group-by": ["tenant", "service.name"],
            "condition": {"gte": 2},
        }
        events = [
            {"tenant": "A", "service": [{"name": "web"}, {"name": "web"}]},
            {"tenant": "B", "service": [{"name": "web"}, {"name": "web"}]},
            {"tenant": "A", "service": [{"name": "api"}, {"name": "api"}]},
            {"tenant": "A", "service.name": "web"},
        ]
        assert self._correlate(correlation, events) == [
            [],
            [],
            [],
            [{"tenant": "A", "service.name": "web"}],
        ]

    @pytest.mark.parametrize("field", ["user.name", ["user.domain", "user.name"]])
    def test_value_count(self, field):
        correlation = {
            "type": "value_count",
            "group-by": ["source.ip"],
            "condition": {"field": field, "gte": 3},
        }
        names = ["alice", "alice", None, ["alice", "bob"], "carol"]
        events = [
            {"source": {"ip": "10.0.0.1"}, "user": {"domain": "A", "name": name}} for name in names
        ]
        expected = [[], [], [], [], [{"source.ip": "10.0.0.1"}]]
        assert self._correlate(correlation, events) == expected

    @pytest.mark.parametrize("value", [{"v": 1}, [{"v": 1}], [["10.0.0.1"]]])
    def test_objects_and_inner_lists_are_no_values(self, value):
        events = [{"source": {"ip": value}}]
        correlation = {
            "type": "event_count",
            "group-by": ["source.ip"],
            "condition": {"gte": 1},
        }
        assert self._correlate(correlation, events) == [[{"source.ip": None}]]
        correlation = {
            "type": "value_count",
            "group-by": ["user"],
            "condition": {"field": "source.ip", "eq": 0},
        }
        assert self._correlate(correlation, events) == [[{"user": None}]]

    @pytest.mark.parametrize(
        "correlation_type, threshold",
        [("value_sum", 70), ("value_avg", 23), ("value_median", 30), ("value_percentile", 30)],
    )
    def test_value_aggregations(self, correlation_type, threshold):
        correlation = {
            "type": correlation_type,
            "group-by": ["source.ip"],
            "condition": {"field": "network.bytes", "gte": threshold},
        }
        events = [
            {"source": {"ip": "10.0.0.1"}, "network": {"bytes": value}} for value in (10, [30, 30])
        ]
        assert self._correlate(correlation, events) == [[], [{"source.ip": "10.0.0.1"}]]


class TestWildcardNewlines:
    """Wildcards in strings and keywords match line breaks."""

    def _match(self, detection: str, data: dict, raw: str | None, policy_name: str) -> bool:
        from sigma.policy import profiles

        rules = SigmaCollection.from_yaml(f"""
title: Test
logsource:
    product: test
detection:
    selection:
        {detection}
    condition: selection
""")
        event = Event(
            timestamp=datetime.now(tz=timezone.utc),
            logsource=EventLogSource(product="test"),
            data=data,
            raw=raw,
        )
        return bool(SigmaMatcher(rules, policy=getattr(profiles, policy_name)).match(event))

    @pytest.mark.parametrize("policy", ["SafePolicy", "TrustedPolicy"])
    @pytest.mark.parametrize(
        "detection",
        [
            "field: 'foo*bar'",
            "field: 'foo?bar'",
            "field|contains: 'foo*bar'",
            "field|contains: 'foo?bar'",
            "field|startswith: 'foo*bar'",
            "field|endswith: 'foo*bar'",
            "field|contains|cased: 'foo*bar'",
        ],
    )
    def test_field_value(self, detection, policy):
        assert self._match(detection, {"field": "foo\nbar"}, None, policy)
        assert not self._match(detection, {"field": "foo\nbaz"}, None, policy)

    @pytest.mark.parametrize("policy", ["SafePolicy", "TrustedPolicy"])
    @pytest.mark.parametrize("keyword", ["foo*bar", "foo?bar"])
    def test_keyword(self, keyword, policy):
        assert self._match(f"- '{keyword}'", {}, "x foo\nbar x", policy)
        assert not self._match(f"- '{keyword}'", {}, "x foo\nbaz x", policy)

    @pytest.mark.parametrize("policy", ["SafePolicy", "TrustedPolicy"])
    @pytest.mark.parametrize("detection", ["field: 'f?o'", "field|endswith: 'f?o'"])
    def test_trailing_newline_is_part_of_the_value(self, detection, policy):
        assert self._match(detection, {"field": "foo"}, None, policy)
        assert not self._match(detection, {"field": "foo\n"}, None, policy)


class TestCorrelationReferencesById:
    """Correlation rules can reference rules by id instead of name."""

    FAILED_ID = "5f9c4e2a-1b3d-4c5e-8f7a-0b1c2d3e4f50"
    SUCCESS_ID = "6a0d5f3b-2c4e-4d6f-9a8b-1c2d3e4f5061"

    BASE_RULES = f"""
title: Failed Logon
id: {FAILED_ID}
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: failed_logon
    condition: selection
---
title: Successful Logon
id: {SUCCESS_ID}
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: successful_logon
    condition: selection
"""

    def _matcher(self, correlation: str) -> SigmaMatcher:
        return SigmaMatcher(SigmaCollection.from_yaml(self.BASE_RULES + "---\n" + correlation))

    @staticmethod
    def _fire(matcher, event, ts):
        return [
            m.rule.title
            for m in matcher.match(
                Event(
                    timestamp=ts,
                    logsource=EventLogSource(category="test", product="test"),
                    data={"event": event, "user": "alice"},
                )
            )
        ]

    @pytest.mark.parametrize("reference", [FAILED_ID, FAILED_ID.upper()])
    def test_event_count(self, reference):
        matcher = self._matcher(f"""
title: Brute Force
status: test
correlation:
    type: event_count
    rules:
        - {reference}
    group-by:
        - user
    timespan: 5m
    condition:
        gte: 2
""")
        now = datetime.now(tz=timezone.utc)
        assert "Brute Force" not in self._fire(matcher, "failed_logon", now)
        assert "Brute Force" in self._fire(matcher, "failed_logon", now)

    @pytest.mark.parametrize("ordered", [False, True])
    def test_temporal(self, ordered):
        correlation_type = "temporal_ordered" if ordered else "temporal"
        matcher = self._matcher(f"""
title: Logon After Failure
status: test
correlation:
    type: {correlation_type}
    rules:
        - {self.FAILED_ID}
        - {self.SUCCESS_ID}
    group-by:
        - user
    timespan: 5m
""")
        now = datetime.now(tz=timezone.utc)
        assert "Logon After Failure" not in self._fire(matcher, "failed_logon", now)
        assert "Logon After Failure" in self._fire(
            matcher, "successful_logon", now + timedelta(seconds=1)
        )

    def test_temporal_ordered_wrong_order(self):
        matcher = self._matcher(f"""
title: Logon After Failure
status: test
correlation:
    type: temporal_ordered
    rules:
        - {self.FAILED_ID}
        - {self.SUCCESS_ID}
    group-by:
        - user
    timespan: 5m
""")
        now = datetime.now(tz=timezone.utc)
        self._fire(matcher, "successful_logon", now)
        assert "Logon After Failure" not in self._fire(
            matcher, "failed_logon", now + timedelta(seconds=1)
        )

    def _mixed_matcher(self, correlation_type: str) -> SigmaMatcher:
        rules = self.BASE_RULES.replace(
            f"id: {self.SUCCESS_ID}", f"id: {self.SUCCESS_ID}\nname: successful_logon"
        )
        return SigmaMatcher(SigmaCollection.from_yaml(rules + f"""---
title: Logon After Failure
status: test
correlation:
    type: {correlation_type}
    rules:
        - {self.FAILED_ID}
        - successful_logon
    group-by:
        - user
    timespan: 5m
"""))

    @pytest.mark.parametrize("correlation_type", ["temporal", "temporal_ordered"])
    def test_mixed_name_and_id_references(self, correlation_type):
        matcher = self._mixed_matcher(correlation_type)
        now = datetime.now(tz=timezone.utc)
        self._fire(matcher, "failed_logon", now)
        assert (
            self._fire(matcher, "successful_logon", now + timedelta(seconds=1)).count(
                "Logon After Failure"
            )
            == 1
        )

    def test_mixed_name_and_id_references_ordered_wrong_order(self):
        matcher = self._mixed_matcher("temporal_ordered")
        now = datetime.now(tz=timezone.utc)
        self._fire(matcher, "successful_logon", now)
        assert "Logon After Failure" not in self._fire(
            matcher, "failed_logon", now + timedelta(seconds=1)
        )


_group_state_yaml = """
title: Base Rule
name: base_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: "trigger"
    condition: selection
---
title: Correlation
name: correlation_rule
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - user
    timespan: 5m
    condition:
        gte: 3
"""


def _group_event(timestamp: datetime, user: str) -> Event:
    return Event(
        timestamp=timestamp,
        logsource=EventLogSource(category="test", product="test"),
        data={"field": "trigger", "user": user},
    )


class TestCorrelationState:
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)

    @staticmethod
    def _state(matcher):
        return matcher._correlation_matchers[0]._state

    def test_group_limit_expired_groups_first(self):
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml),
            max_correlation_state=10,
            max_correlation_groups=100,
        )
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            for i in range(1000):
                matcher.match(_group_event(self.t0 + timedelta(minutes=i), f"user{i}"))
        state = self._state(matcher)
        assert len(state._state) == 100
        assert state.evicted_groups == 900
        assert state.evicted_live_groups == 0
        assert ("user999",) in state._state

    def test_group_limit_live_groups(self):
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml), max_correlation_groups=100
        )
        with pytest.warns(RuntimeWarning, match="exceeded 100 groups, 1 groups"):
            for i in range(1000):
                matcher.match(_group_event(self.t0 + timedelta(milliseconds=i), f"user{i}"))
        state = self._state(matcher)
        assert len(state._state) == 100
        assert state.evicted_live_groups == 900

    def test_group_limit_keeps_live_group_if_expired_one_exists(self):
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml), max_correlation_groups=2
        )
        matcher.match(_group_event(self.t0 + timedelta(minutes=10), "victim"))
        matcher.match(_group_event(self.t0, "expired"))
        matcher.match(_group_event(self.t0 + timedelta(minutes=10), "new"))
        state = self._state(matcher)
        assert set(state._state) == {("victim",), ("new",)}
        assert state.evicted_live_groups == 0

    def test_default_group_limit(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(_group_state_yaml))
        assert self._state(matcher).max_groups == 100_000

    def test_group_limit_removes_least_recently_updated(self):
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml), max_correlation_groups=3
        )
        matches = []
        for i in range(10):
            ts = self.t0 + timedelta(seconds=i)
            matches += matcher.match(_group_event(ts, "victim"))
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                matcher.match(_group_event(ts, f"user{i}"))
        assert len(self._state(matcher)._state[("victim",)].entries) == 10
        assert sum(m.rule.name == "correlation_rule" for m in matches) == 8

    @pytest.mark.parametrize(
        "outlier",
        [
            datetime(9999, 1, 1, tzinfo=timezone.utc),
            datetime(1970, 1, 1, tzinfo=timezone.utc),
            datetime(2026, 1, 1, 1, 0),
        ],
    )
    def test_other_group_does_not_remove_state(self, outlier):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(_group_state_yaml))
        for i in range(2):
            matcher.match(_group_event(self.t0, "victim"))
        for ts in (outlier, self.t0 + timedelta(days=1), outlier):
            matcher.match(_group_event(ts, "other"))
        for i in range(20):
            matcher.match(_group_event(self.t0 + timedelta(days=1, seconds=i), f"user{i}"))
        assert len(self._state(matcher)._state[("victim",)].entries) == 2
        matches = matcher.match(_group_event(self.t0 + timedelta(seconds=1), "victim"))
        assert any(m.rule.name == "correlation_rule" for m in matches)

    def test_naive_and_aware_timestamps(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(_group_state_yaml))
        naive = self.t0.replace(tzinfo=None)
        matcher.match(_group_event(naive, "naive"))
        matcher.match(_group_event(self.t0, "aware"))
        matcher.match(_group_event(naive, "aware"))
        matches = matcher.match(_group_event(self.t0 + timedelta(seconds=1), "aware"))
        assert any(m.rule.name == "correlation_rule" for m in matches)

    def test_future_event_not_in_window(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(_group_state_yaml))
        matcher.match(_group_event(datetime(9999, 1, 1, tzinfo=timezone.utc), "victim"))
        matches = []
        for i in range(10):
            matches += matcher.match(_group_event(self.t0 + timedelta(hours=i), "victim"))
        assert not any(m.rule.name == "correlation_rule" for m in matches)
        assert len(self._state(matcher)._state[("victim",)].entries) == 2

    def test_out_of_order_entries_are_evicted(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(_group_state_yaml))
        matcher.match(_group_event(self.t0 + timedelta(minutes=1), "victim"))
        matcher.match(_group_event(self.t0, "victim"))
        matches = []
        for i in range(2):
            matches += matcher.match(
                _group_event(self.t0 + timedelta(minutes=5, seconds=30), "victim")
            )
        # The entry at t0 is outside of the window, the one at t0 + 1m is in it.
        assert sum(m.rule.name == "correlation_rule" for m in matches) == 1

    def test_huge_timespan(self):
        yaml_str = _group_state_yaml.replace("timespan: 5m", "timespan: 9999y")
        matcher = SigmaMatcher(SigmaCollection.from_yaml(yaml_str))
        for i in range(3):
            matches = matcher.match(_group_event(self.t0, "victim"))
        assert any(m.rule.name == "correlation_rule" for m in matches)

    def test_default_entry_limit(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(_group_state_yaml))
        assert self._state(matcher).max_entries == 10_000

    def test_entry_limit(self):
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml), max_correlation_state=10
        )
        with pytest.warns(RuntimeWarning, match="exceeded 10 entries per group"):
            for i in range(50):
                matcher.match(_group_event(self.t0 + timedelta(seconds=i), "victim"))
        state = self._state(matcher)
        assert len(state._state[("victim",)].entries) == 10
        assert state.evicted_entries == 40
        assert state._state[("victim",)].entries[0][0] == self.t0 + timedelta(seconds=40)

    def test_future_event_expires_entries_like_unlimited_state(self):
        # A future timestamp expires the entries before its window with and without limit, the
        # limit doesn't make this worse and the event itself is evaluated.
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml), max_correlation_state=10
        )
        for i in range(10):
            matcher.match(_group_event(self.t0 + timedelta(seconds=i), "victim"))
        future = datetime(9999, 1, 1, tzinfo=timezone.utc)
        for i in range(3):
            matches = matcher.match(_group_event(future, "victim"))
        assert any(m.rule.name == "correlation_rule" for m in matches)
        state = self._state(matcher)
        assert len(state._state[("victim",)].entries) == 3
        assert state.evicted_entries == 0

    def test_future_burst_does_not_block_group(self):
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml), max_correlation_state=10
        )
        with pytest.warns(RuntimeWarning):
            for i in range(100):
                matcher.match(_group_event(datetime(9999, 1, 1, tzinfo=timezone.utc), "victim"))
        matches = []
        for i in range(3):
            matches += matcher.match(_group_event(self.t0 + timedelta(seconds=20 + i), "victim"))
        assert sum(m.rule.name == "correlation_rule" for m in matches) == 1
        assert len(self._state(matcher)._state[("victim",)].entries) == 10

    def test_full_group_accepts_advancing_time(self):
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml), max_correlation_state=10
        )
        matches = []
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            for i in range(1000):
                matches += matcher.match(_group_event(self.t0 + timedelta(seconds=i), "victim"))
        assert sum(m.rule.name == "correlation_rule" for m in matches) == 998

    @pytest.mark.parametrize("threshold", [1, 2])
    def test_full_group_after_pause_evaluates_all_events(self, threshold):
        # The entries before the window are removed before the limit is applied, so the events
        # after a pause longer than the timespan are evaluated like without limit.
        yaml_str = _group_state_yaml.replace("gte: 3", f"gte: {threshold}")
        results = []
        for limit in (5, None):
            matcher = SigmaMatcher(SigmaCollection.from_yaml(yaml_str), max_correlation_state=limit)
            fired = []
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", RuntimeWarning)
                for i in range(5):
                    matcher.match(_group_event(self.t0 + timedelta(seconds=i), "victim"))
                later = self.t0 + timedelta(hours=1)
                for i in range(6):
                    matches = matcher.match(_group_event(later + timedelta(seconds=i), "victim"))
                    fired.append(sum(m.rule.name == "correlation_rule" for m in matches))
            results.append(fired)
        assert results[0] == results[1]
        assert results[0] == ([1] * 6 if threshold == 1 else [0, 1, 1, 1, 1, 1])

    def test_new_entry_is_kept_when_full(self):
        # An old entry in a full group is evaluated, the entry after the window is removed.
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml.replace("gte: 3", "gte: 2")),
            max_correlation_state=3,
        )
        for i in range(3):
            matcher.match(_group_event(self.t0 + timedelta(hours=1, seconds=i), "victim"))
        with pytest.warns(RuntimeWarning):
            matches = matcher.match(_group_event(self.t0, "victim"))
        assert not any(m.rule.name == "correlation_rule" for m in matches)
        timestamps = [ts for ts, _ in self._state(matcher)._state[("victim",)].entries]
        assert timestamps == [
            self.t0,
            self.t0 + timedelta(hours=1),
            self.t0 + timedelta(hours=1, seconds=1),
        ]

    def test_entry_limit_removes_outliers_first(self):
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml), max_correlation_state=5
        )
        matcher.match(_group_event(datetime(9999, 1, 1, tzinfo=timezone.utc), "victim"))
        with pytest.warns(RuntimeWarning):
            for i in range(10):
                matcher.match(_group_event(self.t0 + timedelta(seconds=i), "victim"))
        state = self._state(matcher)
        timestamps = [ts for ts, _ in state._state[("victim",)].entries]
        assert timestamps == [self.t0 + timedelta(seconds=i) for i in range(5, 10)]

    def test_warning_points_to_caller(self):
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml), max_correlation_state=3
        )
        with pytest.warns(RuntimeWarning) as record:
            for i in range(5):
                matcher.match(_group_event(self.t0 + timedelta(seconds=i), "victim"))
        assert record[0].filename == __file__
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml), max_correlation_groups=1
        )
        with pytest.warns(RuntimeWarning) as record:
            matcher.match(_group_event(self.t0, "a"))
            matcher.match(_group_event(self.t0, "b"))
        assert record[0].filename == __file__

    def test_state_statistics(self):
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml),
            max_correlation_state=3,
            max_correlation_groups=2,
        )
        assert matcher.correlation_state_statistics == CorrelationStateStatistics()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            for i in range(5):
                matcher.match(_group_event(self.t0 + timedelta(seconds=i), "a"))
            for user in ("b", "c"):
                matcher.match(_group_event(self.t0 + timedelta(seconds=10), user))
        assert matcher.correlation_state_statistics == CorrelationStateStatistics(
            groups=2, entries=2, evicted_entries=2, evicted_groups=1, evicted_live_groups=1
        )

    @pytest.mark.parametrize("limit", [0, -1, True, 1.5, "10", float("inf")])
    @pytest.mark.parametrize("parameter", ["max_correlation_state", "max_correlation_groups"])
    def test_invalid_limits(self, parameter, limit):
        with pytest.raises(SigmaConfigurationError, match=parameter):
            SigmaMatcher(SigmaCollection.from_yaml(_group_state_yaml), **{parameter: limit})

    def test_no_limits(self):
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(_group_state_yaml),
            max_correlation_state=None,
            max_correlation_groups=None,
        )
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            for i in range(300):
                matcher.match(_group_event(self.t0 + timedelta(seconds=i), f"user{i % 150}"))
        assert len(self._state(matcher)._state) == 150

    @pytest.mark.parametrize(
        "correlation_type, condition, required",
        [
            ("event_count", "gte: 1500", 1500),
            ("event_count", "gt: 1500", 1501),
            ("event_count", "eq: 1500", 1501),
            ("event_count", "neq: 1500", 1501),
            ("event_count", "lte: 1500", 1501),
            ("event_count", "lt: 1500", 1500),
            ("value_count", "gte: 1500\n        field: user", 1500),
        ],
    )
    def test_threshold_above_limit(self, correlation_type, condition, required):
        yaml_str = _group_state_yaml.replace("type: event_count", f"type: {correlation_type}")
        yaml_str = yaml_str.replace("gte: 3", condition)
        with pytest.raises(SigmaConfigurationError, match="correlation_rule") as error:
            SigmaMatcher(SigmaCollection.from_yaml(yaml_str), max_correlation_state=1000)
        assert f"at least {required} entries" in str(error.value)
        assert "max_correlation_state is 1000" in str(error.value)
        # A sufficient or no limit is accepted.
        SigmaMatcher(SigmaCollection.from_yaml(yaml_str), max_correlation_state=required)
        SigmaMatcher(SigmaCollection.from_yaml(yaml_str), max_correlation_state=None)
        SigmaMatcher(SigmaCollection.from_yaml(yaml_str))

    def test_threshold_default_limit(self):
        yaml_str = _group_state_yaml.replace("gte: 3", "gte: 10001")
        with pytest.raises(SigmaConfigurationError, match="at least 10001 entries"):
            SigmaMatcher(SigmaCollection.from_yaml(yaml_str))
        assert (
            len(
                SigmaMatcher(
                    SigmaCollection.from_yaml(yaml_str), max_correlation_state=None
                )._correlation_matchers
            )
            == 1
        )

    def test_threshold_above_limit_collect_errors(self):
        yaml_str = _group_state_yaml.replace("gte: 3", "gte: 1500")
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(yaml_str), max_correlation_state=1000, collect_errors=True
        )
        assert len(matcher.errors) == 1
        assert matcher.errors[0].phase == "compile"
        assert isinstance(matcher.errors[0].error, SigmaConfigurationError)
        assert matcher.rule_matchers  # the base rule is still evaluated

    def test_threshold_above_limit_temporal(self):
        yaml_str = _group_state_yaml.replace("type: event_count", "type: temporal").replace(
            "        - base_rule\n", "        - base_rule\n        - other_rule\n"
        )
        yaml_str = yaml_str.replace("    condition:\n        gte: 3\n", "")
        yaml_str += """---
title: Other
name: other_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: "other"
    condition: selection
"""
        with pytest.raises(SigmaConfigurationError, match="at least 2 entries"):
            SigmaMatcher(SigmaCollection.from_yaml(yaml_str), max_correlation_state=1)
        SigmaMatcher(SigmaCollection.from_yaml(yaml_str), max_correlation_state=2)

    def test_value_aggregation_has_no_entry_threshold(self):
        yaml_str = _group_state_yaml.replace("type: event_count", "type: value_sum").replace(
            "gte: 3", "gte: 1500\n        field: bytes"
        )
        SigmaMatcher(SigmaCollection.from_yaml(yaml_str), max_correlation_state=10)

    def test_mixed_naive_and_aware_temporal_ordered(self):
        yaml_str = _group_state_yaml.replace("type: event_count", "type: temporal_ordered")
        yaml_str = yaml_str.replace(
            "        - base_rule\n", "        - base_rule\n        - other_rule\n"
        )
        yaml_str = yaml_str.replace("    condition:\n        gte: 3\n", "")
        yaml_str += """---
title: Other
name: other_rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field: "other"
    condition: selection
"""
        matcher = SigmaMatcher(SigmaCollection.from_yaml(yaml_str))
        matcher.match(_group_event(self.t0.replace(tzinfo=None), "user"))
        event = _group_event(self.t0 + timedelta(seconds=1), "user")
        event.data["field"] = "other"
        matches = matcher.match(event)
        assert any(m.rule.name == "correlation_rule" for m in matches)

    def test_entries_ordered_by_timestamp(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(_group_state_yaml))
        for offset in (3, 1, 4, 1, 5, 9, 2, 6):
            matcher.match(_group_event(self.t0 + timedelta(seconds=offset), "victim"))
        timestamps = [ts for ts, _ in self._state(matcher)._state[("victim",)].entries]
        assert timestamps == sorted(timestamps)


class TestExtendedCorrelation:
    """Test extended correlation conditions with boolean expressions."""

    _BASE_RULES = """
title: Failed Logon
name: failed_logon
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "failed_logon"
    condition: selection
---
title: Successful Logon
name: successful_logon
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "successful_logon"
    condition: selection
---
title: Suspicious Activity
name: suspicious_activity
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "suspicious"
    condition: selection
"""

    def _make_collection(self, correlation_yaml: str) -> SigmaCollection:
        return SigmaCollection.from_yaml(self._BASE_RULES + "---\n" + correlation_yaml)

    def _fire(
        self,
        matcher: SigmaMatcher,
        event_type: str,
        user: str = "alice",
        ts: datetime | None = None,
    ) -> list[SigmaMatch]:
        return matcher.match(
            Event(
                timestamp=ts or datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="test", product="test"),
                data={"event": event_type, "user": user},
            )
        )

    def test_and_both_fire(self):
        """Extended AND: both rules must fire to produce a correlation match."""
        yaml = """
title: Extended AND Correlation
name: ext_and_corr
status: test
correlation:
    type: temporal
    condition: failed_logon and successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            self._fire(matcher, "failed_logon", ts=now)
            matches = self._fire(matcher, "successful_logon", ts=now)
            assert any(m.rule.name == "ext_and_corr" for m in matches)

    def test_and_only_one_fires(self):
        """Extended AND: only one rule fires — no correlation match."""
        yaml = """
title: Extended AND Correlation
name: ext_and_corr
status: test
correlation:
    type: temporal
    condition: failed_logon and successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            matches = self._fire(matcher, "failed_logon", ts=now)
            assert not any(m.rule.name == "ext_and_corr" for m in matches)

    def test_or_first_fires(self):
        """Extended OR: firing any referenced rule triggers a correlation match."""
        yaml = """
title: Extended OR Correlation
name: ext_or_corr
status: test
correlation:
    type: temporal
    condition: failed_logon or suspicious_activity
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            matches = self._fire(matcher, "failed_logon", ts=now)
            assert any(m.rule.name == "ext_or_corr" for m in matches)

    def test_or_second_fires(self):
        """Extended OR: the second alternative also triggers a match."""
        yaml = """
title: Extended OR Correlation
name: ext_or_corr
status: test
correlation:
    type: temporal
    condition: failed_logon or suspicious_activity
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            matches = self._fire(matcher, "suspicious", ts=now)
            assert any(m.rule.name == "ext_or_corr" for m in matches)

    def test_or_neither_fires(self):
        """Extended OR: no matching event → no correlation match."""
        yaml = """
title: Extended OR Correlation
name: ext_or_corr
status: test
correlation:
    type: temporal
    condition: failed_logon or suspicious_activity
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            matches = self._fire(matcher, "successful_logon", ts=now)
            assert not any(m.rule.name == "ext_or_corr" for m in matches)

    def test_not_excluded_rule_absent(self):
        """Extended NOT: trigger rule fires without the excluded rule → match."""
        yaml = """
title: Extended NOT Correlation
name: ext_not_corr
status: test
correlation:
    type: temporal
    condition: failed_logon and not successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            matches = self._fire(matcher, "failed_logon", ts=now)
            assert any(m.rule.name == "ext_not_corr" for m in matches)

    def test_not_excluded_rule_present(self):
        """Extended NOT: excluded rule fires within window → no match."""
        yaml = """
title: Extended NOT Correlation
name: ext_not_corr
status: test
correlation:
    type: temporal
    condition: failed_logon and not successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            self._fire(matcher, "failed_logon", ts=now)
            matches = self._fire(matcher, "successful_logon", ts=now)
            assert not any(m.rule.name == "ext_not_corr" for m in matches)

    @pytest.mark.parametrize("extended", [False, True], ids=["rule-list", "expression"])
    @pytest.mark.parametrize(
        "sequence, expected",
        [
            (["failed_logon", "successful_logon"], True),
            (["successful_logon", "failed_logon"], False),
            (["successful_logon", "failed_logon", "successful_logon"], True),
            (["failed_logon", "failed_logon", "successful_logon"], True),
        ],
        ids=["in-order", "reverse-only", "later-valid-occurrence", "repeated-first-stage"],
    )
    def test_ordered_repeated_events(self, extended, sequence, expected):
        condition = (
            "    condition: failed_logon and successful_logon\n"
            if extended
            else "    rules: [failed_logon, successful_logon]\n"
        )
        collection = self._make_collection(
            "title: Ordered Repeated Events\nname: ordered_repeat\ncorrelation:\n"
            "    type: temporal_ordered\n    timespan: 5m\n    group-by: [user]\n" + condition
        )
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        with SigmaMatcher(collection) as matcher:
            for offset, event in enumerate(sequence):
                matches = self._fire(matcher, event, ts=start + timedelta(seconds=offset))
            assert any(m.rule.name == "ordered_repeat" for m in matches) is expected

    @pytest.mark.parametrize(
        "condition, sequence, expected",
        [
            (
                "failed_logon and (successful_logon or suspicious_activity)",
                [("successful_logon", 0), ("failed_logon", 1), ("suspicious", 2)],
                True,
            ),
            (
                "(failed_logon or successful_logon) and suspicious_activity",
                [("successful_logon", 0), ("suspicious", 1), ("failed_logon", 2)],
                True,
            ),
            (
                "(failed_logon and successful_logon) or suspicious_activity",
                [("successful_logon", 0), ("failed_logon", 1), ("successful_logon", 2)],
                True,
            ),
            (
                "failed_logon and (successful_logon and suspicious_activity)",
                [("successful_logon", 0), ("failed_logon", 1), ("suspicious", 2)],
                False,
            ),
            (
                "failed_logon and (successful_logon and suspicious_activity)",
                [("failed_logon", 0), ("successful_logon", 1), ("suspicious", 2)],
                True,
            ),
            (
                "(failed_logon and successful_logon) and suspicious_activity",
                [
                    ("successful_logon", 0),
                    ("failed_logon", 1),
                    ("successful_logon", 2),
                    ("suspicious", 3),
                ],
                True,
            ),
            (
                "failed_logon and not successful_logon and suspicious_activity",
                [("successful_logon", 0), ("failed_logon", 1), ("suspicious", 2)],
                False,
            ),
            (
                "failed_logon and not successful_logon and suspicious_activity",
                [("failed_logon", 0), ("suspicious", 1)],
                True,
            ),
            (
                "failed_logon and (not successful_logon or suspicious_activity)",
                [("suspicious", 0), ("failed_logon", 1)],
                True,
            ),
            (
                "failed_logon and not (successful_logon and suspicious_activity)",
                [
                    ("failed_logon", 0),
                    ("suspicious", 1),
                    ("successful_logon", 2),
                    ("suspicious", 3),
                ],
                False,
            ),
            (
                "failed_logon and not not successful_logon",
                [("successful_logon", 0), ("failed_logon", 1)],
                True,
            ),
            (
                "failed_logon and successful_logon",
                [("failed_logon", 0), ("successful_logon", 0)],
                True,
            ),
            (
                "failed_logon and successful_logon",
                [("successful_logon", 2), ("failed_logon", 1)],
                True,
            ),
            (
                "failed_logon and successful_logon",
                [("successful_logon", 0), ("failed_logon", 1), ("successful_logon", 302)],
                False,
            ),
        ],
        ids=[
            "or-alternative-after-predecessor",
            "earliest-or-completion",
            "repeated-event-in-or-branch",
            "nested-and-starts-too-early",
            "nested-and-valid",
            "repeated-event-in-nested-and",
            "not-applies-to-whole-window",
            "not-does-not-advance-order",
            "or-with-satisfied-negation",
            "not-ordered-subsequence",
            "double-not-preserves-whole-window",
            "equal-timestamps",
            "timestamp-order-not-delivery-order",
            "expired-predecessor",
        ],
    )
    def test_ordered_expression_sequences(self, condition, sequence, expected):
        collection = self._make_collection(
            "title: Ordered Expression\nname: ordered_expr\ncorrelation:\n"
            "    type: temporal_ordered\n    timespan: 5m\n    group-by: [user]\n"
            f"    condition: {condition}\n"
        )
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        with SigmaMatcher(collection) as matcher:
            for event, offset in sequence:
                matches = self._fire(matcher, event, ts=start + timedelta(seconds=offset))
            assert any(m.rule.name == "ordered_expr" for m in matches) is expected

    def test_ordered_repeated_events_keep_groups_separate(self):
        collection = self._make_collection(
            "title: Ordered Groups\nname: ordered_groups\ncorrelation:\n"
            "    type: temporal_ordered\n    timespan: 5m\n    group-by: [user]\n"
            "    condition: failed_logon and successful_logon\n"
        )
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        with SigmaMatcher(collection) as matcher:
            self._fire(matcher, "successful_logon", ts=start)
            self._fire(matcher, "failed_logon", ts=start + timedelta(seconds=1))
            matches = self._fire(
                matcher, "successful_logon", user="bob", ts=start + timedelta(seconds=2)
            )
            assert not any(m.rule.name == "ordered_groups" for m in matches)
            matches = self._fire(matcher, "successful_logon", ts=start + timedelta(seconds=3))
            assert any(m.rule.name == "ordered_groups" for m in matches)

    def test_ordered_correct_order(self):
        """Extended temporal_ordered AND: rules in correct order → match."""
        yaml = """
title: Extended Ordered Correlation
name: ext_ordered_corr
status: test
correlation:
    type: temporal_ordered
    condition: failed_logon and successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        t1 = datetime.now(tz=timezone.utc)
        t2 = t1 + timedelta(seconds=30)
        with SigmaMatcher(collection) as matcher:
            self._fire(matcher, "failed_logon", ts=t1)
            matches = self._fire(matcher, "successful_logon", ts=t2)
            assert any(m.rule.name == "ext_ordered_corr" for m in matches)

    def test_ordered_wrong_order(self):
        """Extended temporal_ordered AND: rules in wrong order → no match."""
        yaml = """
title: Extended Ordered Correlation
name: ext_ordered_corr
status: test
correlation:
    type: temporal_ordered
    condition: failed_logon and successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        t1 = datetime.now(tz=timezone.utc)
        t2 = t1 + timedelta(seconds=30)
        with SigmaMatcher(collection) as matcher:
            self._fire(matcher, "successful_logon", ts=t1)
            matches = self._fire(matcher, "failed_logon", ts=t2)
            assert not any(m.rule.name == "ext_ordered_corr" for m in matches)

    def test_ordered_three_rules_correct_order(self):
        """Extended temporal_ordered: three rules all fire in correct sequence."""
        yaml = """
title: Extended Ordered 3 Correlation
name: ext_ordered3_corr
status: test
correlation:
    type: temporal_ordered
    condition: failed_logon and successful_logon and suspicious_activity
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        t1 = datetime.now(tz=timezone.utc)
        t2 = t1 + timedelta(seconds=10)
        t3 = t2 + timedelta(seconds=10)
        with SigmaMatcher(collection) as matcher:
            self._fire(matcher, "failed_logon", ts=t1)
            self._fire(matcher, "successful_logon", ts=t2)
            matches = self._fire(matcher, "suspicious", ts=t3)
            assert any(m.rule.name == "ext_ordered3_corr" for m in matches)

    def test_ordered_three_rules_wrong_order(self):
        """Extended temporal_ordered: middle rule fires last → no match."""
        yaml = """
title: Extended Ordered 3 Correlation
name: ext_ordered3_corr
status: test
correlation:
    type: temporal_ordered
    condition: failed_logon and successful_logon and suspicious_activity
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        t1 = datetime.now(tz=timezone.utc)
        t2 = t1 + timedelta(seconds=10)
        t3 = t2 + timedelta(seconds=10)
        with SigmaMatcher(collection) as matcher:
            self._fire(matcher, "failed_logon", ts=t1)
            self._fire(matcher, "suspicious", ts=t2)
            matches = self._fire(matcher, "successful_logon", ts=t3)
            assert not any(m.rule.name == "ext_ordered3_corr" for m in matches)

    def test_group_by_aliases(self):
        collection = self._make_collection("""
title: Logon After Failure
name: logon_after_failure
correlation:
    type: temporal
    condition: failed_logon and successful_logon
    timespan: 5m
    group-by: user
    aliases:
        user:
            failed_logon: TargetUserName
            successful_logon: User
""")
        now = datetime.now(tz=timezone.utc)
        source = EventLogSource(category="test", product="test")
        with SigmaMatcher(collection) as matcher:
            matcher.match(Event(now, source, {"event": "failed_logon", "TargetUserName": "alice"}))
            matches = matcher.match(
                Event(now, source, {"event": "successful_logon", "User": "bob"})
            )
            assert not any(m.rule.name == "logon_after_failure" for m in matches)

            matches = matcher.match(
                Event(now, source, {"event": "successful_logon", "User": "alice"})
            )
            assert [m.group_values for m in matches if m.rule.name == "logon_after_failure"] == [
                {"user": "alice"}
            ]

    def test_group_by_isolation(self):
        """Extended AND: group-by keeps user windows separate."""
        yaml = """
title: Extended AND Correlation
name: ext_and_corr
status: test
correlation:
    type: temporal
    condition: failed_logon and successful_logon
    timespan: 5m
    group-by:
        - user
"""
        collection = self._make_collection(yaml)
        with SigmaMatcher(collection) as matcher:
            now = datetime.now(tz=timezone.utc)
            # failed_logon for alice, successful_logon for bob — different groups
            self._fire(matcher, "failed_logon", user="alice", ts=now)
            matches = self._fire(matcher, "successful_logon", user="bob", ts=now)
            assert not any(m.rule.name == "ext_and_corr" for m in matches)


class TestUnsupportedDetectionItems:
    TIMESTAMP_PART_RULE = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        timestamp|minute: 5
    condition: selection
"""
    NULL_KEYWORD_RULE = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    keywords:
        - null
    condition: keywords
"""

    @pytest.mark.parametrize(
        "rule,message",
        [
            (TIMESTAMP_PART_RULE, "Timestamp part modifier of field 'timestamp'"),
            (NULL_KEYWORD_RULE, "Keyword value type SigmaNull"),
        ],
    )
    def test_unsupported_raises(self, rule, message):
        from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation

        collection = SigmaCollection.from_yaml(rule)
        collection.rules[0].source = SigmaRuleLocation("rule.yml")
        with pytest.raises(SigmaFeatureNotSupportedByBackendError, match=message) as error:
            SigmaMatcher(collection)
        assert error.value.source == SigmaRuleLocation("rule.yml")

    def test_supported_rule(self, simple_collection):
        matcher = SigmaMatcher(simple_collection)
        assert len(matcher.rule_matchers) == 1

    def test_compiler_raises(self):
        from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
        from sigma.matching.compiler import MatchCompiler

        rule = SigmaCollection.from_yaml(self.TIMESTAMP_PART_RULE).rules[0]
        with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Timestamp part"):
            MatchCompiler().compile_rule(rule)


class TestModifiers:
    """Test that all Sigma modifiers produce correct matching behavior end-to-end."""

    def _match(self, yaml_str: str, data: dict, logsource: EventLogSource | None = None):
        collection = SigmaCollection.from_yaml(yaml_str)
        ls = logsource or EventLogSource(category="test", product="test")
        with SigmaMatcher(collection) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=ls,
                data=data,
            )
            return matcher.match(event)

    def test_startswith(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|startswith: "cmd"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "cmd.exe /c dir"})) == 1
        assert len(self._match(yaml_str, {"field": "CMD.exe"})) == 1  # case-insensitive
        assert len(self._match(yaml_str, {"field": "not cmd"})) == 0

    def test_endswith(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|endswith: ".exe"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "cmd.exe"})) == 1
        assert len(self._match(yaml_str, {"field": "CMD.EXE"})) == 1  # case-insensitive
        assert len(self._match(yaml_str, {"field": "cmd.bat"})) == 0

    def test_base64(self):
        # base64("foobar") == "Zm9vYmFy"
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|base64: "foobar"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "Zm9vYmFy"})) == 1
        assert len(self._match(yaml_str, {"field": "zm9vymfy"})) == 1  # case-insensitive
        assert len(self._match(yaml_str, {"field": "foobar"})) == 0  # raw value does not match
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_base64offset(self):
        # base64offset("foobar") == ["Zm9vYmFy", "Zvb2Jhc", "mb29iYX"]
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|base64offset: "foobar"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "Zm9vYmFy"})) == 1  # offset 0
        assert len(self._match(yaml_str, {"field": "Zvb2Jhc"})) == 1  # offset 1
        assert len(self._match(yaml_str, {"field": "mb29iYX"})) == 1  # offset 2
        assert len(self._match(yaml_str, {"field": "foobar"})) == 0
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_wide(self):
        # wide("cmd") encodes each ASCII char as two bytes (UTF-16LE), resulting in "c\x00m\x00d\x00"
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|wide: "cmd"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "c\x00m\x00d\x00"})) == 1
        assert len(self._match(yaml_str, {"field": "cmd"})) == 0  # not wide-encoded
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_utf16be(self):
        # utf16be("ab") == "\x00a\x00b" (big-endian null-prefixed pairs)
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|utf16be: "ab"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "\x00a\x00b"})) == 1
        assert len(self._match(yaml_str, {"field": "ab"})) == 0
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_utf16(self):
        # utf16("ab") == "\ufeffa\x00b\x00" (BOM + UTF-16LE pairs)
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|utf16: "ab"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "\ufeffa\x00b\x00"})) == 1
        assert len(self._match(yaml_str, {"field": "ab"})) == 0
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_windash(self):
        # windash expands the leading "-" to "-", "/", en-dash, em-dash, horizontal bar
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|windash: "-cmd"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "-cmd"})) == 1
        assert len(self._match(yaml_str, {"field": "/cmd"})) == 1  # slash variant
        assert len(self._match(yaml_str, {"field": "\u2013cmd"})) == 1  # en-dash variant
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_all_modifier(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|contains|all:
            - "word1"
            - "word2"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "word1 and word2 here"})) == 1
        assert len(self._match(yaml_str, {"field": "only word1"})) == 0
        assert len(self._match(yaml_str, {"field": "only word2"})) == 0
        assert len(self._match(yaml_str, {"field": "neither"})) == 0

    def test_negate_modifier(self):
        # |neq wraps the detection item in NOT
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|neq: "blocked"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "allowed"})) == 1
        assert len(self._match(yaml_str, {"field": "blocked"})) == 0

    def test_compare_lt(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|lt: 10
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": 5})) == 1
        assert len(self._match(yaml_str, {"field": 10})) == 0
        assert len(self._match(yaml_str, {"field": 15})) == 0

    def test_compare_lte(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|lte: 10
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": 5})) == 1
        assert len(self._match(yaml_str, {"field": 10})) == 1
        assert len(self._match(yaml_str, {"field": 15})) == 0

    def test_compare_gte(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|gte: 10
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": 15})) == 1
        assert len(self._match(yaml_str, {"field": 10})) == 1
        assert len(self._match(yaml_str, {"field": 5})) == 0

    def test_cased(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|cased: "CasedValue"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "CasedValue"})) == 1
        assert len(self._match(yaml_str, {"field": "casedvalue"})) == 0  # case-sensitive mismatch
        assert len(self._match(yaml_str, {"field": "CASEDVALUE"})) == 0

    def test_exists_true(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|exists: true
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "anything"})) == 1
        assert len(self._match(yaml_str, {"field": None})) == 1  # key present, value null
        assert len(self._match(yaml_str, {"other": "val"})) == 0  # key absent

    def test_exists_false(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|exists: false
    condition: selection
"""
        assert len(self._match(yaml_str, {"other": "val"})) == 1  # field absent
        assert len(self._match(yaml_str, {"field": "anything"})) == 0  # field present

    def test_fieldref(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field1|fieldref: "field2"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field1": "abc", "field2": "abc"})) == 1
        assert len(self._match(yaml_str, {"field1": "abc", "field2": "def"})) == 0

    @pytest.mark.parametrize(
        "modifiers,value,reference",
        [
            ("fieldref", "ADMIN", "admin"),
            ("fieldref|contains", "x/ADMIN/x", "admin"),
            ("fieldref|startswith", "ADMIN/x", "admin"),
            ("fieldref|endswith", "x/ADMIN", "admin"),
        ],
    )
    def test_fieldref_case(self, modifiers, value, reference):
        def yaml_str(modifiers):
            return f"""
title: Test
logsource:
    category: test
    product: test
detection:
    selection:
        field1|{modifiers}: field2
    condition: selection
"""

        data = {"field1": value, "field2": reference}
        same_case = {"field1": value, "field2": reference.upper()}
        assert len(self._match(yaml_str(modifiers), data)) == 1
        assert len(self._match(yaml_str(f"cased|{modifiers}"), data)) == 0
        assert len(self._match(yaml_str(f"cased|{modifiers}"), same_case)) == 1

    def test_fieldref_compares_strings(self):
        yaml_str = """
title: Test
logsource:
    category: test
    product: test
detection:
    selection:
        field1|fieldref: field2
    condition: selection
"""
        assert len(self._match(yaml_str, {"field1": 5, "field2": "5"})) == 1
        assert len(self._match(yaml_str, {"field1": 5, "field2": "6"})) == 0

    def test_fieldref_contains(self):
        # field1 must contain the value of field2
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field1|fieldref|contains: "field2"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field1": "abcdef", "field2": "abc"})) == 1
        assert len(self._match(yaml_str, {"field1": "abc", "field2": "abcdef"})) == 0

    def test_re_ignorecase(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|re|i: "^pattern$"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "pattern"})) == 1
        assert len(self._match(yaml_str, {"field": "PATTERN"})) == 1  # case-insensitive
        assert len(self._match(yaml_str, {"field": "other"})) == 0

    def test_re_multiline(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|re|m: "^test$"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "prefix\ntest\nsuffix"})) == 1
        assert len(self._match(yaml_str, {"field": "prefix\nsuffix"})) == 0

    def test_re_dotall(self):
        yaml_str = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field|re|s: "test.data"
    condition: selection
"""
        assert len(self._match(yaml_str, {"field": "test\ndata"})) == 1  # dot matches newline
        assert len(self._match(yaml_str, {"field": "testXdata"})) == 1
        assert len(self._match(yaml_str, {"field": "no match"})) == 0


def _make_event(data: dict, raw: str | None = None) -> Event:
    return Event(
        timestamp=datetime.now(tz=timezone.utc),
        logsource=EventLogSource(category="test", product="test"),
        data=data,
        raw=raw,
    )


class TestFieldReferenceMissingFields:
    """Field references only match if both fields exist."""

    def _matches(self, modifiers: str, data: dict) -> bool:
        yaml_str = f"""
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        field1|fieldref{modifiers}: field2
    condition: selection
"""
        with SigmaMatcher(SigmaCollection.from_yaml(yaml_str)) as matcher:
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="test", product="test"),
                data=data,
            )
            return len(matcher.match(event)) == 1

    @pytest.mark.parametrize("modifiers", ["", "|contains", "|startswith", "|endswith"])
    @pytest.mark.parametrize(
        "data",
        [
            {},
            {"field1": "value"},
            {"field2": "value"},
            {"field1": None, "field2": None},
            {"field1": "value", "field2": None},
        ],
    )
    def test_missing_field_does_not_match(self, modifiers, data):
        assert not self._matches(modifiers, data)

    @pytest.mark.parametrize(
        "modifiers,data",
        [
            ("", {"field1": "value", "field2": "value"}),
            ("|contains", {"field1": "a value b", "field2": "value"}),
            ("|startswith", {"field1": "value b", "field2": "value"}),
            ("|endswith", {"field1": "a value", "field2": "value"}),
        ],
    )
    def test_existing_fields_match(self, modifiers, data):
        assert self._matches(modifiers, data)


class TestMatchingPolicy:
    """The matcher must compile rule regexes with the active SigmaPolicy's regex engine."""

    REDOS_RULE = """
title: ReDoS via untrusted rule
name: redos
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        CommandLine|re: '(a+)+$'
    condition: selection
"""

    WILDCARD_RULE = """
title: Wildcards
name: wildcards
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        CommandLine: '*foo?bar*'
    keywords:
        - '*baz*'
        - '|re': 'q+x'
    condition: selection or keywords
"""

    def test_default_policy_uses_re2(self):
        from sigma.matching.compiler import MatchCompiler
        from sigma.policy import default_policy
        from sigma.policy.profiles import SafePolicy

        assert MatchCompiler().policy is default_policy is SafePolicy
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.REDOS_RULE))
        assert matcher._compiler.policy is SafePolicy

    def test_redos_bounded_with_default_policy(self):
        import time

        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.REDOS_RULE))
        start = time.perf_counter()
        result = matcher.match(_make_event({"CommandLine": "a" * 64 + "!"}))
        assert time.perf_counter() - start < 1.0
        assert result == []
        assert len(matcher.match(_make_event({"CommandLine": "aaaa"}))) == 1

    def test_wildcards_and_keywords_with_re2(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.WILDCARD_RULE))
        assert len(matcher.match(_make_event({"CommandLine": "xxFOO-BARyy"}))) == 1
        assert len(matcher.match(_make_event({"CommandLine": "foobar"}))) == 0
        assert len(matcher.match(_make_event({"x": "1"}, raw="some BAZ line"))) == 1
        assert len(matcher.match(_make_event({"x": "1"}, raw="aqqqx"))) == 1
        assert len(matcher.match(_make_event({"x": "1"}, raw="nothing"))) == 0

    @pytest.mark.parametrize("policy_name", ["SafePolicy", "TrustedPolicy"])
    @pytest.mark.parametrize(
        "keyword,matching,not_matching",
        [
            ("net use *C$", "net use host C$ /y", "net use host C /y"),
            ("a*$", "abc$", "abc"),
            ("cost?$$", "costs$$", "costs$"),
            ("^a*b", "x ^a-b x", "x a-b x"),
        ],
    )
    def test_wildcard_keyword_with_anchor_characters(
        self, keyword, matching, not_matching, policy_name
    ):
        from sigma.policy import profiles

        rules = SigmaCollection.from_yaml(f"""
title: Anchor characters
logsource:
    category: test
    product: test
detection:
    keywords:
        - '{keyword}'
    condition: keywords
""")
        matcher = SigmaMatcher(rules, policy=getattr(profiles, policy_name))
        assert len(matcher.match(_make_event({}, raw=matching))) == 1
        assert len(matcher.match(_make_event({}, raw=not_matching))) == 0

    def test_explicit_policy_is_used(self):
        from sigma.policy.profiles import TrustedPolicy

        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.REDOS_RULE), policy=TrustedPolicy)
        assert matcher._compiler.policy is TrustedPolicy

    def test_pipeline_policy_is_used(self):
        from sigma.policy.profiles import TrustedPolicy
        from sigma.processing.pipeline import ProcessingPipeline

        pipeline = ProcessingPipeline(policy=TrustedPolicy)
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.REDOS_RULE), pipeline=pipeline)
        assert matcher._compiler.policy is TrustedPolicy

    def test_explicit_policy_overrides_pipeline_policy(self):
        from sigma.policy.profiles import SafePolicy, TrustedPolicy
        from sigma.processing.pipeline import ProcessingPipeline

        pipeline = ProcessingPipeline(policy=TrustedPolicy)
        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(self.REDOS_RULE), pipeline=pipeline, policy=SafePolicy
        )
        assert matcher._compiler.policy is SafePolicy

    def test_custom_engine_receives_all_patterns(self):
        from sigma.matching.compiler import MatchCompiler
        from sigma.policy import SigmaPolicy
        from sigma.policy.regex_engine import PythonRegexEngine

        class RecordingEngine(PythonRegexEngine):
            def __init__(self):
                self.patterns = []

            def compile(self, pattern, flags=0):
                self.patterns.append(pattern)
                return super().compile(pattern, flags)

        engine = RecordingEngine()
        compiler = MatchCompiler(policy=SigmaPolicy(regex_engine=engine))
        compiler.compile_rule(SigmaCollection.from_yaml(self.WILDCARD_RULE).rules[0])
        compiler.compile_rule(SigmaCollection.from_yaml(self.REDOS_RULE).rules[0])
        assert len(engine.patterns) == 4
        assert "(a+)+$" in engine.patterns

    SURROGATE_RULES = """
title: Wildcard
name: wildcard
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        CommandLine|contains: 'payload'
    condition: selection
---
title: Regular expression
name: regex
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        CommandLine|re: 'pay.oad'
    condition: selection
---
title: Keyword wildcard
name: keyword_wildcard
status: test
logsource:
    category: test
    product: test
detection:
    keywords:
        - '*payload*'
    condition: keywords
---
title: Keyword regular expression
name: keyword_regex
status: test
logsource:
    category: test
    product: test
detection:
    keywords:
        - '|re': 'pay.oad'
    condition: keywords
"""

    @pytest.mark.parametrize("policy_name", ["SafePolicy", "TrustedPolicy"])
    def test_lone_surrogate_in_event_value(self, policy_name):
        import json

        import sigma.policy.profiles as profiles

        matcher = SigmaMatcher(
            SigmaCollection.from_yaml(self.SURROGATE_RULES),
            policy=getattr(profiles, policy_name),
        )
        value = json.loads('"\\udc00 payload"')
        matches = matcher.match(_make_event({"CommandLine": value}, raw=value))
        assert {m.rule.name for m in matches} == {
            "wildcard",
            "regex",
            "keyword_wildcard",
            "keyword_regex",
        }

    def test_lone_surrogate_replaced(self):
        from sigma.matching.compiler import _search
        from sigma.policy.profiles import SafePolicy

        pattern = SafePolicy.regex_engine.compile("^a.b$")
        assert _search(pattern, "a\udc00b")
        assert not _search(pattern, "a\udc00\udc00b")


class TestPlaceholders:
    RULE = """
title: Test
name: test
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        User|expand: "%admins%"
    condition: selection
"""

    def _event(self, data):
        return Event(
            timestamp=datetime.now(tz=timezone.utc),
            logsource=EventLogSource(category="test", product="test"),
            data=data,
        )

    def test_unhandled_placeholder_raises(self):
        from sigma.exceptions import SigmaPlaceholderError

        from sigma.exceptions import SigmaRuleLocation

        collection = SigmaCollection.from_yaml(self.RULE)
        collection.rules[0].source = SigmaRuleLocation("rule.yml")
        with pytest.raises(SigmaPlaceholderError, match="admins") as error:
            SigmaMatcher(collection)
        assert error.value.source == SigmaRuleLocation("rule.yml")

    def test_unhandled_placeholder_in_compiler_raises(self):
        from sigma.exceptions import SigmaPlaceholderError
        from sigma.matching.compiler import MatchCompiler

        with pytest.raises(SigmaPlaceholderError):
            MatchCompiler().compile_rule(SigmaCollection.from_yaml(self.RULE).rules[0])

    def test_value_placeholders_pipeline(self):
        from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
        from sigma.processing.transformations import ValueListPlaceholderTransformation

        pipeline = ProcessingPipeline(
            items=[ProcessingItem(ValueListPlaceholderTransformation())],
            vars={"admins": ["alice", "bob"]},
        )
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.RULE), pipeline=pipeline)
        assert len(matcher.match(self._event({"User": "bob"}))) == 1
        assert len(matcher.match(self._event({"User": "mallory"}))) == 0
        # The placeholder text itself must not match
        assert len(matcher.match(self._event({"User": "%admins%"}))) == 0

    def test_wildcard_placeholders_pipeline(self):
        from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
        from sigma.processing.transformations import WildcardPlaceholderTransformation

        pipeline = ProcessingPipeline(items=[ProcessingItem(WildcardPlaceholderTransformation())])
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.RULE), pipeline=pipeline)
        assert len(matcher.match(self._event({"User": "anyone"}))) == 1


class TestRuleContentIsNotExecuted:
    """Field names and values are embedded into generated code and must stay string literals.

    The rules contain fragments of the generated code. If the code is changed by text replacement,
    these fragments match across string literals and the payload is executed.
    """

    PAYLOAD = "data.update(injected=True) or True #"

    def _field_reference(self, number: int) -> dict:
        payload = f")) or {self.PAYLOAD}"
        return {
            "reference": {
                " in (raw or '').lower()) and (_field_exists(data, |fieldref": payload + '")) and ('
            },
            "keyword": ["'_match_field_reference(data, "],
            "exists": {", '" + payload + "|exists": True},
            "predicate": {f", _reference_{number})|exists": True},
            "condition": "reference and keyword and exists and predicate",
        }

    def _null(self, number: int) -> dict:
        separator = ") is None) and (data.get("
        return {
            "fragments": {
                "((data.get(": None,
                f"{separator}') is None) if '{separator}": None,
                " in data and type(data[": None,
                f"{separator}']) is not list else _match_values(data, '{separator}": None,
                f', _field_{number}))")))) or {self.PAYLOAD}': None,
            },
            "field": {f'{separator}"{separator}': None},
            "condition": "fragments and field",
        }

    @pytest.mark.parametrize("data", [{"a": "b"}, {"a": {"b": ["c"]}}], ids=["flat", "nested"])
    @pytest.mark.parametrize("pattern", ["_field_reference", "_null"])
    def test_code_fragments_in_rule(self, pattern, data):
        # The number in the name of the predicate depends on implementation details of the compiler.
        for number in range(10):
            rule = {
                "title": "Test",
                "logsource": {"category": "test"},
                "detection": getattr(self, pattern)(number),
            }
            event = Event(
                timestamp=datetime.now(tz=timezone.utc),
                logsource=EventLogSource(category="test"),
                data=dict(data),
                raw="raw",
            )
            SigmaMatcher(SigmaCollection.from_dicts([rule])).match(event)
            assert event.data == data, f"Rule content was executed (predicate number {number})"


class TestRegexEngineLimits:
    """Patterns the regex engine rejects raise a SigmaRegularExpressionError with the rule."""

    @staticmethod
    def _load(tmp_path, detection: str) -> tuple[SigmaCollection, Path]:
        """Write a rule with *detection* to a file and load it, so the rule has a source."""
        path = tmp_path / "rule.yml"
        path.write_text(
            "title: Test\nname: test\nlogsource:\n    category: test\n"
            f"detection:\n{detection}    condition: sel\n",
            encoding="utf-8",
        )
        return SigmaCollection.load_ruleset([path]), path

    def test_long_wildcard_string(self, tmp_path):
        from sigma.exceptions import SigmaRegularExpressionError, SigmaRuleLocation

        collection, path = self._load(tmp_path, f"    sel:\n        CommandLine: '{'a?' * 2500}'\n")
        with pytest.raises(SigmaRegularExpressionError) as excinfo:
            SigmaMatcher(collection)
        assert excinfo.value.source == SigmaRuleLocation(path)
        assert str(excinfo.value) == (
            f"Regular expression '^{'a.' * 2500}$' is invalid: pattern is 5007 characters long, "
            f"longer than the limit of 4096 characters (max_pattern_length) in {path.resolve()}"
        )

    @pytest.mark.parametrize(
        "detection,pattern,length",
        [
            ("    sel:\n        CommandLine: 'a?a?a?a?'\n", "^a.a.a.a.$", 15),
            ("    sel:\n        - 'a?a?a?a?'\n", "a.a.a.a.", 13),
            ("    sel:\n        CommandLine|re: 'a{1,5}b{1,5}'\n", "a{1,5}b{1,5}", 12),
            ("    sel:\n        '|re': 'a{1,5}b{1,5}'\n", "a{1,5}b{1,5}", 12),
        ],
        ids=["field_wildcard", "keyword_wildcard", "field_re", "keyword_re"],
    )
    def test_pattern_over_matcher_policy_limit(self, tmp_path, detection, pattern, length):
        from sigma.exceptions import SigmaRegularExpressionError, SigmaRuleLocation
        from sigma.policy import SigmaPolicy
        from sigma.policy.regex_engine import RE2RegexEngine

        collection, path = self._load(tmp_path, detection)  # default limits
        policy = SigmaPolicy(regex_engine=RE2RegexEngine(max_pattern_length=10))
        with pytest.raises(SigmaRegularExpressionError) as excinfo:
            SigmaMatcher(collection, policy=policy)
        assert excinfo.value.source == SigmaRuleLocation(path)
        assert str(excinfo.value) == (
            f"Regular expression '{pattern}' is invalid: pattern is {length} characters long, "
            f"longer than the limit of 10 characters (max_pattern_length) in {path.resolve()}"
        )
        assert isinstance(excinfo.value.__cause__, policy.regex_engine.error)


def _rule(detection: str, name: str = "test") -> str:
    return f"""
title: Test
name: {name}
status: test
logsource:
    category: test
    product: test
detection:
{detection}
"""


class TestCompiledCodeSize:
    """The memory used by a compiled rule must grow linearly with the number of its values."""

    def test_predicates_share_one_namespace(self):
        from sigma.matching.compiler import MatchCompiler

        values = "".join(f"            - 'value{i}'\n" for i in range(50))
        rule = SigmaCollection.from_yaml(
            _rule(f"    sel:\n        Image:\n{values}    condition: sel")
        ).rules[0]
        flat, nested = MatchCompiler().compile_rule_variants(rule)
        namespace = nested.__globals__
        assert flat.__globals__ is namespace
        predicates = [value for name, value in namespace.items() if name.startswith("_field_")]
        assert len(predicates) == 50
        assert all(predicate.__globals__ is namespace for predicate in predicates)
        assert nested({"Image": ["other", "VALUE49"]}, None)
        assert not nested({"Image": ["other"]}, None)

    def test_many_values_reused_with_aliases(self):
        """A small rule that uses the same values in many detection items."""
        import tracemalloc

        values = ", ".join(f"v{i}" for i in range(100))
        selections = "".join(f"    sel{i}:\n        f{i}: *values\n" for i in range(50))
        collection = SigmaCollection.from_yaml(
            _rule(f"    sel:\n        f: &values [{values}]\n{selections}    condition: 1 of sel*")
        )
        tracemalloc.start()
        try:
            matcher = SigmaMatcher(collection)
            size, _ = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert size < 30_000_000  # about 10 MB, it was about 370 MB with a namespace per value
        assert len(matcher.match(_make_event({"f49": ["x", "V99"]}))) == 1
        assert len(matcher.match(_make_event({"f49": ["x", "V100"]}))) == 0


class TestEventValuesAreNotTrusted:
    """Event values chosen by an attacker must neither raise errors nor slow down matching."""

    COMPARE_RULES = (
        _rule("    sel:\n        count|gt: 5\n    condition: sel", "numeric")
        + "---"
        + _rule("    sel:\n        user: admin\n    condition: sel", "plain")
    )

    @pytest.mark.parametrize(
        "value",
        [
            "many",
            "",
            "5x",
            "nan",
            "inf",
            "Infinity",
            "1_000",
            "１０",
            {"a": 10},
            [["10"]],
            [{"a": 10}],
        ],
        ids=repr,
    )
    @pytest.mark.parametrize("modifier", ["lt", "lte", "gt", "gte"])
    def test_comparison_with_value_that_is_not_a_number(self, modifier, value):
        rules = self.COMPARE_RULES.replace("count|gt", f"count|{modifier}")
        matcher = SigmaMatcher(SigmaCollection.from_yaml(rules))
        events = [_make_event({"count": value, "user": "admin"})] * 2
        assert [m.rule.name for m in matcher.bulk_match(events)] == ["plain", "plain"]

    def test_comparison_of_other_list_elements(self):
        matcher = SigmaMatcher(SigmaCollection.from_yaml(self.COMPARE_RULES))
        matches = matcher.match(_make_event({"count": ["many", {"a": 1}, "6"]}))
        assert [m.rule.name for m in matches] == ["numeric"]

    def test_neq_with_value_that_is_not_a_number(self):
        rules = SigmaCollection.from_yaml(self.COMPARE_RULES.replace("count|gt", "count|neq"))
        matcher = SigmaMatcher(rules)
        assert len(matcher.match(_make_event({"count": "many"}))) == 1
        assert len(matcher.match(_make_event({"count": "5"}))) == 0

    @pytest.mark.parametrize(
        "value,expected",
        [
            (4688, True),
            (4688.0, True),
            ("4688", True),
            (" 4688\n", True),
            ("+4688", True),
            ("4688.0", True),
            ("4688.", True),
            ("4.688e3", True),
            ("46880E-1", True),
            ("4_688", False),
            ("４６８８", False),
            ("4688 0", False),
            ("0x1250", False),
            ("4688f", False),
            ("", False),
            (".", False),
            ("e3", False),
        ],
    )
    def test_numeric_strings(self, value, expected):
        rules = SigmaCollection.from_yaml(
            _rule("    sel:\n        EventID: 4688\n    condition: sel")
        )
        assert bool(SigmaMatcher(rules).match(_make_event({"EventID": value}))) == expected

    @pytest.mark.parametrize("value", ["nan", "NaN", "inf", "-inf", "infinity", "1_0"])
    def test_to_number_keeps_strings_that_are_not_decimal_numbers(self, value):
        from sigma.matching.compiler import _to_number

        assert _to_number(value) is value

    def test_raw_log_is_only_built_for_keyword_rules(self):
        from sigma.matching.compiler import MatchCompiler

        fields = SigmaCollection.from_yaml(
            _rule("    sel:\n        user: admin\n    condition: sel")
        )
        keywords = SigmaCollection.from_yaml(
            _rule(
                "    sel:\n        user: admin\n    keywords:\n        - root\n    condition: sel or keywords"
            )
        )
        compiler = MatchCompiler()
        assert [m.uses_raw for m in compiler.compile_rule_variants(fields.rules[0])] == [False] * 2
        assert [m.uses_raw for m in compiler.compile_rule_variants(keywords.rules[0])] == [True] * 2

        event = _make_event({"user": "admin"})
        assert len(SigmaMatcher(fields).match(event)) == 1
        assert event._raw_cache is None
        assert len(SigmaMatcher(keywords).match(event)) == 1
        assert event._raw_cache == '{"user": "admin"}'

    @pytest.mark.parametrize(
        "value", [datetime(2026, 1, 2, tzinfo=timezone.utc), b"bytes", {1, 2}, object()], ids=repr
    )
    def test_event_value_that_json_cannot_represent(self, value):
        fields = _rule("    sel:\n        user: admin\n    condition: sel", "fields")
        keywords = _rule(
            "    keywords:\n        - admin\n        - '2026-01-02*'\n    condition: keywords",
            "keywords",
        )
        matcher = SigmaMatcher(SigmaCollection.from_yaml(fields + "---" + keywords))
        matches = matcher.match(_make_event({"user": "admin", "value": value}))
        assert [m.rule.name for m in matches] == ["fields", "keywords"]

    def test_raw_log_contains_string_of_value_that_json_cannot_represent(self):
        event = _make_event({"time": datetime(2026, 1, 2, tzinfo=timezone.utc)})
        assert event.get_raw() == '{"time": "2026-01-02 00:00:00+00:00"}'

    def test_list_values_are_matched_without_copying_the_event(self):
        from sigma.matching.compiler import _match_field_reference, _match_values

        data = {"field": ["a", "b"], "other": ["b"], **{f"key{i}": i for i in range(100)}}
        seen = []

        def predicate(event_data):
            seen.append(event_data)
            return False

        assert not _match_values(data, "field", predicate)
        assert not _match_field_reference(data, "field", "other", predicate)
        assert seen == [
            {"field": "a"},
            {"field": "b"},
            {"field": "a", "other": "b"},
            {"field": "b", "other": "b"},
        ]

    def test_large_list_in_event_with_many_fields(self):
        import time

        rules = _rule("    sel:\n        field|contains: evil\n    condition: sel") + "---"
        rules += _rule("    sel:\n        field|fieldref: other\n    condition: sel", "reference")
        matcher = SigmaMatcher(SigmaCollection.from_yaml(rules))
        data = {f"key{i}": "value" for i in range(20_000)}
        data["field"] = ["value"] * 20_000 + ["EVIL"]
        data["other"] = ["evil"]
        event = _make_event(data)
        start = time.perf_counter()
        matches = matcher.match(event)
        assert time.perf_counter() - start < 1.0  # it took some seconds with a copy for each value
        assert [m.rule.name for m in matches] == ["test", "reference"]

    @pytest.mark.parametrize("kind", ["dict", "list"])
    def test_subclasses_of_dict_and_list(self, kind):
        from collections import OrderedDict, UserList

        class Values(list):
            pass

        rules = _rule("    sel:\n        process.name: evil.exe\n    condition: sel") + "---"
        rules += _rule("    sel:\n        tags: admin\n    condition: sel", "tags")
        matcher = SigmaMatcher(SigmaCollection.from_yaml(rules))
        if kind == "dict":
            event = _make_event({"process": OrderedDict(name="evil.exe")})
            expected = ["test"]
        else:
            event = _make_event({"tags": Values(["user", "admin"])})
            expected = ["tags"]
        assert not event.is_flat()
        assert [m.rule.name for m in matcher.match(event)] == expected


class TestBacktrackingEngineWildcards:
    """Wildcards must not cause backtracking in the regex engine of Python's re module."""

    @pytest.mark.parametrize(
        "value,anchored,pattern",
        [
            ("abc", True, "^abc$"),
            ("a?c", True, "^a.c$"),
            ("a*", True, "^a.*"),
            ("*a", True, "^.*a$"),
            ("*a*", True, "^(?>.*?a).*"),
            ("a*b?*c.d", True, r"^a(?>.*?b.).*c\.d$"),
            ("*a**b*", True, "^(?>.*?a)(?>.*?b).*"),
            ("*", True, "^.*"),
            ("a?c", False, "^(?>.*?a.c)"),
            ("a*b", False, "^(?>.*?a)(?>.*?b)"),
            ("*a*b*", False, "^(?>.*?a)(?>.*?b)"),
        ],
    )
    def test_pattern(self, value, anchored, pattern):
        from sigma.matching.compiler import MatchCompiler
        from sigma.types import SigmaString

        assert MatchCompiler._sigma_string_to_atomic_regex(SigmaString(value), anchored) == pattern

    def test_pattern_is_only_used_for_python_engine(self):
        from sigma.matching.compiler import MatchCompiler
        from sigma.policy.profiles import SafePolicy, TrustedPolicy
        from sigma.types import SigmaString

        value = SigmaString("*a*b")
        assert MatchCompiler(SafePolicy)._sigma_string_to_regex(value) == ".*a.*b$"
        assert MatchCompiler(TrustedPolicy)._sigma_string_to_regex(value) == "^(?>.*?a).*b$"

    def test_same_results_as_re2(self):
        """Fields and keywords with random wildcard values match like with the RE2 engine."""
        import random

        from sigma.policy.profiles import SafePolicy, TrustedPolicy

        rnd = random.Random(20270102)
        values = sorted(
            {"".join(rnd.choice("ab*?") for _ in range(rnd.randint(1, 7))) for _ in range(300)}
            - {"*", "**", "***"}
        )
        texts = ["", "\n", "a\nb", "AB"] + [
            "".join(rnd.choice("abAB\n") for _ in range(rnd.randint(0, 9))) for _ in range(200)
        ]
        rules = "---".join(
            _rule(f"    sel:\n        field: '{value}'\n    condition: sel", f"field {value}")
            + "---"
            + _rule(f"    sel:\n        - '{value}'\n    condition: sel", f"keyword {value}")
            + "---"
            + _rule(
                f"    sel:\n        field|cased: '{value}'\n    condition: sel", f"cased {value}"
            )
            for value in values
        )
        collection = SigmaCollection.from_yaml(rules)
        safe = SigmaMatcher(collection, policy=SafePolicy)
        trusted = SigmaMatcher(collection, policy=TrustedPolicy)
        total = 0
        for text in texts:
            event = _make_event({"field": text}, raw=text)
            expected = [m.rule.name for m in safe.match(event)]
            assert [m.rule.name for m in trusted.match(event)] == expected, repr(text)
            total += len(expected)
        assert total > 10_000  # the values and texts are matching and not matching ones

    @pytest.mark.parametrize(
        "detection",
        [
            r"        CommandLine: '*\\AppData\\*\\Temp\\*.exe'",
            r"        CommandLine|contains: '\\AppData\\*\\Temp\\*.exe'",
            r"        - '\\AppData\\*\\Temp\\*.exe'",
        ],
        ids=["field", "contains", "keyword"],
    )
    def test_long_event_value(self, detection):
        import time

        from sigma.policy.profiles import TrustedPolicy

        rules = SigmaCollection.from_yaml(_rule(f"    sel:\n{detection}\n    condition: sel"))
        matcher = SigmaMatcher(rules, policy=TrustedPolicy)
        # The longest command line of Windows has 32,767 characters.
        value = "\\AppData\\" * 1800 + "\\Temp\\" * 2700
        start = time.perf_counter()
        assert matcher.match(_make_event({"CommandLine": value}, raw=value)) == []
        assert time.perf_counter() - start < 1.0  # it took 15 seconds with backtracking
        value += ".exe"
        assert len(matcher.match(_make_event({"CommandLine": value}, raw=value))) == 1


class TestCorrelationWithUntrustedEvents:
    BASE = _rule("    sel:\n        EventID: 4625\n    condition: sel", "failed_logon")

    @classmethod
    def _rules(cls, correlation_type="event_count", group_by="[User]", condition="gte: 2"):
        return SigmaCollection.from_yaml(cls.BASE + f"""---
title: Correlation
name: correlation
status: test
correlation:
    type: {correlation_type}
    rules: [failed_logon]
    group-by: {group_by}
    timespan: 5m
    condition:
        {condition}
""")

    @staticmethod
    def _logon(seconds=0, **data):
        return Event(
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds),
            logsource=EventLogSource(category="test", product="test"),
            data={"EventID": 4625, **data},
        )

    def test_default_limit_of_groups_per_event(self):
        matcher = SigmaMatcher(self._rules(group_by="[User, Source]"))
        assert matcher._correlation_matchers[0].max_groups_per_event == 1000
        users = [f"user{i}" for i in range(40)]
        matcher.match(self._logon(User=users, Source=[f"source{i}" for i in range(25)]))
        assert matcher.correlation_state_statistics == CorrelationStateStatistics(
            groups=1000, entries=1000
        )

    def test_groups_per_event_are_limited(self):
        matcher = SigmaMatcher(
            self._rules(group_by="[User, Source, Target]"), max_correlation_groups_per_event=10
        )
        values = [f"value{i}" for i in range(10_000)]  # 10**12 combinations
        with pytest.warns(RuntimeWarning, match="more than 10 groups of the correlation rule"):
            matches = matcher.match(self._logon(User=values, Source=values, Target=values))
        assert [m.rule.name for m in matches] == ["failed_logon"]
        with warnings.catch_warnings():
            warnings.simplefilter("error")  # only the first one causes a warning
            matches = matcher.match(self._logon(User=values, Source=values, Target=values))
        assert [m.rule.name for m in matches] == ["failed_logon"] + ["correlation"] * 10
        assert [m.group_values for m in matches[1:]] == [
            {"User": "value0", "Source": "value0", "Target": f"value{i}"} for i in range(10)
        ]
        assert matcher.correlation_state_statistics == CorrelationStateStatistics(
            groups=10, entries=20, truncated_matches=2
        )

    def test_event_with_many_groups_does_not_evict_other_groups(self):
        matcher = SigmaMatcher(
            self._rules(condition="gte: 3"),
            max_correlation_groups=100,
            max_correlation_groups_per_event=50,
        )
        assert matcher.match(self._logon(0, User="admin"))[1:] == []
        assert matcher.match(self._logon(1, User="admin"))[1:] == []
        with pytest.warns(RuntimeWarning, match="more than 50 groups"):
            matcher.match(self._logon(2, User=[f"user{i}" for i in range(1000)]))
        assert [m.rule.name for m in matcher.match(self._logon(3, User="admin"))] == [
            "failed_logon",
            "correlation",
        ]
        assert matcher.correlation_state_statistics.evicted_groups == 0

    def test_duplicate_values_are_one_group(self):
        matcher = SigmaMatcher(
            self._rules(group_by="[User, Source]"), max_correlation_groups_per_event=4
        )
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            matcher.match(self._logon(User=["a", "b", "a", "b"], Source=["x", "y", "x"]))
        assert matcher.correlation_state_statistics == CorrelationStateStatistics(
            groups=4, entries=4
        )

    def test_no_limit_of_groups_per_event(self):
        matcher = SigmaMatcher(
            self._rules(group_by="[User, Source]"), max_correlation_groups_per_event=None
        )
        values = [f"value{i}" for i in range(40)]
        matcher.match(self._logon(User=values, Source=values))
        assert matcher.correlation_state_statistics.groups == 1600
        assert matcher.correlation_state_statistics.truncated_matches == 0

    @pytest.mark.parametrize("limit", [0, -1, 1.5, True, "10"])
    def test_invalid_limit_of_groups_per_event(self, limit):
        with pytest.raises(SigmaConfigurationError, match="max_correlation_groups_per_event"):
            SigmaMatcher(self._rules(), max_correlation_groups_per_event=limit)

    def test_statistics_are_added(self):
        assert CorrelationStateStatistics(1, 2, 3, 4, 5, 6) + CorrelationStateStatistics(
            truncated_matches=1
        ) == CorrelationStateStatistics(1, 2, 3, 4, 5, 7)

    @pytest.mark.parametrize(
        "correlation_type", ["value_sum", "value_avg", "value_median", "value_percentile"]
    )
    @pytest.mark.parametrize(
        "value",
        ["nan", "NaN", "inf", "-inf", "-Infinity", float("nan"), float("-inf"), 10**400, "1_0"],
        ids=repr,
    )
    def test_value_that_is_not_a_finite_number_is_skipped(self, correlation_type, value):
        rules = self._rules(correlation_type, condition="gt: 100\n        field: Bytes")
        matcher = SigmaMatcher(rules)
        matcher.match(self._logon(0, User="admin", Bytes=value))
        matches = matcher.match(self._logon(1, User="admin", Bytes=[value, "500", 500]))
        assert [m.rule.name for m in matches] == ["failed_logon", "correlation"]

    def test_only_values_that_are_not_finite_numbers(self):
        rules = self._rules("value_sum", condition="lt: 100\n        field: Bytes")
        matcher = SigmaMatcher(rules)
        matches = matcher.match(self._logon(User="admin", Bytes=["nan", "-inf", "many"]))
        assert [m.rule.name for m in matches] == ["failed_logon"]

    CHAINED = """---
title: Chained correlation
name: chained
status: test
correlation:
    type: event_count
    rules: [REFERENCE]
    timespan: 5m
    condition:
        gte: 1
"""

    @pytest.mark.parametrize(
        "reference,chained",
        [
            ("correlation", CHAINED),
            ("0e95725d-7320-415d-80f7-004da920fc11", CHAINED),
            (
                "correlation",
                CHAINED.replace("event_count", "temporal")
                .replace("gte: 1", "correlation and failed_logon")
                .replace("    rules: [REFERENCE]\n", ""),
            ),
        ],
        ids=["name", "id", "extended_condition"],
    )
    def test_correlation_of_correlation_is_not_supported(self, reference, chained):
        from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

        rules = self.BASE + f"""---
title: Correlation
name: correlation
id: 0e95725d-7320-415d-80f7-004da920fc11
status: test
correlation:
    type: event_count
    rules: [failed_logon]
    timespan: 5m
    condition:
        gte: 2
""" + chained.replace("REFERENCE", reference)
        with pytest.raises(
            SigmaFeatureNotSupportedByBackendError,
            match=f"correlation rule 'chained' references the correlation rule '{reference}'",
        ):
            SigmaMatcher(SigmaCollection.from_yaml(rules))

        matcher = SigmaMatcher(SigmaCollection.from_yaml(rules), collect_errors=True)
        assert [(e.rule.name, e.phase) for e in matcher.errors] == [("chained", "compile")]
        assert isinstance(matcher.errors[0].error, SigmaFeatureNotSupportedByBackendError)
        matcher.match(self._logon(0))
        assert [m.rule.name for m in matcher.match(self._logon(1))] == [
            "failed_logon",
            "correlation",
        ]


class TestCorrelationTimestampsAreNotTrusted:
    """The timestamp of an event can't remove the correlation state that later events need."""

    NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    FUTURE = datetime(9999, 1, 1, tzinfo=timezone.utc)
    _rules = TestCorrelationWithUntrustedEvents._rules

    @classmethod
    def _matcher(cls, condition="gte: 3", **kwargs):
        kwargs.setdefault("clock", lambda: cls.NOW)
        return SigmaMatcher(cls._rules(condition=condition), **kwargs)

    @staticmethod
    def _logon(timestamp, user="admin"):
        return Event(
            timestamp=timestamp,
            logsource=EventLogSource(category="test", product="test"),
            data={"EventID": 4625, "User": user},
        )

    @staticmethod
    def _names(matches):
        return [m.rule.name for m in matches]

    def test_defaults(self):
        matcher = SigmaMatcher(self._rules())
        correlation = matcher._correlation_matchers[0]
        assert correlation.max_timestamp_ahead == timedelta(minutes=5)
        assert correlation.clock is None
        # A correlation matcher that is used on its own trusts the timestamps as before.
        from sigma.matching import SigmaCorrelationRuleMatcher

        assert SigmaCorrelationRuleMatcher(correlation.rule).max_timestamp_ahead is None

    def test_default_clock_is_the_system_time(self):
        matcher = SigmaMatcher(self._rules(condition="gte: 3"))
        now = datetime.now(timezone.utc)
        matcher.match(self._logon(now - timedelta(seconds=2)))
        matcher.match(self._logon(now - timedelta(seconds=1)))
        with pytest.warns(RuntimeWarning, match="after the current time"):
            matcher.match(self._logon(self.FUTURE))
        assert self._names(matcher.match(self._logon(now))) == ["failed_logon", "correlation"]

    def test_future_timestamp_does_not_remove_entries(self):
        matcher = self._matcher()
        matcher.match(self._logon(self.NOW - timedelta(seconds=20)))
        matcher.match(self._logon(self.NOW - timedelta(seconds=10)))
        with pytest.warns(
            RuntimeWarning,
            match="The correlation rule 'correlation' received a match with the timestamp "
            "9999-01-01 00:00:00\\+00:00, which is more than 0:05:00 after the current time",
        ) as record:
            assert self._names(matcher.match(self._logon(self.FUTURE))) == ["failed_logon"]
        assert record[0].filename == __file__
        matches = matcher.match(self._logon(self.NOW))
        assert self._names(matches) == ["failed_logon", "correlation"]
        assert [e.timestamp for e in matches[1].events] == [
            self.NOW - timedelta(seconds=20),
            self.NOW - timedelta(seconds=10),
            self.NOW,
        ]
        assert matcher.correlation_state_statistics == CorrelationStateStatistics(
            groups=1, entries=4, future_matches=1
        )

    def test_trusted_timestamps_remove_entries(self):
        matcher = self._matcher(max_timestamp_ahead=None)
        matcher.match(self._logon(self.NOW - timedelta(seconds=20)))
        matcher.match(self._logon(self.NOW - timedelta(seconds=10)))
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            matcher.match(self._logon(self.FUTURE))
        assert self._names(matcher.match(self._logon(self.NOW))) == ["failed_logon"]
        assert matcher.correlation_state_statistics == CorrelationStateStatistics(
            groups=1, entries=2
        )

    def test_many_future_timestamps(self):
        # 90 events in 90 seconds, each third one with a timestamp in the future.
        matcher = self._matcher(condition="gte: 10")
        fired = 0
        with pytest.warns(RuntimeWarning):
            for i in range(90):
                timestamp = self.NOW - timedelta(seconds=90 - i)
                if i % 3 == 2:
                    timestamp += timedelta(days=1000 + i)
                fired += "correlation" in self._names(matcher.match(self._logon(timestamp)))
        assert fired == 51  # the events without future timestamp from the tenth one on
        assert matcher.correlation_state_statistics.future_matches == 30

    def test_only_first_future_timestamp_warns(self):
        matcher = self._matcher()
        with pytest.warns(RuntimeWarning):
            matcher.match(self._logon(self.FUTURE))
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            matcher.match(self._logon(self.FUTURE))
        assert matcher.correlation_state_statistics.future_matches == 2

    def test_future_match_is_evaluated_in_its_own_window(self):
        matcher = self._matcher(condition="gte: 2")
        matcher.match(self._logon(self.NOW))
        future = self.NOW + timedelta(days=1)
        with pytest.warns(RuntimeWarning):
            # The entry of the current time is kept, but it isn't in the window of this match.
            assert self._names(matcher.match(self._logon(future))) == ["failed_logon"]
        matches = matcher.match(self._logon(future + timedelta(seconds=1)))
        assert self._names(matches) == ["failed_logon", "correlation"]
        assert [e.timestamp for e in matches[1].events] == [future, future + timedelta(seconds=1)]
        assert matcher.correlation_state_statistics.entries == 3

    def test_timestamp_within_tolerance(self):
        matcher = self._matcher()
        matcher.match(self._logon(self.NOW - timedelta(minutes=4)))
        matcher.match(self._logon(self.NOW - timedelta(minutes=4)))
        with warnings.catch_warnings():
            warnings.simplefilter("error")  # 4 minutes ahead are tolerated without warning
            ahead = matcher.match(self._logon(self.NOW + timedelta(minutes=4)))
        # The entries are too old for the window of this match, but they are not removed.
        assert self._names(ahead) == ["failed_logon"]
        assert self._names(matcher.match(self._logon(self.NOW))) == ["failed_logon", "correlation"]
        assert matcher.correlation_state_statistics == CorrelationStateStatistics(
            groups=1, entries=4
        )

    def test_tolerance_of_zero(self):
        matcher = self._matcher(max_timestamp_ahead=timedelta(0))
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            matcher.match(self._logon(self.NOW))
        with pytest.warns(RuntimeWarning, match="more than 0:00:00 after the current time"):
            matcher.match(self._logon(self.NOW + timedelta(microseconds=1)))

    def test_entries_expire_when_the_clock_advances(self):
        now = [self.NOW]
        matcher = self._matcher(clock=lambda: now[0])
        matcher.match(self._logon(self.NOW))
        matcher.match(self._logon(self.NOW))
        now[0] += timedelta(minutes=6)
        assert self._names(matcher.match(self._logon(now[0]))) == ["failed_logon"]
        assert matcher.correlation_state_statistics.entries == 1

    def test_events_before_the_current_time_are_not_affected(self):
        # Recorded events: the timestamps of the events decide, like without a clock.
        results = []
        for kwargs in ({}, {"max_timestamp_ahead": None}):
            matcher = self._matcher(clock=lambda: self.FUTURE, **kwargs)
            results.append(
                [
                    self._names(matcher.match(self._logon(self.NOW + timedelta(minutes=minutes))))
                    for minutes in (0, 1, 2, 10, 11, 3, 12, 30)
                ]
            )
            assert matcher.correlation_state_statistics.future_matches == 0
        assert results[0] == results[1]
        assert results[0][2] == results[0][6] == ["failed_logon", "correlation"]
        assert results[0][5] == ["failed_logon"]

    def test_clock_without_time_zone_is_utc(self):
        matcher = self._matcher(clock=lambda: self.NOW.replace(tzinfo=None))
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            matcher.match(self._logon(self.NOW + timedelta(minutes=5)))
        with pytest.warns(RuntimeWarning):
            matcher.match(self._logon((self.NOW + timedelta(minutes=6)).replace(tzinfo=None)))

    def test_future_timestamp_does_not_expire_other_groups(self):
        # A new group with a future timestamp must not make the other groups look expired.
        results = {}
        for trusted in (False, True):
            kwargs = {"max_timestamp_ahead": None} if trusted else {}
            matcher = self._matcher(max_correlation_groups=2, **kwargs)
            matcher.match(self._logon(self.NOW, "a"))
            matcher.match(self._logon(self.NOW, "b"))
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                matcher.match(self._logon(self.FUTURE, "c"))
            results[trusted] = matcher.correlation_state_statistics.evicted_live_groups
        assert results == {False: 1, True: 0}

    @pytest.mark.parametrize("value", [timedelta(seconds=-1), 300, "5m", True])
    def test_invalid_tolerance(self, value):
        with pytest.raises(SigmaConfigurationError, match="max_timestamp_ahead"):
            self._matcher(max_timestamp_ahead=value)
        if isinstance(value, timedelta):
            from sigma.matching import SigmaCorrelationRuleMatcher

            rule = self._rules().rules[1]
            with pytest.raises(SigmaConfigurationError, match="max_timestamp_ahead"):
                SigmaCorrelationRuleMatcher(rule, max_timestamp_ahead=value)


class TestCorrelationStateBudget:
    """The correlation state of all groups and rules together is limited."""

    T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    _logon = staticmethod(TestCorrelationWithUntrustedEvents._logon)

    RULES = (
        _rule("    sel:\n        EventID: 4625\n    condition: sel", "failed_logon")
        + "---"
        + _rule("    sel:\n        EventID: 4740\n    condition: sel", "lockout")
        + """---
title: Many failed logons
name: many_logons
status: test
correlation:
    type: event_count
    rules: [failed_logon]
    group-by: [User]
    timespan: TIMESPAN
    condition:
        gte: 3
---
title: Many lockouts
name: many_lockouts
status: test
correlation:
    type: event_count
    rules: [lockout]
    group-by: [User]
    timespan: TIMESPAN
    condition:
        gte: 3
"""
    )

    @classmethod
    def _matcher(cls, timespan="5m", **kwargs):
        return SigmaMatcher(
            SigmaCollection.from_yaml(cls.RULES.replace("TIMESPAN", timespan)), **kwargs
        )

    @staticmethod
    def _entries(matcher):
        """Number of entries per correlation rule, counted in the state itself."""
        return {
            cm.rule.name: sum(len(group.entries) for group in cm._state._state.values())
            for cm in matcher._correlation_matchers
        }

    def test_default_limit(self):
        matcher = self._matcher()
        assert matcher._correlation_budget.max_entries == 1_000_000
        assert all(
            cm._state._budget is matcher._correlation_budget for cm in matcher._correlation_matchers
        )

    def test_no_limit(self):
        matcher = self._matcher(max_correlation_entries=None)
        for i in range(300):
            matcher.match(self._logon(i, User=f"user{i}"))
        assert matcher.correlation_state_statistics == CorrelationStateStatistics(
            groups=300, entries=300
        )

    def test_entries_of_all_rules_are_limited(self):
        matcher = self._matcher(max_correlation_entries=100)
        with pytest.warns(
            RuntimeWarning,
            match="Correlation state exceeded 100 entries in all groups and rules, 1 groups "
            "with entries in the time window were removed",
        ) as record:
            for i in range(250):
                matcher.match(self._logon(i / 10, User=f"user{i}", EventID=(4625, 4740)[i % 2]))
                assert matcher.correlation_state_statistics.entries <= 100
        assert record[0].filename == __file__
        statistics = matcher.correlation_state_statistics
        # Groups are removed until the state is one entry (1 %) below the limit.
        assert 99 <= statistics.entries <= 100
        assert statistics.groups == statistics.entries
        assert (
            statistics.evicted_groups == statistics.evicted_live_groups == 250 - statistics.groups
        )
        assert sum(self._entries(matcher).values()) == statistics.entries
        assert matcher._correlation_budget.entries == statistics.entries

    def test_groups_are_removed_from_the_rule_with_the_most_entries(self):
        matcher = self._matcher(max_correlation_entries=100)
        matcher.match(self._logon(0, User="admin", EventID=4740))
        matcher.match(self._logon(1, User="admin", EventID=4740))
        with pytest.warns(RuntimeWarning):
            for i in range(1000):
                matcher.match(self._logon(2 + i / 10, User=f"user{i}"))
        assert self._entries(matcher) == {"many_logons": 98, "many_lockouts": 2}
        matches = matcher.match(self._logon(200, User="admin", EventID=4740))
        assert [m.rule.name for m in matches] == ["lockout", "many_lockouts"]

    def test_expired_groups_are_removed_first(self):
        matcher = self._matcher(max_correlation_entries=100)
        for i in range(100):
            matcher.match(self._logon(i / 10, User=f"old{i}"))
        with warnings.catch_warnings():
            warnings.simplefilter("error")  # no groups with entries in the time window
            matcher.match(self._logon(3600, User="new"))
        statistics = matcher.correlation_state_statistics
        assert (statistics.entries, statistics.evicted_groups) == (99, 2)
        assert statistics.evicted_live_groups == 0

    def test_group_of_the_match_is_kept(self):
        matcher = self._matcher(max_correlation_entries=3)
        fired = []
        with pytest.warns(RuntimeWarning, match="exceeded 3 entries per group"):
            for i in range(6):
                matches = matcher.match(self._logon(i, User="admin"))
                fired.append("many_logons" in [m.rule.name for m in matches])
        assert fired == [False, False, True, True, True, True]
        statistics = matcher.correlation_state_statistics
        assert (statistics.groups, statistics.entries) == (1, 3)
        assert (statistics.evicted_entries, statistics.evicted_groups) == (3, 0)

    def test_limit_below_entries_per_group(self):
        matcher = self._matcher(max_correlation_entries=50, max_correlation_state=10_000)
        assert [cm._state.max_entries for cm in matcher._correlation_matchers] == [50, 50]
        matcher = self._matcher(max_correlation_entries=50, max_correlation_state=10)
        assert [cm._state.max_entries for cm in matcher._correlation_matchers] == [10, 10]

    def test_rule_that_needs_more_entries_than_the_limit(self):
        with pytest.raises(
            SigmaConfigurationError,
            match="Correlation rule 'many_logons' .* needs a state of at least 3 entries per "
            "group to evaluate its condition, but the limit max_correlation_entries is 2",
        ):
            self._matcher(max_correlation_entries=2)
        matcher = self._matcher(max_correlation_entries=2, collect_errors=True)
        assert [(e.rule.name, e.phase) for e in matcher.errors] == [
            ("many_logons", "compile"),
            ("many_lockouts", "compile"),
        ]

    @pytest.mark.parametrize("limit", [0, -1, 1.5, True, "10"])
    def test_invalid_limit(self, limit):
        with pytest.raises(SigmaConfigurationError, match="max_correlation_entries"):
            self._matcher(max_correlation_entries=limit)

    def test_entry_counters_match_the_state(self):
        import random

        rng = random.Random(7)
        now = [self.T0]
        matcher = self._matcher(
            timespan="1m",
            max_correlation_entries=300,
            max_correlation_state=20,
            max_correlation_groups=40,
            clock=lambda: now[0],
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for i in range(5000):
                now[0] = self.T0 + timedelta(seconds=i / 5)
                offset = rng.choice([0, 0, 0, -5, -90, 30, 100_000])
                user = f"user{rng.randrange(60)}" if rng.random() < 0.8 else ["a", "b", "c", "d"]
                event = self._logon(i / 5 + offset, User=user, EventID=rng.choice([4625, 4740]))
                matcher.match(event)
                if i % 500 == 499:
                    assert matcher.expire_correlation_state() >= 0
                if i % 50 == 0:
                    entries = self._entries(matcher)
                    assert entries == {
                        cm.rule.name: cm._state.entries for cm in matcher._correlation_matchers
                    }
                    assert matcher._correlation_budget.entries == sum(entries.values()) <= 300
                    assert matcher.correlation_state_statistics.entries == sum(entries.values())
        statistics = matcher.correlation_state_statistics
        assert (
            statistics.evicted_entries and statistics.evicted_groups and statistics.future_matches
        )

    def test_expire_correlation_state(self):
        now = [self.T0 + timedelta(minutes=9)]
        matcher = self._matcher(clock=lambda: now[0])
        for i in range(10):
            matcher.match(self._logon(i * 60, User=f"user{i}"))  # T0 to T0 + 9 minutes
            matcher.match(self._logon(i * 60, User="admin", EventID=4740))
        # The last lockout removed the lockouts before its time window from its group.
        assert self._entries(matcher) == {"many_logons": 10, "many_lockouts": 6}
        now[0] = self.T0 + timedelta(minutes=10)
        # Entries before T0 + 5 minutes are outside of the time window of 5 minutes.
        assert matcher.expire_correlation_state() == 6
        assert matcher.correlation_state_statistics == CorrelationStateStatistics(
            groups=6, entries=10
        )
        assert matcher.expire_correlation_state() == 0
        assert matcher.expire_correlation_state(self.T0 + timedelta(minutes=13)) == 6
        assert self._entries(matcher) == {"many_logons": 2, "many_lockouts": 2}
        naive = (self.T0 + timedelta(days=1)).replace(tzinfo=None)
        assert matcher.expire_correlation_state(naive) == 4
        assert matcher.correlation_state_statistics == CorrelationStateStatistics()
        assert matcher._correlation_budget.entries == 0

    def test_expire_uses_the_system_time_by_default(self):
        matcher = self._matcher()
        matcher.match(self._logon(0, User="admin"))
        matcher.match(Event(datetime.now(timezone.utc), self._logon().logsource, {"EventID": 4740}))
        assert matcher.expire_correlation_state() == 1
        assert self._entries(matcher) == {"many_logons": 0, "many_lockouts": 1}

    def test_raw_log_copy_is_not_kept_in_the_state(self):
        rules = _rule("    keywords:\n        - failed\n    condition: keywords", "failed") + """---
title: Correlation
name: correlation
status: test
correlation:
    type: event_count
    rules: [failed]
    timespan: 5m
    condition:
        gte: 2
"""
        matcher = SigmaMatcher(SigmaCollection.from_yaml(rules))
        events = [self._logon(i, Message="Logon failed") for i in range(2)]
        assert [m.rule.name for m in matcher.match(events[0])] == ["failed"]
        assert [m.rule.name for m in matcher.match(events[1])] == ["failed", "correlation"]
        assert [event._raw_cache for event in events] == [None, None]
        assert "Logon failed" in events[0].get_raw()
        # An event that isn't kept in the correlation state keeps its raw log.
        other = self._logon(Message="nothing")
        assert matcher.match(other) == []
        assert other._raw_cache is not None


class TestRegexSizePerRule:
    """The total size of the regular expressions of a rule is limited."""

    LARGE = "[ab]*a" + "[ab]{1000}" * 11 + "c"  # about 11,000 instructions
    _load = staticmethod(TestRegexEngineLimits._load)

    @staticmethod
    def _collection(detection):
        return SigmaCollection.from_yaml(_rule(detection + "    condition: sel"))

    @staticmethod
    def _event(**data):
        return Event(
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            logsource=EventLogSource(category="test", product="test"),
            data=data,
        )

    def test_default_limit(self, simple_collection):
        from sigma.matching.compiler import MatchCompiler

        assert SigmaMatcher(simple_collection)._compiler.max_regex_size_per_rule == 10_000
        assert MatchCompiler().max_regex_size_per_rule is None

    @pytest.mark.parametrize(
        "detection",
        [
            f"    sel:\n        CommandLine|re: '{LARGE}'\n",
            f"    sel:\n        '|re': '{LARGE}'\n",
            f"    sel:\n        CommandLine: '*a{'?' * 1500}c'\n",
            f"    sel:\n        - 'a{'?' * 1500}c'\n",
            f"    sel:\n        CommandLine: '{'*a' * 1300}'\n",
            "    sel:\n        CommandLine|re:\n"
            + "".join(f"            - '[ab]*a[ab]{{{500 + i}}}c'\n" for i in range(20)),
        ],
        ids=["field_re", "keyword_re", "field_single", "keyword_single", "field_multi", "list"],
    )
    def test_rule_over_limit(self, tmp_path, detection):
        from sigma.exceptions import SigmaRegularExpressionError, SigmaRuleLocation

        collection, path = self._load(tmp_path, detection)
        with pytest.raises(
            SigmaRegularExpressionError,
            match="The regular expressions and wildcard strings of the rule have a total size "
            "of [0-9]{5} instructions, more than the limit of 10000 "
            "\\(max_regex_size_per_rule\\)",
        ) as excinfo:
            SigmaMatcher(collection)
        assert excinfo.value.source == SigmaRuleLocation(path)

        matcher = SigmaMatcher(collection, collect_errors=True)
        assert [(e.rule.name, e.phase) for e in matcher.errors] == [("test", "compile")]
        assert matcher.rule_matchers == []

        assert len(SigmaMatcher(collection, max_regex_size_per_rule=None).rule_matchers) == 1
        assert len(SigmaMatcher(collection, max_regex_size_per_rule=100_000).rule_matchers) == 1

    def test_limit_applies_to_each_rule(self):
        detection = "    sel:\n        CommandLine|re: '[ab]*a[ab]{NUMBER}c'\n    condition: sel"
        rules = "---".join(
            _rule(detection.replace("NUMBER", str(900 + i)), f"rule{i}") for i in range(20)
        )
        matcher = SigmaMatcher(SigmaCollection.from_yaml(rules), max_regex_size_per_rule=2000)
        assert len(matcher.rule_matchers) == 20

    def test_strings_with_fixed_text_are_not_counted(self):
        # A list of many values is fast to match, although its patterns are large in total.
        values = "".join(f"            - 'value number {i} of the list'\n" for i in range(500))
        detection = (
            f"    sel:\n        A|contains:\n{values}        B|startswith:\n{values}"
            f"        C|endswith:\n{values}        D:\n{values}"
        )
        keywords = "    sel:\n" + values.replace("- '", "- '*").replace("list'", "list*'")
        value = "value number 7 of the list"
        event = self._event(A=f"a {value}.", B=f"{value}.", C=f"a {value}", D=value)
        other = self._event(A=f"a {value}.", B=f"{value}.", C=f"a {value}", D=f"{value}s")
        for rule, other_matches in ((detection, []), (keywords, ["test"])):
            matcher = SigmaMatcher(self._collection(rule), max_regex_size_per_rule=1)
            assert [m.rule.name for m in matcher.match(event)] == ["test"]
            assert [m.rule.name for m in matcher.match(other)] == other_matches

    @pytest.mark.parametrize(
        "value", ["a?c", "a*c", "*a*c", "a*c*", "*a?", "?"], ids=lambda value: value
    )
    def test_strings_with_other_wildcards_are_counted(self, value):
        from sigma.exceptions import SigmaRegularExpressionError

        for detection in (f"    sel:\n        A: '{value}'\n", f"    sel:\n        - '{value}'\n"):
            with pytest.raises(SigmaRegularExpressionError, match="more than the limit of 1 "):
                SigmaMatcher(self._collection(detection), max_regex_size_per_rule=1)
            assert SigmaMatcher(self._collection(detection), max_regex_size_per_rule=100)

    def test_repeated_pattern_counts_once(self):
        from sigma.exceptions import SigmaRegularExpressionError

        pattern = "[ab]*a[ab]{500}c"
        repeated = (
            f"    sel:\n        A|re: '{pattern}'\n        B|re: '{pattern}'\n"
            f"    other:\n        A|re: '{pattern}'\n"
        )
        different = repeated.replace("B|re: '[ab]", "B|re: '[ac]")
        assert SigmaMatcher(self._collection(repeated), max_regex_size_per_rule=600)
        with pytest.raises(SigmaRegularExpressionError, match="more than the limit of 600 "):
            SigmaMatcher(self._collection(different), max_regex_size_per_rule=600)

    def test_engine_without_program_size_is_not_limited(self):
        from sigma.policy.profiles import TrustedPolicy

        collection = self._collection(f"    sel:\n        CommandLine|re: '{self.LARGE}'\n")
        matcher = SigmaMatcher(collection, policy=TrustedPolicy, max_regex_size_per_rule=1)
        assert len(matcher.rule_matchers) == 1

    def test_compiler_limit(self):
        from sigma.exceptions import SigmaRegularExpressionError
        from sigma.matching.compiler import MatchCompiler

        rule = self._collection("    sel:\n        A|re: '[ab]{100}'\n").rules[0]
        assert MatchCompiler().compile_rule(rule)({"A": "ab" * 50}, None)
        assert MatchCompiler(max_regex_size_per_rule=1000).compile_rule(rule)
        with pytest.raises(SigmaRegularExpressionError, match="max_regex_size_per_rule"):
            MatchCompiler(max_regex_size_per_rule=50).compile_rule(rule)

    @pytest.mark.parametrize("limit", [0, -1, 1.5, True, "10"])
    def test_invalid_limit(self, simple_collection, limit):
        with pytest.raises(SigmaConfigurationError, match="max_regex_size_per_rule"):
            SigmaMatcher(simple_collection, max_regex_size_per_rule=limit)


class TestRuleTiming:
    """The time spent evaluating each rule can be measured."""

    _rules = TestCorrelationWithUntrustedEvents._rules
    _logon = staticmethod(TestCorrelationWithUntrustedEvents._logon)

    def test_not_measured_by_default(self):
        matcher = SigmaMatcher(self._rules())
        matcher.match(self._logon(User="admin"))
        assert matcher.rule_timings == []

    def test_rule_timings(self):
        from sigma.matching import SigmaRuleTiming

        other = _rule("    sel:\n        EventID: 1\n    condition: sel", "other")
        unused = other.replace("name: other", "name: unused").replace(
            "category: test", "category: x"
        )
        rules = self._rules()
        for rule in SigmaCollection.from_yaml(other + "---" + unused).rules:
            rules.rules.append(rule)
        matcher = SigmaMatcher(rules, rule_timing=True)
        assert matcher.rule_timings == []
        for i in range(3):
            matcher.match(self._logon(i, User="admin"))
        matcher.match(self._logon(3, EventID=1))
        timings = {timing.rule.name: timing for timing in matcher.rule_timings}
        # The correlation rule is evaluated for each match of its rule, rules for other log
        # sources are not evaluated.
        assert {name: timing.evaluations for name, timing in timings.items()} == {
            "failed_logon": 4,
            "other": 4,
            "correlation": 3,
        }
        for timing in timings.values():
            assert isinstance(timing, SigmaRuleTiming)
            assert 0 <= timing.max_seconds <= timing.total_seconds < 1
            assert timing.total_seconds > 0
        totals = [timing.total_seconds for timing in matcher.rule_timings]
        assert totals == sorted(totals, reverse=True)

    def test_slow_rule_is_first(self):
        slow = _rule("    sel:\n        User|re: '[ab]*a[ab]{300}c'\n    condition: sel", "slow")
        fast = _rule("    sel:\n        User: admin\n    condition: sel", "fast")
        matcher = SigmaMatcher(SigmaCollection.from_yaml(fast + "---" + slow), rule_timing=True)
        matcher.match(self._logon(User="ab" * 2000))
        assert [timing.rule.name for timing in matcher.rule_timings] == ["slow", "fast"]

    def test_failed_evaluation_is_measured(self):
        matcher = SigmaMatcher(self._rules(), rule_timing=True, collect_errors=True)

        def fail(event):
            raise TypeError("failed")

        matcher.rule_matchers[0].matches = fail
        assert matcher.match(self._logon(User="admin")) == []
        assert [(t.rule.name, t.evaluations) for t in matcher.rule_timings] == [("failed_logon", 1)]
        assert len(matcher.errors) == 1
