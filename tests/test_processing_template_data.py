"""Tests for the conversion of template variables into plain data."""

import datetime
from collections import defaultdict
from enum import IntEnum
from uuid import UUID

import pytest

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaRuleLocation
from sigma.policy import SigmaPolicy
from sigma.policy.regex_engine import RE2RegexEngine
from sigma.processing.pipeline import ProcessingPipeline
from sigma.processing.postprocessing import (
    QuerySimpleTemplateTransformation,
    QueryTemplateTransformation,
)
from sigma.processing.template_data import TemplateString, to_template_data
from sigma.rule import SigmaRule

PLAIN_TYPES = {
    type(None),
    bool,
    int,
    float,
    str,
    datetime.date,
    UUID,
}


def assert_plain(value):
    """Check recursively that the value consists only of plain data types."""
    if type(value) is TemplateString:
        for attribute in vars(value).values():
            assert_plain(attribute)
    elif type(value) is dict:
        for k, v in value.items():
            assert_plain(k)
            assert_plain(v)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            assert_plain(item)
    else:
        assert type(value) in PLAIN_TYPES


@pytest.fixture
def rules(tmp_path):
    (tmp_path / "rules.yml").write_text("""
title: Test
id: 5013332f-8a70-4e04-bcc1-06a98a2cca2e
name: test_rule
status: test
level: high
date: 2026-02-03
author: Me
tags:
    - attack.t1059
related:
    - id: 08fbc97d-0a2f-491c-ae21-8ffcfd3174e9
      type: derived
references:
    - https://example.com
fields:
    - fieldA
falsepositives:
    - Unknown
custom:
    nested: [1, 2]
logsource:
    category: test
    product: windows
    custom: value
detection:
    sel:
        fieldA|contains: value
        num|gte: 5
        dash|windash: -a
        re|re: a.*b
        ip|cidr: 192.168.0.0/16
        ref|fieldref: other
        empty: null
    keywords:
        - one
        - two
    condition: sel and keywords
---
title: Correlation
name: corr
level: low
correlation:
    type: value_count
    rules:
        - test_rule
    group-by:
        - user
    timespan: 5m
    aliases:
        user:
            test_rule: fieldA
    condition:
        gte: 10
        field: fieldB
---
title: Nested correlation
correlation:
    type: temporal
    rules:
        - corr
    timespan: 1h
    condition: corr
""")
    return SigmaCollection.load_ruleset([tmp_path])


def rule_by_title(rules, title):
    return next(rule for rule in rules if rule.title == title)


def render(template, rule, pipeline=None):
    transformation = QueryTemplateTransformation(template)
    transformation.set_pipeline(pipeline or ProcessingPipeline())
    return transformation.apply(rule, "query")


def test_rule_data(rules, tmp_path):
    data = to_template_data(rule_by_title(rules, "Test"))
    assert_plain(data)
    assert data["title"] == "Test"
    assert data["id"] == UUID("5013332f-8a70-4e04-bcc1-06a98a2cca2e")
    assert data["date"] == datetime.date(2026, 2, 3)
    assert data["level"] == "high"
    assert data["custom_attributes"] == {"custom": {"nested": [1, 2]}}
    assert data["logsource"] == {
        "category": "test",
        "product": "windows",
        "service": None,
        "definition": None,
        "custom_attributes": {"custom": "value"},
    }
    assert data["related"] == {
        "related": [{"id": UUID("08fbc97d-0a2f-491c-ae21-8ffcfd3174e9"), "type": "derived"}]
    }
    assert data["detection"]["condition"] == ["sel and keywords"]
    sel = data["detection"]["detections"]["sel"]
    assert sel["item_linking"] == "and"
    items = {item["field"]: item for item in sel["detection_items"]}
    assert items["fieldA"] == {
        "field": "fieldA",
        "modifiers": ["contains"],
        "value": ["*value*"],
        "value_linking": "or",
        "negated": False,
    }
    assert items["num"]["value"] == [5]
    assert "-a" in items["dash"]["value"][0]
    assert items["re"]["value"] == ["a.*b"]
    assert items["ip"]["value"] == ["192.168.0.0/16"]
    assert items["ref"]["value"] == ["other"]
    assert items["empty"]["value"] == [None]
    assert "policy" not in data


def test_rule_data_covers_rule_attributes(rules):
    """New attributes of rules must be added to the template data or excluded deliberately."""
    for rule in rules:
        public = {name for name in type(rule).__dataclass_fields__ if not name.startswith("_")}
        assert public - to_template_data(rule).keys() == {"policy"}


def test_correlation_rule_data(rules):
    data = to_template_data(rule_by_title(rules, "Correlation"))
    assert_plain(data)
    assert data["type"] == "value_count"
    assert data["type"].name == "VALUE_COUNT"
    assert data["group_by"] == ["user"]
    assert data["timespan"] == {"spec": "5m", "seconds": 300, "count": 5, "unit": "m"}
    assert data["aliases"] == {"user": {"test_rule": "fieldA"}}
    assert data["condition"] == {
        "op": "gte",
        "count": 10,
        "fieldref": "fieldB",
        "percentile": None,
    }
    assert data["rules"][0]["reference"] == "test_rule"
    assert data["rules"][0]["rule"]["title"] == "Test"


def test_correlation_rule_data_does_not_follow_nested_references(rules):
    data = to_template_data(rule_by_title(rules, "Nested correlation"))
    assert_plain(data)
    assert data["condition"] == {"expression": "corr"}
    assert data["rules"][0]["rule"]["title"] == "Correlation"
    assert "rules" not in data["rules"][0]["rule"]


def test_rule_with_collected_errors():
    rule = SigmaRule.from_dict(
        {"title": "Test", "level": "invalid", "related": "invalid", "status": ["invalid"]},
        collect_errors=True,
    )
    data = to_template_data(rule)
    assert_plain(data)
    assert data["level"] == "invalid"
    assert len(data["errors"]) == len(rule.errors) > 0


def test_pipeline_data():
    pipeline = ProcessingPipeline.from_dict(
        {
            "name": "test",
            "priority": 10,
            "vars": {"index": "main"},
            "transformations": [
                {"id": "map", "type": "field_name_mapping", "mapping": {"fieldA": ["a", "b"]}},
                {"id": "state", "type": "set_state", "key": "k", "val": {"x": [1]}},
            ],
            "postprocessing": [{"type": "template", "template": "{{ query }}"}],
            "finalizers": [{"type": "concat"}],
        },
        policy=SigmaPolicy(regex_engine=RE2RegexEngine(), allow_jinja_templates=True),
    )
    pipeline.apply(SigmaRule.from_yaml("""
title: Test
logsource:
    category: test
detection:
    sel:
        fieldA: value
    condition: sel
"""))
    data = to_template_data(pipeline)
    assert_plain(data)
    assert data == {
        "name": "test",
        "priority": 10,
        "allowed_backends": frozenset(),
        "vars": {"index": "main"},
        "state": {"k": {"x": [1]}},
        "applied": [True, True],
        "applied_ids": {"map", "state"},
        "field_name_applied_ids": {},
        "field_mappings": {"fieldA": {"a", "b"}},
    }


class Number(IntEnum):
    ONE = 1


class Text(str):
    def method(self):
        raise AssertionError("must not be called")


class Opaque:
    attribute = "secret"

    def __str__(self):
        return "opaque"


class StrReturnsSubclass:
    def __str__(self):
        return Text("text")


def test_unknown_objects_become_strings():
    data = to_template_data(
        {
            "object": Opaque(),
            "nested": [(Opaque(), {Opaque()})],
            "function": len,
            "text": Text("text"),
            "str_returns_subclass": StrReturnsSubclass(),
            "enum": Number.ONE,
            "defaultdict": defaultdict(list, {"k": [Opaque()]}),
        }
    )
    assert_plain(data)
    assert data["object"] == "opaque"
    assert data["nested"] == [("opaque", {"opaque"})]
    assert type(data["text"]) is str
    assert type(data["str_returns_subclass"]) is str
    assert data["enum"].name == "ONE"
    assert data["enum"].value == 1
    assert data["defaultdict"] == {"k": ["opaque"]}


def test_shared_and_recursive_containers():
    shared = [1]
    value = {"a": shared, "b": shared}
    value["self"] = value
    data = to_template_data(value)
    assert data is not value
    assert data["a"] is data["b"] is not shared
    assert data["self"] is data


def test_shared_containers_are_not_expanded():
    value = ["x"]
    for _ in range(100):
        value = [value, value]
    data = to_template_data(value)  # would never finish if each reference was copied
    assert data[0] is data[1]


def test_rule_location_data(tmp_path):
    path = tmp_path / "rule.yml"
    data = to_template_data(SigmaRuleLocation(path, 5))
    assert_plain(data)
    assert data == f"{path.resolve()}:5"
    assert data.path == str(path)
    assert (data.path.name, data.path.stem, data.line, data.char) == ("rule.yml", "rule", 5, None)


def test_template_does_not_modify_rule_and_pipeline(rules):
    rule = rule_by_title(rules, "Test")
    pipeline = ProcessingPipeline(vars={"list": [1]})
    template = (
        "{% set _ = pipeline.vars.list.append(2) %}{% set _ = rule.custom_attributes.clear() %}"
        "{{ pipeline.vars.list }}{{ rule.custom_attributes }}"
    )
    assert render(template, rule, pipeline) == "[1, 2]{}"
    assert pipeline.vars == {"list": [1]}
    assert rule.custom_attributes == {"custom": {"nested": [1, 2]}}


@pytest.mark.parametrize(
    "template, expected",
    [
        ("{{ rule.level }}", "high"),
        ("{% if rule.level.name in ['HIGH', 'CRITICAL'] %}TTP{% endif %}", "TTP"),
        ("{{ rule.level == 'high' }}", "True"),
        ("{{ rule.status.name.lower() }}", "test"),
        ("{{ rule.date.strftime('%d.%m.%Y') }}", "03.02.2026"),
        ("{{ rule.id }}", "5013332f-8a70-4e04-bcc1-06a98a2cca2e"),
        ("{{ rule.tags | join(',') }}", "attack.t1059"),
        ("{{ rule.tags[0].namespace }}/{{ rule.tags[0].name }}", "attack/t1059"),
        ("{{ rule.logsource.product }}", "windows"),
        ("{{ rule.custom_attributes.get('custom').nested | tojson }}", "[1, 2]"),
        ("{{ rule.related.related[0].type }}", "derived"),
        ("{{ rule.source.path.name }}", "rules.yml"),
        ("{{ rule.detection.detections.sel.detection_items[0].field }}", "fieldA"),
    ],
)
def test_template_usage(rules, template, expected):
    assert render(template, rule_by_title(rules, "Test")) == expected


def test_simple_template_usage(rules):
    transformation = QuerySimpleTemplateTransformation(
        "{rule.level}|{rule.level.name:>6}|{rule.tags[0]}|{rule.date:%Y}|"
        "{rule.custom_attributes[custom][nested][0]}"
    )
    transformation.set_pipeline(ProcessingPipeline())
    assert (
        transformation.apply(rule_by_title(rules, "Test"), "query")
        == "high|  HIGH|attack.t1059|2026|1"
    )
