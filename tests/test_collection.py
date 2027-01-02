from copy import deepcopy
from pathlib import Path
from uuid import UUID

import pytest
import yaml

from sigma.collection import SigmaCollection, deep_dict_update
from sigma.correlations import (
    SigmaCorrelationCondition,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationRule,
    SigmaCorrelationTimespan,
    SigmaCorrelationType,
    SigmaRuleReference,
)
from sigma.exceptions import (
    SigmaAmbiguousRuleReferenceError,
    SigmaCollectionError,
    SigmaDetectionError,
    SigmaLogsourceError,
    SigmaModifierError,
    SigmaRuleLocation,
    SigmaError,
    SigmaRuleNotFoundError,
    SigmaTypeError,
    SigmaYAMLError,
)
from sigma.rule import SigmaRule, SigmaLogSource
from sigma.types import SigmaNumber, SigmaString


def test_single_rule():
    rule = {
        "title": "Test",
        "logsource": {"category": "test"},
        "detection": {
            "test": {"field": "value"},
            "condition": "test",
        },
    }

    assert SigmaCollection.from_dicts([rule]) == SigmaCollection([SigmaRule.from_dict(rule)])


@pytest.mark.parametrize("trailer", ["---\n", "---\n# only a comment\n", "---\n---\n"])
def test_from_yaml_skips_empty_documents(trailer):
    rule = """
title: Test
logsource:
    category: test
detection:
    test:
        field: value
    condition: test
"""
    collection = SigmaCollection.from_yaml(rule + trailer)
    assert len(collection) == 1
    assert collection.errors == []


@pytest.mark.parametrize("document", ["just a string", "- a\n- b", "42"])
def test_from_yaml_non_mapping_document(document):
    with pytest.raises(SigmaCollectionError, match="document 1 is not a mapping"):
        SigmaCollection.from_yaml(document)


def test_from_yaml_non_mapping_document_collect_errors():
    rule = """
title: Test
logsource:
    category: test
detection:
    test:
        field: value
    condition: test
"""
    collection = SigmaCollection.from_yaml(rule + "---\n- a\n- b\n", collect_errors=True)
    assert len(collection) == 1
    assert len(collection.errors) == 1
    assert isinstance(collection.errors[0], SigmaCollectionError)
    assert "document 2 is not a mapping" in str(collection.errors[0])


YAML_RULE = """
title: Test
logsource:
    category: test
detection:
    test:
        {item}
    condition: test
"""
YAML_GOOD_RULE = YAML_RULE.format(item="field: value")


@pytest.mark.parametrize(
    "item, message",
    [
        ("field: a\n        field: b", "Duplicate key 'field'"),
        ("field: a\n        1: b", "found a key of type int, mapping keys must be strings"),
        ("field: a\n        1.5: b", "found a key of type float, mapping keys must be strings"),
        ("field: a\n        yes: b", "found a key of type bool, mapping keys must be strings"),
        ("field: a\n        ~: b", "found a key of type NoneType, mapping keys must be"),
        ("field: a\n        2020-01-01: b", "found a key of type date, mapping keys must be"),
        ("field: a\n        ? [a, b]\n        : c", "found a key of type list, mapping keys"),
        ("field: " + "1" * 5000, "invalid number"),
        ("field: !!int 1:30", "numbers in base 60 are not supported"),
        ("field: !!float 1:30.5", "numbers in base 60 are not supported"),
        ("field: 2020-13-45", "invalid timestamp '2020-13-45'"),
        ("field: [a, b", "Invalid YAML"),
        ("field: !!python/object/apply:os.system ['id']", "could not determine a constructor"),
    ],
)
def test_from_yaml_invalid_yaml(item, message):
    source = SigmaRuleLocation("test.yml")
    bad_rule = YAML_RULE.format(item=item)
    with pytest.raises(SigmaYAMLError, match=message) as error:
        SigmaCollection.from_yaml(bad_rule, source=source)
    assert isinstance(error.value, SigmaCollectionError)
    assert isinstance(error.value, yaml.YAMLError)  # the type such errors had before
    assert error.value.source == source

    # The YAML of a stream is loaded as a whole, therefore none of its rules is loaded.
    collection = SigmaCollection.from_yaml(
        YAML_GOOD_RULE + "---" + bad_rule, collect_errors=True, source=source
    )
    assert collection.rules == []
    assert [type(e) for e in collection.errors] == [SigmaYAMLError]
    assert message in str(collection.errors[0])
    assert collection.errors[0].source == source


def test_from_yaml_invalid_encoding():
    with pytest.raises(SigmaYAMLError, match="Invalid YAML"):
        SigmaCollection.from_yaml(YAML_GOOD_RULE.encode() + b"\xff")


def test_from_yaml_duplicate_key_is_not_last_one_wins():
    # A rule must not be loaded differently than SigmaRule.from_yaml, which rejects it.
    rule = """
title: Test
logsource:
    category: test
detection:
    test:
        field: harmless
    test:
        field: malicious
    condition: test
"""
    with pytest.raises(yaml.YAMLError, match="Duplicate key 'test'"):
        SigmaRule.from_yaml(rule)
    with pytest.raises(SigmaYAMLError, match="Duplicate key 'test'"):
        SigmaCollection.from_yaml(rule)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("1:30:00", SigmaString("1:30:00")),
        ("11:22:33:44:55:01", SigmaString("11:22:33:44:55:01")),
        ("-1:30", SigmaString("-1:30")),
        ("1:30.5", SigmaString("1:30.5")),
        ("190:20:30.15", SigmaString("190:20:30.15")),
        ("123", SigmaNumber(123)),
        ("-1_000", SigmaNumber(-1000)),
        ("0x1f", SigmaNumber(31)),
        ("0o17", SigmaString("0o17")),
        ("017", SigmaNumber(15)),
        ("1.5", SigmaNumber(1.5)),
        ("-1.5e+3", SigmaNumber(-1500.0)),
    ],
)
def test_from_yaml_numbers_in_base_60_are_strings(value, expected):
    rule = YAML_RULE.format(item=f"field: {value}")
    for parsed in (SigmaCollection.from_yaml(rule).rules[0], SigmaRule.from_yaml(rule)):
        assert parsed.detection.detections["test"].detection_items[0].value == [expected]


def test_from_yaml_many_numbers_in_base_60_are_fast():
    # PyYAML converts a number with n parts in base 60 in quadratic time: this took a minute.
    rule = YAML_RULE.format(item="field: 1" + ":1" * 300_000)
    collection = SigmaCollection.from_yaml(rule, collect_errors=True)
    assert len(collection.rules) == 1


def test_from_yaml_colliding_integer_keys_are_rejected_early():
    # Integers that are equal modulo 2**61 - 1 have the same hash in Python. As keys of one
    # mapping they made building the dict quadratic: this took more than 20 seconds.
    keys = "".join(f"\n        {i * (2**61 - 1)}: v" for i in range(1, 40_000))
    rule = YAML_RULE.format(item="field: value" + keys)
    with pytest.raises(SigmaYAMLError, match="found a key of type int"):
        SigmaCollection.from_yaml(rule)
    with pytest.raises(yaml.YAMLError, match="found a key of type int"):
        SigmaRule.from_yaml(rule)


def test_load_ruleset_invalid_yaml(tmp_path):
    bad_file = tmp_path / "bad.yml"
    bad_file.write_text(YAML_RULE.format(item="field: a\n        field: b"))
    (tmp_path / "good.yml").write_text(YAML_GOOD_RULE)

    with pytest.raises(SigmaYAMLError, match="Duplicate key 'field'") as error:
        SigmaCollection.load_ruleset([tmp_path])
    assert error.value.source == SigmaRuleLocation(bad_file)

    collection = SigmaCollection.load_ruleset([tmp_path], collect_errors=True)
    assert [rule.title for rule in collection] == ["Test"]
    assert [type(e) for e in collection.errors] == [SigmaYAMLError]
    assert collection.errors[0].source == SigmaRuleLocation(bad_file)


@pytest.mark.parametrize("name", ["[a, b]", "{a: b}", "123"])
def test_from_yaml_non_string_rule_name_collect_errors(name):
    rules = f"""
title: Test
id: 0d1c8c5c-4b6e-4d7f-9f3a-2b9e1c7a5d10
name: {name}
logsource:
    category: test
detection:
    test:
        field: value
    condition: test
---
title: Correlation
name: {name}
correlation:
    type: event_count
    rules: 0d1c8c5c-4b6e-4d7f-9f3a-2b9e1c7a5d10
    group-by: field
    timespan: 5m
    condition:
        gte: 10
"""
    collection = SigmaCollection.from_yaml(rules, collect_errors=True)
    assert len(collection) == 2
    for rule in collection:
        assert rule.name is None
        assert any(isinstance(error, SigmaTypeError) for error in rule.errors)
    assert collection.names_to_rules == {}


def test_merge():
    rules = [
        {
            "title": "Test " + i,
            "logsource": {"category": "test"},
            "detection": {
                "test": {"field" + i: "value" + i},
                "condition": "test",
            },
        }
        for i in ["1", "2"]
    ]

    collection_1 = SigmaCollection.from_dicts([rules[0]])
    collection_1.errors = [SigmaError("Test Error 1")]
    collection_2 = SigmaCollection.from_dicts([rules[1]])
    collection_2.errors = [SigmaError("Test Error 2")]
    assert SigmaCollection.merge(
        [
            collection_1,
            collection_2,
        ]
    ) == SigmaCollection(
        [
            SigmaRule.from_dict(rules[0]),
            SigmaRule.from_dict(rules[1]),
        ],
        errors=[
            SigmaError("Test Error 1"),
            SigmaError("Test Error 2"),
        ],
    )


def test_deep_dict_update_disjunct():
    assert deep_dict_update(
        {
            "key1": "val1",
        },
        {
            "key2": "val2",
        },
    ) == {
        "key1": "val1",
        "key2": "val2",
    }


def test_deep_dict_update_overwrite():
    assert deep_dict_update(
        {
            "key": "val1",
        },
        {
            "key": "val2",
        },
    ) == {
        "key": "val2",
    }


def test_deep_dict_update_subdict():
    assert deep_dict_update(
        {
            "dict": {"key1": "val1"},
        },
        {
            "dict": {"key2": "val2"},
        },
    ) == {
        "dict": {
            "key1": "val1",
            "key2": "val2",
        }
    }


def test_deep_dict_update_mapping_replaces_other_value():
    assert deep_dict_update({"key": "text", "list": [1]}, {"key": {"a": 1}, "list": {"b": 2}}) == {
        "key": {"a": 1},
        "list": {"b": 2},
    }
    assert deep_dict_update({"key": {"a": 1}}, {"key": "text"}) == {"key": "text"}


@pytest.mark.parametrize("detection", ["text", "[a, b]", "42", "~"])
def test_action_global_mapping_merged_into_other_value(detection):
    # Merging the mapping into a plain value raised a TypeError or an AttributeError.
    collection = SigmaCollection.from_yaml(
        f"""
action: global
detection:
    selection:
        field: value
    condition: selection
---
title: Test
logsource:
    category: test
detection: {detection}
""",
        collect_errors=True,
    )
    assert collection.errors == []
    assert collection.rules[0].detection.condition == ["selection"]


def test_action_repeat_mapping_merged_into_other_value():
    collection = SigmaCollection.from_yaml(
        """
title: Test
logsource: test
detection:
    selection:
        field: value
    condition: selection
---
action: repeat
logsource:
    category: test
""",
        collect_errors=True,
    )
    assert [type(error) for error in collection.errors] == [SigmaLogsourceError]
    assert [rule.logsource.category for rule in collection] == [None, "test"]
    assert [bool(rule.errors) for rule in collection] == [True, False]


def test_action_global():
    c = SigmaCollection.from_dicts(
        [
            {
                "action": "global",
                "title": "Test",
                "detection": {
                    "test": {"field": "value"},
                    "condition": "test",
                },
            },
            {
                "logsource": {"category": "test-1"},
            },
            {
                "logsource": {"category": "test-2"},
            },
        ]
    )
    assert (
        len(c) == 2
        and [r.title for r in c] == ["Test", "Test"]
        and c[0].detection == c[1].detection
        and [r.logsource.category for r in c] == ["test-1", "test-2"]
    )


def test_action_reset():
    c = SigmaCollection.from_dicts(
        [
            {
                "title": "Reset Test",
                "action": "global",
                "logsource": {"category": "testcat"},
            },
            {"action": "reset"},
            {
                "title": "Test",
                "logsource": {"service": "testsvc"},
                "detection": {
                    "test": {"field": "value"},
                    "condition": "test",
                },
            },
        ]
    )
    assert (
        len(c) == 1 and c[0].title == "Test" and c[0].logsource == SigmaLogSource(service="testsvc")
    )


def test_action_repeat():
    c = SigmaCollection.from_dicts(
        [
            {
                "title": "Test",
                "logsource": {"category": "testcat", "service": "svc-1"},
                "detection": {
                    "test": {"field": "value"},
                    "condition": "test",
                },
            },
            {
                "action": "repeat",
                "logsource": {"service": "svc-2"},
            },
        ]
    )
    assert (
        len(c) == 2
        and [r.title for r in c] == ["Test", "Test"]
        and c[0].detection == c[1].detection
        and [r.logsource for r in c]
        == [
            SigmaLogSource(category="testcat", service="svc-1"),
            SigmaLogSource(category="testcat", service="svc-2"),
        ]
    )


@pytest.mark.parametrize("use_global", [False, True])
def test_collection_actions_preserve_input_documents(use_global):
    documents = [
        {
            "title": "Logon",
            "logsource": {"service": "security"},
            "detection": {"selection": {"EventID": 4624}, "condition": "selection"},
        },
        {"action": "repeat", "detection": {"selection": {"EventID": 4625}}},
    ]
    if use_global:
        documents.insert(0, {"action": "global", "logsource": {"product": "windows"}})
    original = deepcopy(documents)

    for _ in range(2):
        collection = SigmaCollection.from_dicts(documents)
        assert documents == original
        event_ids = [rule.to_dict()["detection"]["selection"]["EventID"] for rule in collection]
        assert event_ids == [4624, 4625]
        if use_global:
            assert all(rule.logsource.product == "windows" for rule in collection)


def test_action_repeat_global():
    c = SigmaCollection.from_dicts(
        [
            {
                "action": "global",
                "title": "Test",
                "logsource": {"category": "testcat", "service": "svc-1"},
                "detection": {
                    "test": {"field": "value"},
                    "condition": "test",
                },
            },
            {
                "action": "repeat",
                "logsource": {"service": "svc-2"},
            },
            {"logsource": {"product": "testproduct"}},
        ]
    )
    assert (
        len(c) == 2
        and c[0].title == "Test"
        and c[0].logsource == SigmaLogSource(category="testcat", service="svc-2")
    )
    assert c[1].logsource == SigmaLogSource(
        category="testcat", service="svc-2", product="testproduct"
    )
    assert all("action" not in rule.to_dict() for rule in c)


def test_collection_actions_preserve_input_on_error():
    documents = [
        {"action": "global", "logsource": {"product": "windows"}},
        {"title": "Missing detection", "logsource": {"service": "security"}},
    ]
    original = deepcopy(documents)
    with pytest.raises(SigmaDetectionError):
        SigmaCollection.from_dicts(documents)
    assert documents == original


def test_action_unknown():
    with pytest.raises(SigmaCollectionError, match="Unknown.*test.yml"):
        SigmaCollection.from_dicts(
            [
                {
                    "action": "invalid",
                }
            ],
            source=SigmaRuleLocation("test.yml"),
        )


def test_action_unknown_collect_errors():
    assert (
        len(
            SigmaCollection.from_dicts(
                [
                    {
                        "action": "invalid",
                    }
                ],
                collect_errors=True,
            ).errors
        )
        > 0
    )


@pytest.fixture
def ruleset():
    return SigmaCollection.load_ruleset(["tests/files/ruleset"])


def test_load_ruleset(ruleset):
    assert len(ruleset.rules) == 2


def test_load_ruleset_path():
    assert (
        SigmaCollection.load_ruleset([Path("tests/files/ruleset")]).rules
        == SigmaCollection.load_ruleset(["tests/files/ruleset"]).rules
    )


def test_load_ruleset_with_error():
    with pytest.raises(SigmaModifierError, match="Unknown modifier.*test_rule_with_error.yml"):
        SigmaCollection.load_ruleset([Path("tests/files/ruleset_with_errors")])


def test_load_ruleset_with_error_collect_errors():
    sc = SigmaCollection.load_ruleset(
        [Path("tests/files/ruleset_with_errors")], collect_errors=True
    )
    assert len(sc.errors) > 0
    assert len(sc.rules) == 1


@pytest.fixture
def ruleset_with_symlinks(tmp_path):
    """
    A rule directory with a rule, links to a file and to a directory outside of it and a link to
    its own rule, and the directory itself reached through a link.
    """
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.yml").write_text("title: Secret\npassword: hunter2\n")
    rules = tmp_path / "rules"
    (rules / "sub").mkdir(parents=True)
    (rules / "sub" / "rule.yml").write_text(YAML_GOOD_RULE)
    (rules / "file_link.yml").symlink_to(outside / "secret.yml")
    (rules / "dir_link").symlink_to(outside, target_is_directory=True)
    (rules / "inside_link.yml").symlink_to(rules / "sub" / "rule.yml")
    (rules / "broken_link.yml").symlink_to(outside / "missing.yml")
    (tmp_path / "rules_link").symlink_to(rules, target_is_directory=True)
    return tmp_path


def test_load_ruleset_follows_symlinks_by_default(ruleset_with_symlinks):
    collection = SigmaCollection.load_ruleset(
        [ruleset_with_symlinks / "rules"], collect_errors=True
    )
    assert sorted(rule.title for rule in collection) == ["Secret", "Test", "Test"]


@pytest.mark.parametrize("directory", ["rules", "rules_link"])
@pytest.mark.parametrize("pattern", ["**/*.yml", "*/*.yml", "*.yml"])
def test_load_ruleset_without_following_symlinks(ruleset_with_symlinks, directory, pattern):
    # The directory itself may be a link, it was given by the user.
    collection = SigmaCollection.load_ruleset(
        [ruleset_with_symlinks / directory],
        collect_errors=True,
        recursion_pattern=pattern,
        follow_symlinks=False,
    )
    assert [rule.title for rule in collection] == (["Test"] if pattern != "*.yml" else [])
    assert collection.errors == []
    paths = list(
        SigmaCollection.resolve_paths(
            [ruleset_with_symlinks / directory], pattern, follow_symlinks=False
        )
    )
    assert [path.name for path in paths] == (["rule.yml"] if pattern != "*.yml" else [])


def test_load_ruleset_file_given_as_symlink_is_loaded(ruleset_with_symlinks):
    link = ruleset_with_symlinks / "rules" / "inside_link.yml"
    collection = SigmaCollection.load_ruleset([link], follow_symlinks=False)
    assert [rule.title for rule in collection] == ["Test"]


def test_load_ruleset_skips_directories_with_matching_name(tmp_path):
    (tmp_path / "directory.yml").mkdir()
    (tmp_path / "directory.yml" / "rule.yml").write_text(YAML_GOOD_RULE)
    collection = SigmaCollection.load_ruleset([tmp_path])
    assert [rule.title for rule in collection] == ["Test"]


def test_load_ruleset_nolist():
    with pytest.raises(TypeError, match="must be list"):
        SigmaCollection.load_ruleset("tests/files/ruleset")


def test_load_ruleset_onbeforeload():
    def onbeforeload(p):
        if "2" in str(p):
            return None
        else:
            return p

    assert (
        len(SigmaCollection.load_ruleset(["tests/files/ruleset"], on_beforeload=onbeforeload).rules)
        == 1
    )


def test_load_ruleset_onload():
    def onload(p, sc):
        if "2" in str(p):
            return None
        else:
            sc.rules[0].title = "changed"
            return sc

    sigma_collection = SigmaCollection.load_ruleset(["tests/files/ruleset"], on_load=onload)
    assert len(sigma_collection.rules) == 1 and sigma_collection.rules[0].title == "changed"


def test_index_rule_by_position(ruleset):
    assert isinstance(ruleset[0], SigmaRule)


def test_index_rule_by_position_not_existing(ruleset):
    with pytest.raises(
        SigmaRuleNotFoundError, match="Rule at position 2 not found in rule collection"
    ):
        ruleset[2]


def test_index_rule_by_id(ruleset):
    rule_id = "240dbc26-8b19-4f5f-8972-fc3841f4185f"
    assert ruleset[rule_id].id == UUID(rule_id)
    assert ruleset[UUID(rule_id)].id == UUID(rule_id)


def test_index_rule_by_name(ruleset):
    assert ruleset["test_rule"].name == "test_rule"


def test_index_rule_by_name_not_existing(ruleset):
    with pytest.raises(
        SigmaRuleNotFoundError, match="Rule 'test_rule_not_existing' not found in rule collection"
    ):
        ruleset["test_rule_not_existing"]


DUPLICATE_RULE = """
title: {title}
id: 0d1c8c5c-4b6e-4d7f-9f3a-2b9e1c7a5d10
name: base_rule
logsource:
    category: test
detection:
    selection:
        field: {value}
    condition: selection
"""
DUPLICATE_RULE_CORRELATION = """
title: Correlation
correlation:
    type: event_count
    rules: {reference}
    group-by: user
    timespan: 5m
    condition:
        gte: 10
"""


@pytest.mark.parametrize(
    "reference",
    [
        "base_rule",
        "0d1c8c5c-4b6e-4d7f-9f3a-2b9e1c7a5d10",
        UUID("0d1c8c5c-4b6e-4d7f-9f3a-2b9e1c7a5d10"),
    ],
)
def test_index_rule_ambiguous(reference):
    # The rule that was loaded last silently replaced the other one.
    collection = SigmaCollection.from_yaml(
        DUPLICATE_RULE.format(title="Legit", value="malicious")
        + "---"
        + DUPLICATE_RULE.format(title="Shadow", value="harmless")
    )
    assert collection.ambiguous_ids == {UUID("0d1c8c5c-4b6e-4d7f-9f3a-2b9e1c7a5d10")}
    assert collection.ambiguous_names == {"base_rule"}
    with pytest.raises(SigmaAmbiguousRuleReferenceError, match="is ambiguous: different rules"):
        collection[reference]
    with pytest.raises(SigmaRuleNotFoundError):  # the error is a SigmaRuleNotFoundError as well
        collection[reference]
    assert [rule.title for rule in collection] == ["Legit", "Shadow"]
    assert collection[0].title == "Legit"


def test_index_rule_ambiguous_rules_that_cant_be_compared():
    # A string and a number in the same place of two rules refuse to be compared.
    collection = SigmaCollection.from_yaml(
        DUPLICATE_RULE.format(title="Rule", value="text")
        + "---"
        + DUPLICATE_RULE.format(title="Rule", value="123")
    )
    assert collection.ambiguous_names == {"base_rule"}


def test_index_rule_contained_twice_is_not_ambiguous():
    # The same rule twice, e.g. because its file was loaded twice, still identifies one rule.
    rule = DUPLICATE_RULE.format(title="Legit", value="malicious")
    collection = SigmaCollection.from_yaml(rule + "---" + rule)
    assert collection.ambiguous_ids == set()
    assert collection.ambiguous_names == set()
    assert collection["base_rule"] is collection.rules[1]

    collection = SigmaCollection([collection.rules[0], collection.rules[0]])
    assert collection["0d1c8c5c-4b6e-4d7f-9f3a-2b9e1c7a5d10"] is collection.rules[0]


@pytest.mark.parametrize("reference", ["base_rule", "0d1c8c5c-4b6e-4d7f-9f3a-2b9e1c7a5d10"])
def test_correlation_with_ambiguous_rule_reference(reference):
    # A rule with the name of another rule must not take its place in a correlation rule.
    rules = (
        DUPLICATE_RULE.format(title="Legit", value="malicious")
        + "---"
        + DUPLICATE_RULE_CORRELATION.format(reference=reference)
        + "---"
        + DUPLICATE_RULE.format(title="Shadow", value="harmless")
    )
    with pytest.raises(SigmaAmbiguousRuleReferenceError, match=f"Rule '{reference}' is ambiguous"):
        SigmaCollection.from_yaml(rules)

    # Rules with ambiguous identifiers or names can be loaded if nothing refers to them.
    collection = SigmaCollection.from_yaml(
        rules.replace(f"rules: {reference}", "rules: other_rule")
        + "---"
        + DUPLICATE_RULE.format(title="Other", value="other")
        .replace("base_rule", "other_rule")
        .replace("0d1c8c5c", "0d1c8c5d")
    )
    correlation = next(rule for rule in collection if isinstance(rule, SigmaCorrelationRule))
    assert correlation.rules[0].rule.title == "Other"


def test_merge_ambiguous_rule_reference():
    legit = SigmaCollection.from_yaml(
        DUPLICATE_RULE.format(title="Legit", value="malicious")
        + "---"
        + DUPLICATE_RULE_CORRELATION.format(reference="base_rule")
    )
    shadow = SigmaCollection.from_yaml(DUPLICATE_RULE.format(title="Shadow", value="harmless"))
    with pytest.raises(SigmaAmbiguousRuleReferenceError, match="Rule 'base_rule' is ambiguous"):
        SigmaCollection.merge([legit, shadow])


@pytest.fixture
def rules_with_correlation():
    rule_collection = SigmaCollection.from_yaml("""
title: Correlating 1+2
name: corr-1-2
correlation:
    type: temporal
    rules:
        - rule-1
        - rule-2
    group-by: user
    timespan: 5m
---
title: Rule 1
name: rule-1
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ImageFile|endswith: '\\\\a.exe'
    condition: selection
---
title: Rule 2
name: rule-2
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ImageFile|endswith: '\\\\b.exe'
    condition: selection
""")
    return rule_collection


def test_load_ruleset_with_correlation(rules_with_correlation):
    assert len(rules_with_correlation.rules) == 3
    correlation_rule = rules_with_correlation.rules[2]
    assert correlation_rule == SigmaCorrelationRule(
        title="Correlating 1+2",
        name="corr-1-2",
        type=SigmaCorrelationType.TEMPORAL,
        rules=[SigmaRuleReference("rule-1"), SigmaRuleReference("rule-2")],
        group_by=["user"],
        timespan=SigmaCorrelationTimespan("5m"),
        condition=SigmaCorrelationCondition(SigmaCorrelationConditionOperator.GTE, 2),
    )
    assert correlation_rule.rules[0].rule == rules_with_correlation.rules[0]


def test_get_output_rules(rules_with_correlation):
    output_rules = list(rules_with_correlation.get_output_rules())
    assert len(output_rules) == 1
    assert isinstance(output_rules[0], SigmaCorrelationRule)


def test_get_unreferenced_rules(rules_with_correlation):
    output_rules = list(rules_with_correlation.get_unreferenced_rules())
    assert len(output_rules) == 1
    assert isinstance(output_rules[0], SigmaCorrelationRule)


def test_correlation_comes_after_referenced_rules_with_unrelated_rule_between():
    # A correlation, an unrelated rule, then the rules the correlation refers to: the order files
    # can come in when a directory is read. Sorting by "is referenced by" (a partial order) left
    # this order unchanged, so the correlation was converted before the rules it refers to.
    rule_collection = SigmaCollection.from_yaml("""
title: Correlating 1+2
name: corr-1-2
correlation:
    type: temporal
    rules:
        - rule-1
        - rule-2
    group-by: user
    timespan: 5m
---
title: Unrelated
name: unrelated
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ImageFile|endswith: '\\\\x.exe'
    condition: selection
---
title: Rule 1
name: rule-1
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ImageFile|endswith: '\\\\a.exe'
    condition: selection
---
title: Rule 2
name: rule-2
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ImageFile|endswith: '\\\\b.exe'
    condition: selection
""")
    titles = [rule.title for rule in rule_collection.rules]
    assert titles.index("Correlating 1+2") > titles.index("Rule 1")
    assert titles.index("Correlating 1+2") > titles.index("Rule 2")


def test_correlation_of_correlation_comes_after_both():
    rule_collection = SigmaCollection.from_yaml("""
title: Outer
name: outer
correlation:
    type: event_count
    rules:
        - inner
    timespan: 1h
    condition:
        gte: 2
---
title: Inner
name: inner
correlation:
    type: temporal
    rules:
        - rule-1
    timespan: 5m
---
title: Unrelated
name: unrelated
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ImageFile|endswith: '\\\\x.exe'
    condition: selection
---
title: Rule 1
name: rule-1
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ImageFile|endswith: '\\\\a.exe'
    condition: selection
""")
    titles = [rule.title for rule in rule_collection.rules]
    assert titles.index("Rule 1") < titles.index("Inner") < titles.index("Outer")


def test_load_ruleset_with_correlation_referencing_nonexistent_rule():
    with pytest.raises(SigmaRuleNotFoundError, match="Rule 'rule-2' not found in rule collection"):
        SigmaCollection.from_yaml("""
title: Rule 1
name: rule-1
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ImageFile|endswith: '\\\\a.exe'
    condition: selection
---
title: Correlating 1+2
name: corr-1-2
correlation:
    type: temporal
    rules:
        - rule-1
        - rule-2
    group-by: user
    timespan: 5m
""")


def test_disable_resolve_references():
    # YAML with two simple rules and a correlation referencing them
    yaml_str = """
title: Rule 1
name: rule-1
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ImageFile|endswith: '\\a.exe'
    condition: selection
---
title: Rule 2
name: rule-2
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ImageFile|endswith: '\\b.exe'
    condition: selection
---
title: Correlating 1+2
name: corr-1-2
correlation:
    type: temporal
    rules:
        - rule-1
        - rule-2
    group-by: user
    timespan: 5m
"""

    # from_yaml: disable resolution
    sc_unresolved = SigmaCollection.from_yaml(yaml_str, resolve_references=False)
    corr = [r for r in sc_unresolved.rules if isinstance(r, SigmaCorrelationRule)][0]
    # references should be SigmaRuleReference objects and not yet resolved
    assert isinstance(corr.rules[0], SigmaRuleReference)
    assert not hasattr(corr.rules[0], "rule")
