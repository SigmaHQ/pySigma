import pytest
import yaml

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import (
    SigmaCollectionError,
    SigmaDetectionError,
    SigmaError,
    SigmaFilterError,
    SigmaYAMLError,
)
from sigma.filters import SigmaFilter, SigmaGlobalFilter
from sigma.policy import SigmaPolicy
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.rule.base import check_alias_expansion


def alias_chain_rule(levels: int) -> str:
    lines = ["title: t", "logsource: {product: x}", "detection:", "  l0: &l0 [{f: v}]"]
    lines += [f"  l{i}: &l{i} [*l{i-1}, *l{i-1}]" for i in range(1, levels + 1)]
    lines.append("  condition: l0")
    return "\n".join(lines)


def test_rule_alias_bomb_rejected():
    # 2^40 detections if expanded - must be rejected before from_definition walks it.
    with pytest.raises(SigmaDetectionError, match="YAML aliases expand"):
        SigmaRule.from_yaml(alias_chain_rule(40))


def test_rule_alias_bomb_collect_errors():
    rule = SigmaRule.from_yaml(alias_chain_rule(40), collect_errors=True)
    assert any(isinstance(e, SigmaDetectionError) for e in rule.errors)


def test_collection_global_alias_bomb_rejected():
    lines = ["action: global", "x:", "  d0: &d0 {a: 1, b: 2}"]
    lines += [f"  d{i}: &d{i} {{a: *d{i-1}, b: *d{i-1}}}" for i in range(1, 41)]
    lines += ["---", "title: t", "logsource: {product: x}", "detection: {s: {f: v}, condition: s}"]
    yaml_str = "\n".join(lines)
    with pytest.raises(SigmaCollectionError, match="YAML aliases expand"):
        SigmaCollection.from_yaml(yaml_str)
    collection = SigmaCollection.from_yaml(yaml_str, collect_errors=True)
    assert any(isinstance(e, SigmaCollectionError) for e in collection.errors)


def test_recursive_structure_rejected():
    recursive: list = []
    recursive.append(recursive)
    with pytest.raises(SigmaError, match="Recursive"):
        check_alias_expansion({"a": recursive})


def test_large_structure_without_aliases_accepted():
    check_alias_expansion({"sel": {"field": [str(i) for i in range(100000)]}})


def test_moderate_alias_reuse_accepted():
    rule = SigmaRule.from_yaml("""
title: t
logsource: {product: x}
detection:
    sel1:
        a: &values [v1, v2, v3]
    sel2:
        b: *values
    condition: sel1 and sel2
""")
    assert len(rule.detection.detections) == 2
    assert [str(v) for v in rule.detection["sel2"].detection_items[0].value] == ["v1", "v2", "v3"]


def test_expansion_limit_configurable():
    shared = list(range(10))
    obj = [shared] * 5  # 40 extra nodes over the unique structure
    check_alias_expansion(obj, max_expansion=100)
    with pytest.raises(SigmaError, match="YAML aliases expand"):
        check_alias_expansion(obj, max_expansion=10)


BASE_RULE = "title: t\nlogsource: {product: x}\ndetection: {sel: {f: v}, condition: sel}\n"


def list_chain(prefix: str, levels: int, indent: str = "") -> str:
    lines = [f"{indent}{prefix}0: &{prefix}0 [a, a]"]
    lines += [
        f"{indent}{prefix}{i}: &{prefix}{i} [*{prefix}{i-1}, *{prefix}{i-1}]"
        for i in range(1, levels + 1)
    ]
    return "\n".join(lines) + "\n"


def test_rule_alias_bomb_outside_detection_rejected():
    yaml_str = BASE_RULE + list_chain("x", 14)
    with pytest.raises(SigmaError, match="YAML aliases expand"):
        SigmaRule.from_yaml(yaml_str)
    rule = SigmaRule.from_yaml(yaml_str, collect_errors=True)
    assert "YAML aliases expand" in str(rule.errors[0])
    assert rule.custom_attributes == {}


def test_rule_alias_bomb_in_metadata_list_rejected():
    yaml_str = BASE_RULE + "c:\n" + list_chain("x", 14, "  ") + "references: [*x14]\n"
    with pytest.raises(SigmaError, match="YAML aliases expand"):
        SigmaRule.from_dict(yaml.safe_load(yaml_str))


def test_correlation_rule_alias_bomb_rejected():
    yaml_str = (
        "title: c\ncorrelation: {type: event_count, rules: [r], timespan: 1h, "
        "condition: {gte: 2}}\n" + list_chain("x", 14)
    )
    with pytest.raises(SigmaError, match="YAML aliases expand"):
        SigmaCorrelationRule.from_yaml(yaml_str)
    rule = SigmaCorrelationRule.from_yaml(yaml_str, collect_errors=True)
    assert "YAML aliases expand" in str(rule.errors[0])
    assert rule.custom_attributes == {}


def filter_alias_bomb(levels: int) -> str:
    lines = ["title: f", "logsource: {product: x}", "filter:", "  rules: any", "  l0: &l0 [{f: v}]"]
    lines += [f"  l{i}: &l{i} [*l{i-1}, *l{i-1}]" for i in range(1, levels + 1)]
    lines.append("  condition: l0")
    return "\n".join(lines)


def test_filter_alias_bomb_rejected():
    with pytest.raises(SigmaError, match="YAML aliases expand"):
        SigmaFilter.from_yaml(filter_alias_bomb(14))
    sigma_filter = SigmaFilter.from_yaml(filter_alias_bomb(14), collect_errors=True)
    assert "YAML aliases expand" in str(sigma_filter.errors[0])
    assert sigma_filter.filter.detections == {}


def test_global_filter_alias_bomb_rejected():
    parsed = yaml.safe_load(filter_alias_bomb(14))
    with pytest.raises(SigmaFilterError, match="YAML aliases expand"):
        SigmaGlobalFilter.from_dict(parsed["filter"])


def test_collection_global_merge_into_aliased_mapping_rejected():
    # The global document is merged into the shared mapping, which is referenced 300 times.
    yaml_str = (
        "action: global\nx: {"
        + ", ".join(f"k{i}: v" for i in range(300))
        + "}\n---\ntitle: t\nx: &d {}\ny: ["
        + ", ".join(["*d"] * 300)
        + "]\nlogsource: {product: x}\ndetection: {sel: {a: b}, condition: sel}\n"
    )
    with pytest.raises(SigmaError, match="YAML aliases expand"):
        SigmaCollection.from_yaml(yaml_str)
    collection = SigmaCollection.from_yaml(yaml_str, collect_errors=True)
    assert "YAML aliases expand" in str(collection.errors[0])
    assert collection.rules[0].custom_attributes == {}


def test_collection_alias_bomb_in_pairs_rejected():
    items = ["{l0: &l0 [a, a]}"] + [f"{{l{i}: &l{i} [*l{i-1}, *l{i-1}]}}" for i in range(1, 15)]
    yaml_str = BASE_RULE + "x: !!pairs [" + ", ".join(items) + "]\n"
    with pytest.raises(SigmaCollectionError, match="YAML aliases expand"):
        SigmaCollection.from_yaml(yaml_str)


def test_collection_aliased_set_rejected():
    members = "\n".join(f"  ? m{i}" for i in range(200))
    yaml_str = BASE_RULE + "s: &s !!set\n" + members + "\ndate: [" + ", ".join(["*s"] * 200) + "]\n"
    with pytest.raises(SigmaCollectionError, match="YAML aliases expand"):
        SigmaCollection.from_yaml(yaml_str)


def test_collection_aliased_long_string_rejected():
    values = ", ".join(["*s"] * 200)
    yaml_str = BASE_RULE.replace("{f: v}", "{f: [&s " + "A" * 10000 + ", " + values + "]}")
    with pytest.raises(SigmaCollectionError, match="YAML aliases expand"):
        SigmaCollection.from_yaml(yaml_str)


def aliased_key_rule(key_length: int, aliases: int) -> str:
    """A rule with a field name of the given length that is repeated as key through aliases."""
    items = "".join("    - {*k : v}\n" for _ in range(aliases))
    return (
        "title: t\nlogsource: {product: x}\ndetection:\n  s:\n"
        + f'    - ? &k "{"A" * key_length}|contains"\n      : v\n{items}  condition: s\n'
    )


def test_aliased_long_key_rejected():
    # The key is split into field name and modifiers for each item, which copies its text.
    yaml_str = aliased_key_rule(100_000, 200)
    with pytest.raises(SigmaCollectionError, match="YAML aliases expand"):
        SigmaCollection.from_yaml(yaml_str)
    with pytest.raises(SigmaDetectionError, match="YAML aliases expand"):
        SigmaRule.from_yaml(yaml_str)
    key = "A" * 100_000
    with pytest.raises(SigmaError, match="YAML aliases expand"):
        check_alias_expansion({f"k{i}": {key: "v"} for i in range(200)})


def test_aliased_short_key_and_long_keys_without_aliases_accepted():
    assert len(SigmaCollection.from_yaml(aliased_key_rule(90, 2000)).rules) == 1
    check_alias_expansion({f"k{i}": {"A" * 100_000 + str(i): "v"} for i in range(200)})
    # Without alias_expansion_chars_per_node the length of strings doesn't count.
    policy = SigmaPolicy(alias_expansion_chars_per_node=None)
    key = "A" * 100_000
    check_alias_expansion({f"k{i}": {key: "v"} for i in range(200)}, policy=policy)


def test_repeated_short_strings_accepted():
    # CPython shares one-character strings, so repeated values are the same object without aliases.
    check_alias_expansion(yaml.safe_load("[" + ", ".join(["x"] * 50000) + "]"))
    check_alias_expansion({"f": ["y" * 500] * 10})
    check_alias_expansion(
        yaml.safe_load("s: &s " + "z" * 99 + "\nl: [" + ", ".join(["*s"] * 50000) + "]")
    )


def test_pipeline_built_in_code_with_shared_strings_accepted():
    # Pipelines built in code share string constants between items.
    items = [
        {
            "id": f"item_{i}",
            "type": "field_name_mapping",
            "mapping": {"CommandLine": "process.command_line", "Image": "process.executable"},
            "rule_conditions": [{"type": "logsource", "category": "process_creation"}],
        }
        for i in range(1000)
    ]
    ProcessingPipeline.from_dict({"name": "test", "transformations": items})


def test_aliased_mapping_values_copied_once():
    class CountingDict(dict):
        calls = 0

        def values(self):
            CountingDict.calls += 1
            return super().values()

    shared = CountingDict(a=1, b=2, c=3)
    check_alias_expansion([shared] * 1000)
    assert CountingDict.calls <= 2


ALIAS_BLOCK = """  l0: &l0 [a, a, a, a, a, a, a, a, a]
  l1: &l1 [*l0, *l0, *l0, *l0, *l0, *l0, *l0, *l0, *l0]
  l2: &l2 [*l1, *l1, *l1, *l1, *l1, *l1, *l1, *l1, *l1]
  l3: &l3 [*l2, *l2, *l2, *l2, *l2, *l2, *l2, *l2, *l2]
"""

EXPANSION_ERROR = "expand the collection to too many nodes"


def global_collection_yaml(global_lines: str, documents: int) -> str:
    return (
        "action: global\ntitle: t\nlogsource: {product: x}\n"
        "detection: {s: {f: v}, condition: s}\n" + global_lines + "---\n{}\n" * documents
    )


def test_collection_global_expansion_budget():
    # Each document stays below the alias limit, but the global document is merged into and
    # parsed for every following document.
    yaml_str = global_collection_yaml("x:\n" + ALIAS_BLOCK, 100)
    with pytest.raises(SigmaCollectionError, match=EXPANSION_ERROR):
        SigmaCollection.from_yaml(yaml_str)
    collection = SigmaCollection.from_yaml(yaml_str, collect_errors=True)
    assert len(collection.rules) == 100  # the collection contains a rule for every document
    assert 0 < len(collection.errors) < 100
    assert collection.rules[0].errors == []
    assert collection.rules[-1].errors == [collection.errors[-1]]
    assert isinstance(collection.errors[-1], SigmaCollectionError)


def test_collection_global_many_keys_rejected():
    # 2000 keys merged into 300 documents is rejected by the default limit.
    yaml_str = global_collection_yaml("".join(f"k{i}: v\n" for i in range(2000)), 300)
    with pytest.raises(SigmaCollectionError, match=EXPANSION_ERROR):
        SigmaCollection.from_yaml(yaml_str)


def test_collection_expansion_limit_from_policy():
    yaml_str = global_collection_yaml("".join(f"k{i}: v\n" for i in range(20)), 10)
    with pytest.raises(SigmaCollectionError, match=EXPANSION_ERROR):
        SigmaCollection.from_yaml(yaml_str, policy=SigmaPolicy(max_collection_expansion=100))
    assert len(SigmaCollection.from_yaml(yaml_str).rules) == 10
    assert len(SigmaCollection.from_dicts(list(yaml.safe_load_all(yaml_str))).rules) == 10
    policy = SigmaPolicy(max_collection_expansion=None)
    big_yaml_str = global_collection_yaml("".join(f"k{i}: v\n" for i in range(2000)), 300)
    assert len(SigmaCollection.from_yaml(big_yaml_str, policy=policy).rules) == 300


def test_collection_expansion_error_keeps_rule_with_collect_errors():
    # Regression test: the collection contains an error-carrying rule for every document, also if
    # the expansion limit is exceeded.
    yaml_str = global_collection_yaml("".join(f"k{i}: v\n" for i in range(20)), 10)
    policy = SigmaPolicy(max_collection_expansion=100)
    collection = SigmaCollection.from_yaml(yaml_str, collect_errors=True, policy=policy)
    assert len(collection.rules) == 10
    rejected = [rule for rule in collection.rules if rule.errors]
    assert len(rejected) == len(collection.errors) > 0
    for rule in rejected:
        assert isinstance(rule.errors[0], SigmaCollectionError)
        assert EXPANSION_ERROR in str(rule.errors[0])
        assert rule.custom_attributes == {}
    assert collection.rules[0].errors == []


def test_collection_repeat_expansion_budget():
    # Repeat documents accumulate in the previous rule that is parsed again for every one of them.
    yaml_str = (
        "title: t\nlogsource: {product: x}\ndetection: {s: {f: [%s]}, condition: s}\n"
        % (", ".join(["v"] * 1000))
        + "---\naction: repeat\n" * 1500
    )
    with pytest.raises(SigmaCollectionError, match=EXPANSION_ERROR):
        SigmaCollection.from_yaml(yaml_str)
    collection = SigmaCollection.from_yaml(yaml_str, collect_errors=True)
    assert len(collection.rules) == 1501
    assert collection.rules[-1].errors


def test_collection_repeat_merged_alias_limit():
    # Repeat documents accumulate in the previous rule, the merged rule is checked again.
    yaml_str = (
        "title: t\nlogsource: {product: x}\ndetection: {s: {f: v}, condition: s}\n"
        + "".join(f"---\naction: repeat\nk{i}:\n" + ALIAS_BLOCK for i in range(2))
    )
    with pytest.raises(SigmaError, match="YAML aliases expand"):
        SigmaCollection.from_yaml(yaml_str)


def test_collection_global_moderate_use_accepted():
    yaml_str = (
        "action: global\nlogsource: {product: x}\ndetection: {s: {f: [a, b, c]}, condition: s}\n"
        + "".join(f"---\ntitle: t{i}\n" for i in range(50))
    )
    assert len(SigmaCollection.from_yaml(yaml_str).rules) == 50


@pytest.mark.parametrize(
    "global_lines, documents",
    [
        ("level: high\nstatus: test\n", 2000),  # small global block applied to many rules
        ("tags: [" + ", ".join(f"attack.t{i}" for i in range(5)) + "]\n", 1000),
        ("tags: [" + ", ".join(f"attack.t{i}" for i in range(30)) + "]\n", 300),
    ],
)
def test_collection_global_legitimate_use_accepted(global_lines: str, documents: int):
    collection = SigmaCollection.from_yaml(global_collection_yaml(global_lines, documents))
    assert len(collection.rules) == documents
    assert collection.errors == []


def test_collection_repeat_legitimate_use_accepted():
    yaml_str = (
        "title: t\nlogsource: {product: x}\ndetection: {s: {f: [a, b, c]}, condition: s}\n"
        + "".join(
            f"---\naction: repeat\ntitle: t{i}\ndetection: {{s: {{f: v{i}}}}}\n" for i in range(150)
        )
    )
    collection = SigmaCollection.from_yaml(yaml_str)
    assert len(collection.rules) == 151


def test_load_ruleset_passes_policy(tmp_path):
    rule_file = tmp_path / "rules.yml"
    rule_file.write_text(global_collection_yaml("".join(f"k{i}: v\n" for i in range(20)), 10))
    assert len(SigmaCollection.load_ruleset([rule_file]).rules) == 10
    with pytest.raises(SigmaCollectionError, match=EXPANSION_ERROR):
        SigmaCollection.load_ruleset([rule_file], policy=SigmaPolicy(max_collection_expansion=100))


def merge_key_rule(fields: int, selections: int) -> str:
    """A rule that merges a mapping of the given number of fields into each of its selections."""
    lines = ["title: t", "logsource: {product: x}", "detection:", "  base: &base"]
    lines += [f"    f{i}: v" for i in range(fields)]
    lines += [f"  s{i}: {{<<: *base}}" for i in range(selections)]
    lines.append("  condition: base")
    return "\n".join(lines)


def test_merge_key_expansion_rejected():
    # 200 fields merged into 200 selections are 40000 detection items from a few kilobytes.
    yaml_str = merge_key_rule(200, 200)
    with pytest.raises(SigmaYAMLError, match="merge keys add more than 10000 mapping entries"):
        SigmaCollection.from_yaml(yaml_str)
    with pytest.raises(yaml.YAMLError, match="merge keys add more than 10000 mapping entries"):
        SigmaRule.from_yaml(yaml_str)

    collection = SigmaCollection.from_yaml(yaml_str, collect_errors=True)
    assert collection.rules == []
    assert [type(e) for e in collection.errors] == [SigmaYAMLError]


def test_merge_key_expansion_counts_whole_stream():
    # Each document stays below the limit, all documents of the stream together exceed it.
    yaml_str = "\n---\n".join([merge_key_rule(100, 60)] * 2)
    assert len(SigmaCollection.from_yaml(merge_key_rule(100, 60)).rules) == 1
    with pytest.raises(SigmaYAMLError, match="merge keys add more than 10000 mapping entries"):
        SigmaCollection.from_yaml(yaml_str)


def test_merge_key_expansion_nested_merges_rejected():
    # A mapping that is merged itself multiplies the entries it got from its own merge keys.
    lines = ["title: t", "logsource: {product: x}", "detection:", "  l0: &l0 {a0: v, b0: v}"]
    lines += [f"  l{i}: &l{i} {{<<: *l{i - 1}, a{i}: v, b{i}: v}}" for i in range(1, 200)]
    lines.append("  condition: l0")
    with pytest.raises(yaml.YAMLError, match="merge keys add more than 10000 mapping entries"):
        SigmaRule.from_yaml("\n".join(lines))


def test_merge_key_expansion_limit_from_policy():
    yaml_str = merge_key_rule(200, 200)
    policy = SigmaPolicy(max_alias_expansion=None)
    assert len(SigmaRule.from_yaml(yaml_str, policy=policy).detection.detections) == 201
    collection = SigmaCollection.from_yaml(yaml_str, policy=policy)
    assert len(collection.rules[0].detection.detections) == 201

    strict = SigmaPolicy(max_alias_expansion=10)
    with pytest.raises(SigmaYAMLError, match="merge keys add more than 10 mapping entries"):
        SigmaCollection.from_yaml(merge_key_rule(4, 3), policy=strict)
    with pytest.raises(yaml.YAMLError, match="merge keys add more than 10 mapping entries"):
        SigmaRule.from_yaml(merge_key_rule(4, 3), policy=strict)


def test_moderate_merge_key_use_accepted():
    yaml_str = """
title: t
logsource: {product: x}
detection:
    base: &base
        EventID: 1
        Image: a.exe
    other:
        <<: *base
        Image: b.exe
        User: admin
    list:
        <<: [*base, {Computer: c}]
    condition: 1 of them
"""
    for rule in (SigmaRule.from_yaml(yaml_str), SigmaCollection.from_yaml(yaml_str).rules[0]):
        assert rule.errors == []
        items = {
            name: {item.field: str(item.value[0]) for item in detection.detection_items}
            for name, detection in rule.detection.detections.items()
        }
        assert items == {
            "base": {"EventID": "1", "Image": "a.exe"},
            "other": {"EventID": "1", "Image": "b.exe", "User": "admin"},
            "list": {"EventID": "1", "Image": "a.exe", "Computer": "c"},
        }


def test_merge_key_of_same_mapping_counts_each_time():
    # The limit doesn't depend on how the YAML library removes duplicates of merged entries.
    lines = ["title: t", "logsource: {product: x}", "detection:", "  base: &base"]
    lines += [f"    f{i}: v" for i in range(200)]
    lines += ["  s:", "    <<: [" + ", ".join(["*base"] * 100) + "]", "  condition: base"]
    with pytest.raises(yaml.YAMLError, match="merge keys add more than 10000 mapping entries"):
        SigmaRule.from_yaml("\n".join(lines))


def test_multiple_merge_keys_in_mapping_rejected():
    yaml_str = """
title: t
logsource: {product: x}
detection:
    a: &a {f1: v}
    b: &b {f2: v}
    s:
        <<: *a
        <<: *b
    condition: s
"""
    with pytest.raises(yaml.YAMLError, match="Duplicate key '<<'"):
        SigmaRule.from_yaml(yaml_str)
    with pytest.raises(SigmaYAMLError, match="Duplicate key '<<'"):
        SigmaCollection.from_yaml(yaml_str)


@pytest.mark.parametrize("value", ["value", "[*a, value]"])
def test_merge_key_with_invalid_value_rejected(value):
    yaml_str = f"""
title: t
logsource: {{product: x}}
detection:
    a: &a {{f1: v}}
    s:
        <<: {value}
    condition: s
"""
    with pytest.raises(yaml.YAMLError, match="for merging, but found scalar"):
        SigmaRule.from_yaml(yaml_str)
    with pytest.raises(SigmaYAMLError, match="for merging, but found scalar"):
        SigmaCollection.from_yaml(yaml_str)


@pytest.mark.parametrize("merged", ["{1: v}", "[{f: v}, {yes: v}]", "{f: v, f: w}"])
def test_merge_key_with_mapping_written_as_value_is_checked(merged):
    # A mapping that is written as the value of a merge key is merged without being constructed.
    yaml_str = f"""
title: t
logsource: {{product: x}}
detection:
    s:
        <<: {merged}
        g: v
    condition: s
"""
    if "f: w" in merged:  # duplicates in merged mappings override each other like in PyYAML
        for rule in (SigmaRule.from_yaml(yaml_str), SigmaCollection.from_yaml(yaml_str).rules[0]):
            assert [item.field for item in rule.detection.detections["s"].detection_items] == [
                "f",
                "g",
            ]
    else:
        with pytest.raises(yaml.YAMLError, match="mapping keys must be strings"):
            SigmaRule.from_yaml(yaml_str)
        with pytest.raises(SigmaYAMLError, match="mapping keys must be strings"):
            SigmaCollection.from_yaml(yaml_str)
