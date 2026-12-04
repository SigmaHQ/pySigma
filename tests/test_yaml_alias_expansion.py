import pytest
import yaml

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import (
    SigmaCollectionError,
    SigmaDetectionError,
    SigmaError,
    SigmaFilterError,
)
from sigma.filters import SigmaFilter, SigmaGlobalFilter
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


def test_collection_global_expansion_budget():
    # Each document stays below the alias limit, but the global document is merged into and
    # parsed for every following document.
    yaml_str = (
        "action: global
title: t
logsource: {product: x}
"
        "detection: {s: {f: v}, condition: s}
x:
" + ALIAS_BLOCK + "---
{}
" * 10
    )
    with pytest.raises(SigmaCollectionError, match="expand the collection to too many nodes"):
        SigmaCollection.from_yaml(yaml_str)
    collection = SigmaCollection.from_yaml(yaml_str, collect_errors=True)
    assert len(collection.rules) == 2
    assert len(collection.errors) == 8


def test_collection_repeat_expansion_budget():
    yaml_str = (
        "title: t
logsource: {product: x}
detection: {s: {f: [%s]}, condition: s}
"
        % (", ".join(["v"] * 1000))
        + "---
action: repeat
" * 20
    )
    with pytest.raises(SigmaCollectionError, match="expand the collection to too many nodes"):
        SigmaCollection.from_yaml(yaml_str)


def test_collection_repeat_merged_alias_limit():
    # Repeat documents accumulate in the previous rule, the merged rule is checked again.
    yaml_str = (
        "title: t
logsource: {product: x}
detection: {s: {f: v}, condition: s}
"
        + "".join(f"---
action: repeat
k{i}:
" + ALIAS_BLOCK for i in range(2))
    )
    with pytest.raises(SigmaCollectionError, match="YAML aliases expand"):
        SigmaCollection.from_yaml(yaml_str)


def test_collection_global_moderate_use_accepted():
    yaml_str = (
        "action: global
logsource: {product: x}
detection: {s: {f: [a, b, c]}, condition: s}
"
        + "".join(f"---
title: t{i}
" for i in range(50))
    )
    assert len(SigmaCollection.from_yaml(yaml_str).rules) == 50
