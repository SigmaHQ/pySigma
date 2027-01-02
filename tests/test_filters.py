import copy
import re
import uuid
from pathlib import Path
from typing import Callable

import pytest

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaRuleReference
from sigma.exceptions import (
    SigmaLogsourceError,
    SigmaDetectionError,
    SigmaTitleError,
    SigmaFilterConditionError,
    SigmaFilterError,
    SigmaConditionError,
    SigmaFilterRuleReferenceError,
)

from sigma.filters import SigmaFilter, SigmaGlobalFilter
from sigma.processing.conditions import LogsourceCondition
from sigma.backends.test import TextQueryTestBackend
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddFieldnamePrefixTransformation,
    FieldMappingTransformation,
)
from sigma.rule import SigmaLogSource
from .test_conversion_base import test_backend


@pytest.fixture
def sigma_filter():
    return SigmaFilter.from_yaml("""
title: Filter Administrator account
description: The valid administrator account start with adm_
logsource:
    category: process_creation
    product: windows
filter:
  rules:
    - 6f3e2987-db24-4c78-a860-b4f4095a7095 # Data Compressed - rar.exe
    - df0841c0-9846-4e9f-ad8a-7df91571771b # Login on jump host
  selection:
      User|startswith: 'adm_'
  condition: not selection
  """)


@pytest.fixture
def rule_collection():
    return SigmaCollection.from_yaml("""
title: Failed login
id: 6f3e2987-db24-4c78-a860-b4f4095a7095
name: failed_login
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        - EventID: 4625
        - EventID2: 4624
    condition: selection
""")


@pytest.fixture
def event_count_correlation_rule():
    return SigmaCollection.from_yaml("""
title: Failed logon
name: failed_logon
id: df0841c0-9846-4e9f-ad8a-7df91571771b
status: test
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        EventID: 4625
    condition: selection
---
title: Multiple failed logons for a single user (possible brute force attack)
status: test
correlation:
    type: event_count
    rules:
        - failed_logon
    group-by:
        - TargetUserName
        - TargetDomainName
        - fieldB
    timespan: 5m
    condition:
        gte: 10
            """)


def test_filter_valid(sigma_filter):
    assert isinstance(sigma_filter, SigmaFilter)
    assert sigma_filter.title == "Filter Administrator account"
    assert sigma_filter.description == "The valid administrator account start with adm_"
    assert sigma_filter.logsource == SigmaLogSource.from_dict(
        {"category": "process_creation", "product": "windows"}
    )
    assert sigma_filter.filter == SigmaGlobalFilter.from_dict(
        {
            "rules": [
                "6f3e2987-db24-4c78-a860-b4f4095a7095",
                "df0841c0-9846-4e9f-ad8a-7df91571771b",
            ],
            "selection": {"User|startswith": "adm_"},
            "condition": "not selection",
        }
    )


def test_basic_filter_application(sigma_filter, test_backend, rule_collection):
    rule_collection.apply_filters([sigma_filter])

    assert test_backend.convert(rule_collection) == [
        '(EventID=4625 or EventID2=4624) and not User startswith "adm_"'
    ]


def test_basic_filter_application_against_correlation_rule(
    sigma_filter, test_backend, event_count_correlation_rule
):
    event_count_correlation_rule.apply_filters([sigma_filter])

    assert test_backend.convert(event_count_correlation_rule) == [
        'EventID=4625 and not User startswith "adm_"\n'
        "| aggregate window=5min count() as event_count by TargetUserName, "
        "TargetDomainName, mappedB\n"
        "| where event_count >= 10"
    ]


def test_filter_application_to_several_rules(sigma_filter, test_backend, rule_collection):
    rule_copy = copy.deepcopy(rule_collection.rules[0])
    rule_copy.id = uuid.UUID("257f7780-ea6c-48d4-ae8e-2b95b3740d84")
    sigma_filter.filter.rules.append(SigmaRuleReference(str(rule_copy.id)))

    rule_collection.rules.append(rule_copy)
    rule_collection.apply_filters([sigma_filter])

    assert (
        test_backend.convert(rule_collection)
        == ['(EventID=4625 or EventID2=4624) and not User startswith "adm_"'] * 2
    )


def test_filter_with_field_mapping_against_it(sigma_filter, test_backend, rule_collection):
    rule_collection.apply_filters([sigma_filter])

    # Field Mapping
    test_backend.processing_pipeline.items.append(
        ProcessingItem(
            FieldMappingTransformation({"User": "User123"}),
            rule_conditions=[
                LogsourceCondition(**sigma_filter.logsource.to_dict()),
            ],
        )
    )

    assert test_backend.convert(rule_collection) == [
        '(EventID=4625 or EventID2=4624) and not User123 startswith "adm_"'
    ]


_TWO_RULES_YAML = """
title: Rule 1
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image: a.exe
    condition: selection
---
title: Rule 2
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image: b.exe
    condition: selection
"""

_ANY_FILTER_YAML = """
title: Filter SYSTEM
logsource:
    category: process_creation
    product: windows
filter:
  rules: any
  selection:
      User: SYSTEM
  condition: not selection
"""


def test_filter_detections_not_shared_between_rules():
    rule_collection = SigmaCollection.from_yaml(_TWO_RULES_YAML)
    rule_collection.apply_filters([SigmaFilter.from_yaml(_ANY_FILTER_YAML)])
    filter_detections = [
        detection
        for rule in rule_collection.rules
        for name, detection in rule.detection.detections.items()
        if name.startswith("_filt_")
    ]
    assert len(filter_detections) == 2
    assert filter_detections[0] == filter_detections[1]
    assert filter_detections[0] is not filter_detections[1]


def test_filter_with_non_idempotent_transformation_applied_to_several_rules():
    # The field name prefix must be added once per rule, not once more for each further rule
    # the filter is applied to.
    rule_collection = SigmaCollection.from_yaml(_TWO_RULES_YAML)
    rule_collection.apply_filters([SigmaFilter.from_yaml(_ANY_FILTER_YAML)])
    backend = TextQueryTestBackend(
        ProcessingPipeline([ProcessingItem(AddFieldnamePrefixTransformation("p."))])
    )
    assert backend.convert(rule_collection) == [
        "'p.Image'=\"a.exe\" and not 'p.User'=\"SYSTEM\"",
        "'p.Image'=\"b.exe\" and not 'p.User'=\"SYSTEM\"",
    ]


def test_filter_sigma_collection_from_files(test_backend):
    rule_collection = SigmaCollection.load_ruleset(
        [Path("tests/files/rule_valid"), Path("tests/files/filter_valid")]
    )

    assert len(rule_collection.rules) == 1
    assert len(rule_collection.filters) == 1

    assert test_backend.convert(rule_collection) == [
        'EventID=1234 and not ComputerName startswith "DC-"'
    ]


def test_filter_sigma_collection_from_files_duplicated(test_backend):
    rule_collection = SigmaCollection.load_ruleset(
        [
            Path("tests/files/rule_valid"),
            Path("tests/files/filter_valid"),
            Path("tests/files/filter_valid"),
        ]
    )

    assert len(rule_collection.rules) == 1
    assert len(rule_collection.filters) == 2

    assert test_backend.convert(rule_collection) == [
        'EventID=1234 and not ComputerName startswith "DC-" and not ComputerName startswith "DC-"'
    ]


def test_filter_sigma_collection_from_ruleset(sigma_filter, test_backend):
    rule_collection = SigmaCollection.load_ruleset(
        [
            Path("tests/files/correlation_rule_valid"),
        ]
    )

    sigma_filter = SigmaFilter.from_dict(
        {**sigma_filter.to_dict(), **{"logsource": {"category": "test"}}}
    )
    sigma_filter.filter.rules.append(SigmaRuleReference("5d8fd9da-6916-45ef-8d4d-3fa9d19d1a64"))
    rule_collection.apply_filters([sigma_filter])

    assert len(rule_collection.rules) == 6

    assert test_backend.convert(rule_collection) == [
        'mappedA="value1" and mappedB="value2" and not User startswith "adm_"\n'
        "| aggregate window=15min count() as event_count by fieldC, fieldD\n"
        "| where event_count >= 10",
        'mappedA="value1" and mappedB="value2" and not User startswith "adm_"\n'
        "| aggregate window=15min value_count(fieldD) as value_count by fieldC\n"
        "| where value_count < 10",
        'subsearch { mappedA="value1" and mappedB="value2" | set '
        'event_type="base_rule_1" | set field=fieldC }\n'
        'subsearch { mappedA="value3" and mappedB="value4" | set '
        'event_type="base_rule_2" | set field=fieldD }\n'
        "\n"
        "| temporal window=15min eventtypes=base_rule_1,base_rule_2 by fieldC\n"
        "\n"
        "| where eventtype_count >= 2",
    ]


def test_invalid_rule_id_matching(sigma_filter, test_backend, rule_collection):
    # Change the rule id to something else
    rule_collection.rules[0].id = "invalid-id"
    rule_collection.apply_filters([sigma_filter])

    assert test_backend.convert(rule_collection) == ["EventID=4625 or EventID2=4624"]


def test_filter_with_rules_any(sigma_filter, test_backend, rule_collection):
    # When rules field is "any", filter should apply to all rules matching the logsource
    sigma_filter.filter.rules = "any"
    rule_collection.apply_filters([sigma_filter])

    assert test_backend.convert(rule_collection) == [
        '(EventID=4625 or EventID2=4624) and not User startswith "adm_"'
    ]


def test_filter_with_rules_any_applies_to_all_matching_logsource(test_backend):
    # Test that a filter with rules: any applies to all rules with matching logsource
    filter_yaml = """
title: Filter Administrator account
description: Filters all process creation events
logsource:
    category: process_creation
    product: windows
filter:
  rules: any
  selection:
      User|startswith: 'adm_'
  condition: not selection
"""

    rules_yaml = """
title: Rule 1
id: 11111111-1111-1111-1111-111111111111
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        EventID: 4688
    condition: selection
---
title: Rule 2
id: 22222222-2222-2222-2222-222222222222
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'test'
    condition: selection
---
title: Rule 3 - Different logsource
id: 33333333-3333-3333-3333-333333333333
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        DestinationPort: 443
    condition: selection
"""

    sigma_filter = SigmaFilter.from_yaml(filter_yaml)
    rule_collection = SigmaCollection.from_yaml(rules_yaml)
    rule_collection.apply_filters([sigma_filter])

    result = test_backend.convert(rule_collection)

    # First two rules should have filter applied (matching logsource)
    assert result[0] == 'EventID=4688 and not User startswith "adm_"'
    assert result[1] == 'CommandLine contains "test" and not User startswith "adm_"'
    # Third rule should not have filter applied (different logsource)
    assert result[2] == "DestinationPort=443"


def test_filter_with_rules_any_partial_logsource_matching(test_backend):
    # Test partial logsource matching - filter with fewer attributes matches rules with more attributes
    filter_yaml = """
title: Filter all Windows events
description: Filters all windows events regardless of category
logsource:
    product: windows
filter:
  rules: any
  selection:
      User|startswith: 'SYSTEM'
  condition: not selection
"""

    rules_yaml = """
title: Process Creation Rule
id: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        EventID: 4688
    condition: selection
---
title: Network Connection Rule
id: bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        DestinationPort: 443
    condition: selection
---
title: Linux Process Rule - Different product
id: cccccccc-cccc-cccc-cccc-cccccccccccc
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        EventID: 1
    condition: selection
"""

    sigma_filter = SigmaFilter.from_yaml(filter_yaml)
    rule_collection = SigmaCollection.from_yaml(rules_yaml)
    rule_collection.apply_filters([sigma_filter])

    result = test_backend.convert(rule_collection)

    # First two rules should have filter applied (both have product: windows)
    assert result[0] == 'EventID=4688 and not User startswith "SYSTEM"'
    assert result[1] == 'DestinationPort=443 and not User startswith "SYSTEM"'
    # Third rule should not have filter applied (different product)
    assert result[2] == "EventID=1"


def test_filter_with_rules_any_field_more_specific_logsource_no_match(test_backend):
    # Test that filter with MORE specific logsource does NOT match rules with less specific logsource
    filter_yaml = """
title: Filter specific process creation
description: Only applies to process_creation category with security service
logsource:
    category: process_creation
    product: windows
    service: security
filter:
  rules: any
  selection:
      User|startswith: 'admin'
  condition: not selection
"""

    rules_yaml = """
title: Rule with matching logsource
id: dddddddd-dddd-dddd-dddd-dddddddddddd
logsource:
    category: process_creation
    product: windows
    service: security
detection:
    selection:
        EventID: 4688
    condition: selection
---
title: Rule with less specific logsource - no service
id: eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine: test.exe
    condition: selection
"""

    sigma_filter = SigmaFilter.from_yaml(filter_yaml)
    rule_collection = SigmaCollection.from_yaml(rules_yaml)
    rule_collection.apply_filters([sigma_filter])

    result = test_backend.convert(rule_collection)

    # First rule should have filter applied (exact match)
    assert result[0] == 'EventID=4688 and not User startswith "admin"'
    # Second rule should NOT have filter applied (filter is more specific)
    assert result[1] == 'CommandLine="test.exe"'


def test_filter_with_rules_any_field_excludes_correlation_rules(test_backend):
    # Test that filters with rules: any do not apply to correlation rules
    # This test uses the event_count_correlation_rule pattern but with matching logsource
    filter_yaml = """
title: Filter test events
description: Should not apply to correlation rules but should apply to base rules
logsource:
    category: process_creation
    product: windows
filter:
  rules: any
  selection:
      User: admin
  condition: not selection
"""

    rules_yaml = """
title: Failed logon
name: failed_logon
id: ffffffff-ffff-ffff-ffff-ffffffffffff
status: test
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        EventID: 4625
    condition: selection
---
title: Multiple failed logons for a single user
status: test
correlation:
    type: event_count
    rules:
        - failed_logon
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 10
"""

    sigma_filter = SigmaFilter.from_yaml(filter_yaml)
    rule_collection = SigmaCollection.from_yaml(rules_yaml)
    rule_collection.apply_filters([sigma_filter])

    result = test_backend.convert(rule_collection)

    # Should return correlation rule output which includes the base rule with filter applied
    # The correlation rule itself shouldn't have the filter applied to its correlation logic
    assert len(result) == 1
    assert 'EventID=4625 and not User="admin"' in result[0]
    # Verify correlation logic is present
    assert "aggregate window=5min" in result[0]


def test_filter_with_empty_rules_list_converts_to_any(test_backend):
    # Test that explicitly setting rules=[] is converted to "any"
    filter_yaml = """
title: Filter with empty rules list
description: Empty rules list should match all rules with matching logsource
logsource:
    product: windows
filter:
  rules: []
  selection:
      User: admin
  condition: not selection
"""

    rules_yaml = """
title: Test Rule
id: 12345678-1234-1234-1234-123456789012
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
"""

    sigma_filter = SigmaFilter.from_yaml(filter_yaml)
    rule_collection = SigmaCollection.from_yaml(rules_yaml)
    rule_collection.apply_filters([sigma_filter])

    result = test_backend.convert(rule_collection)

    # Filter should apply since rules=[] is converted to "any"
    assert result[0] == 'EventID=1 and not User="admin"'


def test_filter_missing_rules_field_raises_error():
    # Test that a filter without a rules field raises an error
    filter_yaml = """
title: Filter without rules field
description: This should raise an error
logsource:
    product: windows
filter:
  selection:
      User: admin
  condition: not selection
"""

    with pytest.raises(SigmaFilterRuleReferenceError, match="must have a 'rules' field"):
        SigmaFilter.from_yaml(filter_yaml)


# Validation Errors
@pytest.mark.parametrize(
    "transformation,error",
    [
        [lambda sf: sf.pop("logsource", None), SigmaLogsourceError],
        [lambda sf: sf.pop("filter", None), SigmaFilterError],
        [lambda sf: sf.pop("title", None), SigmaTitleError],
        [lambda sf: sf["filter"].pop("condition", None), SigmaFilterConditionError],
        [lambda sf: sf["filter"].pop("selection", None), SigmaDetectionError],
        # Set the value to None
        [lambda sf: sf.update({"logsource": None}), SigmaLogsourceError],
        [lambda sf: sf.update({"filter": None}), SigmaFilterError],
        [lambda sf: sf.update({"title": None}), SigmaTitleError],
        [lambda sf: sf["filter"].update({"condition": None}), SigmaFilterConditionError],
    ],
)
def test_filter_validation_errors(transformation: Callable, error, sigma_filter):
    # Create a copy of the sigma_filter dictionary to avoid modifying the original
    sf_copy = sigma_filter.to_dict()

    # Apply the transformation to the copied dictionary
    transformation(sf_copy)

    with pytest.raises(error):
        SigmaFilter.from_dict(sf_copy)


def test_sigma_filter_with_multiple_conditions_raises_error(sigma_filter):
    # Create a copy of the sigma_filter dictionary to avoid modifying the original
    sf_copy = sigma_filter.to_dict()

    sf_copy["filter"]["condition"] = ["selection", "not selection"]

    with pytest.raises(SigmaFilterConditionError):
        SigmaFilter.from_dict(sf_copy)


def test_filter_exact_matching(rule_collection, test_backend, sigma_filter):
    sigma_filter.filter = SigmaGlobalFilter.from_dict(
        {
            "rules": [
                "6f3e2987-db24-4c78-a860-b4f4095a7095",
            ],
            "filter": {"User|startswith": "adm_"},
            "condition": "not filter_with_suffix",
        }
    )

    rule_collection.rules += [sigma_filter]

    with pytest.raises(SigmaConditionError):
        test_backend.convert(rule_collection)


@pytest.mark.parametrize(
    "filter_condition",
    [
        "not filter",
        "not (filter)",
        "not ( filter)",
        "not (filter )",
        "not ( filter )",
        "not (   filter   )",
        "not ((filter))",
        "not (((filter)))",
    ],
)
def test_filter_exact_matching_brackets(
    rule_collection, test_backend, sigma_filter, filter_condition
):
    sigma_filter.filter = SigmaGlobalFilter.from_dict(
        {
            "rules": [
                "6f3e2987-db24-4c78-a860-b4f4095a7095",
            ],
            "filter": {"User|startswith": "adm_"},
            "condition": filter_condition,
        }
    )

    rule_collection.rules += [sigma_filter]

    assert test_backend.convert(rule_collection) == [
        '(EventID=4625 or EventID2=4624) and not User startswith "adm_"'
    ]


@pytest.mark.skip("Decision on whether filters should support selection confusion is pending")
def test_filter_selection_confusion(rule_collection, test_backend, sigma_filter):
    """
    This test targets a weird quirk of how we do Filtering, where the filter can just use a
    selection condition as a filter condition. It's probably not desired behaviour, as you'd
    rarely want to filter on a selection condition, and it implies that every rule referenced
    also has to have a selection condition.
    """
    sigma_filter.filter = SigmaGlobalFilter.from_dict(
        {
            "rules": [
                "6f3e2987-db24-4c78-a860-b4f4095a7095",
            ],
            "filter": {"User|startswith": "adm_"},
            "condition": "not selection",
        }
    )

    rule_collection.rules += [sigma_filter]

    assert test_backend.convert(rule_collection) == [
        '(EventID=4625 or EventID2=4624) and not User startswith "adm_"'
    ]


def test_filter_single_string_rule_reference():
    """Test SigmaGlobalFilter with a single string rule reference (not 'any')."""
    gf = SigmaGlobalFilter.from_dict(
        {
            "rules": "6f3e2987-db24-4c78-a860-b4f4095a7095",
            "selection": {"User|startswith": "adm_"},
            "condition": "not selection",
        }
    )
    assert isinstance(gf.rules, list)
    assert len(gf.rules) == 1
    assert gf.rules[0].reference == "6f3e2987-db24-4c78-a860-b4f4095a7095"


def test_filter_invalid_rules_type():
    """Test SigmaGlobalFilter with invalid rules type raises error."""
    with pytest.raises(SigmaFilterRuleReferenceError, match="must be 'any'"):
        SigmaGlobalFilter.from_dict(
            {
                "rules": 12345,
                "selection": {"User|startswith": "adm_"},
                "condition": "not selection",
            }
        )


@pytest.mark.parametrize("reference", [0, 1, True, {"id": "abc"}, ["abc"], None])
def test_filter_non_string_rule_reference(reference):
    """Non-string entries in the rules list are rejected instead of being looked up."""
    with pytest.raises(SigmaFilterRuleReferenceError, match="must be a rule ID or name"):
        SigmaGlobalFilter.from_dict(
            {
                "rules": ["6f3e2987-db24-4c78-a860-b4f4095a7095", reference],
                "selection": {"User|startswith": "adm_"},
                "condition": "not selection",
            }
        )


def test_filter_non_string_rule_reference_collected():
    """A non-string rule reference is collected as error and the filter isn't applied."""
    collection = SigmaCollection.from_yaml(
        """
title: Rule
id: 5013332f-8a70-4e04-bcc1-06a98a2cca2e
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
---
title: Filter
logsource:
    category: test
filter:
    rules:
        - 0
    selection:
        User: admin
    condition: not selection
""",
        collect_errors=True,
    )
    errors = collection.filters[0].errors
    assert len(errors) == 1
    assert isinstance(errors[0], SigmaFilterRuleReferenceError)
    assert TextQueryTestBackend().convert(collection) == ['field="value"']


def test_filter_to_dict_with_any_rules():
    """Test SigmaGlobalFilter to_dict with 'any' rules."""
    gf = SigmaGlobalFilter.from_dict(
        {
            "rules": "any",
            "selection": {"User|startswith": "adm_"},
            "condition": "not selection",
        }
    )
    d = gf.to_dict()
    assert d["rules"] == "any"


def test_filter_to_dict_with_list_rules():
    """Test SigmaGlobalFilter to_dict with list rules."""
    gf = SigmaGlobalFilter.from_dict(
        {
            "rules": ["6f3e2987-db24-4c78-a860-b4f4095a7095"],
            "selection": {"User|startswith": "adm_"},
            "condition": "not selection",
        }
    )
    d = gf.to_dict()
    assert isinstance(d["rules"], list)
    assert d["rules"] == ["6f3e2987-db24-4c78-a860-b4f4095a7095"]


def test_filter_rule_reference_not_found(test_backend):
    """Test filter with rule references that don't match any rules."""
    sigma_filter = SigmaFilter.from_yaml("""
title: Filter with nonexistent rule
logsource:
    category: process_creation
    product: windows
filter:
  rules:
    - 00000000-0000-0000-0000-000000000000
  selection:
      User|startswith: 'adm_'
  condition: not selection
""")
    rule = SigmaCollection.from_yaml("""
title: Test Rule
id: 6f3e2987-db24-4c78-a860-b4f4095a7095
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        EventID: 4625
    condition: selection
""")
    # Filter with nonexistent rule ref should not apply to any rule
    rule_collection = SigmaCollection(rule.rules + [sigma_filter])
    result = test_backend.convert(rule_collection)
    # The rule should be converted without the filter being applied
    assert result == ["EventID=4625"]


# ---------------------------------------------------------------------------
# Tests for filter conditions that use wildcard ("1/all of pattern_*") syntax
# ---------------------------------------------------------------------------

_RULE_YAML = """
title: Test Rule
id: 6f3e2987-db24-4c78-a860-b4f4095a7095
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        EventID: 4625
    condition: selection
"""

_FILTER_LOGSOURCE = """
logsource:
    category: process_creation
    product: windows
"""

_FILTER_RULES = """
  rules:
    - 6f3e2987-db24-4c78-a860-b4f4095a7095
"""


def test_filter_condition_suffix_wildcard(test_backend):
    """Filter condition '1 of selection_*' should be applied correctly."""
    sigma_filter = SigmaFilter.from_yaml(f"""
title: Filter with suffix wildcard
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  selection_allow:
      User|startswith: 'adm_'
  selection_block:
      User|startswith: 'srv_'
  condition: not 1 of selection_*
""")
    rule_collection = SigmaCollection.from_yaml(_RULE_YAML)
    rule_collection.apply_filters([sigma_filter])
    result = test_backend.convert(rule_collection)
    assert result == ['EventID=4625 and not (User in ("adm_*", "srv_*"))']


def test_filter_condition_prefix_wildcard(test_backend):
    """Filter condition '1 of *_allow' should be applied correctly."""
    sigma_filter = SigmaFilter.from_yaml(f"""
title: Filter with prefix wildcard
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  filter_allow:
      User|startswith: 'adm_'
  extra_allow:
      User|startswith: 'srv_'
  condition: not 1 of *_allow
""")
    rule_collection = SigmaCollection.from_yaml(_RULE_YAML)
    rule_collection.apply_filters([sigma_filter])
    result = test_backend.convert(rule_collection)
    assert result == ['EventID=4625 and not (User in ("adm_*", "srv_*"))']


def test_filter_condition_all_of_suffix_wildcard(test_backend):
    """Filter condition 'all of selection_*' should be applied correctly."""
    sigma_filter = SigmaFilter.from_yaml(f"""
title: Filter with all-of suffix wildcard
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  selection_a:
      User|startswith: 'adm_'
  selection_b:
      User|startswith: 'srv_'
  condition: not all of selection_*
""")
    rule_collection = SigmaCollection.from_yaml(_RULE_YAML)
    rule_collection.apply_filters([sigma_filter])
    result = test_backend.convert(rule_collection)
    assert result == ['EventID=4625 and not (User contains-all ("adm_*", "srv_*"))']


def test_filter_condition_of_them(test_backend):
    """Filter condition '1 of them' should match all filter detections."""
    sigma_filter = SigmaFilter.from_yaml(f"""
title: Filter with 1-of-them
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  filter_admin:
      User|startswith: 'adm_'
  filter_service:
      User|startswith: 'srv_'
  condition: not 1 of them
""")
    rule_collection = SigmaCollection.from_yaml(_RULE_YAML)
    rule_collection.apply_filters([sigma_filter])
    result = test_backend.convert(rule_collection)
    assert result == ['EventID=4625 and not (User in ("adm_*", "srv_*"))']


def test_filter_condition_wildcard_does_not_match_rule_identifiers(test_backend):
    """Filter wildcard pattern must not accidentally match rule detection identifiers.

    The pattern ``selection*`` (no underscore before the wildcard) would match both
    ``selection_filter`` (the filter identifier) *and* ``selection`` (the rule's own
    detection identifier) if the isolation logic were absent.  With isolation the
    filter identifier is renamed to ``_filt_<rand>_selection_filter`` and the pattern
    is rewritten to ``_filt_<rand>_selection*``, which only matches the renamed filter
    identifier and never the rule's plain ``selection`` identifier.
    """
    sigma_filter = SigmaFilter.from_yaml(f"""
title: Filter with wildcard that shares prefix with rule identifier
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  selection_filter:
      User|startswith: 'adm_'
  condition: not 1 of selection*
""")
    # The rule also has a 'selection' detection.  After applying the filter the rule's
    # own 'selection' identifier must not be consumed by the filter's wildcard pattern.
    rule_collection = SigmaCollection.from_yaml(_RULE_YAML)
    rule_collection.apply_filters([sigma_filter])
    result = test_backend.convert(rule_collection)
    assert result == ['EventID=4625 and not User startswith "adm_"']


def test_filter_condition_multiple_filters_with_wildcards(test_backend):
    """Two filters, each using a wildcard condition, should both be applied."""
    sigma_filter_1 = SigmaFilter.from_yaml(f"""
title: Filter 1
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  selection_admin:
      User|startswith: 'adm_'
  condition: not 1 of selection_*
""")
    sigma_filter_2 = SigmaFilter.from_yaml(f"""
title: Filter 2
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  selection_service:
      User|startswith: 'srv_'
  condition: not 1 of selection_*
""")
    rule_collection = SigmaCollection.from_yaml(_RULE_YAML)
    rule_collection.apply_filters([sigma_filter_1, sigma_filter_2])
    result = test_backend.convert(rule_collection)
    assert result == ['EventID=4625 and not User startswith "adm_" and not User startswith "srv_"']


@pytest.mark.parametrize(
    "identifier",
    [
        "_filter",
        "__filter",
        "-filter",
        "_filter_admin",
        "2nd_filter",
        "1filter",
        "filter-admin",
    ],
)
def test_filter_condition_identifier_not_starting_with_letter(test_backend, identifier):
    """Filter detection identifiers may start with '_' or a digit, like in rule conditions."""
    sigma_filter = SigmaFilter.from_yaml(f"""
title: Filter with identifier {identifier}
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  {identifier}:
      User|startswith: 'adm_'
  condition: not {identifier}
""")
    rule_collection = SigmaCollection.from_yaml(_RULE_YAML)
    rule_collection.apply_filters([sigma_filter])
    result = test_backend.convert(rule_collection)
    assert result == ['EventID=4625 and not User startswith "adm_"']


def test_filter_condition_identifier_not_starting_with_letter_rewritten_completely():
    """The whole identifier is prefixed, the leading '_' isn't left in front of the prefix."""
    sigma_filter = SigmaFilter.from_yaml(f"""
title: Filter with underscore identifier
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  _filter:
      User|startswith: 'adm_'
  2nd_filter:
      User|startswith: 'srv_'
  condition: not _filter and not 2nd_filter
""")
    rule = SigmaCollection.from_yaml(_RULE_YAML).rules[0]
    sigma_filter.apply_on_rule(rule)

    m = re.fullmatch(
        r"\(selection\) and \(not (_filt_[a-z]{10})__filter and not (_filt_[a-z]{10})_2nd_filter\)",
        rule.detection.condition[0],
    )
    assert m is not None, rule.detection.condition[0]
    prefix = m.group(1)
    assert m.group(2) == prefix
    assert set(rule.detection.detections.keys()) == {
        "selection",
        prefix + "__filter",
        prefix + "_2nd_filter",
    }


def test_filter_condition_wildcard_identifier_starting_with_underscore(test_backend):
    """Identifier patterns starting with '_' are rewritten like other patterns."""
    sigma_filter = SigmaFilter.from_yaml(f"""
title: Filter with underscore wildcard
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  _filter_admin:
      User|startswith: 'adm_'
  _filter_service:
      User|startswith: 'srv_'
  condition: not 1 of _filter_*
""")
    rule_collection = SigmaCollection.from_yaml(_RULE_YAML)
    rule_collection.apply_filters([sigma_filter])
    result = test_backend.convert(rule_collection)
    assert result == ['EventID=4625 and not (User in ("adm_*", "srv_*"))']


def test_filter_condition_wildcard_identifier_with_dash(test_backend):
    """Identifier patterns may contain '-' like identifiers and are rewritten as one token."""
    sigma_filter = SigmaFilter.from_yaml(f"""
title: Filter with dashed wildcard
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  -filter-admin:
      User|startswith: 'adm_'
  -filter-service:
      User|startswith: 'srv_'
  condition: not 1 of -filter-*
""")
    rule_collection = SigmaCollection.from_yaml(_RULE_YAML)
    rule_collection.apply_filters([sigma_filter])
    result = test_backend.convert(rule_collection)
    assert result == ['EventID=4625 and not (User in ("adm_*", "srv_*"))']


@pytest.mark.parametrize("identifier", ["Any", "All", "Of", "Or", "AND", "NOT"])
def test_filter_condition_keywords_case_sensitive(test_backend, identifier):
    """Condition keywords are case-sensitive in the condition grammar, so identifiers that only
    differ in case from a keyword must be rewritten like any other identifier."""
    sigma_filter = SigmaFilter.from_yaml(f"""
title: Filter with identifier {identifier}
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  {identifier}:
      User|startswith: 'adm_'
  condition: not {identifier}
""")
    rule_collection = SigmaCollection.from_yaml(_RULE_YAML)
    rule_collection.apply_filters([sigma_filter])
    result = test_backend.convert(rule_collection)
    assert result == ['EventID=4625 and not User startswith "adm_"']


def test_filter_condition_quantifier_keyword_one_not_prefixed():
    """The quantifier '1' is matched as a token now and must still be left unchanged."""
    sigma_filter = SigmaFilter.from_yaml(f"""
title: Filter with 1 of
{_FILTER_LOGSOURCE}
filter:
{_FILTER_RULES}
  filter_admin:
      User|startswith: 'adm_'
  condition: not 1 of filter_*
""")
    rule = SigmaCollection.from_yaml(_RULE_YAML).rules[0]
    sigma_filter.apply_on_rule(rule)
    assert re.fullmatch(
        r"\(selection\) and \(not 1 of _filt_[a-z]{10}_filter_\*\)",
        rule.detection.condition[0],
    ), rule.detection.condition[0]


def test_sigmafilter_collect_errors():
    """collect_errors=True must return the errors instead of raising an UnboundLocalError
    when both the logsource and filter fail to parse."""
    sigma_filter = SigmaFilter.from_dict({"title": "Test"}, collect_errors=True)
    assert {error.__class__ for error in sigma_filter.errors} == {
        SigmaLogsourceError,
        SigmaFilterError,
    }


def test_sigmafilter_collect_errors_false_raises():
    """Without collect_errors the first recognized error is raised as a SigmaError."""
    with pytest.raises(SigmaLogsourceError):
        SigmaFilter.from_dict({"title": "Test"}, collect_errors=False)


def test_filter_without_logsource_is_not_applied():
    """A filter whose log source is missing carries an error and must not break the other rules."""
    collection = SigmaCollection.from_yaml(
        """
title: Rule
logsource:
    category: test
detection:
    sel:
        field: value
    condition: sel
---
title: Filter
filter:
    rules: any
    excluded:
        user: admin
    condition: not excluded
""",
        collect_errors=True,
    )
    assert [type(e) for e in collection.errors] == [SigmaLogsourceError]
    assert len(collection.rules) == 1
    assert list(collection.rules[0].detection.detections) == ["sel"]


FILTERED_RULE = """
title: Rule
id: 6f3e2987-db24-4c78-a860-b4f4095a7095
name: rule_name
logsource:
    category: test
detection:
    sel:
        Image: evil.exe
    other:
        Host: x
    condition: {condition}
"""
ADMIN_FILTER = """
title: Filter
logsource:
    category: test
filter:
    rules: {rules}
    excluded:
        User: admin
    other:
        Host: y
    condition: {condition}
"""


def test_rule_condition_with_unbalanced_parentheses_doesnt_evade_filter(test_backend):
    # "(sel) or (sel) and (not excluded)" would match the events that the filter excludes.
    rule = FILTERED_RULE.format(condition="sel) or (sel")
    filter = ADMIN_FILTER.format(rules="any", condition="not excluded")
    collection = SigmaCollection.from_yaml(rule + "---" + filter)
    assert collection.rules[0].detection.condition == ["sel) or (sel"]
    assert list(collection.rules[0].detection.detections) == ["sel", "other"]
    # The rule fails like it does without the filter.
    with pytest.raises(SigmaConditionError, match="Expected end of text"):
        test_backend.convert(collection)
    with pytest.raises(SigmaConditionError, match="Expected end of text"):
        test_backend.convert(SigmaCollection.from_yaml(rule))


@pytest.mark.parametrize("condition", ["(sel", "sel)", ")sel(", "sel) and (other) or (sel"])
def test_rule_condition_with_unbalanced_parentheses_is_left_unchanged(condition, test_backend):
    collection = SigmaCollection.from_yaml(
        FILTERED_RULE.format(condition=condition)
        + "---"
        + ADMIN_FILTER.format(rules="any", condition="not excluded")
    )
    assert collection.rules[0].detection.condition == [condition]
    with pytest.raises(SigmaConditionError):
        test_backend.convert(collection)


def test_rule_with_several_conditions_one_unbalanced_is_left_unchanged():
    rule = FILTERED_RULE.format(condition="[sel, 'sel) or (sel']")
    collection = SigmaCollection.from_yaml(
        rule + "---" + ADMIN_FILTER.format(rules="any", condition="not excluded")
    )
    assert collection.rules[0].detection.condition == ["sel", "sel) or (sel"]


@pytest.mark.parametrize(
    "condition, message",
    [
        ("not excluded) or (other", "Expected end of text"),
        ("(not excluded", "Unbalanced parentheses or expression syntax error"),
        ("not excluded and", "found end of text"),
        ("not", "found end of text"),
        ("not excluded other", "Expected end of text"),
        ("not excluded | count() > 5", "the pipe syntax is not supported"),
    ],
)
def test_filter_with_invalid_condition_rejected(condition, message):
    # "(sel) and (not excluded) or (other)" would make the rule match all events of other.
    filter = ADMIN_FILTER.format(rules="any", condition=condition)
    with pytest.raises(SigmaFilterConditionError, match="filter condition is invalid.*" + message):
        SigmaFilter.from_yaml(filter)
    with pytest.raises(SigmaFilterConditionError, match="filter condition is invalid"):
        SigmaCollection.from_yaml(FILTERED_RULE.format(condition="sel") + "---" + filter)

    # A rejected filter isn't applied to any rule.
    collection = SigmaCollection.from_yaml(
        FILTERED_RULE.format(condition="sel") + "---" + filter, collect_errors=True
    )
    assert [type(e) for e in collection.errors] == [SigmaFilterConditionError]
    assert collection.rules[0].detection.condition == ["sel"]


def test_filter_created_in_code_with_unbalanced_parentheses_rejected(sigma_filter, rule_collection):
    sigma_filter.filter.condition = ["not selection) or (selection"]
    with pytest.raises(SigmaFilterConditionError, match="unbalanced parentheses"):
        sigma_filter.apply_on_rule(rule_collection.rules[0])
    assert rule_collection.rules[0].detection.condition == ["selection"]
    assert list(rule_collection.rules[0].detection.detections) == ["selection"]


@pytest.mark.parametrize(
    "references, applied",
    [
        ("[6f3e2987-db24-4c78-a860-b4f4095a7095]", True),
        ("[6F3E2987-DB24-4C78-A860-B4F4095A7095]", True),
        ("[6f3e2987db244c78a860b4f4095a7095]", True),
        ("[rule_name]", True),
        ("[other_name, rule_name]", True),
        ("[df0841c0-9846-4e9f-ad8a-7df91571771b, rule_name]", True),
        ("[df0841c0-9846-4e9f-ad8a-7df91571771b]", False),
        ("[other_name]", False),
        ("[Rule]", False),  # the title is no reference
    ],
)
def test_filter_rule_references(references, applied):
    collection = SigmaCollection.from_yaml(
        FILTERED_RULE.format(condition="sel")
        + "---"
        + ADMIN_FILTER.format(rules=references, condition="not excluded")
    )
    assert (collection.rules[0].detection.condition != ["sel"]) == applied


def test_filter_reference_that_is_an_identifier_doesnt_match_rule_name():
    # A reference that is a UUID refers to the rule with this identifier only.
    rule = FILTERED_RULE.format(condition="sel").replace(
        "name: rule_name", "name: df0841c0-9846-4e9f-ad8a-7df91571771b"
    )
    collection = SigmaCollection.from_yaml(
        rule
        + "---"
        + ADMIN_FILTER.format(
            rules="[df0841c0-9846-4e9f-ad8a-7df91571771b]", condition="not excluded"
        )
    )
    assert collection.rules[0].detection.condition == ["sel"]


def test_filter_rule_references_changed_after_application(sigma_filter, rule_collection):
    rule = rule_collection.rules[0]
    sigma_filter.filter.rules = [SigmaRuleReference("other_rule")]
    assert sigma_filter.apply_on_rule(rule).detection.condition == ["selection"]
    sigma_filter.filter.rules.append(SigmaRuleReference("failed_login"))
    assert sigma_filter.apply_on_rule(rule).detection.condition != ["selection"]

    other_rule = copy.deepcopy(rule_collection.rules[0])
    other_rule.detection.condition = ["selection"]
    sigma_filter.filter.rules[1].reference = "another_rule"
    assert sigma_filter.apply_on_rule(other_rule).detection.condition == ["selection"]


def test_filter_with_many_rule_references_is_applied_fast():
    # Each reference was looked up in a new collection for each rule: this took 15 seconds.
    rules = "---".join(
        FILTERED_RULE.format(condition="sel")
        .replace("name: rule_name", f"name: rule_{i}")
        .replace("id: 6f3e2987-db24-4c78-a860-b4f4095a7095\n", "")
        for i in range(500)
    )
    references = "[" + ", ".join(f"unknown_{i}" for i in range(4000)) + ", rule_499]"
    collection = SigmaCollection.from_yaml(
        rules + "---" + ADMIN_FILTER.format(rules=references, condition="not excluded")
    )
    filtered = [rule.name for rule in collection.rules if rule.detection.condition != ["sel"]]
    assert filtered == ["rule_499"]


@pytest.mark.parametrize("name", [1, 1.5, True, None, ("a", "b")])
def test_filter_detection_name_not_a_string(name):
    filter = {
        "title": "Filter",
        "logsource": {"category": "test"},
        "filter": {"rules": "any", "excluded": {"User": "admin"}, name: {"User": "x"}}
        | {"condition": "not excluded"},
    }
    with pytest.raises(SigmaFilterError, match="Filter detection name .* must be a string"):
        SigmaFilter.from_dict(filter)
    parsed = SigmaFilter.from_dict(filter, collect_errors=True)
    assert [type(error) for error in parsed.errors] == [SigmaFilterError]

    rule = {
        "title": "Rule",
        "logsource": {"category": "test"},
        "detection": {"sel": {"Image": "evil.exe"}, "condition": "sel"},
    }
    collection = SigmaCollection.from_dicts([rule, filter], collect_errors=True)
    assert [type(error) for error in collection.errors] == [SigmaFilterError]
    assert collection.rules[0].detection.condition == ["sel"]


@pytest.mark.parametrize("document", [["a", "b"], "text", 42])
def test_filter_from_dict_not_a_mapping(document):
    with pytest.raises(SigmaFilterError, match="Sigma rule must be a mapping, got"):
        SigmaFilter.from_dict(document)
    parsed = SigmaFilter.from_dict(document, collect_errors=True)
    assert [type(error) for error in parsed.errors] == [SigmaFilterError]
