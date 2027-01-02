import pytest
import yaml
from datetime import date, datetime
from uuid import UUID
from sigma import conditions
from sigma.collection import SigmaCollection
from sigma.rule import (
    SigmaRuleTag,
    SigmaLogSource,
    SigmaDetectionItem,
    SigmaDetection,
    SigmaDetections,
    SigmaStatus,
    SigmaLevel,
    SigmaRule,
)
from sigma.types import (
    SigmaBool,
    SigmaExpansion,
    SigmaString,
    SigmaNumber,
    SigmaNull,
    SigmaRegularExpression,
    SigmaTimestampPart,
    TimestampPart,
    SigmaCompareExpression,
    SpecialChars,
)
from sigma.modifiers import (
    SigmaBase64Modifier,
    SigmaBase64OffsetModifier,
    SigmaContainsModifier,
    SigmaRegularExpressionModifier,
    SigmaAllModifier,
    SigmaNegateModifier,
)
from sigma.conditions import (
    ConditionFieldEqualsValueExpression,
    ConditionValueExpression,
    SigmaCondition,
    ConditionAND,
    ConditionOR,
    ConditionNOT,
)
import sigma.exceptions as sigma_exceptions
from sigma.rule.base import sanitize_metadata_string
from tests.test_processing_conditions import detection_item
from tests.test_processing_pipeline import processing_item
from yaml.error import YAMLError


### SigmaLevel and SigmaStatus tests ###
def test_sigmalevel_str():
    assert str(SigmaLevel.MEDIUM) == "medium"


def test_sigmalevel_comparation():
    assert SigmaLevel.HIGH == SigmaLevel.HIGH
    assert SigmaLevel.HIGH >= SigmaLevel.LOW
    assert SigmaLevel.HIGH > SigmaLevel.LOW
    assert SigmaLevel.HIGH != SigmaLevel.LOW
    assert SigmaLevel.LOW <= SigmaLevel.HIGH
    assert SigmaLevel.LOW < SigmaLevel.HIGH


def test_sigmalevel_comparation_invalid():
    # Equality and inequality comparisons should return False/True for incompatible types
    assert (SigmaLevel.HIGH == "HIGH") is False
    assert (SigmaLevel.HIGH != "LOW") is True

    # Ordering comparisons should still raise exceptions for incompatible types
    with pytest.raises(sigma_exceptions.SigmaTypeError, match="Must be a SigmaLevel"):
        SigmaLevel.HIGH >= "LOW"
    with pytest.raises(sigma_exceptions.SigmaTypeError, match="Must be a SigmaLevel"):
        SigmaLevel.HIGH > "LOW"
    with pytest.raises(sigma_exceptions.SigmaTypeError, match="Must be a SigmaLevel"):
        SigmaLevel.LOW <= "HIGH"
    with pytest.raises(sigma_exceptions.SigmaTypeError, match="Must be a SigmaLevel"):
        SigmaLevel.LOW < "HIGH"


def test_sigmastatus_str():
    assert str(SigmaStatus.STABLE) == "stable"


def test_sigmastatus_comparation():
    assert SigmaStatus.STABLE == SigmaStatus.STABLE
    assert SigmaStatus.STABLE >= SigmaStatus.EXPERIMENTAL
    assert SigmaStatus.STABLE > SigmaStatus.EXPERIMENTAL
    assert SigmaStatus.STABLE != SigmaStatus.EXPERIMENTAL
    assert SigmaStatus.EXPERIMENTAL <= SigmaStatus.STABLE
    assert SigmaStatus.EXPERIMENTAL < SigmaStatus.STABLE


def test_sigmastatus_comparation_invalid():
    # Equality and inequality comparisons should return False/True for incompatible types
    assert (SigmaStatus.STABLE == "STABLE") is False
    assert (SigmaStatus.STABLE != "EXPERIMENTAL") is True

    # Ordering comparisons should still raise exceptions for incompatible types
    with pytest.raises(sigma_exceptions.SigmaTypeError, match="Must be a SigmaStatus"):
        SigmaStatus.STABLE >= "EXPERIMENTAL"
    with pytest.raises(sigma_exceptions.SigmaTypeError, match="Must be a SigmaStatus"):
        SigmaStatus.STABLE > "EXPERIMENTAL"
    with pytest.raises(sigma_exceptions.SigmaTypeError, match="Must be a SigmaStatus"):
        SigmaStatus.EXPERIMENTAL <= "STABLE"
    with pytest.raises(sigma_exceptions.SigmaTypeError, match="Must be a SigmaStatus"):
        SigmaStatus.EXPERIMENTAL < "STABLE"


def test_sigmastatus_comparation_with_none():
    """Test that SigmaStatus can be compared with None without raising exceptions."""
    assert (None == SigmaStatus.STABLE) is False
    assert (SigmaStatus.STABLE == None) is False
    assert (None != SigmaStatus.STABLE) is True
    assert (SigmaStatus.STABLE != None) is True


def test_sigmalevel_comparation_with_none():
    """Test that SigmaLevel can be compared with None without raising exceptions."""
    assert (None == SigmaLevel.HIGH) is False
    assert (SigmaLevel.HIGH == None) is False
    assert (None != SigmaLevel.HIGH) is True
    assert (SigmaLevel.HIGH != None) is True


### SigmaRuleTag tests ###
def test_sigmaruletag_fromstr():
    assert SigmaRuleTag.from_str("namespace.name") == SigmaRuleTag("namespace", "name")


def test_sigmaruletag_fromstr_nodot():
    with pytest.raises(sigma_exceptions.SigmaValueError, match="must start with namespace"):
        SigmaRuleTag.from_str("tag")


def test_sigmaruletag_fromstr_3dots():
    assert SigmaRuleTag.from_str("namespace.subnamespace.tag") == SigmaRuleTag(
        "namespace", "subnamespace.tag"
    )


def test_sigmaruletag_fromstr_source():
    source = sigma_exceptions.SigmaRuleLocation("test.yml")
    assert SigmaRuleTag.from_str("namespace.name", source).source == source


def test_sigmaruletag_fromstr_nodot_source():
    with pytest.raises(
        sigma_exceptions.SigmaValueError, match="must start with namespace.*test.yml"
    ):
        SigmaRuleTag.from_str("tag", sigma_exceptions.SigmaRuleLocation("test.yml"))


### SigmaLogSource tests ###


def test_sigmalogsource_fromdict():
    logsource = SigmaLogSource.from_dict(
        {
            "category": "category-id",
            "product": "product-id",
            "service": "service-id",
        }
    )
    assert logsource == SigmaLogSource("category-id", "product-id", "service-id")


def test_sigmalogsource_fromdict_no_category():
    logsource = SigmaLogSource.from_dict(
        {
            "product": "product-id",
            "service": "service-id",
        }
    )
    assert logsource == SigmaLogSource(None, "product-id", "service-id")


def test_sigmalogsource_fromdict_no_product():
    logsource = SigmaLogSource.from_dict(
        {
            "category": "category-id",
            "service": "service-id",
        }
    )
    assert logsource == SigmaLogSource("category-id", None, "service-id")


def test_sigmalogsource_fromdict_no_service():
    logsource = SigmaLogSource.from_dict(
        {
            "category": "category-id",
            "product": "product-id",
        }
    )
    assert logsource == SigmaLogSource("category-id", "product-id", None)


def test_sigmalogsource_fromdict_definition():
    logsource = SigmaLogSource.from_dict(
        {"category": "category-id", "product": "product-id", "definition": "use it"}
    )
    assert logsource == SigmaLogSource("category-id", "product-id", None, "use it")


def test_sigmalogsource_fromdict_category_not_str():
    with pytest.raises(sigma_exceptions.SigmaLogsourceError):
        SigmaLogSource.from_dict({"category": 1234, "product": "product-id"})


def test_sigmalogsource_fromdict_product_not_str():
    with pytest.raises(sigma_exceptions.SigmaLogsourceError):
        SigmaLogSource.from_dict({"category": "category-id", "product": {"a": "b"}})


def test_sigmalogsource_fromdict_service_not_str():
    with pytest.raises(sigma_exceptions.SigmaLogsourceError):
        SigmaLogSource.from_dict({"category": "category-id", "service": ["1", "2", "3"]})


@pytest.mark.parametrize(
    "logsource",
    [
        {"category": 0},
        {"product": False},
        {"product": "product-id", "service": []},
        {"category": "category-id", "definition": {}},
    ],
)
def test_sigmalogsource_fromdict_falsy_not_str(logsource):
    with pytest.raises(sigma_exceptions.SigmaLogsourceError, match="must be string"):
        SigmaLogSource.from_dict(logsource)


def test_sigmalogsource_empty():
    with pytest.raises(sigma_exceptions.SigmaLogsourceError, match="can't be empty.*test.yml"):
        SigmaLogSource(None, None, None, source=sigma_exceptions.SigmaRuleLocation("test.yml"))


def test_sigmalogsource_fromdict_definition_not_str():
    with pytest.raises(sigma_exceptions.SigmaLogsourceError):
        SigmaLogSource.from_dict(
            {"category": "category-id", "definition": ["sysmon", "edr", "siem"]}
        )


def test_sigmalogsource_to_dict():
    assert SigmaLogSource("category-id", "product-id", None, "use it").to_dict() == {
        "category": "category-id",
        "product": "product-id",
        "definition": "use it",
    }


def test_sigmalogsource_to_dict_without_source():
    logsource = SigmaLogSource.from_dict(
        {"product": "product-id"}, source=sigma_exceptions.SigmaRuleLocation("test.yml")
    )
    assert logsource.to_dict() == {"product": "product-id"}


def test_sigmalogsource_to_dict_custom_attributes():
    logsource_dict = {
        "category": "category-id",
        "product": "product-id",
        "custom": "value",
        "nested_custom": {"key": ["a", "b"]},
    }
    logsource = SigmaLogSource.from_dict(logsource_dict)
    assert logsource.to_dict() == logsource_dict
    assert SigmaLogSource.from_dict(logsource.to_dict()).custom_attributes == {
        "custom": "value",
        "nested_custom": {"key": ["a", "b"]},
    }


def test_sigmalogsource_str():
    with pytest.raises(
        sigma_exceptions.SigmaLogsourceError,
        match="Sigma logsource must be a valid YAML map.*test.yml",
    ):
        SigmaRule.from_dict(
            {"title": "test", "logsource": "windows"},
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


def test_sigmalogsource_eq():
    assert SigmaLogSource("category", "product", "service") == SigmaLogSource(
        "category", "product", "service"
    )


def test_sigmalogsource_neq():
    assert SigmaLogSource("category", "product", None) != SigmaLogSource(
        "category", "product", "service"
    )


def test_sigmalogsource_in_eq():
    assert SigmaLogSource("category", "product", "service") in SigmaLogSource(
        "category", "product", "service"
    )


def test_sigmalogsource_in():
    assert SigmaLogSource("category", "product", "service") in SigmaLogSource(
        "category", "product", None
    )


def test_sigmalogsource_not_in():
    assert SigmaLogSource("category", None, "service") not in SigmaLogSource(
        None, "product", "service"
    )


def test_sigmalogsource_in_invalid():
    with pytest.raises(sigma_exceptions.SigmaTypeError):
        assert 123 in SigmaLogSource("category", "product", "service")


# SigmaDetectionItem
def test_sigmadetectionitem_keyword_single():
    """Single keyword detection."""
    assert SigmaDetectionItem.from_mapping(None, "value") == SigmaDetectionItem(
        None, [], [SigmaString("value")]
    )


def test_sigmadetectionitem_keyword_single_to_plain():
    """Single keyword detection."""
    assert SigmaDetectionItem(None, [], [SigmaString("value*")]).to_plain() == "value*"


@pytest.mark.parametrize("key", ["field", "field|contains|all"])
def test_sigmadetectionitem_empty_list_to_plain(key):
    item = SigmaDetectionItem.from_mapping(key, [])
    assert item.to_plain() == {key: []}
    assert SigmaDetectionItem.from_mapping(key, item.to_plain()[key]) == item


def test_sigmarule_empty_list_round_trip():
    definition = {
        "title": "Test",
        "logsource": {"category": "test"},
        "detection": {
            "sel": [{"fieldA": [], "fieldB": None}, {"fieldA|contains|all": []}],
            "condition": "sel",
        },
    }
    exported = SigmaRule.from_dict(definition).to_dict()
    assert exported == definition
    assert SigmaRule.from_yaml(yaml.safe_dump(exported)).to_dict() == definition


def test_sigmadetectionitem_disabled_to_plain():
    detection_item = SigmaDetectionItem(
        None,
        [],
        [SigmaString("value*")],
        source=sigma_exceptions.SigmaRuleLocation("test.yml"),
    )
    detection_item.disable_conversion_to_plain()
    with pytest.raises(
        sigma_exceptions.SigmaValueError,
        match="can't be converted to plain data type.*test.yml",
    ):
        detection_item.to_plain()


def test_sigmadetectionitem_is_keyword():
    assert SigmaDetectionItem.from_mapping(None, "value").is_keyword() == True


def test_sigmadetectionitem_is_not_keyword():
    assert SigmaDetectionItem.from_mapping("field", "value").is_keyword() == False


def test_sigmadetectionitem_keyword_list():
    """Keyword list detection."""
    assert SigmaDetectionItem.from_mapping(None, ["string", 123]) == SigmaDetectionItem(
        None, [], [SigmaString("string"), SigmaNumber(123)]
    )


def test_sigmadetectionitem_keyword_list_to_plain():
    """Keyword list detection."""
    assert SigmaDetectionItem(None, [], [SigmaString("string"), SigmaNumber(123)]).to_plain() == [
        "string",
        123,
    ]


def test_sigmadetectionitem_keyword_modifiers():
    """Keyword detection with modifier chain."""
    assert SigmaDetectionItem.from_mapping("key|re", "reg.*exp") == SigmaDetectionItem(
        "key",
        [SigmaRegularExpressionModifier],
        [SigmaRegularExpression("reg.*exp")],
        auto_modifiers=False,
    )


def test_sigmadetectionitem_keyword_modifiers_to_plain():
    """Keyword detection with modifier chain."""
    detection_item = SigmaDetectionItem(
        None, [SigmaBase64Modifier, SigmaContainsModifier], [SigmaString("foobar")]
    )
    assert detection_item.to_plain() == {"|base64|contains": "foobar"}


def test_sigmadetectionitem_unknown_modifier():
    """Keyword detection with modifier chain."""
    with pytest.raises(sigma_exceptions.SigmaModifierError, match="Unknown modifier.*test.yml"):
        SigmaDetectionItem.from_mapping(
            "|foobar", "foobar", source=sigma_exceptions.SigmaRuleLocation("test.yml")
        )


def test_sigmadetectionitem_key_value_single_string():
    """Key-value detection with one value."""
    assert SigmaDetectionItem.from_mapping("key", "value") == SigmaDetectionItem(
        "key", [], [SigmaString("value")]
    )


def test_sigmadetectionitem_key_value_single_string_to_plain():
    """Key-value detection with one value."""
    assert SigmaDetectionItem("key", [], [SigmaString("value")]).to_plain() == {"key": "value"}


def test_sigmadetectionitem_key_value_single_string_modifier_to_plain():
    """
    Key-value detection with one value and contains modifier converted to plain. Important: the
    original value should appear instead of the modified.
    """
    detection_item = SigmaDetectionItem("key", [SigmaContainsModifier], [SigmaString("value")])
    detection_item.apply_modifiers()
    assert detection_item.to_plain() == {"key|contains": "value"}


@pytest.mark.parametrize(
    "plain,expected_plain",
    [
        ("C:\\Temp\\\\*", "C:\\Temp\\\\*"),  # backslash followed by wildcard
        ("C:\\Temp\\\\\\*", "C:\\Temp\\\\\\*"),  # backslash followed by literal asterisk
        ("a\\\\?b", "a\\\\?b"),  # backslash followed by single-character wildcard
        ("C:\\Temp\\foo", "C:\\Temp\\foo"),  # plain backslashes stay unescaped
        ("C:\\Temp\\", "C:\\Temp\\"),  # trailing backslash
        # UNC path with two leading backslashes: only the first one must be escaped
        ("\\\\\\\\server\\share", "\\\\\\server\\share"),
    ],
)
def test_sigmadetectionitem_key_value_backslash_to_plain_roundtrip(plain, expected_plain):
    """Values parsed from the plain representation of a detection item are the original values."""
    detection_item = SigmaDetectionItem.from_mapping("key", plain)
    assert detection_item.to_plain() == {"key": expected_plain}
    assert SigmaDetectionItem.from_mapping("key", expected_plain).value == detection_item.value


def test_sigmadetectionitem_backslash_wildcard_to_plain():
    """A backslash directly before a wildcard must be escaped, else it escapes the wildcard."""
    detection_item = SigmaDetectionItem(
        "key", [], [SigmaString("C:\\Temp\\\\") + SpecialChars.WILDCARD_MULTI]
    )
    assert detection_item.to_plain() == {"key": "C:\\Temp\\\\*"}


def test_sigmarule_backslash_wildcard_to_dict_from_dict_roundtrip():
    rule = SigmaRule.from_yaml("""
title: Test
logsource:
    category: test
detection:
    sel:
        Image: 'C:\\Temp\\\\*'
    condition: sel
""")
    value = rule.detection.detections["sel"].detection_items[0].value
    assert value == [SigmaString("C:\\Temp\\") + SpecialChars.WILDCARD_MULTI]
    assert SigmaRule.from_dict(rule.to_dict()).detection.detections["sel"].detection_items[
        0
    ].value == [SigmaString("C:\\Temp\\") + SpecialChars.WILDCARD_MULTI]


def test_sigmadetectionitem_key_value_single_int():
    """Key-value detection with one integer value."""
    assert SigmaDetectionItem.from_mapping("key", 123) == SigmaDetectionItem(
        "key", [], [SigmaNumber(123)]
    )


def test_sigmadetectionitem_key_value_single_float():
    """Key-value detection with one integer value."""
    assert SigmaDetectionItem.from_mapping("key", 12.34) == SigmaDetectionItem(
        "key", [], [SigmaNumber(12.34)]
    )


def test_sigmadetectionitem_key_value_none():
    """Key-value detection with none value."""
    assert SigmaDetectionItem.from_mapping("key", None) == SigmaDetectionItem(
        "key", [], [SigmaNull()]
    )


def test_sigmadetectionitem_key_value_single_regexp():
    """Key-value detection with one value."""
    assert SigmaDetectionItem.from_mapping("key|re", "reg.*exp") == SigmaDetectionItem(
        "key",
        [SigmaRegularExpressionModifier],
        [SigmaRegularExpression("reg.*exp")],
        auto_modifiers=False,
    )


@pytest.mark.parametrize("value", [123, 1.5, True, None, ["valid", 123]])
@pytest.mark.parametrize("modifiers", ["re", "re|i", "re|expand"])
def test_sigmadetectionitem_key_value_regexp_non_string(value, modifiers):
    """Regular expression modifier with a value that is not a string in the rule."""
    with pytest.raises(
        sigma_exceptions.SigmaTypeError,
        match="Regular expression modifier requires a string value.*Quote the value",
    ):
        SigmaDetectionItem.from_mapping(f"key|{modifiers}", value)


def test_sigmadetectionitem_key_value_single_regexp_to_plain():
    """Key-value detection with one value."""
    assert SigmaDetectionItem.from_mapping("key|re", "reg.*exp").to_plain() == {
        "key|re": "reg.*exp"
    }


def test_sigmadetectionitem_key_value_single_regexp_trailing_backslashes_to_plain():
    """Key-value detection with one value."""
    assert SigmaDetectionItem.from_mapping("key|re", "reg.*exp\\\\").to_plain() == {
        "key|re": "reg.*exp\\\\"
    }


def test_sigmadetectionitem_key_value_list():
    """Key-value detection with value list."""
    assert SigmaDetectionItem.from_mapping("key", ["string", 123]) == SigmaDetectionItem(
        "key", [], [SigmaString("string"), SigmaNumber(123)]
    )


def test_sigmadetectionitem_key_value_list_to_plain():
    """Key-value detection with value list."""
    assert SigmaDetectionItem.from_mapping("key", ["string", 123]).to_plain() == {
        "key": ["string", 123]
    }


def test_sigmadetectionitem_key_value_modifiers():
    """Key-value detection with modifier chain with first modifier expanding value to multiple values"""
    assert SigmaDetectionItem.from_mapping(
        "key|base64offset|contains|all", "foobar"
    ) == SigmaDetectionItem(
        "key",
        [SigmaBase64OffsetModifier, SigmaContainsModifier, SigmaAllModifier],
        [
            SigmaExpansion(
                [
                    SigmaString("*Zm9vYmFy*"),
                    SigmaString("*Zvb2Jhc*"),
                    SigmaString("*mb29iYX*"),
                ]
            )
        ],
        ConditionAND,
        auto_modifiers=False,
    )


def test_sigmadetectionitem_key_value_modifiers_to_plain():
    """Key-value detection with modifier chain with first modifier expanding value to multiple values"""
    assert SigmaDetectionItem.from_mapping(
        "key|base64offset|contains|all", "foobar"
    ).to_plain() == {"key|base64offset|contains|all": "foobar"}


def test_sigmadetectionitem_key_value_modifiers_invalid_re():
    """Invalid regular expression modifier chain."""
    with pytest.raises(sigma_exceptions.SigmaValueError, match="only applicable.*test.yml"):
        SigmaDetectionItem.from_mapping(
            "key|base64|re",
            "value",
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


def test_sigmadetectionitem_fromvalue():
    assert SigmaDetectionItem.from_value("test") == SigmaDetectionItem(
        None, [], [SigmaString("test")]
    )


def test_sigmadetectionitem_processing_item_tracking(processing_item):
    """Key-value detection with one value."""
    detection_item = SigmaDetectionItem.from_mapping("key", "value")
    detection_item.add_applied_processing_item(processing_item)
    assert detection_item.was_processed_by("test")


def test_sigmadetectionitem_invalid_value_type():
    """Test that SigmaDetectionItem raises an error if value is not a list."""
    with pytest.raises(
        sigma_exceptions.SigmaTypeError, match="Value must be a list of SigmaType instances"
    ):
        SigmaDetectionItem(field="key", modifiers=[], value="invalid_value")


def test_sigmadetectionitem_invalid_value_elements():
    """Test that SigmaDetectionItem raises an error if value contains non-SigmaType elements."""
    with pytest.raises(
        sigma_exceptions.SigmaTypeError, match="Value must be a list of SigmaType instances"
    ):
        SigmaDetectionItem(field="key", modifiers=[], value=["valid", 123, object()])


### SigmaDetection tests ###


def test_sigmadetection_items():
    assert (
        SigmaDetection(
            [
                SigmaDetectionItem("key_1", [], [SigmaString("value_1")]),
                SigmaDetectionItem("key_2", [], [SigmaString("value_2")]),
            ]
        ).item_linking
        == ConditionAND
    )


def test_sigmadetection_detections():
    assert (
        SigmaDetection(
            [
                SigmaDetection([SigmaDetectionItem("key_1", [], [SigmaString("value_1")])]),
                SigmaDetection([SigmaDetectionItem("key_2", [], [SigmaString("value_2")])]),
            ]
        ).item_linking
        == ConditionOR
    )


def test_sigmadetection_mixed():
    assert SigmaDetection(
        [
            SigmaDetectionItem("key_1", [], [SigmaString("value_1")]),
            SigmaDetection([SigmaDetectionItem("key_2", [], [SigmaString("value_2")])]),
        ]
    )


def test_sigmadetection_to_plain():
    assert SigmaDetection(
        [
            SigmaDetectionItem("test_str", [], [SigmaString("test")]),
            SigmaDetectionItem("test_num", [], [SigmaNumber(123)]),  # Issue #56
            SigmaDetectionItem("test_bool", [], [SigmaBool(True)]),
            SigmaDetectionItem("test_null", [], [SigmaNull()]),
        ]
    ).to_plain() == {
        "test_str": "test",
        "test_num": 123,
        "test_bool": True,
        "test_null": None,
    }


### SigmaDetections tests ###


def test_sigmadetections_fromdict():
    detections = {
        "keyword_list": [
            "keyword_1",
            "keyword_2",
            3,
        ],
        "test_list_of_maps": [
            {"key1": "value1"},
            {"key2": 2},
        ],
        "test_map": {
            "key1": "value1",
            "key2": 2,
        },
        "single_keyword": "keyword",
    }
    condition = "1 of them"
    sigma_detections = SigmaDetections.from_dict(
        {
            **detections,
            "condition": condition,
        }
    )
    assert sigma_detections == SigmaDetections(
        detections={
            "keyword_list": SigmaDetection(
                [
                    SigmaDetectionItem(
                        None,
                        [],
                        [
                            SigmaString("keyword_1"),
                            SigmaString("keyword_2"),
                            SigmaNumber(3),
                        ],
                    ),
                ]
            ),
            "test_list_of_maps": SigmaDetection(
                [
                    SigmaDetection([SigmaDetectionItem("key1", [], [SigmaString("value1")])]),
                    SigmaDetection([SigmaDetectionItem("key2", [], [SigmaNumber(2)])]),
                ]
            ),
            "test_map": SigmaDetection(
                [
                    SigmaDetectionItem("key1", [], [SigmaString("value1")]),
                    SigmaDetectionItem("key2", [], [SigmaNumber(2)]),
                ]
            ),
            "single_keyword": SigmaDetection(
                [SigmaDetectionItem(None, [], [SigmaString("keyword")])]
            ),
        },
        condition=[condition],
    )
    assert isinstance(sigma_detections.parsed_condition[0], SigmaCondition)


def test_sigmadetections_to_dict_single_condition():
    assert SigmaDetections(
        detections={
            "test": SigmaDetection([SigmaDetectionItem("field", [], [SigmaString("value")])])
        },
        condition=["test"],
    ).to_dict() == {"test": {"field": "value"}, "condition": "test"}


def test_sigmadetections_to_dict_double_condition():
    assert SigmaDetections(
        detections={
            "test": SigmaDetection([SigmaDetectionItem("field", [], [SigmaString("value")])])
        },
        condition=["test", "all of them"],
    ).to_dict() == {"test": {"field": "value"}, "condition": ["test", "all of them"]}


def test_sigmadetections_index():
    assert SigmaDetections(
        detections={
            "foo": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], [SigmaString("keyword_1")]),
                ]
            ),
            "bar": SigmaDetection(
                [
                    SigmaDetectionItem(None, [], [SigmaString("keyword_2")]),
                ]
            ),
        },
        condition=["1 of them"],
    )["foo"] == SigmaDetection(
        [
            SigmaDetectionItem(None, [], [SigmaString("keyword_1")]),
        ]
    )


def test_sigmadetections_fromdict_no_detections():
    with pytest.raises(sigma_exceptions.SigmaDetectionError, match="No detections.*test.yml"):
        SigmaDetections.from_dict(
            {"condition": ["selection"]}, sigma_exceptions.SigmaRuleLocation("test.yml")
        )


def test_sigmadetections_fromdict_no_condition():
    with pytest.raises(
        sigma_exceptions.SigmaConditionError, match="at least one condition.*test.yml"
    ):
        SigmaDetections.from_dict(
            {"selection": {"key": "value"}},
            sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


@pytest.mark.parametrize("condition", [5, [["selection"]], {"k": "selection"}, ["selection", 5]])
def test_sigmadetections_fromdict_non_string_condition(condition):
    with pytest.raises(
        sigma_exceptions.SigmaConditionError, match="string or a list of strings.*test.yml"
    ):
        SigmaDetections.from_dict(
            {"selection": {"key": "value"}, "condition": condition},
            sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


@pytest.mark.parametrize("condition", ["5", "[[selection]]", "{k: selection}"])
def test_sigmarule_non_string_condition_collected(condition):
    parsed = SigmaRule.from_yaml(
        f"""
    title: Test
    logsource:
        product: windows
    detection:
        selection:
            fieldA: valueA
        condition: {condition}
    """,
        collect_errors=True,
    )
    assert [error.__class__ for error in parsed.errors] == [sigma_exceptions.SigmaConditionError]


def test_sigmadetections_empty_condition_list():
    with pytest.raises(
        sigma_exceptions.SigmaConditionError, match="at least one condition.*test.yml"
    ):
        SigmaDetections(
            detections={
                "selection": SigmaDetection([SigmaDetectionItem("key", [], [SigmaString("value")])])
            },
            condition=[],
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


def test_sigmadetections_none_condition():
    with pytest.raises(
        sigma_exceptions.SigmaConditionError, match="at least one condition.*test.yml"
    ):
        SigmaDetections(
            detections={
                "selection": SigmaDetection([SigmaDetectionItem("key", [], [SigmaString("value")])])
            },
            condition=None,
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


def test_sigmadetections_from_to_dict_inversity_with_list_of_dicts():
    detections_dict = {
        "selection": [
            {
                "fieldA": ["value1", "value2"],
                "fieldB": ["value3", "value4"],
            },
            {
                "fieldA": "value5",
                "fieldC": "value6",
            },
        ],
        "condition": "selection",
    }

    detections = SigmaDetections.from_dict(detections_dict)
    assert detections.to_dict() == detections_dict


def test_sigmadetections_from_to_dict_inversity_with_dict_of_lists():
    detections_dict = {
        "selection": {
            "fieldA": ["value1", "value2", "value3"],
            "fieldB": ["value4", "value5"],
        },
        "condition": "selection",
    }

    detections = SigmaDetections.from_dict(detections_dict)
    assert detections.to_dict() == detections_dict


def test_sigmadetections_from_to_dict_inversity_with_dict_of_values():
    detections_dict = {
        "selection": {
            "fieldA": "value1",
            "fieldB": 123,
            "fieldC": True,
        },
        "condition": "selection",
    }

    detections = SigmaDetections.from_dict(detections_dict)
    assert detections.to_dict() == detections_dict


def test_detectionitem_all_modified_key_plain_values_postprocess():
    """
    Test if postprocessed condition result of an all-modified field-bound value list results in an
    AND condition linking all listed values.
    """
    detections = SigmaDetections.from_dict(
        {"selection": {"field|all": ["val1", "val2", 123]}, "condition": "selection"}
    )
    assert detections.parsed_condition[0].parsed == ConditionAND(
        [
            ConditionFieldEqualsValueExpression("field", SigmaString("val1")),
            ConditionFieldEqualsValueExpression("field", SigmaString("val2")),
            ConditionFieldEqualsValueExpression("field", SigmaNumber(123)),
        ]
    )


def test_detectionitem_all_modified_unbound_plain_values_postprocess():
    """
    Test if postprocessed condition result of an all-modified not field-bound value list results in an
    AND condition linking all listed values.
    """
    detections = SigmaDetections.from_dict(
        {"selection": {"|all": ["val1", "val2", 123]}, "condition": "selection"}
    )
    assert detections.parsed_condition[0].parsed == ConditionAND(
        [
            ConditionValueExpression(SigmaString("val1")),
            ConditionValueExpression(SigmaString("val2")),
            ConditionValueExpression(SigmaNumber(123)),
        ]
    )


def test_detectionitem_all_modified_key_special_values_postprocess():
    """
    Test if postprocessed condition result of an all-modified field-bound value list containing
    strings with wildcards results in an AND condition linking all listed values.
    """
    detections = SigmaDetections.from_dict(
        {"selection": {"field|all": ["val1*", "val2", 123]}, "condition": "selection"}
    )
    assert detections.parsed_condition[0].parsed == ConditionAND(
        [
            ConditionFieldEqualsValueExpression("field", SigmaString("val1*")),
            ConditionFieldEqualsValueExpression("field", SigmaString("val2")),
            ConditionFieldEqualsValueExpression("field", SigmaNumber(123)),
        ]
    )


def test_detectionitem_neq_modified_single_value_postprocess():
    """
    Test if postprocessed condition result of a neq-modified field-bound single value results in
    a NOT condition wrapping the field-equals-value expression.
    """
    detections = SigmaDetections.from_dict(
        {"selection": {"field|neq": "val1"}, "condition": "selection"}
    )
    assert detections.parsed_condition[0].parsed == ConditionNOT(
        [ConditionFieldEqualsValueExpression("field", SigmaString("val1"))]
    )


def test_detectionitem_neq_modified_multi_value_postprocess():
    """
    Test if postprocessed condition result of a neq-modified field-bound multi-value list results
    in a NOT condition wrapping the OR-linked field-equals-value expressions.
    """
    detections = SigmaDetections.from_dict(
        {"selection": {"field|neq": ["val1", "val2"]}, "condition": "selection"}
    )
    assert detections.parsed_condition[0].parsed == ConditionNOT(
        [
            ConditionOR(
                [
                    ConditionFieldEqualsValueExpression("field", SigmaString("val1")),
                    ConditionFieldEqualsValueExpression("field", SigmaString("val2")),
                ]
            )
        ]
    )


def test_detectionitem_neq_modified_to_plain():
    """Test that a neq-modified detection item can be serialized back to plain form."""
    assert SigmaDetectionItem.from_mapping("field|neq", "value").to_plain() == {
        "field|neq": "value"
    }


def test_sigmadetection_from_definition_mapping():
    """Test if SigmaDetection can be created from a definition mapping."""
    definition_mapping = {
        "field1": ["value1", "value2"],
        "field2": "value3",
        "field3|re": "regex.*pattern",
    }
    detection = SigmaDetection.from_definition(definition_mapping)
    assert detection.detection_items == [
        SigmaDetectionItem("field1", [], [SigmaString("value1"), SigmaString("value2")]),
        SigmaDetectionItem("field2", [], [SigmaString("value3")]),
        SigmaDetectionItem(
            "field3",
            [SigmaRegularExpressionModifier],
            [SigmaRegularExpression("regex.*pattern")],
            auto_modifiers=False,
        ),
    ]


def test_sigmadetection_from_definition_plain_value():
    detection = SigmaDetection.from_definition("keyword")
    assert detection.detection_items == [SigmaDetectionItem(None, [], [SigmaString("keyword")])]


def test_sigmadetection_from_definition_list_of_values():
    detection = SigmaDetection.from_definition(["value1", "value2"])
    assert detection.detection_items == [
        SigmaDetectionItem(None, [], [SigmaString("value1"), SigmaString("value2")])
    ]


def test_sigmadetection_from_definition_list_of_dicts():
    detection = SigmaDetection.from_definition(
        [
            {"field1": "value1"},
            {"field2": "value2"},
        ]
    )
    assert detection.detection_items == [
        SigmaDetection([SigmaDetectionItem("field1", [], [SigmaString("value1")])]),
        SigmaDetection([SigmaDetectionItem("field2", [], [SigmaString("value2")])]),
    ]


def test_sigmadetection_from_definition_unsupported_type():
    """Test if an unsupported type raises an error."""
    with pytest.raises(sigma_exceptions.SigmaDetectionError, match="Unsupported.*type"):
        SigmaDetection.from_definition(object())


def test_sigmadetection_processing_item_tracking(processing_item):
    """Key-value detection with one value."""
    detection = SigmaDetection(
        [
            SigmaDetectionItem("field1", [], [SigmaString("value1")]),
            SigmaDetectionItem("field2", [], [SigmaString("value2")]),
            SigmaDetection(
                [
                    SigmaDetectionItem("field3", [], [SigmaString("value3")]),
                    SigmaDetectionItem("field4", [], [SigmaString("value4")]),
                ]
            ),
        ]
    )
    detection.add_applied_processing_item(processing_item)
    assert all(
        [
            (
                detection_item.was_processed_by("test")
                if isinstance(detection_item, SigmaDetectionItem)
                else all(
                    [
                        sub_detection_item.was_processed_by("test")
                        for sub_detection_item in detection_item.detection_items
                    ]
                )
            )
            for detection_item in detection.detection_items
        ]
    )


def test_sigmadetection_single_to_plain():
    assert SigmaDetection(
        detection_items=[SigmaDetectionItem("field", [], [SigmaString("value")])]
    ).to_plain() == {"field": "value"}


def test_sigmadetection_multi_dict_to_plain():
    assert SigmaDetection(
        detection_items=[
            SigmaDetectionItem("field1", [], [SigmaString("value1")]),
            SigmaDetectionItem("field2", [], [SigmaString("value2")]),
        ]
    ).to_plain() == {
        "field1": "value1",
        "field2": "value2",
    }


def test_sigmadetection_multi_dict_to_plain_key_collision():
    """Two field names exist in distinct detection items and have to be merged."""
    assert SigmaDetection(
        detection_items=[
            SigmaDetectionItem("field", [], [SigmaString("value1")]),
            SigmaDetectionItem("field", [], [SigmaString("value2")]),
        ]
    ).to_plain() == {"field|all": ["value1", "value2"]}


def test_sigmadetection_multi_dict_to_plain_all_key_collision():
    """Two field names exist in distinct detection items and have to be merged."""
    assert SigmaDetection(
        detection_items=[
            SigmaDetectionItem("field|all", [], [SigmaString("value1")]),
            SigmaDetectionItem("field|all", [], [SigmaString("value2")]),
        ]
    ).to_plain() == {"field|all": ["value1", "value2"]}


def test_sigmadetection_multi_dict_to_plain_all_key_collision_list_values():
    """Two field names exist in distinct detection items and have to be merged."""
    assert SigmaDetection(
        detection_items=[
            SigmaDetectionItem("field|all", [], [SigmaString("value1"), SigmaString("value2")]),
            SigmaDetectionItem("field|all", [], [SigmaString("value3"), SigmaString("value4")]),
        ]
    ).to_plain() == {"field|all": ["value1", "value2", "value3", "value4"]}


def test_sigmadetection_multi_dict_to_plain_key_collision_all():
    assert SigmaDetection(
        detection_items=[
            SigmaDetectionItem("field", [], [SigmaString("value1")]),
            SigmaDetectionItem("field|all", [], [SigmaString("value2"), SigmaString("value3")]),
        ]
    ).to_plain() == {
        "field": "value1",
        "field|all": ["value2", "value3"],
    }


def test_sigmadetection_multi_dict_to_plain_key_collision_lists():
    """
    Two items with the same field value and multiple values can't be merged, because both items are
    implicitely and-linked, while the list items are or-linked. Merging them would cause a semantic
    change because all items must have the same logical linking.
    """
    with pytest.raises(
        sigma_exceptions.SigmaValueError, match="different logical linking.*test.yml"
    ):
        SigmaDetection(
            detection_items=[
                SigmaDetectionItem("field", [], [SigmaString("value1"), SigmaString("value2")]),
                SigmaDetectionItem("field", [], [SigmaString("value3"), SigmaString("value4")]),
            ],
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        ).to_plain()


def test_sigmadetection_multi_dict_to_plain_key_collision_all_2single():
    assert SigmaDetection(
        detection_items=[
            SigmaDetectionItem("field|all", [], [SigmaString("value1"), SigmaString("value2")]),
            SigmaDetectionItem("field", [], [SigmaString("value3")]),
            SigmaDetectionItem("field", [], [SigmaString("value4")]),
        ]
    ).to_plain() == {
        "field|all": [
            SigmaString("value1"),
            SigmaString("value2"),
            SigmaString("value3"),
            SigmaString("value4"),
        ]
    }


def test_sigmadetection_lists_and_plain_to_plain():
    assert SigmaDetection(
        detection_items=[
            SigmaDetectionItem(None, [], [SigmaString("value1")]),
            SigmaDetectionItem(None, [], [SigmaString("value2"), SigmaString("value3")]),
            SigmaDetectionItem(None, [], [SigmaString("value4"), SigmaString("value5")]),
        ]
    ).to_plain() == ["value1", "value2", "value3", "value4", "value5"]


def test_sigmadetection_dict_and_keyword_to_plain():
    with pytest.raises(sigma_exceptions.SigmaValueError, match="Can't convert detection.*test.yml"):
        SigmaDetection(
            detection_items=[
                SigmaDetectionItem("field", [], [SigmaString("value")]),
                SigmaDetectionItem(None, [], [SigmaString("keyword")]),
            ],
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        ).to_plain()


def test_sigmadetection_with_mixed_items_to_plain():
    with pytest.raises(sigma_exceptions.SigmaValueError, match="Can't convert detection.*test.yml"):
        SigmaDetection(
            detection_items=[
                SigmaDetectionItem("field1", [], [SigmaString("value1")]),
                SigmaDetection(
                    [SigmaDetectionItem("field2", [], [SigmaString("value2")])],
                ),
            ],
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        ).to_plain()


def test_sigmadetection_list_of_sigmadetection_to_plain():
    assert SigmaDetection(
        detection_items=[
            SigmaDetection([SigmaDetectionItem("field1", [], [SigmaString("value1")])]),
            SigmaDetection([SigmaDetectionItem("field2", [], [SigmaString("value2")])]),
        ]
    ).to_plain() == [{"field1": "value1"}, {"field2": "value2"}]


def test_sigmadetection_or_linked_items_to_plain():
    # Created by processing, e.g. by mapping one field to multiple fields. Merging the items into
    # a dict would turn the OR into an AND.
    assert SigmaDetection(
        detection_items=[
            SigmaDetectionItem("field1", [], [SigmaString("value")]),
            SigmaDetectionItem("field2", [], [SigmaString("value")]),
        ],
        item_linking=ConditionOR,
    ).to_plain() == [{"field1": "value"}, {"field2": "value"}]


def test_sigmadetection_or_linked_single_item_to_plain():
    assert SigmaDetection(
        detection_items=[SigmaDetectionItem("field", [], [SigmaString("value")])],
        item_linking=ConditionOR,
    ).to_plain() == {"field": "value"}


def test_sigmadetection_or_linked_items_nested_to_plain():
    # An OR-linked sub-detection is inserted into the surrounding list instead of nesting lists.
    assert SigmaDetection(
        detection_items=[
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("value")]),
                    SigmaDetectionItem("field2", [], [SigmaString("value")]),
                ],
                item_linking=ConditionOR,
            ),
            SigmaDetection([SigmaDetectionItem("field3", [], [SigmaString("other")])]),
        ]
    ).to_plain() == [{"field1": "value"}, {"field2": "value"}, {"field3": "other"}]


def test_sigmadetection_single_and_linked_sub_detection_to_plain():
    assert SigmaDetection(
        detection_items=[
            SigmaDetection(
                [
                    SigmaDetectionItem("field1", [], [SigmaString("value")]),
                    SigmaDetectionItem("field2", [], [SigmaString("value")]),
                ],
                item_linking=ConditionOR,
            ),
        ],
        item_linking=ConditionAND,
    ).to_plain() == [{"field1": "value"}, {"field2": "value"}]


def test_sigmadetection_and_linked_sub_detections_to_plain():
    # A list means OR, so several AND-linked sub-detections have no plain representation.
    with pytest.raises(
        sigma_exceptions.SigmaValueError, match="links several sub-detections with AND.*test.yml"
    ):
        SigmaDetection(
            detection_items=[
                SigmaDetection([SigmaDetectionItem("field1", [], [SigmaString("value1")])]),
                SigmaDetection([SigmaDetectionItem("field2", [], [SigmaString("value2")])]),
            ],
            item_linking=ConditionAND,
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        ).to_plain()


### SigmaRule tests ###


def test_sigmarule_fields_not_list():
    with pytest.raises(sigma_exceptions.SigmaFieldsError, match="must be a list.*test.yml"):
        SigmaRule.from_dict(
            {"fields": "test"}, source=sigma_exceptions.SigmaRuleLocation("test.yml")
        )


def test_sigmarule_fields_non_string_item():
    with pytest.raises(
        sigma_exceptions.SigmaFieldsError, match="must be a list of strings.*test.yml"
    ):
        SigmaRule.from_dict(
            {"fields": ["fieldA", ["fieldB"]]},
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


def test_sigmarule_fields_non_string_item_collected():
    parsed = SigmaRule.from_yaml(
        """
    title: Test
    logsource:
        product: windows
    detection:
        selection:
            fieldA: valueA
        condition: selection
    fields: [[fieldA]]
    """,
        collect_errors=True,
    )
    assert [error.__class__ for error in parsed.errors] == [sigma_exceptions.SigmaFieldsError]
    assert parsed.fields == []


@pytest.mark.parametrize(
    "item, expected_errors",
    [
        ("on", {sigma_exceptions.SigmaFieldsError, sigma_exceptions.SigmaConditionError}),
        ("'on'", set()),
    ],
)
def test_sigmarule_fields_and_condition_errors_collected(item, expected_errors):
    rule = """title: {title}
logsource:
    product: windows
detection:
    sel:
        Status: active
    'on':
        Status: enabled
    condition: [sel, {item}]
fields: [Status, {item}]
"""
    rules = "---\n".join(
        [
            rule.format(title="First", item="'on'"),
            rule.format(title="Middle", item=item),
            rule.format(title="Last", item="'on'"),
        ]
    )
    first, middle, last = SigmaCollection.from_yaml(rules, collect_errors=True).rules
    assert first.errors == []
    assert {error.__class__ for error in middle.errors} == expected_errors
    assert last.errors == []


def test_sigmarule_bad_uuid():
    with pytest.raises(sigma_exceptions.SigmaIdentifierError, match="must be an UUID.*test.yml"):
        SigmaRule.from_dict(
            {"id": "no-uuid"}, source=sigma_exceptions.SigmaRuleLocation("test.yml")
        )


@pytest.mark.parametrize("rule_id", [5, ["a"], date(2024, 1, 2)])
def test_sigmarule_non_string_id_raises(rule_id):
    """Non-string rule ids must raise SigmaIdentifierError, not AttributeError or TypeError."""
    with pytest.raises(sigma_exceptions.SigmaIdentifierError, match="must be an UUID"):
        SigmaRule.from_dict({"id": rule_id})


@pytest.mark.parametrize(
    "rule",
    [
        """
    title: Test
    id: 5
    logsource:
        product: windows
    detection:
        selection_1:
            fieldA: valueA
        condition: selection_1
    """,
        """
    title: Test
    id: [a]
    logsource:
        product: windows
    detection:
        selection_1:
            fieldA: valueA
        condition: selection_1
    """,
        """
    title: Test
    id: 2024-01-02
    logsource:
        product: windows
    detection:
        selection_1:
            fieldA: valueA
        condition: selection_1
    """,
    ],
)
def test_sigmarule_non_string_id_collected(rule):
    """Non-string rule ids must be collected as SigmaIdentifierError with collect_errors."""
    parsed = SigmaRule.from_yaml(rule, collect_errors=True)
    assert sigma_exceptions.SigmaIdentifierError in {error.__class__ for error in parsed.errors}
    assert parsed.id is None


def test_sigmarule_bad_name():
    with pytest.raises(sigma_exceptions.SigmaTypeError, match="must be a string.*test.yml"):
        SigmaRule.from_dict({"name": 123}, source=sigma_exceptions.SigmaRuleLocation("test.yml"))


@pytest.mark.parametrize("name", [123, ["a"], {"a": "b"}])
def test_sigmarule_bad_name_collect_errors(name):
    rule = SigmaRule.from_dict({"name": name}, collect_errors=True)
    assert any(isinstance(e, sigma_exceptions.SigmaTypeError) for e in rule.errors)
    assert rule.name is None


def test_sigmarule_empty_name():
    with pytest.raises(sigma_exceptions.SigmaNameError, match="must not be empty.*test.yml"):
        SigmaRule.from_dict({"name": ""}, source=sigma_exceptions.SigmaRuleLocation("test.yml"))


def test_sigmarule_bad_description():
    with pytest.raises(sigma_exceptions.SigmaDescriptionError, match="must be a string.*test.yml"):
        SigmaRule.from_dict(
            {"description": ["1", "2"]}, source=sigma_exceptions.SigmaRuleLocation("test.yml")
        )


def test_sigmarule_bad_level():
    with pytest.raises(
        sigma_exceptions.SigmaLevelError, match="not a valid Sigma rule level.*test.yml"
    ):
        SigmaRule.from_dict({"level": "bad"}, source=sigma_exceptions.SigmaRuleLocation("test.yml"))


def test_sigmarule_bad_status():
    with pytest.raises(
        sigma_exceptions.SigmaStatusError, match="not a valid Sigma rule status.*test.yml"
    ):
        SigmaRule.from_dict(
            {"status": "bad"}, source=sigma_exceptions.SigmaRuleLocation("test.yml")
        )


def test_sigmarule_tags_source():
    source = sigma_exceptions.SigmaRuleLocation("test.yml")
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "tags": ["attack.execution"],
            "logsource": {"category": "test"},
            "detection": {"sel": {"field": "value"}, "condition": "sel"},
        },
        source=source,
    )
    assert rule.tags == [SigmaRuleTag("attack", "execution")]
    assert rule.tags[0].source == source


def test_sigmarule_bad_tag():
    with pytest.raises(
        sigma_exceptions.SigmaValueError, match="must start with namespace.*test.yml"
    ):
        SigmaRule.from_dict(
            {"tags": ["tag"]}, source=sigma_exceptions.SigmaRuleLocation("test.yml")
        )


@pytest.mark.parametrize(
    "related,message",
    [
        (["foo"], "must be maps with an id and type field"),
        ([{"type": "derived"}], "must have an id field"),
        ([{"id": "08fbc97d-0a2f-491c-ae21-8ffcfd3174e9"}], "must have a type field"),
        ([{"id": 123, "type": "derived"}], "identifier must be a string UUID"),
        ([{"id": "no-uuid", "type": "derived"}], "identifier must be an UUID"),
        ([{"id": "08fbc97d-0a2f-491c-ae21-8ffcfd3174e9", "type": 123}], "type must be a string"),
        (
            [{"id": "08fbc97d-0a2f-491c-ae21-8ffcfd3174e9", "type": "same"}],
            "not a Sigma related valid type",
        ),
    ],
)
def test_sigmarule_bad_related(related, message):
    source = sigma_exceptions.SigmaRuleLocation("test.yml")
    with pytest.raises(sigma_exceptions.SigmaRelatedError, match=f"{message}.*test.yml"):
        SigmaRule.from_dict({"related": related}, source=source)

    rule = SigmaRule.from_dict({"related": related}, collect_errors=True, source=source)
    related_errors = [
        error for error in rule.errors if isinstance(error, sigma_exceptions.SigmaRelatedError)
    ]
    assert len(related_errors) == 1
    assert related_errors[0].source == source


def test_sigmarule_bad_status_type():
    with pytest.raises(
        sigma_exceptions.SigmaStatusError, match="Sigma rule status cannot be a list.*test.yml"
    ):
        SigmaRule.from_dict(
            {"status": ["test"]}, source=sigma_exceptions.SigmaRuleLocation("test.yml")
        )


def test_sigmarule_bad_date():
    """This test uses string data type as date representation in yaml"""
    bad_string_dates = (
        "bad",
        " 2024-11-24",
        "2024-11-24 ",
        "2024 11-24",
        "24-11-24",
        "02-02-02",
        "4000-01-01",
        "10000-01-01",
        "2022-01/01",
        "2022/01-01",
    )
    for test_string in bad_string_dates:
        match_string = f"Rule date '{test_string}' is invalid, use yyyy-mm-dd"
        with pytest.raises(sigma_exceptions.SigmaDateError, match=match_string) as ex:
            SigmaRule.from_yaml(f"""
                title: Test
                date: '{test_string}'  # try a string
                logsource:
                    product: foobar
                detection:
                    selection_1:
                        fieldA: valueA
                    condition: selection_1
                """)
            assert False, f"Did not throw SigmaDateError on date {test_string}"


def test_sigmarule_bad_modified():
    """
    This test uses yaml ability to recognize dates.
    Therefore, here 4000-01-01 will be interpreted as a correct yaml date.
    """
    bad_dates = (
        "bad",
        "24-11-24",
        "02-02-02",
        "2024-5-5",
        "10000-01-01",
        "2022-01/01",
        "2022/01-01",
        "2022 01/01",
    )
    for test_string in bad_dates:
        match_string = f"Rule modified '{test_string}' is invalid, use yyyy-mm-dd"
        with pytest.raises(sigma_exceptions.SigmaModifiedError, match=match_string) as ex:
            SigmaRule.from_yaml(f"""
                title: Test
                modified: {test_string}  # this can be recognized as date by yaml parser
                logsource:
                    product: foobar
                detection:
                    selection_1:
                        fieldA: valueA
                    condition: selection_1
                """)
            assert False, f"Did not throw SigmaModifiedError on date {test_string}"


def test_sigmarule_bad_falsepositives():
    with pytest.raises(
        sigma_exceptions.SigmaFalsePositivesError,
        match="Sigma rule falsepositives must be a list.*test.yml",
    ):
        SigmaRule.from_dict(
            {"falsepositives": "bad"}, source=sigma_exceptions.SigmaRuleLocation("test.yml")
        )


def test_sigmarule_bad_references():
    with pytest.raises(
        sigma_exceptions.SigmaReferencesError,
        match="Sigma rule references must be a list.*test.yml",
    ):
        SigmaRule.from_dict(
            {"references": "bad"}, source=sigma_exceptions.SigmaRuleLocation("test.yml")
        )


def test_sigmarule_date():
    expected_date = date(3000, 1, 2)
    rule = SigmaRule.from_yaml("""
    title: Test
    id: cafedead-beef-0000-1111-0123456789ab
    level: medium
    status: test
    date: 3000-01-02
    logsource:
        product: foobar
    detection:
        selection_1:
            fieldA: valueA
        condition: selection_1
    """)
    assert rule is not None
    assert rule.date == expected_date


def test_modified_date():
    validDates = {
        "3000-12-31": date(3000, 12, 31),  # can appear as a generic date in the future
        "2999-04-04": date(2999, 4, 4),
        "2024-11-22": date(2024, 11, 22),
        "1970-01-01": date(1970, 1, 1),  # can appear as a generic date in the past
        "1900-12-31": date(1900, 12, 31),  # not much useful, but correct
        "2024/11/22": date(2024, 11, 22),  # US-based sigmas have such dates
        "2024/1/2": date(2024, 1, 2),
        "1970/1/1": date(1970, 1, 1),
    }
    for test_string, expected_date in validDates.items():
        rule = SigmaRule.from_yaml(f"""
            title: Test
            id: cafedead-beef-0000-1111-0123456789ab
            level: medium
            status: test
            date: {test_string}       # possibly a yaml date
            modified: '{test_string}' # always a string data type converted into date
            logsource:
                product: foobar
            detection:
                selection_1:
                    fieldA: valueA
                condition: selection_1
            """)
        assert rule is not None
        assert rule.date == expected_date, f"bad 'date' for '{test_string}'"
        assert rule.modified == expected_date, f"bad 'modified' for '{test_string}'"


def test_sigmarule_datetime():
    expected_date = datetime(3000, 1, 2, 3, 4, 5)
    rule = SigmaRule.from_yaml("""
    title: Test
    id: cafedead-beef-0000-1111-123456789abc
    level: medium
    status: test
    date: 3000-01-02T03:04:05
    logsource:
        product: foobar
    detection:
        selection_1:
            fieldA: valueA
        condition: selection_1
    """)
    assert rule is not None
    assert rule.date == expected_date


def test_sigmarule_collect_errors():
    rule = SigmaRule.from_yaml(
        """
    title: Test
    id: invalid
    level: invalid
    status: invalid
    date: invalid
    detections:
    detection:
        selection_1:
            Image|test: test.exe
        condition: selection
    """,
        collect_errors=True,
    )
    assert {error.__class__ for error in rule.errors} == {
        sigma_exceptions.SigmaIdentifierError,
        sigma_exceptions.SigmaLevelError,
        sigma_exceptions.SigmaStatusError,
        sigma_exceptions.SigmaDateError,
        sigma_exceptions.SigmaLogsourceError,
        sigma_exceptions.SigmaModifierError,
    }


@pytest.mark.parametrize(
    ("rule", "expected_error"),
    [
        (
            """
    title: Test
    level: 123
    logsource:
        product: windows
    detection:
        selection_1:
            fieldA: valueA
        condition: selection_1
    """,
            sigma_exceptions.SigmaLevelError,
        ),
        (
            """
    title: Test
    tags:
        - 123
    logsource:
        product: windows
    detection:
        selection_1:
            fieldA: valueA
        condition: selection_1
    """,
            sigma_exceptions.SigmaTagError,
        ),
        (
            """
    title: Test
    related:
        - foo
    logsource:
        product: windows
    detection:
        selection_1:
            fieldA: valueA
        condition: selection_1
    """,
            sigma_exceptions.SigmaRelatedError,
        ),
    ],
)
def test_sigmarule_meta_field_type_errors_collected(rule, expected_error):
    """Non-string level, non-string tag and non-map related items must be reported
    as validation errors, not crash with an AttributeError."""
    parsed = SigmaRule.from_yaml(rule, collect_errors=True)
    assert expected_error in {error.__class__ for error in parsed.errors}


def test_sigmarule_meta_field_type_errors_raised():
    """Without collect_errors the first recognized error is raised as a SigmaError."""
    with pytest.raises(sigma_exceptions.SigmaLevelError):
        SigmaRule.from_yaml("""
        title: Test
        level: 123
        logsource:
            product: windows
        detection:
            selection_1:
                fieldA: valueA
            condition: selection_1
        """)


def test_sigmarule_no_logsource():
    with pytest.raises(
        sigma_exceptions.SigmaLogsourceError, match="must have a log source.*test.yml"
    ):
        SigmaRule.from_dict(
            {"title": "azerty"}, source=sigma_exceptions.SigmaRuleLocation("test.yml")
        )


def test_sigmarule_no_detections():
    with pytest.raises(
        sigma_exceptions.SigmaDetectionError, match="must have a detection.*test.yml"
    ):
        SigmaRule.from_dict(
            {"title": "azerty", "logsource": {"category": "category-id"}},
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


def test_sigmarule_detection_not_map():
    with pytest.raises(
        sigma_exceptions.SigmaDetectionError, match="detection must be a valid YAML map.*test.yml"
    ):
        SigmaRule.from_dict(
            {
                "title": "azerty",
                "logsource": {"category": "category-id"},
                "detection": "hello",
            },
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


def test_sigmarule_detection_not_map_collect_errors():
    sigma_rule = SigmaRule.from_dict(
        {
            "title": "azerty",
            "logsource": {"category": "category-id"},
            "detection": ["hello", "world"],
        },
        source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        collect_errors=True,
    )
    assert sigma_rule.errors == [
        sigma_exceptions.SigmaDetectionError(
            "Sigma detection must be a valid YAML map",
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )
    ]


def test_sigmarule_none_to_list():
    sigma_rule = SigmaRule(
        title="Test",
        logsource=SigmaLogSource(category="test"),
        detection=SigmaDetections(
            detections={
                "selection": SigmaDetection(
                    [
                        SigmaDetectionItem(
                            "CommandLine",
                            [SigmaContainsModifier],
                            [SigmaString("*test.exe*")],
                        )
                    ]
                ),
            },
            condition=["selection"],
        ),
    )
    assert all(
        (
            sigma_rule.__getattribute__(field) == []
            for field in ("references", "tags", "fields", "falsepositives")
        )
    )


@pytest.fixture
def sigma_rule():
    return SigmaRule(
        title="Test",
        id=UUID("9a6cafa7-1481-4e64-89a1-1f69ed08618c"),
        name="test",
        taxonomy="test",
        status=SigmaStatus.TEST,
        description="This is a test",
        references=[
            "ref1",
            "ref2",
        ],
        tags=[
            SigmaRuleTag.from_str("attack.execution"),
            SigmaRuleTag.from_str("attack.t1059"),
        ],
        author="Thomas Patzke",
        date=date(2020, 7, 12),
        logsource=SigmaLogSource(
            category="process_creation",
            product="windows",
            service=None,
        ),
        detection=SigmaDetections(
            detections={
                "selection_1": SigmaDetection(
                    [
                        SigmaDetectionItem(
                            "CommandLine",
                            [SigmaContainsModifier],
                            [SigmaString("test.exe")],
                        )
                    ]
                ),
                "selection_2": SigmaDetection(
                    [
                        SigmaDetection(
                            [
                                SigmaDetectionItem(
                                    "CommandLine",
                                    [SigmaContainsModifier],
                                    [SigmaString("test.exe")],
                                )
                            ]
                        ),
                        SigmaDetection(
                            [
                                SigmaDetectionItem(
                                    "CommandLine", [SigmaContainsModifier], [SigmaString("cmd.exe")]
                                )
                            ]
                        ),
                    ]
                ),
                "selection_3": SigmaDetection(
                    [
                        SigmaDetectionItem(
                            None, [], [SigmaString("keyword_1"), SigmaString("keyword_2")]
                        ),
                    ]
                ),
            },
            condition=["1 of them"],
        ),
        fields=[
            "User",
            "CommandLine",
        ],
        falsepositives=[
            "Everything",
        ],
        level=SigmaLevel.LOW,
        scope=[
            "scope1",
            "scope2",
        ],
    )


def test_sigmarule_fromyaml(sigma_rule):
    sigmarule_from_yaml = SigmaRule.from_yaml("""
    title: Test
    id: 9a6cafa7-1481-4e64-89a1-1f69ed08618c
    name: test
    taxonomy: test
    status: test
    description: This is a test
    references:
        - ref1
        - ref2
    tags:
        - attack.execution
        - attack.t1059
    author: Thomas Patzke
    date: 2020-07-12
    logsource:
        category: process_creation
        product: windows
    detection:
        selection_1:
            CommandLine|contains: test.exe
        selection_2:
            - CommandLine|contains: test.exe
            - CommandLine|contains: cmd.exe
        selection_3:
            - keyword_1
            - keyword_2
        condition: 1 of them
    fields:
        - User
        - CommandLine
    falsepositives:
        - Everything
    level: low
    scope:
        - scope1
        - scope2     
    """)
    assert sigmarule_from_yaml == sigma_rule


def test_sigmarule_fromyaml_with_custom_attribute(sigma_rule):
    sigmarule_from_yaml = SigmaRule.from_yaml("""
    title: Test
    id: 9a6cafa7-1481-4e64-89a1-1f69ed08618c
    name: test
    taxonomy: test
    status: test
    description: This is a test
    references:
        - ref1
        - ref2
    tags:
        - attack.execution
        - attack.t1059
    author: Thomas Patzke
    date: 2020-07-12
    logsource:
        category: process_creation
        product: windows
    detection:
        selection_1:
            CommandLine|contains: test.exe
        selection_2:
            - CommandLine|contains: test.exe
            - CommandLine|contains: cmd.exe
        selection_3:
            - keyword_1
            - keyword_2
        condition: 1 of them
    fields:
        - User
        - CommandLine
    falsepositives:
        - Everything
    level: low
    custom: attribute
    scope:
        - scope1
        - scope2    
    """)
    assert sigmarule_from_yaml == sigma_rule
    assert sigmarule_from_yaml.custom_attributes == {"custom": "attribute"}


def test_sigmarule_fromyaml_duplicate_key():
    with pytest.raises(YAMLError, match="Duplicate key"):
        SigmaRule.from_yaml("""
        title: Test
        id: 9a6cafa7-1481-4e64-89a1-1f69ed08618c
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: test.exe
            selection:
                - CommandLine|contains: test.exe
                - CommandLine|contains: cmd.exe
            condition: 1 of them
        level: low
        """)


@pytest.mark.parametrize(
    "item, message",
    [
        ("1: value", "found a key of type int, mapping keys must be strings"),
        ("yes: value", "found a key of type bool, mapping keys must be strings"),
        ("? [a, b]\n        : value", "found a key of type list, mapping keys must be strings"),
        ("field: " + "1" * 5000, "invalid number"),
        ("field: !!int 1:30", "numbers in base 60 are not supported"),
        ("field: 2020-13-45", "invalid timestamp '2020-13-45'"),
    ],
)
def test_sigmarule_fromyaml_invalid_yaml(item, message):
    with pytest.raises(YAMLError, match=message):
        SigmaRule.from_yaml(f"""
title: Test
logsource:
    category: test
detection:
    selection:
        {item}
    condition: selection
""")


def test_sigmarule_fromyaml_merge_key_chain_too_deep():
    # The YAML parser resolves the merge keys of the chain by calling itself for each of them.
    rule = (
        "title: Test\nlogsource: {category: test}\n"
        + "detection: {selection: {field: value}, condition: selection}\n"
        + "aliases:\n  - &m0 {k: v}\n"
        + "".join(f"  - &m{i}\n    <<: *m{i - 1}\n" for i in range(1, 3000))
        + "<<: *m2999\n"
    )
    with pytest.raises(YAMLError, match="YAML is nested too deeply to be parsed"):
        SigmaRule.from_yaml(rule)


def test_sigmarule_fromyaml_empty():
    with pytest.raises(sigma_exceptions.SigmaError):
        SigmaRule.from_yaml("   \n# only a comment\n")


def test_sigmarule_fromyaml_empty_collect_errors():
    sigma_rule = SigmaRule.from_yaml("   \n# only a comment\n", collect_errors=True)
    assert len(sigma_rule.errors) > 0
    assert all(isinstance(e, sigma_exceptions.SigmaError) for e in sigma_rule.errors)


def test_sigmarule_fromyaml_duplicate_key_reports_key():
    with pytest.raises(YAMLError, match="Duplicate key 'selection'"):
        SigmaRule.from_yaml("""
        title: Test
        id: 9a6cafa7-1481-4e64-89a1-1f69ed08618c
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: test.exe
            selection:
                - CommandLine|contains: test.exe
                - CommandLine|contains: cmd.exe
            condition: 1 of them
        level: low
        """)


def test_sigmarule_to_dict(sigma_rule: SigmaRule):
    assert sigma_rule.to_dict() == {
        "title": "Test",
        "id": "9a6cafa7-1481-4e64-89a1-1f69ed08618c",
        "name": "test",
        "taxonomy": "test",
        "status": "test",
        "description": "This is a test",
        "references": [
            "ref1",
            "ref2",
        ],
        "tags": [
            "attack.execution",
            "attack.t1059",
        ],
        "author": "Thomas Patzke",
        "date": "2020-07-12",
        "logsource": {
            "category": "process_creation",
            "product": "windows",
        },
        "detection": {
            "selection_1": {
                "CommandLine|contains": "test.exe",
            },
            "selection_2": [
                {"CommandLine|contains": "test.exe"},
                {"CommandLine|contains": "cmd.exe"},
            ],
            "selection_3": [
                "keyword_1",
                "keyword_2",
            ],
            "condition": "1 of them",
        },
        "fields": ["User", "CommandLine"],
        "falsepositives": [
            "Everything",
        ],
        "level": "low",
        "scope": ["scope1", "scope2"],
    }


@pytest.mark.parametrize(
    "metadata",
    [
        {"license": "MIT"},
        {"taxonomy": "custom"},
        {
            "license": "MIT",
            "taxonomy": "on",
            "related": [
                {"id": "65c4e7a8-f59f-4c23-9035-aabe1a633583", "type": "similar"},
                {"id": "65048a0f-1636-43fd-ac6c-6c40633a481d", "type": "derived"},
            ],
        },
        {"related": []},
        {},
    ],
)
def test_sigmarule_metadata_round_trip(metadata):
    definition = {
        "title": "Test",
        "logsource": {"category": "test"},
        "detection": {"sel": {"field": "value"}, "condition": "sel"},
        **metadata,
    }
    rule = SigmaRule.from_dict(definition)
    exported = rule.to_dict()
    assert exported == definition
    assert SigmaRule.from_dict(exported) == rule
    assert SigmaRule.from_yaml(yaml.safe_dump(exported)).to_dict() == definition


@pytest.mark.parametrize("taxonomy", [["custom"], "", "\t"])
def test_sigmarule_to_dict_skips_invalid_metadata_when_collecting_errors(taxonomy):
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "license": 123,
            "taxonomy": taxonomy,
            "related": [{"type": "derived"}],
            "logsource": {"category": "test"},
            "detection": {"sel": {"field": "value"}, "condition": "sel"},
        },
        collect_errors=True,
    )
    exported = rule.to_dict()
    assert {"license", "taxonomy", "related"}.isdisjoint(exported)
    assert SigmaRule.from_dict(exported).taxonomy == "sigma"


def test_sanitize_metadata_string_removes_control_characters():
    assert sanitize_metadata_string("line\nwith\rcontrols\t") == "linewithcontrols"
    assert sanitize_metadata_string("left\u2028right\u2029") == "leftright"


def test_sigmarule_metadata_sanitization_from_dict():
    rule = SigmaRule.from_dict(
        {
            "title": "Ti\ntle",
            "name": "na\rme",
            "taxonomy": "si\x00gma",
            "description": "de\nsc",
            "license": "MI\rT",
            "references": ["re\nf1", "re\tf2"],
            "tags": ["attack.ex\necution"],
            "author": "Th\romas",
            "fields": ["Com\nmandLine"],
            "falsepositives": ["Every\nthing"],
            "scope": ["scope\n1"],
            "custom": "va\nlue",
            "nested_custom": {
                "text": "line\nline",
                "list": ["a\rb", 1],
                "inner": {"x": "y\tz"},
            },
            "logsource": {
                "category": "process_creation",
                "product": "windows",
            },
            "detection": {
                "selection": {
                    "CommandLine|contains": "test.exe",
                },
                "condition": "selection",
            },
        }
    )

    assert rule.title == "Title"
    assert rule.name == "name"
    assert rule.taxonomy == "sigma"
    assert rule.description == "de sc"
    assert rule.license == "MIT"
    exported = rule.to_dict()
    assert exported["license"] == "MIT"
    assert "taxonomy" not in exported
    assert rule.references == ["ref1", "ref2"]
    assert rule.tags == [SigmaRuleTag("attack", "execution")]
    assert rule.author == "Thomas"
    assert rule.fields == ["CommandLine"]
    assert rule.falsepositives == ["Every thing"]
    assert rule.scope == ["scope1"]
    assert rule.custom_attributes["custom"] == "value"
    assert rule.custom_attributes["nested_custom"] == {
        "text": "lineline",
        "list": ["ab", 1],
        "inner": {"x": "yz"},
    }


def test_sigmarule_multiline_description_preserves_word_boundaries():
    rule = SigmaRule.from_yaml("""
title: Test
id: 5d6c6d2c-1111-4c1c-9f1e-111111111111
description: |
    Sessions (the conversation and the
    Intel record) go to the sessions folder.
logsource:
    category: proxy
detection:
    sel:
        c-useragent: x
    condition: sel
""")
    expected = "Sessions (the conversation and the Intel record) go to the sessions folder. "
    assert rule.description == expected
    assert rule.to_dict()["description"] == expected


@pytest.mark.parametrize(
    "separator",
    ["\n", "\r", "\r\n", "\t", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"],
)
def test_sigmarule_descriptive_metadata_replaces_separators_with_spaces(separator: str):
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "description": f"first{separator}second\x00\x1b\x7f",
            "falsepositives": [f"third{separator}fourth"],
            "logsource": {"category": "test"},
            "detection": {"sel": {"field": "value"}, "condition": "sel"},
        }
    )
    assert rule.description == "first second"
    assert rule.falsepositives == ["third fourth"]
    assert rule.to_dict()["description"] == "first second"

    rule.description = f"changed{separator}description\x00"
    rule.falsepositives = [f"changed{separator}false positive"]
    exported = rule.to_dict()
    assert exported["description"] == "changed description"
    assert exported["falsepositives"] == ["changed false positive"]
    assert SigmaRule.from_dict(exported).description == "changed description"


def test_sigmarule_descriptive_metadata_preserves_plain_text_and_identifiers():
    data = {
        "title": "Test",
        "name": "rule\nname",
        "description": "Plain text with  two spaces.",
        "falsepositives": ["Unknown"],
        "fields": ["Com\nmandLine"],
        "tags": ["attack.ex\necution"],
        "logsource": {"category": "test"},
        "detection": {"sel": {"field": "value"}, "condition": "sel"},
    }
    rule = SigmaRule.from_dict(data)
    assert rule.description == "Plain text with  two spaces."
    assert rule.falsepositives == ["Unknown"]
    assert rule.name == "rulename"
    assert rule.fields == ["CommandLine"]
    assert rule.tags == [SigmaRuleTag("attack", "execution")]

    del data["description"]
    assert SigmaRule.from_dict(data).description is None


def test_empty_detection():
    with pytest.raises(sigma_exceptions.SigmaDetectionError, match="Detection is empty.*test.yml"):
        SigmaDetection([], sigma_exceptions.SigmaRuleLocation("test.yml"))


def test_sigmarule_processing_item_tracking(sigma_rule, processing_item):
    sigma_rule.add_applied_processing_item(processing_item)
    assert sigma_rule.was_processed_by("test")


def test_sigma_rule_overlapping_selections():
    rule = SigmaRule.from_yaml("""
    title: test
    logsource:
        category: test
    detection:
        selection1:
            field|contains|all:
                - str1
                - str2
        selection2:
            field|contains|all:
                - str1
                - str2
                - str3
                - str4
        condition: 1 of selection*
    """)
    cond = rule.detection.parsed_condition[0].parsed
    assert (
        isinstance(cond, ConditionOR)
        and all((isinstance(arg, ConditionAND) for arg in cond.args))
        and [len(ands.args) for ands in cond.args] == [2, 4]
    )


def test_invalid_related_type():
    with pytest.raises(
        sigma_exceptions.SigmaRelatedError, match="same is not a Sigma related valid type"
    ):
        SigmaRule.from_yaml("""
    title: Test
    related:
        - id: 08fbc97d-0a2f-491c-ae21-8ffcfd3174e9
          type: derived
        - id: 929a690e-bef0-4204-a928-ef5e620d6fcc
          type: obsolete
        - id: 929a690e-bef0-4204-a928-ef5e620d6fff
          type: same
    status: test
    logsource:
        category: test
    detection:
        sel:
            field: value
        condition: sel
    """)


def test_invalid_related_id():
    with pytest.raises(
        sigma_exceptions.SigmaRelatedError, match="Sigma related identifier must be an UUID"
    ):
        SigmaRule.from_yaml("""
    title: Test
    related:
        - id: 08fbc97d-0a2f-491c-ae21-8ffcfd3174e9
          type: derived
        - id: 929a690e-bef0-4204-a928-ef5e620d6fc
          type: obsolete
    status: test
    logsource:
        category: test
    detection:
        sel:
            field: value
        condition: sel
    """)


def test_invalid_related_id_subfield():
    with pytest.raises(
        sigma_exceptions.SigmaRelatedError, match="Sigma related must have an id field"
    ):
        SigmaRule.from_yaml("""
    title: Test
    related:
        - uuid: 08fbc97d-0a2f-491c-ae21-8ffcfd3174e9
          type: derived
    status: test
    logsource:
        category: test
    detection:
        sel:
            field: value
        condition: sel
    """)


def test_invalid_related_type_subfield():
    with pytest.raises(
        sigma_exceptions.SigmaRelatedError, match="Sigma related must have a type field"
    ):
        SigmaRule.from_yaml("""
    title: Test
    related:
        - id: 08fbc97d-0a2f-491c-ae21-8ffcfd3174e9
          types: derived
    status: test
    logsource:
        category: test
    detection:
        sel:
            field: value
        condition: sel
    """)


def test_invalid_related_list():
    with pytest.raises(
        sigma_exceptions.SigmaRelatedError, match="Sigma rule related must be a list"
    ):
        SigmaRule.from_yaml("""
    title: Test
    related:
        id: 08fbc97d-0a2f-491c-ae21-8ffcfd3174e9
        types: derived
    status: test
    logsource:
        category: test
    detection:
        sel:
            field: value
        condition: sel
    """)


def test_invalid_related_id_type():
    with pytest.raises(
        sigma_exceptions.SigmaRelatedError, match="Sigma related identifier must be a string UUID"
    ):
        SigmaRule.from_yaml("""
    title: Test
    related:
        - id: 123
          type: derived
    status: test
    logsource:
        category: test
    detection:
        sel:
            field: value
        condition: sel
    """)


def test_invalid_related_type_type():
    with pytest.raises(
        sigma_exceptions.SigmaRelatedError, match="Sigma related type must be a string"
    ):
        SigmaRule.from_yaml("""
    title: Test
    related:
        - id: 08fbc97d-0a2f-491c-ae21-8ffcfd3174e9
          type: 123
    status: test
    logsource:
        category: test
    detection:
        sel:
            field: value
        condition: sel
    """)


def test_invalid_author():
    with pytest.raises(
        sigma_exceptions.SigmaAuthorError, match="Sigma rule author must be a string"
    ):
        rule = SigmaRule.from_yaml("""
        title: Test
        status: test
        author:
            - abc
            - def
        logsource:
            category: test
        detection:
            sel:
                field: value
            condition: sel
        """)


def test_missing_title():
    with pytest.raises(sigma_exceptions.SigmaTitleError, match="Sigma rule must have a title"):
        rule = SigmaRule.from_yaml("""
        status: test
        logsource:
            category: test
        detection:
            sel:
                field: value
            condition: sel
        """)


def test_invalid_title_type():
    with pytest.raises(sigma_exceptions.SigmaTitleError, match="Sigma rule title must be a string"):
        rule = SigmaRule.from_yaml("""
        title:
            - abc
        status: test
        logsource:
            category: test
        detection:
            sel:
                field: value
            condition: sel
        """)


def test_invalid_title_length():
    with pytest.raises(
        sigma_exceptions.SigmaTitleError,
        match="Sigma rule title length must not exceed 256 characters",
    ):
        title = "0123456789 " * 26
        rule = SigmaRule.from_yaml(f"""
        title: {title}
        status: test
        logsource:
            category: test
        detection:
            sel:
                field: value
            condition: sel
        """)


def test_sigma_rule_backreference(sigma_rule):
    sigma_rule_2 = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {
                "category": "process_creation",
                "product": "windows",
            },
            "detection": {
                "selection": {
                    "CommandLine|endswith": "test.exe",
                },
                "condition": "selection",
            },
        }
    )
    sigma_rule.add_backreference(sigma_rule_2)
    assert sigma_rule.referenced_by(sigma_rule_2)
    assert sigma_rule < sigma_rule_2
    assert not sigma_rule_2.referenced_by(sigma_rule)
    assert not sigma_rule_2 < sigma_rule


def test_sigma_rule_conversion_result(sigma_rule):
    conversion_result = ["test1", "test2"]
    sigma_rule.set_conversion_result(conversion_result)
    assert sigma_rule.get_conversion_result() == conversion_result


def test_sigma_rule_conversion_result_no_result(sigma_rule):
    with pytest.raises(
        sigma_exceptions.SigmaConversionError, match="Conversion result not available.*Test"
    ):
        assert sigma_rule.get_conversion_result()


def test_sigma_rule_disable_output(sigma_rule):
    sigma_rule.disable_output()
    assert sigma_rule._output == False


def test_sigmarule_bad_license():
    with pytest.raises(
        sigma_exceptions.SigmaLicenseError,
        match="Sigma rule license must be a string.*test.yml",
    ):
        SigmaRule.from_dict(
            {"title": "test", "license": 1234},
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


def test_sigmarule_bad_scope():
    with pytest.raises(
        sigma_exceptions.SigmaScopeError,
        match="Sigma rule scope must be a list.*test.yml",
    ):
        SigmaRule.from_dict(
            {"title": "test", "scope": "windows AD"},
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


def test_sigmarule_timestamp_modifiers_equals():
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {
                "category": "process_creation",
                "product": "windows",
            },
            "detection": {
                "selection": {
                    "timestamp|minute": 1,
                    "timestamp|hour": 2,
                    "timestamp|day": 3,
                    "timestamp|week": 4,
                    "timestamp|month": 5,
                    "timestamp|year": 6,
                },
                "condition": "selection",
            },
        },
        source=sigma_exceptions.SigmaRuleLocation("test.yml"),
    )
    detection_items = rule.detection["selection"].detection_items
    assert detection_items[0].value[0] == SigmaTimestampPart(TimestampPart.MINUTE, 1)
    assert detection_items[1].value[0] == SigmaTimestampPart(TimestampPart.HOUR, 2)
    assert detection_items[2].value[0] == SigmaTimestampPart(TimestampPart.DAY, 3)
    assert detection_items[3].value[0] == SigmaTimestampPart(TimestampPart.WEEK, 4)
    assert detection_items[4].value[0] == SigmaTimestampPart(TimestampPart.MONTH, 5)
    assert detection_items[5].value[0] == SigmaTimestampPart(TimestampPart.YEAR, 6)


def test_sigmarule_timestamp_modifiers_greater_than():
    rule = SigmaRule.from_dict(
        {
            "title": "Test",
            "logsource": {
                "category": "process_creation",
                "product": "windows",
            },
            "detection": {
                "selection": {
                    "timestamp|minute|gt": 1,
                    "timestamp|hour|gte": 2,
                    "timestamp|day|lt": 3,
                    "timestamp|week|lte": 4,
                    "timestamp|month|gt": 5,
                    "timestamp|year|gte": 6,
                },
                "condition": "selection",
            },
        },
        source=sigma_exceptions.SigmaRuleLocation("test.yml"),
    )
    detection_items = rule.detection["selection"].detection_items
    assert isinstance(detection_items[0].value[0], SigmaCompareExpression)
    assert detection_items[0].value[0].number == SigmaTimestampPart(TimestampPart.MINUTE, 1)
    assert detection_items[1].value[0].number == SigmaTimestampPart(TimestampPart.HOUR, 2)
    assert detection_items[2].value[0].number == SigmaTimestampPart(TimestampPart.DAY, 3)
    assert detection_items[3].value[0].number == SigmaTimestampPart(TimestampPart.WEEK, 4)
    assert detection_items[4].value[0].number == SigmaTimestampPart(TimestampPart.MONTH, 5)
    assert detection_items[5].value[0].number == SigmaTimestampPart(TimestampPart.YEAR, 6)


def test_sigmarule_bad_taxonomy_type():
    """Test that non-string taxonomy raises SigmaTaxonomyError."""
    with pytest.raises(sigma_exceptions.SigmaTaxonomyError, match="must be a string.*test.yml"):
        SigmaRule.from_dict(
            {"title": "test", "taxonomy": 123},
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


def test_sigmarule_empty_taxonomy():
    """Test that empty taxonomy string raises SigmaTaxonomyError."""
    with pytest.raises(sigma_exceptions.SigmaTaxonomyError, match="must not be empty.*test.yml"):
        SigmaRule.from_dict(
            {"title": "test", "taxonomy": ""},
            source=sigma_exceptions.SigmaRuleLocation("test.yml"),
        )


def test_sigmarule_date_with_exception_in_parsing():
    """Test that date values causing exceptions during parsing (e.g., invalid month) are handled."""
    with pytest.raises(sigma_exceptions.SigmaDateError, match="is invalid"):
        SigmaRule.from_yaml("""
            title: Test
            date: '2024-13-01'
            logsource:
                product: test
            detection:
                sel:
                    field: value
                condition: sel
            """)


def test_sigma_rule_conversion_states(sigma_rule):
    """Test conversion state setting and getting."""
    from sigma.conversion.state import ConversionState

    states = [ConversionState()]
    sigma_rule.set_conversion_states(states)
    assert sigma_rule.get_conversion_states() == states


def test_sigma_rule_conversion_states_not_available(sigma_rule):
    """Test that accessing conversion states before setting raises error."""
    with pytest.raises(
        sigma_exceptions.SigmaConversionError, match="Conversion state not available.*Test"
    ):
        sigma_rule.get_conversion_states()


def test_sigma_rule_to_dict_with_modified():
    """Test rule to_dict when modified date is set."""
    rule = SigmaRule.from_yaml("""
        title: Test
        status: test
        date: 2024-01-01
        modified: 2024-06-01
        logsource:
            category: test
        detection:
            sel:
                field: value
            condition: sel
        """)
    d = rule.to_dict()
    assert d["modified"] == "2024-06-01"


@pytest.mark.parametrize("document", [["a", "b"], "text", 42])
def test_sigmarule_from_dict_not_a_mapping(document):
    with pytest.raises(sigma_exceptions.SigmaTypeError, match="Sigma rule must be a mapping, got"):
        SigmaRule.from_dict(document)
    rule = SigmaRule.from_dict(document, collect_errors=True)
    assert [type(error) for error in rule.errors] == [sigma_exceptions.SigmaTypeError]


@pytest.mark.parametrize("document", ["- a\n- b", "text", "42"])
def test_sigmarule_fromyaml_not_a_mapping(document):
    with pytest.raises(sigma_exceptions.SigmaTypeError, match="Sigma rule must be a mapping, got"):
        SigmaRule.from_yaml(document)
    rule = SigmaRule.from_yaml(document, collect_errors=True)
    assert [type(error) for error in rule.errors] == [sigma_exceptions.SigmaTypeError]


@pytest.mark.parametrize("key", [1, 1.5, True, ("a", "b")])
def test_sigmadetectionitem_field_name_not_a_string(key):
    with pytest.raises(sigma_exceptions.SigmaDetectionError, match="must be a string, got"):
        SigmaDetectionItem.from_mapping(key, "value")


@pytest.mark.parametrize("key", [1, 1.5, True, None, ("a", "b")])
def test_sigmarule_from_dict_field_name_or_detection_name_not_a_string(key):
    # Rules that are loaded from YAML can't have such keys, rules from other sources can.
    def rule(detection: dict) -> dict:
        return {
            "title": "Test",
            "logsource": {"category": "test"},
            "detection": {**detection, "condition": "1 of them"},
        }

    for document, message in (
        (rule({"selection": {key: "value"}}), "Field name .* must be a string"),
        (rule({"selection": [{key: "value"}]}), "Field name .* must be a string"),
        (rule({"selection": {"field": "value"}, key: {"field": "value"}}), "Detection name"),
    ):
        if key is None and message.startswith("Field"):
            continue  # a field name of None is a keyword detection
        with pytest.raises(sigma_exceptions.SigmaDetectionError, match=message):
            SigmaRule.from_dict(document)
        parsed = SigmaRule.from_dict(document, collect_errors=True)
        assert [type(error) for error in parsed.errors] == [sigma_exceptions.SigmaDetectionError]
        collection = SigmaCollection.from_dicts([document], collect_errors=True)
        assert [type(e) for e in collection.errors] == [sigma_exceptions.SigmaDetectionError]
