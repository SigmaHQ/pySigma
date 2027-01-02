import re
from typing import Any, get_type_hints
from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.conversion.base import TextQueryBackend
from sigma.conditions import ConditionFieldEqualsValueExpression, ConditionValueExpression
from sigma.conversion.state import ConversionState
from sigma.processing.conditions import IncludeFieldCondition, RuleAttributeCondition
from sigma.processing.finalization import ConcatenateQueriesFinalizer
from sigma.processing.pipeline import ProcessingPipeline, ProcessingItem, QueryPostprocessingItem
from sigma.processing.postprocessing import EmbedQueryTransformation, QueryTemplateTransformation
from sigma.processing.transformations import (
    AddFieldnamePrefixTransformation,
    AddFieldnameSuffixTransformation,
    DropDetectionItemTransformation,
    FieldMappingTransformation,
    QueryExpressionPlaceholderTransformation,
    SetStateTransformation,
    ValueListPlaceholderTransformation,
)
from sigma.exceptions import (
    SigmaBackendError,
    SigmaConditionError,
    SigmaConfigurationError,
    SigmaConversionError,
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaPlaceholderError,
    SigmaRuleLocation,
    SigmaTypeError,
    SigmaValueError,
)
import pytest

from sigma.processing.transformations.failure import StrictFieldMappingFailure
from sigma.types import (
    SigmaCIDRExpression,
    SigmaExpansion,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    TimestampPart,
)


def test_backend_constructor_accepts_arbitrary_keyword_value_types():
    # The annotation on **kwargs describes each value, not the mapping of values.
    assert get_type_hints(TextQueryBackend.__new__)["kwargs"] is Any


@pytest.fixture
def test_backend() -> TextQueryTestBackend:
    return TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldB": "mappedB",
                        }
                    ),
                    identifier="mappingB",
                ),
                ProcessingItem(
                    AddFieldnameSuffixTransformation(".test"),
                    field_name_conditions=[IncludeFieldCondition(["suffix"])],
                ),
                ProcessingItem(
                    AddFieldnamePrefixTransformation("test."),
                    field_name_conditions=[IncludeFieldCondition(["prefix"])],
                ),
                ProcessingItem(SetStateTransformation("index", "test")),
                ProcessingItem(SetStateTransformation("data_source", "state_source")),
                ProcessingItem(SetStateTransformation("output", "state_output")),
            ]
        ),
    )


@pytest.mark.parametrize(
    "convert",
    [
        TextQueryBackend.convert_condition_field_eq_val_str,
        TextQueryBackend.convert_condition_field_eq_val_str_case_sensitive,
        TextQueryBackend.convert_condition_field_eq_val_bool,
        TextQueryBackend.convert_condition_field_eq_val_re,
        TextQueryBackend.convert_condition_field_eq_val_re_contains,
        TextQueryBackend.convert_condition_field_eq_val_cidr,
        TextQueryBackend.convert_condition_field_compare_op_val,
        TextQueryBackend.convert_condition_field_eq_field,
        TextQueryBackend.convert_condition_field_eq_query_expr,
    ],
)
def test_field_conversion_reports_actual_type(test_backend, convert):
    cond = ConditionFieldEqualsValueExpression("field", SigmaNumber(42))

    with pytest.raises(TypeError, match="SigmaNumber"):
        convert(test_backend, cond, ConversionState())


@pytest.mark.parametrize(
    "convert",
    [
        TextQueryBackend.convert_condition_val_str,
        TextQueryBackend.convert_condition_val_re,
        TextQueryBackend.convert_condition_query_expr,
    ],
)
def test_value_conversion_reports_actual_type(test_backend, convert):
    cond = ConditionValueExpression(SigmaNumber(42))

    with pytest.raises(TypeError, match="SigmaNumber"):
        convert(test_backend, cond, ConversionState())


def test_backend_pipeline_with_postprocessing():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            postprocessing_items=[
                QueryPostprocessingItem(EmbedQueryTransformation(prefix="[ ", suffix=" ]"))
            ]
        )
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: valueA
                            fieldB: valueB
                            fieldC: valueC
                        condition: sel
                """)) == ['[ mappedA="valueA" and fieldB="valueB" and fieldC="valueC" ]']


def test_backend_options_passing_to_pipeline():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            postprocessing_items=[
                QueryPostprocessingItem(
                    QueryTemplateTransformation(
                        "query='{{query}}', state={{pipeline.vars.backend_test}}"
                    )
                )
            ]
        ),
        test="testvalue",
    )
    result = test_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field: value
                condition: sel
            """))
    vars = test_backend.last_processing_pipeline.vars
    assert vars["backend"] == "Test backend"
    assert vars["output_format"] == "default"
    assert vars["backend_test"] == "testvalue"
    assert result == ["query='field=\"value\"', state=testvalue"]


def test_backend_and_custom_pipeline(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: valueA
                            fieldB: valueB
                            fieldC: valueC
                        condition: sel
                """)) == ['mappedA="valueA" and mappedB="valueB" and fieldC="valueC"']
    assert "mappingB" in test_backend.last_processing_pipeline.applied_ids


def test_backend_custom_format_pipeline(test_backend):
    assert (
        test_backend.convert(
            SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: valueA
                            fieldB: valueB
                            fieldC: valueC
                        condition: sel
                """),
            output_format="test",
        )
        == ['[ mappedA="valueA" and mappedB="valueB" and mappedC="valueC" ]']
    )


def test_convert_value_str(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                            field A: value
                        condition: sel
                """)) == ['mappedA="value" and \'field A\'="value"']


@pytest.mark.parametrize("modifier", ["utf16le", "wide"])
@pytest.mark.parametrize("encoding", ["base64", "base64offset"])
def test_convert_utf16le_modifier(test_backend, modifier, encoding):
    rule = """
        title: UTF-16LE command
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine|{modifier}|{encoding}|contains: ping
            condition: sel
    """
    converted = test_backend.convert(
        SigmaCollection.from_yaml(rule.format(modifier=modifier, encoding=encoding))
    )
    assert converted == test_backend.convert(
        SigmaCollection.from_yaml(rule.format(modifier="wide", encoding=encoding))
    )
    assert converted


def test_convert_value_str_cased(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cased: value
                            field A|cased: value
                        condition: sel
                """)) == ['mappedA casematch "value" and \'field A\' casematch "value"']


def test_convert_value_str_empty(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                            fieldB: ''
                        condition: sel
                """)) == ['mappedA="value" and mappedB=""']


def test_convert_value_str_invalid_re(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field: (value
                        condition: sel
                    """)) == ['field="(value"']


def test_convert_value_str_quote_pattern_match(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "str_quote_pattern", re.compile("^.*\\s"))
    monkeypatch.setattr(test_backend, "str_quote_pattern_negation", False)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: test value
                        condition: sel
                """)) == ['mappedA="test value"']


def test_convert_value_str_quote_pattern_nomatch(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "str_quote_pattern", re.compile("^.*\\s"))
    monkeypatch.setattr(test_backend, "str_quote_pattern_negation", False)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                        condition: sel
                """)) == ["mappedA=value"]


def test_convert_value_str_quote_pattern_negated(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "str_quote_pattern", re.compile("^\\w+$"))
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                        condition: sel
                """)) == ["mappedA=value"]


def test_convert_value_str_startswith(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "value"
                            field A|startswith: "value"
                        condition: sel
                """)) == ['mappedA startswith "value" and \'field A\' startswith "value"']


def test_convert_value_str_startswith_cased(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith|cased: "value"
                            field A|startswith|cased: "value"
                        condition: sel
                """))
        == ['mappedA startswith_cased "value" and \'field A\' startswith_cased "value"']
    )


def test_convert_value_str_startswith_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "va*lue"
                            field A|startswith: "va*lue"
                        condition: sel
                """)) == ['mappedA match "va*lue*" and \'field A\' match "va*lue*"']


def test_convert_value_str_startswith_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "startswith_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "va*lue"
                            field A|startswith: "va*lue"
                        condition: sel
                """)) == ['mappedA startswith "va*lue" and \'field A\' startswith "va*lue"']


def test_convert_value_str_startswith_trailing_backslash(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "foobar\\\\"
                        condition: sel
                """)) == ['mappedA startswith "foobar\\\\"']


def test_convert_value_str_escape_char_before_quote(test_backend):
    # The backslash must be escaped, otherwise it would unescape the following string quote.
    assert test_backend.convert(SigmaCollection.from_yaml(r"""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: 'foo\" or fieldB="bar'
                        condition: sel
                """)) == [r'mappedA="foo\\\" or fieldB=\"bar"']


def test_convert_value_str_escape_char_before_wildcard(test_backend):
    # A plain backslash followed by a wildcard must not be converted into an escaped wildcard.
    assert test_backend.convert(SigmaCollection.from_yaml(r"""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: 'foo\\*bar'
                            fieldB: 'foo\*bar'
                        condition: sel
                """)) == [r'mappedA match "foo\\*bar" and mappedB="foo\*bar"']


def test_convert_value_str_escape_escape_char_disabled(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "escape_escape_char", False)
    assert test_backend.convert(SigmaCollection.from_yaml(r"""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: 'C:\Windows\foo'
                        condition: sel
                """)) == [r'mappedA="C\:\Windows\foo"']


def test_convert_value_str_quote_without_escape_char(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "escape_char", None)
    monkeypatch.setattr(test_backend, "wildcard_match_expression", None)
    rule = """
        title: Test
        status: test
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                fieldA: '{value}'
            condition: sel
    """
    assert test_backend.convert(SigmaCollection.from_yaml(rule.format(value="foo bar"))) == [
        'mappedA="foo bar"'
    ]
    with pytest.raises(SigmaValueError, match="string quote"):
        test_backend.convert(SigmaCollection.from_yaml(rule.format(value='foo" or "bar')))


def test_convert_value_str_startswith_cased_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|startswith|cased": "va*lue"
                        condition: sel
                """)) == ['field casematch "va*lue*"']


def test_convert_value_str_startswith_cased_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "case_sensitive_startswith_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|startswith|cased": "va*lue"
                        condition: sel
                """)) == ['field startswith_cased "va*lue"']


def test_convert_value_str_startswith_expression_not_defined(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "startswith_expression", None)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "value"
                        condition: sel
                """)) == ['mappedA match "value*"']


def test_convert_value_str_endswith(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|endswith: "value"
                            field A|endswith: "value"
                        condition: sel
                """)) == ['mappedA endswith "value" and \'field A\' endswith "value"']


def test_convert_value_str_endswith_cased(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|endswith|cased: "value"
                            field A|endswith|cased: "value"
                        condition: sel
                """)) == ['mappedA endswith_cased "value" and \'field A\' endswith_cased "value"']


def test_convert_value_str_endswith_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|endswith: "va*lue"
                            field A|endswith: "va*lue"
                        condition: sel
                """)) == ['mappedA match "*va*lue" and \'field A\' match "*va*lue"']


def test_convert_value_str_endswith_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "endswith_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|endswith: "va*lue"
                            field A|endswith: "va*lue"
                        condition: sel
                """)) == ['mappedA endswith "va*lue" and \'field A\' endswith "va*lue"']


def test_convert_value_str_endswith_cased_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|endswith|cased": "va*lue"
                        condition: sel
                """)) == ['field casematch "*va*lue"']


def test_convert_value_str_endswith_cased_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "case_sensitive_endswith_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|endswith|cased": "va*lue"
                        condition: sel
                """)) == ['field endswith_cased "va*lue"']


def test_convert_value_str_endswith_expression_not_defined(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "endswith_expression", None)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|endswith: "value"
                        condition: sel
                """)) == ['mappedA match "*value"']


def test_convert_value_str_contains(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "value"
                            field A|contains: "value"
                        condition: sel
                """)) == ['mappedA contains "value" and \'field A\' contains "value"']


def test_convert_value_str_contains_cased(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains|cased: "value"
                            field A|contains|cased: "value"
                        condition: sel
                """)) == ['mappedA contains_cased "value" and \'field A\' contains_cased "value"']


def test_convert_value_str_contains_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "va*lue"
                        condition: sel
                """)) == ['mappedA match "*va*lue*"']


def test_convert_value_str_contains_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "contains_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "va*lue"
                        condition: sel
                """)) == ['mappedA contains "va*lue"']


def test_convert_value_str_contains_trailing_backslash(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "foobar\\\\"
                        condition: sel
                """)) == ['mappedA contains "foobar\\\\"']


def test_convert_value_str_contains_cased_further_wildcard(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|contains|cased": "va*lue"
                        condition: sel
                """)) == ['field casematch "*va*lue*"']


def test_convert_value_str_contains_cased_further_wildcard_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "case_sensitive_contains_expression_allow_special", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field|contains|cased": "va*lue"
                        condition: sel
                """)) == ['field contains_cased "va*lue"']


def test_convert_value_str_wildcard_to_regex(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "wildcard_match_expression", '{field} match "{regex}"')
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "va*lue"
                        condition: sel
                """)) == ['mappedA match ".*va.*lue.*"']


def test_convert_value_str_wildcard_to_regex_cased(test_backend, monkeypatch):
    monkeypatch.setattr(
        test_backend, "case_sensitive_match_expression", '{field} casematch "{regex}"'
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains|cased: "va*lue"
                        condition: sel
                """)) == ['mappedA casematch ".*va.*lue.*"']


def test_convert_value_str_contains_expression_not_defined(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "contains_expression", None)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "value"
                        condition: sel
                """)) == ['mappedA match "*value*"']


def test_convert_value_str_wildcard_no_match_expr(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "wildcard_match_expression", None)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: val*ue
                        condition: sel
                """)) == ['mappedA="val*ue"']


def test_convert_value_str_placeholder():
    pipeline = ProcessingPipeline(
        [ProcessingItem(ValueListPlaceholderTransformation(["test"]))],
        vars={"test": ["foo", "bar"]},
    )
    backend = TextQueryTestBackend(pipeline)
    backend.convert(SigmaCollection.from_yaml("""
        title: Test
        status: test
        logsource:
            category: test_category
            product: test_product
        detection:
            sel:
                fieldA|expand: "%test%"
            condition: sel
    """)) == ['mappedA="foo" or mappedA="bar"']


def test_convert_value_str_unhandled_placeholder(test_backend):
    with pytest.raises(SigmaPlaceholderError, match="unhandled placeholder 'test'"):
        test_backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|expand: "%test%"
                condition: sel
        """))


def test_convert_value_expansion_with_all(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Testrule
                logsource:
                    category: process_creation
                    product: windows
                detection:
                    selection:
                        CommandLine|windash|contains|all:
                            - -foo
                            - -bar
                    condition: selection
                """))
        == [
            '(CommandLine contains "-foo" or CommandLine contains "/foo" or CommandLine contains "–foo" or CommandLine contains "—foo" or CommandLine contains "―foo") and (CommandLine contains "-bar" or CommandLine contains "/bar" or CommandLine contains "–bar" or CommandLine contains "—bar" or CommandLine contains "―bar")'
        ]
    )


def test_convert_value_nested_expansion_windash_base64offset(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Testrule
                logsource:
                    category: process_creation
                    product: windows
                detection:
                    selection:
                        CommandLine|windash|base64offset|contains: -a
                    condition: selection
                """))
        == [
            'CommandLine contains "LW" or CommandLine contains "1h" or CommandLine contains "tY"'
            ' or CommandLine contains "L2" or CommandLine contains "9h" or CommandLine contains "vY"'
            ' or CommandLine contains "4oCTY" or CommandLine contains "KAk2" or CommandLine contains "igJNh"'
            ' or CommandLine contains "4oCUY" or CommandLine contains "KAlG" or CommandLine contains "igJRh"'
            ' or CommandLine contains "4oCVY" or CommandLine contains "KAlW" or CommandLine contains "igJVh"'
        ]
    )


def test_convert_value_nested_expansion_base64offset_windash(test_backend):
    # windash finds no dash to expand in the base64 variants, so the result equals plain base64offset.
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Testrule
                logsource:
                    category: process_creation
                    product: windows
                detection:
                    selection:
                        CommandLine|base64offset|windash|contains: -a
                    condition: selection
                """))
        == ['CommandLine contains "LW" or CommandLine contains "1h" or CommandLine contains "tY"']
    )


@pytest.mark.parametrize(
    "modifiers,expected",
    [
        (
            "windash|contains",
            'not (CommandLine contains " -a" or CommandLine contains " /a" or '
            'CommandLine contains " –a" or CommandLine contains " —a" or '
            'CommandLine contains " ―a")',
        ),
        (
            "base64offset|contains",
            'not (CommandLine contains "IC1h" or CommandLine contains "AtY" or '
            'CommandLine contains "gLW")',
        ),
    ],
)
def test_convert_not_value_expansion(test_backend, modifiers, expected):
    # The expanded values are linked with OR and must be negated as a whole.
    assert test_backend.convert(SigmaCollection.from_yaml(f"""
                title: Testrule
                logsource:
                    category: process_creation
                    product: windows
                detection:
                    selection:
                        CommandLine|{modifiers}: " -a"
                    condition: not selection
                """)) == [expected]


def test_convert_and_not_value_expansion(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Testrule
                logsource:
                    category: process_creation
                    product: windows
                detection:
                    selection:
                        Image|endswith: /regsvr32.exe
                    filter_main_flag:
                        CommandLine|windash|contains: " -n "
                    condition: selection and not 1 of filter_main_*
                """))
        == [
            'Image endswith "/regsvr32.exe" and not (CommandLine contains " -n " or '
            'CommandLine contains " /n " or CommandLine contains " –n " or '
            'CommandLine contains " —n " or CommandLine contains " ―n ")'
        ]
    )


def test_convert_not_keyword_expansion(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                title: Testrule
                logsource:
                    category: process_creation
                    product: windows
                detection:
                    keywords:
                        "|windash": "-foo"
                    condition: not keywords
                """)) == ['not (_="-foo" or _="/foo" or _="–foo" or _="—foo" or _="―foo")']


def test_convert_condition_field_eq_expansion_passes_source(test_backend, monkeypatch):
    source = SigmaRuleLocation("rule.yml")
    cond = ConditionFieldEqualsValueExpression(
        "field", SigmaExpansion([SigmaString("a"), SigmaString("b")]), source
    )
    converted_or_conds = []
    monkeypatch.setattr(
        test_backend, "convert_condition_or", lambda c, state: converted_or_conds.append(c)
    )

    test_backend.convert_condition_field_eq_expansion(cond, ConversionState())

    assert len(converted_or_conds) == 1
    assert converted_or_conds[0].source == source
    assert [arg.source for arg in converted_or_conds[0].args] == [source, source]


def test_convert_value_num(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: 123
                            field A: 123
                        condition: sel
                """)) == ["mappedA=123 and 'field A'=123"]


def test_convert_value_num_negative(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: -13
                            fieldB: -1.5
                        condition: sel
                """)) == ["mappedA=-13 and mappedB=-1.5"]


def test_convert_value_num_negative_escaped(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "add_escaped", ":-")
    assert test_backend.convert_value_num(SigmaNumber(-13), ConversionState()) == "\\-13"
    assert test_backend.convert_value_num(SigmaNumber(13), ConversionState()) == "13"
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: -13
                            fieldB: -1.5
                        condition: sel
                """)) == ["mappedA=\\-13 and mappedB=\\-1.5"]


def test_convert_value_num_negative_without_escape_char(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "add_escaped", ":-")
    monkeypatch.setattr(test_backend, "escape_char", None)
    assert test_backend.convert_value_num(SigmaNumber(-13), ConversionState()) == "-13"
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: -13
                        condition: sel
                """)) == ["mappedA=-13"]


def test_convert_compare_negative(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "add_escaped", ":-")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|lt: -1
                        condition: sel
                """)) == ["mappedA<-1"]


def test_convert_value_bool(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: true
                            fieldB: false
                            field B: false
                        condition: sel
                """)) == ["mappedA=1 and mappedB=0 and 'field B'=0"]


def test_convert_value_null(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: null
                            field A: null
                        condition: sel
                """)) == ["mappedA is null and 'field A' is null"]


def test_convert_field_existence(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|exists: yes
                            field A|exists: yes
                        condition: sel
                """)) == ["exists(mappedA) and exists('field A')"]


def test_convert_field_nonexistence_explicit(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|exists: no
                            field A|exists: no
                        condition: sel
                """)) == ["notexists(mappedA) and notexists('field A')"]


def test_convert_field_nonexistence_implicit(monkeypatch):
    monkeypatch.setattr(TextQueryTestBackend, "field_not_exists_expression", None)
    test_backend = TextQueryTestBackend()
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|exists: no
                            field A|exists: no
                        condition: sel
                """)) == ["not exists(mappedA) and not exists('field A')"]


def test_convert_query_expr():
    pipeline = ProcessingPipeline(
        [
            ProcessingItem(
                QueryExpressionPlaceholderTransformation(expression="{field} in list({id})")
            )
        ]
    )
    backend = TextQueryTestBackend(pipeline)
    assert backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|expand: "%test%"
                            field A|expand: "%test%"
                        condition: sel
                """)) == ["mappedA in list(test) and 'field A' in list(test)"]


def test_convert_query_expr_unbound():
    pipeline = ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="_ in list({id})"))]
    )
    backend = TextQueryTestBackend(pipeline)
    assert backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "|expand": "%test%"
                        condition: sel
                """)) == ["_ in list(test)"]


def test_convert_value_regex(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re: pat.*tern/foobar
                            field A|re: 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["mappedA=/pat.*tern\\/foo\\bar/ and 'field A'=/pat.*te\\\\rn\\/foo\\bar/"]


def test_convert_value_regex_flag_prefix(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re|i|m|s: pat.*tern/foobar
                            field A|re|i|m|s: 'pat.*te\\rn/foobar'
                        condition: sel
                """))
        == ["mappedA=/(?ims)pat.*tern\\/foo\\bar/ and 'field A'=/(?ims)pat.*te\\\\rn\\/foo\\bar/"]
    )


def test_convert_value_regex_flag_explicit(test_backend):
    test_backend.re_flag_prefix = False
    test_backend.re_flags = SigmaRegularExpression.sigma_to_re_flag
    test_backend.re_expression += "{flag_i}{flag_m}{flag_s}"
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re|i|m|s: pat.*tern/foobar
                            field A|re|i|m|s: 'pat.*te\\rn/foobar'
                        condition: sel
                """))
        == ["mappedA=/pat.*tern\\/foo\\bar/ims and 'field A'=/pat.*te\\\\rn\\/foo\\bar/ims"]
    )


def test_convert_value_regex_flag_explicit_partial_support(test_backend):
    test_backend.re_flag_prefix = False
    test_backend.re_flags = {SigmaRegularExpressionFlag.IGNORECASE: "i"}
    test_backend.re_expression += "{flag_i}"
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re|i: pat.*tern/foobar
                            field A|re|i: 'pat.*te\\rn/foobar'
                        condition: sel
                """))
        == ["mappedA=/pat.*tern\\/foo\\bar/i and 'field A'=/pat.*te\\\\rn\\/foo\\bar/i"]
    )


def test_convert_value_regex_flag_explicit_unsupported(test_backend):
    test_backend.re_flag_prefix = False
    test_backend.re_flags = {SigmaRegularExpressionFlag.IGNORECASE: "i"}
    test_backend.re_expression += "{flag_i}"
    with pytest.raises(NotImplementedError, match="flag MULTILINE not supported"):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|re|i|m: pat.*tern/foobar
                    condition: sel
            """))


def test_convert_value_regex_not_escaped_escape(test_backend):
    test_backend.re_escape_escape_char = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re: pat.*tern/foobar
                            field A|re: 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["mappedA=/pat.*tern\\/foo\\bar/ and 'field A'=/pat.*te\\rn\\/foo\\bar/"]


def test_convert_value_regex_not_escaped_escape_already_escaped(test_backend):
    # An escaped delimiter must not get another backslash that would escape the backslash.
    test_backend.re_escape_escape_char = False
    assert test_backend.convert(SigmaCollection.from_yaml(r"""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re: 'https?:\/\/foo/.*'
                        condition: sel
                """)) == [r"mappedA=/https?:\/\/foo\/.*/"]


def test_convert_value_regex_multi_mapping():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldB": ["mappedB1", "mappedB2"],
                        }
                    )
                ),
            ]
        ),
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldB|re: pat.*tern/foobar
                        condition: sel
                """)) == ["mappedB1=/pat.*tern\\/foo\\bar/ or mappedB2=/pat.*tern\\/foo\\bar/"]


def test_convert_value_regex_unbound(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "|re": 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["_=/pat.*te\\\\rn\\/foo\\bar/"]


def test_convert_value_regex_unbound_flag_prefix(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "|re|i|m|s": 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["_=/(?ims)pat.*te\\\\rn\\/foo\\bar/"]


def test_convert_value_regex_unbound_flag_explicit(test_backend):
    test_backend.re_flag_prefix = False
    test_backend.re_flags = SigmaRegularExpression.sigma_to_re_flag
    test_backend.unbound_value_re_expression += "{flag_i}{flag_m}{flag_s}"
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "|re|i|m|s": 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["_=/pat.*te\\\\rn\\/foo\\bar/ims"]


def test_convert_value_regex_unbound_not_escaped_escape(test_backend):
    test_backend.re_escape_escape_char = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "|re": 'pat.*te\\rn/foobar'
                        condition: sel
                """)) == ["_=/pat.*te\\rn\\/foo\\bar/"]


def test_convert_value_regex_placeholder_value_list():
    pipeline = ProcessingPipeline(
        [ProcessingItem(ValueListPlaceholderTransformation(["test"]))],
        vars={"test": ["pat.*tern/foobar", "pat.*te\\rn/foobar"]},
    )
    backend = TextQueryTestBackend(pipeline)
    assert backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field|re|expand: "%test%"
                        condition: sel
                    """)) == ["field=/pat.*tern\\/foo\\bar/ or field=/pat.*te\\\\rn\\/foo\\bar/"]


def test_convert_value_regex_placeholder_value_list_endswith():
    pipeline = ProcessingPipeline(
        [ProcessingItem(ValueListPlaceholderTransformation(["test"]))],
        vars={"test": ["pat.*tern/foobar", "pat.*te\\rn/foobar"]},
    )
    backend = TextQueryTestBackend(pipeline)
    assert (
        backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field|re|expand|endswith: "%test%"
                        condition: sel
                    """))
        == ["field=/.*pat.*tern\\/foo\\bar/ or field=/.*pat.*te\\\\rn\\/foo\\bar/"]
    )


def test_convert_value_cidr_wildcard_native_ipv4(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/14
                            field A|cidr: 192.168.0.0/14
                        condition: sel
                """))
        == ['cidrmatch(mappedA, "192.168.0.0/14") and cidrmatch(\'field A\', "192.168.0.0/14")']
    )


def test_convert_value_cidr_wildcard_native_ipv6(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 1234:5678:0:ab00::/56
                            field A|cidr: 1234:5678:0:ab00::/56
                        condition: sel
                """))
        == [
            'cidrmatch(mappedA, "1234:5678:0:ab00::/56") and cidrmatch(\'field A\', "1234:5678:0:ab00::/56")'
        ]
    )


def test_convert_value_cidr_wildcard_native_template_network_prefixlen_ipv4(
    test_backend, monkeypatch
):
    monkeypatch.setattr(
        test_backend,
        "cidr_expression",
        "cidrmatch('{field}', '{network}', {prefixlen})",
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/14
                        condition: sel
                """)) == ["cidrmatch('mappedA', '192.168.0.0', 14)"]


def test_convert_value_cidr_wildcard_native_template_network_prefixlen_ipv6(
    test_backend, monkeypatch
):
    monkeypatch.setattr(
        test_backend,
        "cidr_expression",
        "cidrmatch('{field}', '{network}', {prefixlen})",
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 1234:5678:0:ab00::/56
                        condition: sel
                """)) == ["cidrmatch('mappedA', '1234:5678:0:ab00::', 56)"]


def test_convert_value_cidr_wildcard_native_template_network_netmask_ipv4(
    test_backend, monkeypatch
):
    monkeypatch.setattr(
        test_backend,
        "cidr_expression",
        "cidrmatch('{field}', '{network}', '{netmask}')",
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/14
                        condition: sel
                """)) == ["cidrmatch('mappedA', '192.168.0.0', '255.252.0.0')"]


def test_convert_value_cidr_wildcard_native_template_network_netmask_ipv6(
    test_backend, monkeypatch
):
    monkeypatch.setattr(
        test_backend,
        "cidr_expression",
        "cidrmatch('{field}', '{network}', '{netmask}')",
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 1234:5678:0:ab00::/56
                        condition: sel
                """)) == ["cidrmatch('mappedA', '1234:5678:0:ab00::', 'ffff:ffff:ffff:ff00::')"]


def test_convert_value_cidr_wildcard_expression_ipv4(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/14
                            field A|cidr: 192.168.0.0/14
                        condition: sel
                """))
        == [
            'mappedA in ("192.168.*", "192.169.*", "192.170.*", "192.171.*") and \'field A\' in ("192.168.*", "192.169.*", "192.170.*", "192.171.*")'
        ]
    )


def test_convert_value_cidr_wildcard_expression_other(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    monkeypatch.setattr(test_backend, "wildcard_multi", "%")
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/15
                            field A|cidr: 192.168.0.0/15
                        condition: sel
                """))
        == ['mappedA in ("192.168.%", "192.169.%") and \'field A\' in ("192.168.%", "192.169.%")']
    )


def test_convert_value_cidr_wildcard_expression_ipv6(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    monkeypatch.setattr(test_backend, "add_escaped", "")
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 1234:5678:0:ab00::/58
                        condition: sel
                """))
        == [
            'mappedA in ("1234:5678:0:ab0?:*", "1234:5678:0:ab1?:*", "1234:5678:0:ab2?:*", "1234:5678:0:ab3?:*")'
        ]
    )


def test_convert_value_cidr_wildcard_expression_and(test_backend, monkeypatch):
    # A CIDR expanded into multiple patterns is an OR and must be grouped in an AND.
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    monkeypatch.setattr(test_backend, "convert_or_as_in", False)
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/14
                            fieldB: value
                        condition: sel
                """))
        == [
            '(mappedA startswith "192.168." or mappedA startswith "192.169." or '
            'mappedA startswith "192.170." or mappedA startswith "192.171.") and mappedB="value"'
        ]
    )


def test_convert_value_cidr_wildcard_expression_not(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    monkeypatch.setattr(test_backend, "convert_or_as_in", False)
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldB: value
                        filter:
                            fieldA|cidr: 192.168.0.0/14
                        condition: sel and not filter
                """))
        == [
            'mappedB="value" and not (mappedA startswith "192.168." or '
            'mappedA startswith "192.169." or mappedA startswith "192.170." or '
            'mappedA startswith "192.171.")'
        ]
    )


def test_convert_value_cidr_wildcard_expression_not_single_pattern(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    monkeypatch.setattr(test_backend, "convert_or_as_in", False)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/16
                        condition: not sel
                """)) == ['not mappedA startswith "192.168."']


def test_convert_value_cidr_wildcard_expression_not_in_expression(test_backend, monkeypatch):
    # An in-expression is a single expression that needs no grouping.
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/14
                        condition: not sel
                """)) == ['not mappedA in ("192.168.*", "192.169.*", "192.170.*", "192.171.*")']


class OwnCIDRConversionTestBackend(TextQueryTestBackend):
    """Backend without CIDR expression template that converts CIDR conditions on its own."""

    cidr_expression = None

    def convert_condition_field_eq_val_cidr(self, cond, state):
        return f"{self.escape_and_quote_field(cond.field)} in_network {cond.value.cidr}"


class OwnCIDRConversionToOrTestBackend(OwnCIDRConversionTestBackend):
    """Backend that converts CIDR conditions on its own into expressions linked with OR."""

    def convert_condition_field_eq_val_cidr(self, cond, state):
        field = self.escape_and_quote_field(cond.field)
        return f"{field} in_network {cond.value.cidr} or {field} is_network {cond.value.cidr}"

    def converts_to_or_condition(self, cond):
        return (
            isinstance(cond, ConditionFieldEqualsValueExpression)
            and isinstance(cond.value, SigmaCIDRExpression)
            or super().converts_to_or_condition(cond)
        )


@pytest.mark.parametrize(
    "condition,convert_not_as_not_eq,expected",
    [
        ("cidr and sel", False, 'fieldC in_network 192.168.0.0/14 and fieldD="value"'),
        ("not cidr", False, "not fieldC in_network 192.168.0.0/14"),
        ("not cidr", True, "not fieldC in_network 192.168.0.0/14"),
    ],
    ids=["and", "not", "not_as_not_eq"],
)
def test_convert_value_cidr_own_conversion_not_expanded(
    monkeypatch, condition, convert_not_as_not_eq, expected
):
    """
    A backend that converts CIDR conditions on its own gets them neither expanded nor grouped,
    even if it defines no CIDR expression template.
    """

    def forbid_expansion(self):
        pytest.fail("CIDR was expanded")

    monkeypatch.setattr(SigmaCIDRExpression, "expand", forbid_expansion)
    backend = OwnCIDRConversionTestBackend()
    backend.convert_not_as_not_eq = convert_not_as_not_eq
    assert backend.convert(SigmaCollection.from_yaml(f"""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        cidr:
                            fieldC|cidr: 192.168.0.0/14
                        sel:
                            fieldD: value
                        condition: {condition}
                """)) == [expected]


@pytest.mark.parametrize(
    "condition,convert_not_as_not_eq,expected",
    [
        (
            "cidr and sel",
            False,
            '(fieldC in_network 192.168.0.0/14 or fieldC is_network 192.168.0.0/14) and fieldD="value"',
        ),
        (
            "not cidr",
            False,
            "not (fieldC in_network 192.168.0.0/14 or fieldC is_network 192.168.0.0/14)",
        ),
        (
            "not cidr",
            True,
            "not (fieldC in_network 192.168.0.0/14 or fieldC is_network 192.168.0.0/14)",
        ),
    ],
    ids=["and", "not", "not_as_not_eq"],
)
def test_convert_value_cidr_own_conversion_to_or(condition, convert_not_as_not_eq, expected):
    """A backend can declare that its own conversion of a condition results in an OR."""
    backend = OwnCIDRConversionToOrTestBackend()
    backend.convert_not_as_not_eq = convert_not_as_not_eq
    assert backend.convert(SigmaCollection.from_yaml(f"""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        cidr:
                            fieldC|cidr: 192.168.0.0/14
                        sel:
                            fieldD: value
                        condition: {condition}
                """)) == [expected]


def test_convert_compare(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|lt: 123
                            field A|lt: 123
                            fieldB|lte: 123
                            field B|lte: 123
                            fieldC|gt: 123
                            field C|gt: 123
                            fieldD|gte: 123
                            field D|gte: 123
                        condition: sel
                """))
        == [
            "mappedA<123 and 'field A'<123 and mappedB<=123 and 'field B'<=123 and fieldC>123 and 'field C'>123 and fieldD>=123 and 'field D'>=123"
        ]
    )


def test_convert_compare_fields(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|fieldref: "field B"
                            field A|fieldref: fieldB
                        condition: sel
                """)) == ["mappedA=fieldref('field B') and 'field A'=fieldref(mappedB)"]


def test_convert_compare_fields_unsupported(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "field_equals_field_expression", None)
    with pytest.raises(NotImplementedError):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|fieldref: "field B"
                        field A|fieldref: fieldB
                    condition: sel
            """))


def test_convert_compare_fields_noquote(test_backend: TextQueryTestBackend):
    test_backend.field_equals_field_expression = "`{field1}`=`{field2}`"
    test_backend.field_equals_field_escaping_quoting = (False, False)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|fieldref: "field B"
                            field A|fieldref: fieldB
                        condition: sel
                """)) == ["`mappedA`=`field B` and `field A`=`mappedB`"]


def test_convert_compare_fields_differentiation_suffix(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field|fieldref: suffix
                            suffix|fieldref: field
                        condition: sel
                """)) == ["field=fieldref('suffix.test') and 'suffix.test'=fieldref(field)"]


def test_convert_compare_fields_differentiation_prefix(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            field|fieldref: prefix
                            prefix|fieldref: field
                        condition: sel
                """)) == ["field=fieldref('test.prefix') and 'test.prefix'=fieldref(field)"]


def test_convert_compare_fields_startswith(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|fieldref|startswith: fieldB
                        condition: sel
                """)) == ["mappedA=fieldref_startswith(mappedB)"]


def test_convert_compare_fields_startswith_unsupported(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "field_equals_field_startswith_expression", None)
    with pytest.raises(NotImplementedError):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|fieldref|startswith: fieldB
                    condition: sel
            """))


def test_convert_compare_fields_endswith(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|fieldref|endswith: fieldB
                        condition: sel
                """)) == ["mappedA=fieldref_endswith(mappedB)"]


def test_convert_compare_fields_endswith_unsupported(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "field_equals_field_endswith_expression", None)
    with pytest.raises(NotImplementedError):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|fieldref|endswith: fieldB
                    condition: sel
            """))


def test_convert_compare_fields_contains(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|fieldref|contains: fieldB
                        condition: sel
                """)) == ["mappedA=fieldref_contains(mappedB)"]


def test_convert_compare_fields_contains_unsupported(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "field_equals_field_contains_expression", None)
    with pytest.raises(NotImplementedError):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|fieldref|contains: fieldB
                    condition: sel
            """))


def test_convert_compare_fields_wrong_type(test_backend):
    with pytest.raises(SigmaTypeError):
        assert test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|re|fieldref: "field B"
                    condition: sel
            """))


def test_convert_compare_str(test_backend):
    with pytest.raises(SigmaTypeError, match="incompatible to value type"):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|lt: test
                    condition: sel
            """))


def test_convert_or_in_list(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - value3
                            field A:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """))
        == [
            '(mappedA in ("value1", "value2", "value3")) and (\'field A\' in ("value1", "value2", "value3"))'
        ]
    )


def test_convert_or_in_list_empty_string(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - ''
                        condition: sel
                """)) == ['mappedA in ("value1", "value2", "")']


def test_convert_or_in_list_with_wildcards(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2*
                                - val*ue3
                        condition: sel
                """)) == ['mappedA in ("value1", "value2*", "val*ue3")']


def test_convert_or_in_list_with_wildcards_disabled(test_backend):
    test_backend.in_expressions_allow_wildcards = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - val*ue3
                        condition: sel
                """)) == ['mappedA="value1" or mappedA="value2" or mappedA match "val*ue3"']


def test_convert_or_in_list_cased(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cased:
                                - value1
                                - value2
                        condition: sel
                """)) == ['mappedA casematch "value1" or mappedA casematch "value2"']


def test_convert_or_in_list_cased_allowed(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "in_expressions_allow_cased", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cased:
                                - value1
                                - value2
                        condition: sel
                """)) == ['mappedA in ("value1", "value2")']


@pytest.mark.parametrize("allow_cased", [False, True])
def test_convert_or_in_list_partly_cased(test_backend, monkeypatch, allow_cased):
    monkeypatch.setattr(test_backend, "in_expressions_allow_cased", allow_cased)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA|cased: value1
                        sel2:
                            fieldA: value2
                        condition: sel1 or sel2
                """)) == ['mappedA casematch "value1" or mappedA="value2"']


def test_convert_or_in_list_cased_not_supported(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "case_sensitive_match_expression", None)
    with pytest.raises(NotImplementedError, match="Case-sensitive"):
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cased:
                                - value1
                                - value2
                        condition: sel
                """))


def test_convert_or_in_separate(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldA: value2
                        sel3:
                            fieldA: value3
                        condition: sel1 or sel2 or sel3
                """)) == ['mappedA in ("value1", "value2", "value3")']


def test_convert_or_in_mixed_keyword_field(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        sel3: value3
                        condition: sel1 or sel2 or sel3
                """)) == ['mappedA="value1" or mappedB="value2" or _="value3"']


def test_convert_or_in_mixed_fields(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        sel3:
                            fieldA: value3
                        condition: sel1 or sel2 or sel3
                """)) == ['mappedA="value1" or mappedB="value2" or mappedA="value3"']


def test_convert_or_in_unallowed_value_type(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - null
                        condition: sel
                """)) == ['mappedA="value1" or mappedA="value2" or mappedA is null']


def test_convert_and_in_list(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|all:
                                - value1
                                - value2
                                - value3
                            field A|all:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """))
        == [
            'mappedA contains-all ("value1", "value2", "value3") and \'field A\' contains-all ("value1", "value2", "value3")'
        ]
    )


def test_convert_and_in_list_single_item(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|all: value1
                        condition: sel
                """)) == ['mappedA="value1"']


def test_convert_and_in_list_or_disabled(test_backend):
    test_backend.convert_or_as_in = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|all:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """)) == ['mappedA contains-all ("value1", "value2", "value3")']


def test_convert_or_in_list_and_disabled(test_backend):
    test_backend.convert_and_as_in = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """)) == ['mappedA in ("value1", "value2", "value3")']


def test_convert_or_in_list_disabled(test_backend):
    test_backend.convert_or_as_in = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """)) == ['mappedA="value1" or mappedA="value2" or mappedA="value3"']


def test_convert_and_in_list_disabled(test_backend):
    test_backend.convert_and_as_in = False
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|all:
                                - value1
                                - value2
                                - value3
                        condition: sel
                """)) == ['mappedA="value1" and mappedA="value2" and mappedA="value3"']


def test_convert_or_in_list_numbers(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - 1
                                - 2
                                - 3
                        condition: sel
                """)) == ["mappedA in (1, 2, 3)"]


def test_convert_or_in_list_negative_numbers(test_backend, monkeypatch):
    rule = """
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA:
                                - -13
                                - 13
                        condition: sel
                """
    assert test_backend.convert(SigmaCollection.from_yaml(rule)) == ["mappedA in (-13, 13)"]
    monkeypatch.setattr(test_backend, "add_escaped", ":-")
    assert test_backend.convert(SigmaCollection.from_yaml(rule)) == ["mappedA in (\\-13, 13)"]


def test_convert_unbound_values(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            - value1
                            - value2
                            - 123
                        condition: sel
                """)) == ['_="value1" or _="value2" or _=123']


def test_convert_unbound_negative_num(test_backend, monkeypatch):
    rule = """
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        keywords:
                            - -13
                        condition: keywords
                """
    assert test_backend.convert(SigmaCollection.from_yaml(rule)) == ["_=-13"]
    monkeypatch.setattr(test_backend, "add_escaped", ":-")
    assert test_backend.convert(SigmaCollection.from_yaml(rule)) == ["_=\\-13"]


def test_convert_unbound_values_regex(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "unbound_value_str_expression", '_=~"{regex}"')
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            - value*1
                            - value?2
                        condition: sel
                """)) == ['_=~"value.*1" or _=~"value.2"']


def test_convert_invalid_unbound_bool(test_backend):
    with pytest.raises(SigmaValueError, match="Boolean values can't appear as standalone"):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel: true
                    condition: sel
            """))


def test_convert_collect_error(test_backend):
    test_backend.collect_errors = True
    collection = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel: true
                condition: sel
        """)
    rule = collection.rules[0]

    res = test_backend.convert(collection)
    error = test_backend.errors[0]
    assert res == [] and error[0] == rule and isinstance(error[1], SigmaValueError)


@pytest.mark.parametrize(
    "op,expected",
    [
        ("in", ["mapped=1", "field=2"]),
        ("not_in", ["field=1", "mapped=2"]),
    ],
)
@pytest.mark.parametrize("invalid_index", [0, 1, 2])
def test_convert_collects_invalid_rule_attribute_membership(op, expected, invalid_index):
    def rule(value, cohort):
        return {
            "title": f"Rule {value}",
            "cohort": cohort,
            "logsource": {"category": "test"},
            "detection": {"sel": {"field": value}, "condition": "sel"},
        }

    rules = [rule(1, [7]), rule(2, [8])]
    rules.insert(invalid_index, rule(3, 7))
    collection = SigmaCollection.from_dicts(rules)
    invalid_rule = collection.rules[invalid_index]
    item = ProcessingItem(
        FieldMappingTransformation({"field": "mapped"}),
        rule_conditions=[RuleAttributeCondition("cohort", 7, op)],
    )
    backend = TextQueryTestBackend(ProcessingPipeline([item]), collect_errors=True)

    assert backend.convert(collection) == expected
    assert len(backend.errors) == 1
    failed_rule, error = backend.errors[0]
    assert failed_rule is invalid_rule
    assert isinstance(error, SigmaConfigurationError)


unsupported_feature_rules = """
title: Unsupported
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        fieldA: null
    condition: sel
---
title: Supported
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        fieldA: value
    condition: sel
"""


def test_feature_not_supported_error_is_not_implemented_error():
    assert issubclass(SigmaFeatureNotSupportedByBackendError, SigmaError)
    assert issubclass(SigmaFeatureNotSupportedByBackendError, NotImplementedError)


@pytest.mark.parametrize(
    "detection",
    [
        "",
        "detection: {sel: {A: b}}",
        "detection: {sel: {A|nosuchmodifier: b}, condition: sel}",
    ],
)
def test_convert_collection_with_invalid_detection(detection):
    collection = SigmaCollection.from_yaml(
        f"""
title: First
logsource: {{category: test}}
detection: {{sel: {{A: one}}, condition: sel}}
---
title: Invalid
logsource: {{category: test}}
{detection}
---
title: Last
logsource: {{category: test}}
detection: {{sel: {{A: two}}, condition: sel}}
""",
        collect_errors=True,
    )
    backend = TextQueryTestBackend(collect_errors=True)

    assert len(collection.errors) == 1
    assert backend.convert(collection) == ['A="one"', 'A="two"']
    assert backend.errors == []


@pytest.mark.parametrize(
    ("refs", "expected"),
    [
        ("bad", ['A="good"', 'A="keep"']),
        ("good, bad", ['A="keep"']),
    ],
)
def test_correlation_referencing_invalid_detection(refs, expected):
    collection = SigmaCollection.from_yaml(
        f"""
title: Invalid
name: bad
logsource: {{category: test}}
detection: {{sel: {{A|nosuchmodifier: b}}, condition: sel}}
---
title: Valid
name: good
logsource: {{category: test}}
detection: {{sel: {{A: good}}, condition: sel}}
---
title: Related
correlation:
    type: event_count
    rules: [{refs}]
    group-by: [A]
    timespan: 5m
    condition: {{gte: 2}}
---
title: Independent
logsource: {{category: test}}
detection: {{sel: {{A: keep}}, condition: sel}}
""",
        collect_errors=True,
    )
    backend = TextQueryTestBackend(collect_errors=True)

    assert backend.convert(collection) == expected
    assert len(collection.errors) == 1
    ((rule, error),) = backend.errors
    assert rule.title == "Related"
    assert isinstance(error, SigmaConversionError)
    assert "Invalid" in str(error)


def test_convert_unsupported_feature_collect_errors(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "field_null_expression", None)
    test_backend.collect_errors = True
    collection = SigmaCollection.from_yaml(unsupported_feature_rules)
    unsupported_rule = collection.rules[0]
    unsupported_rule.source = SigmaRuleLocation("unsupported.yml")

    assert test_backend.convert(collection) == ['mappedA="value"']
    assert len(test_backend.errors) == 1
    rule, error = test_backend.errors[0]
    assert rule == unsupported_rule
    assert isinstance(error, SigmaFeatureNotSupportedByBackendError)
    assert error.source == SigmaRuleLocation("unsupported.yml")


def test_convert_unsupported_feature_raises_with_location(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "field_null_expression", None)
    collection = SigmaCollection.from_yaml(unsupported_feature_rules)
    collection.rules[0].source = SigmaRuleLocation("unsupported.yml")

    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError, match="Field null expressions are not supported"
    ) as error:
        test_backend.convert(collection)
    assert error.value.source == SigmaRuleLocation("unsupported.yml")
    assert str(error.value).endswith("unsupported.yml")


def test_convert_unsupported_feature_raises_not_implemented_error(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "field_null_expression", None)
    with pytest.raises(NotImplementedError, match="Field null expressions are not supported"):
        test_backend.convert(SigmaCollection.from_yaml(unsupported_feature_rules))


def test_convert_error_keeps_own_location(test_backend, monkeypatch):
    error_location = SigmaRuleLocation("error.yml")

    def raise_error(cond, state):
        raise SigmaFeatureNotSupportedByBackendError("Unsupported", source=error_location)

    monkeypatch.setattr(test_backend, "convert_condition_field_eq_val_null", raise_error)
    collection = SigmaCollection.from_yaml(unsupported_feature_rules)
    collection.rules[0].source = SigmaRuleLocation("unsupported.yml")

    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        test_backend.convert(collection)
    assert error.value.source == error_location


def test_convert_errors_class_variable_issue(test_backend):
    test_backend.collect_errors = True

    collection = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel: true
                condition: sel
        """)
    rule = collection.rules[0]

    res = test_backend.convert(collection)
    error = test_backend.errors[0]
    assert res == [] and error[0] == rule and isinstance(error[1], SigmaValueError)

    test_backend_duplicate = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldB": "mappedB",
                        }
                    ),
                    identifier="mappingB",
                ),
                ProcessingItem(
                    AddFieldnameSuffixTransformation(".test"),
                    field_name_conditions=[IncludeFieldCondition(["suffix"])],
                ),
                ProcessingItem(
                    AddFieldnamePrefixTransformation("test."),
                    field_name_conditions=[IncludeFieldCondition(["prefix"])],
                ),
                ProcessingItem(SetStateTransformation("index", "test")),
            ]
        ),
    )
    test_backend_duplicate.collect_errors = True

    assert test_backend_duplicate.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: valueA
                            fieldB: valueB
                            fieldC: valueC
                        condition: sel
                """)) == ['mappedA="valueA" and mappedB="valueB" and fieldC="valueC"']
    assert "mappingB" in test_backend_duplicate.last_processing_pipeline.applied_ids
    # The following assertion succeeds, because the errors list is now
    # an instance variable, not a class variable anymore, so it is not
    # shared between the two instances of the backend.
    assert test_backend_duplicate.errors == []


def test_convert_invalid_unbound_cidr(test_backend):
    with pytest.raises(SigmaValueError, match="CIDR values can't appear as standalone"):
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                       "|cidr": 192.168.0.0/16
                    condition: sel
            """))


def test_convert_keyword_windash(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                       "|windash": "-foo"
                    condition: sel
            """)) == ['_="-foo" or _="/foo" or _="–foo" or _="—foo" or _="―foo"']


def test_convert_keyword_list_windash_contains(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                       "|windash|contains": ["-foo", "-bar"]
                    condition: sel
            """))
        == [
            '_="*-foo*" or _="*/foo*" or _="*–foo*" or _="*—foo*" or _="*―foo*" or '
            + '_="*-bar*" or _="*/bar*" or _="*–bar*" or _="*—bar*" or _="*―bar*"'
        ]
    )


def test_convert_keyword_expansion_and_linked(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                       "|windash|all": ["-foo", "-bar"]
                    condition: sel
            """))
        == [
            '(_="-foo" or _="/foo" or _="–foo" or _="—foo" or _="―foo") and '
            + '(_="-bar" or _="/bar" or _="–bar" or _="—bar" or _="―bar")'
        ]
    )


@pytest.mark.parametrize(
    "keyword,value_type",
    [
        ('"|lt": 5', "SigmaCompareExpression"),
        ('"|fieldref": fieldA', "SigmaFieldReference"),
    ],
)
def test_convert_invalid_unbound_value_type(test_backend, keyword, value_type):
    with pytest.raises(
        SigmaValueError,
        match=f"Values of type {value_type} can't appear as standalone value without a field name",
    ):
        test_backend.convert(SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                       {keyword}
                    condition: sel
            """))


def test_convert_and(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel3:
                            fieldC: value3
                        condition: sel1 and sel3
                """)) == ['mappedA="value1" and fieldC="value3"']


class TextQueryTestBackendEmptyAND(TextQueryTestBackend):
    and_token = " "


def test_convert_and_emptytoken():
    assert TextQueryTestBackendEmptyAND().convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel3:
                            fieldC: value3
                        condition: sel1 and sel3
                """)) == ['mappedA="value1" fieldC="value3"']


class TextQueryTestBackendEmptyOR(TextQueryTestBackend):
    or_token = " "


def test_convert_or_emptytoken():
    assert TextQueryTestBackendEmptyOR().convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel3:
                            fieldC: value3
                        condition: sel1 or sel3
                """)) == ['mappedA="value1" fieldC="value3"']


def test_convert_or(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel3:
                            fieldC: value3
                        condition: sel1 or sel3
                """)) == ['mappedA="value1" or fieldC="value3"']


def test_convert_not(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value1
                        condition: not sel
                """)) == ['not mappedA="value1"']


def test_convert_precedence(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        sel3:
                            fieldC: value3
                        sel4:
                            fieldD: value4
                        condition: (sel1 or sel2) and not (sel3 and sel4)
                """))
        == ['(mappedA="value1" or mappedB="value2") and not (fieldC="value3" and fieldD="value4")']
    )


def test_convert_parenthesize(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "parenthesize", True)
    monkeypatch.setattr(test_backend, "convert_or_as_in", False)
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                            fieldB:
                               - value2
                               - value3
                               - value4
                        sel2:
                            fieldC:
                               - value4
                               - value5
                               - value6
                            fieldD: value7
                        condition: sel1 or not sel2
                """))
        == [
            '(mappedA="value1" and (mappedB="value2" or mappedB="value3" or mappedB="value4")) or (not ((fieldC="value4" or fieldC="value5" or fieldC="value6") and fieldD="value7"))'
        ]
    )


def test_convert_multi_conditions(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel3:
                            fieldC: value3
                        condition:
                            - sel1
                            - sel3
                """)) == ['mappedA="value1"', 'fieldC="value3"']


def test_convert_list_cidr_wildcard_none(test_backend):
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr:
                                - 192.168.0.0/14
                                - 10.10.10.0/24
                        condition: sel
                """))
        == ['cidrmatch(mappedA, "192.168.0.0/14") or cidrmatch(mappedA, "10.10.10.0/24")']
    )


def test_convert_list_cidr_wildcard_asterisk(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "cidr_expression", None)
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr:
                                - 192.168.0.0/14
                                - 10.10.10.0/24
                        condition: sel
                """))
        == [
            'mappedA in ("192.168.*", "192.169.*", "192.170.*", "192.171.*") or mappedA in ("10.10.10.*")'
        ]
    )


def test_convert_state(test_backend):
    rules = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: value
                condition: sel
        """)

    assert test_backend.convert(
        rules,
        "state",
    ) == ['index=test (mappedA="value")']
    assert rules[0].get_conversion_states() == [
        ConversionState(
            processing_state={
                "index": "test",
                "data_source": "state_source",
                "output": "state_output",
            }
        )
    ]


def test_convert_query_expression(monkeypatch, test_backend: TextQueryTestBackend):
    monkeypatch.setattr(
        test_backend,
        "query_expression",
        "| from {state[data_source]} | where {query} | output {state[output]}",
    )
    monkeypatch.setattr(
        test_backend,
        "state_defaults",
        {"data_source": "default_source", "output": "default_output"},
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                        condition: sel
                """)) == ['| from state_source | where mappedA="value" | output state_output']


def test_convert_query_expression_defaults(
    monkeypatch,
    test_backend: TextQueryTestBackend,
):
    monkeypatch.setattr(
        test_backend,
        "query_expression",
        "| from {state[other_data_source]} | where {query} | output {state[other_output]}",
    )
    monkeypatch.setattr(
        test_backend,
        "state_defaults",
        {"other_data_source": "default_source", "other_output": "default_output"},
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                        condition: sel
                """)) == ['| from default_source | where mappedA="value" | output default_output']


def test_convert_dropped_detection_item_and_partial():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            EventID: 123
                        sel2:
                            fieldB: value
                        condition: sel1 and sel2
                """)) == ['fieldB="value"']


def test_convert_dropped_detection_item_and_complete():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID", "fieldB"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    EventID: 123
                sel2:
                    fieldB: value
                condition: sel1 and sel2
        """)) == []


def test_convert_dropped_detection_item_and_complete_with_custom_expression():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                ),
            ]
        ),
    )
    backend.empty_and_expression = "TRUE"
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    EventID: 123
                sel2:
                    fieldB: value
                condition: sel1 and sel2
        """)) == ["TRUE"]


def test_convert_dropped_detection_item_and_in_list():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    EventID|all:
                        - 123
                        - 456
                        - 789
                condition: sel
        """)) == []


@pytest.mark.parametrize("quantifier", ["1", "all"])
def test_convert_selector_no_matching_detection(test_backend, quantifier):
    # The selector must not be dropped silently, this would widen the query to 'fieldA="value"'.
    with pytest.raises(SigmaConditionError, match="doesn't match any detection"):
        test_backend.convert(SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: value
                    condition: sel and {quantifier} of filter_*
            """))


def test_convert_dropped_detection_item_or_partial():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            EventID: 123
                        sel2:
                            fieldB: value
                        condition: sel1 or sel2
                """)) == ['fieldB="value"']


def test_convert_dropped_detection_item_or_complete():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID", "fieldB"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    EventID: 123
                sel2:
                    fieldB: value
                condition: sel1 or sel2
        """)) == []


def test_convert_dropped_detection_item_or_complete_with_custom_expression():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                ),
            ]
        ),
    )
    backend.empty_or_expression = "FALSE"
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    EventID: 123
                sel2:
                    fieldB: value
                condition: sel1 or sel2
        """)) == ["FALSE"]


def test_convert_dropped_detection_item_or_in_list():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    EventID:
                        - 123
                        - 456
                        - 789
                condition: sel
        """)) == []


def test_convert_dropped_detection_item_not():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    EventID: 123
                condition: not sel
        """)) == []


def test_convert_dropped_detection_item_group_partial():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    EventID: 123
                sel2:
                    fieldB: value
                condition: (sel1 or sel2) and not sel1
        """)) == ['(fieldB="value")']


def test_convert_dropped_detection_item_group_complete():
    backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    DropDetectionItemTransformation(),
                    field_name_conditions=[IncludeFieldCondition(fields=["field", "fieldB"])],
                ),
            ]
        ),
    )
    assert backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    field: value
                sel2:
                    fieldB: value2
                sel3:
                    fieldC: value3
                condition: (sel1 or sel2) and sel3
        """)) == ['fieldC="value3"']


# Quoting & Escaping Tests
quote_escape_config = (
    "'",
    re.compile("^[\\w.;\\\\]+$"),
    True,
    "\\",
    True,
    re.compile(";"),
)
quote_always_escape_quote_config = ("'", None, True, "\\", True, None)
quote_only_config = ("'", re.compile(r"^.*\s"), False, None, False, None)
escape_only_config = (None, None, True, "\\", False, re.compile(r"[\s]"))
quoting_escaping_testcases = (
    {  # test name -> quoting/escaping parameters (see test below), test field name, expected result
        "escape_quote_nothing": (quote_escape_config, "foo.bar", "foo.bar"),
        "escape_quote_quoteonly": (quote_escape_config, "foo bar", "'foo bar'"),
        "escape_quote_quote_and_escape": (
            quote_escape_config,
            "foo bar;foo;bar",
            "'foo bar\\;foo\\;bar'",
        ),
        "escape_quote_escapeonly": (
            quote_escape_config,
            "foobar;foo;bar",
            "foobar\\;foo\\;bar",
        ),
        "escape_quote_escapeonly_start_end": (
            quote_escape_config,
            ";foo;bar;",
            "\\;foo\\;bar\\;",
        ),
        "escape_quote_quote_and_escape_quotechar": (
            quote_escape_config,
            "foo bar';foo;bar",
            "'foo bar\\'\\;foo\\;bar'",
        ),
        "quote_always_escape_quote_only": (
            quote_always_escape_quote_config,
            "foo 'bar'",
            "'foo \\'bar\\''",
        ),
        "escape_quote_escape_char": (
            quote_escape_config,
            "foo\\bar",
            "foo\\\\bar",
        ),
        "escape_quote_trailing_escape_char": (
            quote_always_escape_quote_config,
            "foo bar\\",
            "'foo bar\\\\'",
        ),
        "escape_quote_trailing_newline": (quote_escape_config, "foobar\n", "'foobar\n'"),
        "quote_only": (quote_only_config, "foo bar", "'foo bar'"),
        "quote_only_no_match": (quote_only_config, "foobar", "foobar"),
        "quote_only_trailing_newline": (quote_only_config, "foobar\n", "'foobar\n'"),
        "escape_only": (escape_only_config, "foo bar", "foo\\ bar"),
        "escape_only_start_end": (escape_only_config, " foo bar ", "\\ foo\\ bar\\ "),
    }
)


@pytest.mark.parametrize(
    "backend_parameters,input,expected_result",
    list(quoting_escaping_testcases.values()),
    ids=list(quoting_escaping_testcases.keys()),
)
def test_quote_escape(backend_parameters, input, expected_result, test_backend):
    for param, value in zip(
        (
            "field_quote",
            "field_quote_pattern",
            "field_quote_pattern_negation",
            "field_escape",
            "field_escape_quote",
            "field_escape_pattern",
        ),
        backend_parameters,
    ):
        setattr(test_backend, param, value)

    assert test_backend.escape_and_quote_field(input) == expected_result


@pytest.mark.parametrize(
    "field_escape,field_escape_quote",
    [(None, True), ("", True), ("\\", False)],
    ids=["no_escape", "empty_escape", "quote_not_escaped"],
)
def test_quote_field_with_unescapable_quote(test_backend, field_escape, field_escape_quote):
    test_backend.field_quote = "'"
    test_backend.field_quote_pattern = None
    test_backend.field_escape = field_escape
    test_backend.field_escape_quote = field_escape_quote

    assert test_backend.escape_and_quote_field("foo bar") == "'foo bar'"
    with pytest.raises(SigmaValueError, match="field quote"):
        test_backend.escape_and_quote_field("foo' or bar")


def test_quote_field_with_quote_unquoted(test_backend):
    """A field name that is not quoted can contain the quoting character."""
    test_backend.field_quote = "'"
    test_backend.field_quote_pattern = re.compile("^[\\w']+$")
    test_backend.field_escape = None

    assert test_backend.escape_and_quote_field("foo'bar") == "foo'bar"


@pytest.mark.parametrize(
    "negation,value,expected",
    [
        (True, "foobar", False),
        (True, "foo bar", True),
        (True, "foobar\n", True),
        (False, "foobar", True),
        (False, "foo bar", False),
        (False, "foobar\n", True),
    ],
)
def test_decide_string_quoting_pattern(test_backend, monkeypatch, negation, value, expected):
    monkeypatch.setattr(test_backend, "str_quote_pattern", re.compile("^\\w+$"))
    monkeypatch.setattr(test_backend, "str_quote_pattern_negation", negation)
    assert test_backend.decide_string_quoting(SigmaString(value)) == expected


def test_convert_value_cidr_field_quoting(test_backend):
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            "field A) or (field B|cidr": 192.168.0.0/14
                        condition: sel
                """)) == ["cidrmatch('field A) or (field B', \"192.168.0.0/14\")"]


@pytest.mark.parametrize(
    "exception,message",
    [
        (ValueError("Test error"), "Test error (while converting rule"),
        (ValueError("Test error", 123), "Test error (while converting rule"),
        (KeyError(123), None),
        (ValueError(), None),
    ],
    ids=["message", "message_and_argument", "non_string_argument", "no_argument"],
)
def test_convert_rule_exception_context(test_backend, monkeypatch, exception, message):
    """The rule context is added to an exception without replacing it by another one."""

    def raise_exception(cond, state):
        raise exception

    monkeypatch.setattr(test_backend, "convert_condition", raise_exception)
    with pytest.raises(type(exception)) as excinfo:
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                        condition: sel
                """))

    assert excinfo.value is exception
    if message is not None:
        assert str(excinfo.value.args[0]).startswith(message)
    else:
        assert any(note.startswith("(while converting rule") for note in exception.__notes__)


def test_multi_field_mapping_conversion():
    test_backend = TextQueryTestBackend(
        ProcessingPipeline(
            [
                ProcessingItem(
                    FieldMappingTransformation(
                        {
                            "fieldB": ["mappedB", "mappedC"],
                        }
                    )
                ),
            ]
        ),
    )
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldB: value1
                        condition: sel
                """)) == ['mappedB="value1" or mappedC="value1"']


def test_convert_without_output(test_backend):
    sigma_collection = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: value
                    field A: value
                condition: sel
        """)
    rule = sigma_collection.rules[0]
    rule.disable_output()

    result = test_backend.convert(sigma_collection)

    assert rule._conversion_result == ['mappedA="value" and \'field A\'="value"']
    assert result == []


def test_convert_not_as_not_eq(test_backend, monkeypatch):
    """Test that NOT conditions are converted using not_eq expressions when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_eq_token", "!=")
    monkeypatch.setattr(test_backend, "not_eq_expression", "{field}{backend.not_eq_token}{value}")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value1
                        condition: not sel
                """)) == ['mappedA!="value1"']


def test_convert_not_startswith(test_backend, monkeypatch):
    """Test negated startswith expression when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_startswith_expression", "{field} not_startswith {value}")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|startswith: "val"
                        condition: not sel
                """)) == ['mappedA not_startswith "val"']


def test_convert_not_contains(test_backend, monkeypatch):
    """Test negated contains expression when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_contains_expression", "{field} not_contains {value}")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|contains: "val"
                        condition: not sel
                """)) == ['mappedA not_contains "val"']


def test_convert_not_re(test_backend, monkeypatch):
    """Test negated regular expression when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_re_expression", "{field}!=/{regex}/")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|re: "val.*"
                        condition: not sel
                """)) == ["mappedA!=/val.*/"]


def test_convert_not_cidr(test_backend, monkeypatch):
    """Test negated CIDR expression when convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_cidr_expression", "cidrnotmatch('{field}', \"{value}\")")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: "192.168.1.0/24"
                        condition: not sel
                """)) == ["cidrnotmatch('mappedA', \"192.168.1.0/24\")"]


def test_convert_not_and_group(test_backend, monkeypatch):
    """Test that a negated AND is converted into an OR of negated expressions (De Morgan) when
    convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_eq_token", "!=")
    monkeypatch.setattr(test_backend, "not_eq_expression", "{field}{backend.not_eq_token}{value}")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        condition: not (sel1 and sel2)
                """)) == ['(mappedA!="value1" or mappedB!="value2")']


def test_convert_not_or_group(test_backend, monkeypatch):
    """Test that a negated OR is converted into an AND of negated expressions (De Morgan) when
    convert_not_as_not_eq is True"""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_eq_token", "!=")
    monkeypatch.setattr(test_backend, "not_eq_expression", "{field}{backend.not_eq_token}{value}")
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        condition: not (sel1 or sel2)
                """)) == ['(mappedA!="value1" and mappedB!="value2")']


@pytest.fixture
def not_eq_backend(test_backend, monkeypatch):
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_eq_token", "!=")
    monkeypatch.setattr(test_backend, "not_contains_expression", "{field} not_contains {value}")
    return test_backend


@pytest.mark.parametrize(
    "detection,expected",
    [
        pytest.param(
            """
                        sel:
                            fieldA: value1
                        condition: not (not sel)
            """,
            'mappedA="value1"',
            id="double_negation",
        ),
        pytest.param(
            """
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        condition: not (not (sel1 or sel2))
            """,
            '(mappedA="value1" or mappedB="value2")',
            id="double_negation_group",
        ),
        pytest.param(
            """
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        sel3:
                            fieldC: value3
                        condition: not (sel1 or (sel2 and sel3))
            """,
            '(mappedA!="value1" and (mappedB!="value2" or fieldC!="value3"))',
            id="nested_and_in_or",
        ),
        pytest.param(
            """
                        sel1:
                            fieldA: value1
                        sel2:
                            fieldB: value2
                        sel3:
                            fieldC: value3
                        condition: sel1 and not (sel2 and not sel3)
            """,
            'mappedA="value1" and (mappedB!="value2" or fieldC="value3")',
            id="nested_negation",
        ),
        pytest.param(
            """
                        sel:
                            fieldA:
                                - value1
                                - value2
                        condition: not sel
            """,
            '(mappedA!="value1" and mappedA!="value2")',
            id="value_list",
        ),
        pytest.param(
            """
                        sel:
                            fieldA: 123
                        condition: not sel
            """,
            "mappedA!=123",
            id="number",
        ),
        pytest.param(
            """
                        sel:
                            fieldA: true
                        condition: not sel
            """,
            "mappedA!=1",
            id="bool",
        ),
        pytest.param(
            """
                        sel:
                            fieldA: null
                        condition: not sel
            """,
            "not mappedA is null",
            id="null",
        ),
        pytest.param(
            """
                        sel:
                            fieldA|exists: true
                        condition: not sel
            """,
            "notexists(mappedA)",
            id="exists",
        ),
        pytest.param(
            """
                        sel:
                            fieldA|exists: false
                        condition: not sel
            """,
            "exists(mappedA)",
            id="not_exists",
        ),
        pytest.param(
            """
                        sel:
                            fieldA|gt: 5
                        condition: not sel
            """,
            "not mappedA>5",
            id="compare",
        ),
        pytest.param(
            """
                        sel:
                            fieldA|fieldref: fieldB
                        condition: not sel
            """,
            "not mappedA=fieldref(mappedB)",
            id="fieldref",
        ),
        pytest.param(
            """
                        sel:
                            fieldA: val*ue
                        condition: not sel
            """,
            'not mappedA match "val*ue"',
            id="wildcard_match",
        ),
        pytest.param(
            """
                        sel:
                            fieldA|cased: value
                        condition: not sel
            """,
            'not mappedA casematch "value"',
            id="cased",
        ),
        pytest.param(
            """
                        sel:
                            fieldA|re: val.*ue
                        condition: not sel
            """,
            "not mappedA=/val.*ue/",
            id="regex_without_negated_expression",
        ),
        pytest.param(
            """
                        sel:
                            fieldA|cidr: 192.168.0.0/16
                        condition: not sel
            """,
            'not cidrmatch(mappedA, "192.168.0.0/16")',
            id="cidr_without_negated_expression",
        ),
        pytest.param(
            """
                        keywords:
                            - value1
                            - value2
                        condition: not keywords
            """,
            '(not _="value1" and not _="value2")',
            id="keywords",
        ),
        pytest.param(
            """
                        sel:
                            fieldA|windash|contains: " -a"
                        condition: not sel
            """,
            '(mappedA not_contains " -a" and mappedA not_contains " /a" and '
            'mappedA not_contains " –a" and mappedA not_contains " —a" and '
            'mappedA not_contains " ―a")',
            id="expansion",
        ),
    ],
)
def test_convert_not_as_not_eq_conditions(not_eq_backend, detection, expected):
    assert not_eq_backend.convert(SigmaCollection.from_yaml(f"""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:{detection}
                """)) == [expected]


def test_convert_not_as_not_eq_cidr_expansion(not_eq_backend, monkeypatch):
    monkeypatch.setattr(not_eq_backend, "cidr_expression", None)
    monkeypatch.setattr(
        not_eq_backend, "not_startswith_expression", "{field} not_startswith {value}"
    )
    assert (
        not_eq_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA|cidr: 192.168.0.0/15
                        condition: not sel
                """))
        == ['(mappedA not_startswith "192.168." and mappedA not_startswith "192.169.")']
    )


def test_convert_not_as_not_eq_without_not_eq_token(test_backend, monkeypatch):
    """Expressions are negated with the not_token if the backend defines no not_eq_token."""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: value
                            fieldB: 123
                        condition: not sel
                """)) == ['(not mappedA="value" or not mappedB=123)']


def test_convert_not_as_not_eq_unsupported(test_backend, monkeypatch):
    """An expression without negated counterpart can't be negated without not_token."""
    monkeypatch.setattr(test_backend, "convert_not_as_not_eq", True)
    monkeypatch.setattr(test_backend, "not_eq_token", "!=")
    monkeypatch.setattr(test_backend, "not_token", None)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Negation"):
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            fieldA: null
                        condition: not sel
                """))


def test_not_equals_context_manager_changes_only_backend_object(test_backend, monkeypatch):
    """The negated expressions must not be visible for other backend objects, e.g. in threads."""
    monkeypatch.setattr(test_backend, "not_eq_token", "!=")
    monkeypatch.setattr(test_backend, "contains_expression", "{field} custom_contains {value}")
    other_backend = TextQueryTestBackend()
    eq_expression = TextQueryTestBackend.eq_expression

    with test_backend.not_equals_context_manager(use_negated_expressions=True):
        assert test_backend.eq_expression == test_backend.not_eq_expression
        assert test_backend.eq_token == "!="
        assert test_backend.contains_expression is None
        assert TextQueryTestBackend.eq_expression == eq_expression
        assert other_backend.eq_expression == eq_expression
        assert other_backend.eq_token == "="
        # Nested usage keeps the negated expressions.
        with test_backend.not_equals_context_manager(use_negated_expressions=True):
            assert test_backend.eq_expression == test_backend.not_eq_expression
        assert test_backend.eq_expression == test_backend.not_eq_expression

    assert test_backend.eq_expression == eq_expression
    assert test_backend.eq_token == "="
    assert test_backend.contains_expression == "{field} custom_contains {value}"
    assert "eq_expression" not in vars(test_backend)


def test_convert_timestamp_part_modifiers(test_backend, monkeypatch):
    """Test the |minute, |day, etc modifiers"""
    monkeypatch.setattr(
        test_backend, "field_timestamp_part_expression", 'strftime({field}, "{timestamp_part}")'
    )
    monkeypatch.setattr(
        test_backend,
        "timestamp_part_mapping",
        {
            TimestampPart.MINUTE: "%M",
            TimestampPart.HOUR: "%H",
            TimestampPart.DAY: "%d",
            TimestampPart.WEEK: "%V",
            TimestampPart.MONTH: "%m",
            TimestampPart.YEAR: "%Y",
        },
    )
    assert (
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            timestamp|minute: 1
                            timestamp|hour: 2
                            timestamp|day: 3
                            timestamp|week: 4
                            timestamp|month: 5
                            timestamp|year: 6
                            timestamp|minute|gt: 7
                            timestamp|hour|gte: 8
                            timestamp|day|lt: 9
                            timestamp|week|lte: 10
                            timestamp|month|gt: 11
                            timestamp|year|gte: 12
                        condition: sel
                """))
        == [
            'strftime(timestamp, "%M")=1 and strftime(timestamp, "%H")=2 and strftime(timestamp, "%d")=3 and strftime(timestamp, "%V")=4 and strftime(timestamp, "%m")=5 and strftime(timestamp, "%Y")=6 and strftime(timestamp, "%M")>7 and strftime(timestamp, "%H")>=8 and strftime(timestamp, "%d")<9 and strftime(timestamp, "%V")<=10 and strftime(timestamp, "%m")>11 and strftime(timestamp, "%Y")>=12'
        ]
    )


def test_convert_timestamp_part_list(test_backend, monkeypatch):
    monkeypatch.setattr(
        test_backend, "field_timestamp_part_expression", 'strftime({field}, "{timestamp_part}")'
    )
    monkeypatch.setattr(test_backend, "timestamp_part_mapping", {TimestampPart.HOUR: "%H"})
    assert test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            timestamp|hour:
                                - 22
                                - 23
                        condition: sel
                """)) == ['strftime(timestamp, "%H")=22 or strftime(timestamp, "%H")=23']


def test_convert_timestamp_part_list_not_supported(test_backend):
    with pytest.raises(NotImplementedError, match="timestamp part"):
        test_backend.convert(SigmaCollection.from_yaml("""
                    title: Test
                    status: test
                    logsource:
                        category: test_category
                        product: test_product
                    detection:
                        sel:
                            timestamp|hour:
                                - 22
                                - 23
                        condition: sel
                """))


def test_finish_query_regular_rule():
    """Test that finish_query can wrap regular rule queries in search() expression."""

    class SearchWrapperBackend(TextQueryTestBackend):
        def finish_query(self, rule, query, state):
            return f"search({query})"

    backend = SearchWrapperBackend()
    rule = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field1: value1
                    field2: value2
                condition: sel
        """)
    assert backend.convert(rule) == ['search(field1="value1" and field2="value2")']


def test_finish_query_regular_rule_with_multiple_conditions():
    """Test that finish_query wraps each query from multi-condition rules."""

    class SearchWrapperBackend(TextQueryTestBackend):
        def finish_query(self, rule, query, state):
            return f"search({query})"

    backend = SearchWrapperBackend()
    rule = SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    field1: value1
                sel2:
                    field2: value2
                condition:
                    - sel1
                    - sel2
        """)
    assert backend.convert(rule) == ['search(field1="value1")', 'search(field2="value2")']


def test_backend_output_format_list_of_dict(test_backend):
    """Test list_of_dict output format."""
    result = test_backend.convert(
        SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: valueA
                    condition: sel
            """),
        output_format="list_of_dict",
    )
    assert isinstance(result, list)
    assert len(result) == 1
    assert isinstance(result[0], dict)
    assert "query" in result[0]


def test_backend_output_format_list_of_dict_with_testparam():
    """Test list_of_dict output format with testparam."""
    backend = TextQueryTestBackend(testparam="test_value")
    result = backend.convert(
        SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: valueA
                    condition: sel
            """),
        output_format="list_of_dict",
    )
    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["test"] == "test_value"


def test_backend_output_format_bytes(test_backend):
    """Test bytes output format."""
    result = test_backend.convert(
        SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: valueA
                    condition: sel
            """),
        output_format="bytes",
    )
    assert isinstance(result, bytes)
    assert b"mappedA" in result


def test_backend_output_format_str(test_backend):
    """Test str output format."""
    result = test_backend.convert(
        SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: valueA
                    condition: sel
            """),
        output_format="str",
    )
    assert isinstance(result, str)
    assert "mappedA" in result


def test_backend_unknown_output_format(test_backend):
    """Test that an unknown output format raises SigmaBackendError."""
    with pytest.raises(SigmaBackendError, match="Unknown output format"):
        test_backend.convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: valueA
                    condition: sel
            """),
            output_format="nonexistent_format",
        )
