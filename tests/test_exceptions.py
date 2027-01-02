import re
from pathlib import Path

import pytest

from sigma.collection import SigmaCollection
from sigma.exceptions import (
    ExceptionOnUsage,
    SigmaDetectionError,
    SigmaError,
    SigmaRuleLocation,
    SigmaValueError,
    escape_control_characters,
)


@pytest.fixture
def sigma_path():
    return Path("/path/to/sigma_rule.yml")


@pytest.fixture
def sigma_rule_location(sigma_path):
    return SigmaRuleLocation(sigma_path)


@pytest.fixture
def sigma_rule_location_with_line(sigma_path):
    return SigmaRuleLocation(sigma_path, 5)


@pytest.fixture
def sigma_rule_location_with_line_and_char(sigma_path):
    return SigmaRuleLocation(sigma_path, 5, 3)


def test_sigmalocation_pathify():
    assert SigmaRuleLocation("test.yml") == SigmaRuleLocation(Path("test.yml"))


def test_sigmalocation_file(sigma_rule_location):
    assert str(sigma_rule_location) == "/path/to/sigma_rule.yml" or str(
        sigma_rule_location
    ).endswith("\\path\\to\\sigma_rule.yml")


def test_sigmalocation_file_with_line(sigma_rule_location_with_line):
    locstr = str(sigma_rule_location_with_line)
    assert locstr == "/path/to/sigma_rule.yml:5" or locstr.endswith("\\path\\to\\sigma_rule.yml:5")


def test_sigmalocation_file_with_line_and_char(sigma_rule_location_with_line_and_char):
    locstr = str(sigma_rule_location_with_line_and_char)
    assert locstr == "/path/to/sigma_rule.yml:5:3" or locstr.endswith(
        "\\path\\to\\sigma_rule.yml:5:3"
    )


def test_exception_with_location(sigma_rule_location_with_line_and_char):
    errstr = str(SigmaDetectionError("Test", source=sigma_rule_location_with_line_and_char))
    assert errstr == "Test in /path/to/sigma_rule.yml:5:3" or re.match(
        "Test in \\w:\\\\path\\\\to\\\\sigma_rule.yml:5:3", errstr
    )


def test_exception_equalness():
    assert SigmaError("A") == SigmaError("A")


def test_exception_unequalness_same_type():
    assert SigmaError("A") != SigmaError("B")


def test_exception_unequalness_different_type():
    assert SigmaDetectionError("A") != SigmaError("A")


def test_exception_unequalness_incompatible_type():
    assert SigmaDetectionError("A") != ValueError("A")


def test_exception_on_usage() -> None:
    test_exception_message: str = "some message"
    test_exception: ValueError = ValueError(test_exception_message)
    e: ExceptionOnUsage = ExceptionOnUsage(test_exception)
    with pytest.deprecated_call(
        match=r"\w+ is deprecated and will be removed in a future release."
    ), pytest.raises(ValueError, match=test_exception_message):
        e.test


@pytest.mark.parametrize(
    "text, expected",
    [
        ("plain text: äöü € 日本", "plain text: äöü € 日本"),
        ("line 1\n\tline 2", "line 1\n\tline 2"),
        ("\x1b[2J\x1b[32mhigh", "\\x1b[2J\\x1b[32mhigh"),
        ("a\rb\x00c\x07d\x7fe\x85f\x9b", "a\\x0db\\x00c\\x07d\\x7fe\\x85f\\x9b"),
        ("left\u202eright\u2066x\u2069\u2028y", "left\\u202eright\\u2066x\\u2069\\u2028y"),
    ],
)
def test_escape_control_characters(text, expected):
    assert escape_control_characters(text) == expected
    assert str(SigmaError(text)) == expected
    assert str(SigmaValueError(f"Value '{text}' is invalid")) == f"Value '{expected}' is invalid"
    # Only the text of the message is escaped, the error itself is unchanged.
    assert SigmaError(text).args == (text,)
    assert SigmaError(text) == SigmaError(text)


def test_exception_escapes_control_characters_of_source():
    error = SigmaError("Message", source=SigmaRuleLocation("dir/evil\x1b[2J.yml"))
    assert str(error).startswith("Message in ")
    assert str(error).endswith("evil\\x1b[2J.yml")
    assert "\x1b" not in str(error)


@pytest.mark.parametrize(
    "rule",
    [
        'title: t\nlevel: "\\e[2Jhigh"\nlogsource: {category: a}\ndetection: {s: {a: b}, condition: s}',
        'title: t\ndate: "\\e[2J"\nlogsource: {category: a}\ndetection: {s: {a: b}, condition: s}',
        'title: t\nlogsource: {category: a}\ndetection: {s: {"a|re": "(\\e[2J"}, condition: s}',
        'title: t\nlogsource: {category: a}\ndetection: {s: {"a|\\e[2J": "b"}, condition: s}',
        'action: "\\e[2Jx"',
        'title: t\nlogsource: {category: a}\ndetection: {s: {a: b}, "s": "\\e[2J"}\n  ',
    ],
)
def test_errors_of_rules_dont_contain_control_characters(rule):
    collection = SigmaCollection.from_yaml(rule, collect_errors=True)
    assert collection.errors != []
    for error in collection.errors:
        assert "\x1b" not in str(error)
