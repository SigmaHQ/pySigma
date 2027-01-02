import re
from fnmatch import fnmatchcase
from ipaddress import IPv4Network, IPv6Address, IPv6Network

import pytest

from sigma.exceptions import (
    SigmaPlaceholderError,
    SigmaTypeError,
    SigmaValueError,
    SigmaRegularExpressionError,
)
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCompareExpression,
    SigmaFieldReference,
    SigmaRegularExpressionFlag,
    SigmaString,
    Placeholder,
    SpecialChars,
    SigmaNumber,
    SigmaNull,
    SigmaRegularExpression,
    SigmaQueryExpression,
    sigma_type,
    SigmaCIDRExpression,
)


@pytest.fixture
def sigma_string():
    return SigmaString("*Test*Str\\*ing*")


@pytest.fixture
def empty_sigma_string():
    return SigmaString("")


def test_strings_empty():
    assert SigmaString().s == []


def test_strings_plain():
    assert SigmaString("plain").s == ["plain"]


def test_strings_merge():
    s = SigmaString()
    s.s = [SpecialChars.WILDCARD_MULTI, "te", "st", SpecialChars.WILDCARD_MULTI]
    assert s._merge_strs().s == [
        SpecialChars.WILDCARD_MULTI,
        "test",
        SpecialChars.WILDCARD_MULTI,
    ]


def test_strings_merge_end():
    s = SigmaString()
    s.s = [
        SpecialChars.WILDCARD_MULTI,
        "test",
        SpecialChars.WILDCARD_MULTI,
        "te",
        "st",
        "test",
    ]
    assert s._merge_strs().s == [
        SpecialChars.WILDCARD_MULTI,
        "test",
        SpecialChars.WILDCARD_MULTI,
        "testtest",
    ]


def test_strings_merge_start():
    s = SigmaString()
    s.s = [
        "te",
        "st",
        "test",
        SpecialChars.WILDCARD_MULTI,
        "test",
        SpecialChars.WILDCARD_MULTI,
    ]
    assert s._merge_strs().s == [
        "testtest",
        SpecialChars.WILDCARD_MULTI,
        "test",
        SpecialChars.WILDCARD_MULTI,
    ]


def test_strings_wildcards():
    assert SigmaString("wild*cards?contained").s == [
        "wild",
        SpecialChars.WILDCARD_MULTI,
        "cards",
        SpecialChars.WILDCARD_SINGLE,
        "contained",
    ]


def test_strings_escaping():
    assert SigmaString("escaped\\*\\?\\\\*?").s == [
        "escaped*?\\",
        SpecialChars.WILDCARD_MULTI,
        SpecialChars.WILDCARD_SINGLE,
    ]


def test_strings_escaping_nonspecial():
    assert SigmaString("escaped\\nonspecial").s == ["escaped\\nonspecial"]


def test_strings_escaping_end():
    assert SigmaString("finalescape\\").s == ["finalescape\\"]


def test_strings_from_str():
    assert SigmaString.from_str("test*string\\\\") == SigmaString("test\\*string\\\\\\\\")


def test_string_placeholders_single():
    assert SigmaString("test1%var%test2").insert_placeholders().s == [
        "test1",
        Placeholder("var"),
        "test2",
    ]


def test_string_placeholders_multi():
    assert SigmaString("%start%te*st1%middle%te?st2%end%").insert_placeholders().s == [
        Placeholder("start"),
        "te",
        SpecialChars.WILDCARD_MULTI,
        "st1",
        Placeholder("middle"),
        "te",
        SpecialChars.WILDCARD_SINGLE,
        "st2",
        Placeholder("end"),
    ]


def test_string_replace_with_placeholder():
    assert SigmaString("testx1xfoox1xtest*x2x*bar*x3x").replace_with_placeholder(
        re.compile("x\\dx"), "test"
    ).s == [
        "test",
        Placeholder("test"),
        "foo",
        Placeholder("test"),
        "test",
        SpecialChars.WILDCARD_MULTI,
        Placeholder("test"),
        SpecialChars.WILDCARD_MULTI,
        "bar",
        SpecialChars.WILDCARD_MULTI,
        Placeholder("test"),
    ]


@pytest.mark.parametrize("string_type", [SigmaString, SigmaCasedString])
def test_string_placeholders_replace(string_type):
    def callback(p):
        yield from ["A", SpecialChars.WILDCARD_MULTI]

    value = string_type("test%var1%something%var2%end").insert_placeholders()
    results = value.replace_placeholders(callback)
    # SigmaString equality alone does not distinguish the case-sensitive subclass.
    assert all(type(result) is string_type for result in results)
    assert results == [
        string_type("testAsomethingAend"),
        string_type("testAsomething*end"),
        string_type("test*somethingAend"),
        string_type("test*something*end"),
    ]


def test_cased_string_placeholders_replace_in_stages():
    value = SigmaCasedString("Blue%tail%").insert_placeholders()
    kept = value.replace_placeholders(lambda placeholder: iter([placeholder]))
    assert type(kept[0]) is SigmaCasedString
    expanded = kept[0].replace_placeholders(lambda placeholder: iter([SpecialChars.WILDCARD_MULTI]))
    assert type(expanded[0]) is SigmaCasedString
    assert expanded[0] == SigmaCasedString("Blue*")


def test_string_placeholders_replace_max_expansion():
    with pytest.raises(SigmaValueError, match="Placeholder expansion exceeds maximum of 200 items"):
        (
            SigmaString("%a%%b%%c%%d%")
            .insert_placeholders()
            .replace_placeholders(lambda p: iter(["0", "1", "2", "3"]))
        )


def test_string_placeholders_replace_each_result_built_once(monkeypatch):
    calls = {"callback": 0, "merge": 0}
    merge_strs = SigmaString._merge_strs

    def counting_merge_strs(self):
        calls["merge"] += 1
        return merge_strs(self)

    def callback(p):
        calls["callback"] += 1
        if p.name == "a":
            yield p  # keep placeholder for later processing
        else:
            yield from ["0", "1"]

    s = SigmaString("%a%" * 100 + "x*" * 100 + "%b%").insert_placeholders()
    monkeypatch.setattr(SigmaString, "_merge_strs", counting_merge_strs)
    results = s.replace_placeholders(callback)
    assert len(results) == 2
    assert results[0].s[:100] == [Placeholder("a")] * 100
    assert results[0].s[-2:] == [SpecialChars.WILDCARD_MULTI, "0"]
    assert calls == {"callback": 101, "merge": 2}


def test_string_placeholders_replace_no_values():
    assert (
        SigmaString("%a%%b%")
        .insert_placeholders()
        .replace_placeholders(lambda p: iter([] if p.name == "b" else ["0"] * 300))
        == []
    )


def test_string_placeholders_replace_max_expansion_before_building(monkeypatch):
    def fail_merge_strs(self):
        raise AssertionError("result built before expansion limit was checked")

    s = SigmaString("%a%%b%").insert_placeholders()
    monkeypatch.setattr(SigmaString, "_merge_strs", fail_merge_strs)
    with pytest.raises(SigmaValueError, match="Placeholder expansion exceeds maximum of 200 items"):
        s.replace_placeholders(lambda p: iter([str(i) for i in range(15)]))


def test_string_placeholders_escape():
    # Backslashes before % signs are kept as literal characters; the placeholder %var%
    # is still found because it has no backslash before its closing %.
    assert SigmaString("\\%test1\\%test2\\%%var%\\%test3\\%").insert_placeholders().s == [
        "\\%test1\\%test2\\%",
        Placeholder("var"),
        "\\%test3\\%",
    ]


def test_string_placeholders_escape_percent():
    """\\% keeps both the backslash and the percent as literals when the name is invalid."""
    assert SigmaString("\\%foo\\%").insert_placeholders().s == ["\\%foo\\%"]


def test_string_placeholders_escaped_backslash_before_placeholder():
    """\\\\% in the Sigma rule is a literal \\ followed by a placeholder."""
    result = SigmaString("\\\\%foo%").insert_placeholders()
    assert result.s == ["\\", Placeholder("foo")]


def test_string_placeholders_escaped_backslash_in_value():
    """\\\\%name% expands correctly when placeholder is replaced with values."""
    result = SigmaString("\\\\%foo%").insert_placeholders()
    expanded = result.replace_placeholders(
        lambda ph: iter(["bar", "baz"]) if ph.name == "foo" else iter([ph])
    )
    assert [str(v) for v in expanded] == ["\\bar", "\\baz"]


def test_string_contains_placeholders():
    assert SigmaString("test1%var%test2").insert_placeholders().contains_placeholder()


def test_string_contains_placeholders_none():
    assert SigmaString("test1test2").insert_placeholders().contains_placeholder() == False


def test_string_contains_placeholders_included():
    assert (
        SigmaString("test1%var%test2%test%")
        .insert_placeholders()
        .contains_placeholder(include=["var"])
    )


def test_string_contains_placeholders_no_included():
    assert (
        SigmaString("test1%var%test2%test%")
        .insert_placeholders()
        .contains_placeholder(include=["other"])
        == False
    )


def test_string_contains_placeholders_one_excluded():
    assert (
        SigmaString("test1%var%test2%test%")
        .insert_placeholders()
        .contains_placeholder(exclude=["var"])
    )


def test_string_contains_placeholders_all_excluded():
    assert (
        SigmaString("test1%var%test2%test%")
        .insert_placeholders()
        .contains_placeholder(exclude=["var", "test"])
        == False
    )


def test_string_placeholders_with_dot():
    """Test placeholders with dots in names"""
    assert SigmaString("test%var.name%end").insert_placeholders().s == [
        "test",
        Placeholder("var.name"),
        "end",
    ]


def test_strings_equal():
    assert SigmaString("test*string") == SigmaString("test*string")


def test_strings_not_equal():
    assert SigmaString("test\\*string") != SigmaString("test*string")


def test_strings_equal_str():
    assert SigmaString("test*string") == "test*string"


def test_strings_not_equal_str():
    assert SigmaString("test\\*string") != "test*string"


def test_strings_equal_invalid_type():
    with pytest.raises(NotImplementedError):
        SigmaString("123") == 123


def test_strings_startswith_str():
    assert SigmaString("foobar").startswith("foo")


def test_strings_startswith_empty():
    assert not SigmaString("").startswith("abc")


def test_strings_startswith_special():
    assert SigmaString("*foobar").startswith(SpecialChars.WILDCARD_MULTI)


def test_strings_startswith_difftypes():
    assert not SigmaString("*foobar").startswith("foo")


def test_strings_endswith_str():
    assert SigmaString("foobar").endswith("bar")


def test_strings_endswith_empty():
    assert not SigmaString("").endswith("abc")


def test_strings_endswith_special():
    assert SigmaString("foobar*").endswith(SpecialChars.WILDCARD_MULTI)


def test_strings_endswith_difftypes():
    assert not SigmaString("foobar*").endswith("bar")


def test_strings_contains_special():
    assert SigmaString("foo*bar").contains_special()


def test_strings_not_contains_special():
    assert not SigmaString("foobar").contains_special()


def test_strings_add_sigmastring():
    assert SigmaString("*foo?") + SigmaString("bar*") == SigmaString("*foo?bar*")


def test_strings_add_lstr():
    assert "*foo?" + SigmaString("?bar*") == SigmaString("\\*foo\\??bar*")


def test_strings_add_rstr():
    assert SigmaString("*foo?") + "?bar*" == SigmaString("*foo?\\?bar\\*")


def test_strings_add_linvalid():
    with pytest.raises(TypeError):
        123 + SigmaString("foo")


def test_strings_add_rinvalid():
    with pytest.raises(TypeError):
        SigmaString("foo") + 123


def test_strings_add_lspecial():
    assert SpecialChars.WILDCARD_MULTI + SigmaString("foo*") == SigmaString("*foo*")


def test_strings_add_rspecial():
    assert SigmaString("*foo") + SpecialChars.WILDCARD_MULTI == SigmaString("*foo*")


def test_strings_to_string():
    assert str(SigmaString("test*?")) == "test*?"


def test_strings_with_plain_wildcards_to_string():
    plain_s = r"value\*with\?plain*wild?cards"
    s = SigmaString(plain_s)
    assert s.s == [
        "value*with?plain",
        SpecialChars.WILDCARD_MULTI,
        "wild",
        SpecialChars.WILDCARD_SINGLE,
        "cards",
    ]
    assert str(s) == plain_s
    assert SigmaString(str(s)) == s


def test_strings_with_placeholder_to_string():
    assert str(SigmaString("te%var%st").insert_placeholders()) == "te%var%st"


def test_strings_to_plain():
    assert SigmaString("test*?").to_plain() == "test*?"


def test_strings_to_plain_escape_backslash():
    s = SigmaString("C:\\Temp\\") + SpecialChars.WILDCARD_MULTI
    assert s.to_plain() == "C:\\Temp\\*"  # default unchanged
    assert s.to_plain(escape_backslash=True) == "C:\\Temp\\\\*"


@pytest.mark.parametrize(
    "parts",
    [
        ["a\\", SpecialChars.WILDCARD_MULTI],
        ["a\\", SpecialChars.WILDCARD_SINGLE, "b"],
        ["a\\*b"],
        ["a\\?b"],
        ["\\\\server\\share"],
        ["a\\\\", SpecialChars.WILDCARD_MULTI],
        ["C:\\Temp\\"],
        ["\\"],
        ["a\\", Placeholder("p"), "\\"],
        [SpecialChars.WILDCARD_MULTI, "\\x\\", SpecialChars.WILDCARD_SINGLE],
    ],
)
def test_strings_to_plain_escape_backslash_roundtrip(parts):
    s = SigmaString()
    s.s = parts
    assert SigmaString(s.to_plain(escape_backslash=True)).insert_placeholders() == s


def test_strings_to_bytes():
    assert bytes(SigmaString("test*?")) == b"test*?"


def test_strings_to_bytes_escaped_wildcards():
    # Escaped wildcards are literal characters of the value: the escaping is not encoded.
    assert bytes(SigmaString("x\\*y\\?z")) == b"x*y?z"


def test_strings_len(sigma_string):
    assert len(sigma_string) == 14


def test_strings_iter():
    assert list(SigmaString("foo*bar")) == [
        "f",
        "o",
        "o",
        SpecialChars.WILDCARD_MULTI,
        "b",
        "a",
        "r",
    ]


def test_strings_convert():
    assert SigmaString("foo?\\*bar*").convert(add_escaped="f", filter_chars="o") == "\\f?\\*bar*"


def test_strings_convert_no_multiwildcard():
    with pytest.raises(SigmaValueError, match="Multi-character wildcard"):
        SigmaString("foo*bar").convert(wildcard_multi=None)


def test_strings_convert_no_singlewildcard():
    with pytest.raises(SigmaValueError, match="Single-character wildcard"):
        SigmaString("foo?bar").convert(wildcard_single=None)


def test_strings_convert_placeholder():
    with pytest.raises(SigmaPlaceholderError, match="unhandled placeholder 'var'"):
        SigmaString("foo%var%bar").insert_placeholders().convert()


def test_strings_convert_invalid_part():
    s = SigmaString("test")
    s.s = ["test", 1]
    with pytest.raises(SigmaValueError, match="part of type 'int'"):
        s.convert()


def test_strings_to_regex():
    s = SigmaString("Test*Special?(Plain)/[\\*\\?]")
    assert s.s == [
        "Test",
        SpecialChars.WILDCARD_MULTI,
        "Special",
        SpecialChars.WILDCARD_SINGLE,
        "(Plain)/[*?]",
    ]
    r = s.to_regex()
    assert str(r.regexp) == "Test.*Special.\\(Plain\\)/\\[\\*\\?\\]"


def test_strings_to_regex_with_additional_escape_chars():
    s = SigmaString("Test*Special?(Plain)/[\\*\\?]")
    r = s.to_regex("/")
    assert str(r.regexp) == "Test.*Special.\\(Plain\\)\\/\\[\\*\\?\\]"


def test_string_index(sigma_string):
    assert sigma_string[3] == SigmaString("s")


def test_string_index_negative(sigma_string):
    assert sigma_string[-1] == SigmaString("*")


def test_string_index_open_start(sigma_string):
    assert sigma_string[:3] == SigmaString("*Te")


def test_string_index_slice_without_escaped(sigma_string):
    assert sigma_string[3:9] == SigmaString("st*Str")


def test_string_index_slice_with_escaped(sigma_string):
    assert sigma_string[3:10] == SigmaString("st*Str\\*")


def test_string_index_slice_start_and_end_in_same_string_part(sigma_string):
    assert sigma_string[2:4] == SigmaString("es")


def test_string_index_slice_cut_out_escaped_wildcard(sigma_string):
    """The escaped wildcard at index 9 is a plain character and must not become special when cut out by a slice."""
    assert sigma_string[9:11] == SigmaString("\\*i")


def test_string_index_slice_cut_out_only_escaped_wildcard():
    s = SigmaString("a\\*b")
    assert s[1:2] == SigmaString("\\*")


def test_string_index_slice_cut_out_escaped_wildcard_cased():
    s = SigmaCasedString("a\\*b")
    assert type(s[1:2]) is SigmaCasedString
    assert s[1:2] == SigmaCasedString("\\*")


def test_string_index_slice_negative_end(sigma_string):
    assert sigma_string[3:-1] == SigmaString("st*Str\\*ing")


def test_string_index_slice_cut_first_and_last(sigma_string):
    assert sigma_string[1:-1] == SigmaString("Test*Str\\*ing")


def test_empty_string_index_slice_cut_first_and_last(empty_sigma_string):
    assert empty_sigma_string[1:-1] == SigmaString("")


def test_string_index_slice_negative_start_and_end(sigma_string):
    assert sigma_string[-3:-1] == SigmaString("ng")


def test_string_index_slice_open_end_with_escaped(sigma_string):
    assert sigma_string[9:] == SigmaString("\\*ing*")


def test_string_index_slice_open_end_without_escaped(sigma_string):
    assert sigma_string[10:] == SigmaString("ing*")


def test_string_index_slice_empty_result(sigma_string):
    assert sigma_string[4:2] == SigmaString("")


def test_string_index_slice_zero_stop(sigma_string):
    assert sigma_string[:0] == SigmaString("")
    assert sigma_string[0:0] == SigmaString("")
    assert sigma_string[1:0] == SigmaString("")
    assert sigma_string[1:1] == SigmaString("")
    assert sigma_string[-1:0] == SigmaString("")


def test_string_index_slice_start_after_end(sigma_string):
    assert sigma_string[100:] == SigmaString("")


def test_string_index_slice_open_start_negative_end(sigma_string):
    assert sigma_string[:-1] == SigmaString("*Test*Str\\*ing")


def test_string_index_cased_index():
    assert SigmaCasedString("TestCasedString")[4:9] == SigmaCasedString("Cased")


def test_string_index_cased_type():
    assert type(SigmaCasedString("TestCasedString")[4:9]) is SigmaCasedString


def test_string_index_invalid_type(sigma_string):
    with pytest.raises(TypeError, match="indices must be"):
        sigma_string["invalid"]


def test_string_index_slice_with_step(sigma_string):
    with pytest.raises(IndexError, match="slice index with step"):
        sigma_string[2:8:2]


def test_string_iter_parts(sigma_string):
    assert list(sigma_string.iter_parts()) == [
        SpecialChars.WILDCARD_MULTI,
        "Test",
        SpecialChars.WILDCARD_MULTI,
        "Str*ing",
        SpecialChars.WILDCARD_MULTI,
    ]


def test_string_map_parts(sigma_string):
    assert sigma_string.map_parts(lambda x: x.upper(), lambda x: isinstance(x, str)).s == [
        SpecialChars.WILDCARD_MULTI,
        "TEST",
        SpecialChars.WILDCARD_MULTI,
        "STR*ING",
        SpecialChars.WILDCARD_MULTI,
    ]


def test_string_map_parts_interpret_special(sigma_string):
    assert sigma_string.map_parts(lambda x: x.upper(), lambda x: isinstance(x, str), True).s == [
        SpecialChars.WILDCARD_MULTI,
        "TEST",
        SpecialChars.WILDCARD_MULTI,
        "STR",
        SpecialChars.WILDCARD_MULTI,
        "ING",
        SpecialChars.WILDCARD_MULTI,
    ]


def test_cased_string(sigma_string):
    assert SigmaCasedString.from_sigma_string(sigma_string) == SigmaCasedString("*Test*Str\\*ing*")


def test_number_int():
    assert SigmaNumber(123).number == 123


def test_number_float():
    assert SigmaNumber(12.34).number == 12.34


@pytest.mark.parametrize("value", [2**53 + 1, -(2**53) - 1, 2**64 - 1])
def test_number_large_int(value):
    # These integers are not representable as float and must not be rounded.
    for number in (SigmaNumber(value), SigmaNumber(str(value)), SigmaNumber(f"{value}.0")):
        assert number.number == value
        assert str(number) == str(value)


@pytest.mark.parametrize(
    "value, expected", [("123", "123"), ("1.5", "1.5"), ("-0.25", "-0.25"), ("2.0", "2")]
)
def test_number_from_string(value, expected):
    assert str(SigmaNumber(value)) == expected


def test_number_to_plain():
    assert SigmaNumber(123).to_plain() == 123


def test_number_equal():
    assert SigmaNumber(123) == SigmaNumber(123)


def test_number_not_equal():
    assert SigmaNumber(123) != SigmaNumber(456)


def test_number_equal_plain():
    assert SigmaNumber(123) == 123


def test_number_not_equal_plain():
    assert SigmaNumber(123) != 456


def test_number_equal_wrong_type():
    with pytest.raises(NotImplementedError, match="SigmaNumber can only be compared"):
        SigmaNumber(123) == "123"


def test_number_invalid():
    with pytest.raises(SigmaValueError):
        SigmaNumber("test")


def test_number_invalid_non_finite():
    for value in [float("inf"), float("-inf"), float("nan"), "inf", "nan"]:
        with pytest.raises(SigmaValueError, match="Invalid number"):
            SigmaNumber(value)


def test_field_reference():
    assert SigmaFieldReference("field").field == "field"


def test_re():
    assert SigmaRegularExpression("test.*")


def test_re_flags():
    r = SigmaRegularExpression("test.*", {flag for flag in SigmaRegularExpressionFlag})
    assert len(r.flags) == len(SigmaRegularExpressionFlag)


def test_re_add_flags():
    r = SigmaRegularExpression("test.*")
    r.add_flag(SigmaRegularExpressionFlag.IGNORECASE)
    assert r.flags == {SigmaRegularExpressionFlag.IGNORECASE}


def test_re_to_plain():
    assert SigmaRegularExpression("test.*").to_plain() == "test.*"


def test_re_to_plain_trailing_backslash():
    assert SigmaRegularExpression("test\\\\").to_plain() == "test\\\\"


def test_re_invalid():
    with pytest.raises(SigmaRegularExpressionError):
        SigmaRegularExpression("(test.*")


def test_re_escape():
    assert (
        SigmaRegularExpression("foo\\d+bar-test").escape(("foo", "-", "t"), "\\")
        == "\\foo\\\\d+bar\\-\\tes\\t"
    )


def test_re_escape_without_escape():
    assert (
        SigmaRegularExpression("foo\\d+bar-test").escape(("foo", "-", "t"), "\\", False)
        == "\\foo\\d+bar\\-\\tes\\t"
    )


def test_re_escape_with_escape_escape_char_param():
    # See issue #153 https://github.com/SigmaHQ/pySigma/issues/153
    assert (
        SigmaRegularExpression("bitsadmin\\.exe").escape(escape_escape_char=True)
        == "bitsadmin\\\\.exe"
    )
    assert (
        SigmaRegularExpression("bitsadmin\\.exe").escape(escape_escape_char=False)
        == "bitsadmin\\.exe"
    )


@pytest.mark.parametrize(
    "regexp,expected",
    [
        (r"a/b", r"a\/b"),  # not escaped: escape
        (r"a\/b", r"a\/b"),  # already escaped: keep
        (r"a\\/b", r"a\\\/b"),  # escaped backslash followed by plain slash: escape
        (r"a\\\/b", r"a\\\/b"),  # escaped backslash followed by escaped slash: keep
        (r"https?:\/\/foo/bar", r"https?:\/\/foo\/bar"),
    ],
)
def test_re_escape_already_escaped_without_escape_escape_char(regexp, expected):
    assert SigmaRegularExpression(regexp).escape(("/",), "\\", False) == expected


def test_re_escape_already_escaped_with_escape_escape_char():
    # The backslash is escaped itself: the target language unescapes \\\/ to \/.
    assert SigmaRegularExpression(r"a\/b").escape(("/",), "\\", True) == r"a\\\/b"


def test_re_escape_already_escaped_other_escape_char():
    # Only a backslash escapes in a regular expression: a doubled quote is no escaped quote.
    assert SigmaRegularExpression("a''b").escape(("'",), "'", False) == "a''''b"


def test_bool():
    assert SigmaBool(True).boolean == True


def test_bool_true_cond():
    b = SigmaBool(True)
    if b:
        assert True
    else:
        assert False


def test_bool_false_cond():
    b = SigmaBool(False)
    if b:
        assert False
    else:
        assert True


def test_bool_str():
    assert str(SigmaBool(True)) == "True"


def test_bool_to_plain():
    assert SigmaBool(True).to_plain() == True


def test_bool_invalid():
    with pytest.raises(SigmaTypeError, match="must be a boolean"):
        SigmaBool(123)


def test_bool_equal():
    assert SigmaBool(True) == SigmaBool(True)


def test_bool_not_equal():
    assert SigmaBool(True) != SigmaBool(False)


def test_bool_equal_plain():
    assert SigmaBool(True) == True


def test_bool_not_equal_plain():
    assert SigmaBool(True) != False


def test_bool_equal_wrong_type():
    with pytest.raises(NotImplementedError, match="SigmaBool can only be compared"):
        SigmaBool(True) == "True"


def test_null_to_plain():
    assert SigmaNull().to_plain() == None


def test_null_equality():
    assert SigmaNull() == SigmaNull("foo")


def test_null_inequality():
    assert SigmaNull() != SigmaString("foo")


def test_conversion_str():
    assert sigma_type("Test") == SigmaString("Test")


def test_conversion_int():
    assert sigma_type(123) == SigmaNumber(123)


def test_conversion_float():
    assert sigma_type(12.34) == SigmaNumber(12.34)


def test_conversion_bool():
    assert sigma_type(True) == SigmaBool(True)


def test_conversion_none():
    assert sigma_type(None) == SigmaNull()


def test_conversion_unsupported():
    with pytest.raises(SigmaTypeError, match="Unsupported type"):
        sigma_type(object())


def test_query_expression():
    assert str(SigmaQueryExpression("test\\test*test?test[]", "id")) == "test\\test*test?test[]"


def test_query_expression_finalize():
    assert SigmaQueryExpression("{field} in list({id})", "id").finalize("xxx") == "xxx in list(id)"


def test_query_expression_finalize_nofield_error():
    with pytest.raises(SigmaValueError, match="no field was given"):
        SigmaQueryExpression("{field} in list({id})", "id").finalize()


def test_query_expression_to_plain():
    with pytest.raises(SigmaValueError, match="can't be converted into a plain representation"):
        SigmaQueryExpression("test", "id").to_plain()


def test_query_expression_wrong_expr_type():
    with pytest.raises(SigmaTypeError, match="must be a string"):
        SigmaQueryExpression(123, "id")


def test_query_expression_wrong_id_type():
    with pytest.raises(SigmaTypeError, match="must be a string"):
        SigmaQueryExpression("123", 123)


def test_cidr_ipv4():
    cidr_spec = "192.168.1.0/24"
    assert SigmaCIDRExpression(cidr_spec).network == IPv4Network(cidr_spec)


def test_cidr_ipv6():
    cidr_spec = "::1/128"
    assert SigmaCIDRExpression(cidr_spec).network == IPv6Network(cidr_spec)


def test_cidr_to_plain():
    with pytest.raises(SigmaValueError, match="can't be converted into a plain representation"):
        SigmaCIDRExpression("192.168.1.0/24").to_plain()


def test_cidr_to_str():
    assert str(SigmaCIDRExpression("192.168.1.0/24")) == "192.168.1.0/24"


def test_cidr_invalid():
    with pytest.raises(SigmaTypeError, match="Invalid CIDR expression"):
        SigmaCIDRExpression("1/132")


def test_cidr_expand_ipv4_0():
    assert SigmaCIDRExpression("0.0.0.0/0").expand() == ["*"]


def test_cidr_expand_ipv4_7():
    assert SigmaCIDRExpression("10.0.0.0/7").expand() == ["10.*", "11.*"]


def test_cidr_expand_ipv4_8():
    assert SigmaCIDRExpression("192.0.0.0/8").expand() == ["192.*"]


def test_cidr_expand_ipv4_14():
    assert SigmaCIDRExpression("192.168.0.0/14").expand() == [
        "192.168.*",
        "192.169.*",
        "192.170.*",
        "192.171.*",
    ]


def test_cidr_expand_ipv4_23():
    assert SigmaCIDRExpression("192.168.0.0/23").expand() == [
        "192.168.0.*",
        "192.168.1.*",
    ]


def test_cidr_expand_ipv4_24():
    assert SigmaCIDRExpression("192.168.1.0/24").expand() == ["192.168.1.*"]


def test_cidr_expand_ipv4_31():
    assert SigmaCIDRExpression("192.168.1.0/31").expand() == [
        "192.168.1.0",
        "192.168.1.1",
    ]


def test_cidr_expand_ipv4_32():
    assert SigmaCIDRExpression("192.168.1.1/32").expand() == ["192.168.1.1"]


def test_cidr_expand_ipv6_0():
    assert SigmaCIDRExpression("::/0").expand() == ["*"]


def test_cidr_expand_ipv6_56():
    # Group ab00-abff always has 4 digits: ab* would also match e.g. 1234:5678:0:ab:1::
    assert SigmaCIDRExpression("1234:5678:0:ab00::/56").expand() == ["1234:5678:0:ab??:*"]


def test_cidr_expand_ipv6_64_compressed():
    """Addresses of the network are compressed at the network prefix or in the host part."""
    assert SigmaCIDRExpression("2001:db8::/64").expand() == ["2001:db8:0:0:*", "2001:db8::*"]


def test_cidr_expand_ipv6_112():
    assert SigmaCIDRExpression("2001:db8::/112").expand() == [
        "2001:db8::*",
        "2001:db8:0:0:0:0:0:*",
    ]


def test_cidr_expand_ipv6_120():
    assert SigmaCIDRExpression("2001:db8::/120").expand() == [
        "2001:db8::?",
        "2001:db8::??",
        "2001:db8::",
        "2001:db8:0:0:0:0:0:?",
        "2001:db8:0:0:0:0:0:??",
    ]


def test_cidr_expand_ipv6_128_compressed():
    assert SigmaCIDRExpression("2001:db8::1/128").expand() == [
        "2001:db8::1",
        "2001:db8:0:0:0:0:0:1",
    ]


def test_cidr_expand_ipv6_128_not_compressed():
    assert SigmaCIDRExpression("2001:db8:1:2:3:4:5:6/128").expand() == ["2001:db8:1:2:3:4:5:6"]


@pytest.mark.parametrize(
    "cidr,expected",
    [
        ("::1/128", ["::1", "0:0:0:0:0:0:0:1"]),
        ("::ffff:0:0/96", ["::ffff:*:*", "0:0:0:0:0:ffff:*"]),
        (
            "::ffff:0:0/104",
            ["::ffff:?:*", "::ffff:??:*", "0:0:0:0:0:ffff:?:*", "0:0:0:0:0:ffff:??:*"],
        ),
        ("64:ff9b::/96", ["64:ff9b::*", "64:ff9b:0:0:0:0:*"]),
        ("100::/64", ["100::*", "100:0:0:0:*"]),
        # uncompressed form already covered by the RFC 5952 patterns
        ("2001:db8::/64", ["2001:db8:0:0:*", "2001:db8::*"]),
        ("fe80::/10", ["fe8?:*", "fe9?:*", "fea?:*", "feb?:*"]),
    ],
)
def test_cidr_expand_ipv6_uncompressed(cidr, expected):
    """Sysmon network events write IPv6 addresses without :: compression."""
    assert SigmaCIDRExpression(cidr).expand() == expected


@pytest.mark.parametrize(
    "cidr,expected",
    [
        # zero groups compressed in network but not in all addresses
        (
            "2001:db8:0:0:1::/80",
            ["2001:db8::1:*:*:*", "2001:db8:0:0:1::", "2001:db8:0:0:1:*"],
        ),
        ("2001:0:0:1::/64", ["2001::1:*:*:*:*", "2001:0:0:1:*"]),
        # leading zeros are not written, partially covered groups need an exact digit count
        ("2001:db8:1000::/36", ["2001:db8:1???:*"]),
        ("fe80::/10", ["fe8?:*", "fe9?:*", "fea?:*", "feb?:*"]),
    ],
)
def test_cidr_expand_ipv6_prefix_not_truncated(cidr, expected):
    assert SigmaCIDRExpression(cidr).expand() == expected


@pytest.mark.parametrize(
    "cidr,inside,outside",
    [
        (
            "2001:db8:0:0:1::/80",
            ["2001:db8::1:0:0:1", "2001:db8::1:a:b:c", "2001:db8:0:0:1::"],
            ["2001:db8:ffff::1", "2001:db8::2:0:0:1", "2001:db8::1", "2001:db8:1::1"],
        ),
        (
            "2001:0:0:1::/64",
            ["2001:0:0:1::1", "2001:0:0:1::", "2001::1:0:1:0:1", "2001::1:a:b:c:d"],
            ["2001:abcd::1", "2001::1", "2001:0:0:2::"],
        ),
        (
            "2001:db8:1000::/36",
            ["2001:db8:1000::", "2001:db8:1fff:ffff::1", "2001:db8:1abc:1:2:3:4:5"],
            ["2001:db8:1::", "2001:db8:1:2:3:4:5:6", "2001:db8:160:1:2:3:4:5", "2001:db8:2000::"],
        ),
        (
            "2001:db8::/64",
            ["2001:db8::", "2001:db8::1", "2001:db8:0:0:1::", "2001:db8::1:2:3:4"],
            ["2001:db8:1::", "2001:db9::1"],
        ),
    ],
)
def test_cidr_expand_ipv6_matches(cidr, inside, outside):
    """
    Patterns match the RFC 5952 representation of addresses inside the network and reject the
    listed outside addresses. Wildcard patterns can still match some other outside addresses
    (see SigmaCIDRExpression._expand_ipv6_subnet), so this is not a proof of strict correctness.
    """
    patterns = SigmaCIDRExpression(cidr).expand()
    network = IPv6Network(cidr)
    for address in inside:
        assert str(IPv6Address(address)) == address  # RFC 5952 representation
        assert IPv6Address(address) in network
        assert any(fnmatchcase(address, pattern) for pattern in patterns), address
    for address in outside:
        assert str(IPv6Address(address)) == address
        assert IPv6Address(address) not in network
        assert not any(fnmatchcase(address, pattern) for pattern in patterns), address


def test_cidr_expand_ipv6_128_ipv4_mapped_uncompressed():
    """Current Python versions write the last groups of IPv4-mapped addresses as dotted quad."""
    assert "0:0:0:0:0:ffff:102:304" in SigmaCIDRExpression("::ffff:102:304/128").expand()


def _uncompressed(address):
    """Uncompressed representation, as written by Sysmon: 0:0:0:0:0:0:0:1 for ::1"""
    return ":".join(format(int(group, 16), "x") for group in address.exploded.split(":"))


@pytest.mark.parametrize(
    "cidr,inside,outside",
    [
        ("::1/128", ["::1"], ["::", "::2", "::1:0", "1::1"]),
        ("2620:1ec:4::152/128", ["2620:1ec:4::152"], ["2620:1ec:4::153", "2620:1ec:4:0:1::152"]),
        (
            "64:ff9b::/96",
            ["64:ff9b::", "64:ff9b::102:304", "64:ff9b::ffff:ffff"],
            ["64:ff9b:1::", "64:ff9a::102:304", "::102:304"],
        ),
        (
            "2001:db8:0:0:1::/80",
            ["2001:db8::1:0:0:1", "2001:db8::1:a:b:c", "2001:db8:0:0:1::"],
            ["2001:db8:ffff::1", "2001:db8::2:0:0:1", "2001:db8::1", "2001:db8:1::1"],
        ),
        (
            "2001:db8::/120",
            ["2001:db8::", "2001:db8::1", "2001:db8::ff"],
            ["2001:db8::100", "2001:db8::1:0", "2001:db8:1::"],
        ),
        (
            "2001:db8:1000::/36",
            ["2001:db8:1000::", "2001:db8:1fff:ffff::1", "2001:db8:1abc:1:2:3:4:5"],
            ["2001:db8:1::", "2001:db8:1:2:3:4:5:6", "2001:db8:160:1:2:3:4:5", "2001:db8:2000::"],
        ),
    ],
)
def test_cidr_expand_ipv6_matches_uncompressed(cidr, inside, outside):
    """
    Patterns match the RFC 5952 and the uncompressed representation of addresses inside the
    network and reject both representations of the listed outside addresses.
    """
    patterns = SigmaCIDRExpression(cidr).expand()
    network = IPv6Network(cidr)
    for address in inside:
        assert IPv6Address(address) in network
        for text in (str(IPv6Address(address)), _uncompressed(IPv6Address(address))):
            assert any(fnmatchcase(text, pattern) for pattern in patterns), text
    for address in outside:
        assert IPv6Address(address) not in network
        for text in (str(IPv6Address(address)), _uncompressed(IPv6Address(address))):
            assert not any(fnmatchcase(text, pattern) for pattern in patterns), text


def test_cidr_expand_ipv6_without_wildcard():
    assert SigmaCIDRExpression("2001:db8::/64").expand(wildcard=None) == ["2001:db8::/64"]


def test_cidr_expand_ipv4_without_wildcard():
    assert SigmaCIDRExpression("192.168.1.0/24").expand(wildcard=None) == ["192.168.1.0/24"]


def test_cidr_expand_ipv6_58():
    assert SigmaCIDRExpression("1234:5678:0:ab00::/58").expand() == [
        "1234:5678:0:ab0?:*",
        "1234:5678:0:ab1?:*",
        "1234:5678:0:ab2?:*",
        "1234:5678:0:ab3?:*",
    ]


def test_cidr_expand_ipv6_60():
    assert SigmaCIDRExpression("1234:5678:0:ab00::/60").expand() == ["1234:5678:0:ab0?:*"]


def test_cidr_expand_ipv6_64():
    assert SigmaCIDRExpression("1234:5678:0:ab00::/64").expand() == ["1234:5678:0:ab00:*"]


def test_cidr_expand_ipv6_128():
    assert SigmaCIDRExpression("::1/128").expand() == ["::1", "0:0:0:0:0:0:0:1"]


def test_cidr_invalid():
    with pytest.raises(SigmaTypeError, match="Invalid CIDR expression"):
        SigmaCIDRExpression("192.168.1.2/24")


def test_compare_to_plain():
    with pytest.raises(SigmaValueError, match="can't be converted into a plain representation"):
        SigmaCompareExpression(SigmaNumber(123), CompareOperators.LTE).to_plain()


def test_compare_string():
    with pytest.raises(SigmaTypeError, match="expects number"):
        SigmaCompareExpression(SigmaString("123"), CompareOperators.LTE).to_plain()
