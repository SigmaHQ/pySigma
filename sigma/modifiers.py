from __future__ import annotations

from abc import ABC, abstractmethod
import re
import types
from typing import (
    Any,
    ClassVar,
    Generator,
    Iterator,
    Self,
    Union,
    Type,
    cast,
    get_origin,
    get_args,
    get_type_hints,
    Generic,
    TypeVar,
    TYPE_CHECKING,
)
from collections.abc import Sequence as SequenceABC
from base64 import b64encode
from sigma.types import (
    CompareOperators,
    Placeholder,
    SigmaBool,
    SigmaCasedString,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaRegularExpressionFlag,
    SigmaType,
    SigmaString,
    SigmaNumber,
    SpecialChars,
    SigmaRegularExpression,
    SigmaCompareExpression,
    SigmaCIDRExpression,
    SigmaTimestampPart,
    TimestampPart,
    SigmaStringPartType,
)
from sigma.exceptions import (
    SigmaModifiedError,
    SigmaModifierError,
    SigmaRuleLocation,
    SigmaTypeError,
    SigmaValueError,
)

if TYPE_CHECKING:
    from .rule import SigmaDetectionItem

T = TypeVar("T", bound=SigmaType | list[SigmaType])
R = TypeVar("R", bound=SigmaType | list[SigmaType])


### Base Classes ###
class SigmaModifier(ABC, Generic[T, R]):
    """Base class for all Sigma modifiers"""

    detection_item: "SigmaDetectionItem"
    applied_modifiers: list[Type["SigmaModifier[T, R]"]]

    def __init__(
        self,
        detection_item: "SigmaDetectionItem",
        applied_modifiers: list[Type["SigmaModifier[T, R]"]],
        source: SigmaRuleLocation | None = None,
    ):
        self.detection_item = detection_item
        self.applied_modifiers = applied_modifiers
        self.source = source

    # Cache for type hints resolved from modify() method, keyed by class
    _type_hint_cache: ClassVar[dict[type, Any]] = {}

    def _get_modify_type_hint(self) -> Any:
        """Get the type hint for the 'val' parameter of the modify method, with caching per class."""
        cls = type(self)
        try:
            return SigmaModifier._type_hint_cache[cls]
        except KeyError:
            th = get_type_hints(self.modify)["val"]
            SigmaModifier._type_hint_cache[cls] = th
            return th

    def type_check(self, val: Any, explicit_type: Type[Any] | None = None) -> bool:
        th = (
            explicit_type or self._get_modify_type_hint()
        )  # get type annotation from val parameter of apply method or explicit_type parameter
        if th is Any:
            return True
        to = get_origin(th)  # get possible generic type of type hint
        if to is None:  # Plain type in annotation
            return isinstance(val, th)
        elif (
            to is Union or to is types.UnionType
        ):  # type hint is Union of multiple types, check if val is one of them
            for t in get_args(th):
                if isinstance(val, t):
                    return True
            return False
        elif to is list and isinstance(val, list):  # type hint is sequence
            inner_type = get_args(th)[0]
            return all([self.type_check(item, explicit_type=inner_type) for item in val])
        return False

    @abstractmethod
    def modify(self, val: T) -> R:
        """This method should be overridden with the modifier implementation."""

    def check_not_applied_before(self) -> None:
        """
        Raise an error if this modifier was already applied earlier in the modifier chain. Used
        by modifiers that expand one value into multiple values, because applying them again
        multiplies the expansion on every repetition.
        """
        if type(self) in self.applied_modifiers:
            raise SigmaModifierError(
                f"Modifier {self.__class__.__name__} can only be applied once to a value",
                source=self.source,
            )

    def apply(self, val: T) -> list[T]:
        """
        Modifier entry point containing the default operations:
        * Type checking
        * Ensure returned value is a list
        * Handle values of SigmaExpansion objects separately.
        """
        if isinstance(val, SigmaExpansion):  # Handle each SigmaExpansion item separately
            return [
                cast(
                    T,
                    SigmaExpansion(
                        [cast(SigmaType, va) for v in val.values for va in self.apply(cast(T, v))]
                    ),
                )
            ]
        else:
            if not self.type_check(val):
                raise SigmaTypeError(
                    f"Modifier {self.__class__.__name__} incompatible to value type of '{ val }'",
                    source=self.source,
                )
            r = self.modify(val)
            if isinstance(val, SigmaCasedString):
                r = cast(R, self._preserve_cased_string(r))
            if isinstance(r, list):
                return [cast(T, item) for item in r]
            else:
                return [cast(T, r)]

    @staticmethod
    def _preserve_cased_string(r: Any) -> Any:
        """
        Restore SigmaCasedString for values that a modifier rebuilt into plain SigmaStrings.

        Modifiers such as windash, base64 and base64offset construct new SigmaString instances
        from their input. When the input already requested case-sensitive matching with the
        ``cased`` modifier, the rebuilt values must remain case-sensitive.
        """
        if type(r) is SigmaString:
            return SigmaCasedString.from_sigma_string(r)
        if type(r) is _EncodedSigmaString:
            return _EncodedSigmaCasedString.with_encoded_bytes(r, r.encoded_bytes)
        if isinstance(r, SigmaExpansion):
            return SigmaExpansion([SigmaModifier._preserve_cased_string(v) for v in r.values])
        if isinstance(r, list):
            return [SigmaModifier._preserve_cased_string(v) for v in r]
        return r


class SigmaValueModifier(SigmaModifier[T, R]):
    """Base class for all modifiers that handle each value for the modifier scope separately"""

    @abstractmethod
    def modify(self, val: T) -> R:
        """This method should be overridden with the modifier implementation."""


class SigmaListModifier(SigmaModifier[T, R]):
    """Base class for all modifiers that handle all values for the modifier scope as a whole."""

    @abstractmethod
    def modify(self, val: T) -> R:
        """This method should be overridden with the modifier implementation."""


### Helpers for regular expression modifiers ###
def _regex_has_toplevel_alternation(regexp: str) -> bool:
    """Check if a regular expression contains a | outside of groups and character classes."""
    depth = 0
    in_class = False
    i = 0
    while i < len(regexp):
        c = regexp[i]
        if c == "\\":  # skip escaped character
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
            if regexp[i + 1 : i + 2] == "^":  # negated character class
                i += 1
            if regexp[i + 1 : i + 2] == "]":  # ] directly after [ or [^ is a literal
                i += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            return True
        i += 1
    return False


def _regex_ends_with_unescaped(regexp: str, suffix: str) -> bool:
    """Check if a regular expression ends with suffix that is not escaped by a backslash."""
    if not regexp.endswith(suffix):
        return False
    head = regexp[: len(regexp) - len(suffix)]
    return (len(head) - len(head.rstrip("\\"))) % 2 == 0


def _regex_is_open_ended(regexp: str) -> bool:
    """Check if a regular expression neither ends with a .* wildcard nor with an end anchor."""
    return not _regex_ends_with_unescaped(regexp, ".*") and not _regex_ends_with_unescaped(
        regexp, "$"
    )


def _group_regex_alternation(val: SigmaRegularExpression) -> str:
    """
    Wrap a regular expression with a top-level alternation into a non-capturing group, so that
    wildcards prepended or appended by the contains/startswith/endswith modifiers apply to all
    alternatives. Returns the resulting regular expression string.
    """
    regexp_str = str(val.regexp)
    if _regex_has_toplevel_alternation(regexp_str):
        val.regexp = SigmaString("(?:", escape=False) + val.regexp + SigmaString(")")
        regexp_str = str(val.regexp)
    return regexp_str


### Modifier Implementations ###
class SigmaContainsModifier(
    SigmaValueModifier[
        SigmaString | SigmaRegularExpression | SigmaFieldReference,
        SigmaString | SigmaRegularExpression | SigmaFieldReference,
    ]
):
    """Puts wildcards around a string to match it somewhere inside another string instead of as a whole."""

    def modify(
        self, val: SigmaString | SigmaRegularExpression | SigmaFieldReference
    ) -> SigmaString | SigmaRegularExpression | SigmaFieldReference:
        if isinstance(val, SigmaString):
            if not val.startswith(SpecialChars.WILDCARD_MULTI):
                val = SpecialChars.WILDCARD_MULTI + val
            if not val.endswith(SpecialChars.WILDCARD_MULTI):
                val += SpecialChars.WILDCARD_MULTI
        elif isinstance(val, SigmaRegularExpression):
            regexp_str = _group_regex_alternation(val)
            if not regexp_str.startswith((".*", "^")):
                val.regexp = SigmaString(".") + SpecialChars.WILDCARD_MULTI + val.regexp
            if _regex_is_open_ended(regexp_str):
                val.regexp += SigmaString(".") + SpecialChars.WILDCARD_MULTI
            val.compile()
        elif isinstance(val, SigmaFieldReference):
            val.starts_with = True
            val.ends_with = True
        return val


class SigmaStartswithModifier(
    SigmaValueModifier[
        SigmaString | SigmaRegularExpression | SigmaFieldReference,
        SigmaString | SigmaRegularExpression | SigmaFieldReference,
    ]
):
    """Puts a wildcard at the end of a string to match arbitrary values after the given prefix."""

    def modify(
        self, val: SigmaString | SigmaRegularExpression | SigmaFieldReference
    ) -> SigmaString | SigmaRegularExpression | SigmaFieldReference:
        if isinstance(val, SigmaString):
            if not val.endswith(SpecialChars.WILDCARD_MULTI):
                val += SpecialChars.WILDCARD_MULTI
        elif isinstance(val, SigmaRegularExpression):
            regexp_str = _group_regex_alternation(val)
            if _regex_is_open_ended(regexp_str):
                val.regexp += SigmaString(".") + SpecialChars.WILDCARD_MULTI
            val.compile()
        elif isinstance(val, SigmaFieldReference):
            val.starts_with = True
        return val


class SigmaEndswithModifier(
    SigmaValueModifier[
        SigmaString | SigmaRegularExpression | SigmaFieldReference,
        SigmaString | SigmaRegularExpression | SigmaFieldReference,
    ]
):
    """Puts a wildcard before a string to match arbitrary values before it."""

    def modify(
        self, val: SigmaString | SigmaRegularExpression | SigmaFieldReference
    ) -> SigmaString | SigmaRegularExpression | SigmaFieldReference:
        if isinstance(val, SigmaString):
            if not val.startswith(SpecialChars.WILDCARD_MULTI):
                val = SpecialChars.WILDCARD_MULTI + val
        elif isinstance(val, SigmaRegularExpression):
            regexp_str = _group_regex_alternation(val)
            if not regexp_str.startswith((".*", "^")):
                val.regexp = SigmaString(".") + SpecialChars.WILDCARD_MULTI + val.regexp
            val.compile()
        elif isinstance(val, SigmaFieldReference):
            val.ends_with = True
        return val


class _EncodedSigmaString(SigmaString):
    """Internal SigmaString carrying raw encoded bytes for a following base64 modifier."""

    encoded_bytes: bytes

    @classmethod
    def with_encoded_bytes(cls, s: SigmaString, encoded_bytes: bytes) -> Self:
        es = cls()
        es.original = s.original
        es.s = list(s.s)
        es.encoded_bytes = encoded_bytes
        return es


class _EncodedSigmaCasedString(SigmaCasedString, _EncodedSigmaString):
    """Internal case-sensitive SigmaString carrying raw encoded bytes for a following base64 modifier."""


def _followed_by_base64(modifier: SigmaModifier[Any, Any]) -> bool:
    """
    Return True if this modifier step is followed by base64 or base64offset (ignoring cased
    in between), so raw UTF-16 bytes can be handed off without a lossy UTF-8 round-trip.
    """
    modifiers = modifier.detection_item.modifiers
    idx = len(modifier.applied_modifiers)
    if idx >= len(modifiers) or modifiers[idx] is not type(modifier):
        return False
    for next_modifier in modifiers[idx + 1 :]:
        if next_modifier is SigmaCaseSensitiveModifier:
            continue
        return next_modifier in (SigmaBase64Modifier, SigmaBase64OffsetModifier)
    return False


def _encode_utf16_for_base64(
    val: SigmaString,
    encoding: str,
    source: SigmaRuleLocation | None,
    prefix: bytes = b"",
) -> SigmaString:
    """
    Encode a SigmaString directly to UTF-16 bytes for a following base64 modifier.
    Strings containing wildcards are left unchanged so base64 rejects them as wildcards.
    """
    if val.contains_special():
        return val
    chunks: list[bytes] = [prefix] if prefix else []
    try:
        for item in val.s:
            if isinstance(item, str):
                chunks.append(item.encode(encoding))
            elif isinstance(item, Placeholder):
                chunks.append(f"%{item.name}%".encode("utf-8"))
    except UnicodeEncodeError as e:
        raise SigmaValueError(
            f"Input string '{str(val)}' cannot be encoded as {encoding}: {e}",
            source=source,
        ) from e
    return _EncodedSigmaString.with_encoded_bytes(val, b"".join(chunks))


def _base64_input_bytes(val: SigmaString, applied_modifiers: SequenceABC[type]) -> bytes:
    """
    Byte sequence that is encoded by the base64 modifiers. The utf16 modifier prepends the byte
    order mark as character U+FEFF, whose UTF-8 encoding is EF BB BF. After the utf16 modifier it
    must be encoded as the UTF-16LE byte order mark FF FE instead.
    """
    if isinstance(val, _EncodedSigmaString):
        return val.encoded_bytes
    data = bytes(val)
    utf8_bom = "\ufeff".encode("utf-8")
    if SigmaUTF16Modifier in applied_modifiers and data.startswith(utf8_bom):
        data = b"\xff\xfe" + data[len(utf8_bom) :]
    return data


class SigmaBase64Modifier(SigmaValueModifier[SigmaString, SigmaString]):
    """Encode string as Base64 value."""

    def modify(self, val: SigmaString) -> SigmaString:
        if val.contains_special():
            raise SigmaValueError(
                "Base64 encoding of strings with wildcards is not allowed",
                source=self.source,
            )
        return SigmaString(b64encode(_base64_input_bytes(val, self.applied_modifiers)).decode())


class SigmaBase64OffsetModifier(SigmaValueModifier[SigmaString, SigmaExpansion]):
    """
    Encode string as Base64 value with different offsets to match it at different locations in
    encoded form.
    """

    start_offsets = (0, 2, 3)
    end_offsets = (None, -3, -2)

    def modify(self, val: SigmaString) -> SigmaExpansion:
        self.check_not_applied_before()
        if val.contains_special():
            raise SigmaValueError(
                "Base64 encoding of strings with wildcards is not allowed",
                source=self.source,
            )
        data = _base64_input_bytes(val, self.applied_modifiers)
        return SigmaExpansion(
            [
                SigmaString(
                    b64encode(i * b" " + data)[
                        # the cut depends on the encoded byte length, not the character count
                        self.start_offsets[i] : self.end_offsets[(len(data) + i) % 3]
                    ].decode()
                )
                for i in range(3)
            ]
        )


class SigmaWideModifier(SigmaValueModifier[SigmaString, SigmaString]):
    """Encode string as wide string (UTF-16LE)."""

    def modify(self, val: SigmaString) -> SigmaString:
        if _followed_by_base64(self):
            return _encode_utf16_for_base64(val, "utf-16le", self.source)
        r: list[SigmaStringPartType] = list()
        for item in val.s:
            if isinstance(
                item, str
            ):  # put 0x00 after each character by encoding it to utf-16le and decoding it as utf-8
                try:
                    r.append(item.encode("utf-16le").decode("utf-8"))
                except UnicodeDecodeError:  # this method only works for ascii characters
                    raise SigmaValueError(
                        f"Wide modifier only allowed for ascii strings, input string '{str(val)}' isn't one",
                        source=self.source,
                    )
            else:  # just append special characters without further handling
                r.append(item)

        s = SigmaString()
        s.s = r
        return s


class SigmaUTF16BEModifier(SigmaValueModifier[SigmaString, SigmaString]):
    """Encode string as wide string (UTF-16BE)."""

    def modify(self, val: SigmaString) -> SigmaString:
        if _followed_by_base64(self):
            return _encode_utf16_for_base64(val, "utf-16be", self.source)
        r: list[SigmaStringPartType] = list()
        for item in val.s:
            if isinstance(item, str):
                try:
                    r.append(item.encode("utf-16be").decode("utf-8"))
                except UnicodeDecodeError:
                    raise SigmaValueError(
                        f"UTF-16BE modifier only allowed for valid Unicode strings, input string '{str(val)}' isn't one",
                        source=self.source,
                    )
            else:
                r.append(item)

        s = SigmaString()
        s.s = r
        return s


class SigmaUTF16Modifier(SigmaValueModifier[SigmaString, SigmaString]):
    """Encode string as wide string with BOM (UTF-16LE with BOM prefix)."""

    def modify(self, val: SigmaString) -> SigmaString:
        if _followed_by_base64(self):
            return _encode_utf16_for_base64(val, "utf-16le", self.source, prefix=b"\xff\xfe")
        r: list[SigmaStringPartType] = list()
        r.append("\ufeff")  # BOM
        for item in val.s:
            if isinstance(item, str):
                try:
                    r.append(item.encode("utf-16le").decode("utf-8"))
                except UnicodeDecodeError:
                    raise SigmaValueError(
                        f"UTF-16 modifier only allowed for valid Unicode strings, input string '{str(val)}' isn't one",
                        source=self.source,
                    )
            else:
                r.append(item)

        s = SigmaString()
        s.s = r
        return s


class SigmaWindowsDashModifier(SigmaValueModifier[SigmaString, SigmaExpansion]):
    """
    Expand the parameter characters -, /, en dash, em dash and horizontal bar that are often
    interchangeable in Windows into the other forms if they appear at the beginning of a word. E.g.
    in -param-name the first dash will be expanded into /param-name while the second dash is left
    untouched.
    """

    en_dash = chr(int("2013", 16))
    em_dash = chr(int("2014", 16))
    horizontal_bar = chr(int("2015", 16))
    dash_pattern = re.compile(f"\\B[-/{en_dash}{em_dash}{horizontal_bar}]\\b")

    def modify(self, val: SigmaString) -> SigmaExpansion:
        self.check_not_applied_before()

        def callback(p: Placeholder) -> Iterator[str | Placeholder]:
            if p.name == "_windash":
                yield from ("-", "/", self.en_dash, self.em_dash, self.horizontal_bar)
            else:
                yield p

        with_placeholders = val.replace_with_placeholder(self.dash_pattern, "_windash")
        expanded_dashes = sum(
            1
            for part in with_placeholders.s
            if isinstance(part, Placeholder) and part.name == "_windash"
        )
        from sigma.policy import default_policy

        limit = (self.detection_item.policy or default_policy).max_windash_dashes
        if limit is not None and expanded_dashes > limit:
            raise SigmaModifiedError(
                f"windash modifier expands at most {limit} dash occurrences in one value; "
                "split multiple dash expansions into separate ORed string match conditions "
                "with one dash expanded",
                source=self.source,
            )

        return SigmaExpansion(
            cast(
                list[SigmaType],
                # The number of results is already limited by the number of dashes.
                with_placeholders.replace_placeholders(callback, limit_expansions=False),
            )
        )


class SigmaRegularExpressionModifier(SigmaValueModifier[SigmaString, SigmaRegularExpression]):
    """Treats string value as (case-sensitive) regular expression."""

    def modify(self, val: SigmaString) -> SigmaRegularExpression:
        if len(self.applied_modifiers) > 0:
            raise SigmaValueError(
                "Regular expression modifier only applicable to unmodified values",
                source=self.source,
            )
        return SigmaRegularExpression(val.original, policy=self.detection_item.policy)


class SigmaRegularExpressionFlagModifier(
    SigmaValueModifier[SigmaRegularExpression, SigmaRegularExpression]
):
    """Generic base class for setting a regular expression flag including checks"""

    flag: ClassVar[SigmaRegularExpressionFlag]

    def modify(self, val: SigmaRegularExpression) -> SigmaRegularExpression:
        val.add_flag(self.flag)
        return val


class SigmaRegularExpressionIgnoreCaseFlagModifier(SigmaRegularExpressionFlagModifier):
    """Match regular expression case-insensitive."""

    flag: ClassVar[SigmaRegularExpressionFlag] = SigmaRegularExpressionFlag.IGNORECASE


class SigmaRegularExpressionMultilineFlagModifier(SigmaRegularExpressionFlagModifier):
    """Match regular expression across multiple lines."""

    flag: ClassVar[SigmaRegularExpressionFlag] = SigmaRegularExpressionFlag.MULTILINE


class SigmaRegularExpressionDotAllFlagModifier(SigmaRegularExpressionFlagModifier):
    """Regular expression dot matches all characters."""

    flag: ClassVar[SigmaRegularExpressionFlag] = SigmaRegularExpressionFlag.DOTALL


class SigmaCaseSensitiveModifier(SigmaValueModifier[SigmaString, SigmaCasedString]):
    def modify(self, val: SigmaString) -> SigmaCasedString:
        if isinstance(val, _EncodedSigmaString):
            return _EncodedSigmaCasedString.with_encoded_bytes(val, val.encoded_bytes)
        return SigmaCasedString.from_sigma_string(val)


class SigmaCIDRModifier(SigmaValueModifier[SigmaString, SigmaCIDRExpression]):
    """Treat value as IP (v4 or v6) CIDR network."""

    def modify(self, val: SigmaString) -> SigmaCIDRExpression:
        if len(self.applied_modifiers) > 0:
            raise SigmaValueError(
                "CIDR expression modifier only applicable to unmodified values",
                source=self.source,
            )
        return SigmaCIDRExpression(str(val), source=self.source)


class SigmaAllModifier(SigmaListModifier[Any, Any]):
    """Match all values of a list instead of any pf them."""

    def modify(self, val: Any) -> Any:
        from sigma.conditions import ConditionAND

        self.detection_item.value_linking = ConditionAND
        return val


class SigmaNegateModifier(SigmaListModifier[Any, Any]):
    """Negate the match - turns the detection item into a NOT match."""

    def modify(self, val: Any) -> Any:
        self.detection_item.negated = True
        return val


class SigmaCompareModifier(SigmaValueModifier[SigmaNumber, SigmaCompareExpression]):
    """Base class for numeric comparison operator modifiers."""

    op: ClassVar[CompareOperators]

    def modify(self, val: SigmaNumber) -> SigmaCompareExpression:
        return SigmaCompareExpression(val, self.op, self.source)


class SigmaLessThanModifier(SigmaCompareModifier):
    """Numeric less than (<) matching."""

    op: ClassVar[CompareOperators] = CompareOperators.LT


class SigmaLessThanEqualModifier(SigmaCompareModifier):
    """Numeric less than or equal (<=) matching."""

    op: ClassVar[CompareOperators] = CompareOperators.LTE


class SigmaGreaterThanModifier(SigmaCompareModifier):
    """Numeric greater than (>) matching."""

    op: ClassVar[CompareOperators] = CompareOperators.GT


class SigmaGreaterThanEqualModifier(SigmaCompareModifier):
    """Numeric greater than or equal (>=) matching."""

    op: ClassVar[CompareOperators] = CompareOperators.GTE


class SigmaNotEqualModifier(SigmaCompareModifier):
    """Numeric not equal (!=) matching."""

    op: ClassVar[CompareOperators] = CompareOperators.NEQ


class SigmaFieldReferenceModifier(SigmaValueModifier[SigmaString, SigmaFieldReference]):
    """Modifiers a plain string into the field reference type."""

    def modify(self, val: SigmaString) -> SigmaFieldReference:
        if val.contains_special():
            raise SigmaValueError("Field references must not contain wildcards", source=self.source)
        return SigmaFieldReference(val.to_plain(), cased=isinstance(val, SigmaCasedString))


class SigmaExistsModifier(SigmaValueModifier[SigmaBool, SigmaExists]):
    """Modifies to check if the field name provided as value exists in the matched event."""

    def modify(self, val: SigmaBool) -> SigmaExists:
        if self.detection_item.field is None:
            raise SigmaValueError("Exists modifier must be applied to field", source=self.source)
        if len(self.applied_modifiers) > 0:
            raise SigmaValueError(
                "Exists modifier only applicable to unmodified boolean values",
                source=self.source,
            )
        return SigmaExists(val.boolean)


class SigmaExpandModifier(
    SigmaValueModifier[SigmaString | SigmaRegularExpression, SigmaString | SigmaRegularExpression]
):
    """
    Modifier for expansion of placeholders in values. It replaces placeholder strings (%something%)
    with stub objects that are later expanded to one or multiple strings or replaced with some SIEM
    specific list item or lookup by the processing pipeline.
    """

    def modify(
        self, val: SigmaString | SigmaRegularExpression
    ) -> SigmaString | SigmaRegularExpression:
        return val.insert_placeholders()


class SigmaTimestampModifier(SigmaValueModifier[SigmaNumber, SigmaTimestampPart]):
    """
    Base class for timestamp modifiers that parse the field as a datetime/timestamp and transform it to a specific part.
    """

    time_part_unit: ClassVar[TimestampPart]

    def modify(self, val: SigmaNumber) -> SigmaTimestampPart:
        return SigmaTimestampPart(self.time_part_unit, int(val.number))


class SigmaTimestampMinuteModifier(SigmaTimestampModifier):
    """
    Modifier that parses the field as a datetime/timestamp and transforms it to the minute number. Between 0 and 59.
    """

    time_part_unit: ClassVar[TimestampPart] = TimestampPart.MINUTE


class SigmaTimestampHourModifier(SigmaTimestampModifier):
    """
    Modifier that parses the field as a datetime/timestamp and transforms it to the hour number. Between 0 and 23.
    """

    time_part_unit: ClassVar[TimestampPart] = TimestampPart.HOUR


class SigmaTimestampDayModifier(SigmaTimestampModifier):
    """
    Modifier that parses the field as a datetime/timestamp and transforms it to the day of the month number. Between 1 and 31.
    """

    time_part_unit: ClassVar[TimestampPart] = TimestampPart.DAY


class SigmaTimestampWeekModifier(SigmaTimestampModifier):
    """
    Modifier that parses the field as a datetime/timestamp and transforms it to the week of the year number. Between 1 and 52.
    """

    time_part_unit: ClassVar[TimestampPart] = TimestampPart.WEEK


class SigmaTimestampMonthModifier(SigmaTimestampModifier):
    """
    Modifier that parses the field as a datetime/timestamp and transforms it to the month of the year number. Between 1 and 12.
    """

    time_part_unit: ClassVar[TimestampPart] = TimestampPart.MONTH


class SigmaTimestampYearModifier(SigmaTimestampModifier):
    """
    Modifier that parses the field as a datetime/timestamp and transforms it to the year number.
    """

    time_part_unit: ClassVar[TimestampPart] = TimestampPart.YEAR


# Mapping from modifier identifier strings to modifier classes
modifier_mapping: dict[str, Type[SigmaModifier[Any, Any]]] = {
    "all": SigmaAllModifier,
    "neq": SigmaNegateModifier,
    "base64": SigmaBase64Modifier,
    "base64offset": SigmaBase64OffsetModifier,
    "cased": SigmaCaseSensitiveModifier,
    "cidr": SigmaCIDRModifier,
    "contains": SigmaContainsModifier,
    "day": SigmaTimestampDayModifier,
    "dotall": SigmaRegularExpressionDotAllFlagModifier,
    "endswith": SigmaEndswithModifier,
    "exists": SigmaExistsModifier,
    "expand": SigmaExpandModifier,
    "fieldref": SigmaFieldReferenceModifier,
    "gt": SigmaGreaterThanModifier,
    "gte": SigmaGreaterThanEqualModifier,
    "hour": SigmaTimestampHourModifier,
    "i": SigmaRegularExpressionIgnoreCaseFlagModifier,
    "ignorecase": SigmaRegularExpressionIgnoreCaseFlagModifier,
    "lt": SigmaLessThanModifier,
    "lte": SigmaLessThanEqualModifier,
    "m": SigmaRegularExpressionMultilineFlagModifier,
    "minute": SigmaTimestampMinuteModifier,
    "month": SigmaTimestampMonthModifier,
    "multiline": SigmaRegularExpressionMultilineFlagModifier,
    "re": SigmaRegularExpressionModifier,
    "utf16": SigmaUTF16Modifier,
    "utf16be": SigmaUTF16BEModifier,
    "utf16le": SigmaWideModifier,
    "s": SigmaRegularExpressionDotAllFlagModifier,
    "startswith": SigmaStartswithModifier,
    "week": SigmaTimestampWeekModifier,
    "wide": SigmaWideModifier,
    "windash": SigmaWindowsDashModifier,
    "year": SigmaTimestampYearModifier,
}

# Mapping from modifier class to identifier
reverse_modifier_mapping: dict[str, str] = {
    modifier_class.__name__: identifier for identifier, modifier_class in modifier_mapping.items()
}
