from __future__ import annotations

import re
from ipaddress import ip_address, ip_network
from typing import TYPE_CHECKING, Any, Callable

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.exceptions import (
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaPlaceholderError,
    SigmaRegularExpressionError,
)
from sigma.rule.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SigmaTimestampPart,
    SpecialChars,
)

if TYPE_CHECKING:
    from sigma.policy import SigmaPolicy
    from sigma.policy.regex_engine import RegexEngine, RegexPattern
# Type for compiled matcher callable: (data_dict, raw_log_or_none) -> bool
CompiledMatcher = Callable[[dict[str, Any], str | None], bool]


class MatchCompiler:
    """Compiles Sigma rule detection logic into optimized Python callables.

    All regular expressions (``|re`` values and wildcard strings) are compiled with the
    regex engine of the given :class:`~sigma.policy.SigmaPolicy`. If no policy is passed,
    the global default policy (``sigma.policy.default_policy``, by default the DoS-safe
    RE2-backed ``SafePolicy``) is used.

    Compiling a rule with detection items that can't be matched (e.g. value types like
    timestamp parts or query expressions that aren't supported by the matcher) raises a
    :class:`~sigma.exceptions.SigmaFeatureNotSupportedByBackendError`, so rules that can't be
    evaluated correctly don't silently cause false negatives.
    """

    def __init__(self, policy: "SigmaPolicy | None" = None) -> None:
        import sigma.policy as _policy

        self.policy: "SigmaPolicy" = policy or _policy.default_policy
        # Compiled patterns. Rules can use the same pattern many times, e.g. with YAML aliases.
        self._patterns: dict[tuple[str, int], RegexPattern] = {}

    @property
    def _engine(self) -> "RegexEngine":
        return self.policy.regex_engine

    def _compile_regex(self, pattern: str, flags: int) -> "RegexPattern":
        """Compile *pattern* with the regex engine of the policy.

        Raises:
            SigmaRegularExpressionError: if the engine rejects the pattern, e.g. because it is
                invalid or exceeds a limit of the engine.
        """
        key = (pattern, int(flags))
        if key in self._patterns:
            return self._patterns[key]
        engine = self._engine
        try:
            return self._patterns.setdefault(key, engine.compile(pattern, flags))
        except engine.error as error:
            raise SigmaRegularExpressionError(
                f"Regular expression '{pattern}' is invalid: {error}"
            ) from error

    def compile_rule(self, rule: SigmaRule) -> CompiledMatcher:
        """Compile a SigmaRule's conditions into a single callable matcher.

        Values of nested fields (dotted field names like ``process.name`` for
        ``{"process": {"name": ...}}``) and lists are matched element-wise: a comparison matches
        if it matches one of the values.

        Raises:
            SigmaPlaceholderError: if a value of the rule contains a placeholder that was not
                handled by a processing pipeline.
            SigmaFeatureNotSupportedByBackendError: if the rule contains a detection item that
                can't be matched.
            SigmaRegularExpressionError: if the regex engine rejects a ``|re`` value or the
                pattern built from a wildcard string, e.g. because it exceeds a limit of the
                engine.
        """
        return self.compile_rule_variants(rule)[1]

    def compile_rule_variants(self, rule: SigmaRule) -> tuple[CompiledMatcher, CompiledMatcher]:
        """Compile a SigmaRule into two matchers: ``(flat, nested)``.

        The flat matcher is faster, but it only matches correctly if the event data doesn't
        contain nested objects and lists (see :meth:`sigma.matching.Event.is_flat`). The nested
        matcher (also returned by :meth:`compile_rule`) supports nested fields and lists.
        """
        try:
            return self._compile_rule(rule)
        except SigmaError as error:
            if error.source is None:
                error.source = rule.source
            raise

    def _compile_rule(self, rule: SigmaRule) -> tuple[CompiledMatcher, CompiledMatcher]:
        # A rule can have multiple conditions (one per condition string).
        # They are OR-linked by default in pySigma.
        conditions = rule.detection.parsed_condition
        closures: dict[str, Any] = {"_wrapped": []}
        parts: list[str] = []

        for cond in conditions:
            parsed = cond.parsed
            if parsed is None:
                parts.append(self._unsupported("Condition couldn't be parsed"))
            else:
                parts.append(self._compile_node(parsed, closures))

        if len(parts) == 1:
            expr = parts[0]
        else:
            expr = "(" + " or ".join(parts) + ")"

        # The flat variant evaluates the field comparisons directly on the event data.
        # Markers contain NUL characters, which repr() always escapes. Therefore, field names and
        # values from the rule can't contain a marker.
        variants = closures.pop("_wrapped")
        flat_expr = _MARKER_RE.sub(lambda m: variants[int(m[1])][1], expr)
        expr = _MARKER_RE.sub(lambda m: variants[int(m[1])][0], expr)

        func_code = (
            f"def _match_flat(data, raw):\n    return {flat_expr}\n"
            f"def _match(data, raw):\n    return {expr}\n"
        )
        namespace: dict[str, Any] = {"__builtins__": {"str": str, "type": type, "list": list}}
        namespace.update(closures)
        code_obj = compile(func_code, "<sigma_matcher>", "exec")
        exec(code_obj, namespace)  # noqa: S102
        return namespace["_match_flat"], namespace["_match"]

    def _compile_node(self, node: Any, closures: dict[str, Any]) -> str:
        if isinstance(node, ConditionAND):
            sub_list = [self._compile_node(arg, closures) for arg in node.args]
            return "(" + " and ".join(sub_list) + ")"
        elif isinstance(node, ConditionOR):
            sub_list = [self._compile_node(arg, closures) for arg in node.args]
            return "(" + " or ".join(sub_list) + ")"
        elif isinstance(node, ConditionNOT):
            sub_str = self._compile_node(node.args[0], closures)
            return f"(not {sub_str})"
        elif isinstance(node, ConditionFieldEqualsValueExpression):
            return self._compile_field_item(node.field, node.value, closures)
        elif isinstance(node, ConditionValueExpression):
            return self._compile_keyword(node.value, closures)
        else:
            return self._unsupported(f"Condition item {type(node).__name__} is not supported")

    def _compile_field_item(self, field_name: str, value: Any, closures: dict[str, Any]) -> str:
        """Compile a field/value comparison with support for nested fields and lists.

        The comparison is evaluated directly on the event data if the field is a top-level key
        with a value that isn't a list (fast path). Otherwise, the values of the field are
        collected from nested objects (dotted field names like ``process.name``) and lists, and
        the comparison matches if it matches one of these values.
        """
        expression = self._compile_field_value(field_name, value, closures)
        # References must resolve both paths before a source candidate overlays the event.
        if isinstance(value, (SigmaFieldReference, SigmaExpansion)):
            return expression
        if isinstance(value, SigmaExists):
            if "." not in field_name:
                return expression
            closures["_field_exists"] = _field_exists
            lookup = f"_field_exists(data, {field_name!r})"
            wrapped = f"({lookup})" if value.exists else f"(not {lookup})"
            return _add_variants(closures, wrapped, expression)
        predicate = f"_field_{len(closures)}"
        closures[predicate] = _compile_predicate(expression, closures)
        closures["_match_values"] = _match_values
        if "." in field_name:
            fast_path = f"{field_name!r} in data and type(data[{field_name!r}]) is not list"
        else:
            fast_path = f"type(data.get({field_name!r})) is not list"
        wrapped = (
            f"({expression} if {fast_path} else _match_values(data, {field_name!r}, {predicate}))"
        )
        return _add_variants(closures, wrapped, expression)

    def _compile_field_value(self, field_name: str, value: Any, closures: dict[str, Any]) -> str:
        if isinstance(value, SigmaNull):
            return f"(data.get({field_name!r}) is None)"

        elif isinstance(value, SigmaBool):
            bool_val = bool(value)
            closures["_bool_equals"] = _bool_equals
            return f"_bool_equals(data.get({field_name!r}), {bool_val})"

        elif isinstance(value, SigmaExists):
            if value.exists:
                return f"({field_name!r} in data)"
            else:
                return f"({field_name!r} not in data)"

        elif isinstance(value, SigmaFieldReference):
            # Both fields must exist: a missing field (or a null value) doesn't match, otherwise
            # two missing fields would be equal and an empty reference would match any value.
            ref_field = value.field
            field_value = f"data[{field_name!r}]"
            ref_value = f"data[{ref_field!r}]"
            # Case-insensitive unless the cased modifier was applied
            fold = "" if value.cased else ".lower()"
            field_str = f"str({field_value}){fold}"
            ref_str = f"str({ref_value}){fold}"
            if value.starts_with and value.ends_with:
                # contains
                comparison = f"{ref_str} in {field_str}"
            elif value.starts_with:
                comparison = f"{field_str}.startswith({ref_str})"
            elif value.ends_with:
                comparison = f"{field_str}.endswith({ref_str})"
            else:
                comparison = f"{field_str} == {ref_str}"
            expression = (
                f"(data.get({field_name!r}) is not None"
                f" and data.get({ref_field!r}) is not None and {comparison})"
            )
            predicate = f"_reference_{len(closures)}"
            closures[predicate] = _compile_predicate(expression, closures)
            closures["_match_field_reference"] = _match_field_reference
            wrapped = f"_match_field_reference(data, {field_name!r}, {ref_field!r}, {predicate})"
            return _add_variants(closures, wrapped, expression)

        elif isinstance(value, SigmaCompareExpression):
            num_val = value.number.number
            op_map = {
                CompareOperators.LT: "<",
                CompareOperators.LTE: "<=",
                CompareOperators.GT: ">",
                CompareOperators.GTE: ">=",
                CompareOperators.NEQ: "!=",
            }
            op_str = op_map[value.op]
            closures["_to_number"] = _to_number
            return _present(field_name, f"_to_number(data[{field_name!r}]) {op_str} {num_val!r}")

        elif isinstance(value, SigmaCIDRExpression):
            var_name = f"_cidr_{len(closures)}"
            closures[var_name] = value.network
            closures["_try_cidr"] = _try_cidr
            return f"(_try_cidr(data.get({field_name!r}, ''), {var_name}))"

        elif isinstance(value, SigmaExpansion):
            # OR over all expansion values
            sub_parts = []
            for sub_val in value.values:
                sub_parts.append(self._compile_field_item(field_name, sub_val, closures))
            return "(" + " or ".join(sub_parts) + ")"

        elif isinstance(value, SigmaRegularExpression):
            var_name = f"_re_{len(closures)}"
            flags = 0
            for flag in value.flags:
                flags |= value.sigma_to_python_flags[flag]
            closures[var_name] = self._compile_regex(str(value.regexp), flags)
            closures["_search"] = _search
            return _present(field_name, f"_search({var_name}, data[{field_name!r}])")

        elif isinstance(value, SigmaTimestampPart):
            # Must be checked before SigmaNumber (subclass): the number is a part of a
            # timestamp (e.g. |minute), not a value of the field.
            return self._unsupported(
                f"Timestamp part modifier of field '{field_name}' is not supported"
            )

        elif isinstance(value, SigmaNumber):
            num = value.number
            closures["_to_number"] = _to_number
            return f"(_to_number(data.get({field_name!r})) == {num!r})"

        elif isinstance(value, SigmaCasedString):
            # Case-sensitive matching
            return self._compile_string_match(field_name, value, closures, case_sensitive=True)

        elif isinstance(value, SigmaString):
            # Case-insensitive matching
            return self._compile_string_match(field_name, value, closures, case_sensitive=False)

        else:
            return self._unsupported(
                f"Value type {type(value).__name__} of field '{field_name}' is not supported"
            )

    def _compile_string_match(
        self,
        field_name: str,
        value: SigmaString,
        closures: dict[str, Any],
        case_sensitive: bool,
    ) -> str:
        self._check_placeholders(value)
        if not value.contains_special():
            # Plain string equality. str(value) must not be used here: it escapes literal
            # wildcard characters again.
            plain = value.to_plain_regex()
            if case_sensitive:
                return _present(field_name, f"str(data[{field_name!r}]) == {plain!r}")
            else:
                lower_val = plain.lower()
                return _present(field_name, f"str(data[{field_name!r}]).lower() == {lower_val!r}")
        else:
            # Contains wildcards - compile to regex
            regex_str = self._sigma_string_to_regex(value)
            # Sigma wildcards also match line breaks
            flags = re.DOTALL if case_sensitive else re.DOTALL | re.IGNORECASE
            var_name = f"_pat_{len(closures)}"
            closures[var_name] = self._compile_regex(regex_str, flags)
            # fullmatch, because "$" also matches before a trailing newline in Python's re
            closures["_search"] = _search
            return _present(field_name, f"_search({var_name}, data[{field_name!r}], True)")

    @staticmethod
    def _check_placeholders(value: SigmaString) -> None:
        """Raise an error if the string contains placeholders.

        Placeholders must be replaced by a processing pipeline before matching (e.g. with the
        ``value_placeholders`` or ``wildcard_placeholders`` transformation). Otherwise the
        placeholder would be dropped silently and the rule would match wrong values.
        """
        if value.contains_placeholder():
            raise SigmaPlaceholderError(
                f"Value '{value}' contains placeholders that can't be matched. Placeholders must "
                "be replaced by a processing pipeline, e.g. with the value_placeholders or "
                "wildcard_placeholders transformation."
            )

    def _sigma_string_to_regex(self, value: SigmaString, anchored: bool = True) -> str:
        """Convert a SigmaString with wildcards to a regex pattern (anchored by default)."""
        parts: list[str] = []
        for item in value.s:
            if isinstance(item, str):
                parts.append(re.escape(item))
            elif item == SpecialChars.WILDCARD_MULTI:
                parts.append(".*")
            elif item == SpecialChars.WILDCARD_SINGLE:
                parts.append(".")
        pattern = "".join(parts)
        if not anchored:
            return pattern
        # Anchor: if no leading wildcard, anchor start; if no trailing, anchor end
        if not value.startswith(SpecialChars.WILDCARD_MULTI):
            pattern = "^" + pattern
        if not value.endswith(SpecialChars.WILDCARD_MULTI):
            pattern = pattern + "$"
        return pattern

    def _compile_keyword(self, value: Any, closures: dict[str, Any]) -> str:
        """Compile a keyword (value-only) expression that searches in raw log."""
        if isinstance(value, SigmaString):
            self._check_placeholders(value)
            case_sensitive = isinstance(value, SigmaCasedString)
            if not value.contains_special():
                plain = value.to_plain_regex()
                if case_sensitive:
                    return f"({plain!r} in (raw or ''))"
                else:
                    return f"({plain.lower()!r} in (raw or '').lower())"
            else:
                # Keywords are searched anywhere. Anchors must not be stripped from the finished
                # pattern: this would also cut off an escaped literal "$" at the end of the value.
                regex_str = self._sigma_string_to_regex(value, anchored=False)
                var_name = f"_kw_{len(closures)}"
                flags: int = re.DOTALL if case_sensitive else re.IGNORECASE | re.DOTALL
                closures[var_name] = self._compile_regex(regex_str, flags)
                closures["_search"] = _search
                return f"_search({var_name}, raw or '')"
        elif isinstance(value, SigmaNumber) and not isinstance(value, SigmaTimestampPart):
            # Numbers are searched like strings. A timestamp part is a subclass of SigmaNumber,
            # but its number is not a value that appears in the log.
            return f"({str(value)!r} in (raw or ''))"
        elif isinstance(value, SigmaRegularExpression):
            var_name = f"_kw_{len(closures)}"
            flags = 0
            for flag in value.flags:
                flags |= value.sigma_to_python_flags[flag]
            closures[var_name] = self._compile_regex(str(value.regexp), flags)
            closures["_search"] = _search
            return f"_search({var_name}, raw or '')"
        elif isinstance(value, SigmaExpansion):
            sub_parts = []
            for sub_val in value.values:
                sub_parts.append(self._compile_keyword(sub_val, closures))
            return "(" + " or ".join(sub_parts) + ")"
        else:
            return self._unsupported(f"Keyword value type {type(value).__name__} is not supported")

    def _unsupported(self, message: str) -> str:
        """Raise an error for a detection item that can't be matched."""
        raise SigmaFeatureNotSupportedByBackendError(f"Matching: {message}")


_MARKER_RE = re.compile("\x00([0-9]+)\x00")


def _add_variants(closures: dict[str, Any], nested: str, flat: str) -> str:
    """Register the nested and flat variant of an expression and return a marker for them."""
    closures["_wrapped"].append((nested, flat))
    return f"\x00{len(closures['_wrapped']) - 1}\x00"


def _present(field_name: str, expression: str) -> str:
    """Guard an expression on ``data[field_name]``: it is only evaluated if the field exists.

    A missing field or a field with a null value doesn't match string, regular expression or
    numeric comparisons (e.g. ``field: ''`` doesn't match events without the field). Use
    ``field: null`` to match missing fields.
    """
    return f"(data.get({field_name!r}) is not None and {expression})"


_MISSING = object()


def _compile_predicate(
    expression: str, closures: dict[str, Any]
) -> Callable[[dict[str, Any]], bool]:
    """Compile an expression on the event data into a function of the event data."""
    namespace: dict[str, Any] = {"__builtins__": {"str": str}}
    namespace.update(closures)
    code_obj = compile(
        f"def _predicate(data):\n    return {expression}\n", "<sigma_matcher>", "exec"
    )
    exec(code_obj, namespace)  # noqa: S102
    return namespace["_predicate"]  # type: ignore[no-any-return]


def _nested_values(value: Any, parts: list[str], flatten_lists: bool = True) -> list[Any]:
    """Values at the path ``parts`` in nested dicts and lists.

    Keys can contain dots themselves, e.g. ``{"a.b": {"c": 1}}`` for the field ``a.b.c``.
    Set ``flatten_lists`` to False to retain a final list value, including an empty list.
    """
    if not parts:
        return value if flatten_lists and isinstance(value, list) else [value]
    if isinstance(value, list):
        return [found for item in value for found in _nested_values(item, parts, flatten_lists)]
    if not isinstance(value, dict):
        return []
    values: list[Any] = []
    for i in range(1, len(parts) + 1):
        key = ".".join(parts[:i])
        if key in value:
            values.extend(_nested_values(value[key], parts[i:], flatten_lists))
    return values


def _match_field_reference(
    data: dict[str, Any],
    field_name: str,
    ref_field: str,
    predicate: Callable[[dict[str, Any]], bool],
) -> bool:
    """Resolve both fields on the original event before comparing their values."""
    values: list[list[Any]] = []
    for name in (field_name, ref_field):
        value = data.get(name, _MISSING)
        values.append(
            _nested_values(data, name.split("."))
            if value is _MISSING
            else _nested_values(value, [])
        )
    return any(
        predicate({**data, field_name: source, ref_field: target})
        for source in values[0]
        for target in values[1]
    )


def _field_exists(data: dict[str, Any], field_name: str) -> bool:
    """Check field presence without inspecting or expanding the final value."""
    return field_name in data or bool(_nested_values(data, field_name.split("."), False))


def field_values(data: dict[str, Any], field_name: str) -> list[Any]:
    """Scalar values of a field, resolved like the field of a detection item.

    A top-level key with the field name takes precedence over nested objects. Lists are expanded to
    their elements. None, objects and lists within lists are skipped, they can't be grouped or
    counted.
    """
    if field_name in data:
        values = _nested_values(data[field_name], [])
    else:
        values = _nested_values(data, field_name.split("."))
    return [value for value in values if value is not None and not isinstance(value, (dict, list))]


def _match_values(
    data: dict[str, Any], field_name: str, predicate: Callable[[dict[str, Any]], bool]
) -> bool:
    """Match a field comparison against all values of a field (nested objects and lists).

    The predicate is evaluated for each value as value of the field in the event data. A field
    without any value is evaluated as missing field.
    """
    value = data.get(field_name, _MISSING)
    if value is not _MISSING:
        values = _nested_values(value, [])
    elif "." in field_name:
        values = _nested_values(data, field_name.split("."))
        if not values:
            return predicate(data)
    else:
        return predicate(data)
    return any(predicate({**data, field_name: item}) for item in values)


def _search(pattern: Any, value: Any, full: bool = False) -> bool:
    """
    Search (or fully match, if ``full`` is set) the regular expression in the string representation
    of an event value.

    RE2 only accepts strings that can be encoded as UTF-8. Lone surrogates, as decoded from JSON
    escapes like ``\\udc00`` or from invalid UTF-8 with the ``surrogateescape`` error handler,
    are replaced by U+FFFD so the remaining value is still matched.
    """
    text = str(value)
    try:
        return (pattern.fullmatch(text) if full else pattern.search(text)) is not None
    except UnicodeEncodeError:
        text = text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
        return (pattern.fullmatch(text) if full else pattern.search(text)) is not None


def _to_number(value: Any) -> Any:
    """Convert a numeric string to a number and return any other value unchanged.

    Events parsed from XML or text, like Windows event logs, carry numbers as strings.
    """
    if not isinstance(value, str):
        return value
    # Parse whole numbers as int, also if written like "42.0": float() rounds large ones.
    whole, _, fraction = value.strip().partition(".")
    if not fraction.strip("0"):
        try:
            return int(whole)
        except ValueError:
            pass
    try:
        return float(value)
    except ValueError:
        return value


def _bool_equals(value: Any, expected: bool) -> bool:
    """Check if an event value equals a Sigma boolean, accepting "true" and "false" strings."""
    if isinstance(value, bool):
        return value is expected
    if isinstance(value, str):
        return value.strip().lower() == ("true" if expected else "false")
    return False


def _try_cidr(value: Any, network: Any) -> bool:
    """Check if value is an IP within the given network."""
    try:
        return ip_address(str(value)) in network
    except (ValueError, TypeError):
        return False
