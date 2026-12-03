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
    from sigma.policy.regex_engine import RegexEngine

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

    @property
    def _engine(self) -> "RegexEngine":
        return self.policy.regex_engine

    def compile_rule(self, rule: SigmaRule) -> CompiledMatcher:
        """Compile a SigmaRule's conditions into a single callable matcher.

        Raises:
            SigmaPlaceholderError: if a value of the rule contains a placeholder that was not
                handled by a processing pipeline.
            SigmaFeatureNotSupportedByBackendError: if the rule contains a detection item that
                can't be matched.
        """
        try:
            return self._compile_rule(rule)
        except SigmaError as error:
            if error.source is None:
                error.source = rule.source
            raise

    def _compile_rule(self, rule: SigmaRule) -> CompiledMatcher:
        # A rule can have multiple conditions (one per condition string).
        # They are OR-linked by default in pySigma.
        conditions = rule.detection.parsed_condition
        closures: dict[str, Any] = {}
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

        func_code = f"def _match(data, raw):\n    return {expr}\n"
        namespace: dict[str, Any] = {"__builtins__": {"str": str}}
        namespace.update(closures)
        code_obj = compile(func_code, "<sigma_matcher>", "exec")
        exec(code_obj, namespace)  # noqa: S102
        return namespace["_match"]  # type: ignore[no-any-return]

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
            return self._compile_field_value(node.field, node.value, closures)
        elif isinstance(node, ConditionValueExpression):
            return self._compile_keyword(node.value, closures)
        else:
            return self._unsupported(f"Condition item {type(node).__name__} is not supported")

    def _compile_field_value(self, field_name: str, value: Any, closures: dict[str, Any]) -> str:
        if isinstance(value, SigmaNull):
            return f"(data.get({field_name!r}) is None)"

        elif isinstance(value, SigmaBool):
            bool_val = bool(value)
            return f"(data.get({field_name!r}) is {bool_val})"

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
            return (
                f"(data.get({field_name!r}) is not None"
                f" and data.get({ref_field!r}) is not None and {comparison})"
            )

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
            return _present(field_name, f"data[{field_name!r}] {op_str} {num_val!r}")

        elif isinstance(value, SigmaCIDRExpression):
            var_name = f"_cidr_{len(closures)}"
            closures[var_name] = value.network
            closures["_try_cidr"] = _try_cidr
            return f"(_try_cidr(data.get({field_name!r}, ''), {var_name}))"

        elif isinstance(value, SigmaExpansion):
            # OR over all expansion values
            sub_parts = []
            for sub_val in value.values:
                sub_parts.append(self._compile_field_value(field_name, sub_val, closures))
            return "(" + " or ".join(sub_parts) + ")"

        elif isinstance(value, SigmaRegularExpression):
            var_name = f"_re_{len(closures)}"
            flags = 0
            for flag in value.flags:
                flags |= value.sigma_to_python_flags[flag]
            closures[var_name] = self._engine.compile(str(value.regexp), flags)
            return _present(field_name, f"{var_name}.search(str(data[{field_name!r}])) is not None")

        elif isinstance(value, SigmaTimestampPart):
            # Must be checked before SigmaNumber (subclass): the number is a part of a
            # timestamp (e.g. |minute), not a value of the field.
            return self._unsupported(
                f"Timestamp part modifier of field '{field_name}' is not supported"
            )

        elif isinstance(value, SigmaNumber):
            num = value.number
            return f"(data.get({field_name!r}) == {num!r})"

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
            # Plain string equality
            plain = str(value)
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
            closures[var_name] = self._engine.compile(regex_str, flags)
            # fullmatch, because "$" also matches before a trailing newline in Python's re
            return _present(
                field_name, f"{var_name}.fullmatch(str(data[{field_name!r}])) is not None"
            )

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
            if not value.contains_special():
                plain = str(value).lower()
                return f"({plain!r} in (raw or '').lower())"
            else:
                # Keywords are searched anywhere. Anchors must not be stripped from the finished
                # pattern: this would also cut off an escaped literal "$" at the end of the value.
                regex_str = self._sigma_string_to_regex(value, anchored=False)
                var_name = f"_kw_{len(closures)}"
                closures[var_name] = self._engine.compile(regex_str, re.IGNORECASE | re.DOTALL)
                return f"({var_name}.search(raw or '') is not None)"
        elif isinstance(value, SigmaRegularExpression):
            var_name = f"_kw_{len(closures)}"
            flags = 0
            for flag in value.flags:
                flags |= value.sigma_to_python_flags[flag]
            closures[var_name] = self._engine.compile(str(value.regexp), flags)
            return f"({var_name}.search(raw or '') is not None)"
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


def _present(field_name: str, expression: str) -> str:
    """Guard an expression on ``data[field_name]``: it is only evaluated if the field exists.

    A missing field or a field with a null value doesn't match string, regular expression or
    numeric comparisons (e.g. ``field: ''`` doesn't match events without the field). Use
    ``field: null`` to match missing fields.
    """
    return f"(data.get({field_name!r}) is not None and {expression})"


def _try_cidr(value: Any, network: Any) -> bool:
    """Check if value is an IP within the given network."""
    try:
        return ip_address(str(value)) in network
    except (ValueError, TypeError):
        return False
