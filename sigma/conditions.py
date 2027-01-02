from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from abc import ABC
import copy
from functools import lru_cache, partial
import re
from sigma.processing.tracking import ProcessingItemTrackingMixin
from pyparsing import (
    Word,
    alphanums,
    Keyword,
    infix_notation,
    opAssoc,
    ParseResults,
    ParseException,
    ParserElement,
)
from typing import Any, Callable, ClassVar, Type, TypeVar, cast, TYPE_CHECKING
from sigma.types import SigmaType
from sigma.exceptions import SigmaConditionError, SigmaRuleLocation

# Enable packrat parsing for faster parsing of complex condition expressions
ParserElement.enable_packrat(cache_size_limit=128)

if TYPE_CHECKING:
    from sigma.rule.detection import SigmaDetection, SigmaDetectionItem, SigmaDetections


OperandType = TypeVar("OperandType")


@dataclass
class ParentChainMixin:
    """Class to resolve parent chains of condition objects."""

    parent: ("ConditionItem" | "SigmaDetectionItem" | "SigmaDetection") | None = field(
        init=False, compare=False, default=None
    )  # Link to parent containing this condition
    operator: ClassVar[bool] = False  # is class a boolean operator?

    def parent_chain(
        self,
    ) -> list["ConditionType" | "SigmaDetectionItem" | "SigmaDetection"]:
        """Return complete parent chain of condition object."""
        if self.parent is None:  # root of chain, return empty list
            return []
        else:
            return [self.parent] + self.parent.parent_chain()

    def parent_chain_classes(
        self,
    ) -> list[Type["ConditionType"] | Type["SigmaDetectionItem"] | Type["SigmaDetection"]]:
        """Return classes of parent chain."""
        return [item.__class__ for item in self.parent_chain()]

    def parent_chain_condition_classes(
        self,
    ) -> list[Type["ConditionType"] | Type["SigmaDetectionItem"] | Type["SigmaDetection"]]:
        """Only return list of parent chain condition classes which are boolean operators."""
        return [item for item in self.parent_chain_classes() if item.operator]

    def parent_condition_chain_contains(self, cond_class: Type["ConditionType"]) -> bool:
        """Determines if the class cond_class is contained in parent condition class chain."""
        return cond_class in self.parent_chain_condition_classes()

    def postprocess(
        self,
        detections: "SigmaDetections",
        parent: ("SigmaDetection" | "SigmaDetectionItem" | "ConditionItem") | None = None,
        source: SigmaRuleLocation | None = None,
    ) -> (
        "ConditionItem" | "ConditionFieldEqualsValueExpression" | "ConditionValueExpression" | None
    ):
        """
        Minimal default postprocessing implementation for classes which don't bring their own postprocess method.
        Just sets the parent and source property.
        """
        self.parent = parent
        try:
            self.source: SigmaRuleLocation | None = source or self.source
        except AttributeError:
            self.source = None
        return cast("ConditionItem", self)


def unwrap_parse_result_operand(
    arg: OperandType | ParseResults | None,
    *,
    error_class: type[Exception] = SigmaConditionError,
    error_message: str = "Invalid wrapped condition operand",
) -> OperandType | None:
    """
    Unwrap a ParseResults that contains exactly one operand.

    pyparsing's infix_notation gives a higher-precedence sub-expression -- a negated
    term, or a parenthesized group -- its own ParseResults when it appears as an
    operand of a lower-precedence operator, so "a and not b" arrives in from_parsed
    as [a, ParseResults([ConditionNOT([b])])] instead of [a, ConditionNOT([b])].

    ConditionItem.postprocess() calls a method on each argument. ParseResults resolves
    an unknown attribute to an empty string rather than raising AttributeError, so a
    wrapper left in place turns that call into "'str' object is not callable".
    """
    while isinstance(arg, ParseResults):
        if len(arg) != 1:
            raise error_class(error_message)
        arg = arg[0]
    return arg


@dataclass
class ConditionItem(ParentChainMixin, ABC):
    arg_count: ClassVar[int]
    token_list: ClassVar[bool] = (
        False  # determines if the value passed as tokenized is a ParseResult or a simple list object
    )
    args: list[
        "ConditionIdentifier"
        | "ConditionItem"
        | "ConditionFieldEqualsValueExpression"
        | "ConditionValueExpression"
        | None
    ]
    source: SigmaRuleLocation | None = field(default=None, compare=False)

    @classmethod
    def from_parsed(
        cls, s: str, l: int, t: ParseResults | list["ConditionItem"]
    ) -> list["ConditionItem"]:
        """Create condition object from parse result"""
        if cls.arg_count == 1:
            if cls.token_list:
                args = [t[0]]
            elif isinstance(t, ParseResults):
                args = [t[0][-1]]
        elif cls.arg_count > 1:
            if cls.token_list:
                args = t[0::2]
            elif isinstance(t, ParseResults):
                args = t[0][0::2]
        else:  # pragma: no cover
            args = list()  # this case can only happen if broken classes are defined
        if not cls.token_list:
            args = [unwrap_parse_result_operand(arg) for arg in args]
        return [cls(args)]

    def postprocess(
        self,
        detections: "SigmaDetections",
        parent: ("SigmaDetection" | "SigmaDetectionItem" | "ConditionItem") | None = None,
        source: SigmaRuleLocation | None = None,
    ) -> (
        "ConditionItem" | "ConditionFieldEqualsValueExpression" | "ConditionValueExpression" | None
    ):
        """
        Postprocess condition parse tree after initial parsing. In this stage the detections
        are available, this allows to resolve references to detections into concrete conditions.

        This function should finally return itself or an instance of a ConditionItem subclass object.
        """
        super().postprocess(detections, parent, source)
        self.args = [
            arg.postprocess(detections, self, source)
            for arg in self.args
            if arg is not None  # Need to filter None before postprocess as well
        ]
        if (
            self.arg_count > 1 and len(self.args) == 1
        ):  # multi-argument condition (AND, OR) has only one argument left: return the single argument
            return self.args[0]
        elif (
            self.arg_count > 0 and len(self.args) == 0
        ):  # There should be an argument but none is left
            return None
        else:
            return self


@dataclass
class ConditionOR(ConditionItem):
    arg_count: ClassVar[int] = 2
    operator: ClassVar[bool] = True


@dataclass
class ConditionAND(ConditionItem):
    arg_count: ClassVar[int] = 2
    operator: ClassVar[bool] = True


@dataclass
class ConditionNOT(ConditionItem):
    arg_count: ClassVar[int] = 1
    operator: ClassVar[bool] = True


@dataclass
class ConditionIdentifier(ConditionItem):
    args: list[str]  # type: ignore
    arg_count: ClassVar[int] = 1
    token_list: ClassVar[bool] = True
    identifier: str = field(init=False)

    def __post_init__(self) -> None:
        self.identifier = self.args[0]

    def postprocess(
        self,
        detections: "SigmaDetections",
        parent: ("SigmaDetection" | "SigmaDetectionItem" | "ConditionItem") | None = None,
        source: SigmaRuleLocation | None = None,
    ) -> (
        "ConditionItem" | "ConditionFieldEqualsValueExpression" | "ConditionValueExpression" | None
    ):
        """Converts an identifier into a condition with SigmaDetectionItems at its leaf nodes."""
        self.parent = parent
        try:
            detection = detections[self.identifier]
        except KeyError:
            raise SigmaConditionError(
                f"Detection '{ self.identifier }' not defined in detections",
                source=source,
            )
        return detection.postprocess(detections, self, source)


# Characters of the pattern of a selector in a parsed condition: the characters of identifiers
# (see identifier_chars) and the wildcard.
_SELECTOR_PATTERN_CHARS = frozenset(alphanums + "_-*")


def matches_selector_pattern(pattern: str, identifier: str) -> bool:
    """
    Check if a detection identifier matches the pattern of a selector, where ``*`` stands for any
    number of characters except line breaks and all other characters for themselves. This is what
    the regular expression, in which each ``*`` is replaced by ``.*``, matches for a pattern
    without special characters of regular expressions, but in linear time.
    """
    if "\n" in identifier:
        return False
    parts = pattern.split("*")
    if len(parts) == 1:
        return pattern == identifier
    first, last = parts[0], parts[-1]
    if (
        len(identifier) < len(first) + len(last)
        or not identifier.startswith(first)
        or not identifier.endswith(last)
    ):
        return False
    position = len(first)
    end = len(identifier) - len(last)
    for part in parts[1:-1]:  # the leftmost match of each part leaves the most for the others
        found = identifier.find(part, position, end)
        if found < 0:
            return False
        position = found + len(part)
    return True


@dataclass
class ConditionSelector(ConditionItem):
    args: list[str]  # type: ignore
    arg_count: ClassVar[int] = 2
    token_list: ClassVar[bool] = True
    cond_class: type[ConditionAND] | type[ConditionOR] = field(init=False)
    pattern: str = field(init=False)

    def __post_init__(self) -> None:
        if self.args[0] in ["1", "any"]:
            self.cond_class = ConditionOR
        elif self.args[0] == "all":
            self.cond_class = ConditionAND
        else:
            raise SigmaConditionError("Invalid quantifier in selector", source=self.source)
        self.pattern = self.args[1]

    def resolve_referenced_detections(
        self, detections: "SigmaDetections"
    ) -> list[ConditionIdentifier]:
        """
        Resolve all detection identifiers referenced by the selector.
        """
        from sigma.policy import default_policy

        policy = detections.policy
        engine = (policy or default_policy).regex_engine
        pattern = "*" if self.pattern == "them" else self.pattern
        try:
            # The pattern was always compiled as a regular expression, which rejects e.g. a
            # pattern that is too long for the engine.
            r = engine.compile(pattern.replace("*", ".*"))
        except engine.error as error:
            # The selector's own source isn't set until it is postprocessed, so the location of
            # the rule comes from its detections.
            raise SigmaConditionError(
                f"Selector pattern '{self.pattern}' is invalid: {error}", source=detections.source
            ) from error

        # When a filter is applied to a rule its detection identifiers are renamed to
        # start with a `_filt_<random>_` prefix, and its condition patterns receive the
        # same prefix.  We therefore allow `_`-prefixed identifiers to be matched when
        # the pattern itself starts with `_` (i.e. it is a filter-internal pattern).
        # For patterns that do NOT start with `_` (i.e. rule-level patterns such as
        # "1 of selection_*") the original restriction is kept so that filter identifiers
        # are never accidentally pulled into the rule's own selectors.
        # A pattern that the condition parser accepts consists of identifier characters and
        # wildcards. It is matched in linear time: as a regular expression, a pattern with
        # several wildcards can take very long with a backtracking regex engine.
        matches: Callable[[str], object]
        if _SELECTOR_PATTERN_CHARS.issuperset(pattern):
            matches = partial(matches_selector_pattern, pattern)
        else:  # only possible for a selector that was created in code
            matches = r.fullmatch
        return [
            ConditionIdentifier([identifier])
            for identifier in detections.detections.keys()
            if isinstance(identifier, str)
            and (self.pattern.startswith("_") or not identifier.startswith("_"))
            and matches(identifier)
        ]

    def postprocess(
        self,
        detections: "SigmaDetections",
        parent: ("SigmaDetection" | "SigmaDetectionItem" | "ConditionItem") | None = None,
        source: SigmaRuleLocation | None = None,
    ) -> ConditionItem | "ConditionFieldEqualsValueExpression" | "ConditionValueExpression" | None:
        """Converts selector into an AND or OR condition"""
        self.parent = parent

        ids = self.resolve_referenced_detections(detections)
        if not ids:  # an empty selector would be dropped from the condition silently
            raise SigmaConditionError(
                f"Selector '{ self.args[0] } of { self.pattern }' doesn't match any detection",
                source=source,
            )
        cond = self.cond_class(
            cast(
                list[
                    ConditionIdentifier
                    | ConditionItem
                    | ConditionFieldEqualsValueExpression
                    | ConditionValueExpression
                    | None
                ],
                ids,
            )
        )
        return cond.postprocess(detections, parent, source)


@dataclass
class ConditionFieldEqualsValueExpression(ParentChainMixin):
    """Field equals value"""

    field: str
    value: SigmaType
    # dataclasses.field is qualified, because the field attribute above shadows the imported name
    source: SigmaRuleLocation | None = dataclasses.field(default=None, compare=False)


@dataclass
class ConditionValueExpression(ParentChainMixin):
    """Match on value without field"""

    value: SigmaType
    source: SigmaRuleLocation | None = field(default=None, compare=False)


identifier_chars = alphanums + "_-"
identifier = Word(identifier_chars)
identifier.set_parse_action(ConditionIdentifier.from_parsed)

quantifier = Keyword("1") | Keyword("any") | Keyword("all")
identifier_pattern = Word(identifier_chars + "*")  # same characters as identifiers plus wildcard
selector = quantifier + Keyword("of") + identifier_pattern
selector.set_parse_action(ConditionSelector.from_parsed)

operand = selector | identifier
condition = infix_notation(  # type: ignore[no-untyped-call]
    operand,
    [
        # Operators are keywords, not literals: otherwise identifiers starting with an
        # operator name (e.g. "notsel", "notepad") are silently split ("not sel").
        (Keyword("not", ident_chars=identifier_chars), 1, opAssoc.RIGHT, ConditionNOT.from_parsed),
        (Keyword("and", ident_chars=identifier_chars), 2, opAssoc.LEFT, ConditionAND.from_parsed),
        (Keyword("or", ident_chars=identifier_chars), 2, opAssoc.LEFT, ConditionOR.from_parsed),
    ],
)


@lru_cache(maxsize=256)
def _parse_condition_string(
    condition_str: str,
) -> ConditionItem:
    """Parse a condition string using pyparsing, with caching for repeated strings.

    Callers must deep-copy the returned result since postprocessing mutates the parse tree.
    """
    return cast(ConditionItem, condition.parse_string(condition_str, parse_all=True)[0])


def _parse_tree(condition_str: str, source: SigmaRuleLocation | None = None) -> ConditionItem:
    """
    Return the cached parse tree of a condition string, see _parse_condition_string.

    Most pyparsing versions call themselves for each nesting level, so a deeply nested condition
    exceeds the recursion limit of Python before there is a tree whose depth could be checked.
    Raise SigmaConditionError in this case.
    """
    try:
        return _parse_condition_string(condition_str)
    except RecursionError:
        raise SigmaConditionError(
            "Condition is nested too deeply to be parsed", source=source
        ) from None


def condition_depth(
    parsed: object,
    operators: tuple[type[Any], ...] = (ConditionAND, ConditionOR, ConditionNOT),
) -> int:
    """
    Return the largest number of operators on a path from the root of a parse tree to one of its
    leaves. A single identifier or selector has the depth 0. Nodes of the classes in operators
    are counted, their operands are expected in the args attribute. The tree is walked without
    recursion, so it can be nested to any depth.
    """
    deepest = 0
    stack: list[tuple[object, int]] = [(parsed, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, operators):
            deepest = max(deepest, depth + 1)
            stack.extend((arg, depth + 1) for arg in node.args)
    return deepest


@dataclass
class SigmaCondition(ProcessingItemTrackingMixin):
    condition: str
    detections: "SigmaDetections"
    source: SigmaRuleLocation | None = field(default=None, compare=False)

    def _detection_size(self, identifier: str) -> int:
        """Number of condition tree nodes created by one reference to a detection."""
        try:
            detection = self.detections[identifier]
        except KeyError:  # reported as error by postprocessing
            return 0
        size = 0
        stack: list[SigmaDetection | SigmaDetectionItem] = [detection]
        while stack:
            item = stack.pop()
            size += 1
            if hasattr(item, "detection_items"):  # SigmaDetection
                stack.extend(item.detection_items)
            else:  # SigmaDetectionItem: one node per value
                size += len(item.value)
        return size

    def _condition_tree_excess(
        self,
        parsed: ConditionItem,
        detection_sizes: dict[str, int],
        referenced: set[str],
        limit: int,
    ) -> int:
        """
        Number of condition tree nodes that postprocessing of the parse tree creates in addition to
        one reference to each of the referenced detections, which is the baseline of a rule
        without multiple references. The identifiers of the referenced detections are collected in
        referenced. Stops counting after more than limit nodes.
        """

        def reference(identifier: str) -> int:
            if identifier not in detection_sizes:
                detection_sizes[identifier] = self._detection_size(identifier)
            if identifier in referenced:  # multiplies the nodes of the detection
                return detection_sizes[identifier]
            referenced.add(identifier)
            return 0

        excess = 0
        stack: list[object] = [parsed]
        while stack and excess <= limit:
            node = stack.pop()
            if isinstance(node, ConditionIdentifier):
                excess += reference(node.identifier)
            elif isinstance(node, ConditionSelector):
                excess += 1 + sum(
                    reference(identifier.identifier)
                    for identifier in node.resolve_referenced_detections(self.detections)
                )
            elif isinstance(node, ConditionItem):
                excess += 1
                stack.extend(node.args)
        return excess

    def check_condition_tree_size(self, parsed: ConditionItem) -> None:
        """
        Raise an error if postprocessing the conditions of the rule would create more than
        max_condition_nodes (limit of the policy of the rule) condition nodes in addition to
        one reference to each referenced detection. A single reference to a detection, however
        large it is, doesn't count, because only multiple references multiply its nodes.
        """
        from sigma.policy import default_policy

        limit = (self.detections.policy or default_policy).max_condition_nodes
        if limit is None:
            return
        detection_sizes: dict[str, int] = {}
        referenced: set[str] = set()
        # The first condition of a rule accounts all conditions of the rule, every other one only
        # itself, so that parsing all conditions doesn't take quadratic time.
        conditions = getattr(self.detections, "parsed_condition", None) or [self]
        if conditions[0] is not self:
            conditions = [self]
        excess = 0
        for condition in conditions:
            if condition is self:
                tree: ConditionItem | None = parsed
            else:
                try:
                    tree = _parse_tree(condition.condition)
                except (ParseException, SigmaConditionError):
                    tree = None  # the error is reported when this condition is parsed
            if tree is not None:
                excess += self._condition_tree_excess(tree, detection_sizes, referenced, limit)
            if excess > limit:
                raise SigmaConditionError(
                    f"Conditions create more than {limit} condition nodes by referencing "
                    "detections multiple times, reduce the number of references to detections "
                    "with many values",
                    source=self.source,
                )

    def check_condition_depth(self, parsed: ConditionItem) -> None:
        """
        Raise an error if the operators of the parse tree are nested more than max_condition_depth
        (limit of the policy of the rule) levels deep. This must be checked before the tree is
        copied, postprocessed or converted, because these steps call themselves for each level.
        """
        from sigma.policy import default_policy

        limit = (self.detections.policy or default_policy).max_condition_depth
        if limit is not None and condition_depth(parsed) > limit:
            raise SigmaConditionError(
                f"Condition is nested more than {limit} levels deep", source=self.source
            )

    def parse(
        self, postprocess: bool = True
    ) -> ConditionItem | ConditionFieldEqualsValueExpression | ConditionValueExpression | None:
        """
        Parse condition and return parse tree (no postprocessing) or condition tree (postprocessed).

        :param postprocess: Postprocess parse tree into a condition tree, defaults to True
        :type postprocess: bool, optional
        :raises SigmaConditionError: on parse error.
        :return: Parse or condition tree.
        """
        if "|" in self.condition:
            raise SigmaConditionError(
                "The pipe syntax in Sigma conditions has been deprecated and replaced by Sigma correlations. pySigma doesn't supports this syntax."
            )
        try:
            tree = _parse_tree(self.condition, self.source)
            self.check_condition_depth(tree)
            # Use cached parse result, deep-copied since postprocessing mutates the tree
            parsed = copy.deepcopy(tree)
            if postprocess:
                self.check_condition_tree_size(parsed)
                return parsed.postprocess(self.detections, source=self.source)
            else:
                return parsed
        except ParseException as e:
            raise SigmaConditionError(str(e), source=self.source)

    @property
    def parsed(
        self, postprocess: bool = True
    ) -> ConditionItem | ConditionFieldEqualsValueExpression | ConditionValueExpression | None:
        """
        Parse on first access on parsed condition tree.

        The main reason for this behavior is that rule processing occurs after rule-parsing time. Therefore,
        the condition parsing has to be delayed after the processing, as field name or value changes have to be
        reflected. It turned out, that the access time is most appropriate. No caching is done to reflect the current
        state of the rule.
        """
        return self.parse(True)


ConditionType = (
    ConditionOR
    | ConditionAND
    | ConditionNOT
    | ConditionFieldEqualsValueExpression
    | ConditionValueExpression
    | ConditionItem
)
