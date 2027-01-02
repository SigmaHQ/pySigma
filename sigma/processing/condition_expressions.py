from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    ClassVar,
    Iterable,
    Optional,
    Union,
    cast,
    TYPE_CHECKING,
)

from pyparsing import (
    ParseException,
    Word,
    alphanums,
    infix_notation,
    opAssoc,
    ParseResults,
)

from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaError, SigmaPipelineConditionError
from sigma.processing.conditions import ProcessingCondition
from sigma.processing.conditions.base import (
    DetectionItemProcessingCondition,
    FieldNameProcessingCondition,
    RuleProcessingCondition,
)
from sigma.rule import SigmaDetectionItem, SigmaRule

if TYPE_CHECKING:
    from sigma.processing.pipeline import ProcessingPipeline


@dataclass
class ConditionExpression(ABC):
    """
    Class to store the condition expression.
    """

    location: int
    pipeline: "ProcessingPipeline" | None = field(init=False, repr=False, default=None)
    expression: str = field(init=False, repr=False, compare=False, default="")

    @classmethod
    @abstractmethod
    def from_parsed(cls, s: str, l: int, t: ParseResults | list[Any]) -> "ConditionExpression":
        """Create condition object from parse result"""
        pass

    @abstractmethod
    def resolve(self, conditions: dict[str, ProcessingCondition]) -> set[str]:
        """
        Resolve identifiers contained in the condition expression.

        :param conditions: Processing condition objects defined for condition expression.
        :return: Set of resolved identifiers.
        """
        pass

    @abstractmethod
    def match(self, item: SigmaRule | SigmaCorrelationRule | SigmaDetectionItem) -> bool:
        """
        Check if the condition expression matches the rule or detection item.

        :param rule: Sigma rule or correlation rule.
        :return: True if the condition expression matches the rule, False otherwise.
        """

    @abstractmethod
    def match_detection_item(self, detection_item: SigmaDetectionItem) -> bool:
        """
        Check if the condition expression matches the detection item.

        :param detection_item: Sigma detection item.
        :return: True if the condition expression matches the detection item, False otherwise.
        """

    @abstractmethod
    def match_field_name(self, field_name: str | None) -> bool:
        """
        Check if the condition expression matches the field name.

        :param field_name: Field name.
        :return: True if the condition expression matches the field name, False otherwise.
        """

    def set_expression(self, expression: str) -> None:
        self.expression = expression

    def set_pipeline(self, pipeline: "ProcessingPipeline") -> None:
        """
        Set the pipeline object for the condition expression.

        :param pipeline: Sigma pipeline object.
        """
        if self.pipeline is None:
            self.pipeline = pipeline
        else:
            raise SigmaError("Pipeline already set for condition expression.")


@dataclass
class ConditionIdentifier(ConditionExpression):
    """
    Class to store the condition identifier.
    """

    identifier: str
    _condition: ProcessingCondition = field(
        init=False, repr=False, default_factory=ProcessingCondition, compare=False
    )
    """
    The identifier of the condition.
    """

    @classmethod
    def from_parsed(cls, s: str, l: int, t: ParseResults | list[Any]) -> "ConditionIdentifier":
        expr = cls(l, t[0])
        expr.set_expression(s)
        return expr

    def resolve(self, conditions: dict[str, ProcessingCondition]) -> set[str]:
        """
        Resolve identifiers contained in the condition expression.

        :param conditions: Processing condition objects defined for condition expression.
        """
        try:
            self._condition = conditions[self.identifier]
            return {self.identifier}
        except KeyError:
            raise SigmaPipelineConditionError(
                f"Condition identifier '{self.identifier}' not found.",
                self.expression,
                self.location,
            )

    def match(self, item: SigmaRule | SigmaCorrelationRule | SigmaDetectionItem) -> bool:
        if isinstance(self._condition, RuleProcessingCondition) and isinstance(
            item, (SigmaRule, SigmaCorrelationRule)
        ):
            return self._condition.match(item)
        elif isinstance(self._condition, DetectionItemProcessingCondition) and isinstance(
            item, SigmaDetectionItem
        ):
            return self._condition.match(item)
        else:
            raise SigmaPipelineConditionError(
                f"Condition identifier '{self.identifier}' type {type(self._condition).__name__} does not match to the item type {type(item).__name__}.",
                self.expression,
                self.location,
            )

    def match_detection_item(self, detection_item: SigmaDetectionItem) -> bool:
        if not isinstance(self._condition, FieldNameProcessingCondition):
            raise SigmaPipelineConditionError(
                f"Condition identifier '{self.identifier}' type {type(self._condition).__name__} does not match to the item type {type(detection_item).__name__}.",
                self.expression,
                self.location,
            )
        return self._condition.match_detection_item(detection_item)

    def match_field_name(self, field_name: str | None) -> bool:
        if not isinstance(self._condition, FieldNameProcessingCondition):
            raise SigmaPipelineConditionError(
                f"Condition identifier '{self.identifier}' type {type(self._condition).__name__} does not match to the item type {type(field_name).__name__}.",
                self.expression,
                self.location,
            )
        return self._condition.match_field_name(field_name)


@dataclass
class BinaryConditionOp(ConditionExpression):
    """
    Base class for logic condition operators.
    """

    left: ConditionExpression
    right: ConditionExpression
    _function: ClassVar[Callable[[Iterable[bool]], bool]]  # any or all

    @classmethod
    def from_parsed(cls, s: str, l: int, t: ParseResults | list[Any]) -> "BinaryConditionOp":
        operands = t[0][0::2]  # extract operands, skipping operators
        # In newer pyparsing l points to the operator token, not the expression start;
        # use the leftmost operand's own location instead.
        start = operands[0].location
        # Build left-associative binary tree: A op B op C -> cls(cls(A, B), C)
        result = cls(start, operands[0], operands[1])
        result.set_expression(s)
        for operand in operands[2:]:
            result = cls(start, result, operand)
            result.set_expression(s)
        return result

    def resolve(self, conditions: dict[str, ProcessingCondition]) -> set[str]:
        """
        Resolve identifiers contained in the condition expression.

        :param conditions: Processing condition objects defined for condition expression.
        """
        return self.left.resolve(conditions).union(self.right.resolve(conditions))

    def match(self, item: SigmaRule | SigmaCorrelationRule | SigmaDetectionItem) -> bool:
        return self.__class__._function([self.left.match(item), self.right.match(item)])

    def match_detection_item(self, detection_item: SigmaDetectionItem) -> bool:
        return self.__class__._function(
            [
                self.left.match_detection_item(detection_item),
                self.right.match_detection_item(detection_item),
            ]
        )

    def match_field_name(self, field_name: str | None) -> bool:
        return self.__class__._function(
            [self.left.match_field_name(field_name), self.right.match_field_name(field_name)]
        )


@dataclass
class ConditionAND(BinaryConditionOp):
    """
    Class to store the AND condition operator.
    """

    _function: ClassVar[Callable[[Iterable[bool]], bool]] = all


@dataclass
class ConditionOR(BinaryConditionOp):
    """
    Class to store the OR condition operator.
    """

    _function: ClassVar[Callable[[Iterable[bool]], bool]] = any


@dataclass
class ConditionNOT(ConditionExpression):
    """
    Class to store the NOT condition operator.
    """

    condition: ConditionExpression

    @classmethod
    def from_parsed(cls, s: str, l: int, t: ParseResults | list[Any]) -> "ConditionNOT":
        expr = cls(l, t[0][1])
        expr.set_expression(s)
        return expr

    def resolve(self, conditions: dict[str, ProcessingCondition]) -> set[str]:
        """
        Resolve identifiers contained in the condition expression.

        :param conditions: Processing condition objects defined for condition expression.
        """
        return self.condition.resolve(conditions)

    def match(self, item: SigmaRule | SigmaCorrelationRule | SigmaDetectionItem) -> bool:
        return not self.condition.match(item)

    def match_detection_item(self, detection_item: SigmaDetectionItem) -> bool:
        return not self.condition.match_detection_item(detection_item)

    def match_field_name(self, field_name: str | None) -> bool:
        return not self.condition.match_field_name(field_name)


# Resolving and matching a condition expression calls itself for each level of the expression
# tree, where a chain of operators like "a and b and c" adds one level per operator. Deeper
# expressions are rejected when they are parsed instead of failing with a RecursionError later.
MAX_CONDITION_EXPRESSION_DEPTH = 200


def _check_expression_depth(expression: ConditionExpression, source: str) -> None:
    """Raise SigmaPipelineConditionError if the expression tree is too deep."""
    stack: list[tuple[ConditionExpression, int]] = [(expression, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_CONDITION_EXPRESSION_DEPTH:
            raise SigmaPipelineConditionError(
                "Condition expression is nested too deeply or chains too many operators "
                f"(more than {MAX_CONDITION_EXPRESSION_DEPTH} levels)",
                source if len(source) <= 100 else source[:100] + "...",
            )
        if isinstance(node, BinaryConditionOp):
            stack.append((node.left, depth + 1))
            stack.append((node.right, depth + 1))
        elif isinstance(node, ConditionNOT):
            stack.append((node.condition, depth + 1))


def parse_condition_expression(
    condition_expression: str,
) -> ConditionExpression:
    if not isinstance(condition_expression, str):
        raise SigmaPipelineConditionError(
            "Condition expression must be a string, not " + type(condition_expression).__name__
        )
    identifier = Word(alphanums + "_-")
    identifier.set_parse_action(ConditionIdentifier.from_parsed)
    condition_parser = infix_notation(  # type: ignore[no-untyped-call]
        identifier,
        [
            ("not", 1, opAssoc.RIGHT, ConditionNOT.from_parsed),
            ("and", 2, opAssoc.LEFT, ConditionAND.from_parsed),
            ("or", 2, opAssoc.LEFT, ConditionOR.from_parsed),
        ],
    )
    try:
        parsed = condition_parser.parseString(condition_expression, parse_all=True)[0]
    except ParseException as e:
        raise SigmaPipelineConditionError(
            f"Error parsing condition expression: {e.msg}",
            condition_expression,
            e.column,
        )
    except RecursionError:  # the parser calls itself for each nesting level
        raise SigmaPipelineConditionError(
            "Condition expression is nested too deeply to be parsed"
        ) from None
    _check_expression_depth(cast(ConditionExpression, parsed), condition_expression)
    return cast(ConditionExpression, parsed)
