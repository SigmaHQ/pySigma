from typing import (
    Any,
    Optional,
    Union,
)
from dataclasses import dataclass, field
from sigma.correlations import SigmaCorrelationRule
from sigma.processing.transformations.base import (
    PreprocessingTransformation,
)
from sigma.rule import SigmaLogSource, SigmaRule


@dataclass
class ChangeLogsourceTransformation(PreprocessingTransformation):
    """Replace log source as defined in transformation parameters."""

    category: str | None = field(default=None)
    product: str | None = field(default=None)
    service: str | None = field(default=None)

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        super().apply(rule)
        if isinstance(rule, SigmaRule):
            current_logsource = rule.logsource
            logsource = SigmaLogSource(
                category=self.category or current_logsource.category or None,
                product=self.product or current_logsource.product or None,
                service=self.service or current_logsource.service or None,
            )
            rule.logsource = logsource


@dataclass
class SetCustomAttributeTransformation(PreprocessingTransformation):
    """
    Sets an arbitrary custom attribute on a rule, that can be used by a backend during processing.
    """

    attribute: str
    value: Any

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        super().apply(rule)
        rule.custom_attributes[self.attribute] = self.value
