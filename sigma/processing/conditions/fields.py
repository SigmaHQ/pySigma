from dataclasses import dataclass, field

from sigma.processing.conditions.base import FieldNameProcessingCondition
from typing import Literal
from sigma.policy.regex_engine import RegexEngine, RegexPattern
from sigma.rule import SigmaDetectionItem
from sigma.exceptions import SigmaConfigurationError


@dataclass
class IncludeFieldCondition(FieldNameProcessingCondition):
    """
    Matches on field name if it is contained in fields list. The parameter 'mode' determines if field names are matched as
    plain string ("plain") or regular expressions ("re").
    """

    fields: list[str]
    mode: Literal["plain", "re"] = field(default="plain")
    patterns: list[RegexPattern] = field(init=False, repr=False, default_factory=list)
    _patterns_engine: RegexEngine | None = field(
        init=False, repr=False, compare=False, default=None
    )

    def __post_init__(self) -> None:
        if self.mode == "plain":
            pass
        elif self.mode == "re":
            self._compile_patterns(self.resolve_regex_engine())
        else:
            raise SigmaConfigurationError(
                f"Invalid field name matching mode '{self.mode}', supported types are 'plain' or 're'."
            )

    def _compile_patterns(self, engine: RegexEngine) -> None:
        """Compile the field name patterns with the given regex engine."""
        compiled = []
        for field_pattern in self.fields:
            try:
                compiled.append(engine.compile(field_pattern))
            except engine.error as e:
                raise SigmaConfigurationError(
                    f"Regular expression '{field_pattern}' in field name condition is invalid: {e}"
                ) from e
        self.patterns = compiled
        self._patterns_engine = engine

    def _effective_patterns(self) -> list[RegexPattern]:
        """
        Return the field name patterns compiled with the currently effective regex engine. The
        patterns are compiled again if the engine changed since they were compiled, e.g. because
        the condition was attached to a processing pipeline with its own policy.
        """
        engine = self.resolve_regex_engine()
        if self._patterns_engine != engine:
            self._compile_patterns(engine)
        return self.patterns

    def match_field_name(
        self,
        field: str | None,
    ) -> bool:
        if field is None:
            return False
        elif self.mode == "plain":
            return field in self.fields
        else:  # regular expression matching
            patterns = self._effective_patterns()
            for pattern in patterns:
                self.charge_regex_work(pattern, field)
            try:
                return any((pattern.match(field) for pattern in patterns))
            except Exception as e:
                msg = f" (while processing field '{field}'"
                if len(e.args) > 1:
                    e.args = (e.args[0] + msg,) + e.args[1:]
                else:
                    e.args = (e.args[0] + msg,)
                raise


@dataclass
class ExcludeFieldCondition(IncludeFieldCondition):
    """Matches on field name if it is not contained in fields list."""

    def match_field_name(
        self,
        field: str | None,
    ) -> bool:
        return not super().match_field_name(field)
