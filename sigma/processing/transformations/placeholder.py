from abc import abstractmethod
import re
from typing import (
    ClassVar,
    Iterable,
    Optional,
    Union,
    Iterator,
)
from dataclasses import dataclass, field
from sigma.processing.transformations.base import StringValueTransformation, ValueTransformation
from sigma.exceptions import (
    SigmaValueError,
    SigmaConfigurationError,
)
from sigma.types import (
    Placeholder,
    SigmaExpansion,
    SigmaString,
    SigmaType,
    SigmaRegularExpression,
    SpecialChars,
    SigmaQueryExpression,
)


@dataclass
class PlaceholderIncludeExcludeMixin:
    include: list[str] | None = field(default=None)
    exclude: list[str] | None = field(default=None)

    def check_exclusivity(self) -> None:
        if self.include is not None and self.exclude is not None:
            raise SigmaConfigurationError(
                "Placeholder transformation include and exclude lists can only be used exclusively!"
            )

    def is_handled_placeholder(self, p: Placeholder) -> bool:
        return (
            (self.include is None and self.exclude is None)
            or (self.include is not None and p.name in self.include)
            or (self.exclude is not None and p.name not in self.exclude)
        )


@dataclass
class BasePlaceholderTransformation(ValueTransformation, PlaceholderIncludeExcludeMixin):
    """
    Placeholder base transformation. The parameters include and exclude can contain variable names that
    are handled by this transformation. Unhandled placeholders are left as they are and must be handled by
    later transformations.
    """

    skip_base64offset: ClassVar[bool] = True

    def __post_init__(self) -> None:
        self.check_exclusivity()
        return super().__post_init__()

    def apply_value(
        self, field: str | None, val: SigmaType
    ) -> (
        None
        | SigmaString
        | Iterable[SigmaString]
        | SigmaRegularExpression
        | Iterable[SigmaRegularExpression]
        | SigmaExpansion
        | list[SigmaType]
    ):
        if isinstance(val, SigmaExpansion):
            return self.apply_value_to_expansion(field, val)
        if isinstance(val, (SigmaString, SigmaRegularExpression)) and val.contains_placeholder(
            self.include, self.exclude
        ):
            return val.replace_placeholders(
                self.placeholder_replacements_base,
                policy=None if self._pipeline is None else self._pipeline.resolve_policy(),
            )
        else:
            return None

    def placeholder_replacements_base(
        self, p: Placeholder
    ) -> Iterator[str | SpecialChars | Placeholder | SigmaString]:
        """
        Base placeholder replacement callback. Calls real callback if placeholder is included or not excluded,
        else it passes the placeholder back to caller.
        """
        if self.is_handled_placeholder(p):
            yield from self.placeholder_replacements(p)
        else:
            yield p

    @abstractmethod
    def placeholder_replacements(
        self, p: Placeholder
    ) -> Iterable[str | SpecialChars | Placeholder | SigmaString]:
        """
        Placeholder replacement callback used by SigmaString.replace_placeholders(). This must return one
        of the following object types:

        * Plain strings
        * SpecialChars instances for insertion of wildcards
        * Placeholder instances, it may even return the same placeholder. These must be handled by following processing
          pipeline items or the backend or the conversion will fail.
        * SigmaString instances, these are used to replace the placeholder with a SigmaString that
          may contain plain strings, placeholders and special characters.
        """


@dataclass
class WildcardPlaceholderTransformation(BasePlaceholderTransformation):
    """
    Replaces placeholders with wildcards. This transformation is useful if remaining placeholders should
    be replaced with something meaningful to make conversion of rules possible without defining the
    placeholders content.
    """

    def placeholder_replacements(self, p: Placeholder) -> Iterable[SpecialChars]:
        return [SpecialChars.WILDCARD_MULTI]


@dataclass
class ValueListPlaceholderTransformation(BasePlaceholderTransformation):
    """
    Replaces placeholders with values contained in variables defined in the configuration.

    The variables that a backend sets itself (``backend``, ``output_format`` and the backend
    options as ``backend_<option>``) are only used as replacement if they are named in the
    include parameter. Backend options can contain values like credentials or internal names,
    and without this restriction a rule could read them by using the respective placeholder.
    """

    backend_variables: ClassVar[frozenset[str]] = frozenset({"backend", "output_format"})
    backend_variable_prefix: ClassVar[str] = "backend_"

    def is_backend_variable(self, name: str) -> bool:
        """Check if a variable with this name is set by the backend and not by a pipeline."""
        return name in self.backend_variables or name.startswith(self.backend_variable_prefix)

    def placeholder_replacements(self, p: Placeholder) -> Iterable[SigmaString]:
        if self.is_backend_variable(p.name) and p.name not in (self.include or ()):
            raise SigmaValueError(
                f"Placeholder '{ p.name }' refers to a variable that is set by the backend. It is "
                "only replaced if the placeholder transformation names it in the include "
                "parameter."
            )

        try:
            if self._pipeline is None:
                raise SigmaValueError("No pipeline available for placeholder replacement.")
            values = self._pipeline.vars[p.name]
        except KeyError:
            raise SigmaValueError(f"Placeholder replacement variable '{ p.name }' doesn't exists.")

        if not isinstance(values, list):
            values = [values]

        if {isinstance(item, (str, int, float)) for item in values} != {True}:
            raise SigmaValueError(
                f"Replacement variable '{ p.name }' contains value which is not a string or number."
            )

        return [SigmaString(str(v)) for v in values]


@dataclass
class QueryExpressionPlaceholderTransformation(
    StringValueTransformation, PlaceholderIncludeExcludeMixin
):
    """
    Replaces a placeholder with a plain query containing the placeholder or an identifier
    mapped from the placeholder name. The main purpose is the generation of arbitrary
    list lookup expressions which are passed to the resulting query.

    Parameters:
    * expression: string that contains query expression with {field} and {id} placeholder
    where placeholder identifier or a mapped identifier is inserted.
    * mapping: Mapping between placeholders and identifiers that should be used in the expression.
    If no mapping is provided the placeholder name is used. In this case the placeholder name is
    inserted into the expression unchanged and must therefore only consist of letters, digits, '_',
    '.' and '-', otherwise a SigmaValueError is raised.
    """

    expression: str = ""
    mapping: dict[str, str] = field(default_factory=dict)
    unmapped_name_pattern: ClassVar[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_.\-]+")

    def __post_init__(self) -> None:
        self.check_exclusivity()
        return super().__post_init__()

    def apply_string_value(self, field: str | None, val: SigmaString) -> SigmaType | None:
        if val.contains_placeholder():
            if len(val.s) == 1 and isinstance(
                val.s[0], Placeholder
            ):  # Sigma string must only contain placeholder, nothing else.
                p = val.s[0]
                if self.is_handled_placeholder(p):
                    mapped_id = self.mapping.get(p.name)
                    if mapped_id:  # Identifier is taken from the pipeline configuration as given.
                        return SigmaQueryExpression(self.expression, mapped_id)
                    if not self.unmapped_name_pattern.fullmatch(p.name):
                        raise SigmaValueError(
                            f"Placeholder name '{p.name}' contains characters that are not allowed "
                            "in query expressions without a mapping (allowed: letters, digits, "
                            "'_', '.', '-'). Use a mapping to provide an identifier for this "
                            "placeholder."
                        )
                    return SigmaQueryExpression(self.expression, p.name)
            else:  # SigmaString contains placeholder as well as other parts
                raise SigmaValueError(
                    "Placeholder query expression transformation only allows placeholder-only strings."
                )
        return None
