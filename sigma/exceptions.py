import re
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

if TYPE_CHECKING:
    from sigma.rule import SigmaRuleBase


@dataclass
class SigmaRuleLocation:
    """Describes a Sigma source file and optionally a location inside it."""

    path: Path
    line: int | None = None
    char: int | None = None

    def __post_init__(self) -> None:
        if isinstance(self.path, str):
            self.path = Path(self.path)

    def __str__(self) -> str:
        s = str(self.path.resolve())
        if self.line is not None:
            s += ":" + str(self.line)
            if self.char is not None:
                s += ":" + str(self.char)
        return s


# Control characters except line break and tab, and the characters that change the direction of
# the text that follows them.
_CONTROL_CHARACTERS = re.compile(
    "[\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f\\u2028\\u2029\\u202a-\\u202e\\u2066-\\u2069]"
)


def escape_control_characters(text: str) -> str:
    """
    Replace the control characters of a text with escape sequences like ``\\x1b``, so that the
    text can be shown in a terminal or written to a log. A terminal interprets e.g. the escape
    character as the start of a command that can clear the screen or change what was displayed
    before. Line breaks and tabs are kept.
    """
    return _CONTROL_CHARACTERS.sub(
        lambda match: (
            f"\\x{ord(match.group()):02x}"
            if ord(match.group()) < 0x100
            else f"\\u{ord(match.group()):04x}"
        ),
        text,
    )


class SigmaError(ValueError):
    """Generic Sigma error and super-class of all Sigma exceptions"""

    def __init__(
        self, *args: Any, source: SigmaRuleLocation | None = None, **kwargs: dict[str, Any]
    ) -> None:
        self.source = source
        super().__init__(*args, **kwargs)

    def __str__(self) -> str:
        """
        Return the message with the source of the error. Control characters are escaped, see
        :func:`escape_control_characters`: messages quote text from rules, which must not
        control the terminal or the log that the message is written to.
        """
        if self.source is not None:
            message = super().__str__() + " in " + str(self.source)
        else:
            message = super().__str__()
        return escape_control_characters(message)

    def __eq__(self, other: object) -> bool:
        try:
            return (
                type(self) is type(other)
                and hasattr(other, "source")
                and self.source == other.source
                and hasattr(other, "args")
                and self.args == other.args
            )
        except AttributeError:
            return False


class SigmaValueError(SigmaError):
    """Error in Sigma rule value"""

    pass


class SigmaBackendError(SigmaError):
    """Error in Sigma backend."""

    pass


class SigmaCollectionError(SigmaError):
    """Error in Sigma collection, e.g. unknown action"""

    pass


class SigmaYAMLError(SigmaCollectionError, yaml.YAMLError):
    """
    YAML of a Sigma collection can't be loaded, e.g. because of a syntax error, a duplicate key
    or a key that is not a string. It is also a yaml.YAMLError, as such errors were raised as
    errors of the YAML library before.
    """

    pass


class SigmaConditionError(SigmaError):
    """Error in Sigma rule condition"""

    pass


class SigmaConfigurationError(SigmaError):
    """Error in configuration of a Sigma processing pipeline"""

    pass


class SigmaConversionError(SigmaError):
    """Rule conversion failed."""

    def __init__(
        self,
        rule: "SigmaRuleBase",
        source: SigmaRuleLocation | None = None,
        *args: Any,
        **kwargs: dict[str, Any],
    ) -> None:
        self.rule = rule
        super().__init__(*args, source=source, **kwargs)

    def __str__(self) -> str:
        return super().__str__() + " in rule " + str(self.rule)


class SigmaDetectionError(SigmaError):
    """Error in Sigma rule detection"""

    pass


class SigmaFeatureNotSupportedByBackendError(SigmaError, NotImplementedError):
    """
    Sigma feature is not supported by the backend.

    Backends raise this error if a rule uses a feature that can't be expressed in the target
    query language. As a :class:`SigmaError` it is collected instead of aborting the conversion
    if the backend was instantiated with ``collect_errors=True``. It is also a subclass of
    :class:`NotImplementedError`, which was raised for this purpose by earlier versions, so
    existing code catching :class:`NotImplementedError` continues to work.
    """

    pass


class SigmaModifierError(SigmaError):
    """Error in Sigma rule value modifier"""

    pass


class SigmaPipelineNotAllowedForBackendError(SigmaConfigurationError):
    """One or multiple processing pipelines doesn't matches the given backend."""

    def __init__(
        self,
        spec: str,
        backend: str,
        source: SigmaRuleLocation | None = None,
        *args: list[Any],
        **kwargs: dict[str, Any],
    ):
        self.wrong_pipeline = spec
        self.backend = backend
        super().__init__(*args, source=source, **kwargs)

    def __str__(self) -> str:
        return (
            f"Processing pipelines not allowed for backend '{self.backend}': {self.wrong_pipeline}"
        )


class SigmaPipelineNotFoundError(SigmaError, ValueError):
    """An attempt to resolve a processing pipeline from a specifier failed because it was not
    found."""

    def __init__(
        self,
        spec: str,
        source: SigmaRuleLocation | None = None,
        *args: list[Any],
        **kwargs: dict[str, Any],
    ) -> None:
        self.spec = spec
        super().__init__(*args, source=source, **kwargs)

    def __str__(self) -> str:
        return f"Processing pipeline '{self.spec}' not found"


class SigmaPipelineParsingError(SigmaError):
    """Error in parsing of a Sigma processing pipeline"""

    pass


class SigmaPolicyError(SigmaError):
    """Error related to incompatible Sigma policy usage."""

    pass


class SigmaProcessingItemError(SigmaError):
    """Error in definition or state of processing item."""

    pass


class SigmaPlaceholderError(SigmaValueError):
    """Attempted to convert an unhandled Placeholder into a query"""

    pass


class SigmaPluginNotFoundError(SigmaError):
    """Plugin was not found."""

    pass


class SigmaRegularExpressionError(SigmaValueError):
    """Error in regular expression contained in Sigma rule"""

    pass


class SigmaSecurityError(SigmaError):
    """Security-sensitive operation was attempted without explicit opt-in."""

    pass


class SigmaTransformationError(SigmaError):
    """Error while transformation. Can be raised intentionally by FailureTransformation."""

    pass


class SigmaTypeError(SigmaModifierError):
    """Sigma modifier not applicable on value type"""

    pass


class SigmaValidatorConfigurationParsingError(SigmaError):
    """Error in parsing of a Sigma validation configuration file."""

    pass


# Meta Rule Correlation Error


class SigmaCorrelationRuleError(SigmaValueError):
    """Error in Sigma correlation rule."""

    pass


class SigmaCorrelationConditionError(SigmaCorrelationRuleError):
    """Error in Sigma correlation condition."""

    pass


class SigmaCorrelationTypeError(SigmaCorrelationRuleError):
    """Wrong Sigma correlation type."""

    pass


class SigmaTimespanError(SigmaCorrelationRuleError):
    """Raised when the timespan for calculating sigma is invalid."""

    pass


class SigmaRuleNotFoundError(SigmaCorrelationRuleError):
    """Sigma rule not found."""

    pass


class SigmaAmbiguousRuleReferenceError(SigmaRuleNotFoundError):
    """
    Several different Sigma rules of a collection have the identifier or name that was looked up
    or referenced, so that it doesn't identify one rule.
    """

    pass


# Meta Filter Error


class SigmaFilterError(SigmaValueError):
    """Error in Sigma rule filter"""

    pass


class SigmaFilterConditionError(SigmaFilterError):
    """Error in Sigma rule filter condition"""

    pass


class SigmaFilterRuleReferenceError(SigmaFilterError):
    """Error in Sigma rule filter condition"""

    pass


# Rule Fields error


class SigmaAuthorError(SigmaError):
    """Error in Sigma rule author"""

    pass


class SigmaDateError(SigmaError):
    """Error in Sigma rule date"""

    pass


class SigmaPipelineConditionError(SigmaConfigurationError):
    """Error in Sigma pipeline condition"""

    def __init__(
        self,
        error: str,
        expression: str | None = None,
        location: int | None = None,
        *args: Any,
        source: SigmaRuleLocation | None = None,
        **kwargs: dict[str, Any],
    ):
        self.expression = expression
        self.location = location
        super().__init__(error, *args, source=source, **kwargs)

    def __str__(self) -> str:
        location_info = f" at location {self.location}" if self.location is not None else ""
        expression_info = f" in expression '{self.expression}'" if self.expression else ""
        return f"{super().__str__()}{expression_info}{location_info}"


class SigmaDescriptionError(SigmaError):
    """Error in Sigma rule description"""

    pass


class SigmaFalsePositivesError(SigmaError):
    """Error in Sigma rule falsepositives field"""

    pass


class SigmaFieldsError(SigmaError):
    """Error in Sigma rule fields field"""

    pass


class SigmaIdentifierError(SigmaError):
    """Error in Sigma rule identifier"""

    pass


class SigmaTaxonomyError(SigmaError):
    """Error in Sigma rule identifier"""

    pass


class SigmaLevelError(SigmaError):
    """Error in Sigma rule level"""

    pass


class SigmaLicenseError(SigmaError):
    """Error in Sigma rule license"""

    pass


class SigmaLogsourceError(SigmaError):
    """Error in Sigma rule logsource"""

    pass


class SigmaModifiedError(SigmaError):
    """Error in Sigma rule modified field"""

    pass


class SigmaNameError(SigmaError):
    """Error in Sigma rule name"""

    pass


class SigmaReferencesError(SigmaError):
    """Error in Sigma rule references"""

    pass


class SigmaRelatedError(SigmaError):
    """Error in Sigma rule related field"""

    pass


class SigmaScopeError(SigmaError):
    """Error in Sigma rule scope"""

    pass


class SigmaStatusError(SigmaError):
    """Error in Sigma rule status"""

    pass


class SigmaTitleError(SigmaError):
    """Error in Sigma rule title"""

    pass


class SigmaTagError(SigmaError):
    """Error in Sigma rule tag"""

    pass


@dataclass
class ExceptionOnUsage:
    """Raise an exception when the class is used."""

    exception: Exception

    def __getattribute__(self, item: str) -> Any:
        deprecation_message: str = (
            f"{type(self).__name__} is deprecated and will be removed in a future release."
        )
        warnings.warn(deprecation_message, DeprecationWarning)
        raise object.__getattribute__(self, "exception")
