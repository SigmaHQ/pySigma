"""External data source placeholder transformations.

These transformations replace Sigma placeholders with values fetched from external sources
such as local files, HTTP endpoints, or command output.

Security note: Because these transformations access external sources, they are **disabled by
default** and must be explicitly enabled by using a
:class:`~sigma.policy.SigmaPolicy` with ``allow_external_sources=True`` when loading a
:class:`~sigma.processing.pipeline.ProcessingPipeline` or by setting the
environment variable ``PYSIGMA_ALLOW_EXTERNAL_SOURCES=1``. Both enable all kinds of external
sources, including the execution of commands. The policy settings ``allow_file_sources``,
``allow_http_sources`` and ``allow_command_sources`` enable only one kind of source.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import subprocess
from abc import abstractmethod
from dataclasses import dataclass, field
from typing import Any, ClassVar, Iterable

import yaml

from sigma.exceptions import SigmaConfigurationError, SigmaSecurityError, SigmaValueError
from sigma.policy.regex_engine import RegexEngine, RegexPattern
from sigma.processing.transformations.placeholder import BasePlaceholderTransformation
from sigma.rule.base import check_alias_expansion
from sigma.types import Placeholder, SigmaString
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sigma.policy import SigmaPolicy

PYSIGMA_ALLOW_EXTERNAL_SOURCES_ENV = "PYSIGMA_ALLOW_EXTERNAL_SOURCES"

# Default cap on the amount of data accepted from an external source (10 MiB).

# Data formats understood by the external source parsers.
SUPPORTED_FORMATS = ("plaintext", "csv", "json", "yaml")


def _decode_http_body(content: bytes, charset: str | None) -> str:
    """Decode an HTTP response body with the declared *charset*.

    If there is none or it is unknown, the body is decoded as UTF-8, or as ISO-8859-1 if it isn't
    valid UTF-8.
    """
    if charset is not None:
        try:
            return content.decode(charset, errors="replace")
        except LookupError:  # unknown charset
            pass
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return content.decode("iso-8859-1")


@dataclass
class ExternalSourceBaseTransformation(BasePlaceholderTransformation):
    """Base class for placeholder transformations that fetch replacement values from
    an external source (file, HTTP, command).

    **Supported formats** (controlled by the *format* parameter):

    * ``"plaintext"`` — one value per line.
    * ``"csv"`` — CSV data; *csv_column* selects the column (column header
      name **or** 0-based integer index); *csv_has_header* (default ``True``)
      controls whether the first row is treated as a header.
    * ``"json"`` — JSON data; *jq_expression* selects the value(s).
    * ``"yaml"`` — YAML data; *jq_expression* selects the value(s).

    An optional *filter* regex is applied to every extracted value after parsing,
    regardless of format; only values that match (via :func:`re.search`) are kept.
    Values that do not match are silently dropped.  An invalid regex pattern raises
    :class:`~sigma.exceptions.SigmaConfigurationError` at pipeline-load time.

    Files are read as UTF-8. HTTP responses are decoded with the charset declared in the
    ``Content-Type`` header; without a known one, UTF-8 is tried first, then ISO-8859-1. A
    leading byte order mark is removed.

    For CSV data with a header, *csv_filters* maps column names to regexes that
    must all match their respective cells before *csv_column* is extracted.
    These row filters use the policy's regex engine and can be combined with *filter*.

    **Security**: external-source transformations are disabled by default.
    Enable them by setting ``allow_external_sources=True`` in the
    :class:`~sigma.policy.SigmaPolicy` used for the pipeline or by setting the environment
    variable ``PYSIGMA_ALLOW_EXTERNAL_SOURCES=1``. Both enable all kinds of external sources.
    To enable only one kind, set ``allow_file_sources``, ``allow_http_sources`` or
    ``allow_command_sources`` in the policy instead.

    A pipeline that is allowed to use an external source must be trusted with the data it can
    reach: a jq expression can read the environment variables of the process (``env``,
    ``$ENV``) and its run time is not limited.
    """

    #: Kind of the external source. It selects the policy setting ``allow_<kind>_sources`` that
    #: enables the transformation in addition to ``allow_external_sources``.
    source_kind: ClassVar[str | None] = None

    format: str = "plaintext"
    filter: str | None = None
    csv_column: str | int | None = None
    csv_has_header: bool = True
    csv_filters: dict[str, str] | None = field(default=None, kw_only=True)
    jq_expression: str | None = None
    policy: "SigmaPolicy | None" = None

    _values_cache: list[str] | None = field(init=False, default=None, repr=False, compare=False)
    _filter_pattern: RegexPattern | None = field(
        init=False, default=None, repr=False, compare=False
    )
    _csv_filter_patterns: dict[str, RegexPattern] = field(
        init=False, default_factory=dict, repr=False, compare=False
    )
    _csv_filter_engine: RegexEngine | None = field(
        init=False, default=None, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        if self.format not in SUPPORTED_FORMATS:
            raise SigmaConfigurationError(
                f"Unknown external source format '{self.format}'. "
                f"Supported formats: {', '.join(SUPPORTED_FORMATS)}."
            )
        if self.filter is not None:
            engine = self.resolve_regex_engine()
            try:
                self._filter_pattern = engine.compile(self.filter)
            except engine.error as e:
                raise SigmaConfigurationError(f"Invalid regex in 'filter': {e}") from e
        if self.csv_filters is not None and (
            not isinstance(self.csv_filters, dict)
            or not all(
                isinstance(column, str) and isinstance(pattern, str)
                for column, pattern in self.csv_filters.items()
            )
        ):
            raise SigmaConfigurationError("'csv_filters' must be a mapping of strings to strings")
        if self.csv_filters:
            if self.format != "csv" or not self.csv_has_header:
                raise SigmaConfigurationError(
                    "'csv_filters' requires format='csv' and a header row (csv_has_header=True)"
                )
            self._compile_csv_filters()
        super().__post_init__()

    def _compile_csv_filters(self) -> None:
        if not self.csv_filters:
            return
        engine = self.resolve_regex_engine()
        if self._csv_filter_engine is engine:
            return
        patterns: dict[str, RegexPattern] = {}
        for column, pattern in self.csv_filters.items():
            try:
                patterns[column] = engine.compile(pattern)
            except engine.error as e:
                raise SigmaConfigurationError(
                    f"Invalid regex in 'csv_filters' for column '{column}': {e}"
                ) from e
        self._csv_filter_patterns = patterns
        self._csv_filter_engine = engine
        self._values_cache = None

    def _effective_policy(self) -> "SigmaPolicy":
        """Policy of this transformation, else the one of the pipeline or the global default."""
        from sigma.policy import default_policy

        if self.policy is not None:
            return self.policy
        return default_policy if self._pipeline is None else self._pipeline.resolve_policy()

    def _external_sources_allowed(self) -> bool:
        """Return *True* if external data sources are permitted."""
        if self.policy is not None and (
            self.policy.allow_external_sources
            or (
                self.source_kind is not None
                and getattr(self.policy, f"allow_{self.source_kind}_sources", False) is True
            )
        ):
            return True
        return os.environ.get(PYSIGMA_ALLOW_EXTERNAL_SOURCES_ENV, "").lower() in (
            "1",
            "true",
        )

    @abstractmethod
    def _fetch_data(self) -> str:
        """Fetch raw text data from the external source.

        Subclasses **must** override this method.
        """

    def _get_values(self) -> list[str]:
        """Return the list of replacement values, fetching and caching them if necessary.

        Raises :class:`~sigma.exceptions.SigmaSecurityError` when external
        data sources are not enabled.
        """
        self._compile_csv_filters()
        if self._values_cache is not None:
            return self._values_cache

        if not self._external_sources_allowed():
            raise SigmaSecurityError(
                "External data source transformations are disabled by default for security "
                "reasons. Enable them by setting allow_external_sources=True"
                + ("" if self.source_kind is None else f" or allow_{self.source_kind}_sources=True")
                + " in the SigmaPolicy used for the pipeline or by setting the environment "
                f"variable {PYSIGMA_ALLOW_EXTERNAL_SOURCES_ENV}=1."
            )

        data = self._fetch_data().removeprefix("\ufeff")  # byte order mark
        values = self._parse_data(data)
        if self._filter_pattern is not None:
            values = [v for v in values if self._filter_pattern.search(v)]
        self._values_cache = values
        return self._values_cache

    def _parse_data(self, data: str) -> list[str]:
        """Dispatch to the appropriate format parser."""
        if self.format == "plaintext":
            return self._parse_plaintext(data)
        elif self.format == "csv":
            return self._parse_csv(data)
        elif self.format == "json":
            return self._parse_json(data)
        elif self.format == "yaml":
            return self._parse_yaml_data(data)
        else:
            raise SigmaConfigurationError(
                f"Unknown external source format '{self.format}'. "
                f"Supported formats: {', '.join(SUPPORTED_FORMATS)}."
            )

    def _parse_plaintext(self, data: str) -> list[str]:
        return [line for line in (line.strip() for line in data.splitlines()) if line]

    def _parse_csv(self, data: str) -> list[str]:
        if self.csv_column is None:
            raise SigmaConfigurationError("'csv_column' must be specified when format is 'csv'")
        if self._csv_filter_patterns:
            self._compile_csv_filters()
            return self._parse_filtered_csv(data, self.csv_column)

        values: list[str] = []

        if isinstance(self.csv_column, str):
            if not self.csv_has_header:
                raise SigmaConfigurationError(
                    "CSV column referenced by name requires a header row (csv_has_header=True)"
                )
            reader_dict = csv.DictReader(io.StringIO(data))
            for row in reader_dict:
                if self.csv_column not in row:
                    raise SigmaConfigurationError(
                        f"CSV column '{self.csv_column}' not found in data"
                    )
                val = row[self.csv_column]
                if val is not None:
                    values.append(val)
        else:
            col_idx = self.csv_column
            rows = iter(csv.reader(io.StringIO(data)))
            if self.csv_has_header:
                next(rows, None)  # discard header row for consistency with name-based mode
            for csv_row in rows:
                if col_idx < len(csv_row):
                    values.append(csv_row[col_idx])

        return values

    def _parse_filtered_csv(self, data: str, column: str | int) -> list[str]:
        rows = csv.reader(io.StringIO(data))
        header = next(rows, None)
        if header is None:
            return []
        column_indexes = {name: index for index, name in enumerate(header)}
        try:
            filters = [
                (column_indexes[name], pattern)
                for name, pattern in self._csv_filter_patterns.items()
            ]
            output_index = column_indexes[column] if isinstance(column, str) else column
        except KeyError as e:
            raise SigmaConfigurationError(f"CSV column '{e.args[0]}' not found in data") from e

        values: list[str] = []
        for row in rows:
            if -len(row) <= output_index < len(row) and all(
                index < len(row) and pattern.search(row[index]) for index, pattern in filters
            ):
                values.append(row[output_index])
        return values

    def _parse_json(self, data: str) -> list[str]:
        import jq  # type: ignore[import-not-found]

        if self.jq_expression is None:
            raise SigmaConfigurationError("'jq_expression' must be specified when format is 'json'")
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError as e:
            raise SigmaValueError(f"Failed to parse JSON data: {e}") from e
        try:
            result = jq.all(self.jq_expression, parsed)
        except ValueError as e:
            raise SigmaConfigurationError(f"Invalid jq expression: {e}") from e
        return self._jq_results_to_values(result)

    def _parse_yaml_data(self, data: str) -> list[str]:
        import jq

        if self.jq_expression is None:
            raise SigmaConfigurationError("'jq_expression' must be specified when format is 'yaml'")
        try:
            parsed = yaml.safe_load(data)
        except yaml.YAMLError as e:
            raise SigmaValueError(f"Failed to parse YAML data: {e}") from e
        # The nesting depth isn't limited: this is data, only the values selected by jq are used.
        check_alias_expansion(
            parsed, SigmaValueError, policy=self._effective_policy(), limit_depth=False
        )
        try:
            result = jq.all(self.jq_expression, parsed)
        except ValueError as e:
            raise SigmaConfigurationError(f"Invalid jq expression: {e}") from e
        return self._jq_results_to_values(result)

    @staticmethod
    def _jq_results_to_values(result: Iterable[Any]) -> list[str]:
        """Convert jq output into scalar placeholder values.

        Each placeholder replacement becomes an individual field match value,
        so a jq result must be a scalar. An expression that yields an array or
        object is rejected with guidance to project to scalars (e.g. use
        ``.items[]`` instead of ``.items``). ``None`` results are skipped.
        """
        values: list[str] = []
        for v in result:
            if v is None:
                continue
            if isinstance(v, (dict, list)):
                raise SigmaConfigurationError(
                    "jq_expression must select scalar values for placeholder "
                    f"replacement, but a {type(v).__name__} was returned; project "
                    "to scalars (e.g. '.items[]' instead of '.items')"
                )
            values.append(str(v))
        return values

    def placeholder_replacements(self, p: Placeholder) -> Iterable[SigmaString]:
        return [SigmaString(v) for v in self._get_values()]


@dataclass
class FilePlaceholderTransformation(ExternalSourceBaseTransformation):
    """Replace placeholders with values read from a local file.

    Parameters
    ----------
    path : str
        Path to the file (required). At most ``max_external_response_size`` bytes of the policy
        (10 MiB) are accepted.
    format : str
        Data format: ``"plaintext"`` (default), ``"csv"``, ``"json"``, ``"yaml"``.
    filter : str, optional
        Regex; only extracted values that match are kept (all formats).
    csv_column : str or int, optional
        Column name (str) or 0-based index (int) for CSV format.
    csv_has_header : bool
        Whether the first CSV row is a header (default ``True``).
    csv_filters : dict[str, str], optional
        Header names mapped to regexes; all must match before extracting the value.
    jq_expression : str, optional
        Path expression for JSON/YAML formats (e.g. ``.items[]``).
    include : list, optional
        Placeholder name inclusion list.
    exclude : list, optional
        Placeholder name exclusion list.
    """

    source_kind: ClassVar[str | None] = "file"

    path: str = ""

    def __post_init__(self) -> None:
        if not self.path:
            raise SigmaConfigurationError(
                "FilePlaceholderTransformation requires a non-empty 'path'"
            )
        super().__post_init__()

    def _fetch_data(self) -> str:
        max_size = self._effective_policy().max_external_response_size
        try:
            with open(self.path, "rb") as fh:
                # Read one byte more than allowed instead of the whole file: the path could be
                # a huge file or a device that never ends.
                content = fh.read() if max_size is None else fh.read(max_size + 1)
        except OSError as e:
            raise SigmaValueError(
                f"FilePlaceholderTransformation: failed to read '{self.path}': {e}"
            ) from e
        if max_size is not None and len(content) > max_size:
            raise SigmaValueError(
                f"FilePlaceholderTransformation: '{self.path}' exceeds "
                f"max_external_response_size ({max_size} bytes)"
            )
        try:
            # Line endings are normalized like they were by reading the file in text mode.
            return content.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        except UnicodeDecodeError as e:
            raise SigmaValueError(
                f"FilePlaceholderTransformation: '{self.path}' is not valid UTF-8: {e}"
            ) from e


@dataclass
class HTTPPlaceholderTransformation(ExternalSourceBaseTransformation):
    """Replace placeholders with values fetched from an HTTP(S) endpoint.

    Parameters
    ----------
    url : str
        URL to fetch (required).
    method : str
        HTTP method (default: ``"GET"``).
    timeout : int
        Request timeout in seconds (default: 10).
    headers : dict, optional
        Custom HTTP request headers.
    params : dict, optional
        URL query parameters.
    form_data : dict, optional
        Form-encoded request body (``application/x-www-form-urlencoded``).
    json_body : dict, optional
        JSON request body (``application/json``).
    max_body_size : int, optional
        Maximum response body size in bytes. Defaults to ``max_external_response_size`` of the
        policy (10 MiB).
    format : str
        Data format: ``"plaintext"`` (default), ``"csv"``, ``"json"``, ``"yaml"``.
    filter : str, optional
        Regex; only extracted values that match are kept (all formats).
    csv_column : str or int, optional
        Column name (str) or 0-based index (int) for CSV format.
    csv_has_header : bool
        Whether the first CSV row is a header (default ``True``).
    csv_filters : dict[str, str], optional
        Header names mapped to regexes; all must match before extracting the value.
    jq_expression : str, optional
        Path expression for JSON/YAML formats.
    include : list, optional
        Placeholder name inclusion list.
    exclude : list, optional
        Placeholder name exclusion list.
    """

    source_kind: ClassVar[str | None] = "http"

    url: str = ""
    method: str = "GET"
    timeout: int = 10
    headers: dict[str, str] | None = None
    params: dict[str, str] | None = None
    form_data: dict[str, Any] | None = None
    json_body: dict[str, Any] | None = None
    max_body_size: int | None = None

    def __post_init__(self) -> None:
        if not self.url:
            raise SigmaConfigurationError(
                "HTTPPlaceholderTransformation requires a non-empty 'url'"
            )
        super().__post_init__()

    def _fetch_data(self) -> str:
        import requests

        max_size = self.max_body_size
        if max_size is None:
            max_size = self._effective_policy().max_external_response_size
        try:
            with requests.request(
                method=self.method,
                url=self.url,
                timeout=self.timeout,
                headers=self.headers,
                params=self.params,
                data=self.form_data,
                json=self.json_body,
                stream=True,
            ) as response:
                response.raise_for_status()
                content = bytearray()
                for chunk in response.iter_content(chunk_size=8192):
                    content.extend(chunk)
                    if max_size is not None and len(content) > max_size:
                        raise SigmaValueError(
                            f"HTTPPlaceholderTransformation: response from '{self.url}' "
                            f"exceeds max_body_size ({max_size} bytes)"
                        )
                # Without a declared charset, response.encoding is only a guess by requests.
                declared = "charset" in response.headers.get("Content-Type", "").lower()
                return _decode_http_body(bytes(content), response.encoding if declared else None)
        except requests.RequestException as e:
            raise SigmaValueError(
                f"HTTPPlaceholderTransformation: failed to fetch '{self.url}': {e}"
            ) from e


@dataclass
class CommandPlaceholderTransformation(ExternalSourceBaseTransformation):
    """Replace placeholders with the stdout output of a shell command.

    Parameters
    ----------
    cmd : str or list
        Command string (passed to ``/bin/sh -c``) or a list of arguments (required).
    timeout : int
        Maximum execution time in seconds (default: 30).
    max_stdout : int, optional
        Maximum accepted stdout size in bytes. Defaults to ``max_external_response_size`` of the
        policy (10 MiB).
    format : str
        Data format: ``"plaintext"`` (default), ``"csv"``, ``"json"``, ``"yaml"``.
    filter : str, optional
        Regex; only extracted values that match are kept (all formats).
    csv_column : str or int, optional
        Column name (str) or 0-based index (int) for CSV format.
    csv_has_header : bool
        Whether the first CSV row is a header (default ``True``).
    csv_filters : dict[str, str], optional
        Header names mapped to regexes; all must match before extracting the value.
    jq_expression : str, optional
        Path expression for JSON/YAML formats.
    include : list, optional
        Placeholder name inclusion list.
    exclude : list, optional
        Placeholder name exclusion list.
    """

    source_kind: ClassVar[str | None] = "command"

    cmd: str | list[str] = ""
    timeout: int = 30
    max_stdout: int | None = None

    def __post_init__(self) -> None:
        if not self.cmd:
            raise SigmaConfigurationError(
                "CommandPlaceholderTransformation requires a non-empty 'cmd'"
            )
        super().__post_init__()

    def _fetch_data(self) -> str:
        try:
            result = subprocess.run(
                self.cmd,
                shell=isinstance(self.cmd, str),
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired as e:
            raise SigmaValueError(
                f"CommandPlaceholderTransformation: command timed out: {e}"
            ) from e
        except OSError as e:
            raise SigmaValueError(
                f"CommandPlaceholderTransformation: failed to execute command: {e}"
            ) from e

        if result.returncode != 0:
            raise SigmaValueError(
                f"CommandPlaceholderTransformation: command exited with code "
                f"{result.returncode}: {result.stderr.strip()}"
            )
        max_size = self.max_stdout
        if max_size is None:
            max_size = self._effective_policy().max_external_response_size
        if max_size is not None and len(result.stdout.encode("utf-8", errors="replace")) > max_size:
            raise SigmaValueError(
                f"CommandPlaceholderTransformation: command output exceeds "
                f"max_stdout ({max_size} bytes)"
            )
        return result.stdout
