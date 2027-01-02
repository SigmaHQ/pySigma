from __future__ import annotations

import datetime as dt
import re
from abc import abstractmethod
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import TYPE_CHECKING, Any, cast
from uuid import UUID

import yaml
from typing import Self

import sigma.exceptions as sigma_exceptions
from sigma.rule.attributes import SigmaLevel, SigmaRelated, SigmaRuleTag, SigmaStatus

if TYPE_CHECKING:
    from sigma.conversion.state import ConversionState
    from sigma.exceptions import SigmaError, SigmaRuleLocation
    from sigma.policy import SigmaPolicy


_YAML_MERGE_TAG = "tag:yaml.org,2002:merge"
_YAML_INT_TAG = "tag:yaml.org,2002:int"
_YAML_FLOAT_TAG = "tag:yaml.org,2002:float"
_YAML_TIMESTAMP_TAG = "tag:yaml.org,2002:timestamp"

# Number of entries the mappings merged with merge keys may have in a stream if a loader is used
# without a policy. Equal to the default of max_alias_expansion of the policy.
_DEFAULT_MAX_MERGED_ENTRIES = 10_000


class SigmaYAMLRestrictions(yaml.constructor.SafeConstructor, yaml.resolver.Resolver):
    """
    Restrictions that the YAML loaders of pySigma add to the safe loaders of PyYAML. This class
    is combined with one of them, see :class:`SigmaYAMLLoader`:

    * A key that appears twice in a mapping is an error instead of the last one silently winning.
    * Mapping keys must be strings. Sigma uses no other keys, and numbers as keys make attacks on
      the hash tables of Python possible.
    * The mappings that are merged into other mappings with merge keys (``<<``) may have at most
      ``max_merged_entries`` entries in all documents of a stream, where a mapping counts each
      time it is merged. Merging a large mapping into many mappings multiplies its entries like
      an alias bomb, but each entry is an object of its own that :func:`check_alias_expansion`
      can't recognize as a copy. A mapping can have only one merge key, which merges several
      mappings if its value is a list.
    * Numbers in base 60 (``1:30:00``) are strings. PyYAML converts them in quadratic time and
      turns values like times or MAC addresses into numbers by accident.
    * Numbers and timestamps that can't be converted raise a YAML error instead of a ValueError.
    """

    #: Largest number of entries of the mappings merged with merge keys in a stream, None
    #: disables the limit. :func:`load_yaml_documents` and :func:`load_yaml_document` set it to
    #: max_alias_expansion of the policy.
    max_merged_entries: int | None = _DEFAULT_MAX_MERGED_ENTRIES

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.merged_entries = 0  # mapping entries added by merge keys so far
        # Mapping node -> number of its leading entries that were added by merge keys.
        self._merged_counts: dict[yaml.MappingNode, int] = {}

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        """
        Resolve the merge key of a mapping node like PyYAML does: the entries of the merged
        mappings are inserted before the own entries of the mapping. Before that, the entries of
        the merged mappings are counted, so that a document that exceeds the limit is rejected
        without building the merged mapping.
        """
        merge_values = [
            value_node for key_node, value_node in node.value if key_node.tag == _YAML_MERGE_TAG
        ]
        if not merge_values:  # also the case for a mapping that was already flattened
            super().flatten_mapping(node)
            return
        if len(merge_values) > 1:  # PyYAML merges them one by one, which takes quadratic time
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "Duplicate key '<<'",
                merge_values[1].start_mark,
            )

        merge_value = merge_values[0]
        merged_nodes = (
            merge_value.value if isinstance(merge_value, yaml.SequenceNode) else [merge_value]
        )
        for merged_node in merged_nodes:
            if isinstance(merged_node, yaml.MappingNode):  # PyYAML rejects all other nodes
                self.flatten_mapping(merged_node)
                self.merged_entries += len(merged_node.value)
                if (
                    self.max_merged_entries is not None
                    and self.merged_entries > self.max_merged_entries
                ):
                    raise yaml.constructor.ConstructorError(
                        "while resolving a merge key",
                        node.start_mark,
                        f"merge keys add more than {self.max_merged_entries} mapping entries",
                        merge_value.start_mark,
                    )

        own_entries = len(node.value) - 1
        super().flatten_mapping(node)
        self._merged_counts[node] = len(node.value) - own_entries

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        if isinstance(node, yaml.MappingNode):
            self.flatten_mapping(node)
            keys = set()
            # Entries added by merge keys come first. They may be overridden by each other and
            # by the own entries of the mapping, so only the own entries are checked for
            # duplicates. Their keys must be strings as well: the mapping they come from isn't
            # constructed itself if it is written as the value of the merge key.
            merged_entries = self._merged_counts.get(node, 0)
            for position, (key_node, _) in enumerate(node.value):
                key = self.construct_object(key_node, deep=deep)
                if not isinstance(key, str):
                    raise yaml.constructor.ConstructorError(
                        "while constructing a mapping",
                        node.start_mark,
                        f"found a key of type {type(key).__name__}, mapping keys must be strings",
                        key_node.start_mark,
                    )
                if position < merged_entries:
                    continue
                if key in keys:
                    raise yaml.constructor.ConstructorError(
                        "while constructing a mapping",
                        node.start_mark,
                        f"Duplicate key '{key}'",
                        key_node.start_mark,
                    )
                keys.add(key)

        return super().construct_mapping(node, deep)

    def construct_sigma_int(self, node: yaml.ScalarNode) -> int:
        """Like the int constructor of PyYAML, but without numbers in base 60."""
        return cast(int, self._construct_number(node, super().construct_yaml_int))

    def construct_sigma_float(self, node: yaml.ScalarNode) -> float:
        """Like the float constructor of PyYAML, but without numbers in base 60."""
        return cast(float, self._construct_number(node, super().construct_yaml_float))

    def construct_sigma_timestamp(self, node: yaml.ScalarNode) -> Any:
        """Like the timestamp constructor of PyYAML, but invalid dates raise a YAML error."""
        try:
            return super().construct_yaml_timestamp(node)
        except (ValueError, OverflowError) as e:
            raise yaml.constructor.ConstructorError(
                None, None, f"invalid timestamp '{node.value}': {e}", node.start_mark
            ) from e

    def _construct_number(self, node: yaml.ScalarNode, constructor: Any) -> Any:
        """Convert a number with a constructor of PyYAML and raise YAML errors if this fails."""
        if ":" in node.value:  # only reached with an explicit tag, see the implicit resolvers
            raise yaml.constructor.ConstructorError(
                None, None, "numbers in base 60 are not supported", node.start_mark
            )
        try:
            return constructor(node)
        except (ValueError, OverflowError) as e:  # e.g. more digits than Python converts
            raise yaml.constructor.ConstructorError(
                None, None, f"invalid number: {e}", node.start_mark
            ) from e


def _without_base_60(pattern: re.Pattern[str]) -> re.Pattern[str]:
    """Remove the alternatives for numbers in base 60 from a number pattern of PyYAML."""
    lines = [line for line in pattern.pattern.splitlines() if "(?::[0-5]?[0-9])+" not in line]
    if not lines[-1].endswith(")$"):  # the removed alternative was the last one
        lines[-1] += ")$"
    return re.compile("\n".join(lines), pattern.flags)


SigmaYAMLRestrictions.yaml_implicit_resolvers = {
    first: [
        (tag, _without_base_60(pattern) if tag in (_YAML_INT_TAG, _YAML_FLOAT_TAG) else pattern)
        for tag, pattern in resolvers
    ]
    for first, resolvers in yaml.resolver.Resolver.yaml_implicit_resolvers.items()
}
SigmaYAMLRestrictions.yaml_constructors = {
    **yaml.constructor.SafeConstructor.yaml_constructors,
    _YAML_INT_TAG: SigmaYAMLRestrictions.construct_sigma_int,
    _YAML_FLOAT_TAG: SigmaYAMLRestrictions.construct_sigma_float,
    _YAML_TIMESTAMP_TAG: SigmaYAMLRestrictions.construct_sigma_timestamp,
}


class SigmaYAMLLoader(SigmaYAMLRestrictions, yaml.CSafeLoader):
    """
    YAML loader for a single Sigma rule, correlation rule or filter: the safe loader of PyYAML
    that uses libyaml with the restrictions of :class:`SigmaYAMLRestrictions`.
    """


class SigmaCollectionYAMLLoader(SigmaYAMLRestrictions, yaml.SafeLoader):
    """
    YAML loader for collections of Sigma rules: the safe loader of PyYAML that is implemented in
    Python with the restrictions of :class:`SigmaYAMLRestrictions`. Other than libyaml it loads
    lone surrogates written as escape sequences, which pySigma then reports as error of the
    single rule instead of rejecting the whole file.
    """


def _load_yaml(loader: Any, policy: "SigmaPolicy | None", single: bool) -> Any:
    """Load one or all documents with a loader object and dispose it."""
    from sigma.policy import default_policy

    loader.max_merged_entries = (policy or default_policy).max_alias_expansion
    try:
        if single:
            return loader.get_single_data()
        documents = []
        while loader.check_data():
            documents.append(loader.get_data())
        return documents
    finally:
        loader.dispose()


def load_yaml_documents(stream: Any, policy: "SigmaPolicy | None" = None) -> list[Any]:
    """
    Load all documents of a YAML stream (a string, bytes or a file object) with
    :class:`SigmaCollectionYAMLLoader`. The policy (default: the global default policy) limits
    the mapping entries that merge keys may add with its setting max_alias_expansion.

    Raises a yaml.YAMLError if the stream isn't valid YAML for Sigma and a RecursionError if it
    is nested too deeply for the YAML parser.
    """
    return cast(list[Any], _load_yaml(SigmaCollectionYAMLLoader(stream), policy, False))


def load_yaml_document(stream: Any, policy: "SigmaPolicy | None" = None) -> Any:
    """
    Load the only document of a YAML stream with :class:`SigmaYAMLLoader`, see
    :func:`load_yaml_documents`. Returns None for an empty stream and raises a yaml.YAMLError if
    the stream isn't valid YAML for Sigma, contains more than one document or is nested too
    deeply for the YAML parser.
    """
    try:
        return _load_yaml(SigmaYAMLLoader(stream), policy, True)
    except RecursionError:  # e.g. a long chain of merge keys
        raise yaml.YAMLError("YAML is nested too deeply to be parsed") from None


# Strings from this length on are searched only once by check_lone_surrogates, no matter how often
# they are used. For shorter ones, remembering them isn't worth the effort.
_LONG_STRING = 100

# Containers that the YAML safe loaders produce: mappings, sequences, !!pairs/!!omap (lists of
# tuples) and !!set.
_YAML_CONTAINER_TYPES = (dict, list, tuple, set, frozenset)


METADATA_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1F\x7F-\x9F\u2028\u2029]")
METADATA_WHITESPACE_RE = re.compile(r"\r\n|[\t\n\v\f\r\x1c-\x1e\x85\u2028\u2029]")


def sanitize_metadata_string(value: str) -> str:
    """Remove control characters from metadata strings to prevent structural injection."""
    return METADATA_CONTROL_CHARS_RE.sub("", value)


def sanitize_metadata_value(value: Any) -> Any:
    """Recursively sanitize string values in metadata containers."""
    if isinstance(value, str):
        return sanitize_metadata_string(value)
    if isinstance(value, list):
        return [sanitize_metadata_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(sanitize_metadata_value(item) for item in value)
    if isinstance(value, dict):
        return {key: sanitize_metadata_value(item) for key, item in value.items()}
    return value


def _sanitize_metadata_text(value: Any) -> Any:
    """Replace line breaks and tabs in descriptive metadata with spaces and remove other controls."""
    if isinstance(value, str):
        return sanitize_metadata_string(METADATA_WHITESPACE_RE.sub(" ", value))
    if isinstance(value, list):
        return [_sanitize_metadata_text(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_metadata_text(item) for item in value)
    return sanitize_metadata_value(value)


def check_alias_expansion(
    obj: Any,
    error_class: type[sigma_exceptions.SigmaError] = sigma_exceptions.SigmaError,
    source: sigma_exceptions.SigmaRuleLocation | None = None,
    max_expansion: int | None = None,
    policy: "SigmaPolicy | None" = None,
    limit_depth: bool = True,
) -> int:
    """
    Raise error_class if the parsed YAML structure obj contains reference cycles or if expanding
    shared (aliased) containers (mappings, lists, tuples and sets) and strings into a tree adds
    more than max_expansion nodes (default: max_alias_expansion of the policy). A string weighs
    one node plus one node per alias_expansion_chars_per_node characters (setting of the policy), so
    that repeating a long anchored string through many aliases counts against the limit. The key
    of a mapping weighs one node per alias_expansion_chars_per_node characters. Structures
    without shared references always pass this check.

    Raise error_class as well if the containers of obj are nested more levels deep than
    max_yaml_depth of the policy allows, where obj itself is the first level. Parsing a rule and
    many later steps call themselves for each nesting level and would exceed the recursion limit of
    Python for a deeper document. limit_depth=False disables this check.

    The global default policy is used if no policy is given.

    Runs without recursion and in time linear in the size of the parsed structure.

    Returns the number of nodes of obj expanded as a tree.
    """
    from sigma.policy import default_policy

    effective_policy = policy or default_policy
    if max_expansion is None:
        max_expansion = effective_policy.max_alias_expansion
    max_depth = effective_policy.max_yaml_depth if limit_depth else None
    chars_per_node = effective_policy.alias_expansion_chars_per_node
    expanded: dict[int, int] = {}  # id of container -> size of its expansion as a tree
    depths: dict[int, int] = {}  # id of container -> number of nested levels, itself included
    unique = 0  # size of the structure counting every distinct container and string only once
    seen_strings: set[int] = set()  # ids of strings counted in unique with their full weight
    on_stack: set[int] = set()
    stack: list[tuple[Any, bool]] = [(obj, False)]
    while stack:
        node, children_done = stack.pop()
        if not isinstance(node, _YAML_CONTAINER_TYPES):
            continue
        node_id = id(node)
        if not children_done and node_id in expanded:
            continue
        children = list(node.values()) if isinstance(node, dict) else node
        if children_done:
            size = 1
            depth = 1
            unique += 1
            if chars_per_node is not None and isinstance(node, dict):
                # Keys aren't nodes of their own, but a long key that is repeated through an
                # alias weighs as much as a string value: its text is copied when it is parsed.
                for key in node:
                    if isinstance(key, (str, bytes)) and len(key) >= chars_per_node:
                        weight = len(key) // chars_per_node
                        size += weight
                        if id(key) not in seen_strings:
                            seen_strings.add(id(key))
                            unique += weight
            for child in children:
                if isinstance(child, _YAML_CONTAINER_TYPES):
                    size += expanded[id(child)]
                    depth = max(depth, depths[id(child)] + 1)
                    continue
                size += 1
                unique += 1
                if chars_per_node is not None and isinstance(child, (str, bytes)):
                    weight = len(child) // chars_per_node
                    size += weight
                    if weight and id(child) not in seen_strings:
                        seen_strings.add(id(child))
                        unique += weight
            expanded[node_id] = size
            depths[node_id] = depth
            on_stack.discard(node_id)
            if max_depth is not None and depth > max_depth:
                raise error_class(
                    f"YAML structure is nested more than {max_depth} levels deep", source=source
                )
            if max_expansion is not None and size - unique > max_expansion:
                raise error_class(
                    "YAML aliases expand to too many nodes (possible 'billion laughs' attack)",
                    source=source,
                )
        else:
            if node_id in on_stack:
                raise error_class("Recursive YAML structure is not supported", source=source)
            on_stack.add(node_id)
            stack.append((node, True))
            pushed: set[int] = set()
            for child in children:
                if isinstance(child, _YAML_CONTAINER_TYPES):
                    child_id = id(child)
                    if child_id in on_stack:
                        raise error_class(
                            "Recursive YAML structure is not supported", source=source
                        )
                    if child_id not in expanded and child_id not in pushed:
                        pushed.add(child_id)
                        stack.append((child, False))
    return expanded.get(id(obj), 1)


_LONE_SURROGATE_RE = re.compile("[\ud800-\udfff]")

# Number of characters shown on each side of a lone surrogate in the error message.
_SURROGATE_CONTEXT = 20


def check_lone_surrogates(
    obj: Any,
    error_class: type[sigma_exceptions.SigmaError] = sigma_exceptions.SigmaError,
    source: sigma_exceptions.SigmaRuleLocation | None = None,
) -> None:
    """
    Raise error_class if a string in the parsed YAML structure obj, including the keys of
    mappings, contains a lone surrogate (U+D800 to U+DFFF).

    The YAML escape ``"\\uD800"`` gives such a string. It can't be encoded as UTF-8, so regular
    expression matching with RE2, the encoding modifiers and writing the converted query would
    raise UnicodeEncodeError, which isn't a SigmaError. Visits every container and searches every
    long string once, no matter how often aliases reference it, and therefore runs in time linear
    in the size of the parsed structure.
    """
    visited: set[int] = set()  # ids of containers and long strings
    stack: list[Any] = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if len(node) >= _LONG_STRING:
                if id(node) in visited:
                    continue
                visited.add(id(node))
            match = _LONE_SURROGATE_RE.search(node)
            if match is not None:
                start = max(0, match.start() - _SURROGATE_CONTEXT)
                raise error_class(
                    f"Text {node[start : match.end() + _SURROGATE_CONTEXT]!r} contains the lone "
                    f"surrogate U+{ord(match[0]):04X}, which can't be encoded as UTF-8",
                    source=source,
                )
        elif isinstance(node, _YAML_CONTAINER_TYPES) and id(node) not in visited:
            visited.add(id(node))
            if isinstance(node, dict):
                stack.extend(node.keys())
                stack.extend(node.values())
            else:
                stack.extend(node)


@dataclass
class SigmaRuleBase:
    title: str = ""
    id: UUID | None = None
    name: str | None = None
    taxonomy: str = "sigma"
    related: SigmaRelated | None = None
    status: SigmaStatus | None = None
    description: str | None = None
    license: str | None = None
    references: list[str] = field(default_factory=list)
    tags: list[SigmaRuleTag] = field(default_factory=list)
    author: str | None = None
    date: dt.date | None = None
    modified: dt.date | None = None
    fields: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    level: SigmaLevel | None = None
    scope: list[str] | None = None

    errors: list[sigma_exceptions.SigmaError] = field(default_factory=list)
    source: SigmaRuleLocation | None = field(default=None, compare=False)
    custom_attributes: dict[str, Any] = field(compare=False, default_factory=dict)
    policy: "SigmaPolicy | None" = field(default=None, compare=False)

    _backreferences: list[SigmaRuleBase] = field(
        init=False, default_factory=list, repr=False, compare=False
    )
    _conversion_result: list[Any] | None = field(
        init=False, default=None, repr=False, compare=False
    )
    _conversion_states: list[ConversionState] | None = field(
        init=False, default=None, repr=False, compare=False
    )
    _output: bool = field(init=False, default=True, repr=False, compare=False)

    def __post_init__(self: Self) -> None:
        for field in ("references", "tags", "fields", "falsepositives"):
            if self.__getattribute__(field) is None:
                self.__setattr__(field, [])
        if self.id is not None and not isinstance(
            self.id, UUID
        ):  # Try to convert rule id into UUID object, but keep it if not possible
            try:
                self.id = UUID(self.id)
            except (ValueError, TypeError, AttributeError):
                pass

        # Sanitize all metadata strings once at rule creation.
        for field in (
            "title",
            "name",
            "taxonomy",
            "description",
            "license",
            "references",
            "author",
            "fields",
            "falsepositives",
            "scope",
        ):
            value = self.__getattribute__(field)
            if field in ("description", "falsepositives"):
                self.__setattr__(field, _sanitize_metadata_text(value))
            else:
                self.__setattr__(field, sanitize_metadata_value(value))

        self.tags = [
            (
                SigmaRuleTag(
                    namespace=sanitize_metadata_string(tag.namespace),
                    name=sanitize_metadata_string(tag.name),
                    source=tag.source,
                )
                if isinstance(tag, SigmaRuleTag)
                else tag
            )
            for tag in self.tags
        ]

        self.custom_attributes = sanitize_metadata_value(self.custom_attributes)

    @classmethod
    def alias_expansion_error(
        cls: type[Self],
        rule: Any,
        collect_errors: bool = False,
        source: SigmaRuleLocation | None = None,
        error_class: type[SigmaError] = sigma_exceptions.SigmaError,
        policy: "SigmaPolicy | None" = None,
    ) -> SigmaError | None:
        """
        Check the whole parsed document with :func:`check_alias_expansion` before any part of it
        is walked. Raise the error if collect_errors is False, else return it. The from_dict
        methods return an object that only carries this error, because parsing the rest of the
        document would expand the aliases.
        """
        try:
            check_alias_expansion(rule, error_class, source, policy=policy)
        except sigma_exceptions.SigmaError as e:
            if not collect_errors:
                raise
            return e
        return None

    @classmethod
    def mapping_error(
        cls: type[Self],
        rule: Any,
        collect_errors: bool = False,
        source: SigmaRuleLocation | None = None,
        error_class: type[SigmaError] = sigma_exceptions.SigmaError,
    ) -> SigmaError | None:
        """
        Check that the parsed document is a mapping, which a YAML document that is a list or a
        plain value isn't. Raise the error if collect_errors is False, else return it. The
        from_dict methods return an object that only carries this error.
        """
        if isinstance(rule, dict):
            return None
        error = error_class(
            f"Sigma rule must be a mapping, got {type(rule).__name__}", source=source
        )
        if not collect_errors:
            raise error
        return error

    @classmethod
    def document_error(
        cls: type[Self],
        rule: Any,
        collect_errors: bool = False,
        source: SigmaRuleLocation | None = None,
        error_class: type[SigmaError] = sigma_exceptions.SigmaError,
        policy: "SigmaPolicy | None" = None,
    ) -> SigmaError | None:
        """
        Check the whole parsed document before any part of it is parsed: with
        :meth:`alias_expansion_error` first, then with :func:`check_lone_surrogates`. Raise the
        error if collect_errors is False, else return it. The from_dict methods return an object
        that only carries this error.
        """
        error = cls.alias_expansion_error(rule, collect_errors, source, error_class, policy)
        if error is not None:
            return error
        try:
            check_lone_surrogates(rule, error_class, source)
        except sigma_exceptions.SigmaError as e:
            if not collect_errors:
                raise
            return e
        return None

    @classmethod
    def from_dict_common_params(
        cls: type[Self],
        rule: dict[str, Any],
        collect_errors: bool = False,
        source: SigmaRuleLocation | None = None,
        policy: "SigmaPolicy | None" = None,
    ) -> tuple[dict[str, Any], list[SigmaError]]:
        """
        Convert Sigma rule base parsed in dict structure into kwargs dict that can be passed to the
        class instantiation of an object derived from the SigmaRuleBase class and the errors list.
        This is intended to be called only by to_dict() methods for processing the general
        parameters defined in the base class.

        if collect_errors is set to False exceptions are collected in the errors property of the resulting
        SigmaRule object. Else the first recognized error is raised as exception.
        """
        errors = []

        def get_rule_as_date(name: str, exception_class: type[SigmaError]) -> date | None:
            """
            Accepted string based date formats are in range 1000-01-01 .. 3999-12-31:
              * XXXX-XX-XX                                 -- fully corresponds to yaml date format
              * XXXX/XX/XX, XXXX/XX/X, XXXX/X/XX, XXXX/X/X -- often occurs in the US-based sigmas
            Not accepted are ambiguous dates such as:
                2024-01-1, 24-1-24, 24/1/1, ...
            """
            nonlocal errors, rule, source
            value = rule.get(name)
            if (
                value is not None
                and not isinstance(value, date)
                and not isinstance(value, datetime)
            ):
                error = True
                try:
                    value = str(value)  # forcifully convert whatever the type is into string
                    accepted_regexps = (
                        "([1-3][0-9][0-9][0-9])-([01][0-9])-([0-3][0-9])",  # 1000-01-01 .. 3999-12-31
                        "([1-3][0-9][0-9][0-9])/([01]?[0-9])/([0-3]?[0-9])",  # 1000/1/1, 1000/01/01 .. 3999/12/31
                    )
                    for date_regexp in accepted_regexps:
                        matcher = re.fullmatch(date_regexp, value)
                        if matcher:
                            result = date(int(matcher[1]), int(matcher[2]), int(matcher[3]))
                            error = False
                            break
                except Exception:
                    pass
                if error:
                    errors.append(
                        exception_class(
                            f"Rule {name} '{ value }' is invalid, use yyyy-mm-dd", source=source
                        )
                    )
                    return None
                return result
            else:
                return value

        # Rule identifier may be empty or must be valid UUID
        rule_id = rule.get("id")
        if rule_id is not None:
            try:
                rule_id = UUID(rule_id)
            except (ValueError, TypeError, AttributeError):
                errors.append(
                    sigma_exceptions.SigmaIdentifierError(
                        "Sigma rule identifier must be an UUID", source=source
                    )
                )
                rule_id = None

        # Rule name
        rule_name = rule.get("name")
        if rule_name is not None:
            if not isinstance(rule_name, str):
                errors.append(
                    sigma_exceptions.SigmaTypeError(
                        "Sigma rule name must be a string", source=source
                    )
                )
                # Don't keep the invalid value: rule names are used as keys for rule lookups and
                # values like lists or dicts aren't hashable.
                rule_name = None
            else:
                if rule_name == "":
                    errors.append(
                        sigma_exceptions.SigmaNameError(
                            "Sigma rule name must not be empty", source=source
                        )
                    )
                else:
                    rule_name = rule_name

        # Rule taxonomy
        rule_taxonomy = rule.get("taxonomy", "sigma")
        if rule_taxonomy is not None:
            if not isinstance(rule_taxonomy, str):
                errors.append(
                    sigma_exceptions.SigmaTaxonomyError(
                        "Sigma rule taxonomy must be a string", source=source
                    )
                )
            else:
                if rule_taxonomy == "":
                    errors.append(
                        sigma_exceptions.SigmaTaxonomyError(
                            "Sigma rule taxonomy must not be empty", source=source
                        )
                    )
                else:
                    rule_taxonomy = rule_taxonomy

        # Rule related validation
        rule_related = rule.get("related")
        if rule_related is not None:
            if not isinstance(rule_related, list):
                errors.append(
                    sigma_exceptions.SigmaRelatedError(
                        "Sigma rule related must be a list", source=source
                    )
                )
            else:
                try:
                    rule_related = SigmaRelated.from_dict(rule_related, source)
                except sigma_exceptions.SigmaRelatedError as e:
                    errors.append(e)

        # Rule level validation
        rule_level = rule.get("level")
        if rule_level is not None:
            if not isinstance(rule_level, str):
                errors.append(
                    sigma_exceptions.SigmaLevelError(
                        "Sigma rule level must be a string", source=source
                    )
                )
            else:
                try:
                    rule_level = SigmaLevel[rule_level.upper()]
                except KeyError:
                    errors.append(
                        sigma_exceptions.SigmaLevelError(
                            f"'{ rule_level }' is not a valid Sigma rule level", source=source
                        )
                    )

        # Rule status validation
        rule_status = rule.get("status")
        if rule_status is not None:
            if not isinstance(rule_status, str):
                errors.append(
                    sigma_exceptions.SigmaStatusError(
                        "Sigma rule status cannot be a list", source=source
                    )
                )
            else:
                try:
                    rule_status = SigmaStatus[rule_status.upper()]
                except KeyError:
                    errors.append(
                        sigma_exceptions.SigmaStatusError(
                            f"'{ rule_status }' is not a valid Sigma rule status", source=source
                        )
                    )

        # Rule tags validation
        tags = rule.get("tags", list())
        rule_tags = []
        if tags is not None:
            if not isinstance(tags, list):
                errors.append(
                    sigma_exceptions.SigmaTagError(
                        "Sigma tags fields must be a list", source=source
                    )
                )
            else:
                for tag in tags:
                    if not isinstance(tag, str):
                        errors.append(
                            sigma_exceptions.SigmaTagError(
                                "Sigma rule tags must be a list of strings", source=source
                            )
                        )
                        continue
                    try:
                        rule_tags.append(SigmaRuleTag.from_str(tag, source))
                    except sigma_exceptions.SigmaValueError as e:
                        errors.append(e)

        # parse rule date if existing
        rule_date = get_rule_as_date("date", sigma_exceptions.SigmaDateError)

        # parse rule modified if existing
        rule_modified = get_rule_as_date("modified", sigma_exceptions.SigmaModifiedError)

        # Rule fields validation
        rule_fields = rule.get("fields")
        if rule_fields is not None and not isinstance(rule_fields, list):
            errors.append(
                sigma_exceptions.SigmaFieldsError(
                    "Sigma rule fields must be a list",
                    source=source,
                )
            )
        elif rule_fields is not None and not all(isinstance(field, str) for field in rule_fields):
            errors.append(
                sigma_exceptions.SigmaFieldsError(
                    "Sigma rule fields must be a list of strings",
                    source=source,
                )
            )
            rule_fields = None

        # Rule falsepositives validation
        rule_falsepositives = rule.get("falsepositives")
        if rule_falsepositives is not None and not isinstance(rule_falsepositives, list):
            errors.append(
                sigma_exceptions.SigmaFalsePositivesError(
                    "Sigma rule falsepositives must be a list",
                    source=source,
                )
            )

        # Rule author validation
        rule_author = rule.get("author")
        if rule_author is not None and not isinstance(rule_author, str):
            errors.append(
                sigma_exceptions.SigmaAuthorError(
                    "Sigma rule author must be a string",
                    source=source,
                )
            )

        # Rule description validation
        rule_description = rule.get("description")
        if rule_description is not None and not isinstance(rule_description, str):
            errors.append(
                sigma_exceptions.SigmaDescriptionError(
                    "Sigma rule description must be a string",
                    source=source,
                )
            )

        # Rule references validation
        rule_references = rule.get("references")
        if rule_references is not None and not isinstance(rule_references, list):
            errors.append(
                sigma_exceptions.SigmaReferencesError(
                    "Sigma rule references must be a list",
                    source=source,
                )
            )

        # Rule title validation
        rule_title = rule.get("title")
        if rule_title is None:
            errors.append(
                sigma_exceptions.SigmaTitleError(
                    "Sigma rule must have a title",
                    source=source,
                )
            )
        elif not isinstance(rule_title, str):
            errors.append(
                sigma_exceptions.SigmaTitleError(
                    "Sigma rule title must be a string",
                    source=source,
                )
            )
        elif len(rule_title) > 256:
            errors.append(
                sigma_exceptions.SigmaTitleError(
                    "Sigma rule title length must not exceed 256 characters",
                    source=source,
                )
            )

        # Rule scope validation
        rule_scope = rule.get("scope")
        if rule_scope is not None and not isinstance(rule_scope, list):
            errors.append(
                sigma_exceptions.SigmaScopeError(
                    "Sigma rule scope must be a list",
                    source=source,
                )
            )
        # Rule license validation
        rule_license = rule.get("license")
        if rule_license is not None and not isinstance(rule_license, str):
            errors.append(
                sigma_exceptions.SigmaLicenseError(
                    "Sigma rule license must be a string",
                    source=source,
                )
            )

        if not collect_errors and errors:
            raise errors[0]

        return (
            {
                "title": rule_title,
                "id": rule_id,
                "name": rule_name,
                "taxonomy": rule_taxonomy,
                "related": rule_related,
                "level": rule_level,
                "status": rule_status,
                "description": rule_description,
                "references": rule_references,
                "tags": rule_tags,
                "author": rule_author,
                "date": rule_date,
                "modified": rule_modified,
                "fields": rule_fields,
                "falsepositives": rule_falsepositives,
                "scope": rule_scope,
                "license": rule_license,
                "source": source,
                "custom_attributes": {
                    k: v
                    for k, v in rule.items()
                    if k
                    not in set(cls.__dataclass_fields__.keys())
                    - {"errors", "source", "applied_processing_items"}
                },
                "policy": policy,
            },
            errors,
        )

    @classmethod
    @abstractmethod
    def from_dict(
        cls: type[Self],
        rule: dict[str, Any],
        collect_errors: bool = False,
        policy: "SigmaPolicy | None" = None,
    ) -> Self:
        """Convert dict input into SigmaRule object."""
        raise NotImplementedError(
            "from_dict method must be implemented in the derived class of SigmaRuleBase"
        )

    @classmethod
    def from_yaml(
        cls: type[Self],
        rule: str,
        collect_errors: bool = False,
        policy: "SigmaPolicy | None" = None,
    ) -> Self:
        """Convert YAML input string with single document into SigmaRule object."""
        parsed_rule = load_yaml_document(rule, policy)
        if parsed_rule is None:
            parsed_rule = {}
        return cls.from_dict(parsed_rule, collect_errors, policy=policy)

    def to_dict(self: Self) -> dict[str, Any]:
        """Convert rule object into dict."""
        d: dict[str, Any] = {
            "title": sanitize_metadata_value(self.title),
        }
        # Convert to string where possible
        for field in ("id", "status", "level", "author", "description", "name"):
            if (s := self.__getattribute__(field)) is not None:
                if field == "description":
                    d[field] = _sanitize_metadata_text(str(s))
                else:
                    d[field] = sanitize_metadata_string(str(s))

        # copy list of strings
        for field in ("references", "fields", "falsepositives", "scope"):
            if (l := self.__getattribute__(field)) is not None and len(l) > 0:
                if field == "falsepositives":
                    d[field] = _sanitize_metadata_text(l.copy())
                else:
                    d[field] = sanitize_metadata_value(l.copy())

        # With collect_errors=True these attributes may still hold invalid input.
        if isinstance(self.license, str):
            d["license"] = sanitize_metadata_string(self.license)
        if isinstance(self.taxonomy, str):
            taxonomy = sanitize_metadata_string(self.taxonomy)
            if taxonomy and taxonomy != "sigma":
                d["taxonomy"] = taxonomy
        if isinstance(self.related, SigmaRelated):
            d["related"] = [
                {"id": str(item.id), "type": str(item.type)} for item in self.related.related
            ]

        if len(self.tags) > 0:
            d["tags"] = [sanitize_metadata_string(str(tag)) for tag in self.tags]
        if self.date is not None:
            d["date"] = self.date.isoformat()
        if self.modified is not None:
            d["modified"] = self.modified.isoformat()

        # custom attributes
        d.update(sanitize_metadata_value(self.custom_attributes))

        return d

    def add_backreference(self: Self, rule: SigmaRuleBase) -> None:
        """Add backreference to another rule."""
        self._backreferences.append(rule)

    def referenced_by(self: Self, rule: SigmaRuleBase) -> bool:
        """Check if rule is referenced by another rule."""
        return rule in self._backreferences

    def set_conversion_result(self: Self, result: list[Any]) -> None:
        """Set conversion result."""
        self._conversion_result = result

    def get_conversion_result(self: Self) -> list[Any]:
        """Get conversion result."""
        if self._conversion_result is None:
            raise sigma_exceptions.SigmaConversionError(
                self,
                None,
                "Conversion result not available",
            )
        return self._conversion_result

    def set_conversion_states(self: Self, state: list[ConversionState]) -> None:
        """Set conversion state."""
        self._conversion_states = state

    def get_conversion_states(self: Self) -> list[ConversionState]:
        """Get conversion state."""
        if self._conversion_states is None:
            raise sigma_exceptions.SigmaConversionError(
                self,
                None,
                "Conversion state not available",
            )
        return self._conversion_states

    def disable_output(self: Self) -> None:
        """Disable output of rule."""
        self._output = False

    def __lt__(self: Self, other: SigmaRuleBase) -> bool:
        """Sort rules by backreference. A rule referenced by another rule is smaller."""
        return self.referenced_by(other)
