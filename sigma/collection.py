from __future__ import annotations

from collections.abc import Iterable, Iterator
from copy import deepcopy
from dataclasses import InitVar, dataclass, field
from functools import reduce
from pathlib import Path
from typing import IO, Any, Callable, cast
from uuid import UUID

import yaml
from typing import Self

from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import (
    SigmaAmbiguousRuleReferenceError,
    SigmaCollectionError,
    SigmaError,
    SigmaRuleLocation,
    SigmaRuleNotFoundError,
    SigmaYAMLError,
)
from sigma.filters import SigmaFilter
from sigma.policy.modifier_growth import modifier_growth_scope
from sigma.policy.regex_check import regex_check_scope
from sigma.rule import SigmaRule, SigmaRuleBase
from sigma.rule.base import check_alias_expansion, load_yaml_documents
from sigma.rule.detection import EmptySigmaDetections
from sigma.rule.logsource import EmptyLogSource
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sigma.policy import SigmaPolicy

NestedDict = dict[str, "str | int | float | bool | None | NestedDict"]


@dataclass
class SigmaCollection:
    """Collection of Sigma rules"""

    init_rules: InitVar[list[SigmaRule | SigmaCorrelationRule | SigmaFilter]]
    errors: list[SigmaError] = field(default_factory=list)
    collect_filters: InitVar[bool] = False
    resolve_references: InitVar[bool] = True
    rules: list[SigmaRule | SigmaCorrelationRule] = field(default_factory=list)
    filters: list[SigmaFilter] = field(default_factory=list)
    ids_to_rules: dict[UUID, SigmaRule | SigmaCorrelationRule] = field(
        init=False, repr=False, hash=False, compare=False
    )
    names_to_rules: dict[str, SigmaRule | SigmaCorrelationRule] = field(
        init=False, repr=False, hash=False, compare=False
    )
    # Identifiers and names that different rules of the collection have.
    ambiguous_ids: set[UUID] = field(init=False, repr=False, hash=False, compare=False)
    ambiguous_names: set[str] = field(init=False, repr=False, hash=False, compare=False)

    def __post_init__(
        self: Self,
        init_rules: list[SigmaRule | SigmaCorrelationRule | SigmaFilter],
        collect_filters: bool,
        resolve_references: bool,
    ) -> None:
        """
        Map rule identifiers to rules and resolve rule references in correlation rules.
        """
        self.ids_to_rules = {}
        self.names_to_rules = {}
        self.ambiguous_ids = set()
        self.ambiguous_names = set()
        for rule in init_rules:
            if isinstance(rule, (SigmaRule, SigmaCorrelationRule)):
                self.rules.append(rule)
                if rule.id is not None:
                    if self._is_other_rule(self.ids_to_rules.get(rule.id), rule):
                        self.ambiguous_ids.add(rule.id)
                    self.ids_to_rules[rule.id] = rule
                if rule.name is not None:
                    if self._is_other_rule(self.names_to_rules.get(rule.name), rule):
                        self.ambiguous_names.add(rule.name)
                    self.names_to_rules[rule.name] = rule
            elif isinstance(rule, SigmaFilter):
                self.filters.append(rule)
            else:
                raise TypeError(f"Object of type { type(rule) } not supported in SigmaCollection")
        if self.filters and not collect_filters:
            self.apply_filters(self.filters)
        # By default resolve rule references after initialization. This can be disabled
        # by passing resolve_references=False as an init-only parameter.
        if resolve_references:
            self.resolve_rule_references()

    @staticmethod
    def _is_other_rule(
        known: SigmaRule | SigmaCorrelationRule | None, rule: SigmaRule | SigmaCorrelationRule
    ) -> bool:
        """
        Check if a rule differs from the rule that is already known by the same identifier or
        name. A rule that is contained twice, e.g. because its file was loaded twice, doesn't.
        """
        if known is None or known is rule:
            return False
        try:
            return bool(known != rule)
        except Exception:  # values of different types can refuse to be compared
            return True

    def apply_filters(self: Self, filters: list[SigmaFilter]) -> None:
        """
        Apply filters on each rule and replace the rule with the filtered rule
        """
        self.rules = [
            reduce(
                lambda r, f: f.apply_on_rule(r) if isinstance(r, SigmaRule) else r,
                filters,
                rule,
            )
            for rule in self.rules
        ]

    def resolve_rule_references(self: Self) -> None:
        """
        Resolve rule references in correlation rules to the actual rule objects and sort the rules
        by reference order (rules that are referenced by other rules come first).

        This must be called before referencing rules are converted into queries to make references available.
        """
        for rule in self.rules:
            # Resolves all rule references in the rules property to actual Sigma rules.
            if isinstance(rule, SigmaCorrelationRule):
                rule.resolve_rule_references(self)

        # Extract all filters from the rules
        filters: list[SigmaFilter] = [
            cast("SigmaFilter", rule) for rule in self.rules if isinstance(rule, SigmaFilter)
        ]
        self.rules = [rule for rule in self.rules if not isinstance(rule, SigmaFilter)]

        # Apply filters on each rule and replace the rule with the filtered rule
        self.rules = (
            [reduce(lambda r, f: f.apply_on_rule(r), filters, rule) for rule in self.rules]
            if filters
            else self.rules
        )

        # Order rules so that every rule comes after the rules it refers to
        self.rules = self._referenced_first(self.rules)

    @staticmethod
    def _referenced_first(
        rules: list[SigmaRule | SigmaCorrelationRule],
    ) -> list[SigmaRule | SigmaCorrelationRule]:
        """
        Order rules so that every rule comes after the rules it refers to. A referenced rule moves up
        to just before the first rule that refers to it; the order is otherwise kept.

        Sorting by "is referenced by" is not enough: that comparison is only a partial order, and
        a sort leaves e.g. [correlation, unrelated rule, rule referenced by the correlation] as it
        is. The correlation is then converted before the rule it refers to, and conversion fails
        with "Conversion result not available".
        """
        # Backreferences cover every way a rule refers to another (a correlation's rules and the
        # rules named in an extended condition).
        refers_to: dict[int, list[SigmaRule | SigmaCorrelationRule]] = {}
        for rule in rules:
            for referencing in rule._backreferences:
                refers_to.setdefault(id(referencing), []).append(rule)
        ordered: list[SigmaRule | SigmaCorrelationRule] = []
        placed: set[int] = set()

        # Depth-first walk with a stack instead of recursion, because a chain of rules that refer to
        # each other can be longer than the recursion limit of Python. Each entry is a rule and an
        # iterator over the rules it refers to that still have to be placed before it.
        for first in rules:
            if id(first) in placed:
                continue
            placed.add(id(first))
            stack = [(first, iter(refers_to.get(id(first), [])))]
            while stack:
                rule, remaining = stack[-1]
                referenced = next(remaining, None)
                if referenced is None:
                    ordered.append(rule)
                    stack.pop()
                elif id(referenced) not in placed:
                    placed.add(id(referenced))
                    stack.append((referenced, iter(refers_to.get(id(referenced), []))))
        return ordered

    @classmethod
    def from_dicts(
        cls: type[Self],
        rules: list[NestedDict],
        collect_errors: bool = False,
        source: SigmaRuleLocation | None = None,
        collect_filters: bool = False,
        resolve_references: bool = True,
        policy: "SigmaPolicy | None" = None,
    ) -> Self:
        """
        Generate a rule collection from list of dicts containing parsed YAML content.

        If the collect_errors parameters is set, exceptions are not raised while parsing but collected
        in the errors property individually for each Sigma rule and the whole SigmaCollection.

        If collect_filters is set, filters are only collected in the collection but not yet applied to the rules.
        """
        with regex_check_scope(policy), modifier_growth_scope(policy):
            return cls._from_dicts(
                rules, collect_errors, source, collect_filters, resolve_references, policy
            )

    @classmethod
    def _from_dicts(
        cls: type[Self],
        rules: list[NestedDict],
        collect_errors: bool,
        source: SigmaRuleLocation | None,
        collect_filters: bool,
        resolve_references: bool,
        policy: "SigmaPolicy | None",
    ) -> Self:
        """Implementation of from_dicts within the scopes of the limits of a collection."""
        errors: list[SigmaError] = []
        parsed_rules: list[SigmaRule | SigmaCorrelationRule | SigmaFilter] = list()
        prev_rule: NestedDict = dict()
        global_rule: NestedDict = dict()
        from sigma.policy import default_policy

        max_expansion = (policy or default_policy).max_collection_expansion
        expansion = 0  # nodes added to the collection by merging global and repeat documents
        global_size = 0  # number of nodes of the global document expanded as tree
        prev_size = 0  # upper bound of the nodes of the document that 'repeat' merges into

        def expansion_exceeded(added_nodes: int) -> bool:
            """
            Account nodes that merging adds to the collection. The merged document is not
            traversed: merging adds at most the nodes of the merged-in document, which is known
            from the alias expansion check of the input documents. Returns True if the limit
            max_collection_expansion of the policy is exceeded and raises the error unless
            collect_errors is set. The (error-carrying) rule is parsed from the unmerged document
            then, so that the collection contains a rule for every document.
            """
            nonlocal expansion
            expansion += added_nodes
            if max_expansion is None or expansion <= max_expansion:
                return False
            expansion_error = SigmaCollectionError(
                "Collection actions 'global' and 'repeat' expand the collection to too many "
                "nodes",
                source=source,
            )
            if not collect_errors:
                raise expansion_error
            errors.append(expansion_error)
            parsed_rules.append(
                SigmaRule(
                    logsource=EmptyLogSource(),
                    detection=EmptySigmaDetections(),
                    errors=[expansion_error],
                    source=source,
                )
            )
            return True

        for i, rule in zip(range(1, len(rules) + 1), rules):
            if rule is None:  # empty YAML document, e.g. from a trailing '---'
                continue
            if isinstance(
                rule, SigmaRule
            ):  # Included rules are already parsed, skip collection action processing
                parsed_rules.append(rule)
                rule.source = source
            elif not isinstance(rule, dict):  # e.g. a bare string or a list as YAML document
                not_a_mapping = SigmaCollectionError(
                    f"Sigma collection document { i } is not a mapping but { type(rule).__name__ }",
                    source=source,
                )
                if collect_errors:
                    errors.append(not_a_mapping)
                else:
                    raise not_a_mapping
            else:
                try:  # reject alias bombs before global/repeat merging walks the document
                    rule_size = check_alias_expansion(
                        rule, SigmaCollectionError, source, policy=policy
                    )
                except SigmaCollectionError as expansion_error:
                    if collect_errors:
                        errors.append(expansion_error)
                        continue
                    raise
                action = rule.get("action")
                if action is None:  # no action defined
                    if "correlation" in rule:  # correlation rule - no global rule merge
                        parsed_correlation_rule: SigmaCorrelationRule = (
                            SigmaCorrelationRule.from_dict(
                                rule,
                                collect_errors,
                                source,
                                policy=policy,
                            )
                        )
                        # The policy is only needed for parsing. It isn't kept in the rule, because
                        # policies with the RE2 engine can't be copied with copy.deepcopy.
                        parsed_correlation_rule.policy = None
                        parsed_rules.append(parsed_correlation_rule)
                        errors.extend(parsed_correlation_rule.errors)  # Propagate errors from rule
                    elif "filter" in rule:  # filter - no global rule merge
                        parsed_filter_rule = SigmaFilter.from_dict(
                            rule,
                            collect_errors,
                            source,
                            policy=policy,
                        )
                        parsed_rules.append(parsed_filter_rule)
                        errors.extend(parsed_filter_rule.errors)  # Propagate errors from rule
                    else:  # merge with global rule and parse as simple rule
                        if global_rule and expansion_exceeded(global_size):
                            continue
                        # deep_dict_update writes into nested mappings. Leave the input documents
                        # intact so they can be parsed again for another backend.
                        merged_rule = (
                            deep_dict_update(deepcopy(rule), global_rule) if global_rule else rule
                        )
                        parsed_merged_rule = SigmaRule.from_dict(
                            merged_rule,
                            collect_errors,
                            source,
                            policy=policy,
                        )
                        parsed_rules.append(parsed_merged_rule)
                        errors.extend(parsed_merged_rule.errors)  # Propagate errors from rule
                        prev_rule = merged_rule
                        prev_size = rule_size + global_size
                elif action == "global":  # set global rule template
                    global_rule = rule.copy()
                    del global_rule["action"]
                    global_size = rule_size
                    prev_rule = global_rule
                    prev_size = global_size
                elif action == "reset":  # remove global rule
                    global_rule = dict()
                    global_size = 0
                elif (
                    action == "repeat"
                ):  # add content of current rule to previous rule and parse it
                    if expansion_exceeded(prev_size):
                        continue
                    repeated_rule = deep_dict_update(deepcopy(prev_rule), rule)
                    del repeated_rule["action"]
                    if prev_rule is global_rule:  # repeat directly after global modifies global
                        global_rule = repeated_rule
                        global_size += rule_size
                    prev_rule = repeated_rule
                    prev_size += rule_size
                    parsed_rule = SigmaRule.from_dict(
                        prev_rule, collect_errors, source, policy=policy
                    )
                    parsed_rules.append(parsed_rule)
                    errors.extend(parsed_rule.errors)  # Propagate errors from rule
                else:
                    exception = SigmaCollectionError(
                        f"Unknown Sigma collection action '{ action }' in rule { i }",
                        source=source,
                    )
                    if collect_errors:
                        errors.append(exception)
                    else:
                        raise exception

        return cls(
            init_rules=parsed_rules,
            errors=errors,
            collect_filters=collect_filters,
            resolve_references=resolve_references,
        )

    @classmethod
    def from_yaml(
        cls: type[Self],
        yaml_str: bytes | str | IO[Any],
        collect_errors: bool = False,
        source: SigmaRuleLocation | None = None,
        collect_filters: bool = False,
        resolve_references: bool = True,
        policy: "SigmaPolicy | None" = None,
    ) -> Self:
        """
        Generate a rule collection from a string containing one or multiple YAML documents.

        If the collect_errors parameters is set, exceptions are not raised while parsing but collected
        in the errors property individually for each Sigma rule and the whole SigmaCollection.

        If collect_filters is set, filters are only collected in the collection but not yet applied to the rules.

        The YAML is loaded with the restrictions of
        :class:`sigma.rule.base.SigmaYAMLRestrictions`, which are stricter than
        a plain YAML loader: duplicate keys, keys that are not strings and merge keys that add more
        mapping entries than max_alias_expansion of the policy allows are errors. YAML that can't
        be loaded is rejected as a whole with a :class:`sigma.exceptions.SigmaYAMLError`, which is
        raised or, if collect_errors is set, the only content of the collection.

        A document that is nested more levels deep than max_yaml_depth of the policy allows is
        rejected with a SigmaCollectionError and the other documents are loaded if collect_errors
        is set. If the nesting is too deep for the YAML parser itself, none of the documents can
        be loaded: the SigmaCollectionError is raised or the only content of the collection.
        """
        yaml_error: SigmaCollectionError | None = None
        try:
            documents = load_yaml_documents(yaml_str, policy)
        except RecursionError:  # the YAML parser calls itself for each nesting level
            yaml_error = SigmaCollectionError(
                "YAML is nested too deeply to be parsed", source=source
            )
        except yaml.YAMLError as e:
            yaml_error = SigmaYAMLError(f"Invalid YAML: {e}", source=source)
        except UnicodeDecodeError as e:
            yaml_error = SigmaYAMLError(f"Invalid encoding of YAML: {e}", source=source)
        if yaml_error is not None:
            if not collect_errors:
                raise yaml_error from None
            return cls(init_rules=[], errors=[yaml_error])
        return cls.from_dicts(
            documents,
            collect_errors,
            source,
            collect_filters,
            resolve_references,
            policy=policy,
        )

    @classmethod
    def resolve_paths(
        cls: type[Self],
        inputs: list[str | Path],
        recursion_pattern: str = "**/*.yml",
        follow_symlinks: bool = True,
    ) -> Iterable[Path]:
        """
        Resolve list of paths *inputs* that can contain files as well as directories into a flat list of
        files matching *resursion_pattern*.

        Only regular files are returned from a directory, but no directories, pipes or devices
        with a matching name. If *follow_symlinks* is False, files that are reached through a
        symbolic link below the directory are left out as well. Paths that are given in *inputs*
        themselves are always returned as they are.
        """
        paths = (  # Normalize all inputs into paths
            input if isinstance(input, Path) else Path(input) for input in inputs
        )
        paths_recurse = (  # Recurse into directories if provided
            (
                cls._files_in_directory(path, recursion_pattern, follow_symlinks)
                if path.is_dir()
                else (path,)
            )
            for path in paths
        )
        return (subpath for subpaths in paths_recurse for subpath in subpaths)  # Flatten the list

    @staticmethod
    def _files_in_directory(
        directory: Path, recursion_pattern: str, follow_symlinks: bool
    ) -> Iterator[Path]:
        """Yield the regular files in a directory that match the pattern, see resolve_paths."""
        resolved_directory = directory.resolve() if not follow_symlinks else directory
        for path in directory.glob(recursion_pattern):
            if not path.is_file():
                continue
            if not follow_symlinks:
                # Without symbolic links the file is where its path below the directory says.
                try:
                    expected = resolved_directory / path.relative_to(directory)
                    if path.resolve() != expected:
                        continue
                except (OSError, ValueError):
                    continue
            yield path

    @classmethod
    def load_ruleset(
        cls: type[Self],
        inputs: list[str | Path],
        collect_errors: bool = False,
        on_beforeload: Callable[[Path], Path | None] | None = None,
        on_load: Callable[[Path, SigmaCollection], SigmaCollection | None] | None = None,
        recursion_pattern: str = "**/*.yml",
        resolve_references: bool = True,
        policy: "SigmaPolicy | None" = None,
        follow_symlinks: bool = True,
    ) -> Self:
        """
        Load a ruleset from a list of files or directories and construct a :class:`SigmaCollection`
        object.

        :param inputs: List of strings and :class:`pathlib.Path` objects that reference files or
        directories that should be loaded.
        :param collect_errors: parse or verification errors are collected in :class:`SigmaRuleBase`
        objects instead of raising them immediately. Defaults to ``False``.
        :param on_beforeload: Optional function that is called for each path to a Sigma rule before the parsing and
        construction of the :class:`SigmaCollection` object is done. The path returned by this function is
        used as input. A rule path is skipped if ``None`` is returned.
        :param on_load: Optional function that is called after the :class:`SigmaCollection` was
        constructed from the path. The path and the SigmaCollection object are passed to this
        function and it is expected to return a :class:`SigmaCollection` object that is merged in
        the collection of the ruleset or ``None`` if the generated collection should be skipped.
        :param recursion_pattern: Pattern used to recurse into directories, defaults to ``**/*.yml``.
        :param policy: :class:`sigma.policy.SigmaPolicy` used for parsing the rules, defaults to
        ``sigma.policy.default_policy``.
        :param follow_symlinks: If ``False``, files that are reached through a symbolic link below
        a directory of *inputs* are not loaded. Set this for directories with content from
        untrusted sources, e.g. a cloned repository: a symbolic link can point to any file that
        the process can read, and the content of a YAML file ends up in the attributes of a rule or
        in error messages. Files and directories that are given in *inputs* themselves are loaded
        even if they are symbolic links. Defaults to ``True``.

        :return: :class:`SigmaCollection` of all sigma rules contained in given paths.

        """
        if not isinstance(inputs, Iterable) or isinstance(inputs, str):
            raise TypeError(
                "Parameter 'inputs' must be list of strings or pathlib.Path objects, not "
                + str(type(inputs))
            )

        paths = cls.resolve_paths(inputs, recursion_pattern, follow_symlinks)
        sigma_collections = list()
        for path in paths:
            if (
                on_beforeload is not None
            ):  # replace path with return value of on_beforeload function if provided
                result_path: Path | None = on_beforeload(path)
            else:
                result_path = path
            if result_path is not None:  # Skip if path is None
                # Load per-file collections without resolving references yet. The
                # final resolution will be done after merging all collections below.
                with result_path.open(encoding="utf-8") as fd:
                    sigma_collection = SigmaCollection.from_yaml(
                        fd,
                        collect_errors,
                        source=SigmaRuleLocation(result_path),
                        collect_filters=True,
                        resolve_references=False,
                        policy=policy,
                    )
                if (
                    on_load is not None
                ):  # replace SigmaCollection generated from file content with the return value from on_load function if provided
                    result_sigma_collection = on_load(result_path, sigma_collection)
                else:
                    result_sigma_collection = sigma_collection
                if result_sigma_collection is not None:  # Skip if nothing
                    sigma_collections.append(result_sigma_collection)

        # Finally merge all SigmaCollection's and return the result. Merge without
        # resolving references (we'll do a single resolution pass after merge).
        merged = cls.merge(sigma_collections, resolve_references=False)
        if resolve_references:
            merged.resolve_rule_references()
        return merged

    @classmethod
    def merge(
        cls: type[Self], collections: Iterable[SigmaCollection], resolve_references: bool = True
    ) -> Self:
        """Merge multiple SigmaCollection objects into one and return it."""
        return cls(
            init_rules=[
                rule for collection in collections for rule in collection.rules + collection.filters
            ],
            errors=[error for collection in collections for error in collection.errors],
            resolve_references=resolve_references,
        )

    def get_output_rules(self: Self) -> Iterable[SigmaRuleBase]:
        """Returns an iterator across all rules where the output property is set to true"""
        return (rule for rule in self.rules if rule._output)

    def get_unreferenced_rules(self: Self) -> Iterable[SigmaRuleBase]:
        """Returns an iterator across all rules that are not referenced by any other rule"""
        return (rule for rule in self.rules if not rule._backreferences)

    def __iter__(self: Self) -> Iterator[SigmaRuleBase]:
        return iter(self.rules)

    def __len__(self: Self) -> int:
        return len(self.rules)

    def __getitem__(self: Self, i: int | str | UUID) -> SigmaRule | SigmaCorrelationRule:
        """
        Return a rule by its position, its identifier (as UUID or string) or its name.

        :raises SigmaRuleNotFoundError: if there is no such rule.
        :raises SigmaAmbiguousRuleReferenceError: if different rules of the collection have the
            identifier or name. This is a SigmaRuleNotFoundError, too.
        """
        try:
            if isinstance(i, int):  # Index by position
                return self.rules[i]
            elif isinstance(i, UUID):  # Index by UUID
                return self._unambiguous(self.ids_to_rules[i], i in self.ambiguous_ids, i)
            elif isinstance(i, str):  # Index by UUID or name
                try:  # Try UUID first
                    rule_id = UUID(i)
                except ValueError:  # Try name if UUID fails
                    return self._unambiguous(self.names_to_rules[i], i in self.ambiguous_names, i)
                return self._unambiguous(
                    self.ids_to_rules[rule_id], rule_id in self.ambiguous_ids, i
                )
        except IndexError:
            raise SigmaRuleNotFoundError(f"Rule at position { i } not found in rule collection")
        except KeyError:
            raise SigmaRuleNotFoundError(f"Rule '{ i }' not found in rule collection")

    @staticmethod
    def _unambiguous(
        rule: SigmaRule | SigmaCorrelationRule, ambiguous: bool, reference: str | UUID
    ) -> SigmaRule | SigmaCorrelationRule:
        """Return the rule that was looked up unless other rules could be meant as well."""
        if ambiguous:
            raise SigmaAmbiguousRuleReferenceError(
                f"Rule '{ reference }' is ambiguous: different rules of the rule collection have "
                "this identifier or name"
            )
        return rule


def deep_dict_update(dest: dict[Any, Any], src: dict[Any, Any]) -> dict[Any, Any]:
    """
    Update the mapping dest with the items of the mapping src and return it. Mappings that both
    contain under the same key are merged in the same way. All other values of src, and mappings
    of src where dest has another value than a mapping, replace the value of dest.
    """
    for k, v in src.items():
        if isinstance(v, dict):
            existing = dest.get(k)
            dest[k] = deep_dict_update(existing if isinstance(existing, dict) else {}, v)
        else:
            dest[k] = v
    return dest
