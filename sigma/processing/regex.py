from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, cast, TYPE_CHECKING

if TYPE_CHECKING:
    from sigma.policy.regex_engine import RegexEngine, RegexPattern
    from sigma.processing.pipeline import ProcessingPipeline


def regex_work(pattern: Any, string: str, min_size: int = 1) -> int:
    """
    Return the work of searching *string* with the compiled *pattern*: the length of the string
    multiplied by the size of the compiled pattern, which bounds the time of a search with RE2. The
    length of the pattern is used if the regex engine doesn't tell the size of the compiled pattern.
    *min_size* is the smallest pattern size that is charged. It accounts for work that the caller
    does per character besides matching.
    """
    size = getattr(pattern, "programsize", None)
    if not isinstance(size, int):
        source = getattr(pattern, "pattern", "")
        size = len(source) if isinstance(source, (str, bytes)) else 0
    return len(string) * max(size, min_size)


@dataclass
class ProcessingRegularExpressionMixin:
    """Mixin providing shared regex engine resolution and operation helpers.

    Intended for ProcessingCondition and Transformation subclasses that work with
    regular expressions.  Concrete classes must expose a ``_pipeline`` attribute.
    """

    if TYPE_CHECKING:
        _pipeline: ProcessingPipeline | None

    _re: RegexPattern | None = field(init=False, default=None, repr=False, compare=False)
    _re_engine: RegexEngine | None = field(init=False, default=None, repr=False, compare=False)

    def resolve_regex_engine(self) -> RegexEngine:
        """Return the effective regex engine for this processing context."""
        from sigma.policy import default_policy

        _pipeline = getattr(self, "_pipeline", None)
        if _pipeline is None:
            _policy = getattr(self, "policy", None)
            if _policy is not None:
                return _policy.regex_engine  # type: ignore[no-any-return]
            return default_policy.regex_engine
        return _pipeline.resolve_regex_engine()  # type: ignore[no-any-return]

    def compile_regex(self, pattern: str) -> RegexPattern:
        """Compile and cache *pattern* with the resolved engine.

        Uses the cached compiled pattern when the active engine is unchanged.
        Recompiles automatically when the engine has changed (e.g. after a pipeline
        with a different policy is attached).
        """
        engine = self.resolve_regex_engine()
        if getattr(self, "_re", None) is None or getattr(self, "_re_engine", None) is not engine:
            self._re = engine.compile(pattern)
            self._re_engine = engine
        compiled = self._re
        assert compiled is not None
        return compiled

    def charge_regex_work(self, compiled: Any, string: str, min_size: int = 1) -> None:
        """
        Charge the search of *string* with the *compiled* pattern to the regular expression budget
        of the processing pipeline (max_regex_work of the policy), see :func:`regex_work`. Raises
        a SigmaTransformationError if the budget for the current rule is exceeded. Nothing is
        charged outside of a processing pipeline.
        """
        pipeline = getattr(self, "_pipeline", None)
        if pipeline is not None and isinstance(string, str):
            pipeline.charge_regex_work(regex_work(compiled, string, min_size))

    def regex_match(self, pattern: str, string: str) -> Any:
        """Return the match object (or None) for *pattern* against *string*."""
        compiled = self.compile_regex(pattern)
        self.charge_regex_work(compiled, string)
        return compiled.match(string)

    def regex_sub(self, pattern: str, replacement: Any, string: str) -> str:
        """Return *string* with all *pattern* matches replaced by *replacement*."""
        compiled = self.compile_regex(pattern)
        self.charge_regex_work(compiled, string)
        return compiled.sub(replacement, string)

    def regex_finditer(self, pattern: str, string: str, min_size: int = 1) -> Any:
        """Return an iterator over all non-overlapping matches of *pattern* in *string*. The
        search is charged with a pattern size of at least *min_size*."""
        compiled = self.compile_regex(pattern)
        self.charge_regex_work(compiled, string, min_size)
        return compiled.finditer(string)
