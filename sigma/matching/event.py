from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

# Escape sequence in a JSON string
_JSON_ESCAPE = re.compile(r"\\(?:u[0-9a-f]{4}|.)")

# What json.dumps escapes with ensure_ascii=False, by escape sequence
_JSON_UNESCAPED = {json.dumps(char)[1:-1]: char for char in [*map(chr, range(32)), '"', "\\"]}


@dataclass(frozen=True)
class EventLogSource:
    """Lightweight logsource descriptor for events."""

    category: str | None = None
    product: str | None = None
    service: str | None = None

    def as_tuple(self) -> tuple[str | None, str | None, str | None]:
        return (self.category, self.product, self.service)


@dataclass
class Event:
    """A parsed log event to be matched against Sigma rules."""

    timestamp: datetime
    logsource: EventLogSource
    data: dict[str, Any]
    raw: str | None = None
    _raw_cache: str | None = field(init=False, default=None, repr=False, compare=False)
    _flat_cache: bool | None = field(init=False, default=None, repr=False, compare=False)

    def is_flat(self) -> bool:
        """Return if the event data contains no nested objects and lists.

        The result is cached, the event data shouldn't be changed after the event was matched.
        """
        if self._flat_cache is None:
            self._flat_cache = not any(
                isinstance(value, (dict, list)) for value in self.data.values()
            )
        return self._flat_cache

    def get_raw(self) -> str:
        """Return raw log representation, falling back to JSON-serialized data.

        The fallback contains the values unescaped, e.g. ``C:\\Windows`` with one backslash, so that
        keywords are found in it. Values that JSON can't represent, like timestamps, are
        contained as their string representation.
        """
        if self.raw is not None:
            return self.raw
        if self._raw_cache is None:
            self._raw_cache = _JSON_ESCAPE.sub(
                lambda escape: _JSON_UNESCAPED[escape[0]],
                json.dumps(self.data, ensure_ascii=False, default=str),
            )
        return self._raw_cache
