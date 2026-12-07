"""Mask secrets in call arguments before they reach the audit log."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

MASK = "[REDACTED]"

_SECRET_KEY = re.compile(
    r"(pass(word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|auth(orization)?|"
    r"credential|private[_-]?key|cookie|session[_-]?id|card[_-]?number|cvv|ssn)",
    re.IGNORECASE,
)
_SECRET_VALUES = [
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),  # OpenAI / Anthropic style keys
    re.compile(r"(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}"),  # GitHub tokens
    re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS access key id
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),  # Slack tokens
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),  # JWT
]


class Redactor:
    """Replaces secret-looking keys and values. Never mutates its input."""

    def __init__(self, *, enabled: bool = True, max_chars: int = 2000, max_depth: int = 8) -> None:
        self.enabled = enabled
        self.max_chars = max_chars
        self.max_depth = max_depth

    def __call__(self, value: Any) -> Any:
        return self._walk(value, 0)

    def _walk(self, value: Any, depth: int) -> Any:
        if depth > self.max_depth:
            return "[...]"
        if isinstance(value, Mapping):
            out = {}
            for k, v in value.items():
                key = str(k)
                if self.enabled and _SECRET_KEY.search(key) and v not in (None, ""):
                    out[key] = MASK
                else:
                    out[key] = self._walk(v, depth + 1)
            return out
        if isinstance(value, (list, tuple, set, frozenset)):
            return [self._walk(v, depth + 1) for v in value]
        if isinstance(value, str):
            s = value
            if self.enabled:
                for pat in _SECRET_VALUES:
                    s = pat.sub(MASK, s)
            if len(s) > self.max_chars:
                s = s[: self.max_chars] + f"...[+{len(s) - self.max_chars} chars]"
            return s
        if value is None or isinstance(value, (bool, int, float)):
            return value
        return self._walk(repr(value), depth + 1)
