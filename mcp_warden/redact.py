"""Remove secret-looking values before anything is written to disk. Pattern based, so it can miss."""
from __future__ import annotations

import re

SECRET_KEY = re.compile(
    r"pass(word|wd)?$|passwd|password|secret|token|api[_-]?key|authorization|cookie|private[_-]?key|credential",
    re.IGNORECASE,
)
SECRET_VALUE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"
    r"|\b(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
    r"|\b[Bb]earer\s+[A-Za-z0-9._~+/=-]{8,}"
    r"|(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"
)
MARK = "[redacted]"


def redact(value, depth: int = 0):
    if depth > 40:
        return "[too deep]"
    if isinstance(value, dict):
        return {
            redact(k, depth + 1): MARK if SECRET_KEY.search(str(k)) else redact(v, depth + 1) for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v, depth + 1) for v in value]
    if isinstance(value, str):
        return SECRET_VALUE.sub(MARK, value)
    return value
