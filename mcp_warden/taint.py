"""Session-level taint: once untrusted text has reached the agent, the session stays tainted."""
from __future__ import annotations

import re

from pguard import sanitize

MAX_CORPUS_CHARS = 2_000_000
TOKEN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?://[^\s\"'<>)\]]+")


class Scan:
    """What the sanitiser found across every string of one tool result."""

    def __init__(self) -> None:
        self.texts: list[str] = []
        self.hidden: list[str] = []
        self.removed = 0
        self.flags: list[str] = []

    def clean(self, value, depth: int = 0):
        if depth > 60:
            return "[too deeply nested, removed by mcp-warden]"
        if isinstance(value, str):
            text, report = sanitize(value)
            self.texts.append(text)
            self.hidden.extend(report.hidden_payloads)
            self.removed += sum(report.counts.values())
            self.flags.extend(h.pattern for h in report.hits)
            return text
        if isinstance(value, list):
            return [self.clean(v, depth + 1) for v in value]
        if isinstance(value, dict):
            return {self.clean(k, depth + 1): self.clean(v, depth + 1) for k, v in value.items()}
        return value


def strings_in(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings_in(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings_in(v)


class Taint:
    def __init__(self) -> None:
        self.sources: list[str] = []
        self.flags: dict[str, set[str]] = {}
        self.removed: dict[str, int] = {}
        self._corpus: list[tuple[str, str]] = []
        self._size = 0
        self.truncated = False

    @property
    def tainted(self) -> bool:
        return bool(self.sources)

    def record(self, source: str, scan: Scan) -> None:
        if source not in self.sources:
            self.sources.append(source)
        self.flags.setdefault(source, set()).update(scan.flags)
        self.removed[source] = self.removed.get(source, 0) + scan.removed
        for text in scan.texts + scan.hidden:
            if self._size + len(text) > MAX_CORPUS_CHARS:
                self.truncated = True
                break
            self._corpus.append((source, text.casefold()))
            self._size += len(text)

    def matches(self, arguments: dict) -> list[tuple[str, str, str]]:
        """Argument values (or addresses and URLs inside them) that appear in untrusted text."""
        found = []
        for name, value in arguments.items():
            needles = []
            for text in strings_in(value):
                if len(text.strip()) >= 6:
                    needles.append(text.strip())
                needles.extend(TOKEN.findall(text))
            for needle in dict.fromkeys(needles):
                folded = needle.casefold()
                source = next((s for s, text in self._corpus if folded in text), None)
                if source:
                    found.append((name, needle[:120], source))
        return found

    def reasons(self, arguments: dict) -> tuple[list[str], bool]:
        """Human-readable reasons, and whether there is direct evidence of influence."""
        out = [f"session is tainted: it received untrusted content from {', '.join(self.sources)}"]
        evidence = False
        for source in self.sources:
            if self.flags.get(source):
                evidence = True
                out.append(f"instruction-like text in {source} ({', '.join(sorted(self.flags[source]))})")
            if self.removed.get(source):
                evidence = True
                out.append(f"{self.removed[source]} hidden character(s) removed from {source}")
        for name, needle, source in self.matches(arguments)[:10]:
            evidence = True
            out.append(f"argument {name!r} holds {needle!r}, which appears in untrusted text from {source}")
        if self.truncated:
            out.append("untrusted text exceeded the in-memory limit; value matching is incomplete")
        return out, evidence
