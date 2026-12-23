"""Tool pinning: a definition that changes after approval is blocked until a human approves it again."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path

from .policy import PolicyError
from .store import canonical, iso
from .taint import Scan

PINNED_KEYS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def fingerprint(definition: dict) -> str:
    return hashlib.sha256(canonical({k: definition[k] for k in PINNED_KEYS if k in definition}).encode()).hexdigest()


def scan_definition(definition: dict) -> tuple[dict, list[str]]:
    """Return the definition with hidden characters removed, and what looked wrong in it."""
    scan = Scan()
    clean = scan.clean({k: definition[k] for k in PINNED_KEYS if k in definition})
    findings = sorted({f"instruction-like text ({f})" for f in scan.flags})
    if scan.removed:
        findings.append(f"{scan.removed} hidden character(s)")
    return clean, findings


class LockFile:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.read()

    def read(self) -> dict:
        """A corrupt lock file is an error: treating it as empty would silently trust every tool again."""
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            tools = data["tools"]
            if not all(isinstance(v["sha256"], str) for v in tools.values()):
                raise ValueError("bad entry")
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise PolicyError(f"lock file {self.path} is unreadable or corrupt: {exc}") from exc
        return tools

    def pin(self, name: str, definition: dict, by: str) -> None:
        tools = self.read()
        tools[name] = {"sha256": fingerprint(definition), "approved_at": iso(time.time()), "by": by}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "tools": tools}, fh, indent=2, sort_keys=True)
        os.replace(tmp, self.path)

    def check(self, name: str, definition: dict, auto_pin: bool) -> str | None:
        """None if the tool may be used, else the reason it is blocked."""
        entry = self.read().get(name)
        if entry:
            if entry["sha256"] != fingerprint(definition):
                return "definition changed since it was approved"
            return None
        findings = scan_definition(definition)[1]
        if findings:
            return f"suspicious definition: {'; '.join(findings)}"
        if not auto_pin:
            return "not approved yet (pin = manual)"
        self.pin(name, definition, "first-use")
        return None
