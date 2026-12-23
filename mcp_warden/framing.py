"""MCP stdio framing: one JSON-RPC message per line, with a size cap."""
from __future__ import annotations

import json

OVERSIZE = object()


class LineSplitter:
    """Split a byte stream into lines. A line longer than the cap is dropped and reported once."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        self._buf = bytearray()
        self._discarding = False

    def feed(self, chunk: bytes) -> list:
        out: list = []
        start = 0
        while True:
            end = chunk.find(b"\n", start)
            piece = chunk[start:] if end < 0 else chunk[start:end]
            if not self._discarding:
                if len(self._buf) + len(piece) > self.max_bytes:
                    self._buf.clear()
                    self._discarding = True
                    out.append(OVERSIZE)
                else:
                    self._buf += piece
            if end < 0:
                return out
            if not self._discarding:
                line = bytes(self._buf).strip()
                if line:
                    out.append(line)
            self._buf.clear()
            self._discarding = False
            start = end + 1


def _reject_constant(name: str):
    raise ValueError(f"not JSON: {name}")


def decode(line: bytes):
    """Parse one line. Raises ValueError on anything that is not strict JSON."""
    try:
        return json.loads(line.decode("utf-8"), parse_constant=_reject_constant)
    except RecursionError as exc:
        raise ValueError("JSON nested too deeply") from exc


def encode(message: dict) -> bytes:
    # ensure_ascii keeps the output valid even when a string holds a lone surrogate.
    return json.dumps(message, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
