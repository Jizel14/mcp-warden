"""SQLite state: the approval queue and the hash-chained audit log."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

GENESIS = "0" * 64
MAX_PENDING_PER_SESSION = 50

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL, server TEXT NOT NULL, tool TEXT NOT NULL,
  arguments TEXT NOT NULL, risk TEXT NOT NULL, reasons TEXT NOT NULL, taint_sources TEXT NOT NULL,
  status TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, decided_at REAL,
  note TEXT NOT NULL DEFAULT '', args_hash TEXT NOT NULL, consumed_at REAL
);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, session_id TEXT NOT NULL, event TEXT NOT NULL,
  data TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def args_hash(server: str, tool: str, arguments: dict) -> str:
    return hashlib.sha256(canonical([server, tool, arguments]).encode()).hexdigest()


def _chain_hash(seq: int, ts: str, session_id: str, event: str, data: str, prev: str) -> str:
    return hashlib.sha256(canonical([seq, ts, session_id, event, data, prev]).encode()).hexdigest()


class Conflict(Exception):
    """The approval was already decided or has expired."""


class Store:
    def __init__(self, state_dir: Path) -> None:
        state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = state_dir / "warden.db"
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        conn = sqlite3.connect(self.path, timeout=10)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
        finally:
            conn.close()

    @contextmanager
    def _tx(self):
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")
        finally:
            conn.close()

    # ---- audit ---------------------------------------------------------

    @staticmethod
    def _append(conn, session_id: str, event: str, data: dict) -> None:
        last = conn.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        seq, prev = (last["seq"] + 1, last["hash"]) if last else (1, GENESIS)
        ts, payload = iso(time.time()), canonical(data)
        digest = _chain_hash(seq, ts, session_id, event, payload, prev)
        conn.execute("INSERT INTO audit VALUES (?,?,?,?,?,?,?)", (seq, ts, session_id, event, payload, prev, digest))

    def audit(self, session_id: str, event: str, data: dict) -> None:
        with self._tx() as conn:
            self._append(conn, session_id, event, data)

    def audit_events(self, after: int = 0, limit: int = 100) -> list[dict]:
        with self._tx() as conn:
            rows = conn.execute("SELECT * FROM audit WHERE seq > ? ORDER BY seq LIMIT ?", (after, limit)).fetchall()
        return [{**dict(r), "data": _loads(r["data"])} for r in rows]

    def verify(self) -> tuple[bool, str, int, str]:
        """Return (ok, message, events, head_hash)."""
        with self._tx() as conn:
            prev, expected = GENESIS, 1
            for r in conn.execute("SELECT * FROM audit ORDER BY seq"):
                if r["seq"] != expected:
                    return False, f"gap: expected seq {expected}, found {r['seq']}", expected - 1, prev
                digest = _chain_hash(r["seq"], r["ts"], r["session_id"], r["event"], r["data"], r["prev_hash"])
                if r["prev_hash"] != prev or r["hash"] != digest:
                    return False, f"chain broken at seq {r['seq']}", expected - 1, prev
                prev, expected = r["hash"], expected + 1
        return True, "chain intact", expected - 1, prev

    # ---- approvals -------------------------------------------------------

    def _expire(self, conn) -> None:
        rows = conn.execute(
            "SELECT id, session_id FROM approvals WHERE expires_at <= ? AND consumed_at IS NULL "
            "AND status IN ('pending','approved')",
            (time.time(),),
        ).fetchall()
        for r in rows:
            conn.execute("UPDATE approvals SET status='expired' WHERE id=?", (r["id"],))
            self._append(conn, r["session_id"], "approval_expired", {"id": r["id"]})

    def request(
        self, *, session_id: str, server: str, tool: str, digest: str, arguments: dict, risk: str,
        reasons: list[str], taint_sources: list[str], ttl: float,
    ) -> tuple[str, str | None]:
        """Find or create the approval for this exact call.

        Returns (state, id) with state one of: consumed (go ahead, now used up), pending, rejected, expired, full.
        """
        with self._tx() as conn:
            self._expire(conn)
            row = conn.execute(
                "SELECT * FROM approvals WHERE session_id=? AND args_hash=? AND consumed_at IS NULL "
                "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (session_id, digest),
            ).fetchone()
            if row:
                if row["status"] in ("rejected", "expired"):
                    return row["status"], row["id"]
                # A decision only counts if the human saw every taint source present now.
                if set(taint_sources) <= set(_loads(row["taint_sources"])):
                    if row["status"] == "pending":
                        return "pending", row["id"]
                    conn.execute("UPDATE approvals SET consumed_at=? WHERE id=?", (time.time(), row["id"]))
                    self._append(conn, session_id, "approval_consumed", {"id": row["id"]})
                    return "consumed", row["id"]
                conn.execute("UPDATE approvals SET status='expired', expires_at=? WHERE id=?", (time.time(), row["id"]))
                self._append(conn, session_id, "approval_expired", {"id": row["id"], "why": "new taint source"})
            pending = conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE session_id=? AND status='pending'", (session_id,)
            ).fetchone()[0]
            if pending >= MAX_PENDING_PER_SESSION:
                return "full", None
            approval_id, now = secrets.token_hex(8), time.time()
            conn.execute(
                "INSERT INTO approvals (id,session_id,server,tool,arguments,risk,reasons,taint_sources,status,"
                "created_at,expires_at,args_hash) VALUES (?,?,?,?,?,?,?,?,'pending',?,?,?)",
                (approval_id, session_id, server, tool, canonical(arguments), risk, canonical(reasons),
                 canonical(taint_sources), now, now + ttl, digest),
            )
            self._append(conn, session_id, "approval_created", {
                "id": approval_id, "server": server, "tool": tool, "risk": risk, "args_hash": digest,
            })
        return "pending", approval_id

    def status(self, approval_id: str) -> str | None:
        with self._tx() as conn:
            self._expire(conn)
            row = conn.execute("SELECT status FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return row["status"] if row else None

    def get(self, approval_id: str) -> dict | None:
        with self._tx() as conn:
            self._expire(conn)
            row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return _public(row) if row else None

    def list(self, status: str | None = None, limit: int = 200) -> list[dict]:
        with self._tx() as conn:
            self._expire(conn)
            rows = conn.execute(
                "SELECT * FROM approvals WHERE (? IS NULL OR status=?) ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (status, status, limit),
            ).fetchall()
        return [_public(r) for r in rows]

    def decide(self, approval_id: str, decision: str, note: str = "", via: str = "api") -> dict:
        status = {"approve": "approved", "reject": "rejected"}[decision]
        with self._tx() as conn:
            self._expire(conn)
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if row is None:
                raise KeyError(approval_id)
            changed = conn.execute(
                "UPDATE approvals SET status=?, note=?, decided_at=? WHERE id=? AND status='pending' AND expires_at>?",
                (status, note[:500], time.time(), approval_id, time.time()),
            ).rowcount
            if not changed:
                raise Conflict(f"approval is already {row['status']}")
            self._append(conn, row["session_id"], "approval_decided", {"id": approval_id, "status": status, "via": via})
            row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return _public(row)


def _loads(text: str):
    return json.loads(text)


def _public(row) -> dict:
    return {
        "id": row["id"], "session_id": row["session_id"], "server": row["server"], "tool": row["tool"],
        "arguments": _loads(row["arguments"]), "risk": row["risk"], "reasons": _loads(row["reasons"]),
        "taint_sources": _loads(row["taint_sources"]), "status": row["status"],
        "created_at": iso(row["created_at"]), "expires_at": iso(row["expires_at"]),
        "decided_at": iso(row["decided_at"]), "note": row["note"], "args_hash": row["args_hash"],
    }
