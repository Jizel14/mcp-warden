"""Local HTTP admin API for approvals and the audit log. See docs/api.md."""
from __future__ import annotations

import hmac
import json
import os
import secrets
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .store import Conflict, Store

MAX_BODY = 10_000
STATUSES = ("pending", "approved", "rejected", "expired")


def load_token(state_dir: Path) -> str:
    """MCP_WARDEN_TOKEN, else a token generated once into a 0600 file."""
    token = os.environ.get("MCP_WARDEN_TOKEN")
    if token:
        if len(token) < 16 or not token.isascii():
            raise ValueError("MCP_WARDEN_TOKEN must be at least 16 ASCII characters")
        return token
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = state_dir / "admin.token"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        token = path.read_text(encoding="ascii").strip()
        if len(token) < 16:
            raise ValueError(f"{path} holds no usable token; delete it") from None
        return token
    token = secrets.token_urlsafe(32)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(token + "\n")
    return token


class AdminServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, host: str, port: int, store: Store, token: str) -> None:
        if ":" in host:
            self.address_family = socket.AF_INET6
        super().__init__((host, port), Handler)
        self.store, self.token = store, token
        port = self.server_address[1]
        names = {"127.0.0.1", "localhost", "[::1]", f"[{host}]" if ":" in host else host}
        self.allowed_hosts = {f"{n}:{port}" for n in names}


class Handler(BaseHTTPRequestHandler):
    server: AdminServer
    server_version = "mcp-warden"
    sys_version = ""
    timeout = 10

    def log_message(self, *args) -> None:  # nothing on stderr for each request
        pass

    def _reply(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _guard(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or hosts[0].lower() not in self.server.allowed_hosts:
            self._reply(403, {"error": "bad Host header"})
            return False
        given = self.headers.get("Authorization", "").encode("utf-8", "replace")
        if not hmac.compare_digest(given, f"Bearer {self.server.token}".encode()):
            self._reply(401, {"error": "missing or wrong bearer token"})
            return False
        return True

    def do_GET(self) -> None:
        if not self._guard():
            return
        url = urlsplit(self.path)
        query = {k: v[-1] for k, v in parse_qs(url.query).items()}
        store = self.server.store
        if url.path == "/v1/health":
            return self._reply(200, {"status": "ok", "version": __version__})
        if url.path == "/v1/approvals":
            status = query.get("status")
            if status is not None and status not in STATUSES:
                return self._reply(400, {"error": f"status must be one of {', '.join(STATUSES)}"})
            return self._reply(200, {"approvals": store.list(status)})
        if url.path.startswith("/v1/approvals/"):
            found = store.get(url.path.removeprefix("/v1/approvals/"))
            return self._reply(200, found) if found else self._reply(404, {"error": "not found"})
        if url.path == "/v1/audit":
            try:
                after, limit = int(query.get("after", 0)), int(query.get("limit", 100))
                if not (0 <= after < 2**62 and 1 <= limit <= 500):
                    raise ValueError
            except ValueError:
                return self._reply(400, {"error": "after must be >= 0, limit between 1 and 500"})
            events = store.audit_events(after, limit)
            return self._reply(200, {"events": events, "next_after": events[-1]["seq"] if events else after})
        self._reply(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._guard():
            return
        parts = urlsplit(self.path).path.split("/")
        if len(parts) != 5 or parts[1:3] != ["v1", "approvals"] or parts[4] != "decision":
            return self._reply(404, {"error": "not found"})
        if self.headers.get_content_type() != "application/json":
            return self._reply(415, {"error": "Content-Type must be application/json"})
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 < length <= MAX_BODY:
                raise ValueError
            body = json.loads(self.rfile.read(length))
            decision, note = body["decision"], body.get("note", "")
            if decision not in ("approve", "reject") or not isinstance(note, str):
                raise ValueError
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return self._reply(400, {"error": 'body must be {"decision": "approve"|"reject", "note": "..."}'})
        try:
            self._reply(200, self.server.store.decide(parts[3], decision, note))
        except KeyError:
            self._reply(404, {"error": "not found"})
        except Conflict as exc:
            self._reply(409, {"error": str(exc)})


def start_in_thread(host: str, port: int, store: Store, state_dir: Path) -> AdminServer | None:
    """Used by `run`. Another gateway may already serve the same port: that is not fatal."""
    token = load_token(state_dir)
    try:
        server = AdminServer(host, port, store, token)
    except OSError as exc:
        print(f"mcp-warden: admin API not started on {host}:{port}: {exc}", file=sys.stderr)
        return None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    if host not in ("127.0.0.1", "::1", "localhost"):
        print(f"mcp-warden: WARNING: admin API listens on {host} without TLS", file=sys.stderr)
    print(f"mcp-warden: admin API on {host}:{server.server_address[1]}", file=sys.stderr)
    return server
