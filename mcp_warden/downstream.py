"""One stdio MCP server started by the gateway."""
from __future__ import annotations

import asyncio
import itertools
import os
import sys

from . import __version__, framing
from .policy import ServerPolicy

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
BASE_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT", "USER")
MAX_TOOL_PAGES = 50


class ServerError(Exception):
    """The server is gone, timed out, or sent something unusable."""


class RemoteError(Exception):
    """The server answered with a JSON-RPC error."""

    def __init__(self, error: dict) -> None:
        super().__init__(str(error.get("message", "error")))
        self.code = error.get("code") if isinstance(error.get("code"), int) else -32603


class Downstream:
    def __init__(self, policy: ServerPolicy, max_bytes: int, on_list_changed) -> None:
        self.policy = policy
        self.name = policy.name
        self.max_bytes = max_bytes
        self.on_list_changed = on_list_changed
        self.proc: asyncio.subprocess.Process | None = None
        self.dead: str | None = "not started"
        self._ids = itertools.count(1)
        self._pending: dict[int, asyncio.Future] = {}
        self._reader: asyncio.Task | None = None
        self._write_lock = asyncio.Lock()

    async def start(self, timeout: float) -> None:
        env = {k: os.environ[k] for k in (*BASE_ENV, *self.policy.env_passthrough) if k in os.environ}
        env.update(self.policy.env)
        try:
            self.proc = await asyncio.create_subprocess_exec(
                *self.policy.command, cwd=self.policy.cwd, env=env,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            self.dead = f"could not start: {exc}"
            raise ServerError(self.dead) from exc
        self.dead = None
        self._reader = asyncio.create_task(self._read())
        result = await self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSIONS[0], "capabilities": {},
            "clientInfo": {"name": "mcp-warden", "version": __version__},
        }, timeout)
        if result.get("protocolVersion") not in PROTOCOL_VERSIONS:
            self.dead = "unsupported protocol version"
            raise ServerError(self.dead)
        await self.notify("notifications/initialized")

    async def _send(self, message: dict) -> None:
        if self.dead or not self.proc or not self.proc.stdin:
            raise ServerError(f"server {self.name!r} is not running ({self.dead})")
        try:
            async with self._write_lock:
                self.proc.stdin.write(framing.encode(message))
                await self.proc.stdin.drain()
        except (ConnectionError, RuntimeError) as exc:
            raise ServerError(f"server {self.name!r} closed its input") from exc

    async def notify(self, method: str, params: dict | None = None) -> None:
        await self._send({"jsonrpc": "2.0", "method": method, **({"params": params} if params else {})})

    async def request(self, method: str, params: dict, timeout: float) -> dict:
        request_id = next(self._ids)  # our own ids: the agent's ids never reach a server
        future = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future
        try:
            async with asyncio.timeout(timeout):
                await self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
                return await future
        except TimeoutError:
            await self._cancel(request_id, "timeout")
            raise ServerError(f"server {self.name!r} did not answer {method} within {timeout}s") from None
        except asyncio.CancelledError:
            await self._cancel(request_id, "cancelled by client")
            raise
        finally:
            self._pending.pop(request_id, None)

    async def _cancel(self, request_id: int, reason: str) -> None:
        try:
            async with asyncio.timeout(1):
                await self.notify("notifications/cancelled", {"requestId": request_id, "reason": reason})
        except (ServerError, TimeoutError):
            pass

    async def list_tools(self, timeout: float) -> list[dict]:
        tools, cursor = [], None
        for _ in range(MAX_TOOL_PAGES):
            result = await self.request("tools/list", {"cursor": cursor} if cursor else {}, timeout)
            page = result.get("tools")
            if not isinstance(page, list):
                raise ServerError(f"server {self.name!r} sent a bad tools/list")
            tools.extend(t for t in page if isinstance(t, dict) and isinstance(t.get("name"), str))
            cursor = result.get("nextCursor")
            if not cursor:
                return tools
        raise ServerError(f"server {self.name!r} has too many tool pages")

    def _fail_pending(self, why: str) -> None:
        for future in self._pending.values():
            if not future.done():
                future.set_exception(ServerError(why))

    async def _read(self) -> None:
        splitter = framing.LineSplitter(self.max_bytes)
        try:
            while chunk := await self.proc.stdout.read(65536):
                for line in splitter.feed(chunk):
                    if line is framing.OVERSIZE:
                        # The id is unknown, so every waiting call on this server fails.
                        self._fail_pending(f"server {self.name!r} sent a message over the size limit")
                        continue
                    await self._handle(line)
        finally:
            self.dead = self.dead or "process exited or closed its output"
            self._fail_pending(f"server {self.name!r} stopped while a call was running")

    async def _handle(self, line: bytes) -> None:
        try:
            msg = framing.decode(line)
        except ValueError:
            print(f"mcp-warden: {self.name}: ignored a line that is not JSON", file=sys.stderr)
            return
        if not isinstance(msg, dict):
            return
        method, msg_id = msg.get("method"), msg.get("id")
        if isinstance(method, str):
            if method == "notifications/tools/list_changed":
                self.on_list_changed()
            elif msg_id is not None:  # server-to-client requests: only ping is supported
                answer = {"result": {}} if method == "ping" else {"error": {"code": -32601, "message": "unsupported"}}
                try:
                    await self._send({"jsonrpc": "2.0", "id": msg_id, **answer})
                except ServerError:
                    pass
            return
        future = self._pending.get(msg_id) if type(msg_id) is int else None
        if future is None or future.done():
            return
        if isinstance(msg.get("error"), dict):
            future.set_exception(RemoteError(msg["error"]))
        elif isinstance(msg.get("result"), dict):
            future.set_result(msg["result"])
        else:
            future.set_exception(ServerError(f"server {self.name!r} sent a malformed response"))

    async def close(self) -> None:
        self.dead = self.dead or "closed"
        if not self.proc:
            return
        if self.proc.stdin:
            self.proc.stdin.close()
        for stop in (None, self.proc.terminate, self.proc.kill):
            if stop:
                try:
                    stop()
                except ProcessLookupError:
                    break
            try:
                async with asyncio.timeout(2):
                    await self.proc.wait()
                break
            except TimeoutError:
                continue
        if self._reader:
            self._reader.cancel()
            await asyncio.gather(self._reader, return_exceptions=True)
