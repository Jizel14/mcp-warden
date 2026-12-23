"""A very small synchronous MCP client over stdio, for the demo and the tests."""
from __future__ import annotations

import json
import queue
import subprocess
import threading


class Client:
    def __init__(self, command: list[str], *, cwd=None, env=None, stderr=None) -> None:
        self.proc = subprocess.Popen(
            command, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr
        )
        self.lines: queue.Queue = queue.Queue()
        self.responses: dict = {}
        self.next_id = 0
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        for line in self.proc.stdout:
            self.lines.put(json.loads(line))
        self.lines.put(None)

    def send_raw(self, data: bytes) -> None:
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, message: dict) -> None:
        self.send_raw(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")

    def start_request(self, method: str, params: dict | None = None, request_id=None):
        if request_id is None:
            self.next_id += 1
            request_id = self.next_id
        self.send({"id": request_id, "method": method, "params": params or {}})
        return request_id

    def read(self, timeout: float = 20) -> dict:
        message = self.lines.get(timeout=timeout)
        if message is None:
            raise RuntimeError("the server closed its output")
        return message

    def wait(self, request_id, timeout: float = 20) -> dict:
        while request_id not in self.responses:
            message = self.read(timeout)
            if "id" in message:
                self.responses[message["id"]] = message
        return self.responses.pop(request_id)

    def request(self, method: str, params: dict | None = None) -> dict:
        return self.wait(self.start_request(method, params))

    def initialize(self) -> dict:
        reply = self.request("initialize", {
            "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "demo", "version": "0"},
        })
        self.send({"method": "notifications/initialized"})
        return reply

    def call(self, tool: str, **arguments) -> dict:
        reply = self.request("tools/call", {"name": tool, "arguments": arguments})
        return reply.get("result") or reply

    def tool_names(self) -> list[str]:
        return [t["name"] for t in self.request("tools/list")["result"]["tools"]]

    def close(self) -> None:
        try:
            self.proc.stdin.close()
        except BrokenPipeError:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
