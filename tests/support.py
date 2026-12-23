"""Shared helpers: write a policy, start a real gateway subprocess in front of real server subprocesses."""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "examples"))

from client import Client  # noqa: E402

from mcp_warden.store import Store  # noqa: E402

ALLOW = {name: {"action": "allow"} for name in ("echo", "slow", "crash", "big", "env", "rpc_error", "poisoned")}
DEFAULT_TOOLS = {
    **ALLOW,
    "page": {"action": "allow", "reads_untrusted": True},
    "send": {"action": "allow", "sensitive": True},
}


def toml_value(value) -> str:
    if isinstance(value, dict):
        return "{" + ", ".join(f"{k} = {toml_value(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(v) for v in value) + "]"
    return json.dumps(value)  # strings, numbers and booleans are written the same way in TOML


def text_of(result: dict) -> str:
    return " ".join(c.get("text", "") for c in result["content"])


class GatewayCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "page.txt").write_text("a harmless page")

    def write_policy(self, tools=None, gateway=None, servers=("fake",)) -> Path:
        lines = ["[gateway]"]
        settings = {"admin_enabled": False, "call_timeout_seconds": 10, **(gateway or {})}
        lines += [f"{k} = {toml_value(v)}" for k, v in settings.items()]
        command = [sys.executable, str(TESTS / "fake_server.py"), str(self.dir)]
        for server in servers:
            lines += [f"[servers.{server}]", f"command = {toml_value(command)}"]
            for tool, table in (DEFAULT_TOOLS if tools is None else tools).items():
                lines.append(f"[servers.{server}.tools.{tool}]")
                lines += [f"{k} = {toml_value(v)}" for k, v in table.items()]
        path = self.dir / "policy.toml"
        path.write_text("\n".join(lines) + "\n")
        return path

    def start(self, **kwargs) -> Client:
        policy = self.write_policy(**kwargs)
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [str(ROOT), os.environ.get("PYTHONPATH")]))}
        log = (self.dir / "stderr.log").open("ab")
        self.addCleanup(log.close)
        client = Client([sys.executable, "-m", "mcp_warden", "run", "--policy", str(policy)], env=env, stderr=log)
        self.addCleanup(client.close)
        client.initialize()
        return client

    @property
    def store(self) -> Store:
        return Store(self.dir / ".warden")

    def server_calls(self) -> list[dict]:
        path = self.dir / "calls.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def calls_of(self, tool: str) -> int:
        return sum(c["tool"] == tool for c in self.server_calls())

    def wait_pending(self) -> dict:
        deadline = time.time() + 10
        while time.time() < deadline:
            if pending := self.store.list("pending"):
                return pending[0]
            time.sleep(0.05)
        self.fail("no pending approval appeared")
