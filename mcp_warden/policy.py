"""Load and validate the TOML policy. Any doubt is an error: the gateway then refuses to start."""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

ACTIONS = ("allow", "deny", "approve")
SERVER_NAME = re.compile(r"[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*")
TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")


class PolicyError(Exception):
    pass


@dataclass(frozen=True)
class ArgRule:
    regex: re.Pattern | None = None
    enum: tuple | None = None
    max_length: int | None = None
    under: Path | None = None
    url_hosts: tuple[str, ...] | None = None
    url_schemes: tuple[str, ...] = ("http", "https")
    required: bool = False


@dataclass(frozen=True)
class ToolPolicy:
    action: str = "deny"
    reads_untrusted: bool = False
    sensitive: bool = False
    args: dict[str, ArgRule] | None = None
    allow_unknown_args: bool = False


@dataclass(frozen=True)
class ServerPolicy:
    name: str
    command: tuple[str, ...]
    cwd: Path
    env: dict[str, str]
    env_passthrough: tuple[str, ...]
    default: ToolPolicy
    tools: dict[str, ToolPolicy] = field(default_factory=dict)

    def tool(self, name: str) -> ToolPolicy:
        return self.tools.get(name, self.default)


@dataclass(frozen=True)
class Policy:
    path: Path
    servers: dict[str, ServerPolicy]
    state_dir: Path
    lock_file: Path
    approval_ttl_seconds: float = 300.0
    approval_wait_seconds: float = 0.0
    call_timeout_seconds: float = 30.0
    startup_timeout_seconds: float = 15.0
    max_message_bytes: int = 1_048_576
    tainted_sensitive: str = "approve"
    pin: str = "first-use"
    admin_enabled: bool = True
    admin_host: str = "127.0.0.1"
    admin_port: int = 8765


def _fail(where: str, why: str):
    raise PolicyError(f"{where}: {why}")


def _table(value, where: str, allowed: set[str]) -> dict:
    if not isinstance(value, dict):
        _fail(where, "must be a table")
    unknown = set(value) - allowed
    if unknown:
        _fail(where, f"unknown key(s): {', '.join(sorted(unknown))}")
    return value


def _bool(table: dict, key: str, default: bool, where: str) -> bool:
    value = table.get(key, default)
    if not isinstance(value, bool):
        _fail(where, f"{key} must be true or false")
    return value


def _number(table: dict, key: str, default: float, where: str, low: float, high: float) -> float:
    value = table.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        _fail(where, f"{key} must be a number between {low} and {high}")
    return value


def _string(table: dict, key: str, default: str, where: str) -> str:
    value = table.get(key, default)
    if not isinstance(value, str) or not value:
        _fail(where, f"{key} must be a non-empty string")
    return value


def _strings(value, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        _fail(where, "must be a non-empty list of strings")
    return tuple(value)


def _choice(table: dict, key: str, default: str, choices: tuple, where: str) -> str:
    value = table.get(key, default)
    if value not in choices:
        _fail(where, f"{key} must be one of: {', '.join(choices)}")
    return value


def _arg_rule(value, where: str, base: Path) -> ArgRule:
    keys = {"regex", "enum", "max_length", "under", "url_hosts", "url_schemes", "required"}
    t = _table(value, where, keys)
    if not t:
        _fail(where, "empty rule")
    regex = None
    if "regex" in t:
        try:
            regex = re.compile(_string(t, "regex", "", where))
        except re.error as exc:
            _fail(where, f"bad regex: {exc}")
    enum = None
    if "enum" in t:
        if not isinstance(t["enum"], list) or not t["enum"] or not all(
            isinstance(v, (str, int, float, bool)) for v in t["enum"]
        ):
            _fail(where, "enum must be a non-empty list of strings, numbers or booleans")
        enum = tuple(t["enum"])
    max_length = None
    if "max_length" in t:
        max_length = int(_number(t, "max_length", 0, where, 0, 10_000_000))
    under = (base / _string(t, "under", "", where)).resolve() if "under" in t else None
    hosts = None
    if "url_hosts" in t:
        hosts = tuple(h.lower() for h in _strings(t["url_hosts"], f"{where}.url_hosts"))
        for host in hosts:
            if not re.fullmatch(r"(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*", host):
                _fail(where, f"bad host {host!r} (use 'example.com' or '*.example.com')")
    schemes = ("http", "https")
    if "url_schemes" in t:
        if hosts is None:
            _fail(where, "url_schemes needs url_hosts")
        schemes = tuple(s.lower() for s in _strings(t["url_schemes"], f"{where}.url_schemes"))
    return ArgRule(regex, enum, max_length, under, hosts, schemes, _bool(t, "required", False, where))


def _tool(value, where: str, base: Path, inherit: ToolPolicy) -> ToolPolicy:
    t = _table(value, where, {"action", "reads_untrusted", "sensitive", "args", "allow_unknown_args"})
    args = None
    if "args" in t:
        if not isinstance(t["args"], dict):
            _fail(where, "args must be a table")
        args = {name: _arg_rule(rule, f"{where}.args.{name}", base) for name, rule in t["args"].items()}
    if "action" not in t:
        _fail(where, "action is required")
    return ToolPolicy(
        action=_choice(t, "action", "deny", ACTIONS, where),
        reads_untrusted=_bool(t, "reads_untrusted", inherit.reads_untrusted, where),
        sensitive=_bool(t, "sensitive", inherit.sensitive, where),
        args=args,
        allow_unknown_args=_bool(t, "allow_unknown_args", False, where),
    )


def _server(name: str, value, base: Path) -> ServerPolicy:
    where = f"servers.{name}"
    if not SERVER_NAME.fullmatch(name) or "__" in name:
        _fail(where, "server names use letters, digits, '-' and single '_'")
    keys = {"command", "cwd", "env", "env_passthrough", "default", "reads_untrusted", "sensitive", "tools"}
    t = _table(value, where, keys)
    if "command" not in t:
        _fail(where, "command is required")
    env = t.get("env", {})
    if not isinstance(env, dict) or not all(isinstance(v, str) for v in env.values()):
        _fail(where, "env must be a table of strings")
    passthrough = _strings(t["env_passthrough"], f"{where}.env_passthrough") if "env_passthrough" in t else ()
    default = ToolPolicy(
        action=_choice(t, "default", "deny", ACTIONS, where),
        reads_untrusted=_bool(t, "reads_untrusted", False, where),
        sensitive=_bool(t, "sensitive", False, where),
    )
    tools_table = t.get("tools", {})
    if not isinstance(tools_table, dict):
        _fail(where, "tools must be a table")
    tools = {}
    for tool_name, tool_value in tools_table.items():
        if not TOOL_NAME.fullmatch(tool_name):
            _fail(where, f"bad tool name {tool_name!r}")
        tools[tool_name] = _tool(tool_value, f"{where}.tools.{tool_name}", base, default)
    return ServerPolicy(
        name=name,
        command=_strings(t["command"], f"{where}.command"),
        cwd=(base / _string(t, "cwd", ".", where)).resolve(),
        env=dict(env),
        env_passthrough=passthrough,
        default=default,
        tools=tools,
    )


def load(path: str | Path) -> Policy:
    path = Path(path).resolve()
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read {path}: {exc}") from exc
    base = path.parent
    _table(data, "policy", {"gateway", "servers"})
    keys = {
        "state_dir", "lock_file", "approval_ttl_seconds", "approval_wait_seconds", "call_timeout_seconds",
        "startup_timeout_seconds", "max_message_bytes", "tainted_sensitive", "pin", "admin_enabled",
        "admin_host", "admin_port",
    }
    g = _table(data.get("gateway", {}), "gateway", keys)
    servers = data.get("servers")
    if not isinstance(servers, dict) or not servers:
        _fail("servers", "at least one [servers.<name>] table is required")
    w = "gateway"
    return Policy(
        path=path,
        servers={name: _server(name, value, base) for name, value in servers.items()},
        state_dir=(base / _string(g, "state_dir", ".warden", w)).resolve(),
        lock_file=(base / _string(g, "lock_file", f"{path.stem}.lock.json", w)).resolve(),
        approval_ttl_seconds=_number(g, "approval_ttl_seconds", 300, w, 0.1, 86_400),
        approval_wait_seconds=_number(g, "approval_wait_seconds", 0, w, 0, 3600),
        call_timeout_seconds=_number(g, "call_timeout_seconds", 30, w, 0.1, 3600),
        startup_timeout_seconds=_number(g, "startup_timeout_seconds", 15, w, 0.1, 600),
        max_message_bytes=int(_number(g, "max_message_bytes", 1_048_576, w, 1024, 64 * 1024 * 1024)),
        tainted_sensitive=_choice(g, "tainted_sensitive", "approve", ("approve", "deny"), w),
        pin=_choice(g, "pin", "first-use", ("first-use", "manual"), w),
        admin_enabled=_bool(g, "admin_enabled", True, w),
        admin_host=_string(g, "admin_host", "127.0.0.1", w),
        admin_port=int(_number(g, "admin_port", 8765, w, 0, 65535)),
    )
