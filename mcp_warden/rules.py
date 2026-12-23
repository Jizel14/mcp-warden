"""Per-argument rules. check() returns the arguments to forward, or raises Violation."""
from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlsplit

from .policy import ArgRule, ToolPolicy

HOST_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-.")


class Violation(Exception):
    pass


def resolve_under(value: str, root: Path) -> str:
    """Resolve symlinks and '..' and require the result to stay inside root."""
    if not value or "\x00" in value:
        raise Violation("empty path or NUL byte")
    root_real = os.path.realpath(root)
    real = os.path.realpath(os.path.join(root_real, value))
    if os.path.commonpath([root_real, real]) != root_real:
        raise Violation(f"path leaves the allowed root {root_real}")
    return real


def check_url(value: str, hosts: tuple[str, ...], schemes: tuple[str, ...]) -> None:
    # Refuse anything two URL parsers could read differently, then compare the parsed host.
    if not value.isascii() or "\\" in value or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        raise Violation("URL holds spaces, backslashes, control or non-ASCII characters")
    try:
        parts = urlsplit(value)
        _ = parts.port  # raises on a malformed port
    except ValueError as exc:
        raise Violation(f"malformed URL: {exc}") from exc
    if parts.scheme.lower() not in schemes:
        raise Violation(f"URL scheme {parts.scheme!r} is not allowed")
    if "@" in parts.netloc:
        raise Violation("URL with user information (user@host) is not allowed")
    host = (parts.hostname or "").removesuffix(".")
    if not host or not set(host) <= HOST_CHARS:
        raise Violation("URL host is missing or holds unusual characters")
    for allowed in hosts:
        if allowed.startswith("*."):
            if host.endswith(allowed[1:]) and len(host) > len(allowed) - 1:
                return
        elif host == allowed:
            return
    raise Violation(f"URL host {host!r} is not in the allowlist")


def _check_one(value, rule: ArgRule):
    if rule.enum is not None and not any(type(value) is type(a) and value == a for a in rule.enum):
        raise Violation("value is not one of the allowed values")
    needs_string = rule.regex or rule.under or rule.url_hosts or rule.max_length is not None
    if not needs_string:
        return value
    if not isinstance(value, str):
        raise Violation("value must be a string")
    if rule.max_length is not None and len(value) > rule.max_length:
        raise Violation(f"value is longer than {rule.max_length} characters")
    if rule.regex and not rule.regex.fullmatch(value):
        raise Violation("value does not match the required pattern")
    if rule.url_hosts:
        check_url(value, rule.url_hosts, rule.url_schemes)
    if rule.under:
        return resolve_under(value, rule.under)  # the server receives the path that was checked
    return value


def check(arguments: dict, policy: ToolPolicy) -> dict:
    if policy.args is None:
        return arguments
    if not policy.allow_unknown_args:
        unknown = set(arguments) - set(policy.args)
        if unknown:
            raise Violation(f"argument(s) not listed in the policy: {', '.join(sorted(unknown))[:200]}")
    out = dict(arguments)
    for name, rule in policy.args.items():
        if name not in arguments:
            if rule.required:
                raise Violation(f"argument {name!r} is required")
            continue
        try:
            out[name] = _check_one(arguments[name], rule)
        except Violation as exc:
            raise Violation(f"argument {name!r}: {exc}") from exc
    return out
