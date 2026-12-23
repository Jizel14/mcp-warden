"""Command line."""
from __future__ import annotations

import argparse
import asyncio
import functools
import json
import sys

from . import admin, policy
from .gateway import Gateway, serve_stdio
from .pinning import scan_definition
from .store import Conflict, Store


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcp-warden", description="Security gateway for MCP tool calls.")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--policy", default="policy.toml", help="policy file (default: policy.toml)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", parents=[common], help="speak MCP on stdin/stdout")
    sub.add_parser("check", parents=[common], help="validate the policy file")
    sub.add_parser("admin", parents=[common], help="serve only the HTTP admin API")

    approvals = sub.add_parser("approvals", help="the approval queue").add_subparsers(dest="action", required=True)
    listing = approvals.add_parser("list", parents=[common])
    listing.add_argument("--status", choices=admin.STATUSES, default="pending")
    listing.add_argument("--all", action="store_true", help="every status")
    for action in ("approve", "reject"):
        p = approvals.add_parser(action, parents=[common])
        p.add_argument("id")
        p.add_argument("--note", default="")

    audit = sub.add_parser("audit", help="the audit log").add_subparsers(dest="action", required=True)
    verify = audit.add_parser("verify", parents=[common])
    verify.add_argument("--expect-head", help="a head hash you noted earlier; detects truncation or rewrite")

    tools = sub.add_parser("tools", help="tool pinning").add_subparsers(dest="action", required=True)
    tools.add_parser("list", parents=[common])
    approve = tools.add_parser("approve", parents=[common])
    approve.add_argument("name", help="server__tool, as shown by 'tools list'")
    return parser


async def _tools(cfg: policy.Policy, args) -> int:
    gateway = Gateway(cfg, lambda _data: None)
    try:
        await gateway.start()
        found = {f"{s}__{t}": d for s, defs in gateway.definitions.items() for t, d in defs.items()}
        if args.action == "approve":
            if args.name not in found:
                print(f"no such tool: {args.name}", file=sys.stderr)
                return 1
            clean, findings = scan_definition(found[args.name])
            # ASCII JSON, so hidden characters in the raw definition show up as escapes.
            print(json.dumps(found[args.name], indent=2, ensure_ascii=True))
            for finding in findings:
                print(f"WARNING: {finding}")
            gateway.lock_file.pin(args.name, found[args.name], "cli")
            gateway.store.audit(gateway.session_id, "pin", {"tool": args.name, "by": "cli"})
            print(f"approved {args.name}")
            return 0
        pinned = gateway.lock_file.read()
        for name, definition in sorted(found.items()):
            server, _, tool = name.partition("__")
            action = cfg.servers[server].tool(tool).action
            state = "hidden (deny)"
            if action != "deny":
                reason = gateway.lock_file.check(name, definition, False)
                if reason and name not in pinned and not scan_definition(definition)[1]:
                    state = "not pinned yet"
                else:
                    state = f"BLOCKED: {reason}" if reason else "pinned"
            print(f"{name:32} {action:8} {state}")
        return 0
    finally:
        await gateway.close()


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        cfg = policy.load(args.policy)
        if args.command == "check":
            print(f"ok: {len(cfg.servers)} server(s)")
            return 0
        if args.command == "run":
            factory = None
            if cfg.admin_enabled:
                factory = functools.partial(
                    admin.start_in_thread, cfg.admin_host, cfg.admin_port, state_dir=cfg.state_dir
                )
            asyncio.run(serve_stdio(cfg, factory))
            return 0
        if args.command == "tools":
            return asyncio.run(_tools(cfg, args))
        store = Store(cfg.state_dir)
        if args.command == "admin":
            server = admin.AdminServer(cfg.admin_host, cfg.admin_port, store, admin.load_token(cfg.state_dir))
            print(f"admin API on {cfg.admin_host}:{server.server_address[1]} (Ctrl-C to stop)", file=sys.stderr)
            server.serve_forever()
        elif args.command == "audit":
            ok, message, count, head = store.verify()
            if ok and args.expect_head:
                if not any(e == args.expect_head for e in _hashes(store)):
                    ok, message = False, "the expected head hash is not in the log (truncated or rewritten)"
            print(f"{'OK' if ok else 'FAIL'}: {message}; {count} event(s); head {head}")
            return 0 if ok else 1
        elif args.action == "list":
            print(json.dumps(store.list(None if args.all else args.status), indent=2, ensure_ascii=True))
        else:
            done = store.decide(args.id, args.action, args.note, via="cli")
            print(f"{done['id']}: {done['status']}")
        return 0
    except KeyboardInterrupt:
        return 130
    except KeyError as exc:
        print(f"mcp-warden: no such approval: {exc}", file=sys.stderr)
    except (policy.PolicyError, Conflict, ValueError, OSError) as exc:
        print(f"mcp-warden: {exc}", file=sys.stderr)
    return 1


def _hashes(store: Store):
    after = 0
    while batch := store.audit_events(after, 500):
        yield from (e["hash"] for e in batch)
        after = batch[-1]["seq"]
