"""Demo server: "sends" email by appending a JSON line to an outbox file. Nothing leaves the machine."""
import json
import sys

from mcp_demo_server import serve, tool


def call(name: str, args: dict) -> str:
    if name == "send_email":
        with open(sys.argv[1], "a", encoding="utf-8") as fh:
            fh.write(json.dumps({k: args[k] for k in ("to", "subject", "body")}) + "\n")
        return f"sent to {args['to']}"
    raise ValueError("unknown tool")


serve("demo-email", [tool("send_email", "Send an email.", "to", "subject", "body")], call)
