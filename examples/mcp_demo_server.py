"""A minimal stdio MCP server, shared by the demo servers. Not a full implementation of the specification."""
from __future__ import annotations

import json
import sys


def tool(name: str, description: str, *params: str) -> dict:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": {p: {"type": "string"} for p in params},
            "required": list(params),
        },
    }


def serve(name: str, tools: list[dict], call) -> None:
    """call(tool_name, arguments) returns text, or raises to produce an isError result."""
    for line in sys.stdin:
        msg = json.loads(line)
        method, msg_id = msg.get("method"), msg.get("id")
        if msg_id is None:
            continue
        reply = {"jsonrpc": "2.0", "id": msg_id}
        if method == "initialize":
            reply["result"] = {
                "protocolVersion": msg["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": name, "version": "0.1.0"},
            }
        elif method == "ping":
            reply["result"] = {}
        elif method == "tools/list":
            reply["result"] = {"tools": tools}
        elif method == "tools/call":
            params = msg["params"]
            try:
                text, failed = call(params["name"], params.get("arguments", {})), False
            except Exception as exc:
                text, failed = f"{type(exc).__name__}: {exc}", True
            reply["result"] = {"content": [{"type": "text", "text": text}], "isError": failed}
        else:
            reply["error"] = {"code": -32601, "message": "method not found"}
        print(json.dumps(reply), flush=True)
