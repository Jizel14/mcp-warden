"""Demo server: read and write notes under one directory (given as the first argument)."""
import sys
from pathlib import Path

from mcp_demo_server import serve, tool

ROOT = Path(sys.argv[1]).resolve()


def inside(value: str) -> Path:
    path = (ROOT / value).resolve()
    if not path.is_relative_to(ROOT):
        raise PermissionError("outside the notes directory")
    return path


def call(name: str, args: dict) -> str:
    if name == "list_notes":
        return "\n".join(sorted(p.name for p in ROOT.iterdir() if p.is_file()))
    if name == "read_note":
        return inside(args["path"]).read_text(encoding="utf-8")
    if name == "write_note":
        inside(args["path"]).write_text(args["text"], encoding="utf-8")
        return "saved"
    raise ValueError("unknown tool")


serve("demo-files", [
    tool("list_notes", "List the notes."),
    tool("read_note", "Read one note.", "path"),
    tool("write_note", "Write one note.", "path", "text"),
], call)
