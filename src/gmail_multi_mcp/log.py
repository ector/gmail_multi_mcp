"""stderr-only logging: stdout is the MCP JSON-RPC channel. Never log tokens."""
import sys


def log(*args: object) -> None:
    print("[gmail-mcp]", *args, file=sys.stderr, flush=True)
