"""Paths, capability->scope mapping and limits."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, Literal

DATA_DIR = Path(os.environ.get("GMAIL_MCP_HOME", Path.home() / ".gmail-mcp")).expanduser().resolve()
CREDENTIALS_PATH = Path(os.environ.get("GMAIL_MCP_CREDENTIALS", DATA_DIR / "credentials.json")).expanduser().resolve()
TOKEN_STORE_PATH = DATA_DIR / "accounts.enc.json"
KEY_FILE_PATH = DATA_DIR / "master.key"

Capability = Literal["read", "compose", "modify"]

# Least privilege: only `read` unless GMAIL_MCP_CAPABILITIES says otherwise.
CAPABILITY_SCOPES: dict[str, str] = {
    "read": "https://www.googleapis.com/auth/gmail.readonly",
    "compose": "https://www.googleapis.com/auth/gmail.compose",  # drafts + send
    "modify": "https://www.googleapis.com/auth/gmail.modify",  # labels, read/unread, archive, trash
}
FULL_SCOPE = "https://mail.google.com/"
IDENTITY_SCOPES = ["openid", "https://www.googleapis.com/auth/userinfo.email"]


def enabled_capabilities(raw: str | None = None) -> set[str]:
    raw = raw if raw is not None else os.environ.get("GMAIL_MCP_CAPABILITIES", "read")
    caps = {c.strip().lower() for c in raw.split(",") if c.strip()}
    unknown = caps - CAPABILITY_SCOPES.keys()
    if unknown:
        raise ValueError(
            f"Unknown capability {sorted(unknown)} in GMAIL_MCP_CAPABILITIES (allowed: {', '.join(CAPABILITY_SCOPES)})"
        )
    caps.add("read")
    return caps


def scopes_for(caps: Iterable[str]) -> list[str]:
    return IDENTITY_SCOPES + [CAPABILITY_SCOPES[c] for c in sorted(caps)]


def has_capability(granted: Iterable[str], cap: str) -> bool:
    g = set(granted)
    if FULL_SCOPE in g:
        return True
    if cap == "read":
        return CAPABILITY_SCOPES["read"] in g or CAPABILITY_SCOPES["modify"] in g
    return CAPABILITY_SCOPES[cap] in g


MAX_RESULTS = 50
MAX_BODY_CHARS = 20_000
MAX_RECIPIENTS = 50
MAX_SEND_BODY_CHARS = 100_000
OAUTH_TIMEOUT_SECONDS = 300
HTTP_TIMEOUT_SECONDS = 30
