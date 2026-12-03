"""Account management CLI. Accounts can only be added here, never by the model."""
from __future__ import annotations

import argparse
import os
import sys

from . import config
from .oauth import authorize_new_account, revoke_refresh_token
from .token_store import TokenStore


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="gmail-multi-mcp-auth", description="Manage Gmail accounts for gmail-multi-mcp")
    sub = p.add_subparsers(dest="cmd", required=True)
    add = sub.add_parser("add", help="Connect a Gmail account (opens your browser)")
    add.add_argument("--capabilities", help="Comma list: read,compose,modify (default: GMAIL_MCP_CAPABILITIES or read)")
    add.add_argument("--login", help="Pre-select this Google account on the sign-in page")
    sub.add_parser("list", help="List connected accounts")
    rm = sub.add_parser("remove", help="Revoke the token at Google and delete it locally")
    rm.add_argument("email")
    args = p.parse_args(argv)
    store = TokenStore()

    try:
        if args.cmd == "add":
            caps = config.enabled_capabilities(args.capabilities if args.capabilities else os.environ.get("GMAIL_MCP_CAPABILITIES", "read"))
            print(f"Requesting permissions: {', '.join(sorted(caps))}", file=sys.stderr)
            acc = authorize_new_account(caps, args.login)
            if not config.has_capability(acc.scopes, "read"):
                raise RuntimeError("Read access was not granted; account not saved.")
            previous = store.get(acc.email)
            store.upsert(acc)
            if previous and previous.refresh_token != acc.refresh_token:
                try:
                    revoke_refresh_token(previous.refresh_token)
                except Exception:  # noqa: BLE001
                    pass
            print(f"Connected {acc.email}")
            missing = [c for c in sorted(caps) if not config.has_capability(acc.scopes, c)]
            if missing:
                print(f"Note: you did not grant: {', '.join(missing)}")
        elif args.cmd == "list":
            accounts = store.list()
            if not accounts:
                print("No accounts connected.")
            for a in accounts:
                granted = [c for c in config.CAPABILITY_SCOPES if config.has_capability(a.scopes, c)]
                print(f"{a.email}\t[{', '.join(granted)}]\tadded {a.added_at}")
        elif args.cmd == "remove":
            acc = store.get(args.email)
            if acc is None:
                raise RuntimeError(f"{args.email} is not connected")
            try:
                revoke_refresh_token(acc.refresh_token)
                print("Token revoked at Google.")
            except Exception:  # noqa: BLE001
                print("Warning: could not revoke at Google (it may already be revoked). Deleting locally anyway.")
            store.remove(acc.email)
            print(f"Removed {acc.email}")
    except KeyboardInterrupt:
        return 130
    except Exception as e:  # noqa: BLE001
        print(f"Error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
