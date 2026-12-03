"""OAuth 2.0 for installed apps: Authorization Code + PKCE (S256) on a loopback redirect.

Uses google-auth-oauthlib's InstalledAppFlow, which binds 127.0.0.1 on a random port,
generates the PKCE verifier/challenge, validates `state` and times out. On top of that we
cryptographically verify the ID token and cross-check the mailbox before saving anything.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx
from google.auth.transport.requests import Request
from google.oauth2 import id_token
from google_auth_oauthlib.flow import InstalledAppFlow

from . import config
from .token_store import StoredAccount

TOKEN_URI = "https://oauth2.googleapis.com/token"
REVOKE_URI = "https://oauth2.googleapis.com/revoke"

# Users may untick optional scopes on the consent screen; we check granted scopes
# ourselves instead of letting oauthlib raise on any difference.
os.environ.setdefault("OAUTHLIB_RELAX_TOKEN_SCOPE", "1")


@dataclass(frozen=True)
class ClientCreds:
    client_id: str
    client_secret: str


_creds: ClientCreds | None = None


def load_client_credentials() -> ClientCreds:
    global _creds
    if _creds:
        return _creds
    cid, secret = os.environ.get("GMAIL_MCP_CLIENT_ID"), os.environ.get("GMAIL_MCP_CLIENT_SECRET")
    if cid and secret:
        _creds = ClientCreds(cid, secret)
        return _creds
    path = config.CREDENTIALS_PATH
    if not path.exists():
        raise RuntimeError(
            f'OAuth client file not found at {path}. Create a "Desktop app" OAuth client in Google Cloud '
            "Console and save its JSON there (or set GMAIL_MCP_CREDENTIALS)."
        )
    data = json.loads(path.read_text())
    c = data.get("installed") or data.get("web") or {}
    if not c.get("client_id") or not c.get("client_secret"):
        raise RuntimeError(f"{path} is not a valid Google OAuth client file")
    _creds = ClientCreds(c["client_id"], c["client_secret"])
    return _creds


def authorize_new_account(caps: set[str], login_hint: str | None = None) -> StoredAccount:
    creds = load_client_credentials()
    client_config = {
        "installed": {
            "client_id": creds.client_id,
            "client_secret": creds.client_secret,
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": TOKEN_URI,
            "redirect_uris": ["http://127.0.0.1"],
        }
    }
    flow = InstalledAppFlow.from_client_config(
        client_config, scopes=config.scopes_for(caps), autogenerate_code_verifier=True  # PKCE, S256
    )
    extra = {"login_hint": login_hint} if login_hint else {}
    oauth_creds = flow.run_local_server(
        host="127.0.0.1",
        bind_addr="127.0.0.1",
        port=0,  # random free port
        open_browser=True,
        timeout_seconds=config.OAUTH_TIMEOUT_SECONDS,
        authorization_prompt_message="\nOpen this URL to sign in (opening your browser now):\n\n{url}\n",
        success_message="Account connected. You can close this tab.",
        access_type="offline",
        prompt="consent select_account",  # guarantees a refresh token
        include_granted_scopes="false",
        **extra,
    )

    if not oauth_creds.refresh_token:
        raise RuntimeError(
            "Google did not return a refresh token. Remove the app at "
            "https://myaccount.google.com/permissions and try again."
        )
    raw_id_token = getattr(oauth_creds, "id_token", None)
    if not raw_id_token:
        raise RuntimeError("No ID token returned; cannot verify account identity")

    # Verify signature, audience, issuer and expiry.
    claims = id_token.verify_oauth2_token(raw_id_token, Request(), audience=creds.client_id)
    if claims.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
        raise RuntimeError("Unexpected ID token issuer")
    if not claims.get("email") or claims.get("email_verified") is not True:
        raise RuntimeError("Google account email is not verified")

    granted = sorted(oauth_creds.granted_scopes or oauth_creds.scopes or [])

    # Cross-check against the mailbox the access token actually opens.
    r = httpx.get(
        "https://gmail.googleapis.com/gmail/v1/users/me/profile",
        headers={"Authorization": f"Bearer {oauth_creds.token}"},
        timeout=config.HTTP_TIMEOUT_SECONDS,
    )
    r.raise_for_status()
    email = r.json().get("emailAddress", "").lower()
    if email != claims["email"].lower():
        raise RuntimeError("Mailbox does not match the verified Google identity")

    return StoredAccount(
        email=email,
        refresh_token=oauth_creds.refresh_token,
        scopes=granted,
        added_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


def revoke_refresh_token(refresh_token: str) -> None:
    r = httpx.post(REVOKE_URI, data={"token": refresh_token}, timeout=config.HTTP_TIMEOUT_SECONDS)
    r.raise_for_status()
