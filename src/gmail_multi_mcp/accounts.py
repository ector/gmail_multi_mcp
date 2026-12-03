"""Per-account isolated credentials and an async Gmail REST client."""
from __future__ import annotations

import asyncio
import re
import threading
from typing import Any

import httpx
from google.auth.exceptions import RefreshError
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials

from . import config
from .log import log
from .oauth import TOKEN_URI, load_client_credentials
from .token_store import StoredAccount, TokenStore

GMAIL_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"


class UserFacingError(Exception):
    """Errors whose message is safe and useful to show to the model/user."""


class _Live:
    def __init__(self, acc: StoredAccount) -> None:
        cc = load_client_credentials()
        self.refresh_token = acc.refresh_token
        self.creds = Credentials(
            token=None,
            refresh_token=acc.refresh_token,
            token_uri=TOKEN_URI,
            client_id=cc.client_id,
            client_secret=cc.client_secret,
        )
        self.lock = threading.Lock()


class AccountManager:
    """One isolated OAuth credential per connected account; access tokens live in memory only."""

    def __init__(self, store: TokenStore | None = None) -> None:
        self.store = store or TokenStore()
        self._live: dict[str, _Live] = {}
        self._http = httpx.AsyncClient(base_url=GMAIL_BASE, timeout=config.HTTP_TIMEOUT_SECONDS)

    def list(self) -> list[StoredAccount]:
        return self.store.list()

    def account(self, email: str) -> StoredAccount:
        acc = self.store.get(email)
        if acc is None:
            known = ", ".join(a.email for a in self.list()) or "(none) - run `gmail-multi-mcp-auth add`"
            raise UserFacingError(f'Account "{email}" is not connected. Connected accounts: {known}')
        return acc

    def resolve(self, account_arg: str, allow_all: bool) -> list[str]:
        if account_arg.strip().lower() == "all":
            if not allow_all:
                raise UserFacingError('"all" is not allowed for this operation; specify one account')
            emails = [a.email for a in self.list()]
            if not emails:
                raise UserFacingError("No accounts connected - run `gmail-multi-mcp-auth add`")
            return emails
        return [self.account(account_arg).email]

    def require_capability(self, email: str, cap: str) -> None:
        acc = self.account(email)
        if not config.has_capability(acc.scopes, cap):
            raise UserFacingError(
                f'Account {acc.email} was not granted the "{cap}" permission. Re-run: '
                f"gmail-multi-mcp-auth add --capabilities read,{cap} --login {acc.email}"
            )

    def _refresh_sync(self, email: str) -> str:
        acc = self.account(email)
        live = self._live.get(acc.email)
        if live is None or live.refresh_token != acc.refresh_token:
            live = self._live[acc.email] = _Live(acc)
        with live.lock:
            if not live.creds.valid:
                live.creds.refresh(Request())
                new_rt = live.creds.refresh_token
                if new_rt and new_rt != live.refresh_token:  # Google rotated it: persist
                    try:
                        self.store.update_refresh_token(acc.email, new_rt)
                        live.refresh_token = new_rt
                    except Exception as e:  # noqa: BLE001
                        log("failed to persist rotated refresh token for", acc.email, type(e).__name__)
            return live.creds.token  # type: ignore[return-value]

    async def request(self, email: str, method: str, path: str, **kw: Any) -> Any:
        token = await asyncio.to_thread(self._refresh_sync, email)
        r = await self._http.request(method, path, headers={"Authorization": f"Bearer {token}"}, **kw)
        r.raise_for_status()
        return r.json() if r.content else {}

    def forget(self, email: str) -> None:
        self._live.pop(email.lower(), None)


_TOKEN_RE = re.compile(r"ya29\.[\w.-]+|1//[\w.-]+")


def safe_error_message(e: BaseException) -> str:
    """Never echo raw exceptions: they can carry request headers or tokens."""
    if isinstance(e, UserFacingError):
        return str(e)
    if isinstance(e, RefreshError):
        return "This account's authorization was revoked or expired. Reconnect it with: gmail-multi-mcp-auth add"
    if isinstance(e, httpx.HTTPStatusError):
        status = e.response.status_code
        try:
            detail = e.response.json().get("error", {}).get("message", "")
        except Exception:  # noqa: BLE001
            detail = ""
        detail = _TOKEN_RE.sub("[redacted]", str(detail))[:300]
        return {
            401: "Authentication failed for this account. Reconnect it with: gmail-multi-mcp-auth add",
            403: f"Permission denied by Gmail. {detail}".strip(),
            404: "Not found (check the message/thread/label id).",
            429: "Gmail rate limit hit; try again shortly.",
        }.get(status, f"Gmail API error {status}. {detail}".strip())
    if isinstance(e, httpx.TransportError):
        return "Network error talking to Gmail."
    return "Unexpected error (details in server log)."
