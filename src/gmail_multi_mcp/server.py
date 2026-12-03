"""MCP server exposing multi-account Gmail tools over stdio."""
import asyncio
import functools
import json
from typing import Annotated, Any, Awaitable, Callable, Literal, Optional

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__, config
from .accounts import AccountManager, UserFacingError, safe_error_message
from .log import log
from .mail import build_raw, enforce_recipient_allowlist, extract_body, header, summarize, untrusted, validate_addresses

Id = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,256}$")]
Account = Annotated[str, Field(min_length=3, max_length=320, description="Connected account email address")]
AccountOrAll = Annotated[
    str, Field(min_length=3, max_length=320, description='Connected account email, or "all" for every connected account')
]
Addrs = Annotated[list[Annotated[str, Field(max_length=320)]], Field(max_length=config.MAX_RECIPIENTS)]

Subject = Annotated[str, Field(max_length=998)]
Body = Annotated[str, Field(max_length=config.MAX_SEND_BODY_CHARS, description="Plain-text body")]
ReplyTo = Annotated[Optional[Id], Field(description="Gmail message id to reply to (threads the reply)")]
LabelIds = Annotated[list[Id], Field(max_length=20)]
Confirm = Annotated[Literal[True], Field(description="Must be true: confirms the user explicitly approved this action")]

READ = ToolAnnotations(read_only_hint=True, open_world_hint=True)


def _guarded(fn: Callable[..., Awaitable[str]]) -> Callable[..., Awaitable[str]]:
    """Convert every exception into a sanitized ToolError (isError result)."""

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> str:
        try:
            return await fn(*args, **kwargs)
        except ToolError:
            raise
        except Exception as e:  # noqa: BLE001
            msg = safe_error_message(e)
            if not isinstance(e, UserFacingError):
                log(f"tool {fn.__name__} failed: {type(e).__name__}: {msg}")
            raise ToolError(msg) from None

    return wrapper


def _dump(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)


def create_server(accounts: AccountManager | None = None) -> MCPServer:
    caps = config.enabled_capabilities()
    am = accounts or AccountManager()
    mcp = MCPServer(name="gmail-multi-mcp", version=__version__)
    tool = functools.partial(mcp.tool, structured_output=False)

    def one(account: str) -> str:
        return am.resolve(account, allow_all=False)[0]

    # ------------------------------ read ------------------------------
    @tool(
        title="List connected Gmail accounts",
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
    )
    @_guarded
    async def list_accounts() -> str:
        """List the Gmail accounts connected to this server and which permissions each was granted."""
        return _dump(
            [
                {
                    "email": a.email,
                    "read": config.has_capability(a.scopes, "read"),
                    "compose": "compose" in caps and config.has_capability(a.scopes, "compose"),
                    "modify": "modify" in caps and config.has_capability(a.scopes, "modify"),
                    "added_at": a.added_at,
                }
                for a in am.list()
            ]
        )

    @tool(title="Search emails", annotations=READ)
    @_guarded
    async def search_emails(
        account: AccountOrAll,
        query: Annotated[str, Field(max_length=1000, description='Gmail search syntax, e.g. "from:alice is:unread newer_than:7d"')] = "",
        max_results: Annotated[int, Field(ge=1, le=config.MAX_RESULTS)] = 10,
        page_token: Annotated[str | None, Field(max_length=512, description="Only valid with a single account")] = None,
    ) -> str:
        """Search messages with Gmail query syntax. Use account="all" to search every connected account."""
        targets = am.resolve(account, allow_all=True)
        if page_token and len(targets) > 1:
            raise UserFacingError("page_token requires a single account")

        async def search(email: str) -> dict[str, Any]:
            try:
                params: dict[str, Any] = {"q": query, "maxResults": max_results}
                if page_token:
                    params["pageToken"] = page_token
                listing = await am.request(email, "GET", "/messages", params=params)
                msgs = await asyncio.gather(
                    *(
                        am.request(
                            email,
                            "GET",
                            f"/messages/{m['id']}",
                            params=[("format", "metadata")] + [("metadataHeaders", h) for h in ("From", "To", "Subject", "Date")],
                        )
                        for m in listing.get("messages", [])
                    )
                )
                return {
                    "account": email,
                    "nextPageToken": listing.get("nextPageToken"),
                    "messages": [summarize(email, m) for m in msgs],
                }
            except Exception as e:  # noqa: BLE001  one failing account must not hide the others
                return {"account": email, "error": safe_error_message(e)}

        return untrusted(await asyncio.gather(*(search(e) for e in targets)))

    @tool(title="Read an email", annotations=READ)
    @_guarded
    async def read_email(account: Account, message_id: Id) -> str:
        """Fetch one message (headers, plain-text body, attachment list) from a specific account."""
        email = one(account)
        m = await am.request(email, "GET", f"/messages/{message_id}", params={"format": "full"})
        return untrusted(
            {**summarize(email, m), "cc": header(m, "Cc"), "messageIdHeader": header(m, "Message-ID"), **extract_body(m.get("payload"))}
        )

    @tool(title="Read a thread", annotations=READ)
    @_guarded
    async def read_thread(account: Account, thread_id: Id) -> str:
        """Fetch every message in a conversation thread from a specific account."""
        email = one(account)
        t = await am.request(email, "GET", f"/threads/{thread_id}", params={"format": "full"})
        msgs = [{**summarize(email, m), **extract_body(m.get("payload"))} for m in t.get("messages", [])]
        return untrusted({"account": email, "threadId": thread_id, "messages": msgs})

    @tool(title="List labels", annotations=READ)
    @_guarded
    async def list_labels(account: AccountOrAll) -> str:
        """List Gmail labels for an account (or "all" accounts)."""

        async def labels(email: str) -> dict[str, Any]:
            try:
                data = await am.request(email, "GET", "/labels")
                return {"account": email, "labels": [{k: l.get(k) for k in ("id", "name", "type")} for l in data.get("labels", [])]}
            except Exception as e:  # noqa: BLE001
                return {"account": email, "error": safe_error_message(e)}

        return untrusted(await asyncio.gather(*(labels(e) for e in am.resolve(account, allow_all=True))))

    # ------------------------------ compose (opt-in) ------------------------------
    if "compose" in caps:

        async def prepare(
            account: str, to: list[str], cc: list[str] | None, bcc: list[str] | None, subject: str, body: str, reply_to: str | None
        ) -> tuple[str, dict[str, Any]]:
            email = one(account)
            am.require_capability(email, "compose")
            to_v = validate_addresses(to, "to")
            if not to_v:
                raise UserFacingError("At least one recipient is required")
            cc_v, bcc_v = validate_addresses(cc, "cc"), validate_addresses(bcc, "bcc")
            enforce_recipient_allowlist(to_v + cc_v + bcc_v)
            thread_id = in_reply_to = references = None
            if reply_to:
                orig = await am.request(
                    email,
                    "GET",
                    f"/messages/{reply_to}",
                    params=[("format", "metadata"), ("metadataHeaders", "Message-ID"), ("metadataHeaders", "References")],
                )
                thread_id = orig.get("threadId")
                in_reply_to = header(orig, "Message-ID")
                references = " ".join(x for x in (header(orig, "References"), in_reply_to) if x) or None
            raw = build_raw(
                sender=email, to=to_v, cc=cc_v, bcc=bcc_v, subject=subject, body=body, in_reply_to=in_reply_to, references=references
            )
            message: dict[str, Any] = {"raw": raw}
            if thread_id:
                message["threadId"] = thread_id
            return email, message


        @tool(
            title="Create draft",
            annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True),
        )
        @_guarded
        async def create_draft(
            account: Account, to: Addrs, subject: Subject, body: Body,
            cc: Addrs | None = None, bcc: Addrs | None = None, reply_to_message_id: ReplyTo = None,
        ) -> str:
            """Create a draft email in a specific account. Nothing is sent."""
            email, message = await prepare(account, to, cc, bcc, subject, body, reply_to_message_id)
            d = await am.request(email, "POST", "/drafts", json={"message": message})
            return _dump({"account": email, "draftId": d.get("id"), "messageId": (d.get("message") or {}).get("id")})

        @tool(
            title="Send email",
            annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=True),
        )
        @_guarded
        async def send_email(
            account: Account, to: Addrs, subject: Subject, body: Body,
            confirm: Confirm,
            cc: Addrs | None = None, bcc: Addrs | None = None, reply_to_message_id: ReplyTo = None,
        ) -> str:
            """Send an email from a connected account. Irreversible: only call after the user has explicitly
            approved the exact sender, recipients, subject and body."""
            email, message = await prepare(account, to, cc, bcc, subject, body, reply_to_message_id)
            sent = await am.request(email, "POST", "/messages/send", json=message)
            log(f"sent message {sent.get('id')} from {email}")
            return _dump({"account": email, "sent": True, "messageId": sent.get("id"), "threadId": sent.get("threadId")})

    # ------------------------------ modify (opt-in) ------------------------------
    if "modify" in caps:

        @tool(
            title="Modify message labels",
            annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=True, open_world_hint=True),
        )
        @_guarded
        async def modify_labels(
            account: Account, message_id: Id, add_label_ids: LabelIds | None = None, remove_label_ids: LabelIds | None = None
        ) -> str:
            """Add/remove labels on a message. Mark read = remove "UNREAD"; archive = remove "INBOX"; star = add "STARRED"."""
            email = one(account)
            am.require_capability(email, "modify")
            add, remove = add_label_ids or [], remove_label_ids or []
            if not add and not remove:
                raise UserFacingError("Nothing to change")
            m = await am.request(
                email, "POST", f"/messages/{message_id}/modify", json={"addLabelIds": add, "removeLabelIds": remove}
            )
            return _dump({"account": email, "id": m.get("id"), "labels": m.get("labelIds")})

        @tool(
            title="Move email to trash",
            annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=True),
        )
        @_guarded
        async def trash_email(account: Account, message_id: Id, confirm: Confirm) -> str:
            """Move a message to Trash (recoverable for 30 days). Only call after the user approves."""
            email = one(account)
            am.require_capability(email, "modify")
            await am.request(email, "POST", f"/messages/{message_id}/trash")
            return _dump({"account": email, "id": message_id, "trashed": True})

    return mcp


def main() -> None:
    server = create_server()
    log(f"ready (capabilities: {', '.join(sorted(config.enabled_capabilities()))})")
    server.run("stdio")


if __name__ == "__main__":
    main()
