# gmail-multi-mcp (Python)

A secure [MCP](https://modelcontextprotocol.io) server that connects **multiple Gmail accounts** through Google OAuth 2.0. Any MCP client (Claude Code, Claude Desktop, etc.) can search, read, draft, send and organise mail across all of them, with each account picked per call.

Built on the official MCP Python SDK v2 (`MCPServer`), `google-auth-oauthlib`, `httpx` and `cryptography`.

## Security design

| Area | What it does |
|---|---|
| OAuth flow | Authorization Code + **PKCE (S256)** on a **loopback redirect** (`127.0.0.1`, random port), following RFC 8252, via `InstalledAppFlow`. It validates `state`, accepts one callback and times out after 5 minutes. |
| Identity | Checks the ID token's signature, audience, issuer and `email_verified`, then cross-checks it against the Gmail profile. The account key comes from Google, never from user input. |
| Token storage | Only **refresh tokens** are saved, encrypted with **AES-256-GCM** (authenticated, so tampering is detected). Access tokens stay in memory. Files are `0600` inside a `0700` directory, written atomically, and refused if their permissions are too open. |
| Encryption key | `GMAIL_MCP_ENCRYPTION_KEY` env var (a raw key, or a passphrase run through scrypt), or the **OS keychain** via `keyring` (`GMAIL_MCP_KEY_SOURCE=keychain`), or a generated `master.key` file (`0600`). |
| Least privilege | Read-only by default (`gmail.readonly`). Compose and modify are opt-in, **both** on the server (`GMAIL_MCP_CAPABILITIES`) **and** per account at consent time. Tools for capabilities you didn't enable are never registered. |
| Account isolation | Each account has its own credential object and lock. Rotated refresh tokens are saved back to the store. |
| Adding accounts | Only through the local CLI. The model can't start a sign-in or connect new accounts. |
| Removing accounts | `remove` **revokes the token at Google** and then deletes it locally. |
| Sending | `send_email` / `trash_email` require `confirm: true` and are marked `destructiveHint`. Addresses are validated, CR/LF header injection is blocked (and refused again by `EmailMessage`), and you can set a `GMAIL_MCP_RECIPIENT_ALLOWLIST`. |
| Input validation | Every argument goes through a Pydantic schema. Message, thread and label ids must match `^[A-Za-z0-9_-]+$`, so path traversal into the REST URL isn't possible. |
| Prompt injection | Mailbox content is wrapped in `<email_data>` and labelled as untrusted data. HTML is stripped to text and bodies are truncated. |
| Error hygiene | Exceptions are turned into safe messages and tokens are redacted. Unexpected errors show a generic message. Logs go to stderr only. |

## 1. Create a Google OAuth client

1. In [Google Cloud Console](https://console.cloud.google.com/), create a project and **enable the Gmail API**.
2. **OAuth consent screen**: choose External (or Internal for Workspace), add the scopes you need, and while in *Testing* add each Gmail address under **Test users**.
3. **Credentials → Create credentials → OAuth client ID → Desktop app**. Download the JSON.
4. Save it:
   ```bash
   mkdir -p ~/.gmail-mcp && chmod 700 ~/.gmail-mcp
   ```
   ```bash
   mv ~/Downloads/client_secret_*.json ~/.gmail-mcp/credentials.json && chmod 600 ~/.gmail-mcp/credentials.json
   ```

> Refresh tokens for apps left in "Testing" status expire after 7 days. Publish the app (or use an Internal Workspace app) to keep them long-lived.

## 2. Install

```bash
cd /Users/tola/Workspace/amolexis/gmail-multi-mcp-python && python3 -m venv .venv && .venv/bin/pip install -e .
```

## 3. Connect accounts (repeat for each Gmail account)

```bash
.venv/bin/gmail-multi-mcp-auth add
```

To allow drafting/sending and label changes for an account:

```bash
.venv/bin/gmail-multi-mcp-auth add --capabilities read,compose,modify --login someone@gmail.com
```

```bash
.venv/bin/gmail-multi-mcp-auth list
```

```bash
.venv/bin/gmail-multi-mcp-auth remove someone@gmail.com
```

Accounts added while the server is running show up right away; no restart needed.

## 4. Register with your MCP client

**Claude Code** (read-only):
```bash
claude mcp add gmail -- /Users/tola/Workspace/amolexis/gmail-multi-mcp-python/.venv/bin/gmail-multi-mcp
```

With sending enabled and the key in the Keychain:
```bash
claude mcp add gmail -e GMAIL_MCP_CAPABILITIES=read,compose -e GMAIL_MCP_KEY_SOURCE=keychain -- /Users/tola/Workspace/amolexis/gmail-multi-mcp-python/.venv/bin/gmail-multi-mcp
```

**Claude Desktop** (`claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "gmail": {
      "command": "/Users/tola/Workspace/amolexis/gmail-multi-mcp-python/.venv/bin/gmail-multi-mcp",
      "env": { "GMAIL_MCP_CAPABILITIES": "read,compose" }
    }
  }
}
```

Use the **same** key settings (`GMAIL_MCP_KEY_SOURCE` / `GMAIL_MCP_ENCRYPTION_KEY`) for the CLI and the server, or the server won't be able to decrypt the store.

## Tools

| Tool | Capability | Notes |
|---|---|---|
| `list_accounts` | read | Lists connected accounts and what each was granted |
| `search_emails` | read | Gmail query syntax; `account: "all"` searches every account in parallel |
| `read_email`, `read_thread` | read | Plain-text body and attachment list |
| `list_labels` | read | Accepts `"all"` |
| `create_draft` | compose | Supports `reply_to_message_id` for threading |
| `send_email` | compose | Requires `confirm: true` |
| `modify_labels` | modify | Mark read, archive, star, etc. |
| `trash_email` | modify | Recoverable for 30 days; requires `confirm: true` |

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `GMAIL_MCP_HOME` | `~/.gmail-mcp` | State directory |
| `GMAIL_MCP_CREDENTIALS` | `$GMAIL_MCP_HOME/credentials.json` | OAuth client JSON |
| `GMAIL_MCP_CLIENT_ID` / `GMAIL_MCP_CLIENT_SECRET` | – | Use instead of the JSON file |
| `GMAIL_MCP_CAPABILITIES` | `read` | Comma list of `read`, `compose`, `modify` |
| `GMAIL_MCP_ENCRYPTION_KEY` | – | Base64 32-byte key, or a passphrase of 16+ characters (scrypt) |
| `GMAIL_MCP_KEY_SOURCE` | file | Set to `keychain` to keep the key in the OS keychain |
| `GMAIL_MCP_RECIPIENT_ALLOWLIST` | – | e.g. `@amolexis.com,partner@x.com`. Blocks sending to anyone else |

**Key file note:** the default `master.key` sits next to the encrypted store. It protects against the store leaking on its own (backups, sync, copy-paste), but not against someone with full access to your user account. Prefer the keychain or an env-injected key.

## Layout

```
src/gmail_multi_mcp/
  config.py       paths, capability→scope mapping, limits
  token_store.py  AES-256-GCM encrypted refresh-token store
  oauth.py        PKCE loopback sign-in, ID-token verification, revocation
  accounts.py     per-account credentials, async Gmail REST client, safe errors
  mail.py         body extraction, untrusted-content wrapper, safe MIME builder
  server.py       MCP tools (stdio)
  cli.py          gmail-multi-mcp-auth add | list | remove
```
