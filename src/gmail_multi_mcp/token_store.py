"""Encrypted-at-rest storage for per-account refresh tokens.

- AES-256-GCM (authenticated encryption), fresh random 96-bit nonce on every write.
- Key source, in priority order:
    1. GMAIL_MCP_ENCRYPTION_KEY   (base64 32-byte key, or a passphrase >= 16 chars -> scrypt)
    2. OS keychain via `keyring`  (GMAIL_MCP_KEY_SOURCE=keychain; macOS Keychain, Windows
                                   Credential Manager, Secret Service on Linux)
    3. Local key file             (~/.gmail-mcp/master.key, mode 0600, auto-generated)
- Files are written atomically with 0600 perms inside a 0700 directory.
- Only refresh tokens are persisted; access tokens stay in memory.
"""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import os
import secrets
import stat
import sys
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config

AAD = b"gmail-multi-mcp:accounts:v1"
KEYRING_SERVICE = "gmail-multi-mcp"
KEYRING_USER = "master-key"
SCRYPT = dict(n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)


class TokenStoreError(Exception):
    pass


@dataclass
class StoredAccount:
    email: str
    refresh_token: str
    scopes: list[str] = field(default_factory=list)
    added_at: str = ""


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def _ensure_dir() -> None:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    if sys.platform != "win32":
        os.chmod(config.DATA_DIR, 0o700)


def _atomic_write(path: Path, data: bytes) -> None:
    _ensure_dir()
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _check_perms(path: Path) -> None:
    if sys.platform == "win32":
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise TokenStoreError(f'{path} is accessible by other users (mode {oct(mode)}). Run: chmod 600 "{path}"')


@dataclass
class _KeyMaterial:
    raw: bytes | None = None
    passphrase: str | None = None


def _load_key_material() -> _KeyMaterial:
    env = os.environ.get("GMAIL_MCP_ENCRYPTION_KEY")
    if env:
        try:
            b = _unb64(env)
            if len(b) == 32:
                return _KeyMaterial(raw=b)
        except (binascii.Error, ValueError):
            pass
        if len(env) < 16:
            raise TokenStoreError("GMAIL_MCP_ENCRYPTION_KEY passphrase must be at least 16 characters")
        return _KeyMaterial(passphrase=env)

    if os.environ.get("GMAIL_MCP_KEY_SOURCE", "").lower() == "keychain":
        import keyring

        stored = keyring.get_password(KEYRING_SERVICE, KEYRING_USER)
        if stored is None:
            key = AESGCM.generate_key(bit_length=256)
            keyring.set_password(KEYRING_SERVICE, KEYRING_USER, _b64(key))
            return _KeyMaterial(raw=key)
        return _KeyMaterial(raw=_unb64(stored))

    if config.KEY_FILE_PATH.exists():
        _check_perms(config.KEY_FILE_PATH)
        key = _unb64(config.KEY_FILE_PATH.read_text().strip())
        if len(key) != 32:
            raise TokenStoreError(f"{config.KEY_FILE_PATH} is not a valid 32-byte base64 key")
        return _KeyMaterial(raw=key)
    key = AESGCM.generate_key(bit_length=256)
    _atomic_write(config.KEY_FILE_PATH, _b64(key).encode())
    return _KeyMaterial(raw=key)


def _derive(km: _KeyMaterial, salt: bytes | None) -> bytes:
    if km.raw is not None:
        return km.raw
    if salt is None:
        raise TokenStoreError("Token store is missing its scrypt salt")
    return hashlib.scrypt(km.passphrase.encode(), salt=salt, **SCRYPT)  # type: ignore[union-attr]


class TokenStore:
    """Thread-safe; reloads automatically when another process (the CLI) changes the file."""

    def __init__(self) -> None:
        self._km: _KeyMaterial | None = None
        self._cache: dict[str, StoredAccount] | None = None
        self._mtime: int = -1
        self._lock = threading.RLock()

    def _key_material(self) -> _KeyMaterial:
        if self._km is None:
            self._km = _load_key_material()
        return self._km

    def _read(self) -> dict[str, StoredAccount]:
        path = config.TOKEN_STORE_PATH
        if not path.exists():
            return {}
        mtime = path.stat().st_mtime_ns
        if self._cache is not None and mtime == self._mtime:
            return self._cache
        _check_perms(path)
        env = json.loads(path.read_text())
        if env.get("version") != 1 or env.get("alg") != "aes-256-gcm":
            raise TokenStoreError("Unsupported token store format")
        salt = _unb64(env["salt"]) if env.get("salt") else None
        key = _derive(self._key_material(), salt)
        try:
            plain = AESGCM(key).decrypt(_unb64(env["iv"]), _unb64(env["data"]), AAD)
        except InvalidTag:
            raise TokenStoreError("Failed to decrypt token store (wrong encryption key or tampered file)") from None
        accounts = {k: StoredAccount(**v) for k, v in json.loads(plain)["accounts"].items()}
        self._cache, self._mtime = accounts, mtime
        return accounts

    def _write(self, accounts: dict[str, StoredAccount]) -> None:
        km = self._key_material()
        salt = secrets.token_bytes(16) if km.passphrase is not None else None
        key = _derive(km, salt)
        nonce = secrets.token_bytes(12)
        plain = json.dumps({"version": 1, "accounts": {k: asdict(v) for k, v in accounts.items()}}).encode()
        env = {
            "version": 1,
            "alg": "aes-256-gcm",
            "kdf": "scrypt" if salt else "raw",
            **({"salt": _b64(salt)} if salt else {}),
            "iv": _b64(nonce),
            "data": _b64(AESGCM(key).encrypt(nonce, plain, AAD)),  # ciphertext || 16-byte tag
        }
        _atomic_write(config.TOKEN_STORE_PATH, json.dumps(env, indent=2).encode())
        self._cache, self._mtime = accounts, config.TOKEN_STORE_PATH.stat().st_mtime_ns

    # ---- public API ----
    def list(self) -> list[StoredAccount]:
        with self._lock:
            return sorted(self._read().values(), key=lambda a: a.email)

    def get(self, email: str) -> StoredAccount | None:
        with self._lock:
            return self._read().get(email.strip().lower())

    def upsert(self, acc: StoredAccount) -> None:
        with self._lock:
            accounts = copy.deepcopy(self._read())
            acc = copy.copy(acc)
            acc.email = acc.email.lower()
            accounts[acc.email] = acc
            self._write(accounts)

    def update_refresh_token(self, email: str, refresh_token: str) -> None:
        with self._lock:
            accounts = copy.deepcopy(self._read())
            acc = accounts.get(email.lower())
            if acc is None or acc.refresh_token == refresh_token:
                return
            acc.refresh_token = refresh_token
            self._write(accounts)

    def remove(self, email: str) -> bool:
        with self._lock:
            accounts = copy.deepcopy(self._read())
            if accounts.pop(email.strip().lower(), None) is None:
                return False
            self._write(accounts)
            return True
