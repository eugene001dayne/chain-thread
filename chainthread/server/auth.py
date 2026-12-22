"""API keys and bearer authentication for the HTTP app.

Decisions (docs/decisions.md, API26 to API28):

  * A key is `ctk_` plus 43 URL-safe characters (32 random bytes). It is shown
    once, when it is created. Only its SHA-256 hash is stored.
  * A request proves itself with `Authorization: Bearer <key>`. Keys are
    looked up on every request, so a revoked key stops working at once.
  * The comparison covers every active key with `hmac.compare_digest` and does
    not stop at the first match.
  * Every route needs a key except a short, pinned list (see `app.py`).
    Authentication runs before routing and before any body is read.
  * A missing, malformed, unknown or revoked key all give the same answer, so
    the response cannot be used to probe which keys exist.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Any, Iterable

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from ..attest.statement import now_timestamp
from ..attest.store import Store

__all__ = ["ApiKeys", "BearerAuthMiddleware", "KEY_PREFIX", "parse_bearer", "unauthorized_response"]

KEY_PREFIX = "ctk_"
LABEL_MAX = 64

_KEY_RE = re.compile(r"ctk_[A-Za-z0-9_-]{43}")


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("ascii")).hexdigest()


def parse_bearer(header: str | None) -> str | None:
    """The key in an `Authorization: Bearer <key>` header, or None.

    The scheme is case-insensitive (RFC 9110). Anything that does not look
    like a ChainThread key is rejected here, before the database is asked.
    """
    if header is None:
        return None
    scheme, separator, token = header.partition(" ")
    if separator != " " or scheme.lower() != "bearer":
        return None
    return token if _KEY_RE.fullmatch(token) else None


def unauthorized_response() -> JSONResponse:
    return JSONResponse(
        {"error": {"code": "unauthorized", "message": "a valid API key is required"}},
        status_code=401,
        headers={"WWW-Authenticate": "Bearer"},
    )


class ApiKeys:
    """Create, check, list and revoke API keys, stored in the local database."""

    def __init__(self, store: Store):
        self._store = store

    def create(self, label: str) -> tuple[str, str]:
        """Make a new key. Returns (key_id, secret). The secret is not kept."""
        if (
            not isinstance(label, str)
            or not 1 <= len(label) <= LABEL_MAX
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in label)
        ):
            raise ValueError(f"label must be 1-{LABEL_MAX} characters with no control characters")
        secret = KEY_PREFIX + secrets.token_urlsafe(32)
        digest = _digest(secret)
        key_id = digest[:12]
        with self._store.transaction() as tx:
            tx.execute(
                "INSERT INTO api_keys (key_id, key_hash, label, created_at, revoked_at) "
                "VALUES (?, ?, ?, ?, NULL)",
                (key_id, digest, label, now_timestamp()),
            )
        return key_id, secret

    def verify(self, secret: str) -> str | None:
        """The key id if `secret` is an active key, otherwise None."""
        if not isinstance(secret, str) or _KEY_RE.fullmatch(secret) is None:
            return None
        digest = _digest(secret)
        with self._store.reader() as con:
            active = con.execute("SELECT key_id, key_hash FROM api_keys WHERE revoked_at IS NULL").fetchall()
        matched = None
        for row in active:  # no early exit: every active key is compared
            if hmac.compare_digest(row["key_hash"], digest):
                matched = row["key_id"]
        return matched

    def revoke(self, key_id: str) -> str:
        """Revoke a key. Returns "revoked", "already_revoked" or "unknown"."""
        with self._store.transaction() as tx:
            row = tx.execute("SELECT revoked_at FROM api_keys WHERE key_id = ?", (key_id,)).fetchone()
            if row is None:
                return "unknown"
            if row["revoked_at"] is not None:
                return "already_revoked"
            tx.execute("UPDATE api_keys SET revoked_at = ? WHERE key_id = ?", (now_timestamp(), key_id))
        return "revoked"

    def entries(self) -> list[dict[str, Any]]:
        """Every key ever made, oldest first. Never includes the hash."""
        with self._store.reader() as con:
            rows = con.execute(
                "SELECT key_id, label, created_at, revoked_at FROM api_keys ORDER BY created_at, key_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def counts(self) -> tuple[int, int]:
        """(keys ever made, keys still active)."""
        with self._store.reader() as con:
            total, active = con.execute(
                "SELECT COUNT(*), COALESCE(SUM(revoked_at IS NULL), 0) FROM api_keys"
            ).fetchone()
        return total, active


class BearerAuthMiddleware:
    """Refuse every request that lacks a valid key, except the pinned open routes.

    Pure ASGI, so it decides before routing and before the body is touched.
    """

    def __init__(self, app: ASGIApp, *, api_keys: ApiKeys, open_routes: Iterable[tuple[str, str]]):
        self.app = app
        self.api_keys = api_keys
        self.open_routes = frozenset(open_routes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        kind = scope["type"]
        if kind == "lifespan":
            await self.app(scope, receive, send)
            return
        if kind != "http":  # this app has no websockets
            if kind == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        if (scope["method"], scope["path"]) in self.open_routes:
            await self.app(scope, receive, send)
            return

        values = [v for k, v in scope["headers"] if k == b"authorization"]
        token = parse_bearer(values[0].decode("latin-1")) if len(values) == 1 else None
        key_id = None if token is None else await run_in_threadpool(self.api_keys.verify, token)
        if key_id is None:
            await unauthorized_response()(scope, receive, send)
            return
        scope.setdefault("state", {})["api_key_id"] = key_id
        await self.app(scope, receive, send)
