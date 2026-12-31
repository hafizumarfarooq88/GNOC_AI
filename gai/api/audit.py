"""Non-GET audit middleware backstop for the GAI HTTP API.

From WP-11 onward, every state-changing endpoint writes its own domain audit row inside the
same database transaction as the change (and sets ``request.state.audit_written = True``).
This middleware acts as a fail-closed backstop so no authenticated non-GET request passes
without an audit_log entry. Anonymous 401 requests are logged (redacted) via ``gai.logging``
without writing to ``gai.audit_log`` so unauthenticated traffic cannot flood the hash chain.
"""
from __future__ import annotations

import json
import re
import uuid
from typing import Any, Literal, Protocol

import anyio.to_thread
from pydantic import BaseModel
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gai.api.models import Principal
from gai.db import audit, connect
from gai.logging import get_logger, redact_text

logger = get_logger("gai.api.audit")

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_NON_WORD_RE = re.compile(r"[^a-z0-9]+")


class AuditRecord(BaseModel):
    """Structured audit row emitted by AuditMiddleware."""

    actor_type: Literal["user", "system", "agent"]
    actor: str
    action: str
    object_type: str
    object_id: str
    detail: dict[str, Any]


class AuditWriter(Protocol):
    """Persistence interface for audit middleware backstop writes."""

    def write(self, record: AuditRecord) -> None:
        """Persist one AuditRecord synchronously, raising on failure."""


class DbAuditWriter:
    """Default AuditWriter that commits one hash-chained audit_log row via gai.db."""

    def write(self, record: AuditRecord) -> None:
        with connect() as conn:
            audit(
                conn,
                actor=record.actor,
                action=record.action,
                object_type=record.object_type,
                object_id=record.object_id,
                detail=record.detail,
                actor_type=record.actor_type,
            )


def _normalize_action(method: str, path: str) -> str:
    slug = _NON_WORD_RE.sub("_", path.lower().strip("/")).strip("_") or "root"
    return f"api.{method.lower()}.{slug}"


def _client_ip(scope: Scope) -> str:
    client = scope.get("client")
    if isinstance(client, tuple) and client:
        return str(client[0])
    return "unknown"


class AuditMiddleware:
    """Pure ASGI middleware recording authenticated non-GET requests (including 403s)."""

    def __init__(self, app: ASGIApp, writer: AuditWriter | None = None) -> None:
        self.app = app
        self.writer: AuditWriter = writer or DbAuditWriter()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        if method in _SAFE_METHODS:
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", "/"))
        client_ip = _client_ip(scope)
        request_id = uuid.uuid4().hex
        override_body: bytes | None = None

        async def send_wrapper(message: Message) -> None:
            nonlocal override_body
            msg_type = message["type"]

            if msg_type == "http.response.start":
                status_code = int(message["status"])
                state: dict[str, Any] = scope.get("state", {})
                if state.get("audit_written"):
                    await send(message)
                    return

                principal = state.get("principal")
                if status_code == 401 or not isinstance(principal, Principal):
                    # QA-H-18: a request can fail (bad multipart, too large) before the token is
                    # checked; say so instead of calling a signed-in user "unauthenticated".
                    has_token = any(
                        k.lower() == b"authorization" for k, _v in scope.get("headers", [])
                    )
                    logger.warning(
                        "Rejected %s %s with HTTP %s from %s (%s)",
                        method,
                        redact_text(path),
                        status_code,
                        client_ip,
                        "unauthenticated"
                        if status_code == 401 or not has_token
                        else "before the token was checked; a bearer token was sent",
                    )
                    await send(message)
                    return

                rec = AuditRecord(
                    actor_type="user",
                    actor=principal.username,
                    action=_normalize_action(method, path),
                    object_type="http_request",
                    object_id=redact_text(path),
                    detail={
                        "method": method,
                        "path": redact_text(path),
                        "status_code": status_code,
                        "client_ip": client_ip,
                        "request_id": request_id,
                    },
                )
                try:
                    # psycopg is blocking (connect + advisory lock): run it off the event loop.
                    await anyio.to_thread.run_sync(self.writer.write, rec)
                except Exception:  # noqa: BLE001 - must fail closed on audit failure
                    logger.error(
                        "Audit persistence failed for %s %s (%s)",
                        method,
                        redact_text(path),
                        principal.username,
                    )
                    if status_code < 500:
                        override_body = json.dumps({"detail": "Audit persistence failed"}).encode(
                            "utf-8"
                        )
                        await send(
                            {
                                "type": "http.response.start",
                                "status": 500,
                                "headers": [
                                    (b"content-type", b"application/json"),
                                    (b"content-length", str(len(override_body)).encode("ascii")),
                                ],
                            }
                        )
                        return

                await send(message)
                return

            if msg_type == "http.response.body" and override_body is not None:
                if not message.get("more_body", False):
                    body_to_send = override_body
                    override_body = None
                    await send({"type": "http.response.body", "body": body_to_send, "more_body": False})
                return

            await send(message)

        await self.app(scope, receive, send_wrapper)
