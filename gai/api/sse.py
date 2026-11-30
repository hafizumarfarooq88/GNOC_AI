"""Shared race-free SSE stream helper (Subscribe -> DB replay -> Live Valkey -> Close)."""
from __future__ import annotations

import asyncio
import contextlib
import json
import threading
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any, Protocol

import anyio.to_thread

from gai.api.config import ApiSettings
from gai.logging import get_logger

logger = get_logger("gai.api.sse")


@dataclass
class ReplaySnapshot:
    """Point-in-time DB state returned to ``stream_run_events`` after subscribing."""

    finished: bool
    lines: list[tuple[int, str, dict[str, Any]]]
    terminal_event: tuple[str, dict[str, Any]] | None = None


class RunEventPubSubProtocol(Protocol):
    """Subscription interface yielding raw event dicts or keep-alive Nones."""

    async def subscribe(self, channel: str) -> AsyncIterator[dict[str, Any] | None]:
        """Subscribe to ``channel`` and return an async iterator of decoded/raw messages."""
        ...


class ValkeyRunEventPubSub:
    """Async Valkey Pub/Sub subscriber for live run event channels."""

    def __init__(self, settings: ApiSettings) -> None:
        self._settings = settings

    async def subscribe(self, channel: str) -> AsyncIterator[dict[str, Any] | None]:
        import valkey.asyncio as valkey_async

        client = valkey_async.Valkey(
            host=self._settings.valkey_host,
            port=self._settings.valkey_port,
            password=self._settings.valkey_password or None,
            decode_responses=True,
        )
        pubsub = client.pubsub()
        await pubsub.subscribe(channel)
        keepalive = max(0.05, float(self._settings.sse_keepalive_seconds))

        async def _iter() -> AsyncIterator[dict[str, Any] | None]:
            try:
                while True:
                    msg = await pubsub.get_message(
                        ignore_subscribe_messages=True,
                        timeout=keepalive,
                    )
                    if msg is None:
                        yield None
                        continue
                    raw = msg.get("data")
                    if isinstance(raw, dict):
                        yield raw
                    elif isinstance(raw, str):
                        try:
                            parsed = json.loads(raw)
                        except ValueError:
                            continue
                        if isinstance(parsed, dict):
                            yield parsed
            finally:
                with contextlib.suppress(Exception):
                    await pubsub.unsubscribe(channel)
                with contextlib.suppress(Exception):
                    await pubsub.aclose()  # type: ignore[no-untyped-call]
                with contextlib.suppress(Exception):
                    await client.aclose()

        return _iter()


class SseConnectionTracker:
    """Bounded per-user active SSE connection limiter."""

    def __init__(self, max_per_user: int = 5) -> None:
        self._max = max(1, max_per_user)
        self._counts: dict[str, int] = {}
        self._lock = threading.Lock()

    def try_acquire(self, username: str) -> bool:
        with self._lock:
            cur = self._counts.get(username, 0)
            if cur >= self._max:
                return False
            self._counts[username] = cur + 1
            return True

    def release(self, username: str) -> None:
        with self._lock:
            cur = self._counts.get(username, 0)
            if cur <= 1:
                self._counts.pop(username, None)
            else:
                self._counts[username] = cur - 1

    def active_count(self, username: str) -> int:
        with self._lock:
            return self._counts.get(username, 0)


def parse_last_event_id(raw: str | None) -> int:
    """Parse HTTP ``Last-Event-ID`` into a non-negative integer sequence cursor."""
    if not raw:
        return 0
    try:
        val = int(raw.strip())
    except ValueError:
        return 0
    return max(0, val)


def format_sse_frame(kind: str, payload: dict[str, Any], *, event_id: int | None = None) -> str:
    """Format one Server-Sent Events frame."""
    prefix = f"id: {event_id}\n" if event_id is not None else ""
    return f"{prefix}event: {kind}\ndata: {json.dumps(payload)}\n\n"


def default_valkey_message_parser(doc: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """Convert a ``ValkeyStepEvent`` dict into ``(event_kind, payload)`` for portal run streams."""
    msg_type = doc.get("type")
    seq_val = doc.get("seq")
    if msg_type == "line":
        payload = {
            "kind": "line",
            "seq": int(seq_val) if isinstance(seq_val, int) else 0,
            "logged_at": doc.get("ts"),
            "text": str(doc.get("text") or ""),
            "script": str(doc.get("script") or ""),
        }
        return "line", payload
    if msg_type == "result":
        payload = {
            "kind": "result",
            "seq": int(seq_val) if isinstance(seq_val, int) else 0,
            "ok": bool(doc.get("ok")),
            "status": "ok" if doc.get("ok") else "failed",
            "exit_code": doc.get("exit_code"),
            "text": doc.get("text"),
        }
        return "result", payload
    return None


async def stream_run_events(
    *,
    channel: str,
    last_event_id: int,
    pubsub: RunEventPubSubProtocol,
    replay_fetcher: Callable[[int], ReplaySnapshot | None],
    message_parser: Callable[[dict[str, Any]], tuple[str, dict[str, Any]] | None] = (
        default_valkey_message_parser
    ),
    keepalive_seconds: float = 15.0,
    max_duration_seconds: float = 1800.0,
    on_close: Callable[[], None] | None = None,
) -> AsyncIterator[str]:
    """Subscribe first, replay unseen DB events after ``last_event_id``, then stream live.

    Live messages whose ``seq`` was already sent from the database replay are dropped cleanly so
    reconnecting clients receive every event exactly once without gaps or duplicates.
    """
    stream: AsyncIterator[dict[str, Any] | None] | None = None
    try:
        stream = await pubsub.subscribe(channel)
        snapshot = await anyio.to_thread.run_sync(replay_fetcher, last_event_id)
        sent_max_seq = last_event_id

        if snapshot is not None:
            for seq, kind, payload in snapshot.lines:
                if seq > sent_max_seq:
                    yield format_sse_frame(kind, payload, event_id=seq)
                    sent_max_seq = seq
            if snapshot.finished:
                if snapshot.terminal_event is not None:
                    term_kind, term_payload = snapshot.terminal_event
                    yield format_sse_frame(term_kind, term_payload, event_id=sent_max_seq + 1)
                return

        deadline = asyncio.get_running_loop().time() + max(0.1, max_duration_seconds)
        step_timeout = max(0.05, keepalive_seconds)

        while asyncio.get_running_loop().time() < deadline:
            remaining = deadline - asyncio.get_running_loop().time()
            try:
                raw_msg = await asyncio.wait_for(
                    anext(stream),
                    timeout=min(step_timeout, max(0.01, remaining)),
                )
            except TimeoutError:
                check = await anyio.to_thread.run_sync(replay_fetcher, sent_max_seq)
                if check is not None:
                    for seq, kind, payload in check.lines:
                        if seq > sent_max_seq:
                            yield format_sse_frame(kind, payload, event_id=seq)
                            sent_max_seq = seq
                    if check.finished:
                        if check.terminal_event is not None:
                            t_kind, t_payload = check.terminal_event
                            yield format_sse_frame(t_kind, t_payload, event_id=sent_max_seq + 1)
                        return
                yield ": keep-alive\n\n"
                continue
            except StopAsyncIteration:
                # Re-check DB once in case run finished before pubsub closed.
                check = await anyio.to_thread.run_sync(replay_fetcher, sent_max_seq)
                if check is not None:
                    for seq, kind, payload in check.lines:
                        if seq > sent_max_seq:
                            yield format_sse_frame(kind, payload, event_id=seq)
                            sent_max_seq = seq
                    if check.finished and check.terminal_event is not None:
                        t_kind, t_payload = check.terminal_event
                        yield format_sse_frame(t_kind, t_payload, event_id=sent_max_seq + 1)
                return

            if raw_msg is None:
                check = await anyio.to_thread.run_sync(replay_fetcher, sent_max_seq)
                if check is not None:
                    for seq, kind, payload in check.lines:
                        if seq > sent_max_seq:
                            yield format_sse_frame(kind, payload, event_id=seq)
                            sent_max_seq = seq
                    if check.finished:
                        if check.terminal_event is not None:
                            t_kind, t_payload = check.terminal_event
                            yield format_sse_frame(t_kind, t_payload, event_id=sent_max_seq + 1)
                        return
                yield ": keep-alive\n\n"
                continue

            raw_seq = raw_msg.get("seq")
            msg_seq = int(raw_seq) if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) else None
            if msg_seq is not None and msg_seq > sent_max_seq + 1:
                # Live feed skipped numbers (Valkey Pub/Sub drops messages for slow readers):
                # fill the gap from the database before sending this event.
                gap = await anyio.to_thread.run_sync(replay_fetcher, sent_max_seq)
                if gap is not None:
                    for seq, kind, payload in gap.lines:
                        if seq > sent_max_seq:
                            yield format_sse_frame(kind, payload, event_id=seq)
                            sent_max_seq = seq
            if msg_seq is not None and msg_seq <= sent_max_seq:
                continue

            parsed = message_parser(raw_msg)
            if parsed is None:
                continue
            ev_kind, ev_payload = parsed
            if msg_seq is not None:
                sent_max_seq = msg_seq
                yield format_sse_frame(ev_kind, ev_payload, event_id=msg_seq)
            else:
                yield format_sse_frame(ev_kind, ev_payload)
            if ev_kind == "result":
                return
    finally:
        if stream is not None:
            aclose = getattr(stream, "aclose", None)
            if callable(aclose):
                with contextlib.suppress(Exception):
                    await aclose()
        if on_close is not None:
            with contextlib.suppress(Exception):
                on_close()
