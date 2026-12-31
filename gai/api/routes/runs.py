"""Read-only run metadata and live SSE event streaming routes."""
from __future__ import annotations

import time
import uuid
from typing import Annotated, Any

import anyio.to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse

from gai.api.config import ApiSettings
from gai.api.models import Principal
from gai.api.rbac import Permission, require
from gai.api.read_store import ReadStoreProtocol, RunDetailData, RunListPage
from gai.api.sse import (
    ReplaySnapshot,
    RunEventPubSubProtocol,
    SseConnectionTracker,
    parse_last_event_id,
    stream_run_events,
)

router = APIRouter(prefix="/runs", tags=["runs"])
_REQUIRE_FCR_READ = require(Permission.FCR_READ)


@router.get("", response_model=RunListPage)
async def list_runs(
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
    status_filter: Annotated[str | None, Query(alias="status", max_length=32)] = None,
    kind: Annotated[str | None, Query(max_length=32)] = None,
    fcr_id: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 25,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> RunListPage:
    """List execution runs, newest first (ask status=running for the active ones)."""
    store: ReadStoreProtocol = request.app.state.read_store
    return await anyio.to_thread.run_sync(
        lambda: store.list_runs(
            status=status_filter,
            kind=kind,
            fcr_id=fcr_id,
            limit=limit,
            offset=offset,
        )
    )


@router.get("/{run_id}", response_model=RunDetailData)
async def get_run_detail(
    run_id: uuid.UUID,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
) -> RunDetailData:
    """Return run summary, ordered steps, and registered artifacts."""
    store: ReadStoreProtocol = request.app.state.read_store
    detail = await anyio.to_thread.run_sync(store.get_run_detail, str(run_id))
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run {run_id} not found")
    return detail


def _stream_budget(max_seconds: float, principal: Principal) -> float:
    """Seconds a live stream may run: never past the token's expiry (QA-H-17).

    The browser reconnects with a fresh token and ``Last-Event-ID``, so no line is lost, and a user
    who signed out or was disabled stops receiving run output within the token lifetime.
    """
    if principal.expires_at is None:
        return max_seconds
    return max(1.0, min(max_seconds, principal.expires_at - time.time()))


@router.get("/{run_id}/events")
async def stream_run_step_events(
    run_id: uuid.UUID,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
) -> StreamingResponse:
    """Stream run steps after ``Last-Event-ID`` from DB then Valkey without gaps or duplicates."""
    store: ReadStoreProtocol = request.app.state.read_store
    pubsub: RunEventPubSubProtocol = request.app.state.run_pubsub
    tracker: SseConnectionTracker = request.app.state.sse_tracker
    settings: ApiSettings = request.app.state.settings
    run_id_str = str(run_id)

    exists_check = await anyio.to_thread.run_sync(lambda: store.get_run_replay(run_id_str, after_seq=0))
    if exists_check is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run {run_id} not found")

    if not tracker.try_acquire(principal.username):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many concurrent SSE connections for this user",
        )

    last_seq = parse_last_event_id(request.headers.get("Last-Event-ID"))

    def _fetch_replay(after_seq: int) -> ReplaySnapshot | None:
        data = store.get_run_replay(run_id_str, after_seq=after_seq)
        if data is None:
            return None
        lines: list[tuple[int, str, dict[str, Any]]] = [
            (
                ln.seq,
                "line",
                {
                    "kind": "line",
                    "seq": ln.seq,
                    "step_id": ln.step_id,
                    "logged_at": ln.logged_at.isoformat(),
                    "text": ln.text,
                },
            )
            for ln in data.lines
        ]
        term = None
        if data.finished:
            term = (
                "result",
                {
                    "kind": "result",
                    "status": data.status,
                    "ok": data.status in ("ok", "partial"),
                    "summary": data.summary,
                },
            )
        return ReplaySnapshot(finished=data.finished, lines=lines, terminal_event=term)

    released = False

    def _release() -> None:
        nonlocal released
        if not released:
            released = True
            tracker.release(principal.username)

    try:
        gen = stream_run_events(
            channel=f"gai:run:{run_id_str}",
            last_event_id=last_seq,
            pubsub=pubsub,
            replay_fetcher=_fetch_replay,
            keepalive_seconds=settings.sse_keepalive_seconds,
            max_duration_seconds=_stream_budget(settings.sse_max_duration_seconds, principal),
            on_close=_release,
        )
        return StreamingResponse(
            gen,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )
    except Exception:
        _release()
        raise
