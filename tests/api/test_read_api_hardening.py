"""QA regression tests for WP-11 T3 (audit fixes F1 and F3)."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import pathlib
from collections.abc import AsyncIterator
from typing import Any

import pytest

from gai.api.routes.artifacts import ArtifactChangedWhileStreamingError, _stream_verified_chunks
from gai.api.sse import ReplaySnapshot, stream_run_events


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_download_serves_the_checked_file_even_if_the_path_is_swapped(tmp_path: pathlib.Path) -> None:
    """F1: the file checked is the file sent, even if someone swaps the path after the check."""
    target = tmp_path / "plan.txt"
    original = b"checked content\n" * 10
    target.write_bytes(original)
    ok, _, chunks, size = _stream_verified_chunks(target, _sha(original))
    assert ok and chunks is not None and size == len(original)

    swap = tmp_path / "swap.txt"
    swap.write_bytes(b"FORGED " * 30)
    os.replace(swap, target)

    assert b"".join(chunks) == original


def test_download_aborts_when_the_file_is_rewritten_in_place_during_streaming(
    tmp_path: pathlib.Path,
) -> None:
    """F1: an in-place rewrite between the check and the send aborts the download."""
    target = tmp_path / "plan.txt"
    original = b"A" * 200_000
    target.write_bytes(original)
    ok, _, chunks, _ = _stream_verified_chunks(target, _sha(original))
    assert ok and chunks is not None

    with target.open("r+b") as fh:
        fh.seek(150_000)
        fh.write(b"B" * 10)

    with pytest.raises(ArtifactChangedWhileStreamingError, match="changed"):
        b"".join(chunks)


def test_download_refuses_a_final_symlink(tmp_path: pathlib.Path) -> None:
    """F1: the file is opened without following a symlink in the last path component."""
    real = tmp_path / "real.txt"
    real.write_bytes(b"x")
    link = tmp_path / "link.txt"
    link.symlink_to(real)
    with pytest.raises(OSError):
        _stream_verified_chunks(link, _sha(b"x"))


class _ScriptedPubSub:
    def __init__(self, messages: list[dict[str, Any]]) -> None:
        self._messages = messages

    async def subscribe(self, channel: str) -> AsyncIterator[dict[str, Any] | None]:
        del channel

        async def _it() -> AsyncIterator[dict[str, Any] | None]:
            for m in self._messages:
                yield m

        return _it()


def test_live_gap_is_filled_from_the_database() -> None:
    """F3: when the live feed skips a seq, the missing line is read from the database."""
    db_lines = {
        1: (1, "line", {"kind": "line", "seq": 1, "text": "one"}),
        2: (2, "line", {"kind": "line", "seq": 2, "text": "two (dropped by Valkey)"}),
        3: (3, "line", {"kind": "line", "seq": 3, "text": "three"}),
    }
    replay_calls: list[int] = []

    def _fetch(after: int) -> ReplaySnapshot:
        replay_calls.append(after)
        if not replay_calls[1:]:
            return ReplaySnapshot(finished=False, lines=[])  # nothing recorded at subscribe time
        return ReplaySnapshot(finished=False, lines=[v for k, v in db_lines.items() if k > after])

    live = [
        {"seq": 1, "type": "line", "text": "one"},
        {"seq": 3, "type": "line", "text": "three"},
        {"seq": 4, "type": "result", "ok": True, "exit_code": 0, "text": "done"},
    ]

    async def _collect() -> list[str]:
        return [
            frame
            async for frame in stream_run_events(
                channel="gai:run:x",
                last_event_id=0,
                pubsub=_ScriptedPubSub(live),
                replay_fetcher=_fetch,
                keepalive_seconds=5.0,
                max_duration_seconds=5.0,
            )
        ]

    frames = asyncio.run(_collect())
    events = [json.loads(f.split("data: ", 1)[1]) for f in frames if "data: " in f]
    assert [e["seq"] for e in events if e["kind"] == "line"] == [1, 2, 3]
    assert events[-1]["kind"] == "result"


def test_a_flow_never_borrows_another_flows_verdict() -> None:
    """WP-11 T4 QA F3: a flow with no per-flow result keeps only summary-level results."""
    from gai.api.read_store import _verdicts_for_flow

    per_flow = {
        "device_id": 1,
        "verdict": "covered",
        "result": {"flow": {"source": "192.0.2.10", "destination": "198.51.100.20",
                            "protocol": "tcp", "port": "443"}, "verdict": "permitted"},
    }
    summary = {"device_id": 1, "verdict": "uncovered", "result": {"note": "whole request"}}
    other_flow = {"source": "192.0.2.99", "destination": "198.51.100.20", "protocol": "tcp", "port": "22"}
    assert _verdicts_for_flow(other_flow, [per_flow, summary]) == [summary]
    assert _verdicts_for_flow(other_flow, [per_flow]) == []
    match = {"source": "192.0.2.10", "destination": "198.51.100.20", "protocol": "TCP", "port": "443"}
    assert _verdicts_for_flow(match, [per_flow, summary]) == [per_flow]
