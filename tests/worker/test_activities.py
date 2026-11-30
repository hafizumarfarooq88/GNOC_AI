"""Tests for Temporal activity run_script execution, Valkey streaming, and refusal auditing."""
from __future__ import annotations

import asyncio
import os
import pathlib
import time
from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from temporalio.exceptions import ApplicationError
from temporalio.testing import ActivityEnvironment

from gai.config import get_settings
from gai.worker.activities import WorkerRuntime, run_script_with_runtime
from gai.worker.ledger import MemoryExecutionLedger
from gai.worker.models import ScriptRunInput
from gai.worker.valkey_pub import MemoryStepPublisher

from .helpers import fake_netbox_server


@contextmanager
def _netbox_env(url: str) -> Iterator[None]:
    prev_url = os.environ.get("NETBOX_URL")
    prev_backend = os.environ.get("GAI_SECRETS_BACKEND")
    prev_user = os.environ.get("GAI_CRED_NETBOX_USERNAME")
    prev_pass = os.environ.get("GAI_CRED_NETBOX_PASSWORD")
    os.environ["NETBOX_URL"] = url
    os.environ["GAI_SECRETS_BACKEND"] = "env"
    os.environ["GAI_CRED_NETBOX_USERNAME"] = "netbox"
    os.environ["GAI_CRED_NETBOX_PASSWORD"] = "fake-netbox-token-for-unit-test"
    get_settings.cache_clear()
    try:
        yield
    finally:
        for k, v in (
            ("NETBOX_URL", prev_url),
            ("GAI_SECRETS_BACKEND", prev_backend),
            ("GAI_CRED_NETBOX_USERNAME", prev_user),
            ("GAI_CRED_NETBOX_PASSWORD", prev_pass),
        ):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        get_settings.cache_clear()


def test_run_script_executes_netbox_check_against_fake_netbox_and_streams_lines() -> None:
    """run_script executes netbox-ip-address-check.py via Steps against fake NetBox and streams ordered Valkey events."""
    ledger = MemoryExecutionLedger()
    pub = MemoryStepPublisher()
    runtime = WorkerRuntime(ledger=ledger, publisher=pub)

    async def _act(inp: ScriptRunInput) -> object:
        return await run_script_with_runtime(inp, runtime)

    with fake_netbox_server() as (nb_url, requests_seen), _netbox_env(nb_url):
        env = ActivityEnvironment()
        out = asyncio.run(
            env.run(
                _act,
                ScriptRunInput(
                    script="netbox-ip-address-check.py",
                    args=["--ip", "192.0.2.10"],
                    run_id="run-nb-1",
                    actor="alice",
                ),
            )
        )

    assert requests_seen, "expected NetBox API requests against fake server"
    assert out.ok is True
    assert out.exit_code == 0
    assert out.channel == "gai:run:run-nb-1"
    assert out.result["collector"] == "netbox-ip-address-check"
    assert out.result["results"][0]["status"] == "ok"
    assert "dmz-app" in out.result["results"][0]["changes"][0]

    assert [ch for ch, _ in pub.events] == ["gai:run:run-nb-1"] * len(pub.events)
    seqs = [ev.seq for _, ev in pub.events]
    assert seqs == list(range(1, len(pub.events) + 1))
    assert pub.events[0][1].type == "line"
    assert pub.events[0][1].text.startswith("=== Step 1:")
    assert pub.events[-1][1].type == "result"
    assert pub.events[-1][1].ok is True
    assert "fake-netbox-token-for-unit-test" not in "\n".join(ev.text for _, ev in pub.events)

    assert [a["action"] for a in ledger.audits] == ["worker.script_completed"]
    assert ledger.audits[0]["actor"] == "alice"
    assert ledger.audits[0]["actor_type"] == "user"


def test_run_script_refuses_unlisted_script_audits_once_and_raises_non_retryable() -> None:
    """AC 2: unlisted scripts are refused non-retryably and audited once."""
    ledger = MemoryExecutionLedger()
    pub = MemoryStepPublisher()
    runtime = WorkerRuntime(ledger=ledger, publisher=pub)

    async def _act(inp: ScriptRunInput) -> object:
        return await run_script_with_runtime(inp, runtime)

    env = ActivityEnvironment()
    with pytest.raises(ApplicationError) as exc_info:
        asyncio.run(
            env.run(
                _act,
                ScriptRunInput(
                    script="asa-change-apply.py",
                    args=["--dry-run"],
                    run_id="run-refuse-1",
                    actor="bob",
                ),
            )
        )

    assert exc_info.value.type == "ScriptNotAllowed"
    assert exc_info.value.non_retryable is True
    assert len(ledger.audits) == 1
    assert ledger.audits[0]["action"] == "worker.script_refused"
    assert ledger.audits[0]["object_id"] == "asa-change-apply.py"
    assert ledger.audits[0]["actor"] == "bob"
    assert pub.events[-1][1].type == "result"
    assert pub.events[-1][1].ok is False


def test_run_script_refuses_bad_args_audits_once_and_raises_non_retryable() -> None:
    """Bad CLI args fail parser validation, audit once, and raise non-retryable ApplicationError."""
    ledger = MemoryExecutionLedger()
    pub = MemoryStepPublisher()
    runtime = WorkerRuntime(ledger=ledger, publisher=pub)

    async def _act(inp: ScriptRunInput) -> object:
        return await run_script_with_runtime(inp, runtime)

    env = ActivityEnvironment()
    with pytest.raises(ApplicationError) as exc_info:
        asyncio.run(
            env.run(
                _act,
                ScriptRunInput(
                    script="netbox-ip-address-check.py",
                    args=["--ip", "not-valid-ip"],
                    run_id="run-badargs-1",
                ),
            )
        )

    assert exc_info.value.type == "ScriptArgumentError"
    assert exc_info.value.non_retryable is True
    assert len(ledger.audits) == 1
    assert ledger.audits[0]["action"] == "worker.script_args_rejected"


def test_run_script_cancels_child_on_activity_cancellation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancelling the activity cancels the running subprocess cleanly without leaving completed ledger."""
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    started = tmp_path / "started"
    (script_dir / "netbox-ip-address-check.py").write_text(
        f"""
import argparse, pathlib, time
pathlib.Path({str(started)!r}).write_text("1")
time.sleep(30)
""",
        encoding="utf-8",
    )
    import gai.steps as steps_mod
    import gai.worker.allowlist as allowlist_mod

    monkeypatch.setattr(steps_mod, "SCRIPTS", script_dir)
    monkeypatch.setattr(allowlist_mod, "SCRIPTS_DIR", script_dir)

    ledger = MemoryExecutionLedger()
    pub = MemoryStepPublisher()
    runtime = WorkerRuntime(ledger=ledger, publisher=pub, heartbeat_interval_seconds=0.05)

    async def _act(inp: ScriptRunInput) -> object:
        return await run_script_with_runtime(inp, runtime)

    env = ActivityEnvironment()
    heartbeats: list[object] = []
    env.on_heartbeat = lambda *args: heartbeats.append(args)

    import threading

    def _cancel_when_started() -> None:
        deadline = time.monotonic() + 5.0
        while not started.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        env.cancel()

    threading.Thread(target=_cancel_when_started, daemon=True).start()

    with pytest.raises((asyncio.CancelledError, KeyboardInterrupt)):
        asyncio.run(
            env.run(_act, ScriptRunInput(script="netbox-ip-address-check.py", args=["--ip", "192.0.2.10"]))
        )

    key = next(iter(ledger.rows.keys()))
    assert ledger.rows[key].status == "running"
    assert heartbeats


class _BrokenPublisher:
    """Publisher whose every publish fails, as when Valkey is down."""

    def __init__(self) -> None:
        self.calls = 0

    def publish(self, channel: str, event: object) -> None:
        self.calls += 1
        raise ConnectionError("valkey unavailable")


def test_run_script_completes_when_valkey_publish_fails() -> None:
    """QA PR #18 F1: a Valkey outage must not fail the run or leave the child script running."""
    ledger = MemoryExecutionLedger()
    pub = _BrokenPublisher()
    runtime = WorkerRuntime(ledger=ledger, publisher=pub)

    async def _act(inp: ScriptRunInput) -> object:
        return await run_script_with_runtime(inp, runtime)

    with fake_netbox_server() as (nb_url, _seen), _netbox_env(nb_url):
        out = asyncio.run(
            ActivityEnvironment().run(
                _act,
                ScriptRunInput(
                    script="netbox-ip-address-check.py",
                    args=["--ip", "192.0.2.10"],
                    run_id="run-valkey-down",
                    actor="alice",
                ),
            )
        )

    assert out.ok is True
    assert out.exit_code == 0
    assert pub.calls >= 3, "every line and the result were attempted"


class _RecordingSink:
    """In-memory stand-in for DbRecorder that records open/finish calls."""

    def __init__(self) -> None:
        self.opened: list[str] = []
        self.finished: list[tuple[str, str]] = []

    def open_run(self, *, run_id: str, **_: object) -> str:
        self.opened.append(run_id)
        return run_id

    def finish_run(self, run_id: str, *, status: str, **_: object) -> None:
        self.finished.append((run_id, status))

    def __getattr__(self, _name: str):  # start_step, record_line, finish_step: ignore
        return lambda *a, **k: None


def test_recorded_run_is_finished_failed_when_the_step_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """A step that raises must not leave its portal run 'running' forever (QA F2)."""
    import uuid

    import gai.worker.activities as act_mod

    def _boom(self, *args, **kwargs):
        raise RuntimeError("step exploded")

    monkeypatch.setattr(act_mod.Steps, "run", _boom)
    sink = _RecordingSink()
    runtime = WorkerRuntime(
        ledger=MemoryExecutionLedger(), publisher=MemoryStepPublisher(), run_recorder=sink  # type: ignore[arg-type]
    )
    run_id = str(uuid.uuid4())

    async def _act(inp: ScriptRunInput) -> object:
        return await run_script_with_runtime(inp, runtime)

    with fake_netbox_server() as (url, _paths), _netbox_env(url), pytest.raises(Exception, match="step exploded"):
        asyncio.run(
            ActivityEnvironment().run(
                _act,
                ScriptRunInput(
                    script="netbox-ip-address-check.py",
                    args=["--ip", "192.0.2.10"],
                    run_id=run_id,
                    actor="alice",
                ),
            )
        )
    assert sink.opened == [run_id]
    assert sink.finished == [(run_id, "failed")]
