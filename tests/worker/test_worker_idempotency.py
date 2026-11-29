"""Tests for activity idempotency ledger and C1 retry_safe interruption behaviour."""
from __future__ import annotations

import argparse
import asyncio
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType

import pytest
from temporalio.exceptions import ApplicationError
from temporalio.testing import ActivityEnvironment

import gai.worker.allowlist as allowlist_mod
from gai.worker.activities import WorkerRuntime, run_script_with_runtime
from gai.worker.allowlist import AllowedScriptSpec
from gai.worker.ledger import MemoryExecutionLedger
from gai.worker.models import ScriptRunInput
from gai.worker.valkey_pub import MemoryStepPublisher


def test_retry_after_mid_activity_kill_runs_script_to_completion_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Retry-safe script runs again after a mid-run kill and finishes once with one completion audit."""
    counter_file = tmp_path / "runs.count"
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    script_path = script_dir / "netbox-ip-address-check.py"
    script_path.write_text(
        f"""
import json, pathlib, sys
p = pathlib.Path({str(counter_file)!r})
count = int(p.read_text()) + 1 if p.exists() else 1
p.write_text(str(count), encoding="utf-8")
if count == 1:
    sys.exit(99)  # simulates abrupt kill before completion
print(json.dumps({{"collector": "netbox-ip-address-check", "results": [{{"device": "192.0.2.10", "status": "ok"}}]}}))
""",
        encoding="utf-8",
    )
    import gai.steps as steps_mod

    def _parser() -> argparse.ArgumentParser:
        p = argparse.ArgumentParser(exit_on_error=False)
        p.add_argument("--ip", action="append", required=True)
        p.add_argument("--dry-run", action="store_true")
        p.add_argument("--json", action="store_true")
        return p

    monkeypatch.setattr(steps_mod, "SCRIPTS", script_dir)
    fake_allowlist: Mapping[str, AllowedScriptSpec] = MappingProxyType(
        {"netbox-ip-address-check.py": AllowedScriptSpec("netbox-ip-address-check.py", _parser, retry_safe=True)}
    )
    monkeypatch.setattr(allowlist_mod, "SCRIPTS_DIR", script_dir)

    ledger = MemoryExecutionLedger()
    pub = MemoryStepPublisher()
    runtime = WorkerRuntime(ledger=ledger, publisher=pub, allowlist=fake_allowlist)

    ledger.begin_attempt(
        "wf-idemp-1:run-1:act-1",
        workflow_id="wf-idemp-1",
        workflow_run_id="run-1",
        activity_id="act-1",
        script_name="netbox-ip-address-check.py",
        attempt=1,
    )

    env2 = ActivityEnvironment()
    env2.info = replace(
        ActivityEnvironment.default_info(),
        activity_id="act-1",
        attempt=2,
        workflow_id="wf-idemp-1",
        workflow_run_id="run-1",
    )

    counter_file.write_text("1", encoding="utf-8")

    async def _act(inp: ScriptRunInput) -> object:
        return await run_script_with_runtime(inp, runtime)

    res = asyncio.run(
        env2.run(_act, ScriptRunInput(script="netbox-ip-address-check.py", args=["--ip", "192.0.2.10"]))
    )
    assert res.ok is True
    assert counter_file.read_text(encoding="utf-8") == "2"
    assert ledger.rows["wf-idemp-1:run-1:act-1"].status == "completed"
    completed_audits = [a for a in ledger.audits if a["action"] == "worker.script_completed"]
    assert len(completed_audits) == 1


def test_retry_after_completed_commit_returns_persisted_result_without_rerunning_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When attempt 1 already committed completion before dying, attempt 2 returns persisted result directly."""
    counter_file = tmp_path / "exec.count"
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    (script_dir / "netbox-ip-address-check.py").write_text(
        f"""
import json, pathlib
p = pathlib.Path({str(counter_file)!r})
p.write_text(str((int(p.read_text()) if p.exists() else 0) + 1), encoding="utf-8")
print(json.dumps({{"collector": "netbox-ip-address-check", "results": [{{"device": "192.0.2.10", "status": "ok"}}]}}))
""",
        encoding="utf-8",
    )
    import gai.steps as steps_mod

    monkeypatch.setattr(steps_mod, "SCRIPTS", script_dir)
    monkeypatch.setattr(allowlist_mod, "SCRIPTS_DIR", script_dir)

    ledger = MemoryExecutionLedger()
    pub = MemoryStepPublisher()
    runtime = WorkerRuntime(ledger=ledger, publisher=pub)

    async def _act(inp: ScriptRunInput) -> object:
        return await run_script_with_runtime(inp, runtime)

    env1 = ActivityEnvironment()
    info1 = ActivityEnvironment.default_info()
    env1.info = info1
    first = asyncio.run(
        env1.run(_act, ScriptRunInput(script="netbox-ip-address-check.py", args=["--ip", "192.0.2.10"]))
    )
    assert first.ok is True
    assert counter_file.read_text(encoding="utf-8") == "1"

    env2 = ActivityEnvironment()
    env2.info = replace(info1, attempt=2)
    second = asyncio.run(
        env2.run(_act, ScriptRunInput(script="netbox-ip-address-check.py", args=["--ip", "192.0.2.10"]))
    )
    assert second == first
    assert counter_file.read_text(encoding="utf-8") == "1"
    assert len([a for a in ledger.audits if a["action"] == "worker.script_completed"]) == 1


def test_non_retry_safe_script_after_kill_marks_interrupted_and_audits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C1: retrying a non-retry-safe script still 'running' from an earlier attempt aborts and audits."""
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    exec_marker = tmp_path / "should_not_exist.txt"
    (script_dir / "fake-mutating-script.py").write_text(
        f'import pathlib; pathlib.Path({str(exec_marker)!r}).write_text("ran")\n',
        encoding="utf-8",
    )

    def _parser() -> argparse.ArgumentParser:
        p = argparse.ArgumentParser(exit_on_error=False)
        p.add_argument("--dry-run", action="store_true")
        p.add_argument("--json", action="store_true")
        return p

    monkeypatch.setattr(allowlist_mod, "SCRIPTS_DIR", script_dir)
    test_only_allowlist: Mapping[str, AllowedScriptSpec] = MappingProxyType(
        {
            "fake-mutating-script.py": AllowedScriptSpec(
                filename="fake-mutating-script.py",
                parser_factory=_parser,
                retry_safe=False,
            )
        }
    )

    ledger = MemoryExecutionLedger()
    pub = MemoryStepPublisher()
    runtime = WorkerRuntime(ledger=ledger, publisher=pub, allowlist=test_only_allowlist)

    base = ActivityEnvironment.default_info()
    key = f"{base.workflow_id}:{base.workflow_run_id}:{base.activity_id}"
    ledger.begin_attempt(
        key,
        workflow_id=base.workflow_id,
        workflow_run_id=base.workflow_run_id,
        activity_id=base.activity_id,
        script_name="fake-mutating-script.py",
        attempt=1,
    )

    env2 = ActivityEnvironment()
    env2.info = replace(base, attempt=2)

    async def _act(inp: ScriptRunInput) -> object:
        return await run_script_with_runtime(inp, runtime)

    with pytest.raises(ApplicationError) as exc_info:
        asyncio.run(env2.run(_act, ScriptRunInput(script="fake-mutating-script.py", args=[])))

    assert exc_info.value.type == "ScriptInterrupted"
    assert exc_info.value.non_retryable is True
    assert not exec_marker.exists()
    assert ledger.rows[key].status == "interrupted"
    assert [a["action"] for a in ledger.audits] == ["worker.script_interrupted"]
    assert pub.events[-1][1].type == "result"
    assert pub.events[-1][1].ok is False
