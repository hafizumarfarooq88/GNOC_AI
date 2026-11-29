"""Tests for gai.steps.Steps live line streaming, cancellation, and PR_SET_PDEATHSIG cleanup."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from gai.steps import Steps


def test_steps_on_line_streams_step_header_stderr_and_result_lines_in_order(
    tmp_path: Path, monkeypatch: object
) -> None:
    """Steps(on_line=...) streams step heading, child stderr lines, and outcome in order."""
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    script_file = script_dir / "fake-step-check.py"
    script_file.write_text(
        """
import json, sys
print("first diagnostic line", file=sys.stderr, flush=True)
print("second diagnostic line", file=sys.stderr, flush=True)
print(json.dumps({"collector": "fake", "results": [{"device": "192.0.2.1", "status": "ok", "changes": ["checked 192.0.2.1"]}]}))
""",
        encoding="utf-8",
    )
    import gai.steps as steps_mod

    monkeypatch.setattr(steps_mod, "SCRIPTS", script_dir)  # type: ignore[attr-defined]
    emitted: list[str] = []
    steps = Steps(dry_run=False, on_line=emitted.append)
    ok, doc = steps.run("Fake check", "fake-step-check.py", ["--dry-run"])
    assert ok is True
    assert doc["collector"] == "fake"
    assert emitted[0] == "=== Step 1: Fake check"
    assert emitted[1].startswith("    $ scripts/fake-step-check.py")
    assert "    | first diagnostic line" in emitted
    assert "    | second diagnostic line" in emitted
    assert emitted.index("    | first diagnostic line") < emitted.index("    | second diagnostic line")
    assert "    checked 192.0.2.1" in emitted
    assert emitted[-1] == "    -> OK"


def test_steps_cancel_event_terminates_child_subprocess_cleanly(
    tmp_path: Path, monkeypatch: object
) -> None:
    """Setting cancel_event stops the running child subprocess promptly."""
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    marker = tmp_path / "child_started.txt"
    script_file = script_dir / "slow-step-check.py"
    script_file.write_text(
        f"""
import pathlib, time, sys
pathlib.Path({str(marker)!r}).write_text("started", encoding="utf-8")
print("running slow child", file=sys.stderr, flush=True)
time.sleep(30)
""",
        encoding="utf-8",
    )
    import gai.steps as steps_mod

    monkeypatch.setattr(steps_mod, "SCRIPTS", script_dir)  # type: ignore[attr-defined]
    cancel = threading.Event()
    emitted: list[str] = []

    def _trigger_cancel() -> None:
        deadline = time.monotonic() + 5.0
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        cancel.set()

    killer = threading.Thread(target=_trigger_cancel, daemon=True)
    killer.start()

    steps = Steps(dry_run=False, on_line=emitted.append, cancel_event=cancel)
    started_at = time.monotonic()
    ok, doc = steps.run("Slow check", "slow-step-check.py", [])
    elapsed = time.monotonic() - started_at

    assert ok is False
    assert elapsed < 5.0
    assert "cancelled" in str(doc.get("error", "")).lower()


def test_child_script_dies_when_worker_process_is_sigkilled(tmp_path: Path) -> None:
    """C2: after SIGKILL of parent worker process, child spawned via Steps dies via PR_SET_PDEATHSIG within 5s."""
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    child_pid_file = tmp_path / "child.pid"
    child_script = script_dir / "long-child-check.py"
    child_script.write_text(
        f"""
import os, pathlib, time
pathlib.Path({str(child_pid_file)!r}).write_text(str(os.getpid()), encoding="utf-8")
time.sleep(60)
""",
        encoding="utf-8",
    )

    parent_runner = tmp_path / "worker_parent.py"
    parent_runner.write_text(
        f"""
import pathlib
import gai.steps as steps_mod
from gai.steps import Steps

steps_mod.SCRIPTS = pathlib.Path({str(script_dir)!r})
Steps(dry_run=False, on_line=lambda _ln: None).run("Child", "long-child-check.py", [])
""",
        encoding="utf-8",
    )

    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2]))
    parent_proc = subprocess.Popen(
        [sys.executable, str(parent_runner)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    child_pid: int | None = None
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if child_pid_file.exists():
                raw = child_pid_file.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    child_pid = int(raw)
                    break
            time.sleep(0.05)
        assert child_pid is not None, "child script did not record its PID in time"

        os.kill(parent_proc.pid, signal.SIGKILL)
        parent_proc.wait(timeout=5)

        dead_deadline = time.monotonic() + 5.0
        alive = True
        while time.monotonic() < dead_deadline:
            try:
                os.kill(child_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        assert not alive, f"child process {child_pid} survived SIGKILL of parent after 5s"
    finally:
        if parent_proc.poll() is None:
            parent_proc.kill()
            parent_proc.wait(timeout=2)
        if child_pid is not None:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_steps_without_on_line_keeps_existing_behavior(tmp_path: Path, monkeypatch: object) -> None:
    """Default Steps(dry_run=...) preserves return shape without requiring on_line."""
    script_dir = tmp_path / "scripts"
    script_dir.mkdir()
    (script_dir / "simple-check.py").write_text(
        'import json; print(json.dumps({"collector": "simple", "results": []}))\n',
        encoding="utf-8",
    )
    import gai.steps as steps_mod

    monkeypatch.setattr(steps_mod, "SCRIPTS", script_dir)  # type: ignore[attr-defined]
    ok, doc = Steps(dry_run=False).run("Simple", "simple-check.py", [])
    assert ok is True
    assert doc["collector"] == "simple"
