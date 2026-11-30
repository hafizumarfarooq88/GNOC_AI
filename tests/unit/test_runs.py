"""Unit tests for WP-11 T2 run recording, SpoolRecorder, SpoolTailer, Steps integration, and config."""
from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import logging
import os
import pathlib
import sys
import uuid
from typing import Any

import psycopg
import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _load_import_module():
    spec = importlib.util.spec_from_file_location(
        "gai_run_history_import",
        ROOT / "scripts" / "gai-run-history-import.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_spool_event_validation_and_secret_redaction(tmp_path: pathlib.Path) -> None:
    from gai.runs import ArtifactRegisteredEvent, RunOpenedEvent, SpoolRecorder, parse_spool_event

    rec = SpoolRecorder(tmp_path)
    run_id = rec.open_run(kind="script", trigger="cli", actor="eng1@example.com")
    rec.start_step(
        run_id,
        step_no=1,
        title="Check",
        script="asa-fcr-coverage-check.py",
        command_line="scripts/asa-fcr-coverage-check.py",
    )
    rec.record_line(
        run_id,
        step_no=1,
        seq=1,
        text="Authorization: Bearer super-secret-token-value",
        script="asa-fcr-coverage-check.py",
    )
    art = tmp_path / "sample.json"
    art.write_text('{"ok": true}\n', encoding="utf-8")
    rec.register_artifact(run_id, kind="summary", path=art)
    rec.finish_step(run_id, step_no=1, status="ok", result={"count": 1})
    rec.finish_run(run_id, status="ok", summary={"ok": True})

    spool_file = tmp_path / f"{run_id}.jsonl"
    assert spool_file.exists()
    lines = spool_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 6
    assert "super-secret-token-value" not in spool_file.read_text(encoding="utf-8")

    events = [parse_spool_event(line) for line in lines]
    assert isinstance(events[0], RunOpenedEvent)
    assert str(events[0].run_id) == run_id
    assert isinstance(events[3], ArtifactRegisteredEvent)
    assert events[3].sha256 == hashlib.sha256(art.read_bytes()).hexdigest()

    # Unknown extra fields and invalid UUIDs are refused.
    with pytest.raises(ValueError):
        parse_spool_event('{"event":"run_opened","run_id":"not-a-uuid","extra":1}')


def test_spool_recorder_logs_one_warning_and_never_raises_on_oserror(
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from gai.runs import SpoolRecorder

    # Point spool_dir to a regular file so mkdir/open raises NotADirectoryError/OSError.
    blocked = tmp_path / "not-a-dir"
    blocked.write_text("file", encoding="utf-8")
    rec = SpoolRecorder(blocked)

    with caplog.at_level(logging.WARNING, logger="gai.runs"):
        run_id = rec.open_run(kind="script", trigger="cli", actor="tester")
        rec.start_step(run_id, step_no=1, title="Step", script="s.py", command_line="s.py")
        rec.record_line(run_id, step_no=1, seq=1, text="hello")
        rec.finish_step(run_id, step_no=1, status="ok", result={})
        rec.finish_run(run_id, status="ok", summary={})

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1


def test_steps_without_recorder_is_unchanged_and_with_recorder_ignores_preview(
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import gai.steps as steps_mod
    from gai.runs import SpoolRecorder, parse_spool_event
    from gai.steps import Steps

    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    (scripts_dir / "echo-check.py").write_text(
        "import json, sys\n"
        "sys.stderr.write('PREVIEW transient secret_preview_val\\n')\n"
        "sys.stderr.write('step normal line password=topsecretpass\\n')\n"
        "print(json.dumps({'status': 'ok', 'results': []}))\n",
        encoding="utf-8",
    )

    orig_scripts = steps_mod.SCRIPTS
    steps_mod.SCRIPTS = scripts_dir
    try:
        # 1. No recorder: byte-for-byte standalone behavior.
        plain_ok, plain_doc = Steps(dry_run=False).run("Echo", "echo-check.py", [])
        assert plain_ok is True
        assert plain_doc["status"] == "ok"
        capsys.readouterr()

        # 2. With recorder: contiguous seq, secrets redacted, PREVIEW lines excluded from DB/spool.
        spool = tmp_path / "spool"
        rec = SpoolRecorder(spool)
        run_id = rec.open_run(kind="script", trigger="cli", actor="tester")
        previews: list[str] = []
        s = Steps(dry_run=False, on_line=previews.append, recorder=rec, run_id=run_id)
        rec_ok, _ = s.run("Echo", "echo-check.py", [])
        rec.finish_run(run_id, status="ok", summary={})
        assert rec_ok is True
        assert any("PREVIEW transient secret_preview_val" in line for line in previews)

        spool_text = (spool / f"{run_id}.jsonl").read_text(encoding="utf-8")
        assert "secret_preview_val" not in spool_text
        assert "topsecretpass" not in spool_text
        seqs = [
            ev.seq
            for ev in (parse_spool_event(ln) for ln in spool_text.splitlines())
            if ev.event == "step_line"
        ]
        assert seqs == list(range(1, len(seqs) + 1)) and len(seqs) >= 4
    finally:
        steps_mod.SCRIPTS = orig_scripts


class _RecordingSink:
    """In-memory sink implementing the DbRecorder contract used by SpoolTailer tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail_db_on_line_seq: int | None = None
        self.recorded_seqs: dict[str, set[int]] = {}

    def open_run(self, **kwargs: Any) -> str:
        self.calls.append(("open_run", kwargs))
        return str(kwargs["run_id"])

    def start_step(self, run_id: str | uuid.UUID, **kwargs: Any) -> None:
        self.calls.append(("start_step", {"run_id": str(run_id), **kwargs}))

    def record_line(self, run_id: str | uuid.UUID, **kwargs: Any) -> None:
        seq = int(kwargs["seq"])
        if self.fail_db_on_line_seq == seq:
            raise psycopg.OperationalError("simulated db down")
        seen = self.recorded_seqs.setdefault(str(run_id), set())
        if seq in seen:
            return
        seen.add(seq)
        self.calls.append(("record_line", {"run_id": str(run_id), **kwargs}))

    def finish_step(self, run_id: str | uuid.UUID, **kwargs: Any) -> None:
        self.calls.append(("finish_step", {"run_id": str(run_id), **kwargs}))

    def register_artifact(self, run_id: str | uuid.UUID, **kwargs: Any) -> None:
        self.calls.append(("register_artifact", {"run_id": str(run_id), **kwargs}))

    def finish_run(self, run_id: str | uuid.UUID, **kwargs: Any) -> None:
        self.calls.append(("finish_run", {"run_id": str(run_id), **kwargs}))


def test_spool_tailer_handles_malformed_oversized_and_db_outage_and_retention(
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from gai.runs import SpoolRecorder
    from gai.worker.recorder import SpoolTailer

    spool = tmp_path / "spool"
    spool.mkdir()

    # Non-UUID filename -> quarantined to failed/.
    (spool / "not-a-uuid.jsonl").write_text("{}\n", encoding="utf-8")

    # Mismatched run_id inside valid UUID file -> quarantined to failed/.
    bad_uuid = str(uuid.uuid4())
    other_uuid = str(uuid.uuid4())
    (spool / f"{bad_uuid}.jsonl").write_text(
        json.dumps(
            {
                "event": "run_opened",
                "run_id": other_uuid,
                "kind": "script",
                "trigger": "cli",
                "actor": "a",
                "started_at": "2026-11-30T10:00:00Z",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    # Oversized file -> quarantined to failed/ with reason.
    huge_uuid = str(uuid.uuid4())
    (spool / f"{huge_uuid}.jsonl").write_bytes(b"x" * 5000)

    # Valid run file that hits DB outage on line 2, then catches up on recovery.
    rec = SpoolRecorder(spool)
    valid_id = rec.open_run(kind="fcr_inbox", trigger="timer", actor="inbox")
    rec.start_step(valid_id, step_no=1, title="Import", script="s.py", command_line="s.py")
    rec.record_line(valid_id, step_no=1, seq=1, text="line one", script="s.py")
    rec.record_line(valid_id, step_no=1, seq=2, text="line two token=secret9999", script="s.py")
    rec.finish_step(valid_id, step_no=1, status="ok", result={})
    rec.finish_run(valid_id, status="ok", summary={})

    # Stale file in done/ (8 days old) must be pruned; recent file kept.
    done_dir = spool / "done"
    done_dir.mkdir(exist_ok=True)
    old_done = done_dir / f"{uuid.uuid4()}.jsonl"
    old_done.write_text("", encoding="utf-8")
    old_mtime = (datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=8)).timestamp()
    os.utime(old_done, (old_mtime, old_mtime))

    fresh_done = done_dir / f"{uuid.uuid4()}.jsonl"
    fresh_done.write_text("", encoding="utf-8")

    sink = _RecordingSink()
    sink.fail_db_on_line_seq = 2
    tailer = SpoolTailer(spool, sink, max_file_bytes=4096)

    with caplog.at_level(logging.WARNING, logger="gai.worker.recorder"):
        tailer.poll_once()

    assert (spool / "failed" / "not-a-uuid.jsonl").exists()
    assert (spool / "failed" / f"{bad_uuid}.jsonl").exists()
    assert (spool / "failed" / f"{huge_uuid}.jsonl").exists()
    assert (spool / "failed" / f"{huge_uuid}.jsonl.reason.txt").exists()
    # Valid file stayed in spool because line 2 hit OperationalError; line 1 recorded once.
    assert (spool / f"{valid_id}.jsonl").exists()
    assert sink.recorded_seqs[valid_id] == {1}

    # DB recovers: next poll catches up lines 2..finish_run and moves file to done/.
    sink.fail_db_on_line_seq = None
    tailer.poll_once()
    assert not (spool / f"{valid_id}.jsonl").exists()
    assert (done_dir / f"{valid_id}.jsonl").exists()
    assert sink.recorded_seqs[valid_id] == {1, 2}
    # Redacted on replay too.
    line2 = next(c[1]["text"] for c in sink.calls if c[0] == "record_line" and c[1]["seq"] == 2)
    assert "secret9999" not in line2

    # Old done file removed, fresh done file kept.
    assert not old_done.exists()
    assert fresh_done.exists()


def test_history_import_parser_and_deterministic_run_ids(tmp_path: pathlib.Path) -> None:
    mod = _load_import_module()
    parser = mod.make_parser()
    ns = parser.parse_args(["--fcr-dir", str(tmp_path), "--dry-run", "--json"])
    assert ns.dry_run is True and ns.json is True

    fcr_dir = tmp_path / "FCR-2001"
    dev_dir = fcr_dir / "fw-dc1-edge01"
    dev_dir.mkdir(parents=True)
    (fcr_dir / "intent.json").write_text('{"fcr_id":"FCR-2001","flows":[]}\n', encoding="utf-8")
    (fcr_dir / "summary.json").write_text(
        json.dumps(
            {
                "fcr": "FCR-2001",
                "prepared": "2026-10-21_2011UTC",
                "devices": [{"device": "fw-dc1-edge01", "flows": [1], "result": "Configuration prepared"}],
                "problems": [],
            }
        ),
        encoding="utf-8",
    )
    (dev_dir / "2026-10-21_2011UTC_steps.log").write_text(
        "$ scripts/run-all-asa-fcr-steps.py --fcr-file intent.json\n"
        "=== Step 1: Discover\n"
        "    $ scripts/asa-firewall-config-collect.py\n"
        "collected interfaces\n"
        "    -> OK\n",
        encoding="utf-8",
    )
    (dev_dir / "change.json").write_text('{"commands":[]}\n', encoding="utf-8")

    plan1 = mod.scan_fcr_folder(fcr_dir)
    plan2 = mod.scan_fcr_folder(fcr_dir)
    assert plan1.parent_run_id == plan2.parent_run_id
    assert len(plan1.device_runs) == 1
    assert plan1.device_runs[0].run_id == plan2.device_runs[0].run_id
    assert len(plan1.device_runs[0].steps) >= 1
    assert any(a[0] == "config" for a in plan1.device_runs[0].artifacts)


def test_compose_installer_systemd_and_gaictl_wire_gai_recorder() -> None:
    compose = yaml.safe_load((ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8"))
    rec = compose["services"]["gai-recorder"]
    assert rec["image"] == "gai-worker:local"
    assert not rec.get("ports")
    assert set(rec["networks"]) == {"core", "events"}
    assert "healthcheck" in rec

    prom = yaml.safe_load((ROOT / "deploy" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8"))
    jobs = {j["job_name"]: j for j in prom["scrape_configs"]}
    assert "gai-recorder" in jobs

    install_sh = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "runs-spool" in install_sh
    assert "gai-recorder" in install_sh

    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    assert "gai-recorder" in gaictl
    assert "runs-spool" in gaictl

    gai_job = (ROOT / "deploy" / "systemd" / "gai-job").read_text(encoding="utf-8")
    assert "GAI_RUNS_SPOOL_DIR" in gai_job
    assert "GAI_DATABASE_URL" not in gai_job
    assert "VALKEY_PASSWORD" not in gai_job


def test_spool_recorder_fsyncs_boundaries_not_every_line(tmp_path, monkeypatch) -> None:
    """fsync per output line would slow long steps; boundaries are still durable (QA F3)."""
    import gai.runs as runs_mod

    calls = {"n": 0}
    real_fsync = os.fsync

    def _count(fd: int) -> None:
        calls["n"] += 1
        real_fsync(fd)

    monkeypatch.setattr(runs_mod.os, "fsync", _count)
    rec = runs_mod.SpoolRecorder(tmp_path)
    run_id = rec.open_run(kind="script", trigger="cli", actor="qa")
    rec.start_step(run_id, step_no=1, title="t", script="s.py", command_line="s")
    for seq in range(1, 101):
        rec.record_line(run_id, step_no=1, seq=seq, text="x")
    rec.finish_step(run_id, step_no=1, status="ok")
    rec.finish_run(run_id, status="ok")
    assert calls["n"] == 4  # open, step start, step finish, run finish
    assert len((tmp_path / f"{run_id}.jsonl").read_text().splitlines()) == 104
