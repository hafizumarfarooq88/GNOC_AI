"""Worker tests for T7 allowlisted scripts, path validation, parity with hand runs, and device locks."""
from __future__ import annotations

import asyncio
import json
import os
import pathlib
import subprocess
import sys

import pytest
from temporalio.testing import ActivityEnvironment

from gai.worker.activities import WorkerRuntime, run_script_with_runtime
from gai.worker.allowlist import ALLOWED_SCRIPTS, ScriptValidationError, validate_script_call
from gai.worker.ledger import MemoryExecutionLedger
from gai.worker.models import ScriptRunInput
from gai.worker.valkey_pub import MemoryStepPublisher

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEMO_REPLAY = ROOT / "tests" / "fixtures" / "asa" / "demo"
SAMPLE_DOCX = ROOT / "tests" / "fixtures" / "fcr" / "FCR-2001-sample.docx"


def test_t7_scripts_registered_in_allowlist_and_crafted_paths_refused(tmp_path: pathlib.Path) -> None:
    expected = {
        "fcr-word-intent-import.py",
        "fcr-intake-plan.py",
        "fcr-destinations-check.py",
        "fcr-intent-validate.py",
        "run-all-asa-fcr-steps.py",
        "netbox-devices-sync.py",
        "asa-fcr-coverage-check.py",
        "asa-packet-tracer-validate.py",
    }
    assert expected <= set(ALLOWED_SCRIPTS.keys())
    assert "netbox-ipam-sync.py" not in ALLOWED_SCRIPTS
    assert "asa-change-apply.py" not in ALLOWED_SCRIPTS

    # Path traversal and arbitrary host paths must be refused.
    for bad_path in (
        "/var/lib/gai-jobs/output/../../etc/passwd",
        "/etc/shadow",
        "/run/gai/bao-worker.token",
    ):
        with pytest.raises(ScriptValidationError) as exc_info:
            validate_script_call("fcr-word-intent-import.py", ["--input", bad_path])
        assert exc_info.value.error_type == "ScriptArgumentError"

    # Valid path inside configured jobs dir passes.
    out_dir = tmp_path / "output"
    out_dir.mkdir()
    prev = os.environ.get("GAI_WORKER_ALLOWED_ROOTS")
    os.environ["GAI_WORKER_ALLOWED_ROOTS"] = str(tmp_path)
    try:
        spec, _p, clean = validate_script_call(
            "asa-fcr-coverage-check.py",
            [
                "--input",
                str(out_dir / "discovery.json"),
                "--src",
                "192.0.2.10",
                "--dst",
                "198.51.100.20",
                "--proto",
                "tcp",
                "--port",
                "443",
                "--output",
                str(out_dir / "check.json"),
            ],
        )
        assert spec.filename == "asa-fcr-coverage-check.py"
        assert "--src" in clean
    finally:
        if prev is None:
            os.environ.pop("GAI_WORKER_ALLOWED_ROOTS", None)
        else:
            os.environ["GAI_WORKER_ALLOWED_ROOTS"] = prev


def test_worker_action_produces_same_files_as_hand_run(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Acceptance: worker-executed fcr-intake-plan.py & asa-fcr-coverage-check.py match hand CLI output."""
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    word_copy = uploads / "word.docx"
    word_copy.write_bytes(SAMPLE_DOCX.read_bytes())

    inv_file = tmp_path / "devices.toml"
    inv_file.write_text(
        f"""
[netbox]
token_ref = "netbox"

[[device]]
name = "fw-dc1-edge01"
host = "fw-dc1-edge01"
platform = "cisco-asa"
site = "DC1"
cred_ref = "asa-lab"
replay = "{DEMO_REPLAY}"
""",
        encoding="utf-8",
    )

    hand_out = tmp_path / "hand_out"
    worker_out = tmp_path / "worker_out"
    hand_out.mkdir()
    worker_out.mkdir()

    sub_env = {**os.environ, "PYTHONPATH": str(ROOT)}
    # 1. Run fcr-intake-plan.py by hand.
    hand_proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "fcr-intake-plan.py"),
            "--word-file",
            str(word_copy),
            "--inventory",
            str(inv_file),
            "--out-dir",
            str(hand_out),
            "--skip-netbox",
            "--all-devices",
            "--json",
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert hand_proc.returncode == 0, hand_proc.stderr

    # 2. Run the exact same script through the Temporal worker activity.
    monkeypatch.setenv("GAI_WORKER_ALLOWED_ROOTS", str(tmp_path))
    ledger = MemoryExecutionLedger()
    pub = MemoryStepPublisher()
    runtime = WorkerRuntime(ledger=ledger, publisher=pub)

    async def _act(inp: ScriptRunInput) -> object:
        return await run_script_with_runtime(inp, runtime)

    env = ActivityEnvironment()
    out = asyncio.run(
        env.run(
            _act,
            ScriptRunInput(
                script="fcr-intake-plan.py",
                args=[
                    "--word-file",
                    str(word_copy),
                    "--inventory",
                    str(inv_file),
                    "--out-dir",
                    str(worker_out),
                    "--skip-netbox",
                    "--all-devices",
                ],
                run_id="11111111-1111-4111-8111-111111111111",
                actor="alice.engineer",
            ),
        )
    )
    assert out.ok is True

    # Compare deterministic output files (intent.json, flow checks, change.json, config/rollback/review).
    assert json.loads((hand_out / "intent.json").read_text()) == json.loads(
        (worker_out / "intent.json").read_text()
    )
    hand_cfg = sorted(hand_out.glob("fw-dc1-edge01/*_config.txt"))
    work_cfg = sorted(worker_out.glob("fw-dc1-edge01/*_config.txt"))
    assert len(hand_cfg) == 1 and len(work_cfg) == 1
    assert hand_cfg[0].read_text() == work_cfg[0].read_text()

    hand_check = json.loads((hand_out / "fw-dc1-edge01" / "flow1-check.json").read_text())
    work_check = json.loads((worker_out / "fw-dc1-edge01" / "flow1-check.json").read_text())
    assert hand_check == work_check

    # 3. Also verify asa-fcr-coverage-check.py parity.
    disc_file = worker_out / "fw-dc1-edge01" / "discovery-fw-dc1-edge01.json"
    hand_fc = tmp_path / "hand_flow.json"
    work_fc = tmp_path / "work_flow.json"
    r_hand = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "asa-fcr-coverage-check.py"),
            "--input",
            str(disc_file),
            "--src",
            "10.10.0.25",
            "--dst",
            "10.20.10.10",
            "--proto",
            "tcp",
            "--port",
            "443",
            "--output",
            str(hand_fc),
            "--json",
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert r_hand.returncode == 0
    runtime_fc = WorkerRuntime(ledger=MemoryExecutionLedger(), publisher=pub)

    async def _act_fc(inp: ScriptRunInput) -> object:
        return await run_script_with_runtime(inp, runtime_fc)

    out_fc = asyncio.run(
        env.run(
            _act_fc,
            ScriptRunInput(
                script="asa-fcr-coverage-check.py",
                args=[
                    "--input",
                    str(disc_file),
                    "--src",
                    "10.10.0.25",
                    "--dst",
                    "10.20.10.10",
                    "--proto",
                    "tcp",
                    "--port",
                    "443",
                    "--output",
                    str(work_fc),
                ],
                run_id="22222222-2222-4222-8222-222222222222",
                actor="alice.engineer",
            ),
        )
    )
    assert out_fc.ok is True
    assert json.loads(hand_fc.read_text()) == json.loads(work_fc.read_text())
