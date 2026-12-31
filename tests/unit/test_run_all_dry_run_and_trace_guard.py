"""QA campaign 2026-12 (section C01-C08): script-level defects found by Claude's QA run.

Each xfail(strict=True) test reproduces one finding in ``claude-findings-C.md``; the fix PR removes
the marker. Scripts run offline on replay fixtures in a temporary folder, never against a device.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
FIXTURES = REPO / "tests" / "fixtures"


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("GAI_CRED_", "GAI_DATABASE_URL", "GAI_RUNS_SPOOL_DIR", "BAO_"))}
    env.update(PYTHONPATH=str(REPO), GAI_JOBS=str(tmp_path / "jobs"), GAI_DEVICES=str(tmp_path / "none.toml"))
    env.update(extra)
    return env


def _run(tmp_path: Path, script: str, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / script), *args],
        cwd=tmp_path, env=_env(tmp_path, **env), capture_output=True, text=True, timeout=120, check=False,
    )


def _fcr_inputs(tmp_path: Path) -> tuple[Path, Path]:
    """Discovery and one coverage check for the demo ASA, made by the scripts themselves."""
    disc, check = tmp_path / "in" / "disc.json", tmp_path / "in" / "check.json"
    disc.parent.mkdir(parents=True, exist_ok=True)
    r1 = _run(tmp_path, "asa-firewall-config-collect.py", "--host", "fw1", "--replay",
              str(FIXTURES / "asa" / "demo"), "--output", str(disc), "--json")
    assert r1.returncode == 0, r1.stderr
    r2 = _run(tmp_path, "asa-fcr-coverage-check.py", "--input", str(disc), "--src", "10.10.0.25",
              "--dst", "10.20.20.30", "--proto", "tcp", "--port", "8443", "--output", str(check), "--json")
    assert r2.returncode == 0, r2.stderr
    return disc, check


# --------------------------------------------------------------------------- QA-C-6 (S1)
def test_run_all_dry_run_keeps_previous_run_files(tmp_path: Path) -> None:
    out = tmp_path / "output" / "fcr" / "FCR-1001"
    out.mkdir(parents=True)
    kept = ["flow1-check.json", "flow1-trace.json", "change.json", "change.config.txt",
            "change.rollback.txt", "locations.json"]
    for name in kept:
        (out / name).write_text("{}\n", encoding="utf-8")
    r = _run(tmp_path, "run-all-asa-fcr-steps.py", "--fcr", "FCR-1001", "--host", "fw1", "--replay",
             str(FIXTURES / "asa" / "demo"), "--skip-netbox", "--flow", "10.10.0.25,10.20.20.30,tcp,8443",
             "--dry-run", "--json")
    assert r.returncode == 0, r.stderr
    assert sorted(p.name for p in out.iterdir()) == sorted(kept)


# --------------------------------------------------------------------------- QA-C-10 (S2)
def test_packet_tracer_validate_refuses_injected_interface_before_connect(tmp_path: Path) -> None:
    disc, check = _fcr_inputs(tmp_path)
    data = json.loads(check.read_text(encoding="utf-8"))
    data["ingress_interface"] = "inside | redirect disk0:/gai.txt"
    check.write_text(json.dumps(data), encoding="utf-8")
    r = _run(tmp_path, "asa-packet-tracer-validate.py", "--host", "fw1", "--cred-ref", "none",
             "--input", str(check), "--discovery", str(disc), "--dry-run", "--json")
    doc = json.loads(r.stdout)
    assert r.returncode != 0
    assert "would run" not in json.dumps(doc)
