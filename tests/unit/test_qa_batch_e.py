"""QA campaign batch E: C-22 (recorder dry runs need no credential), W-10 (not an ASA)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _run(tmp: Path, script: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin", "HOME": str(tmp)}
    return subprocess.run([sys.executable, str(ROOT / "scripts" / script), *args], cwd=tmp,
                          capture_output=True, text=True, env=env, timeout=120, check=False)


def test_recorder_dry_runs_need_no_credential(tmp_path: Path) -> None:
    for script, extra in (("fmc-api-responses-record.py", []), ("asa-command-outputs-record.py", [])):
        out = tmp_path / script
        r = _run(tmp_path, script, "--host", "198.51.100.10", "--cred-ref", "nothing-set", "--out", str(out),
                 *extra, "--dry-run", "--json")
        assert r.returncode == 0, r.stdout + r.stderr
        assert json.loads(r.stdout)["results"][0]["status"] == "ok"
        assert not out.exists()


def test_login_check_refuses_output_that_is_not_an_asa(tmp_path: Path) -> None:
    r = _run(tmp_path, "asa-firewall-login-check.py", "--host", "fw1", "--replay",
             str(ROOT / "tests/fixtures/ios/cat9300-access"), "--json")
    doc = json.loads(r.stdout)
    assert r.returncode == 1 and "did not answer like a Cisco ASA" in doc["results"][0]["error"]
    ok = _run(tmp_path, "asa-firewall-login-check.py", "--host", "fw1", "--replay",
              str(ROOT / "tests/fixtures/asa/demo"), "--json")
    assert ok.returncode == 0
