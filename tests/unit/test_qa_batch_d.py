"""QA campaign batch D: C-12 (no partial backups), C-18 (dry runs validate), C-19 (help examples)."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _run(tmp: Path, script: str, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    base = {"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin", "HOME": str(tmp)}
    return subprocess.run([sys.executable, str(ROOT / "scripts" / script), *args], cwd=ROOT,
                          capture_output=True, text=True, env={**base, **(env or {})}, timeout=300, check=False)


def test_failed_backup_write_leaves_no_partial_files(tmp_path: Path) -> None:
    out = tmp_path / "out"
    (out / "sw1.example.com" / "version.txt").mkdir(parents=True)
    r = _run(tmp_path, "ios-config-backup.py", "--host", "sw1.example.com", "--platform", "iosxe",
             "--replay", str(ROOT / "tests/fixtures/ios/cat9300-access"), "--output", str(out), "--json")
    doc = json.loads(r.stdout)
    assert doc["results"][0]["status"] == "failed"
    assert sorted(p.name for p in (out / "sw1.example.com").iterdir()) == ["version.txt"]
    assert [p.name for p in out.iterdir()] == ["sw1.example.com"]  # no temporary folder left


@pytest.mark.parametrize("script", ["jira-connection-check.py", "jira-fields-collect.py"])
def test_jira_dry_run_validates_input(tmp_path: Path, script: str) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"site_url": "not a url"}), encoding="utf-8")
    r = _run(tmp_path, script, "--provider", "jira_cloud", "--input", str(bad), "--dry-run", "--json")
    doc = json.loads(r.stdout)
    assert r.returncode == 1 and "invalid configuration" in json.dumps(doc)


@pytest.mark.parametrize("script", ["ios", "nxos", "onyx", "asa", "ftd"])
def test_help_example_command_sets_exist(script: str) -> None:
    text = (ROOT / "scripts" / f"{script}-show-commands-run.py").read_text()
    assert "baseline.txt" not in text.replace("-baseline.txt", "")
    for path in re.findall(r"--command-set (docs/\S+)", text):
        assert (ROOT / path).is_file(), path
