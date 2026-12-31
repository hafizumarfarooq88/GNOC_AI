"""QA campaign batch C: C-13 (folder names), C-14/C-15 (dry runs), C-26 (host in file name), W-9."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from gai.device_names import sanitise_dir_segment

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("name", ["sw-01", "asa-edge-01", "10.0.0.1", "n9k_core.01"])
def test_safe_names_keep_their_folder(name: str) -> None:
    assert sanitise_dir_segment(name) == name


@pytest.mark.parametrize(("a", "b"), [("sw/01", "sw_01"), ("..", "."), ("a b", "a_b"), ("\uff45vil", "vil")])
def test_names_that_change_do_not_collide(a: str, b: str) -> None:
    assert sanitise_dir_segment(a) != sanitise_dir_segment(b)
    assert "/" not in sanitise_dir_segment(a) and sanitise_dir_segment(a) not in (".", "..")


def _run(tmp: Path, script: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin", "HOME": str(tmp)}
    return subprocess.run([sys.executable, str(ROOT / "scripts" / script), *args], cwd=tmp,
                          capture_output=True, text=True, env=env, timeout=300, check=False)


def test_run_all_word_dry_run_succeeds_and_writes_nothing(tmp_path: Path) -> None:
    out = tmp_path / "out"
    r = _run(tmp_path, "run-all-asa-fcr-steps.py", "--fcr-file", str(ROOT / "tests/fixtures/fcr/FCR-2001-sample.docx"),
             "--host", "fw1", "--replay", str(ROOT / "tests/fixtures/asa/demo"), "--skip-netbox",
             "--dry-run", "--out-dir", str(out), "--json")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Validate with packet-tracer" in r.stderr
    assert not out.exists()


def test_change_generate_dry_run_writes_nothing(tmp_path: Path) -> None:
    disc = tmp_path / "disc.json"
    check = tmp_path / "check.json"
    demo = str(ROOT / "tests/fixtures/asa/demo")
    assert _run(tmp_path, "asa-firewall-config-collect.py", "--host", "fw1", "--replay", demo,
                "--output", str(disc), "--json").returncode == 0
    assert _run(tmp_path, "asa-fcr-coverage-check.py", "--input", str(disc), "--src", "10.10.0.25",
                "--dst", "10.20.20.30", "--proto", "tcp", "--port", "8443", "--output", str(check),
                "--json").returncode == 0
    out = tmp_path / "dry" / "change.json"
    r = _run(tmp_path, "asa-change-commands-generate.py", "--discovery", str(disc), "--input", str(check),
             "--fcr", "FCR-1", "--output", str(out), "--dry-run", "--json")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not out.exists() and not out.with_suffix(".config.txt").exists()


def _run_all_module():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("run_all", ROOT / "scripts" / "run-all-asa-fcr-steps.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_failed_flow_reports_the_step_error() -> None:
    mod = _run_all_module()
    doc = {"results": [{"device": "fw1", "status": "failed", "error": "Refused: 'inside | x' is not an ASA interface"}]}
    assert "not an ASA interface" in mod._first_error(doc)
    assert mod._first_error({"status": "error", "error": "SecretError: missing"}) == "SecretError: missing"
    assert mod._first_error({}) != ""


def test_host_is_sanitised_in_the_discovery_file_name() -> None:
    mod = _run_all_module()
    assert "/" not in mod._folder("../../etc/x") and ".." not in mod._folder("../../etc/x")
    assert json.dumps(mod._folder("fw1")) == '"fw1"'
