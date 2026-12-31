"""QA campaign 2026-12 (section C01-C08): script-level defects found by Claude's QA run.

Each xfail(strict=True) test reproduces one finding in ``claude-findings-C.md``; the fix PR removes
the marker. Scripts run offline on replay fixtures in a temporary folder, never against a device.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from gai.asa.session import command_filename
from gai.device_names import sanitise_dir_segment
from gai.results import DeviceResult, RunResult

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
@pytest.mark.xfail(strict=True, reason="QA-C-6: run-all-asa-fcr-steps --dry-run deletes the previous run's evidence")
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
@pytest.mark.xfail(strict=True, reason="QA-C-10: packet-tracer command from --input is not checked before connecting")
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


# --------------------------------------------------------------------------- QA-C-11 (S3)
@pytest.mark.xfail(strict=True, reason="QA-C-11: a usage error exits 2 (the 'partial' code) with no JSON on stdout")
@pytest.mark.parametrize("script", ["ios-config-backup.py", "device-backups-run.py", "fcr-intent-validate.py"])
def test_usage_error_with_json_prints_one_json_document_and_exits_1(tmp_path: Path, script: str) -> None:
    r = _run(tmp_path, script, "--no-such-flag", "--json")
    assert r.returncode == 1
    json.loads(r.stdout)


@pytest.mark.xfail(strict=True, reason="QA-C-11: wrong platform (every target skipped) exits 0")
def test_wrong_platform_exits_non_zero(tmp_path: Path) -> None:
    r = _run(tmp_path, "ios-config-backup.py", "--host", "sw1.example.com", "--platform", "ios",
             "--replay", str(FIXTURES / "ios" / "cat9300-access"), "--json")
    assert json.loads(r.stdout)["results"][0]["status"] == "skipped"
    assert r.returncode != 0


def test_run_result_exit_codes_control() -> None:
    now = datetime.datetime.now(datetime.UTC)
    ok = RunResult(collector="x", started_at=now, finished_at=now, results=[DeviceResult(device="a")])
    assert ok.exit_code() == 0


# --------------------------------------------------------------------------- QA-C-12 (S3)
@pytest.mark.xfail(strict=True, reason="QA-C-12: a failed backup write leaves partial artefacts without a manifest")
def test_failed_backup_write_leaves_no_partial_files(tmp_path: Path) -> None:
    out = tmp_path / "out"
    (out / "sw1.example.com" / "version.txt").mkdir(parents=True)  # makes the 3rd write fail
    r = _run(tmp_path, "ios-config-backup.py", "--host", "sw1.example.com", "--platform", "iosxe",
             "--replay", str(FIXTURES / "ios" / "cat9300-access"), "--output", str(out), "--json")
    assert json.loads(r.stdout)["results"][0]["status"] == "failed"
    leftovers = sorted(p.name for p in (out / "sw1.example.com").iterdir() if p.is_file())
    assert leftovers == []


# --------------------------------------------------------------------------- QA-C-13 (S3)
@pytest.mark.xfail(strict=True, reason="QA-C-13: distinct device names share one output folder")
@pytest.mark.parametrize("a,b", [("sw/01", "sw_01"), ("..", "."), ("\uff45vil", "vil"), ("a b", "a_b")])
def test_distinct_device_names_get_distinct_folders(a: str, b: str) -> None:
    assert sanitise_dir_segment(a) != sanitise_dir_segment(b)


@pytest.mark.xfail(strict=True, reason="QA-C-13: distinct show commands share one output file name")
def test_distinct_commands_get_distinct_files() -> None:
    assert command_filename("show running-config | include x") != command_filename("show running-config include x")


# --------------------------------------------------------------------------- QA-C-14 (S3)
@pytest.mark.xfail(strict=True, reason="QA-C-14: asa-fcr-coverage-check --dry-run writes --output")
def test_coverage_check_dry_run_writes_nothing(tmp_path: Path) -> None:
    disc, _ = _fcr_inputs(tmp_path)
    target = tmp_path / "dry" / "check.json"
    _run(tmp_path, "asa-fcr-coverage-check.py", "--input", str(disc), "--src", "10.10.0.25", "--dst",
         "10.20.20.30", "--proto", "tcp", "--port", "8443", "--output", str(target), "--dry-run", "--json")
    assert not target.exists()


@pytest.mark.xfail(strict=True, reason="QA-C-14: asa-change-commands-generate --dry-run writes change files")
def test_change_generate_dry_run_writes_nothing(tmp_path: Path) -> None:
    disc, check = _fcr_inputs(tmp_path)
    dry = tmp_path / "dry"
    dry.mkdir()
    _run(tmp_path, "asa-change-commands-generate.py", "--discovery", str(disc), "--input", str(check),
         "--fcr", "FCR-1001", "--description", "x", "--output", str(dry / "change.json"), "--dry-run", "--json")
    assert sorted(p.name for p in dry.iterdir()) == []


# --------------------------------------------------------------------------- QA-C-15 (S3)
@pytest.mark.xfail(strict=True, reason="QA-C-15: run-all --dry-run --fcr-file reports 'document could not be read'")
def test_run_all_dry_run_with_word_file_succeeds(tmp_path: Path) -> None:
    r = _run(tmp_path, "run-all-asa-fcr-steps.py", "--fcr-file", str(FIXTURES / "fcr" / "FCR-2001-sample.docx"),
             "--host", "fw1", "--replay", str(FIXTURES / "asa" / "demo"), "--skip-netbox", "--dry-run", "--json")
    assert r.returncode == 0, r.stdout


# --------------------------------------------------------------------------- QA-C-17 (S3)
@pytest.mark.xfail(strict=True, reason="QA-C-17: evidence CSV does not neutralise spreadsheet formulas")
def test_evidence_csv_neutralises_formulas() -> None:
    from gai.configstore.report import DeviceEvidenceSummary, EvidenceReport, render_evidence_csv

    now = datetime.datetime.now(datetime.UTC)
    report = EvidenceReport(
        from_at=now, to_at=now, total_days=1,
        devices=[DeviceEvidenceSummary(device='=HYPERLINK("http://198.51.100.9/x","x")', target_type="device",
                                       platform="iosxe", site="+DC1", backup_days=1, total_days=1,
                                       backup_coverage_pct=100.0, startup_running_status="n/a")],
    )
    body = render_evidence_csv(report).splitlines()[1]
    assert not re.search(r'(^|,)"?[=+\-@]', body)


# --------------------------------------------------------------------------- QA-C-18 (S3)
@pytest.mark.xfail(strict=True, reason="QA-C-18: jira scripts --dry-run accept an invalid --input config")
@pytest.mark.parametrize("script", ["jira-connection-check.py", "jira-fields-collect.py"])
def test_jira_dry_run_validates_input(tmp_path: Path, script: str) -> None:
    cfg = tmp_path / "jira.json"
    cfg.write_text(json.dumps({"site_url": "http://127.0.0.1:9", "bogus": 1}), encoding="utf-8")
    r = _run(tmp_path, script, "--input", str(cfg), "--credential-ref", "jira-qa", "--dry-run", "--json")
    assert r.returncode != 0


# --------------------------------------------------------------------------- QA-C-19 (S3)
def _help_paths(script: str) -> list[str]:
    text = subprocess.run([sys.executable, str(SCRIPTS / script), "--help"], env=_env(REPO), cwd=REPO,
                          capture_output=True, text=True, check=True, timeout=60).stdout
    return re.findall(r"--(?:replay|command-set)\s+(\S+\.txt|tests/\S+)", text)


@pytest.mark.xfail(strict=True, reason="QA-C-19: --help examples name files that do not exist (baseline.txt)")
@pytest.mark.parametrize("script", ["ios-show-commands-run.py", "nxos-show-commands-run.py", "onyx-show-commands-run.py",
                                    "asa-show-commands-run.py", "ftd-show-commands-run.py",
                                    "device-show-commands-run.py"])
def test_help_example_paths_exist(script: str) -> None:
    missing = [p for p in _help_paths(script) if not (REPO / p).exists()]
    assert missing == []


@pytest.mark.xfail(strict=True, reason="QA-C-19: device-backups-run example --replay tests/fixtures finds no device folder")
def test_device_backups_run_replay_layout_matches_fixtures() -> None:
    # The example passes --replay tests/fixtures; the runner looks for <replay>/<device-name>/show_version.txt.
    assert (FIXTURES / "sw-acc-01" / "show_version.txt").exists() or (FIXTURES / "asa-edge-01").exists()


# --------------------------------------------------------------------------- QA-C-21 (S3)
@pytest.mark.xfail(strict=True, reason="QA-C-21: --json error document has a different shape from RunResult")
def test_json_error_document_has_run_result_shape(tmp_path: Path) -> None:
    bad = tmp_path / "jira.json"
    bad.write_text("{not json", encoding="utf-8")
    r = _run(tmp_path, "jira-connection-check.py", "--input", str(bad), "--credential-ref", "jira-qa", "--json")
    doc = json.loads(r.stdout)
    assert r.returncode == 1
    RunResult.model_validate(doc)


# --------------------------------------------------------------------------- QA-C-22 (S4)
@pytest.mark.xfail(strict=True, reason="QA-C-22: the documented --dry-run examples need credentials")
@pytest.mark.parametrize("script,extra", [
    ("asa-command-outputs-record.py", ["--host", "198.51.100.20", "--cred-ref", "asa-lab", "--out", "rec"]),
    ("fmc-api-responses-record.py", ["--host", "198.51.100.10", "--cred-ref", "fmc-lab", "--out", "rec"]),
])
def test_recorder_dry_run_needs_no_credentials(tmp_path: Path, script: str, extra: list[str]) -> None:
    r = _run(tmp_path, script, *extra, "--dry-run", "--json")
    assert r.returncode == 0, r.stdout


# --------------------------------------------------------------------------- controls
@pytest.mark.parametrize("platform,script,fixture", [
    ("iosxe", "ios-config-backup.py", "ios/cat9300-access"),
    ("nxos", "nxos-config-backup.py", "nxos/n9k-core-01"),
    ("onyx", "onyx-config-backup.py", "onyx/sn2700-leaf-01"),
    ("asa", "asa-config-backup.py", "asa/asa-edge-01"),
    ("ftd", "ftd-config-backup.py", "ftd/ftd-ha-pri"),
])
def test_backup_dry_run_writes_nothing_control(tmp_path: Path, platform: str, script: str, fixture: str) -> None:
    out = tmp_path / "out"
    r = _run(tmp_path, script, "--host", "h.example.com", "--platform", platform, "--replay",
             str(FIXTURES / fixture), "--output", str(out), "--dry-run", "--json")
    assert r.returncode == 0
    json.loads(r.stdout)
    assert not out.exists()


def test_backup_device_name_traversal_stays_inside_output_control(tmp_path: Path) -> None:
    out = tmp_path / "out"
    r = _run(tmp_path, "ios-config-backup.py", "--host", "h.example.com", "--device", "../../evil",
             "--platform", "iosxe", "--replay", str(FIXTURES / "ios" / "cat9300-access"), "--output", str(out),
             "--json")
    assert r.returncode == 0
    assert not (tmp_path / "evil").exists() and (out / "evil").is_dir()
    shutil.rmtree(out)
