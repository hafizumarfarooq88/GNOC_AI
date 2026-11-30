"""Unit tests for WP-10 T8 atomic host backup & WAL Prometheus textfile metrics (Condition C6)."""
from __future__ import annotations

import os
import pathlib
import stat
import subprocess
import sys

import pytest

from gai import metrics_textfile

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_write_backup_metrics_atomic_permissions_and_replace(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dest = tmp_path / "metrics" / "backup.prom"
    metrics_textfile.write_backup_metrics(
        dest,
        enabled=True,
        last_success_timestamp_seconds=1795918500.0,
        last_run_ok=True,
    )
    assert dest.exists()
    assert stat.S_IMODE(dest.stat().st_mode) == 0o644
    text = dest.read_text(encoding="utf-8")
    assert "gai_backup_enabled 1\n" in text
    assert "gai_backup_last_success_timestamp_seconds 1795918500\n" in text
    assert "gai_backup_last_run_ok 1\n" in text

    # Failed atomic replace must preserve previous metric file and leave zero .tmp leftovers.
    def _boom(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="disk full"):
        metrics_textfile.write_backup_metrics(
            dest,
            enabled=True,
            last_success_timestamp_seconds=1795999999.0,
            last_run_ok=False,
        )
    assert "gai_backup_last_success_timestamp_seconds 1795918500\n" in dest.read_text(encoding="utf-8")
    assert list(dest.parent.glob("*.tmp")) == []


def test_metrics_textfile_cli_runs_with_clean_env_no_venv_c6(tmp_path: pathlib.Path) -> None:
    """C6: root gaictl invokes system python3 without venv via PYTHONPATH=$GAI_ROOT."""
    backup_prom = tmp_path / "backup.prom"
    wal_prom = tmp_path / "backup_wal.prom"
    system_py = "/usr/bin/python3" if pathlib.Path("/usr/bin/python3").exists() else sys.executable
    clean_env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT)}

    res_backup = subprocess.run(
        [
            system_py,
            "-m",
            "gai.metrics_textfile",
            "backup",
            "--metrics-file",
            str(backup_prom),
            "--enabled",
            "0",
            "--last-success-ts",
            "0",
            "--last-run-ok",
            "1",
        ],
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_backup.returncode == 0, res_backup.stderr
    assert stat.S_IMODE(backup_prom.stat().st_mode) == 0o644
    b_txt = backup_prom.read_text(encoding="utf-8")
    assert "gai_backup_enabled 0\n" in b_txt
    assert "gai_backup_last_run_ok 1\n" in b_txt

    # Atomic replace test on clean CLI invocation: write enabled=1 cleanly over previous file.
    res_wal = subprocess.run(
        [
            system_py,
            "-m",
            "gai.metrics_textfile",
            "wal",
            "--metrics-file",
            str(wal_prom),
            "--last-archived-ts",
            "1795919000",
            "--ok",
            "1",
        ],
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_wal.returncode == 0, res_wal.stderr
    assert stat.S_IMODE(wal_prom.stat().st_mode) == 0o644
    w_txt = wal_prom.read_text(encoding="utf-8")
    assert "gai_backup_wal_last_archived_timestamp_seconds 1795919000\n" in w_txt
    assert "gai_backup_wal_archive_ok 1\n" in w_txt
