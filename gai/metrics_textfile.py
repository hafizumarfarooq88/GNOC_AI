"""Atomic Prometheus textfile collector writer for GAI batch jobs (stdlib-only for host root CLI)."""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time
from pathlib import Path


def _atomic_write_lines(metrics_path: str | Path, lines: list[str]) -> Path:
    dest = Path(metrics_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = "\n".join(lines)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=dest.parent,
            prefix=f".{dest.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, dest)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return dest


def write_audit_chain_metrics(
    metrics_path: str | Path,
    *,
    ok: bool,
    row_count: int,
    timestamp_seconds: float | None = None,
) -> Path:
    """Atomically write Prometheus textfile metrics for ``gai-audit-chain-verify.py``."""
    ts = int(time.time() if timestamp_seconds is None else timestamp_seconds)
    ok_val = 1 if ok else 0
    lines = [
        "# HELP gai_audit_chain_verify_ok Latest audit hash-chain check result (1=ok, 0=broken).",
        "# TYPE gai_audit_chain_verify_ok gauge",
        f"gai_audit_chain_verify_ok {ok_val}",
        "# HELP gai_audit_chain_verify_row_count Number of rows checked in gai.audit_log.",
        "# TYPE gai_audit_chain_verify_row_count gauge",
        f"gai_audit_chain_verify_row_count {int(row_count)}",
        "# HELP gai_audit_chain_verify_timestamp_seconds Unix time of latest audit chain check.",
        "# TYPE gai_audit_chain_verify_timestamp_seconds gauge",
        f"gai_audit_chain_verify_timestamp_seconds {ts}",
        "",
    ]
    return _atomic_write_lines(metrics_path, lines)


def write_backup_metrics(
    metrics_path: str | Path,
    *,
    enabled: bool,
    last_success_timestamp_seconds: float,
    last_run_ok: bool,
) -> Path:
    """Atomically write ``backup.prom`` textfile metrics for GAI nightly backups (C6)."""
    en_val = 1 if enabled else 0
    ok_val = 1 if last_run_ok else 0
    ts = int(last_success_timestamp_seconds)
    lines = [
        "# HELP gai_backup_enabled Encrypted GAI backup configuration state (1=enabled, 0=disabled).",
        "# TYPE gai_backup_enabled gauge",
        f"gai_backup_enabled {en_val}",
        "# HELP gai_backup_last_success_timestamp_seconds Unix time of latest successful backup.",
        "# TYPE gai_backup_last_success_timestamp_seconds gauge",
        f"gai_backup_last_success_timestamp_seconds {ts}",
        "# HELP gai_backup_last_run_ok Outcome of the latest backup attempt (1=ok, 0=failed).",
        "# TYPE gai_backup_last_run_ok gauge",
        f"gai_backup_last_run_ok {ok_val}",
        "",
    ]
    return _atomic_write_lines(metrics_path, lines)


def write_wal_metrics(
    metrics_path: str | Path,
    *,
    last_archived_timestamp_seconds: float,
    ok: bool,
) -> Path:
    """Atomically write ``backup_wal.prom`` textfile metrics for continuous WAL archiving."""
    ts = int(last_archived_timestamp_seconds)
    ok_val = 1 if ok else 0
    lines = [
        "# HELP gai_backup_wal_last_archived_timestamp_seconds Unix time of latest archived WAL.",
        "# TYPE gai_backup_wal_last_archived_timestamp_seconds gauge",
        f"gai_backup_wal_last_archived_timestamp_seconds {ts}",
        "# HELP gai_backup_wal_archive_ok PostgreSQL pgBackRest WAL archiving health (1=ok, 0=error).",
        "# TYPE gai_backup_wal_archive_ok gauge",
        f"gai_backup_wal_archive_ok {ok_val}",
        "",
    ]
    return _atomic_write_lines(metrics_path, lines)


def main_cli(argv: list[str] | None = None) -> int:
    """Host-runnable stdlib CLI (no venv needed) used by ``gaictl`` and ``install.sh``."""
    parser = argparse.ArgumentParser(description="Write atomic GAI Prometheus textfile metrics.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bkp = sub.add_parser("backup", help="Write backup.prom")
    p_bkp.add_argument("--metrics-file", required=True)
    p_bkp.add_argument("--enabled", type=int, choices=(0, 1), required=True)
    p_bkp.add_argument("--last-success-ts", type=float, required=True)
    p_bkp.add_argument("--last-run-ok", type=int, choices=(0, 1), required=True)

    p_wal = sub.add_parser("wal", help="Write backup_wal.prom")
    p_wal.add_argument("--metrics-file", required=True)
    p_wal.add_argument("--last-archived-ts", type=float, required=True)
    p_wal.add_argument("--ok", type=int, choices=(0, 1), required=True)

    args = parser.parse_args(argv)
    if args.cmd == "backup":
        write_backup_metrics(
            args.metrics_file,
            enabled=bool(args.enabled),
            last_success_timestamp_seconds=args.last_success_ts,
            last_run_ok=bool(args.last_run_ok),
        )
        return 0
    if args.cmd == "wal":
        write_wal_metrics(
            args.metrics_file,
            last_archived_timestamp_seconds=args.last_archived_ts,
            ok=bool(args.ok),
        )
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main_cli(sys.argv[1:]))
