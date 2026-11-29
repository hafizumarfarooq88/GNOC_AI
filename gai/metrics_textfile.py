"""Atomic Prometheus textfile collector writer for GAI batch jobs."""
from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path


def write_audit_chain_metrics(
    metrics_path: str | Path,
    *,
    ok: bool,
    row_count: int,
    timestamp_seconds: float | None = None,
) -> Path:
    """Atomically write Prometheus textfile metrics for ``gai-audit-chain-verify.py``."""
    dest = Path(metrics_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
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
