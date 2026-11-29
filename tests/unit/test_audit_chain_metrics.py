"""Unit tests for WP-10 T5 audit-chain Prometheus textfile emission."""
from __future__ import annotations

import importlib.util
import pathlib
from contextlib import contextmanager

import pytest

from gai.db import AuditChainVerification

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _load_audit_script():
    path = ROOT / "scripts" / "gai-audit-chain-verify.py"
    spec = importlib.util.spec_from_file_location("gai_audit_chain_verify", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_audit_chain_verify_writes_prometheus_textfile_on_pass_and_fail(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    mod = _load_audit_script()
    metrics_file = tmp_path / "metrics" / "audit_chain.prom"
    anchor_file = tmp_path / "audit-chain-anchor.json"

    @contextmanager
    def _fake_connect(_url: str | None = None):
        yield object()

    monkeypatch.setattr(mod, "connect", _fake_connect)

    monkeypatch.setattr(
        mod,
        "verify_audit_chain",
        lambda _conn, *, anchor_path, dry_run=False: AuditChainVerification(
            ok=True,
            row_count=42,
            head_chain_seq=42,
            head_row_hash="0" * 64,
            anchor_path=str(anchor_path),
        ),
    )
    rc_ok = mod.main_cli(["--anchor-file", str(anchor_file), "--metrics-file", str(metrics_file), "--json"])
    assert rc_ok == 0
    txt_ok = metrics_file.read_text(encoding="utf-8")
    assert "gai_audit_chain_verify_ok 1" in txt_ok
    assert "gai_audit_chain_verify_row_count 42" in txt_ok
    assert "gai_audit_chain_verify_timestamp_seconds " in txt_ok

    monkeypatch.setattr(
        mod,
        "verify_audit_chain",
        lambda _conn, *, anchor_path, dry_run=False: AuditChainVerification(
            ok=False,
            row_count=42,
            head_chain_seq=41,
            head_row_hash="0" * 64,
            broken_row_id=42,
            broken_chain_seq=42,
            error="hash mismatch",
            anchor_path=str(anchor_path),
        ),
    )
    rc_fail = mod.main_cli(["--anchor-file", str(anchor_file), "--metrics-file", str(metrics_file), "--json"])
    assert rc_fail == 1
    txt_fail = metrics_file.read_text(encoding="utf-8")
    assert "gai_audit_chain_verify_ok 0" in txt_fail
