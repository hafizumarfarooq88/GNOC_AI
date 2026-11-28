"""Audit middleware tests: backstop behaviour, 401 skip vs 403 audited, fail-closed 500."""
from __future__ import annotations

import logging

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from gai.api.rbac import Permission, require
from tests.api.conftest import KeyPair, RecordingAuditWriter, mount_rbac_probe_routes


def _hdr(tok: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok}"}


def test_non_get_authenticated_request_writes_user_audit_row(
    api_app: FastAPI, primary_keypair: KeyPair, audit_spy: RecordingAuditWriter
) -> None:
    mount_rbac_probe_routes(api_app)
    tok = primary_keypair.mint_token(username="alice.eng", roles=["gai-engineer"])
    with TestClient(api_app) as tc:
        resp = tc.post("/api/v1/_probe/fcr_submit", headers=_hdr(tok))
    assert resp.status_code == 200
    assert len(audit_spy.records) == 1
    rec = audit_spy.records[0]
    assert rec.actor_type == "user"
    assert rec.actor == "alice.eng"
    assert rec.detail["method"] == "POST"
    assert rec.detail["path"] == "/api/v1/_probe/fcr_submit"
    assert rec.detail["status_code"] == 200


def test_non_get_authenticated_403_writes_user_audit_row(
    api_app: FastAPI, primary_keypair: KeyPair, audit_spy: RecordingAuditWriter
) -> None:
    mount_rbac_probe_routes(api_app)
    tok = primary_keypair.mint_token(username="audit.bob", roles=["gai-auditor"])
    with TestClient(api_app) as tc:
        resp = tc.post("/api/v1/_probe/fcr_submit", headers=_hdr(tok))
    assert resp.status_code == 403
    assert len(audit_spy.records) == 1
    rec = audit_spy.records[0]
    assert rec.actor_type == "user"
    assert rec.actor == "audit.bob"
    assert rec.detail["status_code"] == 403


def test_non_get_401_does_not_write_audit_log_and_logs_redacted(
    api_app: FastAPI,
    audit_spy: RecordingAuditWriter,
    caplog: pytest.LogCaptureFixture,
) -> None:
    mount_rbac_probe_routes(api_app)
    fake_secret = "Bearer super-secret-invalid-jwt-token-xyz"
    with caplog.at_level(logging.WARNING, logger="gai.api.audit"), TestClient(api_app) as tc:
        resp = tc.post("/api/v1/_probe/fcr_submit", headers={"Authorization": fake_secret})
    assert resp.status_code == 401
    assert audit_spy.records == []
    assert any("401" in r.getMessage() for r in caplog.records)
    assert "super-secret-invalid-jwt-token-xyz" not in caplog.text


def test_get_request_does_not_write_audit_row(
    api_app: FastAPI, primary_keypair: KeyPair, audit_spy: RecordingAuditWriter
) -> None:
    mount_rbac_probe_routes(api_app)
    tok = primary_keypair.mint_token(roles=["gai-engineer"])
    with TestClient(api_app) as tc:
        assert tc.get("/api/v1/health").status_code == 200
        assert tc.get("/api/v1/me", headers=_hdr(tok)).status_code == 200
        assert tc.get("/api/v1/_probe/fcr_read", headers=_hdr(tok)).status_code == 200
    assert audit_spy.records == []


def test_audit_persistence_failure_fails_closed_with_500(
    api_app: FastAPI, primary_keypair: KeyPair, audit_spy: RecordingAuditWriter
) -> None:
    mount_rbac_probe_routes(api_app)
    audit_spy.should_fail = True
    tok = primary_keypair.mint_token(roles=["gai-engineer"])
    with TestClient(api_app) as tc:
        resp = tc.post("/api/v1/_probe/fcr_submit", headers=_hdr(tok))
    assert resp.status_code == 500
    assert resp.json()["detail"] == "Audit persistence failed"


def test_skip_backstop_when_handler_sets_audit_written(
    api_app: FastAPI, primary_keypair: KeyPair, audit_spy: RecordingAuditWriter
) -> None:
    @api_app.post(
        "/api/v1/_probe/self_audited",
        dependencies=[Depends(require(Permission.FCR_SUBMIT))],
    )
    def _self_audited(request: Request) -> dict[str, bool]:
        request.state.audit_written = True
        return {"ok": True}

    tok = primary_keypair.mint_token(roles=["gai-engineer"])
    with TestClient(api_app) as tc:
        resp = tc.post("/api/v1/_probe/self_audited", headers=_hdr(tok))
    assert resp.status_code == 200
    assert audit_spy.records == []
