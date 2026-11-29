"""Log-capture redaction tests proving tokens, passwords, and secrets never reach logs."""
from __future__ import annotations

import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from .helpers import KeyPair, mount_rbac_probe_routes


def test_bearer_token_and_credentials_not_logged_on_success_failure_or_exception(
    api_app: FastAPI,
    primary_keypair: KeyPair,
    caplog: pytest.LogCaptureFixture,
) -> None:
    mount_rbac_probe_routes(api_app)
    valid_tok = primary_keypair.mint_token(roles=["gai-engineer"])
    bad_tok = "eyJhbGciOiJSUzI1NiJ9.FAKE_PAYLOAD_SECRET.SIGNATURE_XYZ"

    with caplog.at_level(logging.DEBUG), TestClient(api_app) as tc:
        assert tc.get("/api/v1/me", headers={"Authorization": f"Bearer {valid_tok}"}).status_code == 200
        assert tc.post("/api/v1/_probe/fcr_final_approve", headers={"Authorization": f"Bearer {valid_tok}"}).status_code == 403
        assert tc.post("/api/v1/_probe/fcr_submit", headers={"Authorization": f"Bearer {bad_tok}"}).status_code == 401

    combined = "\n".join(r.getMessage() for r in caplog.records)
    assert valid_tok not in combined
    assert bad_tok not in combined
    assert "FAKE_PAYLOAD_SECRET" not in combined


def test_uvicorn_access_log_still_formats_after_redaction(api_app: FastAPI) -> None:
    """Regression (QA PR #14): the access-log filter must keep record.args a tuple."""
    import io

    from uvicorn.logging import AccessFormatter

    access = logging.getLogger("uvicorn.access")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(AccessFormatter('%(client_addr)s - "%(request_line)s" %(status_code)s'))
    access.addHandler(handler)
    old_level = access.level
    access.setLevel(logging.INFO)
    try:
        access.info(
            '%s - "%s %s HTTP/%s" %d',
            "192.0.2.10:5000",
            "GET",
            "/api/v1/health?password=hunter2-secret",
            "1.1",
            200,
        )
    finally:
        access.setLevel(old_level)
        access.removeHandler(handler)
    line = stream.getvalue()
    assert "/api/v1/health" in line
    assert "200" in line
    assert "hunter2-secret" not in line
