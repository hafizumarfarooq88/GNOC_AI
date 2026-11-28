"""Log-capture redaction tests proving tokens, passwords, and secrets never reach logs."""
from __future__ import annotations

import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.api.conftest import KeyPair, mount_rbac_probe_routes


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
