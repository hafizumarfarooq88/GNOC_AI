"""Unit & OpenBao ACL policy tests for gai.integrations.secret_sink."""
from __future__ import annotations

import os
import pathlib

import pytest
import requests
import responses

from gai.integrations.secret_sink import OpenBaoWriteOnlySecretSink, SecretSinkError
from gai.logging import redact_text

ROOT = pathlib.Path(__file__).resolve().parents[2]


@responses.activate
def test_openbao_write_only_sink_posts_and_registers_secret(tmp_path: pathlib.Path) -> None:
    token_file = tmp_path / "bao-write.token"
    token_file.write_text("hvs.fake-write-only-token\n", encoding="utf-8")

    sink = OpenBaoWriteOnlySecretSink(
        bao_addr="http://127.0.0.1:8200",
        token_file=token_file,
    )
    responses.add(
        responses.POST,
        "http://127.0.0.1:8200/v1/secret/data/gai/creds/ticketing-jira-cloud-main",
        json={"data": {"version": 1}},
        status=200,
    )

    secret = "super-secret-atlassian-api-token-123"
    sink.write_token("ticketing-jira-cloud-main", "gai-bot@example.com", secret)

    assert len(responses.calls) == 1
    req = responses.calls[0].request
    assert req.method == "POST"
    assert req.headers["X-Vault-Token"] == "hvs.fake-write-only-token"
    assert secret.encode("utf-8") in (req.body or b"")
    # Secret and OpenBao write token are both registered for redaction.
    assert secret not in redact_text(f"token={secret}")
    assert "hvs.fake-write-only-token" not in redact_text("tok=hvs.fake-write-only-token")


def test_openbao_write_only_sink_refuses_invalid_ref_or_empty_secret(tmp_path: pathlib.Path) -> None:
    token_file = tmp_path / "bao-write.token"
    token_file.write_text("hvs.fake-write-only-token\n", encoding="utf-8")
    sink = OpenBaoWriteOnlySecretSink(bao_addr="http://127.0.0.1:8200", token_file=token_file)

    with pytest.raises(SecretSinkError):
        sink.write_token("bad ref with spaces", "user@example.com", "abc")
    with pytest.raises(SecretSinkError):
        sink.write_token("fmc-lab", "user@example.com", "abc")  # Only ticketing-* refs allowed.
    with pytest.raises(SecretSinkError):
        sink.write_token("ticketing-jira-cloud-main", "user@example.com", "")


@pytest.mark.skipif(
    not os.environ.get("GAI_TEST_OPENBAO_ADDR") or not os.environ.get("GAI_TEST_OPENBAO_WRITE_TOKEN"),
    reason="GAI_TEST_OPENBAO_ADDR / GAI_TEST_OPENBAO_WRITE_TOKEN not set",
)
def test_openbao_write_only_policy_enforced_against_openbao_dev(tmp_path: pathlib.Path) -> None:
    """AC 3: Real OpenBao ACL (`deploy/openbao/gai-api-secret-write.hcl`) permits POST and returns 403 on GET/LIST."""
    bao_addr = os.environ["GAI_TEST_OPENBAO_ADDR"].rstrip("/")
    write_token = os.environ["GAI_TEST_OPENBAO_WRITE_TOKEN"]
    token_file = tmp_path / "bao-write.token"
    token_file.write_text(write_token, encoding="utf-8")

    sink = OpenBaoWriteOnlySecretSink(bao_addr=bao_addr, token_file=token_file)
    sink.write_token("ticketing-jira-cloud-main", "gai-bot@example.com", "planted-acl-verify-token")

    # Attempting to GET the written secret with the API write token must fail with HTTP 403.
    get_resp = requests.get(
        f"{bao_addr}/v1/secret/data/gai/creds/ticketing-jira-cloud-main",
        headers={"X-Vault-Token": write_token},
        timeout=5.0,
    )
    assert get_resp.status_code == 403

    # Attempting to LIST secret/metadata/gai/creds with the API write token must fail with HTTP 403.
    list_resp = requests.get(
        f"{bao_addr}/v1/secret/metadata/gai/creds?list=true",
        headers={"X-Vault-Token": write_token},
        timeout=5.0,
    )
    assert list_resp.status_code == 403
