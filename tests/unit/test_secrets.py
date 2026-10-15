"""Tests for gai.secrets credential handling and providers."""
import pathlib

import pytest
import responses

from gai.secrets import (
    Credential,
    EnvProvider,
    OpenBaoError,
    OpenBaoProvider,
    SecretNotFoundError,
    get,
)


def test_credential_masks_password_in_repr_str_fstring():
    password_val = "test_secret_password_abc"
    cred = Credential(username="test_admin", password=password_val)

    # Username is available
    assert cred.username == "test_admin"
    assert cred.password == password_val

    # repr must not leak the password
    rep = repr(cred)
    assert password_val not in rep
    assert "test_admin" in rep
    assert "***" in rep

    # str must not leak the password
    st = str(cred)
    assert password_val not in st
    assert "test_admin" in st
    assert "***" in st

    # f-string must not leak the password
    fs = f"Credential info: {cred}"
    assert password_val not in fs

    # Equality check
    assert cred == Credential(username="test_admin", password=password_val)
    assert cred != Credential(username="test_admin", password="other_test_password")


def test_env_provider_success(monkeypatch):
    monkeypatch.setenv("GAI_CRED_FMC_LAB_USERNAME", "test_fmc_user")
    monkeypatch.setenv("GAI_CRED_FMC_LAB_PASSWORD", "test_fmc_pass")

    provider = EnvProvider()
    cred = provider.get("fmc-lab")
    assert cred.username == "test_fmc_user"
    assert cred.password == "test_fmc_pass"

    # Also check underscore reference
    cred2 = provider.get("fmc_lab")
    assert cred2.username == "test_fmc_user"


def test_env_provider_missing_secret(monkeypatch):
    monkeypatch.delenv("GAI_CRED_UNKNOWN_DEV_USERNAME", raising=False)
    monkeypatch.delenv("GAI_CRED_UNKNOWN_DEV_PASSWORD", raising=False)

    provider = EnvProvider()
    with pytest.raises(SecretNotFoundError) as exc_info:
        provider.get("unknown-dev")
    assert "unknown-dev" in str(exc_info.value)


@responses.activate
def test_openbao_provider_success(tmp_path):
    token_file = tmp_path / "bao_token.txt"
    token_file.write_text("test_bao_token\n", encoding="utf-8")

    provider = OpenBaoProvider(
        bao_addr="http://127.0.0.1:8200",
        token_file=token_file,
    )

    responses.add(
        responses.GET,
        "http://127.0.0.1:8200/v1/secret/data/gai/creds/fmc-lab",
        json={
            "data": {
                "data": {
                    "username": "test_openbao_user",
                    "password": "test_openbao_pass",
                }
            }
        },
        status=200,
    )

    cred = provider.get("fmc-lab")
    assert cred.username == "test_openbao_user"
    assert cred.password == "test_openbao_pass"

    # Check header
    assert len(responses.calls) == 1
    req = responses.calls[0].request
    assert req.headers["X-Vault-Token"] == "test_bao_token"


@responses.activate
def test_openbao_provider_missing_secret_404(tmp_path):
    token_file = tmp_path / "bao_token.txt"
    token_file.write_text("test_bao_token\n", encoding="utf-8")

    provider = OpenBaoProvider(
        bao_addr="http://127.0.0.1:8200",
        token_file=token_file,
    )

    responses.add(
        responses.GET,
        "http://127.0.0.1:8200/v1/secret/data/gai/creds/missing-ref",
        json={"errors": ["secret not found"]},
        status=404,
    )

    with pytest.raises(SecretNotFoundError) as exc_info:
        provider.get("missing-ref")
    err_msg = str(exc_info.value)
    assert "missing-ref" in err_msg
    # Ensure raw token is never leaked in error
    assert "test_bao_token" not in err_msg


@responses.activate
def test_openbao_provider_sealed_503(tmp_path):
    token_file = tmp_path / "bao_token.txt"
    token_file.write_text("test_bao_token\n", encoding="utf-8")

    provider = OpenBaoProvider(
        bao_addr="http://127.0.0.1:8200",
        token_file=token_file,
    )

    responses.add(
        responses.GET,
        "http://127.0.0.1:8200/v1/secret/data/gai/creds/fmc-lab",
        status=503,
    )

    with pytest.raises(OpenBaoError) as exc_info:
        provider.get("fmc-lab")
    err_msg = str(exc_info.value)
    assert "sealed" in err_msg.lower() or "503" in err_msg
    assert "test_bao_token" not in err_msg


@responses.activate
def test_openbao_provider_forbidden_403(tmp_path):
    token_file = tmp_path / "bao_token.txt"
    token_file.write_text("test_bao_token\n", encoding="utf-8")

    provider = OpenBaoProvider(
        bao_addr="http://127.0.0.1:8200",
        token_file=token_file,
    )

    responses.add(
        responses.GET,
        "http://127.0.0.1:8200/v1/secret/data/gai/creds/fmc-lab",
        status=403,
    )

    with pytest.raises(OpenBaoError) as exc_info:
        provider.get("fmc-lab")
    err_msg = str(exc_info.value)
    assert "403" in err_msg or "permission" in err_msg.lower()
    assert "test_bao_token" not in err_msg


def test_openbao_provider_missing_token_file():
    provider = OpenBaoProvider(
        bao_addr="http://127.0.0.1:8200",
        token_file=pathlib.Path("/nonexistent/token/file"),
    )
    with pytest.raises(OpenBaoError) as exc_info:
        provider.get("fmc-lab")
    assert "token file" in str(exc_info.value).lower()


def test_get_convenience_function(monkeypatch):
    monkeypatch.setenv("GAI_SECRETS_BACKEND", "env")
    monkeypatch.setenv("GAI_CRED_ROUTER_1_USERNAME", "test_user_r1")
    monkeypatch.setenv("GAI_CRED_ROUTER_1_PASSWORD", "test_pass_r1")

    cred = get("router-1")
    assert cred.username == "test_user_r1"
    assert cred.password == "test_pass_r1"
