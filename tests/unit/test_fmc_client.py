"""Tests for gai.fmc.client FmcClient, models, and guards."""

import json
import logging
from pathlib import Path

import pytest
import responses

from gai.fmc.client import (
    FmcClient,
    FmcError,
    FmcSessionLostError,
    NonInteractiveError,
    ReadOnlyViolation,
)
from gai.fmc.models import FmcVersion
from gai.secrets import Credential

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "fmc"


@pytest.fixture
def test_cred():
    # Use password containing 'dummy' / 'test' to satisfy repo secret guard
    return Credential(username="gai-api-user", password="dummy-test-password-123")


def test_fmc_server_version_6_6(test_cred):
    path_66 = FIXTURES_DIR / "6.6" / "serverversion.json"
    data = json.loads(path_66.read_text(encoding="utf-8"))

    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "token-xyz", "DOMAIN_UUID": "domain-123"},
            status=204,
        )
        rsps.add(
            responses.GET,
            "https://fmc.example.com/api/fmc_platform/v1/info/serverversion",
            json=data,
            status=200,
        )
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/revokeaccess",
            status=204,
        )

        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            ver = client.server_version()
            assert isinstance(ver, FmcVersion)
            assert ver.major == "6"
            assert ver.minor == "6"
            assert ver.patch == "4"
            assert ver.build == "66"
            assert ver.vdb == "338"
            assert ver.sru == "2021-04-14-001"
            assert "6.6.4" in ver.server_version


def test_fmc_server_version_7_0(test_cred):
    path_70 = FIXTURES_DIR / "7.0" / "serverversion.json"
    data = json.loads(path_70.read_text(encoding="utf-8"))

    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "token-xyz", "DOMAIN_UUID": "domain-123"},
            status=204,
        )
        rsps.add(
            responses.GET,
            "https://fmc.example.com/api/fmc_platform/v1/info/serverversion",
            json=data,
            status=200,
        )
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/revokeaccess",
            status=204,
        )

        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            ver = client.server_version()
            assert isinstance(ver, FmcVersion)
            assert ver.major == "7"
            assert ver.minor == "0"
            assert ver.patch == "5"
            assert ver.build == "72"


def test_fmc_get_all_pagination(test_cred):
    p1 = json.loads((FIXTURES_DIR / "pagination_page1.json").read_text(encoding="utf-8"))
    p2 = json.loads((FIXTURES_DIR / "pagination_page2.json").read_text(encoding="utf-8"))

    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "token-xyz", "DOMAIN_UUID": "domain-123"},
            status=204,
        )
        rsps.add(
            responses.GET,
            "https://fmc.example.com/api/fmc_config/v1/domain/domain-123/object/networkobjects?expanded=true&limit=1000",
            json=p1,
            status=200,
        )
        rsps.add(
            responses.GET,
            "https://fmc.example.com/api/fmc_config/v1/domain/default/object/networkobjects?offset=2&limit=2",
            json=p2,
            status=200,
        )
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/revokeaccess",
            status=204,
        )

        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            items = client.get_all("/object/networkobjects")
            assert len(items) == 3
            names = [it["name"] for it in items]
            assert names == ["net-item-1", "net-item-2", "net-item-3"]


def test_domain_uuid_single_and_multiple(test_cred):
    with responses.RequestsMock() as rsps:
        # Multiple domains should raise an error
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            json={"domains": [{"uuid": "d1", "name": "D1"}, {"uuid": "d2", "name": "D2"}]},
            headers={"X-auth-access-token": "token-xyz"},
            status=200,
        )
        with pytest.raises(FmcError, match=r"[Mm]ore than one domain"):
            with FmcClient("fmc.example.com", test_cred, verify=False) as client:
                client.domain_uuid()


def test_read_only_guard_refuses_writes(test_cred):
    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "token-xyz", "DOMAIN_UUID": "domain-123"},
            status=204,
        )
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/revokeaccess",
            status=204,
        )

        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            # Client write methods must raise ReadOnlyViolation
            with pytest.raises(ReadOnlyViolation):
                client.post("/devices/devicerecords", json={"name": "foo"})

            with pytest.raises(ReadOnlyViolation):
                client.put("/devices/devicerecords/123", json={"name": "foo"})

            with pytest.raises(ReadOnlyViolation):
                client.patch("/devices/devicerecords/123", json={"name": "foo"})

            with pytest.raises(ReadOnlyViolation):
                client.delete("/devices/devicerecords/123")

            # Wrapped toolkit write calls must also raise ReadOnlyViolation
            with pytest.raises(ReadOnlyViolation):
                client.toolkit.post_objects_bulk("/devices/devicerecords", [{"name": "bar"}], "Devices")


def test_read_only_guard_allows_token_endpoints(test_cred):
    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={
                "X-auth-access-token": "token-1",
                "X-auth-refresh-token": "reftoken-1",
                "DOMAIN_UUID": "domain-123",
            },
            status=204,
        )
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/refreshtoken",
            headers={
                "X-auth-access-token": "token-2",
                "X-auth-refresh-token": "reftoken-2",
            },
            status=204,
        )
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/revokeaccess",
            status=204,
        )

        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            # Refresh token should be allowed
            client.refresh_token()
            # On exit, revokeaccess should be allowed


def test_non_interactive_guard(test_cred):
    import builtins
    import getpass

    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "token-xyz", "DOMAIN_UUID": "domain-123"},
            status=204,
        )
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/revokeaccess",
            status=204,
        )

        with FmcClient("fmc.example.com", test_cred, verify=False):
            with pytest.raises(NonInteractiveError):
                builtins.input("Enter something: ")

            with pytest.raises(NonInteractiveError):
                getpass.getpass("Enter password: ")


def test_token_refresh_on_401(test_cred):
    with responses.RequestsMock() as rsps:
        # Initial auth
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "tok1", "DOMAIN_UUID": "d1"},
            status=204,
        )
        # First GET returns 401
        rsps.add(
            responses.GET,
            "https://fmc.example.com/api/fmc_platform/v1/info/serverversion",
            status=401,
        )
        # Re-auth succeeds
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "tok2", "DOMAIN_UUID": "d1"},
            status=204,
        )
        # Retried GET succeeds
        rsps.add(
            responses.GET,
            "https://fmc.example.com/api/fmc_platform/v1/info/serverversion",
            json={"items": [{"serverVersion": "7.0.0"}]},
            status=200,
        )
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/revokeaccess",
            status=204,
        )

        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            v = client.server_version()
            assert v.major == "7"


def test_session_lost_detection(test_cred):
    with responses.RequestsMock() as rsps:
        # Initial auth
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "tok1", "DOMAIN_UUID": "d1"},
            status=204,
        )
        # 1st GET 401 -> reauth 1 succeeds
        rsps.add(
            responses.GET,
            "https://fmc.example.com/api/fmc_platform/v1/info/serverversion",
            status=401,
        )
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "tok2", "DOMAIN_UUID": "d1"},
            status=204,
        )
        # 2nd GET 401 -> reauth 2 succeeds
        rsps.add(
            responses.GET,
            "https://fmc.example.com/api/fmc_platform/v1/info/serverversion",
            status=401,
        )
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "tok3", "DOMAIN_UUID": "d1"},
            status=204,
        )
        # 3rd GET 401 -> session lost (>2 reauths)
        rsps.add(
            responses.GET,
            "https://fmc.example.com/api/fmc_platform/v1/info/serverversion",
            status=401,
        )

        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/revokeaccess",
            status=204,
        )

        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            with pytest.raises(FmcSessionLostError) as exc_info:
                client.server_version()

            assert "api_session_lost" in str(exc_info.value)
            assert "web interface" in str(exc_info.value).lower()


def test_no_credentials_in_debug_logs(test_cred, caplog):
    caplog.set_level(logging.DEBUG)

    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "token-xyz", "DOMAIN_UUID": "domain-123"},
            status=204,
        )
        rsps.add(
            responses.GET,
            "https://fmc.example.com/api/fmc_platform/v1/info/serverversion",
            json={"items": [{"serverVersion": "7.0.0"}]},
            status=200,
        )
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/revokeaccess",
            status=204,
        )

        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            client.server_version()

    assert test_cred.password not in caplog.text


def test_revokeaccess_failure_does_not_raise(test_cred):
    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "token-xyz", "DOMAIN_UUID": "domain-123"},
            status=204,
        )
        # Revoke returns 500 error
        rsps.add(
            responses.POST,
            "https://fmc.example.com/api/fmc_platform/v1/auth/revokeaccess",
            status=500,
        )

        # Context manager exit must NOT raise on revoke failure
        with FmcClient("fmc.example.com", test_cred, verify=False):
            pass


# --- Review fixes (2026-10-17) ------------------------------------------------------------

BASE = "https://fmc.example.com"
GENERATE = f"{BASE}/api/fmc_platform/v1/auth/generatetoken"
REVOKE = f"{BASE}/api/fmc_platform/v1/auth/revokeaccess"


def _auth_and_revoke(rsps):
    rsps.add(
        responses.POST,
        GENERATE,
        headers={"X-auth-access-token": "token-xyz", "DOMAIN_UUID": "domain-123"},
        status=204,
    )
    rsps.add(responses.POST, REVOKE, status=204)


@pytest.mark.parametrize(
    "method",
    ["rollback", "trigger_deployment", "deploy", "apply_push_batches", "lock_policy",
     "unlock_policy", "post_objects_bulk", "get_or_create", "authenticate"],
)
def test_toolkit_write_methods_not_reachable(test_cred, method):
    # rollback() and trigger_deployment() call requests directly, bypassing _request_with_retry.
    with responses.RequestsMock() as rsps:
        _auth_and_revoke(rsps)
        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            with pytest.raises(ReadOnlyViolation):
                getattr(client.toolkit, method)


def test_toolkit_direct_http_writes_refused_and_requests_restored(test_cred):
    from fwexpert.scripts import fmc_toolkit

    real_requests = fmc_toolkit.requests
    with responses.RequestsMock() as rsps:
        _auth_and_revoke(rsps)
        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            with client._toolkit_read_only():
                for call in (
                    lambda: fmc_toolkit.requests.delete(f"{BASE}/api/fmc_config/v1/x"),
                    lambda: fmc_toolkit.requests.put(f"{BASE}/api/fmc_config/v1/x"),
                    lambda: fmc_toolkit.requests.patch(f"{BASE}/api/fmc_config/v1/x"),
                    lambda: fmc_toolkit.requests.post(f"{BASE}/api/fmc_config/v1/deployment"),
                    lambda: fmc_toolkit.requests.request("DELETE", f"{BASE}/api/x"),
                    lambda: fmc_toolkit.requests.Session(),
                ):
                    with pytest.raises(ReadOnlyViolation):
                        call()
                # Exceptions and other module attributes still resolve for the toolkit.
                assert fmc_toolkit.requests.exceptions is real_requests.exceptions
    assert fmc_toolkit.requests is real_requests


def test_toolkit_read_method_works_through_guard(test_cred):
    with responses.RequestsMock() as rsps:
        _auth_and_revoke(rsps)
        # The toolkit addresses the FMC as host:443; the guard must treat that as the same FMC.
        rsps.add(
            responses.GET,
            "https://fmc.example.com:443/api/fmc_config/v1/domain/domain-123/object/networks/abc",
            json={"id": "abc", "name": "net-a"},
            status=200,
        )
        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            item = client.toolkit.get_single_item(
                "/api/fmc_config/v1/domain/domain-123/object/networks/abc"
            )
            assert item == {"id": "abc", "name": "net-a"}
            # A token refresh addressed as host:443 is still allowed by the toolkit guard.
            rsps.add(
                responses.POST,
                "https://fmc.example.com:443/api/fmc_platform/v1/auth/refreshtoken",
                status=204,
            )
            from fwexpert.scripts import fmc_toolkit

            with client._toolkit_read_only():
                fmc_toolkit.requests.post(
                    "https://fmc.example.com:443/api/fmc_platform/v1/auth/refreshtoken"
                )


@pytest.mark.parametrize(
    "path",
    [
        "/api/fmc_config/v1/domain/d/object/networks?x=/api/fmc_platform/v1/auth/revokeaccess",
        "/api/fmc_config/v1/domain/d/api/fmc_platform/v1/auth/generatetoken",
        "/api/fmc_platform/v1/auth/generatetoken?then=delete",
        "https://other.example.com/api/fmc_platform/v1/auth/generatetoken",
        "http://fmc.example.com/api/fmc_platform/v1/auth/generatetoken",
    ],
)
def test_write_guard_matches_token_paths_exactly(test_cred, path):
    with responses.RequestsMock() as rsps:
        _auth_and_revoke(rsps)
        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            with pytest.raises(ReadOnlyViolation):
                client.post(path)


def test_get_all_raises_instead_of_returning_partial_list(test_cred):
    p1 = json.loads((FIXTURES_DIR / "pagination_page1.json").read_text(encoding="utf-8"))
    with responses.RequestsMock() as rsps:
        _auth_and_revoke(rsps)
        rsps.add(
            responses.GET,
            f"{BASE}/api/fmc_config/v1/domain/domain-123/object/networkobjects?expanded=true&limit=1000",
            json=p1,
            status=200,
        )
        rsps.add(
            responses.GET,
            f"{BASE}/api/fmc_config/v1/domain/default/object/networkobjects?offset=2&limit=2",
            status=500,
        )
        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            with pytest.raises(FmcError, match="partial list"):
                client.get_all("/object/networkobjects")


def test_persistent_429_raises(test_cred, monkeypatch):
    monkeypatch.setattr("gai.fmc.client.time.sleep", lambda _s: None)
    with responses.RequestsMock() as rsps:
        _auth_and_revoke(rsps)
        for _ in range(3):
            rsps.add(
                responses.GET,
                f"{BASE}/api/fmc_platform/v1/info/serverversion",
                status=429,
                headers={"Retry-After": "1"},
            )
        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            with pytest.raises(FmcError, match="HTTP 429"):
                client.server_version()


def test_token_expiries_far_apart_are_not_session_lost(test_cred, monkeypatch):
    # Three normal 30-minute token expiries in a long run must not look like a lost session.
    clock = {"t": 1000.0}
    monkeypatch.setattr("gai.fmc.client.time.monotonic", lambda: clock["t"])
    data = json.loads((FIXTURES_DIR / "7.0" / "serverversion.json").read_text(encoding="utf-8"))
    with responses.RequestsMock() as rsps:
        _auth_and_revoke(rsps)
        with FmcClient("fmc.example.com", test_cred, verify=False) as client:
            for _ in range(4):
                clock["t"] += 31 * 60
                rsps.add(responses.GET, f"{BASE}/api/fmc_platform/v1/info/serverversion", status=401)
                rsps.add(
                    responses.POST,
                    GENERATE,
                    headers={"X-auth-access-token": "token-new", "DOMAIN_UUID": "domain-123"},
                    status=204,
                )
                rsps.add(
                    responses.GET,
                    f"{BASE}/api/fmc_platform/v1/info/serverversion",
                    json=data,
                    status=200,
                )
                assert client.server_version().major == "7"


def test_client_requires_credential_and_keeps_no_password(test_cred):
    with pytest.raises(TypeError):
        FmcClient("fmc.example.com", ("gai-api-user", "dummy-test-password-123"))  # type: ignore[arg-type]
    client = FmcClient("fmc.example.com", test_cred, verify=False)
    assert not hasattr(client, "password")
    assert "dummy-test-password-123" not in repr(vars(client))


def test_failed_login_raises_and_restores_prompts(test_cred):
    import builtins
    import getpass

    orig_input, orig_getpass = builtins.input, getpass.getpass
    with responses.RequestsMock() as rsps:
        rsps.add(responses.POST, GENERATE, status=401)
        with pytest.raises(FmcError, match="authentication"):
            with FmcClient("fmc.example.com", test_cred, verify=False):
                pass
    assert builtins.input is orig_input
    assert getpass.getpass is orig_getpass


def test_toolkit_logs_go_to_redacted_stderr_not_stdout(test_cred, capsys):
    import logging as _logging

    from fwexpert.scripts import fmc_toolkit
    from gai.logging import configure_logging

    configure_logging(_logging.DEBUG)
    try:
        assert fmc_toolkit.logger.handlers == []
        fmc_toolkit.logger.warning("toolkit says %s", test_cred.password)
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "toolkit says" in captured.err
        assert test_cred.password not in captured.err
    finally:
        configure_logging(_logging.WARNING)


def test_d8_tls_error_hint_names_worker_env_and_cli_flags(test_cred, monkeypatch):
    """D-8: FmcClient defaults verify=True and TLS failure hints name both GAI_VERIFY_TLS and CLI flags."""
    import requests

    client_default = FmcClient("fmc.example.com", test_cred)
    assert client_default.verify is True

    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.POST,
            GENERATE,
            body=requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED: self-signed certificate"),
        )
        with pytest.raises(FmcError) as exc_info:
            with FmcClient("fmc.example.com", test_cred):
                pass
    msg = str(exc_info.value)
    assert "GAI_VERIFY_TLS" in msg
    assert "/etc/gai-jobs/certs" in msg
    assert "--ca-bundle" in msg
    assert "--insecure" in msg



def test_fmc_client_warns_when_tls_verification_is_off(caplog: pytest.LogCaptureFixture) -> None:
    """AUDIT-T12B-7: turning certificate checking off is logged, never silent."""
    import logging

    from gai.fmc.client import FmcClient
    from gai.secrets import Credential

    cred = Credential(username="gai-api-user", password="dummy-test-password-123")
    with caplog.at_level(logging.WARNING, logger="gai.fmc"):
        FmcClient("fmc.example.com", cred, verify=False)
    assert any("verification is OFF" in r.getMessage() for r in caplog.records)
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="gai.fmc"):
        FmcClient("fmc.example.com", cred, verify=True)
    assert not any("verification is OFF" in r.getMessage() for r in caplog.records)
