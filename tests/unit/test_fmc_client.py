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
