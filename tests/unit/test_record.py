"""Tests for gai.record module and fixture recording scripts."""
import json
from unittest.mock import MagicMock, patch

import responses

from gai.record import record_asa_outputs, record_fmc_api
from gai.secrets import Credential


@responses.activate
def test_record_fmc_api_dry_run(tmp_path):
    cred = Credential(username="test_fmc_user", password="test_fmc_password_123")
    out_dir = tmp_path / "fixtures" / "fmc" / "7.0"

    endpoints = [
        {"name": "server_version", "path": "/api/fmc_platform/v1/info/serverversion"},
    ]

    # Dry run should not make requests or write files
    res = record_fmc_api(
        host="198.51.100.10",
        credential=cred,
        out_dir=out_dir,
        endpoints=endpoints,
        dry_run=True,
    )
    assert res.exit_code() == 0
    assert not out_dir.exists()


@responses.activate
def test_record_fmc_api_real(tmp_path):
    cred = Credential(username="test_fmc_user", password="test_fmc_password_123")
    out_dir = tmp_path / "fixtures" / "fmc" / "7.0"

    # Mock token generation
    responses.add(
        responses.POST,
        "https://198.51.100.10/api/fmc_platform/v1/auth/generatetoken",
        headers={
            "X-auth-access-token": "test_auth_token_xyz",
            "X-auth-refresh-token": "test_refresh_token_xyz",
            "DOMAIN_UUID": "e276abec-e0f2-11e3-8169-6d9ed49b625f",
        },
        status=204,
    )

    # Mock serverversion endpoint
    responses.add(
        responses.GET,
        "https://198.51.100.10/api/fmc_platform/v1/info/serverversion",
        json={
            "items": [
                {
                    "serverVersion": "7.0.5",
                    "id": "c7a8b9d0-1234-5678-9abc-def012345678",
                    "name": "Cisco Firepower Management Center for VMWare",
                }
            ]
        },
        status=200,
    )

    endpoints = [
        {"name": "server_version", "path": "/api/fmc_platform/v1/info/serverversion"},
    ]

    res = record_fmc_api(
        host="198.51.100.10",
        credential=cred,
        out_dir=out_dir,
        endpoints=endpoints,
        dry_run=False,
    )
    assert res.exit_code() == 0

    saved_file = out_dir / "server_version.json"
    assert saved_file.exists()
    content = json.loads(saved_file.read_text(encoding="utf-8"))
    assert content["items"][0]["serverVersion"] == "7.0.5"


def test_record_asa_outputs_mocked(tmp_path):
    cred = Credential(username="test_asa_user", password="test_asa_password_123")
    out_dir = tmp_path / "fixtures" / "asa"

    mock_conn = MagicMock()
    outputs = {"show running-config": "hostname CORP-FW1\ninterface GigabitEthernet0/0\n nameif CORP_DMZ\n",
               "show version": "CORP-FW1 up 2 days 1 hour\nOutput for show version\n",
               "show nameif": "GigabitEthernet0/0   CORP_DMZ   50\n"}
    mock_conn.send_command.side_effect = lambda cmd, **kw: outputs[cmd]

    with patch("gai.sshkeys.verify_host_key", return_value="SHA256:fake"):
        with patch("netmiko.ConnectHandler", return_value=mock_conn):
            res = record_asa_outputs(
                host="198.51.100.20",
                credential=cred,
                out_dir=out_dir,
                commands=["show version", "show nameif"],
                dry_run=False,
            )
            assert res.exit_code() == 0

    show_ver_file = out_dir / "show_version.txt"
    assert show_ver_file.exists()
    assert "Output for show version" in show_ver_file.read_text(encoding="utf-8")
    # Names learned from the running configuration are replaced in every file; the configuration
    # itself was not asked for, so it is not written.
    assert not (out_dir / "show_running-config.txt").exists()
    text = show_ver_file.read_text(encoding="utf-8") + (out_dir / "show_nameif.txt").read_text(encoding="utf-8")
    assert "CORP" not in text and "ZONE_" in text


@responses.activate
def test_record_fmc_api_logs_out_and_records_every_page(tmp_path):
    cred = Credential(username="test_fmc_user", password="test_fmc_password_123")
    base = "https://198.51.100.10"
    domain = "e276abec-e0f2-11e3-8169-6d9ed49b625f"
    responses.add(
        responses.POST,
        f"{base}/api/fmc_platform/v1/auth/generatetoken",
        headers={"X-auth-access-token": "test_auth_token_xyz", "DOMAIN_UUID": domain},
        status=204,
    )
    responses.add(
        responses.GET,
        f"{base}/api/fmc_config/v1/domain/{domain}/object/securityzones?expanded=true&limit=1000",
        json={
            "items": [{"id": "c7a8b9d0-0000-0000-0000-000000000001", "name": "inside"}],
            "paging": {"next": [f"{base}/api/fmc_config/v1/domain/{domain}/object/securityzones?offset=1&limit=1"]},
        },
        status=200,
    )
    responses.add(
        responses.GET,
        f"{base}/api/fmc_config/v1/domain/{domain}/object/securityzones?offset=1&limit=1",
        json={"items": [{"id": "c7a8b9d0-0000-0000-0000-000000000002", "name": "outside"}]},
        status=200,
    )
    revoke = responses.add(
        responses.POST, f"{base}/api/fmc_platform/v1/auth/revokeaccess", status=204
    )

    res = record_fmc_api(
        host="198.51.100.10",
        credential=cred,
        out_dir=tmp_path,
        endpoints=[
            {
                "name": "security_zones",
                "path": "/api/fmc_config/v1/domain/{domain}/object/securityzones?expanded=true",
            }
        ],
    )

    assert res.exit_code() == 0
    assert (tmp_path / "security_zones.json").exists()
    assert (tmp_path / "security_zones_page2.json").exists()
    assert revoke.call_count == 1


@responses.activate
def test_record_fmc_api_logs_out_when_a_page_fails(tmp_path):
    cred = Credential(username="test_fmc_user", password="test_fmc_password_123")
    base = "https://198.51.100.10"
    responses.add(
        responses.POST,
        f"{base}/api/fmc_platform/v1/auth/generatetoken",
        headers={"X-auth-access-token": "test_auth_token_xyz", "DOMAIN_UUID": "d1"},
        status=204,
    )
    responses.add(
        responses.GET, f"{base}/api/fmc_platform/v1/info/serverversion", status=500
    )
    revoke = responses.add(
        responses.POST, f"{base}/api/fmc_platform/v1/auth/revokeaccess", status=204
    )

    res = record_fmc_api(
        host="198.51.100.10",
        credential=cred,
        out_dir=tmp_path,
        endpoints=[{"name": "server_version", "path": "/api/fmc_platform/v1/info/serverversion"}],
    )

    assert res.exit_code() == 1
    assert not (tmp_path / "server_version.json").exists()
    assert revoke.call_count == 1
