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
    mock_conn.send_command.side_effect = lambda cmd: f"Output for {cmd}\ninterface GigabitEthernet0/0\n"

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
