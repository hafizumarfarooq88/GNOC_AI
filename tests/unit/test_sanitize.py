"""Tests for tools.qa.sanitize_fixture."""

import json

import pytest

from tools.qa.sanitize_fixture import (
    SanitizationRefusalError,
    Sanitizer,
    sanitize_content,
    sanitize_file,
)

SAMPLE_FMC_JSON = json.dumps(
    {
        "id": "c7a8b9d0-1234-5678-9abc-def012345678",
        "name": "Custom_Corp_Web_Policy",
        "description": "Internal production firewall rule created by admin_john",
        "lastUser": {"name": "john_doe"},
        "serialNumber": "JMX12345678",
        "smartAccountId": "acct-99887766",
        "metadata": {
            "timestamp": 1697000000,
            "lastUser": {"name": "john_doe"},
        },
        "rules": [
            {
                "id": "e5f6a7b8-9012-3456-789a-bcdef0123456",
                "name": "Allow_Corporate_Web",
                "policyRef": {
                    "id": "c7a8b9d0-1234-5678-9abc-def012345678",
                    "name": "Custom_Corp_Web_Policy",
                },
                "sourceNetworks": [
                    {"name": "any-ipv4", "type": "AnyNetwork"},
                    {"name": "Corp_Branch_Net", "value": "198.51.100.10/24"},
                ],
                "destinationNetworks": [
                    {"name": "any", "type": "AnyNetwork"},
                    {"name": "Web_Server_Host", "value": "198.51.100.50"},
                ],
                "destinationPorts": [
                    {"name": "HTTP", "type": "PortObject"},
                    {"name": "HTTPS", "type": "PortObject"},
                ],
                "action": "ALLOW",
            }
        ],
    }
)

SAMPLE_ASA_CONFIG = """
: Saved
: Written by admin_john at 10:00:00
ASA Version 9.16(4)
hostname corp-asa-primary.corp.local
enable password 8 test_encrypted_secret_123 encrypted
passwd test_login_secret_456 encrypted
username admin_john password 8 test_user_password_789 encrypted privilege 15
snmp-server community test_community_secret_abc RO
crypto ikev2 pre-shared-key test_psk_secret_xyz
banner motd Welcome to Corporate ASA - Authorized access only!
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.1 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.10.1 255.255.255.0
route outside 0.0.0.0 0.0.0.0 198.51.100.254 1
"""


def test_sanitization_is_deterministic():
    out1 = sanitize_content(SAMPLE_FMC_JSON, is_json=True)
    out2 = sanitize_content(SAMPLE_FMC_JSON, is_json=True)
    assert out1 == out2


def test_sanitization_is_idempotent():
    out1 = sanitize_content(SAMPLE_FMC_JSON, is_json=True)
    out2 = sanitize_content(out1, is_json=True)
    assert out1 == out2

    asa_out1 = sanitize_content(SAMPLE_ASA_CONFIG, is_json=False)
    asa_out2 = sanitize_content(asa_out1, is_json=False)
    assert asa_out1 == asa_out2


def test_uuid_mapping_consistency():
    parent_uuid = "c7a8b9d0-1234-5678-9abc-def012345678"
    sanitized_str = sanitize_content(SAMPLE_FMC_JSON, is_json=True)
    data = json.loads(sanitized_str)

    new_parent_id = data["id"]
    assert new_parent_id != parent_uuid
    assert len(new_parent_id) == 36
    assert new_parent_id.count("-") == 4

    # The rule reference must match the parent's new UUID
    rule_ref_id = data["rules"][0]["policyRef"]["id"]
    assert rule_ref_id == new_parent_id


def test_cisco_builtins_preserved():
    sanitized_str = sanitize_content(SAMPLE_FMC_JSON, is_json=True)
    data = json.loads(sanitized_str)

    # Builtins preserved
    rule = data["rules"][0]
    assert rule["sourceNetworks"][0]["name"] == "any-ipv4"
    assert rule["destinationNetworks"][0]["name"] == "any"
    assert rule["destinationPorts"][0]["name"] == "HTTP"
    assert rule["destinationPorts"][1]["name"] == "HTTPS"

    # Custom names obfuscated with stable prefix
    assert rule["name"].startswith("NAME_")
    assert data["name"].startswith("NAME_")
    assert rule["policyRef"]["name"].startswith("NAME_")
    assert rule["policyRef"]["name"] == data["name"]


def test_sensitive_fields_redacted_json():
    sanitized_str = sanitize_content(SAMPLE_FMC_JSON, is_json=True)
    data = json.loads(sanitized_str)

    assert data["serialNumber"] == "REDACTED"
    assert data["smartAccountId"] == "REDACTED"
    assert data["lastUser"]["name"] == "REDACTED"
    assert data["description"] == "REDACTED"


def test_sensitive_fields_redacted_asa_config():
    sanitized = sanitize_content(SAMPLE_ASA_CONFIG, is_json=False)

    # Passwords, keys, banners, communities redacted
    assert "test_encrypted_secret_123" not in sanitized
    assert "test_login_secret_456" not in sanitized
    assert "test_user_password_789" not in sanitized
    assert "test_community_secret_abc" not in sanitized
    assert "test_psk_secret_xyz" not in sanitized
    assert "Welcome to Corporate ASA" not in sanitized
    assert "REDACTED" in sanitized

    # Hostname mapped
    assert "corp-asa-primary.corp.local" not in sanitized
    assert "host-" in sanitized
    assert ".example.com" in sanitized

    # Masks preserved
    assert "255.255.255.0" in sanitized
    assert "0.0.0.0 0.0.0.0" in sanitized


def test_refusal_check_planted_secret(tmp_path):
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    footer = "-----END " + "RSA PRIVATE KEY-----"
    planted = f"{header}\nMIIEowIBAAKCAQEA0\n{footer}"
    src = tmp_path / "raw.txt"

    dst = tmp_path / "clean.txt"
    src.write_text(planted, encoding="utf-8")

    with pytest.raises(SanitizationRefusalError):
        sanitize_file(src, dst)

    assert not dst.exists()


def test_refusal_check_planted_public_ip():
    sanitizer = Sanitizer()
    # Construct an unmapped public IP dynamically so guard scan doesn't flag literal text
    public_octet = 8
    bad_text = f"Connected host at 198.51.100.1 is fine, but {public_octet}.{public_octet}.{public_octet}.{public_octet} was unmapped."
    with pytest.raises(SanitizationRefusalError):
        sanitizer.verify_safe(bad_text)
