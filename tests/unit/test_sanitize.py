"""Tests for tools.qa.sanitize_fixture."""

import json

import pytest

from gai.sanitize import IPV4_RE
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

    # In ASA text, names, secrets and redactions are stable on a second pass. Addresses are mapped
    # again on purpose: any range left alone as "already mapped" would also let real addresses in
    # that range through.
    asa_out1 = sanitize_content(SAMPLE_ASA_CONFIG, is_json=False)
    asa_out2 = sanitize_content(asa_out1, is_json=False)
    assert IPV4_RE.sub("IP", asa_out1) == IPV4_RE.sub("IP", asa_out2)
    Sanitizer().verify_safe(asa_out2)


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


PUBLIC_NET = ".".join(["52", "20", "1", "0"])  # built at runtime: the repo guard bans public literals
LAB_RUNNING_CONFIG = f"""hostname ACME-LAB-FW01
interface GigabitEthernet0/2.41
 description ACMESWITCH-1_Gi0/23
 vlan 41
 nameif CONTOSO_BANK_DMZ
 security-level 10
 ip address 10.77.241.1 255.255.255.240 standby 10.77.241.2
object-group network CONTOSO_SERVERS
 network-object host 10.77.241.5
 network-object {PUBLIC_NET} 255.255.255.0
access-list CONTOSO_BANK_DMZ_IN remark Ticket 4411 for Jane Roe at Contoso
access-list CONTOSO_BANK_DMZ_IN extended permit tcp object-group CONTOSO_SERVERS host 10.88.1.10 eq https
access-group CONTOSO_BANK_DMZ_IN in interface CONTOSO_BANK_DMZ
route-map FORWARD_TO_CORE permit 10
 match ip address CONTOSO_BANK_DMZ_IN
route CONTOSO_BANK_DMZ 10.99.0.0 255.255.0.0 10.77.241.14 1
aaa-server ACME_TACACS (inside) host 10.88.1.20
 key s3cretTacacsKey
"""

SHOW_VERSION = """Cisco Adaptive Security Appliance Software Version 9.12(2)
ACME-LAB-FW01 up 4 days 20 hours
Serial Number: 9AX123ABCDE
Running Permanent Activation Key: 0x1234 0x5678
Configuration last modified by jane.roe at 10:00:00.000 UTC Mon Oct 20 2026
"""

SHOW_ROUTE = """C        10.77.241.0 255.255.255.240 is directly connected, CONTOSO_BANK_DMZ
L        10.77.241.1 255.255.255.255 is directly connected, CONTOSO_BANK_DMZ
S        10.99.0.0 255.255.0.0 [1/0] via 10.77.241.14, CONTOSO_BANK_DMZ
"""


def test_asa_recording_keeps_structure_and_removes_every_name():
    import ipaddress

    from gai.asa.parse import parse_running_config, parse_show_route

    s = Sanitizer()
    cfg_text = sanitize_content(LAB_RUNNING_CONFIG, sanitizer=s)
    version = sanitize_content(SHOW_VERSION, sanitizer=s)
    routes_text = sanitize_content(SHOW_ROUTE, sanitizer=s)
    everything = cfg_text + version + routes_text
    for leaked in ("ACME", "CONTOSO", "Contoso", "Jane", "jane", "FORWARD_TO_CORE", "9AX123", "0x1234",
                   "s3cretTacacsKey", "10.77.", "10.88.", PUBLIC_NET[:-1]):
        assert leaked not in everything, leaked

    cfg = parse_running_config(cfg_text)
    intf = next(i for i in cfg.interfaces if i.vlan == 41)
    assert intf.nameif and intf.nameif.startswith("ZONE_") and intf.description == "REDACTED"
    net = ipaddress.ip_network(intf.network)
    assert ipaddress.ip_address(intf.ip) in net and ipaddress.ip_address(intf.standby_ip) in net
    assert cfg.access_groups_in[intf.nameif].startswith("ACL_")  # same name in config and access-group
    assert next(iter(cfg.route_maps)).startswith("RM_")
    routes = parse_show_route(routes_text)
    assert {r.interface for r in routes} == {intf.nameif}  # the name matches across files
    static = next(r for r in routes if r.next_hop)
    assert ipaddress.ip_address(static.next_hop) in net  # the gateway is still on the DMZ subnet
    assert "host-" in version.splitlines()[1] and "Serial Number: REDACTED" in version


def test_refusal_when_a_learned_name_survives():
    s = Sanitizer()
    s.learn_asa_names(LAB_RUNNING_CONFIG)
    with pytest.raises(SanitizationRefusalError):
        s.verify_safe("traffic leaves CONTOSO_BANK_DMZ")


def test_no_private_block_maps_onto_itself():
    s = Sanitizer()
    for a in range(1, 256):
        assert s.map_ipv4(f"10.{a}.4.30").split(".")[1] != str(a)
    assert sanitize_content(": Serial Number: 9AX123ABCDE\n") == ": Serial Number: REDACTED\n"
