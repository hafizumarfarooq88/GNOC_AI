"""Unit tests for section listing and extraction in ``gai.configstore.diff`` (WP-20 T10)."""
from __future__ import annotations

import json

from gai.configstore.diff import extract_config_section, list_config_sections

IOS_CONFIG = """\
!
hostname sw-dc1-01
!
interface Vlan100
 description MGMT
 ip address 192.0.2.10 255.255.255.0
!
interface Vlan200
 description APP
 ip address 198.51.100.10 255.255.255.0
 no shutdown
!
ip access-list extended WEB_IN
 permit tcp 192.0.2.0 0.0.0.255 198.51.100.0 0.0.0.255 eq 443
 deny ip any any log
!
"""


def test_list_config_sections_extracts_top_level_cli_headers() -> None:
    sections = list_config_sections(IOS_CONFIG, platform="iosxe", kind="running")
    assert "interface Vlan100" in sections
    assert "interface Vlan200" in sections
    assert "ip access-list extended WEB_IN" in sections


def test_extract_config_section_matches_exact_header_or_acl_name() -> None:
    vlan_block = extract_config_section(IOS_CONFIG, "interface Vlan200", platform="iosxe", kind="running")
    assert "interface Vlan200" in vlan_block
    assert "198.51.100.10" in vlan_block
    assert "Vlan100" not in vlan_block

    acl_block = extract_config_section(IOS_CONFIG, "WEB_IN", platform="iosxe", kind="running")
    assert "ip access-list extended WEB_IN" in acl_block
    assert "permit tcp 192.0.2.0" in acl_block
    assert "Vlan200" not in acl_block

    missing = extract_config_section(IOS_CONFIG, "interface Loopback99", platform="iosxe", kind="running")
    assert missing == ""


def test_list_and_extract_fmc_json_sections() -> None:
    fmc_doc = json.dumps(
        {
            "domain_uuid": "dom-1",
            "access_policies": [
                {
                    "id": "acp-1",
                    "name": "DC1-ACP",
                    "rules": [{"id": "r-1", "name": "Allow-HTTPS", "action": "ALLOW"}],
                }
            ],
            "objects": [{"id": "obj-1", "type": "Network", "name": "NET_APP", "value": "198.51.100.0/24"}],
        }
    )
    sections = list_config_sections(fmc_doc, platform="fmc", kind="fmc_policy_export")
    assert any("DC1-ACP" in s for s in sections)
    assert any("Allow-HTTPS" in s for s in sections)
    extracted = extract_config_section(fmc_doc, "Allow-HTTPS", platform="fmc", kind="fmc_policy_export")
    assert "Allow-HTTPS" in extracted
    assert "NET_APP" not in extracted
