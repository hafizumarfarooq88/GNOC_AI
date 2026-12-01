"""Unit tests for ReadOnlyNetBoxClient IPAM classification & evidence extraction."""
from __future__ import annotations

from typing import Any

from gai.netbox_readonly import ReadOnlyNetBoxClient


class _FakeNetBoxReader(ReadOnlyNetBoxClient):
    def __init__(self) -> None:
        super().__init__("http://netbox.example.com", "dummy-token")

    def list(self, path: str, **params: Any) -> list[dict[str, Any]]:
        if path == "dcim/interfaces/":
            return [
                {
                    "id": 10,
                    "name": "GigabitEthernet0/2.225",
                    "label": "ZONE_622531",
                    "enabled": True,
                    "description": "nameif ZONE_622531, security-level 5",
                    "type": {"value": "virtual"},
                },
                {
                    "id": 11,
                    "name": "Management0/0",
                    "label": "management",
                    "enabled": True,
                    "description": "nameif management, security-level 100",
                    "type": {"value": "other"},
                },
            ]
        if path == "ipam/ip-addresses/":
            return [
                {
                    "id": 100,
                    "address": "10.64.222.65/26",
                    "assigned_object_type": "dcim.interface",
                    "assigned_object_id": 10,
                },
                {
                    "id": 101,
                    "address": "192.168.255.10/24",
                    "assigned_object_type": "dcim.interface",
                    "assigned_object_id": 11,
                },
            ]
        if path == "ipam/prefixes/":
            return [
                {
                    "id": 200,
                    "prefix": "10.64.222.64/26",
                    "status": {"value": "active"},
                    "description": "ZONE_622531 on host-443.example.com (security-level 5)",
                    "role": {"name": "Server segment (DMZ)", "slug": "server-segment"},
                    "comments": "GAI: Server segment (DMZ) (strong: 4 host(s) in ARP)",
                    "vlan": {"vid": 225, "name": "ZONE_622531"},
                },
                {
                    "id": 201,
                    "prefix": "192.168.255.0/24",
                    "status": {"value": "active"},
                    "description": "management on host-443.example.com (security-level 100)",
                    "role": {"name": "Management", "slug": "management"},
                    "comments": "GAI: Management (strong: interface is management-only; the firewall is managed through it (ssh, https))",
                    "vlan": None,
                },
                {
                    "id": 202,
                    "prefix": "203.0.113.0/24",
                    "status": {"value": "active"},
                    "description": "Legacy prefix without GAI sync",
                    "role": None,
                    "comments": "",
                    "vlan": None,
                },
            ]
        return []

    def get(self, path: str) -> dict[str, Any]:
        assert path == "dcim/devices/42/"
        return {"id": 42, "name": "host-443.example.com", "site": {"id": 7, "name": "DC1"}}


def test_readonly_netbox_client_preserves_ipam_class_and_evidence_and_never_invents() -> None:
    client = _FakeNetBoxReader()
    interfaces, prefixes = client.get_device_interfaces_and_prefixes(42)

    assert interfaces[0]["label"] == "ZONE_622531"
    assert interfaces[0]["ip_addresses"] == ["10.64.222.65/26"]
    assert interfaces[1]["ip_addresses"] == ["192.168.255.10/24"]

    dmz = prefixes[0]
    assert dmz["classification"] == "Server segment (DMZ)"
    assert dmz["evidence"] == "strong: 4 host(s) in ARP"
    assert dmz["vlan"] == 225
    assert dmz["vlan_name"] == "ZONE_622531"

    mgmt = prefixes[1]
    assert mgmt["classification"] == "Management"
    assert (
        mgmt["evidence"]
        == "strong: interface is management-only; the firewall is managed through it (ssh, https)"
    )

    unclassified = prefixes[2]
    assert unclassified["classification"] is None
    assert unclassified["evidence"] is None
