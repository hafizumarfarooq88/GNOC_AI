"""Offline validation tests for WP-22 T1 netstate fixture captures and manifests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from gai.sanitize import Sanitizer

NETSTATE_ROOT = Path(__file__).resolve().parents[1] / "fixtures" / "netstate"

PLATFORM_EXPECTATIONS: dict[str, dict[str, object]] = {
    "ios": {
        "synthetic": False,
        "required_states": (
            "normal",
            "vlan_missing",
            "trunk_one_sided",
            "port_channel",
            "stp_blocked",
            "static_route_missing",
            "router_subif_gateway",
        ),
        "required_commands": (
            "show_running-config.txt",
            "show_version.txt",
            "show_vlan_brief.txt",
            "show_vtp_status.txt",
            "show_interfaces_trunk.txt",
            "show_interfaces_switchport.txt",
            "show_etherchannel_summary.txt",
            "show_spanning-tree.txt",
            "show_spanning-tree_summary.txt",
            "show_cdp_neighbors_detail.txt",
            "show_mac_address-table.txt",
            "show_ip_arp.txt",
            "show_ip_interface_brief.txt",
            "show_interfaces_status.txt",
            "show_ip_route.txt",
            "show_ip_route_vrf_star.txt",
        ),
    },
    "iosxe": {
        "synthetic": True,
        "required_states": (
            "normal",
            "vlan_missing",
            "trunk_one_sided",
            "port_channel",
            "router_subif_gateway",
            "static_route_missing",
        ),
        "required_commands": (
            "show_running-config.txt",
            "show_version.txt",
            "show_vlan_brief.txt",
            "show_vtp_status.txt",
            "show_interfaces_trunk.txt",
            "show_interfaces_switchport.txt",
            "show_etherchannel_summary.txt",
            "show_spanning-tree.txt",
            "show_spanning-tree_summary.txt",
            "show_cdp_neighbors_detail.txt",
            "show_lldp_neighbors_detail.txt",
            "show_mac_address-table.txt",
            "show_ip_arp.txt",
            "show_ip_interface_brief.txt",
            "show_interfaces_status.txt",
            "show_ip_route.txt",
            "show_ip_route_vrf_star.txt",
            "show_standby_brief.txt",
            "show_vrrp_brief.txt",
        ),
    },
    "nxos": {
        "synthetic": True,
        "required_states": (
            "normal",
            "vpc_one_sided",
        ),
        "required_commands": (
            "show_running-config.txt",
            "show_version.txt",
            "show_vlan_brief.txt",
            "show_vtp_status.txt",
            "show_interface_trunk.txt",
            "show_interface_switchport.txt",
            "show_port-channel_summary.txt",
            "show_vpc.txt",
            "show_vpc_brief.txt",
            "show_vpc_consistency-parameters_global.txt",
            "show_vpc_consistency-parameters_vlans.txt",
            "show_spanning-tree.txt",
            "show_spanning-tree_summary.txt",
            "show_cdp_neighbors_detail.txt",
            "show_lldp_neighbors_detail.txt",
            "show_mac_address-table.txt",
            "show_ip_arp_detail_vrf_all.txt",
            "show_ip_interface_brief_vrf_all.txt",
            "show_interface_status.txt",
            "show_ip_route_vrf_all.txt",
            "show_hsrp_all.txt",
            "show_vrrp.txt",
        ),
    },
    "asa": {
        "synthetic": False,
        "required_states": (
            "normal",
            "static_route_missing",
        ),
        "required_commands": (
            "show_running-config.txt",
            "show_version.txt",
            "show_interface_ip_brief.txt",
            "show_nameif.txt",
            "show_arp.txt",
            "show_route.txt",
            "show_failover.txt",
        ),
    },
}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("platform", sorted(PLATFORM_EXPECTATIONS))
def test_netstate_manifest_and_checksums(platform: str) -> None:
    plat_dir = NETSTATE_ROOT / platform
    manifest_path = plat_dir / "manifest.json"
    assert manifest_path.is_file(), f"Missing manifest: {manifest_path}"

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["platform"] == platform
    expected = PLATFORM_EXPECTATIONS[platform]
    assert manifest["synthetic"] is expected["synthetic"]

    states = manifest.get("states", {})
    assert isinstance(states, dict) and states, f"Empty states in {manifest_path}"
    for req_state in expected["required_states"]:  # type: ignore[attr-defined]
        assert req_state in states, f"Missing required state {req_state!r} for {platform}"

    listed_files: set[Path] = set()
    for state_name, state_meta in states.items():
        devices = state_meta.get("devices", {})
        assert devices, f"No devices listed for {platform}/{state_name}"
        for dev_name, dev_meta in devices.items():
            files = dev_meta.get("files", {})
            assert files, f"No files listed for {platform}/{state_name}/{dev_name}"
            for rel_file, file_meta in files.items():
                target = plat_dir / rel_file
                assert target.is_file(), f"Missing fixture file listed in manifest: {target}"
                assert _sha256(target) == file_meta["sha256"], (
                    f"SHA-256 mismatch for {target}"
                )
                listed_files.add(target.resolve())

    # Every non-manifest file in the platform directory must be tracked in manifest.json.
    disk_files = {
        p.resolve()
        for p in plat_dir.rglob("*")
        if p.is_file() and p != manifest_path
    }
    assert disk_files == listed_files, (
        f"Unlisted or missing files in {plat_dir}: extra={disk_files - listed_files}"
    )


@pytest.mark.parametrize("platform", sorted(PLATFORM_EXPECTATIONS))
def test_netstate_required_commands_present(platform: str) -> None:
    plat_dir = NETSTATE_ROOT / platform
    manifest = json.loads((plat_dir / "manifest.json").read_text(encoding="utf-8"))
    expected_cmds = set(PLATFORM_EXPECTATIONS[platform]["required_commands"])  # type: ignore[arg-type]

    # Across all devices in the 'normal' state, every expected platform command must appear at least once.
    normal_devices = manifest["states"]["normal"]["devices"]
    present_names: set[str] = set()
    for dev_meta in normal_devices.values():
        for rel_file in dev_meta["files"]:
            present_names.add(Path(rel_file).name)

    missing = expected_cmds - present_names
    assert not missing, f"Missing expected commands in {platform}/normal: {sorted(missing)}"


@pytest.mark.parametrize("platform", sorted(PLATFORM_EXPECTATIONS))
def test_netstate_fixtures_pass_sanitizer_safety_checks(platform: str) -> None:
    plat_dir = NETSTATE_ROOT / platform
    sanitizer = Sanitizer()
    for path in sorted(plat_dir.rglob("*.txt")):
        text = path.read_text(encoding="utf-8")
        sanitizer.verify_safe(text)
