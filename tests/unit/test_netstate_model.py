"""Unit tests for gai.netstate.evidence, gai.netstate.model, and gai.vendors.contract (WP-22 T7)."""
from __future__ import annotations

import datetime
import json

import pytest
from pydantic import ValidationError

from gai.netstate.evidence import Evidence, compute_sha256
from gai.netstate.model import (
    ArpEntry,
    FhrpGroup,
    InterfaceAddress,
    InterfaceState,
    L2Membership,
    MacEntry,
    NeighborLink,
    NetState,
    PortChannelState,
    RouteEntry,
    StpPortState,
    StpState,
    UnknownFact,
    VlanState,
    VpcEntry,
    VpcState,
    VtpState,
)
from gai.netstate.vlanset import VlanSet
from gai.vendors import (
    VendorContractError,
    VendorNotFoundError,
    get_vendor,
    get_vendor_for_platform,
    list_vendor_metas,
    list_vendors,
)
from gai.vendors.contract import (
    DeviceCommands,
    PlannedStep,
    SafetyRule,
    ShowOutputInput,
    StateInputs,
    VendorMeta,
)


def test_evidence_validates_sha256_and_mutually_exclusive_source_ids() -> None:
    sha = compute_sha256("vlan 10")
    ev = Evidence(
        source_kind="config_version",
        config_version_id=42,
        line_no=12,
        text="vlan 10",
        sha256=sha,
        collected_at=datetime.datetime(2027, 1, 1, 1, 0, tzinfo=datetime.UTC),
    )
    assert ev.sha256 == sha

    with pytest.raises(ValidationError):
        Evidence(source_kind="config_version", line_no=1, text="x", sha256="not-hex")

    with pytest.raises(ValidationError):
        Evidence(
            source_kind="config_version",
            config_version_id=1,
            show_output_id=2,
            line_no=1,
            text="x",
            sha256=sha,
        )

    with pytest.raises(ValidationError):
        Evidence(
            source_kind="show_output",
            config_version_id=1,
            line_no=1,
            text="x",
            sha256=sha,
        )


def test_netstate_canonical_hash_and_l2_membership_projection() -> None:
    sha = compute_sha256("switchport")
    ev = Evidence(source_kind="config_version", line_no=5, text="switchport access vlan 10", sha256=sha)
    state = NetState(
        device="sw-01",
        vendor_id="ios",
        platform="ios",
        vlans={10: VlanState(vlan_id=10, name="USERS", status="active", evidence=[ev])},
        reserved_vlans=VlanSet.parse("1,1002-1005"),
        vtp=VtpState(mode="transparent", version=2, domain="LAB", revision=0, evidence=[ev]),
        interfaces={
            "GigabitEthernet1/0/1": InterfaceState(
                name="GigabitEthernet1/0/1",
                status="up",
                switchport_mode="access",
                access_vlan=10,
                evidence=[ev],
            ),
            "GigabitEthernet1/0/2": InterfaceState(
                name="GigabitEthernet1/0/2",
                status="up",
                switchport_mode="trunk",
                native_vlan=10,
                allowed_vlans=VlanSet.parse("10,20-21"),
                evidence=[ev],
            ),
            "GigabitEthernet1/0/3": InterfaceState(
                name="GigabitEthernet1/0/3",
                status="up",
                switchport_mode="trunk",
                native_vlan=1,
                allowed_vlans=VlanSet.parse("30"),  # native VLAN 1 NOT in allowed_vlans
                evidence=[ev],
            ),
            "GigabitEthernet0/0.120": InterfaceState(
                name="GigabitEthernet0/0.120",
                status="up",
                switchport_mode="routed",
                encapsulation_vlan=120,
                vrf="CORP",
                ip_addresses=[InterfaceAddress(address="192.0.2.1/24")],
                evidence=[ev],
            ),
        },
        port_channels={
            "Port-channel10": PortChannelState(
                name="Port-channel10", members=["GigabitEthernet1/0/24"], protocol="lacp", vpc_id=10
            )
        },
        stp=StpState(
            mode="rapid-pvst",
            priorities={10: 24576},
            port_states=[
                StpPortState(vlan=10, port="GigabitEthernet1/0/2", role="root", state="forwarding")
            ],
        ),
        vpc=VpcState(
            domain_id=10,
            role="primary",
            peer_status="peer adjacency formed ok",
            peer_link_port="Port-channel1",
            entries=[VpcEntry(vpc_id=10, port="Port-channel10", status="up", consistency="success")],
        ),
        fhrp=[
            FhrpGroup(
                protocol="hsrp",
                group_id=10,
                interface="Vlan10",
                virtual_ip="192.0.2.254",
                state="active",
                priority=110,
            )
        ],
        neighbors=[
            NeighborLink(
                protocol="cdp",
                local_interface="GigabitEthernet1/0/2",
                remote_device="core-01",
                remote_interface="GigabitEthernet1/0/48",
            )
        ],
        mac_table=[MacEntry(vlan=10, mac="00:53:00:00:00:01", port="GigabitEthernet1/0/1")],
        arp_table=[ArpEntry(ip="192.0.2.50", mac="00:53:00:00:00:01", interface="Vlan10")],
        routes=[RouteEntry(prefix="198.51.100.0/24", protocol="static", next_hop="192.0.2.2")],
        unknown_facts=[UnknownFact(aspect="stp", reason="output truncated", command="show spanning-tree")],
    )

    memberships = state.l2_membership_set()
    assert memberships == frozenset(
        {
            L2Membership(port="GigabitEthernet1/0/1", vlan=10, tagging="untagged"),
            L2Membership(port="GigabitEthernet1/0/2", vlan=10, tagging="untagged"),
            L2Membership(port="GigabitEthernet1/0/2", vlan=20, tagging="tagged"),
            L2Membership(port="GigabitEthernet1/0/2", vlan=21, tagging="tagged"),
            L2Membership(port="GigabitEthernet1/0/3", vlan=30, tagging="tagged"),
        }
    )

    roundtrip = NetState.model_validate(json.loads(state.model_dump_json()))
    assert roundtrip.state_sha256() == state.state_sha256()


def test_state_inputs_auto_computes_sha256_and_validates() -> None:
    show = ShowOutputInput(command="show vlan brief", text="VLAN Name Status\n")
    assert show.sha256 == compute_sha256("VLAN Name Status\n")

    inputs = StateInputs(
        hostname="sw-01",
        platform="ios",
        running_config="hostname sw-01\n",
        show_outputs={"show vlan brief": show},
    )
    assert inputs.config_sha256 == compute_sha256("hostname sw-01\n")


def test_vendor_registry_rejects_duplicate_and_missing_vendors(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Missing vendor raises VendorNotFoundError.
    with pytest.raises(VendorNotFoundError):
        get_vendor("nonexistent-vendor-xyz")
    with pytest.raises(VendorNotFoundError):
        get_vendor_for_platform("nonexistent-platform-xyz")

    # Duplicate vendor_id from two entry points raises VendorContractError.
    dummy_root = __import__("pathlib").Path(__file__).resolve().parents[1] / "contract" / "dummy_vendor"
    for idx in (1, 2):
        di = tmp_path / f"dup_{idx}-0.1.0.dist-info"
        di.mkdir()
        (di / "METADATA").write_text(f"Metadata-Version: 2.1\nName: dup-{idx}\nVersion: 0.1.0\n")
        (di / "entry_points.txt").write_text(f"[gai.vendors]\ndup_{idx} = dummy_vendor.meta:META\n")

    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.syspath_prepend(str(dummy_root))
    with pytest.raises(VendorContractError, match="Duplicate vendor_id"):
        list_vendor_metas()


def test_vendor_meta_and_contract_models_validate() -> None:
    meta = VendorMeta(
        vendor_id="sample",
        platforms=frozenset({"sample_os"}),
        capabilities=frozenset({"parse"}),
        item_kinds=frozenset({"vlan_create"}),
        module_target="dummy_vendor.vendor:DummyVendor",
    )
    assert meta.display_name == "sample"

    with pytest.raises(ValidationError):
        VendorMeta(
            vendor_id="Bad Vendor!",
            platforms=frozenset({"x"}),
            capabilities=frozenset({"parse"}),
            item_kinds=frozenset(),
        )

    rule = SafetyRule(rule_id="SR-1", title="Add/remove only", severity="block")
    assert rule.overridable is False

    cmds = DeviceCommands(
        device="sw-01",
        vendor_id="ios",
        step_no=1,
        commands=["vlan 10"],
        backout_commands=["no vlan 10"],
    )
    assert cmds.warnings == []

    # Verify list_vendors runs cleanly even with zero built-in vendors registered yet.
    assert isinstance(list_vendors(), list)
    assert PlannedStep.model_json_schema()["type"] == "object"
