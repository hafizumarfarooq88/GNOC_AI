"""Unit and contract tests for NX-OS vendor module and parsers (WP-22 T9)."""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import subprocess
import sys
import textwrap
import time

import pytest

from gai.drivers.nxos import mask_nxos_secrets
from gai.netstate.evidence import compute_sha256
from gai.netstate.metrics import get_parse_failure_count
from gai.netstate.model import InterfaceAddress, NetState
from gai.netstate.vlanset import VlanSet
from gai.sanitize import SanitizationRefusalError, Sanitizer
from gai.vendors import (
    VendorMeta,
    get_vendor,
    get_vendor_for_platform,
    list_vendor_metas,
)
from gai.vendors.contract import MAX_DEVICE_OUTPUT, ShowOutputInput, StateInputs

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
NXOS_T1_ROOT = REPO_ROOT / "tests" / "fixtures" / "netstate" / "nxos"
NXOS_WP20_ROOT = REPO_ROOT / "tests" / "fixtures" / "nxos"

_SHOW_FILES: dict[str, str] = {
    "show version": "show_version.txt",
    "show vlan brief": "show_vlan_brief.txt",
    "show vtp status": "show_vtp_status.txt",
    "show interface trunk": "show_interface_trunk.txt",
    "show interface switchport": "show_interface_switchport.txt",
    "show port-channel summary": "show_port-channel_summary.txt",
    "show vpc": "show_vpc.txt",
    "show vpc brief": "show_vpc_brief.txt",
    "show vpc consistency-parameters global": "show_vpc_consistency-parameters_global.txt",
    "show vpc consistency-parameters vlans": "show_vpc_consistency-parameters_vlans.txt",
    "show spanning-tree": "show_spanning-tree.txt",
    "show spanning-tree summary": "show_spanning-tree_summary.txt",
    "show cdp neighbors detail": "show_cdp_neighbors_detail.txt",
    "show lldp neighbors detail": "show_lldp_neighbors_detail.txt",
    "show mac address-table": "show_mac_address-table.txt",
    "show ip arp detail vrf all": "show_ip_arp_detail_vrf_all.txt",
    "show ip interface brief vrf all": "show_ip_interface_brief_vrf_all.txt",
    "show interface status": "show_interface_status.txt",
    "show ip route vrf all": "show_ip_route_vrf_all.txt",
    "show hsrp all": "show_hsrp_all.txt",
    "show vrrp": "show_vrrp.txt",
}


def _load_t1_inputs(
    state_name: str,
    device_name: str,
    *,
    with_ids: bool = False,
    overrides: dict[str, str] | None = None,
) -> StateInputs:
    dev_dir = NXOS_T1_ROOT / state_name / device_name
    cfg_text = (dev_dir / "show_running-config.txt").read_text(encoding="utf-8")
    collected_at = datetime.datetime(2027, 1, 1, 2, 0, tzinfo=datetime.UTC)
    shows: dict[str, ShowOutputInput] = {}
    for idx, (cmd, filename) in enumerate(_SHOW_FILES.items(), start=1):
        text = (
            overrides[cmd]
            if overrides and cmd in overrides
            else (dev_dir / filename).read_text(encoding="utf-8")
        )
        shows[cmd] = ShowOutputInput(
            command=cmd,
            text=text,
            show_output_id=idx if with_ids else None,
            collected_at=collected_at if with_ids else None,
        )
    return StateInputs(
        hostname=device_name,
        platform="nxos",
        device_id=101 if with_ids else None,
        running_config=cfg_text,
        config_version_id=55 if with_ids else None,
        config_collected_at=collected_at if with_ids else None,
        show_outputs=shows,
    )


def test_nxos_vendor_registration_and_contract_conformance() -> None:
    metas = list_vendor_metas()
    nxos_metas = [m for m in metas if m.vendor_id == "nxos"]
    assert len(nxos_metas) == 1
    meta = nxos_metas[0]
    assert isinstance(meta, VendorMeta)
    assert meta.platforms == frozenset({"nxos"})
    assert meta.capabilities == frozenset({"parse", "l2_check", "route_check"})
    assert meta.item_kinds == frozenset()

    vendor = get_vendor("nxos")
    assert get_vendor_for_platform("nxos").vendor_id == "nxos"

    l2_l3 = vendor.command_set("l2-l3-state")
    for required in (
        "show vlan brief",
        "show vtp status",
        "show interface trunk",
        "show interface switchport",
        "show port-channel summary",
        "show vpc",
        "show vpc brief",
        "show vpc consistency-parameters global",
        "show vpc consistency-parameters vlans",
        "show spanning-tree",
        "show spanning-tree summary",
        "show cdp neighbors detail",
        "show lldp neighbors detail",
        "show mac address-table",
        "show ip arp",
        "show ip arp detail vrf all",
        "show ip interface brief vrf all",
        "show interface status",
        "show ip route vrf all",
        "show hsrp all",
        "show vrrp",
    ):
        assert required in l2_l3

    with pytest.raises(KeyError):
        vendor.command_set("nonexistent-command-set")

    sys.path.insert(0, str(REPO_ROOT / "tests" / "contract"))
    from test_vendor_contract import assert_vendor_conforms

    inputs = _load_t1_inputs("normal", "n9k-vpc-pri")
    state = assert_vendor_conforms(vendor, sample_inputs=inputs)
    assert state.device == "n9k-vpc-pri"


def test_nxos_meta_discovery_leaves_parsers_unloaded_in_subprocess() -> None:
    """Rule G-10: discovering built-in nxos VendorMeta and calling capabilities loads no parsers."""
    env = dict(os.environ)
    pp = [str(REPO_ROOT)]
    if env.get("PYTHONPATH"):
        pp.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(pp)

    code = textwrap.dedent(
        """
        import sys
        from gai.vendors import list_vendor_metas
        metas = list_vendor_metas()
        assert any(m.vendor_id == "nxos" for m in metas), metas
        for forbidden in ("textfsm", "ntc_templates", "openpyxl", "defusedxml", "gai.vendors.nxos.vendor"):
            assert forbidden not in sys.modules, f"{forbidden} unexpectedly imported"
        print("OK")
        """
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.strip().endswith("OK")


@pytest.mark.parametrize(
    ("state_name", "device_name", "expected_role", "expected_ip", "expected_arp_ip", "expected_po10_vlans"),
    [
        ("normal", "n9k-vpc-pri", "primary", "10.222.110.2/24", "10.222.110.10", "10,20,99,110,120"),
        ("normal", "n9k-vpc-sec", "secondary", "10.222.110.3/24", "10.222.110.10", "10,20,99,110,120"),
        ("vpc_one_sided", "n9k-vpc-pri", "primary", "10.94.110.2/24", "10.94.110.10", "10,20,99,110"),
        ("vpc_one_sided", "n9k-vpc-sec", "secondary", "10.94.110.3/24", "10.94.110.10", "10,20,99,110,120"),
    ],
)
def test_t8_1_t1_fixtures_yield_expected_netstate_and_secret_free_json(
    state_name: str,
    device_name: str,
    expected_role: str,
    expected_ip: str,
    expected_arp_ip: str,
    expected_po10_vlans: str,
) -> None:
    """T8(1) & T9(6,8): Each T1 NX-OS fixture produces the exact expected NetState and clean JSON."""
    vendor = get_vendor("nxos")
    inputs = _load_t1_inputs(state_name, device_name, with_ids=True)
    state = vendor.parse(inputs)

    assert isinstance(state, NetState)
    assert state.vendor_id == "nxos"
    assert state.platform == "nxos"
    assert state.device == device_name
    assert state.os_version == "10.2(6) [Feature Release]"
    assert state.config_version_id == 55
    assert state.show_output_ids == list(range(1, len(_SHOW_FILES) + 1))
    assert state.parse_errors == []
    assert state.unknown_facts == []

    # Determinism check
    assert vendor.parse(inputs).state_sha256() == state.state_sha256()

    # VLANs
    assert set(state.vlans) == {1, 10, 20, 99, 110, 120}
    assert state.vlans[110].name == "APP_110"
    assert state.vlans[110].status == "active"
    assert "Ethernet1/1" in state.vlans[110].ports
    assert "Port-channel10" in state.vlans[110].ports

    # VTP
    assert state.vtp is not None
    assert state.vtp.mode == "off"

    # Interfaces
    eth1 = state.interfaces["Ethernet1/1"]
    assert eth1.switchport_mode == "access"
    assert eth1.access_vlan == 110
    assert eth1.native_vlan == 1
    assert eth1.portfast is True
    assert eth1.admin_up is True
    assert eth1.oper_up is True
    assert eth1.status == "up"
    assert eth1.description == "app-srv-01"

    eth49 = state.interfaces["Ethernet1/49"]
    assert eth49.switchport_mode == "trunk"
    assert eth49.native_vlan == 99
    assert eth49.channel_group == "Port-channel101"

    po10 = state.interfaces["Port-channel10"]
    assert po10.switchport_mode == "trunk"
    assert po10.native_vlan == 99
    assert po10.allowed_vlans == VlanSet.parse(expected_po10_vlans)
    assert po10.active_vlans == VlanSet.parse(expected_po10_vlans)
    assert po10.is_vpc_peer_link is True

    po101 = state.interfaces["Port-channel101"]
    assert po101.switchport_mode == "trunk"
    assert po101.native_vlan == 99
    assert po101.vpc_id == 101
    assert po101.channel_members == ["Ethernet1/49", "Ethernet1/50"]

    vlan110 = state.interfaces["Vlan110"]
    assert vlan110.vrf == "VRF_APP"
    assert vlan110.ip_addresses == [InterfaceAddress(address=expected_ip)]
    assert vlan110.status == "up"

    # Port channels
    assert state.port_channels["Port-channel10"].members == ["Ethernet1/47", "Ethernet1/48"]
    assert state.port_channels["Port-channel10"].protocol == "lacp"
    assert state.port_channels["Port-channel10"].is_peer_link is True
    assert state.port_channels["Port-channel101"].members == ["Ethernet1/49", "Ethernet1/50"]
    assert state.port_channels["Port-channel101"].vpc_id == 101

    # STP
    assert state.stp is not None
    assert state.stp.mode == "rapid-pvst"
    assert state.stp.priorities[110] == 4206
    assert state.stp.root_bridges[110] == "0023.04ee.be64"
    stp_ports = {(p.vlan, p.port): (p.role, p.state) for p in state.stp.port_states}
    assert stp_ports[(110, "Ethernet1/1")] == ("Desg", "forwarding")
    assert stp_ports[(110, "Port-channel10")] == ("Desg", "forwarding")
    assert stp_ports[(110, "Port-channel101")] == ("Desg", "forwarding")

    # vPC
    assert state.vpc is not None
    assert state.vpc.domain_id == 10
    assert state.vpc.role == expected_role
    assert state.vpc.peer_link_port == "Port-channel10"
    assert state.vpc.peer_status == "peer adjacency formed ok"
    assert state.vpc.peer_keepalive_status == "peer is alive"
    assert len(state.vpc.entries) == 1
    assert state.vpc.entries[0].vpc_id == 101
    assert state.vpc.entries[0].port == "Port-channel101"

    # FHRP
    assert len(state.fhrp) == 1
    assert state.fhrp[0].protocol == "hsrp"
    assert state.fhrp[0].group_id == 110
    assert state.fhrp[0].interface == "Vlan110"
    assert state.fhrp[0].vrf == "VRF_APP"
    assert state.fhrp[0].state == "active"

    # Neighbors (CDP + LLDP)
    protos = {n.protocol for n in state.neighbors}
    assert protos == {"cdp", "lldp"}
    assert all(n.local_interface == "Ethernet1/47" for n in state.neighbors)

    # MAC & ARP
    assert len(state.mac_table) == 2
    assert {(m.vlan, m.port, m.entry_type) for m in state.mac_table} == {
        (110, "Ethernet1/1", "dynamic"),
        (110, "Port-channel101", "static"),
    }
    assert len(state.arp_table) == 1
    assert state.arp_table[0].ip == expected_arp_ip
    assert state.arp_table[0].interface == "Vlan110"
    assert state.arp_table[0].vrf == "VRF_APP"

    # Routes
    assert len(state.routes) == 2
    by_prefix = {r.prefix: r for r in state.routes}
    assert by_prefix["198.51.100.0/24"].protocol == "static"
    assert by_prefix["198.51.100.0/24"].vrf == "VRF_APP"
    assert by_prefix["10.222.110.0/24" if state_name == "normal" else "10.94.110.0/24"].is_connected is True

    # Exact golden NetState comparison (T8(1) / AUDIT-T9-11)
    golden_path = (
        REPO_ROOT / "tests" / "fixtures" / "nxos_t9" / "golden" / f"{state_name}_{device_name}_expected_netstate.json"
    )
    expected_golden = json.loads(golden_path.read_text(encoding="utf-8"))
    assert state.model_dump(mode="json") == expected_golden

    # No secret patterns in dumped JSON (T7 acceptance 4 / AUDIT-T7-1)
    Sanitizer().verify_safe(json.dumps(state.model_dump(mode="json"), indent=2))


def test_t8_1_wp20_nxos_fixtures_parse_cleanly() -> None:
    """WP-20 masked fixtures (n9k-core-01, n9k-leaf-01) parse running-config + show version cleanly."""
    vendor = get_vendor("nxos")
    for dev in ("n9k-core-01", "n9k-leaf-01"):
        dev_dir = NXOS_WP20_ROOT / dev
        cfg = mask_nxos_secrets((dev_dir / "show_running-config.txt").read_text(encoding="utf-8"))
        ver = (dev_dir / "show_version.txt").read_text(encoding="utf-8")
        state = vendor.parse(
            StateInputs(
                hostname=dev,
                platform="nxos",
                running_config=cfg,
                show_outputs={"show version": ShowOutputInput(command="show version", text=ver)},
            )
        )
        assert state.os_version == "10.2(6) [Feature Release]"
        assert state.parse_errors == []
        assert 10 in state.vlans and 99 in state.vlans
        Sanitizer().verify_safe(json.dumps(state.model_dump(mode="json"), indent=2))


def test_t8_2_every_fact_carries_evidence_with_line_number_and_sha256() -> None:
    """T8(2): Every parsed fact has Evidence with line_no >= 1 and exact source sha256."""
    vendor = get_vendor("nxos")
    inputs = _load_t1_inputs("normal", "n9k-vpc-pri", with_ids=True)
    state = vendor.parse(inputs)

    expected_shas: dict[str | None, str] = {None: inputs.config_sha256 or ""}
    for cmd, show in inputs.show_outputs.items():
        expected_shas[cmd] = show.sha256 or ""

    def _assert_ev(evs: list, label: str) -> None:
        assert evs, f"{label} missing evidence"
        for ev in evs:
            assert ev.line_no is not None and ev.line_no >= 1, f"{label} missing line_no"
            assert ev.text.strip(), f"{label} empty evidence text"
            assert ev.sha256 == expected_shas[ev.command], f"{label} sha256 mismatch for {ev.command!r}"
            if ev.command is None:
                assert ev.source_kind == "config_version"
                assert ev.config_version_id == 55
            else:
                assert ev.source_kind == "show_output"
                assert ev.show_output_id is not None

    for vid, v in state.vlans.items():
        _assert_ev(v.evidence, f"vlan {vid}")
    assert state.vtp is not None
    _assert_ev(state.vtp.evidence, "vtp")
    for name, iface in state.interfaces.items():
        _assert_ev(iface.evidence, f"interface {name}")
    for name, pc in state.port_channels.items():
        _assert_ev(pc.evidence, f"port-channel {name}")
    assert state.stp is not None
    _assert_ev(state.stp.evidence, "stp")
    for sp in state.stp.port_states:
        _assert_ev(sp.evidence, f"stp port {sp.port}")
    assert state.vpc is not None
    _assert_ev(state.vpc.evidence, "vpc")
    for ve in state.vpc.entries:
        _assert_ev(ve.evidence, f"vpc entry {ve.vpc_id}")
    for vc in state.vpc.global_consistency:
        _assert_ev(vc.evidence, f"vpc global {vc.name}")
    for vv in state.vpc.vlan_consistency:
        _assert_ev(vv.evidence, f"vpc vlan {vv.vlan_id}")
    for fg in state.fhrp:
        _assert_ev(fg.evidence, f"fhrp {fg.group_id}")
    for nb in state.neighbors:
        _assert_ev(nb.evidence, f"neighbor {nb.protocol}")
    for mac in state.mac_table:
        _assert_ev(mac.evidence, f"mac {mac.mac}")
    for arp in state.arp_table:
        _assert_ev(arp.evidence, f"arp {arp.ip}")
    for rt in state.routes:
        _assert_ev(rt.evidence, f"route {rt.prefix}")


@pytest.mark.parametrize(
    ("command", "expected_aspect"),
    [
        ("show interface trunk", "trunk"),
        ("show vlan brief", "vlans"),
        ("show vpc brief", "vpc"),
        ("show vpc consistency-parameters vlans", "vpc_vlan_consistency"),
        ("show spanning-tree", "stp"),
        ("show ip route vrf all", "routes"),
        ("show hsrp all", "fhrp"),
        ("show mac address-table", "mac_table"),
        ("show ip arp detail vrf all", "arp_table"),
        ("show cdp neighbors detail", "neighbors"),
    ],
)
def test_t8_3_corrupted_output_marks_only_dependent_facts_unknown_and_increments_counter(
    command: str,
    expected_aspect: str,
) -> None:
    """T8(3): A corrupted show output marks only dependent facts unknown and increments counter."""
    vendor = get_vendor("nxos")
    before_count = get_parse_failure_count("nxos", command)

    inputs = _load_t1_inputs(
        "normal",
        "n9k-vpc-pri",
        overrides={command: "CORRUPTED_UNPARSEABLE_LINE !!! @@@ ###\nGARBAGE DATA 12345\n"},
    )
    state = vendor.parse(inputs)

    after_count = get_parse_failure_count("nxos", command)
    assert after_count == before_count + 1.0
    assert any(err.command == command for err in state.parse_errors)
    assert any(uf.aspect == expected_aspect for uf in state.unknown_facts)

    # Healthy facts from running-config and other show outputs remain intact.
    assert state.interfaces["Ethernet1/1"].access_vlan == 110
    assert 110 in state.vlans
    if command != "show ip route vrf all":
        assert len(state.routes) >= 1


@pytest.mark.bench
def test_t8_4_50k_line_config_parses_within_two_seconds() -> None:
    """T8(4): A 50,000-line NX-OS running-config parses in <= 2.0 s."""
    vendor = get_vendor("nxos")
    lines: list[str] = [
        "hostname n9k-bench.example.com",
        "system vlan 3968 reserve",
        "vpc domain 10",
        "  role priority 10",
    ]
    for vid in range(10, 510):
        lines.append(f"vlan {vid}")
        lines.append(f"  name VLAN_{vid}")
    # 5,600 interfaces * 9 lines = 50,400 lines + headers + VLANs > 50,000 lines
    for mod in range(1, 36):
        for port in range(1, 161):
            lines.extend(
                [
                    f"interface Ethernet{mod}/{port}",
                    f"  description server-{mod}-{port}",
                    "  switchport",
                    "  switchport mode trunk",
                    "  switchport trunk native vlan 99",
                    "  switchport trunk allowed vlan 10,20,99,110",
                    "  spanning-tree port type edge",
                    "  no shutdown",
                    "!",
                ]
            )
    cfg = "\n".join(lines) + "\n"
    assert len(lines) >= 50_000

    inputs = StateInputs(hostname="n9k-bench", platform="nxos", running_config=cfg)
    t0 = time.monotonic()
    state = vendor.parse(inputs)
    elapsed = time.monotonic() - t0

    assert elapsed <= 2.0, f"50k-line parse took {elapsed:.2f}s (limit 2.0s)"
    assert len(state.interfaces) == 35 * 160
    assert len(state.vlans) == 500


@pytest.mark.parametrize("mode", ["single_line", "multi_line"])
def test_t8_5_five_megabyte_hostile_output_finishes_within_five_seconds(mode: str) -> None:
    """T8(5): A 5 MB hostile output finishes in <= 5.0 s without crashing."""
    vendor = get_vendor("nxos")
    if mode == "single_line":
        hostile = "A" * MAX_DEVICE_OUTPUT
    else:
        chunk = "CORRUPT_HEADER_GARBAGE 12345 !@#$%^&*() \n"
        hostile = (chunk * ((MAX_DEVICE_OUTPUT // len(chunk)) + 1))[:MAX_DEVICE_OUTPUT]

    inputs = StateInputs(
        hostname="n9k-hostile",
        platform="nxos",
        running_config="hostname n9k-hostile\n",
        show_outputs={
            "show interface trunk": ShowOutputInput(command="show interface trunk", text=hostile),
            "show vpc brief": ShowOutputInput(command="show vpc brief", text=hostile),
        },
    )
    t0 = time.monotonic()
    state = vendor.parse(inputs)
    elapsed = time.monotonic() - t0

    assert elapsed <= 5.0, f"5 MB hostile output took {elapsed:.2f}s (limit 5.0s)"
    assert any(err.command == "show interface trunk" for err in state.parse_errors)
    assert any(err.command == "show vpc brief" for err in state.parse_errors)


def test_t9_6_vpc_pair_fixtures_yield_domain_roles_peerlink_and_consistency() -> None:
    """T9(6): vPC pair fixtures yield domain, roles, peer-link, vPC id per port-channel, and consistency."""
    vendor = get_vendor("nxos")
    pri = vendor.parse(_load_t1_inputs("normal", "n9k-vpc-pri"))
    sec = vendor.parse(_load_t1_inputs("normal", "n9k-vpc-sec"))

    assert pri.vpc is not None and sec.vpc is not None
    assert pri.vpc.domain_id == 10 and sec.vpc.domain_id == 10
    assert pri.vpc.role == "primary" and sec.vpc.role == "secondary"
    assert pri.vpc.peer_link_port == "Port-channel10"
    assert sec.vpc.peer_link_port == "Port-channel10"
    assert pri.port_channels["Port-channel101"].vpc_id == 101
    assert sec.port_channels["Port-channel101"].vpc_id == 101

    assert pri.vpc.entries[0].consistency == "success"
    assert pri.vpc.entries[0].consistency_status == "success"
    assert pri.vpc.entries[0].active_vlans == VlanSet.parse("10,20,99,110,120")

    assert len(pri.vpc.global_consistency) == 2
    assert {c.name: (c.param_type, c.consistent) for c in pri.vpc.global_consistency} == {
        "STP Mode": ("1", True),
        "STP Disabled": ("1", True),
    }

    one_sided_pri = vendor.parse(_load_t1_inputs("vpc_one_sided", "n9k-vpc-pri"))
    assert one_sided_pri.vpc is not None
    assert one_sided_pri.vpc.entries[0].consistency == "failed"


def test_t9_7_reserved_vlan_range_from_config_or_default() -> None:
    """T9(7): Reserved VLAN range comes from 'system vlan ... reserve' when set, else 3968-4094."""
    vendor = get_vendor("nxos")

    default_state = vendor.parse(
        StateInputs(hostname="n9k-def", platform="nxos", running_config="hostname n9k-def\n")
    )
    assert default_state.reserved_vlans == VlanSet.parse("3968-4094")
    assert 1 in vendor.reserved_vlans(default_state)
    assert 3968 in vendor.reserved_vlans(default_state)
    assert 4094 in vendor.reserved_vlans(default_state)

    custom_state = vendor.parse(
        StateInputs(
            hostname="n9k-res",
            platform="nxos",
            running_config="hostname n9k-res\nsystem vlan 2000 reserve\n",
        )
    )
    assert custom_state.reserved_vlans == VlanSet.parse("2000-2127")
    assert 2000 in vendor.reserved_vlans(custom_state)
    assert 2127 in vendor.reserved_vlans(custom_state)
    assert 3968 not in vendor.reserved_vlans(custom_state)


def test_t9_8_one_sided_vpc_and_suspended_vlans() -> None:
    """T9(8): One-sided vPC VLAN fixture yields per-VLAN consistency; suspended VLANs flagged when reported."""
    vendor = get_vendor("nxos")
    normal_pri = vendor.parse(_load_t1_inputs("normal", "n9k-vpc-pri"))
    assert normal_pri.vpc is not None
    by_vlan_normal = {v.vlan_id: v for v in normal_pri.vpc.vlan_consistency}
    assert set(by_vlan_normal) == {10, 20, 99, 110, 120}
    assert all(v.consistent is True and not v.suspended for v in by_vlan_normal.values())

    one_sided = vendor.parse(_load_t1_inputs("vpc_one_sided", "n9k-vpc-pri"))
    assert one_sided.vpc is not None
    by_vlan = {v.vlan_id: v for v in one_sided.vpc.vlan_consistency}
    assert by_vlan[120].consistent is False
    for vid in (10, 20, 99, 110):
        assert by_vlan[vid].consistent is True

    # Verify suspended VLAN reporting when image reports Local/Peer suspended VLANs
    suspended_out = textwrap.dedent(
        """\
        Legend:
                Type 1 : vPC will be suspended in case of mismatch

        Name                        Type  Local Value            Peer Value
        -------------               ----  ---------------------- -----------------------
        Allowed VLANs               -     10,20,99,110           10,20,99,110,120
        Local suspended VLANs       -     120                    -
        Peer suspended VLANs        -     -                      -
        """
    )
    susp_inputs = _load_t1_inputs(
        "vpc_one_sided",
        "n9k-vpc-pri",
        overrides={"show vpc consistency-parameters vlans": suspended_out},
    )
    susp_state = vendor.parse(susp_inputs)
    assert susp_state.vpc is not None
    susp_by_vlan = {v.vlan_id: v for v in susp_state.vpc.vlan_consistency}
    assert susp_by_vlan[120].consistent is False
    assert susp_by_vlan[120].suspended is True


def test_t9_9_l3_subinterface_encapsulation_dot1q_parses_as_gateway_candidate() -> None:
    """T9(9): L3 sub-interface with encapsulation dot1q parses as a gateway candidate."""
    vendor = get_vendor("nxos")
    cfg = textwrap.dedent(
        """\
        !Command: show running-config
        hostname n9k-gw-01.example.com

        vrf context VRF_APP

        interface Ethernet1/10
          no switchport
          no shutdown

        interface Ethernet1/10.120
          description APP_120_GATEWAY
          encapsulation dot1q 120
          vrf member VRF_APP
          ip address 198.51.100.1/24
          no shutdown
        """
    )
    ip_brief = textwrap.dedent(
        """\
        IP Interface Status for VRF "VRF_APP"(3)
        Interface            IP Address      Interface Status
        Eth1/10.120          198.51.100.1    protocol-up/link-up/admin-up
        """
    )
    inputs = StateInputs(
        hostname="n9k-gw-01",
        platform="nxos",
        running_config=cfg,
        config_version_id=10,
        show_outputs={
            "show ip interface brief vrf all": ShowOutputInput(
                command="show ip interface brief vrf all",
                text=ip_brief,
                show_output_id=20,
            )
        },
    )
    state = vendor.parse(inputs)
    subif = state.interfaces["Ethernet1/10.120"]
    assert subif.switchport_mode == "routed"
    assert subif.encapsulation_vlan == 120
    assert subif.vrf == "VRF_APP"
    assert subif.ip_addresses == [InterfaceAddress(address="198.51.100.1/24")]
    assert subif.admin_up is True
    assert subif.oper_up is True
    assert subif.status == "up"
    assert subif.description == "APP_120_GATEWAY"
    assert any(ev.line_no is not None and ev.sha256 == compute_sha256(cfg) for ev in subif.evidence)

    Sanitizer().verify_safe(json.dumps(state.model_dump(mode="json"), indent=2))


def test_nxos_wrapped_trunk_lines_vrrp_redistribution_and_multiword_vpc_reason() -> None:
    """Edge cases: wrapped trunk VLAN lines, non-empty VRRP, redistribute static, multiword vPC reason."""
    vendor = get_vendor("nxos")
    cfg = textwrap.dedent(
        """\
        hostname n9k-edge.example.com
        router bgp 65000
          vrf VRF_APP
            redistribute static route-map RM_STATIC
        router ospf UNDERLAY
          redistribute static
        interface Vlan110
          vrf member VRF_APP
          ip address 192.0.2.2/24
          no shutdown
        """
    )
    trunk_out = textwrap.dedent(
        """\
        --------------------------------------------------------------------------------
        Port          Native  Status        Port
                      Vlan                  Channel
        --------------------------------------------------------------------------------
        Po10          99      trunking      --

        --------------------------------------------------------------------------------
        Port          Vlans Allowed on Trunk
        --------------------------------------------------------------------------------
        Po10          10,20,30,
                      40,50

        --------------------------------------------------------------------------------
        Port          STP Forwarding
        --------------------------------------------------------------------------------
        Po10          10,20,30,
                      40
        """
    )
    vpc_out = textwrap.dedent(
        """\
        vPC domain id                     : 10
        Peer status                       : peer adjacency formed ok
        vPC keep-alive status             : peer is alive
        Configuration consistency status  : failed
        Per-vlan consistency status       : success
        vPC role                          : primary, operational secondary

        vPC status
        ----------------------------------------------------------------------------
        Id    Port          Status Consistency Reason                Active vlans
        --    ------------  ------ ----------- ------                ---------------
        101   Po101         down   failed      Consistency Check Not Performed -
        """
    )
    vrrp_out = textwrap.dedent(
        """\
        Vlan110 - Group 10
          State is Master
          Virtual IP address is 192.0.2.1
          Priority is 120 (Configured 120)
        """
    )
    state = vendor.parse(
        StateInputs(
            hostname="n9k-edge",
            platform="nxos",
            running_config=cfg,
            show_outputs={
                "show interface trunk": ShowOutputInput(command="show interface trunk", text=trunk_out),
                "show vpc brief": ShowOutputInput(command="show vpc brief", text=vpc_out),
                "show vrrp": ShowOutputInput(command="show vrrp", text=vrrp_out),
            },
        )
    )
    po10 = state.interfaces["Port-channel10"]
    assert po10.allowed_vlans == VlanSet.parse("10,20,30,40,50")
    assert po10.active_vlans == VlanSet.parse("10,20,30,40")
    assert po10.pruned_vlans is None

    assert state.vpc is not None
    assert state.vpc.role == "secondary"
    assert state.vpc.config_consistency == "failed"
    assert state.vpc.per_vlan_consistency == "success"
    assert state.vpc.entries[0].consistency_status == "Consistency Check Not Performed"
    assert state.vpc.entries[0].active_vlans is None

    assert len(state.fhrp) == 1
    assert state.fhrp[0].protocol == "vrrp"
    assert state.fhrp[0].state == "master"
    assert state.fhrp[0].priority == 120
    assert state.fhrp[0].vrf == "VRF_APP"

    assert len(state.redistributions) == 2
    assert {(r.target_protocol, r.vrf, r.route_map) for r in state.redistributions} == {
        ("bgp", "VRF_APP", "RM_STATIC"),
        ("ospf", None, None),
    }


def test_audit_t9_4_realistic_nxos_formats_fixture_set() -> None:
    """AUDIT-T9-4/12/13: realistic NX-OS 9.x/10.x synthetic fixture parses cleanly."""
    vendor = get_vendor("nxos")
    fix_dir = REPO_ROOT / "tests" / "fixtures" / "nxos_t9" / "nx9k_real_format"
    cfg = (fix_dir / "show_running-config.txt").read_text(encoding="utf-8")
    shows = {
        "show vpc": ShowOutputInput(command="show vpc", text=(fix_dir / "show_vpc.txt").read_text(encoding="utf-8")),
        "show vpc consistency-parameters global": ShowOutputInput(
            command="show vpc consistency-parameters global",
            text=(fix_dir / "show_vpc_consistency-parameters_global.txt").read_text(encoding="utf-8"),
        ),
        "show vpc consistency-parameters vlans": ShowOutputInput(
            command="show vpc consistency-parameters vlans",
            text=(fix_dir / "show_vpc_consistency-parameters_vlans.txt").read_text(encoding="utf-8"),
        ),
        "show spanning-tree": ShowOutputInput(
            command="show spanning-tree",
            text=(fix_dir / "show_spanning-tree.txt").read_text(encoding="utf-8"),
        ),
        "show vrrp": ShowOutputInput(command="show vrrp", text=(fix_dir / "show_vrrp.txt").read_text(encoding="utf-8")),
        "show interface trunk": ShowOutputInput(
            command="show interface trunk",
            text=(fix_dir / "show_interface_trunk.txt").read_text(encoding="utf-8"),
        ),
    }
    state = vendor.parse(
        StateInputs(hostname="n9k-real-01.example.com", platform="nxos", running_config=cfg, show_outputs=shows)
    )
    assert state.parse_errors == []
    assert state.unknown_facts == []

    # Trunk union + wrapped lines + Feature section ignored safely + pruned not conflated with STP-blocked
    po100 = state.interfaces["Port-channel100"]
    assert po100.allowed_vlans == VlanSet.parse("10,20,30,40")
    assert po100.active_vlans == VlanSet.parse("10,20,30,40")
    po101 = state.interfaces["Port-channel101"]
    assert po101.allowed_vlans == VlanSet.parse("10,20,30,40")
    assert po101.active_vlans == VlanSet.parse("10,20,30")
    assert po101.pruned_vlans is None

    # vPC wrapped active vlans + peer-link status + domain consistency fields
    assert state.vpc is not None
    assert state.vpc.domain_id == 100
    assert state.vpc.role == "secondary"
    assert state.vpc.peer_link_port == "Port-channel100"
    assert state.vpc.peer_link_status == "up"
    assert state.vpc.peer_link_active_vlans == VlanSet.parse("10,20,30,40")
    assert state.vpc.config_consistency == "success"
    assert state.vpc.per_vlan_consistency == "success"
    assert state.vpc.entries[0].active_vlans == VlanSet.parse("10,20,30,40")

    # AUDIT-T9-12: column-position split on single-space tuple values
    by_name = {c.name: c for c in state.vpc.global_consistency}
    assert by_name["STP Mode"].consistent is True
    assert by_name["Network QoS (MTU)"].local_value == "(1500, 0, 0, 0, 0, 0)"
    assert by_name["Network QoS (MTU)"].peer_value == "(9216, 1500, 1500, 1500, 1500, 1500)"
    assert by_name["Network QoS (MTU)"].consistent is False

    # Per-VLAN consistency: Reason Code + Allowed VLANs + suspended VLAN 40
    by_vlan = {c.vlan_id: c for c in state.vpc.vlan_consistency}
    assert by_vlan[10].consistent is True
    assert by_vlan[30].consistent is False
    assert by_vlan[40].consistent is False
    assert by_vlan[40].suspended is True

    # VRRP summary table
    assert len(state.fhrp) == 1
    assert state.fhrp[0].protocol == "vrrp"
    assert state.fhrp[0].interface == "Vlan10"
    assert state.fhrp[0].group_id == 10
    assert state.fhrp[0].virtual_ip == "192.0.2.254"
    assert state.fhrp[0].state == "master"
    assert state.fhrp[0].priority == 120
    assert state.fhrp[0].vrf == "VRF_APP"

    # STP Bridge ID sys-id-ext
    assert state.stp is not None
    assert len(state.stp.port_states) == 2

    # Non-fact lines (authentication) excluded from interface evidence
    eth10_ev = [e.text for e in state.interfaces["Ethernet1/10"].evidence]
    assert not any("authentication-key" in t for t in eth10_ev)
    vlan10_ev = [e.text for e in state.interfaces["Vlan10"].evidence]
    assert not any("authentication" in t for t in vlan10_ev)


def test_audit_t9_5_valid_4_66_mib_mac_table_under_five_seconds() -> None:
    """AUDIT-T9-5 / T8(5): a valid 4.66 MiB show mac address-table (74,000 rows) parses in <= 5.0 s."""
    vendor = get_vendor("nxos")
    header = (
        "Legend:\n"
        "   VLAN     MAC Address      Type      age     Secure NTFY Ports\n"
        "---------+-----------------+--------+---------+------+----+------------------\n"
    )
    row = "*  110     0050.5680.{:04x}   dynamic  0         F      F    Eth1/1\n"
    mac_text = header + "".join(row.format(i % 65536) for i in range(74_000))
    assert len(mac_text.encode("utf-8")) <= MAX_DEVICE_OUTPUT

    inputs = StateInputs(
        hostname="n9k-mac-bench",
        platform="nxos",
        running_config="hostname n9k-mac-bench\n",
        show_outputs={
            "show mac address-table": ShowOutputInput(command="show mac address-table", text=mac_text),
        },
    )
    t0 = time.perf_counter()
    state = vendor.parse(inputs)
    elapsed = time.perf_counter() - t0
    assert elapsed <= 5.0, f"4.66 MiB MAC table parse took {elapsed:.2f}s (limit 5.0s)"
    assert len(state.mac_table) == 74_000
    assert state.parse_errors == []


def test_audit_t9_6_invalid_vcons_zero_vlan_and_row_errors_are_recorded() -> None:
    """AUDIT-T9-6: invalid VLAN 0-4095 row and invalid route/ARP rows record parse errors."""
    vendor = get_vendor("nxos")
    vcons_bad = (
        "Name                        Type  Local Value            Peer Value\n"
        "-------------               ----  ---------------------- -----------------------\n"
        "VLAN 0-4095                       Allowed VLANs on vPC          0-4095\n"
    )
    state = vendor.parse(
        StateInputs(
            hostname="n9k-bad",
            platform="nxos",
            running_config="hostname n9k-bad\n",
            show_outputs={
                "show vpc consistency-parameters vlans": ShowOutputInput(
                    command="show vpc consistency-parameters vlans",
                    text=vcons_bad,
                ),
            },
        )
    )
    assert state.parse_errors
    assert any(u.aspect == "vpc_vlan_consistency" for u in state.unknown_facts)


def test_audit_t9_8_arp_evidence_exact_ip_token() -> None:
    """AUDIT-T9-8: 192.0.2.1 ARP evidence quotes 192.0.2.1 row, not 192.0.2.10."""
    vendor = get_vendor("nxos")
    arp_text = (
        "IP ARP Table for all contexts\n"
        "Total number of entries: 2\n"
        "Address         Age       MAC Address     Interface       Physical Interface Flags\n"
        "192.0.2.10      00:01:00  0050.5680.0010  Vlan10          Ethernet1/1\n"
        "192.0.2.1       00:01:00  0050.5680.0001  Vlan10          Ethernet1/2\n"
    )
    state = vendor.parse(
        StateInputs(
            hostname="n9k-arp",
            platform="nxos",
            running_config="hostname n9k-arp\n",
            show_outputs={"show ip arp detail vrf all": ShowOutputInput(command="show ip arp detail vrf all", text=arp_text)},
        )
    )
    by_ip = {a.ip: a for a in state.arp_table}
    assert by_ip["192.0.2.1"].evidence[0].text.startswith("192.0.2.1 ")


def test_audit_t9_10_ip_brief_without_config_does_not_invent_slash32() -> None:
    """AUDIT-T9-10: show ip interface brief without config prefix length marks unknown instead of /32."""
    vendor = get_vendor("nxos")
    ip_brief = (
        'IP Interface Status for VRF "default"(1)\n'
        "Interface            IP Address      Interface Status\n"
        "Vlan10               192.0.2.1       protocol-up/link-up/admin-up\n"
    )
    state = vendor.parse(
        StateInputs(
            hostname="n9k-ip",
            platform="nxos",
            running_config="hostname n9k-ip\n",
            show_outputs={
                "show ip interface brief vrf all": ShowOutputInput(
                    command="show ip interface brief vrf all",
                    text=ip_brief,
                )
            },
        )
    )
    assert state.interfaces["Vlan10"].ip_addresses == []
    assert any(u.aspect == "interface:Vlan10" for u in state.unknown_facts)


def test_audit_t9_11_trunk_add_default_native_and_vpc_peerlink_without_config() -> None:
    """AUDIT-T9-11: allowed vlan add union, trunk default native 1, and peer-link without config."""
    vendor = get_vendor("nxos")
    cfg = textwrap.dedent(
        """\
        hostname n9k-t11
        interface Ethernet1/1
          switchport
          switchport mode trunk
          switchport trunk allowed vlan 10,20
          switchport trunk allowed vlan add 30,40
        """
    )
    vpc_out = textwrap.dedent(
        """\
        vPC domain id                     : 55
        Peer status                       : peer adjacency formed ok
        vPC keep-alive status             : peer is alive
        Configuration consistency status  : success
        Per-vlan consistency status       : success
        vPC role                          : primary

        vPC Peer-link status
        ---------------------------------------------------------------------
        id   Port   Status Active vlans
        --   ----   ------ -------------------------------------------------
        1    Po55   up     10,20,30,40
        """
    )
    state = vendor.parse(
        StateInputs(
            hostname="n9k-t11",
            platform="nxos",
            running_config=cfg,
            show_outputs={"show vpc": ShowOutputInput(command="show vpc", text=vpc_out)},
        )
    )
    eth1 = state.interfaces["Ethernet1/1"]
    assert eth1.native_vlan == 1
    assert eth1.allowed_vlans == VlanSet.parse("10,20,30,40")
    assert state.vpc is not None
    assert state.vpc.peer_link_port == "Port-channel55"
    assert state.vpc.peer_link_status == "up"
    assert state.vpc.peer_link_active_vlans == VlanSet.parse("10,20,30,40")


def test_audit_t9_14_sanitizer_midline_secrets_and_parse_refusal() -> None:
    """AUDIT-T9-14: verify_safe catches mid-line secrets and parse() refuses unmasked secrets."""
    sanitizer = Sanitizer()
    for line in (
        "  authentication md5 key-string S3cretKey99",
        "  authentication text S3cretText",
        "  ip ospf authentication-key S3cretKey99",
        "  ip ospf authentication-key 3 S3cretKey99",
    ):
        with pytest.raises(SanitizationRefusalError):
            sanitizer.verify_safe(line)

    vendor = get_vendor("nxos")
    dirty_cfg = "hostname n9k-dirty\ninterface Vlan10\n  hsrp 10\n    authentication md5 key-string S3cretKey99\n"
    with pytest.raises(SanitizationRefusalError):
        vendor.parse(StateInputs(hostname="n9k-dirty", platform="nxos", running_config=dirty_cfg))


def test_audit_t9_15_baseline_command_set_matches_db() -> None:
    """AUDIT-T9-15: NxosVendor.command_set('baseline') matches DB baseline command set."""
    vendor = get_vendor("nxos")
    assert vendor.command_set("baseline") == [
        "show version",
        "show inventory",
        "show interface status",
        "show ip interface brief",
        "show cdp neighbors",
        "show lldp neighbors",
        "show vlan brief",
        "show spanning-tree summary",
    ]


def test_audit_t9_17_per_protocol_fhrp_config_fallback() -> None:
    """AUDIT-T9-17: show hsrp all present without show vrrp keeps config VRRP groups."""
    vendor = get_vendor("nxos")
    cfg = textwrap.dedent(
        """\
        hostname n9k-fhrp
        interface Vlan10
          vrrp 10
            priority 110
            address 192.0.2.254
        """
    )
    hsrp_out = textwrap.dedent(
        """\
        Vlan20 - Group 20 (HSRP-V2) (IPv4)
          Local state is Active, priority 100 (Cfged 100)
          Virtual IP address is 198.51.100.1 (Cfged)
        """
    )
    state = vendor.parse(
        StateInputs(
            hostname="n9k-fhrp",
            platform="nxos",
            running_config=cfg,
            show_outputs={"show hsrp all": ShowOutputInput(command="show hsrp all", text=hsrp_out)},
        )
    )
    assert {(g.protocol, g.group_id, g.virtual_ip) for g in state.fhrp} == {
        ("hsrp", 20, "198.51.100.1"),
        ("vrrp", 10, "192.0.2.254"),
    }




def test_nxos_bad_values_and_record_overflow_never_raise() -> None:
    """AUDIT-T8-3 (same pattern in NX-OS): multi-line validation messages and more than
    100,000 unknown facts must end as unknown facts, never as an exception."""
    from gai.vendors.nxos.parse import parse_nxos_state

    overflow = parse_nxos_state(
        StateInputs(hostname="n9k-audit-01", platform="nxos", running_config="ip route x\n" * 100_001)
    )
    assert {u.aspect for u in overflow.unknown_facts} & {"routes", "netstate", "running_config"}
    assert len(overflow.unknown_facts) <= 100_000

    hsrp = (
        "Interface   Grp  Prio P State    Active addr      Standby addr     Group addr\n"
        "Vlan10      10   100    Init     unknown          unknown          unknown\n"
    )
    state = parse_nxos_state(
        StateInputs(
            hostname="n9k-audit-01",
            platform="nxos",
            running_config="feature hsrp\n",
            show_outputs={"show hsrp brief": ShowOutputInput(command="show hsrp brief", text=hsrp)},
        )
    )
    assert isinstance(state, NetState)
