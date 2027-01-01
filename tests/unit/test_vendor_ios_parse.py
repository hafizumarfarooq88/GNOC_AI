"""Unit and contract tests for Cisco IOS / IOS-XE vendor module and parsers (WP-22 T8)."""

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

from gai.drivers.ios import mask_ios_secrets
from gai.netstate.evidence import Evidence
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
from gai.vendors.ios.parse import parse_ios_state
from gai.vendors.ios.vendor import IosVendor

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
IOS_T1_ROOT = REPO_ROOT / "tests" / "fixtures" / "netstate" / "ios"
IOSXE_T1_ROOT = REPO_ROOT / "tests" / "fixtures" / "netstate" / "iosxe"
IOS_WP20_ROOT = REPO_ROOT / "tests" / "fixtures" / "ios"
GOLDEN_DIR = REPO_ROOT / "tests" / "fixtures" / "ios_t8" / "golden"

_BASE_SHOW_FILES: dict[str, str] = {
    "show version": "show_version.txt",
    "show vlan brief": "show_vlan_brief.txt",
    "show vtp status": "show_vtp_status.txt",
    "show interfaces trunk": "show_interfaces_trunk.txt",
    "show interfaces switchport": "show_interfaces_switchport.txt",
    "show etherchannel summary": "show_etherchannel_summary.txt",
    "show spanning-tree": "show_spanning-tree.txt",
    "show spanning-tree summary": "show_spanning-tree_summary.txt",
    "show cdp neighbors detail": "show_cdp_neighbors_detail.txt",
    "show lldp neighbors detail": "show_lldp_neighbors_detail.txt",
    "show mac address-table": "show_mac_address-table.txt",
    "show ip arp": "show_ip_arp.txt",
    "show ip interface brief": "show_ip_interface_brief.txt",
    "show interfaces status": "show_interfaces_status.txt",
    "show ip route": "show_ip_route.txt",
    "show ip route vrf *": "show_ip_route_vrf_star.txt",
    "show standby brief": "show_standby_brief.txt",
    "show vrrp brief": "show_vrrp_brief.txt",
}


def _load_t1_inputs(
    platform: str,
    state_name: str,
    device_name: str,
    *,
    with_ids: bool = False,
    overrides: dict[str, str] | None = None,
) -> StateInputs:
    root = IOS_T1_ROOT if platform == "ios" else IOSXE_T1_ROOT
    dev_dir = root / state_name / device_name
    cfg_text = (dev_dir / "show_running-config.txt").read_text(encoding="utf-8")
    collected_at = datetime.datetime(2027, 1, 1, 2, 0, tzinfo=datetime.UTC)
    shows: dict[str, ShowOutputInput] = {}

    cmd_map = dict(_BASE_SHOW_FILES)
    for extra_arp in sorted(dev_dir.glob("show_ip_arp_vrf_*.txt")):
        vrf_name = extra_arp.stem.removeprefix("show_ip_arp_vrf_")
        cmd_map[f"show ip arp vrf {vrf_name}"] = extra_arp.name

    for idx, (cmd, filename) in enumerate(cmd_map.items(), start=1):
        fpath = dev_dir / filename
        if overrides and cmd in overrides:
            text = overrides[cmd]
        elif fpath.is_file():
            text = fpath.read_text(encoding="utf-8")
        else:
            continue
        shows[cmd] = ShowOutputInput(
            command=cmd,
            text=text,
            show_output_id=idx if with_ids else None,
            collected_at=collected_at if with_ids else None,
        )
    return StateInputs(
        hostname=device_name,
        platform=platform,
        device_id=201 if with_ids else None,
        running_config=cfg_text,
        config_version_id=77 if with_ids else None,
        config_collected_at=collected_at if with_ids else None,
        show_outputs=shows,
    )


def test_ios_vendor_registration_and_contract_conformance() -> None:
    metas = list_vendor_metas()
    ios_metas = [m for m in metas if m.vendor_id == "ios"]
    assert len(ios_metas) == 1
    meta = ios_metas[0]
    assert isinstance(meta, VendorMeta)
    assert meta.platforms == frozenset({"ios", "iosxe"})
    assert meta.capabilities == frozenset({"parse", "l2_check", "route_check"})
    assert meta.item_kinds == frozenset()

    vendor = get_vendor("ios")
    assert get_vendor_for_platform("ios").vendor_id == "ios"
    assert get_vendor_for_platform("iosxe").vendor_id == "ios"

    l2_l3 = vendor.command_set("l2-l3-state")
    for required in (
        "show vlan brief",
        "show vtp status",
        "show interfaces trunk",
        "show interfaces switchport",
        "show etherchannel summary",
        "show spanning-tree",
        "show spanning-tree summary",
        "show cdp neighbors detail",
        "show lldp neighbors detail",
        "show mac address-table",
        "show ip arp",
        "show ip interface brief",
        "show interfaces status",
        "show ip route",
        "show ip route vrf *",
        "show standby brief",
        "show vrrp brief",
    ):
        assert required in l2_l3

    # T8(6): IOS has no all-VRF ARP form in l2-l3-state
    assert "show ip arp vrf *" not in l2_l3
    assert "show ip arp vrf all" not in l2_l3

    with pytest.raises(KeyError):
        vendor.command_set("nonexistent-command-set")

    contract_dir = str(REPO_ROOT / "tests" / "contract")
    if contract_dir not in sys.path:
        sys.path.insert(0, contract_dir)
    from test_vendor_contract import assert_vendor_conforms  # type: ignore[import-not-found]

    for plat, st_name, dev_name in (
        ("ios", "normal", "lab-sw1"),
        ("iosxe", "normal", "cat9300-acc-01"),
    ):
        inputs = _load_t1_inputs(plat, st_name, dev_name)
        state = assert_vendor_conforms(vendor, sample_inputs=inputs)
        assert state.device == dev_name
        reserved = vendor.reserved_vlans(state)
        for vid in (1, 1002, 1003, 1004, 1005):
            assert vid in reserved


def test_ios_meta_discovery_leaves_parsers_unloaded_in_subprocess() -> None:
    """Rule G-10: discovering built-in ios VendorMeta leaves parser libraries unloaded."""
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
        assert any(m.vendor_id == "ios" for m in metas), metas
        for forbidden in ("textfsm", "ntc_templates", "openpyxl", "defusedxml", "gai.vendors.ios.vendor"):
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
    ("platform", "state_name", "device_name"),
    [
        ("ios", "normal", "lab-sw1"),
        ("ios", "normal", "lab-rtr1"),
        ("ios", "port_channel", "lab-sw1"),
        ("ios", "port_channel", "lab-rtr1"),
        ("ios", "router_subif_gateway", "lab-rtr1"),
        ("ios", "static_route_missing", "lab-rtr1"),
        ("ios", "stp_blocked", "lab-sw1"),
        ("ios", "stp_priorities", "lab-sw1"),
        ("ios", "trunk_one_sided", "lab-sw1"),
        ("ios", "vlan_missing", "lab-sw1"),
        ("iosxe", "normal", "cat9300-acc-01"),
        ("iosxe", "vlan_missing", "cat9300-acc-01"),
        ("iosxe", "trunk_one_sided", "cat9300-acc-01"),
        ("iosxe", "port_channel", "cat9300-acc-01"),
        ("iosxe", "router_subif_gateway", "isr4431-gw-01"),
        ("iosxe", "static_route_missing", "isr4431-gw-01"),
    ],
)
def test_t8_1_all_t1_fixtures_parse_cleanly_and_secret_free(
    platform: str,
    state_name: str,
    device_name: str,
) -> None:
    """T8(1): Every T1 IOS and IOS-XE fixture parses with zero errors, deterministic sha256, and clean JSON."""
    vendor = get_vendor("ios")
    inputs = _load_t1_inputs(platform, state_name, device_name, with_ids=True)
    state = vendor.parse(inputs)

    assert isinstance(state, NetState)
    assert state.vendor_id == "ios"
    assert state.platform == platform
    assert state.device == device_name
    assert state.config_version_id == 77
    assert state.parse_errors == []
    if (platform, state_name) == ("iosxe", "static_route_missing"):
        # The configured VRF_APP static route is not in the RIB: kept from the config and
        # marked as not installed, never dropped (AUDIT-T8-11).
        assert [u.aspect for u in state.unknown_facts] == ["route:VRF_APP:198.51.100.0/24"]
    else:
        assert state.unknown_facts == []
    assert vendor.parse(inputs).state_sha256() == state.state_sha256()
    Sanitizer().verify_safe(json.dumps(state.model_dump(mode="json"), indent=2))


@pytest.mark.parametrize(
    ("platform", "state_name", "device_name", "golden_name"),
    [
        ("ios", "normal", "lab-sw1", "ios_normal_lab-sw1_expected_netstate.json"),
        ("ios", "stp_blocked", "lab-sw1", "ios_stp_blocked_lab-sw1_expected_netstate.json"),
        (
            "ios",
            "router_subif_gateway",
            "lab-rtr1",
            "ios_router_subif_gateway_lab-rtr1_expected_netstate.json",
        ),
        ("iosxe", "normal", "cat9300-acc-01", "iosxe_normal_cat9300-acc-01_expected_netstate.json"),
        (
            "iosxe",
            "router_subif_gateway",
            "isr4431-gw-01",
            "iosxe_router_subif_gateway_isr4431-gw-01_expected_netstate.json",
        ),
    ],
)
def test_t8_1_golden_netstate_exact_match(
    platform: str,
    state_name: str,
    device_name: str,
    golden_name: str,
) -> None:
    """T8(1): Exact golden NetState comparison for representative IOS & IOS-XE T1 fixtures."""
    vendor = get_vendor("ios")
    inputs = _load_t1_inputs(platform, state_name, device_name, with_ids=True)
    state = vendor.parse(inputs)
    expected_golden = json.loads((GOLDEN_DIR / golden_name).read_text(encoding="utf-8"))
    assert state.model_dump(mode="json") == expected_golden


def test_t8_1_wp20_ios_fixtures_parse_cleanly() -> None:
    """WP-20 masked fixtures (cat-core, cat9300-access, isr-router) parse cleanly."""
    vendor = get_vendor("ios")
    for dev, plat in (
        ("cat-core", "ios"),
        ("cat9300-access", "iosxe"),
        ("isr-router", "iosxe"),
    ):
        dev_dir = IOS_WP20_ROOT / dev
        cfg = mask_ios_secrets((dev_dir / "show_running-config.txt").read_text(encoding="utf-8"))
        ver = (dev_dir / "show_version.txt").read_text(encoding="utf-8")
        state = vendor.parse(
            StateInputs(
                hostname=dev,
                platform=plat,
                running_config=cfg,
                show_outputs={"show version": ShowOutputInput(command="show version", text=ver)},
            )
        )
        assert state.os_version
        assert state.parse_errors == []
        Sanitizer().verify_safe(json.dumps(state.model_dump(mode="json"), indent=2))


def test_t8_2_every_fact_carries_evidence_with_line_number_and_sha256() -> None:
    """T8(2): Every parsed fact has Evidence with line_no >= 1 and exact source sha256."""
    vendor = get_vendor("ios")

    def _assert_ev(evs: list[Evidence], expected_shas: dict[str | None, str], label: str) -> None:
        assert evs, f"{label} missing evidence"
        for ev in evs:
            assert ev.line_no is not None and ev.line_no >= 1, f"{label} missing line_no"
            assert ev.text.strip(), f"{label} empty evidence text"
            assert ev.sha256 == expected_shas[ev.command], f"{label} sha256 mismatch for {ev.command!r}"
            if ev.command is None:
                assert ev.source_kind == "config_version"
                assert ev.config_version_id == 77
            else:
                assert ev.source_kind == "show_output"
                assert ev.show_output_id is not None

    for plat, st_name, dev_name in (
        ("ios", "normal", "lab-sw1"),
        ("ios", "router_subif_gateway", "lab-rtr1"),
    ):
        inputs = _load_t1_inputs(plat, st_name, dev_name, with_ids=True)
        state = vendor.parse(inputs)
        expected_shas: dict[str | None, str] = {None: inputs.config_sha256 or ""}
        for cmd, show in inputs.show_outputs.items():
            expected_shas[cmd] = show.sha256 or ""

        for vid, v in state.vlans.items():
            _assert_ev(v.evidence, expected_shas, f"vlan {vid}")
        if state.vtp is not None:
            _assert_ev(state.vtp.evidence, expected_shas, "vtp")
        for name, iface in state.interfaces.items():
            _assert_ev(iface.evidence, expected_shas, f"interface {name}")
        for name, pc in state.port_channels.items():
            _assert_ev(pc.evidence, expected_shas, f"port-channel {name}")
        if state.stp is not None:
            _assert_ev(state.stp.evidence, expected_shas, "stp")
            for sp in state.stp.port_states:
                _assert_ev(sp.evidence, expected_shas, f"stp port {sp.port}")
        for fg in state.fhrp:
            _assert_ev(fg.evidence, expected_shas, f"fhrp {fg.group_id}")
        for nb in state.neighbors:
            _assert_ev(nb.evidence, expected_shas, f"neighbor {nb.protocol}")
        for mac in state.mac_table:
            _assert_ev(mac.evidence, expected_shas, f"mac {mac.mac}")
        for arp in state.arp_table:
            _assert_ev(arp.evidence, expected_shas, f"arp {arp.ip}")
        for rt in state.routes:
            _assert_ev(rt.evidence, expected_shas, f"route {rt.prefix}")


def test_t8_2_evidence_quotes_its_own_row_not_wrapped_neighbor() -> None:
    """Evidence for VLAN 10 quotes VLAN 10's row, never VLAN 1's wrapped port list."""
    vendor = get_vendor("ios")
    vlan_out = textwrap.dedent(
        """\
        VLAN Name                             Status    Ports
        ---- -------------------------------- --------- -------------------------------
        1    default                          active    Et0/1, Et0/2, Et0/3, Et0/4
                                                        Et1/10, Et1/11
        10   APP                              active    Et0/5
        """
    )
    arp_out = textwrap.dedent(
        """\
        Protocol  Address          Age (min)  Hardware Addr   Type   Interface
        Internet  192.0.2.10               1   0050.5600.0010  ARPA   Vlan10
        Internet  192.0.2.1                2   0050.5600.0001  ARPA   Vlan10
        """
    )
    state = vendor.parse(
        StateInputs(
            hostname="sw-ev",
            platform="ios",
            show_outputs={
                "show vlan brief": ShowOutputInput(command="show vlan brief", text=vlan_out),
                "show ip arp": ShowOutputInput(command="show ip arp", text=arp_out),
            },
        )
    )
    assert state.vlans[10].evidence[0].text.startswith("10 ")
    by_ip = {a.ip: a for a in state.arp_table}
    assert by_ip["192.0.2.1"].evidence[0].line_no == 3
    assert "192.0.2.1 " in by_ip["192.0.2.1"].evidence[0].text


@pytest.mark.parametrize(
    ("command", "expected_aspect"),
    [
        ("show interfaces trunk", "trunk"),
        ("show vlan brief", "vlans"),
        ("show vtp status", "vtp"),
        ("show interfaces switchport", "switchport"),
        ("show etherchannel summary", "port_channels"),
        ("show spanning-tree", "stp"),
        ("show spanning-tree summary", "stp"),
        ("show ip route", "routes"),
        ("show ip route vrf *", "routes"),
        ("show standby brief", "fhrp"),
        ("show vrrp brief", "fhrp"),
        ("show mac address-table", "mac_table"),
        ("show ip arp", "arp_table"),
        ("show cdp neighbors detail", "neighbors"),
        ("show interfaces status", "interfaces_status"),
        ("show ip interface brief", "ip_interfaces"),
    ],
)
def test_t8_3_corrupted_output_marks_only_dependent_facts_unknown_and_increments_counter(
    command: str,
    expected_aspect: str,
) -> None:
    """T8(3): A corrupted show output marks only dependent facts unknown and increments counter."""
    vendor = get_vendor("ios")
    before_count = get_parse_failure_count("ios", command)

    inputs = _load_t1_inputs(
        "ios",
        "normal",
        "lab-sw1",
        overrides={command: "CORRUPTED_UNPARSEABLE_LINE !!! @@@ ###\nGARBAGE DATA 12345\n"},
    )
    state = vendor.parse(inputs)

    after_count = get_parse_failure_count("ios", command)
    assert after_count == before_count + 1.0
    assert any(err.command == command for err in state.parse_errors)
    assert any(uf.aspect == expected_aspect for uf in state.unknown_facts)

    # Healthy facts from running-config and other show outputs remain intact.
    assert state.interfaces["Ethernet0/3"].switchport_mode == "trunk"
    if command != "show vlan brief":
        assert 110 in state.vlans
    if command not in ("show ip route", "show ip route vrf *"):
        assert len(state.routes) >= 1


@pytest.mark.parametrize(
    "command",
    [
        "show version",
        "show vlan brief",
        "show vtp status",
        "show interfaces trunk",
        "show interfaces switchport",
        "show etherchannel summary",
        "show spanning-tree",
        "show spanning-tree summary",
        "show cdp neighbors detail",
        "show lldp neighbors detail",
        "show mac address-table",
        "show ip arp",
        "show ip arp vrf VRF_APP",
        "show ip interface brief",
        "show interfaces status",
        "show ip route",
        "show ip route vrf *",
    ],
)
def test_t8_3_zero_byte_output_is_unknown_for_non_hsrp_vrrp_commands(command: str) -> None:
    """Zero-byte output marks unknown except commands IOS legitimately answers with nothing."""
    vendor = get_vendor("ios")
    state = vendor.parse(
        StateInputs(
            hostname="sw-empty",
            platform="ios",
            show_outputs={command: ShowOutputInput(command=command, text="")},
        )
    )
    aspects = {u.aspect for u in state.unknown_facts if u.aspect != "running_config"}
    assert aspects, f"empty {command!r} produced no unknown fact"
    assert any(e.command == command for e in state.parse_errors)


def test_t8_3_empty_standby_vrrp_and_empty_rib_never_replaces_config_routes() -> None:
    """Zero-byte standby/vrrp is valid; empty route table never replaces config routes."""
    vendor = get_vendor("ios")
    cfg = textwrap.dedent(
        """\
        hostname rtr-empty-rib.example.com
        ip route 198.51.100.0 255.255.255.0 192.0.2.1
        """
    )
    state = vendor.parse(
        StateInputs(
            hostname="rtr-empty-rib",
            platform="ios",
            running_config=cfg,
            show_outputs={
                "show standby brief": ShowOutputInput(command="show standby brief", text=""),
                "show vrrp brief": ShowOutputInput(command="show vrrp brief", text=""),
                "show ip route": ShowOutputInput(command="show ip route", text=""),
            },
        )
    )
    assert any(r.prefix == "198.51.100.0/24" for r in state.routes)
    assert any(u.aspect == "routes" for u in state.unknown_facts)
    assert not any(u.aspect == "fhrp" for u in state.unknown_facts)


@pytest.mark.bench
def test_t8_4_50k_line_config_parses_within_two_seconds() -> None:
    """T8(4): A 50,000-line IOS running-config parses in <= 2.0 s."""
    vendor = get_vendor("ios")
    lines: list[str] = [
        "hostname cat-bench.example.com",
        "vtp mode transparent",
    ]
    for vid in range(10, 510):
        lines.append(f"vlan {vid}")
        lines.append(f" name VLAN_{vid}")
    for mod in range(1, 36):
        for port in range(1, 161):
            lines.extend(
                [
                    f"interface GigabitEthernet{mod}/0/{port}",
                    f" description server-{mod}-{port}",
                    " switchport trunk encapsulation dot1q",
                    " switchport trunk native vlan 99",
                    " switchport trunk allowed vlan 10,20,99,110",
                    " switchport mode trunk",
                    " spanning-tree portfast",
                    " no shutdown",
                    "!",
                ]
            )
    cfg = "\n".join(lines) + "\n"
    assert len(lines) >= 50_000

    inputs = StateInputs(hostname="cat-bench", platform="iosxe", running_config=cfg)
    t0 = time.monotonic()
    state = vendor.parse(inputs)
    elapsed = time.monotonic() - t0

    assert elapsed <= 2.0, f"50k-line parse took {elapsed:.2f}s (limit 2.0s)"
    assert len(state.interfaces) == 35 * 160
    assert len(state.vlans) == 500


def test_t8_4_hostile_config_shapes_are_bounded() -> None:
    """Repeated vlan ranges, huge vlan blocks, huge allowed-vlan add chains, and 100k routes stay bounded."""
    vendor = get_vendor("ios")

    for cfg, limit in (
        ("vlan 1-4094\n" * 800, 2.0),
        ("vlan 10\n" + " name A\n" * 60_000, 2.0),
        (
            "interface GigabitEthernet1/0/1\n switchport mode trunk\n"
            + " switchport trunk allowed vlan add 1-4094\n" * 120_000,
            5.0,
        ),
        (
            "".join(
                f"ip route 10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255} 255.255.255.255 192.0.2.1\n"
                for i in range(105_536)
            ),
            5.0,
        ),
    ):
        t0 = time.monotonic()
        state = vendor.parse(StateInputs(hostname="sw-hostile-cfg", platform="ios", running_config=cfg))
        elapsed = time.monotonic() - t0
        assert elapsed <= limit, f"Hostile config took {elapsed:.2f}s (limit {limit:.1f}s)"
        assert isinstance(state, NetState)


@pytest.mark.parametrize("mode", ["single_line", "multi_line", "huge_trunk", "huge_stp", "huge_mac"])
def test_t8_5_five_megabyte_hostile_output_finishes_within_five_seconds(mode: str) -> None:
    """T8(5): 5 MB hostile outputs finish in <= 5.0 s without crashing."""
    vendor = get_vendor("ios")
    if mode == "single_line":
        shows = {
            "show interfaces trunk": ShowOutputInput(
                command="show interfaces trunk", text="A" * MAX_DEVICE_OUTPUT
            )
        }
    elif mode == "multi_line":
        chunk = "CORRUPT_HEADER_GARBAGE 12345 !@#$%^&*() \n"
        text = (chunk * ((MAX_DEVICE_OUTPUT // len(chunk)) + 1))[:MAX_DEVICE_OUTPUT]
        shows = {
            "show interfaces trunk": ShowOutputInput(command="show interfaces trunk", text=text),
            "show spanning-tree": ShowOutputInput(command="show spanning-tree", text=text),
        }
    elif mode == "huge_trunk":
        header = "Port        Vlans allowed on trunk\n"
        row = "Gi1/0/1     1-4094\n"
        count = (MAX_DEVICE_OUTPUT - len(header) - 16) // len(row)
        shows = {
            "show interfaces trunk": ShowOutputInput(
                command="show interfaces trunk", text=header + row * count
            )
        }
    elif mode == "huge_stp":
        header = (
            "VLAN0001\n  Spanning tree enabled protocol ieee\n"
            "  Root ID    Priority    4097\n             Address     aabb.cc00.0200\n"
            "Interface           Role Sts Cost      Prio.Nbr Type\n"
            "------------------- ---- --- --------- -------- --------------------------------\n"
        )
        row = "Gi1/0/1             Desg FWD 4         128.1    P2p Edge\n"
        count = (MAX_DEVICE_OUTPUT - len(header) - 16) // len(row)
        shows = {
            "show spanning-tree": ShowOutputInput(command="show spanning-tree", text=header + row * count)
        }
    else:  # huge_mac (~4.8 MB, 74k rows)
        header = (
            "          Mac Address Table\n"
            "-------------------------------------------\n\n"
            "Vlan    Mac Address       Type        Ports\n"
            "----    -----------       --------    -----\n"
        )
        rows = "".join(
            f"  10    0050.5600.{i & 0xFFFF:04x}    DYNAMIC     Gi1/0/{(i % 48) + 1}\n" for i in range(74_000)
        )
        assert len(header + rows) <= MAX_DEVICE_OUTPUT
        shows = {
            "show mac address-table": ShowOutputInput(command="show mac address-table", text=header + rows)
        }

    t0 = time.monotonic()
    state = vendor.parse(
        StateInputs(hostname="sw-5mb", platform="ios", running_config="hostname sw-5mb\n", show_outputs=shows)
    )
    elapsed = time.monotonic() - t0
    assert elapsed <= 5.0, f"5 MB {mode} took {elapsed:.2f}s (limit 5.0s)"
    assert isinstance(state, NetState)


def test_t8_5_huge_arp_table_is_capped_not_crash() -> None:
    """101,000 ARP rows (< 5 MiB) do not raise ValidationError; aspect is marked unknown."""
    vendor = get_vendor("ios")
    header = "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n"
    rows = "".join(
        f"Internet 10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255} 1 0050.5600.{i & 0xFFFF:04x} ARPA Vl10\n"
        for i in range(101_000)
    )
    text = header + rows
    assert len(text) <= MAX_DEVICE_OUTPUT

    t0 = time.monotonic()
    state = vendor.parse(
        StateInputs(
            hostname="sw-big-arp",
            platform="ios",
            show_outputs={"show ip arp": ShowOutputInput(command="show ip arp", text=text)},
        )
    )
    assert time.monotonic() - t0 <= 5.0
    assert len(state.arp_table) <= 100_000
    assert any(u.aspect == "arp_table" for u in state.unknown_facts)


def test_t8_6_ios_arp_per_vrf_refresh_rule() -> None:
    """T8(6): IOS ARP uses per-VRF 'show ip arp vrf <name>' (no 'vrf *' or 'vrf all')."""
    vendor = get_vendor("ios")
    assert isinstance(vendor, IosVendor)
    assert vendor.arp_commands_for_vrfs([]) == ["show ip arp"]
    assert vendor.arp_commands_for_vrfs(["VRF_MGMT", "VRF_APP", "VRF_APP", "default"]) == [
        "show ip arp",
        "show ip arp vrf VRF_APP",
        "show ip arp vrf VRF_MGMT",
    ]
    with pytest.raises(ValueError):
        vendor.arp_commands_for_vrfs(["BAD VRF;reload"])

    inputs = _load_t1_inputs("ios", "normal", "lab-rtr1", with_ids=True)
    state = vendor.parse(inputs)
    assert state.parse_errors == []
    by_vrf_ip = {(a.vrf, a.ip): a for a in state.arp_table}
    assert by_vrf_ip[(None, "10.223.0.1")].interface == "Ethernet0/0"
    assert by_vrf_ip[("VRF_APP", "10.172.110.1")].interface == "Ethernet0/3.110"
    assert by_vrf_ip[("VRF_APP", "10.172.110.2")].state == "incomplete"
    assert by_vrf_ip[("VRF_MGMT", "10.172.120.1")].interface == "Ethernet0/3.120"


def test_t8_7_router_on_a_stick_subinterfaces_parse_as_gateway_candidates() -> None:
    """T8(7): T1 IOS & IOS-XE router-on-a-stick fixtures yield 802.1Q sub-interfaces with VLAN, VRF, IP, state."""
    vendor = get_vendor("ios")

    ios_state = vendor.parse(_load_t1_inputs("ios", "router_subif_gateway", "lab-rtr1", with_ids=True))
    sub110 = ios_state.interfaces["Ethernet0/3.110"]
    assert sub110.switchport_mode == "routed"
    assert sub110.encapsulation_vlan == 110
    assert sub110.vrf == "VRF_APP"
    assert sub110.ip_addresses == [InterfaceAddress(address="10.120.110.1/24")]
    assert sub110.admin_up is True and sub110.oper_up is True and sub110.status == "up"

    sub120 = ios_state.interfaces["Ethernet0/3.120"]
    assert sub120.encapsulation_vlan == 120
    assert sub120.vrf == "VRF_MGMT"
    assert sub120.ip_addresses == [InterfaceAddress(address="10.120.120.1/24")]
    assert sub120.status == "up"

    ios_hsrp = {(g.interface, g.group_id): g for g in ios_state.fhrp}
    assert ios_hsrp[("Ethernet0/3.110", 110)].vrf == "VRF_APP"
    assert ios_hsrp[("Ethernet0/3.110", 110)].state == "standby"

    iosxe_state = vendor.parse(
        _load_t1_inputs("iosxe", "router_subif_gateway", "isr4431-gw-01", with_ids=True)
    )
    xe_sub = iosxe_state.interfaces["GigabitEthernet0/0/1.110"]
    assert xe_sub.switchport_mode == "routed"
    assert xe_sub.encapsulation_vlan == 110
    assert xe_sub.vrf == "VRF_APP"
    assert xe_sub.ip_addresses == [InterfaceAddress(address="10.244.110.2/24")]
    assert xe_sub.status in ("up", "unknown")


@pytest.mark.parametrize(
    ("line", "vrf", "prefix", "nh", "iface", "dist", "tag"),
    [
        (
            "ip route 198.51.100.0 255.255.255.0 192.0.2.1",
            None,
            "198.51.100.0/24",
            "192.0.2.1",
            None,
            None,
            None,
        ),
        (
            "ip route vrf VRF_APP 198.51.100.0 255.255.255.0 192.0.2.1 250 tag 100 name TO-APP permanent track 10",
            "VRF_APP",
            "198.51.100.0/24",
            "192.0.2.1",
            None,
            250,
            100,
        ),
        (
            "ip route 203.0.113.0 255.255.255.0 GigabitEthernet0/1 192.0.2.5 200",
            None,
            "203.0.113.0/24",
            "192.0.2.5",
            "GigabitEthernet0/1",
            200,
            None,
        ),
        (
            "ip route 203.0.113.128 255.255.255.128 Null0",
            None,
            "203.0.113.128/25",
            None,
            "Null0",
            None,
            None,
        ),
    ],
)
def test_ios_static_route_valid_forms(
    line: str,
    vrf: str | None,
    prefix: str,
    nh: str | None,
    iface: str | None,
    dist: int | None,
    tag: int | None,
) -> None:
    """Every valid IOS static route form parses accurately."""
    vendor = get_vendor("ios")
    state = vendor.parse(
        StateInputs(hostname="rtr-rt", platform="ios", running_config=f"hostname rtr-rt\n{line}\n")
    )
    assert state.parse_errors == []
    assert len(state.routes) == 1
    r = state.routes[0]
    assert (r.vrf, r.prefix, r.next_hop, r.interface, r.distance, r.tag) == (
        vrf,
        prefix,
        nh,
        iface,
        dist,
        tag,
    )


@pytest.mark.parametrize(
    "line",
    [
        "ip route vrf VRF_APP 198.51.100.0 255.255.255.0 192.0.2.1 global",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.1 vrf BLUE",
        "ip route 198.51.100.0 255.255.0.255 192.0.2.1",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.1 0",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.1 256",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.1 tag 4294967296",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.1 tag",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.1 name",
        "ip route 198.51.100.0 255.255.255.0 2001:db8::1",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.1 bogus_kw",
    ],
)
def test_ios_static_route_unmodelled_or_invalid_forms_go_to_unknown(line: str) -> None:
    """Next-hop in another VRF and invalid route options go to unknown_facts, never dropped silently."""
    vendor = get_vendor("ios")
    state = vendor.parse(
        StateInputs(hostname="rtr-bad-rt", platform="ios", running_config=f"hostname rtr-bad-rt\n{line}\n")
    )
    assert state.routes == []
    assert any(u.aspect == "routes" for u in state.unknown_facts)
    assert state.parse_errors


def test_ios_masked_secrets_accepted_and_unmasked_refused() -> None:
    """Masked secrets parse cleanly; unmasked secrets are refused; auth lines never enter evidence."""
    vendor = get_vendor("ios")
    raw_cfg = textwrap.dedent(
        """\
        hostname sw-sec.example.com
        ntp authentication-key 42 md5 PlainNtpKey 7
        vlan 10
         name APP_10
        interface GigabitEthernet0/1
         description uplink to app server
         ip address 192.0.2.1 255.255.255.0
         standby 110 ip 192.0.2.254
         standby 110 authentication text PlainHsrpSecret
         standby 110 authentication md5 key-string PlainMd5Key
         ip ospf authentication-key PlainOspfKey
        """
    )
    masked_cfg = mask_ios_secrets(raw_cfg)
    state = vendor.parse(StateInputs(hostname="sw-sec", platform="ios", running_config=masked_cfg))
    assert 10 in state.vlans
    iface = state.interfaces["GigabitEthernet0/1"]
    assert all("authentication" not in ev.text for ev in iface.evidence)
    Sanitizer().verify_safe(json.dumps(state.model_dump(mode="json"), indent=2))

    # Also verify description containing 'authentication text ...' in masked config is accepted by parse()
    desc_cfg = mask_ios_secrets(
        "hostname sw-sec.example.com\ninterface GigabitEthernet0/1\n"
        " description authentication text is deprecated here\n"
    )
    desc_state = vendor.parse(StateInputs(hostname="sw-sec", platform="ios", running_config=desc_cfg))
    assert desc_state.interfaces["GigabitEthernet0/1"].description == "authentication text is deprecated here"

    with pytest.raises(SanitizationRefusalError):
        vendor.parse(StateInputs(hostname="sw-sec", platform="ios", running_config=raw_cfg))


def test_ios_unparsable_allowed_vlan_does_not_keep_stale_set_and_global_lines_clean() -> None:
    """Unparsable allowed-vlan line clears stale set; valid global lines are not failures."""
    vendor = get_vendor("ios")
    cfg = textwrap.dedent(
        """\
        hostname sw-edge.example.com
        vlan internal allocation policy ascending
        vlan dot1q tag native
        spanning-tree mode rapid-pvst
        spanning-tree vlan 10,20 priority 4096
        vlan 10
         name APP_10
        interface GigabitEthernet0/1
         switchport trunk encapsulation dot1q
         switchport mode trunk
         switchport trunk allowed vlan 10,20
         switchport trunk allowed vlan remove bogus
        interface GigabitEthernet0/2
         switchport trunk encapsulation dot1q
         switchport mode trunk
         switchport trunk allowed vlan 10,20
         switchport trunk allowed vlan add 30,40
        router bgp 65000
         address-family ipv4 vrf VRF_APP
          redistribute static route-map RM_STATIC
         exit-address-family
        """
    )
    state = vendor.parse(StateInputs(hostname="sw-edge", platform="ios", running_config=cfg))
    assert any(u.aspect == "interface:GigabitEthernet0/1" for u in state.unknown_facts)
    assert state.interfaces["GigabitEthernet0/1"].allowed_vlans is None
    assert state.interfaces["GigabitEthernet0/2"].allowed_vlans == VlanSet.parse("10,20,30,40")
    assert len(state.redistributions) == 1
    assert state.redistributions[0].vrf == "VRF_APP"
    assert state.redistributions[0].route_map == "RM_STATIC"


def test_t8_live_stp_blocked_and_priorities_fixtures() -> None:
    """AUDIT-T8-22 / T8-13: the live blocked port and the configured per-VLAN priorities."""
    vendor = get_vendor("ios")
    blocked = vendor.parse(_load_t1_inputs("ios", "stp_blocked", "lab-sw1"))
    assert blocked.stp is not None
    by_key = {(p.vlan, p.port): p for p in blocked.stp.port_states}
    assert by_key[(1, "Ethernet0/3")].state == "blocking"  # BKN*100 ... *ROOT_Inc
    assert by_key[(1, "Ethernet0/0")].state == "forwarding"
    assert blocked.stp.priorities[1] == 61440  # this bridge's configured priority, not the root's
    assert blocked.interfaces["Ethernet0/3"].active_vlans is not None
    assert blocked.interfaces["Ethernet0/3"].active_vlans.to_list() == []

    prios = vendor.parse(_load_t1_inputs("ios", "stp_priorities", "lab-sw1"))
    assert prios.stp is not None
    assert (prios.stp.priorities[110], prios.stp.priorities[120], prios.stp.priorities[1]) == (
        8192,
        16384,
        4096,
    )
    et13 = prios.interfaces["Ethernet1/3"]
    assert (et13.portfast, et13.bpduguard, et13.access_vlan) == (True, True, 110)


# --- Regression tests for agy's independent review of fix round 1 (AGY-T8-1..11) -------------


def _p(cfg: str | None = None, shows: dict[str, str] | None = None, platform: str = "ios") -> NetState:
    return parse_ios_state(
        StateInputs(
            hostname="sw-review-01",
            platform=platform,
            running_config=cfg,
            show_outputs={c: ShowOutputInput(command=c, text=t) for c, t in (shows or {}).items()},
        )
    )


def test_agy_t8_1_indented_bang_does_not_close_the_section() -> None:
    bgp = _p(
        "ip vrf VRF_APP\n!\nrouter bgp 65000\n bgp log-neighbor-changes\n !\n"
        " address-family ipv4 vrf VRF_APP\n  redistribute static route-map RM_APP\n exit-address-family\n!\n"
    )
    assert [(r.vrf, r.target_protocol, r.route_map) for r in bgp.redistributions] == [
        ("VRF_APP", "bgp", "RM_APP")
    ]
    evc = _p(
        "interface GigabitEthernet0/0/2\n service instance 10 ethernet\n  encapsulation dot1q 10\n !\n"
        " description after-evc\n standby 10 ip 192.0.2.1\n!\n",
        platform="iosxe",
    )
    gi = evc.interfaces["GigabitEthernet0/0/2"]
    assert gi.description == "after-evc" and gi.encapsulation_vlan is None
    assert [(g.protocol, g.group_id) for g in evc.fhrp] == [("hsrp", 10)]


def test_agy_t8_2_banner_delimiters() -> None:
    inline = _p(
        "banner motd @\nAuthorized users only @\nip route 203.0.113.0 255.255.255.0 192.0.2.99\n"
        "interface Gi0/1\n ip address 192.0.2.1 255.255.255.0\n!\n"
    )
    assert [r.prefix for r in inline.routes] == ["203.0.113.0/24"]
    assert "GigabitEthernet0/1" in inline.interfaces
    timeout = _p("banner prompt-timeout 15\ninterface Gi0/1\n ip address 192.0.2.1 255.255.255.0\n!\n")
    assert "GigabitEthernet0/1" in timeout.interfaces


def test_agy_t8_3_4_oversized_text_never_raises() -> None:
    long = "A" * 1100
    state = _p(f"version {long}\n")
    assert state.os_version is None and "os_version" in {u.aspect for u in state.unknown_facts}
    vtp = _p(
        None,
        {
            "show vtp status": f"VTP Version capable             : 1 to 3\nVTP Domain Name                 : {long}\n"
            "VTP Operating Mode              : Transparent\n"
        },
    )
    assert isinstance(vtp, NetState)
    status = _p(
        "interface GigabitEthernet1/0/1\n switchport mode access\n!\n",
        {
            "show interfaces status": "\nPort      Name               Status       Vlan       Duplex  Speed Type\n"
            f"Gi1/0/1   {'X' * 1100} connected    10         a-full a-1000 10/100/1000BaseTX\n"
        },
    )
    assert isinstance(status, NetState)
    assert status.interfaces["GigabitEthernet1/0/1"].description is None


def test_agy_t8_5_mst_instance_vlan_list_with_spaces() -> None:
    cfg = (
        "spanning-tree mode mst\nspanning-tree mst configuration\n instance 1 vlan 10, 20\n!\n"
        "vlan 10\n!\nvlan 20\n!\nvlan 30\n!\n"
    )
    mst = (
        "\nMST0\n  Spanning tree enabled protocol mstp\n  Root ID    Priority    32768\n"
        "             Address     0011.2233.4455\n             This bridge is the root\n\n"
        "Interface           Role Sts Cost      Prio.Nbr Type\n"
        "------------------- ---- --- --------- -------- --------------------------------\n"
        "Gi1/0/1             Desg FWD 20000     128.1    P2p\n\n"
        "MST1\n  Spanning tree enabled protocol mstp\n  Root ID    Priority    24577\n"
        "             Address     0011.2233.4400\n             Cost        20000\n"
        "             Port        1 (GigabitEthernet1/0/1)\n\n"
        "Interface           Role Sts Cost      Prio.Nbr Type\n"
        "------------------- ---- --- --------- -------- --------------------------------\n"
        "Gi1/0/1             Root FWD 20000     128.1    P2p\n"
    )
    state = _p(cfg, {"show spanning-tree": mst})
    assert state.stp is not None
    assert state.stp.root_bridges[10] == "0011.2233.4400"
    assert state.stp.root_bridges[20] == "0011.2233.4400"
    assert state.stp.root_bridges[30] == "0011.2233.4455"
    assert "stp" not in {u.aspect for u in state.unknown_facts}


def test_agy_t8_6_mac_port_list_is_not_truncated() -> None:
    text = (
        "Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n"
        "  10    0100.5e00.0001    STATIC      Gi1/0/1, Gi1/0/2\n"
    )
    state = _p(None, {"show mac address-table": text})
    assert state.mac_table == [] and "mac_table" in {u.aspect for u in state.unknown_facts}


def test_agy_t8_7_channelized_serial_and_cellular_names() -> None:
    from gai.netstate.ifnames import normalize_interface_name

    assert normalize_interface_name("Serial0/0/0:0") == "Serial0/0/0:0"
    assert normalize_interface_name("Cellular0/1/0") == "Cellular0/1/0"


def test_agy_t8_8_fhrp_headers_and_wrapped_rows() -> None:
    hsrp = (
        "Load for five secs: 1%/0%; one minute: 1%; five minutes: 1%\n"
        "Time source is NTP, 10:00:00.000 UTC Fri Jan 1 2027\n\n"
        "                     P indicates configured to preempt.\n                     |\n"
        "Interface   Grp  Pri P State   Active          Standby         Virtual IP\n"
        "Vl10        10   110 P Active  local           192.0.2.3       192.0.2.1\n"
    )
    s_hsrp = _p(None, {"show standby brief": hsrp})
    assert [(g.group_id, g.virtual_ip) for g in s_hsrp.fhrp] == [(10, "192.0.2.1")]
    vrrp = (
        "Interface          Grp  A-F Pri  Time Own Pre State   Master addr/Group addr\n"
        "Gi0/0/1.1100\n                     1 IPv4 120  3531  N   Y  MASTER  192.0.2.2(local) 192.0.2.1\n"
    )
    s_vrrp = _p(None, {"show vrrp brief": vrrp}, platform="iosxe")
    assert [(g.interface, g.group_id, g.virtual_ip) for g in s_vrrp.fhrp] == [
        ("GigabitEthernet0/0/1.1100", 1, "192.0.2.1")
    ]
    orphan = hsrp.replace("Vl10        10", "Gi0/0/1.1100\nGi0/0/1.1200\n            10")
    assert "fhrp" in {u.aspect for u in _p(None, {"show standby brief": orphan}).unknown_facts}


def test_agy_t8_9_mst_ext_cost_and_rem_hops() -> None:
    mst = (
        "\nMST0\n  Spanning tree enabled protocol mstp\n  Root ID    Priority    24576\n"
        "             Address     0011.2233.4400\n             Cost        0\n"
        "             Port        1 (GigabitEthernet1/0/1)\n"
        "             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec\n\n"
        "  Bridge ID  Priority    32768  (priority 32768 sys-id-ext 0)\n"
        "             Address     0011.2233.4455\n             Ext Cost    20000\n             Rem Hops    19\n\n"
        "Interface           Role Sts Cost      Prio.Nbr Type\n"
        "------------------- ---- --- --------- -------- --------------------------------\n"
        "Gi1/0/1             Root FWD 20000     128.1    P2p\n"
    )
    state = _p("spanning-tree mode mst\n", {"show spanning-tree": mst})
    assert "stp" not in {u.aspect for u in state.unknown_facts}


def test_agy_t8_10_empty_vrf_table_notice() -> None:
    rib = (
        "Routing Table: VRF_EMPTY\n% Routing Table VRF_EMPTY is empty\n"
        "Routing Table: VRF_A\nC        192.0.2.0/24 is directly connected, GigabitEthernet0/0\n"
    )
    state = _p(None, {"show ip route vrf *": rib})
    assert [(r.vrf, r.prefix) for r in state.routes] == [("VRF_A", "192.0.2.0/24")]
    assert "routes" not in {u.aspect for u in state.unknown_facts}


def test_agy_t8_11_missing_per_vrf_arp_is_unknown() -> None:
    cfg = "ip vrf VRF_APP\n!\ninterface Gi0/1\n ip vrf forwarding VRF_APP\n ip address 192.0.2.1 255.255.255.0\n!\n"
    arp = "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n"
    state = _p(cfg, {"show ip arp": arp})
    assert any(
        u.aspect == "arp_table" and u.command == "show ip arp vrf VRF_APP" for u in state.unknown_facts
    )
