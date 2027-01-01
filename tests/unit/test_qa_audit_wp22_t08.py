"""QA audit tests for WP-22 T8 (IOS / IOS-XE vendor parsers, PR #104).

Each test asserts the fixed behaviour of one audit finding and is marked
``xfail(strict=True)`` until that finding is fixed. Remove the marker in the same commit as the
fix (strict-xfail merge rule). All addresses are RFC 5737 or RFC 1918; all device names are
synthetic.
"""

from __future__ import annotations

import pathlib
import time

import pytest

from gai.netstate.model import NetState
from gai.vendors.contract import ShowOutputInput, StateInputs
from gai.vendors.ios.parse import parse_ios_state

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
IOS_T1 = REPO_ROOT / "tests" / "fixtures" / "netstate" / "ios"
IOSXE_T1 = REPO_ROOT / "tests" / "fixtures" / "netstate" / "iosxe"

_ROUTE_HEADER = (
    "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP\n"
    "       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area\n"
    "\n"
    "Gateway of last resort is not set\n"
    "\n"
)


def _parse(
    running_config: str | None,
    shows: dict[str, str] | None = None,
    *,
    platform: str = "ios",
) -> NetState:
    return parse_ios_state(
        StateInputs(
            hostname="sw-audit-01",
            platform=platform,
            running_config=running_config,
            show_outputs={c: ShowOutputInput(command=c, text=t) for c, t in (shows or {}).items()},
        )
    )


def _unknown(state: NetState) -> set[str]:
    return {u.aspect for u in state.unknown_facts}


def _subnetted_rib(rows: int) -> str:
    out = [_ROUTE_HEADER]
    made = 0
    block = 0
    while made < rows:
        out.append(f"      10.{block // 250}.{block % 250}.0/30 is subnetted, 64 subnets\n")
        for i in range(64):
            out.append(
                f"O        10.{block // 250}.{block % 250}.{i * 4} [110/2] via 192.0.2.1, "
                "00:01:02, GigabitEthernet0/0\n"
            )
            made += 1
            if made >= rows:
                break
        block += 1
    return "".join(out)


# --- AUDIT-T8-1 (S2): route evidence search is quadratic -------------------------------------


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-1: quadratic evidence search on subnetted RIB rows")
def test_audit_t8_1_subnetted_route_table_parses_in_linear_time() -> None:
    rib = _subnetted_rib(1_000)  # about 73 KB, an ordinary OSPF table
    started = time.perf_counter()
    state = _parse(None, {"show ip route": rib})
    elapsed = time.perf_counter() - started
    assert len(state.routes) == 1_000
    assert elapsed <= 1.5, f"1,000 subnetted routes took {elapsed:.1f} s"


# --- AUDIT-T8-2 (S2): 5 MB output not bounded by the parse budget -----------------------------


def _five_mb_route_table() -> str:
    limit = 5 * 1024 * 1024
    lines = [_ROUTE_HEADER]
    size = len(lines[0])
    for i in range(49_990):  # stays under the parser's 50,000-line TextFSM cap
        row = (
            f"O E2     10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}/32 [110/20] via 192.0.2.1, "
            f"1w2d, GigabitEthernet0/0/0.{i % 4000 + 1}\n"
        )
        if size + len(row) > limit:
            break
        lines.append(row)
        size += len(row)
    return "".join(lines)


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-2: one TextFSM call runs past the budget (about 8 s)")
def test_audit_t8_2_five_mb_route_table_finishes_within_five_seconds() -> None:
    rib = _five_mb_route_table()
    assert len(rib) <= 5 * 1024 * 1024
    started = time.perf_counter()
    _parse(None, {"show ip route": rib})
    elapsed = time.perf_counter() - started
    assert elapsed <= 5.0, f"a valid-looking 3.8 MiB show ip route took {elapsed:.1f} s"


# --- AUDIT-T8-3 (S2): multi-line validation messages make parse() raise ------------------------

_HSRP_VIP_UNKNOWN = (
    "\n"
    "                     P indicates configured to preempt.\n"
    "                     |\n"
    "Interface   Grp  Pri P State   Active          Standby         Virtual IP\n"
    "Vl10        10   100   Init    unknown         unknown         unknown\n"
)


@pytest.mark.xfail(
    strict=True, reason="AUDIT-T8-3: str(ValidationError) has newlines; ParseErrorRecord/UnknownFact raise"
)
@pytest.mark.parametrize(
    ("case", "cfg", "shows", "aspects"),
    [
        ("hsrp_vip_unknown", None, {"show standby brief": _HSRP_VIP_UNKNOWN}, {"fhrp"}),
        (
            "route_bad_next_hop",
            None,
            {"show ip route": _ROUTE_HEADER + "S     198.51.100.0/24 [1/0] via 999.0.2.1\n"},
            {"routes"},
        ),
        ("unknown_fact_overflow", "ip route x\n" * 100_001, {}, {"routes", "netstate", "running_config"}),
    ],
    ids=["hsrp_vip_unknown", "route_bad_next_hop", "unknown_fact_overflow"],
)
def test_audit_t8_3_bad_values_never_raise_out_of_parse(
    case: str, cfg: str | None, shows: dict[str, str], aspects: set[str]
) -> None:
    state = _parse(cfg, shows)
    assert isinstance(state, NetState)
    assert _unknown(state) & aspects, (case, _unknown(state))


# --- AUDIT-T8-4 (S2): banner text parsed as configuration --------------------------------------


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-4: banner body lines become routes, VLANs, interfaces")
def test_audit_t8_4_banner_body_is_not_configuration() -> None:
    cfg = (
        "hostname sw-audit-01\n"
        "!\n"
        "banner motd ^C\n"
        "Authorised use only.\n"
        "interface GigabitEthernet0/9 is reserved for the core team\n"
        "ip route 203.0.113.0 255.255.255.0 192.0.2.99\n"
        "vlan 999\n"
        "^C\n"
        "!\n"
        "interface GigabitEthernet0/1\n"
        " switchport mode access\n"
        " switchport access vlan 10\n"
        "!\n"
        "end\n"
    )
    state = _parse(cfg)
    assert [r.prefix for r in state.routes] == []
    assert 999 not in state.vlans
    assert "interface:GigabitEthernet0/9 is reserved for the core team" not in _unknown(state)
    assert sorted(state.interfaces) == ["GigabitEthernet0/1"]


# --- AUDIT-T8-5 (S2): zero bytes accepted although the config proves otherwise -----------------


def _lab_sw1_dtp_only_config() -> str:
    cfg = (IOS_T1 / "normal" / "lab-sw1" / "show_running-config.txt").read_text(encoding="utf-8")
    return cfg.replace(" switchport mode trunk\n", "")


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-5: zero-byte output accepted as a complete empty answer")
@pytest.mark.parametrize(
    ("case", "cfg", "command", "aspect_prefix"),
    [
        (
            "hsrp",
            "interface Vlan10\n ip address 192.0.2.2 255.255.255.0\n standby 10 ip 192.0.2.1\n!\n",
            "show standby brief",
            "fhrp",
        ),
        (
            "vrrp",
            "interface Vlan10\n ip address 192.0.2.2 255.255.255.0\n vrrp 10 ip 192.0.2.1\n!\n",
            "show vrrp brief",
            "fhrp",
        ),
        ("dtp_trunk", None, "show interfaces trunk", "trunk"),
    ],
)
def test_audit_t8_5_zero_byte_output_is_unknown_when_config_says_otherwise(
    case: str, cfg: str | None, command: str, aspect_prefix: str
) -> None:
    config = cfg if cfg is not None else _lab_sw1_dtp_only_config()
    state = _parse(config, {command: ""})
    if case in ("hsrp", "vrrp"):
        kept = any(g.group_id == 10 for g in state.fhrp)
        assert kept or any(a.startswith(aspect_prefix) for a in _unknown(state)), (
            f"{case}: group 10 is in the config, the output is zero bytes, yet fhrp={state.fhrp} "
            f"and unknown={_unknown(state)}"
        )
    else:
        # lab-sw1 Ethernet0/3 trunks by DTP (show interfaces trunk: 'desirable n-isl trunking').
        assert any(a.startswith(aspect_prefix) for a in _unknown(state)), _unknown(state)


# --- AUDIT-T8-6 (S2): standard Catalyst MAC table rows ------------------------------------------

_MAC_CATALYST = (
    "          Mac Address Table\n"
    "-------------------------------------------\n"
    "\n"
    "Vlan    Mac Address       Type        Ports\n"
    "----    -----------       --------    -----\n"
    " All    0100.0ccc.cccc    STATIC      CPU\n"
    " All    0180.c200.0000    STATIC      CPU\n"
    "  10    0011.2233.4455    DYNAMIC     Gi1/0/1\n"
    "  10    0011.2233.4456    STATIC      Gi1/0/2\n"
    "Total Mac Addresses for this criterion: 4\n"
)
_MAC_CAT6500 = (
    "Legend: * - primary entry\n"
    "        age - seconds since last seen\n"
    "        n/a - not available\n"
    "\n"
    "  vlan   mac address     type    learn     age              ports\n"
    "------+----------------+--------+-----+----------+--------------------------\n"
    "*   10  0011.2233.4455   dynamic  Yes          5   Gi1/1\n"
    "*   20  0011.2233.4466   dynamic  Yes          0   Po1\n"
)


@pytest.mark.xfail(
    strict=True, reason="AUDIT-T8-6: 'All ... CPU' rows and Cat6500 layout mark mac_table unknown"
)
@pytest.mark.parametrize("text", [_MAC_CATALYST, _MAC_CAT6500], ids=["catalyst_all_cpu", "cat6500"])
def test_audit_t8_6_standard_mac_table_layouts_parse(text: str) -> None:
    state = _parse(None, {"show mac address-table": text})
    assert "mac_table" not in _unknown(state), [p.message for p in state.parse_errors]
    assert len(state.mac_table) == 2


# --- AUDIT-T8-7 (S2): IOS-XE spanning-tree summary lines ----------------------------------------

_STP_SUMMARY_XE = (
    "Switch is in rapid-pvst mode\n"
    "Root bridge for: VLAN0010\n"
    "Extended system ID                      is enabled\n"
    "Portfast Default                        is disabled\n"
    "Portfast Edge BPDU Guard Default        is disabled\n"
    "Portfast Edge BPDU Filter Default       is disabled\n"
    "Loopguard Default                       is disabled\n"
    "PVST Simulation Default                 is enabled but inactive in rapid-pvst mode\n"
    "Bridge Assurance                        is enabled\n"
    "EtherChannel misconfig guard            is enabled\n"
    "Configured Pathcost method used is short\n"
    "UplinkFast                              is disabled\n"
    "BackboneFast                            is disabled\n"
    "\n"
    "Name                   Blocking Listening Learning Forwarding STP Active\n"
    "---------------------- -------- --------- -------- ---------- ----------\n"
    "VLAN0010                     0         0        0          2          2\n"
    "---------------------- -------- --------- -------- ---------- ----------\n"
    "1 vlan                       0         0        0          2          2\n"
)


@pytest.mark.xfail(
    strict=True, reason="AUDIT-T8-7: PVST Simulation / Bridge Assurance lines fail the template"
)
def test_audit_t8_7_iosxe_spanning_tree_summary_parses() -> None:
    state = _parse(
        "spanning-tree mode rapid-pvst\n", {"show spanning-tree summary": _STP_SUMMARY_XE}, platform="iosxe"
    )
    assert "stp" not in _unknown(state), [p.message for p in state.parse_errors]
    assert state.stp is not None and state.stp.mode == "rapid-pvst"


# --- AUDIT-T8-8 (S3): evidence quotes the wrong line or is not found ----------------------------

_RIB_EVIDENCE = _ROUTE_HEADER + (
    "      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks\n"
    "O        10.0.0.0/8 [110/20] via 192.0.2.1, 00:01:02, GigabitEthernet0/0\n"
    "O        10.1.1.0/24 [110/2] via 192.0.2.1, 00:01:02, GigabitEthernet0/0\n"
    "                     [110/2] via 192.0.2.5, 00:01:02, GigabitEthernet0/1\n"
)
_HSRP_WRAPPED = (
    "\n"
    "                     P indicates configured to preempt.\n"
    "                     |\n"
    "Interface   Grp  Pri P State   Active          Standby         Virtual IP\n"
    "Gi0/0/1.1100\n"
    "            100  110 P Active  local           192.0.2.3       192.0.2.1\n"
)


@pytest.mark.xfail(
    strict=True, reason="AUDIT-T8-8: subnet header / first ECMP path quoted; wrapped HSRP row unfound"
)
def test_audit_t8_8_evidence_quotes_the_rows_own_line() -> None:
    state = _parse(None, {"show ip route": _RIB_EVIDENCE})
    by_key = {(r.prefix, r.next_hop): r for r in state.routes}
    assert by_key[("10.0.0.0/8", "192.0.2.1")].evidence[0].text.startswith("O        10.0.0.0/8 [110/20]")
    assert "192.0.2.5" in by_key[("10.1.1.0/24", "192.0.2.5")].evidence[0].text
    hsrp = _parse(None, {"show standby brief": _HSRP_WRAPPED})
    assert "fhrp" not in _unknown(hsrp), [p.message for p in hsrp.parse_errors]
    assert [(g.group_id, g.virtual_ip) for g in hsrp.fhrp] == [(100, "192.0.2.1")]


# --- AUDIT-T8-9 (S3): Unicode / control line breaks shift evidence line numbers -----------------


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-9: str.splitlines() splits on U+2028, NEL, FF, FS, lone CR")
@pytest.mark.parametrize("sep", ["\u2028", "\x85", "\x0c", "\r"], ids=["U+2028", "NEL", "FF", "CR"])
def test_audit_t8_9_config_evidence_line_numbers_follow_newlines(sep: str) -> None:
    cfg = (
        "hostname sw-audit-01\n!\ninterface GigabitEthernet0/1\n"
        f" description uplink{sep}core\n switchport mode access\n switchport access vlan 10\n!\n"
        "vlan 10\n name USERS\n!\n"
    )
    state = _parse(cfg)
    lines = cfg.split("\n")
    evidence = [*state.vlans[10].evidence] if 10 in state.vlans else []
    iface = state.interfaces.get("GigabitEthernet0/1")
    evidence += list(iface.evidence) if iface is not None else []
    assert evidence or "running_config" in _unknown(state)
    for ev in evidence:
        assert ev.line_no is not None
        assert lines[ev.line_no - 1].strip() == ev.text, (ev.line_no, ev.text)


# --- AUDIT-T8-10 (S3): cross-VRF next hop dropped in the subnetted RIB form ---------------------


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-10: '(RED)' next-hop VRF ignored without a mask on the line")
def test_audit_t8_10_next_hop_vrf_in_subnetted_row_is_not_dropped() -> None:
    rib = _ROUTE_HEADER + (
        "      172.16.0.0/24 is subnetted, 1 subnets\n"
        "O E2     172.16.2.0 [110/20] via 192.0.2.5 (RED), 00:00:10, GigabitEthernet0/1\n"
    )
    state = _parse(None, {"show ip route": rib})
    wrong = [
        r for r in state.routes if r.prefix == "172.16.2.0/24" and r.vrf is None and r.next_hop == "192.0.2.5"
    ]
    assert not wrong or "routes" in _unknown(state)


# --- AUDIT-T8-11 (S3): RIB replaces configured static routes ------------------------------------


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-11: configured but uninstalled static route disappears")
def test_audit_t8_11_configured_static_route_not_in_rib_is_kept_or_unknown() -> None:
    cfg = "ip route 198.51.100.0 255.255.255.0 192.0.2.9\n"
    rib = _ROUTE_HEADER + (
        "      192.0.2.0/24 is variably subnetted, 2 subnets, 2 masks\n"
        "C        192.0.2.0/24 is directly connected, GigabitEthernet0/0\n"
        "L        192.0.2.2/32 is directly connected, GigabitEthernet0/0\n"
    )
    state = _parse(cfg, {"show ip route": rib})
    assert any(r.prefix == "198.51.100.0/24" for r in state.routes) or "routes" in _unknown(state)


# --- AUDIT-T8-12 (S3): err-disabled overwritten -------------------------------------------------


@pytest.mark.xfail(
    strict=True, reason="AUDIT-T8-12: show ip interface brief overwrites err_disabled with down"
)
def test_audit_t8_12_err_disabled_survives_ip_interface_brief() -> None:
    cfg = "interface GigabitEthernet0/5\n switchport mode access\n switchport access vlan 10\n!\n"
    status = (
        "\nPort      Name               Status       Vlan       Duplex  Speed Type\n"
        "Gi0/5                        err-disabled 10           auto   auto 10/100/1000BaseTX\n"
    )
    brief = (
        "Interface              IP-Address      OK? Method Status                Protocol\n"
        "GigabitEthernet0/5     unassigned      YES unset  down                  down\n"
    )
    state = _parse(cfg, {"show interfaces status": status, "show ip interface brief": brief})
    assert state.interfaces["GigabitEthernet0/5"].status == "err_disabled"


# --- AUDIT-T8-13 (S3): STP priorities mix root and local bridge priority ------------------------

_STP_NON_ROOT = (
    "\nVLAN0010\n"
    "  Spanning tree enabled protocol rstp\n"
    "  Root ID    Priority    24586\n"
    "             Address     0011.2233.4400\n"
    "             Cost        4\n"
    "             Port        1 (GigabitEthernet1/0/1)\n"
    "             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec\n"
    "\n"
    "  Bridge ID  Priority    32778  (priority 32768 sys-id-ext 10)\n"
    "             Address     0011.2233.4455\n"
    "             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec\n"
    "             Aging Time  300 sec\n"
    "\n"
    "Interface           Role Sts Cost      Prio.Nbr Type\n"
    "------------------- ---- --- --------- -------- --------------------------------\n"
    "Gi1/0/1             Root FWD 4         128.1    P2p\n"
    "Gi1/0/2             Altn BLK 4         128.2    P2p\n"
)


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-13: priorities[vlan] takes the root bridge's priority")
def test_audit_t8_13_stp_priority_is_this_bridges_priority() -> None:
    state = _parse("spanning-tree vlan 10 priority 32768\n", {"show spanning-tree": _STP_NON_ROOT})
    assert state.stp is not None
    assert state.stp.priorities.get(10) in (32768, 32778)


# --- AUDIT-T8-14 (S3): 'spanning-tree portfast disable' -----------------------------------------


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-14: 'spanning-tree portfast disable' read as portfast on")
def test_audit_t8_14_portfast_disable_is_not_portfast() -> None:
    state = _parse(
        "interface GigabitEthernet0/2\n switchport mode access\n spanning-tree portfast disable\n!\n"
    )
    assert state.interfaces["GigabitEthernet0/2"].portfast is not True


# --- AUDIT-T8-15 (S3): VRF on the router line ---------------------------------------------------


@pytest.mark.xfail(
    strict=True, reason="AUDIT-T8-15: 'router ospf 1 vrf BLUE' redistribution stored in global"
)
def test_audit_t8_15_router_ospf_vrf_redistribution_keeps_vrf() -> None:
    state = _parse("ip vrf BLUE\n!\nrouter ospf 1 vrf BLUE\n redistribute static subnets\n!\n")
    assert [(r.vrf, r.target_protocol) for r in state.redistributions] == [("BLUE", "ospf")]


# --- AUDIT-T8-16 (S3): nested interface sub-blocks ignored or applied to the interface ----------


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-16: indentation depth ignored inside interface blocks")
@pytest.mark.parametrize("case", ["vrrpv3_group", "vrrpv3_shutdown", "evc_service_instance"])
def test_audit_t8_16_interface_sub_blocks_are_scoped(case: str) -> None:
    if case == "vrrpv3_group":
        cfg = (
            "interface Vlan10\n ip address 192.0.2.2 255.255.255.0\n"
            " vrrp 1 address-family ipv4\n  address 192.0.2.1 primary\n  priority 120\n exit-vrrp\n!\n"
        )
        state = _parse(cfg, platform="iosxe")
        parsed = any(
            g.protocol == "vrrp" and g.group_id == 1 and str(g.virtual_ip) == "192.0.2.1" for g in state.fhrp
        )
        assert parsed or any(a in ("fhrp", "interface:Vlan10") for a in _unknown(state))
    elif case == "vrrpv3_shutdown":
        cfg = (
            "interface Vlan10\n ip address 192.0.2.2 255.255.255.0\n"
            " vrrp 1 address-family ipv4\n  address 192.0.2.1 primary\n  shutdown\n exit-vrrp\n!\n"
        )
        state = _parse(cfg, platform="iosxe")
        assert state.interfaces["Vlan10"].admin_up is not False  # the VRRP group is shut, not the SVI
    else:
        cfg = (
            "interface GigabitEthernet0/0/2\n no ip address\n service instance 10 ethernet\n"
            "  encapsulation dot1q 10\n  rewrite ingress tag pop 1 symmetric\n  bridge-domain 10\n!\n"
        )
        state = _parse(cfg, platform="iosxe")
        assert state.interfaces["GigabitEthernet0/0/2"].encapsulation_vlan is None


# --- AUDIT-T8-17 (S3): valid global lines mark a whole aspect unknown ---------------------------


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-17: valid IOS/IOS-XE lines treated as parse failures")
@pytest.mark.parametrize(
    "cfg",
    [
        "vlan 10\n name USERS\n!\nvlan configuration 10\n device-tracking attach-policy DT\n!\n",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.1\nip route static bfd GigabitEthernet0/1 192.0.2.1\n",
        "macro name ACCESS\ninterface range $INT\nswitchport mode access\nvlan $VLAN\n@\n!\nvlan 10\n!\n",
    ],
    ids=["vlan_configuration", "ip_route_static_bfd", "macro_body"],
)
def test_audit_t8_17_valid_global_lines_are_not_failures(cfg: str) -> None:
    state = _parse(cfg)
    assert state.parse_errors == [], [p.message for p in state.parse_errors]


# --- AUDIT-T8-18 (S3): standard IOS-XE / ISR interface names -----------------------------------


@pytest.mark.xfail(
    strict=True, reason="AUDIT-T8-18: Ap/AppGigabitEthernet, Bluetooth names mark whole aspects unknown"
)
def test_audit_t8_18_cat9300_special_interfaces_do_not_taint_aspects() -> None:
    cfg = (
        "interface GigabitEthernet1/0/1\n switchport access vlan 10\n switchport mode access\n!\n"
        "interface AppGigabitEthernet1/0/1\n!\ninterface Bluetooth0/4\n no ip address\n shutdown\n!\n"
        "interface Vlan10\n ip address 192.0.2.2 255.255.255.0\n!\n"
    )
    brief = (
        "Interface              IP-Address      OK? Method Status                Protocol\n"
        "Vlan10                 192.0.2.2       YES NVRAM  up                    up\n"
        "GigabitEthernet1/0/1   unassigned      YES unset  up                    up\n"
        "Bluetooth0/4           unassigned      YES NVRAM  administratively down down\n"
    )
    status = (
        "\nPort         Name               Status       Vlan       Duplex  Speed Type\n"
        "Gi1/0/1                         connected    10         a-full a-1000 10/100/1000BaseTX\n"
        "Ap1/0/1                         connected    trunk        full  10000 App-hosting port\n"
    )
    state = _parse(
        cfg, {"show ip interface brief": brief, "show interfaces status": status}, platform="iosxe"
    )
    assert not (_unknown(state) & {"ip_interfaces", "interfaces_status"}), _unknown(state)


# --- AUDIT-T8-19 (S3): MST and 'BKN*' spanning-tree output --------------------------------------

_STP_MST = (
    "\nMST0\n"
    "  Spanning tree enabled protocol mstp\n"
    "  Root ID    Priority    32768\n"
    "             Address     0011.2233.4455\n"
    "             This bridge is the root\n"
    "             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec\n"
    "\n"
    "  Bridge ID  Priority    32768  (priority 32768 sys-id-ext 0)\n"
    "             Address     0011.2233.4455\n"
    "             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec\n"
    "\n"
    "Interface           Role Sts Cost      Prio.Nbr Type\n"
    "------------------- ---- --- --------- -------- --------------------------------\n"
    "Gi1/0/1             Desg FWD 20000     128.1    P2p\n"
)


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-19: MST instances and glued 'BKN*4' make stp unknown")
@pytest.mark.parametrize("case", ["mst", "bkn"])
def test_audit_t8_19_mst_and_broken_port_rows_parse(case: str) -> None:
    if case == "mst":
        state = _parse("spanning-tree mode mst\n", {"show spanning-tree": _STP_MST})
        assert "stp" not in _unknown(state)
        assert state.stp is not None and any(p.port == "GigabitEthernet1/0/1" for p in state.stp.port_states)
    else:
        text = _STP_NON_ROOT.replace("Gi1/0/2             Altn BLK 4  ", "Gi1/0/2             Desg BKN*4  ")
        state = _parse(None, {"show spanning-tree": text})
        assert state.stp is not None
        by_port = {p.port: p.state for p in state.stp.port_states}
        assert by_port.get("GigabitEthernet1/0/2") == "blocking"


# --- AUDIT-T8-20 (S3): a command that was not collected gives no unknown ------------------------


@pytest.mark.xfail(
    strict=True, reason="AUDIT-T8-20: missing state command indistinguishable from empty answer"
)
def test_audit_t8_20_missing_state_commands_are_unknown() -> None:
    cfg = (IOS_T1 / "normal" / "lab-sw1" / "show_running-config.txt").read_text(encoding="utf-8")
    state = _parse(cfg, {})
    assert {"mac_table", "arp_table"} <= _unknown(state), _unknown(state)


# --- AUDIT-T8-21 (S3): IOS-XE router fixture inconsistent with its config -----------------------


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-21: isr4431 show ip interface brief copied from a Cat9300")
def test_audit_t8_21_iosxe_router_on_a_stick_fixture_proves_state() -> None:
    dev = IOSXE_T1 / "router_subif_gateway" / "isr4431-gw-01"
    shows = {
        "show ip interface brief": (dev / "show_ip_interface_brief.txt").read_text(encoding="utf-8"),
    }
    state = _parse((dev / "show_running-config.txt").read_text(encoding="utf-8"), shows, platform="iosxe")
    sub = state.interfaces["GigabitEthernet0/0/1.110"]
    assert sub.status != "unknown"
    assert state.unknown_facts == []


# --- AUDIT-T8-22 (S3): the 'stp_blocked' fixture has no blocked port ----------------------------


@pytest.mark.xfail(
    strict=True, reason="AUDIT-T8-22: ios/stp_blocked holds only FWD/LIS ports (lab-sw2 unreachable in T1)"
)
def test_audit_t8_22_stp_blocked_fixture_contains_a_blocking_port() -> None:
    dev = IOS_T1 / "stp_blocked" / "lab-sw1"
    shows = {"show spanning-tree": (dev / "show_spanning-tree.txt").read_text(encoding="utf-8")}
    state = _parse((dev / "show_running-config.txt").read_text(encoding="utf-8"), shows)
    assert state.stp is not None
    assert any(p.state == "blocking" for p in state.stp.port_states)


# --- AUDIT-T8-23 (S3): MAC rows that fail validation are dropped without an unknown --------------


@pytest.mark.xfail(strict=True, reason="AUDIT-T8-23: row_error_msg only recorded when another row parsed")
def test_audit_t8_23_invalid_mac_rows_are_recorded() -> None:
    text = (
        "Vlan    Mac Address       Type        Ports\n"
        "----    -----------       --------    -----\n"
        "9999    0011.2233.4455    DYNAMIC     Gi1/0/1\n"
    )
    state = _parse(None, {"show mac address-table": text})
    assert "mac_table" in _unknown(state)
