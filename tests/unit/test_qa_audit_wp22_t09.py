"""QA audit findings for WP-22 T9 (NX-OS vendor module and parsers, PR #96).

Each test reproduces one open finding and is marked ``xfail(strict=True)``: it fails today on the
asserted defect and must start passing (and lose its marker) in the PR that fixes it.
All addresses are RFC 5737; all configs and outputs are synthetic.
"""
from __future__ import annotations

import time

import pytest

from gai.netstate.model import NetState
from gai.netstate.vlanset import VlanSet
from gai.vendors.contract import ShowOutputInput, StateInputs
from gai.vendors.nxos.parse import parse_nxos_state


def _parse(cfg: str | None = None, **shows: str) -> NetState:
    return parse_nxos_state(
        StateInputs(
            hostname="sw-audit-1",
            platform="nxos",
            running_config=cfg,
            show_outputs={cmd: ShowOutputInput(command=cmd, text=text) for cmd, text in shows.items()},
        )
    )


def _aspects(state: NetState) -> set[str]:
    return {u.aspect for u in state.unknown_facts if u.aspect != "running_config"}


_VCONS_HEAD = (
    "Legend:\n"
    "        Type 1 : vPC will be suspended in case of mismatch\n"
    "\n"
    "Name                        Type  Local Value            Peer Value\n"
    "-------------               ----  ---------------------- -----------------------\n"
)


# AUDIT-T9-1 (S2): NX-OS static routes with a distance, tag or name are dropped, and a route with
# an exit interface plus next hop loses its next hop.
@pytest.mark.xfail(strict=True, reason="AUDIT-T9-1: static route tail (distance/tag/name) misparsed")
@pytest.mark.parametrize(
    ("line", "prefix", "next_hop", "interface", "distance", "tag"),
    [
        ("ip route 198.51.100.0/24 192.0.2.1 250", "198.51.100.0/24", "192.0.2.1", None, 250, None),
        ("ip route 198.51.100.128/25 192.0.2.1 tag 100", "198.51.100.128/25", "192.0.2.1", None, None, 100),
        ("ip route 203.0.113.64/26 192.0.2.9 name TO-X", "203.0.113.64/26", "192.0.2.9", None, None, None),
        (
            "ip route 203.0.113.0/24 Ethernet1/1 192.0.2.5",
            "203.0.113.0/24",
            "192.0.2.5",
            "Ethernet1/1",
            None,
            None,
        ),
    ],
)
def test_audit_t9_1_static_route_forms(
    line: str, prefix: str, next_hop: str, interface: str | None, distance: int | None, tag: int | None
) -> None:
    state = _parse(f"hostname sw-audit-1\n{line}\n")
    routes = {r.prefix: r for r in state.routes}
    assert prefix in routes, f"route dropped; parse_errors={[e.message for e in state.parse_errors]}"
    r = routes[prefix]
    assert (r.next_hop, r.interface, r.distance, r.tag) == (next_hop, interface, distance, tag)


# AUDIT-T9-2 (S2): a later "VLAN <list> ..." pass row overwrites an earlier per-VLAN mismatch, so a
# VLAN that is allowed on one peer only is reported consistent (SR-18 input flips to OK).
@pytest.mark.xfail(strict=True, reason="AUDIT-T9-2: pass row overwrites per-VLAN vPC mismatch")
def test_audit_t9_2_vlan_mismatch_not_overwritten_by_pass_row() -> None:
    body = (
        "Allowed VLANs               -     10,20                  10,20,120\n"
        "VLAN 10,20,120                    Allowed VLANs on vPC          10,20,120\n"
    )
    state = _parse(None, **{"show vpc consistency-parameters vlans": _VCONS_HEAD + body})
    assert state.vpc is not None
    by_vid = {c.vlan_id: c for c in state.vpc.vlan_consistency}
    assert by_vid[120].consistent is False


# AUDIT-T9-3 (S2): an empty output is accepted as a complete, empty answer for every command, so
# a blank collection yields "no routes / no VLANs / no MACs" with no unknown fact.
@pytest.mark.xfail(strict=True, reason="AUDIT-T9-3: empty show output is not marked unknown")
@pytest.mark.parametrize(
    "command",
    ["show version", "show vlan brief", "show ip route vrf all", "show interface status"],
)
def test_audit_t9_3_empty_output_is_unknown(command: str) -> None:
    state = _parse(None, **{command: ""})
    assert _aspects(state), f"empty {command!r} produced no unknown fact"


# AUDIT-T9-4 (S2): GAI templates refuse standard NX-OS lines (Cisco NX-OS 9.3 vPC / STP output), so
# the whole vPC or STP aspect is unknown on a real switch.
_REAL_VPC = """Legend:
                (*) - local vPC is down, forwarding via vPC peer-link

vPC domain id                     : 100
Peer status                       : peer adjacency formed ok
vPC keep-alive status             : peer is alive
Configuration consistency status  : success
Per-vlan consistency status       : success
Type-2 consistency status         : success
vPC role                          : secondary
Number of vPCs configured         : 1
Peer Gateway                      : Disabled
Dual-active excluded VLANs        : -
Graceful Consistency Check        : Enabled
Auto-recovery status              : Enabled (timeout = 240 seconds)
Delay-restore status              : Timer is off.(timeout = 30s)
Delay-restore SVI status          : Timer is off.(timeout = 10s)
Operational Layer3 Peer-router    : Disabled

vPC Peer-link status
---------------------------------------------------------------------
id   Port   Status Active vlans
--   ----   ------ -------------------------------------------------
1    Po100  up     1-5,10,100-102

vPC status
----------------------------------------------------------------------------
Id    Port          Status Consistency Reason                Active vlans
--    ------------  ------ ----------- ------                ---------------
101   Po101         up     success     success               1-5,10
"""

_REAL_STP = """
VLAN0001
  Spanning tree enabled protocol rstp
  Root ID    Priority    32769
             Address     0050.5600.0001
             This bridge is the root
             Hello Time  2  sec  Max Age 20 sec  Forward Delay 15 sec

  Bridge ID  Priority    32769  (priority 32768 sys-id-ext 1)
             Address     0050.5600.0001
             Hello Time  2  sec  Max Age 20 sec  Forward Delay 15 sec

Interface        Role Sts Cost      Prio.Nbr Type
---------------- ---- --- --------- -------- --------------------------------
Po10             Desg FWD 1         128.4105 (vPC peer-link) Network P2p
Eth1/5           Desg FWD 4         128.5    Edge P2p
"""


@pytest.mark.xfail(strict=True, reason="AUDIT-T9-4: show vpc template refuses Type-2/Delay-restore lines")
def test_audit_t9_4_real_show_vpc_format() -> None:
    state = _parse(None, **{"show vpc": _REAL_VPC})
    assert "vpc" not in _aspects(state)
    assert state.vpc is not None and state.vpc.peer_link_port == "Port-channel100"
    assert [e.vpc_id for e in state.vpc.entries] == [101]


@pytest.mark.xfail(strict=True, reason="AUDIT-T9-4: show spanning-tree template refuses Bridge ID line")
def test_audit_t9_4_real_show_spanning_tree_format() -> None:
    state = _parse(None, **{"show spanning-tree": _REAL_STP})
    assert "stp" not in _aspects(state)
    assert state.stp is not None and len(state.stp.port_states) == 2


# AUDIT-T9-5 (S2): quadratic work in the running-config parser; a small hostile config exceeds the
# WP's parser time budget (T8 (4)/(5): 50k lines in 2 s, 5 MB in 5 s).
@pytest.mark.xfail(strict=True, reason="AUDIT-T9-5: repeated VLAN range lines are quadratic")
def test_audit_t9_5_repeated_vlan_range_lines_are_bounded() -> None:
    cfg = "vlan 1-4094\n" * 800  # 9.6 KB
    start = time.perf_counter()
    _parse(cfg)
    assert time.perf_counter() - start <= 2.0


@pytest.mark.xfail(strict=True, reason="AUDIT-T9-5: repeated lines in one vlan block are quadratic")
def test_audit_t9_5_vlan_block_lines_are_bounded() -> None:
    cfg = "vlan 10\n" + "  name A\n" * 60000  # 540 KB
    start = time.perf_counter()
    _parse(cfg)
    assert time.perf_counter() - start <= 2.0


# AUDIT-T9-6 (S3): a value that fails to parse is dropped without a parse error, or an older value
# is kept as if it were current.
@pytest.mark.xfail(strict=True, reason="AUDIT-T9-6: unparsable vPC VLAN list silently becomes empty")
def test_audit_t9_6_unparsable_vcons_value_is_recorded() -> None:
    body = "Allowed VLANs               -     10,20,XX               10,20\n"
    state = _parse(None, **{"show vpc consistency-parameters vlans": _VCONS_HEAD + body})
    assert state.parse_errors, "unparsable Local Value produced no parse error"


@pytest.mark.xfail(strict=True, reason="AUDIT-T9-6: stale allowed list kept after unparsable line")
def test_audit_t9_6_unparsable_allowed_vlan_line_does_not_keep_stale_set() -> None:
    cfg = (
        "interface Ethernet1/1\n"
        "  switchport\n"
        "  switchport mode trunk\n"
        "  switchport trunk allowed vlan 10,20\n"
        "  switchport trunk allowed vlan remove 20\n"
    )
    state = _parse(cfg)
    iface = state.interfaces["Ethernet1/1"]
    assert iface.allowed_vlans != VlanSet.parse("10,20") or "interface:Ethernet1/1" in _aspects(state)


# AUDIT-T9-7 (S3): valid NX-OS global commands are reported as parse failures and mark the whole
# "vlans" aspect (or an interface) unknown.
@pytest.mark.xfail(strict=True, reason="AUDIT-T9-7: valid NX-OS lines reported as parse failures")
@pytest.mark.parametrize(
    "line",
    [
        "vlan dot1Q tag native",
        "vlan configuration 10\n  ip igmp snooping",
        "interface breakout module 1 port 49 map 10g-4x",
    ],
)
def test_audit_t9_7_valid_global_lines_are_not_failures(line: str) -> None:
    state = _parse(f"hostname sw-audit-1\nvlan 10\n{line}\n")
    assert state.parse_errors == []
    assert _aspects(state) == set()


# AUDIT-T9-8 (S3): substring search picks the wrong evidence line (VLAN 10 quotes VLAN 1's wrapped
# port list "Eth1/10, Eth1/11").
@pytest.mark.xfail(strict=True, reason="AUDIT-T9-8: evidence quotes the wrong show line")
def test_audit_t9_8_vlan_evidence_quotes_its_own_row() -> None:
    text = (
        "\n"
        "VLAN Name                             Status    Ports\n"
        "---- -------------------------------- --------- -------------------------------\n"
        "1    default                          active    Eth1/1, Eth1/2, Eth1/3, Eth1/4\n"
        "                                                Eth1/10, Eth1/11\n"
        "10   APP                              active    Eth1/5\n"
    )
    state = _parse(None, **{"show vlan brief": text})
    ev = [e for e in state.vlans[10].evidence if e.command == "show vlan brief"]
    assert ev and ev[0].text.startswith("10 ")


# AUDIT-T9-9 (S3): every built-in entry is named "meta", so one broken built-in vendor hides all
# built-in vendors from get_vendor() while list_vendor_metas() still lists them.
def test_audit_t9_9_broken_builtin_does_not_hide_other_builtins(monkeypatch: pytest.MonkeyPatch) -> None:
    import gai.vendors as gv

    monkeypatch.setattr(
        gv,
        "BUILTIN_VENDOR_METAS",
        ("gai.vendors.nxos.meta:META", "gai.vendors.audit_missing_vendor.meta:META"),
    )
    assert [m.vendor_id for m in gv.list_vendor_metas()] == ["nxos"]
    assert gv.get_vendor("nxos").vendor_id == "nxos"


# AUDIT-T9-10 (S3): an interface address with an option is dropped with no parse error.
@pytest.mark.xfail(strict=True, reason="AUDIT-T9-10: 'ip address ... tag N' silently dropped")
def test_audit_t9_10_ip_address_with_tag_is_kept() -> None:
    cfg = "interface Vlan10\n  no shutdown\n  ip address 192.0.2.1/24 tag 5\n"
    state = _parse(cfg)
    iface = state.interfaces["Vlan10"]
    assert [str(a.address) for a in iface.ip_addresses] == ["192.0.2.1/24"] or state.parse_errors
