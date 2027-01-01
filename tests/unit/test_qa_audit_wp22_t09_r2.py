"""QA re-audit findings for WP-22 T9 (NX-OS vendor module and parsers, PR #96, fix commit 1ee1bed).

Each test reproduces one new or still-open finding and is marked ``xfail(strict=True)``: it fails
today on the asserted defect and must start passing (and lose its marker) in the commit that fixes
it. All addresses are RFC 5737 or RFC 1918; all configs and outputs are synthetic.
"""
from __future__ import annotations

import time

import pytest

from gai.drivers.nxos import mask_nxos_secrets
from gai.netstate.model import NetState
from gai.vendors.contract import ShowOutputInput, StateInputs
from gai.vendors.nxos.parse import parse_nxos_state

_CAP = 5 * 1024 * 1024  # MAX_DEVICE_OUTPUT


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


def _fill(header: str, row: str) -> str:
    """``header`` plus as many copies of ``row`` as fit under the 5 MiB input cap."""
    count = (_CAP - len(header) - 16) // len(row)
    return header + row * count


_VCONS_REASON_HEAD = (
    "Legend:\n"
    "        Type 1 : vPC will be suspended in case of mismatch\n"
    "\n"
    "Name                        Type  Reason Code            Pass Vlans\n"
    "-------------               ----  ---------------------- -----------------------\n"
)


# AUDIT-T9R-1 (S2): the new mid-line alternative in PLAIN_DEVICE_SECRET_RE refuses correctly masked
# NX-OS configs, and parse_nxos_state now calls verify_no_secrets, so the whole parse raises.
@pytest.mark.parametrize(
    "raw_line",
    [
        "ntp authentication-key 42 md5 PlainNtpKey 7",
        "ntp authentication-key 3 md5 PlainNtpKey 7",
        "interface Ethernet1/1\n  description authentication text is deprecated here",
    ],
)
def test_audit_t9r_1_masked_config_is_not_refused(raw_line: str) -> None:
    cfg = mask_nxos_secrets(f"hostname sw-audit-1\n{raw_line}\nvlan 10\n")
    assert "PlainNtpKey" not in cfg  # the driver masker did its job
    state = _parse(cfg)  # raises SanitizationRefusalError today
    assert 10 in state.vlans


# AUDIT-T9R-2 (S3): a clear-text NTP key with a key id other than 0/3/6/7 (one digit) is not
# detected, so the "refuse an unmasked config" defence added for AUDIT-T9-14 has a hole.
def test_audit_t9r_2_clear_ntp_key_is_detected() -> None:
    from gai.sanitize import SanitizationRefusalError, Sanitizer

    with pytest.raises(SanitizationRefusalError):
        Sanitizer().verify_no_secrets("ntp authentication-key 1 md5 PlainNtpKey 7\n")


# AUDIT-T9R-3 (S2): each failing Reason Code row in "show vpc consistency-parameters vlans" merges
# every VLAN of the pass universe through a pydantic model; 200 rows (12.6 KB) take about 8 s.
def test_audit_t9r_3_vcons_failing_rows_are_bounded() -> None:
    text = (
        _VCONS_REASON_HEAD
        + "STP Mode                    1     success                1-4094\n"
        + "STP Port Type               1     mismatch               none\n" * 200
    )
    start = time.perf_counter()
    _parse(None, **{"show vpc consistency-parameters vlans": text})
    assert time.perf_counter() - start <= 5.0


# AUDIT-T9R-4 (S2): the wall-clock deadline is only honoured by the MAC parser; a valid-looking
# 5 MiB "show interface trunk" runs for about 10 s (T8 (5): 5 MB hostile output in <= 5 s).
def test_audit_t9r_4_five_mib_trunk_output_within_budget() -> None:
    header = (
        "--------------------------------------------------------------------------------\n"
        "Port          Vlans Allowed on Trunk\n"
        "--------------------------------------------------------------------------------\n"
    )
    text = _fill(header, "Eth1/1        1-4094\n")
    start = time.perf_counter()
    _parse(None, **{"show interface trunk": text})
    assert time.perf_counter() - start <= 5.0


# AUDIT-T9R-5 (S2): more than MAX_LIST_ITEMS ARP rows (fits in 5 MiB) make NetState validation
# raise out of parse_nxos_state, losing every fact; the MAC parser caps and records unknown.
def test_audit_t9r_5_huge_arp_table_is_capped_not_crash() -> None:
    header = (
        "\nFlags: * - Adjacencies learnt on non-active FHRP router\n\n"
        "IP ARP Table for context default\nTotal number of entries: 1\n"
        "Address         Age       MAC Address     Interface       Flags\n"
    )
    rows = "".join(
        f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}    00:01:02  0050.5600.{i & 0xFFFF:04x}  Vlan10\n"
        for i in range(101_000)
    )
    assert len(header + rows) < _CAP
    state = _parse(None, **{"show ip arp": header + rows})  # raises today
    assert "arp_table" in _aspects(state)


# AUDIT-T9R-6 (S2): a failing Reason Code row whose Pass Vlans is "none" is silently dropped when
# no other row names a VLAN: no inconsistency, no unknown fact, no parse error (SR-18 fails open).
def test_audit_t9r_6_failing_row_with_no_pass_vlans_is_not_dropped() -> None:
    text = _VCONS_REASON_HEAD + "STP Mode                    1     STP Mode mismatch      none\n"
    state = _parse(None, **{"show vpc consistency-parameters vlans": text})
    flagged = state.vpc is not None and any(c.consistent is False for c in state.vpc.vlan_consistency)
    assert flagged or "vpc_vlan_consistency" in _aspects(state)


# AUDIT-T9R-7 (S2, rest of AUDIT-T9-3): a zero-byte output is still a complete empty answer for
# commands whose NX-OS output always has a header (MAC and ARP tables, port-channel summary, VTP).
@pytest.mark.parametrize(
    "command",
    ["show mac address-table", "show ip arp", "show port-channel summary", "show vtp status"],
)
def test_audit_t9r_7_zero_byte_output_is_unknown(command: str) -> None:
    state = _parse(None, **{command: ""})
    assert _aspects(state), f"empty {command!r} produced no unknown fact"


# AUDIT-T9R-9 (S3): "ip route <prefix> <next-hop> vrf <nh-vrf>" resolves the next hop in another VRF;
# the parser drops "vrf <nh-vrf>" and stores a same-VRF next hop, a wrong fact with no unknown.
def test_audit_t9r_9_next_hop_vrf_is_not_dropped() -> None:
    state = _parse("hostname sw-audit-1\nip route 198.51.100.0/24 192.0.2.1 vrf BLUE\n")
    assert not state.routes or "routes" in _aspects(state)
