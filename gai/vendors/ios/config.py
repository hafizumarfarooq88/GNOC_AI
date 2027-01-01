"""Section-tree parser for masked Cisco IOS / IOS-XE running configurations (WP-22 T8)."""

from __future__ import annotations

import datetime
import ipaddress
import re
import time
from dataclasses import dataclass, field
from typing import Literal

from gai.netstate.evidence import Evidence, compute_sha256, validate_sha256_hex
from gai.netstate.ifnames import normalize_interface_name
from gai.netstate.metrics import record_parse_failure
from gai.netstate.model import (
    MAX_LIST_ITEMS,
    MAX_RECORDS,
    FhrpGroup,
    InterfaceAddress,
    InterfaceState,
    ParseErrorRecord,
    PortChannelState,
    RedistributionEntry,
    RouteEntry,
    UnknownFact,
    VlanState,
    one_line,
    text_ok,
)
from gai.netstate.vlanset import MAX_VLAN_ID, VlanSet

# C0 and C1 controls plus the Unicode line and paragraph separators (AUDIT-T8-9).
_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")
# Only these banners carry a delimited body (AGY-T8-2).
_BANNER_RE = re.compile(r"^banner\s+(?:exec|incoming|login|motd|slip-ppp|config-save)\s*(.*)$", re.IGNORECASE)
_ROUTER_VRF_RE = re.compile(r"^router\s+\S+(?:\s+\S+)?\s+vrf\s+(\S+)", re.IGNORECASE)
_VRRP3_GROUP_RE = re.compile(r"^vrrp\s+(\d+)\s+address-family\s+ipv4\s*$", re.IGNORECASE)
_VRRP3_ADDR_RE = re.compile(r"^address\s+(\S+)(?:\s+primary)?\s*$", re.IGNORECASE)
_VRRP3_PRIO_RE = re.compile(r"^priority\s+(\d+)\s*$", re.IGNORECASE)
_MST_INSTANCE_RE = re.compile(r"^instance\s+(\d+)\s+vlan\s+(.+?)\s*$", re.IGNORECASE)
_MST_OTHER_RE = re.compile(r"^(?:name\s+\S+|revision\s+\d+|private-vlan\s+synchronize)\s*$", re.IGNORECASE)
_REDIST_STATIC_RE = re.compile(
    r"^redistribute\s+static\b(.*)$",
    re.IGNORECASE,
)
_ROUTE_MAP_OPT_RE = re.compile(r"(?:^|\s)route-map\s+(\S+)", re.IGNORECASE)
_CHANNEL_GROUP_RE = re.compile(
    r"^channel-group\s+(\d+)(?:\s+mode\s+(active|passive|on|desirable|auto))?\b",
    re.IGNORECASE,
)
_ENCAP_DOT1Q_RE = re.compile(r"^encapsulation\s+(?:dot1q|isl)\s+(\d+)\b", re.IGNORECASE)
_STANDBY_IP_RE = re.compile(
    r"^standby\s+(?:(\d+)\s+)?ip\s+(\S+)(?:\s+secondary)?\s*$",
    re.IGNORECASE,
)
_STANDBY_PRIO_RE = re.compile(
    r"^standby\s+(?:(\d+)\s+)?priority\s+(\d+)\s*$",
    re.IGNORECASE,
)
_VRRP_IP_RE = re.compile(
    r"^vrrp\s+(\d+)\s+ip\s+(\S+)(?:\s+secondary)?\s*$",
    re.IGNORECASE,
)
_VRRP_PRIO_RE = re.compile(
    r"^vrrp\s+(\d+)\s+priority\s+(\d+)\s*$",
    re.IGNORECASE,
)
_STP_VLAN_PRIO_RE = re.compile(
    r"^spanning-tree\s+vlan\s+(\S+)\s+priority\s+(\d+)\s*$",
    re.IGNORECASE,
)
_TRUNK_ENCAP_RE = re.compile(
    r"^switchport\s+trunk\s+encapsulation\s+(dot1q|isl|negotiate)\s*$",
    re.IGNORECASE,
)

DEFAULT_IOS_RESERVED_VLANS = "1002-1005"
MAX_EVIDENCE_PER_FACT = 16
MAX_VLAN_UPDATES = 500_000
MAX_CONFIG_PARSE_SECONDS = 4.2


def _append_evidence(target: list[Evidence], ev: Evidence) -> None:
    if len(target) < MAX_EVIDENCE_PER_FACT:
        target.append(ev)


@dataclass
class IosConfigData:
    """Structured state extracted from IOS / IOS-XE ``running-config``."""

    hostname: str | None = None
    os_version: str | None = None
    reserved_vlans: VlanSet = field(default_factory=lambda: VlanSet.parse(DEFAULT_IOS_RESERVED_VLANS))
    vlans: dict[int, VlanState] = field(default_factory=dict)
    vtp_mode: Literal["server", "client", "transparent", "off", "unknown"] = "unknown"
    vtp_domain: str | None = None
    vtp_version: int | None = None
    vtp_evidence: list[Evidence] = field(default_factory=list)
    stp_mode: str = "unknown"
    stp_priorities: dict[int, int] = field(default_factory=dict)
    stp_evidence: list[Evidence] = field(default_factory=list)
    interfaces: dict[str, InterfaceState] = field(default_factory=dict)
    port_channels: dict[str, PortChannelState] = field(default_factory=dict)
    vrfs: set[str] = field(default_factory=set)
    routes: list[RouteEntry] = field(default_factory=list)
    redistributions: list[RedistributionEntry] = field(default_factory=list)
    fhrp: list[FhrpGroup] = field(default_factory=list)
    has_archive: bool = False
    archive_evidence: list[Evidence] = field(default_factory=list)
    has_l2_config: bool = False
    # Switchports that may be trunking through DTP (no explicit access mode, not shut).
    dtp_capable_ports: set[str] = field(default_factory=set)
    # MST instance -> VLANs from "spanning-tree mst configuration" (VLANs not listed are in MST0).
    mst_instances: dict[int, VlanSet] = field(default_factory=dict)
    unknown_facts: list[UnknownFact] = field(default_factory=list)
    parse_errors: list[ParseErrorRecord] = field(default_factory=list)


@dataclass
class _VlanSlot:
    vlan_id: int
    name: str | None = None
    status: Literal["active", "suspended", "act/unsup", "shutdown", "unknown"] = "active"
    evidence: list[Evidence] = field(default_factory=list)


@dataclass
class _FhrpSlot:
    protocol: Literal["hsrp", "vrrp"]
    group_id: int
    interface: str
    virtual_ip: str | None = None
    priority: int | None = None
    evidence: list[Evidence] = field(default_factory=list)


@dataclass
class _InterfaceSlot:
    evidence: list[Evidence] = field(default_factory=list)
    mode: Literal["access", "trunk", "dynamic_auto", "dynamic_desirable", "routed", "unknown"] = "unknown"
    admin_up: bool | None = None
    description: str | None = None
    access_vlan: int | None = None
    voice_vlan: int | None = None
    native_vlan: int | None = None
    allowed_vlans: VlanSet | None = None
    trunk_encapsulation: Literal["dot1q", "isl", "negotiate", "none", "unknown"] | None = None
    dtp_mode: str | None = None
    portfast: bool | None = None
    bpduguard: bool | None = None
    port_security: bool = False
    port_security_lines: list[str] = field(default_factory=list)
    channel_group: str | None = None
    vrf: str | None = None
    ip_addresses: list[InterfaceAddress] = field(default_factory=list)
    encapsulation_vlan: int | None = None
    pbr_route_map: str | None = None
    explicit_mode: bool = False


def _make_config_evidence(
    *,
    line_no: int,
    text: str,
    sha256: str,
    config_version_id: int | None,
    collected_at: datetime.datetime | None,
) -> Evidence:
    """Build config_version ``Evidence`` after validating sha256, tz, and control chars."""
    return Evidence.model_construct(
        source_kind="config_version",
        config_version_id=config_version_id,
        show_output_id=None,
        artifact_id=None,
        command=None,
        line_no=line_no,
        text=text[:4096],
        sha256=sha256,
        collected_at=collected_at,
    )


def _record_cfg_error(
    data: IosConfigData,
    *,
    aspect: str,
    message: str,
) -> None:
    record_parse_failure("ios", "running-config")
    msg = one_line(message)
    if len(data.parse_errors) < MAX_RECORDS:
        data.parse_errors.append(ParseErrorRecord(command="running-config", message=msg))
    if len(data.unknown_facts) < MAX_RECORDS:
        data.unknown_facts.append(
            UnknownFact(aspect=one_line(aspect, 64), reason=msg, command="running-config")
        )


_NON_L2_PREFIXES = (
    "Vlan",
    "Loopback",
    "Tunnel",
    "Null",
    "BVI",
    "BDI",
    "Management",
    "mgmt",
    "nve",
    "Dialer",
    "AppGigabitEthernet",
    "Bluetooth",
    "Serial",
    "Cellular",
)


def _is_l2_capable_name(name: str) -> bool:
    return "." not in name and not name.startswith(_NON_L2_PREFIXES)


def _parse_ipv4_address(token: str) -> str:
    addr = ipaddress.IPv4Address(token)
    return str(addr)


def _parse_ios_static_route(line: str, *, ev: Evidence) -> RouteEntry:
    tokens = line.split()[2:]  # strip "ip route"
    if not tokens:
        raise ValueError(f"Missing arguments in static route: {line!r}")

    vrf: str | None = None
    if tokens[0].lower() == "vrf":
        if len(tokens) < 2:
            raise ValueError(f"Missing VRF name in static route: {line!r}")
        vrf = tokens[1]
        tokens = tokens[2:]

    if not tokens:
        raise ValueError(f"Missing destination prefix in static route: {line!r}")

    if "/" in tokens[0]:
        net = ipaddress.IPv4Network(tokens[0], strict=False)
        rest = tokens[1:]
    else:
        if len(tokens) < 2:
            raise ValueError(f"Missing subnet mask in static route: {line!r}")
        net = ipaddress.IPv4Network(f"{tokens[0]}/{tokens[1]}", strict=False)
        rest = tokens[2:]

    if not rest:
        raise ValueError(f"Missing next-hop or interface in static route: {line!r}")

    next_hop: str | None = None
    out_if: str | None = None
    first = rest[0]
    if first.lower() == "dhcp":
        raise ValueError(f"DHCP static route next-hop is not modelled: {line!r}")

    idx = 1
    try:
        next_hop = _parse_ipv4_address(first)
    except ValueError:
        out_if = normalize_interface_name(first)
        if idx < len(rest):
            try:
                next_hop = _parse_ipv4_address(rest[idx])
                idx += 1
            except ValueError:
                pass

    distance: int | None = None
    tag: int | None = None
    while idx < len(rest):
        tok = rest[idx]
        low_tok = tok.lower()
        if low_tok == "tag":
            if idx + 1 >= len(rest) or not rest[idx + 1].isdigit():
                raise ValueError(f"Invalid tag option in static route: {line!r}")
            tag = int(rest[idx + 1])
            if tag > 4_294_967_295:
                raise ValueError(f"Route tag {tag} out of range 0..4294967295")
            idx += 2
        elif low_tok == "name":
            if idx + 1 >= len(rest):
                raise ValueError(f"Missing route name in static route: {line!r}")
            idx += 2
        elif low_tok == "track":
            if idx + 1 >= len(rest) or not rest[idx + 1].isdigit():
                raise ValueError(f"Invalid track object in static route: {line!r}")
            track_id = int(rest[idx + 1])
            if not (1 <= track_id <= 1000):
                raise ValueError(f"Track object {track_id} out of range 1..1000")
            idx += 2
        elif low_tok == "permanent":
            idx += 1
        elif low_tok == "global":
            if vrf is not None:
                raise ValueError(
                    f"Next hop in global routing table from VRF {vrf!r} is not modelled: {line!r}"
                )
            idx += 1
        elif low_tok == "vrf":
            if idx + 1 >= len(rest):
                raise ValueError(f"Missing next-hop VRF name in static route: {line!r}")
            nh_vrf = rest[idx + 1]
            if nh_vrf != (vrf or "default"):
                raise ValueError(f"Next hop in another VRF ({nh_vrf}) is not modelled: {line!r}")
            idx += 2
        elif tok.isdigit() and distance is None:
            dist_val = int(tok)
            if not (1 <= dist_val <= 255):
                raise ValueError(f"Administrative distance {dist_val} out of range 1..255")
            distance = dist_val
            idx += 1
        else:
            raise ValueError(f"Unrecognised token {tok!r} in static route: {line!r}")

    return RouteEntry(
        vrf=vrf,
        prefix=str(net),
        protocol="static",
        next_hop=next_hop,
        interface=out_if,
        distance=distance,
        tag=tag,
        is_default=(str(net) == "0.0.0.0/0"),
        is_connected=False,
        evidence=[ev],
    )


def _parse_interface_ip_address(line: str) -> InterfaceAddress | None:
    rest = line.split(None, 2)[2].strip() if len(line.split(None, 2)) >= 3 else ""
    if not rest:
        raise ValueError(f"Missing address in {line!r}")
    tokens = rest.split()
    first = tokens[0]
    low_first = first.lower()
    if low_first in ("dhcp", "negotiated", "unnumbered"):
        return None

    idx = 1
    if "/" in first:
        cidr_str = first
    else:
        if idx >= len(tokens):
            raise ValueError(f"Missing subnet mask in {line!r}")
        cidr_str = f"{first}/{tokens[idx]}"
        idx += 1

    is_secondary = False
    while idx < len(tokens):
        tok = tokens[idx]
        low_tok = tok.lower()
        if low_tok == "secondary":
            is_secondary = True
            idx += 1
        else:
            raise ValueError(f"Unrecognised option {tok!r} in {line!r}")

    return InterfaceAddress(address=cidr_str, secondary=is_secondary)


def parse_ios_running_config(
    running_config: str,
    *,
    config_sha256: str | None = None,
    config_version_id: int | None = None,
    collected_at: datetime.datetime | None = None,
    deadline: float | None = None,
) -> IosConfigData:
    """Parse masked IOS / IOS-XE ``running-config`` into ``IosConfigData``."""
    effective_deadline = deadline if deadline is not None else (time.monotonic() + MAX_CONFIG_PARSE_SECONDS)
    data = IosConfigData()
    sha = validate_sha256_hex(config_sha256) if config_sha256 is not None else compute_sha256(running_config)
    if collected_at is not None and collected_at.tzinfo is None:
        raise ValueError("collected_at must be timezone-aware (UTC)")
    if config_version_id is not None and config_version_id < 1:
        raise ValueError("config_version_id must be >= 1")

    vlan_slots: dict[int, _VlanSlot] = {}
    if_slots: dict[str, _InterfaceSlot] = {}
    fhrp_slots: dict[tuple[str, Literal["hsrp", "vrrp"], int], _FhrpSlot] = {}
    vlan_parse_cache: dict[str, tuple[int, ...]] = {}
    vlanset_cache: dict[str, VlanSet] = {}
    saturated_vlan_exprs: set[str] = set()
    total_vlan_updates = 0
    vlan_budget_exceeded = False
    route_limit_exceeded = False

    section: str | None = None
    cur_vlan_id: int | None = None
    cur_router_proto: str | None = None
    cur_router_vrf: str | None = None
    cur_router_base_vrf: str | None = None
    cur_if_name: str | None = None
    cur_if_slot: _InterfaceSlot | None = None
    if_child_indent: int | None = None
    if_sub: str | None = None
    if_sub_group: int | None = None
    skip_until: str | None = None
    skip_mode: Literal["banner", "macro"] = "banner"

    po_members: dict[str, list[str]] = {}
    po_protocols: dict[str, Literal["lacp", "pagp", "on", "unknown"]] = {}
    po_evidence: dict[str, list[Evidence]] = {}

    def _close_section() -> None:
        nonlocal section, cur_vlan_id, cur_router_proto, cur_router_vrf, cur_router_base_vrf
        nonlocal cur_if_name, cur_if_slot, if_child_indent, if_sub, if_sub_group
        section = None
        cur_vlan_id = None
        cur_router_proto = None
        cur_router_vrf = None
        cur_router_base_vrf = None
        cur_if_name = None
        cur_if_slot = None
        if_child_indent = None
        if_sub = None
        if_sub_group = None

    def _record_fhrp(
        *,
        if_name: str,
        proto: Literal["hsrp", "vrrp"],
        group_id: int,
        ev: Evidence,
        vip: str | None = None,
        prio: int | None = None,
    ) -> None:
        key = (if_name, proto, group_id)
        slot = fhrp_slots.get(key)
        if slot is None:
            slot = _FhrpSlot(protocol=proto, group_id=group_id, interface=if_name)
            fhrp_slots[key] = slot
        if vip is not None and slot.virtual_ip is None:
            slot.virtual_ip = vip
        if prio is not None:
            slot.priority = prio
        _append_evidence(slot.evidence, ev)

    # Split on "\n" only: str.splitlines() also breaks on U+2028, NEL, FF, FS and a lone CR,
    # which would shift every later evidence line number (AUDIT-T8-9).
    for lineno, raw_line in enumerate(running_config.split("\n"), start=1):
        if lineno & 1023 == 0 and time.monotonic() > effective_deadline:
            _record_cfg_error(
                data,
                aspect="running_config",
                message=f"Config parse exceeded wall-clock budget at line {lineno}",
            )
            break
        raw_line = raw_line.removesuffix("\r")

        # Banner and macro bodies are free text, never configuration (AUDIT-T8-4, T8-17).
        if skip_until is not None:
            # A banner ends at its delimiter anywhere on the line; a macro body at a lone "@".
            if (skip_mode == "macro" and raw_line.strip() == "@") or (
                skip_mode == "banner" and skip_until in raw_line
            ):
                skip_until = None
            continue

        stripped = raw_line.strip(" \t")
        if not stripped or stripped.startswith("!"):
            # Only a top-level "!" ends a section; an indented " !" separates sub-blocks
            # (BGP address families, EVC service instances) inside it (AGY-T8-1).
            if stripped == "!" and not raw_line[:1].isspace():
                _close_section()
            elif section == "interface":
                if_sub = None
                if_sub_group = None
            continue

        if _CONTROL_RE.search(stripped):
            _record_cfg_error(
                data,
                aspect="running_config",
                message=f"Line {lineno}: forbidden control characters",
            )
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        is_top_level = indent == 0

        if is_top_level:
            _close_section()
            ev = _make_config_evidence(
                line_no=lineno,
                text=stripped,
                sha256=sha,
                config_version_id=config_version_id,
                collected_at=collected_at,
            )

            low = stripped.lower()
            if m_banner := _BANNER_RE.match(stripped):
                rest = m_banner.group(1)
                delim = "^C" if rest.startswith("^C") else rest[:1]
                if delim and delim not in rest[len(delim) :]:
                    skip_until = delim
                    skip_mode = "banner"
            elif low.startswith("macro name "):
                skip_until = "@"
                skip_mode = "macro"
            elif low.startswith("ip route static "):
                pass  # "ip route static bfd ..." and similar: not a route (AUDIT-T8-17)
            elif low == "spanning-tree mst configuration":
                data.has_l2_config = True
                section = "mst"
            elif low.startswith("hostname "):
                data.hostname = stripped.split(None, 1)[1].strip()
            elif low.startswith("version "):
                data.os_version = stripped.split(None, 1)[1].strip()
            elif low.startswith("ip vrf "):
                vrf_name = stripped.split(None, 2)[2].strip()
                if vrf_name:
                    data.vrfs.add(vrf_name)
                section = "vrf"
            elif low.startswith("vrf definition "):
                vrf_name = stripped.split(None, 2)[2].strip()
                if vrf_name:
                    data.vrfs.add(vrf_name)
                section = "vrf"
            elif low.startswith(
                (
                    "vlan internal allocation",
                    "vlan dot1q ",
                    "vlan access-map ",
                    "vlan filter ",
                    "vlan group ",
                    "vlan configuration ",
                )
            ):
                section = "vlan_misc"
            elif low.startswith("vlan "):
                data.has_l2_config = True
                vlan_arg = stripped.split(None, 1)[1].strip()
                if vlan_arg in saturated_vlan_exprs:
                    continue
                vlan_ids = vlan_parse_cache.get(vlan_arg)
                if vlan_ids is None:
                    try:
                        vlan_ids = tuple(VlanSet.parse(vlan_arg).to_list())
                    except ValueError as exc:
                        _record_cfg_error(data, aspect="vlans", message=str(exc))
                        continue
                    vlan_parse_cache[vlan_arg] = vlan_ids

                if len(vlan_ids) == 1 and vlan_arg.isdigit():
                    vid = vlan_ids[0]
                    slot_v = vlan_slots.get(vid)
                    if slot_v is None:
                        slot_v = _VlanSlot(vlan_id=vid, status="active", evidence=[ev])
                        vlan_slots[vid] = slot_v
                    else:
                        _append_evidence(slot_v.evidence, ev)
                    section = "vlan"
                    cur_vlan_id = vid
                    total_vlan_updates += 1
                else:
                    if total_vlan_updates + len(vlan_ids) > MAX_VLAN_UPDATES:
                        if not vlan_budget_exceeded:
                            vlan_budget_exceeded = True
                            _record_cfg_error(
                                data,
                                aspect="vlans",
                                message=f"VLAN expansion limit ({MAX_VLAN_UPDATES}) exceeded",
                            )
                        continue
                    total_vlan_updates += len(vlan_ids)
                    all_saturated = True
                    for vid in vlan_ids:
                        slot_v = vlan_slots.get(vid)
                        if slot_v is None:
                            vlan_slots[vid] = _VlanSlot(vlan_id=vid, status="active", evidence=[ev])
                            all_saturated = False
                        elif len(slot_v.evidence) < MAX_EVIDENCE_PER_FACT:
                            slot_v.evidence.append(ev)
                            if len(slot_v.evidence) < MAX_EVIDENCE_PER_FACT:
                                all_saturated = False
                    if all_saturated and len(vlan_ids) > 1:
                        saturated_vlan_exprs.add(vlan_arg)
            elif low.startswith("vtp mode "):
                data.has_l2_config = True
                m_tok = stripped.split()[2].lower()
                if m_tok in ("server", "client", "transparent", "off"):
                    data.vtp_mode = m_tok  # type: ignore[assignment]
                _append_evidence(data.vtp_evidence, ev)
            elif low.startswith("vtp domain "):
                data.has_l2_config = True
                vtp_dom = stripped.split(None, 2)[2].strip().strip('"')
                if text_ok(vtp_dom):
                    data.vtp_domain = vtp_dom
                else:
                    _record_cfg_error(data, aspect="vtp", message="VTP domain name is too long")
                _append_evidence(data.vtp_evidence, ev)
            elif low.startswith("vtp version "):
                data.has_l2_config = True
                v_tok = stripped.split()[2]
                if v_tok.isdigit() and 1 <= int(v_tok) <= 3:
                    data.vtp_version = int(v_tok)
                _append_evidence(data.vtp_evidence, ev)
            elif low.startswith("spanning-tree mode "):
                data.has_l2_config = True
                data.stp_mode = stripped.split(None, 2)[2].strip().lower()
                _append_evidence(data.stp_evidence, ev)
            elif m_stp_p := _STP_VLAN_PRIO_RE.match(stripped):
                data.has_l2_config = True
                prio_val = int(m_stp_p.group(2))
                try:
                    for vid in VlanSet.parse(m_stp_p.group(1)):
                        data.stp_priorities[vid] = prio_val
                    _append_evidence(data.stp_evidence, ev)
                except ValueError as exc:
                    _record_cfg_error(data, aspect="stp", message=str(exc))
            elif low.startswith("router "):
                section = "router"
                parts = stripped.split()
                cur_router_proto = parts[1].lower() if len(parts) > 1 else None
                m_rvrf = _ROUTER_VRF_RE.match(stripped)
                cur_router_base_vrf = m_rvrf.group(1) if m_rvrf else None  # AUDIT-T8-15
                cur_router_vrf = cur_router_base_vrf
            elif low.startswith("interface "):
                raw_if = stripped.split(None, 1)[1].strip()
                try:
                    norm_if = normalize_interface_name(raw_if)
                except ValueError as exc:
                    _record_cfg_error(data, aspect=f"interface:{raw_if}", message=str(exc))
                    continue
                section = "interface"
                cur_if_name = norm_if
                cur_if_slot = if_slots.get(norm_if)
                if cur_if_slot is None:
                    default_mode: Literal[
                        "access", "trunk", "dynamic_auto", "dynamic_desirable", "routed", "unknown"
                    ] = (
                        "routed"
                        if (norm_if.startswith("Vlan") or "." in norm_if or norm_if.startswith("Loopback"))
                        else "unknown"
                    )
                    cur_if_slot = _InterfaceSlot(evidence=[ev], mode=default_mode)
                    if_slots[norm_if] = cur_if_slot
                else:
                    _append_evidence(cur_if_slot.evidence, ev)
            elif low.startswith("ip route "):
                if len(data.routes) >= MAX_LIST_ITEMS:
                    if not route_limit_exceeded:
                        route_limit_exceeded = True
                        _record_cfg_error(
                            data,
                            aspect="routes",
                            message=f"Config static routes exceeded {MAX_LIST_ITEMS} limit",
                        )
                    continue
                try:
                    route_obj = _parse_ios_static_route(stripped, ev=ev)
                    if route_obj.vrf:
                        data.vrfs.add(route_obj.vrf)
                    data.routes.append(route_obj)
                except ValueError as exc:
                    _record_cfg_error(data, aspect="routes", message=str(exc))
            elif low == "archive":
                section = "archive"
                data.has_archive = True
                _append_evidence(data.archive_evidence, ev)
            continue

        # Indented line inside an open section
        ev = _make_config_evidence(
            line_no=lineno,
            text=stripped,
            sha256=sha,
            config_version_id=config_version_id,
            collected_at=collected_at,
        )

        low = stripped.lower()
        if section == "mst":
            if m_mst := _MST_INSTANCE_RE.match(stripped):
                try:
                    inst = int(m_mst.group(1))
                    vset = VlanSet.parse(m_mst.group(2))
                    prev = data.mst_instances.get(inst)
                    data.mst_instances[inst] = vset if prev is None else prev | vset
                    _append_evidence(data.stp_evidence, ev)
                except ValueError as exc:
                    _record_cfg_error(data, aspect="stp", message=str(exc))
            elif not _MST_OTHER_RE.match(stripped):
                _record_cfg_error(
                    data, aspect="stp", message=f"MST line not understood: {stripped!r}"
                )
        elif section == "vlan" and cur_vlan_id is not None:
            slot_v = vlan_slots[cur_vlan_id]
            _append_evidence(slot_v.evidence, ev)
            if low.startswith("name "):
                slot_v.name = stripped.split(None, 1)[1].strip()
            elif low == "state suspend":
                slot_v.status = "suspended"
            elif low == "state active":
                slot_v.status = "active"
            elif low == "shutdown":
                slot_v.status = "shutdown"
            elif low == "no shutdown":
                slot_v.status = "active"

        elif section == "router" and cur_router_proto is not None:
            if low.startswith("address-family ") and " vrf " in low:
                cur_router_vrf = low.split(" vrf ", 1)[1].strip().split()[0]
                # Preserve original case from stripped
                idx_vrf = stripped.lower().find(" vrf ")
                cur_router_vrf = stripped[idx_vrf + 5 :].strip().split()[0]
            elif low == "exit-address-family":
                cur_router_vrf = cur_router_base_vrf
            elif m_red := _REDIST_STATIC_RE.match(stripped):
                m_rm = _ROUTE_MAP_OPT_RE.search(m_red.group(1))
                if len(data.redistributions) < MAX_LIST_ITEMS:
                    data.redistributions.append(
                        RedistributionEntry(
                            vrf=cur_router_vrf,
                            target_protocol=cur_router_proto,
                            source_protocol="static",
                            route_map=m_rm.group(1) if m_rm else None,
                            evidence=[ev],
                        )
                    )

        elif section == "interface" and cur_if_name is not None and cur_if_slot is not None:
            # Lines deeper than the interface's own commands belong to a sub-block (VRRPv3
            # group, EVC service instance, ...) and are never interface commands (AUDIT-T8-16).
            if if_child_indent is None:
                if_child_indent = indent
            if indent > if_child_indent:
                if if_sub == "vrrp3" and if_sub_group is not None:
                    if m_v3a := _VRRP3_ADDR_RE.match(stripped):
                        _record_fhrp(
                            if_name=cur_if_name,
                            proto="vrrp",
                            group_id=if_sub_group,
                            ev=ev,
                            vip=m_v3a.group(1),
                        )
                    elif m_v3p := _VRRP3_PRIO_RE.match(stripped):
                        _record_fhrp(
                            if_name=cur_if_name,
                            proto="vrrp",
                            group_id=if_sub_group,
                            ev=ev,
                            prio=int(m_v3p.group(1)),
                        )
                continue
            if_sub = None
            if_sub_group = None
            fact_used = True
            if m_v3 := _VRRP3_GROUP_RE.match(stripped):
                if_sub = "vrrp3"
                if_sub_group = int(m_v3.group(1))
                fact_used = False
            elif low.startswith("standby ") and (m_st_ip := _STANDBY_IP_RE.match(stripped)):
                grp = int(m_st_ip.group(1)) if m_st_ip.group(1) else 0
                _record_fhrp(
                    if_name=cur_if_name,
                    proto="hsrp",
                    group_id=grp,
                    ev=ev,
                    vip=m_st_ip.group(2),
                )
                fact_used = False
            elif low.startswith("standby ") and (m_st_pr := _STANDBY_PRIO_RE.match(stripped)):
                grp = int(m_st_pr.group(1)) if m_st_pr.group(1) else 0
                _record_fhrp(
                    if_name=cur_if_name,
                    proto="hsrp",
                    group_id=grp,
                    ev=ev,
                    prio=int(m_st_pr.group(2)),
                )
                fact_used = False
            elif low.startswith("vrrp ") and (m_vr_ip := _VRRP_IP_RE.match(stripped)):
                _record_fhrp(
                    if_name=cur_if_name,
                    proto="vrrp",
                    group_id=int(m_vr_ip.group(1)),
                    ev=ev,
                    vip=m_vr_ip.group(2),
                )
                fact_used = False
            elif low.startswith("vrrp ") and (m_vr_pr := _VRRP_PRIO_RE.match(stripped)):
                _record_fhrp(
                    if_name=cur_if_name,
                    proto="vrrp",
                    group_id=int(m_vr_pr.group(1)),
                    ev=ev,
                    prio=int(m_vr_pr.group(2)),
                )
                fact_used = False
            elif low.startswith("description "):
                cur_if_slot.description = stripped.split(None, 1)[1].strip()
            elif low == "shutdown":
                cur_if_slot.admin_up = False
            elif low == "no shutdown":
                cur_if_slot.admin_up = True
            elif low == "no switchport":
                cur_if_slot.mode = "routed"
            elif low == "switchport":
                data.has_l2_config = True
            elif low == "switchport mode access":
                data.has_l2_config = True
                cur_if_slot.mode = "access"
                cur_if_slot.explicit_mode = True
            elif low == "switchport mode trunk":
                data.has_l2_config = True
                cur_if_slot.mode = "trunk"
                cur_if_slot.explicit_mode = True
            elif low == "switchport mode dynamic auto":
                data.has_l2_config = True
                cur_if_slot.mode = "dynamic_auto"
                cur_if_slot.explicit_mode = True
            elif low == "switchport mode dynamic desirable":
                data.has_l2_config = True
                cur_if_slot.mode = "dynamic_desirable"
                cur_if_slot.explicit_mode = True
            elif low == "switchport nonegotiate":
                data.has_l2_config = True
                cur_if_slot.dtp_mode = "nonegotiate"
            elif low.startswith("switchport trunk encapsulation ") and (
                m_te := _TRUNK_ENCAP_RE.match(stripped)
            ):
                data.has_l2_config = True
                cur_if_slot.trunk_encapsulation = m_te.group(1).lower()  # type: ignore[assignment]
            elif low.startswith("switchport access vlan "):
                data.has_l2_config = True
                tok = stripped.rsplit(None, 1)[-1]
                if tok.isdigit() and 1 <= int(tok) <= MAX_VLAN_ID:
                    cur_if_slot.access_vlan = int(tok)
                    if cur_if_slot.mode == "unknown":
                        cur_if_slot.mode = "access"
                else:
                    cur_if_slot.access_vlan = None
                    _record_cfg_error(
                        data,
                        aspect=f"interface:{cur_if_name}",
                        message=f"Invalid access VLAN in {stripped!r}",
                    )
            elif low.startswith("switchport voice vlan "):
                data.has_l2_config = True
                tok = stripped.rsplit(None, 1)[-1]
                if tok.isdigit() and 1 <= int(tok) <= MAX_VLAN_ID:
                    cur_if_slot.voice_vlan = int(tok)
                elif tok.lower() not in ("dot1p", "untagged", "none"):
                    cur_if_slot.voice_vlan = None
                    _record_cfg_error(
                        data,
                        aspect=f"interface:{cur_if_name}",
                        message=f"Invalid voice VLAN in {stripped!r}",
                    )
            elif low.startswith("switchport trunk native vlan "):
                data.has_l2_config = True
                tok = stripped.rsplit(None, 1)[-1]
                if tok.isdigit() and 1 <= int(tok) <= MAX_VLAN_ID:
                    cur_if_slot.native_vlan = int(tok)
                else:
                    cur_if_slot.native_vlan = None
                    _record_cfg_error(
                        data,
                        aspect=f"interface:{cur_if_name}",
                        message=f"Invalid native VLAN in {stripped!r}",
                    )
            elif low.startswith("switchport trunk allowed vlan "):
                data.has_l2_config = True
                expr = stripped.split("allowed vlan ", 1)[1].strip()
                low_expr = expr.lower()
                is_add = low_expr.startswith("add ")
                is_remove = low_expr.startswith("remove ")
                if is_add:
                    expr = expr[4:].strip()
                elif is_remove:
                    expr = expr[7:].strip()
                try:
                    parsed_set = vlanset_cache.get(expr)
                    if parsed_set is None:
                        parsed_set = VlanSet.parse(expr)
                        vlanset_cache[expr] = parsed_set
                    if is_add and cur_if_slot.allowed_vlans is not None:
                        cur_if_slot.allowed_vlans = cur_if_slot.allowed_vlans | parsed_set
                    elif is_remove:
                        base_set = (
                            cur_if_slot.allowed_vlans
                            if cur_if_slot.allowed_vlans is not None
                            else VlanSet.all()
                        )
                        cur_if_slot.allowed_vlans = base_set - parsed_set
                    else:
                        cur_if_slot.allowed_vlans = parsed_set
                except ValueError as exc:
                    cur_if_slot.allowed_vlans = None
                    _record_cfg_error(
                        data,
                        aspect=f"interface:{cur_if_name}",
                        message=str(exc),
                    )
            elif low.startswith("spanning-tree portfast"):
                data.has_l2_config = True
                pf_opts = low.split()[2:]
                if not pf_opts or set(pf_opts) <= {"edge", "trunk"}:
                    cur_if_slot.portfast = True
                elif pf_opts in (["disable"], ["network"]):
                    cur_if_slot.portfast = False  # AUDIT-T8-14
                else:
                    cur_if_slot.portfast = None
            elif low == "spanning-tree bpduguard enable":
                data.has_l2_config = True
                cur_if_slot.bpduguard = True
            elif low.startswith("switchport port-security"):
                data.has_l2_config = True
                cur_if_slot.port_security = True
                cur_if_slot.port_security_lines.append(stripped)
            elif low.startswith("channel-group ") and (m_cg := _CHANNEL_GROUP_RE.match(stripped)):
                data.has_l2_config = True
                po_name = f"Port-channel{int(m_cg.group(1))}"
                cur_if_slot.channel_group = po_name
                po_members.setdefault(po_name, []).append(cur_if_name)
                _append_evidence(po_evidence.setdefault(po_name, []), ev)
                proto_tok = (m_cg.group(2) or "").lower()
                if proto_tok in ("active", "passive"):
                    po_protocols[po_name] = "lacp"
                elif proto_tok in ("desirable", "auto"):
                    po_protocols[po_name] = "pagp"
                elif proto_tok == "on":
                    po_protocols[po_name] = "on"
            elif low.startswith(("ip vrf forwarding ", "vrf forwarding ")):
                idx_f = low.find("forwarding ")
                vrf_val = stripped[idx_f + len("forwarding ") :].strip()
                cur_if_slot.vrf = vrf_val
                if vrf_val:
                    data.vrfs.add(vrf_val)
            elif low.startswith("ip address "):
                try:
                    addr_obj = _parse_interface_ip_address(stripped)
                    if addr_obj is not None:
                        cur_if_slot.ip_addresses.append(addr_obj)
                        if cur_if_slot.mode == "unknown":
                            cur_if_slot.mode = "routed"
                except ValueError as exc:
                    _record_cfg_error(
                        data,
                        aspect=f"interface:{cur_if_name}",
                        message=str(exc),
                    )
            elif low.startswith("encapsulation ") and "second-dot1q" in low:
                cur_if_slot.encapsulation_vlan = None
                _record_cfg_error(
                    data,
                    aspect=f"interface:{cur_if_name}",
                    message=f"QinQ sub-interface encapsulation is not modelled: {stripped!r}",
                )
            elif low.startswith("encapsulation ") and (m_encap := _ENCAP_DOT1Q_RE.match(stripped)):
                cur_if_slot.encapsulation_vlan = int(m_encap.group(1))
                if cur_if_slot.mode == "unknown":
                    cur_if_slot.mode = "routed"
            elif low.startswith("ip policy route-map "):
                cur_if_slot.pbr_route_map = stripped.split(None, 3)[3].strip()
            else:
                fact_used = False

            if fact_used:
                _append_evidence(cur_if_slot.evidence, ev)

    _close_section()

    # Building the models is part of the budget too (AUDIT-T8-2): 5 MiB of interface stanzas
    # must not run past it after the line loop has finished.
    build_timed_out = False

    def _out_of_time(i: int) -> bool:
        nonlocal build_timed_out
        if not build_timed_out and i & 255 == 0 and time.monotonic() > effective_deadline:
            build_timed_out = True
            _record_cfg_error(
                data,
                aspect="running_config",
                message="Config parse exceeded wall-clock budget while building state",
            )
        return build_timed_out

    for i_v, (vid, slot_v) in enumerate(vlan_slots.items()):
        if _out_of_time(i_v):
            break
        try:
            data.vlans[vid] = VlanState(
                vlan_id=vid,
                name=slot_v.name,
                status=slot_v.status,
                evidence=slot_v.evidence,
            )
        except ValueError as exc:
            _record_cfg_error(data, aspect="vlans", message=f"VLAN {vid}: {exc}")

    for i_if, (name, slot) in enumerate(if_slots.items()):
        if _out_of_time(i_if):
            break
        try:
            native_vlan = slot.native_vlan
            if slot.mode == "trunk" and native_vlan is None:
                native_vlan = 1
            # IOS omits "no shutdown" from running-config: no "shutdown" line means admin up.
            admin_up = slot.admin_up if slot.admin_up is not None else True
            if (
                data.has_l2_config
                and admin_up
                and slot.mode not in ("routed",)
                and not (slot.mode == "access" and slot.explicit_mode)
                and _is_l2_capable_name(name)
            ):
                data.dtp_capable_ports.add(name)
            data.interfaces[name] = InterfaceState(
                name=name,
                admin_up=admin_up,
                status="admin_down" if slot.admin_up is False else "unknown",
                description=slot.description,
                switchport_mode=slot.mode,
                access_vlan=slot.access_vlan,
                voice_vlan=slot.voice_vlan,
                native_vlan=native_vlan,
                allowed_vlans=slot.allowed_vlans,
                trunk_encapsulation=slot.trunk_encapsulation,
                dtp_mode=slot.dtp_mode,
                portfast=slot.portfast,
                bpduguard=slot.bpduguard,
                port_security=slot.port_security,
                port_security_lines=slot.port_security_lines,
                channel_group=slot.channel_group,
                vrf=slot.vrf,
                ip_addresses=slot.ip_addresses,
                encapsulation_vlan=slot.encapsulation_vlan,
                pbr_route_map=slot.pbr_route_map,
                evidence=slot.evidence,
            )
        except ValueError as exc:
            _record_cfg_error(data, aspect=f"interface:{name}", message=f"Interface {name}: {exc}")

    for i_f, (key, fslot) in enumerate(fhrp_slots.items()):
        if _out_of_time(i_f):
            break
        if fslot.virtual_ip is None:
            continue
        if_name = key[0]
        fhrp_vrf: str | None = data.interfaces[if_name].vrf if if_name in data.interfaces else None
        try:
            data.fhrp.append(
                FhrpGroup(
                    protocol=fslot.protocol,
                    group_id=fslot.group_id,
                    interface=if_name,
                    vrf=fhrp_vrf,
                    virtual_ip=fslot.virtual_ip,
                    priority=fslot.priority,
                    evidence=fslot.evidence,
                )
            )
        except ValueError as exc:
            _record_cfg_error(data, aspect="fhrp", message=f"FHRP {if_name}: {exc}")

    for po_name in sorted(set(po_members) | {n for n in data.interfaces if n.startswith("Port-channel")}):
        po_iface = data.interfaces.get(po_name)
        members = po_members.get(po_name, [])
        evs_po = list(po_evidence.get(po_name, []))
        if po_iface and po_iface.evidence:
            evs_po = [*po_iface.evidence, *evs_po][:MAX_EVIDENCE_PER_FACT]
        if po_iface is not None and members:
            data.interfaces[po_name] = po_iface.model_copy(update={"channel_members": members})
        data.port_channels[po_name] = PortChannelState(
            name=po_name,
            members=members,
            protocol=po_protocols.get(po_name, "unknown"),
            evidence=evs_po,
        )

    return data
