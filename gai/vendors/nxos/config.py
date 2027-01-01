"""Section-tree parser for masked Cisco NX-OS running configurations (WP-22 T9)."""
from __future__ import annotations

import datetime
import ipaddress
import re
import time
from dataclasses import dataclass, field
from typing import Literal

from gai.netstate.evidence import Evidence, compute_sha256
from gai.netstate.ifnames import normalize_interface_name
from gai.netstate.metrics import record_parse_failure
from gai.netstate.model import (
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
)
from gai.netstate.vlanset import MAX_VLAN_ID, VlanSet

_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_SYSTEM_VLAN_RESERVE_RE = re.compile(
    r"^system\s+vlan\s+(\d+)(?:-(\d+))?\s+reserve\s*$",
    re.IGNORECASE,
)
_IP_ROUTE_CIDR_RE = re.compile(r"^ip\s+route\s+(\S+/\d+)\s+(.+)$", re.IGNORECASE)
_IP_ROUTE_MASK_RE = re.compile(
    r"^ip\s+route\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(.+)$",
    re.IGNORECASE,
)
_REDIST_STATIC_RE = re.compile(
    r"^redistribute\s+static(?:\s+route-map\s+(\S+))?\b",
    re.IGNORECASE,
)
_CHANNEL_GROUP_RE = re.compile(
    r"^channel-group\s+(\d+)(?:\s+mode\s+(active|passive|on))?\b",
    re.IGNORECASE,
)
_ENCAP_DOT1Q_RE = re.compile(r"^encapsulation\s+dot1q\s+(\d+)\b", re.IGNORECASE)

DEFAULT_NXOS_RESERVED_VLANS = "3968-4094"
MAX_EVIDENCE_PER_FACT = 16
MAX_VLAN_UPDATES = 500_000
MAX_CONFIG_PARSE_SECONDS = 4.5


def _append_evidence(target: list[Evidence], ev: Evidence) -> None:
    if len(target) < MAX_EVIDENCE_PER_FACT:
        target.append(ev)


@dataclass
class NxosConfigData:
    """Structured state extracted from NX-OS ``running-config``."""

    hostname: str | None = None
    os_version: str | None = None
    reserved_vlans: VlanSet = field(default_factory=lambda: VlanSet.parse(DEFAULT_NXOS_RESERVED_VLANS))
    reserved_evidence: list[Evidence] = field(default_factory=list)
    vlans: dict[int, VlanState] = field(default_factory=dict)
    interfaces: dict[str, InterfaceState] = field(default_factory=dict)
    port_channels: dict[str, PortChannelState] = field(default_factory=dict)
    vpc_domain_id: int | None = None
    vpc_role_priority: int | None = None
    vpc_evidence: list[Evidence] = field(default_factory=list)
    routes: list[RouteEntry] = field(default_factory=list)
    redistributions: list[RedistributionEntry] = field(default_factory=list)
    fhrp: list[FhrpGroup] = field(default_factory=list)
    has_archive: bool = False
    archive_evidence: list[Evidence] = field(default_factory=list)
    unknown_facts: list[UnknownFact] = field(default_factory=list)
    parse_errors: list[ParseErrorRecord] = field(default_factory=list)


@dataclass
class _VlanSlot:
    vlan_id: int
    name: str | None = None
    status: Literal["active", "suspended", "act/unsup", "shutdown", "unknown"] = "active"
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
    allowed_vlans_error: bool = False
    portfast: bool | None = None
    bpduguard: bool | None = None
    port_security: bool = False
    port_security_lines: list[str] = field(default_factory=list)
    channel_group: str | None = None
    vpc_id: int | None = None
    is_vpc_peer_link: bool = False
    vrf: str | None = None
    ip_addresses: list[InterfaceAddress] = field(default_factory=list)
    encapsulation_vlan: int | None = None
    pbr_route_map: str | None = None


def _safe_evidence(
    *,
    line_no: int,
    text: str,
    sha256: str,
    config_version_id: int | None,
    collected_at: datetime.datetime | None,
) -> Evidence | None:
    if _CONTROL_RE.search(text):
        return None
    return Evidence(
        source_kind="config_version",
        config_version_id=config_version_id,
        line_no=line_no,
        text=text[:4096],
        sha256=sha256,
        collected_at=collected_at,
    )


def _record_cfg_error(
    data: NxosConfigData,
    *,
    aspect: str,
    message: str,
) -> None:
    record_parse_failure("nxos", "running-config")
    msg = one_line(message)
    if len(data.parse_errors) < MAX_RECORDS:
        data.parse_errors.append(ParseErrorRecord(command="running-config", message=msg))
    if len(data.unknown_facts) < MAX_RECORDS:
        data.unknown_facts.append(
            UnknownFact(aspect=one_line(aspect, 64), reason=msg, command="running-config")
        )


def _parse_static_route(
    line: str,
    *,
    vrf: str | None,
    ev: Evidence,
) -> RouteEntry:
    if m_cidr := _IP_ROUTE_CIDR_RE.match(line):
        net = ipaddress.ip_network(m_cidr.group(1), strict=False)
        rest_str = m_cidr.group(2)
    elif m_mask := _IP_ROUTE_MASK_RE.match(line):
        net = ipaddress.ip_network(f"{m_mask.group(1)}/{m_mask.group(2)}", strict=False)
        rest_str = m_mask.group(3)
    else:
        raise ValueError(f"Unrecognised static route syntax: {line!r}")

    tokens = rest_str.split()
    if not tokens:
        raise ValueError(f"Missing next-hop or interface in static route: {line!r}")

    first = tokens[0]
    next_hop: str | None = None
    out_if: str | None = None
    try:
        ipaddress.ip_address(first)
        next_hop = first
    except ValueError:
        out_if = normalize_interface_name(first)

    idx = 1
    if out_if is not None and idx < len(tokens):
        try:
            ipaddress.ip_address(tokens[idx])
            next_hop = tokens[idx]
            idx += 1
        except ValueError:
            pass

    distance: int | None = None
    tag: int | None = None
    while idx < len(tokens):
        tok = tokens[idx]
        low_tok = tok.lower()
        if low_tok == "tag":
            if idx + 1 >= len(tokens) or not tokens[idx + 1].isdigit():
                raise ValueError(f"Invalid tag option in static route: {line!r}")
            tag = int(tokens[idx + 1])
            if tag > 4_294_967_295:
                raise ValueError(f"Route tag {tag} out of range 0..4294967295")
            idx += 2
        elif low_tok == "name":
            if idx + 1 >= len(tokens):
                raise ValueError(f"Missing route name in static route: {line!r}")
            idx += 2
        elif low_tok == "vrf":
            if idx + 1 >= len(tokens):
                raise ValueError(f"Missing VRF name in static route: {line!r}")
            nh_vrf = tokens[idx + 1]
            if nh_vrf != (vrf or "default"):
                # AUDIT-T9R-9: a next hop resolved in another VRF is not modelled; storing it as a
                # same-VRF next hop would be a wrong fact, so the route becomes unknown instead.
                raise ValueError(f"Next hop in another VRF ({nh_vrf}) is not modelled: {line!r}")
            idx += 2
        elif low_tok == "track":
            if idx + 1 >= len(tokens) or not tokens[idx + 1].isdigit():
                raise ValueError(f"Invalid track object in static route: {line!r}")
            idx += 2
        elif tok.isdigit() and distance is None:
            dist_val = int(tok)
            if not (1 <= dist_val <= 255):
                raise ValueError(f"Administrative distance {dist_val} out of range 1..255")
            distance = dist_val
            idx += 1
        else:
            if out_if is None and next_hop is not None:
                out_if = normalize_interface_name(tok)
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
    if low_first == "dhcp" or low_first == "unnumbered":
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
        elif low_tok in ("tag", "route-preference"):
            if idx + 1 >= len(tokens) or not tokens[idx + 1].isdigit():
                raise ValueError(f"Invalid {low_tok} value in {line!r}")
            idx += 2
        else:
            raise ValueError(f"Unrecognised option {tok!r} in {line!r}")

    return InterfaceAddress(address=cidr_str, secondary=is_secondary)


def _finalize_interface(
    name: str,
    slot: _InterfaceSlot,
    data: NxosConfigData,
) -> None:
    try:
        native_vlan = slot.native_vlan
        if slot.mode == "trunk" and native_vlan is None:
            native_vlan = 1

        iface = InterfaceState(
            name=name,
            admin_up=slot.admin_up,
            status="admin_down" if slot.admin_up is False else "unknown",
            description=slot.description,
            switchport_mode=slot.mode,
            access_vlan=slot.access_vlan,
            voice_vlan=slot.voice_vlan,
            native_vlan=native_vlan,
            allowed_vlans=slot.allowed_vlans,
            portfast=slot.portfast,
            bpduguard=slot.bpduguard,
            port_security=slot.port_security,
            port_security_lines=slot.port_security_lines,
            channel_group=slot.channel_group,
            vpc_id=slot.vpc_id,
            is_vpc_peer_link=slot.is_vpc_peer_link,
            vrf=slot.vrf,
            ip_addresses=slot.ip_addresses,
            encapsulation_vlan=slot.encapsulation_vlan,
            pbr_route_map=slot.pbr_route_map,
            evidence=slot.evidence,
        )
        data.interfaces[name] = iface
    except ValueError as exc:
        _record_cfg_error(data, aspect=f"interface:{name}", message=f"Interface {name}: {exc}")


def parse_nxos_running_config(
    running_config: str,
    *,
    config_sha256: str | None = None,
    config_version_id: int | None = None,
    collected_at: datetime.datetime | None = None,
    max_parse_seconds: float = MAX_CONFIG_PARSE_SECONDS,
) -> NxosConfigData:
    """Parse masked NX-OS ``running-config`` into ``NxosConfigData``."""
    t_start = time.monotonic()
    data = NxosConfigData()
    sha = config_sha256 or compute_sha256(running_config)

    vlan_slots: dict[int, _VlanSlot] = {}
    vlan_parse_cache: dict[str, tuple[int, ...]] = {}
    vlanset_cache: dict[str, VlanSet] = {}
    saturated_vlan_exprs: set[str] = set()
    total_vlan_updates = 0
    vlan_budget_exceeded = False

    section: str | None = None
    cur_vlan_id: int | None = None
    cur_vrf: str | None = None
    cur_router_proto: str | None = None
    cur_router_vrf: str | None = None
    cur_if_name: str | None = None
    cur_if_slot: _InterfaceSlot | None = None
    cur_fhrp_proto: Literal["hsrp", "vrrp"] | None = None
    cur_fhrp_group: int | None = None
    cur_fhrp_vip: str | None = None
    cur_fhrp_prio: int | None = None
    cur_fhrp_evs: list[Evidence] = []

    po_members: dict[str, list[str]] = {}
    po_protocols: dict[str, Literal["lacp", "pagp", "on", "unknown"]] = {}
    po_evidence: dict[str, list[Evidence]] = {}

    def _flush_fhrp() -> None:
        nonlocal cur_fhrp_proto, cur_fhrp_group, cur_fhrp_vip, cur_fhrp_prio, cur_fhrp_evs
        if (
            cur_fhrp_proto is not None
            and cur_fhrp_group is not None
            and cur_fhrp_vip is not None
            and cur_if_name
        ):
            vrf_val = cur_if_slot.vrf if cur_if_slot else None
            try:
                data.fhrp.append(
                    FhrpGroup(
                        protocol=cur_fhrp_proto,
                        group_id=cur_fhrp_group,
                        interface=cur_if_name,
                        vrf=vrf_val,
                        virtual_ip=cur_fhrp_vip,
                        priority=cur_fhrp_prio,
                        evidence=cur_fhrp_evs,
                    )
                )
            except ValueError as exc:
                _record_cfg_error(data, aspect="fhrp", message=f"FHRP {cur_if_name}: {exc}")
        cur_fhrp_proto = None
        cur_fhrp_group = None
        cur_fhrp_vip = None
        cur_fhrp_prio = None
        cur_fhrp_evs = []

    def _close_section() -> None:
        nonlocal section, cur_vlan_id, cur_vrf, cur_router_proto, cur_router_vrf
        nonlocal cur_if_name, cur_if_slot
        _flush_fhrp()
        if section == "interface" and cur_if_name and cur_if_slot is not None:
            _finalize_interface(cur_if_name, cur_if_slot, data)
        section = None
        cur_vlan_id = None
        cur_vrf = None
        cur_router_proto = None
        cur_router_vrf = None
        cur_if_name = None
        cur_if_slot = None

    for lineno, raw_line in enumerate(running_config.splitlines(), start=1):
        if lineno & 4095 == 0 and (time.monotonic() - t_start) > max_parse_seconds:
            _record_cfg_error(
                data,
                aspect="running_config",
                message=f"Config parse exceeded {max_parse_seconds:.1f}s wall-clock budget at line {lineno}",
            )
            break

        stripped = raw_line.strip()
        if not stripped or stripped.startswith("!"):
            if stripped == "!":
                _close_section()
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
            ev = _safe_evidence(
                line_no=lineno,
                text=stripped,
                sha256=sha,
                config_version_id=config_version_id,
                collected_at=collected_at,
            )
            if ev is None:
                continue

            low = stripped.lower()
            if low.startswith("hostname "):
                data.hostname = stripped.split(None, 1)[1].strip()
            elif low.startswith("version "):
                data.os_version = stripped.split(None, 1)[1].split(" Bios:", 1)[0].strip()
            elif m_res := _SYSTEM_VLAN_RESERVE_RE.match(stripped):
                start_v = int(m_res.group(1))
                end_v = int(m_res.group(2)) if m_res.group(2) else min(start_v + 127, MAX_VLAN_ID)
                try:
                    data.reserved_vlans = VlanSet.from_ids(range(start_v, min(end_v, MAX_VLAN_ID) + 1))
                    data.reserved_evidence = [ev]
                except ValueError as exc:
                    _record_cfg_error(data, aspect="vlans", message=str(exc))
            elif low == "vlan dot1q tag native":
                continue
            elif low.startswith("vlan configuration "):
                section = "vlan_config"
            elif low.startswith(("vlan access-map ", "vlan filter ")):
                section = "vlan_misc"
            elif low.startswith("vlan "):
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
            elif low.startswith("vrf context "):
                section = "vrf"
                cur_vrf = stripped.split(None, 2)[2].strip()
            elif low.startswith("vpc domain "):
                tok = stripped.split(None, 2)[2].strip()
                if tok.isdigit():
                    section = "vpc"
                    data.vpc_domain_id = int(tok)
                    _append_evidence(data.vpc_evidence, ev)
            elif low.startswith("router "):
                section = "router"
                parts = stripped.split()
                cur_router_proto = parts[1].lower() if len(parts) > 1 else None
                cur_router_vrf = None
            elif low.startswith("interface breakout "):
                continue
            elif low.startswith("interface "):
                raw_if = stripped.split(None, 1)[1].strip()
                try:
                    norm_if = normalize_interface_name(raw_if)
                except ValueError as exc:
                    _record_cfg_error(data, aspect=f"interface:{raw_if}", message=str(exc))
                    continue
                section = "interface"
                cur_if_name = norm_if
                cur_if_slot = _InterfaceSlot(
                    evidence=[ev],
                    mode="routed"
                    if (norm_if.startswith("Vlan") or "." in norm_if or norm_if.startswith("Loopback"))
                    else "unknown",
                )
            elif low.startswith("ip route "):
                try:
                    data.routes.append(_parse_static_route(stripped, vrf=None, ev=ev))
                except ValueError as exc:
                    _record_cfg_error(data, aspect="routes", message=str(exc))
            elif low == "archive":
                section = "archive"
                data.has_archive = True
                _append_evidence(data.archive_evidence, ev)
            continue

        # Indented line inside an open section
        ev = _safe_evidence(
            line_no=lineno,
            text=stripped,
            sha256=sha,
            config_version_id=config_version_id,
            collected_at=collected_at,
        )
        if ev is None:
            continue

        low = stripped.lower()
        if section == "vlan" and cur_vlan_id is not None:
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

        elif section == "vrf" and cur_vrf is not None:
            if low.startswith("ip route "):
                try:
                    data.routes.append(_parse_static_route(stripped, vrf=cur_vrf, ev=ev))
                except ValueError as exc:
                    _record_cfg_error(data, aspect="routes", message=str(exc))

        elif section == "vpc":
            if low.startswith("role priority "):
                tok = stripped.split()[-1]
                if tok.isdigit():
                    data.vpc_role_priority = int(tok)
                    _append_evidence(data.vpc_evidence, ev)

        elif section == "router" and cur_router_proto is not None:
            if indent <= 2 and low.startswith("vrf "):
                cur_router_vrf = stripped.split(None, 1)[1].strip()
            elif m_red := _REDIST_STATIC_RE.match(stripped):
                data.redistributions.append(
                    RedistributionEntry(
                        vrf=cur_router_vrf,
                        target_protocol=cur_router_proto,
                        source_protocol="static",
                        route_map=m_red.group(1),
                        evidence=[ev],
                    )
                )

        elif section == "interface" and cur_if_name is not None and cur_if_slot is not None:
            if indent <= 2:
                _flush_fhrp()

            if cur_fhrp_proto is not None and indent > 2:
                if low.startswith("ip "):
                    cur_fhrp_vip = stripped.split(None, 1)[1].strip().split()[0]
                    _append_evidence(cur_fhrp_evs, ev)
                elif low.startswith("address "):
                    cur_fhrp_vip = stripped.split(None, 1)[1].strip().split()[0]
                    _append_evidence(cur_fhrp_evs, ev)
                elif low.startswith("priority "):
                    ptok = stripped.split()[1]
                    if ptok.isdigit():
                        cur_fhrp_prio = int(ptok)
                        _append_evidence(cur_fhrp_evs, ev)
                continue

            fact_used = True
            if low.startswith("hsrp "):
                gtok = stripped.split()[1]
                if gtok.isdigit():
                    cur_fhrp_proto = "hsrp"
                    cur_fhrp_group = int(gtok)
                    cur_fhrp_evs = [ev]
                fact_used = False
            elif low.startswith("vrrp "):
                gtok = stripped.split()[1]
                if gtok.isdigit():
                    cur_fhrp_proto = "vrrp"
                    cur_fhrp_group = int(gtok)
                    cur_fhrp_evs = [ev]
                fact_used = False
            elif low.startswith("description "):
                cur_if_slot.description = stripped.split(None, 1)[1].strip()
            elif low == "shutdown":
                cur_if_slot.admin_up = False
            elif low == "no shutdown":
                cur_if_slot.admin_up = True
            elif low == "no switchport":
                cur_if_slot.mode = "routed"
            elif low == "switchport mode access":
                cur_if_slot.mode = "access"
            elif low == "switchport mode trunk":
                cur_if_slot.mode = "trunk"
            elif low.startswith("switchport access vlan "):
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
                tok = stripped.rsplit(None, 1)[-1]
                if tok.isdigit() and 1 <= int(tok) <= MAX_VLAN_ID:
                    cur_if_slot.voice_vlan = int(tok)
                else:
                    cur_if_slot.voice_vlan = None
                    _record_cfg_error(
                        data,
                        aspect=f"interface:{cur_if_name}",
                        message=f"Invalid voice VLAN in {stripped!r}",
                    )
            elif low.startswith("switchport trunk native vlan "):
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
                    cur_if_slot.allowed_vlans_error = False
                except ValueError as exc:
                    cur_if_slot.allowed_vlans = None
                    cur_if_slot.allowed_vlans_error = True
                    _record_cfg_error(
                        data,
                        aspect=f"interface:{cur_if_name}",
                        message=str(exc),
                    )
            elif low in ("spanning-tree port type edge", "spanning-tree portfast"):
                cur_if_slot.portfast = True
            elif low == "spanning-tree bpduguard enable":
                cur_if_slot.bpduguard = True
            elif low.startswith("switchport port-security"):
                cur_if_slot.port_security = True
                cur_if_slot.port_security_lines.append(stripped)
            elif m_cg := _CHANNEL_GROUP_RE.match(stripped):
                po_name = f"Port-channel{int(m_cg.group(1))}"
                cur_if_slot.channel_group = po_name
                po_members.setdefault(po_name, []).append(cur_if_name)
                _append_evidence(po_evidence.setdefault(po_name, []), ev)
                proto_tok = (m_cg.group(2) or "").lower()
                if proto_tok in ("active", "passive"):
                    po_protocols[po_name] = "lacp"
                elif proto_tok == "on":
                    po_protocols[po_name] = "on"
            elif low == "vpc peer-link":
                cur_if_slot.is_vpc_peer_link = True
            elif low.startswith("vpc "):
                vtok = stripped.split()[1]
                if vtok.isdigit():
                    cur_if_slot.vpc_id = int(vtok)
                else:
                    fact_used = False
            elif low.startswith("vrf member "):
                cur_if_slot.vrf = stripped.split(None, 2)[2].strip()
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
            elif m_encap := _ENCAP_DOT1Q_RE.match(stripped):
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

    # Build VlanState objects once at the end (no per-line model_copy)
    for vid, slot_v in vlan_slots.items():
        try:
            data.vlans[vid] = VlanState(
                vlan_id=vid,
                name=slot_v.name,
                status=slot_v.status,
                evidence=slot_v.evidence,
            )
        except ValueError as exc:
            _record_cfg_error(data, aspect="vlans", message=f"VLAN {vid}: {exc}")

    # Build PortChannelState entries from config channel-group + interface metadata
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
            vpc_id=po_iface.vpc_id if po_iface else None,
            is_peer_link=po_iface.is_vpc_peer_link if po_iface else False,
            evidence=evs_po,
        )

    return data
