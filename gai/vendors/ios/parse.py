"""Cisco IOS / IOS-XE vendor parsers combining running-config and show outputs (WP-22 T8)."""
from __future__ import annotations

import functools
import io
import pathlib
import re
import time
from typing import Any, Literal

import ntc_templates.parse as ntc_parse
import textfsm

from gai.netstate.evidence import Evidence, compute_sha256
from gai.netstate.ifnames import normalize_interface_name
from gai.netstate.metrics import record_parse_failure
from gai.netstate.model import (
    MAX_LIST_ITEMS,
    ArpEntry,
    FhrpGroup,
    InterfaceAddress,
    InterfaceState,
    MacEntry,
    NeighborLink,
    NetState,
    ParseErrorRecord,
    PortChannelState,
    RouteEntry,
    StpPortState,
    StpState,
    UnknownFact,
    VlanState,
    VtpState,
)
from gai.netstate.vlanset import MAX_VLAN_ID, VlanSet
from gai.sanitize import Sanitizer
from gai.vendors.contract import ShowOutputInput, StateInputs
from gai.vendors.ios.config import (
    MAX_EVIDENCE_PER_FACT,
    IosConfigData,
    parse_ios_running_config,
)

_TEMPLATE_DIR = pathlib.Path(__file__).resolve().parent / "templates"
_LINE_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_MULTILINE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_INVALID_INPUT_RE = re.compile(r"%\s*Invalid\s+input\s+detected\s+at\s+'\^'\s+marker", re.IGNORECASE)
_EMPTY_BANNER_RE = re.compile(
    r"^(?:%\s*LLDP\s+is\s+not\s+enabled|%\s*CDP\s+is\s+not\s+enabled|"
    r"No\s+spanning\s+tree\s+instances\s+exist\.?|"
    r"Total\s+Mac\s+Addresses\s+for\s+this\s+criterion:\s*0|"
    r"Total\s+(?:cdp\s+)?entries\s+displayed\s*:?\s*0|"
    r"Interface\s+Grp\s+Pri\s+P\s+State\s+Active\s+Standby\s+Virtual\s+IP|"
    r"Interface\s+Grp\s+Pri\s+Time\s+Own\s+Pre\s+State\s+Master\s+addr\s+Group\s+addr|"
    r"Protocol\s+Address\s+Age\s+\(min\)\s+Hardware\s+Addr\s+Type\s+Interface|"
    r"Vlan\s+Mac\s+Address\s+Type\s+Ports|"
    r"Mac\s+Address\s+Table)\b",
    re.IGNORECASE,
)
_L2_ONLY_COMMANDS = frozenset(
    {
        "show vlan brief",
        "show vtp status",
        "show interfaces trunk",
        "show interfaces switchport",
        "show etherchannel summary",
        "show interfaces status",
        "show mac address-table",
    }
)
# Commands IOS legitimately answers with zero bytes when nothing is configured.
_ZERO_BYTE_IS_VALID_COMMANDS = frozenset({"show standby brief", "show vrrp brief"})
_ARP_VRF_CMD_RE = re.compile(r"^show\s+ip\s+arp\s+vrf\s+(\S+)$", re.IGNORECASE)
_IOS_VERSION_FALLBACK_RE = re.compile(r"\bVersion\s+([^\s,]+)", re.IGNORECASE)
_INTERNAL_VIRTUAL_IF_RE = re.compile(
    r"^(?:NVI\d+|Virtual-Access\S+|Virtual-Template\S+|Async\S+)$",
    re.IGNORECASE,
)
_MAC_STD_ROW_RE = re.compile(
    r"^\s*(?:[*+R]\s+)?(\d+)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F:-]{12,17})\s+(\S+)\s+(\S+)\s*$"
)
_MAC_IGNORE_RE = re.compile(
    r"^(?:Mac\s+Address\s+Table|Vlan\s+Mac\s+Address|Total\s+Mac\s+Addresses|Displaying\s+entries|"
    r"Multicast\s+Entries|-+(?:\+-+)*|\s*$)",
    re.IGNORECASE,
)
_MAC_SPECIAL_PORTS = frozenset({"drop", "router", "switch", "cpu", "all", "none"})
_MAX_PARSE_SECONDS = 4.5
_MAX_TEXTFSM_LINES = 50_000

_ROUTE_PROTO_MAP: dict[str, str] = {
    "c": "connected",
    "l": "local",
    "s": "static",
    "r": "rip",
    "b": "bgp",
    "d": "eigrp",
    "o": "ospf",
    "i": "isis",
    "m": "mobile",
}

_STP_STATE_MAP: dict[
    str, Literal["forwarding", "blocking", "listening", "learning", "disabled", "unknown"]
] = {
    "FWD": "forwarding",
    "BLK": "blocking",
    "BKN": "blocking",
    "LIS": "listening",
    "LRN": "learning",
    "DIS": "disabled",
}


@functools.lru_cache(maxsize=16)
def _load_local_template_text(filename: str) -> str:
    return (_TEMPLATE_DIR / filename).read_text(encoding="utf-8")


def _parse_with_local_template(filename: str, text: str) -> list[dict[str, Any]]:
    tpl_text = _load_local_template_text(filename)
    fsm = textfsm.TextFSM(io.StringIO(tpl_text))
    return list(fsm.ParseTextToDicts(text))


def _parse_with_ntc(command: str, text: str) -> list[dict[str, Any]]:
    return list(ntc_parse.parse_output(platform="cisco_ios", command=command, data=text))


def _source_id_kwargs(show: ShowOutputInput) -> dict[str, Any]:
    if show.show_output_id is not None:
        return {"source_kind": "show_output", "show_output_id": show.show_output_id}
    if show.artifact_id is not None:
        return {"source_kind": "artifact", "artifact_id": show.artifact_id}
    return {"source_kind": "show_output"}


def _line_matches_needles(
    candidate: str,
    needles: tuple[str, ...],
    *,
    anchor_start: bool,
) -> bool:
    if not needles:
        return False
    for idx, needle in enumerate(needles):
        if idx == 0 and anchor_start:
            pat = re.compile(rf"^{re.escape(needle)}(?=$|\s|\()", re.IGNORECASE)
            if pat.match(candidate) is None:
                return False
        else:
            pat = re.compile(
                rf"(?<![A-Za-z0-9./-]){re.escape(needle)}(?![A-Za-z0-9./-])",
                re.IGNORECASE,
            )
            if pat.search(candidate) is None:
                return False
    return True


def _line_evidence(
    show: ShowOutputInput,
    lines: list[str],
    needles: tuple[str, ...],
    *,
    start_idx: int = 0,
    anchor_start: bool = False,
) -> tuple[Evidence, int]:
    """Find the matching line using token boundaries and build an ``Evidence``."""
    clean_needles = tuple(n.strip() for n in needles if n and n.strip())
    sha = show.sha256 or compute_sha256(show.text)
    for pass_start in (start_idx, 0):
        for idx in range(pass_start, len(lines)):
            candidate = lines[idx].strip()
            if not candidate or _LINE_CONTROL_RE.search(candidate):
                continue
            if _line_matches_needles(candidate, clean_needles, anchor_start=anchor_start):
                return (
                    Evidence(
                        **_source_id_kwargs(show),
                        command=show.command,
                        line_no=idx + 1,
                        text=candidate[:4096],
                        sha256=sha,
                        collected_at=show.collected_at,
                    ),
                    idx + 1,
                )
    raise ValueError(f"Could not locate evidence line matching {clean_needles!r} in {show.command}")


def _append_evidence(target: list[Evidence], ev: Evidence) -> list[Evidence]:
    if len(target) >= MAX_EVIDENCE_PER_FACT:
        return target
    return [*target, ev]


def _safe_norm_if(raw: str) -> str | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        return normalize_interface_name(cleaned)
    except ValueError:
        return None


def _is_effectively_empty(text: str) -> bool:
    non_empty = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not non_empty:
        return True
    return all(_EMPTY_BANNER_RE.match(ln) or set(ln) <= {"-", " ", "+"} for ln in non_empty)


def _is_empty_etherchannel(text: str) -> bool:
    return bool(re.search(r"Number\s+of\s+channel-groups\s+in\s+use:\s*0\b", text, re.IGNORECASE))


def _is_l2_unsupported_on_router(
    show: ShowOutputInput,
    cfg_data: IosConfigData,
    has_running_config: bool,
) -> bool:
    cmd_low = show.command.strip().lower()
    if cmd_low not in _L2_ONLY_COMMANDS:
        return False
    if has_running_config and not cfg_data.has_l2_config and _INVALID_INPUT_RE.search(show.text):
        return True
    return False


def _find_show(inputs: StateInputs, *commands: str) -> ShowOutputInput | None:
    low_map = {k.strip().lower(): v for k, v in inputs.show_outputs.items()}
    for cmd in commands:
        if cmd in inputs.show_outputs:
            return inputs.show_outputs[cmd]
        if cmd.lower() in low_map:
            return low_map[cmd.lower()]
    return None


def _record_failure(
    *,
    show: ShowOutputInput,
    aspect: str,
    message: str,
    unknown_facts: list[UnknownFact],
    parse_errors: list[ParseErrorRecord],
) -> None:
    record_parse_failure("ios", show.command)
    parse_errors.append(
        ParseErrorRecord(
            command=show.command,
            message=message[:512],
            show_output_id=show.show_output_id,
            artifact_id=show.artifact_id,
        )
    )
    unknown_facts.append(
        UnknownFact(
            aspect=aspect[:64],
            reason=message[:512],
            command=show.command,
        )
    )


def _map_vlan_status(raw: str) -> Literal["active", "suspended", "act/unsup", "shutdown", "unknown"]:
    low = raw.strip().lower()
    if low == "active":
        return "active"
    if low in ("suspend", "suspended"):
        return "suspended"
    if low == "act/unsup":
        return "act/unsup"
    if "shut" in low:
        return "shutdown"
    return "unknown"


def _map_if_status(
    raw: str,
) -> tuple[Literal["up", "down", "admin_down", "err_disabled", "unknown"], bool | None, bool | None]:
    low = raw.strip().lower()
    if low in ("connected", "up"):
        return "up", True, True
    if low in ("disabled", "admindown", "admin-down"):
        return "admin_down", False, False
    if low in ("err-disabled", "errdisabled"):
        return "err_disabled", None, False
    if low in ("notconnect", "down", "sfpabsent", "noopermem", "xcvrabsent", "inactive"):
        return "down", None, False
    return "unknown", None, None


def _map_hsrp_state(
    raw: str,
) -> Literal["active", "standby", "master", "backup", "init", "listen", "unknown"]:
    low = raw.strip().lower()
    if low.startswith("active"):
        return "active"
    if low.startswith("standby"):
        return "standby"
    if low.startswith("init"):
        return "init"
    if low.startswith("listen"):
        return "listen"
    return "unknown"


def _map_vrrp_state(
    raw: str,
) -> Literal["active", "standby", "master", "backup", "init", "listen", "unknown"]:
    low = raw.strip().lower()
    if low.startswith("master"):
        return "master"
    if low.startswith("backup"):
        return "backup"
    if low.startswith("init"):
        return "init"
    return "unknown"


def _parse_show_table(
    show: ShowOutputInput,
    *,
    cfg_data: IosConfigData,
    has_running_config: bool,
    deadline: float,
    local_template: str | None = None,
    ntc_command: str | None = None,
    aspect: str,
    unknown_facts: list[UnknownFact],
    parse_errors: list[ParseErrorRecord],
) -> tuple[list[dict[str, Any]], bool]:
    """Run local or ntc-templates TextFSM parser safely; return ``(rows, ok)``."""
    if _MULTILINE_CONTROL_RE.search(show.text):
        _record_failure(
            show=show,
            aspect=aspect,
            message="Output contains forbidden control characters",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        return [], False
    if time.monotonic() > deadline:
        _record_failure(
            show=show,
            aspect=aspect,
            message=f"Parse time budget used up before {show.command}",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        return [], False
    if show.text.count("\n") > _MAX_TEXTFSM_LINES:
        _record_failure(
            show=show,
            aspect=aspect,
            message=f"{show.command} output has more than {_MAX_TEXTFSM_LINES} lines; not parsed",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        return [], False

    if _is_l2_unsupported_on_router(show, cfg_data, has_running_config):
        return [], True

    cmd_low = show.command.strip().lower()
    if not show.text.strip():
        if cmd_low in _ZERO_BYTE_IS_VALID_COMMANDS:
            return [], True
        if cmd_low == "show interfaces trunk" and has_running_config and not any(
            i.switchport_mode == "trunk" for i in cfg_data.interfaces.values()
        ):
            return [], True
        _record_failure(
            show=show,
            aspect=aspect,
            message=f"Empty output for {show.command}",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        return [], False

    if _is_effectively_empty(show.text):
        if cmd_low in (
            "show version",
            "show vlan brief",
            "show vtp status",
            "show ip interface brief",
            "show interfaces status",
            "show ip route",
            "show ip route vrf *",
            "show interfaces switchport",
        ):
            _record_failure(
                show=show,
                aspect=aspect,
                message=f"Empty output for {show.command}",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            return [], False
        return [], True

    try:
        rows = (
            _parse_with_local_template(local_template, show.text)
            if local_template
            else _parse_with_ntc(ntc_command or show.command, show.text)
        )
    except Exception as exc:  # noqa: BLE001 - parser errors must isolate to dependent facts
        _record_failure(
            show=show,
            aspect=aspect,
            message=f"Parse error in {show.command}: {exc}",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        return [], False

    if not rows:
        if cmd_low == "show etherchannel summary" and _is_empty_etherchannel(show.text):
            return [], True
        _record_failure(
            show=show,
            aspect=aspect,
            message=f"Unrecognised non-empty output for {show.command}",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        return [], False
    return rows, True


def _parse_mac_table_fast(
    show_mac: ShowOutputInput,
    *,
    cfg_data: IosConfigData,
    has_running_config: bool,
    deadline: float,
    unknown_facts: list[UnknownFact],
    parse_errors: list[ParseErrorRecord],
) -> list[MacEntry]:
    """Fast linear-time parser for IOS ``show mac address-table`` (bounded for 5 MB outputs)."""
    if _MULTILINE_CONTROL_RE.search(show_mac.text):
        _record_failure(
            show=show_mac,
            aspect="mac_table",
            message="Output contains forbidden control characters",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        return []
    if _is_l2_unsupported_on_router(show_mac, cfg_data, has_running_config):
        return []
    if not show_mac.text.strip():
        _record_failure(
            show=show_mac,
            aspect="mac_table",
            message=f"Empty output for {show_mac.command}",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        return []
    if _is_effectively_empty(show_mac.text):
        return []

    sha = show_mac.sha256 or compute_sha256(show_mac.text)
    source_kw = _source_id_kwargs(show_mac)
    collected_at = show_mac.collected_at
    cmd = show_mac.command
    norm_cache: dict[str, str | None] = {}
    entries: list[MacEntry] = []
    saw_header = False
    unrecognised_lines = 0
    row_error_msg: str | None = None

    for lineno, raw_line in enumerate(show_mac.text.splitlines(), start=1):
        if lineno & 4095 == 0 and time.monotonic() > deadline:
            _record_failure(
                show=show_mac,
                aspect="mac_table",
                message="MAC table parse exceeded wall-clock budget",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            return entries

        stripped = raw_line.strip()
        if not stripped:
            continue

        m = _MAC_STD_ROW_RE.match(stripped)
        if m is None:
            if _MAC_IGNORE_RE.match(stripped):
                saw_header = True
            else:
                unrecognised_lines += 1
                if row_error_msg is None:
                    row_error_msg = f"Unrecognised MAC table line {lineno}: {stripped[:120]}"
            continue

        vid_raw, mac_addr, type_raw, port_raw = m.groups()
        if port_raw.lower() in _MAC_SPECIAL_PORTS:
            continue

        if port_raw not in norm_cache:
            norm_cache[port_raw] = _safe_norm_if(port_raw)
        port_norm = norm_cache[port_raw]
        if port_norm is None:
            if row_error_msg is None:
                row_error_msg = f"Invalid port {port_raw!r} on MAC table line {lineno}"
            continue

        if len(entries) >= MAX_LIST_ITEMS:
            _record_failure(
                show=show_mac,
                aspect="mac_table",
                message=f"MAC table exceeded {MAX_LIST_ITEMS} entry limit",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            return entries

        t_low = type_raw.lower()
        etype: Literal["dynamic", "static", "unknown"] = (
            t_low if t_low in ("dynamic", "static") else "unknown"  # type: ignore[assignment]
        )
        ev = Evidence(
            **source_kw,
            command=cmd,
            line_no=lineno,
            text=stripped[:4096],
            sha256=sha,
            collected_at=collected_at,
        )
        try:
            entries.append(
                MacEntry(
                    vlan=int(vid_raw),
                    mac=mac_addr,
                    port=port_norm,
                    entry_type=etype,
                    evidence=[ev],
                )
            )
        except ValueError as exc:
            if row_error_msg is None:
                row_error_msg = f"MAC row {lineno}: {exc}"

    if not entries and not saw_header:
        _record_failure(
            show=show_mac,
            aspect="mac_table",
            message=row_error_msg or f"Unrecognised non-empty output for {cmd}",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
    elif row_error_msg is not None and (unrecognised_lines > 0 or entries):
        _record_failure(
            show=show_mac,
            aspect="mac_table",
            message=row_error_msg,
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
    return entries


def _parse_arp_show(
    show_arp: ShowOutputInput,
    *,
    vrf_override: str | None,
    interfaces: dict[str, InterfaceState],
    cfg_data: IosConfigData,
    has_running_config: bool,
    deadline: float,
    arp_table: list[ArpEntry],
    unknown_facts: list[UnknownFact],
    parse_errors: list[ParseErrorRecord],
) -> None:
    rows, ok = _parse_show_table(
        show_arp,
        cfg_data=cfg_data,
        has_running_config=has_running_config,
        deadline=deadline,
        ntc_command="show ip arp",
        aspect="arp_table",
        unknown_facts=unknown_facts,
        parse_errors=parse_errors,
    )
    if not ok:
        return

    lines = show_arp.text.splitlines()
    cursor = 0
    for idx, row in enumerate(rows):
        if idx & 4095 == 0 and time.monotonic() > deadline:
            _record_failure(
                show=show_arp,
                aspect="arp_table",
                message="ARP parse exceeded wall-clock budget",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            return
        if len(arp_table) >= MAX_LIST_ITEMS:
            _record_failure(
                show=show_arp,
                aspect="arp_table",
                message=f"ARP table exceeded {MAX_LIST_ITEMS} entry limit",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            return

        ip_raw = str(row.get("ip_address", "")).strip()
        if not ip_raw:
            continue
        mac_raw = str(row.get("mac_address", "")).strip()
        if_raw = str(row.get("interface", "")).strip()
        if_norm = _safe_norm_if(if_raw)
        if if_raw and if_norm is None:
            _record_failure(
                show=show_arp,
                aspect="arp_table",
                message=f"Invalid ARP interface {if_raw!r}",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            continue

        vrf_val = vrf_override
        if vrf_val is None and if_norm and if_norm in interfaces:
            vrf_val = interfaces[if_norm].vrf
        try:
            ev, cursor = _line_evidence(show_arp, lines, (ip_raw,), start_idx=cursor)
        except ValueError as exc:
            _record_failure(
                show=show_arp,
                aspect="arp_table",
                message=str(exc),
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            continue

        incomplete = not mac_raw or mac_raw.lower() == "incomplete"
        try:
            arp_table.append(
                ArpEntry(
                    ip=ip_raw,
                    mac=None if incomplete else mac_raw,
                    interface=if_norm,
                    vrf=vrf_val,
                    state="incomplete" if incomplete else "resolved",
                    evidence=[ev],
                )
            )
        except ValueError as exc:
            _record_failure(
                show=show_arp,
                aspect="arp_table",
                message=f"ARP {ip_raw}: {exc}",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )


def _parse_route_show(
    show_route: ShowOutputInput,
    *,
    cfg_data: IosConfigData,
    has_running_config: bool,
    deadline: float,
    rib_routes: list[RouteEntry],
    seen_route_keys: set[tuple[str | None, str, str, str | None, str | None]],
    unknown_facts: list[UnknownFact],
    parse_errors: list[ParseErrorRecord],
) -> None:
    rows, ok = _parse_show_table(
        show_route,
        cfg_data=cfg_data,
        has_running_config=has_running_config,
        deadline=deadline,
        ntc_command="show ip route",
        aspect="routes",
        unknown_facts=unknown_facts,
        parse_errors=parse_errors,
    )
    if not ok:
        return

    lines = show_route.text.splitlines()
    cursor = 0
    for idx, row in enumerate(rows):
        if idx & 4095 == 0 and time.monotonic() > deadline:
            _record_failure(
                show=show_route,
                aspect="routes",
                message="Route table parse exceeded wall-clock budget",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            return
        if len(rib_routes) >= MAX_LIST_ITEMS:
            _record_failure(
                show=show_route,
                aspect="routes",
                message=f"Route table exceeded {MAX_LIST_ITEMS} entry limit",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            return

        net_raw = str(row.get("network", "")).strip()
        plen_raw = str(row.get("prefix_length", "")).strip()
        if not net_raw or not plen_raw.isdigit():
            continue
        prefix = f"{net_raw}/{plen_raw}"
        proto_code = str(row.get("protocol", "")).strip().lower()
        route_proto = _ROUTE_PROTO_MAP.get(proto_code, proto_code or "unknown")
        vrf_raw = str(row.get("vrf", "")).strip()
        vrf_val = None if vrf_raw in ("", "default") else vrf_raw
        nh_vrf = str(row.get("nexthop_vrf", "")).strip()
        if nh_vrf and nh_vrf != (vrf_val or "default"):
            _record_failure(
                show=show_route,
                aspect="routes",
                message=f"Next hop in another VRF ({nh_vrf}) is not modelled for {prefix}",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            continue

        nh_ip = str(row.get("nexthop_ip", "")).strip() or None
        nh_if_raw = str(row.get("nexthop_if", "")).strip()
        nh_if = _safe_norm_if(nh_if_raw)
        if nh_if_raw and nh_if is None:
            _record_failure(
                show=show_route,
                aspect="routes",
                message=f"Invalid route next-hop interface {nh_if_raw!r}",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            continue

        dist_raw = str(row.get("distance", "")).strip()
        metric_raw = str(row.get("metric", "")).strip()
        try:
            ev, cursor = _line_evidence(show_route, lines, (prefix,), start_idx=cursor)
        except ValueError:
            try:
                ev, cursor = _line_evidence(show_route, lines, (net_raw,), start_idx=cursor)
            except ValueError as exc:
                _record_failure(
                    show=show_route,
                    aspect="routes",
                    message=str(exc),
                    unknown_facts=unknown_facts,
                    parse_errors=parse_errors,
                )
                continue

        dedup_key = (vrf_val, prefix, route_proto, nh_ip, nh_if)
        if dedup_key in seen_route_keys:
            continue
        seen_route_keys.add(dedup_key)

        try:
            rib_routes.append(
                RouteEntry(
                    vrf=vrf_val,
                    prefix=prefix,
                    protocol=route_proto,
                    next_hop=nh_ip,
                    interface=nh_if,
                    distance=int(dist_raw) if dist_raw.isdigit() else None,
                    metric=int(metric_raw) if metric_raw.isdigit() else None,
                    is_default=(prefix == "0.0.0.0/0"),
                    is_connected=(route_proto in ("connected", "local")),
                    evidence=[ev],
                )
            )
        except ValueError as exc:
            _record_failure(
                show=show_route,
                aspect="routes",
                message=f"Route {prefix}: {exc}",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )


def parse_ios_state(inputs: StateInputs) -> NetState:
    """Parse Cisco IOS / IOS-XE masked ``running-config`` and ``show`` outputs into ``NetState``."""
    deadline = time.monotonic() + _MAX_PARSE_SECONDS
    unknown_facts: list[UnknownFact] = []
    parse_errors: list[ParseErrorRecord] = []
    has_running_config = inputs.running_config is not None

    if inputs.running_config is not None:
        Sanitizer().verify_no_secrets(inputs.running_config)
        cfg_data = parse_ios_running_config(
            inputs.running_config,
            config_sha256=inputs.config_sha256,
            config_version_id=inputs.config_version_id,
            collected_at=inputs.config_collected_at,
            deadline=deadline,
        )
        unknown_facts.extend(cfg_data.unknown_facts)
        parse_errors.extend(cfg_data.parse_errors)
    else:
        cfg_data = parse_ios_running_config("", deadline=deadline)
        unknown_facts.append(
            UnknownFact(aspect="running_config", reason="running_config not provided")
        )

    vlans = dict(cfg_data.vlans)
    interfaces = dict(cfg_data.interfaces)
    port_channels = dict(cfg_data.port_channels)
    os_version = cfg_data.os_version
    vtp_state: VtpState | None = (
        VtpState(
            mode=cfg_data.vtp_mode,
            version=cfg_data.vtp_version,
            domain=cfg_data.vtp_domain,
            evidence=cfg_data.vtp_evidence,
        )
        if cfg_data.vtp_mode != "unknown" or cfg_data.vtp_domain is not None
        else None
    )
    stp_mode = cfg_data.stp_mode
    stp_roots: dict[int, str] = {}
    stp_prios: dict[int, int] = dict(cfg_data.stp_priorities)
    stp_ports: list[StpPortState] = []
    stp_evs: list[Evidence] = list(cfg_data.stp_evidence)

    fhrp_groups: list[FhrpGroup] = []
    neighbors: list[NeighborLink] = []
    mac_table: list[MacEntry] = []
    arp_table: list[ArpEntry] = []
    routes: list[RouteEntry] = list(cfg_data.routes)

    # 1. show version
    if show_ver := _find_show(inputs, "show version"):
        rows, ok = _parse_show_table(
            show_ver,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            ntc_command="show version",
            aspect="os_version",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            ver_str = str(rows[0].get("version", "")).strip()
            if not ver_str:
                m_ver = _IOS_VERSION_FALLBACK_RE.search(show_ver.text)
                if m_ver:
                    ver_str = m_ver.group(1).strip()
            if ver_str:
                os_version = ver_str

    # 2. show vlan brief
    if show_vlan := _find_show(inputs, "show vlan brief"):
        rows, ok = _parse_show_table(
            show_vlan,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            ntc_command="show vlan",
            aspect="vlans",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_vlan.text.splitlines()
            cursor = 0
            for row in rows:
                vid_raw = str(row.get("vlan_id", "")).strip()
                if not vid_raw.isdigit():
                    continue
                vid = int(vid_raw)
                try:
                    ev, cursor = _line_evidence(
                        show_vlan, lines, (vid_raw,), start_idx=cursor, anchor_start=True
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_vlan,
                        aspect="vlans",
                        message=str(exc),
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                norm_ports = [
                    p for raw_p in row.get("interfaces", []) if (p := _safe_norm_if(str(raw_p))) is not None
                ]
                v_name = str(row.get("vlan_name", "")).strip() or None
                v_status = _map_vlan_status(str(row.get("status", "")))
                existing = vlans.get(vid)
                try:
                    if existing is None:
                        vlans[vid] = VlanState(
                            vlan_id=vid, name=v_name, status=v_status, ports=norm_ports, evidence=[ev]
                        )
                    else:
                        vlans[vid] = existing.model_copy(
                            update={
                                "name": existing.name or v_name,
                                "status": v_status,
                                "ports": norm_ports or existing.ports,
                                "evidence": _append_evidence(existing.evidence, ev),
                            }
                        )
                except ValueError as exc:
                    _record_failure(
                        show=show_vlan,
                        aspect="vlans",
                        message=f"VLAN {vid}: {exc}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )

    # 3. show vtp status
    if show_vtp := _find_show(inputs, "show vtp status"):
        rows, ok = _parse_show_table(
            show_vtp,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            ntc_command="show vtp status",
            aspect="vtp",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            row = rows[0]
            lines = show_vtp.text.splitlines()
            vtp_ev: Evidence | None = None
            try:
                vtp_ev, _ = _line_evidence(show_vtp, lines, ("VTP Operating Mode",))
            except ValueError as exc:
                _record_failure(
                    show=show_vtp,
                    aspect="vtp",
                    message=str(exc),
                    unknown_facts=unknown_facts,
                    parse_errors=parse_errors,
                )
            if vtp_ev is not None:
                mode_raw = str(row.get("mode", "")).strip().lower()
                mode: Literal["server", "client", "transparent", "off", "unknown"] = (
                    mode_raw if mode_raw in ("server", "client", "transparent", "off") else "unknown"  # type: ignore[assignment]
                )
                ver_raw = str(row.get("version", "")).strip()
                rev_raw = str(row.get("revision_number", "")).strip()
                dom_raw = str(row.get("domain", "")).strip()
                prun_raw = str(row.get("pruning", "")).strip().lower()
                prun_val = True if prun_raw == "enabled" else (False if prun_raw == "disabled" else None)
                vtp_state = VtpState(
                    mode=mode,
                    version=int(ver_raw) if ver_raw.isdigit() and 1 <= int(ver_raw) <= 3 else None,
                    domain=dom_raw if dom_raw and dom_raw.lower() != "none" else None,
                    revision=int(rev_raw) if rev_raw.isdigit() else None,
                    pruning_mode=prun_val,
                    evidence=[vtp_ev],
                )

    # 4. show interfaces status
    if show_if_status := _find_show(inputs, "show interfaces status"):
        rows, ok = _parse_show_table(
            show_if_status,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            ntc_command="show interfaces status",
            aspect="interfaces_status",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_if_status.text.splitlines()
            cursor = 0
            for row in rows:
                if time.monotonic() > deadline:
                    _record_failure(
                        show=show_if_status,
                        aspect="interfaces_status",
                        message="Interfaces status parse exceeded wall-clock budget",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    break
                raw_port = str(row.get("port", "")).strip()
                norm_port = _safe_norm_if(raw_port)
                if norm_port is None:
                    if raw_port:
                        _record_failure(
                            show=show_if_status,
                            aspect="interfaces_status",
                            message=f"Invalid port name {raw_port!r}",
                            unknown_facts=unknown_facts,
                            parse_errors=parse_errors,
                        )
                    continue
                try:
                    ev, cursor = _line_evidence(
                        show_if_status, lines, (raw_port,), start_idx=cursor, anchor_start=True
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_if_status,
                        aspect=f"interface:{norm_port}",
                        message=str(exc),
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                st, admin_up, oper_up = _map_if_status(str(row.get("status", "")))
                desc = str(row.get("name", "")).strip()
                desc_val = desc if desc and desc != "--" else None
                existing_if = interfaces.get(norm_port)
                if existing_if is None:
                    interfaces[norm_port] = InterfaceState(
                        name=norm_port,
                        status=st,
                        admin_up=admin_up,
                        oper_up=oper_up,
                        description=desc_val,
                        evidence=[ev],
                    )
                else:
                    interfaces[norm_port] = existing_if.model_copy(
                        update={
                            "status": st if st != "unknown" else existing_if.status,
                            "admin_up": admin_up if admin_up is not None else existing_if.admin_up,
                            "oper_up": oper_up if oper_up is not None else existing_if.oper_up,
                            "description": existing_if.description or desc_val,
                            "evidence": _append_evidence(existing_if.evidence, ev),
                        }
                    )

    # 5. show interfaces switchport
    if show_swp := _find_show(inputs, "show interfaces switchport"):
        rows, ok = _parse_show_table(
            show_swp,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            ntc_command="show interfaces switchport",
            aspect="switchport",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_swp.text.splitlines()
            cursor = 0
            for row in rows:
                if time.monotonic() > deadline:
                    _record_failure(
                        show=show_swp,
                        aspect="switchport",
                        message="Switchport parse exceeded wall-clock budget",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    break
                raw_if = str(row.get("interface", "")).strip()
                norm_if = _safe_norm_if(raw_if)
                if norm_if is None:
                    if raw_if:
                        _record_failure(
                            show=show_swp,
                            aspect="switchport",
                            message=f"Invalid interface name {raw_if!r}",
                            unknown_facts=unknown_facts,
                            parse_errors=parse_errors,
                        )
                    continue
                try:
                    ev, cursor = _line_evidence(
                        show_swp, lines, ("Name:", raw_if), start_idx=cursor, anchor_start=True
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_swp,
                        aspect=f"interface:{norm_if}",
                        message=str(exc),
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                mode_raw = str(row.get("mode", "")).strip().lower()
                admin_mode_raw = str(row.get("admin_mode", "")).strip().lower()
                swp_enabled = str(row.get("switchport", "")).strip().lower()
                mode_val: Literal["access", "trunk", "dynamic_auto", "dynamic_desirable", "routed", "unknown"]
                if swp_enabled == "disabled":
                    mode_val = "routed"
                elif "trunk" in mode_raw:
                    mode_val = "trunk"
                elif "access" in mode_raw:
                    mode_val = "access"
                elif "dynamic auto" in mode_raw:
                    mode_val = "dynamic_auto"
                elif "dynamic desirable" in mode_raw:
                    mode_val = "dynamic_desirable"
                elif "trunk" in admin_mode_raw:
                    mode_val = "trunk"
                elif "static access" in admin_mode_raw:
                    mode_val = "access"
                else:
                    mode_val = "unknown"

                acc_raw = str(row.get("access_vlan", "")).strip()
                nat_raw = str(row.get("native_vlan", "")).strip()
                voice_raw = str(row.get("voice_vlan", "")).strip()
                trunk_vlans_list = row.get("trunking_vlans", [])
                if isinstance(trunk_vlans_list, list):
                    trunk_vlans_raw = ",".join(str(x).strip() for x in trunk_vlans_list if str(x).strip())
                else:
                    trunk_vlans_raw = str(trunk_vlans_list).strip()

                existing_if = interfaces.get(norm_if) or InterfaceState(name=norm_if)
                swp_mode = mode_val if mode_val != "unknown" else existing_if.switchport_mode
                allowed_val = existing_if.allowed_vlans
                if trunk_vlans_raw and swp_mode in ("trunk", "dynamic_auto", "dynamic_desirable"):
                    try:
                        allowed_val = VlanSet.parse(trunk_vlans_raw)
                    except ValueError as exc:
                        allowed_val = None
                        _record_failure(
                            show=show_swp,
                            aspect=f"interface:{norm_if}",
                            message=f"Invalid trunking VLANs {trunk_vlans_raw!r} on {norm_if}: {exc}",
                            unknown_facts=unknown_facts,
                            parse_errors=parse_errors,
                        )

                native_val = (
                    int(nat_raw)
                    if nat_raw.isdigit() and 1 <= int(nat_raw) <= MAX_VLAN_ID
                    else existing_if.native_vlan
                )
                access_val = (
                    int(acc_raw)
                    if acc_raw.isdigit() and 1 <= int(acc_raw) <= MAX_VLAN_ID
                    else existing_if.access_vlan
                )
                voice_val = (
                    int(voice_raw)
                    if voice_raw.isdigit() and 1 <= int(voice_raw) <= MAX_VLAN_ID
                    else existing_if.voice_vlan
                )
                try:
                    interfaces[norm_if] = existing_if.model_copy(
                        update={
                            "switchport_mode": swp_mode,
                            "access_vlan": access_val,
                            "voice_vlan": voice_val,
                            "native_vlan": native_val,
                            "allowed_vlans": allowed_val,
                            "evidence": _append_evidence(existing_if.evidence, ev),
                        }
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_swp,
                        aspect=f"interface:{norm_if}",
                        message=f"Switchport {norm_if}: {exc}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )

    # 6. show interfaces trunk (GAI template)
    if show_trunk := _find_show(inputs, "show interfaces trunk"):
        rows, ok = _parse_show_table(
            show_trunk,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            local_template="cisco_ios_show_interfaces_trunk.textfsm",
            aspect="trunk",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_trunk.text.splitlines()
            cursor = 0
            trunk_data: dict[str, dict[str, Any]] = {}
            last_port_per_section: dict[str, str] = {}
            for idx, row in enumerate(rows):
                if idx & 4095 == 0 and time.monotonic() > deadline:
                    _record_failure(
                        show=show_trunk,
                        aspect="trunk",
                        message="Trunk parse exceeded wall-clock budget",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    break
                raw_port = str(row.get("PORT", "")).strip()
                if row.get("NATIVE_VLAN"):
                    sec = "native"
                elif row.get("ALLOWED_VLANS"):
                    sec = "allowed"
                elif row.get("ACTIVE_VLANS"):
                    sec = "active"
                else:
                    sec = "stp_forwarding"

                if raw_port:
                    norm_port = _safe_norm_if(raw_port)
                    if norm_port is None:
                        _record_failure(
                            show=show_trunk,
                            aspect="trunk",
                            message=f"Invalid trunk port {raw_port!r}",
                            unknown_facts=unknown_facts,
                            parse_errors=parse_errors,
                        )
                        continue
                    last_port_per_section[sec] = norm_port
                    try:
                        ev, cursor = _line_evidence(
                            show_trunk, lines, (raw_port,), start_idx=cursor, anchor_start=True
                        )
                    except ValueError as exc:
                        _record_failure(
                            show=show_trunk,
                            aspect=f"interface:{norm_port}",
                            message=str(exc),
                            unknown_facts=unknown_facts,
                            parse_errors=parse_errors,
                        )
                        continue
                    slot = trunk_data.setdefault(norm_port, {"evidence": []})
                    if len(slot["evidence"]) < MAX_EVIDENCE_PER_FACT:
                        slot["evidence"].append(ev)
                else:
                    norm_port = last_port_per_section.get(sec, "")
                    if not norm_port:
                        continue
                    slot = trunk_data[norm_port]

                if sec == "native":
                    nv = str(row.get("NATIVE_VLAN", "")).strip()
                    if nv.isdigit() and 1 <= int(nv) <= MAX_VLAN_ID:
                        slot["native_vlan"] = int(nv)
                elif sec == "allowed":
                    chunk = str(row.get("ALLOWED_VLANS", "")).strip().strip(",")
                    prev = str(slot.get("allowed_expr", "")).strip(",")
                    if chunk:
                        slot["allowed_expr"] = f"{prev},{chunk}" if prev else chunk
                elif sec == "active":
                    chunk = str(row.get("ACTIVE_VLANS", "")).strip().strip(",")
                    prev = str(slot.get("active_expr", "")).strip(",")
                    if chunk:
                        slot["active_expr"] = f"{prev},{chunk}" if prev else chunk
                elif sec == "stp_forwarding":
                    chunk = str(row.get("STP_FORWARDING_VLANS", "")).strip().strip(",")
                    prev = str(slot.get("fwd_expr", "")).strip(",")
                    if chunk:
                        slot["fwd_expr"] = f"{prev},{chunk}" if prev else chunk

            for norm_port, tslot in trunk_data.items():
                existing_if = interfaces.get(norm_port) or InterfaceState(name=norm_port)
                allowed_set = existing_if.allowed_vlans
                if "allowed_expr" in tslot:
                    try:
                        allowed_set = VlanSet.parse(str(tslot["allowed_expr"]))
                    except ValueError as exc:
                        allowed_set = None
                        _record_failure(
                            show=show_trunk,
                            aspect=f"interface:{norm_port}",
                            message=f"Invalid allowed VLANs on {norm_port}: {exc}",
                            unknown_facts=unknown_facts,
                            parse_errors=parse_errors,
                        )

                active_set = existing_if.active_vlans
                for expr_key in ("fwd_expr", "active_expr"):
                    if expr_key in tslot:
                        try:
                            active_set = VlanSet.parse(str(tslot[expr_key]))
                            if expr_key == "fwd_expr":
                                break
                        except ValueError as exc:
                            active_set = None
                            _record_failure(
                                show=show_trunk,
                                aspect=f"interface:{norm_port}",
                                message=f"Invalid active/forwarding VLANs on {norm_port}: {exc}",
                                unknown_facts=unknown_facts,
                                parse_errors=parse_errors,
                            )
                            break

                evs_merged = list(existing_if.evidence)
                for ev in tslot["evidence"]:
                    if len(evs_merged) >= MAX_EVIDENCE_PER_FACT:
                        break
                    evs_merged.append(ev)

                try:
                    interfaces[norm_port] = existing_if.model_copy(
                        update={
                            "switchport_mode": "trunk",
                            "native_vlan": tslot.get("native_vlan", existing_if.native_vlan or 1),
                            "allowed_vlans": allowed_set,
                            "active_vlans": active_set,
                            "evidence": evs_merged,
                        }
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_trunk,
                        aspect=f"interface:{norm_port}",
                        message=f"Trunk {norm_port}: {exc}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )

    # 7. show etherchannel summary
    if show_ec := _find_show(inputs, "show etherchannel summary"):
        rows, ok = _parse_show_table(
            show_ec,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            ntc_command="show etherchannel summary",
            aspect="port_channels",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_ec.text.splitlines()
            cursor = 0
            for row in rows:
                raw_bundle = str(row.get("bundle_name", "")).strip()
                norm_po = _safe_norm_if(raw_bundle)
                if norm_po is None:
                    if raw_bundle:
                        _record_failure(
                            show=show_ec,
                            aspect="port_channels",
                            message=f"Invalid port-channel name {raw_bundle!r}",
                            unknown_facts=unknown_facts,
                            parse_errors=parse_errors,
                        )
                    continue
                try:
                    ev, cursor = _line_evidence(show_ec, lines, (raw_bundle,), start_idx=cursor)
                except ValueError as exc:
                    _record_failure(
                        show=show_ec,
                        aspect="port_channels",
                        message=str(exc),
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                proto_raw = str(row.get("bundle_protocol", "")).strip().lower()
                proto: Literal["lacp", "pagp", "on", "unknown"] = (
                    "lacp"
                    if proto_raw == "lacp"
                    else (
                        "pagp"
                        if proto_raw == "pagp"
                        else ("on" if proto_raw in ("-", "none", "on") else "unknown")
                    )
                )
                members = [
                    m
                    for raw_m in row.get("member_interface", [])
                    if (m := _safe_norm_if(str(raw_m))) is not None
                ]
                for mem in members:
                    if mem in interfaces:
                        interfaces[mem] = interfaces[mem].model_copy(update={"channel_group": norm_po})
                if norm_po in interfaces:
                    interfaces[norm_po] = interfaces[norm_po].model_copy(
                        update={
                            "channel_members": members,
                            "evidence": _append_evidence(interfaces[norm_po].evidence, ev),
                        }
                    )
                existing_pc = port_channels.get(norm_po)
                if existing_pc is None:
                    port_channels[norm_po] = PortChannelState(
                        name=norm_po,
                        members=members,
                        protocol=proto,
                        evidence=[ev],
                    )
                else:
                    port_channels[norm_po] = existing_pc.model_copy(
                        update={
                            "members": members or existing_pc.members,
                            "protocol": proto if proto != "unknown" else existing_pc.protocol,
                            "evidence": _append_evidence(existing_pc.evidence, ev),
                        }
                    )

    # 8. show spanning-tree summary & show spanning-tree (GAI templates)
    if show_stp_sum := _find_show(inputs, "show spanning-tree summary"):
        rows, ok = _parse_show_table(
            show_stp_sum,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            local_template="cisco_ios_show_spanning-tree_summary.textfsm",
            aspect="stp",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_stp_sum.text.splitlines()
            try:
                ev, _ = _line_evidence(show_stp_sum, lines, ("Root bridge for:",))
                stp_evs.append(ev)
            except ValueError as exc:
                _record_failure(
                    show=show_stp_sum,
                    aspect="stp",
                    message=str(exc),
                    unknown_facts=unknown_facts,
                    parse_errors=parse_errors,
                )
            if rows[0].get("MODE"):
                stp_mode = str(rows[0]["MODE"]).strip().lower()

    if show_stp := _find_show(inputs, "show spanning-tree"):
        rows, ok = _parse_show_table(
            show_stp,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            local_template="cisco_ios_show_spanning-tree.textfsm",
            aspect="stp",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_stp.text.splitlines()
            cursor = 0
            for idx, row in enumerate(rows):
                if idx & 4095 == 0 and time.monotonic() > deadline:
                    _record_failure(
                        show=show_stp,
                        aspect="stp",
                        message="Spanning-tree parse exceeded wall-clock budget",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    break
                vid_raw = str(row.get("VLAN_ID", "")).strip()
                if not vid_raw.isdigit():
                    continue
                vid = int(vid_raw)
                if row.get("ROOT_ADDRESS"):
                    stp_roots[vid] = str(row["ROOT_ADDRESS"]).strip()
                if str(row.get("ROOT_PRIORITY", "")).isdigit():
                    stp_prios[vid] = int(row["ROOT_PRIORITY"])
                if not stp_evs and row.get("PROTOCOL"):
                    try:
                        ev_p, _ = _line_evidence(show_stp, lines, ("Spanning tree enabled",))
                        stp_evs.append(ev_p)
                    except ValueError:
                        pass
                raw_port = str(row.get("PORT", "")).strip()
                if not raw_port:
                    continue
                if len(stp_ports) >= MAX_LIST_ITEMS:
                    _record_failure(
                        show=show_stp,
                        aspect="stp",
                        message=f"STP port states exceeded {MAX_LIST_ITEMS} limit",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    break
                norm_port = _safe_norm_if(raw_port)
                if norm_port is None:
                    _record_failure(
                        show=show_stp,
                        aspect="stp",
                        message=f"Invalid STP port {raw_port!r}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                try:
                    ev_port, cursor = _line_evidence(
                        show_stp, lines, (raw_port,), start_idx=cursor, anchor_start=True
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_stp,
                        aspect="stp",
                        message=str(exc),
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                try:
                    stp_ports.append(
                        StpPortState(
                            vlan=vid,
                            port=norm_port,
                            role=str(row.get("ROLE", "unknown")).strip() or "unknown",
                            state=_STP_STATE_MAP.get(str(row.get("STATUS", "")).strip().upper(), "unknown"),
                            evidence=[ev_port],
                        )
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_stp,
                        aspect="stp",
                        message=f"STP row VLAN {vid} {norm_port}: {exc}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )

    stp_state: StpState | None = (
        StpState(
            mode=stp_mode,
            root_bridges=stp_roots,
            priorities=stp_prios,
            port_states=stp_ports,
            evidence=stp_evs,
        )
        if stp_mode != "unknown" or stp_roots or stp_prios or stp_ports
        else None
    )

    # 9. show standby brief & show vrrp brief (per-protocol fallback to config FHRP when absent)
    if (show_hsrp := _find_show(inputs, "show standby brief")) is not None:
        rows, ok = _parse_show_table(
            show_hsrp,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            ntc_command="show standby brief",
            aspect="fhrp",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_hsrp.text.splitlines()
            cursor = 0
            for row in rows:
                raw_if = str(row.get("interface", "")).strip()
                norm_if = _safe_norm_if(raw_if)
                vip = str(row.get("virtual_ip_address", "")).strip()
                grp_raw = str(row.get("group", "")).strip()
                if norm_if is None or not vip or not grp_raw.isdigit():
                    _record_failure(
                        show=show_hsrp,
                        aspect="fhrp",
                        message=f"Invalid HSRP row: if={raw_if!r} grp={grp_raw!r} vip={vip!r}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                try:
                    ev, cursor = _line_evidence(
                        show_hsrp, lines, (raw_if, grp_raw), start_idx=cursor, anchor_start=True
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_hsrp,
                        aspect="fhrp",
                        message=str(exc),
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                prio_raw = str(row.get("priority", "")).strip()
                try:
                    fhrp_groups.append(
                        FhrpGroup(
                            protocol="hsrp",
                            group_id=int(grp_raw),
                            interface=norm_if,
                            vrf=interfaces[norm_if].vrf if norm_if in interfaces else None,
                            virtual_ip=vip,
                            state=_map_hsrp_state(str(row.get("state", ""))),
                            priority=int(prio_raw) if prio_raw.isdigit() else None,
                            evidence=[ev],
                        )
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_hsrp,
                        aspect="fhrp",
                        message=f"HSRP {norm_if} group {grp_raw}: {exc}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
    else:
        fhrp_groups.extend(g for g in cfg_data.fhrp if g.protocol == "hsrp")

    if (show_vrrp := _find_show(inputs, "show vrrp brief")) is not None:
        rows, ok = _parse_show_table(
            show_vrrp,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            ntc_command="show vrrp brief",
            aspect="fhrp",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_vrrp.text.splitlines()
            cursor = 0
            for row in rows:
                raw_if = str(row.get("interface", "")).strip()
                norm_if = _safe_norm_if(raw_if)
                vip = str(row.get("virtual_ip_address", "")).strip()
                grp_raw = str(row.get("group", "")).strip()
                if norm_if is None or not vip or not grp_raw.isdigit():
                    _record_failure(
                        show=show_vrrp,
                        aspect="fhrp",
                        message=f"Invalid VRRP row: if={raw_if!r} grp={grp_raw!r} vip={vip!r}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                try:
                    ev, cursor = _line_evidence(
                        show_vrrp, lines, (raw_if, grp_raw), start_idx=cursor, anchor_start=True
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_vrrp,
                        aspect="fhrp",
                        message=str(exc),
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                prio_raw = str(row.get("priority", "")).strip()
                try:
                    fhrp_groups.append(
                        FhrpGroup(
                            protocol="vrrp",
                            group_id=int(grp_raw),
                            interface=norm_if,
                            vrf=interfaces[norm_if].vrf if norm_if in interfaces else None,
                            virtual_ip=vip,
                            state=_map_vrrp_state(str(row.get("state", ""))),
                            priority=int(prio_raw) if prio_raw.isdigit() else None,
                            evidence=[ev],
                        )
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_vrrp,
                        aspect="fhrp",
                        message=f"VRRP {norm_if} group {grp_raw}: {exc}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
    else:
        fhrp_groups.extend(g for g in cfg_data.fhrp if g.protocol == "vrrp")

    # 10. show cdp neighbors detail & show lldp neighbors detail
    if show_cdp := _find_show(inputs, "show cdp neighbors detail"):
        rows, ok = _parse_show_table(
            show_cdp,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            ntc_command="show cdp neighbors detail",
            aspect="neighbors",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_cdp.text.splitlines()
            cursor = 0
            for row in rows:
                if len(neighbors) >= MAX_LIST_ITEMS:
                    _record_failure(
                        show=show_cdp,
                        aspect="neighbors",
                        message=f"Neighbors exceeded {MAX_LIST_ITEMS} limit",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    break
                local_raw = str(row.get("local_interface", "")).strip()
                local_norm = _safe_norm_if(local_raw)
                remote_dev = str(row.get("neighbor_name") or row.get("chassis_id") or "").strip()
                remote_if_raw = str(row.get("neighbor_interface", "")).strip()
                remote_if = _safe_norm_if(remote_if_raw) or remote_if_raw
                if not local_norm or not remote_dev or not remote_if:
                    _record_failure(
                        show=show_cdp,
                        aspect="neighbors",
                        message=f"Incomplete CDP row: local={local_raw!r} remote={remote_dev!r}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                try:
                    ev, cursor = _line_evidence(show_cdp, lines, (remote_dev,), start_idx=cursor)
                except ValueError as exc:
                    _record_failure(
                        show=show_cdp,
                        aspect="neighbors",
                        message=str(exc),
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                caps_raw = str(row.get("capabilities", "")).strip()
                try:
                    neighbors.append(
                        NeighborLink(
                            protocol="cdp",
                            local_interface=local_norm,
                            remote_device=remote_dev,
                            remote_interface=remote_if,
                            remote_platform=str(row.get("platform", "")).strip() or None,
                            capabilities=caps_raw.split() if caps_raw else [],
                            evidence=[ev],
                        )
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_cdp,
                        aspect="neighbors",
                        message=f"CDP neighbor {remote_dev}: {exc}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )

    if show_lldp := _find_show(inputs, "show lldp neighbors detail"):
        rows, ok = _parse_show_table(
            show_lldp,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            ntc_command="show lldp neighbors detail",
            aspect="neighbors",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_lldp.text.splitlines()
            cursor = 0
            for row in rows:
                if len(neighbors) >= MAX_LIST_ITEMS:
                    _record_failure(
                        show=show_lldp,
                        aspect="neighbors",
                        message=f"Neighbors exceeded {MAX_LIST_ITEMS} limit",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    break
                local_raw = str(row.get("local_interface", "")).strip()
                local_norm = _safe_norm_if(local_raw)
                remote_dev = str(row.get("neighbor_name") or row.get("chassis_id") or "").strip()
                remote_if_raw = str(
                    row.get("neighbor_interface") or row.get("neighbor_port_id") or ""
                ).strip()
                remote_if = _safe_norm_if(remote_if_raw) or remote_if_raw
                if not local_norm or not remote_dev or not remote_if:
                    _record_failure(
                        show=show_lldp,
                        aspect="neighbors",
                        message=f"Incomplete LLDP row: local={local_raw!r} remote={remote_dev!r}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                try:
                    ev, cursor = _line_evidence(show_lldp, lines, (remote_dev,), start_idx=cursor)
                except ValueError as exc:
                    _record_failure(
                        show=show_lldp,
                        aspect="neighbors",
                        message=str(exc),
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                caps_raw = str(row.get("capabilities", "")).strip()
                try:
                    neighbors.append(
                        NeighborLink(
                            protocol="lldp",
                            local_interface=local_norm,
                            remote_device=remote_dev,
                            remote_interface=remote_if,
                            capabilities=caps_raw.split() if caps_raw else [],
                            evidence=[ev],
                        )
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_lldp,
                        aspect="neighbors",
                        message=f"LLDP neighbor {remote_dev}: {exc}",
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )

    # 11. show mac address-table (fast bounded parser)
    if show_mac := _find_show(inputs, "show mac address-table"):
        mac_table = _parse_mac_table_fast(
            show_mac,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )

    # 12. show ip interface brief (run before ARP so interface VRFs are populated)
    if show_ip_if := _find_show(inputs, "show ip interface brief"):
        rows, ok = _parse_show_table(
            show_ip_if,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            ntc_command="show ip interface brief",
            aspect="ip_interfaces",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_ip_if.text.splitlines()
            cursor = 0
            for row in rows:
                raw_if = str(row.get("interface", "")).strip()
                if _INTERNAL_VIRTUAL_IF_RE.match(raw_if):
                    continue
                norm_if = _safe_norm_if(raw_if)
                if norm_if is None:
                    if raw_if:
                        _record_failure(
                            show=show_ip_if,
                            aspect="ip_interfaces",
                            message=f"Invalid interface name {raw_if!r}",
                            unknown_facts=unknown_facts,
                            parse_errors=parse_errors,
                        )
                    continue
                try:
                    ev, cursor = _line_evidence(
                        show_ip_if, lines, (raw_if,), start_idx=cursor, anchor_start=True
                    )
                except ValueError as exc:
                    _record_failure(
                        show=show_ip_if,
                        aspect=f"interface:{norm_if}",
                        message=str(exc),
                        unknown_facts=unknown_facts,
                        parse_errors=parse_errors,
                    )
                    continue
                ip_raw = str(row.get("ip_address", "")).strip()
                st_raw = str(row.get("status", "")).strip().lower()
                proto_raw = str(row.get("proto", "")).strip().lower()
                is_admin_up = "administratively down" not in st_raw
                is_oper_up = st_raw == "up" and proto_raw == "up"
                if_status: Literal["up", "down", "admin_down", "err_disabled", "unknown"] = (
                    "up"
                    if is_oper_up
                    else ("admin_down" if not is_admin_up else "down")
                )

                existing_if = interfaces.get(norm_if) or InterfaceState(name=norm_if)
                addrs = list(existing_if.ip_addresses)
                if (
                    not addrs
                    and ip_raw
                    and ip_raw.lower() not in ("unassigned", "unnumbered")
                ):
                    if "/" in ip_raw:
                        try:
                            addrs = [InterfaceAddress(address=ip_raw)]
                        except ValueError as exc:
                            _record_failure(
                                show=show_ip_if,
                                aspect=f"interface:{norm_if}",
                                message=f"Invalid IP address {ip_raw!r} on {norm_if}: {exc}",
                                unknown_facts=unknown_facts,
                                parse_errors=parse_errors,
                            )
                    else:
                        unknown_facts.append(
                            UnknownFact(
                                aspect=f"interface:{norm_if[:50]}",
                                reason=(
                                    f"IP address {ip_raw} has unknown prefix length "
                                    "(missing from running-config)"
                                ),
                                command=show_ip_if.command,
                            )
                        )
                interfaces[norm_if] = existing_if.model_copy(
                    update={
                        "ip_addresses": addrs,
                        "admin_up": is_admin_up,
                        "oper_up": is_oper_up,
                        "status": if_status,
                        "evidence": _append_evidence(existing_if.evidence, ev),
                    }
                )

    # 13. show ip arp & per-VRF show ip arp vrf <name> (T8(6))
    if show_arp := _find_show(inputs, "show ip arp"):
        _parse_arp_show(
            show_arp,
            vrf_override=None,
            interfaces=interfaces,
            cfg_data=cfg_data,
            has_running_config=has_running_config,
            deadline=deadline,
            arp_table=arp_table,
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )

    for cmd_key in sorted(inputs.show_outputs):
        m_vrf_arp = _ARP_VRF_CMD_RE.match(cmd_key.strip())
        if m_vrf_arp:
            vrf_name = m_vrf_arp.group(1)
            show_vrf_arp = inputs.show_outputs[cmd_key]
            _parse_arp_show(
                show_vrf_arp,
                vrf_override=None if vrf_name.lower() == "default" else vrf_name,
                interfaces=interfaces,
                cfg_data=cfg_data,
                has_running_config=has_running_config,
                deadline=deadline,
                arp_table=arp_table,
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )

    # 14. show ip route & show ip route vrf * (never replace config routes if empty/failed)
    rib_routes: list[RouteEntry] = []
    seen_route_keys: set[tuple[str | None, str, str, str | None, str | None]] = set()
    for route_cmd in ("show ip route", "show ip route vrf *"):
        if show_route := _find_show(inputs, route_cmd):
            _parse_route_show(
                show_route,
                cfg_data=cfg_data,
                has_running_config=has_running_config,
                deadline=deadline,
                rib_routes=rib_routes,
                seen_route_keys=seen_route_keys,
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
    if rib_routes:
        routes = rib_routes

    # Provenance aggregates
    show_ids = sorted(
        {s.show_output_id for s in inputs.show_outputs.values() if s.show_output_id is not None}
    )
    art_ids = sorted(
        {s.artifact_id for s in inputs.show_outputs.values() if s.artifact_id is not None}
    )
    timestamps = [
        ts
        for ts in (inputs.config_collected_at, *(s.collected_at for s in inputs.show_outputs.values()))
        if ts is not None
    ]
    oldest_at = min(timestamps) if timestamps else None

    try:
        return NetState(
            device=inputs.hostname,
            device_id=inputs.device_id,
            vendor_id="ios",
            platform=inputs.platform,
            os_version=os_version,
            oldest_input_at=oldest_at,
            config_version_id=inputs.config_version_id,
            show_output_ids=show_ids,
            artifact_ids=art_ids,
            has_archive=cfg_data.has_archive,
            archive_evidence=cfg_data.archive_evidence,
            vlans=vlans,
            reserved_vlans=cfg_data.reserved_vlans,
            vtp=vtp_state,
            interfaces=interfaces,
            port_channels=port_channels,
            stp=stp_state,
            fhrp=fhrp_groups,
            neighbors=neighbors,
            mac_table=mac_table,
            arp_table=arp_table,
            routes=routes,
            redistributions=cfg_data.redistributions,
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
    except ValueError as exc:
        record_parse_failure("ios", "netstate-build")
        unknown_facts.append(UnknownFact(aspect="netstate", reason=str(exc)[:512]))
        parse_errors.append(ParseErrorRecord(command="netstate-build", message=str(exc)[:512]))
        return NetState(
            device=inputs.hostname,
            device_id=inputs.device_id,
            vendor_id="ios",
            platform=inputs.platform,
            os_version=os_version,
            oldest_input_at=oldest_at,
            config_version_id=inputs.config_version_id,
            show_output_ids=show_ids,
            artifact_ids=art_ids,
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
