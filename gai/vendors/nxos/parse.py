"""Cisco NX-OS vendor parsers combining running-config and show outputs (WP-22 T9)."""
from __future__ import annotations

import functools
import io
import pathlib
import re
from typing import Any, Literal

import ntc_templates.parse as ntc_parse
import textfsm

from gai.netstate.evidence import Evidence, compute_sha256
from gai.netstate.ifnames import normalize_interface_name
from gai.netstate.metrics import record_parse_failure
from gai.netstate.model import (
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
    VpcConsistencyItem,
    VpcEntry,
    VpcState,
    VpcVlanConsistency,
    VtpState,
)
from gai.netstate.vlanset import VlanSet
from gai.vendors.contract import ShowOutputInput, StateInputs
from gai.vendors.nxos.config import parse_nxos_running_config

_TEMPLATE_DIR = pathlib.Path(__file__).resolve().parent / "templates"
_LINE_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_MULTILINE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_EMPTY_BANNER_RE = re.compile(
    r"^(?:%\s*LLDP is not enabled|vPC not configured|VRRP not configured|"
    r"No spanning tree instances?|Route not found|Total number of entries:\s*0)\b",
    re.IGNORECASE,
)


@functools.lru_cache(maxsize=32)
def _load_local_template_text(filename: str) -> str:
    return (_TEMPLATE_DIR / filename).read_text(encoding="utf-8")


def _parse_with_local_template(filename: str, text: str) -> list[dict[str, Any]]:
    tpl_text = _load_local_template_text(filename)
    fsm = textfsm.TextFSM(io.StringIO(tpl_text))
    return list(fsm.ParseTextToDicts(text))


def _parse_with_ntc(command: str, text: str) -> list[dict[str, Any]]:
    return list(ntc_parse.parse_output(platform="cisco_nxos", command=command, data=text))


def _source_id_kwargs(show: ShowOutputInput) -> dict[str, Any]:
    if show.show_output_id is not None:
        return {"source_kind": "show_output", "show_output_id": show.show_output_id}
    if show.artifact_id is not None:
        return {"source_kind": "artifact", "artifact_id": show.artifact_id}
    return {"source_kind": "show_output"}


def _line_evidence(
    show: ShowOutputInput,
    lines: list[str],
    needles: tuple[str, ...],
    *,
    start_idx: int = 0,
) -> tuple[Evidence, int]:
    """Find the first matching line at or after ``start_idx`` and build an ``Evidence``."""
    lowered_needles = tuple(n.lower() for n in needles if n)
    chosen_idx = 0
    for pass_start in (start_idx, 0):
        for idx in range(pass_start, len(lines)):
            candidate = lines[idx].strip()
            if not candidate or _LINE_CONTROL_RE.search(candidate):
                continue
            low = candidate.lower()
            if all(n in low for n in lowered_needles):
                chosen_idx = idx
                text = candidate[:4096]
                return (
                    Evidence(
                        **_source_id_kwargs(show),
                        command=show.command,
                        line_no=idx + 1,
                        text=text,
                        sha256=show.sha256 or compute_sha256(show.text),
                        collected_at=show.collected_at,
                    ),
                    chosen_idx + 1,
                )
    # Fallback to first non-empty printable line
    for idx, raw in enumerate(lines):
        candidate = raw.strip()
        if candidate and not _LINE_CONTROL_RE.search(candidate):
            return (
                Evidence(
                    **_source_id_kwargs(show),
                    command=show.command,
                    line_no=idx + 1,
                    text=candidate[:4096],
                    sha256=show.sha256 or compute_sha256(show.text),
                    collected_at=show.collected_at,
                ),
                idx + 1,
            )
    raise ValueError("No valid evidence line found in show output")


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
    return all(
        _EMPTY_BANNER_RE.match(ln) or set(ln) <= {"-", " "}
        for ln in non_empty
    )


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
    record_parse_failure("nxos", show.command)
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
            aspect=aspect,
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
    if low in ("notconnect", "down", "sfpabsent", "noopermem", "xcvrabsent"):
        return "down", None, False
    return "unknown", None, None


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


def _map_stp_state(
    raw: str,
) -> Literal["forwarding", "blocking", "listening", "learning", "disabled", "unknown"]:
    return _STP_STATE_MAP.get(raw.strip().upper(), "unknown")


def _map_vpc_role(raw: str) -> Literal["primary", "secondary", "unknown"]:
    low = raw.strip().lower()
    if "operational primary" in low:
        return "primary"
    if "operational secondary" in low:
        return "secondary"
    if low.startswith("primary"):
        return "primary"
    if low.startswith("secondary"):
        return "secondary"
    return "unknown"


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
    if _is_effectively_empty(show.text):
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
        _record_failure(
            show=show,
            aspect=aspect,
            message=f"Unrecognised non-empty output for {show.command}",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        return [], False
    return rows, True


def parse_nxos_state(inputs: StateInputs) -> NetState:
    """Parse NX-OS masked ``running-config`` and ``show`` outputs into ``NetState``."""
    unknown_facts: list[UnknownFact] = []
    parse_errors: list[ParseErrorRecord] = []

    if inputs.running_config is not None:
        cfg_data = parse_nxos_running_config(
            inputs.running_config,
            config_sha256=inputs.config_sha256,
            config_version_id=inputs.config_version_id,
            collected_at=inputs.config_collected_at,
        )
        unknown_facts.extend(cfg_data.unknown_facts)
        parse_errors.extend(cfg_data.parse_errors)
    else:
        cfg_data = parse_nxos_running_config("")
        unknown_facts.append(
            UnknownFact(aspect="running_config", reason="running_config not provided")
        )

    vlans = dict(cfg_data.vlans)
    interfaces = dict(cfg_data.interfaces)
    port_channels = dict(cfg_data.port_channels)
    os_version = cfg_data.os_version
    vtp_state: VtpState | None = None
    stp_state: StpState | None = None
    vpc_state: VpcState | None = (
        VpcState(domain_id=cfg_data.vpc_domain_id, evidence=cfg_data.vpc_evidence)
        if cfg_data.vpc_domain_id is not None
        else None
    )
    fhrp_groups: list[FhrpGroup] = []
    neighbors: list[NeighborLink] = []
    mac_table: list[MacEntry] = []
    arp_table: list[ArpEntry] = []
    routes: list[RouteEntry] = list(cfg_data.routes)

    # 1. show version
    if show_ver := _find_show(inputs, "show version"):
        rows, ok = _parse_show_table(
            show_ver,
            ntc_command="show version",
            aspect="os_version",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            ver_str = str(rows[0].get("os", "")).strip()
            if ver_str:
                os_version = ver_str

    # 2. show vlan brief
    if show_vlan := _find_show(inputs, "show vlan brief"):
        rows, ok = _parse_show_table(
            show_vlan,
            ntc_command="show vlan brief",
            aspect="vlans",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_vlan.text.splitlines()
            cursor = 0
            for row in rows:
                vid_raw = str(row.get("vlan_id", "")).strip()
                if not vid_raw.isdigit():
                    continue
                vid = int(vid_raw)
                ev, cursor = _line_evidence(show_vlan, lines, (vid_raw,), start_idx=cursor)
                norm_ports = [
                    p for raw_p in row.get("interfaces", []) if (p := _safe_norm_if(str(raw_p))) is not None
                ]
                v_name = str(row.get("vlan_name", "")).strip() or None
                v_status = _map_vlan_status(str(row.get("status", "")))
                existing = vlans.get(vid)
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
                            "evidence": [*existing.evidence, ev],
                        }
                    )

    # 3. show vtp status
    if show_vtp := _find_show(inputs, "show vtp status"):
        rows, ok = _parse_show_table(
            show_vtp,
            local_template="cisco_nxos_show_vtp_status.textfsm",
            aspect="vtp",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            row = rows[0]
            lines = show_vtp.text.splitlines()
            ev, _ = _line_evidence(show_vtp, lines, ("VTP Operating Mode",))
            mode_raw = str(row.get("OPERATING_MODE", "")).strip().lower()
            mode: Literal["server", "client", "transparent", "off", "unknown"] = (
                mode_raw if mode_raw in ("server", "client", "transparent", "off") else "unknown"  # type: ignore[assignment]
            )
            ver_raw = str(row.get("VERSION", "")).strip()
            rev_raw = str(row.get("REVISION", "")).strip()
            dom_raw = str(row.get("DOMAIN", "")).strip()
            prun_raw = str(row.get("PRUNING", "")).strip().lower()
            vtp_state = VtpState(
                mode=mode,
                version=int(ver_raw) if ver_raw.isdigit() and 1 <= int(ver_raw) <= 3 else None,
                domain=dom_raw if dom_raw and dom_raw.lower() != "none" else None,
                revision=int(rev_raw) if rev_raw.isdigit() else None,
                pruning_mode=True if prun_raw == "enabled" else (False if prun_raw == "disabled" else None),
                evidence=[ev],
            )

    # 4. show interface status
    if show_if_status := _find_show(inputs, "show interface status"):
        rows, ok = _parse_show_table(
            show_if_status,
            ntc_command="show interface status",
            aspect="interfaces_status",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_if_status.text.splitlines()
            cursor = 0
            for row in rows:
                raw_port = str(row.get("port", "")).strip()
                norm_port = _safe_norm_if(raw_port)
                if norm_port is None:
                    continue
                ev, cursor = _line_evidence(show_if_status, lines, (raw_port,), start_idx=cursor)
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
                            "evidence": [*existing_if.evidence, ev],
                        }
                    )

    # 5. show interface switchport
    if show_swp := _find_show(inputs, "show interface switchport"):
        rows, ok = _parse_show_table(
            show_swp,
            ntc_command="show interface switchport",
            aspect="switchport",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_swp.text.splitlines()
            cursor = 0
            for row in rows:
                raw_if = str(row.get("interface", "")).strip()
                norm_if = _safe_norm_if(raw_if)
                if norm_if is None:
                    continue
                ev, cursor = _line_evidence(show_swp, lines, (raw_if,), start_idx=cursor)
                mode_raw = str(row.get("mode", "")).strip().lower()
                swp_enabled = str(row.get("switchport", "")).strip().lower()
                mode_val: Literal["access", "trunk", "dynamic_auto", "dynamic_desirable", "routed", "unknown"]
                if swp_enabled == "disabled":
                    mode_val = "routed"
                elif "trunk" in mode_raw:
                    mode_val = "trunk"
                elif "access" in mode_raw:
                    mode_val = "access"
                else:
                    mode_val = "unknown"

                acc_raw = str(row.get("access_vlan", "")).strip()
                nat_raw = str(row.get("native_vlan", "")).strip()
                voice_raw = str(row.get("voice_vlan", "")).strip()
                trunk_vlans_raw = str(row.get("trunking_vlans", "")).strip()

                existing_if = interfaces.get(norm_if) or InterfaceState(name=norm_if)
                allowed_val = existing_if.allowed_vlans
                if trunk_vlans_raw:
                    try:
                        allowed_val = VlanSet.parse(trunk_vlans_raw)
                    except ValueError:
                        pass
                native_val = (
                    int(nat_raw)
                    if nat_raw.isdigit()
                    else (existing_if.native_vlan if existing_if.native_vlan is not None else 1)
                )
                interfaces[norm_if] = existing_if.model_copy(
                    update={
                        "switchport_mode": mode_val if mode_val != "unknown" else existing_if.switchport_mode,
                        "access_vlan": int(acc_raw) if acc_raw.isdigit() else existing_if.access_vlan,
                        "voice_vlan": int(voice_raw) if voice_raw.isdigit() else existing_if.voice_vlan,
                        "native_vlan": native_val,
                        "allowed_vlans": allowed_val,
                        "evidence": [*existing_if.evidence, ev],
                    }
                )

    # 6. show interface trunk (GAI template)
    if show_trunk := _find_show(inputs, "show interface trunk"):
        rows, ok = _parse_show_table(
            show_trunk,
            local_template="cisco_nxos_show_interface_trunk.textfsm",
            aspect="trunk",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_trunk.text.splitlines()
            cursor = 0
            trunk_data: dict[str, dict[str, Any]] = {}
            last_port_per_section: dict[str, str] = {}
            for row in rows:
                raw_port = str(row.get("PORT", "")).strip()
                if row.get("NATIVE_VLAN"):
                    sec = "native"
                elif row.get("ALLOWED_VLANS"):
                    sec = "allowed"
                elif row.get("ERR_DISABLED_VLANS"):
                    sec = "err_disabled"
                else:
                    sec = "stp_forwarding"

                if raw_port:
                    norm_port = _safe_norm_if(raw_port)
                    if norm_port is None:
                        continue
                    last_port_per_section[sec] = norm_port
                    ev, cursor = _line_evidence(show_trunk, lines, (raw_port,), start_idx=cursor)
                    slot = trunk_data.setdefault(norm_port, {"evidence": []})
                    slot["evidence"].append(ev)
                else:
                    norm_port = last_port_per_section.get(sec, "")
                    if not norm_port:
                        continue
                    slot = trunk_data[norm_port]

                if sec == "native":
                    nv = str(row.get("NATIVE_VLAN", "")).strip()
                    if nv.isdigit():
                        slot["native_vlan"] = int(nv)
                elif sec == "allowed":
                    chunk = str(row.get("ALLOWED_VLANS", "")).strip().strip(",")
                    prev = str(slot.get("allowed_expr", "")).strip(",")
                    if chunk:
                        slot["allowed_expr"] = f"{prev},{chunk}" if prev else chunk
                elif sec == "err_disabled":
                    chunk = str(row.get("ERR_DISABLED_VLANS", "")).strip().strip(",")
                    if chunk and chunk.lower() != "none":
                        prev = str(slot.get("err_expr", "")).strip(",")
                        slot["err_expr"] = f"{prev},{chunk}" if prev else chunk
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
                    except ValueError:
                        pass
                active_set = existing_if.active_vlans
                if "fwd_expr" in tslot:
                    try:
                        active_set = VlanSet.parse(str(tslot["fwd_expr"]))
                    except ValueError:
                        pass
                pruned_set = existing_if.pruned_vlans
                if allowed_set is not None and active_set is not None:
                    pruned_set = allowed_set - active_set
                elif "err_expr" in tslot:
                    try:
                        pruned_set = VlanSet.parse(str(tslot["err_expr"]))
                    except ValueError:
                        pass
                interfaces[norm_port] = existing_if.model_copy(
                    update={
                        "switchport_mode": "trunk",
                        "native_vlan": tslot.get("native_vlan", existing_if.native_vlan or 1),
                        "allowed_vlans": allowed_set,
                        "active_vlans": active_set,
                        "pruned_vlans": pruned_set,
                        "evidence": [*existing_if.evidence, *tslot["evidence"]],
                    }
                )

    # 7. show port-channel summary
    if show_pc := _find_show(inputs, "show port-channel summary"):
        rows, ok = _parse_show_table(
            show_pc,
            ntc_command="show port-channel summary",
            aspect="port_channels",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_pc.text.splitlines()
            cursor = 0
            for row in rows:
                raw_bundle = str(row.get("bundle_name", "")).strip()
                norm_po = _safe_norm_if(raw_bundle)
                if norm_po is None:
                    continue
                ev, cursor = _line_evidence(show_pc, lines, (raw_bundle,), start_idx=cursor)
                proto_raw = str(row.get("bundle_protocol", "")).strip().lower()
                proto: Literal["lacp", "pagp", "on", "unknown"] = (
                    "lacp"
                    if proto_raw == "lacp"
                    else (
                        "pagp"
                        if proto_raw == "pagp"
                        else ("on" if proto_raw in ("none", "on") else "unknown")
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
                        update={"channel_members": members, "evidence": [*interfaces[norm_po].evidence, ev]}
                    )
                existing_pc = port_channels.get(norm_po)
                if existing_pc is None:
                    port_channels[norm_po] = PortChannelState(
                        name=norm_po,
                        members=members,
                        protocol=proto,
                        vpc_id=interfaces[norm_po].vpc_id if norm_po in interfaces else None,
                        is_peer_link=interfaces[norm_po].is_vpc_peer_link if norm_po in interfaces else False,
                        evidence=[ev],
                    )
                else:
                    port_channels[norm_po] = existing_pc.model_copy(
                        update={
                            "members": members or existing_pc.members,
                            "protocol": proto if proto != "unknown" else existing_pc.protocol,
                            "evidence": [*existing_pc.evidence, ev],
                        }
                    )

    # 8. show vpc & show vpc brief
    vpc_entries_by_id: dict[int, VpcEntry] = {}
    vpc_domain = cfg_data.vpc_domain_id
    vpc_role: Literal["primary", "secondary", "unknown"] = "unknown"
    peer_status: str | None = None
    keepalive_status: str | None = None
    peer_link_port: str | None = next(
        (n for n, i in interfaces.items() if i.is_vpc_peer_link), None
    )
    vpc_evs: list[Evidence] = list(cfg_data.vpc_evidence)

    for cmd_name in ("show vpc", "show vpc brief"):
        if show_vpc := _find_show(inputs, cmd_name):
            rows, ok = _parse_show_table(
                show_vpc,
                local_template="cisco_nxos_show_vpc.textfsm",
                aspect="vpc",
                unknown_facts=unknown_facts,
                parse_errors=parse_errors,
            )
            if ok and rows:
                lines = show_vpc.text.splitlines()
                first = rows[0]
                if str(first.get("DOMAIN_ID", "")).isdigit():
                    vpc_domain = int(first["DOMAIN_ID"])
                if first.get("PEER_STATUS"):
                    peer_status = str(first["PEER_STATUS"]).strip()
                if first.get("KEEPALIVE_STATUS"):
                    keepalive_status = str(first["KEEPALIVE_STATUS"]).strip()
                if first.get("ROLE"):
                    vpc_role = _map_vpc_role(str(first["ROLE"]))
                ev_dom, _ = _line_evidence(show_vpc, lines, ("vPC domain id",))
                vpc_evs.append(ev_dom)

                cursor = 0
                for row in rows:
                    raw_id = str(row.get("ID", "")).strip()
                    raw_port = str(row.get("PORT", "")).strip()
                    if not raw_id.isdigit() or not raw_port:
                        continue
                    norm_port = _safe_norm_if(raw_port)
                    if norm_port is None:
                        continue
                    ev_row, cursor = _line_evidence(show_vpc, lines, (raw_port,), start_idx=cursor)
                    consistency_val = str(row.get("CONSISTENCY", "")).strip()
                    if not consistency_val:
                        # Peer-link status table row
                        peer_link_port = norm_port
                        vpc_evs.append(ev_row)
                        if norm_port in interfaces:
                            interfaces[norm_port] = interfaces[norm_port].model_copy(
                                update={"is_vpc_peer_link": True}
                            )
                        if norm_port in port_channels:
                            port_channels[norm_port] = port_channels[norm_port].model_copy(
                                update={"is_peer_link": True}
                            )
                    else:
                        vid_num = int(raw_id)
                        act_raw = str(row.get("ACTIVE_VLANS", "")).strip()
                        active_vlans: VlanSet | None = None
                        if act_raw and act_raw != "-":
                            try:
                                active_vlans = VlanSet.parse(act_raw)
                            except ValueError:
                                pass
                        entry = VpcEntry(
                            vpc_id=vid_num,
                            port=norm_port,
                            status=str(row.get("STATUS", "unknown")).strip() or "unknown",
                            consistency=consistency_val,
                            consistency_status=str(row.get("REASON", "")).strip() or None,
                            active_vlans=active_vlans,
                            evidence=[ev_row],
                        )
                        if vid_num in vpc_entries_by_id:
                            prev_e = vpc_entries_by_id[vid_num]
                            entry = entry.model_copy(
                                update={"evidence": [*prev_e.evidence, ev_row]}
                            )
                        vpc_entries_by_id[vid_num] = entry
                        if norm_port in interfaces:
                            interfaces[norm_port] = interfaces[norm_port].model_copy(
                                update={"vpc_id": vid_num}
                            )
                        if norm_port in port_channels:
                            port_channels[norm_port] = port_channels[norm_port].model_copy(
                                update={"vpc_id": vid_num}
                            )

    global_cons: list[VpcConsistencyItem] = []
    if show_gcons := _find_show(inputs, "show vpc consistency-parameters global"):
        rows, ok = _parse_show_table(
            show_gcons,
            local_template="cisco_nxos_show_vpc_consistency-parameters_global.textfsm",
            aspect="vpc_global_consistency",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_gcons.text.splitlines()
            cursor = 0
            for row in rows:
                name = str(row.get("NAME", "")).strip()
                if not name:
                    continue
                ev, cursor = _line_evidence(show_gcons, lines, (name,), start_idx=cursor)
                ptype_raw = str(row.get("TYPE", "")).strip()
                ptype: Literal["1", "2", "unknown"] = (
                    ptype_raw if ptype_raw in ("1", "2") else "unknown"  # type: ignore[assignment]
                )
                lval = str(row.get("LOCAL_VALUE", "")).strip() or None
                pval = str(row.get("PEER_VALUE", "")).strip() or None
                consistent = (lval == pval) if (lval is not None and pval is not None) else None
                global_cons.append(
                    VpcConsistencyItem(
                        name=name,
                        param_type=ptype,
                        local_value=lval,
                        peer_value=pval,
                        consistent=consistent,
                        evidence=[ev],
                    )
                )

    vlan_cons_map: dict[int, VpcVlanConsistency] = {}
    if show_vcons := _find_show(inputs, "show vpc consistency-parameters vlans"):
        rows, ok = _parse_show_table(
            show_vcons,
            local_template="cisco_nxos_show_vpc_consistency-parameters_vlans.textfsm",
            aspect="vpc_vlan_consistency",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_vcons.text.splitlines()
            cursor = 0
            for row in rows:
                name = str(row.get("NAME", "")).strip()
                vlan_list = str(row.get("VLAN_LIST", "")).strip()
                lval = str(row.get("LOCAL_VALUE", "")).strip()
                pval = str(row.get("PEER_VALUE", "")).strip()
                needle = vlan_list or name
                ev, cursor = _line_evidence(show_vcons, lines, (needle,), start_idx=cursor)

                if vlan_list:
                    try:
                        vids = VlanSet.parse(vlan_list).to_list()
                    except ValueError:
                        vids = []
                    for vid in vids:
                        vlan_cons_map[vid] = VpcVlanConsistency(
                            vlan_id=vid,
                            consistent=True,
                            reason=name or None,
                            suspended=False,
                            evidence=[ev],
                        )
                elif "suspended" in name.lower():
                    for expr in (lval, pval):
                        if expr and expr not in ("-", "none"):
                            try:
                                for vid in VlanSet.parse(expr).to_list():
                                    prev_vc = vlan_cons_map.get(vid)
                                    vlan_cons_map[vid] = VpcVlanConsistency(
                                        vlan_id=vid,
                                        consistent=False,
                                        reason=name,
                                        suspended=True,
                                        evidence=[*(prev_vc.evidence if prev_vc else []), ev],
                                    )
                            except ValueError:
                                pass
                else:
                    local_set = VlanSet.none()
                    peer_set = VlanSet.none()
                    if lval and lval not in ("-", "none"):
                        try:
                            local_set = VlanSet.parse(lval)
                        except ValueError:
                            pass
                    if pval and pval not in ("-", "none"):
                        try:
                            peer_set = VlanSet.parse(pval)
                        except ValueError:
                            pass
                    both = local_set & peer_set
                    diff = (local_set | peer_set) - both
                    for vid in both:
                        if vid not in vlan_cons_map:
                            vlan_cons_map[vid] = VpcVlanConsistency(
                                vlan_id=vid,
                                consistent=True,
                                reason="Allowed VLANs match",
                                suspended=False,
                                evidence=[ev],
                            )
                    for vid in diff:
                        vlan_cons_map[vid] = VpcVlanConsistency(
                            vlan_id=vid,
                            consistent=False,
                            reason="Allowed VLANs mismatch between local and peer",
                            suspended=False,
                            evidence=[ev],
                        )

    if vpc_domain is not None or vpc_entries_by_id or global_cons or vlan_cons_map:
        vpc_state = VpcState(
            domain_id=vpc_domain,
            role=vpc_role,
            peer_status=peer_status,
            peer_link_port=peer_link_port,
            peer_keepalive_status=keepalive_status,
            entries=[vpc_entries_by_id[k] for k in sorted(vpc_entries_by_id)],
            global_consistency=global_cons,
            vlan_consistency=[vlan_cons_map[k] for k in sorted(vlan_cons_map)],
            evidence=vpc_evs,
        )

    # 9. show spanning-tree summary & show spanning-tree
    stp_mode = "unknown"
    stp_roots: dict[int, str] = {}
    stp_prios: dict[int, int] = {}
    stp_ports: list[StpPortState] = []
    stp_evs: list[Evidence] = []

    if show_stp_sum := _find_show(inputs, "show spanning-tree summary"):
        rows, ok = _parse_show_table(
            show_stp_sum,
            local_template="cisco_nxos_show_spanning-tree_summary.textfsm",
            aspect="stp",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok and rows:
            lines = show_stp_sum.text.splitlines()
            ev, _ = _line_evidence(show_stp_sum, lines, ("Switch is in",))
            stp_evs.append(ev)
            if rows[0].get("MODE"):
                stp_mode = str(rows[0]["MODE"]).strip()

    if show_stp := _find_show(inputs, "show spanning-tree"):
        rows, ok = _parse_show_table(
            show_stp,
            local_template="cisco_nxos_show_spanning-tree.textfsm",
            aspect="stp",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_stp.text.splitlines()
            cursor = 0
            for row in rows:
                vid_raw = str(row.get("VLAN_ID", "")).strip()
                if not vid_raw.isdigit():
                    continue
                vid = int(vid_raw)
                if row.get("ROOT_ADDRESS"):
                    stp_roots[vid] = str(row["ROOT_ADDRESS"]).strip()
                if str(row.get("ROOT_PRIORITY", "")).isdigit():
                    stp_prios[vid] = int(row["ROOT_PRIORITY"])
                if not stp_evs and row.get("PROTOCOL"):
                    ev_p, _ = _line_evidence(show_stp, lines, ("Spanning tree enabled",))
                    stp_evs.append(ev_p)
                raw_port = str(row.get("PORT", "")).strip()
                if not raw_port:
                    continue
                norm_port = _safe_norm_if(raw_port)
                if norm_port is None:
                    continue
                ev_port, cursor = _line_evidence(show_stp, lines, (raw_port,), start_idx=cursor)
                try:
                    stp_ports.append(
                        StpPortState(
                            vlan=vid,
                            port=norm_port,
                            role=str(row.get("ROLE", "unknown")).strip() or "unknown",
                            state=_map_stp_state(str(row.get("STATUS", ""))),
                            evidence=[ev_port],
                        )
                    )
                except ValueError:
                    continue

    if stp_mode != "unknown" or stp_roots or stp_prios or stp_ports:
        stp_state = StpState(
            mode=stp_mode,
            root_bridges=stp_roots,
            priorities=stp_prios,
            port_states=stp_ports,
            evidence=stp_evs,
        )

    # 10. show hsrp all & show vrrp (fallback to config FHRP if neither provided)
    parsed_any_fhrp_show = False
    if show_hsrp := _find_show(inputs, "show hsrp all"):
        parsed_any_fhrp_show = True
        rows, ok = _parse_show_table(
            show_hsrp,
            local_template="cisco_nxos_show_hsrp_all.textfsm",
            aspect="fhrp",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_hsrp.text.splitlines()
            cursor = 0
            for row in rows:
                raw_if = str(row.get("INTERFACE", "")).strip()
                norm_if = _safe_norm_if(raw_if)
                vip = str(row.get("PRIMARY_IPV4_ADDRESS", "")).strip()
                grp_raw = str(row.get("GROUP_NUMBER", "")).strip()
                if norm_if is None or not vip or not grp_raw.isdigit():
                    continue
                ev, cursor = _line_evidence(show_hsrp, lines, (raw_if, f"Group {grp_raw}"), start_idx=cursor)
                prio_raw = str(row.get("PRIORITY", "")).strip()
                try:
                    fhrp_groups.append(
                        FhrpGroup(
                            protocol="hsrp",
                            group_id=int(grp_raw),
                            interface=norm_if,
                            vrf=interfaces[norm_if].vrf if norm_if in interfaces else None,
                            virtual_ip=vip,
                            state=_map_hsrp_state(str(row.get("HSRP_ROUTER_STATE", ""))),
                            priority=int(prio_raw) if prio_raw.isdigit() else None,
                            evidence=[ev],
                        )
                    )
                except ValueError:
                    continue

    if show_vrrp := _find_show(inputs, "show vrrp"):
        parsed_any_fhrp_show = True
        rows, ok = _parse_show_table(
            show_vrrp,
            local_template="cisco_nxos_show_vrrp.textfsm",
            aspect="fhrp",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_vrrp.text.splitlines()
            cursor = 0
            for row in rows:
                raw_if = str(row.get("INTERFACE", "")).strip()
                norm_if = _safe_norm_if(raw_if)
                vip = str(row.get("VIRTUAL_IP", "")).strip()
                grp_raw = str(row.get("GROUP_NUMBER", "")).strip()
                if norm_if is None or not vip or not grp_raw.isdigit():
                    continue
                ev, cursor = _line_evidence(show_vrrp, lines, (raw_if, f"Group {grp_raw}"), start_idx=cursor)
                prio_raw = str(row.get("PRIORITY", "")).strip()
                try:
                    fhrp_groups.append(
                        FhrpGroup(
                            protocol="vrrp",
                            group_id=int(grp_raw),
                            interface=norm_if,
                            vrf=interfaces[norm_if].vrf if norm_if in interfaces else None,
                            virtual_ip=vip,
                            state=_map_vrrp_state(str(row.get("STATE", ""))),
                            priority=int(prio_raw) if prio_raw.isdigit() else None,
                            evidence=[ev],
                        )
                    )
                except ValueError:
                    continue

    if not parsed_any_fhrp_show:
        fhrp_groups = list(cfg_data.fhrp)

    # 11. show cdp neighbors detail & show lldp neighbors detail
    if show_cdp := _find_show(inputs, "show cdp neighbors detail"):
        rows, ok = _parse_show_table(
            show_cdp,
            ntc_command="show cdp neighbors detail",
            aspect="neighbors",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_cdp.text.splitlines()
            cursor = 0
            for row in rows:
                local_raw = str(row.get("local_interface", "")).strip()
                local_norm = _safe_norm_if(local_raw)
                remote_dev = str(row.get("neighbor_name") or row.get("chassis_id") or "").strip()
                remote_if_raw = str(row.get("neighbor_interface", "")).strip()
                remote_if = _safe_norm_if(remote_if_raw) or remote_if_raw
                if not local_norm or not remote_dev or not remote_if:
                    continue
                ev, cursor = _line_evidence(show_cdp, lines, (remote_dev,), start_idx=cursor)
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
                except ValueError:
                    continue

    if show_lldp := _find_show(inputs, "show lldp neighbors detail"):
        rows, ok = _parse_show_table(
            show_lldp,
            ntc_command="show lldp neighbors detail",
            aspect="neighbors",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_lldp.text.splitlines()
            cursor = 0
            for row in rows:
                local_raw = str(row.get("local_interface", "")).strip()
                local_norm = _safe_norm_if(local_raw)
                remote_dev = str(row.get("neighbor_name") or row.get("chassis_id") or "").strip()
                remote_if_raw = str(row.get("neighbor_interface", "")).strip()
                remote_if = _safe_norm_if(remote_if_raw) or remote_if_raw
                if not local_norm or not remote_dev or not remote_if:
                    continue
                ev, cursor = _line_evidence(show_lldp, lines, (remote_dev,), start_idx=cursor)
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
                except ValueError:
                    continue

    # 12. show mac address-table
    if show_mac := _find_show(inputs, "show mac address-table"):
        rows, ok = _parse_show_table(
            show_mac,
            ntc_command="show mac address-table",
            aspect="mac_table",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_mac.text.splitlines()
            cursor = 0
            for row in rows:
                vid_raw = str(row.get("vlan_id", "")).strip()
                mac_addr = str(row.get("mac_address", "")).strip()
                port_raw = str(row.get("ports", "")).strip()
                port_norm = _safe_norm_if(port_raw)
                if not vid_raw.isdigit() or not mac_addr or port_norm is None:
                    continue
                ev, cursor = _line_evidence(show_mac, lines, (mac_addr,), start_idx=cursor)
                t_raw = str(row.get("type", "")).strip().lower()
                etype: Literal["dynamic", "static", "unknown"] = (
                    t_raw if t_raw in ("dynamic", "static") else "unknown"  # type: ignore[assignment]
                )
                try:
                    mac_table.append(
                        MacEntry(
                            vlan=int(vid_raw),
                            mac=mac_addr,
                            port=port_norm,
                            entry_type=etype,
                            evidence=[ev],
                        )
                    )
                except ValueError:
                    continue

    # 13. show ip arp detail vrf all (or fallback show ip arp)
    show_arp = _find_show(inputs, "show ip arp detail vrf all", "show ip arp")
    if show_arp is not None:
        ntc_arp_cmd = (
            "show ip arp detail vrf all"
            if show_arp.command.strip().lower() == "show ip arp detail vrf all"
            else "show ip arp"
        )
        rows, ok = _parse_show_table(
            show_arp,
            ntc_command=ntc_arp_cmd,
            aspect="arp_table",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_arp.text.splitlines()
            cursor = 0
            for row in rows:
                ip_raw = str(row.get("ip_address", "")).strip()
                if not ip_raw:
                    continue
                mac_raw = str(row.get("mac_address", "")).strip()
                if_raw = str(row.get("interface", "")).strip()
                if_norm = _safe_norm_if(if_raw)
                vrf_raw = str(row.get("vrf", "")).strip()
                vrf_val = None if vrf_raw in ("", "default") else vrf_raw
                if vrf_val is None and if_norm and if_norm in interfaces:
                    vrf_val = interfaces[if_norm].vrf
                ev, cursor = _line_evidence(show_arp, lines, (ip_raw,), start_idx=cursor)
                incomplete = not mac_raw or mac_raw.upper() == "INCOMPLETE"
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
                except ValueError:
                    continue

    # 14. show ip interface brief vrf all
    if show_ip_if := _find_show(inputs, "show ip interface brief vrf all"):
        rows, ok = _parse_show_table(
            show_ip_if,
            ntc_command="show ip interface brief vrf all",
            aspect="ip_interfaces",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            lines = show_ip_if.text.splitlines()
            cursor = 0
            for row in rows:
                raw_if = str(row.get("interface", "")).strip()
                norm_if = _safe_norm_if(raw_if)
                if norm_if is None:
                    continue
                ev, cursor = _line_evidence(show_ip_if, lines, (raw_if,), start_idx=cursor)
                vrf_raw = str(row.get("vrf", "")).strip()
                vrf_val = None if vrf_raw in ("", "default") else vrf_raw
                ip_raw = str(row.get("ip_address", "")).strip()
                is_up = (
                    str(row.get("proto", "")).strip().lower() == "protocol-up"
                    and str(row.get("link", "")).strip().lower() == "link-up"
                )
                is_admin_up = str(row.get("status", "")).strip().lower() == "admin-up"
                existing_if = interfaces.get(norm_if) or InterfaceState(name=norm_if)
                addrs = list(existing_if.ip_addresses)
                if not addrs and ip_raw and ip_raw.lower() != "unassigned":
                    try:
                        addrs = [InterfaceAddress(address=f"{ip_raw}/32")]
                    except ValueError:
                        pass
                if_status: Literal["up", "down", "admin_down", "err_disabled", "unknown"] = (
                    "up"
                    if (is_up and is_admin_up)
                    else ("admin_down" if not is_admin_up else "down")
                )
                interfaces[norm_if] = existing_if.model_copy(
                    update={
                        "vrf": existing_if.vrf or vrf_val,
                        "ip_addresses": addrs,
                        "admin_up": is_admin_up,
                        "oper_up": is_up,
                        "status": if_status,
                        "evidence": [*existing_if.evidence, ev],
                    }
                )

    # 15. show ip route vrf all
    if show_route := _find_show(inputs, "show ip route vrf all"):
        rows, ok = _parse_show_table(
            show_route,
            ntc_command="show ip route",
            aspect="routes",
            unknown_facts=unknown_facts,
            parse_errors=parse_errors,
        )
        if ok:
            rib_routes: list[RouteEntry] = []
            lines = show_route.text.splitlines()
            cursor = 0
            for row in rows:
                net_raw = str(row.get("network", "")).strip()
                plen_raw = str(row.get("prefix_length", "")).strip()
                if not net_raw or not plen_raw.isdigit():
                    continue
                prefix = f"{net_raw}/{plen_raw}"
                route_proto = str(row.get("protocol", "unknown")).strip().lower() or "unknown"
                vrf_raw = str(row.get("vrf", "")).strip()
                vrf_val = None if vrf_raw in ("", "default") else vrf_raw
                nh_ip = str(row.get("nexthop_ip", "")).strip() or None
                nh_if = _safe_norm_if(str(row.get("nexthop_if", "")))
                dist_raw = str(row.get("distance", "")).strip()
                metric_raw = str(row.get("metric", "")).strip()
                tag_raw = str(row.get("tag", "")).strip().split(" ", 1)[0]
                ev, cursor = _line_evidence(show_route, lines, (prefix,), start_idx=cursor)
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
                            tag=int(tag_raw) if tag_raw.isdigit() else None,
                            is_default=(prefix == "0.0.0.0/0"),
                            is_connected=(route_proto in ("direct", "local")),
                            evidence=[ev],
                        )
                    )
                except ValueError:
                    continue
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

    return NetState(
        device=inputs.hostname,
        device_id=inputs.device_id,
        vendor_id="nxos",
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
        vpc=vpc_state,
        fhrp=fhrp_groups,
        neighbors=neighbors,
        mac_table=mac_table,
        arp_table=arp_table,
        routes=routes,
        redistributions=cfg_data.redistributions,
        unknown_facts=unknown_facts,
        parse_errors=parse_errors,
    )
