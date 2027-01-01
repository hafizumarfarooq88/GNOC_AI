"""Linear, line-numbered readers for large or irregular IOS / IOS-XE show outputs (WP-22 T8).

TextFSM cannot be interrupted once a call starts and its rows carry no line numbers, so the
evidence search that follows it was quadratic (AUDIT-T8-1, T8-2, T8-8). These readers make one
pass over the text, keep each row's own line number and text, and stop at the deadline. A line
they do not understand is reported, never skipped: the caller marks the aspect unknown.

Every reader splits on ``"\\n"`` only (AUDIT-T8-9) and returns ``(rows, errors, timed_out)``.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

_IP = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
_TIME_RE = re.compile(r"^(?:\d{1,2}:\d{2}:\d{2}|(?:\d+[ywdhms])+|never)$")
MAX_ERRORS = 32


def split_lines(text: str) -> list[str]:
    """Split on ``\\n`` only and drop one trailing ``\\r`` per line (CRLF captures)."""
    return [ln.removesuffix("\r") for ln in text.split("\n")]


def _check_deadline(idx: int, deadline: float) -> bool:
    return idx & 1023 == 0 and time.monotonic() > deadline


# --------------------------------------------------------------------------------------------
# show ip route / show ip route vrf *
# --------------------------------------------------------------------------------------------

# Route codes, case-sensitive (L local vs l LISP, O OSPF vs o ODR).
ROUTE_CODES: dict[str, str] = {
    "C": "connected",
    "L": "local",
    "S": "static",
    "R": "rip",
    "B": "bgp",
    "D": "eigrp",
    "O": "ospf",
    "i": "isis",
    "M": "mobile",
    "o": "odr",
    "U": "static",
    "H": "nhrp",
    "l": "lisp",
    "a": "application",
    "P": "static",
    "E": "egp",
    "I": "igrp",
    "m": "omp",
}

_RT_LINE_RE = re.compile(
    rf"^(?P<code>[A-Za-z][A-Za-z0-9*+%]{{0,3}}(?: (?:E1|E2|N1|N2|IA|EX|L1|L2|ia|su|[*+%]))?[*+%]?)"
    rf"\s+(?P<net>{_IP})(?:/(?P<plen>\d{{1,2}}))?(?:\s+(?P<rest>\S.*?))?\s*$"
)
_RT_SUBNET_HDR_RE = re.compile(
    rf"^\s+(?P<net>{_IP})/(?P<plen>\d{{1,2}})\s+is\s+(?P<var>variably\s+)?subnetted\b"
)
_RT_CONT_RE = re.compile(r"^\s+(?P<rest>(?:\[|is\s+directly|is\s+a\s+summary).*?)\s*$")
_RT_VIA_RE = re.compile(
    rf"^\[(?P<ad>\d+)/(?P<metric>\d+)\]\s+via\s+(?P<nh>{_IP})(?:\s+\((?P<nhvrf>[^)\s]+)\))?"
    r"(?P<extra>(?:,\s*[^,\s]+){0,3})$"
)
_RT_CONNECTED_RE = re.compile(r"^is\s+(?:directly\s+connected|a\s+summary)(?P<extra>(?:,\s*[^,\s]+){1,3})$")
_RT_TABLE_RE = re.compile(r"^Routing\s+Table:\s+(\S+)\s*$")
_RT_IGNORE_RE = re.compile(
    r"^(?:Gateway\s+of\s+last\s+resort\s+is|Load\s+for\s|Time\s+source\s+is|"
    r"Routing\s+entry\s+for|%\s*Routing\s+Table\s+\S+\s+is\s+empty|\s*$)",
    re.IGNORECASE,
)


@dataclass
class RouteRow:
    vrf: str | None
    prefix: str
    code: str
    protocol: str | None
    distance: int | None
    metric: int | None
    next_hop: str | None
    next_hop_vrf: str | None
    interface: str | None
    line_no: int
    text: str


def _route_extras(extra: str) -> tuple[str | None, str | None]:
    """Split ``, time, Interface`` tails; return ``(interface, error)``."""
    iface: str | None = None
    for part in (p.strip() for p in extra.split(",") if p.strip()):
        if _TIME_RE.match(part):
            continue
        if iface is not None:
            return None, f"unexpected field {part!r}"
        iface = part
    return iface, None


def parse_route_lines(text: str, deadline: float) -> tuple[list[RouteRow], list[str], bool]:
    rows: list[RouteRow] = []
    errors: list[str] = []
    vrf: str | None = None
    in_legend = False
    header_plen: int | None = None
    cur: tuple[str, str] | None = None  # (prefix, code) of the last route line

    def err(line_no: int, msg: str) -> None:
        if len(errors) < MAX_ERRORS:
            errors.append(f"line {line_no}: {msg}")

    def add_path(line_no: int, line: str, prefix: str, code: str, rest: str) -> None:
        protocol = ROUTE_CODES.get(code[0])
        if protocol is None:
            err(line_no, f"unknown route code {code!r}")
            return
        m_via = _RT_VIA_RE.match(rest)
        if m_via is not None:
            iface, bad = _route_extras(m_via.group("extra"))
            if bad:
                err(line_no, bad)
                return
            rows.append(
                RouteRow(
                    vrf=vrf,
                    prefix=prefix,
                    code=code,
                    protocol=protocol,
                    distance=int(m_via.group("ad")),
                    metric=int(m_via.group("metric")),
                    next_hop=m_via.group("nh"),
                    next_hop_vrf=m_via.group("nhvrf"),
                    interface=iface,
                    line_no=line_no,
                    text=line.strip(),
                )
            )
            return
        m_conn = _RT_CONNECTED_RE.match(rest)
        if m_conn is not None:
            iface, bad = _route_extras(m_conn.group("extra"))
            if bad or iface is None:
                err(line_no, bad or "connected route without an interface")
                return
            rows.append(
                RouteRow(
                    vrf=vrf,
                    prefix=prefix,
                    code=code,
                    protocol=protocol,
                    distance=None,
                    metric=None,
                    next_hop=None,
                    next_hop_vrf=None,
                    interface=iface,
                    line_no=line_no,
                    text=line.strip(),
                )
            )
            return
        err(line_no, f"route path not understood: {rest[:80]!r}")

    for idx, line in enumerate(split_lines(text)):
        if _check_deadline(idx, deadline):
            return rows, errors, True
        line_no = idx + 1
        if line.startswith("Codes:"):
            in_legend = True
            continue
        if in_legend:
            if not line.strip() or line.startswith("Gateway of last resort"):
                in_legend = False
            continue
        if _RT_IGNORE_RE.match(line):
            continue
        if m_tab := _RT_TABLE_RE.match(line):
            name = m_tab.group(1)
            vrf = None if name.lower() == "default" else name
            header_plen = None
            cur = None
            continue
        if m_hdr := _RT_SUBNET_HDR_RE.match(line):
            header_plen = None if m_hdr.group("var") else int(m_hdr.group("plen"))
            cur = None
            continue
        if m_rt := _RT_LINE_RE.match(line):
            plen = m_rt.group("plen")
            if plen is None:
                if header_plen is None:
                    err(line_no, "route without a prefix length and no subnetted header")
                    cur = None
                    continue
                plen_i = header_plen
            else:
                plen_i = int(plen)
            if plen_i > 32:
                err(line_no, f"prefix length /{plen_i} out of range")
                cur = None
                continue
            prefix = f"{m_rt.group('net')}/{plen_i}"
            code = m_rt.group("code").replace(" ", "")
            cur = (prefix, code)
            rest = m_rt.group("rest")
            if rest:
                add_path(line_no, line, prefix, code, rest)
            continue  # no rest: the path is on the next (indented) line
        if m_cont := _RT_CONT_RE.match(line):
            if cur is None:
                err(line_no, "route path line without a route")
                continue
            add_path(line_no, line, cur[0], cur[1], m_cont.group("rest"))
            continue
        err(line_no, f"line not understood: {line.strip()[:80]!r}")
    return rows, errors, False


# --------------------------------------------------------------------------------------------
# show ip arp [vrf NAME]
# --------------------------------------------------------------------------------------------

_ARP_ROW_RE = re.compile(
    rf"^(?:Internet|IP)\s+(?P<ip>{_IP})\s+(?P<age>-|\d+)\s+(?P<mac>\S+)\s+(?P<type>ARPA|SNAP|SAP|SMDS|Probe)"
    r"(?:\s+(?P<iface>\S+))?\s*$",
    re.IGNORECASE,
)
_ARP_IGNORE_RE = re.compile(
    r"^(?:Protocol\s+Address\s+Age|Load\s+for\s|Time\s+source\s+is|\s*$)", re.IGNORECASE
)
_MAC_DOTTED_RE = re.compile(r"^[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}$")


@dataclass
class ArpRow:
    ip: str
    mac: str | None
    interface: str | None
    line_no: int
    text: str


def parse_arp_lines(text: str, deadline: float) -> tuple[list[ArpRow], list[str], bool]:
    rows: list[ArpRow] = []
    errors: list[str] = []
    for idx, line in enumerate(split_lines(text)):
        if _check_deadline(idx, deadline):
            return rows, errors, True
        if _ARP_IGNORE_RE.match(line):
            continue
        m = _ARP_ROW_RE.match(line.strip())
        mac = m.group("mac") if m else ""
        if m is None or not (_MAC_DOTTED_RE.match(mac) or mac.lower() == "incomplete"):
            if len(errors) < MAX_ERRORS:
                errors.append(f"line {idx + 1}: ARP line not understood: {line.strip()[:80]!r}")
            continue
        rows.append(
            ArpRow(
                ip=m.group("ip"),
                mac=None if mac.lower() == "incomplete" else mac.lower(),
                interface=m.group("iface"),
                line_no=idx + 1,
                text=line.strip(),
            )
        )
    return rows, errors, False


# --------------------------------------------------------------------------------------------
# show standby brief / show vrrp brief
# --------------------------------------------------------------------------------------------

_FHRP_IGNORE_RE = re.compile(
    r"^(?:\s*P\s+indicates\s+configured\s+to\s+preempt\.?|\s*\|\s*|Interface\s+Grp\b.*|"
    r"Load\s+for\s.*|Time\s+source\s+is.*|\s*$)",
    re.IGNORECASE,
)


@dataclass
class FhrpRow:
    interface: str
    group: int
    priority: int | None
    state: str
    virtual_ip: str
    line_no: int
    text: str


def parse_standby_brief(text: str, deadline: float) -> tuple[list[FhrpRow], list[str], bool]:
    """``show standby brief``; a long interface name wraps the row onto the next line."""
    rows: list[FhrpRow] = []
    errors: list[str] = []
    pending_if: str | None = None
    for idx, line in enumerate(split_lines(text)):
        if _check_deadline(idx, deadline):
            return rows, errors, True
        if _FHRP_IGNORE_RE.match(line):
            continue
        tokens = line.split()
        if not line[:1].isspace() and len(tokens) == 1:
            if pending_if is not None and len(errors) < MAX_ERRORS:
                errors.append(f"line {idx}: HSRP row for {pending_if!r} has no data line")
            pending_if = tokens[0]  # wrapped row: the data follows on the next line
            continue
        if not line[:1].isspace() and pending_if is not None and len(errors) < MAX_ERRORS:
            errors.append(f"line {idx}: HSRP row for {pending_if!r} has no data line")
        if line[:1].isspace():
            if pending_if is None:
                if len(errors) < MAX_ERRORS:
                    errors.append(f"line {idx + 1}: HSRP row without an interface")
                continue
            tokens = [pending_if, *tokens]
        pending_if = None
        if len(tokens) == 8 and tokens[3] == "P":
            tokens = [*tokens[:3], *tokens[4:]]
        if len(tokens) != 7 or not tokens[1].isdigit() or not tokens[2].isdigit():
            if len(errors) < MAX_ERRORS:
                errors.append(f"line {idx + 1}: HSRP line not understood: {line.strip()[:80]!r}")
            continue
        rows.append(
            FhrpRow(
                interface=tokens[0],
                group=int(tokens[1]),
                priority=int(tokens[2]),
                state=tokens[3],
                virtual_ip=tokens[6],
                line_no=idx + 1,
                text=line.strip(),
            )
        )
    if pending_if is not None and len(errors) < MAX_ERRORS:
        errors.append(f"HSRP row for {pending_if!r} has no data line")
    return rows, errors, False


_VRRP_STATES = frozenset({"master", "backup", "init"})


def parse_vrrp_brief(text: str, deadline: float) -> tuple[list[FhrpRow], list[str], bool]:
    """``show vrrp brief`` (VRRPv2 and the IOS-XE VRRPv3 ``A-F`` column)."""
    rows: list[FhrpRow] = []
    errors: list[str] = []
    pending_if: str | None = None
    for idx, line in enumerate(split_lines(text)):
        if _check_deadline(idx, deadline):
            return rows, errors, True
        if _FHRP_IGNORE_RE.match(line):
            continue
        t = line.split()
        if not line[:1].isspace() and len(t) == 1:
            if pending_if is not None and len(errors) < MAX_ERRORS:
                errors.append(f"line {idx}: VRRP row for {pending_if!r} has no data line")
            pending_if = t[0]  # long interface name: the data is on the next line (AGY-T8-8)
            continue
        if line[:1].isspace() and pending_if is not None:
            t = [pending_if, *t]
        elif pending_if is not None and len(errors) < MAX_ERRORS:
            errors.append(f"line {idx}: VRRP row for {pending_if!r} has no data line")
        pending_if = None
        pos = 3 if len(t) > 2 and t[2] in ("IPv4", "IPv6") else 2
        ok = len(t) >= pos + 4 and t[1].isdigit() and t[pos].isdigit() and t[-3].lower() in _VRRP_STATES
        if not ok:
            if len(errors) < MAX_ERRORS:
                errors.append(f"line {idx + 1}: VRRP line not understood: {line.strip()[:80]!r}")
            continue
        rows.append(
            FhrpRow(
                interface=t[0],
                group=int(t[1]),
                priority=int(t[pos]),
                state=t[-3],
                virtual_ip=t[-1],
                line_no=idx + 1,
                text=line.strip(),
            )
        )
    if pending_if is not None and len(errors) < MAX_ERRORS:
        errors.append(f"VRRP row for {pending_if!r} has no data line")
    return rows, errors, False


# --------------------------------------------------------------------------------------------
# show spanning-tree / show spanning-tree summary
# --------------------------------------------------------------------------------------------

_STP_BLOCK_RE = re.compile(r"^(?P<kind>VLAN|MST)(?P<id>\d{1,4})\s*$")
_STP_PROTO_RE = re.compile(r"^\s+Spanning\s+tree\s+enabled\s+protocol\s+(\S+)\s*$")
_STP_ROOT_RE = re.compile(r"^\s+Root\s+ID\s+Priority\s+(\d+)\s*$")
_STP_BRIDGE_RE = re.compile(
    r"^\s+Bridge\s+ID\s+Priority\s+(\d+)(?:\s+\(priority\s+(\d+)\s+sys-id-ext\s+\d+\))?\s*$"
)
_STP_ADDR_RE = re.compile(r"^\s+Address\s+([0-9a-fA-F.]+)\s*$")
_STP_IGNORE_RE = re.compile(
    r"^(?:\s+(?:This\s+bridge\s+is\s+the\s+root|(?:Ext\s+|Int\s+)?Cost\s+\d+|Rem\s+Hops\s+\d+|Port\s+\d+.*|Hello\s+Time\b.*|"
    r"Aging\s+Time\b.*|Max\s+Age\b.*|Forward\s+Delay\b.*)|Interface\s+Role\s+Sts\s+Cost\s+Prio\.Nbr\s+Type\s*|"
    r"-+(?:\s+-+)*|No\s+spanning\s+tree\s+instances?\s+exists?\.?|Load\s+for\s.*|Time\s+source\s+is.*|\s*)$",
    re.IGNORECASE,
)
_STP_PORT_RE = re.compile(
    r"^(?P<port>\S+)\s+(?P<role>\S+)\s+(?P<sts>[A-Z]{3})(?P<star>\*?)\s*(?P<cost>\d+)\s+"
    r"(?P<prio>\d+\.\d+)\s*(?P<type>.*?)\s*$"
)


@dataclass
class StpPortRow:
    port: str
    role: str
    status: str
    inconsistent: bool
    line_no: int
    text: str


@dataclass
class StpInstance:
    kind: str  # "VLAN" or "MST"
    number: int
    protocol: str | None = None
    protocol_line: tuple[int, str] | None = None
    root_priority: int | None = None
    root_address: str | None = None
    bridge_priority: int | None = None
    ports: list[StpPortRow] = field(default_factory=list)


def parse_spanning_tree(text: str, deadline: float) -> tuple[list[StpInstance], list[str], bool]:
    instances: list[StpInstance] = []
    errors: list[str] = []
    cur: StpInstance | None = None
    addr_owner: str | None = None  # "root" or "bridge": which ID the next Address line belongs to

    def err(idx: int, line: str) -> None:
        if len(errors) < MAX_ERRORS:
            errors.append(f"line {idx + 1}: spanning-tree line not understood: {line.strip()[:80]!r}")

    for idx, line in enumerate(split_lines(text)):
        if _check_deadline(idx, deadline):
            return instances, errors, True
        if m_blk := _STP_BLOCK_RE.match(line):
            cur = StpInstance(kind=m_blk.group("kind"), number=int(m_blk.group("id")))
            instances.append(cur)
            addr_owner = None
            continue
        if _STP_IGNORE_RE.match(line):
            continue
        if cur is None:
            err(idx, line)
            continue
        if m_p := _STP_PROTO_RE.match(line):
            cur.protocol = m_p.group(1)
            cur.protocol_line = (idx + 1, line.strip())
        elif m_r := _STP_ROOT_RE.match(line):
            cur.root_priority = int(m_r.group(1))
            addr_owner = "root"
        elif m_b := _STP_BRIDGE_RE.match(line):
            # The configured priority (without sys-id-ext) when the line shows it (AUDIT-T8-13).
            cur.bridge_priority = int(m_b.group(2) or m_b.group(1))
            addr_owner = "bridge"
        elif m_a := _STP_ADDR_RE.match(line):
            if addr_owner == "root":
                cur.root_address = m_a.group(1).lower()
        elif m_port := _STP_PORT_RE.match(line):
            cur.ports.append(
                StpPortRow(
                    port=m_port.group("port"),
                    role=m_port.group("role"),
                    status=m_port.group("sts"),
                    inconsistent=bool(m_port.group("star")) or "_Inc" in m_port.group("type"),
                    line_no=idx + 1,
                    text=line.strip(),
                )
            )
        else:
            err(idx, line)
    return instances, errors, False


_STPS_MODE_RE = re.compile(r"^Switch\s+is\s+in\s+(\S+)\s+mode\b")
_STPS_ROOT_RE = re.compile(r"^Root\s+bridge\s+for:")
_STPS_IGNORE_RE = re.compile(
    r"^(?:\S.*?\s+is\s+\S.*|Name\s+Blocking\s+Listening\s+Learning\s+Forwarding\s+STP\s+Active\s*|"
    r"-+(?:\s+-+)*|\s*(?:VLAN\d+|MST\d+|\d+\s+(?:vlans?|msts?)|Total)\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s*|"
    r"\s+(?:VLAN|MST)\d+.*|Load\s+for\s.*|Time\s+source\s+is.*|\s*)$",
    re.IGNORECASE,
)


def parse_spanning_tree_summary(
    text: str, deadline: float
) -> tuple[list[tuple[str, int, str]], list[str], bool]:
    """Return ``[(mode, line_no, line_text)]`` (at most one) from ``show spanning-tree summary``.

    IOS routers print no ``Switch is in ... mode`` line: an empty list with no errors then
    means "understood, no mode stated".
    """
    found: list[tuple[str, int, str]] = []
    errors: list[str] = []
    for idx, line in enumerate(split_lines(text)):
        if _check_deadline(idx, deadline):
            return found, errors, True
        if m := _STPS_MODE_RE.match(line):
            found.append((m.group(1).lower(), idx + 1, line.strip()))
            continue
        if _STPS_ROOT_RE.match(line) or _STPS_IGNORE_RE.match(line):
            continue
        if len(errors) < MAX_ERRORS:
            errors.append(f"line {idx + 1}: spanning-tree summary line not understood: {line.strip()[:80]!r}")
    return found[:1], errors, False
