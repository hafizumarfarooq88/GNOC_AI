"""Parsers for ASA command output.

GAI reads what the ASA itself reports instead of re-implementing ASA semantics:

- ``show route`` is the real routing table (connected, static and dynamic routes);
- ``show access-list`` expands every object and object-group into literal lines, so rule
  matching needs no object resolution;
- ``packet-tracer`` is the ASA's own verdict on a flow.

``show running-config`` is only read for what those commands don't give: interfaces (nameif,
security level, addresses, ``policy-route``), ``access-group`` bindings, route-maps and
existing network objects.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, Field

# Port names ASA prints in `show access-list` and accepts in packet-tracer.
ASA_PORT_NAMES: dict[str, int] = {
    "aol": 5190, "bgp": 179, "biff": 512, "bootpc": 68, "bootps": 67, "chargen": 19,
    "cifs": 3020, "citrix-ica": 1494, "cmd": 514, "ctiqbe": 2748, "daytime": 13, "discard": 9,
    "dnsix": 195, "domain": 53, "echo": 7, "exec": 512, "finger": 79, "ftp": 21,
    "ftp-data": 20, "gopher": 70, "h323": 1720, "hostname": 101, "http": 80, "https": 443,
    "ident": 113, "imap4": 143, "irc": 194, "isakmp": 500, "kerberos": 750, "klogin": 543,
    "kshell": 544, "ldap": 389, "ldaps": 636, "login": 513, "lotusnotes": 1352,
    "lpd": 515, "mobile-ip": 434, "nameserver": 42, "netbios-dgm": 138, "netbios-ns": 137,
    "netbios-ssn": 139, "nfs": 2049, "nntp": 119, "ntp": 123, "pcanywhere-data": 5631,
    "pcanywhere-status": 5632, "pim-auto-rp": 496, "pop2": 109, "pop3": 110, "pptp": 1723,
    "radius": 1645, "radius-acct": 1646, "rip": 520, "rsh": 514, "rtsp": 554, "secureid-udp": 5510,
    "sip": 5060, "smtp": 25, "snmp": 161, "snmptrap": 162, "sqlnet": 1521, "ssh": 22,
    "sunrpc": 111, "syslog": 514, "tacacs": 49, "talk": 517, "telnet": 23, "tftp": 69,
    "time": 37, "uucp": 540, "vxlan": 4789, "who": 513, "whois": 43, "www": 80, "xdmcp": 177,
}
PROTOCOL_NUMBERS: dict[str, int] = {"icmp": 1, "tcp": 6, "udp": 17, "gre": 47, "esp": 50, "ah": 51}


def port_number(token: str) -> int:
    """Port number for an ASA port token (number or name). Raises ValueError if unknown."""
    if token.isdigit():
        return int(token)
    if token in ASA_PORT_NAMES:
        return ASA_PORT_NAMES[token]
    raise ValueError(f"unknown port name {token!r}")


# --------------------------------------------------------------------------------------------
# show version
# --------------------------------------------------------------------------------------------


class AsaVersion(BaseModel):
    hostname: str | None = None
    version: str | None = None
    model: str | None = None
    serial: str | None = None
    uptime: str | None = None
    firewall_mode: str | None = None


def parse_show_version(text: str) -> AsaVersion:
    """Hostname, software version, hardware model, serial and uptime from `show version`."""
    out = AsaVersion()
    if m := re.search(r"Software Version\s+(\S+)", text):
        out.version = m.group(1)
    if m := re.search(r"^(\S+) up (.+)$", text, re.M):
        out.hostname, out.uptime = m.group(1), m.group(2).strip()
    if m := re.search(r"^Hardware:\s+([^,\s]+)", text, re.M):
        out.model = m.group(1)
    if m := re.search(r"^Serial Number:\s+(\S+)", text, re.M):
        out.serial = m.group(1)
    if m := re.search(r"Firewall mode:\s+(\S+)", text, re.I):
        out.firewall_mode = m.group(1).lower()
    return out


# --------------------------------------------------------------------------------------------
# show running-config: interfaces, access-groups, network objects
# --------------------------------------------------------------------------------------------


class AsaInterface(BaseModel):
    name: str
    nameif: str | None = None
    security_level: int | None = None
    ip: str | None = None
    prefixlen: int | None = None
    standby_ip: str | None = None
    description: str | None = None
    vlan: int | None = None
    shutdown: bool = False
    policy_route: str | None = None  # route-map name from `policy-route route-map <name>` (PBR)
    management_only: bool = False

    @property
    def network(self) -> str | None:
        if self.ip is None or self.prefixlen is None:
            return None
        return str(ipaddress.ip_interface(f"{self.ip}/{self.prefixlen}").network)


class RouteMapEntry(BaseModel):
    """One `route-map <name> permit|deny <seq>` block, with the clauses PBR uses."""

    name: str
    action: str  # permit / deny
    seq: int
    match_acls: list[str] = Field(default_factory=list)  # `match ip address <acl> [<acl> ...]`
    next_hops: list[str] = Field(default_factory=list)  # `set ip next-hop <ip> [<ip> ...]`
    default_next_hops: list[str] = Field(default_factory=list)  # `set ip default next-hop ...`
    interfaces: list[str] = Field(default_factory=list)  # `set interface <nameif> ...`
    default_interfaces: list[str] = Field(default_factory=list)  # `set default interface ...`
    other: list[str] = Field(default_factory=list)  # any other match/set clause, as written

    def lines(self) -> list[str]:
        out = [f"route-map {self.name} {self.action} {self.seq}"]
        if self.match_acls:
            out.append(f" match ip address {' '.join(self.match_acls)}")
        for kw, values in (("set ip next-hop", self.next_hops),
                           ("set ip default next-hop", self.default_next_hops),
                           ("set interface", self.interfaces),
                           ("set default interface", self.default_interfaces)):
            if values:
                out.append(f" {kw} {' '.join(values)}")
        return out + [f" {o}" for o in self.other]


class RunningConfig(BaseModel):
    hostname: str | None = None
    interfaces: list[AsaInterface] = Field(default_factory=list)
    # nameif -> ACL name, for `access-group <acl> in interface <nameif>`
    access_groups_in: dict[str, str] = Field(default_factory=dict)
    access_groups_out: dict[str, str] = Field(default_factory=dict)
    access_group_global: str | None = None
    # object name -> "host 10.0.0.1" / "subnet 10.0.0.0 255.255.255.0" / "range a b" / "fqdn x"
    network_objects: dict[str, str] = Field(default_factory=dict)
    # Every `object network|service` and `object-group ...` as configured: name -> lines, the header
    # first (e.g. ["object-group service WEB tcp", " port-object eq https"]). See gai/asa/objects.py.
    objects: dict[str, list[str]] = Field(default_factory=dict)
    # route-map name -> entries in sequence order
    route_maps: dict[str, list[RouteMapEntry]] = Field(default_factory=dict)
    # route-map name -> where it is referenced, e.g. "interface GigabitEthernet0/2.210: policy-route"
    # or "router ospf 1: redistribute static subnets route-map RM_X"
    route_map_uses: dict[str, list[str]] = Field(default_factory=dict)
    same_security_inter_interface: bool = False
    multiple_context: bool = False
    # nameif -> how the ASA itself is managed through it: "ssh 10.0.0.0/24", "snmp-server host 10.1.1.5"...
    management_access: dict[str, list[str]] = Field(default_factory=dict)


def _mask_to_prefixlen(mask: str) -> int:
    return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen


def parse_running_config(text: str) -> RunningConfig:
    """The parts of `show running-config` GAI needs for flow checks and NetBox."""
    cfg = RunningConfig()
    current_if: AsaInterface | None = None
    current_obj: str | None = None
    current_block: list[str] | None = None  # the object or object-group being read
    current_rm: RouteMapEntry | None = None
    parent = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        top_level = bool(line) and not line[0].isspace()
        if top_level:
            current_if = None
            current_obj = None
            current_block = None
            current_rm = None
            parent = stripped
            if m := re.match(r"^(object(?:-group)?)\s+(network|service|protocol|icmp-type)\s+(\S+)", line):
                # An object shows up twice when it also carries object NAT: keep one block.
                current_block = cfg.objects.setdefault(m.group(3), [line])
        elif current_block is not None and stripped:
            current_block.append(f" {stripped}")
        if (m := re.search(r"\broute-map\s+(\S+)", stripped)) and not stripped.startswith("route-map "):
            use = "policy-route" if stripped.startswith("policy-route") else stripped
            cfg.route_map_uses.setdefault(m.group(1), []).append(use if top_level else f"{parent}: {use}")
        if top_level and (m := re.match(r"^route-map\s+(\S+)\s+(permit|deny)(?:\s+(\d+))?\s*$", line)):
            current_rm = RouteMapEntry(name=m.group(1), action=m.group(2), seq=int(m.group(3) or 10))
            entries = cfg.route_maps.setdefault(current_rm.name, [])
            entries.append(current_rm)
            entries.sort(key=lambda e: e.seq)
        elif top_level and (m := re.match(r"^hostname\s+(\S+)", line)):
            cfg.hostname = m.group(1)
        elif top_level and (m := re.match(r"^interface\s+(\S+)", line)):
            current_if = AsaInterface(name=m.group(1))
            cfg.interfaces.append(current_if)
        elif top_level and (m := re.match(r"^object network\s+(\S+)", line)):
            current_obj = m.group(1)
        elif top_level and (m := re.match(r"^access-group\s+(\S+)\s+(in|out)\s+interface\s+(\S+)", line)):
            target = cfg.access_groups_in if m.group(2) == "in" else cfg.access_groups_out
            target[m.group(3)] = m.group(1)
        elif top_level and (m := re.match(r"^access-group\s+(\S+)\s+global", line)):
            cfg.access_group_global = m.group(1)
        elif top_level and stripped == "same-security-traffic permit inter-interface":
            cfg.same_security_inter_interface = True
        elif top_level and re.match(r"^(context|admin-context)\s", line):
            cfg.multiple_context = True
        elif top_level and (found := _management_access(stripped)):
            nameif, what = found
            cfg.management_access.setdefault(nameif, []).append(what)
        elif current_rm is not None:
            _route_map_line(current_rm, stripped)
        elif current_if is not None:
            _interface_line(current_if, stripped)
        elif current_obj is not None and re.match(r"^(host|subnet|range|fqdn)\s", stripped):
            cfg.network_objects[current_obj] = stripped
    return cfg


def _interface_line(intf: AsaInterface, line: str) -> None:
    if m := re.match(r"^nameif\s+(\S+)", line):
        intf.nameif = m.group(1)
    elif m := re.match(r"^security-level\s+(\d+)", line):
        intf.security_level = int(m.group(1))
    elif m := re.match(r"^ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)(?:\s+standby\s+(\S+))?",
                       line):
        intf.ip = m.group(1)
        intf.prefixlen = _mask_to_prefixlen(m.group(2))
        intf.standby_ip = m.group(3)
    elif m := re.match(r"^description\s+(.+)", line):
        intf.description = m.group(1)
    elif m := re.match(r"^vlan\s+(\d+)", line):
        intf.vlan = int(m.group(1))
    elif line == "shutdown":
        intf.shutdown = True
    elif m := re.match(r"^policy-route\s+route-map\s+(\S+)", line):
        intf.policy_route = m.group(1)
    elif line == "management-only":
        intf.management_only = True


_MGMT_LINES: list[tuple[re.Pattern[str], int, Callable[[re.Match[str]], str]]] = [
    # (pattern, group holding the nameif, how to describe it)
    (re.compile(r"^(ssh|http|telnet)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)$"), 4,
     lambda m: f"{m.group(1)} from {m.group(2)}/{_mask_to_prefixlen(m.group(3))}"),
    (re.compile(r"^snmp-server host\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)"), 1,
     lambda m: f"snmp-server host {m.group(2)}"),
    (re.compile(r"^logging host\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)"), 1, lambda m: f"logging host {m.group(2)}"),
    (re.compile(r"^ntp server\s+(\d+\.\d+\.\d+\.\d+).*\bsource\s+(\S+)"), 2,
     lambda m: f"ntp server {m.group(1)}"),
    (re.compile(r"^aaa-server\s+\S+\s+\((\S+)\)\s+host\s+(\d+\.\d+\.\d+\.\d+)"), 1,
     lambda m: f"aaa-server host {m.group(2)}"),
    (re.compile(r"^flow-export destination\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)"), 1,
     lambda m: f"flow-export destination {m.group(2)}"),
]


def _management_access(line: str) -> tuple[str, str] | None:
    """(nameif, what) when a top-level line manages the ASA itself through an interface."""
    for pattern, group, describe in _MGMT_LINES:
        if m := pattern.match(line):
            return m.group(group), describe(m)
    return None


_IPS = r"((?:\d+\.\d+\.\d+\.\d+\s*)+)"


def _route_map_line(entry: RouteMapEntry, line: str) -> None:
    if not line or line.startswith("!"):
        return
    if (m := re.match(r"^match ip address\s+(.+)$", line)) and not m.group(1).startswith("prefix-list"):
        entry.match_acls += m.group(1).split()
    elif m := re.match(rf"^set ip next-hop\s+{_IPS}$", line):
        entry.next_hops += m.group(1).split()
    elif m := re.match(rf"^set ip default next-hop\s+{_IPS}$", line):
        entry.default_next_hops += m.group(1).split()
    elif m := re.match(r"^set interface\s+(.+)$", line):
        entry.interfaces += m.group(1).split()
    elif m := re.match(r"^set default interface\s+(.+)$", line):
        entry.default_interfaces += m.group(1).split()
    else:
        entry.other.append(line)


# --------------------------------------------------------------------------------------------
# show route
# --------------------------------------------------------------------------------------------


class Route(BaseModel):
    prefix: str
    code: str
    interface: str
    next_hop: str | None = None  # None for directly connected


_ROUTE_RE = re.compile(
    r"^(?P<code>[A-Za-z][A-Za-z0-9* ]{0,8}?)\s+(?P<net>\d+\.\d+\.\d+\.\d+)\s+(?P<mask>\d+\.\d+\.\d+\.\d+)"
    r"\s*(?P<rest>.*)$"
)
_VIA_RE = re.compile(r"via\s+(?P<nh>\d+\.\d+\.\d+\.\d+),.*?(?P<ifc>[\w.-]+)\s*$")
_CONNECTED_RE = re.compile(r"is directly connected,\s*(?P<ifc>[\w.-]+)")


def parse_show_route(text: str) -> list[Route]:
    """IPv4 routes from `show route`, one entry per path (equal-cost paths give several)."""
    routes: list[Route] = []
    last: tuple[str, str] | None = None  # (prefix, code), for paths on continuation lines
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.startswith(("Codes:", "Gateway of last resort")):
            continue
        m = _ROUTE_RE.match(line)
        if m and not line[0].isspace():
            prefix = str(ipaddress.IPv4Network(f"{m.group('net')}/{m.group('mask')}", strict=False))
            last = (prefix, m.group("code").strip())
            rest = m.group("rest")
        elif last is not None and line[0].isspace():
            rest = line.strip()
        else:
            continue
        if last is None or not rest:
            continue
        if c := _CONNECTED_RE.search(rest):
            routes.append(Route(prefix=last[0], code=last[1], interface=c.group("ifc")))
        elif v := _VIA_RE.search(rest):
            routes.append(Route(prefix=last[0], code=last[1], interface=v.group("ifc"),
                                next_hop=v.group("nh")))
    return routes


# --------------------------------------------------------------------------------------------
# show access-list
# --------------------------------------------------------------------------------------------


class AddressSpec(BaseModel):
    """An ACE address as a list of inclusive integer ranges; ``kind`` keeps what the ASA said."""

    kind: str  # any, host, subnet, range, interface, fqdn, object, object-group, unknown
    text: str
    ranges: list[tuple[int, int]] = Field(default_factory=list)


class PortSpec(BaseModel):
    text: str = ""
    ranges: list[tuple[int, int]] = Field(default_factory=lambda: [(0, 65535)])

    @property
    def is_any(self) -> bool:
        return self.ranges == [(0, 65535)]


class Ace(BaseModel):
    acl: str
    line: int
    action: str  # permit / deny / remark
    protocol: str = ""
    source: AddressSpec | None = None
    source_ports: PortSpec = Field(default_factory=PortSpec)
    destination: AddressSpec | None = None
    destination_ports: PortSpec = Field(default_factory=PortSpec)
    icmp_type: str | None = None
    inactive: bool = False
    hitcnt: int | None = None
    text: str  # the line as configured (the parent line when object-groups were expanded)
    expanded: str | None = None  # the literal line this entry was built from, when expanded
    parsed: bool = True
    remark: str | None = None


_ACE_HEAD = re.compile(r"^\s*access-list\s+(?P<acl>\S+)\s+line\s+(?P<line>\d+)\s+(?P<body>.*)$")


def _strip_ace_tail(body: str) -> tuple[str, bool, int | None]:
    inactive = "(inactive)" in body
    hit = re.search(r"\(hitcnt=(\d+)\)", body)
    body = re.sub(r"\s*\(hitcnt=\d+\).*$", "", body)
    body = body.replace("(inactive)", "")
    body = re.sub(r"\s+inactive\b", "", body)
    return body.strip(), inactive, int(hit.group(1)) if hit else None


def _ip_int(addr: str) -> int:
    return int(ipaddress.ip_address(addr))


def _parse_address(tokens: list[str], i: int) -> tuple[AddressSpec, int]:
    tok = tokens[i]
    if tok in ("any", "any4"):
        return AddressSpec(kind="any", text=tok, ranges=[(0, 2**32 - 1)]), i + 1
    if tok == "any6":
        return AddressSpec(kind="any6", text=tok), i + 1
    if tok == "host":
        addr = tokens[i + 1]
        return AddressSpec(kind="host", text=f"host {addr}", ranges=[(_ip_int(addr), _ip_int(addr))]), i + 2
    if tok == "range":
        a, b = tokens[i + 1], tokens[i + 2]
        return AddressSpec(kind="range", text=f"range {a} {b}", ranges=[(_ip_int(a), _ip_int(b))]), i + 3
    if tok in ("object", "object-group", "interface", "fqdn", "object-group-user", "user", "user-group",
               "security-group", "object-group-security"):
        text = f"{tok} {tokens[i + 1]}"
        j = i + 2
        while j < len(tokens) and tokens[j].startswith("("):  # fqdn "(resolved)"
            text += f" {tokens[j]}"
            j += 1
        return AddressSpec(kind=tok, text=text), j
    if "/" in tok:  # IPv6 prefix
        net = ipaddress.ip_network(tok, strict=False)
        return AddressSpec(kind="subnet", text=tok,
                           ranges=[(int(net.network_address), int(net.broadcast_address))]), i + 1
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", tok) and i + 1 < len(tokens):
        net4 = ipaddress.IPv4Network(f"{tok}/{tokens[i + 1]}", strict=False)
        return AddressSpec(kind="subnet", text=f"{tok} {tokens[i + 1]}",
                           ranges=[(int(net4.network_address), int(net4.broadcast_address))]), i + 2
    raise ValueError(f"unrecognised address at {tok!r}")


def _parse_ports(tokens: list[str], i: int) -> tuple[PortSpec | None, int]:
    if i >= len(tokens):
        return None, i
    op = tokens[i]
    if op == "eq":
        p = port_number(tokens[i + 1])
        return PortSpec(text=f"eq {tokens[i + 1]}", ranges=[(p, p)]), i + 2
    if op == "range":
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", tokens[i + 1]):
            return None, i  # `range <ip> <ip>` is the next address (a range object), not ports
        a, b = port_number(tokens[i + 1]), port_number(tokens[i + 2])
        return PortSpec(text=f"range {tokens[i + 1]} {tokens[i + 2]}", ranges=[(a, b)]), i + 3
    if op == "gt":
        p = port_number(tokens[i + 1])
        return PortSpec(text=f"gt {tokens[i + 1]}", ranges=[(p + 1, 65535)]), i + 2
    if op == "lt":
        p = port_number(tokens[i + 1])
        return PortSpec(text=f"lt {tokens[i + 1]}", ranges=[(0, p - 1)]), i + 2
    if op == "neq":
        p = port_number(tokens[i + 1])
        return PortSpec(text=f"neq {tokens[i + 1]}", ranges=[(0, p - 1), (p + 1, 65535)]), i + 2
    if op in ("object-group", "object"):
        # A service object-group on a port position; `show access-list` expands it underneath.
        return PortSpec(text=f"{op} {tokens[i + 1]}", ranges=[]), i + 2
    return None, i


def parse_ace_body(acl: str, line_no: int, body: str) -> Ace:
    """Parse one `show access-list` line body (after `line N`)."""
    body, inactive, hitcnt = _strip_ace_tail(body)
    if body.startswith("remark"):
        return Ace(acl=acl, line=line_no, action="remark", text=body, remark=body[len("remark"):].strip())
    m = re.match(r"^extended\s+(permit|deny)\s+(.*)$", body)
    if not m:
        return Ace(acl=acl, line=line_no, action="unknown", text=body, parsed=False, inactive=inactive)
    action, rest = m.group(1), m.group(2)
    tokens = rest.split()
    ace = Ace(acl=acl, line=line_no, action=action, text=f"{action} {rest}", inactive=inactive, hitcnt=hitcnt)
    try:
        i = 0
        if tokens[0] in ("object-group", "object"):
            ace.protocol = f"{tokens[0]} {tokens[1]}"
            i = 2
        else:
            ace.protocol = tokens[0]
            i = 1
        ace.source, i = _parse_address(tokens, i)
        sp, i = _parse_ports(tokens, i)
        if sp is not None:
            ace.source_ports = sp
        ace.destination, i = _parse_address(tokens, i)
        dp, i = _parse_ports(tokens, i)
        if dp is not None:
            ace.destination_ports = dp
        rest_tokens = tokens[i:]
        if ace.protocol in ("icmp", "icmp6") and rest_tokens and rest_tokens[0] not in ("log", "time-range"):
            ace.icmp_type = rest_tokens[0]
        if "time-range" in rest_tokens:
            # Only active at certain times: never treat as a guaranteed match.
            ace.parsed = False
        if ace.source.kind not in ("any", "host", "subnet", "range") or \
                ace.destination.kind not in ("any", "host", "subnet", "range") or \
                not ace.destination_ports.ranges or ace.protocol.startswith("object"):
            ace.parsed = False
    except (IndexError, ValueError):
        ace.parsed = False
    return ace


def parse_show_access_list(text: str) -> dict[str, list[Ace]]:
    """ACEs per ACL, in order, with object-groups already expanded by the ASA.

    A configured line that references objects is printed once as written and then once per
    expanded literal line (indented). GAI evaluates the literal lines and keeps the configured
    line as ``text`` so a person sees the rule as they know it.
    """
    acls: dict[str, list[Ace]] = {}
    parent: Ace | None = None
    parent_has_children = False

    def flush() -> None:
        if parent is not None and not parent_has_children:
            acls.setdefault(parent.acl, []).append(parent)

    for raw in text.splitlines():
        m = _ACE_HEAD.match(raw)
        if not m:
            continue
        acl, line_no, body = m.group("acl"), int(m.group("line")), m.group("body")
        indented = raw.startswith(" ")
        if not indented:
            flush()
            parent = parse_ace_body(acl, line_no, body)
            parent_has_children = False
            if parent.action == "remark":
                acls.setdefault(acl, []).append(parent)
                parent = None
            continue
        if parent is None:
            continue
        parent_has_children = True
        child = parse_ace_body(acl, line_no, body)
        child_entry = child.model_copy(update={"text": parent.text, "expanded": child.text,
                                               "inactive": child.inactive or parent.inactive})
        acls.setdefault(acl, []).append(child_entry)
    flush()
    return acls


# --------------------------------------------------------------------------------------------
# packet-tracer
# --------------------------------------------------------------------------------------------


class TracePhase(BaseModel):
    phase: int
    type: str
    subtype: str = ""
    result: str = ""
    config: list[str] = Field(default_factory=list)
    info: list[str] = Field(default_factory=list)


class TraceAcl(BaseModel):
    """One ACL the ASA applied during a trace: `access-group <acl> in|out interface <nameif>`."""

    acl: str
    direction: str  # in / out / global
    interface: str | None = None
    result: str  # ALLOW / DROP
    lines: list[str] = Field(default_factory=list)  # the `access-list <acl> ...` line(s) that matched


class TraceResult(BaseModel):
    action: str | None = None  # allow / drop
    drop_reason: str | None = None
    input_interface: str | None = None
    output_interface: str | None = None
    phases: list[TracePhase] = Field(default_factory=list)

    @property
    def acl_phase(self) -> TracePhase | None:
        # The first ACCESS-LIST phase is often the implicit MAC access list; the one that matters
        # names the access-group that was applied.
        acl_phases = [p for p in self.phases if p.type == "ACCESS-LIST"]
        for p in acl_phases:
            if any(c.startswith("access-group") for c in p.config):
                return p
        for p in acl_phases:
            if p.result.upper() == "DROP":
                return p
        return acl_phases[-1] if acl_phases else None

    @property
    def acls(self) -> list[TraceAcl]:
        """Every access-group the ASA evaluated, in order (inbound, global, outbound)."""
        out: list[TraceAcl] = []
        for p in self.phases:
            if p.type != "ACCESS-LIST":
                continue
            for c in p.config:
                if m := re.match(r"^access-group\s+(\S+)\s+(?:(in|out)\s+interface\s+(\S+)|global)", c):
                    acl = m.group(1)
                    out.append(TraceAcl(acl=acl, direction=m.group(2) or "global", interface=m.group(3),
                                        result=p.result.upper(),
                                        lines=[x for x in p.config if x.startswith(f"access-list {acl} ")]))
        return out

    @property
    def implicit_drop(self) -> bool:
        """The packet was dropped by an ACL's implicit deny (no configured line matched)."""
        return any(p.type == "ACCESS-LIST" and p.result.upper() == "DROP" and p.config == ["Implicit Rule"]
                   for p in self.phases)

    @property
    def delivery_only_drop(self) -> bool:
        """Dropped only for lack of an ARP/neighbour entry, after every policy phase allowed it.

        packet-tracer ends with ``(no-adjacency) No valid adjacency`` when the destination (or next
        hop) doesn't answer ARP: the host is down or doesn't exist. The firewall policy allowed it.
        """
        reason = (self.drop_reason or "").lower()
        return (self.action == "drop" and "adjacency" in reason
                and not any(p.result.upper() == "DROP" for p in self.phases if p.type != "ROUTE-LOOKUP"))

    @property
    def pbr_phases(self) -> list[TracePhase]:
        return [p for p in self.phases if p.type.startswith("PBR")]

    def summary(self) -> dict[str, Any]:
        acl = self.acl_phase
        return {
            "action": self.action,
            "drop_reason": self.drop_reason,
            "input_interface": self.input_interface,
            "output_interface": self.output_interface,
            "acl_result": acl.result if acl else None,
            "acl_config": acl.config if acl else [],
            "acls": [a.model_dump() for a in self.acls],
            "policy_route": [line for p in self.pbr_phases for line in p.config + p.info],
        }


def _strip_vrf(name: str) -> str:
    return re.sub(r"\(vrfid:\d+\)", "", name).strip()


def parse_packet_tracer(text: str) -> TraceResult:
    """Phases, final action and drop reason from `packet-tracer` text output."""
    res = TraceResult()
    blocks = re.split(r"^Phase:\s*", text, flags=re.M)
    tail = blocks[-1]
    for block in blocks[1:]:
        lines = block.splitlines()
        try:
            num = int(lines[0].strip())
        except (ValueError, IndexError):
            continue
        phase = TracePhase(phase=num, type="")
        section: str | None = None
        for line in lines[1:]:
            s = line.strip()
            if s.startswith("Result:") and not phase.result and section is None:
                phase.result = s.split(":", 1)[1].strip()
            elif s.startswith("Type:"):
                phase.type = s.split(":", 1)[1].strip()
            elif s.startswith("Subtype:"):
                phase.subtype = s.split(":", 1)[1].strip()
            elif s.startswith("Config:"):
                section = "config"
            elif s.startswith("Additional Information:"):
                section = "info"
            elif s.startswith("Result:") or s.startswith("Elapsed time"):
                if s.startswith("Result:"):
                    break
            elif s and section == "config":
                phase.config.append(s)
            elif s and section == "info":
                phase.info.append(s)
        res.phases.append(phase)
    if m := re.search(r"^input-interface:\s*(\S+)", tail, re.M):
        res.input_interface = _strip_vrf(m.group(1))
    if m := re.search(r"^output-interface:\s*(\S+)", tail, re.M):
        res.output_interface = _strip_vrf(m.group(1))
    if m := re.search(r"^Action:\s*(\S+)", text, re.M):
        res.action = m.group(1).lower()
    if m := re.search(r"^Drop-reason:\s*(.+?)(?:,\s*Drop-location:.*)?$", text, re.M):
        res.drop_reason = m.group(1).strip()
    return res


# --------------------------------------------------------------------------------------------
# show arp, routing neighbours (optional discovery outputs; used to classify segments)
# --------------------------------------------------------------------------------------------


class ArpEntry(BaseModel):
    interface: str  # nameif
    ip: str
    mac: str


class RoutingNeighbor(BaseModel):
    protocol: str  # ospf / bgp / eigrp
    ip: str
    interface: str | None = None  # nameif, when the output names it


_IP = r"\d+\.\d+\.\d+\.\d+"
_MAC = r"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}"


def parse_show_arp(text: str) -> list[ArpEntry]:
    """`show arp`: `<nameif> <ip> <mac> <age>` per line."""
    out: list[ArpEntry] = []
    for line in text.splitlines():
        if m := re.match(rf"^\s*(\S+)\s+({_IP})\s+({_MAC})\b", line):
            out.append(ArpEntry(interface=m.group(1), ip=m.group(2), mac=m.group(3).lower()))
    return out


def parse_routing_neighbors(ospf: str = "", bgp: str = "", eigrp: str = "") -> list[RoutingNeighbor]:
    """Neighbours from `show ospf neighbor`, `show bgp summary` and `show eigrp neighbors`."""
    out: list[RoutingNeighbor] = []
    for line in ospf.splitlines():  # <neighbor id> <pri> <state> <dead> <address> <interface>
        if m := re.match(rf"^\s*{_IP}\s+\d+\s+\S+\s+\S+\s+({_IP})\s+(\S+)\s*$", line):
            out.append(RoutingNeighbor(protocol="ospf", ip=m.group(1), interface=m.group(2)))
    for line in bgp.splitlines():  # <neighbor> <version> <as> ...
        if m := re.match(rf"^\s*({_IP})\s+4\s+\d+(?:\.\d+)?\s+\d+", line):
            out.append(RoutingNeighbor(protocol="bgp", ip=m.group(1)))
    for line in eigrp.splitlines():  # <h> <address> <interface> <hold> ...
        if m := re.match(rf"^\s*\d+\s+({_IP})\s+(\S+)\s+\d+", line):
            out.append(RoutingNeighbor(protocol="eigrp", ip=m.group(1), interface=m.group(2)))
    return out
