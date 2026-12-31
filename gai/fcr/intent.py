"""The structured request GAI works from: who asked, why, and the exact flows.

An FCR as people write it ("10.1.1.5 (web01)", "HTTPS", "TCP 8000-8080, 8443") becomes a list
of flows with one source network, one destination network, one protocol and one port or port
range each. Anything GAI had to assume is recorded as a warning; anything it could not read is
an error and the value is left out, never guessed.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Literal

from pydantic import BaseModel, Field

from gai.asa.parse import ASA_PORT_NAMES

# Service names people write in FCRs, beyond the ASA's own port names: name -> (protocol, port).
SERVICE_NAMES: dict[str, tuple[str, int]] = {
    "rdp": ("tcp", 3389), "mssql": ("tcp", 1433), "sql server": ("tcp", 1433), "mysql": ("tcp", 3306),
    "postgres": ("tcp", 5432), "postgresql": ("tcp", 5432), "oracle": ("tcp", 1521), "redis": ("tcp", 6379),
    "smb": ("tcp", 445), "winrm": ("tcp", 5986), "rsync": ("tcp", 873), "dns": ("udp", 53),
    "ntp": ("udp", 123), "snmp": ("udp", 161), "syslog": ("udp", 514), "radius": ("udp", 1812),
    "tftp": ("udp", 69), "kafka": ("tcp", 9092),
}
UDP_NAMES = {"domain", "ntp", "snmp", "snmptrap", "syslog", "tftp", "bootpc", "bootps", "isakmp",
             "radius", "radius-acct", "netbios-ns", "netbios-dgm", "rip", "vxlan", "secureid-udp"}
PROTOCOLS = ("tcp", "udp", "icmp", "ip")


class FcrIssue(BaseModel):
    severity: Literal["error", "warning"]
    row: int | None = None  # row in the flows table (1 = first row under the header)
    field: str  # source, destination, service, document, ...
    text: str  # the value as written
    problem: str


Scope = Literal["internal", "ours_public", "external", ""]


class FcrFlow(BaseModel):
    row: int | None = None
    source: str  # "10.10.0.25" or "10.10.0.0/24"; a name until fcr-destinations-check.py runs
    destination: str
    protocol: str = "tcp"  # tcp, udp, icmp, ip
    port: str = "any"  # "443", "8000-8080", "any"
    description: str = ""
    as_written: str = ""  # "source | destination | service" from the document
    name: str = ""  # the FQDN the destination (or source) was resolved from
    scope: Scope = ""  # of the destination: internal, ours_public (our public ranges), external
    resolved: bool = True  # False while source or destination is still a name

    def flow_arg(self) -> str:
        """The `--flow` value for run-all-asa-fcr-steps.py."""
        return f"{self.source},{self.destination},{self.protocol},{self.port}"


class NameResolution(BaseModel):
    """How one name in the FCR was resolved: the evidence the review shows."""

    name: str
    rows: list[int] = Field(default_factory=list)
    servers: list[str] = Field(default_factory=list)  # the DNS servers asked
    resolved_at: str = ""
    queries: int = 0
    cnames: list[str] = Field(default_factory=list)  # the alias chain, first to last
    ttl: int | None = None  # the lowest TTL seen
    ips: list[str] = Field(default_factory=list)  # every address any query returned
    scopes: dict[str, str] = Field(default_factory=dict)  # ip -> internal, ours_public, external
    highlights: list[str] = Field(default_factory=list)  # what the engineer should look at
    problem: str = ""  # why the name gave no flows (it goes to an engineer)


class FcrIntent(BaseModel):
    fcr_id: str | None = None
    title: str = ""
    purpose: str = ""
    requester: str = ""
    fields: dict[str, str] = Field(default_factory=dict)  # every header field as written
    flows: list[FcrFlow] = Field(default_factory=list)
    assets: list[dict[str, str]] = Field(default_factory=list)  # the asset (baseline security) table
    issues: list[FcrIssue] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)  # free text outside the flows table
    resolutions: list[NameResolution] = Field(default_factory=list)  # names, by fcr-destinations-check.py
    source_file: str = ""
    read_by: str = "fcr-word-intent-import.py"  # or the agent that reviewed it

    @property
    def errors(self) -> list[FcrIssue]:
        return [i for i in self.issues if i.severity == "error"]


# --------------------------------------------------------------------------------------------
# Addresses
# --------------------------------------------------------------------------------------------

_IP = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"


def split_values(text: str) -> list[str]:
    """One cell can hold several values: one per line, or separated by commas or semicolons.

    Addresses separated only by spaces are split too, unless the second one is a netmask
    ("10.1.1.0 255.255.255.0") or they form a range ("10.1.1.1 - 10.1.1.9").
    """
    out: list[str] = []
    for v in re.split(r"[\n,;]+|\s+and\s+", text):
        v = v.strip()
        ips = re.findall(_IP, v)
        if len(ips) > 1 and "-" not in v and not ips[1].startswith(("255.", "0.")):
            out += [t for t in v.split() if re.match(_IP, t)]
        elif v:
            out.append(v)
    return out


def parse_address(value: str) -> tuple[str | None, str | None, bool]:
    """(network, problem, is_assumption) for one address as written.

    Accepts 10.1.1.5, 10.1.1.0/24, 10.1.1.0 255.255.255.0 and "10.1.1.5 (web01)". A range or
    a name is reported, not guessed.
    """
    v = value.strip()
    if v.lower() in ("any", "any4", "0.0.0.0/0", "all"):
        return "0.0.0.0/0", "'any' allows every address; confirm the requester means it", True
    if m := re.match(rf"^({_IP})\s*-\s*({_IP})$", v):
        return None, f"address range {m.group(1)}-{m.group(2)}: give a subnet or list the hosts", False
    if m := re.match(rf"^({_IP})\s+({_IP})\b", v):  # address and dotted mask
        try:
            return str(ipaddress.IPv4Network(f"{m.group(1)}/{m.group(2)}", strict=False)), None, False
        except ValueError:
            pass
    if m := re.match(rf"^({_IP}(?:/\d{{1,2}})?)(?:\s*\(.*\))?(?:\s+.*)?$", v):
        try:
            net = ipaddress.IPv4Network(m.group(1), strict=False)
        except ValueError:
            return None, f"{m.group(1)!r} is not a valid IPv4 address or network", False
        if "/" in m.group(1) and str(net.network_address) != m.group(1).split("/")[0]:
            return str(net), f"{m.group(1)} is not a network boundary; using {net}", True
        return (str(net.network_address) if net.prefixlen == 32 else str(net)), None, False
    return None, f"{v!r} is not an IP address, network or DNS name", False


_HOST = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
URL_PORTS = {"https": 443, "http": 80, "ftp": 21, "sftp": 22, "ssh": 22}


class Name(BaseModel):
    """A DNS name (or the host of a URL) written where an address was expected."""

    host: str
    port: int | None = None  # from the URL: written, or the scheme's default
    port_assumed: bool = False  # the port came from the scheme, not the URL itself
    problems: list[tuple[str, bool]] = Field(default_factory=list)  # (problem, is_assumption)


def parse_name(value: str) -> tuple[Name | None, str | None]:
    """(name, problem) for `api.example.com`, `https://api.example.com:8443/v1` or `*.example.com`.

    A name needs at least one dot and a last label starting with a letter, so words like "web01"
    or "N/A" are not taken as names. A wildcard can't be resolved: an engineer handles it.
    """
    v = re.sub(r"\s*\(.*\)\s*$", "", value.strip()).strip()
    port: int | None = None
    assumed = False
    problems: list[tuple[str, bool]] = []
    if m := re.match(r"^([a-z][a-z0-9+.-]*)://([^/?#\s]+)([^\s]*)$", v, re.I):
        scheme, netloc, rest = m.group(1).lower(), m.group(2), m.group(3)
        host, _, written = netloc.rpartition("@")[2].partition(":")
        if written:
            if not written.isdigit() or not 0 < int(written) < 65536:
                return None, f"{v!r}: {written!r} is not a port"
            port = int(written)
        elif scheme in URL_PORTS:
            port, assumed = URL_PORTS[scheme], True
        if rest.strip("/"):
            problems.append((f"{v!r}: the path {rest!r} is dropped: the ASA filters on the host only", True))
    else:
        host = v
    host = host.lower().rstrip(".")
    if host.startswith("*"):
        return None, f"{v!r} is a wildcard name: it can't be resolved, an engineer handles this row"
    if not _HOST.match(host):
        return None, None
    return Name(host=host, port=port, port_assumed=assumed, problems=problems), None


# --------------------------------------------------------------------------------------------
# Services
# --------------------------------------------------------------------------------------------


def _port_value(token: str) -> tuple[int | None, str | None]:
    """(port, protocol implied by a name)."""
    t = token.lower()
    if t.isdigit():
        n = int(t)
        return (n, None) if 0 < n <= 65535 else (None, None)
    if t in SERVICE_NAMES:
        proto, port = SERVICE_NAMES[t]
        return port, proto
    if t in ASA_PORT_NAMES:
        return ASA_PORT_NAMES[t], ("udp" if t in UDP_NAMES else "tcp")
    return None, None


Services = list[tuple[str, str]]
Problems = list[tuple[str, bool]]


def parse_service(value: str, protocol_hint: str = "") -> tuple[Services, Problems]:
    """[(protocol, port)] and [(problem, is_assumption)] for one service as written.

    Accepts "443", "TCP 443", "tcp/443", "443/tcp", "HTTPS", "TCP 8000-8080", "Oracle (1521)",
    "ICMP" and "any". ``protocol_hint`` is the flows table's protocol column, if it has one.
    """
    v = value.strip().lower()
    problems: list[tuple[str, bool]] = []
    hint = protocol_hint.strip().lower()
    hint = hint if hint in PROTOCOLS else ""
    proto_m = re.search(r"\b(tcp|udp|icmp)\b", v)
    proto = proto_m.group(1) if proto_m else hint
    if v in ("", "any", "all", "ip", "any/any") and not proto_m and not hint:
        problems.append(("every port and protocol: confirm the requester means it", True))
        return [("ip", "any")], problems
    # QA-H-20: never reinterpret text silently. Shell/CLI punctuation, a negative number or a
    # number outside 1-65535 is an error for the engineer, not a guess.
    if bad := re.search(r"[|;<>&$`\\\"'{}\[\]!]", v):
        return [], [(f"{value!r}: unexpected character {bad.group(0)!r} in the service", False)]
    if "," in v or re.search(r"\s+and\s+", v):  # callers split lists first (split_values)
        return [], [(f"{value!r}: one service at a time; write each service on its own", False)]
    if re.search(r"(?:^|[/\s(:=])-\s*\d", v):
        return [], [(f"{value!r}: a port cannot be negative", False)]
    if any(not 0 < int(n) <= 65535 for n in re.findall(r"\b\d+\b", v)):
        return [], [(f"{value!r}: ports are 1 to 65535", False)]
    if proto == "icmp":
        return [("icmp", "any")], problems
    if m := re.search(r"\b(\d{1,5})\s*-\s*(\d{1,5})\b", v):
        lo, hi = int(m.group(1)), int(m.group(2))
        if not (0 < lo <= hi <= 65535):
            return [], [(f"{value!r}: invalid port range", False)]
        if not proto:
            problems.append((f"{value!r}: protocol not stated, assumed TCP", True))
        return [(proto or "tcp", f"{lo}-{hi}")], problems
    candidates = re.findall(r"[a-z][a-z0-9-]*(?:\s+server)?|\d{1,5}", v)
    # A number wins over a name ("Oracle (1521)"), but a name alone ("HTTPS") is enough.
    numbers = [c for c in candidates if c.isdigit()]
    names = [c for c in candidates if not c.isdigit() and c not in ("tcp", "udp", "port", "ports", "db")]
    named = [x for x in (_port_value(n)[1] for n in names) if x]
    for token in numbers or names:
        port, implied = _port_value(token)
        if port is None:
            continue
        implied = implied or (named[0] if named else None)
        p = proto or implied
        if not p:
            problems.append((f"{value!r}: protocol not stated, assumed TCP", True))
        elif not proto and implied == "udp":
            problems.append((f"{value!r}: taken as udp/{port}; add a TCP row if TCP is needed too", True))
        return [(p or "tcp", str(port))], problems
    if proto:
        problems.append((f"{value!r}: no port given, so every {proto} port", True))
        return [(proto, "any")], problems
    return [], [(f"{value!r} is not a port, port range or known service name", False)]


# --------------------------------------------------------------------------------------------
# Rows to flows
# --------------------------------------------------------------------------------------------


def flows_from_row(row: int, source: str, destination: str, service: str, protocol: str = "",
                   description: str = "") -> tuple[list[FcrFlow], list[FcrIssue]]:
    """Every source x destination x service combination one table row asks for."""
    issues: list[FcrIssue] = []
    names: dict[str, Name] = {}  # host -> the name as read, for the flows and the URL port

    def addresses(field: str, text: str) -> list[str]:
        out: list[str] = []
        values = split_values(text)
        if not values:
            issues.append(FcrIssue(severity="error", row=row, field=field, text=text, problem="empty"))
        for v in values:
            net, problem, assumed = parse_address(v)
            if net is None:
                name, name_problem = parse_name(v)
                if name:
                    names[name.host] = name
                    issues.extend(FcrIssue(severity="warning" if a else "error", row=row, field=field,
                                           text=v, problem=p) for p, a in name.problems)
                    out.append(name.host)
                    continue
                problem, assumed = name_problem or problem, False
            if problem:
                issues.append(FcrIssue(severity="warning" if assumed else "error", row=row, field=field,
                                       text=v, problem=problem))
            if net:
                out.append(net)
        return out

    srcs = addresses("source", source)
    dsts = addresses("destination", destination)
    written_service = service
    url_ports = {(n.port, n.port_assumed, h) for h, n in names.items() if h in dsts and n.port}
    if not " ".join(service.split()) and url_ports:  # no service written: the URL's port
        service = ", ".join(sorted({f"tcp {port}" for port, _, _ in url_ports}))
        for port, assumed_port, host in sorted(url_ports):
            if assumed_port:
                issues.append(FcrIssue(severity="warning", row=row, field="service", text=host,
                                       problem=f"no service written: tcp/{port} from the URL's scheme"))
    else:
        for port, _, host in sorted(url_ports):
            if not re.search(rf"\b{port}\b", service) and not any(
                    ASA_PORT_NAMES.get(w) == port for w in re.findall(r"[a-z][a-z0-9-]*", service.lower())):
                issues.append(FcrIssue(severity="warning", row=row, field="service", text=service,
                                       problem=f"the URL for {host} uses port {port}, the service column "
                                               "says otherwise: the service column is used"))
    services: list[tuple[str, str]] = []
    hint = protocol
    for v in split_values(service) or [""]:
        both = re.compile(r"\btcp\b.*\budp\b|\budp\b.*\btcp\b|\bboth\b", re.I | re.S)  # also on two lines
        if both.search(v) or both.search(hint):  # "TCP/UDP 53": one flow for each
            found, problems = [], []
            for p in ("tcp", "udp"):
                got, why = parse_service(re.sub(r"\b(tcp|udp|both)\b", " ", v, flags=re.I), p)
                found += got
                problems += [x for x in why if x not in problems]
            hint = "tcp/udp"
        else:
            found, problems = parse_service(v, hint)
        if not both.search(v) and (m := re.search(r"\b(tcp|udp)\b", v, re.I)):
            hint = m.group(1)  # "TCP 443, 8443": the second port is TCP too
        for problem, assumed in problems:
            issues.append(FcrIssue(severity="warning" if assumed else "error", row=row, field="service",
                                   text=v, problem=problem))
        services += [s for s in found if s not in services]
    as_written = " | ".join(" ".join(x.split()) for x in (source, destination, written_service))
    flows = [FcrFlow(row=row, source=s, destination=d, protocol=p, port=port, description=description,
                     as_written=as_written, name=d if d in names else s if s in names else "",
                     resolved=s not in names and d not in names)
             for s in srcs for d in dsts for p, port in services]
    return flows, issues


def _valid_port_text(port: str) -> bool:
    """1-65535, or a range low-high inside it (QA-W-2: 0, 99999 and 9000-8000 passed)."""
    m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", port)
    if not m:
        return False
    lo = int(m.group(1))
    hi = int(m.group(2)) if m.group(2) else lo
    return 0 < lo <= hi <= 65535


def validate(intent: FcrIntent) -> list[FcrIssue]:
    """Problems with an intent file (from the import, or edited by a person or the agent)."""
    issues: list[FcrIssue] = []
    if not intent.fcr_id:
        issues.append(FcrIssue(severity="error", field="fcr_id", text="", problem="no FCR number"))
    if not intent.flows:
        issues.append(FcrIssue(severity="error", field="flows", text="", problem="no flows to check"))
    seen: set[tuple[str, str, str, str]] = set()
    for f in intent.flows:
        if not f.resolved:
            issues.append(FcrIssue(severity="error", row=f.row, field="destination", text=f.name,
                                   problem="name not resolved yet: run scripts/fcr-destinations-check.py"))
            continue
        for field, value in (("source", f.source), ("destination", f.destination)):
            try:
                ipaddress.IPv4Network(value, strict=True)
            except ValueError:
                issues.append(FcrIssue(severity="error", row=f.row, field=field, text=value,
                                       problem="not an IPv4 address or network boundary"))
        if f.protocol not in PROTOCOLS:
            issues.append(FcrIssue(severity="error", row=f.row, field="protocol", text=f.protocol,
                                   problem=f"protocol must be one of {', '.join(PROTOCOLS)}"))
        if f.port != "any" and not _valid_port_text(f.port):
            issues.append(FcrIssue(severity="error", row=f.row, field="port", text=f.port,
                                   problem="port must be 1-65535, a range like 8000-8080 (low to high), "
                                           "or any"))
        key = (f.source, f.destination, f.protocol, f.port)
        if key in seen:
            issues.append(FcrIssue(severity="warning", row=f.row, field="flows", text=f.flow_arg(),
                                   problem="duplicate flow"))
        seen.add(key)
    return issues
