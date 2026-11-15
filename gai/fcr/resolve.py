"""Resolve the DNS names in an FCR with the GAI VM's DNS, and classify every destination.

The legacy ASAs can't match names in access lists, so a name becomes one flow per address it
resolves to. Each destination is then classified, which decides the ASA rule:

- ``internal``: private, the RFC 1918 range of its class (A: 10.0.0.0/8, B: 172.16.0.0/12,
  C: 192.168.0.0/16; ``gai.ipclass``), the ranges the GNOC "private subnets" object-group holds;
- ``ours_public``: a public address inside a prefix recorded in NetBox (our own ranges);
- ``external``: any other class A, B or C address, a public host. The ASA plan then follows the
  route: reached only by the default route, it is an internet host and gets the internet pattern
  (deny to the private ranges, then permit any on that port); sent by a specific route or a policy
  route-map, it gets a rule to that exact address.

A destination that is no host at all (class D multicast, class E, loopback, link-local, the
carrier-grade NAT space, or a network that is partly private and partly public) is never
classified: its flow goes to an engineer.

A name is looked up several times, because SaaS and CDN names answer with different addresses
each time; every address seen becomes a flow. Anything GAI can't decide safely (no answer, a mix
of internal and public addresses, a public source) is an error on that row for an engineer.
"""
from __future__ import annotations

import datetime
import ipaddress
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import BaseModel, Field

from gai.fcr.intent import FcrFlow, FcrIntent, FcrIssue, NameResolution, Scope
from gai.ipclass import PRIVATE, not_a_host

if TYPE_CHECKING:
    from gai.ipam_sync.netbox import NetBox

MAX_INTERNAL_IPS = 8  # more addresses than this for an internal name is unusual: an engineer looks
SHORT_TTL = 300
# Name suffixes of content-delivery and cloud front ends: their addresses are shared and change.
CDN_SUFFIXES = ("cloudfront.net", "akamai.net", "akamaiedge.net", "edgekey.net", "edgesuite.net",
                "fastly.net", "fastlylb.net", "cloudflare.net", "azureedge.net", "azurefd.net",
                "trafficmanager.net", "elb.amazonaws.com", "googlehosted.com", "cdn77.org",
                "llnwd.net", "edgecastcdn.net")
RESOLV_FILES = ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf")


class Answer(BaseModel):
    """One DNS query's result."""

    ips: list[str] = Field(default_factory=list)
    cnames: list[str] = Field(default_factory=list)
    ttl: int | None = None
    error: str = ""
    final: bool = False  # asking again won't help (the name does not exist)


Lookup = Callable[[str], Answer]
Classifier = Callable[[ipaddress.IPv4Network], Scope]


def system_servers(files: tuple[str, ...] = RESOLV_FILES) -> list[str]:
    """The VM's DNS servers: systemd-resolved's upstream list, not its 127.0.0.53 stub."""
    for path in files:
        try:
            lines = Path(path).read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        servers = [p[1] for line in lines if len(p := line.split()) >= 2 and p[0] == "nameserver"]
        if servers:
            return servers
    return []


def dns_lookup(servers: list[str], timeout: float = 5.0) -> Lookup:
    """A Lookup asking these servers for A records (no search domains, no cache)."""
    import dns.exception
    import dns.rdatatype
    import dns.resolver

    res = dns.resolver.Resolver(configure=False)
    res.nameservers = servers
    res.lifetime = timeout

    def lookup(host: str) -> Answer:
        try:
            ans = res.resolve(host, "A", search=False)
        except dns.resolver.NXDOMAIN:
            return Answer(error="the name does not exist (NXDOMAIN)", final=True)
        except dns.resolver.NoAnswer:
            return Answer(error="the name has no IPv4 address (no A record)", final=True)
        except (dns.resolver.NoNameservers, dns.exception.Timeout):
            return Answer(error=f"no DNS server answered ({', '.join(servers)})")
        cnames = [str(rr[0].target).rstrip(".").lower() for rr in ans.response.answer
                  if rr.rdtype == dns.rdatatype.CNAME]
        ttl = ans.rrset.ttl if ans.rrset is not None else None
        return Answer(ips=[r.address for r in ans], cnames=cnames, ttl=ttl)

    return lookup


def private_scope(net: ipaddress.IPv4Network) -> Scope | None:
    """``internal`` for RFC 1918, None when the address is public."""
    return "internal" if any(net.subnet_of(p) for p in PRIVATE) else None


def offline_classifier(net: ipaddress.IPv4Network) -> Scope:
    """Without NetBox, our own public ranges can't be told from the internet."""
    return private_scope(net) or "external"


def netbox_classifier(nb: NetBox) -> Classifier:
    """Classify with NetBox: a public address in any recorded prefix (/8 or longer) is ours."""
    cache: dict[str, Scope] = {}

    def classify(net: ipaddress.IPv4Network) -> Scope:
        if scope := private_scope(net):
            return scope
        key = str(net)
        if key not in cache:
            found = nb.list("ipam/prefixes/", contains=str(net.network_address))
            ours = any(ipaddress.ip_network(p["prefix"]).prefixlen >= 8 for p in found
                       if ipaddress.ip_network(p["prefix"]).version == 4)
            cache[key] = "ours_public" if ours else "external"
        return cache[key]

    return classify


def _is_name(value: str) -> bool:
    try:
        ipaddress.IPv4Network(value, strict=False)
        return False
    except ValueError:
        return True


def _highlights(res: NameResolution, changed: bool) -> list[str]:
    out: list[str] = []
    if len(res.ips) > 1:
        out.append(f"{len(res.ips)} addresses: each one is checked on the firewall")
    if changed:
        out.append("the answers changed between queries (round robin, CDN or load balancer)")
    if cdn := next((c for c in res.cnames if c.endswith(CDN_SUFFIXES)), None):
        out.append(f"served by a CDN or cloud front end ({cdn}): its addresses are shared and change")
    elif res.cnames:
        out.append(f"an alias of {res.cnames[-1]}")
    if res.ttl is not None and res.ttl < SHORT_TTL:
        out.append(f"short TTL ({res.ttl} s): the addresses can change soon")
    return out


def resolve_name(name: str, lookup: Lookup, classify: Classifier, servers: list[str], queries: int = 5,
                 pause: float = 2.0, sleep: Callable[[float], None] = time.sleep) -> NameResolution:
    """Look a name up ``queries`` times and classify every address seen."""
    res = NameResolution(name=name, servers=servers,
                         resolved_at=datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"))
    first: set[str] | None = None
    changed = False
    errors: list[str] = []
    for i in range(queries):
        if i:
            sleep(pause)
        ans = lookup(name)
        res.queries += 1
        if ans.error:
            errors.append(ans.error)
            if ans.final:
                break
            continue
        res.ips += [ip for ip in ans.ips if ip not in res.ips]
        res.cnames = res.cnames or ans.cnames
        if ans.ttl is not None:
            res.ttl = ans.ttl if res.ttl is None else min(res.ttl, ans.ttl)
        if first is None:
            first = set(ans.ips)
        elif set(ans.ips) != first:
            changed = True
    if not res.ips:
        res.problem = (errors[0] if errors else "no address") + ": an engineer must give the address"
        return res
    res.ips.sort(key=ipaddress.IPv4Address)
    res.scopes = {ip: classify(ipaddress.IPv4Network(ip)) for ip in res.ips}
    kinds = sorted(set(res.scopes.values()))
    if len(kinds) > 1:
        res.problem = (f"resolves to {' and '.join(kinds)} addresses: GAI can't tell which rule applies, "
                       "an engineer decides")
    elif kinds == ["internal"] and len(res.ips) > MAX_INTERNAL_IPS:
        res.problem = (f"an internal name with {len(res.ips)} addresses: an engineer checks it is the "
                       "right name")
    res.highlights = _highlights(res, changed)
    return res


def resolve_intent(intent: FcrIntent, lookup: Lookup, classify: Classifier, servers: list[str],
                   queries: int = 5, pause: float = 2.0,
                   sleep: Callable[[float], None] = time.sleep) -> list[NameResolution]:
    """Replace every name in ``intent.flows`` by its addresses and set each flow's scope.

    Returns the names resolved in this run (also recorded in ``intent.resolutions``). A name that
    gives no usable address drops its flows and adds an error for the engineer.
    """
    rows: dict[str, list[int]] = {}
    for f in intent.flows:
        if not f.resolved:
            for end in (f.source, f.destination):
                if _is_name(end) and f.row not in rows.setdefault(end, []):
                    rows[end].append(f.row or 0)
    done = {n: resolve_name(n, lookup, classify, servers, queries, pause, sleep) for n in rows}
    for n, res in done.items():
        res.rows = [r for r in rows[n] if r]
    flows: list[FcrFlow] = []
    reported: set[tuple[str, int | None, str]] = set()

    def issue(f: FcrFlow, field: str, text: str, problem: str, severity: str = "error") -> None:
        if (text, f.row, problem) not in reported:
            reported.add((text, f.row, problem))
            intent.issues.append(FcrIssue(severity=severity, row=f.row, field=field,  # type: ignore[arg-type]
                                          text=text, problem=problem))

    for f in intent.flows:
        ends: dict[str, list[str]] = {}
        for field, value in (("source", f.source), ("destination", f.destination)):
            if not _is_name(value):
                ends[field] = [value]
                continue
            found = done.get(value)
            if found is None or found.problem:
                issue(f, field, value, found.problem if found else "name not resolved")
                ends[field] = []
                continue
            res = found
            if field == "source" and set(res.scopes.values()) != {"internal"}:
                issue(f, field, value, "the source name resolves to a public address: GAI only prepares "
                      "rules from internal sources, an engineer handles this row")
                ends[field] = []
                continue
            ends[field] = res.ips
            if res.highlights:
                issue(f, field, value, "check the DNS answer: " + "; ".join(res.highlights), "warning")
        for s in ends["source"]:
            for d in ends["destination"]:
                g = f.model_copy(update={"source": s, "destination": d, "resolved": True})
                net = ipaddress.IPv4Network(d, strict=False)
                if why := not_a_host(net):
                    issue(f, "destination", d,
                          why + ": GAI prepares no rule to it, an engineer handles this row")
                    continue
                g.scope = classify(net)
                flows.append(g)
    intent.flows = flows
    kept = [r for r in intent.resolutions if r.name not in done]
    intent.resolutions = kept + list(done.values())
    return list(done.values())
