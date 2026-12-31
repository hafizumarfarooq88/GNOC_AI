"""Prepare the ASA configuration for flows that aren't allowed yet: change, rollback, checks.

Nothing here talks to a firewall. The output is text for an engineer to review and approve.

- ``prepare`` handles one flow (``asa-change-commands-generate.py`` with one check file).
- ``plan_fcr`` handles a whole FCR: the permits all its flows need, merged into as few rules as
  possible without allowing anything that wasn't asked for, in one block that is safe to paste.

Objects, in order of preference (see gai/asa/objects.py):

- an existing object or object-group with exactly the requested addresses or services, preferring
  one the ACL already uses;
- one address: written in the rule (``host 10.0.0.5`` or ``10.0.0.0 255.255.255.0``; ``any`` is
  ``any4``), no new object: on an ASA a single-address object only adds lines (objects matter for
  NAT, which GAI does not prepare);
- several addresses: a new ``object-group network GAI_<FCR>_SRC`` (or ``_DST``), whose members
  point at existing objects where one exists for that address;
- one service: written in the rule (``tcp ... eq 443``);
- several services: a new ``object-group service GAI_<FCR>_SVC``.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from collections.abc import Iterable

from pydantic import BaseModel, Field

from gai.asa.discovery import Discovery
from gai.asa.flow import Flow, FlowCheck, RuleRef, ace_relation
from gai.asa.objects import ANY_PORTS, Catalog, Service, norm_networks, norm_services
from gai.ipclass import PRIVATE, describe

Net = ipaddress.IPv4Network
# What the GNOC "private subnets" object-group holds: the deny in front of an internet permit.
ANY = ipaddress.IPv4Network("0.0.0.0/0")


class PreparedChange(BaseModel):
    status: str  # ready, no_change, needs_engineer
    reason: str
    commands: list[str] = Field(default_factory=list)
    rollback: list[str] = Field(default_factory=list)
    pre_checks: list[str] = Field(default_factory=list)
    post_checks: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    objects: list[str] = Field(default_factory=list)  # which objects are reused, which are new, and why
    denied_by: list[RuleRef] = Field(default_factory=list)  # explicit denies the new permits go above


def _inline(net: Net) -> str:
    """One address as an ACL field (and an object-group member): `host 10.0.0.5`, `10.0.0.0 255.255.255.0`."""
    if net.prefixlen == 32:
        return f"host {net.network_address}"
    return f"{net.network_address} {net.netmask}"


def _flow_service(flow: Flow) -> Service:
    if flow.protocol in ("ip", "icmp"):
        return (flow.protocol, *ANY_PORTS)
    return (flow.protocol, *flow.port_range())


def _service_words(svc: Service) -> str:
    """`tcp destination eq 443` style, for a `service-object` line."""
    proto, lo, hi = svc
    if proto in ("ip", "icmp") or (lo, hi) == ANY_PORTS:
        return proto
    return f"{proto} destination " + (f"eq {lo}" if lo == hi else f"range {lo} {hi}")


class _Objects:
    """Turns address and service sets into ACL fields: reused objects, or new ones defined once."""

    def __init__(self, catalog: Catalog, fcr_id: str) -> None:
        self.cat = catalog
        self.fcr = re.sub(r"[^A-Za-z0-9_-]", "_", fcr_id)[:40] or "FCR"
        self.new: dict[str, list[str]] = {}  # name -> definition, in the order created
        self.notes: list[str] = []
        self._memo: dict[tuple[object, ...], tuple[str, str]] = {}

    def _free(self, base: str) -> str:
        name, n = base, 2
        while self.cat.taken(name) or name in self.new:  # same name, other content: never touch it
            name, n = f"{base}_{n}", n + 1
        return name

    def _reused(self, kind: str, found: list[str], what: str, acl: str) -> None:
        name, used = found[0], self.cat.used_in.get(found[0], set())
        where = (f"already used in {acl}" + (f" and {len(used) - 1} other ACL(s)" if len(used) > 1 else "")
                 if acl in used else f"already used in {len(used)} other ACL(s)" if used else
                 "not used by any rule yet")
        same = ""
        if found[1:]:
            same = f"; identical: {', '.join(found[1:4])}" + (" ..." if len(found) > 4 else "")
        self.notes.append(f"reuse {kind} {name} for {what}: same contents; {where}{same}")

    def network(self, nets: Iterable[Net], acl: str, role: str) -> str:
        canon = norm_networks(nets)
        if ("net", canon) in self._memo:
            return self._memo["net", canon][0]
        nets_ = [ipaddress.IPv4Network(n) for n in canon]
        what = ", ".join(canon)
        if canon == ("0.0.0.0/0",):
            field = "any4"
        elif candidates := self.cat.find_networks(nets_, acl):
            kind = "object-group" if self.cat.is_group(candidates[0]) else "object"
            field = f"{kind} {candidates[0]}"
            self._reused(kind, candidates, what, acl)
        elif len(nets_) == 1:
            field = _inline(nets_[0])
            self.notes.append(f"{field} written in the rule for {what}: no existing object holds exactly "
                              "that, and one address needs no new object")
        else:
            name = self._free(f"GAI_{self.fcr}_{role}")
            members = []
            for n in nets_:
                obj = self.cat.find_network([n], acl)
                if obj and not self.cat.is_group(obj):
                    members.append(f" network-object object {obj}")
                else:
                    members.append(f" network-object {_inline(n)}")
            self.new[name] = [f"object-group network {name}", *members]
            field = f"object-group {name}"
            self.notes.append(f"new object-group network {name} for {what}: no existing group holds exactly "
                              "these addresses")
        self._memo["net", canon] = (field, "")
        return field

    def service(self, services: Iterable[Service], acl: str) -> tuple[str, str]:
        """(protocol field, port field) of the ACL line: `tcp`, ` eq 443`; or `object-group X`, ``."""
        canon = norm_services(services)
        if ("svc", canon) in self._memo:
            return self._memo["svc", canon]
        what = ", ".join(_service_words(s).replace(" destination", "") for s in canon)
        if candidates := self.cat.find_services(canon, acl):
            found = candidates[0]
            typed = self.cat.typed_protocol(found)
            kind = "object-group" if self.cat.is_group(found) else "object"
            fields = (typed, f" object-group {found}") if typed else (f"{kind} {found}", "")
            self._reused(f"service {kind}", candidates, what, acl)
        elif len(canon) == 1:
            proto, lo, hi = canon[0]
            ports = "" if proto in ("ip", "icmp") or (lo, hi) == ANY_PORTS else \
                (f" eq {lo}" if lo == hi else f" range {lo} {hi}")
            fields = (proto, ports)
        else:
            name = self._free(f"GAI_{self.fcr}_SVC")
            self.new[name] = [f"object-group service {name}", *(f" service-object {_service_words(s)}"
                                                                  for s in canon)]
            fields = (f"object-group {name}", "")
            self.notes.append(f"new object-group service {name} for {what}: no existing group holds exactly "
                              "these services")
        self._memo["svc", canon] = fields
        return fields

    def ace(self, srcs: Iterable[Net], dsts: Iterable[Net], services: Iterable[Service], acl: str,
            action: str = "permit") -> str:
        src = self.network(srcs, acl, "SRC")
        dst = self.network(dsts, acl, "DST")
        proto, ports = self.service(services, acl)
        return f"extended {action} {proto} {src} {dst}{ports}"

    def private_group(self, acl: str) -> str | None:
        """The existing object-group holding exactly the RFC 1918 ranges; GAI never creates it."""
        found = [n for n in self.cat.find_networks(PRIVATE, acl) if self.cat.is_group(n)]
        return found[0] if found else None

    def internet_aces(self, srcs: Iterable[Net], services: Iterable[Service], acl: str) -> list[str]:
        """The GNOC internet pattern: deny the sources to the private ranges, then permit any."""
        srcs, services = list(srcs), list(services)
        return [self.ace(srcs, PRIVATE, services, acl, "deny"), self.ace(srcs, [ANY], services, acl)]

    def definitions(self) -> list[str]:
        return [line for lines in self.new.values() for line in lines]

    def removals(self) -> list[str]:
        """Remove what was created: groups first (they may point at objects), newest first."""
        names = list(reversed(self.new))
        groups = [n for n in names if self.new[n][0].startswith("object-group")]
        return [" ".join(["no", *self.new[n][0].split()[:3]]) for n in groups] + \
               [f"no object network {n}" for n in names if n not in groups]


def _sample_host(net: Net, avoid: set[str]) -> ipaddress.IPv4Address:
    """One address of ``net`` to trace with: the host itself, or the first host that isn't the ASA."""
    if net.prefixlen >= 31:
        return net.network_address
    for host in net.hosts():
        if str(host) not in avoid:
            return host
    return net.network_address + 1


_NAMEIF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}")


def trace_command(check: FlowCheck, avoid: set[str] | None = None) -> str | None:
    """The packet-tracer command that simulates this flow on the ASA.

    ``avoid`` holds the ASA's own interface addresses, which a trace must not use as a host.
    """
    if not check.ingress_interface:
        return None
    # QA-C-10: the interface comes from a check file; an ASA nameif is one word of these characters.
    if not _NAMEIF_RE.fullmatch(check.ingress_interface):
        raise ValueError(f"refused: {check.ingress_interface!r} is not an ASA interface name")
    flow = check.flow
    s = _sample_host(flow.src_net(), avoid or set())
    d = _sample_host(flow.dst_net(), avoid or set())
    if flow.protocol == "icmp":
        return f"packet-tracer input {check.ingress_interface} icmp {s} 8 0 {d}"
    proto = "tcp" if flow.protocol == "ip" else flow.protocol
    lo, _ = flow.port_range()
    port = lo if lo else 443
    return f"packet-tracer input {check.ingress_interface} {proto} {s} 40000 {d} {port}"


def _service_text(flow: Flow) -> str:
    return _service_words(_flow_service(flow)).replace(" destination", "")


def is_internet(check: FlowCheck) -> bool:
    """An internet host: a public address (classified external) the ASA reaches only by its default route.

    The address is checked first (``gai.ipclass``: class A, B or C outside that class's private
    range), then the route: when a specific route or a policy route-map sends it somewhere (a
    client's network over MPLS or VPN, for example), the ASA follows that route and the plan gets
    a rule to that exact address, not the internet pattern.
    """
    route = check.egress_route
    return check.flow.scope == "external" and route is not None and route.prefix == "0.0.0.0/0"


def internet_note(source: str, destinations: list[str], name: str, service: str, group: str | None) -> str:
    """The warning an internet rule carries: it opens the port to every internet host."""
    named = f" ({name})" if name else ""
    hosts = ", ".join(destinations)
    are = "is an internet host" if len(destinations) == 1 else "are internet hosts"
    return (f"INTERNET: {hosts}{named} {are} "
            f"(public, no specific route: the ASA sends it by the default route), so the rule allows "
            f"{source} to ANY internet host on {service}, not only these (the ASA can't match names; "
            "the Cisco FTD at the edge can limit it by URL). The deny to "
            f"{group or 'the private ranges'} in front of it keeps internal addresses blocked.")


def scope_notes(check: FlowCheck, group: str | None) -> list[str]:
    """What the review says about where the destination is, and which rule that gives."""
    f, route = check.flow, check.egress_route
    named = f" ({f.name})" if f.name else ""
    if is_internet(check):
        return [internet_note(f.source, [f.destination], f.name, _service_text(f), group)]
    if f.scope == "external" and route is not None:
        how = (f"the policy route-map {check.policy_route.route_map} {check.policy_route.seq}"
               if route.code == "PBR" and check.policy_route else f"the specific route {route.prefix}")
        return [f"{f.destination}{named} is a public address ({describe(f.dst_net())}) that {how} sends "
                f"through {route.interface}, not the default route (not the internet): a rule to this "
                "exact address."]
    if f.scope == "ours_public":
        return [f"{f.destination}{named} is one of our own public addresses: ACLs match real addresses, so "
                "check whether NAT translates it before approving."]
    return []


def earlier_private_permits(disc: Discovery, check: FlowCheck, acl: str, before: int | None) -> list[str]:
    """Lines above the new rules that already let this source reach internal addresses on the port."""
    f = check.flow
    out: list[str] = []
    for a in disc.acls.get(acl, []):
        if before is not None and a.line >= before:
            break
        probes = [f.model_copy(update={"destination": str(n)}) for n in PRIVATE]
        if a.action == "permit" and any(ace_relation(a, p) != "none" for p in probes):
            out.append(f"{acl} line {a.line} already allows {f.source} to internal addresses on this port "
                       f"(`{a.text}`): the new deny does not restrict that")
    return out[:3]


def own_addresses(disc: Discovery) -> set[str]:
    return {a for i in disc.config.interfaces for a in (i.ip, i.standby_ip) if a}


# Verdicts of one ACL stage that a new permit in that ACL fixes.
_FIXABLE = ("denied_implicit", "denied_explicit", "partial")


class _Stage(BaseModel):
    acl: str
    kind: str  # "interface ACL", "global ACL", "outbound ACL on <nameif>"
    verdict: str
    insert_before_line: int | None
    deny: RuleRef | None = None  # the explicit deny that blocked the flow until now


def _stages(check: FlowCheck) -> list[_Stage]:
    """The ACLs that block the flow and need a new permit: inbound, outbound, or both."""
    stages: list[_Stage] = []
    inbound = check.inbound_verdict or check.verdict
    if inbound in _FIXABLE and check.acl:
        stages.append(_Stage(acl=check.acl, kind=f"{check.acl_kind} ACL", verdict=inbound,
                             insert_before_line=check.insert_before_line,
                             deny=check.matched_rule if inbound == "denied_explicit" else None))
    out = check.outbound
    if out is not None and out.verdict in _FIXABLE:
        stages.append(_Stage(acl=out.acl, kind=f"outbound ACL on {out.interface}", verdict=out.verdict,
                             insert_before_line=out.insert_before_line,
                             deny=out.matched_rule if out.verdict == "denied_explicit" else None))
    return stages


class _Block(BaseModel):
    """New rules that go into one ACL at one place, under one remark."""

    acl: str
    kind: str
    insert_before_line: int | None
    aces: list[str]
    notes: list[str] = Field(default_factory=list)  # `!` comment lines written above the rules


def denied_note(deny: RuleRef, fcr_id: str) -> str:
    """How the configuration and the report point out a permit that goes above an explicit deny."""
    hits = "" if deny.hitcnt is None else f" (hit count {deny.hitcnt}; packet-tracer tests count too)"
    return (f"PREVIOUSLY DENIED by {deny.acl} line {deny.line}: {deny.text}{hits}. Approved in FCR {fcr_id}; "
            "the new permit goes just above that line, for the on-shift engineer's approval.")


def _remark(fcr_id: str, description: str) -> str:
    """The ACL remark: at most 100 characters (the ASA's limit), cut between words."""
    text = re.sub(r"\s+", " ", f"{fcr_id} {description}".strip())
    return text if len(text) <= 100 else text[:101].rsplit(" ", 1)[0][:100]


def _render(objs: _Objects, blocks: list[_Block], remark: str) -> tuple[list[str], list[str]]:
    """(commands, rollback) for the new objects and rules, safe to paste in one go.

    Within an ACL, insertions run from the highest line number down, so one insertion never
    shifts the line another was computed for; rules appended at the end come last.
    """
    commands = objs.definitions()
    undo_rules: list[str] = []
    undo_remarks: list[str] = []
    for acl in dict.fromkeys(b.acl for b in blocks):
        mine = [b for b in blocks if b.acl == acl]
        numbered = sorted((b for b in mine if b.insert_before_line is not None),
                          key=lambda b: -(b.insert_before_line or 0))
        for b in numbered:
            n = b.insert_before_line or 0
            commands += [f"! {note}" for note in b.notes]
            commands.append(f"access-list {acl} line {n} remark {remark}")
            commands += [f"access-list {acl} line {n + k} {ace}" for k, ace in enumerate(b.aces, 1)]
        for b in (b for b in mine if b.insert_before_line is None):
            commands += [f"! {note}" for note in b.notes]
            commands.append(f"access-list {acl} remark {remark}")
            commands += [f"access-list {acl} {ace}" for ace in b.aces]
        for b in mine:
            undo_rules += [f"no access-list {acl} {ace}" for ace in b.aces]
            undo_remarks.append(f"no access-list {acl} remark {remark}")
    # Rollback removes the rules first, then the objects they used (an object in use can't go).
    return [*commands, "write memory"], [*undo_rules, *undo_remarks, *objs.removals(), "write memory"]


def _where(b: _Block) -> str:
    at = f"above line {b.insert_before_line}" if b.insert_before_line is not None else "at the end"
    return f"{b.acl} ({b.kind}) {at}"


def prepare(disc: Discovery, check: FlowCheck, fcr_id: str, description: str = "",
            catalog: Catalog | None = None) -> PreparedChange:
    """ASA commands that add the smallest rules allowing the flow, with rollback and checks.

    One permit goes into every ACL on the path that blocks the flow: the inbound ACL of the
    ingress interface and, if it has one, the outbound ACL of the egress interface.
    """
    trace = trace_command(check, own_addresses(disc))
    if check.verdict == "permitted":
        return PreparedChange(status="no_change", reason=f"Nothing to configure. {check.reason}",
                              post_checks=[trace] if trace else [])
    if check.verdict in ("not_in_path", "no_route"):
        return PreparedChange(status="no_change",
                              reason=f"Nothing to configure on {disc.name}. {check.reason}")
    stages = _stages(check)
    if check.verdict == "needs_engineer" or not stages:
        return PreparedChange(status="needs_engineer", reason=check.reason, warnings=check.warnings)
    related = check.partial_rules + (check.outbound.partial_rules if check.outbound else [])
    for st in stages:
        # A permit added below a deny that blocks part of the flow opens nothing for that part.
        denies = [r for r in related if r.acl == st.acl and r.action == "deny"
                  and (st.insert_before_line is None or r.line < st.insert_before_line)]
        if st.verdict == "partial" and denies:
            lines = ", ".join(f"line {r.line} `{r.text}`" for r in denies)
            return PreparedChange(status="needs_engineer", warnings=check.warnings,
                                  reason=f"{check.reason} In {st.acl}, {lines} deny part of this flow before "
                                         "any new permit could take effect; an engineer must decide whether "
                                         "to change those lines.")

    warnings = list(check.warnings)
    for st in stages:
        if st.deny is not None:
            warnings.append(denied_note(st.deny, fcr_id))
        if st.verdict == "partial":
            warnings.append(f"Part of this flow is already allowed or denied by existing lines in {st.acl}; "
                            "check the lines listed under 'Related rules' before approving.")

    objs = _Objects(catalog or Catalog(disc), fcr_id)
    flow = check.flow
    internet = is_internet(check)
    group = objs.private_group(stages[0].acl) if internet else None
    if internet and group is None:
        return PreparedChange(status="needs_engineer", warnings=warnings,
                              reason=f"{flow.destination} is an internet host, but {disc.name} has no "
                                     "object-group with exactly the private ranges (10.0.0.0/8, "
                                     "172.16.0.0/12, 192.168.0.0/16) for the deny in front of the internet "
                                     "permit: an engineer prepares this rule.")
    warnings += scope_notes(check, group)
    if internet:
        for st in stages:
            warnings += earlier_private_permits(disc, check, st.acl, st.insert_before_line)
    src, svc = [flow.src_net()], [_flow_service(flow)]
    blocks = [_Block(acl=st.acl, kind=st.kind, insert_before_line=st.insert_before_line,
                     aces=objs.internet_aces(src, svc, st.acl) if internet else
                     [objs.ace(src, [flow.dst_net()], svc, st.acl)],
                     notes=[denied_note(st.deny, fcr_id)] if st.deny else [])
              for st in stages]
    commands, rollback = _render(objs, blocks, _remark(fcr_id, description))
    pre = [f"show access-list {b.acl} | include {fcr_id}" for b in blocks]
    post = list(pre)
    if trace:
        pre.insert(0, trace)
        post.insert(0, trace)
    return PreparedChange(
        status="ready", reason=(f"Add the internet pattern (deny to {group}, then permit any) to "
                                f"{' and to '.join(_where(b) for b in blocks)}." if internet else
                                f"Add one permit to {' and one to '.join(_where(b) for b in blocks)}."),
        commands=commands, rollback=rollback, pre_checks=pre, post_checks=post, warnings=warnings,
        objects=objs.notes, denied_by=[st.deny for st in stages if st.deny],
    )


# --------------------------------------------------------------------------------------------
# A whole FCR
# --------------------------------------------------------------------------------------------


class PlannedRule(BaseModel):
    acl: str
    where: str  # "interface ACL", "outbound ACL on <nameif>"
    insert_before_line: int | None
    ace: str  # "extended permit ..."
    flows: list[int]  # the FCR flows (1-based) this rule allows


class FlowPlan(BaseModel):
    flow: int  # 1-based, in FCR order
    label: str
    status: str  # ready, no_change, needs_engineer
    reason: str
    warnings: list[str] = Field(default_factory=list)
    rules: list[int] = Field(default_factory=list)  # indexes into FcrPlan.rules
    trace: str | None = None


class DeniedRule(BaseModel):
    """An explicit deny that blocked some of the FCR's flows until now."""

    rule: RuleRef
    flows: list[int]
    note: str


class FcrPlan(BaseModel):
    fcr: str
    status: str  # ready (configuration to approve), no_change, needs_engineer
    reason: str
    flows: list[FlowPlan] = Field(default_factory=list)
    rules: list[PlannedRule] = Field(default_factory=list)
    objects: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    rollback: list[str] = Field(default_factory=list)
    pre_checks: list[str] = Field(default_factory=list)
    post_checks: list[str] = Field(default_factory=list)
    previously_denied: list[DeniedRule] = Field(default_factory=list)  # explicit denies the permits go above
    internet: list[str] = Field(default_factory=list)  # flows opened to any internet host: approve knowingly


_Atom = tuple[Net, Net, Service]


def consolidate(atoms: dict[_Atom, set[int]]) -> list[tuple[list[Net], list[Net], list[Service], set[int]]]:
    """Merge single-flow permits into as few rules as possible, each allowing exactly its flows.

    1. Same source and destination: one rule with several services.
    2. Then same source and the same services: several destinations.
    3. Then the same destinations and services: several sources.

    Each step only joins rules whose combination (every source x destination x service) is
    exactly what their flows asked for, so a merged rule never opens anything extra.
    """
    pairs: dict[tuple[Net, Net], set[Service]] = defaultdict(set)
    flows: dict[tuple[Net, Net], set[int]] = defaultdict(set)
    for (s, d, svc), fl in atoms.items():
        pairs[s, d].add(svc)
        flows[s, d] |= fl
    by_src: dict[tuple[Net, tuple[Service, ...]], list[Net]] = defaultdict(list)
    for (s, d), wanted in pairs.items():
        by_src[s, norm_services(wanted)].append(d)
    rules: dict[tuple[tuple[str, ...], tuple[Service, ...]], tuple[list[Net], list[Net], set[int]]] = {}
    for (s, services), dsts in by_src.items():
        srcs, _, fl = rules.setdefault((norm_networks(dsts), services), ([], dsts, set()))
        srcs.append(s)
        for d in dsts:
            fl |= flows[s, d]
    out = [(sorted(srcs), sorted(dsts), list(services), fl)
           for (_, services), (srcs, dsts, fl) in rules.items()]
    return sorted(out, key=lambda r: min(r[3]))


_Place = tuple[str, str, int | None]  # ACL, kind, insert before line (None: at the end)


def _lift(disc: Discovery, atoms: dict[_Place, dict[_Atom, set[int]]], flows: dict[_Atom, Flow]) -> None:
    """Move permits up to the FCR's highest insertion point in the same ACL, so they share its rules.

    A permit matches only requested traffic, so placing it higher changes nothing else. It is
    moved only if no deny between the two places touches that traffic (a line GAI can't read
    counts as touching it); otherwise it stays where it was.
    """
    for top in sorted((p for p in atoms if p[2] is not None), key=lambda p: p[2] or 0):
        if top not in atoms:
            continue
        acl, kind, line = top
        top_line = line or 0
        for place in [p for p in atoms if p[:2] == (acl, kind) and p != top
                      and (p[2] is None or p[2] > top_line)]:
            end = place[2]
            between = [a for a in disc.acls.get(acl, [])
                       if a.line >= top_line and (end is None or a.line < end) and a.action == "deny"]
            for atom, fl in list(atoms[place].items()):
                if all(ace_relation(a, flows[atom]) == "none" for a in between):
                    atoms[top].setdefault(atom, set()).update(fl)
                    del atoms[place][atom]
            if not atoms[place]:
                del atoms[place]


def plan_fcr(disc: Discovery, checks: list[FlowCheck], fcr_id: str, description: str = "",
             catalog: Catalog | None = None, numbers: list[int] | None = None) -> FcrPlan:
    """The configuration for every flow of one FCR, merged, with rollback and checks.

    A flow an explicit deny blocks is approved by the FCR itself: its permit goes just above that
    deny, and the configuration and the plan quote the deny (``previously_denied``) so the on-shift
    engineer sees it. Permits for one ACL share the highest place any of them needs when no deny
    in between touches them (``_lift``). ``numbers`` are the flows' numbers in the FCR (default
    1, 2, ...).
    """
    cat = catalog or Catalog(disc)
    objs = _Objects(cat, fcr_id)
    own = own_addresses(disc)
    plan = FcrPlan(fcr=fcr_id, status="no_change", reason="")
    atoms: dict[_Place, dict[_Atom, set[int]]] = {}
    inet: dict[_Place, dict[_Atom, set[int]]] = {}  # internet flows: (source, any, service)
    flows: dict[_Atom, Flow] = {}
    inet_flows: dict[_Atom, Flow] = {}
    # (source, name, service) -> the flows and hosts of one INTERNET note
    inet_notes: dict[tuple[str, str, str], tuple[list[int], list[str]]] = {}
    denies: dict[tuple[str, int], DeniedRule] = {}
    for n, check in zip(numbers or range(1, len(checks) + 1), checks, strict=True):
        ch = prepare(disc, check, fcr_id, description, cat)
        fp = FlowPlan(flow=n, label=check.flow.label(), status=ch.status, reason=ch.reason,
                      warnings=ch.warnings, trace=trace_command(check, own))
        if ch.status == "ready":
            f = check.flow
            internet = is_internet(check)
            if internet:
                nums, hosts = inet_notes.setdefault((f.source, f.name, _service_text(f)), ([], []))
                nums.append(n)
                hosts += [f.destination] if f.destination not in hosts else []
            for st in _stages(check):
                place = (st.acl, st.kind, st.insert_before_line)
                stage = (inet if internet else atoms).setdefault(place, {})
                atom = (f.src_net(), ANY if internet else f.dst_net(), _flow_service(f))
                stage.setdefault(atom, set()).add(n)
                if internet:
                    inet_flows[atom] = f.model_copy(update={"destination": "0.0.0.0/0"})
                else:
                    flows[atom] = f
                if st.deny:
                    denies.setdefault((st.deny.acl, st.deny.line), DeniedRule(
                        rule=st.deny, flows=[], note=denied_note(st.deny, fcr_id))).flows.append(n)
        plan.flows.append(fp)
    _lift(disc, atoms, flows)
    _lift(disc, inet, inet_flows)
    group = objs.private_group(next((p[0] for p in inet), ""))
    plan.internet = [f"Flow {', '.join(map(str, nums))}: {internet_note(src, hosts, name, svc, group)}"
                     for (src, name, svc), (nums, hosts) in inet_notes.items()]

    blocks: list[_Block] = []
    for place in dict.fromkeys([*atoms, *inet]):
        acl, kind, line = place
        stage, net_stage = atoms.get(place, {}), inet.get(place, {})
        here = {n for st in (stage, net_stage) for fl in st.values() for n in fl}
        block = _Block(acl=acl, kind=kind, insert_before_line=line, aces=[],
                       notes=[d.note for (a, _), d in denies.items() if a == acl and here & set(d.flows)])
        for srcs, dsts, svcs, fl in consolidate(stage):
            block.aces.append(objs.ace(srcs, dsts, svcs, acl))
            plan.rules.append(PlannedRule(acl=acl, where=kind, insert_before_line=line, ace=block.aces[-1],
                                          flows=sorted(fl)))
        for srcs, _, svcs, fl in consolidate(net_stage):  # the deny to the private ranges, then any
            for ace in objs.internet_aces(srcs, svcs, acl):
                block.aces.append(ace)
                plan.rules.append(PlannedRule(acl=acl, where=kind, insert_before_line=line, ace=ace,
                                              flows=sorted(fl)))
        blocks.append(block)
    for fp in plan.flows:
        fp.rules = [i for i, r in enumerate(plan.rules) if fp.flow in r.flows]

    ready = [fp for fp in plan.flows if fp.status == "ready"]
    plan.previously_denied = list(denies.values())
    counts = {s: sum(1 for fp in plan.flows if fp.status == s)
              for s in ("no_change", "ready", "needs_engineer")}
    parts = [f"{counts['no_change']} of {len(plan.flows)} flow(s) need nothing on {disc.name}"]
    if blocks:
        plan.status = "ready"
        plan.commands, plan.rollback = _render(objs, blocks, _remark(fcr_id, description))
        plan.objects = objs.notes
        acls = dict.fromkeys(b.acl for b in blocks)
        checks_acl = [f"show access-list {acl} | include {fcr_id}" for acl in acls]
        traces = list(dict.fromkeys(fp.trace for fp in ready if fp.trace))
        plan.pre_checks = traces + checks_acl
        plan.post_checks = traces + checks_acl
        parts.append(f"{counts['ready']} need {len(plan.rules)} new rule(s) in " + ", ".join(acls))
        if inet_notes:
            n_inet = sum(len(nums) for nums, _ in inet_notes.values())
            parts.append(f"{n_inet} flow(s) go to internet hosts: the rules allow ANY internet host on those "
                         "ports (deny to the private ranges first)")
        for d in plan.previously_denied:
            parts.append(f"flow {', '.join(map(str, d.flows))} previously denied by {d.rule.acl} line "
                         f"{d.rule.line}: the new permit goes just above it")
    if counts["needs_engineer"]:
        parts.append(f"{counts['needs_engineer']} need an engineer")
    if plan.status != "ready" and counts["needs_engineer"]:
        plan.status = "needs_engineer"
    plan.reason = "; ".join(parts) + "."
    return plan
