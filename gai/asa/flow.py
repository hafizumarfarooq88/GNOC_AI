"""Decide whether an ASA already permits a requested flow, and where a new rule would go.

The check follows the ASA's own order for a new connection:

1. Route lookup: the interface the source is reached through is where the packet enters
   (ingress); the destination's route gives the egress interface. If both are the same
   interface, the flow does not cross this firewall.
2. Policy-based routing: if the ingress interface has `policy-route route-map …`, the first
   route-map entry whose ACL matches the flow can override the egress (`set ip next-hop`,
   `set interface`, and their `default` forms). Anything GAI can't follow goes to an engineer.
3. The inbound ACL bound to the ingress interface (`access-group … in interface …`) is read
   top to bottom; the first line that covers the whole flow decides. No match falls through to
   the global ACL, then to the implicit deny.
4. With no inbound or global ACL, security levels decide (higher to lower is allowed).
5. An outbound ACL on the egress interface (`access-group … out interface …`), if any, is
   read the same way. It is checked whatever the inbound result, and the overall verdict is
   the worse of the two, so a prepared change opens both directions.

Lines GAI can't evaluate exactly (time-ranges, user/SGT matches, IPv6) never count as a match;
if one could apply, the verdict says so and an engineer decides.
"""
from __future__ import annotations

import ipaddress
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from gai.asa.parse import Ace, AsaInterface, PortSpec, Route, RouteMapEntry, RunningConfig, port_number

Verdict = Literal[
    "permitted",          # an existing rule already allows the whole flow
    "denied_explicit",    # a deny line matches before any permit
    "denied_implicit",    # nothing matches: the ACL's implicit deny drops it
    "partial",            # earlier lines cover only part of the flow: engineer decides
    "not_in_path",        # source and destination are on the same side of this firewall
    "no_route",           # the firewall has no route to the source or destination
    "needs_engineer",     # something GAI can't evaluate safely
]


class Flow(BaseModel):
    """One requested communication: source, destination, protocol and destination port(s)."""

    source: str
    destination: str
    protocol: str = "tcp"  # tcp, udp, icmp, ip
    port: str = "any"  # 443, https, 8000-8080, any
    name: str = ""  # the DNS name the destination was resolved from (fcr-destinations-check.py)
    scope: str = ""  # of the destination: internal, ours_public or external (an internet host)

    def src_net(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(self.source, strict=False)

    def dst_net(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(self.destination, strict=False)

    @field_validator("port")
    @classmethod
    def _check_port(cls, value: str) -> str:
        """QA-W-3: 'banana', 0, 70000 or 9000-8000 gave a verdict instead of an error."""
        p = value.strip().lower()
        if p in ("any", "", "*"):
            return value
        parts = p.split("-", 1)
        try:
            nums = [port_number(x.strip()) for x in parts]
        except ValueError as exc:
            raise ValueError(
                f"port {value!r}: {exc}; use a number 1-65535, a range or an ASA port name"
            ) from None
        if not all(0 < n <= 65535 for n in nums) or (len(nums) == 2 and nums[0] > nums[1]):
            raise ValueError(f"port {value!r} must be 1-65535, a range low-high, or any")
        return value

    def port_range(self) -> tuple[int, int]:
        p = self.port.strip().lower()
        if p in ("any", "", "*"):
            return (0, 65535)
        if "-" in p:
            a, b = p.split("-", 1)
            return (port_number(a.strip()), port_number(b.strip()))
        n = port_number(p)
        return (n, n)

    def label(self) -> str:
        port = "" if self.protocol in ("ip", "icmp") else f"/{self.port}"
        return f"{self.source} -> {self.destination} {self.protocol}{port}"


class RuleRef(BaseModel):
    acl: str
    line: int
    action: str
    text: str
    expanded: str | None = None
    hitcnt: int | None = None  # how often the ASA matched this line (`show access-list`)


class PolicyRouteRef(BaseModel):
    """The PBR route-map entry that matched the flow on its ingress interface."""

    route_map: str
    seq: int
    action: str  # permit / deny
    interface: str  # the ingress interface carrying `policy-route route-map <name>`
    applied: bool = True  # False: matched, but normal routing still decides (deny entry, no usable set)
    egress_interface: str | None = None
    next_hop: str | None = None
    lines: list[str] = Field(default_factory=list)


class OutboundCheck(BaseModel):
    """The egress interface's outbound ACL, judged on its own."""

    acl: str
    interface: str
    verdict: Verdict
    reason: str
    matched_rule: RuleRef | None = None
    insert_before_line: int | None = None  # where a new permit must go; None = append
    partial_rules: list[RuleRef] = Field(default_factory=list)


class FlowCheck(BaseModel):
    flow: Flow
    verdict: Verdict  # overall: the worse of the inbound and outbound results
    reason: str
    ingress_interface: str | None = None
    egress_interface: str | None = None
    ingress_route: Route | None = None
    egress_route: Route | None = None
    policy_route: PolicyRouteRef | None = None
    # The inbound stage (interface ACL, then global ACL)
    inbound_verdict: Verdict | None = None
    acl: str | None = None  # the inbound ACL a new rule belongs in
    acl_kind: Literal["interface", "global", "none"] = "none"
    matched_rule: RuleRef | None = None
    insert_before_line: int | None = None  # where a new permit must go; None = append
    partial_rules: list[RuleRef] = Field(default_factory=list)
    outbound: OutboundCheck | None = None
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------------------------
# Route lookup
# --------------------------------------------------------------------------------------------


def route_lookup(routes: list[Route], address: ipaddress.IPv4Address) -> Route | None:
    """Longest-prefix match, ignoring local (/32 `L`) routes to the firewall's own addresses."""
    best: Route | None = None
    best_len = -1
    for r in routes:
        if r.code.startswith("L"):
            continue
        net = ipaddress.IPv4Network(r.prefix)
        if address in net and net.prefixlen > best_len:
            best, best_len = r, net.prefixlen
    return best


def _route_for_network(routes: list[Route], net: ipaddress.IPv4Network, warnings: list[str],
                       what: str) -> Route | None:
    first = route_lookup(routes, net.network_address)
    last = route_lookup(routes, net.broadcast_address)
    if first and last and first.interface != last.interface:
        warnings.append(f"The {what} {net} is reached through more than one interface "
                        f"({first.interface} and {last.interface}); split the request per interface.")
    return first


# --------------------------------------------------------------------------------------------
# ACL evaluation
# --------------------------------------------------------------------------------------------


def _covers(ranges: list[tuple[int, int]], lo: int, hi: int) -> bool:
    return any(a <= lo and hi <= b for a, b in ranges)


def _overlaps(ranges: list[tuple[int, int]], lo: int, hi: int) -> bool:
    return any(a <= hi and lo <= b for a, b in ranges)


def _protocol_relation(ace_proto: str, flow_proto: str) -> Literal["covers", "overlaps", "none"]:
    ace_proto = {"6": "tcp", "17": "udp", "1": "icmp"}.get(ace_proto, ace_proto)
    if ace_proto == "ip":
        return "covers"
    if flow_proto == "ip":
        return "overlaps"
    return "covers" if ace_proto == flow_proto else "none"


def _ports_relation(spec: PortSpec, lo: int, hi: int) -> Literal["covers", "overlaps", "none"]:
    if _covers(spec.ranges, lo, hi):
        return "covers"
    return "overlaps" if _overlaps(spec.ranges, lo, hi) else "none"


def ace_relation(ace: Ace, flow: Flow) -> Literal["covers", "overlaps", "none", "unknown"]:
    """How one literal ACL line relates to the flow."""
    if ace.action not in ("permit", "deny") or ace.inactive:
        return "none"
    if not ace.parsed or ace.source is None or ace.destination is None:
        return "unknown"
    src, dst = flow.src_net(), flow.dst_net()
    s_lo, s_hi = int(src.network_address), int(src.broadcast_address)
    d_lo, d_hi = int(dst.network_address), int(dst.broadcast_address)
    if not _overlaps(ace.source.ranges, s_lo, s_hi) or not _overlaps(ace.destination.ranges, d_lo, d_hi):
        return "none"
    proto = _protocol_relation(ace.protocol, flow.protocol)
    if proto == "none":
        return "none"
    relations = [proto,
                 "covers" if _covers(ace.source.ranges, s_lo, s_hi) else "overlaps",
                 "covers" if _covers(ace.destination.ranges, d_lo, d_hi) else "overlaps"]
    if flow.protocol in ("tcp", "udp") and ace.protocol not in ("ip",):
        p_lo, p_hi = flow.port_range()
        ports = _ports_relation(ace.destination_ports, p_lo, p_hi)
        if ports == "none":
            return "none"
        relations.append(ports)
        # A source-port restriction never covers a client's ephemeral source port range.
        relations.append("covers" if ace.source_ports.is_any else "overlaps")
    if flow.protocol == "icmp" and ace.icmp_type:
        relations.append("overlaps")
    return "covers" if all(r == "covers" for r in relations) else "overlaps"


def _ref(ace: Ace) -> RuleRef:
    return RuleRef(acl=ace.acl, line=ace.line, action=ace.action, text=ace.text, expanded=ace.expanded,
                   hitcnt=ace.hitcnt)


def _is_catch_all_deny(ace: Ace) -> bool:
    return (ace.action == "deny" and ace.protocol == "ip" and ace.source is not None
            and ace.destination is not None and ace.source.kind == "any" and ace.destination.kind == "any")


class AclDecision(BaseModel):
    decided: bool
    action: str | None = None
    rule: RuleRef | None = None
    catch_all: bool = False
    partial: list[RuleRef] = Field(default_factory=list)
    unknown: list[RuleRef] = Field(default_factory=list)


def evaluate_acl(aces: list[Ace], flow: Flow) -> AclDecision:
    """First line that covers the whole flow decides; earlier partial or unreadable lines are kept."""
    out = AclDecision(decided=False)
    for ace in aces:
        rel = ace_relation(ace, flow)
        if rel == "covers":
            out.decided, out.action, out.rule = True, ace.action, _ref(ace)
            out.catch_all = _is_catch_all_deny(ace)
            return out
        if rel == "overlaps":
            out.partial.append(_ref(ace))
        elif rel == "unknown":
            out.unknown.append(_ref(ace))
    return out


# --------------------------------------------------------------------------------------------
# Policy-based routing (route-map on the ingress interface)
# --------------------------------------------------------------------------------------------


def _route_map_match(entry: RouteMapEntry, flow: Flow,
                     acls: dict[str, list[Ace]]) -> Literal["covers", "partial", "unknown", "none"]:
    """Whether a route-map entry's `match ip address` ACLs select the whole flow."""
    if not entry.match_acls:
        return "covers"  # an entry without a match clause selects all traffic
    seen: set[str] = set()
    for name in entry.match_acls:
        aces = acls.get(name)
        if aces is None:
            seen.add("unknown")
            continue
        d = evaluate_acl(aces, flow)
        if d.partial:
            seen.add("partial")
        elif d.unknown and (d.rule is None or d.unknown[0].line < d.rule.line):
            seen.add("unknown")
        elif d.decided and d.action == "permit":
            seen.add("covers")
    for rel in ("covers", "partial", "unknown"):
        if rel in seen:
            return rel
    return "none"


def _connected_interface(routes: list[Route], next_hop: str) -> str | None:
    r = route_lookup(routes, ipaddress.IPv4Address(next_hop))
    return r.interface if r is not None and r.next_hop is None else None


def _pbr_route(entry: RouteMapEntry, flow: Flow, routes: list[Route], normal: Route | None,
               warnings: list[str]) -> Route | None:
    """The egress a matching permit entry sets, in the ASA's order; None when none applies."""
    def via(next_hops: list[str]) -> Route | None:
        for nh in next_hops:
            if ifc := _connected_interface(routes, nh):
                return Route(prefix=str(flow.dst_net()), code="PBR", interface=ifc, next_hop=nh)
            warnings.append(f"route-map {entry.name} {entry.seq}: next-hop {nh} is not directly connected, "
                            "so the ASA skips it.")
        return None

    def out(interfaces: list[str]) -> Route | None:
        return Route(prefix=str(flow.dst_net()), code="PBR", interface=interfaces[0]) if interfaces else None

    if r := via(entry.next_hops) or out(entry.interfaces):
        return r
    # `default` variants apply only when the routing table has nothing better than the default route.
    if normal is None or normal.prefix == "0.0.0.0/0":
        return via(entry.default_next_hops) or out(entry.default_interfaces)
    return None


def policy_route(flow: Flow, cfg: RunningConfig, routes: list[Route], acls: dict[str, list[Ace]],
                 ingress: str, normal: Route | None,
                 warnings: list[str]) -> tuple[Route | None, PolicyRouteRef | None, str | None]:
    """Egress after the ingress interface's PBR route-map, read in sequence order.

    Returns (egress route, the entry that decided, reason GAI can't decide). A permit entry that
    matches the whole flow sets the egress; a deny entry, or no match, keeps normal routing.
    """
    intf = _interface_by_nameif(cfg, ingress)
    if intf is None or not intf.policy_route:
        return normal, None, None
    name = intf.policy_route
    entries = cfg.route_maps.get(name)
    if not entries:
        return normal, None, (f"{ingress} has `policy-route route-map {name}`, but that route-map is not in "
                              "the running-config.")
    for e in entries:
        ref = PolicyRouteRef(route_map=name, seq=e.seq, action=e.action, interface=ingress, lines=e.lines())
        unsupported = [o for o in e.other if o.startswith(("match", "set"))]
        if any(o.startswith("match") for o in unsupported):
            return normal, ref, (f"route-map {name} {e.seq} on {ingress} uses a match clause GAI doesn't "
                                 f"evaluate ({'; '.join(unsupported)}).")
        rel = _route_map_match(e, flow, acls)
        if rel == "none":
            continue
        if rel == "partial":
            return normal, ref, (f"Only part of this flow matches policy route-map {name} {e.seq} on "
                                 f"{ingress}, so parts of it leave by different interfaces. Split it.")
        if rel == "unknown":
            return normal, ref, (f"Policy route-map {name} {e.seq} on {ingress} has match lines GAI can't "
                                 "evaluate (or its ACL is missing from `show access-list`).")
        if e.action == "deny":
            ref.applied = False
            return normal, ref, None
        if unsupported:
            return normal, ref, (f"route-map {name} {e.seq} on {ingress} matches this flow and sets "
                                 f"something GAI doesn't model ({'; '.join(unsupported)}).")
        chosen = _pbr_route(e, flow, routes, normal, warnings)
        if chosen is None:
            ref.applied = False
            return normal, ref, None
        ref.egress_interface, ref.next_hop = chosen.interface, chosen.next_hop
        return chosen, ref, None
    return normal, None, None


# --------------------------------------------------------------------------------------------
# The whole check
# --------------------------------------------------------------------------------------------


def _interface_by_nameif(cfg: RunningConfig, nameif: str) -> AsaInterface | None:
    for intf in cfg.interfaces:
        if intf.nameif == nameif:
            return intf
    return None


def _security_level(cfg: RunningConfig, nameif: str) -> int | None:
    intf = _interface_by_nameif(cfg, nameif)
    return intf.security_level if intf else None


# How bad each verdict is, for combining the inbound and outbound results.
_RANK: dict[str, int] = {"permitted": 0, "denied_implicit": 1, "partial": 2, "denied_explicit": 3,
                         "needs_engineer": 4}


class _Judgement(BaseModel):
    verdict: Verdict
    reason: str
    insert_before_line: int | None = None


def _judge(decision: AclDecision, acl_name: str, where: str) -> _Judgement:
    """Verdict of one ACL that decided the flow (a line covered all of it)."""
    line = decision.rule.line if decision.rule else 0
    if decision.action == "permit":
        if decision.partial and any(r.action == "deny" for r in decision.partial):
            return _Judgement(verdict="partial",
                              reason=f"{acl_name} line {line} permits the flow, but earlier deny lines block "
                                     "part of it.")
        if decision.unknown and decision.unknown[0].line < line:
            return _Judgement(verdict="needs_engineer",
                              reason=f"{acl_name} line {line} permits the flow, but earlier lines could not "
                                     "be evaluated.")
        return _Judgement(verdict="permitted", reason=f"Already allowed by {acl_name} line {line} ({where}).")
    if decision.catch_all and any(r.action == "permit" for r in decision.partial):
        lines = ", ".join(f"{r.acl} line {r.line}" for r in decision.partial)
        return _Judgement(verdict="partial", insert_before_line=line,
                          reason=f"Part of the flow is already allowed ({lines}); the rest reaches the "
                                 f"catch-all deny at {acl_name} line {line}.")
    if decision.catch_all:
        return _Judgement(verdict="denied_implicit", insert_before_line=line,
                          reason=f"No rule allows it; it reaches the catch-all deny at {acl_name} line "
                                 f"{line} ({where}). A new permit goes above that line.")
    return _Judgement(verdict="denied_explicit", insert_before_line=line,
                      reason=f"Explicitly denied by {acl_name} line {line} ({where}). Someone blocked this "
                             "on purpose; a permit approved by the FCR goes just above that line, and the "
                             "configuration quotes the deny.")


def _unknown_warning(decision: AclDecision, acl_name: str) -> str | None:
    decided_line = decision.rule.line if decision.rule else 10**9
    if decision.unknown and decision.unknown[0].line < decided_line:
        lines = ", ".join(str(r.line) for r in decision.unknown)
        return (f"{acl_name} lines {lines} could not be evaluated automatically (time-range, user, SGT, "
                "FQDN or IPv6); an engineer must confirm they don't apply.")
    return None


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:]


def check_flow(flow: Flow, cfg: RunningConfig, routes: list[Route],
               acls: dict[str, list[Ace]]) -> FlowCheck:
    """Verdict for one flow on one ASA: its path, and the inbound and outbound rules that decide it."""
    warnings: list[str] = []
    if flow.protocol not in ("tcp", "udp", "icmp", "ip"):
        return FlowCheck(flow=flow, verdict="needs_engineer",
                         reason=f"Protocol {flow.protocol!r} is not checked automatically yet.")
    src, dst = flow.src_net(), flow.dst_net()
    # A shut-down interface has no connected route, so the routing table alone would send its
    # hosts out the default route and call the flow "not in path".
    down = [f"{side} {net} is in {i.nameif} ({i.network}, {i.name}), which is shut down on this firewall"
            for side, net in (("source", src), ("destination", dst))
            for i in cfg.interfaces
            if i.nameif and i.shutdown and i.network and net.overlaps(ipaddress.ip_network(i.network))]
    if down:
        return FlowCheck(flow=flow, verdict="needs_engineer", warnings=warnings,
                         reason=_sentence("; ".join(down)) + ". The segment is configured but not in "
                                "service: an engineer must confirm whether it should be brought up.")
    ing = _route_for_network(routes, src, warnings, "source")
    egr = _route_for_network(routes, dst, warnings, "destination")
    pbr: PolicyRouteRef | None = None
    pbr_problem: str | None = None
    if ing is not None:
        egr, pbr, pbr_problem = policy_route(flow, cfg, routes, acls, ing.interface, egr, warnings)
    if ing is None or egr is None:
        missing = "source" if ing is None else "destination"
        return FlowCheck(flow=flow, verdict="no_route", ingress_route=ing, egress_route=egr,
                         warnings=warnings, policy_route=pbr,
                         reason=f"This firewall has no route to the {missing}; "
                                "it is not on this firewall's path.")
    result = FlowCheck(flow=flow, verdict="needs_engineer", reason="", ingress_interface=ing.interface,
                       egress_interface=egr.interface, ingress_route=ing, egress_route=egr, warnings=warnings,
                       policy_route=pbr)
    if pbr_problem:
        result.reason = pbr_problem
        return result
    if egr.interface.lower() == "null0":
        result.reason = (f"Policy route-map {pbr.route_map if pbr else '?'} sends this flow to Null0, which "
                         "drops it on purpose. An engineer must decide.")
        return result
    if ing.interface == egr.interface:
        result.verdict = "not_in_path"
        result.reason = (f"Source and destination are both reached through {ing.interface}; "
                         "the traffic does not cross this firewall.")
        return result

    _inbound(result, cfg, acls)
    result.inbound_verdict = result.verdict
    out = _outbound(result, cfg, acls)
    if out is None:
        return result
    result.outbound = out
    if _RANK[out.verdict] > _RANK[result.verdict]:
        result.verdict = out.verdict
    if result.verdict == "permitted":
        result.reason = f"{result.reason.rstrip('.')}, and outbound by {out.acl} line " \
                        f"{out.matched_rule.line if out.matched_rule else '?'} on {out.interface}."
    else:
        result.reason = f"Inbound: {result.reason} Outbound on {out.interface}: {out.reason}"
    return result


def _inbound(result: FlowCheck, cfg: RunningConfig, acls: dict[str, list[Ace]]) -> None:
    """The ingress interface's ACL, then the global ACL, then the implicit deny (or security levels)."""
    ing, egr, flow = result.ingress_interface or "", result.egress_interface or "", result.flow
    in_acl = cfg.access_groups_in.get(ing)
    chain: list[tuple[str, Literal["interface", "global"]]] = []
    if in_acl:
        chain.append((in_acl, "interface"))
    if cfg.access_group_global:
        chain.append((cfg.access_group_global, "global"))

    if not chain:
        result.acl_kind = "none"
        sl_in, sl_out = _security_level(cfg, ing), _security_level(cfg, egr)
        if sl_in is None or sl_out is None:
            result.reason = "No ACL is bound and the interfaces' security levels are unknown."
            return
        allowed = sl_in > sl_out or (sl_in == sl_out and cfg.same_security_inter_interface)
        result.verdict = "permitted" if allowed else "needs_engineer"
        result.reason = (
            f"No ACL is bound to {ing}; security levels decide ({ing} {sl_in} -> {egr} {sl_out}): "
            + ("allowed." if allowed else
               "denied. Adding a rule means binding a new ACL to the interface, which changes what all "
               "other traffic on it may do, so an engineer must design it.")
        )
        return

    result.acl, result.acl_kind = chain[0]
    for acl_name, kind in chain:
        aces = acls.get(acl_name)
        if aces is None:
            result.reason = (f"ACL {acl_name} is bound to the interface but `show access-list` "
                             "did not list it.")
            return
        decision = evaluate_acl(aces, flow)
        result.partial_rules += decision.partial
        if w := _unknown_warning(decision, acl_name):
            result.warnings.append(w)
        if not decision.decided or decision.rule is None:
            continue
        where = f"inbound ACL on {ing}" if kind == "interface" else "global ACL"
        j = _judge(decision, acl_name, where)
        result.matched_rule = decision.rule
        result.verdict, result.reason = j.verdict, j.reason
        if j.verdict != "permitted":
            result.acl, result.acl_kind = acl_name, kind
            result.insert_before_line = j.insert_before_line
        return

    # Nothing matched anywhere: implicit deny. New rule goes at the end of the interface ACL.
    result.acl, result.acl_kind = chain[0]
    if result.partial_rules:
        result.verdict = "partial"
        lines = ", ".join(f"{r.acl} line {r.line}" for r in result.partial_rules)
        result.reason = f"Part of the flow is already covered ({lines}); the rest hits the implicit deny."
    else:
        result.verdict = "denied_implicit"
        result.reason = (f"No rule in {result.acl} allows it, so the ACL's implicit deny drops it. "
                         f"A new permit is added to {result.acl}.")


def _outbound(result: FlowCheck, cfg: RunningConfig, acls: dict[str, list[Ace]]) -> OutboundCheck | None:
    """The egress interface's outbound ACL (`access-group <acl> out interface <egress>`), if any.

    Evaluated whatever the inbound verdict is, so a prepared change opens both directions.
    """
    egress = result.egress_interface or ""
    out_acl = cfg.access_groups_out.get(egress)
    if not out_acl:
        return None
    aces = acls.get(out_acl)
    if aces is None:
        return OutboundCheck(acl=out_acl, interface=egress, verdict="needs_engineer",
                             reason=f"ACL {out_acl} is bound outbound but `show access-list` did not "
                                    "list it.")
    decision = evaluate_acl(aces, result.flow)
    if w := _unknown_warning(decision, out_acl):
        result.warnings.append(w)
    out = OutboundCheck(acl=out_acl, interface=egress, verdict="needs_engineer", reason="",
                        partial_rules=decision.partial)
    if decision.decided and decision.rule is not None:
        j = _judge(decision, out_acl, f"outbound ACL on {egress}")
        out.verdict, out.reason, out.insert_before_line = j.verdict, j.reason, j.insert_before_line
        out.matched_rule = decision.rule
    elif decision.partial:
        lines = ", ".join(f"{r.acl} line {r.line}" for r in decision.partial)
        out.verdict = "partial"
        out.reason = f"Part of the flow is already covered ({lines}); the rest hits the implicit deny."
    else:
        out.verdict = "denied_implicit"
        out.reason = (f"No rule in {out_acl} allows it, so the ACL's implicit deny drops it. "
                      f"A new permit is added to {out_acl}.")
    return out
