"""Decide whether an ASA already permits a requested flow, and where a new rule would go.

The check follows the ASA's own order for a new connection:

1. Route lookup: the interface the source is reached through is where the packet enters
   (ingress); the destination's route gives the egress interface. If both are the same
   interface, the flow does not cross this firewall.
2. The inbound ACL bound to the ingress interface (`access-group … in interface …`) is read
   top to bottom; the first line that covers the whole flow decides. No match falls through to
   the global ACL, then to the implicit deny.
3. With no inbound or global ACL, security levels decide (higher to lower is allowed).
4. An outbound ACL on the egress interface, if any, must also permit the flow.

Lines GAI can't evaluate exactly (time-ranges, user/SGT matches, IPv6) never count as a match;
if one could apply, the verdict says so and an engineer decides.
"""
from __future__ import annotations

import ipaddress
from typing import Literal

from pydantic import BaseModel, Field

from gai.asa.parse import Ace, AsaInterface, PortSpec, Route, RunningConfig, port_number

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

    def src_net(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(self.source, strict=False)

    def dst_net(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(self.destination, strict=False)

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


class FlowCheck(BaseModel):
    flow: Flow
    verdict: Verdict
    reason: str
    ingress_interface: str | None = None
    egress_interface: str | None = None
    ingress_route: Route | None = None
    egress_route: Route | None = None
    acl: str | None = None  # the ACL a new rule belongs in
    acl_kind: Literal["interface", "global", "none"] = "none"
    matched_rule: RuleRef | None = None
    insert_before_line: int | None = None  # where a new permit must go; None = append
    partial_rules: list[RuleRef] = Field(default_factory=list)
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
    return RuleRef(acl=ace.acl, line=ace.line, action=ace.action, text=ace.text, expanded=ace.expanded)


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
# The whole check
# --------------------------------------------------------------------------------------------


def _interface_by_nameif(cfg: RunningConfig, nameif: str) -> AsaInterface | None:
    for intf in cfg.interfaces:
        if intf.nameif == nameif:
            return intf
    return None


def check_flow(flow: Flow, cfg: RunningConfig, routes: list[Route],
               acls: dict[str, list[Ace]]) -> FlowCheck:
    """Verdict for one flow on one ASA, with the rule that decided it."""
    warnings: list[str] = []
    if flow.protocol not in ("tcp", "udp", "icmp", "ip"):
        return FlowCheck(flow=flow, verdict="needs_engineer",
                         reason=f"Protocol {flow.protocol!r} is not checked automatically yet.")
    src, dst = flow.src_net(), flow.dst_net()
    ing = _route_for_network(routes, src, warnings, "source")
    egr = _route_for_network(routes, dst, warnings, "destination")
    if ing is None or egr is None:
        missing = "source" if ing is None else "destination"
        return FlowCheck(flow=flow, verdict="no_route", ingress_route=ing, egress_route=egr,
                         warnings=warnings,
                         reason=f"This firewall has no route to the {missing}; "
                                "it is not on this firewall's path.")
    result = FlowCheck(flow=flow, verdict="needs_engineer", reason="", ingress_interface=ing.interface,
                       egress_interface=egr.interface, ingress_route=ing, egress_route=egr, warnings=warnings)
    if ing.interface == egr.interface:
        result.verdict = "not_in_path"
        result.reason = (f"Source and destination are both reached through {ing.interface}; "
                         "the traffic does not cross this firewall.")
        return result

    in_acl = cfg.access_groups_in.get(ing.interface)
    chain: list[tuple[str, Literal["interface", "global"]]] = []
    if in_acl:
        chain.append((in_acl, "interface"))
    if cfg.access_group_global:
        chain.append((cfg.access_group_global, "global"))

    if not chain:
        result.acl_kind = "none"
        sl_in = _security_level(cfg, ing.interface)
        sl_out = _security_level(cfg, egr.interface)
        if sl_in is None or sl_out is None:
            result.reason = "No ACL is bound and the interfaces' security levels are unknown."
            return result
        allowed = sl_in > sl_out or (sl_in == sl_out and cfg.same_security_inter_interface)
        result.verdict = "permitted" if allowed else "needs_engineer"
        result.reason = (
            f"No ACL is bound to {ing.interface}; security levels decide "
            f"({ing.interface} {sl_in} -> {egr.interface} {sl_out}): "
            + ("allowed." if allowed else
               "denied. Adding a rule means binding a new ACL to the interface, which changes what all "
               "other traffic on it may do, so an engineer must design it.")
        )
        return _outbound(result, cfg, acls, egr.interface)

    result.acl, result.acl_kind = chain[0]
    for acl_name, kind in chain:
        aces = acls.get(acl_name)
        if aces is None:
            result.reason = (f"ACL {acl_name} is bound to the interface but `show access-list` "
                             "did not list it.")
            return result
        decision = evaluate_acl(aces, flow)
        result.partial_rules += decision.partial
        decided_line = decision.rule.line if decision.rule else 10**9
        if decision.unknown and decision.unknown[0].line < decided_line:
            lines = ", ".join(str(r.line) for r in decision.unknown)
            result.warnings.append(f"{acl_name} lines {lines} could not be evaluated automatically "
                                   "(time-range, user, SGT, FQDN or IPv6); an engineer must confirm they "
                                   "don't apply.")
        if not decision.decided or decision.rule is None:
            continue
        result.matched_rule = decision.rule
        if decision.action == "permit":
            if decision.partial and any(r.action == "deny" for r in decision.partial):
                result.verdict = "partial"
                result.reason = (f"{acl_name} line {decision.rule.line} permits the flow, but earlier deny "
                                 "lines block part of it.")
            elif decision.unknown and decision.unknown[0].line < decision.rule.line:
                result.verdict = "needs_engineer"
                result.reason = (f"{acl_name} line {decision.rule.line} permits the flow, but earlier lines "
                                 "could not be evaluated.")
            else:
                result.verdict = "permitted"
                where = ing.interface if kind == "interface" else "all interfaces"
                result.reason = (f"Already allowed by {acl_name} line {decision.rule.line} "
                                 f"({kind} ACL on {where}).")
            return _outbound(result, cfg, acls, egr.interface)
        # deny
        result.acl, result.acl_kind = acl_name, kind
        result.insert_before_line = decision.rule.line
        if decision.catch_all and any(r.action == "permit" for r in decision.partial):
            result.verdict = "partial"
            lines = ", ".join(f"{r.acl} line {r.line}" for r in decision.partial)
            result.reason = (f"Part of the flow is already allowed ({lines}); the rest reaches the catch-all "
                             f"deny at {acl_name} line {decision.rule.line}.")
        elif decision.catch_all:
            result.verdict = "denied_implicit"
            result.reason = (f"No rule allows it; it reaches the catch-all deny at {acl_name} line "
                             f"{decision.rule.line}. A new permit goes above that line.")
        else:
            result.verdict = "denied_explicit"
            result.reason = (f"Explicitly denied by {acl_name} line {decision.rule.line}. Someone blocked "
                             "this on purpose; an engineer must approve overriding it.")
        return result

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
    return result


def _security_level(cfg: RunningConfig, nameif: str) -> int | None:
    intf = _interface_by_nameif(cfg, nameif)
    return intf.security_level if intf else None


def _outbound(result: FlowCheck, cfg: RunningConfig, acls: dict[str, list[Ace]], egress: str) -> FlowCheck:
    out_acl = cfg.access_groups_out.get(egress)
    if not out_acl or result.verdict != "permitted":
        return result
    decision = evaluate_acl(acls.get(out_acl, []), result.flow)
    if not (decision.decided and decision.action == "permit"):
        result.verdict = "needs_engineer"
        result.reason += f" The outbound ACL {out_acl} on {egress} does not clearly permit it."
    return result
