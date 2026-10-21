"""The firewall configuration that decides one flow, as an engineer would show it as proof.

For a flow that is already allowed this is the evidence that no change is needed; for one that
isn't, it shows what drops it. Everything comes from the discovery (``show running-config``,
``show route``, ``show access-list``), in the order the ASA applies it:

1. the ingress and egress interfaces;
2. the route (or policy route) that sends the traffic out the egress interface;
3. the ACL bindings and the deciding ACL lines, with the line as configured, the expanded line
   that matched and its hit count;
4. the definitions of every object and object-group those lines use.
"""
from __future__ import annotations

import ipaddress
import re

from gai.asa.discovery import Discovery
from gai.asa.flow import FlowCheck, RuleRef
from gai.asa.objects import Catalog
from gai.asa.parse import AsaInterface, Route

_REF = re.compile(r"\bobject(?:-group)?\s+(\S+)")


def _interface(intf: AsaInterface) -> list[str]:
    out = [f"interface {intf.name}"]
    if intf.vlan is not None:
        out.append(f" vlan {intf.vlan}")
    out += [f" nameif {intf.nameif}", f" security-level {intf.security_level}"]
    if intf.ip and intf.prefixlen is not None:
        mask = ipaddress.IPv4Network(f"0.0.0.0/{intf.prefixlen}").netmask
        standby = f" standby {intf.standby_ip}" if intf.standby_ip else ""
        out.append(f" ip address {intf.ip} {mask}{standby}")
    if intf.policy_route:
        out.append(f" policy-route route-map {intf.policy_route}")
    if intf.shutdown:
        out.append(" shutdown")
    return out


def _route(r: Route) -> str:
    how = f"via {r.next_hop}, {r.interface}" if r.next_hop else f"is directly connected, {r.interface}"
    return f"{r.code} {r.prefix} {how}"


def _rule(r: RuleRef) -> list[str]:
    hits = f" (hitcnt={r.hitcnt})" if r.hitcnt is not None else ""
    out = [f"access-list {r.acl} line {r.line} extended {r.text}{hits}"]
    if r.expanded and r.expanded != r.text:
        out.append(f"!   the expanded line that matched: {r.expanded}")
    return out


def flow_proof(disc: Discovery, check: FlowCheck, catalog: Catalog | None = None) -> list[str]:
    """Configuration lines (with `!` comments) that decide this flow on this firewall."""
    cfg = disc.config
    by_nameif = {i.nameif: i for i in cfg.interfaces if i.nameif}
    out: list[str] = [f"! {disc.name}: {check.flow.label()}"]
    for what, nameif, route in (("Source side (ingress)", check.ingress_interface, check.ingress_route),
                                ("Destination side (egress)", check.egress_interface, check.egress_route)):
        if nameif in by_nameif:
            out += [f"! {what}: the route to it, and the interface"]
            if route is not None:
                out.append(_route(route))
            out += _interface(by_nameif[nameif])
    if pr := check.policy_route:
        how = "" if pr.applied else " (matches, normal routing decides)"
        out += [f"! Policy routing on the ingress interface{how}", *pr.lines]
    elif (ingress := by_nameif.get(check.ingress_interface or "")) and ingress.policy_route:
        rm = ingress.policy_route
        out.append(f"! Policy routing: route-map {rm} on the ingress interface does not select this flow, "
                   "so the routing table above decides" if rm in cfg.route_maps else
                   f"! Policy routing: route-map {rm} is bound to the ingress interface but missing from the "
                   "running-config")
    rules: list[RuleRef] = []
    if check.acl:
        if check.acl_kind == "global":
            out += ["! Inbound rules", f"access-group {check.acl} global"]
        else:
            out += ["! Inbound rules", f"access-group {check.acl} in interface {check.ingress_interface}"]
        if check.matched_rule:
            out += _rule(check.matched_rule)
            rules.append(check.matched_rule)
        else:
            out.append(f"! no line of {check.acl} matches: its implicit deny drops the flow")
    elif check.ingress_interface:
        out.append("! No inbound ACL on the ingress interface: security levels decide")
    if ob := check.outbound:
        out += ["! Outbound rules", f"access-group {ob.acl} out interface {ob.interface}"]
        if ob.matched_rule:
            out += _rule(ob.matched_rule)
            rules.append(ob.matched_rule)
        else:
            out.append(f"! no line of {ob.acl} matches: its implicit deny drops the flow")
    cat = catalog or Catalog(disc)
    names = list(dict.fromkeys(n for r in rules for n in _REF.findall(r.text)))
    defs: list[str] = []
    seen: set[str] = set()
    for n in names:
        defs += cat.definition(n, seen)
    if defs:
        out += ["! Objects and object-groups these rules use", *defs]
    return out
