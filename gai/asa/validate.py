"""Compare the ASA's own packet-tracer result with GAI's check of the same flow.

Agreeing on allow/drop is not enough: the ASA must also have used the same path and the same
rules. Policy-based routing or NAT the check didn't follow shows up as a different egress
interface; a rule GAI missed shows up as a different ACL or line. Any difference is a
disagreement, and the request goes to an engineer.
"""
from __future__ import annotations

import re

from pydantic import BaseModel, Field

from gai.asa.flow import FlowCheck, RuleRef
from gai.asa.parse import TraceAcl, TraceResult

EXPECTED_ACTION = {"permitted": "allow", "denied_implicit": "drop", "denied_explicit": "drop"}
_DENIED = ("denied_implicit", "denied_explicit", "partial")
# Output interfaces that are not a real egress (traffic to the ASA itself, or not reported).
_NOT_AN_EGRESS = ("np identity ifc", "identity", "")


class TraceComparison(BaseModel):
    expected_action: str | None = None
    agrees: bool = True
    matches: list[str] = Field(default_factory=list)  # what the ASA and GAI agree on
    disagreements: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)  # facts the reader needs that are not a disagreement


def normalise_ace(line: str) -> str:
    """An ACL line as written, comparable between `show access-list` and packet-tracer.

    Drops `access-list <name>`, `line N` and `extended`, the logging and `inactive` tails, and
    treats `any4` as `any`.
    """
    s = " ".join(line.split()).lower()
    s = re.sub(r"^access-list\s+\S+\s+", "", s)
    s = re.sub(r"^line\s+\d+\s+", "", s)
    s = re.sub(r"^extended\s+", "", s)
    s = re.sub(r"\s+(log\b.*|inactive)$", "", s)
    return re.sub(r"\bany4\b", "any", s)


def _rule_seen(hit: TraceAcl, rule: RuleRef) -> bool:
    want = normalise_ace(rule.text)
    return any(normalise_ace(line) == want for line in hit.lines)


def _check_acl(out: TraceComparison, hits: list[TraceAcl], acl: str, rule: RuleRef | None,
               result: str, what: str) -> None:
    """One ACL GAI expects the ASA to apply with ``result`` (ALLOW/DROP), at ``rule`` if known."""
    hit = next((h for h in hits if h.acl == acl), None)
    if hit is None:
        seen = ", ".join(f"{h.acl} ({h.direction})" for h in hits) or "none"
        out.disagreements.append(f"GAI expected the {what} ACL {acl}; the ASA applied: {seen}.")
        return
    if hit.result != result:
        out.disagreements.append(f"{what} ACL {acl}: the ASA says {hit.result}, GAI expected {result}.")
        return
    if rule is not None and not _rule_seen(hit, rule):
        asa = "; ".join(hit.lines) or "no line shown"
        out.disagreements.append(f"{what} ACL {acl}: the ASA matched `{asa}`, GAI expected line {rule.line} "
                                 f"`{rule.text}`.")
        return
    out.matches.append(f"{what} ACL {acl} {result.lower()}" + (f" at line {rule.line}" if rule else ""))


def compare(check: FlowCheck, trace: TraceResult) -> TraceComparison:
    """Action, egress interface and the ACLs and lines applied, ASA versus GAI."""
    out = TraceComparison(expected_action=EXPECTED_ACTION.get(check.verdict))
    action = trace.action
    if trace.delivery_only_drop:
        # Every policy phase allowed it; the ASA only lacks an ARP entry for the host.
        action = "allow"
        out.notes.append(f"Every policy phase allowed the packet; the ASA stopped only at delivery "
                         f"({trace.drop_reason}): the destination or next hop does not answer ARP, so "
                         "the host is down or does not exist yet. The firewall policy result is allow.")

    # 1. Allow or drop.
    if out.expected_action is not None:
        if action == out.expected_action:
            out.matches.append(f"action {action}" + (" (by policy)" if action != trace.action else ""))
        else:
            out.disagreements.append(f"The ASA says {action}, GAI's check said {check.verdict}.")

    # 2. The path: the egress interface catches policy routing or NAT GAI didn't follow.
    asa_egress = (trace.output_interface or "").strip()
    if check.egress_interface and asa_egress.lower() not in _NOT_AN_EGRESS:
        if asa_egress == check.egress_interface:
            out.matches.append(f"egress interface {asa_egress}")
        else:
            why = []
            if trace.pbr_phases:
                why.append("the ASA applied policy routing")
            if any(p.type == "UN-NAT" for p in trace.phases):
                why.append("the ASA translated the destination (NAT)")
            out.disagreements.append(
                f"The ASA sends it out {asa_egress}, GAI expected {check.egress_interface}"
                + (f" ({'; '.join(why)})." if why else "."))
    if check.policy_route and check.policy_route.applied:
        pr = check.policy_route
        if trace.pbr_phases:
            out.matches.append(f"policy route-map {pr.route_map} {pr.seq}")
        else:
            out.disagreements.append(f"GAI expected policy route-map {pr.route_map} {pr.seq} to apply; the "
                                     "trace shows no policy-routing phase.")

    # 3. The ACLs and lines, only when GAI's verdict predicts them.
    if out.expected_action is not None and action == out.expected_action:
        inbound = [h for h in trace.acls if h.direction in ("in", "global")]
        outbound = [h for h in trace.acls if h.direction == "out"]
        in_verdict = check.inbound_verdict or check.verdict
        if action == "drop" and in_verdict in _DENIED:
            if check.matched_rule is None:
                if trace.implicit_drop:
                    out.matches.append(f"inbound ACL {check.acl} implicit deny")
                else:
                    out.disagreements.append(f"GAI expected the implicit deny of {check.acl}; the ASA "
                                             "dropped it on a configured line or elsewhere.")
            else:
                _check_acl(out, inbound, check.matched_rule.acl, check.matched_rule, "DROP", "inbound")
        elif action == "drop" and check.outbound is not None:
            if check.matched_rule is not None:
                _check_acl(out, inbound, check.matched_rule.acl, check.matched_rule, "ALLOW", "inbound")
            ob = check.outbound
            if ob.matched_rule is None:
                if trace.implicit_drop:
                    out.matches.append(f"outbound ACL {ob.acl} implicit deny")
                else:
                    out.disagreements.append(f"GAI expected the implicit deny of outbound ACL {ob.acl}; the "
                                             "ASA dropped it elsewhere.")
            else:
                _check_acl(out, outbound, ob.acl, ob.matched_rule, "DROP", "outbound")
        elif action == "allow":
            if check.matched_rule is not None:
                _check_acl(out, inbound, check.matched_rule.acl, check.matched_rule, "ALLOW", "inbound")
            elif inbound:
                out.disagreements.append(f"GAI found no inbound ACL, but the ASA applied {inbound[0].acl}.")
            if (obc := check.outbound) is not None:
                _check_acl(out, outbound, obc.acl, obc.matched_rule, "ALLOW", "outbound")
            elif outbound:
                out.disagreements.append(f"GAI found no outbound ACL, but the ASA applied {outbound[0].acl}.")

    out.agrees = not out.disagreements
    return out
