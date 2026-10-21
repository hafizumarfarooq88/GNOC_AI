"""Prepare the ASA configuration for a flow that isn't allowed yet: change, rollback, checks.

Nothing here talks to a firewall. The output is text for an engineer to review and approve.
"""
from __future__ import annotations

import ipaddress
import re

from pydantic import BaseModel, Field

from gai.asa.discovery import Discovery
from gai.asa.flow import Flow, FlowCheck


class PreparedChange(BaseModel):
    status: str  # ready, no_change, needs_engineer
    reason: str
    commands: list[str] = Field(default_factory=list)
    rollback: list[str] = Field(default_factory=list)
    pre_checks: list[str] = Field(default_factory=list)
    post_checks: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def _object_body(net: ipaddress.IPv4Network) -> str:
    if net.prefixlen == 32:
        return f"host {net.network_address}"
    return f"subnet {net.network_address} {net.netmask}"


def _object_name(net: ipaddress.IPv4Network) -> str:
    if net.prefixlen == 32:
        return f"GAI_H_{net.network_address}"
    return f"GAI_N_{net.network_address}_{net.prefixlen}"


def _find_or_new_object(disc: Discovery, net: ipaddress.IPv4Network,
                        commands: list[str], rollback: list[str]) -> str:
    body = _object_body(net)
    for name, existing in disc.config.network_objects.items():
        if existing == body:
            return name
    name = _object_name(net)
    if name in disc.config.network_objects:  # same name, different content: don't touch it
        name = f"{name}_2"
    commands += [f"object network {name}", f" {body}"]
    rollback.append(f"no object network {name}")
    return name


def _service(flow: Flow) -> tuple[str, str]:
    """(protocol keyword, destination port clause) for the ACL line."""
    if flow.protocol in ("ip", "icmp"):
        return flow.protocol, ""
    lo, hi = flow.port_range()
    if (lo, hi) == (0, 65535):
        return flow.protocol, ""
    return flow.protocol, (f" eq {lo}" if lo == hi else f" range {lo} {hi}")


def _sample_host(net: ipaddress.IPv4Network, avoid: set[str]) -> ipaddress.IPv4Address:
    """One address of ``net`` to trace with: the host itself, or the first host that isn't the ASA."""
    if net.prefixlen >= 31:
        return net.network_address
    for host in net.hosts():
        if str(host) not in avoid:
            return host
    return net.network_address + 1


def trace_command(check: FlowCheck, avoid: set[str] | None = None) -> str | None:
    """The packet-tracer command that simulates this flow on the ASA.

    ``avoid`` holds the ASA's own interface addresses, which a trace must not use as a host.
    """
    if not check.ingress_interface:
        return None
    flow = check.flow
    s = _sample_host(flow.src_net(), avoid or set())
    d = _sample_host(flow.dst_net(), avoid or set())
    if flow.protocol == "icmp":
        return f"packet-tracer input {check.ingress_interface} icmp {s} 8 0 {d}"
    proto = "tcp" if flow.protocol == "ip" else flow.protocol
    lo, _ = flow.port_range()
    port = lo if lo else 443
    return f"packet-tracer input {check.ingress_interface} {proto} {s} 40000 {d} {port}"


def own_addresses(disc: Discovery) -> set[str]:
    return {a for i in disc.config.interfaces for a in (i.ip, i.standby_ip) if a}


# Verdicts of one ACL stage that a new permit in that ACL fixes.
_FIXABLE = ("denied_implicit", "denied_explicit", "partial")


class _Stage(BaseModel):
    acl: str
    kind: str  # "interface ACL", "global ACL", "outbound ACL on <nameif>"
    verdict: str
    insert_before_line: int | None


def _stages(check: FlowCheck) -> list[_Stage]:
    """The ACLs that block the flow and need a new permit: inbound, outbound, or both."""
    stages: list[_Stage] = []
    inbound = check.inbound_verdict or check.verdict
    if inbound in _FIXABLE and check.acl:
        stages.append(_Stage(acl=check.acl, kind=f"{check.acl_kind} ACL", verdict=inbound,
                             insert_before_line=check.insert_before_line))
    out = check.outbound
    if out is not None and out.verdict in _FIXABLE:
        stages.append(_Stage(acl=out.acl, kind=f"outbound ACL on {out.interface}", verdict=out.verdict,
                             insert_before_line=out.insert_before_line))
    return stages


def prepare(disc: Discovery, check: FlowCheck, fcr_id: str, description: str = "") -> PreparedChange:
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
        if st.verdict == "denied_explicit":
            warnings.append(f"This overrides the explicit deny at {st.acl} line {st.insert_before_line}. "
                            "Approve only if the requester's manager and security agree.")
        if st.verdict == "partial":
            warnings.append(f"Part of this flow is already allowed or denied by existing lines in {st.acl}; "
                            "check the lines listed under 'Related rules' before approving.")

    commands: list[str] = []
    objects_rollback: list[str] = []
    src_obj = _find_or_new_object(disc, check.flow.src_net(), commands, objects_rollback)
    dst_obj = _find_or_new_object(disc, check.flow.dst_net(), commands, objects_rollback)
    proto, ports = _service(check.flow)
    remark_text = re.sub(r"\s+", " ", f"{fcr_id} {description}".strip())[:100]
    ace = f"extended permit {proto} object {src_obj} object {dst_obj}{ports}"

    rollback: list[str] = []
    pre: list[str] = []
    post: list[str] = []
    where: list[str] = []
    for st in stages:
        if st.insert_before_line is not None:
            n = st.insert_before_line
            commands += [f"access-list {st.acl} line {n} remark {remark_text}",
                         f"access-list {st.acl} line {n + 1} {ace}"]
            where.append(f"{st.acl} ({st.kind}) above line {n}")
        else:
            commands += [f"access-list {st.acl} remark {remark_text}", f"access-list {st.acl} {ace}"]
            where.append(f"{st.acl} ({st.kind}) at the end")
        # Rollback removes the rules first, then the objects they used (an object in use can't go).
        rollback += [f"no access-list {st.acl} {ace}", f"no access-list {st.acl} remark {remark_text}"]
        pre.append(f"show access-list {st.acl} | include {fcr_id}")
        post.append(f"show access-list {st.acl} | include {src_obj}")
    rollback += objects_rollback
    if trace:
        pre.insert(0, trace)
        post.insert(0, trace)
    commands.append("write memory")
    rollback.append("write memory")
    return PreparedChange(
        status="ready",
        reason=f"Add one permit to {' and one to '.join(where)}.",
        commands=commands, rollback=rollback, pre_checks=pre, post_checks=post, warnings=warnings,
    )
