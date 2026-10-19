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


def prepare(disc: Discovery, check: FlowCheck, fcr_id: str, description: str = "") -> PreparedChange:
    """ASA commands that add the smallest rule allowing the flow, with rollback and checks."""
    trace = trace_command(check, own_addresses(disc))
    if check.verdict == "permitted":
        return PreparedChange(status="no_change", reason=f"Nothing to configure. {check.reason}",
                              post_checks=[trace] if trace else [])
    if check.verdict in ("not_in_path", "no_route"):
        return PreparedChange(status="no_change",
                              reason=f"Nothing to configure on {disc.name}. {check.reason}")
    if check.verdict == "needs_engineer" or not check.acl:
        return PreparedChange(status="needs_engineer", reason=check.reason, warnings=check.warnings)

    warnings = list(check.warnings)
    if check.verdict == "denied_explicit":
        warnings.append(f"This overrides the explicit deny at {check.acl} line {check.insert_before_line}. "
                        "Approve only if the requester's manager and security agree.")
    if check.verdict == "partial":
        warnings.append("Part of this flow is already allowed or denied by existing lines; "
                        "check the lines listed under 'Related rules' before approving.")

    commands: list[str] = []
    rollback: list[str] = []
    src_obj = _find_or_new_object(disc, check.flow.src_net(), commands, rollback)
    dst_obj = _find_or_new_object(disc, check.flow.dst_net(), commands, rollback)
    proto, ports = _service(check.flow)
    remark_text = re.sub(r"\s+", " ", f"{fcr_id} {description}".strip())[:100]
    ace = f"extended permit {proto} object {src_obj} object {dst_obj}{ports}"

    if check.insert_before_line is not None:
        n = check.insert_before_line
        commands += [f"access-list {check.acl} line {n} remark {remark_text}",
                     f"access-list {check.acl} line {n + 1} {ace}"]
    else:
        commands += [f"access-list {check.acl} remark {remark_text}",
                     f"access-list {check.acl} {ace}"]
    # Rollback removes the rule first, then the objects it used (an object in use can't be removed).
    rollback = [f"no access-list {check.acl} {ace}",
                f"no access-list {check.acl} remark {remark_text}", *rollback]

    pre = [f"show access-list {check.acl} | include {fcr_id}"]
    post = [f"show access-list {check.acl} | include {src_obj}"]
    if trace:
        pre.insert(0, trace)
        post.insert(0, trace)
    commands.append("write memory")
    rollback.append("write memory")
    return PreparedChange(
        status="ready",
        reason=(f"Add one permit to {check.acl} ({check.acl_kind} ACL) "
                + (f"above line {check.insert_before_line}." if check.insert_before_line else "at the end.")),
        commands=commands, rollback=rollback, pre_checks=pre, post_checks=post, warnings=warnings,
    )
