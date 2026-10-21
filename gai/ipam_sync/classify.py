"""Work out what each firewall segment is for, from what the ASA itself reports.

- **Management**: the firewall is managed through it (`management-only`, a management-style
  name, the address GAI logged in to, `ssh`/`http`/`snmp-server`/`logging`/`ntp`/`aaa-server`
  lines that name it).
- **Transit / uplink**: a link to another router or switch. Strong for a P2P link (a /30 or /31,
  or a small subnet that routes or a routing neighbour use); weak for a larger segment that
  routes lead through (an uplink to the core or the internet).
- **DMZ / server segment**: everything else.

Management and transit networks are expected to be shared with other devices (switches, other
firewalls), so NetBox sync approves the overlap by itself when the evidence is strong. Weak
evidence is reported and left for a person to approve.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Literal

from pydantic import BaseModel, Field

from gai.asa.discovery import Discovery
from gai.asa.parse import AsaInterface

Kind = Literal["management", "transit", "dmz"]

ROLE = {"management": ("Management", "management"), "transit": ("Transit / uplink", "transit-uplink"),
        "dmz": ("Server segment (DMZ)", "server-segment")}
SHARED_KINDS = ("management", "transit")

_MGMT_NAME = re.compile(r"(?i)(mgmt|manage|oob|out-of-band)")
_TRANSIT_NAME = re.compile(r"(?i)(transit|p2p|uplink|core|inter-?lab|wan|interconnect|peer)")


class Segment(BaseModel):
    nameif: str
    network: str
    kind: Kind
    strong: bool  # enough evidence to approve sharing the network without a person
    evidence: list[str] = Field(default_factory=list)
    neighbors: list[str] = Field(default_factory=list)  # other devices' addresses seen on a transit link

    def summary(self) -> str:
        label = ROLE[self.kind][0]
        return f"{label} ({'strong' if self.strong else 'weak'}: {'; '.join(self.evidence) or 'no evidence'})"


def classify(disc: Discovery, intf: AsaInterface) -> Segment | None:
    """The segment behind one named interface with an address, or None."""
    if not intf.nameif or intf.network is None or intf.ip is None:
        return None
    nameif = intf.nameif
    net = ipaddress.ip_network(intf.network)
    own = {intf.ip, intf.standby_ip}
    arp = [a.ip for a in disc.arp or [] if a.interface == nameif and a.ip not in own]
    via = sorted({r.next_hop for r in disc.routes if r.interface == nameif and r.next_hop
                  and ipaddress.ip_address(r.next_hop) in net})
    routed = [r for r in disc.routes if r.interface == nameif and r.next_hop]
    peers = sorted({n.ip for n in disc.neighbors
                    if n.interface == nameif or (n.interface is None and ipaddress.ip_address(n.ip) in net)})

    mgmt: list[str] = []
    if intf.management_only:
        mgmt.append("interface is management-only")
    if _MGMT_NAME.search(nameif):
        mgmt.append(f"name {nameif}")
    if disc.host in own:
        mgmt.append(f"GAI logs in to the firewall on {disc.host}")
    if access := disc.config.management_access.get(nameif):
        mgmt.append("the firewall is managed through it (" + ", ".join(access[:4])
                    + (", ..." if len(access) > 4 else "") + ")")

    transit: list[str] = []
    if net.prefixlen >= 30:
        transit.append(f"/{net.prefixlen} point-to-point subnet")
    elif net.prefixlen >= 29:
        transit.append(f"small /{net.prefixlen} subnet")
    if peers:
        transit.append("routing neighbour " + ", ".join(peers))
    if routed and via:
        default = any(r.prefix == "0.0.0.0/0" for r in routed)
        transit.append(f"{len(routed)} route(s) via {', '.join(via)}"
                       + (" (incl. the default route)" if default else ""))
    if arp and len(arp) <= 2 and net.prefixlen >= 29:
        transit.append(f"only {len(arp)} neighbour(s) in ARP ({', '.join(arp)})")
    if _TRANSIT_NAME.search(nameif):
        transit.append(f"name {nameif}")

    if mgmt:
        return Segment(nameif=nameif, network=str(net), kind="management", strong=len(mgmt) >= 2,
                       evidence=mgmt + [t for t in transit if "route" in t])
    small = net.prefixlen >= 30 or (net.prefixlen >= 29 and (bool(via) or bool(peers)))
    if peers or small:
        return Segment(nameif=nameif, network=str(net), kind="transit", strong=True, evidence=transit,
                       neighbors=sorted(set(peers) | set(via) | (set(arp) if len(arp) <= 2 else set())))
    if via or len(transit) >= 2:
        return Segment(nameif=nameif, network=str(net), kind="transit", strong=False, evidence=transit,
                       neighbors=sorted(set(via) | set(peers)))
    return Segment(nameif=nameif, network=str(net), kind="dmz", strong=True,
                   evidence=[f"{len(arp)} host(s) in ARP" if disc.arp is not None else "no transit or "
                             "management evidence"])
