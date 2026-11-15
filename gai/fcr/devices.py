"""Which devices an FCR must be checked on, from where NetBox places its addresses.

For each flow, both ends are located in NetBox (``netbox-ip-address-check.py``): the device
whose interface holds the network of an address is on that flow's path. A flow between two
DMZs of different firewalls is checked on both; an address reached through a router (on no
connected network NetBox knows) adds no device, the other end decides. A flow neither end of
which NetBox places is reported for an engineer: GAI does not guess.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from pydantic import BaseModel, Field

from gai.inventory import PLATFORMS, Device, Inventory


class DeviceRun(BaseModel):
    name: str  # as NetBox names it
    device: Device | None = None  # its inventory entry (None: no login details)
    flows: list[int] = Field(default_factory=list)  # the FCR flows (1-based) on its path
    why: list[str] = Field(default_factory=list)  # "flow 1: 10.0.0.5 is in dmz-web of FW1"

    @property
    def problem(self) -> str | None:
        if self.device is None:
            return (f"NetBox places FCR addresses on {self.name}, but it is not in the device inventory: "
                    "add its login details (devices.toml) so GAI can check it")
        if not self.device.supported:
            kind = PLATFORMS.get(self.device.platform, self.device.platform)
            return f"{self.name} is a {kind}: GAI has no FCR scripts for it yet, an engineer checks it"
        return None


class Selection(BaseModel):
    runs: list[DeviceRun] = Field(default_factory=list)
    unplaced: list[str] = Field(default_factory=list)  # flows no device could be found for


def endpoint_ip(value: str) -> str | None:
    """The address NetBox is asked about: a host, or a network's first address; None for any."""
    if value.strip().lower() in ("any", "any4", "0.0.0.0/0"):
        return None
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False).network_address)
    except ValueError:
        return None


def pick(flows: list[tuple[str, str]], locations: list[dict[str, Any]], inventory: Inventory) -> Selection:
    """The devices to run the FCR on. ``flows`` are (source, destination) in FCR order."""
    where = {loc["ip"]: loc for loc in locations}
    runs: dict[str, DeviceRun] = {}
    reasons: dict[tuple[str, str], tuple[str, list[int]]] = {}  # (device, ip) -> (text, flows)
    sel = Selection()
    for n, (src, dst) in enumerate(flows, 1):
        found = False
        for end in (src, dst):
            ip = endpoint_ip(end)
            loc = where.get(ip or "")
            if not loc or not loc.get("found") or not loc.get("firewall"):
                continue
            for name in [loc["firewall"], *(loc.get("other_firewalls") or [])]:
                run = runs.setdefault(name.lower(), DeviceRun(name=name, device=inventory.by_name(name)))
                if n not in run.flows:
                    run.flows.append(n)
                text = (f"{ip} is in {loc.get('prefix')}" + (f" ({loc['zone']})" if loc.get("zone") else "")
                        + f" on {name}")
                fl = reasons.setdefault((name.lower(), ip or ""), (text, []))[1]
                if n not in fl:
                    fl.append(n)
                found = True
        if not found:
            sel.unplaced.append(f"flow {n} ({src} -> {dst}): NetBox places neither address on a network "
                                "connected to a device it knows; an engineer must say which device to check")
    for (key, _), (text, fl) in reasons.items():
        runs[key].why.append(f"{text}: flow {', '.join(map(str, fl))}")
    sel.runs = sorted(runs.values(), key=lambda r: (min(r.flows), r.name))
    return sel
