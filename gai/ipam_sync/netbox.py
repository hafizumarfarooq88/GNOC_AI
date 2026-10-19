"""Keep NetBox in step with what the firewalls report, and answer "where does this IP live?".

Model (all objects GAI writes carry the tag ``gai-managed``):

- **Site** = the data centre (``--site DC1``).
- **Device** = the firewall (hostname from the ASA), role ``Firewall``.
- **Interface** = each named ASA interface; ``label`` is the nameif (the zone, e.g. ``dmz-web``),
  ``description`` holds the security level.
- **IP address** = the firewall's address on that interface, assigned to the interface.
- **Prefix** = the connected network behind that interface, scoped to the site.

So "which firewall and which DMZ is 10.20.10.10 in?" is: the most specific GAI prefix containing
the IP, then the firewall interface holding an address in that prefix.

Sync never deletes: something NetBox has that the firewall no longer reports is listed as
``stale`` for a person to review.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

import requests
from pydantic import BaseModel, Field

from gai.asa.discovery import Discovery
from gai.logging import get_logger, register_secret

logger = get_logger("gai.ipam_sync.netbox")

TAG = "gai-managed"


class NetBoxError(Exception):
    pass


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:100] or "x"


class NetBox:
    """Minimal NetBox REST client (NetBox 4.x; v1 `Token` and v2 `Bearer nbt_…` tokens)."""

    def __init__(self, url: str, token: str, verify: bool | str = True, timeout: int = 20,
                 dry_run: bool = False) -> None:
        self.url = url.rstrip("/")
        self.dry_run = dry_run
        self.verify = verify
        self.timeout = timeout
        register_secret(token)
        scheme = "Bearer" if token.startswith("nbt_") else "Token"
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"{scheme} {token}",
                                     "Accept": "application/json", "Content-Type": "application/json"})

    def _req(self, method: str, path: str, **kw: Any) -> Any:
        url = path if path.startswith("http") else f"{self.url}/api/{path.lstrip('/')}"
        try:
            resp = self.session.request(method, url, verify=self.verify, timeout=self.timeout, **kw)
        except requests.RequestException as exc:
            raise NetBoxError(f"NetBox not reachable at {self.url}: {type(exc).__name__}") from exc
        if resp.status_code in (401, 403):
            raise NetBoxError(f"NetBox refused the API token (HTTP {resp.status_code}); "
                              "check the token and that it may write.")
        if not resp.ok:
            raise NetBoxError(f"NetBox {method} {path} returned HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.json() if resp.content else None

    def list(self, path: str, **params: Any) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        params.setdefault("limit", 500)
        data = self._req("GET", path, params=params)
        while True:
            out += data["results"]
            if not data.get("next"):
                return out
            data = self._req("GET", data["next"])

    def first(self, path: str, **params: Any) -> dict[str, Any] | None:
        found = self.list(path, **params)
        return found[0] if found else None

    def get(self, path: str) -> dict[str, Any]:
        result: dict[str, Any] = self._req("GET", path)
        return result

    def create(self, path: str, data: dict[str, Any]) -> dict[str, Any]:
        result: dict[str, Any] = self._req("POST", path, json=data)
        return result

    def update(self, path: str, obj_id: int, data: dict[str, Any]) -> dict[str, Any]:
        result: dict[str, Any] = self._req("PATCH", f"{path.rstrip('/')}/{obj_id}/", json=data)
        return result

    def status(self) -> dict[str, Any]:
        return self.get("status/")


def connect(url: str | None, token_ref: str, dry_run: bool = False) -> NetBox:
    """NetBox client from a URL (or NETBOX_URL) and the credential whose password is the API token."""
    import os

    from gai.config import get_settings
    from gai.secrets import get as get_credential

    url = url or os.environ.get("NETBOX_URL")
    if not url:
        raise NetBoxError("Give --netbox-url or set NETBOX_URL")
    token = get_credential(token_ref).password
    return NetBox(url, token, verify=get_settings().gai_verify_tls, dry_run=dry_run)


# --------------------------------------------------------------------------------------------
# Sync
# --------------------------------------------------------------------------------------------


class SyncReport(BaseModel):
    device: str
    site: str
    created: list[str] = Field(default_factory=list)
    updated: list[str] = Field(default_factory=list)
    unchanged: int = 0
    stale: list[str] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)

    @property
    def changes(self) -> list[str]:
        return [f"created {c}" for c in self.created] + [f"updated {u}" for u in self.updated]


class _Syncer:
    def __init__(self, nb: NetBox, report: SyncReport) -> None:
        self.nb = nb
        self.report = report
        self.tag_id: int | None = None

    def ensure(self, path: str, lookup: dict[str, Any], data: dict[str, Any], label: str,
               compare: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """Get-or-create by ``lookup``; patch fields in ``compare`` that differ. None in dry-run creates."""
        existing = self.nb.first(path, **lookup)
        if existing is None:
            self.report.created.append(label)
            if self.nb.dry_run:
                return None
            return self.nb.create(path, data)
        diff = {k: v for k, v in (compare or {}).items() if _value(existing.get(k)) != v}
        if diff:
            self.report.updated.append(f"{label} ({', '.join(sorted(diff))})")
            if not self.nb.dry_run:
                return self.nb.update(path, existing["id"], diff)
        else:
            self.report.unchanged += 1
        return existing

    def tags(self) -> list[int]:
        return [self.tag_id] if self.tag_id else []


def _value(v: Any) -> Any:
    """Compare NetBox's nested/choice values with what GAI would write."""
    if isinstance(v, dict):
        if "value" in v and "label" in v:
            return v["value"]
        if "id" in v:
            return v["id"]
    return v


def _interface_type(name: str) -> str:
    if "." in name or name.lower().startswith(("vlan", "bvi", "tunnel")):
        return "virtual"
    if name.lower().startswith("port-channel"):
        return "lag"
    return "other"


def sync_discovery(nb: NetBox, disc: Discovery, site: str) -> SyncReport:
    """Put one ASA's interfaces, addresses and connected networks into NetBox."""
    name = disc.name
    report = SyncReport(device=name, site=site)
    s = _Syncer(nb, report)

    tag = s.ensure("extras/tags/", {"slug": TAG},
                   {"name": TAG, "slug": TAG, "color": "2196f3",
                    "description": "Written and kept up to date by GAI from the firewalls"}, f"tag {TAG}")
    s.tag_id = tag["id"] if tag else None
    site_obj = s.ensure("dcim/sites/", {"slug": slugify(site)},
                        {"name": site, "slug": slugify(site), "status": "active", "tags": s.tags()},
                        f"site {site}")
    maker = s.ensure("dcim/manufacturers/", {"slug": "cisco"}, {"name": "Cisco", "slug": "cisco"},
                     "manufacturer Cisco")
    model = disc.version.model or "ASA"
    dtype = None
    if maker:
        dtype = s.ensure("dcim/device-types/", {"slug": slugify(model), "manufacturer_id": maker["id"]},
                         {"manufacturer": maker["id"], "model": model, "slug": slugify(model)},
                         f"device type {model}")
    role = s.ensure("dcim/device-roles/", {"slug": "firewall"},
                    {"name": "Firewall", "slug": "firewall", "color": "f44336"}, "device role Firewall")
    platform = s.ensure("dcim/platforms/", {"slug": "cisco-asa"},
                        {"name": "Cisco ASA", "slug": "cisco-asa"}, "platform Cisco ASA")

    device = None
    if site_obj and dtype and role and platform:
        device = s.ensure(
            "dcim/devices/", {"name": name},
            {"name": name, "site": site_obj["id"], "device_type": dtype["id"], "role": role["id"],
             "platform": platform["id"], "status": "active", "serial": disc.version.serial or "",
             "tags": s.tags(),
             "comments": f"ASA {disc.version.version}. Managed by GAI; edits here are overwritten."},
            f"device {name}",
            compare={"site": site_obj["id"], "device_type": dtype["id"], "serial": disc.version.serial or ""},
        )
    else:
        report.created.append(f"device {name}")

    seen_interfaces: set[str] = set()
    for intf in disc.config.interfaces:
        if not intf.nameif:
            continue
        seen_interfaces.add(intf.name)
        desc = f"nameif {intf.nameif}, security-level {intf.security_level}"
        if intf.description:
            desc += f" | {intf.description}"
        nb_if = None
        if device:
            nb_if = s.ensure(
                "dcim/interfaces/", {"device_id": device["id"], "name": intf.name},
                {"device": device["id"], "name": intf.name, "type": _interface_type(intf.name),
                 "label": intf.nameif, "description": desc[:200], "enabled": not intf.shutdown,
                 "tags": s.tags()},
                f"interface {name} {intf.name} ({intf.nameif})",
                compare={"label": intf.nameif, "description": desc[:200], "enabled": not intf.shutdown},
            )
        else:
            report.created.append(f"interface {name} {intf.name} ({intf.nameif})")
        if intf.ip is None or intf.network is None:
            continue
        address = f"{intf.ip}/{intf.prefixlen}"
        ip_label = f"IP {address} on {name} {intf.nameif}"
        existing_ip = nb.first("ipam/ip-addresses/", address=address)
        if existing_ip and nb_if and existing_ip.get("assigned_object_id") not in (None, nb_if["id"]):
            holder = (existing_ip.get("assigned_object") or {}).get("display", "?")
            report.conflicts.append(f"{address} is already assigned to another interface in NetBox "
                                    f"({holder}); left as is")
        elif nb_if:
            s.ensure("ipam/ip-addresses/", {"address": address},
                     {"address": address, "status": "active", "assigned_object_type": "dcim.interface",
                      "assigned_object_id": nb_if["id"], "description": f"{name} {intf.nameif}",
                      "tags": s.tags()},
                     ip_label,
                     compare={"assigned_object_id": nb_if["id"], "description": f"{name} {intf.nameif}"})
        else:
            report.created.append(ip_label)
        prefix_desc = f"{intf.nameif} on {name} (security-level {intf.security_level})"
        if site_obj:
            s.ensure("ipam/prefixes/", {"prefix": intf.network},
                     {"prefix": intf.network, "status": "active", "scope_type": "dcim.site",
                      "scope_id": site_obj["id"], "description": prefix_desc[:200], "tags": s.tags()},
                     f"prefix {intf.network} ({intf.nameif})",
                     compare={"description": prefix_desc[:200]})
        else:
            report.created.append(f"prefix {intf.network} ({intf.nameif})")

    if device:
        for nb_if in nb.list("dcim/interfaces/", device_id=device["id"], tag=TAG):
            if nb_if["name"] not in seen_interfaces:
                report.stale.append(f"interface {name} {nb_if['name']} ({nb_if.get('label') or '-'}) "
                                    "is no longer named on the firewall")
    return report


# --------------------------------------------------------------------------------------------
# Locate
# --------------------------------------------------------------------------------------------


class Location(BaseModel):
    ip: str
    found: bool
    prefix: str | None = None
    site: str | None = None
    firewall: str | None = None
    interface: str | None = None
    zone: str | None = None  # the nameif, e.g. dmz-web
    security_level: int | None = None
    other_firewalls: list[str] = Field(default_factory=list)
    note: str = ""


def locate_ip(nb: NetBox, ip: str) -> Location:
    """Which site, firewall and zone (nameif) the network holding ``ip`` is connected to."""
    addr = ipaddress.ip_address(ip)
    prefixes = nb.list("ipam/prefixes/", contains=str(addr), tag=TAG)
    if not prefixes:
        return Location(ip=ip, found=False,
                        note="No GAI-managed prefix contains this address: it is not on a network directly "
                             "connected to any firewall GAI knows. It is reached through a router; the "
                             "firewall route lookup decides the path.")
    prefixes.sort(key=lambda p: ipaddress.ip_network(p["prefix"]).prefixlen, reverse=True)
    best = prefixes[0]
    scope = best.get("scope")
    loc = Location(ip=ip, found=True, prefix=best["prefix"],
                   site=scope.get("name") if isinstance(scope, dict) else None)
    holders = nb.list("ipam/ip-addresses/", parent=best["prefix"], tag=TAG)
    attached: list[tuple[str, dict[str, Any]]] = []
    for h in holders:
        obj = h.get("assigned_object") or {}
        if h.get("assigned_object_type") == "dcim.interface" and obj.get("id"):
            attached.append((obj.get("device", {}).get("name", "?"), obj))
    if not attached:
        loc.note = "The prefix is in NetBox but no firewall interface address is recorded in it."
        return loc
    fw_name, obj = attached[0]
    intf = nb.get(f"dcim/interfaces/{obj['id']}/")
    loc.firewall = fw_name
    loc.interface = intf.get("name")
    loc.zone = intf.get("label") or None
    if m := re.search(r"security-level (\d+)", intf.get("description") or ""):
        loc.security_level = int(m.group(1))
    if loc.site is None:
        loc.site = (nb.get(f"dcim/devices/{intf['device']['id']}/").get("site") or {}).get("name")
    loc.other_firewalls = sorted({n for n, _ in attached[1:] if n != fw_name})
    loc.note = (f"{ip} is in {loc.prefix}, the {loc.zone} segment of {fw_name} at {loc.site}.")
    if loc.other_firewalls:
        loc.note += f" Also connected to: {', '.join(loc.other_firewalls)}."
    return loc
