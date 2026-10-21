"""Keep NetBox in step with what the firewalls report, and answer "where does this IP live?".

Model (every object GAI writes or adopts carries the tag ``gai-managed``):

- **Site** = the data centre (``--site DC1``).
- **Device** = the firewall (hostname from the ASA), role ``Firewall``; its primary IPv4 is the
  address GAI logged in to, when that address is on one of its interfaces.
- **Interface** = each named ASA interface; ``label`` is the nameif (the zone, e.g. ``dmz-web``),
  ``description`` holds the nameif and security level.
- **IP address** = the firewall's address on that interface (and its failover standby address),
  assigned to the interface.
- **Prefix** = the connected network behind that interface, scoped to the site, linked to its VLAN.
- **VLAN** = the 802.1Q tag of a sub-interface, at the site, named after the nameif.

So "which firewall and which DMZ is 10.20.10.10 in?" is: the most specific active GAI prefix
containing the IP, then the firewall interface holding an active address in that prefix.

Sync never deletes. What the firewall no longer reports is marked ``deprecated`` (addresses,
prefixes and VLANs) or listed as stale (interfaces) for a person to review; if it comes back, the
next sync makes it active again. Objects that already existed in NetBox are adopted (tagged), and
their human-written descriptions are kept.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

import requests
from pydantic import BaseModel, Field

from gai.asa.discovery import Discovery
from gai.asa.parse import AsaInterface
from gai.ipam_sync.classify import ROLE, SHARED_KINDS, Segment, classify
from gai.logging import get_logger, register_secret

logger = get_logger("gai.ipam_sync.netbox")

TAG = "gai-managed"
SHARED_TAG = "gai-shared"  # a network approved to be shared with other devices (management, P2P)
ACTIVE, DEPRECATED = "active", "deprecated"


class NetBoxError(Exception):
    pass


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:100] or "x"


class NetBox:
    """Minimal NetBox REST client (NetBox 4.2+; v1 `Token` and v2 `Bearer nbt_…` tokens)."""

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
    deprecated: list[str] = Field(default_factory=list)
    unchanged: int = 0
    stale: list[str] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)
    held: list[str] = Field(default_factory=list)  # needs a person's approval; nothing written for it
    shared: list[str] = Field(default_factory=list)  # networks shared with other devices, and why allowed
    segments: list[str] = Field(default_factory=list)  # what each synced segment was classified as

    @property
    def changes(self) -> list[str]:
        return ([f"created {c}" for c in self.created] + [f"updated {u}" for u in self.updated]
                + [f"deprecated {d}" for d in self.deprecated])


_MISSING: Any = object()


class _Syncer:
    def __init__(self, nb: NetBox, report: SyncReport) -> None:
        self.nb = nb
        self.report = report
        self.tag_id: int | None = None
        self.shared_tag_id: int | None = None
        self.roles: dict[str, int] = {}

    def ensure(self, path: str, lookup: dict[str, Any], data: dict[str, Any], label: str,
               compare: dict[str, Any] | None = None,
               existing: dict[str, Any] | None = _MISSING) -> dict[str, Any] | None:
        """Get-or-create; patch the fields in ``compare`` that differ, and add GAI's tag if ``data`` has tags.

        ``existing`` skips the lookup when the caller already found the object (or knows there is none).
        Returns None for a would-be creation in dry-run.
        """
        if existing is _MISSING:
            existing = self.nb.first(path, **lookup)
        if existing is None:
            self.report.created.append(label)
            if self.nb.dry_run:
                return None
            return self.nb.create(path, data)
        diff = {k: v for k, v in (compare or {}).items() if _value(existing.get(k)) != v}
        if data.get("tags"):
            have = [_value(t) for t in existing.get("tags") or []]
            if missing := [t for t in data["tags"] if t not in have]:
                diff["tags"] = [*have, *missing]
        if diff:
            self.report.updated.append(f"{label} ({', '.join(sorted(diff))})")
            if not self.nb.dry_run:
                return self.nb.update(path, existing["id"], diff)
        else:
            self.report.unchanged += 1
        return existing

    def deprecate(self, path: str, obj: dict[str, Any], label: str) -> None:
        self.report.deprecated.append(label)
        if not self.nb.dry_run:
            self.nb.update(path, obj["id"], {"status": DEPRECATED})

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


# GAI's descriptions name the firewall ("dmz-web on FW-DC1-EDGE01 (security-level 50)"), so a
# segment shared by two firewalls keeps one owner instead of flipping between them on every sync.
_OWNER = re.compile(r" on (\S+)(?: \(|$)")


def _owner(obj: dict[str, Any]) -> str | None:
    m = _OWNER.search(obj.get("description") or "")
    return m.group(1) if m else None


def _ours(obj: dict[str, Any] | None, device: str) -> bool:
    """True when GAI may (re)write this object's description, name and status for ``device``."""
    if obj is None:
        return True
    return (not obj.get("description") or _owner(obj) == device
            or _value(obj.get("status")) == DEPRECATED)


def _device_of(ip: dict[str, Any]) -> str | None:
    name: str | None = ((ip.get("assigned_object") or {}).get("device") or {}).get("name")
    return name


def _interface_type(name: str) -> str:
    if "." in name or name.lower().startswith(("vlan", "bvi", "tunnel")):
        return "virtual"
    if name.lower().startswith("port-channel"):
        return "lag"
    return "other"


def sync_discovery(nb: NetBox, disc: Discovery, site: str, only: set[str] | None = None,
                   approve: set[str] | frozenset[str] = frozenset()) -> SyncReport:
    """Put one ASA's interfaces, addresses, connected networks and VLANs into NetBox.

    ``only``: sync just these nameifs (one DMZ at a time while testing); nothing is marked stale.
    ``approve``: networks a person approved to share with other devices (``--approve-shared``).
    Before anything is written for a segment, its network is checked against the other devices
    in NetBox; a clash holds that segment back unless it is approved, already tagged
    ``gai-shared``, or clearly a management or P2P network.
    """
    name = disc.name
    report = SyncReport(device=name, site=site)
    named = [i for i in disc.config.interfaces if i.nameif]
    if not named:
        raise NetBoxError(f"{name}: the discovery has no named interfaces; not syncing, as that would "
                          "deprecate every address GAI recorded for it. Collect the firewall again.")
    if only is not None:
        wanted = {n.lower() for n in only}
        unknown = wanted - {str(i.nameif).lower() for i in named}
        if unknown:
            raise NetBoxError(f"{name} has no interface named {', '.join(sorted(unknown))}; its "
                              "interfaces are: " + ", ".join(str(i.nameif) for i in named))
        named = [i for i in named if str(i.nameif).lower() in wanted]
    s = _Syncer(nb, report)

    tag = s.ensure("extras/tags/", {"slug": TAG},
                   {"name": TAG, "slug": TAG, "color": "2196f3",
                    "description": "Written and kept up to date by GAI from the firewalls"}, f"tag {TAG}")
    s.tag_id = tag["id"] if tag else None
    shared_tag = s.ensure("extras/tags/", {"slug": SHARED_TAG},
                          {"name": SHARED_TAG, "slug": SHARED_TAG, "color": "ff9800",
                           "description": "Network approved to be shared with other devices"},
                          f"tag {SHARED_TAG}")
    s.shared_tag_id = shared_tag["id"] if shared_tag else None
    for kind, (role_name, role_slug) in ROLE.items():
        role_obj = s.ensure("ipam/roles/", {"slug": role_slug}, {"name": role_name, "slug": role_slug},
                            f"IPAM role {role_name}")
        if role_obj:
            s.roles[kind] = role_obj["id"]
    site_obj = s.ensure("dcim/sites/", {"slug": slugify(site)},
                        {"name": site, "slug": slugify(site), "status": "active", "tags": s.tags()},
                        f"site {site}")
    maker = s.ensure("dcim/manufacturers/", {"slug": "cisco"}, {"name": "Cisco", "slug": "cisco"},
                     "manufacturer Cisco")
    model = disc.version.model or "ASA"
    dtype = None
    if maker is None:
        report.created.append(f"device type {model}")
    else:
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
            compare={"site": site_obj["id"], "device_type": dtype["id"], "role": role["id"],
                     "platform": platform["id"], "serial": disc.version.serial or ""},
        )
    else:
        report.created.append(f"device {name}")

    seen_interfaces: set[str] = set()
    current_ips: set[str] = set()
    current_prefixes: set[str] = set()
    current_vlans: set[int] = set()
    login_ip: dict[str, Any] | None = None
    for intf in named:
        seen_interfaces.add(intf.name)
        seg = classify(disc, intf)
        existing_prefix = None
        if seg is not None:
            report.segments.append(f"{seg.nameif} {seg.network}: {seg.summary()}")
            existing_prefix = nb.first("ipam/prefixes/", prefix=seg.network, vrf_id="null")
            shared = _sharing(s, seg, name, existing_prefix, approve)
            if shared is None:  # held for approval: keep it current so nothing is marked stale
                current_prefixes.add(seg.network)
                current_ips.update(f"{ip}/{intf.prefixlen}" for ip in (intf.ip, intf.standby_ip) if ip)
                if intf.vlan:
                    current_vlans.add(intf.vlan)
                continue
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

        vlan = None
        if intf.vlan:
            current_vlans.add(intf.vlan)
            vlan = _sync_vlan(s, intf, name, site_obj)
        if seg is None:
            continue
        current_prefixes.add(seg.network)
        _sync_prefix(s, intf, seg, name, site, site_obj, vlan, existing_prefix, shared is True)
        for ip, what in ((intf.ip, ""), (intf.standby_ip, " standby")):
            if not ip:
                continue
            address = f"{ip}/{intf.prefixlen}"
            current_ips.add(address)
            ip_obj = _sync_ip(s, address, nb_if, f"{name} {intf.nameif}{what}",
                              f"IP {address} on {name} {intf.nameif}{what}")
            if ip == disc.host and ip_obj:
                login_ip = ip_obj
        if seg.kind == "transit":
            for peer in seg.neighbors:
                _sync_neighbor(s, f"{peer}/{intf.prefixlen}", f"Other end of {intf.nameif} on {name} "
                               "(seen by the firewall)")

    if device and login_ip:
        s.ensure("dcim/devices/", {}, {}, f"device {name} primary IPv4 {login_ip['address']}",
                 compare={"primary_ip4": login_ip["id"]}, existing=device)

    if device and s.tag_id and only is None:
        _mark_stale(s, device, name, site_obj, seen_interfaces, current_ips, current_prefixes,
                    current_vlans)
    return report


def _sync_vlan(s: _Syncer, intf: AsaInterface, device: str,
               site_obj: dict[str, Any] | None) -> dict[str, Any] | None:
    label = f"VLAN {intf.vlan} ({intf.nameif})"
    if site_obj is None:
        s.report.created.append(label)
        return None
    existing = s.nb.first("ipam/vlans/", vid=intf.vlan, site_id=site_obj["id"])
    name = (intf.nameif or str(intf.vlan))[:64]
    desc = f"{intf.nameif} on {device}"
    return s.ensure("ipam/vlans/", {},
                    {"site": site_obj["id"], "vid": intf.vlan, "name": name, "status": ACTIVE,
                     "description": desc, "tags": s.tags()},
                    label,
                    compare={"name": name, "description": desc, "status": ACTIVE}
                    if _ours(existing, device) else {},
                    existing=existing)


def _sharing(s: _Syncer, seg: Segment, device: str, existing: dict[str, Any] | None,
             approve: set[str] | frozenset[str]) -> bool | None:
    """Whether the network is shared (tag it gai-shared), or None when it waits for a person."""
    already = s.shared_tag_id is not None and existing is not None and \
        s.shared_tag_id in [_value(t) for t in existing.get("tags") or []]
    automatic = seg.kind in SHARED_KINDS and seg.strong
    clashes = _clashes(s.nb, seg.network, device, existing)
    if seg.network in approve:
        why = "approved with --approve-shared"
    elif already:
        why = f"already approved in NetBox (tag {SHARED_TAG})"
    elif automatic:
        why = f"{seg.summary()}: expected to be shared"
    elif clashes:
        s.report.held.append(
            f"{seg.network} ({seg.nameif}, {seg.summary()}): also used in NetBox by {'; '.join(clashes)}. "
            f"Nothing written for it. If that is correct, rerun with --approve-shared {seg.network}")
        return None
    else:
        return False
    s.report.shared.append(f"{seg.network} ({seg.nameif}): {why}"
                           + (f"; also used by {'; '.join(clashes)}" if clashes else ""))
    return True


def _clashes(nb: NetBox, network: str, device: str, existing: dict[str, Any] | None) -> list[str]:
    """Other devices or networks NetBox already has inside this network."""
    out: list[str] = []
    for ip in nb.list("ipam/ip-addresses/", parent=network):
        obj = ip.get("assigned_object") or {}
        host = ip["address"].split("/")[0]
        if ip.get("assigned_object_type") == "dcim.interface" and _device_of(ip) not in (None, device):
            out.append(f"{_device_of(ip)} {obj.get('name') or '?'} ({host})")
        elif ip.get("assigned_object_type") == "virtualization.vminterface":
            vm = (obj.get("virtual_machine") or {}).get("name", "?")
            out.append(f"virtual machine {vm} {obj.get('name') or '?'} ({host})")
    for child in nb.list("ipam/prefixes/", within=network):
        out.append(f"more specific network {child['prefix']}"
                   + (f" ({child['description']})" if child.get("description") else ""))
    owner = _owner(existing) if existing else None
    if existing and owner not in (None, device) and _value(existing.get("status")) != DEPRECATED:
        out.append(f"the same network, recorded for {owner}")
    return out[:6] + ([f"and {len(out) - 6} more"] if len(out) > 6 else [])


def _sync_prefix(s: _Syncer, intf: AsaInterface, seg: Segment, device: str, site: str,
                 site_obj: dict[str, Any] | None, vlan: dict[str, Any] | None,
                 existing: dict[str, Any] | None, shared: bool) -> None:
    label = f"prefix {seg.network} ({intf.nameif})"
    if site_obj is None:
        s.report.created.append(label)
        return
    desc = f"{intf.nameif} on {device} (security-level {intf.security_level})"[:200]
    comments = f"GAI: {seg.summary()}"
    role = s.roles.get(seg.kind)
    tags = s.tags() + ([s.shared_tag_id] if shared and s.shared_tag_id else [])
    compare: dict[str, Any] = {}
    if existing is not None:
        scope_id = existing.get("scope_id")
        if scope_id is None:
            compare.update(scope_type="dcim.site", scope_id=site_obj["id"])
        elif existing.get("scope_type") != "dcim.site" or scope_id != site_obj["id"]:
            s.report.conflicts.append(f"{seg.network} ({intf.nameif}) is scoped to another site or "
                                      f"location in NetBox, not {site}; scope left as is")
        if _ours(existing, device):
            compare.update(description=desc, status=ACTIVE, comments=comments)
            if role:
                compare["role"] = role
            if vlan:
                compare["vlan"] = vlan["id"]
    s.ensure("ipam/prefixes/", {},
             {"prefix": seg.network, "status": ACTIVE, "scope_type": "dcim.site",
              "scope_id": site_obj["id"], "description": desc, "comments": comments, "tags": tags,
              **({"role": role} if role else {}), **({"vlan": vlan["id"]} if vlan else {})},
             label, compare=compare, existing=existing)


def _sync_neighbor(s: _Syncer, address: str, desc: str) -> None:
    """Record the other end of a P2P link, unless NetBox already knows that address."""
    host = address.split("/")[0]
    if any(not f.get("vrf") for f in s.nb.list("ipam/ip-addresses/", address=host)):
        s.report.unchanged += 1
        return
    s.ensure("ipam/ip-addresses/", {}, {"address": address, "status": ACTIVE, "description": desc,
                                        "tags": s.tags()},
             f"IP {address} ({desc[:1].lower()}{desc[1:]})", existing=None)


def _sync_ip(s: _Syncer, address: str, nb_if: dict[str, Any] | None, desc: str,
             label: str) -> dict[str, Any] | None:
    """The firewall's address on an interface; found by host so a wrong mask is corrected, not duplicated."""
    if nb_if is None:
        s.report.created.append(label)
        return None
    host = address.split("/")[0]
    found = [f for f in s.nb.list("ipam/ip-addresses/", address=host) if not f.get("vrf")]

    def on_interface(f: dict[str, Any], intf_id: int | None) -> bool:
        return f.get("assigned_object_type") == "dcim.interface" and f.get("assigned_object_id") == intf_id

    mine = next((f for f in found if on_interface(f, nb_if["id"])), None)
    free = next((f for f in found if not f.get("assigned_object_id")), None)
    taken = next((f for f in found if f.get("assigned_object_id") and f is not mine), None)
    data = {"address": address, "status": ACTIVE, "assigned_object_type": "dcim.interface",
            "assigned_object_id": nb_if["id"], "description": desc, "tags": s.tags()}
    if mine is None and free is None and taken is not None:
        holder = taken.get("assigned_object") or {}
        where = f"{_device_of(taken) or '?'} {holder.get('name') or holder.get('display', '?')}"
        s.report.conflicts.append(f"{host} is already assigned to {where} in NetBox; left as is")
        return None
    target = mine or free
    compare = {"address": address, "status": ACTIVE, "description": desc,
               "assigned_object_type": "dcim.interface", "assigned_object_id": nb_if["id"]}
    return s.ensure("ipam/ip-addresses/", {}, data, label, compare=compare, existing=target)


def _mark_stale(s: _Syncer, device: dict[str, Any], name: str, site_obj: dict[str, Any] | None,
                seen_interfaces: set[str], current_ips: set[str], current_prefixes: set[str],
                current_vlans: set[int]) -> None:
    nb, report = s.nb, s.report
    for nb_if in nb.list("dcim/interfaces/", device_id=device["id"], tag=TAG):
        if nb_if["name"] not in seen_interfaces:
            report.stale.append(f"interface {name} {nb_if['name']} ({nb_if.get('label') or '-'}) "
                                "is no longer named on the firewall")
    gone: set[int] = set()
    for ip in nb.list("ipam/ip-addresses/", device_id=device["id"], tag=TAG, status=ACTIVE):
        if ip["address"] not in current_ips:
            gone.add(ip["id"])
            s.deprecate("ipam/ip-addresses/", ip,
                        f"IP {ip['address']} on {name} (no longer configured on the firewall)")
    for pfx in nb.list("ipam/prefixes/", tag=TAG, status=ACTIVE):
        if _owner(pfx) != name or pfx["prefix"] in current_prefixes:
            continue
        others = [ip for ip in nb.list("ipam/ip-addresses/", parent=pfx["prefix"], tag=TAG, status=ACTIVE)
                  if ip["id"] not in gone and _device_of(ip) != name]
        if not others:
            s.deprecate("ipam/prefixes/", pfx, f"prefix {pfx['prefix']} (no longer connected to {name})")
            continue
        # Still connected to another firewall: clear the description so that firewall's next sync
        # takes the prefix over (an empty description is anyone's).
        report.updated.append(f"prefix {pfx['prefix']} (description: {name} left it, "
                              f"{_device_of(others[0])} takes it over)")
        if not nb.dry_run:
            nb.update("ipam/prefixes/", pfx["id"], {"description": ""})
    if site_obj:
        for vlan in nb.list("ipam/vlans/", site_id=site_obj["id"], tag=TAG, status=ACTIVE):
            if _owner(vlan) == name and vlan["vid"] not in current_vlans:
                s.deprecate("ipam/vlans/", vlan,
                            f"VLAN {vlan['vid']} ({vlan.get('name')}) at {site_obj['name']} "
                            f"(no longer on {name})")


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
    vlan: int | None = None
    other_firewalls: list[str] = Field(default_factory=list)
    note: str = ""


def locate_ip(nb: NetBox, ip: str) -> Location:
    """Which site, firewall and zone (nameif) the network holding ``ip`` is connected to."""
    addr = ipaddress.ip_address(ip)
    if nb.first("extras/tags/", slug=TAG) is None:
        # Filtering on a tag NetBox doesn't have is an HTTP 400, so say what to do instead.
        return Location(ip=ip, found=False, note=f"{ip}: NetBox has no GAI data yet: run "
                        "scripts/netbox-ipam-sync.py for the firewalls first.")
    prefixes = nb.list("ipam/prefixes/", contains=str(addr), tag=TAG, status=ACTIVE)
    if not prefixes:
        return Location(ip=ip, found=False,
                        note=f"{ip} is not on a network directly connected to any firewall GAI knows "
                             "(no GAI-managed prefix contains it). It is reached through a router; the "
                             "firewall route lookup decides the path.")
    prefixes.sort(key=lambda p: ipaddress.ip_network(p["prefix"]).prefixlen, reverse=True)
    best = prefixes[0]
    scope = best.get("scope")
    loc = Location(ip=ip, found=True, prefix=best["prefix"],
                   site=scope.get("name") if isinstance(scope, dict) else None,
                   vlan=(best.get("vlan") or {}).get("vid"))
    holders = nb.list("ipam/ip-addresses/", parent=best["prefix"], tag=TAG, status=ACTIVE)
    attached: list[tuple[str, dict[str, Any]]] = []
    for h in holders:
        obj = h.get("assigned_object") or {}
        if h.get("assigned_object_type") == "dcim.interface" and obj.get("id"):
            attached.append((_device_of(h) or "?", obj))
    if not attached:
        loc.note = f"{ip} is in {loc.prefix}, but no firewall interface address is recorded in it."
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
    loc.note = f"{ip} is in {loc.prefix}, the {loc.zone} segment of {fw_name} at {loc.site}"
    loc.note += f" (VLAN {loc.vlan})." if loc.vlan else "."
    if intf.get("enabled") is False:
        loc.note += f" That interface ({loc.interface}) is shut down on the firewall."
    if loc.other_firewalls:
        loc.note += f" Also connected to: {', '.join(loc.other_firewalls)}."
    return loc
