"""NetBox sync and IP location against an in-memory NetBox."""
import ipaddress
from pathlib import Path
from typing import Any

import pytest

from gai.asa.discovery import collect
from gai.asa.session import ReplaySession
from gai.ipam_sync.netbox import NetBox, NetBoxError, locate_ip, sync_discovery

LAB = Path(__file__).resolve().parents[1] / "fixtures" / "asa" / "demo"

# Foreign keys NetBox returns as nested objects: field -> table it points at.
_FK = {"site": "dcim/sites", "device": "dcim/devices", "device_type": "dcim/device-types",
       "role": "dcim/device-roles", "platform": "dcim/platforms", "manufacturer": "dcim/manufacturers",
       "vlan": "ipam/vlans", "primary_ip4": "ipam/ip-addresses"}


class FakeNetBox(NetBox):
    """Just enough of NetBox 4.x's REST API: create, patch, get, nested replies and GAI's filters."""

    def __init__(self, dry_run: bool = False, shut_down_status: bool = False) -> None:
        super().__init__("http://netbox.example.com", "0123456789abcdef0123", dry_run=dry_run)
        self.choices = {"active", "reserved", "deprecated"} | ({"shutdown"} if shut_down_status else set())
        self.db: dict[str, dict[int, dict[str, Any]]] = {}
        self.next_id = 1
        self.writes = 0

    def _table(self, path: str) -> dict[int, dict[str, Any]]:
        return self.db.setdefault(path.strip("/"), {})

    def _view(self, path: str, obj: dict[str, Any]) -> dict[str, Any]:
        o = dict(obj)
        for field, table in _FK.items():
            if field == "role" and path == "ipam/prefixes":
                table = "ipam/roles"
            if obj.get(field) is not None and path != table:
                ref = self.db[table][obj[field]]
                o[field] = {"id": ref["id"], **{k: ref[k] for k in ("name", "vid", "address") if k in ref}}
        if "status" in obj:
            o["status"] = {"value": obj["status"], "label": obj["status"].title()}
        o["tags"] = [{"id": t, "slug": self.db["extras/tags"][t]["slug"]} for t in obj.get("tags") or []]
        if path == "ipam/ip-addresses" and obj.get("assigned_object_id"):
            intf = self.db["dcim/interfaces"][obj["assigned_object_id"]]
            dev = self.db["dcim/devices"][intf["device"]]
            o["assigned_object"] = {"id": intf["id"], "name": intf["name"],
                                    "device": {"id": dev["id"], "name": dev["name"]}}
        if path == "ipam/prefixes" and obj.get("scope_id"):
            o["scope"] = {"id": obj["scope_id"], "name": self.db["dcim/sites"][obj["scope_id"]]["name"]}
        return o

    def _match(self, path: str, obj: dict[str, Any], k: str, v: Any) -> bool:
        if k == "tag":
            tags = {t["slug"]: t["id"] for t in self.db.get("extras/tags", {}).values()}
            if v not in tags:  # NetBox: "Select a valid choice"
                raise NetBoxError(f"NetBox GET {path} returned HTTP 400: tag {v} is not a valid choice")
            return tags[v] in (obj.get("tags") or [])
        if k == "device_id" and path == "ipam/ip-addresses":
            intf = self.db["dcim/interfaces"].get(obj.get("assigned_object_id") or 0)
            return bool(intf) and intf["device"] == v
        if k in ("device_id", "manufacturer_id", "site_id"):
            return bool(obj.get(k[:-3]) == v)
        if k == "vrf_id":
            return obj.get("vrf") is None if v == "null" else obj.get("vrf") == v
        if k == "within":  # strictly inside, not equal
            return ipaddress.ip_network(obj["prefix"]).subnet_of(ipaddress.ip_network(v)) and obj["prefix"] != v
        if k == "contains":
            return ipaddress.ip_address(v) in ipaddress.ip_network(obj["prefix"])
        if k == "parent":
            return ipaddress.ip_interface(obj["address"]).ip in ipaddress.ip_network(v)
        if isinstance(v, list):  # NetBox: a repeated filter matches any of the values
            if k == "status" and set(v) - self.choices:  # NetBox: "Select a valid choice"
                raise NetBoxError(f"NetBox GET {path} returned HTTP 400: status {v} is not a valid choice")
            return obj.get(k) in v
        if k == "address":  # NetBox: without a mask, matches the host whatever the mask
            if "/" in v:
                return bool(obj["address"] == v)
            return ipaddress.ip_interface(obj["address"]).ip == ipaddress.ip_address(v)
        return bool(obj.get(k) == v)

    def list(self, path: str, **params: Any) -> list[dict[str, Any]]:
        path = path.strip("/")
        params.pop("limit", None)
        newest_first = params.pop("ordering", None) == "-time"
        found = [self._view(path, o) for o in self._table(path).values()
                 if all(self._match(path, o, k, v) for k, v in params.items())]
        return found[::-1] if newest_first else found

    def status_choices(self, path: str) -> set[str]:  # NetBox: OPTIONS, with FIELD_CHOICES
        return self.choices

    def get(self, path: str) -> dict[str, Any]:
        table, obj_id = path.strip("/").rsplit("/", 1)
        return self._view(table, self._table(table)[int(obj_id)])

    def create(self, path: str, data: dict[str, Any]) -> dict[str, Any]:
        self.writes += 1
        obj = {**data, "id": self.next_id}
        self.next_id += 1
        self._table(path)[obj["id"]] = obj
        return self._view(path.strip("/"), obj)

    def update(self, path: str, obj_id: int, data: dict[str, Any]) -> dict[str, Any]:
        self.writes += 1
        self._table(path)[obj_id].update(data)
        return self._view(path.strip("/"), self._table(path)[obj_id])

    def find(self, path: str, **want: Any) -> dict[str, Any]:
        return next(o for o in self._table(path).values() if all(o.get(k) == v for k, v in want.items()))


@pytest.fixture(scope="module")
def disc():
    return collect(ReplaySession(LAB, host="fw-dc1-edge01"))


def _other_firewall(disc, name="FW-DC1-CORE01"):
    other = disc.model_copy(deep=True)
    other.config.hostname = name
    for i in other.config.interfaces:
        if i.ip:
            i.ip = str(ipaddress.ip_address(i.ip) + 1)
            i.standby_ip = None
    return other


def test_sync_creates_everything_then_changes_nothing(disc):
    nb = FakeNetBox()
    first = sync_discovery(nb, disc, "DC1")
    assert "device FW-DC1-EDGE01" in first.created
    assert "prefix 10.20.10.0/24 (dmz-web)" in first.created
    assert "IP 10.20.20.1/24 on FW-DC1-EDGE01 dmz-app" in first.created
    writes = nb.writes
    second = sync_discovery(nb, disc, "DC1")
    assert second.changes == [] and second.conflicts == [] and nb.writes == writes


def test_sync_updates_drift_and_reports_stale(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    intf = next(i for i in nb.db["dcim/interfaces"].values() if i["label"] == "dmz-web")
    intf["label"] = "old-name"
    nb.create("dcim/interfaces/", {"device": intf["device"], "name": "GigabitEthernet0/3", "label": "dmz-old",
                                   "tags": [nb.find("extras/tags", slug="gai-managed")["id"]]})
    rep = sync_discovery(nb, disc, "DC1")
    assert any(u.startswith("interface FW-DC1-EDGE01 GigabitEthernet0/2.210") for u in rep.updated)
    assert intf["label"] == "dmz-web"
    assert any("GigabitEthernet0/3" in s for s in rep.stale)
    assert "GigabitEthernet0/3" in {i["name"] for i in nb.db["dcim/interfaces"].values()}  # never deleted


def test_dry_run_writes_nothing_even_on_an_empty_netbox(disc):
    nb = FakeNetBox(dry_run=True)
    rep = sync_discovery(nb, disc, "DC1")
    assert nb.writes == 0 and "device FW-DC1-EDGE01" in rep.created
    assert "prefix 10.20.10.0/24 (dmz-web)" in rep.created


def test_dry_run_after_a_sync_reports_only_the_drift(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    nb.find("ipam/prefixes", prefix="10.20.20.0/24")["description"] = ""
    nb.dry_run, writes = True, nb.writes
    rep = sync_discovery(nb, disc, "DC1")
    assert rep.updated == ["prefix 10.20.20.0/24 (dmz-app) (description)"] and nb.writes == writes


def test_existing_objects_are_adopted_and_human_descriptions_kept(disc):
    nb = FakeNetBox()
    nb.create("ipam/prefixes/", {"prefix": "10.20.20.0/24", "status": "active", "description": "App servers"})
    rep = sync_discovery(nb, disc, "DC1")
    pfx = nb.find("ipam/prefixes", prefix="10.20.20.0/24")
    assert pfx["description"] == "App servers" and pfx["tags"] and pfx["scope_id"]
    assert any(u.startswith("prefix 10.20.20.0/24 (dmz-app) (") and "tags" in u for u in rep.updated)
    assert len([p for p in nb.db["ipam/prefixes"].values() if p["prefix"] == "10.20.20.0/24"]) == 1
    assert locate_ip(nb, "10.20.20.30").zone == "dmz-app"  # found although NetBox had it untagged


def test_wrong_mask_is_corrected_and_unassigned_address_is_attached(disc):
    nb = FakeNetBox()
    nb.create("ipam/ip-addresses/", {"address": "10.20.20.1/32", "status": "active"})
    sync_discovery(nb, disc, "DC1")
    ips = [i for i in nb.db["ipam/ip-addresses"].values() if i["address"].startswith("10.20.20.1/")]
    assert len(ips) == 1 and ips[0]["address"] == "10.20.20.1/24"
    assert ips[0]["assigned_object_type"] == "dcim.interface" and ips[0]["assigned_object_id"]


def test_address_held_by_another_device_is_a_conflict(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    ip = nb.find("ipam/ip-addresses", address="10.20.20.1/24")
    other_dev = nb.create("dcim/devices/", {"name": "rtr-01", "site": nb.find("dcim/sites", slug="dc1")["id"]})
    other_if = nb.create("dcim/interfaces/", {"device": other_dev["id"], "name": "Gi1"})
    ip["assigned_object_id"] = other_if["id"]
    rep = sync_discovery(nb, disc, "DC1", approve={"10.20.20.0/24"})
    assert rep.conflicts == ["10.20.20.1 is already assigned to rtr-01 Gi1 in NetBox; left as is"]
    assert ip["assigned_object_id"] == other_if["id"]


def test_prefix_scoped_to_another_site_is_a_conflict(disc):
    nb = FakeNetBox()
    other_site = nb.create("dcim/sites/", {"name": "DC2", "slug": "dc2"})
    nb.create("ipam/prefixes/", {"prefix": "10.20.20.0/24", "status": "active", "scope_type": "dcim.site",
                                 "scope_id": other_site["id"]})
    rep = sync_discovery(nb, disc, "DC1")
    assert any(c.startswith("10.20.20.0/24 (dmz-app) is scoped to another site") for c in rep.conflicts)
    assert nb.find("ipam/prefixes", prefix="10.20.20.0/24")["scope_id"] == other_site["id"]


def test_vlans_and_standby_addresses(disc):
    nb = FakeNetBox()
    disc = disc.model_copy(deep=True)
    web = next(i for i in disc.config.interfaces if i.nameif == "dmz-web")
    web.standby_ip = str(ipaddress.ip_address(web.ip) + 1)
    sync_discovery(nb, disc, "DC1")
    assert sync_discovery(nb, disc, "DC1").changes == []
    subifs = [i for i in disc.config.interfaces if i.nameif and i.vlan]
    assert subifs, "the demo firewall has sub-interfaces"
    for i in subifs:
        vlan = nb.find("ipam/vlans", vid=i.vlan)
        assert vlan["name"] == i.nameif
        assert nb.find("ipam/prefixes", prefix=i.network)["vlan"] == vlan["id"]
    loc = locate_ip(nb, str(ipaddress.ip_network(subifs[0].network)[5]))
    assert loc.vlan == subifs[0].vlan and f"(VLAN {subifs[0].vlan})" in loc.note
    for i in (i for i in disc.config.interfaces if i.standby_ip):
        assert nb.find("ipam/ip-addresses", address=f"{i.standby_ip}/{i.prefixlen}")["assigned_object_id"]


def test_removed_networks_are_deprecated_and_come_back(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    smaller = disc.model_copy(deep=True)
    app = next(i for i in smaller.config.interfaces if i.nameif == "dmz-app")
    app.nameif = None
    rep = sync_discovery(nb, smaller, "DC1")
    assert "IP 10.20.20.1/24 on FW-DC1-EDGE01 (no longer configured on the firewall)" in rep.deprecated
    assert "prefix 10.20.20.0/24 (no longer connected to FW-DC1-EDGE01)" in rep.deprecated
    assert nb.find("ipam/prefixes", prefix="10.20.20.0/24")["status"] == "deprecated"
    assert locate_ip(nb, "10.20.20.30").found is False
    back = sync_discovery(nb, disc, "DC1")
    assert nb.find("ipam/prefixes", prefix="10.20.20.0/24")["status"] == "active"
    assert nb.find("ipam/ip-addresses", address="10.20.20.1/24")["status"] == "active"
    assert back.deprecated == [] and locate_ip(nb, "10.20.20.30").zone == "dmz-app"


def test_empty_discovery_is_refused(disc):
    empty = disc.model_copy(deep=True)
    for i in empty.config.interfaces:
        i.nameif = None
    with pytest.raises(NetBoxError, match="no named interfaces"):
        sync_discovery(FakeNetBox(), empty, "DC1")


def test_locate_dmz_and_firewall(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    loc = locate_ip(nb, "10.20.20.30")
    assert (loc.found, loc.prefix, loc.firewall, loc.zone, loc.security_level, loc.site) == \
        (True, "10.20.20.0/24", "FW-DC1-EDGE01", "dmz-app", 60, "DC1")
    assert locate_ip(nb, "10.40.5.5").found is False


def test_locate_before_any_sync_says_what_to_do():
    loc = locate_ip(FakeNetBox(), "10.20.20.30")
    assert loc.found is False and "netbox-ipam-sync.py" in loc.note


def test_two_firewalls_on_one_segment_do_not_fight(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    other = _other_firewall(disc)
    held = sync_discovery(nb, other, "DC1")  # its DMZs are already EDGE01's: a person must approve
    assert any(h.startswith("10.20.10.0/24 (dmz-web") and "FW-DC1-EDGE01" in h for h in held.held)
    assert not any(i["address"] == "10.20.10.2/24" for i in nb.db["ipam/ip-addresses"].values())
    nets = {i.network for i in other.config.interfaces if i.network}
    sync_discovery(nb, other, "DC1", approve=nets)
    loc = locate_ip(nb, "10.20.10.50")
    assert loc.firewall == "FW-DC1-EDGE01" and loc.other_firewalls == ["FW-DC1-CORE01"]
    writes = nb.writes  # approved once: the Approved tag remembers it
    assert sync_discovery(nb, disc, "DC1").changes == [] and sync_discovery(nb, other, "DC1").changes == []
    assert nb.writes == writes and sync_discovery(nb, other, "DC1").held == []
    # EDGE01 leaves the segment: the prefix stays active and passes to CORE01.
    smaller = disc.model_copy(deep=True)
    next(i for i in smaller.config.interfaces if i.nameif == "dmz-web").nameif = None
    rep = sync_discovery(nb, smaller, "DC1")
    assert not any(d.startswith("prefix 10.20.10.0/24") for d in rep.deprecated)
    sync_discovery(nb, other, "DC1")
    pfx = nb.find("ipam/prefixes", prefix="10.20.10.0/24")
    assert pfx["status"] == "active" and "on FW-DC1-CORE01" in pfx["description"]
    assert locate_ip(nb, "10.20.10.50").firewall == "FW-DC1-CORE01"


def test_login_address_becomes_primary_ip(disc):
    nb = FakeNetBox()
    mgmt = next(i for i in disc.config.interfaces if i.nameif and i.ip)
    sync_discovery(nb, disc.model_copy(update={"host": mgmt.ip}), "DC1")
    device = nb.find("dcim/devices", name="FW-DC1-EDGE01")
    assert nb.db["ipam/ip-addresses"][device["primary_ip4"]]["address"] == f"{mgmt.ip}/{mgmt.prefixlen}"


def _lab(disc):
    """The demo firewall as GAI would see it live: logged in on management, a P2P link with ARP."""
    from gai.asa.parse import ArpEntry, AsaInterface
    lab = disc.model_copy(deep=True, update={"host": "192.168.255.10"})
    lab.config.interfaces.append(AsaInterface(name="GigabitEthernet0/3", nameif="core-link", security_level=0,
                                              ip="10.99.0.1", prefixlen=30))
    lab.arp = [ArpEntry(interface="core-link", ip="10.99.0.2", mac="0050.5600.0001"),
               ArpEntry(interface="dmz-app", ip="10.20.20.30", mac="0050.5600.0002")]
    return lab


def _switch(nb, name, ifname, address):
    """Another device in NetBox holding an address on one of its interfaces."""
    site = next(iter(nb.db.get("dcim/sites", {}).values()), None) or nb.create("dcim/sites/", {"name": "DC1",
                                                                                               "slug": "dc1"})
    dev = nb.create("dcim/devices/", {"name": name, "site": site["id"]})
    intf = nb.create("dcim/interfaces/", {"device": dev["id"], "name": ifname})
    nb.create("ipam/ip-addresses/", {"address": address, "status": "active",
                                     "assigned_object_type": "dcim.interface", "assigned_object_id": intf["id"]})


def test_classification_from_what_the_firewall_reports(disc):
    from gai.ipam_sync.classify import classify
    lab = _lab(disc)
    seg = {i.nameif: classify(lab, i) for i in lab.config.interfaces if i.nameif}
    assert (seg["management"].kind, seg["management"].strong) == ("management", True)  # name + login address
    assert (seg["core-link"].kind, seg["core-link"].strong) == ("transit", True)
    assert seg["core-link"].neighbors == ["10.99.0.2"]
    assert (seg["outside"].kind, seg["outside"].strong) == ("transit", False)  # default route: an uplink
    assert seg["dmz-app"].kind == "dmz" and seg["dmz-web"].kind == "dmz"


def test_dmz_used_by_another_device_waits_for_approval(disc):
    nb = FakeNetBox()
    _switch(nb, "dmz-sw01", "Vlan220", "10.20.20.5/24")
    rep = sync_discovery(nb, _lab(disc), "DC1")
    assert len(rep.held) == 1 and rep.held[0].startswith("10.20.20.0/24 (dmz-app, Server segment")
    assert "dmz-sw01 Vlan220 (10.20.20.5)" in rep.held[0] and "--approve-shared 10.20.20.0/24" in rep.held[0]
    review = nb.find("ipam/prefixes", prefix="10.20.20.0/24")  # only a prefix to approve on
    assert review["tags"] == [nb.find("extras/tags", slug="gai-needs-review")["id"]]
    assert review["description"] == ""
    assert locate_ip(nb, "10.20.20.30").found is False  # not GAI's yet: no FCR is placed on it
    assert not any(i["name"] == "GigabitEthernet0/2.220" for i in nb.db["dcim/interfaces"].values()
                   if i.get("label"))  # nothing written for that segment
    assert "prefix 10.20.10.0/24 (dmz-web)" in rep.created  # the others go ahead

    approved = sync_discovery(nb, _lab(disc), "DC1", approve={"10.20.20.0/24"})
    assert approved.held == [] and any(x.startswith("10.20.20.0/24 (dmz-app): approved") for x in approved.shared)
    pfx = nb.find("ipam/prefixes", prefix="10.20.20.0/24")
    assert nb.find("extras/tags", slug="approved")["id"] in pfx["tags"]
    assert nb.find("extras/tags", slug="gai-needs-review")["id"] not in pfx["tags"]
    assert sync_discovery(nb, _lab(disc), "DC1").held == []  # the approval is remembered in NetBox


def test_management_and_p2p_networks_are_shared_without_asking(disc):
    nb = FakeNetBox()
    _switch(nb, "core-sw01", "Vlan100", "192.168.255.2/24")
    _switch(nb, "core-sw01", "Gi1/0/48", "10.99.0.2/30")
    rep = sync_discovery(nb, _lab(disc), "DC1")
    assert rep.held == []
    assert any(x.startswith("192.168.255.0/24 (management): Management (strong") for x in rep.shared)
    assert any(x.startswith("10.99.0.0/30 (core-link): Transit / uplink (strong") for x in rep.shared)
    approved = nb.find("extras/tags", slug="approved")["id"]
    for net in ("192.168.255.0/24", "10.99.0.0/30"):  # shared by design: nobody approved them
        assert approved not in nb.find("ipam/prefixes", prefix=net)["tags"]
    roles = {r["slug"]: r["id"] for r in nb.db["ipam/roles"].values()}
    assert nb.find("ipam/prefixes", prefix="10.99.0.0/30")["role"] == roles["transit-uplink"]
    assert nb.find("ipam/prefixes", prefix="10.20.10.0/24")["role"] == roles["server-segment"]
    assert "GAI: Transit / uplink (strong" in nb.find("ipam/prefixes", prefix="10.99.0.0/30")["comments"]


def test_other_end_of_a_p2p_link_is_recorded(disc):
    nb = FakeNetBox()
    sync_discovery(nb, _lab(disc), "DC1")
    peer = nb.find("ipam/ip-addresses", address="10.99.0.2/30")
    assert peer["description"].startswith("Other end of core-link on FW-DC1-EDGE01")
    assert not peer.get("assigned_object_id")
    assert sync_discovery(nb, _lab(disc), "DC1").changes == []


def test_one_interface_at_a_time(disc):
    nb = FakeNetBox()
    rep = sync_discovery(nb, _lab(disc), "DC1", only={"DMZ-WEB"})
    assert {p["prefix"] for p in nb.db["ipam/prefixes"].values()} == {"10.20.10.0/24"}
    assert [s.split(":")[0] for s in rep.segments] == ["dmz-web 10.20.10.0/24"]
    sync_discovery(nb, _lab(disc), "DC1")
    rep = sync_discovery(nb, _lab(disc), "DC1", only={"dmz-web"})
    assert rep.deprecated == [] and rep.stale == []  # the other segments are not touched
    with pytest.raises(NetBoxError, match="no interface named dmz-nope"):
        sync_discovery(nb, _lab(disc), "DC1", only={"dmz-nope"})


def test_held_segment_is_not_marked_stale(disc):
    nb = FakeNetBox()
    sync_discovery(nb, _lab(disc), "DC1")
    _switch(nb, "dmz-sw01", "Vlan210", "10.20.10.5/24")
    nb.find("ipam/prefixes", prefix="10.20.10.0/24")["description"] = "web servers"  # a person took it over
    nb.find("ipam/prefixes", prefix="10.20.10.0/24")["tags"] = []
    rep = sync_discovery(nb, _lab(disc), "DC1")
    assert rep.held and rep.deprecated == []


def test_location_notes_name_the_address_and_a_shut_interface(disc):
    nb = FakeNetBox()
    lab = disc.model_copy(deep=True)
    next(i for i in lab.config.interfaces if i.nameif == "dmz-app").shutdown = True
    sync_discovery(nb, lab, "DC1")
    assert locate_ip(nb, "10.40.5.5").note.startswith("10.40.5.5 is not on a network")
    assert "(GigabitEthernet0/2.220) is shut down" in locate_ip(nb, "10.20.20.30").note


def _with(disc, which, **change):
    """A copy of the firewall with one interface changed (``nameif=None`` removes it)."""
    out = disc.model_copy(deep=True)
    intf = next(i for i in out.config.interfaces if i.nameif == which)
    for k, v in change.items():
        setattr(intf, k, v)
    return out


def test_shut_down_segment_is_reserved_and_comes_back(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    rep = sync_discovery(nb, _with(disc, "dmz-app", shutdown=True), "DC1")
    intf = nb.find("dcim/interfaces", name="GigabitEthernet0/2.220")
    assert intf["enabled"] is False
    assert nb.find("ipam/ip-addresses", address="10.20.20.1/24")["status"] == "reserved"
    assert nb.find("ipam/prefixes", prefix="10.20.20.0/24")["status"] == "reserved"
    assert "Shut down on FW-DC1-EDGE01" in nb.find("ipam/prefixes", prefix="10.20.20.0/24")["comments"]
    assert nb.find("ipam/vlans", vid=220)["status"] == "reserved"
    assert nb.find("ipam/prefixes", prefix="10.20.10.0/24")["status"] == "active"  # the others stay up
    assert rep.deprecated == [] and rep.held == [] and rep.conflicts == []
    loc = locate_ip(nb, "10.20.20.30")  # FCRs for it still go to its firewall, which says it is shut
    assert loc.firewall == "FW-DC1-EDGE01" and "is shut down" in loc.note
    writes = nb.writes
    assert sync_discovery(nb, _with(disc, "dmz-app", shutdown=True), "DC1").changes == []
    assert nb.writes == writes
    sync_discovery(nb, disc, "DC1")  # no shutdown
    assert intf["enabled"] is True
    for path, key in (("ipam/ip-addresses", {"address": "10.20.20.1/24"}),
                      ("ipam/prefixes", {"prefix": "10.20.20.0/24"}), ("ipam/vlans", {"vid": 220})):
        assert nb.find(path, **key)["status"] == "active"


def test_shut_physical_interface_takes_its_sub_interfaces_down(disc):
    nb = FakeNetBox()
    down = disc.model_copy(deep=True)
    next(i for i in down.config.interfaces if i.name == "GigabitEthernet0/2").shutdown = True
    sync_discovery(nb, down, "DC1")
    for net in ("10.20.10.0/24", "10.20.20.0/24"):
        assert nb.find("ipam/prefixes", prefix=net)["status"] == "reserved"
    assert nb.find("dcim/interfaces", name="GigabitEthernet0/2.210")["enabled"] is False
    assert nb.find("ipam/prefixes", prefix="10.10.0.0/24")["status"] == "active"


def test_dmz_removed_from_one_firewall_and_added_to_another_moves(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    other = _with(_other_firewall(disc), "dmz-app", ip="10.20.20.1")  # same gateway address
    for i in other.config.interfaces:
        if i.nameif != "dmz-app":
            i.nameif = None
    sync_discovery(nb, _with(disc, "dmz-app", nameif=None), "DC1")  # removed from EDGE01 first
    rep = sync_discovery(nb, other, "DC1")
    assert rep.held == [] and rep.conflicts == []
    pfx = nb.find("ipam/prefixes", prefix="10.20.20.0/24")
    assert pfx["status"] == "active" and "on FW-DC1-CORE01" in pfx["description"]
    assert any("moved from FW-DC1-EDGE01" in u for u in rep.updated)
    assert len([i for i in nb.db["ipam/ip-addresses"].values() if i["address"] == "10.20.20.1/24"]) == 1
    loc = locate_ip(nb, "10.20.20.30")
    assert (loc.firewall, loc.zone) == ("FW-DC1-CORE01", "dmz-app")
    assert nb.find("ipam/vlans", vid=220)["status"] == "active"
    writes = nb.writes  # both firewalls synced again: nothing flips back
    sync_discovery(nb, _with(disc, "dmz-app", nameif=None), "DC1")
    sync_discovery(nb, other, "DC1")
    assert nb.writes == writes and locate_ip(nb, "10.20.20.30").firewall == "FW-DC1-CORE01"


def test_dmz_shut_on_one_firewall_and_up_on_another_moves(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    other = _other_firewall(disc)
    for i in other.config.interfaces:
        if i.nameif != "dmz-app":
            i.nameif = None
    old = _with(disc, "dmz-app", shutdown=True)
    sync_discovery(nb, old, "DC1")  # cut-over: shut on EDGE01 ...
    rep = sync_discovery(nb, other, "DC1")  # ... and up on CORE01: no approval needed
    assert rep.held == []
    assert nb.find("ipam/prefixes", prefix="10.20.20.0/24")["status"] == "active"
    again = sync_discovery(nb, old, "DC1")  # EDGE01 still has it shut: it leaves it to CORE01
    assert again.held == [] and again.conflicts == []
    assert any("shut down on FW-DC1-EDGE01 and in use by FW-DC1-CORE01" in x for x in again.segments)
    assert "on FW-DC1-CORE01" in nb.find("ipam/prefixes", prefix="10.20.20.0/24")["description"]
    assert nb.find("ipam/ip-addresses", address="10.20.20.1/24")["status"] == "reserved"
    loc = locate_ip(nb, "10.20.20.30")
    assert loc.firewall == "FW-DC1-CORE01" and loc.other_firewalls == ["FW-DC1-EDGE01"]
    writes = nb.writes
    sync_discovery(nb, other, "DC1")
    sync_discovery(nb, old, "DC1")
    assert nb.writes == writes


def test_dmz_moved_to_a_firewall_at_another_site_is_rescoped(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    sync_discovery(nb, _with(disc, "dmz-app", nameif=None), "DC1")
    other = _other_firewall(disc, "FW-DC2-EDGE01")
    for i in other.config.interfaces:
        if i.nameif != "dmz-app":
            i.nameif = None
    rep = sync_discovery(nb, other, "DC2")
    assert rep.conflicts == []
    pfx = nb.find("ipam/prefixes", prefix="10.20.20.0/24")
    assert pfx["scope_id"] == nb.find("dcim/sites", slug="dc2")["id"] and pfx["status"] == "active"
    assert locate_ip(nb, "10.20.20.30").site == "DC2"


def test_dmz_up_on_two_firewalls_still_waits_for_a_person(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    other = _other_firewall(disc)
    assert any(h.startswith("10.20.20.0/24") for h in sync_discovery(nb, other, "DC1").held)


def test_dmz_moved_from_a_core_switch_after_its_address_is_deprecated(disc):
    nb = FakeNetBox()
    _switch(nb, "core-sw01", "Vlan220", "10.20.20.1/24")  # the switch had the gateway address
    assert sync_discovery(nb, _lab(disc), "DC1").held  # NetBox still says the switch has it
    sw_ip = nb.find("ipam/ip-addresses", address="10.20.20.1/24")
    sw_ip["status"] = "deprecated"  # a person records the cut-over in NetBox
    rep = sync_discovery(nb, _lab(disc), "DC1")
    assert rep.held == [] and nb.find("ipam/prefixes", prefix="10.20.20.0/24")["status"] == "active"
    assert any(c.startswith("10.20.20.1 is already assigned to core-sw01") for c in rep.conflicts)
    sw_ip["assigned_object_id"] = None  # unassigned from the switch: GAI attaches it to the firewall
    sync_discovery(nb, _lab(disc), "DC1")
    assert locate_ip(nb, "10.20.20.30").firewall == "FW-DC1-EDGE01"


def test_dmz_shut_on_two_firewalls_does_not_flip_between_them(disc):
    nb = FakeNetBox()
    a = _with(disc, "dmz-app", shutdown=True)
    b = _with(_other_firewall(disc), "dmz-app", shutdown=True)
    sync_discovery(nb, a, "DC1")
    sync_discovery(nb, b, "DC1")
    writes = nb.writes
    sync_discovery(nb, a, "DC1")
    sync_discovery(nb, b, "DC1")
    assert nb.writes == writes
    assert "on FW-DC1-EDGE01" in nb.find("ipam/prefixes", prefix="10.20.20.0/24")["description"]


def test_network_of_a_firewall_no_longer_in_netbox_is_taken_over(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    renamed = disc.model_copy(deep=True)
    renamed.config.hostname = "FW-DC1-EDGE02"
    old = nb.find("dcim/devices", name="FW-DC1-EDGE01")
    for ip in list(nb.db["ipam/ip-addresses"].values()):  # a person deleted the old device
        nb.db["ipam/ip-addresses"].pop(ip["id"])
    nb.db["dcim/devices"].pop(old["id"])
    rep = sync_discovery(nb, renamed, "DC1")
    assert rep.held == []
    assert "on FW-DC1-EDGE02" in nb.find("ipam/prefixes", prefix="10.20.20.0/24")["description"]
    assert any("moved from FW-DC1-EDGE01, no longer in NetBox" in u for u in rep.updated)
    assert sync_discovery(nb, renamed, "DC1").changes == []


def _tag(nb, slug):
    return nb.find("extras/tags", slug=slug)["id"]


def _journal(nb, prefix):
    pfx = nb.find("ipam/prefixes", prefix=prefix)
    return [j for j in nb.db.get("extras/journal-entries", {}).values()
            if j["assigned_object_type"] == "ipam.prefix" and j["assigned_object_id"] == pfx["id"]]


def test_held_network_is_approved_in_the_netbox_web_page(disc):
    nb = FakeNetBox()
    _switch(nb, "dmz-sw01", "Vlan220", "10.20.20.5/24")
    sync_discovery(nb, _lab(disc), "DC1")
    (entry,) = _journal(nb, "10.20.20.0/24")
    assert entry["kind"] == "warning" and entry["comments"].startswith("GAI (FW-DC1-EDGE01): dmz-app")
    assert "dmz-sw01 Vlan220" in entry["comments"] and "add the tag Approved" in entry["comments"]
    writes = nb.writes
    again = sync_discovery(nb, _lab(disc), "DC1")
    assert again.held and nb.writes == writes  # still waiting: nothing new written, no journal spam
    pfx = nb.find("ipam/prefixes", prefix="10.20.20.0/24")
    pfx["tags"] = [*pfx["tags"], _tag(nb, "approved")]  # a person adds the tag in the web page
    nb.create("core/object-changes/", {"changed_object_type": "ipam.prefix", "changed_object_id": pfx["id"],
                                       "user_name": "alice", "prechange_data": {"tags": ["gai-needs-review"]},
                                       "postchange_data": {"tags": ["Approved", "gai-needs-review"]}})
    rep = sync_discovery(nb, _lab(disc), "DC1")
    assert rep.held == [] and any("approved in NetBox (tag Approved)" in x for x in rep.shared)
    assert _tag(nb, "gai-needs-review") not in pfx["tags"] and _tag(nb, "gai-managed") in pfx["tags"]
    assert "dmz-app on FW-DC1-EDGE01" in pfx["description"]
    assert _journal(nb, "10.20.20.0/24")[-1]["comments"] == \
        "GAI (FW-DC1-EDGE01): approved by alice in NetBox; synced"
    assert locate_ip(nb, "10.20.20.30").zone == "dmz-app"
    writes = nb.writes
    assert sync_discovery(nb, _lab(disc), "DC1").changes == [] and nb.writes == writes


def test_held_network_with_a_prefix_a_person_wrote_keeps_it(disc):
    nb = FakeNetBox()
    nb.create("ipam/prefixes/", {"prefix": "10.20.20.0/24", "status": "active", "description": "App servers"})
    _switch(nb, "dmz-sw01", "Vlan220", "10.20.20.5/24")
    sync_discovery(nb, _lab(disc), "DC1")
    pfx = nb.find("ipam/prefixes", prefix="10.20.20.0/24")
    assert pfx["description"] == "App servers" and pfx["tags"] == [_tag(nb, "gai-needs-review")]
    assert len([p for p in nb.db["ipam/prefixes"].values() if p["prefix"] == "10.20.20.0/24"]) == 1


def test_review_clears_by_itself_when_the_other_use_goes(disc):
    nb = FakeNetBox()
    _switch(nb, "dmz-sw01", "Vlan220", "10.20.20.5/24")
    sync_discovery(nb, _lab(disc), "DC1")
    nb.find("ipam/ip-addresses", address="10.20.20.5/24")["status"] = "deprecated"  # moved off the switch
    rep = sync_discovery(nb, _lab(disc), "DC1")
    pfx = nb.find("ipam/prefixes", prefix="10.20.20.0/24")
    assert rep.held == [] and _tag(nb, "gai-needs-review") not in pfx["tags"]
    assert _tag(nb, "approved") not in pfx["tags"]  # nobody approved anything
    assert "no longer waiting" in _journal(nb, "10.20.20.0/24")[-1]["comments"]


def test_review_asked_by_one_firewall_is_not_cleared_by_another(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    other = _other_firewall(disc)
    sync_discovery(nb, other, "DC1")  # CORE01 waits on EDGE01's networks
    review = _tag(nb, "gai-needs-review")
    assert review in nb.find("ipam/prefixes", prefix="10.20.20.0/24")["tags"]
    writes = nb.writes
    sync_discovery(nb, disc, "DC1")  # EDGE01's sync leaves CORE01's question alone
    sync_discovery(nb, other, "DC1")
    assert review in nb.find("ipam/prefixes", prefix="10.20.20.0/24")["tags"] and nb.writes == writes


def test_old_gai_shared_tag_counts_as_approved_and_is_replaced(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    legacy = nb.create("extras/tags/", {"name": "gai-shared", "slug": "gai-shared"})
    pfx = nb.find("ipam/prefixes", prefix="10.20.20.0/24")
    pfx["tags"] = [*pfx["tags"], legacy["id"]]
    rep = sync_discovery(nb, _other_firewall(disc), "DC1")
    assert not any(h.startswith("10.20.20.0/24") for h in rep.held)
    assert legacy["id"] not in pfx["tags"] and _tag(nb, "approved") in pfx["tags"]


def test_stale_interface_is_flagged_for_review_and_cleared_when_back(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    gone = _with(disc, "dmz-app", nameif=None)
    sync_discovery(nb, gone, "DC1")
    intf = nb.find("dcim/interfaces", name="GigabitEthernet0/2.220")
    assert _tag(nb, "gai-needs-review") in intf["tags"]
    entries = [j for j in nb.db["extras/journal-entries"].values() if j["assigned_object_type"] == "dcim.interface"]
    assert len(entries) == 1 and "delete this interface" in entries[0]["comments"]
    sync_discovery(nb, gone, "DC1")
    assert len([j for j in nb.db["extras/journal-entries"].values()
                if j["assigned_object_type"] == "dcim.interface"]) == 1
    sync_discovery(nb, disc, "DC1")
    assert _tag(nb, "gai-needs-review") not in intf["tags"]


def test_shut_down_status_when_netbox_has_it(disc):
    nb = FakeNetBox(shut_down_status=True)
    sync_discovery(nb, disc, "DC1")
    sync_discovery(nb, _with(disc, "dmz-app", shutdown=True), "DC1")
    for path, key in (("ipam/ip-addresses", {"address": "10.20.20.1/24"}),
                      ("ipam/prefixes", {"prefix": "10.20.20.0/24"}), ("ipam/vlans", {"vid": 220})):
        assert nb.find(path, **key)["status"] == "shutdown"
    loc = locate_ip(nb, "10.20.20.30")
    assert loc.firewall == "FW-DC1-EDGE01" and "is shut down" in loc.note
    sync_discovery(nb, disc, "DC1")
    assert nb.find("ipam/prefixes", prefix="10.20.20.0/24")["status"] == "active"


def test_reserved_written_before_the_status_existed_becomes_shut_down(disc):
    nb = FakeNetBox()
    sync_discovery(nb, _with(disc, "dmz-app", shutdown=True), "DC1")
    assert nb.find("ipam/prefixes", prefix="10.20.20.0/24")["status"] == "reserved"
    nb.choices.add("shutdown")  # deploy/netbox/gai_choices.py loaded, NetBox restarted
    rep = sync_discovery(nb, _with(disc, "dmz-app", shutdown=True), "DC1")
    assert nb.find("ipam/prefixes", prefix="10.20.20.0/24")["status"] == "shutdown"
    assert nb.find("ipam/ip-addresses", address="10.20.20.1/24")["status"] == "shutdown"
    assert rep.deprecated == [] and rep.held == []


def test_dmz_shut_with_the_new_status_still_moves(disc):
    nb = FakeNetBox(shut_down_status=True)
    sync_discovery(nb, disc, "DC1")
    other = _other_firewall(disc)
    for i in other.config.interfaces:
        if i.nameif != "dmz-app":
            i.nameif = None
    sync_discovery(nb, _with(disc, "dmz-app", shutdown=True), "DC1")
    assert sync_discovery(nb, other, "DC1").held == []
    assert locate_ip(nb, "10.20.20.30").firewall == "FW-DC1-CORE01"
