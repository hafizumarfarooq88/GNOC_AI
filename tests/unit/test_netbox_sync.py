"""NetBox sync and IP location against an in-memory NetBox."""
import ipaddress
from pathlib import Path
from typing import Any

import pytest

from gai.asa.discovery import collect
from gai.asa.session import ReplaySession
from gai.ipam_sync.netbox import NetBox, locate_ip, sync_discovery

LAB = Path(__file__).resolve().parents[1] / "fixtures" / "asa" / "demo"


class FakeNetBox(NetBox):
    """Just enough of NetBox's REST API: create, patch, get and the filters GAI uses."""

    def __init__(self, dry_run: bool = False) -> None:
        super().__init__("http://netbox.example.com", "0123456789abcdef0123", dry_run=dry_run)
        self.db: dict[str, dict[int, dict[str, Any]]] = {}
        self.next_id = 1
        self.writes = 0

    def _table(self, path: str) -> dict[int, dict[str, Any]]:
        return self.db.setdefault(path.strip("/"), {})

    def _view(self, path: str, obj: dict[str, Any]) -> dict[str, Any]:
        o = dict(obj)
        if path == "dcim/interfaces":
            dev = self.db["dcim/devices"][obj["device"]]
            o["device"] = {"id": dev["id"], "name": dev["name"]}
        if path == "dcim/devices":
            o["site"] = {"id": obj["site"], "name": self.db["dcim/sites"][obj["site"]]["name"]}
        if path == "ipam/ip-addresses" and obj.get("assigned_object_id"):
            intf = self.db["dcim/interfaces"][obj["assigned_object_id"]]
            dev = self.db["dcim/devices"][intf["device"]]
            o["assigned_object"] = {"id": intf["id"], "device": {"name": dev["name"]}, "display": intf["name"]}
        if path == "ipam/prefixes" and obj.get("scope_id"):
            o["scope"] = {"name": self.db["dcim/sites"][obj["scope_id"]]["name"]}
        return o

    def list(self, path: str, **params: Any) -> list[dict[str, Any]]:
        path = path.strip("/")
        out = []
        for obj in self._table(path).values():
            ok = True
            for k, v in params.items():
                if k in ("limit", "tag"):
                    continue
                if k == "device_id":
                    ok &= obj.get("device") == v
                elif k == "manufacturer_id":
                    ok &= obj.get("manufacturer") == v
                elif k == "contains":
                    ok &= ipaddress.ip_address(v) in ipaddress.ip_network(obj["prefix"])
                elif k == "parent":
                    ok &= ipaddress.ip_interface(obj["address"]).ip in ipaddress.ip_network(v)
                else:
                    ok &= obj.get(k) == v
            if ok:
                out.append(self._view(path, obj))
        return out

    def get(self, path: str) -> dict[str, Any]:
        table, obj_id = path.strip("/").rsplit("/", 1)
        return self._view(table, self._table(table)[int(obj_id)])

    def create(self, path: str, data: dict[str, Any]) -> dict[str, Any]:
        self.writes += 1
        obj = {**data, "id": self.next_id}
        self.next_id += 1
        self._table(path)[obj["id"]] = obj
        return obj

    def update(self, path: str, obj_id: int, data: dict[str, Any]) -> dict[str, Any]:
        self.writes += 1
        self._table(path)[obj_id].update(data)
        return self._table(path)[obj_id]


@pytest.fixture(scope="module")
def disc():
    return collect(ReplaySession(LAB, host="fw-dc1-edge01"))


def test_sync_creates_everything_then_changes_nothing(disc):
    nb = FakeNetBox()
    first = sync_discovery(nb, disc, "DC1")
    assert "device FW-DC1-EDGE01" in first.created
    assert "prefix 10.20.10.0/24 (dmz-web)" in first.created
    assert "IP 10.20.20.1/24 on FW-DC1-EDGE01 dmz-app" in first.created
    writes = nb.writes
    second = sync_discovery(nb, disc, "DC1")
    assert second.changes == [] and nb.writes == writes


def test_sync_updates_drift_and_reports_stale(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    intf = next(i for i in nb.db["dcim/interfaces"].values() if i["label"] == "dmz-web")
    intf["label"] = "old-name"
    dev_id = intf["device"]
    nb.create("dcim/interfaces/", {"device": dev_id, "name": "GigabitEthernet0/3", "label": "dmz-old"})
    rep = sync_discovery(nb, disc, "DC1")
    assert any(u.startswith("interface FW-DC1-EDGE01 GigabitEthernet0/2.210") for u in rep.updated)
    assert intf["label"] == "dmz-web"
    assert any("GigabitEthernet0/3" in s for s in rep.stale)
    assert "GigabitEthernet0/3" in {i["name"] for i in nb.db["dcim/interfaces"].values()}  # never deleted


def test_dry_run_writes_nothing(disc):
    nb = FakeNetBox(dry_run=True)
    rep = sync_discovery(nb, disc, "DC1")
    assert nb.writes == 0 and "device FW-DC1-EDGE01" in rep.created


def test_locate_dmz_and_firewall(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    loc = locate_ip(nb, "10.20.20.30")
    assert (loc.found, loc.prefix, loc.firewall, loc.zone, loc.security_level, loc.site) == \
        (True, "10.20.20.0/24", "FW-DC1-EDGE01", "dmz-app", 60, "DC1")
    assert locate_ip(nb, "10.40.5.5").found is False


def test_locate_with_two_firewalls_on_one_segment(disc):
    nb = FakeNetBox()
    sync_discovery(nb, disc, "DC1")
    other = disc.model_copy(deep=True)
    other.config.hostname = "FW-DC1-CORE01"
    for i in other.config.interfaces:
        if i.ip:
            i.ip = str(ipaddress.ip_address(i.ip) + 1)
    sync_discovery(nb, other, "DC1")
    loc = locate_ip(nb, "10.20.10.50")
    assert loc.firewall == "FW-DC1-EDGE01" and loc.other_firewalls == ["FW-DC1-CORE01"]
