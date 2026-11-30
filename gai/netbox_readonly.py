"""Read-only HTTP client for NetBox REST API reads (shared safely by Portal API and ipam_sync)."""
from __future__ import annotations

import builtins
from typing import Any

import requests

from gai.logging import register_secret


class NetBoxError(Exception):
    """Raised on NetBox API transport, auth, or HTTP errors."""


class ReadOnlyNetBoxClient:
    """Strictly read-only (HTTP GET / OPTIONS) NetBox REST client.

    Contains no write methods and does not import ``gai.secrets``, so the Portal API can query
    device interfaces and IP prefixes without touching credentials infrastructure.
    """

    def __init__(
        self,
        url: str,
        token: str,
        *,
        verify: bool | str = True,
        timeout: int = 10,
    ) -> None:
        self.url = url.rstrip("/")
        self.verify = verify
        self.timeout = timeout
        if token:
            register_secret(token)
        self.session = requests.Session()
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if token:
            scheme = "Bearer" if token.startswith("nbt_") else "Token"
            headers["Authorization"] = f"{scheme} {token}"
        self.session.headers.update(headers)

    def _get_req(self, method: str, path: str, **kw: Any) -> Any:
        if method not in ("GET", "OPTIONS"):
            raise NetBoxError(f"ReadOnlyNetBoxClient forbids HTTP method {method}")
        url = path if path.startswith("http") else f"{self.url}/api/{path.lstrip('/')}"
        try:
            resp = self.session.request(method, url, verify=self.verify, timeout=self.timeout, **kw)
        except requests.RequestException as exc:
            raise NetBoxError(f"NetBox not reachable at {self.url}: {type(exc).__name__}") from exc
        if resp.status_code in (401, 403):
            raise NetBoxError(f"NetBox refused the API token (HTTP {resp.status_code}).")
        if not resp.ok:
            raise NetBoxError(f"NetBox {method} {path} returned HTTP {resp.status_code}: {resp.text[:300]}")
        return resp.json() if resp.content else None

    def list(self, path: str, **params: Any) -> list[dict[str, Any]]:
        """Return all paginated results from a NetBox GET list endpoint."""
        out: list[dict[str, Any]] = []
        params.setdefault("limit", 500)
        data = self._get_req("GET", path, params=params)
        while True:
            out += data["results"]
            if not data.get("next"):
                return out
            data = self._get_req("GET", data["next"])

    def first(self, path: str, **params: Any) -> dict[str, Any] | None:
        """Return the first matching NetBox object or None."""
        found = self.list(path, **params)
        return found[0] if found else None

    def get(self, path: str) -> dict[str, Any]:
        """Fetch one NetBox object JSON by relative API path."""
        result: dict[str, Any] = self._get_req("GET", path)
        return result

    def status(self) -> dict[str, Any]:
        """Return NetBox /api/status/ payload."""
        return self.get("status/")

    def get_device_interfaces_and_prefixes(
        self, netbox_device_id: int
    ) -> tuple[builtins.list[dict[str, Any]], builtins.list[dict[str, Any]]]:
        """Read interfaces and connected IP prefixes for one NetBox device ID (read-only)."""
        raw_ifaces = self.list("dcim/interfaces/", device_id=netbox_device_id)
        interfaces: list[dict[str, Any]] = [
            {
                "id": iface.get("id"),
                "name": iface.get("name"),
                "enabled": iface.get("enabled"),
                "description": iface.get("description") or "",
                "type": (
                    (iface.get("type") or {}).get("value")
                    if isinstance(iface.get("type"), dict)
                    else None
                ),
            }
            for iface in raw_ifaces
        ]
        # Read prefixes matching this device's site or GAI interface descriptions when present.
        device_obj = self.get(f"dcim/devices/{netbox_device_id}/")
        site_id = (
            (device_obj.get("site") or {}).get("id")
            if isinstance(device_obj.get("site"), dict)
            else None
        )
        raw_prefixes = self.list("ipam/prefixes/", site_id=site_id) if site_id else []
        prefixes: list[dict[str, Any]] = [
            {
                "id": p.get("id"),
                "prefix": p.get("prefix"),
                "status": (p.get("status") or {}).get("value") if isinstance(p.get("status"), dict) else None,
                "description": p.get("description") or "",
                "vlan": (p.get("vlan") or {}).get("vid") if isinstance(p.get("vlan"), dict) else None,
            }
            for p in raw_prefixes
        ]
        return interfaces, prefixes

    def get_device_sites(self) -> builtins.dict[str, str]:
        """Return ``{device_name: site_name}`` from NetBox DCIM devices (read-only)."""
        sites: builtins.dict[str, str] = {}
        for dev in self.list("dcim/devices/"):
            name = dev.get("name")
            site_obj = dev.get("site")
            site_name = site_obj.get("name") if isinstance(site_obj, dict) else None
            if isinstance(name, str) and name and isinstance(site_name, str) and site_name:
                sites[name] = site_name
        return sites
