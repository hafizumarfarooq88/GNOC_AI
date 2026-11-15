"""The devices GAI logs in to: where each one is, what it runs and which credentials it uses.

The inventory is a TOML file kept outside git (it holds real management addresses), by default
``~/.config/gai/devices.toml`` or the file named by ``GAI_DEVICES``. One ``[[device]]`` block per
device; ``deploy/devices.example.toml`` shows the format. Adding a device is adding a block: the
next NetBox sync logs in to it, and FCRs whose addresses NetBox places on it are run there.

``output/inventory/devices.json`` (written by ``netbox-devices-sync.py``) records the name each
device reported (its hostname), which is how a device NetBox names is matched to its login.
"""
from __future__ import annotations

import json
import os
import tomllib
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError

DEFAULT_PATH = Path("~/.config/gai/devices.toml")
STATE = Path("output/inventory/devices.json")

# Platforms GAI has FCR scripts for. Others can be listed (NetBox may place an FCR on them) and
# are reported for an engineer.
SUPPORTED = {"cisco-asa"}
PLATFORMS = {"cisco-asa": "Cisco ASA", "cisco-ftd": "Cisco FTD (FMC)",
             "cisco-ios": "Cisco IOS / IOS-XE router", "cisco-nxos": "Cisco Nexus (NX-OS)"}


class InventoryError(Exception):
    pass


class Device(BaseModel):
    host: str  # management address or DNS name
    platform: str = "cisco-asa"
    site: str  # NetBox site (data centre), e.g. "Ashburn DC"
    cred_ref: str  # credential reference of the SSH user (GAI_CRED_<REF>_USERNAME / _PASSWORD)
    enable_ref: str | None = None
    port: int = 22
    replay: str | None = None  # recorded outputs instead of SSH (tests and offline demos)
    name: str | None = None  # the hostname it reports; filled from the sync state when known

    @property
    def supported(self) -> bool:
        return self.platform in SUPPORTED

    def login_args(self) -> list[str]:
        """Connection options for the ASA scripts."""
        args = ["--host", self.host, "--port", str(self.port)]
        if self.replay:
            return [*args, "--replay", self.replay]
        args += ["--cred-ref", self.cred_ref]
        return [*args, "--enable-ref", self.enable_ref] if self.enable_ref else args


class Inventory(BaseModel):
    devices: list[Device] = Field(default_factory=list)
    netbox_url: str | None = None
    token_ref: str = "netbox"  # noqa: S105 - the name of a credential, not a secret

    def by_name(self, name: str) -> Device | None:
        low = name.lower()
        return next((d for d in self.devices if (d.name or "").lower() == low or d.host.lower() == low), None)


def path(given: str | None = None) -> Path:
    return Path(given or os.environ.get("GAI_DEVICES") or DEFAULT_PATH).expanduser()


def load(given: str | None = None, state: Path = STATE) -> Inventory:
    """The inventory, with each device's reported name from the last sync."""
    p = path(given)
    if not p.exists():
        raise InventoryError(f"{p} does not exist: copy deploy/devices.example.toml there and list your "
                             "devices")
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise InventoryError(f"{p} is not valid TOML: {exc}") from None
    netbox = data.get("netbox") or {}
    try:
        inv = Inventory(devices=[Device.model_validate(d) for d in data.get("device") or []],
                        netbox_url=netbox.get("url"), token_ref=netbox.get("token_ref", "netbox"))
    except ValidationError as exc:
        first = exc.errors()[0]
        raise InventoryError(f"{p}: device {first['loc']}: {first['msg']}") from None
    if not inv.devices:
        raise InventoryError(f"{p} lists no [[device]]")
    names = read_state(state)
    for d in inv.devices:
        d.name = d.name or (names.get(d.host) or {}).get("name")
    return inv


def read_state(state: Path = STATE) -> dict[str, dict[str, str]]:
    """host -> what the last sync learned (name, model, synced_at, status)."""
    try:
        data = json.loads(state.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write_state(entries: dict[str, dict[str, str]], state: Path = STATE) -> None:
    state.parent.mkdir(parents=True, exist_ok=True)
    merged = {**read_state(state), **entries}
    state.write_text(json.dumps(merged, indent=2, sort_keys=True) + "\n", encoding="utf-8")
