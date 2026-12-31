"""Pytest harness and shared fixtures for live PNETLab tests (GAI_LAB=1 only).

Reads lab device definitions from ``~/.config/gai-lab/inventory.yml`` (or ``GAI_LAB_INVENTORY``)
and credentials from ``~/.config/gai-lab/creds.env`` or environment variables. Never stores lab
addresses or credentials in the repository.
"""
from __future__ import annotations

import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

DEFAULT_LAB_DIR = Path.home() / ".config" / "gai-lab"
DEFAULT_INVENTORY_PATH = DEFAULT_LAB_DIR / "inventory.yml"
DEFAULT_LOCK_PATH = DEFAULT_LAB_DIR / "lab.lock"


@dataclass(frozen=True)
class LabDevice:
    """Single PNETLab device entry from the private lab inventory."""

    name: str
    platform: str
    host: str
    access: str
    username: str
    password: str
    enable: str | None = None
    port: int | None = None

    @property
    def netmiko_device_type(self) -> str:
        if self.platform == "ios" and self.access == "telnet":
            return "cisco_ios_telnet"
        if self.platform == "ios":
            return "cisco_ios"
        if self.platform == "iosxe":
            return "cisco_xe"
        if self.platform == "nxos":
            return "cisco_nxos"
        if self.platform == "asa":
            return "cisco_asa"
        if self.platform == "ftd":
            return "cisco_ftd"
        raise ValueError(f"Unsupported netmiko platform/access: {self.platform}/{self.access}")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "lab: live tests against PNETLab devices (skipped unless GAI_LAB=1)",
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if os.environ.get("GAI_LAB", "").strip() == "1":
        return
    skip_lab = pytest.mark.skip(reason="Live lab tests skipped unless GAI_LAB=1")
    for item in items:
        if "lab" in item.keywords:
            item.add_marker(skip_lab)


def load_lab_inventory(path: Path | None = None) -> dict[str, LabDevice]:
    """Load the private lab inventory keyed by device name."""
    inv_path = path or Path(os.environ.get("GAI_LAB_INVENTORY", str(DEFAULT_INVENTORY_PATH)))
    if not inv_path.is_file():
        raise FileNotFoundError(f"Lab inventory not found at {inv_path}")
    raw: Any = yaml.safe_load(inv_path.read_text(encoding="utf-8"))
    devices: dict[str, LabDevice] = {}
    for entry in raw.get("devices", []):
        dev = LabDevice(
            name=str(entry["name"]),
            platform=str(entry["platform"]).lower(),
            host=str(entry["host"]),
            access=str(entry.get("access", "ssh")).lower(),
            username=str(entry["username"]),
            password=str(entry["password"]),
            enable=str(entry["enable"]) if entry.get("enable") is not None else None,
            port=int(entry["port"]) if entry.get("port") is not None else None,
        )
        devices[dev.name] = dev
    return devices


@contextmanager
def acquire_lab_lock(lock_path: Path | None = None) -> Iterator[Path]:
    """Acquire an exclusive ``flock`` on the lab lockfile for the duration of a lab test."""
    target = lock_path or Path(os.environ.get("GAI_LAB_LOCK", str(DEFAULT_LOCK_PATH)))
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield target
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@contextmanager
def connect_lab_device(device: LabDevice, *, conn_timeout: int = 15, timeout: int = 30) -> Iterator[Any]:
    """Open a Netmiko session to a CLI lab device (SSH or Telnet) and always disconnect."""
    import netmiko

    params: dict[str, Any] = {
        "device_type": device.netmiko_device_type,
        "host": device.host,
        "username": device.username,
        "password": device.password,
        "conn_timeout": conn_timeout,
        "timeout": timeout,
    }
    if device.port is not None:
        params["port"] = device.port
    if device.enable is not None:
        params["secret"] = device.enable

    conn = netmiko.ConnectHandler(**params)
    try:
        if device.enable is not None and device.platform != "ftd":
            conn.enable()
        yield conn
    finally:
        conn.disconnect()


@pytest.fixture(scope="session")
def lab_inventory() -> dict[str, LabDevice]:
    """Return the PNETLab device map from the private inventory file."""
    return load_lab_inventory()


@pytest.fixture
def lab_lock() -> Iterator[Path]:
    """Hold the exclusive lab lock for any test touching live lab devices."""
    with acquire_lab_lock() as lock_path:
        yield lock_path
