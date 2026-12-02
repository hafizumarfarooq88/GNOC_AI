"""Platform driver registry and factory."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from gai.drivers.asa import AsaDriver
from gai.drivers.base import (
    NETMIKO_DEVICE_TYPES,
    ChannelTransport,
    DeviceTarget,
    Driver,
    DriverCapability,
    DriverTimeouts,
    UnsupportedPlatformError,
)
from gai.drivers.ios import IosDriver, IosXeDriver
from gai.drivers.nxos import NxosDriver
from gai.drivers.onyx import OnyxDriver
from gai.drivers.readonly import PAGING_COMMANDS
from gai.drivers.replay import ReplayDriver
from gai.drivers.ssh import BaseSshDriver


@dataclass(frozen=True)
class DriverRegistration:
    """Metadata and capabilities declared for a registered platform driver."""

    platform: str
    netmiko_device_type: str
    driver_cls: type[Any]
    capabilities: frozenset[DriverCapability]
    pending_capabilities: frozenset[DriverCapability]
    paging_commands: tuple[str, ...]


_UNSUPPORTED_REASONS: dict[str, str] = {
    "cumulus": "Cumulus Linux: no driver yet",
    "fmc": "Cisco FMC uses the REST API client (gai.fmc.client / WP-20 T7b), not an SSH driver",
}

_REGISTRY: dict[str, DriverRegistration] = {}
_INITIALIZED = False


def register_driver(registration: DriverRegistration) -> None:
    """Register or replace a platform driver entry."""
    _REGISTRY[registration.platform.strip().lower()] = registration


def unregister_driver(platform: str) -> None:
    """Remove a registered platform driver (primarily for tests)."""
    _REGISTRY.pop(platform.strip().lower(), None)


def ensure_builtin_drivers_registered() -> None:
    """Register built-in platform drivers once."""
    global _INITIALIZED
    if _INITIALIZED:
        return
    for plat, cls in (
        ("ios", IosDriver),
        ("iosxe", IosXeDriver),
        ("nxos", NxosDriver),
        ("asa", AsaDriver),
        ("onyx", OnyxDriver),
    ):
        register_driver(
            DriverRegistration(
                platform=plat,
                netmiko_device_type=NETMIKO_DEVICE_TYPES[plat],
                driver_cls=cls,
                capabilities=frozenset({"show", "backup"}),
                pending_capabilities=frozenset(),
                paging_commands=PAGING_COMMANDS[plat],
            )
        )
    for plat in ("ftd",):
        register_driver(
            DriverRegistration(
                platform=plat,
                netmiko_device_type=NETMIKO_DEVICE_TYPES[plat],
                driver_cls=BaseSshDriver,
                capabilities=frozenset({"show"}),
                pending_capabilities=frozenset({"backup"}),
                paging_commands=PAGING_COMMANDS[plat],
            )
        )
    _INITIALIZED = True


def unsupported_reason(platform: str) -> str | None:
    """Return a human-readable refusal reason if ``platform`` has no SSH driver."""
    ensure_builtin_drivers_registered()
    norm = platform.strip().lower()
    if norm in _UNSUPPORTED_REASONS:
        return _UNSUPPORTED_REASONS[norm]
    if norm not in _REGISTRY:
        return f"Unsupported platform: {platform}"
    return None


def is_supported_platform(platform: str) -> bool:
    """Return True if ``platform`` has a registered driver."""
    ensure_builtin_drivers_registered()
    return platform.strip().lower() in _REGISTRY


def get_registration(platform: str) -> DriverRegistration:
    """Look up a registered platform driver or raise ``UnsupportedPlatformError``."""
    ensure_builtin_drivers_registered()
    norm = platform.strip().lower()
    if norm not in _REGISTRY:
        raise UnsupportedPlatformError(norm, unsupported_reason(norm))
    return _REGISTRY[norm]


def list_registrations() -> list[DriverRegistration]:
    """Return all registered drivers in deterministic platform order."""
    ensure_builtin_drivers_registered()
    return [_REGISTRY[key] for key in sorted(_REGISTRY)]


def list_platforms() -> tuple[str, ...]:
    """Return all registered platform names in sorted order."""
    ensure_builtin_drivers_registered()
    return tuple(sorted(_REGISTRY))


def create_driver(
    target: DeviceTarget,
    *,
    timeouts: DriverTimeouts | None = None,
    transport: ChannelTransport | None = None,
    lock_conn: Any = None,
    lock_wait_s: float = 0.0,
) -> Driver:
    """Instantiate either a ``ReplayDriver`` or the registered SSH driver for ``target``."""
    reg = get_registration(target.platform)
    if target.replay_dir is not None:
        return ReplayDriver.from_target(target, lock_conn=lock_conn, lock_wait_s=lock_wait_s)
    driver: Driver = reg.driver_cls(
        target,
        timeouts=timeouts,
        transport=transport,
        lock_conn=lock_conn,
        lock_wait_s=lock_wait_s,
    )
    return driver
