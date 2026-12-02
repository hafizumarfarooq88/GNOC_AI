"""Read-only network device driver layer (WP-20 T3).

How to add a platform driver (for WP-20 T4-T7 and future platforms):
1. Add the platform module ``gai/drivers/<platform>.py`` subclassing ``BaseSshDriver``
   (or wrapping an existing session such as ``gai.asa.session`` while still calling
   ``gai.drivers.readonly.check`` before any I/O).
2. Declare its implemented ``capabilities`` (e.g. ``frozenset({"show", "backup"})``) and
   ``pending_capabilities``, and implement ``backup() -> list[ConfigArtifact]``.
3. Ensure its Netmiko ``device_type`` and fixed ``PAGING_COMMANDS[platform]`` tuple are listed
   in ``gai.drivers.base.NETMIKO_DEVICE_TYPES`` and ``gai.drivers.readonly.PAGING_COMMANDS``, and
   keep ``gai.drivers.readonly.check`` synced with ``gai.show_command_allowed`` in PostgreSQL.
4. Register the driver class in ``gai.drivers.registry`` via ``register_driver(...)``.

Submodules load on first attribute access (PEP 562), so ``from gai.drivers.common import ...``
does not import every driver and the SSH stack (Netmiko, Paramiko). The API image and the
Temporal workflow sandbox rely on that.
"""
from __future__ import annotations

import importlib
from typing import Any

_EXPORTS: dict[str, str] = {
    "ALL_PAGING_COMMANDS": "gai.drivers.readonly",
    "AsaDriver": "gai.drivers.asa",
    "AsaFailoverStatus": "gai.drivers.asa",
    "BaseSshDriver": "gai.drivers.ssh",
    "ChannelTransport": "gai.drivers.base",
    "ConfigArtifact": "gai.drivers.base",
    "DetectedOsId": "gai.drivers.base",
    "DeviceTarget": "gai.drivers.base",
    "Driver": "gai.drivers.base",
    "DriverBusyError": "gai.drivers.base",
    "DriverCapability": "gai.drivers.base",
    "DriverConnectionError": "gai.drivers.base",
    "DriverError": "gai.drivers.base",
    "DriverRegistration": "gai.drivers.registry",
    "DriverTimeoutError": "gai.drivers.base",
    "DriverTimeouts": "gai.drivers.base",
    "FtdDriver": "gai.drivers.ftd",
    "IosDriver": "gai.drivers.ios",
    "IosXeDriver": "gai.drivers.ios",
    "NETMIKO_DEVICE_TYPES": "gai.drivers.base",
    "NetmikoTransport": "gai.drivers.ssh",
    "NxosDriver": "gai.drivers.nxos",
    "OnyxDriver": "gai.drivers.onyx",
    "OsInfo": "gai.drivers.base",
    "PAGING_COMMANDS": "gai.drivers.readonly",
    "PlatformId": "gai.drivers.base",
    "PlatformMismatchError": "gai.drivers.base",
    "ReadOnlyViolation": "gai.drivers.readonly",
    "ReplayDriver": "gai.drivers.replay",
    "SUPPORTED_PLATFORMS": "gai.drivers.readonly",
    "UnsupportedPlatformError": "gai.drivers.base",
    "check": "gai.drivers.readonly",
    "create_driver": "gai.drivers.registry",
    "detect_os": "gai.drivers.detect",
    "ensure_builtin_drivers_registered": "gai.drivers.registry",
    "get_registration": "gai.drivers.registry",
    "is_allowed": "gai.drivers.readonly",
    "is_supported_platform": "gai.drivers.registry",
    "list_platforms": "gai.drivers.registry",
    "list_registrations": "gai.drivers.registry",
    "mask_asa_secrets": "gai.drivers.asa",
    "mask_ftd_secrets": "gai.drivers.ftd",
    "mask_ios_secrets": "gai.drivers.ios",
    "mask_nxos_secrets": "gai.drivers.nxos",
    "mask_onyx_secrets": "gai.drivers.onyx",
    "normalise_asa_config": "gai.drivers.asa",
    "normalise_asa_failover": "gai.drivers.asa",
    "normalise_asa_output": "gai.drivers.asa",
    "normalise_asa_version": "gai.drivers.asa",
    "normalise_ftd_config": "gai.drivers.ftd",
    "normalise_ftd_failover": "gai.drivers.ftd",
    "normalise_ftd_output": "gai.drivers.ftd",
    "normalise_ftd_version": "gai.drivers.ftd",
    "normalise_ios_config": "gai.drivers.ios",
    "normalise_ios_output": "gai.drivers.ios",
    "normalise_ios_version": "gai.drivers.ios",
    "normalise_nxos_config": "gai.drivers.nxos",
    "normalise_nxos_output": "gai.drivers.nxos",
    "normalise_nxos_version": "gai.drivers.nxos",
    "normalise_onyx_config": "gai.drivers.onyx",
    "normalise_onyx_output": "gai.drivers.onyx",
    "normalise_onyx_version": "gai.drivers.onyx",
    "parse_asa_failover": "gai.drivers.asa",
    "register_driver": "gai.drivers.registry",
    "unregister_driver": "gai.drivers.registry",
    "unsupported_reason": "gai.drivers.registry",
}


def __getattr__(name: str) -> Any:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(module), name)
    globals()[name] = value
    return value


__all__ = [
    "ALL_PAGING_COMMANDS",
    "NETMIKO_DEVICE_TYPES",
    "PAGING_COMMANDS",
    "SUPPORTED_PLATFORMS",
    "AsaDriver",
    "AsaFailoverStatus",
    "BaseSshDriver",
    "ChannelTransport",
    "ConfigArtifact",
    "DetectedOsId",
    "DeviceTarget",
    "Driver",
    "DriverBusyError",
    "DriverCapability",
    "DriverConnectionError",
    "DriverError",
    "DriverRegistration",
    "DriverTimeoutError",
    "DriverTimeouts",
    "FtdDriver",
    "IosDriver",
    "IosXeDriver",
    "NetmikoTransport",
    "NxosDriver",
    "OnyxDriver",
    "OsInfo",
    "PlatformId",
    "PlatformMismatchError",
    "ReadOnlyViolation",
    "ReplayDriver",
    "UnsupportedPlatformError",
    "check",
    "create_driver",
    "detect_os",
    "ensure_builtin_drivers_registered",
    "get_registration",
    "is_allowed",
    "is_supported_platform",
    "list_platforms",
    "list_registrations",
    "mask_asa_secrets",
    "mask_ftd_secrets",
    "mask_ios_secrets",
    "mask_nxos_secrets",
    "mask_onyx_secrets",
    "normalise_asa_config",
    "normalise_asa_failover",
    "normalise_asa_output",
    "normalise_asa_version",
    "normalise_ftd_config",
    "normalise_ftd_failover",
    "normalise_ftd_output",
    "normalise_ftd_version",
    "normalise_ios_config",
    "normalise_ios_output",
    "normalise_ios_version",
    "normalise_nxos_config",
    "normalise_nxos_output",
    "normalise_nxos_version",
    "normalise_onyx_config",
    "normalise_onyx_output",
    "normalise_onyx_version",
    "parse_asa_failover",
    "register_driver",
    "unregister_driver",
    "unsupported_reason",
]
