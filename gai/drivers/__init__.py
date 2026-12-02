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
"""
from __future__ import annotations

from gai.drivers.asa import (
    AsaDriver,
    AsaFailoverStatus,
    mask_asa_secrets,
    normalise_asa_config,
    normalise_asa_failover,
    normalise_asa_output,
    normalise_asa_version,
    parse_asa_failover,
)
from gai.drivers.base import (
    NETMIKO_DEVICE_TYPES,
    ChannelTransport,
    ConfigArtifact,
    DetectedOsId,
    DeviceTarget,
    Driver,
    DriverBusyError,
    DriverCapability,
    DriverConnectionError,
    DriverError,
    DriverTimeoutError,
    DriverTimeouts,
    OsInfo,
    PlatformId,
    PlatformMismatchError,
    UnsupportedPlatformError,
)
from gai.drivers.detect import detect_os
from gai.drivers.ftd import (
    FtdDriver,
    mask_ftd_secrets,
    normalise_ftd_config,
    normalise_ftd_failover,
    normalise_ftd_output,
    normalise_ftd_version,
)
from gai.drivers.ios import (
    IosDriver,
    IosXeDriver,
    mask_ios_secrets,
    normalise_ios_config,
    normalise_ios_output,
    normalise_ios_version,
)
from gai.drivers.nxos import (
    NxosDriver,
    mask_nxos_secrets,
    normalise_nxos_config,
    normalise_nxos_output,
    normalise_nxos_version,
)
from gai.drivers.onyx import (
    OnyxDriver,
    mask_onyx_secrets,
    normalise_onyx_config,
    normalise_onyx_output,
    normalise_onyx_version,
)
from gai.drivers.readonly import (
    ALL_PAGING_COMMANDS,
    PAGING_COMMANDS,
    SUPPORTED_PLATFORMS,
    ReadOnlyViolation,
    check,
    is_allowed,
)
from gai.drivers.registry import (
    DriverRegistration,
    create_driver,
    ensure_builtin_drivers_registered,
    get_registration,
    is_supported_platform,
    list_platforms,
    list_registrations,
    register_driver,
    unregister_driver,
    unsupported_reason,
)
from gai.drivers.replay import ReplayDriver
from gai.drivers.ssh import BaseSshDriver, NetmikoTransport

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
