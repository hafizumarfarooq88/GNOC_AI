"""Driver protocol, capability contract, timeouts, typed errors, and shared models."""
from __future__ import annotations

import datetime
import os
from pathlib import Path
from types import TracebackType
from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from gai.logging import redact_text
from gai.secrets import Credential, validate_ref

DriverCapability = Literal[
    "backup",
    "show",
    "discover",
    "coverage",
    "plan",
    "trace",
    "apply",
    "verify",
    "rollback",
]

PlatformId = Literal["ios", "iosxe", "nxos", "asa", "ftd", "onyx"]
DetectedOsId = Literal["ios", "iosxe", "nxos", "asa", "ftd", "onyx", "cumulus", "unknown"]

NETMIKO_DEVICE_TYPES: dict[str, str] = {
    "ios": "cisco_ios",
    "iosxe": "cisco_xe",
    "nxos": "cisco_nxos",
    "asa": "cisco_asa",
    "ftd": "cisco_ftd",
    "onyx": "mellanox_mlnxos",
}

# QA-D-1: Telnet is an opt-in transport for IOS / IOS-XE only (lab switches whose images have no
# SSH). Never for firewalls, FMC, NX-OS or Onyx. Also needs GAI_ALLOW_TELNET=1 (see telnet_allowed).
TELNET_PLATFORMS: frozenset[str] = frozenset({"ios", "iosxe"})
NETMIKO_TELNET_DEVICE_TYPES: dict[str, str] = {"ios": "cisco_ios_telnet", "iosxe": "cisco_ios_telnet"}
DEFAULT_TELNET_PORT = 23


def telnet_allowed() -> bool:
    """True only when the installation opted in with ``GAI_ALLOW_TELNET=1`` (gai.env)."""
    import os

    return os.environ.get("GAI_ALLOW_TELNET", "0").strip().lower() in ("1", "true", "yes", "on")


_RUNNING_CONFIG_COMMANDS: frozenset[str] = frozenset(
    {
        "show running-config",
        "show startup-config",
        "more system:running-config",
    }
)


class DriverError(Exception):
    """Base exception for device driver failures (always redacted in str/repr)."""

    def __init__(self, message: str) -> None:
        super().__init__(redact_text(message))

    def __str__(self) -> str:
        return redact_text(super().__str__())

    def __repr__(self) -> str:
        return f"{type(self).__name__}({str(self)!r})"


class DriverTimeoutError(DriverError):
    """Raised when a connect, command, or total per-device timeout expires."""


class DriverConnectionError(DriverError):
    """Raised when SSH connection or authentication fails."""


class DriverBusyError(DriverError):
    """Raised when a device lock is held by another active job or session."""

    def __init__(
        self,
        device: str,
        *,
        holder: str = "another active job",
        kind: str = "device",
        key: str = "",
        wait_s: float = 0.0,
    ) -> None:
        self.device = device
        self.holder = holder
        self.kind = kind
        self.key = key or device
        self.wait_s = wait_s
        super().__init__(f"Device {device!r} is busy (held by {holder})")


class PlatformMismatchError(DriverError):
    """Raised when detected device OS does not match the inventory platform."""

    def __init__(self, expected: str, detected: str) -> None:
        self.expected = expected
        self.detected = detected
        super().__init__(f"Platform mismatch: expected {expected!r}, detected {detected!r}")


class UnsupportedPlatformError(DriverError):
    """Raised when a platform has no driver (for example Cumulus Linux)."""

    def __init__(self, platform: str, reason: str | None = None) -> None:
        self.platform = platform
        msg = reason or f"Unsupported platform: {platform}"
        super().__init__(msg)


def _parse_pos_float(raw: str | None, default: float, name: str) -> float:
    if raw is None or raw.strip() == "":
        return default
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive number, got {raw!r}") from exc
    if val <= 0:
        raise ValueError(f"{name} must be > 0, got {val}")
    return val


def _parse_nonneg_int(raw: str | None, default: int, name: str) -> int:
    if raw is None or raw.strip() == "":
        return default
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a non-negative integer, got {raw!r}") from exc
    if val < 0:
        raise ValueError(f"{name} must be >= 0, got {val}")
    return val


class DriverTimeouts(BaseModel):
    """Timeouts and connect retry policy loaded from environment / gai.env."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    connect_timeout_s: float = Field(default=15.0, gt=0)
    command_timeout_s: float = Field(default=120.0, gt=0)
    running_config_timeout_s: float = Field(default=300.0, gt=0)
    device_timeout_s: float = Field(default=600.0, gt=0)
    connect_retries: int = Field(default=1, ge=0)

    @classmethod
    def from_env(cls) -> DriverTimeouts:
        """Load timeout settings from environment variables with WP-20 spec defaults."""
        return cls(
            connect_timeout_s=_parse_pos_float(
                os.environ.get("GAI_DRIVER_CONNECT_TIMEOUT_S"),
                15.0,
                "GAI_DRIVER_CONNECT_TIMEOUT_S",
            ),
            command_timeout_s=_parse_pos_float(
                os.environ.get("GAI_DRIVER_COMMAND_TIMEOUT_S"),
                120.0,
                "GAI_DRIVER_COMMAND_TIMEOUT_S",
            ),
            running_config_timeout_s=_parse_pos_float(
                os.environ.get("GAI_DRIVER_RUNNING_CONFIG_TIMEOUT_S"),
                300.0,
                "GAI_DRIVER_RUNNING_CONFIG_TIMEOUT_S",
            ),
            device_timeout_s=_parse_pos_float(
                os.environ.get("GAI_DRIVER_DEVICE_TIMEOUT_S"),
                600.0,
                "GAI_DRIVER_DEVICE_TIMEOUT_S",
            ),
            connect_retries=_parse_nonneg_int(
                os.environ.get("GAI_DRIVER_CONNECT_RETRIES"),
                1,
                "GAI_DRIVER_CONNECT_RETRIES",
            ),
        )

    def command_timeout_for(self, normalised_command: str) -> float:
        """Return 300 s for full config reads and 120 s (default) for other show commands."""
        if normalised_command.strip().lower() in _RUNNING_CONFIG_COMMANDS:
            return self.running_config_timeout_s
        return self.command_timeout_s


class DeviceTarget(BaseModel):
    """Non-secret device connection target passed to a driver (never holds passwords)."""

    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=1)
    platform: str = Field(min_length=1)
    port: int = Field(default=22, ge=1, le=65535)
    cred_ref: str | None = None
    enable_ref: str | None = None
    name: str | None = None
    replay_dir: Path | None = None
    transport: Literal["ssh", "telnet"] = "ssh"

    @field_validator("cred_ref", "enable_ref")
    @classmethod
    def _check_ref(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_ref(value)

    @model_validator(mode="after")
    def _check_transport(self) -> DeviceTarget:
        if self.transport == "telnet":
            plat = self.platform.strip().lower()
            if plat not in TELNET_PLATFORMS:
                raise ValueError(
                    f"Telnet is allowed only for IOS / IOS-XE devices, not {self.platform!r}; use SSH"
                )
            if "port" not in self.model_fields_set or self.port == 22:
                self.port = DEFAULT_TELNET_PORT
        return self

    @property
    def display_name(self) -> str:
        return self.name or self.host


class OsInfo(BaseModel):
    """Result of OS detection from login banner, prompt, and ``show version``."""

    model_config = ConfigDict(extra="forbid")

    platform: DetectedOsId
    version: str | None = None
    model: str | None = None
    hostname: str | None = None
    raw_evidence: str = ""
    matches_expected: bool = True
    mismatch_reason: str | None = None
    status: Literal["ok", "platform_mismatch", "unsupported", "unknown"] = "ok"


class ConfigArtifact(BaseModel):
    """One configuration or command artifact returned by ``driver.backup()``."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal[
        "running",
        "startup",
        "version",
        "inventory",
        "failover",
        "fmc_policy_export",
        "fmc_system_backup",
    ]
    content: str
    os_version: str | None = None
    collected_at: datetime.datetime
    command: str | None = None
    metadata: dict[str, str] = Field(default_factory=dict)


class ChannelTransport(Protocol):
    """Low-level CLI transport (Netmiko in production, mock channel in tests)."""

    @property
    def banner(self) -> str: ...

    @property
    def prompt(self) -> str: ...

    def connect(
        self,
        *,
        device_type: str,
        host: str,
        port: int,
        credential: Credential,
        enable: Credential | None,
        conn_timeout: float,
        timeout: float,
    ) -> None: ...

    def send_paging(self, command: str, *, read_timeout: float) -> str: ...

    def send_command(self, command: str, *, read_timeout: float) -> str: ...

    def close(self) -> None: ...


@runtime_checkable
class Driver(Protocol):
    """Contract implemented by every platform driver and ``ReplayDriver``."""

    platform: str
    host: str
    capabilities: frozenset[DriverCapability]
    pending_capabilities: frozenset[DriverCapability]

    def connect(self) -> None: ...

    def detect(self) -> OsInfo: ...

    def run(self, command: str) -> str: ...

    def backup(self) -> list[ConfigArtifact]: ...

    def close(self) -> None: ...

    def __enter__(self) -> Driver: ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...
