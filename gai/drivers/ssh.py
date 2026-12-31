"""Netmiko SSH transport and base SSH driver implementation."""
from __future__ import annotations

import socket
import time
from contextlib import AbstractContextManager
from types import TracebackType
from typing import Any

from gai.drivers.base import (
    NETMIKO_DEVICE_TYPES,
    NETMIKO_TELNET_DEVICE_TYPES,
    TELNET_PLATFORMS,
    ChannelTransport,
    ConfigArtifact,
    DeviceTarget,
    DriverBusyError,
    DriverCapability,
    DriverConnectionError,
    DriverError,
    DriverTimeoutError,
    DriverTimeouts,
    OsInfo,
    UnsupportedPlatformError,
    telnet_allowed,
)
from gai.drivers.detect import detect_os
from gai.drivers.readonly import ALL_PAGING_COMMANDS, PAGING_COMMANDS, ReadOnlyViolation, check
from gai.locks import DeviceBusyError, device_lock
from gai.logging import get_logger, redact_text
from gai.secrets import Credential
from gai.secrets import get as get_credential
from gai.sshkeys import get_ssh_host_key_mode, get_ssh_known_hosts, verify_host_key

logger = get_logger("gai.drivers.ssh")


def _scrub_message(message: str, *credentials: Credential | None) -> str:
    cleaned = redact_text(message)
    for cred in credentials:
        if cred is not None and cred.password:
            cleaned = cleaned.replace(cred.password, "[REDACTED]")
    return cleaned


def _is_timeout_exception(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, socket.timeout, DriverTimeoutError)):
        return True
    try:
        from netmiko.exceptions import NetmikoTimeoutException

        if isinstance(exc, NetmikoTimeoutException):
            return True
    except ImportError:
        pass
    return False


INSECURE_SESSIONS: dict[str, int] = {}


def _count_insecure_session(platform: str) -> None:
    """Count Telnet sessions per platform for ``gai_insecure_transport_sessions_total``."""
    INSECURE_SESSIONS[platform] = INSECURE_SESSIONS.get(platform, 0) + 1


def _open_telnet(
    *,
    host: str,
    port: int,
    credential: Credential,
    enable: Credential | None,
    conn_timeout: float,
    timeout: float,
) -> Any:
    """Open a Cisco IOS Telnet session (the only Telnet GAI allows) and enter enable mode."""
    from netmiko.cisco import CiscoIosTelnet

    conn = CiscoIosTelnet(
        device_type="cisco_ios_telnet",  # Netmiko picks the protocol from this name
        host=host,
        port=port,
        username=credential.username,
        password=credential.password,
        secret=enable.password if enable is not None else "",
        conn_timeout=conn_timeout,
        timeout=int(timeout),
        fast_cli=False,
    )
    if enable is not None:
        conn.enable()
    return conn


class NetmikoTransport:
    """Production ``ChannelTransport`` backed by ``netmiko.ConnectHandler``."""

    def __init__(self) -> None:
        self._conn: Any = None
        self._banner: str = ""
        self._prompt: str = ""

    @property
    def banner(self) -> str:
        return self._banner

    @property
    def prompt(self) -> str:
        return self._prompt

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
    ) -> None:
        import netmiko

        is_telnet = device_type.endswith("_telnet")
        label = "Telnet" if is_telnet else "SSH"
        try:
            if is_telnet:
                # QA-D-1: Telnet has no host key to verify; the driver allows it only for IOS /
                # IOS-XE with GAI_ALLOW_TELNET=1 (BaseSshDriver.connect).
                self._conn = _open_telnet(
                    host=host, port=port, credential=credential, enable=enable,
                    conn_timeout=conn_timeout, timeout=timeout,
                )
                self._prompt = str(getattr(self._conn, "base_prompt", "") or "")
                self._banner = ""
                return

            known_hosts = get_ssh_known_hosts()
            mode = get_ssh_host_key_mode()
            verify_host_key(
                host,
                port,
                known_hosts=known_hosts,
                mode=mode,
                timeout=conn_timeout,
            )

            # Build Netmiko params locally so credentials are never stored on self.
            params: dict[str, Any] = {
                "device_type": device_type,
                "host": host,
                "port": port,
                "username": credential.username,
                "password": credential.password,
                "conn_timeout": conn_timeout,
                "timeout": timeout,
                "fast_cli": False,
                "ssh_strict": True,
                "system_host_keys": False,
                "alt_host_keys": True,
                "alt_key_file": str(known_hosts),
            }
            # FTD CLISH must never enter enable/diagnostic-cli mode.
            if enable is not None and device_type != "cisco_ftd":
                params["secret"] = enable.password

            self._conn = netmiko.ConnectHandler(**params)
            if device_type != "cisco_ftd" and (
                enable is not None or device_type == "mellanox_mlnxos"
            ):
                self._conn.enable()
            self._prompt = str(getattr(self._conn, "base_prompt", "") or "")
            raw_banner = getattr(self._conn, "banner", "") or ""
            self._banner = str(raw_banner)
        except Exception as exc:  # noqa: BLE001
            self.close()
            safe_msg = _scrub_message(
                f"{label} connection to {host}:{port} failed ({type(exc).__name__}): {exc}",
                credential,
                enable,
            )
            if _is_timeout_exception(exc):
                raise DriverTimeoutError(safe_msg) from None
            raise DriverConnectionError(safe_msg) from None

    def send_paging(self, command: str, *, read_timeout: float) -> str:
        if command not in ALL_PAGING_COMMANDS:
            raise ReadOnlyViolation(f"Refused non-paging command on paging path: {command!r}")
        if self._conn is None:
            raise DriverConnectionError("Transport is not connected")
        out = self._conn.send_command(command, read_timeout=read_timeout)
        return str(out)

    def send_command(self, command: str, *, read_timeout: float) -> str:
        if self._conn is None:
            raise DriverConnectionError("Transport is not connected")
        out = self._conn.send_command(command, read_timeout=read_timeout)
        return str(out)

    def close(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                conn.disconnect()
            except Exception as exc:  # noqa: BLE001
                logger.debug("Disconnect cleanup failed: %s", redact_text(str(exc)))

    def __repr__(self) -> str:
        state = "connected" if self._conn is not None else "closed"
        return f"NetmikoTransport(state={state!r})"


class BaseSshDriver:
    """Base read-only SSH driver implementing timeouts, retries, locking, and ``readonly.check``."""

    capabilities: frozenset[DriverCapability] = frozenset({"show"})
    pending_capabilities: frozenset[DriverCapability] = frozenset({"backup"})

    def __init__(
        self,
        target: DeviceTarget,
        *,
        timeouts: DriverTimeouts | None = None,
        transport: ChannelTransport | None = None,
        lock_conn: Any = None,
        lock_wait_s: float = 0.0,
    ) -> None:
        self.target = target
        self.platform = target.platform.strip().lower()
        self.host = target.host
        self.timeouts = timeouts or DriverTimeouts.from_env()
        self._transport: ChannelTransport = transport or NetmikoTransport()
        self._lock_conn = lock_conn
        self._lock_wait_s = lock_wait_s
        self._lock_cm: AbstractContextManager[int] | None = None
        self._connected = False
        self._session_deadline: float | None = None

    def _acquire_lock(self) -> None:
        if self._lock_conn is None or self._lock_cm is not None:
            return
        cm = device_lock(
            self._lock_conn,
            "device",
            self.target.display_name,
            wait_s=self._lock_wait_s,
        )
        try:
            cm.__enter__()
        except DeviceBusyError as exc:
            raise DriverBusyError(
                self.target.display_name,
                holder=exc.holder or "another active job",
                kind=exc.kind,
                key=exc.key,
                wait_s=exc.wait_s,
            ) from None
        self._lock_cm = cm

    def _release_lock(self) -> None:
        cm = self._lock_cm
        self._lock_cm = None
        if cm is not None:
            try:
                cm.__exit__(None, None, None)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Lock release failed for %s: %s", self.target.display_name, exc)

    def _remaining_device_budget(self) -> float:
        if self._session_deadline is None:
            return self.timeouts.device_timeout_s
        remaining = self._session_deadline - time.monotonic()
        if remaining <= 0:
            raise DriverTimeoutError(
                f"Device {self.target.display_name} exceeded total per-device timeout "
                f"of {self.timeouts.device_timeout_s:.0f}s"
            )
        return remaining

    def _send_paging_commands(self) -> None:
        fixed_paging = PAGING_COMMANDS.get(self.platform, ())
        for paging_cmd in fixed_paging:
            remaining = self._remaining_device_budget()
            timeout = min(self.timeouts.command_timeout_s, remaining)
            self._transport.send_paging(paging_cmd, read_timeout=timeout)

    def connect(self) -> None:
        if self._connected:
            return
        if self.platform not in NETMIKO_DEVICE_TYPES:
            if self.platform == "cumulus":
                raise UnsupportedPlatformError("cumulus", "Cumulus Linux: no driver yet")
            raise UnsupportedPlatformError(self.platform)
        if not self.target.cred_ref:
            raise DriverConnectionError(
                f"Credential reference (cred_ref) is required to connect to {self.target.display_name}"
            )

        if self.target.transport == "telnet":
            # Refused before any connection or lock (QA-D-1).
            if self.platform not in TELNET_PLATFORMS:
                raise DriverConnectionError(
                    f"Telnet is allowed only for IOS / IOS-XE, not {self.platform}; use SSH"
                )
            if not telnet_allowed():
                raise DriverConnectionError(
                    f"Telnet to {self.target.display_name} refused: Telnet sends passwords and "
                    "configurations unencrypted, so it is off unless GAI_ALLOW_TELNET=1 is set in "
                    "gai.env (lab devices without SSH only; guide 10)"
                )

        self._acquire_lock()
        try:
            credential = get_credential(self.target.cred_ref)
            enable_cred = get_credential(self.target.enable_ref) if self.target.enable_ref else None
            if self.target.transport == "telnet":
                device_type = NETMIKO_TELNET_DEVICE_TYPES[self.platform]
                logger.warning(
                    "INSECURE transport: Telnet session to %s (%s:%s); credentials and output cross "
                    "the network unencrypted",
                    self.target.display_name,
                    self.target.host,
                    self.target.port,
                )
                _count_insecure_session(self.platform)
            else:
                device_type = NETMIKO_DEVICE_TYPES[self.platform]
            max_attempts = 1 + self.timeouts.connect_retries

            last_exc: Exception | None = None
            for attempt in range(1, max_attempts + 1):
                try:
                    self._transport.connect(
                        device_type=device_type,
                        host=self.target.host,
                        port=self.target.port,
                        credential=credential,
                        enable=enable_cred,
                        conn_timeout=self.timeouts.connect_timeout_s,
                        timeout=self.timeouts.command_timeout_s,
                    )
                    last_exc = None
                    break
                except Exception as exc:
                    self._transport.close()
                    if _is_timeout_exception(exc) and attempt < max_attempts:
                        logger.warning(
                            "Connect timeout to %s (%s), retrying (%d/%d)",
                            self.target.display_name,
                            self.platform,
                            attempt,
                            max_attempts,
                        )
                        last_exc = exc
                        continue
                    if isinstance(exc, DriverError):
                        raise
                    safe_msg = _scrub_message(
                        f"{'Telnet' if self.target.transport == 'telnet' else 'SSH'} "
                        f"connection to {self.target.host}:{self.target.port} failed "
                        f"({type(exc).__name__}): {exc}",
                        credential,
                        enable_cred,
                    )
                    if _is_timeout_exception(exc):
                        raise DriverTimeoutError(safe_msg) from None
                    raise DriverConnectionError(safe_msg) from None

            if last_exc is not None:
                raise DriverTimeoutError(
                    f"Connect timeout to {self.target.host}:{self.target.port}"
                ) from None

            self._session_deadline = time.monotonic() + self.timeouts.device_timeout_s
            self._connected = True
            self._send_paging_commands()
            logger.info("Connected to %s (%s)", self.target.display_name, self.platform)
        except Exception:
            self.close()
            raise

    def run(self, command: str) -> str:
        # Enforce the read-only guard before touching connection state, deadlines, or channel.
        norm_cmd = check(self.platform, command)
        if not self._connected:
            raise DriverConnectionError(f"Driver for {self.target.display_name} is not connected")

        remaining = self._remaining_device_budget()
        read_timeout = min(self.timeouts.command_timeout_for(norm_cmd), remaining)
        logger.debug("%s# %s", self.target.display_name, norm_cmd)
        try:
            return str(self._transport.send_command(norm_cmd, read_timeout=read_timeout))
        except Exception as exc:
            if isinstance(exc, DriverError):
                raise
            safe_msg = redact_text(
                f"Command {norm_cmd!r} failed on {self.target.display_name} ({type(exc).__name__}): {exc}"
            )
            if _is_timeout_exception(exc):
                raise DriverTimeoutError(safe_msg) from None
            raise DriverError(safe_msg) from None

    def detect(self) -> OsInfo:
        show_ver = self.run("show version")
        return detect_os(
            banner=self._transport.banner,
            prompt=self._transport.prompt,
            show_version=show_ver,
            expected_platform=self.platform,
        )

    def backup(self) -> list[ConfigArtifact]:
        raise NotImplementedError(
            f"backup() for platform {self.platform!r} is implemented in WP-20 T4-T7"
        )

    def close(self) -> None:
        self._connected = False
        self._session_deadline = None
        try:
            self._transport.close()
        finally:
            self._release_lock()

    def __enter__(self) -> BaseSshDriver:
        self.connect()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(platform={self.platform!r}, host={self.host!r}, "
            f"port={self.target.port!r}, connected={self._connected!r})"
        )

    def __str__(self) -> str:
        return f"{type(self).__name__}({self.platform}:{self.target.display_name})"
