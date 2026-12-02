"""Offline replay driver reading recorded command outputs by ``command_filename``."""
from __future__ import annotations

from contextlib import AbstractContextManager
from pathlib import Path
from types import TracebackType
from typing import Any

from gai.asa.session import command_filename
from gai.drivers.base import (
    ConfigArtifact,
    DeviceTarget,
    DriverBusyError,
    DriverCapability,
    DriverConnectionError,
    DriverError,
    OsInfo,
    UnsupportedPlatformError,
)
from gai.drivers.detect import detect_os
from gai.drivers.readonly import SUPPORTED_PLATFORMS, check
from gai.locks import DeviceBusyError, device_lock
from gai.logging import get_logger

logger = get_logger("gai.drivers.replay")


class ReplayDriver:
    """Driver answering read-only commands from sanitized recorded output files."""

    capabilities: frozenset[DriverCapability] = frozenset({"show"})
    pending_capabilities: frozenset[DriverCapability] = frozenset({"backup"})

    def __init__(
        self,
        platform: str,
        directory: Path | str,
        host: str = "replay",
        *,
        banner: str = "",
        prompt: str = "",
        lock_conn: Any = None,
        lock_wait_s: float = 0.0,
    ) -> None:
        self.platform = platform.strip().lower()
        self.directory = Path(directory)
        self.host = host
        self._banner = banner
        self._prompt = prompt
        self._lock_conn = lock_conn
        self._lock_wait_s = lock_wait_s
        self._lock_cm: AbstractContextManager[int] | None = None
        self._connected = False
        if self.platform in ("ios", "iosxe", "nxos", "asa", "ftd", "onyx"):
            self.capabilities = frozenset({"show", "backup"})
            self.pending_capabilities = frozenset()

    @classmethod
    def from_target(
        cls,
        target: DeviceTarget,
        *,
        lock_conn: Any = None,
        lock_wait_s: float = 0.0,
    ) -> ReplayDriver:
        if target.replay_dir is None:
            raise DriverConnectionError("DeviceTarget.replay_dir is required for ReplayDriver")
        return cls(
            platform=target.platform,
            directory=target.replay_dir,
            host=target.display_name,
            lock_conn=lock_conn,
            lock_wait_s=lock_wait_s,
        )

    def _acquire_lock(self) -> None:
        if self._lock_conn is None or self._lock_cm is not None:
            return
        cm = device_lock(self._lock_conn, "device", self.host, wait_s=self._lock_wait_s)
        try:
            cm.__enter__()
        except DeviceBusyError as exc:
            raise DriverBusyError(
                self.host,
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
                logger.debug("Replay lock release failed for %s: %s", self.host, exc)

    def connect(self) -> None:
        if self._connected:
            return
        if self.platform not in SUPPORTED_PLATFORMS:
            if self.platform == "cumulus":
                raise UnsupportedPlatformError("cumulus", "Cumulus Linux: no driver yet")
            raise UnsupportedPlatformError(self.platform)
        if not self.directory.is_dir():
            raise DriverConnectionError(f"Recorded-output folder {self.directory} does not exist")
        self._acquire_lock()
        self._connected = True

    def _resolve_output_path(self, norm_cmd: str) -> Path:
        base = self.directory.resolve()
        for candidate_name in (command_filename(norm_cmd), command_filename(norm_cmd.lower())):
            candidate = (base / candidate_name).resolve()
            if candidate.parent == base and candidate.is_file():
                return candidate
        expected = base / command_filename(norm_cmd)
        raise DriverError(f"No recorded output for {norm_cmd!r} (expected {expected})")

    def run(self, command: str) -> str:
        # Enforce the read-only guard first, identically to live drivers.
        if self.platform == "asa":
            from gai.drivers.asa import check_asa_command

            norm_cmd = check_asa_command(command)
        else:
            norm_cmd = check(self.platform, command)
        if not self._connected:
            raise DriverConnectionError(f"ReplayDriver for {self.host} is not connected")
        path = self._resolve_output_path(norm_cmd)
        logger.debug("replay %s# %s", self.host, norm_cmd)
        return path.read_text(encoding="utf-8")

    def _read_banner(self) -> str:
        if self._banner:
            return self._banner
        banner_file = self.directory / "banner.txt"
        if banner_file.is_file():
            return banner_file.read_text(encoding="utf-8")
        return ""

    def _read_prompt(self) -> str:
        if self._prompt:
            return self._prompt
        prompt_file = self.directory / "prompt.txt"
        if prompt_file.is_file():
            return prompt_file.read_text(encoding="utf-8")
        return ""

    def detect(self) -> OsInfo:
        banner = self._read_banner()
        prompt = self._read_prompt()
        pre_info = detect_os(
            banner=banner,
            prompt=prompt,
            show_version="",
            expected_platform=self.platform,
        )
        if pre_info.platform == "cumulus":
            ver_file = self.directory / command_filename("show version")
            if not ver_file.is_file():
                return pre_info
        show_ver = self.run("show version")
        return detect_os(
            banner=banner,
            prompt=prompt,
            show_version=show_ver,
            expected_platform=self.platform,
        )

    def backup(self) -> list[ConfigArtifact]:
        if self.platform in ("ios", "iosxe"):
            from gai.drivers.ios import collect_ios_backup

            return collect_ios_backup(self, prompt=self._read_prompt())
        if self.platform == "nxos":
            from gai.drivers.nxos import collect_nxos_backup

            return collect_nxos_backup(self, prompt=self._read_prompt())
        if self.platform == "asa":
            from gai.drivers.asa import collect_asa_backup

            return collect_asa_backup(self, prompt=self._read_prompt())
        if self.platform == "ftd":
            from gai.drivers.ftd import collect_ftd_backup

            return collect_ftd_backup(self, prompt=self._read_prompt())
        if self.platform == "onyx":
            from gai.drivers.onyx import collect_onyx_backup

            return collect_onyx_backup(
                self,
                banner=self._read_banner(),
                prompt=self._read_prompt(),
            )
        raise NotImplementedError(
            f"backup() for platform {self.platform!r} is implemented in WP-20 T4-T7"
        )

    def close(self) -> None:
        self._connected = False
        self._release_lock()

    def __enter__(self) -> ReplayDriver:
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
            f"ReplayDriver(platform={self.platform!r}, host={self.host!r}, "
            f"directory={str(self.directory)!r}, connected={self._connected!r})"
        )

    def __str__(self) -> str:
        return f"ReplayDriver({self.platform}:{self.host})"
