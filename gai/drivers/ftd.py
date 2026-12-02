"""Cisco FTD CLISH driver, read-only guard, normalisation, secret masking, and batch runners."""
from __future__ import annotations

import datetime
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Literal

from gai.drivers.asa import (
    mask_asa_secrets,
    normalise_asa_config,
    normalise_asa_failover,
    normalise_asa_output,
    parse_asa_failover,
)
from gai.drivers.base import (
    ChannelTransport,
    ConfigArtifact,
    DeviceTarget,
    Driver,
    DriverCapability,
)
from gai.drivers.common import (
    add_platform_target_options,
    load_show_commands,
    normalise_lines,
    resolve_platform_targets,
    run_platform_backup_batch,
    run_platform_show_batch,
    sha256_hex,
)
from gai.drivers.detect import detect_os
from gai.drivers.readonly import ReadOnlyViolation
from gai.drivers.readonly import check as readonly_check
from gai.drivers.ssh import BaseSshDriver
from gai.results import DeviceResult, RunResult

FTD_PLATFORMS: frozenset[str] = frozenset({"ftd"})
BACKUP_COMMANDS: tuple[tuple[str, str], ...] = (
    ("running", "show running-config"),
    ("version", "show version"),
    ("failover", "show failover"),
)

_FTD_FORBIDDEN_CLISH_RE = re.compile(
    r"^\s*(?:expert|system\s+support|diagnostic-cli|enable|configure)\b",
    re.IGNORECASE,
)

_FTD_VERSION_STRIP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*failover\s+cluster\s+up\b.*$", re.IGNORECASE),
    re.compile(r"^\s*\S+\s+up\s+\d+\b.*$", re.IGNORECASE),
    re.compile(r"^\s*(?:system\s+)?up\s*time\s*:\s*.*$", re.IGNORECASE),
)


def check_ftd_command(command: str) -> str:
    """Validate an FTD CLISH command via ``gai.drivers.readonly.check('ftd', ...)``.

    Refuses ``expert``, ``system support``, ``configure``, ``diagnostic-cli``, ``enable``,
    and all write/redirect/control commands before any I/O.
    """
    if isinstance(command, str) and _FTD_FORBIDDEN_CLISH_RE.match(command):
        raise ReadOnlyViolation(f"Refused: FTD mode/config command {command.strip()!r} is not allowed")
    return readonly_check("ftd", command)


def normalise_ftd_config(text: str, *, prompt: str | None = None) -> str:
    """Normalise FTD CLISH ``show running-config`` (reusing ASA LINA config normalisation)."""
    return normalise_asa_config(text, prompt=prompt)


def normalise_ftd_version(text: str, *, prompt: str | None = None) -> str:
    """Normalise FTD ``show version`` output by stripping uptime lines, whitespace, and prompt."""
    return normalise_lines(text, prompt=prompt, strip_patterns=_FTD_VERSION_STRIP_PATTERNS)


def normalise_ftd_failover(text: str, *, prompt: str | None = None) -> str:
    """Normalise FTD ``show failover`` output (reusing ASA failover normalisation)."""
    return normalise_asa_failover(text, prompt=prompt)


def normalise_ftd_output(text: str, *, prompt: str | None = None) -> str:
    """Normalise generic FTD CLISH output (trailing whitespace and ``>`` prompt echoes)."""
    return normalise_asa_output(text, prompt=prompt)


def mask_ftd_secrets(text: str) -> str:
    """Mask FTD running-config secrets to ``<masked sha256:8>`` (reusing ASA LINA rules)."""
    return mask_asa_secrets(text)


def collect_ftd_backup(driver: Driver, *, prompt: str | None = None) -> list[ConfigArtifact]:
    """Run FTD backup commands strictly through ``driver.run()``, masking before returning."""
    raw_running = driver.run("show running-config")
    raw_version = driver.run("show version")
    raw_failover = driver.run("show failover")

    masked_running = mask_ftd_secrets(raw_running)
    masked_version = mask_ftd_secrets(raw_version)
    masked_failover = mask_ftd_secrets(raw_failover)

    os_info = detect_os(
        prompt=prompt or "",
        show_version=masked_version,
        expected_platform=driver.platform,
    )
    failover_meta = parse_asa_failover(masked_failover).to_metadata()
    collected_at = datetime.datetime.now(datetime.UTC)

    specs: list[tuple[Literal["running", "version", "failover"], str, str, str]] = [
        (
            "running",
            "show running-config",
            masked_running,
            normalise_ftd_config(masked_running, prompt=prompt),
        ),
        (
            "version",
            "show version",
            masked_version,
            normalise_ftd_version(masked_version, prompt=prompt),
        ),
        (
            "failover",
            "show failover",
            masked_failover,
            normalise_ftd_failover(masked_failover, prompt=prompt),
        ),
    ]

    artifacts: list[ConfigArtifact] = []
    for kind, cmd, masked_content, normalised in specs:
        artifacts.append(
            ConfigArtifact(
                kind=kind,
                content=masked_content,
                os_version=os_info.version,
                collected_at=collected_at,
                command=cmd,
                metadata={
                    "platform": driver.platform,
                    "raw_sha256": sha256_hex(masked_content),
                    "normalised_sha256": sha256_hex(normalised),
                    **failover_meta,
                },
            )
        )
    return artifacts


class FtdDriver(BaseSshDriver):
    """Read-only SSH driver for Cisco FTD CLISH (``cisco_ftd``, ``>`` prompt, never ``enable``)."""

    capabilities: frozenset[DriverCapability] = frozenset({"show", "backup"})
    pending_capabilities: frozenset[DriverCapability] = frozenset()

    def run(self, command: str) -> str:
        norm_cmd = check_ftd_command(command)
        return super().run(norm_cmd)

    def backup(self) -> list[ConfigArtifact]:
        return collect_ftd_backup(self, prompt=self._transport.prompt)


# ---------------------------------------------------------------------------
# Standalone script library helpers (used by scripts/ftd-config-backup.py & ftd-show-commands-run.py)
# ---------------------------------------------------------------------------


def add_ftd_target_options(parser: Any) -> None:
    """Attach shared FTD target and output CLI flags to ``parser``."""
    add_platform_target_options(
        parser,
        group_title="FTD target",
        platform_choices=("ftd",),
        platform_help="Device platform (ftd; optional with --host or --device)",
        default_platform="ftd",
    )


def resolve_ftd_targets(
    *,
    host: str | None = None,
    platform: str | None = None,
    devices: Sequence[str] | None = None,
    port: int = 22,
    cred_ref: str | None = None,
    enable_ref: str | None = None,
    replay: str | Path | None = None,
    inventory_path: str | None = None,
) -> tuple[list[DeviceTarget], list[DeviceResult]]:
    """Resolve CLI target options into ``DeviceTarget`` objects plus any pre-check errors."""
    return resolve_platform_targets(
        allowed_platforms=FTD_PLATFORMS,
        unsupported_label="an FTD device",
        default_platform="ftd",
        host=host,
        platform=platform,
        devices=devices,
        port=port,
        cred_ref=cred_ref,
        enable_ref=enable_ref,
        replay=replay,
        inventory_path=inventory_path,
    )


def run_ftd_backup_batch(
    targets: Sequence[DeviceTarget],
    *,
    pre_results: Sequence[DeviceResult] = (),
    output_dir: str | Path | None = None,
    dry_run: bool = False,
    lock_conn_provider: Callable[[DeviceTarget], Any] | None = None,
    transport_factory: Callable[[DeviceTarget], ChannelTransport] | None = None,
) -> RunResult:
    """Back up one or more FTD units via ``driver.backup()``, writing under ``output_dir``."""
    return run_platform_backup_batch(
        targets,
        collector="ftd-config-backup",
        commands=BACKUP_COMMANDS,
        normalise_config_fn=normalise_ftd_config,
        normalise_version_fn=normalise_ftd_version,
        normalise_output_fn=normalise_ftd_output,
        normalise_failover_fn=normalise_ftd_failover,
        pre_results=pre_results,
        output_dir=output_dir,
        dry_run=dry_run,
        lock_conn_provider=lock_conn_provider,
        transport_factory=transport_factory,
    )


def run_ftd_show_batch(
    targets: Sequence[DeviceTarget],
    *,
    command_set_path: str | Path | None = None,
    inline_commands: Sequence[str] | None = None,
    pre_results: Sequence[DeviceResult] = (),
    output_dir: str | Path | None = None,
    dry_run: bool = False,
    lock_conn_provider: Callable[[DeviceTarget], Any] | None = None,
    transport_factory: Callable[[DeviceTarget], ChannelTransport] | None = None,
) -> RunResult:
    """Run allowlisted FTD CLISH show commands across devices and mask secrets before writing."""
    checked = load_show_commands(command_set_path, inline_commands, platform="ftd")
    for cmd in checked:
        check_ftd_command(cmd)

    return run_platform_show_batch(
        targets,
        collector="ftd-show-commands-run",
        platform="ftd",
        mask_fn=mask_ftd_secrets,
        normalise_output_fn=normalise_ftd_output,
        command_set_path=command_set_path,
        inline_commands=inline_commands,
        pre_results=pre_results,
        output_dir=output_dir,
        dry_run=dry_run,
        lock_conn_provider=lock_conn_provider,
        transport_factory=transport_factory,
    )


__all__ = [
    "BACKUP_COMMANDS",
    "FTD_PLATFORMS",
    "FtdDriver",
    "add_ftd_target_options",
    "check_ftd_command",
    "collect_ftd_backup",
    "load_show_commands",
    "mask_ftd_secrets",
    "normalise_ftd_config",
    "normalise_ftd_failover",
    "normalise_ftd_output",
    "normalise_ftd_version",
    "resolve_ftd_targets",
    "run_ftd_backup_batch",
    "run_ftd_show_batch",
    "sha256_hex",
]
