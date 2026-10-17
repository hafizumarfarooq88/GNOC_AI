"""Fixture recording utilities for FMC API and ASA CLI outputs.

Fetches real outputs from devices, sanitizes them completely in-memory,
and writes sanitized fixtures to disk. Raw output never touches disk.
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Any

import netmiko

from gai.fmc.client import FmcClient
from gai.logging import get_logger
from gai.results import DeviceResult, RunResult
from gai.sanitize import sanitize_content
from gai.secrets import Credential

logger = get_logger("gai.record")

DEFAULT_FMC_ENDPOINTS = [
    {"name": "server_version", "path": "/api/fmc_platform/v1/info/serverversion"},
    {
        "name": "devices",
        "path": "/api/fmc_config/v1/domain/{domain}/devices/devicerecords?expanded=true",
    },
    {
        "name": "ha_pairs",
        "path": "/api/fmc_config/v1/domain/{domain}/devicehapairs/ftddevicehapairs?expanded=true",
    },
    {
        "name": "policy_assignments",
        "path": "/api/fmc_config/v1/domain/{domain}/assignment/policyassignments?expanded=true",
    },
    {
        "name": "security_zones",
        "path": "/api/fmc_config/v1/domain/{domain}/object/securityzones?expanded=true",
    },
    {"name": "smart_licenses", "path": "/api/fmc_platform/v1/license/smartlicenses"},
]

DEFAULT_ASA_COMMANDS = [
    "show version",
    "show running-config",
    "show failover",
    "show nameif",
    "show interface ip brief",
    "show route",
    "show ip address",
]


def record_fmc_api(
    host: str,
    credential: Credential,
    out_dir: Path | str,
    endpoints: list[dict[str, str]] | None = None,
    verify: bool | str = True,
    dry_run: bool = False,
    timeout: int = 30,
) -> RunResult:
    """Record and sanitize FMC API responses for test fixtures."""
    started_at = datetime.datetime.now(datetime.UTC)
    out_path = Path(out_dir)
    endpoint_list = endpoints if endpoints is not None else DEFAULT_FMC_ENDPOINTS

    if dry_run:
        logger.info(
            "[dry-run] Would record %d FMC endpoints from %s to %s",
            len(endpoint_list),
            host,
            out_path,
        )
        dry_changes = [f"would record {ep['name']}" for ep in endpoint_list]
        finished_at = datetime.datetime.now(datetime.UTC)
        return RunResult(
            collector="fmc-api-responses-record",
            started_at=started_at,
            finished_at=finished_at,
            results=[DeviceResult(device=host, status="ok", changes=dry_changes)],
        )

    try:
        # FmcClient logs out (revokes its token) on exit, error and cancellation, and refuses
        # anything but GETs and the token endpoints.
        with FmcClient(host, credential, verify=verify, timeout=timeout) as fmc:
            out_path.mkdir(parents=True, exist_ok=True)
            recorded_changes: list[str] = []
            for ep in endpoint_list:
                ep_name = ep["name"]
                path = ep["path"]
                if "{domain}" in path:
                    path = path.replace("{domain}", fmc.domain_uuid())

                logger.info("Fetching FMC endpoint: %s", ep_name)
                # Every page is recorded, so a fixture is never a silently truncated list.
                for page_no, page in enumerate(fmc.get_pages(path, expanded=False), start=1):
                    name = ep_name if page_no == 1 else f"{ep_name}_page{page_no}"
                    # Sanitize in memory before writing
                    sanitized = sanitize_content(json.dumps(page, indent=2), is_json=True)
                    (out_path / f"{name}.json").write_text(sanitized, encoding="utf-8")
                    recorded_changes.append(f"recorded {name}.json")

        finished_at = datetime.datetime.now(datetime.UTC)
        return RunResult(
            collector="fmc-api-responses-record",
            started_at=started_at,
            finished_at=finished_at,
            results=[DeviceResult(device=host, status="ok", changes=recorded_changes)],
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed recording FMC API from %s: %s", host, exc)
        finished_at = datetime.datetime.now(datetime.UTC)
        return RunResult(
            collector="fmc-api-responses-record",
            started_at=started_at,
            finished_at=finished_at,
            results=[DeviceResult(device=host, status="failed", error=str(exc))],
        )


def record_asa_outputs(
    host: str,
    credential: Credential,
    out_dir: Path | str,
    commands: list[str] | None = None,
    dry_run: bool = False,
    timeout: int = 30,
) -> RunResult:
    """Record and sanitize ASA command outputs for test fixtures."""
    started_at = datetime.datetime.now(datetime.UTC)
    out_path = Path(out_dir)
    cmd_list = commands if commands is not None else DEFAULT_ASA_COMMANDS

    if dry_run:
        logger.info(
            "[dry-run] Would run %d ASA commands on %s and save to %s",
            len(cmd_list),
            host,
            out_path,
        )
        dry_changes = [f"would run {cmd}" for cmd in cmd_list]
        finished_at = datetime.datetime.now(datetime.UTC)
        return RunResult(
            collector="asa-command-outputs-record",
            started_at=started_at,
            finished_at=finished_at,
            results=[DeviceResult(device=host, status="ok", changes=dry_changes)],
        )

    try:
        device_params: dict[str, Any] = {
            "device_type": "cisco_asa",
            "host": host,
            "username": credential.username,
            "password": credential.password,
            "timeout": timeout,
        }
        logger.info("Connecting to ASA via SSH: %s", host)
        conn = netmiko.ConnectHandler(**device_params)
        out_path.mkdir(parents=True, exist_ok=True)
        recorded_changes: list[str] = []

        for cmd in cmd_list:
            logger.info("Executing: %s", cmd)
            raw_output = conn.send_command(cmd)
            # Sanitize in memory before writing to disk
            sanitized = sanitize_content(str(raw_output), is_json=False)
            filename = cmd.replace(" ", "_") + ".txt"
            target_file = out_path / filename
            target_file.write_text(sanitized, encoding="utf-8")
            recorded_changes.append(f"recorded {filename}")

        conn.disconnect()
        finished_at = datetime.datetime.now(datetime.UTC)
        return RunResult(
            collector="asa-command-outputs-record",
            started_at=started_at,
            finished_at=finished_at,
            results=[DeviceResult(device=host, status="ok", changes=recorded_changes)],
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed recording ASA commands from %s: %s", host, exc)
        finished_at = datetime.datetime.now(datetime.UTC)
        return RunResult(
            collector="asa-command-outputs-record",
            started_at=started_at,
            finished_at=finished_at,
            results=[DeviceResult(device=host, status="failed", error=str(exc))],
        )
