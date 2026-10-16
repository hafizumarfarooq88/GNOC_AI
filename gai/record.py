"""Fixture recording utilities for FMC API and ASA CLI outputs.

Fetches real outputs from devices, sanitizes them completely in-memory,
and writes sanitized fixtures to disk. Raw output never touches disk.
"""
from __future__ import annotations

import datetime
from pathlib import Path
from typing import Any

import netmiko
import requests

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
        # 1. Authenticate to FMC
        token_url = f"https://{host}/api/fmc_platform/v1/auth/generatetoken"
        auth_resp = requests.post(
            token_url,
            auth=(credential.username, credential.password),
            verify=verify,
            timeout=timeout,
        )
        auth_resp.raise_for_status()

        token = auth_resp.headers.get("X-auth-access-token")
        domain_uuid = auth_resp.headers.get("DOMAIN_UUID", "")
        if not token:
            raise ValueError("FMC authentication succeeded but no X-auth-access-token header returned")

        headers = {"X-auth-access-token": token, "Accept": "application/json"}
        out_path.mkdir(parents=True, exist_ok=True)
        recorded_changes: list[str] = []

        # 2. Fetch, sanitize, and save each endpoint
        for ep in endpoint_list:
            ep_name = ep["name"]
            path = ep["path"].replace("{domain}", domain_uuid)
            url = f"https://{host}{path}"

            logger.info("Fetching FMC endpoint: %s", ep_name)
            resp = requests.get(url, headers=headers, verify=verify, timeout=timeout)
            resp.raise_for_status()

            # Sanitize in memory before writing
            sanitized = sanitize_content(resp.text, is_json=True)
            target_file = out_path / f"{ep_name}.json"
            target_file.write_text(sanitized, encoding="utf-8")
            recorded_changes.append(f"recorded {ep_name}.json")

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
