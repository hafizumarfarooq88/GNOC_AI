"""Fixture recording utilities for FMC API and ASA CLI outputs.

Fetches real outputs from devices, sanitizes them completely in-memory,
and writes sanitized fixtures to disk. Raw output never touches disk.
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Literal

from gai.fmc.client import FmcClient
from gai.logging import get_logger
from gai.results import DeviceResult, RunResult
from gai.sanitize import Sanitizer, sanitize_content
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

# Everything `asa-firewall-config-collect.py` reads (so a recording replays a discovery), plus
# context an engineer or a test needs. The running configuration comes first: the names it
# defines are learned before any other output is sanitized.
DEFAULT_ASA_COMMANDS = [
    "show running-config",
    "show version",
    "show route",
    "show access-list",
    "show arp",
    "show ospf neighbor",
    "show bgp summary",
    "show eigrp neighbors",
    "show failover",
    "show nameif",
    "show interface ip brief",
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
    enable: Credential | None = None,
    port: int = 22,
) -> RunResult:
    """Record and sanitize ASA command outputs for test fixtures (read-only commands only).

    Every file of one recording shares one sanitizer, so a name or address maps the same way in
    all of them. Files are named after the sanitized command, as replay sessions expect: a
    packet-tracer command's real addresses never reach a file name.
    """
    from gai.asa.session import AsaSession, check_read_only, command_filename

    started_at = datetime.datetime.now(datetime.UTC)
    out_path = Path(out_dir)
    cmd_list = list(commands if commands is not None else DEFAULT_ASA_COMMANDS)
    for cmd in cmd_list:
        check_read_only(cmd)  # refuse before connecting
    if "show running-config" not in cmd_list:
        cmd_list.insert(0, "show running-config")  # needed to learn the names; not written
        keep_config = False
    else:
        cmd_list.remove("show running-config")
        cmd_list.insert(0, "show running-config")
        keep_config = True

    def done(status: Literal["ok", "failed"], changes: list[str], error: str | None = None) -> RunResult:
        return RunResult(collector="asa-command-outputs-record", started_at=started_at,
                         finished_at=datetime.datetime.now(datetime.UTC),
                         results=[DeviceResult(device=host, status=status, changes=changes, error=error)])

    if dry_run:
        logger.info("[dry-run] Would run %d ASA commands on %s and save to %s", len(cmd_list), host, out_path)
        return done("ok", [f"would run {cmd}" for cmd in cmd_list])

    sanitizer = Sanitizer()
    outputs: list[tuple[str, str]] = []
    try:
        with AsaSession(host, credential, enable, port=port, timeout=timeout) as asa:
            for cmd in cmd_list:
                logger.info("Executing: %s", cmd)
                outputs.append((cmd, asa.run(cmd)))
        # Sanitize everything in memory first: nothing is written unless every file is safe.
        files: list[tuple[str, str]] = []
        for i, (cmd, raw) in enumerate(outputs):
            clean = sanitize_content(str(raw), is_json=False, sanitizer=sanitizer)
            if i == 0 and not keep_config:
                continue
            files.append((command_filename(sanitizer.sanitize_text(cmd)), clean))
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed recording ASA commands from %s: %s", host, exc)
        return done("failed", [], error=str(exc))

    out_path.mkdir(parents=True, exist_ok=True)
    for name, clean in files:
        (out_path / name).write_text(clean, encoding="utf-8")
    return done("ok", [f"recorded {name}" for name, _ in files])
