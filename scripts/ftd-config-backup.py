#!/usr/bin/env python3
"""Back up Cisco FTD CLISH configurations, version, and failover state into masked artifacts.

Connects to the FTD CLISH (``>`` prompt, ``cisco_ftd``), runs ``show running-config``,
``show version``, and ``show failover`` through the read-only driver layer (never ``expert``,
``system support``, ``configure``, ``diagnostic-cli``, or ``enable``), masks secrets before
writing, records failover active/standby state in metadata, and writes masked raw artifacts,
normalised copies, and ``manifest.json`` under ``--output``. Each unit of an HA pair is backed
up as a separate inventory device.

Changes firewalls: no (read-only show commands only; writes files under --output only)
Database locks: optional per-device advisory lock via gai.locks.device_lock when GAI_DATABASE_URL is set

Before running:
- Either pass ``--host H`` (with ``--cred-ref`` or ``--replay DIR``), or pass
  one or more ``--device NAME`` flags configured in ``devices.toml`` (``GAI_DEVICES``).
- Ensure credentials exist in the configured secret backend (``gai.secrets``) when using SSH.

Examples:
    scripts/ftd-config-backup.py --host ftd-dc1-pri.example.com --platform ftd \\
        --cred-ref ftd-ro --output output/ftd-backups
    scripts/ftd-config-backup.py --host ftd-dc1-pri.example.com --platform ftd \\
        --replay tests/fixtures/ftd/ftd-ha-pri --output output/ftd-backups --json
    scripts/ftd-config-backup.py --device ftd-dc1-pri --device ftd-dc1-sec --dry-run --json
"""
from __future__ import annotations

import argparse
import datetime
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gai.drivers.ftd import (  # noqa: E402
    add_ftd_target_options,
    resolve_ftd_targets,
    run_ftd_backup_batch,
)
from gai.inventory import InventoryError  # noqa: E402
from gai.results import DeviceResult, RunResult  # noqa: E402
from gai.script_common import build_parser, run  # noqa: E402

NAME = "ftd-config-backup"


def main(args: argparse.Namespace) -> RunResult:
    started = datetime.datetime.now(datetime.UTC)
    try:
        targets, pre_results = resolve_ftd_targets(
            host=args.host,
            platform=args.platform,
            devices=args.devices,
            port=args.port,
            cred_ref=args.cred_ref,
            enable_ref=args.enable_ref,
            replay=args.replay,
            inventory_path=args.inventory,
        )
    except (InventoryError, ValueError) as exc:
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            results=[DeviceResult(device="target", status="failed", error=str(exc))],
        )

    return run_ftd_backup_batch(
        targets,
        pre_results=pre_results,
        output_dir=args.output,
        dry_run=args.dry_run,
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    add_ftd_target_options(parser)
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
