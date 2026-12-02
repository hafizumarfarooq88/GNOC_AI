#!/usr/bin/env python3
"""Back up Cisco ASA configurations, version, and failover state into masked local artifacts.

Collects ``show running-config`` (or ``more system:running-config`` when
``GAI_ASA_BACKUP_UNMASKED=1`` and permitted, falling back to ``show running-config`` on error),
``show version``, and ``show failover`` through the dual-guarded read-only driver layer, masks
real secrets while keeping ``*****`` placeholders, records active/standby failover state in
metadata, and saves masked raw artifacts, normalised copies, and ``manifest.json`` under
``--output``. Each security context is backed up as its own inventory device; ``changeto`` is
never used.

Changes firewalls: no (read-only show commands only; writes files under --output only)
Database locks: optional per-device advisory lock via gai.locks.device_lock when GAI_DATABASE_URL is set

Before running:
- Either pass ``--host H`` (with ``--cred-ref`` or ``--replay DIR``), or pass
  one or more ``--device NAME`` flags configured in ``devices.toml`` (``GAI_DEVICES``).
- Ensure credentials exist in the configured secret backend (``gai.secrets``) when using SSH.

Examples:
    scripts/asa-config-backup.py --host fw-edge-01.example.com --platform asa \\
        --cred-ref asa-ro --enable-ref asa-en --output output/asa-backups
    scripts/asa-config-backup.py --host fw-edge-01.example.com --platform asa \\
        --replay tests/fixtures/asa/asa-edge-01 --output output/asa-backups --json
    scripts/asa-config-backup.py --device fw-edge-01 --device fw-ctx-prod --dry-run --json
"""
from __future__ import annotations

import argparse
import datetime
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gai.drivers.asa import (  # noqa: E402
    add_asa_target_options,
    resolve_asa_targets,
    run_asa_backup_batch,
)
from gai.inventory import InventoryError  # noqa: E402
from gai.results import DeviceResult, RunResult  # noqa: E402
from gai.script_common import build_parser, run  # noqa: E402

NAME = "asa-config-backup"


def main(args: argparse.Namespace) -> RunResult:
    started = datetime.datetime.now(datetime.UTC)
    try:
        targets, pre_results = resolve_asa_targets(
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

    return run_asa_backup_batch(
        targets,
        pre_results=pre_results,
        output_dir=args.output,
        dry_run=args.dry_run,
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    add_asa_target_options(parser)
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
