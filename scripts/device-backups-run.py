#!/usr/bin/env python3
"""Run fan-out configuration backups across managed network devices and FMC managers.

Selects targets via ``--select site=..,platform=..,role=..``, ``--devices a,b``, or ``--all``,
runs up to ``GAI_BACKUP_PARALLEL`` (default 20) devices concurrently and at most
``GAI_BACKUP_PER_SITE`` (default 4) per site by calling the per-platform driver/FMC library
functions (never shelling out), verifies SSH host keys via ``gai.sshkeys``, stores deduplicated
versions through ``gai.configstore``, records ``backup_jobs`` and ``backup_job_devices``, and
prints one status line per device.

Changes firewalls: no (read-only show commands and FMC GET exports only)
Database locks: per-device advisory lock via gai.locks.device_lock for live connections

Before running:
- Ensure devices are synced into Postgres (``netbox-device-inventory-export.py --apply``) or
  configured in ``devices.toml`` (``GAI_DEVICES``), or pass ``--replay DIR`` for offline fixtures.
- Set ``GAI_SSH_KNOWN_HOSTS`` / ``GAI_SSH_HOST_KEY_MODE`` and credentials in ``gai.secrets`` for live SSH.

Examples:
    scripts/device-backups-run.py --all --kind all --parallel 20 --json
    scripts/device-backups-run.py --select site=DC1,platform=nxos --kind running --dry-run --json
    scripts/device-backups-run.py --devices sw-acc-01,asa-edge-01 --replay tests/fixtures \\
        --configs-dir output/configs --json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gai.backups.cli import execute_fanout_cli, make_backups_parser  # noqa: E402
from gai.results import RunResult  # noqa: E402
from gai.script_common import run  # noqa: E402

NAME = "device-backups-run"


def main(args: argparse.Namespace) -> RunResult:
    return execute_fanout_cli(
        args,
        collector=NAME,
        kind="config",
        backup_kind=args.kind,
    )


def make_parser() -> argparse.ArgumentParser:
    return make_backups_parser(__doc__ or "")


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
