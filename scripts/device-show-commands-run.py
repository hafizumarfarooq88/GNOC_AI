#!/usr/bin/env python3
"""Run fan-out allowlisted show-command sets across managed network devices.

Selects targets via ``--select site=..,platform=..,role=..``, ``--devices a,b``, or ``--all``,
resolves the active named command set (``--command-set NAME``) per device platform, validates every
command through ``gai.drivers.readonly.check`` before connecting, fans out up to
``GAI_BACKUP_PARALLEL`` (default 20) devices and at most ``GAI_BACKUP_PER_SITE`` (default 4) per
site, stores outputs via ``gai.configstore`` and ``gai.show_outputs``, records ``backup_jobs`` and
``backup_job_devices``, and prints one status line per device.

Changes firewalls: no (read-only allowlisted show/dir commands only)
Database locks: per-device advisory lock via gai.locks.device_lock for live connections

Before running:
- Ensure devices and command sets (for example ``baseline`` or ``l2-l3-state``) exist in Postgres,
  or pass a command-set file path with ``--command-set`` and ``--replay DIR`` / ``devices.toml``.

Examples:
    scripts/device-show-commands-run.py --all --command-set baseline --parallel 20 --json
    scripts/device-show-commands-run.py --select site=DC1,role=switch \\
        --command-set l2-l3-state --dry-run --json
    scripts/device-show-commands-run.py --devices sw-acc-01 --command-set docs/examples/command-sets/ios-baseline.txt \\
        --replay tests/fixtures/ios/cat9300-access --json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gai.backups.cli import execute_fanout_cli, make_show_parser  # noqa: E402
from gai.results import RunResult  # noqa: E402
from gai.script_common import run  # noqa: E402

NAME = "device-show-commands-run"


def main(args: argparse.Namespace) -> RunResult:
    return execute_fanout_cli(
        args,
        collector=NAME,
        kind="show",
        command_set_arg=args.command_set,
    )


def make_parser() -> argparse.ArgumentParser:
    return make_show_parser(__doc__ or "")


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
