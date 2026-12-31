#!/usr/bin/env python3
"""Run allowlisted read-only CLISH show commands on Cisco FTD devices.

Accepts commands only from a named command-set file (``--command-set``) or repeated
``--command`` flags, validates every command through ``gai.drivers.readonly.check('ftd', ...)``
before any connection (refusing ``expert``, ``system support``, ``configure``,
``diagnostic-cli``, and ``enable``), masks secrets in output, and writes results under
``--output`` only.

Changes firewalls: no (read-only show commands only; writes files under --output only)
Database locks: optional per-device advisory lock via gai.locks.device_lock when GAI_DATABASE_URL is set

Before running:
- Either pass ``--host H`` (with ``--cred-ref`` or ``--replay DIR``), or pass
  one or more ``--device NAME`` flags configured in ``devices.toml`` (``GAI_DEVICES``).
- Provide at least one command via ``--command-set FILE`` (text, JSON, or YAML) or ``--command``.

Examples:
    scripts/ftd-show-commands-run.py --host ftd-dc1-pri.example.com --platform ftd \\
        --cred-ref ftd-ro --command "show version" --command "show failover" \\
        --output output/ftd-show --json
    scripts/ftd-show-commands-run.py --host ftd-dc1-pri.example.com --platform ftd \\
        --replay tests/fixtures/ftd/ftd-ha-pri --command-set docs/examples/command-sets/ftd-baseline.txt \\
        --output output/ftd-show --json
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
    run_ftd_show_batch,
)
from gai.drivers.readonly import ReadOnlyViolation  # noqa: E402
from gai.inventory import InventoryError  # noqa: E402
from gai.results import DeviceResult, RunResult  # noqa: E402
from gai.script_common import build_parser, run  # noqa: E402

NAME = "ftd-show-commands-run"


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
        return run_ftd_show_batch(
            targets,
            command_set_path=args.command_set,
            inline_commands=args.commands,
            pre_results=pre_results,
            output_dir=args.output,
            dry_run=args.dry_run,
        )
    except (InventoryError, ReadOnlyViolation, ValueError, OSError) as exc:
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            results=[DeviceResult(device="show-commands", status="failed", error=str(exc))],
        )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    add_ftd_target_options(parser)
    parser.add_argument(
        "--command-set",
        metavar="FILE",
        help="Named command set file (text lines, JSON, or YAML) of read-only show commands",
    )
    parser.add_argument(
        "--command",
        action="append",
        dest="commands",
        metavar="CMD",
        default=None,
        help="Read-only show command to run (repeatable; validated through FTD read-only guard)",
    )
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
