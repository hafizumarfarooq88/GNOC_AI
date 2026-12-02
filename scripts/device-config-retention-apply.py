#!/usr/bin/env python3
"""Apply gai.retention_policy to stored config versions, show outputs, and gzipped files.

Runs in dry-run mode by default; pass ``--execute`` to actually delete expired database rows and
unreferenced ``.txt.gz`` / ``.raw.txt.gz`` files. Keeps all versions for 90 days, one per week up
to 1 year, and one per month thereafter, while always protecting the latest 10 config versions,
FCR-linked versions, drift-resolved versions, and the latest show output per device and command.

Changes firewalls: no (deletes expired GAI database rows and stored backup files only)
Database locks: none

Before running:
- Set ``GAI_DATABASE_URL`` (or ``--database-url``) to the GAI database (``gai_worker`` or owner).
- Verify ``--configs-dir`` (default ``$GAI_JOBS/configs``) matches the backup directory.

Examples:
    scripts/device-config-retention-apply.py --json
    scripts/device-config-retention-apply.py --dry-run --json
    scripts/device-config-retention-apply.py --execute --json
"""
from __future__ import annotations

import argparse
import datetime
import os
import sys
from pathlib import Path

import psycopg

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gai.configstore.retention import RetentionSummary, apply_retention  # noqa: E402
from gai.configstore.store import default_configs_root  # noqa: E402
from gai.db import connect as db_connect  # noqa: E402
from gai.results import DeviceResult, RunResult  # noqa: E402
from gai.script_common import build_parser, run  # noqa: E402

NAME = "device-config-retention-apply"


class RetentionRunResult(RunResult):
    """RunResult carrying the RetentionSummary payload."""

    retention: RetentionSummary | None = None


RetentionRunResult.model_rebuild()


def main(args: argparse.Namespace) -> RetentionRunResult:
    started = datetime.datetime.now(datetime.UTC)
    # Default is dry-run unless --execute is passed (and --dry-run forces dry-run).
    effective_dry_run = True if args.dry_run or not args.execute else False
    configs_root = Path(args.configs_dir) if args.configs_dir else default_configs_root()
    db_url = args.database_url or os.environ.get("GAI_DATABASE_URL")

    if not db_url:
        if effective_dry_run:
            summary = RetentionSummary(dry_run=True)
            return RetentionRunResult(
                collector=NAME,
                started_at=started,
                finished_at=datetime.datetime.now(datetime.UTC),
                retention=summary,
                results=[
                    DeviceResult(
                        device="retention_policy",
                        status="ok",
                        changes=["dry-run (GAI_DATABASE_URL unset; no rows evaluated)"],
                    )
                ],
            )
        return RetentionRunResult(
            collector=NAME,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            results=[
                DeviceResult(
                    device="retention_policy",
                    status="failed",
                    error="GAI_DATABASE_URL is required with --execute",
                )
            ],
        )

    try:
        with db_connect(db_url) as conn:
            summary = apply_retention(
                conn,
                configs_root=configs_root,
                dry_run=effective_dry_run,
                actor=NAME,
            )
    except (psycopg.Error, ValueError, OSError) as exc:
        return RetentionRunResult(
            collector=NAME,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            results=[DeviceResult(device="retention_policy", status="failed", error=str(exc))],
        )

    if args.output and not effective_dry_run:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(summary.model_dump_json(indent=2) + "\n", encoding="utf-8")

    mode_lbl = "dry-run" if effective_dry_run else "executed"
    return RetentionRunResult(
        collector=NAME,
        started_at=started,
        finished_at=datetime.datetime.now(datetime.UTC),
        retention=summary,
        results=[
            DeviceResult(
                device="retention_policy",
                status="ok",
                changes=[
                    f"mode={mode_lbl}",
                    f"config_versions={summary.config_versions_deleted}/{summary.config_versions_evaluated}",
                    f"show_outputs={summary.show_outputs_deleted}/{summary.show_outputs_evaluated}",
                    f"files_deleted={summary.files_deleted}",
                ],
            )
        ],
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    grp = parser.add_argument_group("Retention options")
    grp.add_argument(
        "--execute",
        action="store_true",
        default=False,
        help="Delete expired DB rows and unreferenced files (default is dry-run)",
    )
    grp.add_argument(
        "--configs-dir",
        metavar="DIR",
        default=None,
        help="Config backup root directory (default: $GAI_JOBS/configs)",
    )
    grp.add_argument(
        "--database-url",
        default=None,
        help="PostgreSQL connection URL (default: GAI_DATABASE_URL)",
    )
    grp.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Write retention summary JSON to FILE",
    )
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
