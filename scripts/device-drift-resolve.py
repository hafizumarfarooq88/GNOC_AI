#!/usr/bin/env python3
"""Record an append-only drift resolution for a config_versions row and write an audit entry.

Appends a row to ``gai.drift_resolutions`` via ``gai.worker_resolve_drift`` (``linked_fcr``,
``expected`` with a mandatory non-empty ``--reason``, or ``reverted`` with ``--reverted-by``),
writes an ``audit_log`` row, and refreshes ``gai_config_drift_unresolved{device}`` metrics.

Changes firewalls: no (writes gai.drift_resolutions, gai.audit_log, and Prometheus textfile only)
Database locks: none

Before running:
- Set ``GAI_DATABASE_URL`` (or ``--database-url``) to the GAI database (``gai_worker`` or owner).
- Confirm the drifted version ID with ``device-drift-evidence-report.py`` or ``gai.config_versions``.

Examples:
    scripts/device-drift-resolve.py --version 42 --linked-fcr 17 --reason "Retrospective FCR"
    scripts/device-drift-resolve.py --version 43 --expected --reason "Scheduled key rotation"
    scripts/device-drift-resolve.py --version 44 --reverted-by 45 --json
"""
from __future__ import annotations

import argparse
import datetime
import getpass
import os
import sys
from pathlib import Path
from typing import Literal

import psycopg

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gai.configstore.drift import DriftResolutionResult, resolve_drift  # noqa: E402
from gai.db import connect as db_connect  # noqa: E402
from gai.results import DeviceResult, RunResult  # noqa: E402
from gai.script_common import build_parser, run  # noqa: E402

NAME = "device-drift-resolve"


class DriftResolveRunResult(RunResult):
    """RunResult carrying the recorded DriftResolutionResult."""

    resolution: DriftResolutionResult | None = None


DriftResolveRunResult.model_rebuild()


def _default_actor() -> str:
    env_actor = os.environ.get("GAI_ACTOR", "").strip()
    if env_actor:
        return env_actor
    try:
        return getpass.getuser() or "cli"
    except (OSError, KeyError):
        return "cli"


def main(args: argparse.Namespace) -> DriftResolveRunResult:
    started = datetime.datetime.now(datetime.UTC)
    resolution: Literal["linked_fcr", "expected", "reverted"]
    if args.linked_fcr is not None:
        resolution = "linked_fcr"
    elif args.expected:
        resolution = "expected"
    elif args.reverted_by is not None:
        resolution = "reverted"
    else:
        raise ValueError("Specify exactly one of --linked-fcr ID, --expected, or --reverted-by VERSION")

    clean_reason = args.reason.strip() if args.reason is not None else None
    if resolution == "expected" and not clean_reason:
        raise ValueError('Resolution "--expected" requires a non-empty --reason TEXT')
    if resolution == "reverted" and args.reverted_by == args.version:
        raise ValueError("--reverted-by VERSION must differ from --version")

    actor = (args.resolved_by or _default_actor()).strip() or "cli"
    metrics_path = Path(args.metrics_file) if args.metrics_file else None

    if args.dry_run:
        # QA-C-18: report a missing version in the dry run, as the real run would.
        if args.database_url or os.environ.get("GAI_DATABASE_URL", "").strip():
            with db_connect(args.database_url) as conn:
                found = conn.execute(
                    "SELECT 1 FROM gai.config_versions WHERE id = %s", (args.version,)
                ).fetchone()
            if found is None:
                raise ValueError(f"config version {args.version} does not exist")
        return DriftResolveRunResult(
            collector=NAME,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            results=[
                DeviceResult(
                    device=f"version:{args.version}",
                    status="ok",
                    changes=[
                        f"would resolve v{args.version} as {resolution} by {actor}"
                    ],
                )
            ],
        )

    try:
        with db_connect(args.database_url) as conn:
            res = resolve_drift(
                conn,
                version_id=args.version,
                resolution=resolution,
                fcr_id=args.linked_fcr,
                reverted_by_version_id=args.reverted_by,
                reason=clean_reason,
                resolved_by=actor,
                metrics_file=metrics_path,
            )
    except (psycopg.Error, ValueError, OSError) as exc:
        return DriftResolveRunResult(
            collector=NAME,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            results=[DeviceResult(device=f"version:{args.version}", status="failed", error=str(exc))],
        )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(res.model_dump_json(indent=2) + "\n", encoding="utf-8")

    return DriftResolveRunResult(
        collector=NAME,
        started_at=started,
        finished_at=datetime.datetime.now(datetime.UTC),
        resolution=res,
        results=[
            DeviceResult(
                device=f"version:{args.version}",
                status="ok",
                changes=[
                    f"resolution_id={res.resolution_id}",
                    f"type={res.resolution}",
                    f"unresolved_total={res.unresolved_count}",
                ],
            )
        ],
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    grp = parser.add_argument_group("Drift resolution options")
    grp.add_argument(
        "--version",
        type=int,
        required=True,
        metavar="N",
        help="ID of the drifted gai.config_versions row",
    )
    mode = grp.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--linked-fcr",
        type=int,
        metavar="ID",
        default=None,
        help="Resolve drift by linking to FCR ID in gai.fcrs",
    )
    mode.add_argument(
        "--expected",
        action="store_true",
        default=False,
        help="Resolve drift as an expected change (requires --reason)",
    )
    mode.add_argument(
        "--reverted-by",
        type=int,
        metavar="VERSION",
        default=None,
        help="Resolve drift as reverted by a later config_versions ID",
    )
    grp.add_argument(
        "--reason",
        default=None,
        metavar="TEXT",
        help="Explanation (required for --expected)",
    )
    grp.add_argument(
        "--resolved-by",
        default=None,
        metavar="USER",
        help="Engineer or actor name recorded in drift_resolutions and audit_log",
    )
    grp.add_argument(
        "--metrics-file",
        default=None,
        metavar="FILE",
        help="Prometheus textfile path (default: $GAI_JOBS/metrics/config_drift.prom)",
    )
    grp.add_argument(
        "--database-url",
        default=None,
        help="PostgreSQL connection URL (default: GAI_DATABASE_URL)",
    )
    grp.add_argument(
        "--output",
        default=None,
        metavar="FILE",
        help="Write resolution JSON to FILE",
    )
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
