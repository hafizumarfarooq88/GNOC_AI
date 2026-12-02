#!/usr/bin/env python3
"""Compare two stored configuration versions for a device or FMC manager (unified or side-by-side).

Resolves ``--from`` and ``--to`` by version ID (integer) or UTC date/timestamp (latest version at
or before that date/time) from ``gai.config_versions``, reads the gzipped normalised snapshots from
``$GAI_JOBS/configs``, and renders a section-aware diff (top-level line + indented children for
IOS/IOS-XE/NX-OS/ASA/FTD/Onyx; rule/object ID for FMC canonical JSON).

Changes firewalls: no (reads GAI PostgreSQL and stored config files only)
Database locks: none

Before running:
- Set ``GAI_DATABASE_URL`` (or ``--database-url``) to the GAI database (``gai_worker`` or owner).
- Stored configuration files must exist under ``$GAI_JOBS/configs`` (or ``--configs-dir``).

Examples:
    scripts/device-config-diff.py --device sw-core-01 --from 2026-11-01 --to 2026-11-15
    scripts/device-config-diff.py --device sw-core-01 --from 12 --to 15 --side-by-side
    scripts/device-config-diff.py --device fmc-dc1 --from 2026-11-01 --to 2026-11-15 --json
"""
from __future__ import annotations

import argparse
import datetime
import logging
import sys
from pathlib import Path

import psycopg

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gai.configstore.diff import ConfigDiffResult, diff_device_versions  # noqa: E402
from gai.configstore.store import default_configs_root  # noqa: E402
from gai.db import connect as db_connect  # noqa: E402
from gai.logging import configure_logging  # noqa: E402
from gai.results import DeviceResult, RunResult  # noqa: E402
from gai.script_common import build_parser, run  # noqa: E402

NAME = "device-config-diff"


class DiffRunResult(RunResult):
    """RunResult carrying the structured ConfigDiffResult for ``--json`` consumers."""

    diff: ConfigDiffResult | None = None


DiffRunResult.model_rebuild()


def _resolve_device_arg(args: argparse.Namespace) -> str:
    if args.device_name:
        return str(args.device_name)
    if args.devices:
        if len(args.devices) > 1:
            raise ValueError("Specify only one device name")
        return str(args.devices[0])
    raise ValueError("Specify --device NAME")


def _run_diff(args: argparse.Namespace) -> DiffRunResult:
    started = datetime.datetime.now(datetime.UTC)
    target_name = _resolve_device_arg(args)
    configs_root = Path(args.configs_dir) if args.configs_dir else default_configs_root()

    if args.dry_run:
        return DiffRunResult(
            collector=NAME,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            results=[
                DeviceResult(
                    device=target_name,
                    status="ok",
                    changes=[
                        f"would diff {target_name} from={args.from_ref} to={args.to_ref} "
                        f"under {configs_root}"
                    ],
                )
            ],
        )

    try:
        with db_connect(args.database_url) as conn:
            diff_res = diff_device_versions(
                conn,
                device_name=target_name,
                from_selector=args.from_ref,
                to_selector=args.to_ref,
                kind=args.kind,
                configs_root=configs_root,
            )
    except (psycopg.Error, ValueError, OSError) as exc:
        return DiffRunResult(
            collector=NAME,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            results=[DeviceResult(device=target_name, status="failed", error=str(exc))],
        )

    rendered = diff_res.side_by_side if args.side_by_side else diff_res.unified
    if not rendered:
        rendered = f"# No differences between {diff_res.from_label} and {diff_res.to_label}\n"

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            diff_res.model_dump_json(indent=2) + "\n" if args.json else rendered,
            encoding="utf-8",
        )

    return DiffRunResult(
        collector=NAME,
        started_at=started,
        finished_at=datetime.datetime.now(datetime.UTC),
        diff=diff_res,
        results=[
            DeviceResult(
                device=diff_res.device or target_name,
                status="ok",
                changes=[
                    f"from=v{diff_res.from_version_id}",
                    f"to=v{diff_res.to_version_id}",
                    f"changed_lines={diff_res.changed_lines}",
                ],
            )
        ],
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    grp = parser.add_argument_group("Config diff options")
    grp.add_argument(
        "--device-name",
        default=None,
        help="Target device or FMC manager name (alternative to --device)",
    )
    grp.add_argument(
        "--from",
        dest="from_ref",
        required=True,
        metavar="DATE_OR_ID",
        help="Starting version ID or UTC date/timestamp (YYYY-MM-DD or ISO-8601)",
    )
    grp.add_argument(
        "--to",
        dest="to_ref",
        required=True,
        metavar="DATE_OR_ID",
        help="Ending version ID or UTC date/timestamp (YYYY-MM-DD or ISO-8601)",
    )
    grp.add_argument(
        "--kind",
        choices=("running", "startup", "fmc_policy_export", "fmc_system_backup"),
        default=None,
        help="Config kind (default: running for devices, fmc_policy_export for FMC managers)",
    )
    grp.add_argument(
        "--side-by-side",
        action="store_true",
        default=False,
        help="Render side-by-side comparison instead of unified diff",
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
        help="Write diff output (or JSON with --json) to FILE",
    )
    return parser


def main_cli(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    if args.json:
        return run(_run_diff, parser=parser, argv=argv)

    log_level = (
        logging.DEBUG
        if args.verbose >= 2
        else (logging.INFO if args.verbose == 1 else logging.WARNING)
    )
    configure_logging(log_level)
    res = _run_diff(args)
    if res.exit_code() != 0:
        for d in res.results:
            if d.error:
                sys.stderr.write(f"ERROR: {d.error}\n")
        return res.exit_code()

    if args.dry_run:
        sys.stdout.write("\n".join(res.results[0].changes) + "\n")
        return 0

    if res.diff is None:
        sys.stderr.write("ERROR: diff result was not produced\n")
        return 1
    rendered = res.diff.side_by_side if args.side_by_side else res.diff.unified
    if not rendered:
        rendered = f"# No differences between {res.diff.from_label} and {res.diff.to_label}\n"
    if not args.output:
        sys.stdout.write(rendered)
    else:
        sys.stderr.write(f"Wrote diff ({res.diff.changed_lines} changed line(s)) to {args.output}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main_cli())
