#!/usr/bin/env python3
"""Generate a per-device configuration-integrity and drift evidence report in CSV or printable HTML.

Lists every changed version per device with its matched FCR (FCR number, GCR, GNOC CR) or drift
resolution (marking unresolved drifted versions explicitly), backup coverage percentage (days with
a successful backup / days in period), and startup vs running mismatch for IOS, NX-OS, and ASA.

Changes firewalls: no (reads GAI PostgreSQL only)
Database locks: none

Before running:
- Set ``GAI_DATABASE_URL`` (or ``--database-url``) to the GAI database (``gai_worker`` or owner).

Examples:
    scripts/device-drift-evidence-report.py --from 2026-11-01 --to 2026-11-30 --format csv
    scripts/device-drift-evidence-report.py --from 2026-11-01 --to 2026-11-30 --site dc1 \\
        --format html --output /tmp/drift-evidence.html
    scripts/device-drift-evidence-report.py --from 2026-11-01 --to 2026-11-30 --json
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

from gai.configstore.report import (  # noqa: E402
    EvidenceReport,
    build_evidence_report,
    render_evidence_csv,
    render_evidence_html,
)
from gai.db import connect as db_connect  # noqa: E402
from gai.logging import configure_logging  # noqa: E402
from gai.results import DeviceResult, RunResult  # noqa: E402
from gai.script_common import build_parser, run  # noqa: E402

NAME = "device-drift-evidence-report"


class EvidenceReportRunResult(RunResult):
    """RunResult carrying the structured EvidenceReport for ``--json`` consumers."""

    report: EvidenceReport | None = None
    rendered_format: str | None = None


EvidenceReportRunResult.model_rebuild()


def _run_report(args: argparse.Namespace) -> EvidenceReportRunResult:
    started = datetime.datetime.now(datetime.UTC)
    if args.dry_run:
        return EvidenceReportRunResult(
            collector=NAME,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            rendered_format=args.format,
            results=[
                DeviceResult(
                    device="evidence_report",
                    status="ok",
                    changes=[
                        f"would generate {args.format} report from={args.from_date} to={args.to_date} "
                        f"site={args.site or 'all'}"
                    ],
                )
            ],
        )

    try:
        with db_connect(args.database_url) as conn:
            report = build_evidence_report(
                conn,
                from_at=args.from_date,
                to_at=args.to_date,
                site=args.site,
                devices=args.devices,
            )
    except (psycopg.Error, ValueError, OSError) as exc:
        return EvidenceReportRunResult(
            collector=NAME,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            results=[DeviceResult(device="evidence_report", status="failed", error=str(exc))],
        )

    rendered = render_evidence_html(report) if args.format == "html" else render_evidence_csv(report)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            report.model_dump_json(indent=2) + "\n" if args.json else rendered,
            encoding="utf-8",
        )

    total_changes = sum(len(d.changed_versions) for d in report.devices)
    unresolved = sum(
        1 for d in report.devices for cv in d.changed_versions if cv.status == "unresolved"
    )
    return EvidenceReportRunResult(
        collector=NAME,
        started_at=started,
        finished_at=datetime.datetime.now(datetime.UTC),
        report=report,
        rendered_format=args.format,
        results=[
            DeviceResult(
                device="evidence_report",
                status="ok",
                changes=[
                    f"devices={len(report.devices)}",
                    f"changed_versions={total_changes}",
                    f"unresolved_drift={unresolved}",
                ],
            )
        ],
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    grp = parser.add_argument_group("Evidence report options")
    grp.add_argument(
        "--from",
        dest="from_date",
        required=True,
        metavar="DATE",
        help="Start UTC date or ISO-8601 timestamp (YYYY-MM-DD)",
    )
    grp.add_argument(
        "--to",
        dest="to_date",
        required=True,
        metavar="DATE",
        help="End UTC date or ISO-8601 timestamp (YYYY-MM-DD)",
    )
    grp.add_argument(
        "--site",
        default=None,
        help="Limit report to devices at a specific site",
    )
    grp.add_argument(
        "--format",
        choices=("csv", "html"),
        default="csv",
        help="Output format when --json is not set (default: csv)",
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
        help="Write rendered CSV/HTML (or JSON with --json) to FILE",
    )
    return parser


def main_cli(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    if args.json:
        return run(_run_report, parser=parser, argv=argv)

    log_level = (
        logging.DEBUG
        if args.verbose >= 2
        else (logging.INFO if args.verbose == 1 else logging.WARNING)
    )
    configure_logging(log_level)
    res = _run_report(args)
    if res.exit_code() != 0:
        for d in res.results:
            if d.error:
                sys.stderr.write(f"ERROR: {d.error}\n")
        return res.exit_code()

    if args.dry_run:
        sys.stdout.write("\n".join(res.results[0].changes) + "\n")
        return 0

    if res.report is None:
        sys.stderr.write("ERROR: evidence report was not produced\n")
        return 1
    rendered = render_evidence_html(res.report) if args.format == "html" else render_evidence_csv(res.report)
    if not args.output:
        sys.stdout.write(rendered)
    else:
        sys.stderr.write(
            f"Wrote {args.format.upper()} evidence report ({len(res.report.devices)} device(s)) "
            f"to {args.output}\n"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main_cli())
