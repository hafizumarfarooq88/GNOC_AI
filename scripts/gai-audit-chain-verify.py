#!/usr/bin/env python3
"""Verify the tamper-evident hash chain of gai.audit_log and update the daily anchor file.

Walks gai.audit_log in chain_seq order, checking for sequence gaps, prev_hash linkage,
row_hash integrity (recomputed in Python from the row's canonical JSON), and consistency
with the saved anchor file (/var/lib/gai-jobs/audit-chain-anchor.json). With --dry-run,
verifies the chain and anchor without updating the anchor file on disk.

Changes firewalls: no (reads the GAI database only)
Database locks: none

Before running:
- GAI_DATABASE_URL (or --database-url) points to the GAI PostgreSQL database at migration 0004+.

Examples:
    scripts/gai-audit-chain-verify.py
    scripts/gai-audit-chain-verify.py --json
    scripts/gai-audit-chain-verify.py --dry-run --anchor-file /var/lib/gai-jobs/audit-chain-anchor.json
"""
from __future__ import annotations

import argparse
import datetime
import sys
from pathlib import Path

from gai.db import DEFAULT_ANCHOR_PATH, connect, verify_audit_chain
from gai.results import DeviceResult, RunResult
from gai.script_common import build_parser, run

NAME = "gai-audit-chain-verify"


def main(args: argparse.Namespace) -> RunResult:
    """Verify the audit_log hash chain and return a RunResult."""
    started = datetime.datetime.now(datetime.UTC)
    with connect(args.database_url) as conn:
        res = verify_audit_chain(
            conn,
            anchor_path=args.anchor_file,
            dry_run=args.dry_run,
        )

    if args.output and not args.dry_run:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(res.model_dump_json(indent=2) + "\n", encoding="utf-8")

    finished = datetime.datetime.now(datetime.UTC)
    head_summary = (
        f"rows={res.row_count} head_chain_seq={res.head_chain_seq} "
        f"head_row_hash={res.head_row_hash}"
    )
    if res.ok:
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=finished,
            results=[
                DeviceResult(
                    device="gai.audit_log",
                    status="ok",
                    changes=[head_summary],
                )
            ],
        )

    return RunResult(
        collector=NAME,
        started_at=started,
        finished_at=finished,
        results=[
            DeviceResult(
                device="gai.audit_log",
                status="failed",
                changes=[head_summary],
                error=res.error,
            )
        ],
    )


def make_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = build_parser(description=__doc__ or "")
    parser.add_argument(
        "--database-url",
        default=None,
        help="PostgreSQL connection URL (default: GAI_DATABASE_URL)",
    )
    parser.add_argument(
        "--anchor-file",
        default=str(DEFAULT_ANCHOR_PATH),
        help=f"Path to the audit chain anchor file (default: {DEFAULT_ANCHOR_PATH})",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Write the verification detail JSON to this file",
    )
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
