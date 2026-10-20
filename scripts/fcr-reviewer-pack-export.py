#!/usr/bin/env python3
"""Write the FCR evidence report: a Word document for management and the approving engineer, plus review.md.

Reads the files the other GAI scripts left in one run folder (the request as read, the firewall
discovery, NetBox locations, and per flow the check, the packet-tracer evidence and the prepared
change) and writes:

- <FCR>-evidence.docx: summary, the request as read, evidence per flow, the configuration for
  the whole FCR (objects once, insertions ordered so line numbers stay correct), rollback,
  checks and an approval table;
- review.md: the same in Markdown.

Changes firewalls: no (reads and writes files only)
Database locks: none

Before running:
- A run folder from `run-all-asa-fcr-steps.py`, or the same files written by the scripts one by
  one (see gai/fcr/report.py for the file names).

Examples:
    scripts/fcr-reviewer-pack-export.py --run-dir output/fcr/FCR-2001
    scripts/fcr-reviewer-pack-export.py --run-dir output/fcr/FCR-2001 --output ~/FCR-2001-evidence.docx
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from gai.asa.cli import now, result
from gai.fcr.report import combine_changes, load_run, render_docx, render_markdown, split_changes
from gai.results import RunResult
from gai.script_common import build_parser, run

NAME = "fcr-reviewer-pack-export"


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    run_dir = Path(args.run_dir)
    bundle = load_run(run_dir, args.fcr, args.description or "")
    if not bundle.flows:
        return result(NAME, bundle.fcr_id, started, [], status="failed",
                      error=f"no flow<N>-check.json files in {run_dir}: run the coverage check first")
    docx = Path(args.output or run_dir / f"{bundle.fcr_id}-evidence.docx")
    md = run_dir / "review.md"
    normal, overrides = split_changes(bundle)
    commands, _ = combine_changes(normal)
    changes = [f"{len(bundle.flows)} flow(s); {max(len(commands) - 1, 0)} configuration line(s) for the FCR"]
    if overrides:
        changes.append(f"{len(overrides)} flow(s) override an explicit deny: kept apart, separate approval")
    if args.dry_run:
        return result(NAME, bundle.fcr_id, started, [*changes, f"would write {docx} and {md}"])
    md.write_text(render_markdown(bundle), encoding="utf-8")
    render_docx(bundle, docx)
    return result(NAME, bundle.fcr_id, started, [*changes, f"wrote {docx}", f"wrote {md}"])


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--run-dir", required=True, help="Run folder, e.g. output/fcr/FCR-2001")
    parser.add_argument("--fcr", help="FCR number (default: from the intent file, else the folder name)")
    parser.add_argument("--description", help="One-line purpose (default: the FCR title)")
    parser.add_argument("--output", help="Word file to write (default <run-dir>/<FCR>-evidence.docx)")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
