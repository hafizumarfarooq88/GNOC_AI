#!/usr/bin/env python3
"""Write the FCR evidence report: a Word document for management and the approving engineer.

Reads the files the other GAI scripts left in one run folder (the request as read, the firewall
discovery, NetBox locations, and per flow the check, the packet-tracer evidence and the prepared
change) and writes, each named with the FCR number and the date and time (UTC) it was prepared,
so a new run never overwrites a report already shared:

- <FCR>_<YYYY-MM-DD_HHMM>UTC_evidence.docx: the decision, a summary, the request as read, per
  flow the proof (the configuration that decides it and the full packet-tracer output), the
  configuration for the whole FCR (existing objects reused, insertions ordered so line numbers
  stay correct), rollback, checks and an approval table;
- <FCR>_<YYYY-MM-DD_HHMM>UTC_review.md: the same in Markdown;
- <FCR>_<YYYY-MM-DD_HHMM>UTC_config.txt and ..._rollback.txt: the commands to approve and their
  rollback, only when something needs configuring.

Changes firewalls: no (reads and writes files only)
Database locks: none

Before running:
- A run folder from `run-all-asa-fcr-steps.py`, or the same files written by the scripts one by
  one (see gai/fcr/report.py for the file names).

Examples:
    scripts/fcr-reviewer-pack-export.py --run-dir output/fcr/FCR-2001
    scripts/fcr-reviewer-pack-export.py --run-dir output/fcr/FCR-2001 --output ~/FCR-2001.docx
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from gai.asa.cli import now, result
from gai.fcr.report import decision, load_run, render_docx, render_markdown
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
    prefix = run_dir / bundle.file_prefix
    docx = Path(args.output or f"{prefix}_evidence.docx")
    md = Path(f"{prefix}_review.md")
    text, _ = decision(bundle)
    plan = bundle.plan
    changes = [text, f"{len(bundle.flows)} flow(s); {len(plan.rules) if plan else 0} new rule(s), "
                     f"{max(len(plan.commands) - 1, 0) if plan else 0} configuration line(s) for the FCR"]
    if plan and plan.overrides:
        changes.append(f"{len(plan.overrides)} flow(s) override an explicit deny: kept apart, "
                       "separate approval")
    texts = {Path(f"{prefix}_config.txt"): plan.commands, Path(f"{prefix}_rollback.txt"): plan.rollback} \
        if plan and plan.commands else {}
    if args.dry_run:
        return result(NAME, bundle.fcr_id, started, [*changes, *[f"would write {p}" for p in (docx, md, *texts)]])
    md.write_text(render_markdown(bundle), encoding="utf-8")
    render_docx(bundle, docx)
    for path, lines in texts.items():
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return result(NAME, bundle.fcr_id, started, [*changes, *[f"wrote {p}" for p in (docx, md, *texts)]])


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--run-dir", required=True, help="Run folder, e.g. output/fcr/FCR-2001")
    parser.add_argument("--fcr", help="FCR number (default: from the intent file, else the folder name)")
    parser.add_argument("--description", help="One-line purpose (default: the FCR title)")
    parser.add_argument("--output", help="Word file to write (default <run-dir>/<FCR>_<date>_<time>UTC_evidence.docx)")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
