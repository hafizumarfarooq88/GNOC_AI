#!/usr/bin/env python3
"""Read an FCR written in Microsoft Word (.docx) into the structured request GAI works from.

Reads the company Firewall Change Request Form as it is, and other layouts: the header fields
(FCR number / Unique ID, title, requester, justification...), the flows table (a table with
Source and Destination columns; Port/Service, Protocol, Action, Rule and Description columns are
optional) and the asset (baseline security) table. Every Permit + Add row becomes one flow per
source x destination x service; Deny, Remove and Modify rows are reported for an engineer.
Values GAI can't use (host names, address ranges, unknown services) are reported as errors and
left out; anything it had to assume (TCP when no protocol is given, "any") is reported as a
warning, as is an address written outside the flows table that no flow covers. No AI is used.

Changes firewalls: no (reads a Word file and writes a JSON file)
Database locks: none

Before running:
- The FCR saved as .docx (not .doc or PDF). Flows must be in a table with a header row.
- Keep real FCRs out of git: put them in input/fcr/ (ignored by git).

Examples:
    scripts/fcr-word-intent-import.py --input input/fcr/FCR-2001.docx
    scripts/fcr-word-intent-import.py --input tests/fixtures/fcr/FCR-2001-sample.docx \\
        --output output/fcr/FCR-2001/intent.json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from gai.asa.cli import now, result, write_json
from gai.fcr.word import read_word_fcr
from gai.results import RunResult
from gai.script_common import build_parser, run

NAME = "fcr-word-intent-import"


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    src = Path(args.input)
    if src.suffix.lower() != ".docx":
        return result(NAME, src.name, started, [], status="failed",
                      error="only .docx is supported: open the file in Word and use Save As > Word Document")
    if not src.exists():
        return result(NAME, src.name, started, [], status="failed", error=f"{src} does not exist")
    intent = read_word_fcr(src)
    out = Path(args.output or f"output/fcr/{intent.fcr_id or src.stem}/intent.json")
    changes = [f"FCR {intent.fcr_id or '?'}: {intent.title or intent.purpose or '(no title)'}"]
    if intent.requester:
        changes.append(f"requested by {intent.requester}")
    changes += [f"flow row {f.row}: {f.source} -> {f.destination} {f.protocol}/{f.port}"
                + (f" ({f.description})" if f.description else "") for f in intent.flows]
    changes += [f"{i.severity}: row {i.row or '-'} {i.field} {i.text!r}: {i.problem}" for i in intent.issues]
    if intent.notes:
        changes.append(f"{len(intent.notes)} note paragraph(s) outside the table: read them, they may ask "
                       "for more")
    if not args.dry_run:
        write_json(out, intent.model_dump())
        changes.append(f"saved {out}")
    if not intent.flows:
        return result(NAME, src.name, started, changes, status="failed", error="no flows could be read")
    return result(NAME, src.name, started, changes)


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--input", required=True, help="The FCR as a .docx file")
    parser.add_argument("--output",
                        help="Where to write the intent JSON (default output/fcr/<FCR>/intent.json)")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
