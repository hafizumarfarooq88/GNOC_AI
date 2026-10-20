#!/usr/bin/env python3
"""Check an FCR intent file before GAI works from it: FCR number, addresses, protocols and ports.

Use it on the file from `fcr-word-intent-import.py`, or on one a person or the AI agent edited
(for example after the requester gave the IP of a host name). It fails on anything GAI can't
check safely and lists what the import had to assume.

Changes firewalls: no (reads a JSON file)
Database locks: none

Before running:
- An intent file from `scripts/fcr-word-intent-import.py` (or the same format edited by hand).

Examples:
    scripts/fcr-intent-validate.py --input output/fcr/FCR-2001/intent.json
    scripts/fcr-intent-validate.py --input output/fcr/FCR-2001/intent-reviewed.json --json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from gai.asa.cli import now, read_json, result
from gai.fcr.intent import FcrIntent, validate
from gai.results import RunResult
from gai.script_common import build_parser, run

NAME = "fcr-intent-validate"


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    path = Path(args.input)
    try:
        intent = FcrIntent.model_validate(read_json(path))
    except (OSError, ValueError, ValidationError) as exc:
        return result(NAME, path.name, started, [], status="failed",
                      error=f"not a readable intent file: {exc}")
    problems = validate(intent)
    changes = [f"FCR {intent.fcr_id or '?'}: {len(intent.flows)} flow(s), read by {intent.read_by}"]
    changes += [f"from the document: {i.severity}: row {i.row or '-'} {i.field} {i.text!r}: {i.problem}"
                for i in intent.issues]
    changes += [f"{i.severity}: row {i.row or '-'} {i.field} {i.text!r}: {i.problem}" for i in problems]
    errors = [i for i in problems if i.severity == "error"]
    if errors:
        return result(NAME, intent.fcr_id or path.name, started, changes, status="failed",
                      error=f"{len(errors)} problem(s) to fix before GAI can check this request")
    changes.append("ready: every flow has valid addresses, protocol and port")
    return result(NAME, intent.fcr_id or path.name, started, changes)


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--input", required=True, help="Intent JSON file")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
