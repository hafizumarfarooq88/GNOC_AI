#!/usr/bin/env python3
"""Prepare the ASA configuration for a flow that isn't allowed yet: change, rollback and checks.

Writes text files for an engineer to review. Re-uses existing network objects with the same
address, inserts the permit above the deny that would drop the flow, adds a remark with the FCR
number, and writes the exact rollback and the before/after checks.

Changes firewalls: no (writes files only; applying is a separate, approved step)
Database locks: none

Before running:
- A discovery file (`asa-firewall-config-collect.py`) and a check file (`asa-fcr-coverage-check.py`).

Examples:
    scripts/asa-change-commands-generate.py --discovery output/asa/fw-dc1-edge01.json \\
        --input output/fcr/check.json --fcr FCR-1001 --description "App tier access" \\
        --output output/fcr/FCR-1001/change.json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from gai.asa.cli import now, read_json, result, write_json
from gai.asa.discovery import load
from gai.asa.flow import FlowCheck
from gai.asa.prepare import prepare
from gai.results import RunResult
from gai.script_common import build_parser, run

NAME = "asa-change-commands-generate"


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    disc = load(args.discovery)
    data = read_json(args.input)
    check = FlowCheck.model_validate({k: v for k, v in data.items() if k not in ("firewall", "host")})
    change = prepare(disc, check, args.fcr, args.description)
    if args.output:
        out = Path(args.output)
        write_json(out, change.model_dump())
        if change.commands:
            out.with_suffix(".config.txt").write_text("\n".join(change.commands) + "\n", encoding="utf-8")
            out.with_suffix(".rollback.txt").write_text("\n".join(change.rollback) + "\n", encoding="utf-8")
    changes = [f"{change.status}: {change.reason}"] + [f"  {c}" for c in change.commands]
    changes += [f"warning: {w}" for w in change.warnings]
    return result(NAME, disc.name, started, changes)


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--discovery", required=True,
                        help="Discovery JSON from asa-firewall-config-collect.py")
    parser.add_argument("--input", required=True, help="Check JSON from asa-fcr-coverage-check.py --output")
    parser.add_argument("--fcr", required=True, help="FCR ticket number, used in the ACL remark")
    parser.add_argument("--description", default="", help="Short purpose for the ACL remark")
    parser.add_argument("--output", help="Write the change as JSON, plus .config.txt and .rollback.txt")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
