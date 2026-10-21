#!/usr/bin/env python3
"""Prepare the ASA configuration for flows that aren't allowed yet: change, rollback and checks.

Writes text files for an engineer to review. Inserts each permit above the deny that would drop
the flow, adds a remark with the FCR number, and writes the exact rollback and the before/after
checks.

Objects: an existing object or object-group is reused when it holds exactly the requested
addresses or services (never more), preferring one the ACL already uses; otherwise a new one is
defined. With several check files (one per flow of the FCR), the flows are merged into as few
rules as possible, each allowing exactly what was asked, in one block that is safe to paste. A
flow that would override an explicit deny is never merged; it gets its own block to approve
separately. Once the engineer has approved that override for this FCR, --approve-override <flow>
merges it into the main block (still inserted above the deny it overrides).

Changes firewalls: no (writes files only; applying is a separate, approved step)
Database locks: none

Before running:
- A discovery file (`asa-firewall-config-collect.py`) and the check file(s) (`asa-fcr-coverage-check.py`).

Examples:
    scripts/asa-change-commands-generate.py --discovery output/asa/fw-dc1-edge01.json \\
        --input output/fcr/FCR-1001/flow1-check.json --input output/fcr/FCR-1001/flow2-check.json \\
        --fcr FCR-1001 --description "App tier access" --output output/fcr/FCR-1001/change.json
    scripts/asa-change-commands-generate.py --discovery output/asa/fw-dc1-edge01.json \\
        --input output/fcr/FCR-1001/flow1-check.json --input output/fcr/FCR-1001/flow2-check.json \\
        --fcr FCR-1001 --approve-override 2 --output output/fcr/FCR-1001/change.json
    scripts/asa-change-commands-generate.py --discovery output/asa/fw-dc1-edge01.json \\
        --input output/fcr/check.json --fcr FCR-1001 --output output/fcr/flow1-change.json --one-flow
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from gai.asa.cli import now, read_json, result, write_json
from gai.asa.discovery import load
from gai.asa.flow import FlowCheck
from gai.asa.objects import Catalog
from gai.asa.prepare import plan_fcr, prepare
from gai.results import RunResult
from gai.script_common import build_parser, run

NAME = "asa-change-commands-generate"


def _write(out: Path, data: dict[str, object], commands: list[str], rollback: list[str]) -> None:
    write_json(out, data)
    for suffix, lines in ((".config.txt", commands), (".rollback.txt", rollback)):
        path = out.with_suffix(suffix)
        if lines:
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        else:
            path.unlink(missing_ok=True)  # from an earlier run that needed a change


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    disc = load(args.discovery)
    checks = [FlowCheck.model_validate({k: v for k, v in read_json(p).items()
                                        if k not in ("firewall", "host")}) for p in args.input]
    catalog = Catalog(disc)
    if args.one_flow:
        if len(checks) != 1:
            return result(NAME, disc.name, started, [], status="failed", error="--one-flow takes one --input")
        change = prepare(disc, checks[0], args.fcr, args.description, catalog)
        if args.output:
            _write(Path(args.output), change.model_dump(), change.commands, change.rollback)
        changes = [f"{change.status}: {change.reason}"] + [f"  {c}" for c in change.commands]
        changes += [f"object: {o}" for o in change.objects] + [f"warning: {w}" for w in change.warnings]
        return result(NAME, disc.name, started, changes)

    # flow<N>-check.json keeps its FCR flow number N, so the plan and the report agree.
    numbers = [int(m.group(1)) if (m := re.search(r"flow(\d+)-check", Path(p).name)) else i
               for i, p in enumerate(args.input, 1)]
    if len(set(numbers)) != len(numbers):
        numbers = list(range(1, len(checks) + 1))
    plan = plan_fcr(disc, checks, args.fcr, args.description, catalog, numbers, args.approve_override or [])
    unused = sorted(set(args.approve_override or []) - set(plan.approved_overrides))
    if unused:
        return result(NAME, disc.name, started, [], status="failed",
                      error=f"--approve-override {', '.join(map(str, unused))}: no such flow overrides "
                            "an explicit deny")
    if args.output:
        _write(Path(args.output), plan.model_dump(), plan.commands, plan.rollback)
    changes = [f"{plan.status}: {plan.reason}"]
    for fp in plan.flows:
        rules = f" (rule {', '.join(str(i + 1) for i in fp.rules)})" if fp.rules else ""
        changes.append(f"flow {fp.flow} {fp.label}: {fp.status}{rules}")
    changes += [f"object: {o}" for o in plan.objects] + [f"  {c}" for c in plan.commands]
    for n, ch in plan.overrides.items():
        changes.append(f"flow {n} overrides an explicit deny; approve separately:")
        changes += [f"  {c}" for c in ch.commands]
    changes += [f"warning: flow {fp.flow}: {w}" for fp in plan.flows for w in fp.warnings]
    return result(NAME, disc.name, started, changes)


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--discovery", required=True,
                        help="Discovery JSON from asa-firewall-config-collect.py")
    parser.add_argument("--input", required=True, action="append",
                        help="Check JSON from asa-fcr-coverage-check.py --output (repeat once per flow)")
    parser.add_argument("--fcr", required=True, help="FCR ticket number, used in the ACL remark")
    parser.add_argument("--description", default="", help="Short purpose for the ACL remark")
    parser.add_argument("--approve-override", type=int, action="append", metavar="FLOW",
                        help="Flow number whose override of an explicit deny the engineer approved for "
                             "this FCR: merge it into the main block (repeatable)")
    parser.add_argument("--one-flow", action="store_true",
                        help="Prepare one flow on its own (the older per-flow file format)")
    parser.add_argument("--output", help="Write the change as JSON, plus .config.txt and .rollback.txt")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
