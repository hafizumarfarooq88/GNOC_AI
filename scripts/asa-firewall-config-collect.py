#!/usr/bin/env python3
"""Read an ASA's interfaces, routes, ACLs and objects into one discovery file for the other scripts.

Runs `show version`, `show running-config`, `show route` and `show access-list`, parses them and
saves the result as JSON, with the raw outputs next to it (`<output>.raw/`) for audit. Both stay
on this server; never commit them.

Changes firewalls: no (show commands only)
Database locks: none

Before running:
- `scripts/asa-firewall-login-check.py` succeeds for this ASA.
- The user can run `show running-config` (privilege 15, or use --enable-ref).

Examples:
    scripts/asa-firewall-config-collect.py --host fw-dc1-edge01.example.com --cred-ref asa-lab \\
        --output output/asa/fw-dc1-edge01.json
    scripts/asa-firewall-config-collect.py --host fw-dc1-edge01 --replay tests/fixtures/asa/demo \\
        --output output/asa/fw-dc1-edge01.json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from gai.asa.cli import add_device_options, now, result
from gai.asa.discovery import DISCOVERY_COMMANDS, OPTIONAL_COMMANDS, collect, save
from gai.asa.session import open_session
from gai.results import RunResult
from gai.script_common import build_parser, run

NAME = "asa-firewall-config-collect"


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    out = Path(args.output or f"output/asa/{args.host}.json")
    if args.dry_run:
        return result(NAME, args.host, started,
                      [f"would run `{c}`" for c in (*DISCOVERY_COMMANDS, *OPTIONAL_COMMANDS)]
                      + [f"would write {out}"])
    with open_session(args.host, args.cred_ref, args.enable_ref, args.replay, args.port) as asa:
        disc = collect(asa, raw_dir=out.with_suffix(".raw"))
    if disc.config.multiple_context:
        return result(NAME, args.host, started, [], status="failed",
                      error="This ASA runs multiple contexts; connect to the context itself.")
    save(disc, out)
    return result(NAME, disc.name, started, [*disc.summary(), f"saved {out}"])


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    add_device_options(parser)
    parser.add_argument("--output", help="Discovery JSON to write (default output/asa/<host>.json)")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
