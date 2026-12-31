#!/usr/bin/env python3
"""Log in to an ASA over SSH and report what it is (hostname, version, model, uptime).

Changes firewalls: no (sends only `show version`)
Database locks: none

Before running:
- The ASA allows SSH from this server, and a read-only GAI user exists on it.
- The user's credential is available to GAI: in OpenBao, or for a lab in the environment as
  GAI_CRED_<REF>_USERNAME and GAI_CRED_<REF>_PASSWORD (ref asa-lab -> GAI_CRED_ASA_LAB_...).

Examples:
    scripts/asa-firewall-login-check.py --host fw-dc1-edge01.example.com --cred-ref asa-lab
    scripts/asa-firewall-login-check.py --host fw-dc1-edge01 --replay tests/fixtures/asa/demo --json
"""
from __future__ import annotations

import argparse
import sys

from gai.asa.cli import add_device_options, now, result
from gai.asa.parse import parse_show_version
from gai.asa.session import open_session
from gai.results import RunResult
from gai.script_common import build_parser, run

NAME = "asa-firewall-login-check"


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    if args.dry_run:
        return result(NAME, args.host, started, [f"would log in to {args.host} and run `show version`"])
    with open_session(args.host, args.cred_ref, args.enable_ref, args.replay, args.port) as asa:
        raw = asa.run("show version")
        v = parse_show_version(raw)
    # QA-W-10: another platform's output parsed as "ok, hostname None"; say it is not an ASA.
    if not v.version or "Adaptive Security Appliance" not in raw and "Firepower" not in raw:
        return result(NAME, args.host, started, [], status="failed",
                      error=f"{args.host} did not answer like a Cisco ASA (show version has no ASA version)")
    return result(NAME, args.host, started, [
        f"logged in to {args.host}" + (" (replay)" if args.replay else ""),
        f"hostname {v.hostname}", f"ASA {v.version} on {v.model}", f"up {v.uptime}",
    ])


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    add_device_options(parser)
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
