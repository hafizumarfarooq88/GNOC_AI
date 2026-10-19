#!/usr/bin/env python3
"""Ask the ASA itself (packet-tracer) whether a flow is allowed, and compare with GAI's rule check.

Reads the check result from `asa-fcr-coverage-check.py`, runs `packet-tracer` on the ingress
interface it found, and reports allow/drop, the ACL phase and whether the ASA agrees with GAI.
A disagreement fails the run (exit 1) so the request goes to an engineer.

Changes firewalls: no (packet-tracer simulates a packet; nothing is configured or sent)
Database locks: none

Before running:
- A check file from `scripts/asa-fcr-coverage-check.py --output`.
- The SSH user may run packet-tracer (privilege 15 by default, or use --enable-ref).

Examples:
    scripts/asa-packet-tracer-validate.py --host fw-dc1-edge01.example.com --cred-ref asa-lab \\
        --input output/fcr/check.json --discovery output/asa/fw-dc1-edge01.json --output output/fcr/trace.json
"""
from __future__ import annotations

import argparse
import sys

from gai.asa.cli import add_device_options, now, read_json, result, write_json
from gai.asa.discovery import load
from gai.asa.flow import FlowCheck
from gai.asa.parse import parse_packet_tracer
from gai.asa.prepare import own_addresses, trace_command
from gai.asa.session import open_session
from gai.results import RunResult
from gai.script_common import build_parser, run

NAME = "asa-packet-tracer-validate"
EXPECTED = {"permitted": "allow", "denied_implicit": "drop", "denied_explicit": "drop"}


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    data = read_json(args.input)
    check = FlowCheck.model_validate({k: v for k, v in data.items() if k not in ("firewall", "host")})
    avoid = own_addresses(load(args.discovery)) if args.discovery else set()
    cmd = trace_command(check, avoid)
    if cmd is None or check.verdict in ("not_in_path", "no_route"):
        return result(NAME, args.host, started, [f"no trace: {check.reason}"], status="skipped")
    if args.dry_run:
        return result(NAME, args.host, started, [f"would run `{cmd}`"])
    with open_session(args.host, args.cred_ref, args.enable_ref, args.replay, args.port) as asa:
        trace = parse_packet_tracer(asa.run(cmd))
    expected = EXPECTED.get(check.verdict)
    agrees = expected is None or trace.action == expected
    out = {"command": cmd, "expected": expected, "agrees": agrees, **trace.summary(),
           "phases": [p.model_dump() for p in trace.phases]}
    if args.output:
        write_json(args.output, out)
    changes = [f"`{cmd}` -> {trace.action}" + (f" ({trace.drop_reason})" if trace.drop_reason else "")]
    changes += [f"  {c}" for c in out["acl_config"]]
    if agrees:
        changes.append(f"ASA agrees with GAI's check ({check.verdict})")
        return result(NAME, args.host, started, changes)
    return result(NAME, args.host, started, changes, status="failed",
                  error=f"ASA says {trace.action}, GAI's check said {check.verdict}: "
                        "engineer must investigate")


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    add_device_options(parser)
    parser.add_argument("--input", required=True, help="Check JSON from asa-fcr-coverage-check.py --output")
    parser.add_argument("--discovery", help="Discovery JSON (so the trace never uses the ASA's own IPs)")
    parser.add_argument("--output", help="Write the trace result as JSON here")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
