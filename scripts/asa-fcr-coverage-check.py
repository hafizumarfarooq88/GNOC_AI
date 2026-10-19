#!/usr/bin/env python3
"""Check whether an ASA already allows a requested flow, and which rule decides it.

Works offline on the discovery file: route lookup gives the ingress and egress interfaces, then
the inbound ACL on the ingress interface (then the global ACL, then the implicit deny) is read
top to bottom with every object-group already expanded by the ASA. The verdict is one of:
permitted, denied_implicit, denied_explicit, partial, not_in_path, no_route, needs_engineer.

Changes firewalls: no (does not connect to the firewall at all)
Database locks: none

Before running:
- A discovery file from `scripts/asa-firewall-config-collect.py`.
- Use real (pre-NAT) addresses: ASA ACLs match real IPs.

Examples:
    scripts/asa-fcr-coverage-check.py --input output/asa/fw-dc1-edge01.json \\
        --src 10.10.0.25 --dst 10.20.20.30 --proto tcp --port 8443 --output output/fcr/check.json
"""
from __future__ import annotations

import argparse
import sys

from gai.asa.cli import now, result, write_json
from gai.asa.discovery import load
from gai.asa.flow import Flow, check_flow
from gai.results import RunResult
from gai.script_common import build_parser, run

NAME = "asa-fcr-coverage-check"


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    flow = Flow(source=args.src, destination=args.dst, protocol=args.proto.lower(), port=args.port)
    disc = load(args.input)
    check = check_flow(flow, disc.config, disc.routes, disc.acls)
    if args.output:
        write_json(args.output, {"firewall": disc.name, "host": disc.host, **check.model_dump()})
    changes = [f"{flow.label()}: {check.verdict}", check.reason]
    if check.ingress_interface:
        changes.append(f"path {check.ingress_interface} -> {check.egress_interface}")
    if check.matched_rule:
        r = check.matched_rule
        changes.append(f"rule {r.acl} line {r.line}: {r.text}")
    changes += [f"warning: {w}" for w in check.warnings]
    return result(NAME, disc.name, started, changes)


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--input", required=True, help="Discovery JSON from asa-firewall-config-collect.py")
    parser.add_argument("--src", required=True, help="Source IP or network (10.10.0.25, 10.10.0.0/24)")
    parser.add_argument("--dst", required=True, help="Destination IP or network")
    parser.add_argument("--proto", default="tcp", help="tcp, udp, icmp or ip (default tcp)")
    parser.add_argument("--port", default="any", help="Destination port: 443, https, 8000-8080, any")
    parser.add_argument("--output", help="Write the full check result as JSON here")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
