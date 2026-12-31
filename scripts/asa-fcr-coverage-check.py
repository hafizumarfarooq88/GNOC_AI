#!/usr/bin/env python3
"""Check whether an ASA already allows a requested flow, and which rule decides it.

Works offline on the discovery file: route lookup gives the ingress and egress interfaces, and
a `policy-route` route-map on the ingress interface can override the egress (PBR). Then the
inbound ACL on the ingress interface (then the global ACL, then the implicit deny) and the
outbound ACL on the egress interface are each read top to bottom, with every object-group
already expanded by the ASA. The verdict is the worse of the two: permitted, denied_implicit,
denied_explicit, partial, not_in_path, no_route or needs_engineer.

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
import json
import os
import sys
from pathlib import Path

from gai.asa.cli import now, result, write_json
from gai.asa.discovery import load
from gai.asa.flow import Flow, check_flow
from gai.results import RunResult
from gai.script_common import build_parser, run

NAME = "asa-fcr-coverage-check"


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    try:
        flow = Flow(source=args.src, destination=args.dst, protocol=args.proto.lower(), port=args.port,
                    name=args.name or "", scope=args.scope or "")
    except ValueError as exc:  # pydantic ValidationError is a ValueError
        msg = "; ".join(e["msg"] for e in exc.errors()) if hasattr(exc, "errors") else str(exc)
        return result(NAME, args.src, started, [], status="failed", error=msg)
    disc = load(args.input)
    check = check_flow(flow, disc.config, disc.routes, disc.acls)
    if args.output and not args.dry_run:  # QA-W-3: a dry run writes nothing
        write_json(args.output, {"firewall": disc.name, "host": disc.host, **check.model_dump()})
        art_file = os.environ.get("GAI_WORKER_ARTIFACTS_FILE", "").strip()
        if art_file:
            with Path(art_file).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"kind": "check", "path": str(Path(args.output).resolve())}) + "\n")
    changes = [f"{flow.label()}: {check.verdict}", check.reason]
    if check.ingress_interface:
        changes.append(f"path {check.ingress_interface} -> {check.egress_interface}")
    if (pr := check.policy_route) is not None:
        how = f"sets egress {pr.egress_interface}" if pr.applied else "matches; normal routing decides"
        changes.append(f"policy route {pr.route_map} {pr.seq} on {pr.interface}: {how}")
    if check.matched_rule:
        r = check.matched_rule
        changes.append(f"inbound rule {r.acl} line {r.line}: {r.text}")
    if (ob := check.outbound) is not None:
        m = ob.matched_rule
        rule = f" line {m.line}: {m.text}" if m else ": no line matches"
        changes.append(f"outbound {ob.acl} on {ob.interface} ({ob.verdict}){rule}")
    elif check.ingress_interface and check.verdict not in ("not_in_path", "no_route"):
        changes.append(f"outbound: no ACL on {check.egress_interface}")
    changes += [f"warning: {w}" for w in check.warnings]
    return result(NAME, disc.name, started, changes)


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--input", required=True, help="Discovery JSON from asa-firewall-config-collect.py")
    parser.add_argument("--src", required=True, help="Source IP or network (10.10.0.25, 10.10.0.0/24)")
    parser.add_argument("--dst", required=True, help="Destination IP or network")
    parser.add_argument("--proto", default="tcp", help="tcp, udp, icmp or ip (default tcp)")
    parser.add_argument("--port", default="any", help="Destination port: 443, https, 8000-8080, any")
    parser.add_argument("--name", help="The DNS name the destination was resolved from (shown in the review)")
    parser.add_argument("--scope", choices=["internal", "ours_public", "external"],
                        help="Where the destination is (from fcr-destinations-check.py); external "
                             "destinations the ASA reaches only by its default route get the internet "
                             "pattern; a specific route or policy route-map gets an exact rule")
    parser.add_argument("--output", help="Write the full check result as JSON here")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
