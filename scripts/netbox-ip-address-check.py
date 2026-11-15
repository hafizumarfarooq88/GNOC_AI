#!/usr/bin/env python3
"""Tell which data centre, firewall and zone (DMZ) an IP address lives in, from NetBox.

Finds the most specific GAI-managed prefix containing the address and the firewall interface
connected to it. An address on no firewall-connected network is reported as reached through a
router (the firewall's route lookup then decides the path).

Changes firewalls: no (reads NetBox only)
Database locks: none

Before running:
- `scripts/netbox-ipam-sync.py` has filled NetBox.
- NETBOX_URL (or --netbox-url) and the token credential as for netbox-ipam-sync.py.

Examples:
    scripts/netbox-ip-address-check.py --ip 10.20.20.30 --ip 10.10.0.25 --netbox-url http://127.0.0.1:8000
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import sys

from gai.asa.cli import now, write_json
from gai.ipam_sync.netbox import NetBoxError, connect, locate_ip
from gai.results import DeviceResult, RunResult
from gai.script_common import build_parser, run


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    nb = connect(args.netbox_url, args.token_ref)
    results: list[DeviceResult] = []
    found = []
    for ip in args.ip:
        try:
            loc = locate_ip(nb, ip)
        except NetBoxError as exc:
            results.append(DeviceResult(device=ip, status="failed", error=str(exc)))
            continue
        found.append(loc.model_dump())
        results.append(DeviceResult(device=ip, status="ok" if loc.found else "missing", changes=[loc.note]))
    if args.output and not args.dry_run:
        write_json(args.output, found)
    return RunResult(collector="netbox-ip-address-check", started_at=started, finished_at=now(),
                     results=results)


def _ip(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not an IP address") from None


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--ip", action="append", required=True, type=_ip,
                        help="IP address to locate (repeatable)")
    parser.add_argument("--netbox-url", help="NetBox base URL (default NETBOX_URL)")
    parser.add_argument("--token-ref", default=os.environ.get("NETBOX_TOKEN_REF", "netbox"),
                        help="Credential reference holding the NetBox API token (default netbox)")
    parser.add_argument("--output", help="Write the locations as JSON here")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
