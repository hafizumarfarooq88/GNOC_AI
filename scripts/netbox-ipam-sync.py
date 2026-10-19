#!/usr/bin/env python3
"""Put each firewall's interfaces, IP addresses, connected networks and zones into NetBox.

For every discovery file: the site (data centre), the firewall, each named interface (label =
nameif, the zone such as dmz-web), the firewall's address on it and the connected prefix. Safe to
run again: only differences are written, nothing is deleted, and anything NetBox has that the
firewall no longer reports is listed as stale for a person to review.

Changes firewalls: no (reads discovery files, writes NetBox only)
Database locks: none

Before running:
- A discovery file per firewall from `scripts/asa-firewall-config-collect.py`.
- NetBox URL in NETBOX_URL (or --netbox-url) and a write-enabled API token stored as the
  password of credential --token-ref (lab: GAI_CRED_NETBOX_PASSWORD; any username).

Examples:
    scripts/netbox-ipam-sync.py --input output/asa/fw-dc1-edge01.json --site DC1 --dry-run
    scripts/netbox-ipam-sync.py --input output/asa/fw-dc1-edge01.json --site DC1 \\
        --netbox-url http://127.0.0.1:8000 --token-ref netbox
"""
from __future__ import annotations

import argparse
import os
import sys

from gai.asa.cli import now
from gai.asa.discovery import load
from gai.ipam_sync.netbox import NetBoxError, connect, sync_discovery
from gai.results import DeviceResult, RunResult
from gai.script_common import build_parser, run


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    nb = connect(args.netbox_url, args.token_ref, dry_run=args.dry_run)
    results: list[DeviceResult] = []
    for path in args.input:
        disc = load(path)
        try:
            rep = sync_discovery(nb, disc, args.site)
        except NetBoxError as exc:
            results.append(DeviceResult(device=disc.name, status="failed", error=str(exc)))
            continue
        changes = [("would " if args.dry_run else "") + c for c in rep.changes] or ["no changes"]
        changes.append(f"{rep.unchanged} objects already up to date")
        changes += [f"stale: {s}" for s in rep.stale] + [f"conflict: {c}" for c in rep.conflicts]
        results.append(DeviceResult(device=disc.name, changes=changes))
    return RunResult(collector="netbox-ipam-sync", started_at=started, finished_at=now(), results=results)


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--input", action="append", required=True,
                        help="Discovery JSON (repeat for several firewalls)")
    parser.add_argument("--site", required=True, help="Data centre the firewalls are in, e.g. DC1")
    parser.add_argument("--netbox-url", help="NetBox base URL (default NETBOX_URL)")
    parser.add_argument("--token-ref", default=os.environ.get("NETBOX_TOKEN_REF", "netbox"),
                        help="Credential reference holding the NetBox API token (default netbox)")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
