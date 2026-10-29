#!/usr/bin/env python3
"""Put each firewall's interfaces, IP addresses, connected networks and zones into NetBox.

For every discovery file: the site (data centre), the firewall, each named interface (label =
nameif, the zone such as dmz-web), the firewall's address (and failover standby address) on it,
the connected prefix and the sub-interface VLAN. Safe to run again: only differences are written
and nothing is deleted. Addresses, prefixes and VLANs the firewall no longer reports are marked
deprecated (made active again if they come back); interfaces it no longer names are listed as
stale. Objects that already exist in NetBox are adopted (tagged gai-managed), and conflicts (an
address held by another device, a prefix scoped to another site) are reported, never overwritten.

Each segment is classified from what the firewall reports (Management, Transit / uplink or Server
segment (DMZ)) and the class and its evidence are written on the prefix. Before anything is
written for a segment, its network is checked against the other devices in NetBox. If another
device already uses it, the segment is held back ("needs approval") unless it is clearly a
management or P2P network (those are shared by design), already tagged Approved, or approved
with --approve-shared. A held network's prefix is tagged gai-needs-review in NetBox, with the
reason in its journal; a person approves it in the NetBox web page by adding the tag Approved
(how-to 07, Part D3). An approval is remembered by the Approved tag, so it is not asked again.

Changes firewalls: no (reads discovery files, writes NetBox only)
Database locks: none

Before running:
- A discovery file per firewall from `scripts/asa-firewall-config-collect.py`.
- NetBox URL in NETBOX_URL (or --netbox-url) and a write-enabled API token stored as the
  password of credential --token-ref (lab: GAI_CRED_NETBOX_PASSWORD; any username).

Examples:
    scripts/netbox-ipam-sync.py --input output/asa/fw-dc1-edge01.json --site DC1 --dry-run
    scripts/netbox-ipam-sync.py --input output/asa/fw-dc1-edge01.json --site DC1 --interface dmz-web
    scripts/netbox-ipam-sync.py --input output/asa/fw-dc1-edge01.json --site DC1 \\
        --interface management --approve-shared 192.168.255.0/24
    scripts/netbox-ipam-sync.py --input output/asa/fw-dc1-edge01.json --site DC1 \\
        --netbox-url http://127.0.0.1:8000 --token-ref netbox
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import sys

from gai.asa.cli import now
from gai.asa.discovery import load
from gai.ipam_sync.netbox import NetBoxError, connect, sync_discovery
from gai.results import DeviceResult, RunResult
from gai.script_common import build_parser, run


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    approve = set(args.approve_shared or [])
    if approve and os.environ.get("CLAUDECODE"):
        # Approving a shared network is a person's decision, never the AI agent's.
        return RunResult(collector="netbox-ipam-sync", started_at=started, finished_at=now(), results=[
            DeviceResult(device="netbox", status="failed",
                         error="--approve-shared is refused inside Claude Code: approving a shared network "
                               "is a person's decision. Run the command yourself in a normal terminal.")])
    only = set(args.interface) if args.interface else None
    nb = connect(args.netbox_url, args.token_ref, dry_run=args.dry_run)
    results: list[DeviceResult] = []
    for path in args.input:
        try:
            disc = load(path)
        except (OSError, ValueError) as exc:
            results.append(DeviceResult(device=path, status="failed", error=f"cannot read {path}: {exc}"))
            continue
        try:
            rep = sync_discovery(nb, disc, args.site, only=only, approve=approve)
        except NetBoxError as exc:
            results.append(DeviceResult(device=disc.name, status="failed", error=str(exc)))
            continue
        changes = [f"NEEDS APPROVAL: {h}" for h in rep.held]
        changes += [_would(c) if args.dry_run else c for c in rep.changes] or ["no changes"]
        changes.append(f"{rep.unchanged} objects already up to date")
        changes += [f"shared: {x}" for x in rep.shared]
        changes += [f"stale: {s}" for s in rep.stale] + [f"conflict: {c}" for c in rep.conflicts]
        # Every segment's class when syncing a few at a time; otherwise only the ones that aren't DMZs.
        changes += [f"segment: {x}" for x in rep.segments if only or "Server segment" not in x]
        results.append(DeviceResult(device=disc.name, changes=changes))
    return RunResult(collector="netbox-ipam-sync", started_at=started, finished_at=now(), results=results)


def _would(change: str) -> str:
    verb, _, rest = change.partition(" ")
    return f"would {verb.removesuffix('d')} {rest}"  # created -> would create, updated -> would update


def _network(text: str) -> str:
    try:
        return str(ipaddress.ip_network(text.strip(), strict=True))
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a network such as 10.0.0.0/24") from None


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--input", action="append", required=True,
                        help="Discovery JSON (repeat for several firewalls)")
    parser.add_argument("--site", required=True, help="Data centre the firewalls are in, e.g. DC1")
    parser.add_argument("--netbox-url", help="NetBox base URL (default NETBOX_URL)")
    parser.add_argument("--interface", action="append",
                        help="Sync only this interface (nameif), e.g. dmz-web; repeatable. Nothing is marked "
                             "stale in this mode. Use it to add one DMZ at a time while testing")
    parser.add_argument("--approve-shared", action="append", type=_network, metavar="NETWORK",
                        help="Approve sharing this network with the other devices NetBox has in it, e.g. "
                             "10.0.0.0/24; repeatable. A person's decision: refused inside Claude Code")
    parser.add_argument("--token-ref", default=os.environ.get("NETBOX_TOKEN_REF", "netbox"),
                        help="Credential reference holding the NetBox API token (default netbox)")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
