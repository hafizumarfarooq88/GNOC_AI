#!/usr/bin/env python3
"""Resolve the DNS names and URLs in an FCR, and classify every destination (internal or internet).

The legacy ASAs can't match names in access lists, so each name (or the host of a URL) is looked
up with the GAI VM's own DNS servers, several times, and becomes one flow per address seen. Every
destination is then classified: internal (RFC 1918), ours_public (a public address inside a prefix
recorded in NetBox) or external (any other class A, B or C address). A destination that is no host
(class D or E, loopback, link-local, carrier-grade NAT space, or partly private and partly public)
goes to an engineer. The ASA plan follows the route: an external destination the ASA reaches only
by its default route gets the internet pattern (deny to the private ranges, then permit any on the
port); one a specific route or policy route-map sends somewhere, and anything else, a rule to the
exact address.

The intent file is rewritten with the resolved flows and the DNS evidence (servers, aliases,
TTL, every address) that the review shows. A name GAI can't use (it does not exist, it resolves
to both internal and public addresses, a public source) becomes an error on that row for an
engineer; several addresses, a CDN or a short TTL are highlighted for the approver.

Changes firewalls: no (DNS queries and NetBox reads only)
Database locks: none

Before running:
- An intent file from `scripts/fcr-word-intent-import.py`.
- The GAI VM must use the same DNS servers as the firewalls (`resolvectl dns`), so internal names
  resolve as the firewalls and users see them.
- Optional: NetBox (NETBOX_URL and the token credential) holding our public ranges as prefixes;
  without it (`--no-netbox`) every public address counts as external.

Examples:
    scripts/fcr-destinations-check.py --input output/fcr/FCR-2001/intent.json
    scripts/fcr-destinations-check.py --input intent.json --no-netbox --dns-server 192.0.2.53
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from pydantic import ValidationError

from gai.asa.cli import now, read_json, result, write_json
from gai.fcr.intent import FcrIntent
from gai.fcr.resolve import (
    Classifier,
    dns_lookup,
    netbox_classifier,
    offline_classifier,
    resolve_intent,
    system_servers,
)
from gai.ipam_sync.netbox import NetBoxError, connect
from gai.results import RunResult
from gai.script_common import build_parser, run
from gai.secrets import SecretError

NAME = "fcr-destinations-check"


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    path = Path(args.input)
    try:
        intent = FcrIntent.model_validate(read_json(path))
    except (OSError, ValueError, ValidationError) as exc:
        return result(NAME, path.name, started, [], status="failed",
                      error=f"not a readable intent file: {exc}")
    device = intent.fcr_id or path.name
    servers = args.dns_server or system_servers()
    if not servers and not all(f.resolved for f in intent.flows):
        return result(NAME, device, started, [], status="failed",
                      error="no DNS server: the VM has none configured; give --dns-server")
    changes: list[str] = []
    classify: Classifier = offline_classifier
    if args.no_netbox:
        changes.append("NetBox not asked (--no-netbox): every public address counts as external")
    else:
        try:
            classify = netbox_classifier(connect(args.netbox_url, args.token_ref))
        except (NetBoxError, SecretError) as exc:
            changes.append(f"NetBox not available ({exc}): every public address counts as external")
    try:
        done = resolve_intent(intent, dns_lookup(servers), classify, servers, args.queries, args.pause)
    except NetBoxError as exc:
        return result(NAME, device, started, changes, status="failed", error=str(exc))
    changes.append(f"DNS servers: {', '.join(servers)}")
    for res in done:
        if res.problem:
            changes.append(f"{res.name}: {res.problem}")
            continue
        scopes = ", ".join(f"{ip} ({res.scopes[ip]})" for ip in res.ips)
        changes.append(f"{res.name} -> {scopes}" + (f"; check: {'; '.join(res.highlights)}" if res.highlights
                                                    else ""))
    counts = {s: sum(1 for f in intent.flows if f.scope == s)
              for s in ("internal", "ours_public", "external")}
    changes.append(f"{len(intent.flows)} flow(s): " + ", ".join(f"{n} {s}" for s, n in counts.items()))
    if not args.dry_run:
        write_json(args.output or path, intent.model_dump())
    if failed := [r.name for r in done if r.problem]:
        # Like a row the import couldn't read: those flows go to an engineer, the others carry on.
        changes.append(f"{len(failed)} name(s) left for an engineer: {', '.join(failed)}")
    return result(NAME, device, started, changes)


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--input", required=True,
                        help="Intent JSON file (rewritten unless --output is given)")
    parser.add_argument("--output", help="Write the resolved intent here instead")
    parser.add_argument("--dns-server", action="append",
                        help="DNS server to ask (repeatable; default: the VM's own servers)")
    parser.add_argument("--queries", type=int, default=5, help="Queries per name (default 5)")
    parser.add_argument("--pause", type=float, default=2.0, help="Seconds between queries (default 2)")
    parser.add_argument("--netbox-url", help="NetBox base URL (default NETBOX_URL)")
    parser.add_argument("--token-ref", default=os.environ.get("NETBOX_TOKEN_REF", "netbox"),
                        help="Credential reference holding the NetBox API token (default netbox)")
    parser.add_argument("--no-netbox", action="store_true",
                        help="Don't ask NetBox: every public address counts as external")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
