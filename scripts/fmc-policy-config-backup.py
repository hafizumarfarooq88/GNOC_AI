#!/usr/bin/env python3
"""Export Cisco FMC policies, referenced objects, device interfaces, and static routes as canonical JSON.

Connects read-only via ``gai.fmc.client.FmcClient`` (GET only) or reads offline recorded responses
from ``--replay DIR``, exports devices, HA pairs, policy assignments, access policies (with
expanded rules), NAT policies (manual + auto rules), prefilter policies, referenced objects
(cached per run), intrusion/file/platform settings names, and per-device interfaces and IPv4/IPv6
static routes, masks any sensitive key/secret/password/community/psk fields, drops volatile
fields, and writes deterministic canonical JSON files under ``--output`` only (never to the
database in T7b).

Changes firewalls: no (read-only FMC GET requests only; writes canonical JSON files under --output only)
Database locks: none

Before running:
- Either pass ``--host H`` (with ``--cred-ref`` or ``--replay DIR``), or pass ``--fmc NAME``
  (with ``--replay DIR`` or a ``[[manager]]`` block in ``devices.toml``).
- Ensure FMC API credentials exist in ``gai.secrets`` when connecting to a live FMC.

Examples:
    scripts/fmc-policy-config-backup.py --host fmc70.example.com --cred-ref fmc-ro \\
        --output output/fmc-exports --json
    scripts/fmc-policy-config-backup.py --fmc fmc-dc1 \\
        --replay tests/fixtures/fmc/7.0/export --output output/fmc-exports --json
    scripts/fmc-policy-config-backup.py --fmc fmc-dc1 --replay tests/fixtures/fmc/6.6/export \\
        --dry-run --json
"""
from __future__ import annotations

import argparse
import datetime
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gai.fmc.export import resolve_fmc_targets, run_fmc_export_batch  # noqa: E402
from gai.inventory import InventoryError  # noqa: E402
from gai.results import DeviceResult, RunResult  # noqa: E402
from gai.script_common import build_parser, run  # noqa: E402

NAME = "fmc-policy-config-backup"


def main(args: argparse.Namespace) -> RunResult:
    started = datetime.datetime.now(datetime.UTC)
    fmc_names = list(args.fmcs or ())
    if not fmc_names and args.devices:
        fmc_names = list(args.devices)
    verify: bool | str | None = args.ca_bundle or (False if args.insecure else None)

    try:
        targets, pre_results = resolve_fmc_targets(
            fmcs=fmc_names,
            host=args.host,
            port=args.port,
            cred_ref=args.cred_ref,
            replay=args.replay,
            inventory_path=args.inventory,
            verify=verify,
        )
    except (InventoryError, ValueError) as exc:
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            results=[DeviceResult(device="target", status="failed", error=str(exc))],
        )

    return run_fmc_export_batch(
        targets,
        pre_results=pre_results,
        output_dir=args.output,
        dry_run=args.dry_run,
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    group = parser.add_argument_group("FMC target")
    group.add_argument(
        "--fmc",
        action="append",
        dest="fmcs",
        metavar="NAME",
        default=None,
        help="FMC manager name from devices.toml or --replay label (repeatable)",
    )
    group.add_argument("--host", help="FMC management IP or DNS name")
    group.add_argument("--port", type=int, default=443, help="FMC HTTPS port (default 443)")
    group.add_argument("--cred-ref", help="Credential reference for FMC API login (from gai.secrets)")
    group.add_argument(
        "--inventory",
        help="Optional devices.toml path (default GAI_DEVICES or ~/.config/gai/devices.toml)",
    )
    group.add_argument(
        "--replay",
        metavar="DIR",
        help="Read recorded FMC API responses from DIR instead of HTTPS",
    )
    group.add_argument(
        "--output",
        metavar="DIR",
        help="Directory to write canonical, masked FMC policy JSON files under",
    )
    group.add_argument(
        "--insecure",
        action="store_true",
        default=False,
        help="Disable TLS certificate verification (lab use only)",
    )
    group.add_argument(
        "--ca-bundle",
        metavar="FILE",
        help="PEM file of the CA that signed the FMC certificate (production alternative to --insecure)",
    )
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
