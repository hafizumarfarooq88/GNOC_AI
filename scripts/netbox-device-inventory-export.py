#!/usr/bin/env python3
"""Export the merged NetBox and devices.toml device inventory and optionally upsert GAI's database.

Reads active network devices and FMC managers from NetBox (all paginated results), applies
configured role mappings and any ``devices.toml`` lab/replay overrides, reports any device that
is not configured for backup with the exact reason (without ever storing secrets), and with
``--apply`` upserts ``gai.devices`` and ``gai.managers`` via worker SECURITY DEFINER functions.

Changes firewalls: no (reads NetBox over GET; writes --output JSON and optionally GAI PostgreSQL)
Database locks: none

Before running:
- Set ``NETBOX_URL`` (or ``--netbox-url``) and load the NetBox token credential
  (``GAI_CRED_NETBOX_PASSWORD`` or OpenBao ``netbox`` ref).
- Optional: ``~/.config/gai/devices.toml`` (or ``GAI_DEVICES``) for ``[role_map]`` or lab overrides.
- When passing ``--apply``, set ``GAI_DATABASE_URL`` (or ``--database-url``) pointing at GAI's
  PostgreSQL database as ``gai_worker`` (or schema owner).

Examples:
    scripts/netbox-device-inventory-export.py --output output/inventory/export.json
    scripts/netbox-device-inventory-export.py --json
    scripts/netbox-device-inventory-export.py --apply --json
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import psycopg

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gai.asa.cli import now, write_json  # noqa: E402
from gai.inventory import (  # noqa: E402
    InventoryError,
    InventoryExport,
    apply_inventory_export,
    connect_netbox_readonly,
    export_netbox_inventory,
    load_optional,
)
from gai.netbox_readonly import NetBoxError  # noqa: E402
from gai.results import DeviceResult, RunResult  # noqa: E402
from gai.script_common import build_parser, run  # noqa: E402
from gai.secrets import SecretError  # noqa: E402

NAME = "netbox-device-inventory-export"


class InventoryExportRunResult(RunResult):
    """RunResult carrying the merged InventoryExport payload for ``--json`` consumers."""

    inventory: InventoryExport | None = None


InventoryExportRunResult.model_rebuild()


def main(args: argparse.Namespace) -> InventoryExportRunResult:
    started = now()

    def fail(msg: str) -> InventoryExportRunResult:
        return InventoryExportRunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[DeviceResult(device="inventory", status="failed", error=msg)],
        )

    try:
        inv_cfg = load_optional(args.inventory)
        nb = None
        if not args.skip_netbox:
            url = args.netbox_url or (inv_cfg.netbox_url if inv_cfg else None)
            token_ref = args.token_ref or (inv_cfg.token_ref if inv_cfg else "netbox")
            nb = connect_netbox_readonly(url, token_ref)

        export = export_netbox_inventory(
            nb,
            inventory_path=args.inventory,
            device_filter=args.devices,
        )
    except (InventoryError, NetBoxError, SecretError) as exc:
        return fail(str(exc))

    if args.output and not args.dry_run:
        write_json(args.output, export.model_dump(mode="json"))

    apply_errors: dict[str, str] = {}
    if args.apply and not args.dry_run:
        try:
            apply_rep = apply_inventory_export(
                export,
                database_url=args.database_url,
                mark_missing=not bool(args.devices) and not args.skip_netbox,
                allow_mass_disable=args.allow_mass_disable,
                actor=NAME,
            )
            for item in apply_rep.failed_devices:
                dev_name, _, err = item.partition(": ")
                apply_errors[dev_name] = err or item
        except (psycopg.Error, InventoryError, ValueError) as exc:
            return fail(f"Database apply failed: {type(exc).__name__}: {exc}")

    results: list[DeviceResult] = []
    if args.apply and not args.dry_run:
        if apply_rep.mark_missing_refused:
            results.append(DeviceResult(device="inventory", status="failed",
                                        error=apply_rep.mark_missing_refused))
        elif apply_rep.mark_missing_skipped:
            results.append(DeviceResult(device="inventory", status="skipped",
                                        changes=[apply_rep.mark_missing_skipped]))
        elif apply_rep.devices_disabled:
            results.append(DeviceResult(device="inventory", status="ok",
                                        changes=[f"{apply_rep.devices_disabled} device(s) marked missing "
                                                 "from NetBox (enabled=false, rows kept)"]))
    for mgr in export.managers:
        if mgr.name in apply_errors:
            results.append(DeviceResult(device=mgr.name, status="failed", error=apply_errors[mgr.name]))
        else:
            backup_msg = (
                "backup=enabled"
                if mgr.configured_for_backup
                else f"not configured: {mgr.not_configured_reason}"
            )
            action_msg = "applied to gai.managers" if (args.apply and not args.dry_run) else "dry-run"
            results.append(
                DeviceResult(
                    device=mgr.name,
                    status="ok",
                    changes=["manager:fmc", backup_msg, action_msg],
                )
            )

    for dev in export.devices:
        if dev.name in apply_errors:
            results.append(DeviceResult(device=dev.name, status="failed", error=apply_errors[dev.name]))
        else:
            backup_msg = (
                "backup=enabled"
                if dev.configured_for_backup
                else f"not configured: {dev.not_configured_reason}"
            )
            action_msg = "applied to gai.devices" if (args.apply and not args.dry_run) else "dry-run"
            results.append(
                DeviceResult(
                    device=dev.name,
                    status="ok",
                    changes=[
                        f"platform={dev.platform}",
                        f"role={dev.role} ({dev.role_mapping})",
                        backup_msg,
                        action_msg,
                    ],
                )
            )

    return InventoryExportRunResult(
        collector=NAME,
        started_at=started,
        finished_at=now(),
        results=results,
        inventory=export,
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument(
        "--netbox-url",
        help="NetBox base URL (default NETBOX_URL or [netbox] url in devices.toml)",
    )
    parser.add_argument(
        "--token-ref",
        default=os.environ.get("NETBOX_TOKEN_REF") or None,
        help="Credential reference holding the NetBox API token (default NETBOX_TOKEN_REF or 'netbox')",
    )
    parser.add_argument(
        "--inventory",
        help=(
            "Optional devices.toml overrides/role_map path "
            "(default GAI_DEVICES or ~/.config/gai/devices.toml)"
        ),
    )
    parser.add_argument(
        "--output",
        help="Write the merged inventory JSON document to FILE",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        default=False,
        help="Upsert devices and managers into GAI PostgreSQL (off by default; dry-run is the default)",
    )
    parser.add_argument(
        "--database-url",
        help="PostgreSQL connection string for --apply (default GAI_DATABASE_URL)",
    )
    parser.add_argument(
        "--allow-mass-disable",
        action="store_true",
        default=False,
        help=(
            "With --apply: allow marking more than 20%% of the enabled devices as missing from NetBox "
            "(only after checking that NetBox really lost them)"
        ),
    )
    parser.add_argument(
        "--skip-netbox",
        action="store_true",
        default=False,
        help="Read devices.toml overrides only without querying NetBox",
    )
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
