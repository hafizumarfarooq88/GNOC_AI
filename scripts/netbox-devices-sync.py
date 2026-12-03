#!/usr/bin/env python3
"""Keep NetBox in step with every device in the inventory: log in, read it, update NetBox.

For each device in the inventory (devices.toml): collect its configuration
(asa-firewall-config-collect.py), then put its interfaces, addresses, connected networks (DMZs)
and VLANs into NetBox (netbox-ipam-sync.py). A new DMZ on a firewall is in NetBox after the next
run, so FCRs for it go to the right firewall. Run it on a timer (every 30 minutes) and by hand
after adding a device. One device failing does not stop the others.

Networks another device already uses are held back for a person to approve, exactly as with
netbox-ipam-sync.py on its own: this script never approves them. Devices on platforms GAI has
no collector for yet (FTD, IOS, NX-OS) are listed and skipped.

Changes firewalls: no (reads the devices, writes NetBox and output/inventory/)
Database locks: none (one scheduled GAI job at a time, through output/.gai-jobs.lock)

Before running:
- The inventory (~/.config/gai/devices.toml or GAI_DEVICES; see deploy/devices.example.toml).
- The device and NetBox credentials loaded (GAI_CRED_<REF>_USERNAME / _PASSWORD) and NETBOX_URL,
  or [netbox] url in the inventory.

Examples:
    scripts/netbox-devices-sync.py
    scripts/netbox-devices-sync.py --device 192.0.2.10 --dry-run
    scripts/netbox-devices-sync.py --inventory deploy/devices.example.toml --skip-netbox
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from gai.asa.cli import now
from gai.asa.discovery import load as load_discovery
from gai.inventory import PLATFORMS, InventoryError, load, write_state
from gai.joblock import holder, job_lock
from gai.results import DeviceResult, RunResult
from gai.runs import default_spool_recorder_from_env, run_status_from_result
from gai.script_common import build_parser, run
from gai.steps import Steps, say

NAME = "netbox-devices-sync"
OUT = Path("output/inventory")


def main(args: argparse.Namespace) -> RunResult:
    started = now()

    def done(results: list[DeviceResult]) -> RunResult:
        return RunResult(collector=NAME, started_at=started, finished_at=now(), results=results)

    try:
        inv = load(args.inventory, allow_empty=True)
    except InventoryError as exc:
        return done([DeviceResult(device="inventory", status="failed", error=str(exc))])
    if not inv.devices and not args.devices:
        # A fresh install starts with an empty device list: nothing to sync is not a failure.
        return done([DeviceResult(device="inventory", status="skipped",
                                  changes=["the device list has no [[device]] yet; nothing to sync"])])
    devices = [d for d in inv.devices if not args.devices or d.host in args.devices or d.name in args.devices]
    if not devices:
        return done([DeviceResult(device="inventory", status="failed",
                                  error=f"no device {', '.join(args.devices)} in the inventory")])
    with job_lock(NAME) as mine:
        if not mine:
            return done([DeviceResult(device="inventory", status="skipped",
                                      changes=[f"{holder()} is running; the next run syncs"])])
        recorder = default_spool_recorder_from_env()
        raw_cr = getattr(args, "collector_run_id", None) or os.environ.get("GAI_COLLECTOR_RUN_ID", "").strip()
        collector_run_id = int(raw_cr) if raw_cr else None
        run_id = (
            recorder.open_run(
                kind="netbox_sync",
                actor=NAME,
                collector_run_id=collector_run_id,
            )
            if recorder is not None
            else None
        )
        steps = Steps(args.dry_run, recorder=recorder, run_id=run_id)
        nb = [*(["--netbox-url", inv.netbox_url] if inv.netbox_url else []), "--token-ref", inv.token_ref]
        results: list[DeviceResult] = []
        state: dict[str, dict[str, str]] = {}
        try:
            for d in devices:
                label = d.name or d.host
                say(f"\n##### {label} ({PLATFORMS.get(d.platform, d.platform)}, {d.site})")
                if not d.supported:
                    kind = PLATFORMS.get(d.platform, d.platform)
                    results.append(DeviceResult(device=label, status="skipped", changes=[
                        f"no GAI collector for {kind} yet: add it to NetBox by hand"]))
                    continue
                disc_path = OUT / f"discovery-{d.host}.json"
                ok, doc = steps.run(f"Read {label}", "asa-firewall-config-collect.py",
                                    [*d.login_args(), "--output", str(disc_path)])
                if not ok:
                    err = next((r.get("error") for r in doc.get("results", []) if r.get("error")), None)
                    msg = f"could not read the device: {err or doc.get('error')}"
                    results.append(DeviceResult(device=label, status="failed", error=msg))
                    state[d.host] = {"name": d.name or "", "status": "failed", "synced_at": now().isoformat()}
                    continue
                if args.dry_run:
                    results.append(DeviceResult(device=label, changes=["dry run"]))
                    continue
                if recorder is not None and run_id is not None and disc_path.exists():
                    recorder.register_artifact(run_id, kind="discovery", path=disc_path)
                art_file = os.environ.get("GAI_WORKER_ARTIFACTS_FILE", "").strip()
                if art_file and disc_path.exists():
                    with Path(art_file).open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps({"kind": "discovery", "path": str(disc_path.resolve())}) + "\n")
                disc = load_discovery(disc_path)
                state[d.host] = {"name": disc.name, "model": disc.version.model or "", "site": d.site,
                                 "platform": d.platform, "status": "read", "synced_at": now().isoformat()}
                changes = [f"read {disc.name}: {len(disc.config.interfaces)} interface(s)"]
                if not args.skip_netbox:
                    ok, doc = steps.run(f"Update NetBox from {disc.name}", "netbox-ipam-sync.py",
                                        ["--input", str(disc_path), "--site", d.site, *nb])
                    prefixes = (
                        "NEEDS APPROVAL", "created", "updated", "deprecated",
                        "stale", "conflict", "no changes",
                    )
                    changes += [c for r in doc.get("results", []) for c in r.get("changes", [])
                                if c.startswith(prefixes)][:20]
                    if not ok:
                        err = next((r.get("error") for r in doc.get("results", []) if r.get("error")), None)
                        results.append(DeviceResult(device=disc.name, status="failed", changes=changes,
                                                    error=f"NetBox update failed: {err or doc.get('error')}"))
                        state[d.host]["status"] = "netbox failed"
                        continue
                    state[d.host]["status"] = "synced"
                results.append(DeviceResult(device=disc.name, changes=changes))
            if state and not args.dry_run:
                write_state(state)
            return done(results)
        finally:
            if recorder is not None and run_id is not None:
                final_res = done(results)
                recorder.finish_run(
                    run_id,
                    status=run_status_from_result(final_res),
                    collector_run_id=collector_run_id,
                    summary={"results": [r.model_dump() for r in results]},
                )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--inventory",
                        help="Device inventory (default GAI_DEVICES or ~/.config/gai/devices.toml)")
    parser.add_argument("--skip-netbox", action="store_true", help="Read the devices only")
    parser.add_argument("--collector-run-id", type=int,
                        help="Optional gai.collector_runs.id to link to this NetBox sync run")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
