#!/usr/bin/env python3
"""Process every new FCR in the inbox folder: find its devices, check and prepare it on each.

For each Word FCR (.docx) dropped in the inbox (default input/fcr/), without any AI:

  1. fcr-word-intent-import.py      read the document
  2. fcr-destinations-check.py    resolve DNS names and URLs with the VM's DNS; classify each
                                    destination as internal, our public range or the internet
  3. fcr-intent-validate.py         check the request
  4. netbox-ip-address-check.py     where NetBox places each address: which device, which DMZ
  5. pick the devices on the flows' paths: a flow between DMZs of two firewalls is checked on
     both; a device with no login details or no GAI scripts yet (FTD, IOS, NX-OS) is reported
  6. run-all-asa-fcr-steps.py       on each ASA: discovery, coverage check, packet-tracer, the
                                    configuration for the on-shift engineer, the evidence report
  7. <FCR>_<date>_<time>UTC_summary.md: one page listing every device, its decision and its report

Then the document moves to processed/ (or failed/, with a .reason.txt saying why), so the
inbox only shows what is waiting. Word's lock files (~$...) and files still being copied (changed
in the last --settle seconds) are left for the next run. Run it on a timer (every minute) or by
hand. Every step prints the exact command, so any step can be repeated by hand.

Changes firewalls: no (every step is read-only; nothing is applied)
Database locks: none (one scheduled GAI job at a time, through output/.gai-jobs.lock)

Before running:
- The inventory (~/.config/gai/devices.toml or GAI_DEVICES) and `netbox-devices-sync.py` run once,
  so NetBox knows every device's networks and GAI knows each device's name.
- The device and NetBox credentials loaded (GAI_CRED_<REF>_USERNAME / _PASSWORD) and NETBOX_URL.

Examples:
    scripts/fcr-inbox-poll.py
    scripts/fcr-inbox-poll.py --inbox input/fcr --dry-run
    scripts/fcr-inbox-poll.py --inventory deploy/devices.example.toml --all-devices --skip-netbox
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

from gai.asa.cli import now, read_json
from gai.fcr.devices import DeviceRun, Selection, endpoint_ip, pick
from gai.fcr.intent import FcrIntent
from gai.fcr.report import decision, load_run
from gai.inventory import Inventory, InventoryError, load
from gai.joblock import holder, job_lock
from gai.results import DeviceResult, RunResult
from gai.runs import RunRecorder, default_spool_recorder_from_env, run_status_from_result
from gai.script_common import build_parser, run
from gai.steps import Steps, say

NAME = "fcr-inbox-poll"
WAITING = (".docx",)
REJECTED = (".doc", ".pdf", ".odt", ".rtf")


def _safe(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.") or "FCR"


def waiting(inbox: Path, settle: float) -> tuple[list[Path], list[Path]]:
    """(FCRs ready to process, files GAI can't read), oldest first. Skips lock and half-copied files."""
    ready: list[Path] = []
    rejected: list[Path] = []
    cutoff = time.time() - settle
    for f in sorted((p for p in inbox.iterdir() if p.is_file()), key=lambda p: p.stat().st_mtime):
        if f.name.startswith(("~$", ".")) or f.stat().st_mtime > cutoff:
            continue
        suffix = f.suffix.lower()
        if suffix in WAITING:
            (ready if zipfile.is_zipfile(f) else rejected).append(f)
        elif suffix in REJECTED:
            rejected.append(f)
    return ready, rejected


def _move(f: Path, folder: Path, reason: str | None = None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    dest = folder / f.name
    if dest.exists():
        dest = folder / f"{f.stem}_{now().strftime('%Y-%m-%d_%H%M%S')}{f.suffix}"
    shutil.move(str(f), dest)
    if reason:
        dest.with_name(dest.name + ".reason.txt").write_text(reason.rstrip() + "\n", encoding="utf-8")
    return dest


def _run_folder(base: Path, intent: FcrIntent, src: Path) -> Path:
    """output/fcr/<FCR>, or <FCR>_<file> if that folder holds a run of another document."""
    out = base / _safe(intent.fcr_id or src.stem)
    earlier = out / "intent.json"
    if earlier.exists():
        try:
            other = FcrIntent.model_validate(read_json(earlier)).source_file
        except ValueError:
            other = None
        if other and Path(other).name != src.name:
            out = out.with_name(f"{out.name}_{_safe(src.stem)}")
    return out


def _when(stamp: str) -> str:
    """2026-10-21_2011UTC -> 2026-10-21 20:11 UTC"""
    day, _, hm = stamp.partition("_")
    return f"{day} {hm[:2]}:{hm[2:4]} UTC"


def _summary(intent: FcrIntent, folder: Path, sel: Selection, done: list[dict[str, Any]], stamp: str,
             problems: list[str]) -> Path:
    path = folder / f"{_safe(intent.fcr_id or 'FCR')}_{stamp}_summary.md"
    lines = [f"# {intent.fcr_id or '?'} - devices checked", "",
             f"From `{Path(intent.source_file).name}`, {len(intent.flows)} flow(s). "
             f"Prepared {_when(stamp)} "
             "by GAI scripts (deterministic, no AI). Nothing has been changed on any device.", "",
             "| Device | Flows on its path | Result | Evidence report |", "| --- | --- | --- | --- |"]
    for d in done:
        lines.append(f"| {d['device']} | {', '.join(map(str, d['flows']))} | {d['result']} | "
                     f"{d.get('report') or '-'} |")
    if sel.runs:
        lines += ["", "## Why these devices", ""] + [f"- {w}" for r in sel.runs for w in r.why]
    if problems:
        lines += ["", "## For an engineer", ""] + [f"- {p}" for p in problems]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    data = {"fcr": intent.fcr_id, "prepared": stamp, "devices": done, "problems": problems}
    (folder / "summary.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def process(
    f: Path,
    args: argparse.Namespace,
    inv: Inventory,
    steps: Steps,
    *,
    recorder: RunRecorder | None = None,
    run_id: str | None = None,
) -> DeviceResult:
    """One FCR document, start to finish."""
    base = Path(args.out_dir)
    staged = base / "_inbox" / f"{_safe(f.stem)}.json"
    ok, doc = steps.run("Read the FCR Word document", "fcr-word-intent-import.py",
                        ["--input", str(f), "--output", str(staged)])
    if args.dry_run:
        return DeviceResult(device=f.name, changes=["dry run"])
    if not ok or not staged.exists():
        err = next((r.get("error") for r in doc.get("results", []) if r.get("error")), None) \
            or doc.get("error") \
            or "the Word import ended without a result (file too large, damaged, or not a .docx)"
        return DeviceResult(device=f.name, status="failed", error=f"the document could not be read: {err}")
    intent = FcrIntent.model_validate(read_json(staged))
    folder = _run_folder(base, intent, f)
    folder.mkdir(parents=True, exist_ok=True)
    intent_file = folder / "intent.json"
    intent_file.write_text(staged.read_text(encoding="utf-8"), encoding="utf-8")
    if recorder is not None and run_id is not None:
        recorder.register_artifact(run_id, kind="summary", path=intent_file)
    nb = [*(["--netbox-url", inv.netbox_url] if inv.netbox_url else []), "--token-ref", inv.token_ref]
    ok, _ = steps.run("Resolve names and classify destinations (internal or internet)",
                      "fcr-destinations-check.py",
                      ["--input", str(intent_file), *(["--no-netbox"] if args.skip_netbox else nb)])
    if not ok:
        return DeviceResult(device=f.name, status="failed",
                            error="the names in the request could not be resolved (see the step above)")
    ok, _ = steps.run("Check the request", "fcr-intent-validate.py", ["--input", str(intent_file)])
    if not ok:
        return DeviceResult(device=f.name, status="failed",
                            error="the request has problems the requester must fix (see the step above)")
    intent = FcrIntent.model_validate(read_json(intent_file))  # names are now addresses
    flows = [(fl.source, fl.destination) for fl in intent.flows]
    if args.all_devices:
        sel = Selection(runs=[DeviceRun(name=d.name or d.host, device=d, flows=list(range(1, len(flows) + 1)),
                                        why=[f"{d.name or d.host}: every device (--all-devices)"])
                              for d in inv.devices])
    else:
        ips = sorted({ip for pair in flows for end in pair if (ip := endpoint_ip(end))})
        loc_path = folder / "locations.json"
        ok, _ = steps.run("Where NetBox places each address (device, DMZ)", "netbox-ip-address-check.py",
                          [*[a for ip in ips for a in ("--ip", ip)], *nb, "--output", str(loc_path)])
        if not ok or not loc_path.exists():
            return DeviceResult(device=f.name, status="failed",
                                error="NetBox could not say where the addresses are (see the step above)")
        if recorder is not None and run_id is not None:
            recorder.register_artifact(run_id, kind="discovery", path=loc_path)
        sel = pick(flows, json.loads(loc_path.read_text(encoding="utf-8")), inv)

    stamp = now().strftime("%Y-%m-%d_%H%M") + "UTC"
    problems = [*sel.unplaced]
    done: list[dict[str, Any]] = []
    changes: list[str] = []
    failed = False
    for r in sel.runs:
        if r.problem or r.device is None:
            problems.append(r.problem or r.name)
            done.append({"device": r.name, "flows": r.flows, "result": "not checked: see below"})
            continue
        d = r.device
        out = folder / _safe(d.name or d.host)
        step_log = out / f"{stamp}_steps.log"
        say(f"\n##### {d.name or d.host}: flow(s) {', '.join(map(str, r.flows))}")
        ok, doc = steps.run(f"Check and prepare the FCR on {d.name or d.host}", "run-all-asa-fcr-steps.py",
                            ["--fcr-file", str(intent_file), *d.login_args(), "--site", d.site,
                             *(["--skip-netbox"] if args.skip_netbox else nb), "--out-dir", str(out)],
                            log=step_log)
        if recorder is not None and run_id is not None and step_log.exists():
            recorder.register_artifact(run_id, kind="log", path=step_log)
        reports = sorted(out.glob("*_evidence.docx"), key=lambda p: p.stat().st_mtime)
        if not ok or not reports:
            failed = True
            err = next((x.get("error") for x in doc.get("results", []) if x.get("error")), None)
            done.append({"device": d.name or d.host, "flows": r.flows,
                         "result": f"FAILED: {err or 'see the log'}",
                         "log": str(step_log)})
            continue
        text = decision(load_run(out))[0].replace(" (proof per flow below)", "").replace(
            " Already allowed flows are proved below.", "")
        rel = reports[-1].relative_to(folder)
        done.append({"device": d.name or d.host, "flows": r.flows, "result": text, "report": str(rel)})
        changes.append(f"{d.name or d.host}: {text}")
    if not sel.runs and not sel.unplaced:
        problems.append("the FCR has no flow GAI could place")
    summary = _summary(intent, folder, sel, done, stamp, problems)
    if recorder is not None and run_id is not None:
        recorder.register_artifact(run_id, kind="review", path=summary)
        summary_json = folder / "summary.json"
        if summary_json.exists():
            recorder.register_artifact(run_id, kind="summary", path=summary_json)
    changes += [f"for an engineer: {p}" for p in problems] + [f"summary: {summary}"]
    checked = [d for d in done if d.get("report")]
    if failed or not checked:
        return DeviceResult(device=intent.fcr_id or f.name, status="failed", changes=changes,
                            error="no device could be checked" if not failed else "a device run failed")
    return DeviceResult(device=intent.fcr_id or f.name, changes=changes)


def main(args: argparse.Namespace) -> RunResult:
    started = now()

    def finish(results: list[DeviceResult]) -> RunResult:
        return RunResult(collector=NAME, started_at=started, finished_at=now(), results=results)

    inbox = Path(args.inbox)
    if not inbox.is_dir():
        return finish([DeviceResult(device=str(inbox), status="failed", error=f"{inbox} is not a folder")])
    ready, rejected = waiting(inbox, args.settle)
    if not ready and not rejected:
        return finish([DeviceResult(device=str(inbox), status="skipped", changes=["no new FCR"])])
    try:
        inv = load(args.inventory)
    except InventoryError as exc:
        return finish([DeviceResult(device="inventory", status="failed", error=str(exc))])
    with job_lock(NAME) as mine:
        if not mine:
            return finish([DeviceResult(device=str(inbox), status="skipped",
                                        changes=[f"{holder()} is running; the next run picks the FCRs up"])])
        recorder = default_spool_recorder_from_env()
        run_id = recorder.open_run(kind="fcr_inbox", actor=NAME) if recorder is not None else None
        steps = Steps(args.dry_run, recorder=recorder, run_id=run_id)
        results: list[DeviceResult] = []
        try:
            for f in rejected:
                reason = (f"{f.name}: GAI reads Word .docx only: open it in Word, Save As > Word Document "
                          "(.docx), "
                          "and drop it in the inbox again.")
                if not args.dry_run:
                    _move(f, inbox / "failed", reason)
                results.append(DeviceResult(device=f.name, status="failed", error=reason))
            for f in ready:
                say(f"\n########## {f.name}")
                try:
                    res = process(f, args, inv, steps, recorder=recorder, run_id=run_id)
                except Exception as exc:  # noqa: BLE001 - one bad document must not stop the inbox
                    res = DeviceResult(device=f.name, status="failed", error=f"{type(exc).__name__}: {exc}")
                if not args.dry_run:
                    where = _move(f, inbox / ("processed" if res.status == "ok" else "failed"),
                                  None if res.status == "ok" else "\n".join([res.error or "", *res.changes]))
                    res.changes.append(f"moved to {where}")
                results.append(res)
            run_result = finish(results)
            return run_result
        finally:
            if recorder is not None and run_id is not None:
                final_res = finish(results)
                recorder.finish_run(
                    run_id,
                    status=run_status_from_result(final_res),
                    summary={"results": [r.model_dump() for r in results]},
                )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--inbox", default="input/fcr", help="Folder FCRs are dropped in (default input/fcr)")
    parser.add_argument("--out-dir", default="output/fcr",
                        help="Where each FCR's folder goes (default output/fcr)")
    parser.add_argument("--inventory",
                        help="Device inventory (default GAI_DEVICES or ~/.config/gai/devices.toml)")
    parser.add_argument("--settle", type=float, default=15,
                        help="Seconds a file must be unchanged before it is read (default 15)")
    parser.add_argument("--all-devices", action="store_true",
                        help="Check every inventory device instead of asking NetBox (NetBox down, or a test)")
    parser.add_argument("--skip-netbox", action="store_true",
                        help="Don't update NetBox from the devices during the FCR runs")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
