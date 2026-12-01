#!/usr/bin/env python3
"""Read and analyse an FCR (from Word upload or stored intake) without changing firewalls.

Runs the deterministic read-only GAI analysis pipeline for a single FCR:
  1. Extract sender, sent date, and subject from uploaded approval emails (.eml/.msg/.pdf)
  2. Read the Word document via ``scripts/fcr-word-intent-import.py`` OR load stored intake
     from ``gai.fcr_intents`` (same path for ``word_upload``, ``inbox``, and ``jira``)
  3. Resolve destinations and classify internal/internet via ``fcr-destinations-check.py``
  4. Validate intent via ``fcr-intent-validate.py``
  5. Locate devices via ``netbox-ip-address-check.py`` (or ``--all-devices``)
  6. Run ``run-all-asa-fcr-steps.py`` on each ASA on the path (read-only)
  7. Write summary markdown + JSON and persist coverage verdicts when database is configured

Changes firewalls: no (reads firewall state and writes local analysis & evidence files only)
Database locks: none

Before running:
- Either ``--word-file <file.docx>`` or ``--fcr-id <id>`` (with ``GAI_DATABASE_URL``).
- Inventory (~/.config/gai/devices.toml or ``--inventory`` / ``GAI_DEVICES``).

Examples:
    scripts/fcr-intake-plan.py --word-file tests/fixtures/fcr/FCR-2001-sample.docx \\
        --inventory deploy/devices.example.toml --skip-netbox --all-devices
    scripts/fcr-intake-plan.py --fcr-id 42 --out-dir /var/lib/gai-jobs/output/fcr-42
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import psycopg

from gai.asa.cli import now, read_json
from gai.fcr.devices import DeviceRun, Selection, endpoint_ip, pick
from gai.fcr.intent import FcrIntent
from gai.fcr.report import decision, load_run
from gai.inventory import InventoryError, load
from gai.results import DeviceResult, RunResult
from gai.script_common import build_parser, run
from gai.steps import Steps, say

NAME = "fcr-intake-plan"


def _safe(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.") or "FCR"


def _emit_artifact(kind: str, path: Path) -> None:
    """Append artifact descriptor for the Temporal worker when GAI_WORKER_ARTIFACTS_FILE is set."""
    art_file = os.environ.get("GAI_WORKER_ARTIFACTS_FILE", "").strip()
    if not art_file or not path.is_file():
        return
    with Path(art_file).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"kind": kind, "path": str(path.resolve())}) + "\n")


def _clean_pg_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def _uploads_dir() -> Path:
    raw = os.environ.get("GAI_UPLOADS_DIR", "").strip()
    if raw:
        return Path(raw)
    jobs = os.environ.get("GAI_JOBS", "/var/lib/gai-jobs").strip() or "/var/lib/gai-jobs"
    return Path(jobs) / "uploads"


def _parse_email_arg(raw: str) -> tuple[int | None, Path]:
    head, sep, tail = raw.partition(":")
    if sep and head.isdigit() and tail:
        return int(head), Path(tail)
    return None, Path(raw)


def _process_email_metadata(
    args: argparse.Namespace,
    out_dir: Path,
    db_url: str | None,
) -> list[dict[str, Any]]:
    targets: list[tuple[int | None, Path, str | None]] = []
    seen_ids: set[int] = set()

    for raw_email in args.email_file or []:
        att_id, path = _parse_email_arg(raw_email)
        if att_id is not None:
            seen_ids.add(att_id)
        targets.append((att_id, path, None))

    if args.fcr_id is not None and db_url:
        with psycopg.connect(_clean_pg_url(db_url)) as conn:
            row = conn.execute("SELECT gai.worker_load_fcr_intake(%s)", (args.fcr_id,)).fetchone()
            doc = row[0] if row and row[0] else {}
            uploads = _uploads_dir()
            for em in doc.get("pending_emails") or []:
                att_int = int(em["id"])
                if att_int not in seen_ids:
                    targets.append((att_int, uploads / str(em["stored_name"]), str(em["media_type"])))
                    seen_ids.add(att_int)

    if not targets:
        return []

    extracted: list[dict[str, Any]] = []
    if targets:
        from gai.fcr.email_meta import extract_email_metadata

        for att_id, path, media_type in targets:
            if not path.is_file():
                say(f"Email attachment missing on disk: {path}")
                continue
            try:
                meta = extract_email_metadata(path, media_type)
            except Exception as exc:  # noqa: BLE001 - best-effort metadata extraction
                say(f"Could not extract metadata from {path.name}: {exc}")
                meta_dict = {
                    "attachment_id": att_id,
                    "file": path.name,
                    "sender": None,
                    "sent_at": None,
                    "subject": None,
                }
                extracted.append(meta_dict)
                continue

            row_doc = {
                "attachment_id": att_id,
                "file": path.name,
                "sender": meta.sender,
                "sent_at": meta.sent_at,
                "subject": meta.subject,
            }
            extracted.append(row_doc)

            if att_id is not None and args.fcr_id is not None and db_url and not args.dry_run:
                with psycopg.connect(_clean_pg_url(db_url)) as conn:
                    conn.execute(
                        """
                        INSERT INTO gai.fcr_attachment_metadata
                          (attachment_id, fcr_id, sender, sent_at, subject)
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT (attachment_id) DO UPDATE
                           SET sender = EXCLUDED.sender,
                               sent_at = EXCLUDED.sent_at,
                               subject = EXCLUDED.subject,
                               extracted_at = now()
                        """,
                        (att_id, args.fcr_id, meta.sender, meta.sent_at, meta.subject),
                    )
                    conn.commit()

    if extracted and not args.dry_run:
        meta_path = out_dir / "email_metadata.json"
        meta_path.write_text(json.dumps(extracted, indent=2) + "\n", encoding="utf-8")
        _emit_artifact("summary", meta_path)
    return extracted


def _load_intent_from_db(fcr_id: int, db_url: str) -> tuple[FcrIntent, dict[str, Any]]:
    with psycopg.connect(_clean_pg_url(db_url)) as conn:
        row = conn.execute("SELECT gai.worker_load_fcr_intake(%s)", (fcr_id,)).fetchone()
    if row is None or row[0] is None:
        raise RuntimeError(f"FCR #{fcr_id} has no stored intake row in gai.fcr_intents")
    doc = dict(row[0])
    source = doc.get("source")
    jira_key = doc.get("jira_key")
    fcr_number = doc.get("fcr_number")
    gnoc_cr = doc.get("gnoc_cr_number")
    summary = doc.get("summary")
    intent = FcrIntent.model_validate(doc.get("intent"))
    if not intent.fcr_id:
        intent.fcr_id = str(fcr_number or jira_key or gnoc_cr or f"FCR-{fcr_id}")
    if not intent.title and summary:
        intent.title = str(summary)
    return intent, {
        "fcr_id": fcr_id,
        "source": source,
        "jira_key": jira_key,
        "fcr_number": fcr_number,
        "gnoc_cr_number": gnoc_cr,
    }


def _when(stamp: str) -> str:
    day, _, hm = stamp.partition("_")
    return f"{day} {hm[:2]}:{hm[2:4]} UTC"


def _write_summary(
    intent: FcrIntent,
    folder: Path,
    sel: Selection,
    done: list[dict[str, Any]],
    stamp: str,
    problems: list[str],
) -> tuple[Path, Path]:
    label = _safe(intent.fcr_id or "FCR")
    md_path = folder / f"{label}_{stamp}_summary.md"
    lines = [
        f"# {intent.fcr_id or '?'} - devices checked",
        "",
        f"From `{Path(intent.source_file).name if intent.source_file else intent.read_by or 'intake'}`, "
        f"{len(intent.flows)} flow(s). Prepared {_when(stamp)} by GAI scripts (deterministic, no AI). "
        "Nothing has been changed on any firewall.",
        "",
        "| Device | Flows on its path | Result | Evidence report |",
        "| --- | --- | --- | --- |",
    ]
    for d in done:
        lines.append(
            f"| {d['device']} | {', '.join(map(str, d['flows']))} | {d['result']} | "
            f"{d.get('report') or '-'} |"
        )
    if sel.runs:
        lines += ["", "## Why these devices", ""] + [f"- {w}" for r in sel.runs for w in r.why]
    if problems:
        lines += ["", "## For an engineer", ""] + [f"- {p}" for p in problems]
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    summary_json = folder / "summary.json"
    data = {"fcr": intent.fcr_id, "prepared": stamp, "devices": done, "problems": problems}
    summary_json.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return md_path, summary_json


def _register_device_artifacts(device_dir: Path) -> None:
    if not device_dir.is_dir():
        return
    for p in sorted(device_dir.iterdir()):
        if not p.is_file():
            continue
        name = p.name
        if name.endswith("_evidence.docx"):
            _emit_artifact("evidence", p)
        elif name.endswith("_review.md"):
            _emit_artifact("review", p)
        elif name.endswith("_config.txt") or name == "change.json":
            _emit_artifact("config", p)
        elif name.endswith("_rollback.txt"):
            _emit_artifact("rollback", p)
        elif name.startswith("flow") and name.endswith("-check.json"):
            _emit_artifact("check", p)
        elif name.startswith("flow") and name.endswith("-trace.json"):
            _emit_artifact("trace", p)
        elif name.startswith("discovery-") and name.endswith(".json"):
            _emit_artifact("discovery", p)
        elif name.endswith(".log"):
            _emit_artifact("log", p)


def _persist_db_outcomes(
    db_url: str,
    fcr_id: int,
    *,
    final_status: str,
    device_checks: list[tuple[str, Path]],
) -> None:
    checks_payload: list[dict[str, Any]] = []
    for dev_label, check_path in device_checks:
        if not check_path.is_file():
            continue
        try:
            payload = json.loads(check_path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        checks_payload.append(
            {
                "device": dev_label,
                "verdict": str(payload.get("verdict") or "uncovered"),
                "result": payload,
            }
        )
    with psycopg.connect(_clean_pg_url(db_url)) as conn:
        conn.execute(
            "SELECT gai.worker_record_fcr_analysis(%s, %s, %s::jsonb)",
            (fcr_id, final_status, json.dumps(checks_payload)),
        )
        conn.commit()


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    if args.fcr_id is None and not args.word_file:
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[DeviceResult(device="fcr", status="failed", error="Provide --word-file or --fcr-id")],
        )

    db_url = os.environ.get("GAI_DATABASE_URL", "").strip() or None
    if args.fcr_id is not None and not db_url:
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[
                DeviceResult(
                    device=f"FCR-{args.fcr_id}",
                    status="failed",
                    error="GAI_DATABASE_URL is required with --fcr-id",
                )
            ],
        )

    default_out = (
        Path(os.environ.get("GAI_JOBS", "/var/lib/gai-jobs")) / "output" / f"fcr-{args.fcr_id}"
        if args.fcr_id is not None
        else Path("output/fcr") / (Path(args.word_file).stem if args.word_file else "manual")
    )
    out_dir = Path(args.out_dir) if args.out_dir else default_out
    if not args.dry_run:
        out_dir.mkdir(parents=True, exist_ok=True)

    target_label = f"FCR-{args.fcr_id}" if args.fcr_id is not None else Path(args.word_file).name
    _process_email_metadata(args, out_dir, db_url)

    steps = Steps(args.dry_run)
    intent_file = out_dir / "intent.json"

    if args.word_file:
        word_path = Path(args.word_file)
        if not word_path.is_file():
            return RunResult(
                collector=NAME,
                started_at=started,
                finished_at=now(),
                results=[
                    DeviceResult(
                        device=target_label,
                        status="failed",
                        error=f"Word file not found: {word_path}",
                    )
                ],
            )
        ok, doc = steps.run(
            "Import Word FCR intent",
            "fcr-word-intent-import.py",
            ["--input", str(word_path), "--output", str(intent_file)],
        )
        if args.dry_run:
            return RunResult(
                collector=NAME,
                started_at=started,
                finished_at=now(),
                results=[DeviceResult(device=target_label, changes=["dry run"])],
            )
        if not ok or not intent_file.is_file():
            err = next((r.get("error") for r in doc.get("results", []) if r.get("error")), None)
            if args.fcr_id is not None and db_url:
                _persist_db_outcomes(
                    db_url, args.fcr_id, final_status="needs_clarification", device_checks=[]
                )
            return RunResult(
                collector=NAME,
                started_at=started,
                finished_at=now(),
                results=[
                    DeviceResult(
                        device=target_label,
                        status="failed",
                        error=f"Word import failed: {err or 'unreadable'}",
                    )
                ],
            )
        intent = FcrIntent.model_validate(read_json(intent_file))
    else:
        if args.fcr_id is None or db_url is None:
            raise RuntimeError("GAI_DATABASE_URL and --fcr-id are required")
        try:
            intent, _fcr_meta = _load_intent_from_db(args.fcr_id, db_url)
        except Exception as exc:  # noqa: BLE001
            return RunResult(
                collector=NAME,
                started_at=started,
                finished_at=now(),
                results=[DeviceResult(device=target_label, status="failed", error=str(exc))],
            )
        if args.dry_run:
            return RunResult(
                collector=NAME,
                started_at=started,
                finished_at=now(),
                results=[DeviceResult(device=intent.fcr_id or target_label, changes=["dry run"])],
            )
        intent_file.write_text(json.dumps(intent.model_dump(), indent=2) + "\n", encoding="utf-8")

    _emit_artifact("summary", intent_file)
    label = intent.fcr_id or target_label

    try:
        inv = load(args.inventory)
    except InventoryError as exc:
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[DeviceResult(device=label, status="failed", error=str(exc))],
        )

    nb = [
        *(
            ["--netbox-url", args.netbox_url]
            if args.netbox_url
            else (["--netbox-url", inv.netbox_url] if inv.netbox_url else [])
        ),
        "--token-ref",
        args.token_ref or inv.token_ref,
    ]
    dns_args = [a for s in (args.dns_server or []) for a in ("--dns-server", s)]

    ok, _ = steps.run(
        "Resolve names and classify destinations",
        "fcr-destinations-check.py",
        ["--input", str(intent_file), *(["--no-netbox"] if args.skip_netbox else nb), *dns_args],
    )
    if not ok:
        if args.fcr_id is not None and db_url:
            _persist_db_outcomes(db_url, args.fcr_id, final_status="needs_clarification", device_checks=[])
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[DeviceResult(device=label, status="failed", error="Destination resolution failed")],
        )

    ok, _ = steps.run("Validate FCR intent", "fcr-intent-validate.py", ["--input", str(intent_file)])
    if not ok:
        if args.fcr_id is not None and db_url:
            _persist_db_outcomes(db_url, args.fcr_id, final_status="needs_clarification", device_checks=[])
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[
                DeviceResult(
                    device=label,
                    status="failed",
                    error="Intent validation failed; needs clarification",
                )
            ],
        )

    intent = FcrIntent.model_validate(read_json(intent_file))
    flows = [(fl.source, fl.destination) for fl in intent.flows]
    dev_filter = set(args.devices or [])

    if args.all_devices or args.skip_netbox:
        chosen = [
            d
            for d in inv.devices
            if not dev_filter or (d.name and d.name in dev_filter) or d.host in dev_filter
        ]
        sel = Selection(
            runs=[
                DeviceRun(
                    name=d.name or d.host,
                    device=d,
                    flows=list(range(1, len(flows) + 1)),
                    why=[f"{d.name or d.host}: inventory selection"],
                )
                for d in chosen
            ]
        )
    else:
        ips = sorted({ip for pair in flows for end in pair if (ip := endpoint_ip(end))})
        loc_path = out_dir / "locations.json"
        ok, _ = steps.run(
            "Where NetBox places each address",
            "netbox-ip-address-check.py",
            [*[a for ip in ips for a in ("--ip", ip)], *nb, "--output", str(loc_path)],
        )
        if not ok or not loc_path.is_file():
            if args.fcr_id is not None and db_url:
                _persist_db_outcomes(db_url, args.fcr_id, final_status="failed", device_checks=[])
            return RunResult(
                collector=NAME,
                started_at=started,
                finished_at=now(),
                results=[
                    DeviceResult(
                        device=label,
                        status="failed",
                        error="NetBox IP location check failed",
                    )
                ],
            )
        _emit_artifact("discovery", loc_path)
        sel = pick(flows, json.loads(loc_path.read_text(encoding="utf-8")), inv)
        if dev_filter:
            sel.runs = [
                r
                for r in sel.runs
                if r.name in dev_filter or (r.device and r.device.host in dev_filter)
            ]

    stamp = now().strftime("%Y-%m-%d_%H%M") + "UTC"
    problems = [*sel.unplaced]
    done: list[dict[str, Any]] = []
    changes: list[str] = []
    failed = False
    device_checks: list[tuple[str, Path]] = []

    for r in sel.runs:
        if r.problem or r.device is None:
            problems.append(r.problem or r.name)
            done.append({"device": r.name, "flows": r.flows, "result": "not checked: see below"})
            continue
        d = r.device
        dev_name = d.name or d.host
        dev_out = out_dir / _safe(dev_name)
        dev_out.mkdir(parents=True, exist_ok=True)
        step_log = dev_out / f"{stamp}_steps.log"
        say(f"\n##### {dev_name}: flow(s) {', '.join(map(str, r.flows))}")
        ok, doc = steps.run(
            f"Analyse FCR on {dev_name} (read-only)",
            "run-all-asa-fcr-steps.py",
            [
                "--fcr-file",
                str(intent_file),
                *d.login_args(),
                "--site",
                args.site or d.site,
                *(["--skip-netbox"] if args.skip_netbox else nb),
                "--out-dir",
                str(dev_out),
            ],
            log=step_log,
        )
        _register_device_artifacts(dev_out)
        for chk in sorted(dev_out.glob("flow*-check.json")):
            device_checks.append((dev_name, chk))

        reports = sorted(dev_out.glob("*_evidence.docx"), key=lambda p: p.stat().st_mtime)
        if not ok or not reports:
            failed = True
            err = next((x.get("error") for x in doc.get("results", []) if x.get("error")), None)
            done.append({"device": dev_name, "flows": r.flows, "result": f"FAILED: {err or 'see log'}"})
            continue

        text = (
            decision(load_run(dev_out))[0]
            .replace(" (proof per flow below)", "")
            .replace(" Already allowed flows are proved below.", "")
        )
        rel = reports[-1].relative_to(out_dir)
        done.append({"device": dev_name, "flows": r.flows, "result": text, "report": str(rel)})
        changes.append(f"{dev_name}: {text}")

    if not sel.runs and not sel.unplaced:
        problems.append("the FCR has no flow GAI could place")

    md_summary, json_summary = _write_summary(intent, out_dir, sel, done, stamp, problems)
    _emit_artifact("review", md_summary)
    _emit_artifact("summary", json_summary)

    checked = [d for d in done if d.get("report")]
    final_status = (
        "awaiting_approval"
        if (checked and not failed)
        else ("needs_clarification" if problems and not failed else "failed")
    )
    if args.fcr_id is not None and db_url:
        _persist_db_outcomes(db_url, args.fcr_id, final_status=final_status, device_checks=device_checks)

    changes += [f"for an engineer: {p}" for p in problems] + [f"summary: {md_summary}"]
    if failed or not checked:
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[
                DeviceResult(
                    device=label,
                    status="failed",
                    changes=changes,
                    error="no device could be checked" if not failed else "a device analysis failed",
                )
            ],
        )
    return RunResult(
        collector=NAME,
        started_at=started,
        finished_at=now(),
        results=[DeviceResult(device=label, status="ok", changes=changes)],
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--fcr-id", type=int, help="Database FCR ID in gai.fcrs (loads stored intake)")
    parser.add_argument(
        "--word-file",
        help="Uploaded FCR Word (.docx) file to import via fcr-word-intent-import.py",
    )
    parser.add_argument(
        "--email-file",
        action="append",
        help="Approval email (.msg/.eml/.pdf) as '<attachment_id>:<path>' or '<path>' (repeatable)",
    )
    parser.add_argument(
        "--inventory",
        help="Device inventory TOML path (default GAI_DEVICES or ~/.config/gai/devices.toml)",
    )
    parser.add_argument("--out-dir", help="Directory for output artifacts")
    parser.add_argument("--site", help="Override site name passed to run-all-asa-fcr-steps.py")
    parser.add_argument("--netbox-url", help="NetBox base URL (default NETBOX_URL or inventory)")
    parser.add_argument("--token-ref", default="netbox", help="Credential reference for NetBox API token")
    parser.add_argument("--skip-netbox", action="store_true", help="Skip NetBox queries")
    parser.add_argument(
        "--dns-server",
        action="append",
        help="DNS server passed to fcr-destinations-check.py",
    )
    parser.add_argument(
        "--all-devices",
        action="store_true",
        help="Check all inventory devices rather than NetBox selection",
    )
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
