#!/usr/bin/env python3
"""Import historical FCR run folders from output/fcr/ into gai.runs with recorded=false.

Walks each FCR folder under output/fcr/ (skipping _inbox and _intake), parses summary.json,
intent.json, *_steps.log, and output artifacts, computes each file's SHA-256 and byte size, and
backfills gai.runs, gai.run_steps, gai.run_step_lines, and gai.artifacts idempotently. Each run is
inserted as 'running' before adding steps, lines, and artifacts, then marked finished so finished-run
immutability triggers are respected and re-running creates zero duplicates.

Changes firewalls: no (reads local run folders and writes GAI database history only)
Database locks: none

Before running:
- GAI database migrated to revision 0008+ and GAI_DATABASE_URL (or --database-url) set for a role
  with INSERT/UPDATE on gai.runs and gai.run_steps and INSERT on gai.run_step_lines and gai.artifacts.

Examples:
    scripts/gai-run-history-import.py --fcr-dir output/fcr --dry-run --json
    scripts/gai-run-history-import.py --fcr-dir output/fcr --json
    scripts/gai-run-history-import.py --fcr-dir output/fcr/FCR-2001 --output /tmp/import-result.json
"""
from __future__ import annotations

import argparse
import datetime
import re
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from gai.asa.cli import now, read_json
from gai.config import get_settings
from gai.db import connect
from gai.logging import redact_text
from gai.results import DeviceResult, RunResult
from gai.runs import ArtifactKind, DbRecorder, RunKind, RunStatus, StepStatus
from gai.script_common import build_parser, run
from gai.worker.valkey_pub import NullStepPublisher

NAME = "gai-run-history-import"
_HISTORY_NAMESPACE = uuid.UUID("7f3b5f84-26d8-4c5c-9b30-6b7c2d0b4f21")
_STEP_HEADING_RE = re.compile(r"^=== Step\s+(\d+):\s*(.+)$")
_STEP_RESULT_RE = re.compile(r"^\s*->\s*(OK|FAILED)\b")


@dataclass
class ImportedStep:
    step_no: int
    title: str
    script: str
    command_line: str
    status: StepStatus
    lines: list[str] = field(default_factory=list)


@dataclass
class ImportedRunSpec:
    run_id: uuid.UUID
    parent_run_id: uuid.UUID | None
    kind: RunKind
    actor: str
    started_at: datetime.datetime
    finished_at: datetime.datetime
    status: RunStatus
    summary: dict[str, Any]
    steps: list[ImportedStep]
    artifacts: list[tuple[ArtifactKind, Path]]


@dataclass
class FolderImportPlan:
    folder: Path
    parent_run_id: uuid.UUID
    runs: list[ImportedRunSpec]

    @property
    def device_runs(self) -> list[ImportedRunSpec]:
        return [r for r in self.runs if r.kind == "fcr_device"]


def _classify_artifact(path: Path) -> ArtifactKind | None:
    name = path.name
    if name.startswith("discovery-") and name.endswith(".json"):
        return "discovery"
    if name == "locations.json":
        return "discovery"
    if re.fullmatch(r"flow\d+-check\.json", name):
        return "check"
    if re.fullmatch(r"flow\d+-trace\.json", name):
        return "trace"
    if name == "change.json" or name.endswith("_config.txt"):
        return "config"
    if name.endswith("_rollback.txt"):
        return "rollback"
    if name.endswith("_evidence.docx"):
        return "evidence"
    if name.endswith(("_review.md", "_summary.md")):
        return "review"
    if name in ("intent.json", "summary.json"):
        return "summary"
    if name.endswith("_steps.log"):
        return "log"
    return None


def _parse_steps_log(log_path: Path) -> list[ImportedStep]:
    raw_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    steps: list[ImportedStep] = []
    current: ImportedStep | None = None

    for raw in raw_lines:
        clean = redact_text(raw.rstrip("\r\n"))
        m = _STEP_HEADING_RE.match(clean.strip())
        if m:
            step_no = len(steps) + 1
            current = ImportedStep(
                step_no=step_no,
                title=m.group(2).strip()[:512] or f"Step {step_no}",
                script="run-all-asa-fcr-steps.py",
                command_line="",
                status="ok",
                lines=[clean],
            )
            steps.append(current)
            continue

        if current is None:
            current = ImportedStep(
                step_no=1,
                title="Historical execution",
                script="run-all-asa-fcr-steps.py",
                command_line=clean.lstrip("$ ").strip() if clean.startswith("$ ") else "",
                status="ok",
                lines=[],
            )
            steps.append(current)

        if clean.strip().startswith("$ ") and not current.command_line:
            cmd = clean.strip()[2:]
            current.command_line = cmd[:4096]
            first_tok = cmd.split(" ", 1)[0]
            if first_tok.startswith("scripts/"):
                current.script = Path(first_tok).name[:256]

        res_m = _STEP_RESULT_RE.match(clean)
        if res_m:
            current.status = "ok" if res_m.group(1) == "OK" else "failed"

        current.lines.append(clean)

    return steps


def _mtime_utc(paths: list[Path]) -> datetime.datetime:
    stamps: list[float] = []
    for p in paths:
        try:
            if p.exists():
                stamps.append(p.stat().st_mtime)
        except OSError:
            continue
    if not stamps:
        return now()
    return datetime.datetime.fromtimestamp(min(stamps), tz=datetime.UTC), datetime.datetime.fromtimestamp(
        max(stamps), tz=datetime.UTC
    )  # type: ignore[return-value]


def _time_bounds(paths: list[Path]) -> tuple[datetime.datetime, datetime.datetime]:
    stamps: list[float] = []
    for p in paths:
        try:
            if p.exists():
                stamps.append(p.stat().st_mtime)
        except OSError:
            continue
    if not stamps:
        ts = now()
        return ts, ts
    start = datetime.datetime.fromtimestamp(min(stamps), tz=datetime.UTC)
    end = datetime.datetime.fromtimestamp(max(stamps), tz=datetime.UTC)
    if end <= start:
        end = start + datetime.timedelta(seconds=1)
    return start, end


def _collect_artifacts(folder: Path, *, recursive: bool = False) -> list[tuple[ArtifactKind, Path]]:
    found: list[tuple[ArtifactKind, Path]] = []
    entries = sorted(folder.rglob("*") if recursive else folder.iterdir(), key=lambda p: p.as_posix())
    for p in entries:
        if not p.is_file() or p.is_symlink():
            continue
        kind = _classify_artifact(p)
        if kind is not None:
            found.append((kind, p))
    return found


def scan_fcr_folder(folder: Path) -> FolderImportPlan:
    """Build an idempotent multi-run import plan from one output/fcr/<FCR>/ directory."""
    resolved = folder.resolve()
    summary_path = resolved / "summary.json"
    summary_data: dict[str, Any] = {}
    if summary_path.is_file():
        try:
            loaded = read_json(summary_path)
            if isinstance(loaded, dict):
                summary_data = loaded
        except ValueError:
            summary_data = {}

    prepared = str(summary_data.get("prepared") or resolved.name)
    device_subdirs = sorted(
        (p for p in resolved.iterdir() if p.is_dir() and not p.name.startswith("_")),
        key=lambda p: p.name,
    )

    runs: list[ImportedRunSpec] = []
    parent_id = uuid.uuid5(_HISTORY_NAMESPACE, f"fcr_folder:{resolved.name}:{prepared}")

    if device_subdirs:
        top_files = [p for p in resolved.iterdir() if p.is_file()]
        p_start, p_end = _time_bounds(top_files)
        device_statuses = [
            str(d.get("result", ""))
            for d in summary_data.get("devices", [])
            if isinstance(d, dict)
        ]
        any_failed = any(s.startswith("FAILED") for s in device_statuses)
        all_failed = bool(device_statuses) and all(s.startswith("FAILED") for s in device_statuses)
        p_status: RunStatus = "failed" if all_failed else ("partial" if any_failed else "ok")
        parent_artifacts = _collect_artifacts(resolved, recursive=False)
        runs.append(
            ImportedRunSpec(
                run_id=parent_id,
                parent_run_id=None,
                kind="fcr_inbox",
                actor=NAME,
                started_at=p_start,
                finished_at=p_end,
                status=p_status,
                summary=summary_data or {"fcr": resolved.name},
                steps=[
                    ImportedStep(
                        step_no=1,
                        title=f"Imported historical inbox folder {resolved.name}",
                        script="fcr-inbox-poll.py",
                        command_line=f"gai-run-history-import {resolved.name}",
                        status=p_status,
                        lines=[f"Imported historical FCR folder {resolved.name}"],
                    )
                ],
                artifacts=parent_artifacts,
            )
        )
        for dev_dir in device_subdirs:
            runs.append(_build_device_spec(dev_dir, resolved.name, prepared, parent_run_id=parent_id))
    else:
        single_spec = _build_device_spec(resolved, resolved.name, prepared, parent_run_id=None)
        parent_id = single_spec.run_id
        runs.append(single_spec)

    return FolderImportPlan(folder=resolved, parent_run_id=parent_id, runs=runs)


def _build_device_spec(
    dev_dir: Path,
    fcr_name: str,
    prepared: str,
    *,
    parent_run_id: uuid.UUID | None,
) -> ImportedRunSpec:
    dev_id = uuid.uuid5(_HISTORY_NAMESPACE, f"fcr_device:{fcr_name}:{dev_dir.name}:{prepared}")
    all_files = [p for p in dev_dir.iterdir() if p.is_file()]
    start, end = _time_bounds(all_files)
    logs = sorted(dev_dir.glob("*_steps.log"), key=lambda p: p.name)
    steps: list[ImportedStep] = []
    if logs:
        for log_file in logs:
            parsed = _parse_steps_log(log_file)
            for st in parsed:
                st.step_no = len(steps) + 1
                steps.append(st)
    if not steps:
        steps.append(
            ImportedStep(
                step_no=1,
                title=f"Imported historical run {fcr_name}/{dev_dir.name}",
                script="run-all-asa-fcr-steps.py",
                command_line="",
                status="ok",
                lines=[f"Imported artifacts from {dev_dir.name}"],
            )
        )
    dev_failed = any(s.status == "failed" for s in steps)
    status: RunStatus = "partial" if dev_failed and any(s.status == "ok" for s in steps) else (
        "failed" if dev_failed else "ok"
    )
    return ImportedRunSpec(
        run_id=dev_id,
        parent_run_id=parent_run_id,
        kind="fcr_device",
        actor=NAME,
        started_at=start,
        finished_at=end,
        status=status,
        summary={"fcr": fcr_name, "folder": dev_dir.name, "imported": True},
        steps=steps,
        artifacts=_collect_artifacts(dev_dir, recursive=False),
    )


def _discover_fcr_folders(base_dir: Path) -> list[Path]:
    if not base_dir.is_dir():
        return []
    if (base_dir / "summary.json").is_file() or (base_dir / "intent.json").is_file():
        return [base_dir]
    return sorted(
        (p for p in base_dir.iterdir() if p.is_dir() and not p.name.startswith("_")),
        key=lambda p: p.name,
    )


def _import_run_spec(db_url: str, spec: ImportedRunSpec) -> str:
    """Import one run per Audit Note N3: open as running, write steps/lines/artifacts, then finish."""
    with connect(db_url) as conn:
        row = conn.execute("SELECT status FROM gai.runs WHERE id = %s", (spec.run_id,)).fetchone()
        if row is not None and row[0] != "running":
            return "already_imported"

    rec = DbRecorder(db_url, publisher=NullStepPublisher(), raise_on_db_error=True)
    rec.open_run(
        run_id=spec.run_id,
        kind=spec.kind,
        trigger="cli",
        actor=spec.actor,
        parent_run_id=spec.parent_run_id,
        started_at=spec.started_at,
        recorded=False,
    )
    seq = 0
    for step in spec.steps:
        rec.start_step(
            spec.run_id,
            step_no=step.step_no,
            title=step.title,
            script=step.script,
            command_line=step.command_line,
            started_at=spec.started_at,
        )
        for line in step.lines:
            seq += 1
            rec.record_line(
                spec.run_id,
                step_no=step.step_no,
                seq=seq,
                text=line,
                script=step.script,
                logged_at=spec.started_at,
            )
        rec.finish_step(
            spec.run_id,
            step_no=step.step_no,
            status=step.status,
            result={"imported": True, "lines": len(step.lines)},
            finished_at=spec.finished_at,
        )

    for art_kind, art_path in spec.artifacts:
        rec.register_artifact(
            spec.run_id,
            kind=art_kind,
            path=art_path,
            created_at=spec.finished_at,
        )

    rec.finish_run(
        spec.run_id,
        status=spec.status,
        summary=spec.summary,
        finished_at=spec.finished_at,
    )
    return "imported"


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    base_dir = Path(args.fcr_dir)
    if not base_dir.is_dir():
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[
                DeviceResult(device=str(base_dir), status="failed", error=f"{base_dir} is not a folder")
            ],
        )

    folders = _discover_fcr_folders(base_dir)
    if not folders:
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[DeviceResult(device=str(base_dir), status="skipped", changes=["no FCR folders found"])],
        )

    db_url = args.database_url or get_settings().gai_database_url
    if not db_url and not args.dry_run:
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[DeviceResult(device="database", status="failed", error="GAI_DATABASE_URL is not set")],
        )

    results: list[DeviceResult] = []
    for folder in folders:
        try:
            plan = scan_fcr_folder(folder)
            if args.dry_run:
                changes = [
                    f"would import run {r.run_id} ({r.kind}, {len(r.artifacts)} artifacts)"
                    for r in plan.runs
                ]
                results.append(DeviceResult(device=folder.name, status="ok", changes=changes))
                continue
            if db_url is None:
                raise RuntimeError("GAI_DATABASE_URL is not set")
            changes = []
            for spec in plan.runs:
                outcome = _import_run_spec(db_url, spec)
                changes.append(f"{spec.kind} {spec.run_id}: {outcome} ({len(spec.artifacts)} artifacts)")
            results.append(DeviceResult(device=folder.name, status="ok", changes=changes))
        except Exception as exc:  # noqa: BLE001 - report per-folder errors without dropping others
            results.append(
                DeviceResult(
                    device=folder.name,
                    status="failed",
                    error=redact_text(f"{type(exc).__name__}: {exc}"),
                )
            )

    run_res = RunResult(collector=NAME, started_at=started, finished_at=now(), results=results)
    if args.output and not args.dry_run:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(run_res.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return run_res


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument(
        "--fcr-dir",
        default="output/fcr",
        help="Folder holding FCR run subdirectories or one FCR folder (default output/fcr)",
    )
    parser.add_argument(
        "--database-url",
        help="PostgreSQL connection string (default GAI_DATABASE_URL)",
    )
    parser.add_argument(
        "--output",
        help="Optional path to save the JSON RunResult",
    )
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
