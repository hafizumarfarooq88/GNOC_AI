#!/usr/bin/env python3
"""Read an uploaded Word (.docx) or Excel (.xlsx) change table into validated GAI change items.

Validates the file for safety (size, magic bytes, zip bombs, XXE, macros, active content,
external links, formula cells), parses change-table rows using deterministic header synonyms
and action mappings, flags any unmapped or formula-like rows as ``not_understood`` with raw
cells preserved, writes JSON output, and optionally feeds ``gai.change_items`` idempotently via
``gai.api_add_change_items`` (``gai_api``) or ``gai.worker_import_change_items`` (``gai_worker``).
No AI is used.

Changes firewalls: no (reads a Word or Excel file and writes JSON or GAI database rows only)
Database locks: per-FCR advisory lock (gai.change_items.fcr:<id>) when --fcr-id is used

Before running:
- Save the change table as ``.xlsx`` or ``.docx`` (``.xlsm``, ``.xls``, and ``.doc`` are refused).
- Set ``GAI_DATABASE_URL`` (or pass ``--database-url``) when using ``--fcr-id``.

Examples:
    scripts/fcr-change-items-import.py --input docs/examples/change-table-template.xlsx --dry-run --json
    scripts/fcr-change-items-import.py --input docs/examples/change-table-template.xlsx \\
        --output output/fcr/FCR-2201/change-items.json --json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import psycopg

from gai.asa.cli import now, write_json
from gai.config import get_settings
from gai.fcr.upload_check import UploadValidationError
from gai.logging import redact_text
from gai.netchange.tables import (
    ParsedChangeTable,
    TableImportError,
    insert_change_items_as_worker,
    insert_change_items_via_api,
    read_change_table_file,
)
from gai.results import DeviceResult, RunResult
from gai.script_common import build_parser, run

NAME = "fcr-change-items-import"


def _resolve_input(raw_input: Path) -> tuple[Path, int | None, str | None]:
    if raw_input.suffix.lower() in (".json", ".yaml", ".yml"):
        import yaml

        raw_text = raw_input.read_text(encoding="utf-8")
        try:
            data = (
                yaml.safe_load(raw_text)
                if raw_input.suffix.lower() != ".json"
                else json.loads(raw_text)
            )
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML descriptor '{raw_input.name}': {exc}") from exc
        if not isinstance(data, dict) or not data.get("file"):
            raise ValueError("JSON/YAML input descriptor must be an object with a 'file' path")
        raw_target = str(data["file"])
        if not raw_target or "\x00" in raw_target:
            raise ValueError("Descriptor 'file' path must be non-empty without NUL bytes")
        target_part = Path(raw_target)
        if ".." in target_part.parts or ".." in raw_target:
            raise ValueError("Descriptor 'file' path must not contain '..'")
        target = (
            target_part.resolve()
            if target_part.is_absolute()
            else (raw_input.resolve().parent / target_part).resolve()
        )
        worker_env_set = any(
            os.environ.get(v, "").strip()
            for v in (
                "GAI_WORKER_ALLOWED_ROOTS",
                "GAI_WORKER_ARTIFACTS_FILE",
                "GAI_JOBS",
                "GAI_RUN_SPOOL_DIR",
                "GAI_JOBS_ETC",
            )
        )
        if worker_env_set:
            from gai.worker.allowlist import _allowed_path_roots

            roots = _allowed_path_roots()
            if not any(target == r or target.is_relative_to(r) for r in roots):
                raise ValueError("Descriptor 'file' path must be inside allowed GAI directories")
        else:
            desc_dir = raw_input.resolve().parent
            if target != desc_dir and not target.is_relative_to(desc_dir):
                raise ValueError("Descriptor 'file' path must stay inside the descriptor directory")
        fcr_id = int(data["fcr_id"]) if data.get("fcr_id") is not None else None
        actor = str(data["actor"]) if data.get("actor") else None
        return target, fcr_id, actor
    return raw_input, None, None


def _build_output_payload(
    parsed: ParsedChangeTable,
    inserted: list[tuple[int, int, int]] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "source": parsed.source,
        "file_name": parsed.file_name,
        "file_sha256": parsed.file_sha256,
        "summary": {
            "total": len(parsed.rows),
            "valid": parsed.valid_count,
            "not_understood": parsed.not_understood_count,
            "error": parsed.error_count,
        },
        "rows": [r.model_dump(mode="json") for r in parsed.rows],
        "api_items": parsed.to_api_items(),
        "warnings": parsed.warnings,
    }
    if inserted is not None:
        payload["inserted"] = [
            {"id": item_id, "item_no": item_no, "row_version": rv}
            for item_id, item_no, rv in inserted
        ]
    return payload


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    raw_input = Path(args.input)
    if not raw_input.exists():
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[
                DeviceResult(
                    device=raw_input.name,
                    status="failed",
                    error=f"Input file does not exist: {raw_input}",
                )
            ],
        )

    try:
        target_path, desc_fcr_id, desc_actor = _resolve_input(raw_input)
        if not target_path.exists():
            return RunResult(
                collector=NAME,
                started_at=started,
                finished_at=now(),
                results=[
                    DeviceResult(
                        device=target_path.name,
                        status="failed",
                        error=f"Input file does not exist: {target_path}",
                    )
                ],
            )
        parsed = read_change_table_file(target_path)
    except (UploadValidationError, TableImportError, ValueError, OSError) as exc:
        return RunResult(
            collector=NAME,
            started_at=started,
            finished_at=now(),
            results=[DeviceResult(device=raw_input.name, status="failed", error=str(exc))],
        )

    fcr_id = args.fcr_id if args.fcr_id is not None else desc_fcr_id
    worker_mode = bool(os.environ.get("GAI_WORKER_ARTIFACTS_FILE"))
    actor = "gai_worker" if worker_mode else (args.actor or desc_actor or "import")
    inserted: list[tuple[int, int, int]] | None = None
    db_fn_used = "api_add_change_items"
    existing_before = 0

    if fcr_id is not None and not args.dry_run:
        db_url = args.database_url or get_settings().gai_database_url
        if not db_url:
            return RunResult(
                collector=NAME,
                started_at=started,
                finished_at=now(),
                results=[
                    DeviceResult(
                        device=target_path.name,
                        status="failed",
                        error="GAI_DATABASE_URL or --database-url is required when --fcr-id is set",
                    )
                ],
            )
        clean_url = db_url.replace("postgresql+psycopg://", "postgresql://")
        try:
            with psycopg.connect(clean_url) as conn:
                existing_row = conn.execute(
                    "SELECT count(*) FROM gai.change_items "
                    "WHERE fcr_id = %s AND source_ref->>'file_sha256' = %s",
                    (fcr_id, parsed.file_sha256),
                ).fetchone()
                existing_before = int(existing_row[0]) if existing_row else 0
                role_row = conn.execute("SELECT current_user").fetchone()
                if role_row and str(role_row[0]) == "gai_worker":
                    db_fn_used = "worker_import_change_items"
                    inserted = insert_change_items_as_worker(conn, fcr_id, parsed)
                else:
                    db_fn_used = "api_add_change_items"
                    inserted = insert_change_items_via_api(conn, fcr_id, parsed, actor=actor)
                conn.commit()
        except psycopg.Error as exc:
            err_line = redact_text(str(exc).splitlines()[0] if str(exc) else type(exc).__name__)
            return RunResult(
                collector=NAME,
                started_at=started,
                finished_at=now(),
                results=[
                    DeviceResult(
                        device=target_path.name,
                        status="failed",
                        error=f"Database error while importing change items: {err_line}",
                    )
                ],
            )

    if args.output and not args.dry_run:
        write_json(Path(args.output), _build_output_payload(parsed, inserted))

    results: list[DeviceResult] = []
    if parsed.valid_count > 0:
        valid_changes = [
            f"row {r.row_no}: {r.kind} on {r.params.get('device', {}).get('hostname', '?')}"
            for r in parsed.rows
            if r.status == "unconfirmed"
        ]
        if inserted is not None:
            if existing_before > 0:
                valid_changes.append(
                    f"0 new item(s) added; {len(inserted)} item(s) already present "
                    f"in FCR {fcr_id} via {db_fn_used}"
                )
            else:
                valid_changes.append(
                    f"inserted {len(inserted)} item(s) into FCR {fcr_id} via {db_fn_used}"
                )
        if args.output and not args.dry_run:
            valid_changes.append(f"saved {args.output}")
        results.append(DeviceResult(device=f"{target_path.name}:valid", status="ok", changes=valid_changes))

    bad_rows = [r for r in parsed.rows if r.status != "unconfirmed"]
    if bad_rows:
        bad_changes = [f"row {r.row_no} ({r.status}): {r.error}" for r in bad_rows]
        results.append(
            DeviceResult(
                device=f"{target_path.name}:unparsed",
                status="failed",
                changes=bad_changes,
                error=f"{len(bad_rows)} row(s) not understood or failed validation",
            )
        )

    if not results:
        results.append(
            DeviceResult(
                device=target_path.name,
                status="failed",
                error="No change-table rows found",
            )
        )

    return RunResult(collector=NAME, started_at=started, finished_at=now(), results=results)


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument(
        "--input",
        required=True,
        help="Path to the .xlsx/.docx change table (or a JSON/YAML descriptor pointing to one)",
    )
    parser.add_argument(
        "--output",
        help="Optional path to write the parsed change-items JSON payload",
    )
    parser.add_argument(
        "--fcr-id",
        type=int,
        default=None,
        help=(
            "Optional FCR id to populate via gai.api_add_change_items or "
            "gai.worker_import_change_items (skipped under --dry-run)"
        ),
    )
    parser.add_argument(
        "--actor",
        default="import",
        help="Actor name recorded in the audit log when --fcr-id is used (default: import)",
    )
    parser.add_argument(
        "--database-url",
        default=None,
        help="Optional PostgreSQL connection URL (overrides GAI_DATABASE_URL)",
    )
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
