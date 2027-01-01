#!/usr/bin/env python3
"""Generate the Excel (.xlsx) or CSV change-table template from GAI's typed item models.

Creates a clean spreadsheet template with column headers matching ``table_headers.toml``,
Excel drop-down data-validation lists generated from ``gai.netchange.items``, RFC 5737
example rows covering every change kind, and a CSV/Excel formula-injection guard on every
exported cell. No AI is used.

Changes firewalls: no (generates a local template spreadsheet or CSV file only)
Database locks: none

Before running:
- Optionally prepare a JSON or YAML file of custom rows to pass via ``--input``.

Examples:
    scripts/fcr-change-table-template-export.py --dry-run --json
    scripts/fcr-change-table-template-export.py --output output/change-table-template.xlsx --json
    scripts/fcr-change-table-template-export.py --format csv --output output/change-table-template.csv
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from gai.asa.cli import now
from gai.netchange.tables import load_custom_rows_input
from gai.netchange.template import (
    _item_to_template_dict,
    build_template_example_items,
    export_change_items_csv,
    generate_change_table_template,
)
from gai.results import DeviceResult, RunResult
from gai.script_common import build_parser, run

NAME = "fcr-change-table-template-export"


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    default_ext = ".csv" if args.format == "csv" else ".xlsx"
    out_path = Path(args.output or f"output/change-table-template{default_ext}")

    custom_rows: list[dict[str, Any]] | None = None
    partial_errors: list[str] = []
    if args.input:
        try:
            loaded = load_custom_rows_input(args.input)
        except (FileNotFoundError, ValueError, OSError) as exc:
            return RunResult(
                collector=NAME,
                started_at=started,
                finished_at=now(),
                results=[DeviceResult(device=Path(args.input).name, status="failed", error=str(exc))],
            )
        custom_rows = []
        for idx, row in enumerate(loaded, start=1):
            if not isinstance(row, dict) or not any(str(v).strip() for v in row.values() if v is not None):
                partial_errors.append(f"row {idx}: empty or invalid row entry skipped")
                continue
            custom_rows.append(row)
        if not custom_rows:
            return RunResult(
                collector=NAME,
                started_at=started,
                finished_at=now(),
                results=[
                    DeviceResult(
                        device=Path(args.input).name,
                        status="failed",
                        error="No valid rows found in input file",
                    )
                ],
            )

    rows_for_export = (
        custom_rows
        if custom_rows is not None
        else [_item_to_template_dict(it) for it in build_template_example_items()]
    )

    if args.format == "csv":
        content_len = len(export_change_items_csv(rows_for_export, None if args.dry_run else out_path))
    else:
        payload = generate_change_table_template(
            None if args.dry_run else out_path,
            extra_rows=custom_rows,
        )
        content_len = len(payload)

    action_label = "would write" if args.dry_run else "wrote"
    results = [
        DeviceResult(
            device=out_path.name,
            status="ok",
            changes=[
                f"{action_label} {out_path} ({args.format}, {len(rows_for_export)} row(s), "
                f"{content_len} bytes)"
            ],
        )
    ]
    if partial_errors:
        results.append(
            DeviceResult(
                device=f"{Path(args.input).name}:skipped",
                status="failed",
                changes=partial_errors,
                error=f"{len(partial_errors)} invalid row(s) skipped",
            )
        )
    return RunResult(collector=NAME, started_at=started, finished_at=now(), results=results)


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument(
        "--input",
        default=None,
        help="Optional JSON/YAML file of custom rows to populate in the exported template",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Destination file path (default: output/change-table-template.xlsx or .csv)",
    )
    parser.add_argument(
        "--format",
        choices=("xlsx", "csv"),
        default="xlsx",
        help="Export format: Excel .xlsx template (default) or .csv",
    )
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
