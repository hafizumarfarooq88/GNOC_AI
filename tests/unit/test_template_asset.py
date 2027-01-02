"""Tests for the Excel template asset, scripts CLI, and worker allowlist (WP-22 T5)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from gai.fcr.upload_check import validate_xlsx_bytes
from gai.netchange.items import CHANGE_ITEM_KINDS
from gai.netchange.tables import read_change_table_bytes
from gai.netchange.template import (
    TEMPLATE_ASSET_PATH,
    generate_change_table_template,
    read_template_summary,
)
from gai.worker.allowlist import ALLOWED_SCRIPTS, ScriptValidationError, validate_script_call

ROOT = Path(__file__).resolve().parents[2]
DOCS_EXAMPLE_TEMPLATE = ROOT / "docs" / "examples" / "change-table-template.xlsx"
IMPORT_SCRIPT = ROOT / "scripts" / "fcr-change-items-import.py"
EXPORT_SCRIPT = ROOT / "scripts" / "fcr-change-table-template-export.py"


def test_committed_templates_match_generated_content() -> None:
    """AC (7): committed package asset & docs/examples template match freshly generated content."""
    assert TEMPLATE_ASSET_PATH.is_file(), f"Missing {TEMPLATE_ASSET_PATH}"
    assert DOCS_EXAMPLE_TEMPLATE.is_file(), f"Missing {DOCS_EXAMPLE_TEMPLATE}"

    fresh_bytes = generate_change_table_template()
    validate_xlsx_bytes(fresh_bytes, "fresh.xlsx")

    asset_bytes = TEMPLATE_ASSET_PATH.read_bytes()
    docs_bytes = DOCS_EXAMPLE_TEMPLATE.read_bytes()
    validate_xlsx_bytes(asset_bytes, TEMPLATE_ASSET_PATH.name)
    validate_xlsx_bytes(docs_bytes, DOCS_EXAMPLE_TEMPLATE.name)

    fresh_summary = read_template_summary(fresh_bytes)
    assert read_template_summary(asset_bytes) == fresh_summary
    assert read_template_summary(docs_bytes) == fresh_summary

    # Data validation lists reflect all 7 ChangeItemKind values.
    validations_joined = " ".join(fresh_summary["validations"])
    for kind in CHANGE_ITEM_KINDS:
        assert kind in validations_joined


def test_template_reimports_unchanged_to_exact_example_rows() -> None:
    """AC (3): re-importing the committed template unchanged gives exactly the example rows."""
    parsed = read_change_table_bytes(TEMPLATE_ASSET_PATH.read_bytes(), TEMPLATE_ASSET_PATH.name)
    assert parsed.error_count == 0
    assert parsed.not_understood_count == 0
    assert parsed.valid_count == len(parsed.rows) >= len(CHANGE_ITEM_KINDS)

    kinds = {row.kind for row in parsed.rows}
    assert kinds == set(CHANGE_ITEM_KINDS)
    assert all(row.status == "unconfirmed" for row in parsed.rows)
    assert all(row.item is not None for row in parsed.rows)


def test_scripts_support_dry_run_json_input_output_and_exit_codes(tmp_path: Path) -> None:
    """AC (6): both scripts support --dry-run, --json, --input, --output and exit codes 0/1/2."""
    # Template export script: dry-run & real output.
    out_xlsx = tmp_path / "exported.xlsx"
    r_dry = subprocess.run(
        [
            sys.executable,
            str(EXPORT_SCRIPT),
            "--output",
            str(out_xlsx),
            "--dry-run",
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r_dry.returncode == 0
    assert not out_xlsx.exists()
    assert json.loads(r_dry.stdout)["results"][0]["status"] == "ok"

    # Template export with custom --input JSON rows.
    custom_in = tmp_path / "custom.json"
    custom_in.write_text(
        json.dumps(
            [
                {
                    "device": "sw-acc-02",
                    "action": "vlan_create",
                    "vlans": "150",
                    "vlan_name": "DB_NET",
                    "description": "  =1+1",
                }
            ]
        ),
        encoding="utf-8",
    )
    r_exp = subprocess.run(
        [
            sys.executable,
            str(EXPORT_SCRIPT),
            "--input",
            str(custom_in),
            "--output",
            str(out_xlsx),
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r_exp.returncode == 0
    assert out_xlsx.is_file()
    summary = read_template_summary(out_xlsx.read_bytes())
    assert any("'  =1+1" in str(cell) for row in summary["rows"] for cell in row)

    # Import script: exit 0 on clean template, exit 1 on missing file, exit 2 on partial rows.
    imp_out = tmp_path / "imported.json"
    r_imp_ok = subprocess.run(
        [
            sys.executable,
            str(IMPORT_SCRIPT),
            "--input",
            str(TEMPLATE_ASSET_PATH),
            "--output",
            str(imp_out),
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r_imp_ok.returncode == 0
    assert imp_out.is_file()
    imp_doc = json.loads(imp_out.read_text(encoding="utf-8"))
    assert len(imp_doc["api_items"]) >= len(CHANGE_ITEM_KINDS)

    r_imp_fail = subprocess.run(
        [
            sys.executable,
            str(IMPORT_SCRIPT),
            "--input",
            str(tmp_path / "missing.xlsx"),
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r_imp_fail.returncode == 1

    # Partial failure -> exit code 2.
    import openpyxl

    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.append(["Switch", "Action", "Interface", "VLAN"])
    ws.append(["sw-acc-01", "trunk_vlan_add", "Gi1/0/48", "120"])
    ws.append(["sw-acc-01", "do something vague", "Gi1/0/49", "120"])
    partial_xlsx = tmp_path / "partial.xlsx"
    wb.save(partial_xlsx)

    r_imp_partial = subprocess.run(
        [
            sys.executable,
            str(IMPORT_SCRIPT),
            "--input",
            str(partial_xlsx),
            "--dry-run",
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r_imp_partial.returncode == 2
    partial_doc = json.loads(r_imp_partial.stdout)
    assert {r["status"] for r in partial_doc["results"]} == {"ok", "failed"}


def test_worker_allowlist_accepts_import_script_and_rejects_unknown_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """AC (8): worker allowlist accepts fcr-change-items-import.py and refuses unknown flags."""
    monkeypatch.setenv("GAI_WORKER_ALLOWED_ROOTS", str(tmp_path))
    sample = tmp_path / "req.xlsx"
    sample.write_bytes(TEMPLATE_ASSET_PATH.read_bytes())

    assert "fcr-change-items-import.py" in ALLOWED_SCRIPTS
    spec, path, clean_args = validate_script_call(
        "fcr-change-items-import.py",
        ["--input", str(sample), "--dry-run", "--json"],
    )
    assert spec.filename == "fcr-change-items-import.py"
    assert path.is_file()
    assert clean_args == ["--input", str(sample), "--dry-run"]

    with pytest.raises(ScriptValidationError) as exc_info:
        validate_script_call(
            "fcr-change-items-import.py",
            ["--input", str(sample), "--unknown-flag", "1"],
        )
    assert exc_info.value.error_type == "ScriptArgumentError"

    with pytest.raises(ScriptValidationError) as exc_db:
        validate_script_call(
            "fcr-change-items-import.py",
            ["--input", str(sample), "--database-url", "postgresql://x"],
        )
    assert exc_db.value.error_type == "ScriptArgumentError"
