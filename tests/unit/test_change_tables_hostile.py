"""Hostile input and formula-injection tests for WP-22 T5 (acceptance 4 and 5)."""
from __future__ import annotations

import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import openpyxl
import pytest

from gai.fcr.upload_check import MAX_XLSX_BYTES, UploadValidationError
from gai.netchange.tables import read_change_table_bytes
from gai.netchange.template import export_change_items_csv, sanitize_spreadsheet_cell

ROOT = Path(__file__).resolve().parents[2]
IMPORT_SCRIPT = ROOT / "scripts" / "fcr-change-items-import.py"


def _make_base_xlsx(rows: list[list[object]] | None = None, *, sheet_count: int = 1) -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.title = "Change Items"
    for row in rows or [
        ["Switch", "Action", "Interface", "VLAN"],
        ["sw-acc-01", "trunk_vlan_add", "Gi1/0/48", "120"],
    ]:
        ws.append(list(row))
    for i in range(2, sheet_count + 1):
        extra = wb.create_sheet(title=f"Sheet{i}")
        extra.append(["Switch", "Action"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _patch_zip(
    data: bytes,
    *,
    extra: dict[str, bytes] | None = None,
    replace: dict[str, bytes] | None = None,
    compress: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    out = io.BytesIO()
    repl = replace or {}
    with zipfile.ZipFile(io.BytesIO(data), "r") as zin, zipfile.ZipFile(
        out, "w", compression=compress
    ) as zout:
        for item in zin.infolist():
            zout.writestr(item.filename, repl.get(item.filename, zin.read(item.filename)))
        for name, content in (extra or {}).items():
            zout.writestr(name, content)
    return out.getvalue()


def _build_hostile_cases() -> list[tuple[str, str, bytes]]:
    base = _make_base_xlsx()
    ext_rels = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" '
        b'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
        b'Target="https://evil.example.com/exfil" TargetMode="External"/>'
        b"</Relationships>"
    )
    return [
        (
            "zip-bomb.xlsx",
            "bomb|ratio|uncompressed",
            _patch_zip(base, extra={"xl/media/pad.xml": b"0" * (52 * 1024 * 1024)}),
        ),
        (
            "xxe.xlsx",
            "entity|DOCTYPE",
            _patch_zip(
                base,
                replace={
                    "_rels/.rels": (
                        b'<?xml version="1.0" encoding="UTF-8"?>'
                        b'<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
                        b"<Relationships/>"
                    )
                },
            ),
        ),
        (
            "billion-laughs.xlsx",
            "entity|DOCTYPE",
            _patch_zip(
                base,
                replace={
                    "xl/workbook.xml": (
                        b'<?xml version="1.0" encoding="UTF-8"?>'
                        b'<!DOCTYPE w [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
                        b"<workbook>&b;</workbook>"
                    )
                },
            ),
        ),
        ("macro.xlsm", r"\.xlsx", base),
        (
            "vba-renamed.xlsx",
            "macro",
            _patch_zip(base, extra={"xl/vbaProject.bin": b"FAKEVBA"}),
        ),
        (
            "external-link-wb.xlsx",
            "external",
            _patch_zip(base, replace={"xl/_rels/workbook.xml.rels": ext_rels}),
        ),
        (
            "external-hyperlink-sheet.xlsx",
            "external",
            _patch_zip(base, extra={"xl/worksheets/_rels/sheet1.xml.rels": ext_rels}),
        ),
        (
            "external-links-part.xlsx",
            "external",
            _patch_zip(
                base,
                extra={
                    "xl/externalLinks/externalLink1.xml": (
                        b'<?xml version="1.0" encoding="UTF-8"?><externalLink/>'
                    )
                },
            ),
        ),
        (
            "formula-no-cache.xlsx",
            "formula",
            _make_base_xlsx([["Switch", "Action", "VLAN"], ["sw-01", "vlan_create", "=100+20"]]),
        ),
        (
            "2001-rows.xlsx",
            "2,000|2000|rows",
            _make_base_xlsx(
                [["Switch", "Action", "VLAN"]]
                + [["sw-01", "vlan_create", str(100 + (i % 900))] for i in range(2001)]
            ),
        ),
        (
            "21-sheets.xlsx",
            "20 sheets|sheets",
            _make_base_xlsx(sheet_count=21),
        ),
        (
            "11mb.xlsx",
            "10 MB",
            b"PK\x03\x04" + b"\x00" * (MAX_XLSX_BYTES + 1024 * 1024),
        ),
    ]


_HOSTILE_CASES = _build_hostile_cases()


@pytest.mark.parametrize(
    ("filename", "msg_re", "payload"),
    _HOSTILE_CASES,
    ids=[c[0] for c in _HOSTILE_CASES],
)
def test_hostile_files_refused_with_plain_message(
    filename: str, msg_re: str, payload: bytes, tmp_path: Path
) -> None:
    """AC (4): every hostile upload is refused cleanly with a plain message and no traceback."""
    with pytest.raises(UploadValidationError, match=msg_re):
        read_change_table_bytes(payload, filename)

    bad_path = tmp_path / filename
    bad_path.write_bytes(payload)
    proc = subprocess.run(
        [sys.executable, str(IMPORT_SCRIPT), "--input", str(bad_path), "--json", "--dry-run"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 1
    assert "Traceback" not in proc.stderr
    assert "Traceback" not in proc.stdout
    doc = json.loads(proc.stdout)
    assert doc["results"][0]["status"] == "failed"
    assert doc["results"][0]["error"]


def test_cached_formula_keeps_cached_value_and_flags_not_understood() -> None:
    """Cached formulas are never evaluated; only cached value is kept and row is flagged."""
    base = _make_base_xlsx([["Switch", "Action", "VLAN"], ["sw-acc-01", "vlan_create", "120"]])
    sheet_with_cached_formula = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        b"<sheetData>"
        b'<row r="1">'
        b'<c r="A1" t="inlineStr"><is><t>Switch</t></is></c>'
        b'<c r="B1" t="inlineStr"><is><t>Action</t></is></c>'
        b'<c r="C1" t="inlineStr"><is><t>VLAN</t></is></c>'
        b'<c r="D1" t="inlineStr"><is><t>VLAN Name</t></is></c>'
        b"</row>"
        b'<row r="2">'
        b'<c r="A2" t="inlineStr"><is><t>sw-acc-01</t></is></c>'
        b'<c r="B2" t="inlineStr"><is><t>vlan_create</t></is></c>'
        b'<c r="C2"><f>100+20</f><v>120</v></c>'
        b'<c r="D2" t="inlineStr"><is><t>APP_NET</t></is></c>'
        b"</row>"
        b"</sheetData>"
        b"</worksheet>"
    )
    payload = _patch_zip(base, replace={"xl/worksheets/sheet1.xml": sheet_with_cached_formula})
    parsed = read_change_table_bytes(payload, "cached-formula.xlsx")
    assert len(parsed.rows) == 1
    row = parsed.rows[0]
    assert row.status == "not_understood"
    assert row.item is None
    assert "formula" in (row.error or "").lower()
    assert row.raw_cells.get("VLAN") == "120"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("=1+1", "'=1+1"),
        ("+cmd|'/C calc'!A0", "'+cmd|'/C calc'!A0"),
        ("-1+1", "'-1+1"),
        ("@SUM(A1:A2)", "'@SUM(A1:A2)"),
        ("\t=1+1", "'\t=1+1"),
        ("\r=1+1", "'\r=1+1"),
        ("  =1+1", "'  =1+1"),
        ("\n@SUM(A1)", "'\n@SUM(A1)"),
        (" \t\r\n+1+1", "' \t\r\n+1+1"),
        ("sw-acc-01", "sw-acc-01"),
        ("198.51.100.0/24", "198.51.100.0/24"),
    ],
)
def test_formula_injection_export_escaping(raw: str, expected: str) -> None:
    """AC (5): exported cells starting with = + - @ tab CR (even after whitespace) are escaped."""
    assert sanitize_spreadsheet_cell(raw) == expected

    csv_text = export_change_items_csv([{"device": "sw-acc-01", "description": raw}])
    if raw != expected:
        assert expected in csv_text


def test_formula_like_imported_cell_stays_raw_text_and_not_typed() -> None:
    """AC (5): imported ' =HYPERLINK(...)' and '  =1+1' in valid-looking columns stay raw text."""
    xlsx = _make_base_xlsx(
        [
            ["Switch", "Action", "Interface", "VLAN", "Description"],
            ["sw-acc-01", "trunk_vlan_add", "Gi1/0/48", "120", " =HYPERLINK(\"https://evil.example.com\")"],
            ["sw-acc-01", "trunk_vlan_add", "Gi1/0/48", "120", "  =1+1"],
            [" =HYPERLINK(\"https://evil.example.com\")", "vlan_create", "", "120", "test"],
        ]
    )
    parsed = read_change_table_bytes(xlsx, "formula-text.xlsx")
    assert len(parsed.rows) == 3
    for row in parsed.rows:
        assert row.status in ("not_understood", "error")
        assert row.item is None
        assert any("=HYPERLINK" in v or "=1+1" in v for v in row.raw_cells.values())


def test_non_finite_float_cell_refused_with_plain_error() -> None:
    """AUDIT-T5-17: Excel numeric cells evaluating to inf/nan are refused cleanly."""
    from gai.netchange.tables import TableImportError

    base = _make_base_xlsx([["Switch", "Action", "VLAN", "VLAN Name"], ["sw-acc-01", "vlan_create", "120", "APP"]])
    inf_sheet = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        b"<sheetData>"
        b'<row r="1">'
        b'<c r="A1" t="inlineStr"><is><t>Switch</t></is></c>'
        b'<c r="B1" t="inlineStr"><is><t>Action</t></is></c>'
        b'<c r="C1" t="inlineStr"><is><t>VLAN</t></is></c>'
        b'<c r="D1" t="inlineStr"><is><t>VLAN Name</t></is></c>'
        b"</row>"
        b'<row r="2">'
        b'<c r="A2" t="inlineStr"><is><t>sw-acc-01</t></is></c>'
        b'<c r="B2" t="inlineStr"><is><t>vlan_create</t></is></c>'
        b'<c r="C2"><v>120</v></c>'
        b'<c r="D2"><v>1e99999</v></c>'
        b"</row>"
        b"</sheetData>"
        b"</worksheet>"
    )
    payload = _patch_zip(base, replace={"xl/worksheets/sheet1.xml": inf_sheet})
    with pytest.raises(TableImportError, match="non-finite"):
        read_change_table_bytes(payload, "inf.xlsx")


def test_import_script_descriptor_cannot_escape_allowed_roots(tmp_path: Path) -> None:
    """AUDIT-T5-14(c): JSON/YAML descriptor cannot point file outside allowed roots."""
    outside = tmp_path / "outside"
    outside.mkdir()
    xlsx = outside / "secret.xlsx"
    xlsx.write_bytes(_make_base_xlsx())

    root = tmp_path / "allowed"
    root.mkdir()
    desc = root / "desc.json"
    desc.write_text(json.dumps({"file": str(xlsx)}), encoding="utf-8")

    env = {"GAI_WORKER_ALLOWED_ROOTS": str(root)}
    proc = subprocess.run(
        [sys.executable, str(IMPORT_SCRIPT), "--input", str(desc), "--json", "--dry-run"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env={**dict(__import__("os").environ), **env},
        timeout=30,
    )
    assert proc.returncode == 1
    assert "Traceback" not in proc.stderr
    doc = json.loads(proc.stdout)
    assert doc["results"][0]["status"] == "failed"
    assert "allowed" in doc["results"][0]["error"].lower() or "outside" in doc["results"][0]["error"].lower()


def test_import_script_bad_yaml_descriptor_gives_clean_error_no_traceback(tmp_path: Path) -> None:
    """AUDIT-T5R-11(a): malformed YAML descriptor exits 1 with a clean message and no traceback."""
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("file: [unclosed\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(IMPORT_SCRIPT), "--input", str(bad_yaml), "--json", "--dry-run"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 1
    assert "Traceback" not in proc.stderr
    assert "Traceback" not in proc.stdout
    doc = json.loads(proc.stdout)
    assert doc["results"][0]["status"] == "failed"
    assert "yaml" in doc["results"][0]["error"].lower()
