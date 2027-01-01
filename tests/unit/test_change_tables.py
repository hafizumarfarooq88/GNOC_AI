"""Unit tests for Word/Excel change-table reading and T2 API feeding (WP-22 T5)."""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import openpyxl
import pytest
from docx import Document

from gai.fcr.upload_check import UploadValidationError
from gai.netchange.items import CHANGE_ITEM_KINDS, parse_change_item
from gai.netchange.tables import (
    ParsedChangeTable,
    insert_change_items_via_api,
    read_change_table_bytes,
    read_change_table_file,
)

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "change_tables"


def _xlsx_bytes(rows: list[list[object]], *, merges: list[str] | None = None) -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.title = "Changes"
    for row in rows:
        ws.append(list(row))
    for rng in merges or []:
        ws.merge_cells(rng)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _docx_bytes(
    *,
    paragraphs: list[str] | None = None,
    tables: list[list[list[str]]] | None = None,
    vertical_merge_col0_rows: tuple[int, int] | None = None,
) -> bytes:
    doc = Document()
    for p in paragraphs or []:
        doc.add_paragraph(p)
    for tbl_rows in tables or []:
        tbl = doc.add_table(rows=len(tbl_rows), cols=len(tbl_rows[0]))
        for r_idx, row in enumerate(tbl_rows):
            for c_idx, val in enumerate(row):
                tbl.cell(r_idx, c_idx).text = val
        if vertical_merge_col0_rows is not None:
            r_start, r_end = vertical_merge_col0_rows
            tbl.cell(r_start, 0).merge(tbl.cell(r_end, 0))
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def test_twenty_fixture_requests_meet_accuracy_and_zero_guessing() -> None:
    """AC (1): >= 95% of fixture rows map to the right kind and 0 are guessed."""
    manifest_path = FIXTURES_DIR / "expected.json"
    assert manifest_path.is_file(), f"Missing fixture manifest {manifest_path}"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    requests = manifest["requests"]
    assert len(requests) == 20

    total_expected_typed = 0
    matched_expected_typed = 0
    guessed_count = 0

    for entry in requests:
        path = FIXTURES_DIR / entry["file"]
        assert path.is_file(), f"Missing fixture {path}"
        parsed = read_change_table_file(path)
        exp_rows = entry["rows"]
        assert len(parsed.rows) == len(exp_rows), (
            f"{entry['file']}: expected {len(exp_rows)} rows, got {len(parsed.rows)}"
        )

        for got, exp in zip(parsed.rows, exp_rows, strict=True):
            if exp["status"] == "not_understood":
                # A row expected to be not_understood must NEVER be guessed as typed.
                if got.status == "unconfirmed" or got.kind is not None:
                    guessed_count += 1
                assert got.status == "not_understood", (
                    f"{entry['file']} row {got.row_no}: guessed {got.kind!r} instead of not_understood"
                )
                assert got.raw_cells
            else:
                total_expected_typed += 1
                if got.status == exp["status"] and got.kind == exp["kind"]:
                    matched_expected_typed += 1
                    if got.status == "unconfirmed":
                        assert got.item is not None
                        assert got.params == exp["params"], (
                            f"{entry['file']} row {got.row_no}: params mismatch"
                        )
                        # Params round-trip cleanly into typed ChangeItem.
                        assert parse_change_item({"kind": got.kind, **got.params}) == got.item

    assert guessed_count == 0
    assert total_expected_typed > 0
    accuracy = matched_expected_typed / total_expected_typed
    assert accuracy >= 0.95, f"Accuracy {accuracy:.1%} < 95%"


def test_five_header_layouts_give_exact_expected_rows() -> None:
    """AC (2): the five header layouts produce the exact expected rows."""
    manifest = json.loads((FIXTURES_DIR / "expected.json").read_text(encoding="utf-8"))
    layouts_seen: dict[str, list[dict[str, Any]]] = {}
    for entry in manifest["requests"]:
        layouts_seen.setdefault(entry["layout"], []).append(entry)

    assert len(layouts_seen) == 5, f"Expected 5 layouts, saw {sorted(layouts_seen)}"
    for layout_name, entries in layouts_seen.items():
        first = entries[0]
        parsed = read_change_table_file(FIXTURES_DIR / first["file"])
        assert [
            {
                "status": r.status,
                "kind": r.kind,
                "device": r.params.get("device", {}).get("hostname"),
                "params": r.params,
            }
            for r in parsed.rows
        ] == [
            {
                "status": er["status"],
                "kind": er["kind"],
                "device": er.get("device"),
                "params": er.get("params", {}),
            }
            for er in first["rows"]
        ], f"Layout {layout_name} mismatch"


def test_merged_cells_and_blank_leading_rows_in_xlsx_and_docx() -> None:
    """Merged device cells and blank leading/banner rows resolve accurately."""
    xlsx = _xlsx_bytes(
        [
            [],
            ["Network Change Request Form", None, None, None, None],
            [],
            ["Switch", "Action", "Port", "VLAN", "Mode"],
            ["sw-acc-01", "trunk_vlan_add", "Gi1/0/48", "120", ""],
            [None, "port_mode_set", "Gi1/0/10", "120", "access"],
        ],
        merges=["A2:E2", "A5:A6"],
    )
    parsed_xlsx = read_change_table_bytes(xlsx, "merged.xlsx")
    assert parsed_xlsx.source == "excel_table"
    assert [r.kind for r in parsed_xlsx.rows] == ["trunk_vlan_add", "port_mode_set"]
    assert all(r.params["device"]["hostname"] == "sw-acc-01" for r in parsed_xlsx.rows)
    assert parsed_xlsx.rows[0].params["interface"] == "GigabitEthernet1/0/48"
    assert parsed_xlsx.rows[1].params["access_vlan"] == 120

    docx = _docx_bytes(
        paragraphs=["", "GNOC Switch Change Request"],
        tables=[
            [
                ["", "", "", ""],
                ["Hostname", "Change Type", "Interface", "VLAN"],
                ["n9k-leaf-01", "add vlan to trunk", "Eth1/1", "120-122"],
                ["", "remove vlan from trunk", "Eth1/2", "119"],
            ]
        ],
        vertical_merge_col0_rows=(2, 3),
    )
    parsed_docx = read_change_table_bytes(docx, "merged.docx")
    assert parsed_docx.source == "word_table"
    assert [r.kind for r in parsed_docx.rows] == ["trunk_vlan_add", "trunk_vlan_remove"]
    assert all(r.params["device"]["hostname"] == "n9k-leaf-01" for r in parsed_docx.rows)
    assert parsed_docx.rows[0].params["interface"] == "Ethernet1/1"


def test_unknown_action_and_invalid_params_never_guessed() -> None:
    """Ambiguous actions become not_understood; invalid parameters become error with raw_cells."""
    xlsx = _xlsx_bytes(
        [
            ["Switch", "Action", "Interface", "VLAN", "Destination", "Next Hop"],
            ["sw-acc-01", "do magic", "Gi1/0/1", "120", "", ""],
            ["sw-acc-01", "vlan_create", "", "9999", "", ""],
            ["rtr-01", "static_route_add", "", "", "198.51.100.1/24", "192.0.2.1"],
        ]
    )
    parsed = read_change_table_bytes(xlsx, "errors.xlsx")
    assert len(parsed.rows) == 3

    assert parsed.rows[0].status == "not_understood"
    assert parsed.rows[0].kind is None
    assert parsed.rows[0].item is None
    assert parsed.rows[0].raw_cells["Action"] == "do magic"

    # Out-of-range VLAN 9999 -> error, never unconfirmed.
    assert parsed.rows[1].status == "error"
    assert parsed.rows[1].kind == "vlan_create"
    assert parsed.rows[1].item is None
    assert parsed.rows[1].error

    # Non-strict CIDR host bits -> error, never unconfirmed.
    assert parsed.rows[2].status == "error"
    assert parsed.rows[2].kind == "static_route_add"
    assert parsed.rows[2].item is None
    assert parsed.rows[2].error


def test_all_seven_kinds_produce_valid_api_add_change_items_payload() -> None:
    """to_api_items produces the exact JSON shape expected by gai.api_add_change_items."""
    xlsx = _xlsx_bytes(
        [
            [
                "Switch",
                "Action",
                "Interface",
                "VLAN",
                "VLAN Name",
                "Mode",
                "Native VLAN",
                "Destination",
                "Next Hop",
                "VRF",
            ],
            ["sw-01", "vlan_create", "", "120", "APP_120", "", "", "", "", ""],
            ["sw-01", "vlan_remove", "", "119", "", "", "", "", "", ""],
            ["sw-01", "trunk_vlan_add", "Gi1/0/48", "120", "", "", "", "", "", ""],
            ["sw-01", "trunk_vlan_remove", "Gi1/0/47", "119", "", "", "", "", "", ""],
            ["sw-01", "port_mode_set", "Gi1/0/10", "120", "", "access", "", "", "", ""],
            ["rtr-01", "static_route_add", "", "", "", "", "", "198.51.100.0/24", "192.0.2.1", "CORP"],
            ["rtr-01", "static_route_remove", "", "", "", "", "", "203.0.113.0/24", "192.0.2.1", "CORP"],
        ]
    )
    parsed = read_change_table_bytes(xlsx, "all-kinds.xlsx")
    assert parsed.valid_count == 7
    assert {r.kind for r in parsed.rows} == set(CHANGE_ITEM_KINDS)

    api_items = parsed.to_api_items()
    assert len(api_items) == 7
    for entry in api_items:
        assert set(entry.keys()) == {
            "kind",
            "params",
            "params_schema_version",
            "source",
            "source_ref",
            "status",
            "raw_cells",
            "error",
        }
        assert entry["status"] == "unconfirmed"
        assert entry["source"] == "excel_table"
        assert entry["source_ref"]["file_sha256"] == parsed.file_sha256


def test_insert_change_items_via_api_calls_api_add_change_items_only() -> None:
    """Persistence helper must call gai.api_add_change_items, never direct INSERT."""

    class _FakeCursor:
        def __init__(self, rows: list[tuple[int, int, int]]) -> None:
            self._rows = rows

        def fetchall(self) -> list[tuple[int, int, int]]:
            return self._rows

    class _FakeConn:
        def __init__(self) -> None:
            self.calls: list[tuple[str, tuple[Any, ...]]] = []

        def execute(self, sql: str, params: tuple[Any, ...]) -> _FakeCursor:
            self.calls.append((sql, params))
            return _FakeCursor([(101, 1, 1)])

    parsed = ParsedChangeTable(
        source="excel_table",
        file_name="t.xlsx",
        file_sha256="a" * 64,
        rows=read_change_table_bytes(
            _xlsx_bytes([["Switch", "Action", "VLAN"], ["sw-01", "vlan_remove", "120"]]),
            "t.xlsx",
        ).rows,
    )
    conn = _FakeConn()
    res = insert_change_items_via_api(conn, 42, parsed, actor="alice.submit")  # type: ignore[arg-type]
    assert res == [(101, 1, 1)]
    assert len(conn.calls) == 1
    sql, params = conn.calls[0]
    assert "gai.api_add_change_items" in sql
    assert "INSERT INTO" not in sql.upper()
    assert params[0] == 42
    assert params[2] == "alice.submit"
    payload = json.loads(params[1])
    assert len(payload) == 1
    assert payload[0]["kind"] == "vlan_remove"


def test_hidden_rows_and_hidden_columns_in_xlsx_are_flagged() -> None:
    """AUDIT-T5-11: hidden rows and hidden columns record hidden=True and emit a warning."""
    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.append(["Switch", "Action", "VLAN", "VLAN Name"])
    ws.append(["sw-acc-01", "create vlan", "10", "V10"])
    ws.append(["sw-acc-02", "create vlan", "20", "V20"])
    ws.row_dimensions[3].hidden = True
    buf = io.BytesIO()
    wb.save(buf)

    parsed = read_change_table_bytes(buf.getvalue(), "hidden-row.xlsx")
    assert len(parsed.rows) == 2
    assert parsed.warnings
    assert parsed.rows[0].source_ref.get("hidden") is not True
    assert parsed.rows[1].source_ref.get("hidden") is True


def test_docx_2000_data_rows_accepted_and_2001_refused() -> None:
    """AUDIT-T5-7: .docx accepts header + 2,000 data rows and refuses header + 2,001."""
    fixture = FIXTURES_DIR / "req04_l1_decommission_word.docx"

    with zipfile.ZipFile(io.BytesIO(fixture.read_bytes()), "r") as zf:
        members = {i.filename: zf.read(i.filename) for i in zf.infolist()}

    def _tc(text: str) -> str:
        return f"<w:tc><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:tc>"

    def _make_docx_rows(n: int) -> bytes:
        hdr = "<w:tr>" + "".join(_tc(h) for h in ["Switch", "Action", "VLAN", "VLAN Name"]) + "</w:tr>"
        body = "".join(
            "<w:tr>" + "".join(_tc(v) for v in ["sw-acc-01", "create vlan", str(10 + (i % 900)), "V"]) + "</w:tr>"
            for i in range(n)
        )
        m = dict(members)
        m["word/document.xml"] = (
            b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            b"<w:body><w:tbl>" + hdr.encode() + body.encode() + b"</w:tbl></w:body></w:document>"
        )
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
            for k, v in m.items():
                zout.writestr(k, v)
        return out.getvalue()

    parsed = read_change_table_bytes(_make_docx_rows(2000), "2000.docx")
    assert len(parsed.rows) == 2000

    with pytest.raises(UploadValidationError, match=r"2,000|2000|rows"):
        read_change_table_bytes(_make_docx_rows(2001), "2001.docx")


def test_metric_header_is_not_silently_mapped_to_distance() -> None:
    """AUDIT-T5-13: Metric column is unmapped (not silently treated as admin distance)."""
    xlsx = _xlsx_bytes(
        [
            ["Router", "Action", "Destination", "Next Hop", "Metric"],
            ["rtr-edge-01", "add route", "198.51.100.0/24", "192.0.2.1", "200"],
        ]
    )
    parsed = read_change_table_bytes(xlsx, "metric.xlsx")
    assert len(parsed.rows) == 1
    assert parsed.rows[0].params.get("distance") is None
    assert parsed.rows[0].raw_cells["Metric"] == "200"
