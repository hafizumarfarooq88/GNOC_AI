"""QA audit tests for WP-22 T5 (PR #103): upload safety and the Word/Excel change-table reader.

Every test here reproduces an open finding in docs/qa/audits/WP-22-T05.md and is marked
``xfail(strict=True)``: it must start passing (and the marker be removed) in the PR that fixes it.
All hostile files are built in memory; addresses are RFC 5737.
"""
from __future__ import annotations

import io
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import openpyxl
import pytest

from gai.fcr.upload_check import UploadValidationError, validate_docx_bytes
from gai.netchange.tables import TableImportError, read_change_table_bytes
from gai.worker.allowlist import ALLOWED_SCRIPTS

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "change_tables"
DOCX_FIXTURE = FIXTURES / "req04_l1_decommission_word.docx"
HEADERS = ["Switch", "Action", "Port", "VLAN", "VLAN Name", "Mode"]
GOOD = ["sw-acc-01", "create vlan", "", "10", "V10", ""]
PLAIN = (UploadValidationError, TableImportError)


def _xlsx(rows: list[list[object]], headers: list[str] = HEADERS) -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.append(headers)
    for row in rows:
        ws.append(row)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _members(data: bytes) -> dict[str, bytes]:
    zf = zipfile.ZipFile(io.BytesIO(data))
    return {info.filename: zf.read(info) for info in zf.infolist()}


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, payload in members.items():
            zf.writestr(name, payload)
    return buf.getvalue()


def _patch(data: bytes, name: str, fn) -> bytes:  # type: ignore[no-untyped-def]
    members = _members(data)
    members[name] = fn(members[name])
    return _zip(members)


def _strip_decl(xml: bytes) -> bytes:
    return re.sub(rb"^<\?xml[^>]*\?>", b"", xml)


# --------------------------------------------------------------------------- AUDIT-T5-1 (S2)
@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-1: two headers mapping to one role (Hostname + Switch) silently use the first column",
)
def test_audit_t5_1_header_alias_collision_never_maps_silently() -> None:
    data = _xlsx(
        [["sw-old-01", "sw-new-01", "create vlan", "10", "V10"]],
        headers=["Hostname", "Switch", "Action", "VLAN", "VLAN Name"],
    )
    try:
        parsed = read_change_table_bytes(data, "dup.xlsx")
    except PLAIN:
        return
    assert parsed.warnings or all(r.status != "unconfirmed" for r in parsed.rows), [
        (r.status, r.params.get("device")) for r in parsed.rows
    ]


@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-1: 'Metric' and 'Distance' both map to distance; the first column wins silently",
)
def test_audit_t5_1_distance_metric_collision_never_maps_silently() -> None:
    data = _xlsx(
        [["rtr-edge-01", "add route", "198.51.100.0/24", "192.0.2.1", "200", "5"]],
        headers=["Router", "Action", "Destination", "Next Hop", "Metric", "Distance"],
    )
    try:
        parsed = read_change_table_bytes(data, "dup.xlsx")
    except PLAIN:
        return
    assert parsed.warnings or all(r.status != "unconfirmed" for r in parsed.rows)


# --------------------------------------------------------------------------- AUDIT-T5-2 (S2)
_BILLION = (
    b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
    b'<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>'
)


@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-2: .docx DOCTYPE/ENTITY (XXE, billion laughs) is only refused in .rels parts",
)
@pytest.mark.parametrize(
    "part",
    ["word/document.xml", "word/styles.xml", "[Content_Types].xml", "docProps/core.xml", "word/settings.xml"],
)
def test_audit_t5_2_docx_entity_declarations_refused_in_every_part(part: str) -> None:
    data = _patch(DOCX_FIXTURE.read_bytes(), part, lambda x: _BILLION + _strip_decl(x))
    with pytest.raises(UploadValidationError, match="entity"):
        read_change_table_bytes(data, "hostile.docx")


# --------------------------------------------------------------------------- AUDIT-T5-3 (S2)
def _bad_styles_docx() -> bytes:
    return _patch(
        DOCX_FIXTURE.read_bytes(),
        "word/styles.xml",
        lambda _x: b'<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b"<oops></w:styles>",
    )


def _sst_out_of_range_xlsx() -> bytes:
    return _patch(
        _xlsx([GOOD]),
        "xl/worksheets/sheet1.xml",
        lambda x: re.sub(rb'<c r="E2"[^>]*>.*?</c>', b'<c r="E2" t="s"><v>999</v></c>', x, flags=re.S),
    )


def _column_only_merge_xlsx() -> bytes:
    return _patch(
        _xlsx([GOOD]),
        "xl/worksheets/sheet1.xml",
        lambda x: x.replace(b"</sheetData>", b'</sheetData><mergeCells><mergeCell ref="A:A"/></mergeCells>'),
    )


@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-3: malformed parts raise XMLSyntaxError/IndexError/TypeError instead of a plain refusal",
)
@pytest.mark.parametrize(
    ("name", "builder"),
    [
        ("bad-styles.docx", _bad_styles_docx),
        ("sst-oob.xlsx", _sst_out_of_range_xlsx),
        ("merge-a-a.xlsx", _column_only_merge_xlsx),
    ],
)
def test_audit_t5_3_malformed_files_refused_with_plain_error(name: str, builder) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(PLAIN):
        read_change_table_bytes(builder(), name)


@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-3: the import script prints a Python traceback for a malformed .docx",
)
def test_audit_t5_3_import_script_prints_no_traceback(tmp_path: Path) -> None:
    bad = tmp_path / "bad-styles.docx"
    bad.write_bytes(_bad_styles_docx())
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "fcr-change-items-import.py"), "--input", str(bad), "--dry-run"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert "Traceback" not in proc.stderr, proc.stderr[-400:]


# --------------------------------------------------------------------------- AUDIT-T5-4 (S2)
@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-4: read-only openpyxl trusts <dimension>; a row past a stale dimension is dropped silently",
)
def test_audit_t5_4_stale_dimension_does_not_drop_rows() -> None:
    rows = [GOOD, ["sw-core-01", "remove vlan", "", "30", "", ""]]
    data = _patch(
        _xlsx(rows),
        "xl/worksheets/sheet1.xml",
        lambda x: re.sub(rb'<dimension ref="[^"]+"/>', b'<dimension ref="A1:F2"/>', x),
    )
    try:
        parsed = read_change_table_bytes(data, "stale-dimension.xlsx")
    except PLAIN:
        return
    assert len(parsed.rows) == 2, [(r.kind, r.params.get("vlan_id")) for r in parsed.rows]


# --------------------------------------------------------------------------- AUDIT-T5-5 (S2)
@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-5: import appends rows on every run; retry_safe=True lets a worker retry duplicate them",
)
def test_audit_t5_5_import_is_not_blindly_retried() -> None:
    # Either mark the script not retry-safe, or make --fcr-id import idempotent (for example keyed on
    # file_sha256 + source_ref) and replace this test with a DB test that imports twice.
    assert ALLOWED_SCRIPTS["fcr-change-items-import.py"].retry_safe is False


# --------------------------------------------------------------------------- AUDIT-T5-6 (S2)
def _field_docx(instr_xml: bytes, *, add_prefix: bool = False) -> bytes:
    def fn(x: bytes) -> bytes:
        if add_prefix:
            x = x.replace(
                b"<w:document ",
                b'<w:document xmlns:q="http://schemas.openxmlformats.org/wordprocessingml/2006/main" ',
                1,
            )
        return x.replace(b"</w:body>", instr_xml + b"</w:body>")

    return _patch(DOCX_FIXTURE.read_bytes(), "word/document.xml", fn)


def _run_field(body: bytes) -> bytes:
    return (
        b'<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r>' + body
        + b'</w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>'
    )


@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-6: field-code check is a byte regex; char refs, other prefixes and ' quotes bypass it",
)
@pytest.mark.parametrize(
    "data_factory",
    [
        lambda: _field_docx(_run_field(b'<w:instrText> &#73;NCLUDETEXT "\\\\198.51.100.7\\s\\a.docx" </w:instrText>')),
        lambda: _field_docx(_run_field(b'<w:instrText> &#x44;DEAUTO cmd.exe "/k calc" </w:instrText>')),
        lambda: _field_docx(_run_field(b'<q:instrText> DDEAUTO cmd.exe "/k calc" </q:instrText>'), add_prefix=True),
        lambda: _field_docx(b"<w:p><w:fldSimple w:instr=' INCLUDETEXT x '/></w:p>"),
    ],
    ids=["charref-includetext", "charref-ddeauto", "alt-prefix-ddeauto", "fldsimple-single-quote"],
)
def test_audit_t5_6_active_field_codes_refused(data_factory) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(UploadValidationError, match="field"):
        validate_docx_bytes(data_factory(), "fields.docx")


# --------------------------------------------------------------------------- AUDIT-T5-7 (S3)
@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-7: the header row is counted as a data row; header + 2,000 data rows is refused",
)
def test_audit_t5_7_exactly_2000_data_rows_accepted() -> None:
    rows: list[list[object]] = [["sw-acc-01", "create vlan", "", str(10 + i), "V", ""] for i in range(2000)]
    parsed = read_change_table_bytes(_xlsx(rows), "2000-rows.xlsx")
    assert len(parsed.rows) == 2000


# --------------------------------------------------------------------------- AUDIT-T5-8 (S3)
@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-8: .docx uses a 100 MB declared-size cap and no ratio check (spec: 50 MB, ratio 100)",
)
def test_audit_t5_8_docx_zip_ratio_bomb_refused() -> None:
    members = _members(DOCX_FIXTURE.read_bytes())
    members["customXml/item9.xml"] = b"<a>" + b" " * (60 * 1024 * 1024) + b"</a>"
    with pytest.raises(UploadValidationError):
        validate_docx_bytes(_zip(members), "bomb.docx")


# --------------------------------------------------------------------------- AUDIT-T5-9 (S3)
@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-9: a UTF-16 encoded <!DOCTYPE> passes the byte check in validate_xlsx_bytes",
)
@pytest.mark.parametrize("part", ["docProps/core.xml", "xl/styles.xml", "[Content_Types].xml"])
def test_audit_t5_9_utf16_doctype_refused(part: str) -> None:
    from gai.fcr.upload_check import validate_xlsx_bytes

    def to_utf16(x: bytes) -> bytes:
        body = _strip_decl(x).decode()
        return ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE r [<!ENTITY a "x">]>' + body).encode("utf-16")

    data = _patch(_xlsx([GOOD]), part, to_utf16)
    with pytest.raises(UploadValidationError):
        validate_xlsx_bytes(data, "utf16.xlsx")


# --------------------------------------------------------------------------- AUDIT-T5-10 (S3)
def _cached_formula(x: bytes) -> bytes:
    return re.sub(
        rb'<c r="E2"[^>]*>.*?</c>',
        b'<c r="E2" t="str"><f>HYPERLINK("http://198.51.100.7/","V10")</f><v>V10</v></c>',
        x,
        flags=re.S,
    )


def _dot_target(data: bytes) -> bytes:
    members = _members(data)
    members["xl/worksheets/sheet1.xml"] = _cached_formula(members["xl/worksheets/sheet1.xml"])
    members["xl/_rels/workbook.xml.rels"] = members["xl/_rels/workbook.xml.rels"].replace(
        b'Target="/xl/worksheets/sheet1.xml"', b'Target="./worksheets/sheet1.xml"'
    )
    return _zip(members)


def _no_r_attr(data: bytes) -> bytes:
    return _patch(
        data,
        "xl/worksheets/sheet1.xml",
        lambda x: re.sub(rb'<c r="E2"[^>]*>.*?</c>', b'<c t="str"><f>1+1</f><v>V10</v></c>', x, flags=re.S),
    )


@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-10: cached-formula flag is bypassed by a './' sheet target or a <c> without r=",
)
@pytest.mark.parametrize("mutate", [_dot_target, _no_r_attr], ids=["dot-target", "no-r-attr"])
def test_audit_t5_10_cached_formula_row_never_typed(mutate) -> None:  # type: ignore[no-untyped-def]
    parsed = read_change_table_bytes(mutate(_xlsx([GOOD])), "formula.xlsx")
    assert all(r.status != "unconfirmed" for r in parsed.rows), [r.status for r in parsed.rows]


# --------------------------------------------------------------------------- AUDIT-T5-11 (S3)
@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-11: rows in hidden rows or veryHidden sheets are imported with no warning",
)
def test_audit_t5_11_hidden_content_is_flagged() -> None:
    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.append(HEADERS)
    ws.append(GOOD)
    hidden = wb.create_sheet("h")
    hidden.sheet_state = "veryHidden"
    hidden.append(HEADERS)
    hidden.append(["sw-core-01", "remove vlan", "", "30", "", ""])
    buf = io.BytesIO()
    wb.save(buf)
    try:
        parsed = read_change_table_bytes(buf.getvalue(), "hidden.xlsx")
    except PLAIN:
        return
    hidden_rows = [r for r in parsed.rows if r.source_ref.get("sheet") == "h"]
    assert not hidden_rows or parsed.warnings or all(r.status != "unconfirmed" for r in hidden_rows)


# --------------------------------------------------------------------------- AUDIT-T5-12 (S3)
@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-12: a change table nested in a .docx table cell is dropped with no warning",
)
def test_audit_t5_12_nested_docx_table_not_silently_dropped() -> None:
    def tc(text: bytes) -> bytes:
        return b"<w:tc><w:p><w:r><w:t>" + text + b"</w:t></w:r></w:p></w:tc>"

    inner = (
        b"<w:tbl><w:tr>" + tc(b"Switch") + tc(b"Action") + tc(b"VLAN") + b"</w:tr><w:tr>"
        + tc(b"sw-core-09") + tc(b"remove vlan") + tc(b"30") + b"</w:tr></w:tbl><w:p/>"
    )

    def fn(x: bytes) -> bytes:
        i = x.index(b"sw-acc-03")
        j = x.index(b"</w:p>", i) + len(b"</w:p>")
        return x[:j] + inner + x[j:]

    data = _patch(DOCX_FIXTURE.read_bytes(), "word/document.xml", fn)
    try:
        parsed = read_change_table_bytes(data, "nested.docx")
    except PLAIN:
        return
    seen = any("sw-core-09" in " ".join(r.raw_cells.values()) for r in parsed.rows)
    assert seen or parsed.warnings


# --------------------------------------------------------------------------- AUDIT-T5-13 (S3)
@pytest.mark.xfail(
    strict=True,
    reason="AUDIT-T5-13: a 'Tag' column in a route table maps to VLANs; the route tag is dropped silently",
)
def test_audit_t5_13_route_tag_under_tag_header_not_dropped() -> None:
    data = _xlsx(
        [["rtr-edge-01", "add route", "198.51.100.0/24", "192.0.2.1", "777"]],
        headers=["Router", "Action", "Destination", "Next Hop", "Tag"],
    )
    parsed = read_change_table_bytes(data, "route-tag.xlsx")
    row = parsed.rows[0]
    assert row.status != "unconfirmed" or row.params.get("tag") == 777
