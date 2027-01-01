"""Unit tests for Excel .xlsx and Word .docx upload safety checks (WP-22 T5)."""
from __future__ import annotations

import io
import zipfile

import openpyxl
import pytest

from gai.fcr.upload_check import (
    MAX_XLSX_BYTES,
    UploadValidationError,
    validate_xlsx_bytes,
)


def _make_xlsx_bytes(
    *,
    sheets: list[tuple[str, list[list[object]]]] | None = None,
    extra_members: dict[str, bytes] | None = None,
    replace_members: dict[str, bytes] | None = None,
) -> bytes:
    wb = openpyxl.Workbook()
    sheet_defs = sheets or [
        (
            "Change Items",
            [
                ["Switch", "Action", "Interface", "VLAN"],
                ["sw-acc-01", "trunk_vlan_add", "Gi1/0/48", "120"],
            ],
        )
    ]
    first = wb.active
    assert first is not None
    first.title = sheet_defs[0][0]
    for row in sheet_defs[0][1]:
        first.append(list(row))
    for name, rows in sheet_defs[1:]:
        ws = wb.create_sheet(title=name)
        for row in rows:
            ws.append(list(row))

    buf = io.BytesIO()
    wb.save(buf)
    if not extra_members and not replace_members:
        return buf.getvalue()

    out = io.BytesIO()
    repl = replace_members or {}
    with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            data = repl.get(item.filename, zin.read(item.filename))
            zout.writestr(item, data)
        for name, data in (extra_members or {}).items():
            zout.writestr(name, data)
    return out.getvalue()


def test_validate_xlsx_accepts_clean_workbook() -> None:
    validate_xlsx_bytes(_make_xlsx_bytes(), "clean-change-table.xlsx")


@pytest.mark.parametrize(
    ("filename", "expected_msg"),
    [
        ("macro.xlsm", ".xlsx"),
        ("legacy.xls", ".xlsx"),
        ("binary.xlsb", ".xlsx"),
        ("table.csv", ".xlsx"),
        ("doc.docx", ".xlsx"),
    ],
)
def test_validate_xlsx_refuses_disallowed_extensions(filename: str, expected_msg: str) -> None:
    with pytest.raises(UploadValidationError, match=expected_msg):
        validate_xlsx_bytes(_make_xlsx_bytes(), filename)


def test_validate_xlsx_refuses_empty_oversize_ole_and_executable() -> None:
    with pytest.raises(UploadValidationError, match="empty"):
        validate_xlsx_bytes(b"", "empty.xlsx")

    oversized = b"PK\x03\x04" + b"\x00" * MAX_XLSX_BYTES
    with pytest.raises(UploadValidationError, match="10 MB"):
        validate_xlsx_bytes(oversized, "huge.xlsx")

    ole_bytes = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64
    with pytest.raises(UploadValidationError, match=r"OLE2|legacy|not a valid"):
        validate_xlsx_bytes(ole_bytes, "legacy.xlsx")

    exe_bytes = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 64
    with pytest.raises(UploadValidationError, match="executable"):
        validate_xlsx_bytes(exe_bytes, "renamed.xlsx")


def test_validate_xlsx_refuses_macros_embedded_objects_and_external_links() -> None:
    with pytest.raises(UploadValidationError, match="macro"):
        validate_xlsx_bytes(
            _make_xlsx_bytes(extra_members={"xl/vbaProject.bin": b"FAKEVBA"}),
            "vba.xlsx",
        )

    with pytest.raises(UploadValidationError, match=r"embedded|control"):
        validate_xlsx_bytes(
            _make_xlsx_bytes(extra_members={"xl/embeddings/oleObject1.bin": b"\xd0\xcf\x11\xe0qa"}),
            "embedded.xlsx",
        )

    with pytest.raises(UploadValidationError, match=r"embedded|control"):
        validate_xlsx_bytes(
            _make_xlsx_bytes(extra_members={"xl/activeX/activeX1.xml": b"<ocx/>"}),
            "activex.xlsx",
        )

    with pytest.raises(UploadValidationError, match="external"):
        validate_xlsx_bytes(
            _make_xlsx_bytes(
                extra_members={
                    "xl/externalLinks/externalLink1.xml": (
                        b'<?xml version="1.0" encoding="UTF-8"?><externalLink/>'
                    )
                }
            ),
            "extpart.xlsx",
        )

    ext_rels = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId99" '
        b'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
        b'Target="https://evil.example.com/leak" TargetMode="External"/>'
        b"</Relationships>"
    )
    with pytest.raises(UploadValidationError, match="external"):
        validate_xlsx_bytes(
            _make_xlsx_bytes(extra_members={"xl/worksheets/_rels/sheet1.xml.rels": ext_rels}),
            "hyperlink.xlsx",
        )

    with pytest.raises(UploadValidationError, match="external"):
        validate_xlsx_bytes(
            _make_xlsx_bytes(replace_members={"xl/_rels/workbook.xml.rels": ext_rels}),
            "wb-ext.xlsx",
        )


def test_validate_xlsx_refuses_xxe_billion_laughs_and_zip_bomb() -> None:
    xxe = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b"<Relationships/>"
    )
    with pytest.raises(UploadValidationError, match=r"entity|DOCTYPE"):
        validate_xlsx_bytes(
            _make_xlsx_bytes(replace_members={"_rels/.rels": xxe}),
            "xxe.xlsx",
        )

    laughs = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>'
        b"<workbook>&lol2;</workbook>"
    )
    with pytest.raises(UploadValidationError, match=r"entity|DOCTYPE"):
        validate_xlsx_bytes(
            _make_xlsx_bytes(replace_members={"xl/workbook.xml": laughs}),
            "laughs.xlsx",
        )

    # Zip bomb: large highly-compressible member exceeding compression ratio / 50 MB limit.
    bomb_buf = io.BytesIO()
    base = io.BytesIO(_make_xlsx_bytes())
    with zipfile.ZipFile(base, "r") as zin, zipfile.ZipFile(
        bomb_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.writestr("xl/junk.xml", b"A" * (51 * 1024 * 1024))
    with pytest.raises(UploadValidationError, match=r"uncompressed|ratio|bomb|safety"):
        validate_xlsx_bytes(bomb_buf.getvalue(), "bomb.xlsx")


def test_validate_xlsx_refuses_sheet_limit_row_limit_and_uncached_formula() -> None:
    many_sheets = [(f"Sheet{i}", [["Switch", "Action"], ["sw-01", "vlan_create"]]) for i in range(1, 22)]
    with pytest.raises(UploadValidationError, match=r"20 sheets|sheets"):
        validate_xlsx_bytes(_make_xlsx_bytes(sheets=many_sheets), "21-sheets.xlsx")

    many_rows = [["Switch", "Action", "VLAN"]] + [
        ["sw-01", "vlan_create", str(100 + (i % 900))] for i in range(2001)
    ]
    with pytest.raises(UploadValidationError, match=r"2,000|2000|rows"):
        validate_xlsx_bytes(_make_xlsx_bytes(sheets=[("Items", many_rows)]), "2001-rows.xlsx")

    formula_rows = [["Switch", "Action", "VLAN"], ["sw-01", "vlan_create", "=100+20"]]
    with pytest.raises(UploadValidationError, match="formula"):
        validate_xlsx_bytes(_make_xlsx_bytes(sheets=[("Items", formula_rows)]), "formula.xlsx")
