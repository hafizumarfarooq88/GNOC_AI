"""Unit tests for Excel .xlsx and Word .docx upload safety checks (WP-22 T5)."""
from __future__ import annotations

import io
import zipfile

import openpyxl
import pytest

from gai.fcr.upload_check import (
    MAX_XLSX_BYTES,
    UploadValidationError,
    validate_docx_bytes,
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


def test_validate_xlsx_accepts_2000_data_rows_and_refuses_2001() -> None:
    """AUDIT-T5-7: header + 2,000 data rows accepted; header + 2,001 data rows refused."""
    rows_2000 = [["Switch", "Action", "VLAN"]] + [
        ["sw-01", "vlan_create", str(100 + (i % 900))] for i in range(2000)
    ]
    validate_xlsx_bytes(_make_xlsx_bytes(sheets=[("Items", rows_2000)]), "2000-rows.xlsx")

    rows_2001 = [*rows_2000, ["sw-01", "vlan_create", "199"]]
    with pytest.raises(UploadValidationError, match=r"2,000|2000|rows"):
        validate_xlsx_bytes(_make_xlsx_bytes(sheets=[("Items", rows_2001)]), "2001-rows.xlsx")


@pytest.mark.parametrize(
    "rel_type",
    [
        "http://schemas.microsoft.com/office/2006/relationships/vbaProject",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/control",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/package",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/aFChunk",
    ],
)
def test_validate_refuses_dangerous_relationship_types_and_ole_magic(rel_type: str) -> None:
    """AUDIT-T5-16: dangerous relationship types and OLE magic under media/ are refused."""
    bad_rels = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" Type="' + rel_type.encode() + b'" Target="custom.bin"/>'
        b"</Relationships>"
    )
    with pytest.raises(UploadValidationError):
        validate_xlsx_bytes(
            _make_xlsx_bytes(extra_members={"xl/worksheets/_rels/sheet1.xml.rels": bad_rels}),
            "bad-rel-type.xlsx",
        )

    with pytest.raises(UploadValidationError, match="OLE"):
        validate_xlsx_bytes(
            _make_xlsx_bytes(extra_members={"xl/media/hidden.bin": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1payload"}),
            "ole-media.xlsx",
        )


def test_validate_docx_refuses_bad_xml_utf16_dtd_and_afchunk() -> None:
    """AUDIT-T5-2/3/9/16: .docx checks every XML part for malformed XML, DTDs, and aFChunk."""
    from docx import Document

    doc = Document()
    doc.add_paragraph("hello")
    buf = io.BytesIO()
    doc.save(buf)

    def _patch_docx(repl: dict[str, bytes] | None = None, extra: dict[str, bytes] | None = None) -> bytes:
        out = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zin, zipfile.ZipFile(out, "w") as zout:
            for item in zin.infolist():
                zout.writestr(item.filename, (repl or {}).get(item.filename, zin.read(item.filename)))
            for k, v in (extra or {}).items():
                zout.writestr(k, v)
        return out.getvalue()

    with pytest.raises(UploadValidationError, match="invalid XML"):
        validate_docx_bytes(_patch_docx(repl={"word/styles.xml": b"<w:styles><oops></w:styles>"}), "bad.docx")

    utf16_dtd = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE r [<!ENTITY a "x">]><Properties/>'.encode("utf-16")
    with pytest.raises(UploadValidationError, match="entity"):
        validate_docx_bytes(_patch_docx(repl={"docProps/core.xml": utf16_dtd}), "utf16.docx")

    afchunk_rels = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId9" '
        b'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/aFChunk" '
        b'Target="afchunk.mht"/>'
        b"</Relationships>"
    )
    with pytest.raises(UploadValidationError):
        validate_docx_bytes(
            _patch_docx(
                repl={"word/_rels/document.xml.rels": afchunk_rels},
                extra={"word/afchunk.mht": b"MIME-Version: 1.0"},
            ),
            "afchunk.docx",
        )


def test_validate_docx_allows_safe_fields_and_refuses_unsafe_fields() -> None:
    """AUDIT-T5R-2: allowlist safe fields + safe HYPERLINK schemes, refuse unlisted/nested."""
    from docx import Document

    doc = Document()
    doc.add_paragraph("hello")
    buf = io.BytesIO()
    doc.save(buf)

    def _with_body(body_xml: bytes) -> bytes:
        out = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zin, zipfile.ZipFile(out, "w") as zout:
            for item in zin.infolist():
                raw = zin.read(item.filename)
                if item.filename == "word/document.xml":
                    raw = raw.replace(b"</w:body>", body_xml + b"</w:body>", 1)
                zout.writestr(item.filename, raw)
        return out.getvalue()

    def _complex(instr: bytes) -> bytes:
        return (
            b'<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>'
            b'<w:r><w:instrText xml:space="preserve">' + instr + b"</w:instrText></w:r>"
            b'<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
            b"<w:r><w:t>x</w:t></w:r>"
            b'<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>'
        )

    for safe in (
        b" PAGE ",
        b" NUMPAGES ",
        b" DATE ",
        b' TOC \\o "1-3" ',
        b" REF dde \\h ",
        b' HYPERLINK "https://wiki.example.net/link/fw" ',
        b' HYPERLINK "http://198.51.100.20/import" ',
        b' HYPERLINK "mailto:ops@example.com" ',
        b' HYPERLINK \\l "_Toc12345" ',
        b' HYPERLINK "#section1" ',
        b" FORMTEXT ",
        b" SEQ figure ",
        b' DOCPROPERTY "Change ID" \\* MERGEFORMAT ',
        b" FILENAME ",
        b" AUTHOR ",
        b' SYMBOL 168 \\f "Wingdings" ',
    ):
        validate_docx_bytes(_with_body(_complex(safe)), "safe.docx")

    for unsafe in (
        b' DATABASE \\d "\\\\198.51.100.7\\s\\x.mdb" ',
        b' QUOTE 68 68 69 ',
        b' SET x "1" ',
        b" =1+1 ",
        b' HYPERLINK "file:///etc/passwd" ',
        b' HYPERLINK "\\\\198.51.100.7\\share\\x.docx" ',
        b' HYPERLINK "javascript:alert(1)" ',
        b' HYPERLINK "" ',
    ):
        with pytest.raises(UploadValidationError, match="field"):
            validate_docx_bytes(_with_body(_complex(unsafe)), "unsafe.docx")


def test_validate_docx_all_existing_repo_fixtures_accepted() -> None:
    """AUDIT-T5R-2: every existing .docx fixture/template in the repo still passes."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    docx_files = sorted(
        p for d in ("tests", "docs", "gai") for p in (root / d).rglob("*.docx")
    )
    assert docx_files
    for path in docx_files:
        validate_docx_bytes(path.read_bytes(), path.name)


def test_validate_docx_xml_detected_by_content_not_extension() -> None:
    """AUDIT-T5R-10: XML parts without .xml extension are still DTD-checked."""
    from docx import Document

    doc = Document()
    doc.add_paragraph("hello")
    buf = io.BytesIO()
    doc.save(buf)

    def _with_extra(name: str, payload: bytes) -> bytes:
        out = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zin, zipfile.ZipFile(out, "w") as zout:
            for item in zin.infolist():
                zout.writestr(item.filename, zin.read(item.filename))
            zout.writestr(name, payload)
        return out.getvalue()

    dtd_payload = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "x">]><r/>'
    with pytest.raises(UploadValidationError, match="entity"):
        validate_docx_bytes(_with_extra("customXml/item9.dat", dtd_payload), "hidden-xml.docx")


def test_validate_docx_deeply_nested_5000_elements_refused_without_recursion_error() -> None:
    """AUDIT-T5R-4: ~5,000 nested elements raise UploadValidationError cleanly."""
    from docx import Document

    doc = Document()
    doc.add_paragraph("hello")
    buf = io.BytesIO()
    doc.save(buf)
    depth = 2500  # 5,000 nested elements (<w:sdt><w:sdtContent> pairs)
    deep = b"<w:p>" + b"<w:sdt><w:sdtContent>" * depth + b"</w:sdtContent></w:sdt>" * depth + b"</w:p>"

    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            raw = zin.read(item.filename)
            if item.filename == "word/document.xml":
                raw = raw.replace(b"</w:body>", deep + b"</w:body>", 1)
            zout.writestr(item.filename, raw)

    with pytest.raises(UploadValidationError):
        validate_docx_bytes(out.getvalue(), "deep-5000.docx")


def test_validate_docx_ambiguous_office_document_refused() -> None:
    """AUDIT-T5R-1: ambiguous officeDocument relationships in _rels/.rels are refused."""
    from docx import Document

    doc = Document()
    doc.add_paragraph("hello")
    buf = io.BytesIO()
    doc.save(buf)

    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            raw = zin.read(item.filename)
            if item.filename == "_rels/.rels":
                extra_rel = (
                    b'<Relationship Id="rId99" '
                    b'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
                    b'Target="word/other.xml"/></Relationships>'
                )
                raw = raw.replace(b"</Relationships>", extra_rel)
            zout.writestr(item.filename, raw)
        zout.writestr(
            "word/other.xml",
            b'<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>',
        )

    with pytest.raises(UploadValidationError, match="ambiguous"):
        validate_docx_bytes(out.getvalue(), "ambiguous.docx")


def test_validate_xlsx_refuses_case_insensitive_duplicate_sheet_names_and_ambiguous_wb() -> None:
    """AUDIT-T5R-5 & T5R-6: duplicate sheet names (case-insensitive) and decoy workbooks refused."""
    base = _make_xlsx_bytes(
        sheets=[
            ("Changes", [["Switch", "Action", "VLAN"], ["sw-01", "vlan_create", "10"]]),
            ("Other", [["Switch", "Action", "VLAN"], ["sw-02", "vlan_remove", "20"]]),
        ]
    )
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(base), "r") as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            raw = zin.read(item.filename)
            if item.filename == "xl/workbook.xml":
                raw = raw.replace(b'name="Other"', b'name="changes"')
            zout.writestr(item.filename, raw)

    with pytest.raises(UploadValidationError, match="duplicate"):
        validate_xlsx_bytes(out.getvalue(), "dup-ci.xlsx")

    # Disagreement between _rels/.rels and [Content_Types].xml is ambiguous and refused.
    single = _make_xlsx_bytes()
    out2 = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(single), "r") as zin, zipfile.ZipFile(out2, "w") as zout:
        for item in zin.infolist():
            raw = zin.read(item.filename)
            if item.filename == "_rels/.rels":
                raw = raw.replace(b'Target="xl/workbook.xml"', b'Target="xl/wb2.xml"')
            zout.writestr(item.filename, raw)
        zout.writestr("xl/wb2.xml", b'<?xml version="1.0"?><workbook/>')

    with pytest.raises(UploadValidationError, match=r"ambiguous|workbook"):
        validate_xlsx_bytes(out2.getvalue(), "ambiguous-wb.xlsx")
