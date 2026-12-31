"""QA-H-5: Word FCRs with embedded objects, ActiveX controls or active field codes are refused."""
from __future__ import annotations

import io
import zipfile

import pytest
from docx import Document

from gai.fcr.upload_check import UploadValidationError, validate_docx_bytes


def _docx(extra: dict[str, bytes] | None = None, document_xml_edit=None) -> bytes:  # type: ignore[no-untyped-def]
    doc = Document()
    doc.add_paragraph("FCR Number: FCR-8100")
    table = doc.add_table(rows=2, cols=2)
    table.cell(0, 0).text = "Source IP"
    table.cell(0, 1).text = "Destination IP"
    table.cell(1, 0).text = "192.0.2.10"
    table.cell(1, 1).text = "198.51.100.20"
    buf = io.BytesIO()
    doc.save(buf)
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(buf.getvalue())) as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "word/document.xml" and document_xml_edit:
                data = document_xml_edit(data)
            zout.writestr(item, data)
        for name, data in (extra or {}).items():
            zout.writestr(name, data)
    return out.getvalue()


def _with_field(*runs: str):  # type: ignore[no-untyped-def]
    instr = "".join(f'<w:r><w:instrText xml:space="preserve">{r}</w:instrText></w:r>' for r in runs)
    para = f"<w:p>{instr}</w:p>".encode()
    return lambda xml: xml.replace(b"</w:body>", para + b"</w:body>", 1)


def test_plain_docx_is_accepted() -> None:
    validate_docx_bytes(_docx(), "fcr.docx")


@pytest.mark.parametrize(
    "member",
    ["word/embeddings/oleObject1.bin", "word/activeX/activeX1.bin", "word/activeX/activeX1.xml",
     "word/embeddings/Microsoft_Excel_Worksheet.xlsx"],
)
def test_embedded_objects_and_controls_are_refused(member: str) -> None:
    with pytest.raises(UploadValidationError, match="embedded object or control"):
        validate_docx_bytes(_docx({member: b"\xd0\xcf\x11\xe0qa"}), "fcr.docx")


@pytest.mark.parametrize(
    "runs",
    [(' INCLUDETEXT "\\\\\\\\server\\\\share\\\\x.docx" ',), (" DDEAUTO cmd /c calc ",),
     (" INCLU", "DETEXT x.docx "), (' INCLUDEPICTURE "http://198.51.100.9/p.png" ',),
     (" LINK Excel.Sheet.12 x.xlsx ",)],
)
def test_active_field_codes_are_refused(runs: tuple[str, ...]) -> None:
    with pytest.raises(UploadValidationError, match="field that opens another file"):
        validate_docx_bytes(_docx(document_xml_edit=_with_field(*runs)), "fcr.docx")


@pytest.mark.parametrize("runs", [(" PAGE ",), (' HYPERLINK "https://example.com" ',), (" TOC \\o ",)])
def test_ordinary_field_codes_are_accepted(runs: tuple[str, ...]) -> None:
    validate_docx_bytes(_docx(document_xml_edit=_with_field(*runs)), "fcr.docx")
