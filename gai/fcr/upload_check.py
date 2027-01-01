"""Upload magic-byte, size, macro, external-relationship, and prefill checks (WP-11 T7).

Used by both the API upload endpoints (before persisting to disk) and CLI/tests.
Zero LLM imports; pure deterministic validation.
"""
from __future__ import annotations

import io
import re
import zipfile
from datetime import date, datetime
from pathlib import Path
from xml.etree import ElementTree as ET

from pydantic import BaseModel, ConfigDict

from gai.fcr.word import fcr_id_is_file_name, read_word_fcr

MAX_WORD_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_XLSX_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_EMAIL_BYTES = 25 * 1024 * 1024  # 25 MB
_MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # Zip-bomb guard (100 MB)
_MAX_XLSX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # Zip-bomb guard for .xlsx (50 MB)
_MAX_XLSX_COMPRESSION_RATIO = 100
MAX_XLSX_SHEETS = 20
MAX_XLSX_DATA_ROWS = 2000
MAX_XLSX_COLS = 50
MAX_CELL_LEN = 4096

_ZIP_MAGIC = b"PK\x03\x04"
_PDF_MAGIC = b"%PDF-"
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

_EXEC_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "PE/Windows executable"),
    (b"\x7fELF", "ELF executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O executable"),
    (b"\xce\xfa\xed\xfe", "Mach-O executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable"),
    (b"\xca\xfe\xba\xbe", "Mach-O fat binary"),
    (b"#!", "shell script executable"),
)

_MACRO_NAME_PARTS = (
    "vbaproject.bin",
    "vbadata.xml",
    "/macros/",
    "xl/macrosheets/",
    "xl/dialogsheets/",
)
# QA-H-5: embedded objects and controls run code or open other files when a reviewer opens the
# stored attachment. An FCR needs text and tables only.
_ACTIVE_CONTENT_PARTS = ("word/embeddings/", "word/activex/", "oleobject", "/ctrlprops/")
_XLSX_ACTIVE_CONTENT_PARTS = ("xl/embeddings/", "xl/activex/", "oleobject", "/ctrlprops/")
_XLSX_EXTERNAL_PARTS = ("xl/externallinks/",)
_FORBIDDEN_XLSX_CONTENT_TYPES = (
    "macroenabled",
    "vbaproject",
    "oleobject",
    "activex",
    "externallink",
)
# Field codes that pull in outside files or run DDE commands when the document is opened.
_ACTIVE_FIELD_RE = re.compile(rb"\b(INCLUDETEXT|INCLUDEPICTURE|DDEAUTO|DDE|LINK|IMPORT)\b", re.I)
_FIELD_XML_RE = re.compile(rb"<w:instrText[^>]*>([^<]*)</w:instrText>|w:instr=\"([^\"]*)\"")
_OWNER_LABEL_RE = re.compile(r"\b(rule\s+owner|owner|application\s+owner)\b", re.I)
_UNTIL_LABEL_RE = re.compile(
    r"\b(access\s+(needed\s+)?until|expiry|expiration|valid\s+until|end\s+date|duration)\b",
    re.I,
)
_REASON_LABEL_RE = re.compile(r"\b(business\s+(reason|justification)|justification|purpose|reason)\b", re.I)


class UploadValidationError(ValueError):
    """Raised when an uploaded file fails size, extension, magic-byte, or safety checks."""


class WordPrefill(BaseModel):
    """Fields prefilled deterministically from an uploaded Word FCR (.docx)."""

    model_config = ConfigDict(extra="forbid")

    fcr_number: str | None = None
    summary: str | None = None
    requester: str | None = None
    business_reason: str | None = None
    rule_owner: str | None = None
    access_until: str | None = None
    flow_count: int = 0


def _reject_executable_magic(data: bytes, filename: str, *, expected_kind: str = "File") -> None:
    for prefix, label in _EXEC_MAGICS:
        if data.startswith(prefix):
            raise UploadValidationError(
                f"{expected_kind} '{filename}' looks like an executable ({label}) and is refused."
            )


def _check_xml_relationships(
    raw_xml: bytes, member_name: str, *, kind_label: str = "Word .docx"
) -> None:
    if b"<!DOCTYPE" in raw_xml.upper() or b"<!ENTITY" in raw_xml.upper():
        raise UploadValidationError(
            f"{kind_label} '{member_name}' contains forbidden XML entity declarations."
        )
    try:
        root = ET.fromstring(raw_xml)  # noqa: S314 - DOCTYPE/ENTITY declarations explicitly rejected above
    except ET.ParseError as exc:
        raise UploadValidationError(f"{kind_label} contains invalid XML in '{member_name}'.") from exc
    for elem in root.iter():
        if elem.tag.endswith("Relationship") or elem.tag == "Relationship":
            mode = (elem.attrib.get("TargetMode") or "").strip().lower()
            target = (elem.attrib.get("Target") or "").strip()
            if mode == "external":
                raise UploadValidationError(
                    f"{kind_label} contains external relationship ({target or 'External'}) and is refused."
                )
            if "externallinks" in target.lower():
                raise UploadValidationError(
                    f"{kind_label} references external link ({target}) and is refused."
                )


def _check_docx_relationships(raw_xml: bytes, member_name: str) -> None:
    _check_xml_relationships(raw_xml, member_name, kind_label="Word .docx")


def _read_zip_member_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    remaining_budget: int,
    *,
    clean_name: str,
    kind_label: str,
) -> bytes:
    """Stream-read a ZIP entry up to ``remaining_budget`` bytes to defeat forged ZIP headers."""
    chunks: list[bytes] = []
    total = 0
    with zf.open(info, "r") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > remaining_budget:
                raise UploadValidationError(
                    f"{kind_label} '{clean_name}' uncompressed contents exceed safety limits."
                )
            chunks.append(chunk)
    return b"".join(chunks)


def _parse_safe_xml(raw_xml: bytes, member_name: str, *, kind_label: str) -> ET.Element:
    if b"<!DOCTYPE" in raw_xml.upper() or b"<!ENTITY" in raw_xml.upper():
        raise UploadValidationError(
            f"{kind_label} '{member_name}' contains forbidden XML entity declarations."
        )
    try:
        return ET.fromstring(raw_xml)  # noqa: S314 - DOCTYPE/ENTITY declarations explicitly rejected above
    except ET.ParseError as exc:
        raise UploadValidationError(f"{kind_label} contains invalid XML in '{member_name}'.") from exc


def _validate_xlsx_worksheet(
    raw_xml: bytes,
    member_name: str,
    *,
    clean_name: str,
) -> int:
    """Validate worksheet XML: no formulas without cached values, bounded rows/cols/cell text."""
    root = _parse_safe_xml(raw_xml, member_name, kind_label="Excel .xlsx")
    data_rows = 0
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag != "row":
            continue
        non_empty_cells = 0
        for child in elem:
            ctag = child.tag.rsplit("}", 1)[-1]
            if ctag != "c":
                continue
            f_elem = None
            v_elem = None
            is_elem = None
            for sub in child:
                stag = sub.tag.rsplit("}", 1)[-1]
                if stag == "f":
                    f_elem = sub
                elif stag == "v":
                    v_elem = sub
                elif stag == "is":
                    is_elem = sub
            if f_elem is not None:
                has_cache = v_elem is not None and v_elem.text is not None and v_elem.text != ""
                if not has_cache:
                    ref = child.attrib.get("r") or "?"
                    raise UploadValidationError(
                        f"Excel .xlsx '{clean_name}' contains a formula cell without a cached value "
                        f"({member_name}!{ref}) and is refused."
                    )
            if is_elem is not None:
                inline_text = "".join(t.text or "" for t in is_elem.iter() if t.tag.rsplit("}", 1)[-1] == "t")
                if len(inline_text) > MAX_CELL_LEN:
                    raise UploadValidationError(
                        f"Excel .xlsx '{clean_name}' cell exceeds {MAX_CELL_LEN} characters."
                    )
                if inline_text:
                    non_empty_cells += 1
            elif v_elem is not None and v_elem.text is not None:
                if len(v_elem.text) > MAX_CELL_LEN:
                    raise UploadValidationError(
                        f"Excel .xlsx '{clean_name}' cell exceeds {MAX_CELL_LEN} characters."
                    )
                if v_elem.text != "":
                    non_empty_cells += 1
            elif f_elem is not None:
                non_empty_cells += 1

        if non_empty_cells > MAX_XLSX_COLS:
            raise UploadValidationError(
                f"Excel .xlsx '{clean_name}' exceeds {MAX_XLSX_COLS} columns in a row."
            )
        if non_empty_cells > 0:
            data_rows += 1
            if data_rows > MAX_XLSX_DATA_ROWS:
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
                )
    return data_rows


def validate_xlsx_bytes(data: bytes, filename: str = "upload.xlsx") -> None:
    """Validate an uploaded .xlsx: size <= 10 MB, magic bytes, zip bomb, macros, links, limits."""
    clean_name = Path(filename).name or "upload.xlsx"
    if not clean_name.lower().endswith(".xlsx"):
        raise UploadValidationError(f"File '{clean_name}' must be an Excel .xlsx file.")
    if not data:
        raise UploadValidationError(f"Excel .xlsx '{clean_name}' is empty.")
    if len(data) > MAX_XLSX_BYTES:
        raise UploadValidationError(
            f"Excel .xlsx '{clean_name}' exceeds the 10 MB maximum upload size."
        )
    _reject_executable_magic(data, clean_name, expected_kind="Excel .xlsx")
    if data.startswith(_OLE_MAGIC):
        raise UploadValidationError(
            f"File '{clean_name}' is a legacy OLE2/.xls file, not a valid Excel .xlsx file."
        )
    if not data.startswith(_ZIP_MAGIC):
        raise UploadValidationError(
            f"File '{clean_name}' is not a valid Excel .xlsx archive (unexpected file header)."
        )

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        raise UploadValidationError(
            f"File '{clean_name}' is not a valid Excel .xlsx archive."
        ) from exc

    with zf:
        total_uncompressed = 0
        names: set[str] = set()
        for info in zf.infolist():
            norm_name = info.filename.replace("\\", "/")
            if norm_name.startswith("/") or ".." in norm_name.split("/"):
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' contains unsafe archive path ({info.filename})."
                )
            file_sz = max(0, info.file_size)
            comp_sz = max(0, info.compress_size)
            total_uncompressed += file_sz
            if total_uncompressed > _MAX_XLSX_UNCOMPRESSED_BYTES:
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' uncompressed contents exceed safety limits."
                )
            if file_sz > 65536 and (comp_sz == 0 or (file_sz / comp_sz) > _MAX_XLSX_COMPRESSION_RATIO):
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' compression ratio exceeds zip-bomb safety limits."
                )
            lower_name = norm_name.lower()
            names.add(lower_name)
            if any(part in lower_name for part in _MACRO_NAME_PARTS):
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' contains macros ({info.filename}) and is refused."
                )
            if any(part in lower_name for part in _XLSX_ACTIVE_CONTENT_PARTS):
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' contains an embedded object or control "
                    f"({info.filename}) and is refused."
                )
            if any(part in lower_name for part in _XLSX_EXTERNAL_PARTS):
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' contains an external link part "
                    f"({info.filename}) and is refused."
                )

        if "[content_types].xml" not in names or "xl/workbook.xml" not in names:
            raise UploadValidationError(
                f"File '{clean_name}' is missing required Excel .xlsx structure."
            )

        remaining_budget = _MAX_XLSX_UNCOMPRESSED_BYTES
        actual_total_read = 0
        total_data_rows = 0

        for info in zf.infolist():
            lower_name = info.filename.replace("\\", "/").lower()
            raw = _read_zip_member_bounded(
                zf,
                info,
                remaining_budget,
                clean_name=clean_name,
                kind_label="Excel .xlsx",
            )
            remaining_budget -= len(raw)
            actual_total_read += len(raw)
            comp_sz = max(0, info.compress_size)
            if len(raw) > 65536 and (comp_sz == 0 or (len(raw) / comp_sz) > _MAX_XLSX_COMPRESSION_RATIO):
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' compression ratio exceeds zip-bomb safety limits."
                )
            if (
                actual_total_read > 1024 * 1024
                and (actual_total_read / max(len(data), 1)) > _MAX_XLSX_COMPRESSION_RATIO
            ):
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' overall compression ratio exceeds safety limits."
                )

            if lower_name.endswith(".rels"):
                _check_xml_relationships(raw, info.filename, kind_label="Excel .xlsx")
            elif lower_name == "[content_types].xml":
                ct_root = _parse_safe_xml(raw, info.filename, kind_label="Excel .xlsx")
                for elem in ct_root.iter():
                    ct = (elem.attrib.get("ContentType") or "").lower()
                    if any(bad in ct for bad in _FORBIDDEN_XLSX_CONTENT_TYPES):
                        raise UploadValidationError(
                            f"Excel .xlsx '{clean_name}' declares forbidden content type ({ct})."
                        )
            elif lower_name == "xl/workbook.xml":
                wb_root = _parse_safe_xml(raw, info.filename, kind_label="Excel .xlsx")
                sheet_count = sum(
                    1 for elem in wb_root.iter() if elem.tag.rsplit("}", 1)[-1] == "sheet"
                )
                if sheet_count > MAX_XLSX_SHEETS:
                    raise UploadValidationError(
                        f"Excel .xlsx '{clean_name}' has {sheet_count} sheets (maximum {MAX_XLSX_SHEETS})."
                    )
            elif lower_name == "xl/sharedstrings.xml":
                ss_root = _parse_safe_xml(raw, info.filename, kind_label="Excel .xlsx")
                for elem in ss_root.iter():
                    if elem.tag.rsplit("}", 1)[-1] == "si":
                        txt = "".join(
                            t.text or "" for t in elem.iter() if t.tag.rsplit("}", 1)[-1] == "t"
                        )
                        if len(txt) > MAX_CELL_LEN:
                            raise UploadValidationError(
                                f"Excel .xlsx '{clean_name}' shared string exceeds {MAX_CELL_LEN} characters."
                            )
            elif lower_name.startswith("xl/worksheets/") and lower_name.endswith(".xml"):
                total_data_rows += _validate_xlsx_worksheet(
                    raw, info.filename, clean_name=clean_name
                )
                if total_data_rows > MAX_XLSX_DATA_ROWS:
                    raise UploadValidationError(
                        f"Excel .xlsx '{clean_name}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
                    )
            elif lower_name.endswith(".xml"):
                _parse_safe_xml(raw, info.filename, kind_label="Excel .xlsx")


def validate_docx_bytes(data: bytes, filename: str = "upload.docx") -> None:
    """Validate an uploaded .docx: size <= 10 MB, magic bytes, ZIP structure, no macros/external rels."""
    clean_name = Path(filename).name or "upload.docx"
    if not clean_name.lower().endswith(".docx"):
        raise UploadValidationError(f"File '{clean_name}' must be a Word .docx file.")
    if not data:
        raise UploadValidationError(f"Word .docx '{clean_name}' is empty.")
    if len(data) > MAX_WORD_BYTES:
        raise UploadValidationError(
            f"Word .docx '{clean_name}' exceeds the 10 MB maximum upload size."
        )
    _reject_executable_magic(data, clean_name, expected_kind="Word .docx")
    if not data.startswith(_ZIP_MAGIC):
        raise UploadValidationError(
            f"File '{clean_name}' is not a valid Word .docx archive (unexpected file header)."
        )

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        raise UploadValidationError(
            f"File '{clean_name}' is not a valid Word .docx archive."
        ) from exc

    with zf:
        total_uncompressed = 0
        names: set[str] = set()
        for info in zf.infolist():
            total_uncompressed += max(0, info.file_size)
            if total_uncompressed > _MAX_ZIP_UNCOMPRESSED_BYTES:
                raise UploadValidationError(
                    f"Word .docx '{clean_name}' uncompressed contents exceed safety limits."
                )
            lower_name = info.filename.replace("\\", "/").lower()
            names.add(lower_name)
            if any(part in lower_name for part in _MACRO_NAME_PARTS):
                raise UploadValidationError(
                    f"Word .docx '{clean_name}' contains macros ({info.filename}) and is refused."
                )
            if any(part in lower_name for part in _ACTIVE_CONTENT_PARTS):
                raise UploadValidationError(
                    f"Word .docx '{clean_name}' contains an embedded object or control "
                    f"({info.filename}) and is refused. Save the FCR with text and tables only."
                )

        if "[content_types].xml" not in names or "word/document.xml" not in names:
            raise UploadValidationError(
                f"File '{clean_name}' is missing required Word .docx structure."
            )

        for info in zf.infolist():
            lower_name = info.filename.replace("\\", "/").lower()
            if lower_name.endswith(".rels"):
                _check_docx_relationships(zf.read(info.filename), info.filename)
            elif lower_name.startswith("word/") and lower_name.endswith(".xml"):
                xml = zf.read(info.filename)
                parts = [m.group(1) or m.group(2) or b"" for m in _FIELD_XML_RE.finditer(xml)]
                # A field code can be split over several runs ("INCLU" + "DETEXT"): check joined too.
                if any(_ACTIVE_FIELD_RE.search(t) for t in (b" ".join(parts), b"".join(parts))):
                    raise UploadValidationError(
                        f"Word .docx '{clean_name}' contains a field that opens another file or "
                        f"runs a command ({info.filename}) and is refused."
                    )


def validate_email_bytes(data: bytes, filename: str) -> str:
    """Validate an uploaded approval email (.msg/.eml/.pdf) and return its canonical media type."""
    clean_name = Path(filename).name or "approval"
    ext = Path(clean_name).suffix.lower()
    if ext not in {".msg", ".eml", ".pdf"}:
        raise UploadValidationError(
            f"Approval email '{clean_name}' must be a .msg, .eml, or .pdf file."
        )
    if not data:
        raise UploadValidationError(f"Approval email '{clean_name}' is empty.")
    if len(data) > MAX_EMAIL_BYTES:
        raise UploadValidationError(
            f"Approval email '{clean_name}' exceeds the 25 MB maximum upload size."
        )
    _reject_executable_magic(data, clean_name, expected_kind="Word .docx")

    if ext == ".pdf":
        if not data.lstrip().startswith(_PDF_MAGIC):
            raise UploadValidationError(
                f"File '{clean_name}' is not a valid PDF document (missing %PDF- header)."
            )
        return "application/pdf"

    if ext == ".msg":
        if not data.startswith(_OLE_MAGIC):
            raise UploadValidationError(
                f"File '{clean_name}' is not a valid Outlook .msg file (missing OLE2 header)."
            )
        return "application/vnd.ms-outlook"

    # .eml (RFC 5322 text)
    if data.startswith((_ZIP_MAGIC, _PDF_MAGIC, _OLE_MAGIC)):
        raise UploadValidationError(
            f"File '{clean_name}' binary signature does not match a plain-text .eml email."
        )
    sample = data[:4096]
    if b"\x00" in sample:
        raise UploadValidationError(
            f"File '{clean_name}' contains binary NUL bytes and is not a valid .eml file."
        )
    if not re.search(rb"(?im)^(from|subject|date|to|received|mime-version):", sample):
        raise UploadValidationError(
            f"File '{clean_name}' does not look like an RFC 5322 .eml email message."
        )
    return "message/rfc822"


def _normalize_date_str(raw: str | None) -> str | None:
    if not raw:
        return None
    text = raw.strip()
    if not text or re.search(r"\b(permanent|indefinite|no\s+expiry|n/?a)\b", text, re.I):
        return None
    m = re.search(r"\b(\d{4}-\d{2}-\d{2})\b", text)
    if m:
        try:
            date.fromisoformat(m.group(1))
            return m.group(1)
        except ValueError:
            pass
    for fmt in ("%d/%m/%Y", "%m/%d/%Y", "%d-%b-%Y", "%d %b %Y", "%d %B %Y"):
        try:
            return datetime.strptime(text.splitlines()[0].strip(), fmt).date().isoformat()
        except ValueError:
            continue
    return None


def extract_word_prefill(path: Path, *, source_name: str | None = None) -> WordPrefill:
    """Import a validated Word .docx deterministically and return portal form prefill values.

    ``source_name`` is the name of the uploaded file. With no FCR number in the document the
    prefill leaves it empty for the engineer, never a file name (QA-H-4).
    """
    intent = read_word_fcr(path, source_name=source_name)

    business_reason = intent.purpose.strip() or None
    if not business_reason:
        for k, v in intent.fields.items():
            if _REASON_LABEL_RE.search(k) and v.strip():
                business_reason = v.strip()
                break

    rule_owner: str | None = None
    for k, v in intent.fields.items():
        if _OWNER_LABEL_RE.search(k) and v.strip():
            rule_owner = v.strip().splitlines()[0]
            break

    access_until: str | None = None
    for k, v in intent.fields.items():
        if _UNTIL_LABEL_RE.search(k) and v.strip():
            access_until = _normalize_date_str(v)
            if access_until:
                break

    return WordPrefill(
        fcr_number=None if fcr_id_is_file_name(intent) else (intent.fcr_id or "").strip() or None,
        summary=(intent.title or "").strip() or None,
        requester=(intent.requester or "").strip() or None,
        business_reason=business_reason,
        rule_owner=rule_owner,
        access_until=access_until,
        flow_count=len(intent.flows),
    )
