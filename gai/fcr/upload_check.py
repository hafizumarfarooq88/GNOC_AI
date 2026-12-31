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
MAX_EMAIL_BYTES = 25 * 1024 * 1024  # 25 MB
_MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # Zip-bomb guard (100 MB)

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

_MACRO_NAME_PARTS = ("vbaproject.bin", "vbadata.xml", "/macros/")
# QA-H-5: embedded objects and controls run code or open other files in Word when a reviewer
# opens the stored attachment. An FCR needs text and tables only.
_ACTIVE_CONTENT_PARTS = ("word/embeddings/", "word/activex/", "oleobject", "/ctrlprops/")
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


def _check_docx_relationships(raw_xml: bytes, member_name: str) -> None:
    if b"<!DOCTYPE" in raw_xml.upper() or b"<!ENTITY" in raw_xml.upper():
        raise UploadValidationError(
            f"Word .docx '{member_name}' contains forbidden XML entity declarations."
        )
    try:
        root = ET.fromstring(raw_xml)  # noqa: S314 - DOCTYPE/ENTITY declarations explicitly rejected above
    except ET.ParseError as exc:
        raise UploadValidationError(f"Word .docx contains invalid XML in '{member_name}'.") from exc
    for elem in root.iter():
        if elem.tag.endswith("Relationship") or elem.tag == "Relationship":
            mode = (elem.attrib.get("TargetMode") or "").strip().lower()
            if mode == "external":
                target = (elem.attrib.get("Target") or "").strip()
                raise UploadValidationError(
                    f"Word .docx contains external relationship ({target or 'External'}) and is refused."
                )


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
