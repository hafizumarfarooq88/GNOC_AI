"""Upload magic-byte, size, macro, external-relationship, and prefill checks (WP-11 T7).

Used by both the API upload endpoints (before persisting to disk) and CLI/tests.
Zero LLM imports; pure deterministic validation.
"""
from __future__ import annotations

import io
import posixpath
import re
import tomllib
import xml.parsers.expat
import zipfile
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path
from xml.etree import ElementTree as ET

from pydantic import BaseModel, ConfigDict

from gai.fcr.word import fcr_id_is_file_name, read_word_fcr

MAX_WORD_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_XLSX_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_EMAIL_BYTES = 25 * 1024 * 1024  # 25 MB
_MAX_ZIP_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # Zip-bomb guard (50 MB) for .xlsx and .docx
_MAX_ZIP_COMPRESSION_RATIO = 100
_MAX_XML_TEXT_NODE_BYTES = 9 * 1024 * 1024  # Guard against multi-MB XML text nodes crashing lxml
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
_ACTIVE_CONTENT_PARTS = ("word/embeddings/", "word/activex/", "oleobject", "/ctrlprops/", "afchunk")
_XLSX_ACTIVE_CONTENT_PARTS = ("xl/embeddings/", "xl/activex/", "oleobject", "/ctrlprops/")
_XLSX_EXTERNAL_PARTS = ("xl/externallinks/",)
_FORBIDDEN_XLSX_CONTENT_TYPES = (
    "macroenabled",
    "vbaproject",
    "oleobject",
    "activex",
    "externallink",
)
_FORBIDDEN_REL_TYPES = (
    "/vbaproject",
    "/control",
    "/oleobject",
    "/package",
    "/afchunk",
)
_WML_NAMESPACES = frozenset(
    {
        "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
        "http://purl.oclc.org/ooxml/wordprocessingml/main",
    }
)
# Field codes that pull in outside files or run DDE commands when the document is opened.
_ACTIVE_FIELD_RE = re.compile(r"\b(INCLUDETEXT|INCLUDEPICTURE|DDEAUTO|DDE|LINK|IMPORT)\b", re.I)
_OWNER_LABEL_RE = re.compile(r"\b(rule\s+owner|owner|application\s+owner)\b", re.I)
_UNTIL_LABEL_RE = re.compile(
    r"\b(access\s+(needed\s+)?until|expiry|expiration|valid\s+until|end\s+date|duration)\b",
    re.I,
)
_REASON_LABEL_RE = re.compile(r"\b(business\s+(reason|justification)|justification|purpose|reason)\b", re.I)
_HEADERS_TOML_PATH = Path(__file__).resolve().parents[1] / "netchange" / "table_headers.toml"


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


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _split_tag(tag: str) -> tuple[str, str]:
    if tag.startswith("{"):
        ns, _, local = tag[1:].partition("}")
        return ns, local
    return "", tag


def _norm_header(text: str) -> str:
    cleaned = text.strip().lower().rstrip(":*")
    return re.sub(r"\s+", " ", cleaned)


@lru_cache(maxsize=1)
def _load_header_synonyms() -> dict[str, str]:
    raw = tomllib.loads(_HEADERS_TOML_PATH.read_text(encoding="utf-8"))
    headers_cfg = raw.get("headers", {})
    synonym_map: dict[str, str] = {}
    for canonical, aliases in headers_cfg.items():
        canon_key = _norm_header(canonical)
        synonym_map.setdefault(canon_key, canonical)
        for alias in aliases:
            synonym_map[_norm_header(str(alias))] = canonical
    return synonym_map


def _detect_header_idx(non_empty_rows: list[list[str]]) -> int | None:
    """Return the index of the change-table header row in ``non_empty_rows``, or None."""
    synonyms = _load_header_synonyms()
    for idx, row in enumerate(non_empty_rows[:30]):
        non_empty = [c.strip() for c in row if c.strip()]
        if len(non_empty) < 2 or len(set(non_empty)) < 2:
            continue
        roles: set[str] = set()
        mapped_cols = 0
        for cell in row:
            role = synonyms.get(_norm_header(cell))
            if role:
                mapped_cols += 1
                roles.add(role)
        if mapped_cols >= 2 and (roles & {"device", "action", "interface", "prefix", "vlans"}):
            return idx
    return None


def _count_table_data_rows(non_empty_rows: list[list[str]]) -> int:
    """Count data rows after the detected header row (or 0 for non-change tables)."""
    header_idx = _detect_header_idx(non_empty_rows)
    if header_idx is None:
        return 0
    return max(0, len(non_empty_rows) - (header_idx + 1))


def _assert_safe_xml_bytes(raw_xml: bytes, member_name: str, *, kind_label: str) -> None:
    """Parse raw XML with expat forbidding DTD/ENTITY in any encoding and bounding text nodes."""
    parser = xml.parsers.expat.ParserCreate()
    text_node_bytes = 0

    def _reject_dtd(*_args: object) -> None:
        raise UploadValidationError(
            f"{kind_label} '{member_name}' contains forbidden XML entity declarations."
        )

    def _reject_external(*_args: object) -> int:
        raise UploadValidationError(
            f"{kind_label} '{member_name}' contains forbidden XML external entity reference."
        )

    def _on_start(*_args: object) -> None:
        nonlocal text_node_bytes
        text_node_bytes = 0

    def _on_end(*_args: object) -> None:
        nonlocal text_node_bytes
        text_node_bytes = 0

    def _on_chars(data: str) -> None:
        nonlocal text_node_bytes
        text_node_bytes += len(data)
        if text_node_bytes > _MAX_XML_TEXT_NODE_BYTES:
            raise UploadValidationError(
                f"{kind_label} '{member_name}' contains an oversized XML text node."
            )

    parser.StartDoctypeDeclHandler = _reject_dtd
    parser.EntityDeclHandler = _reject_dtd
    parser.UnparsedEntityDeclHandler = _reject_dtd
    parser.ExternalEntityRefHandler = _reject_external
    parser.StartElementHandler = _on_start
    parser.EndElementHandler = _on_end
    parser.CharacterDataHandler = _on_chars

    try:
        parser.Parse(raw_xml, True)
    except UploadValidationError:
        raise
    except xml.parsers.expat.ExpatError as exc:
        raise UploadValidationError(f"{kind_label} contains invalid XML in '{member_name}'.") from exc


def _parse_safe_xml(raw_xml: bytes, member_name: str, *, kind_label: str) -> ET.Element:
    _assert_safe_xml_bytes(raw_xml, member_name, kind_label=kind_label)
    try:
        return ET.fromstring(raw_xml)  # noqa: S314 - DTD/ENTITY/external entities rejected above by expat
    except ET.ParseError as exc:
        raise UploadValidationError(f"{kind_label} contains invalid XML in '{member_name}'.") from exc


def _check_xml_relationships(
    raw_xml: bytes, member_name: str, *, kind_label: str = "Word .docx"
) -> None:
    root = _parse_safe_xml(raw_xml, member_name, kind_label=kind_label)
    for elem in root.iter():
        if _local_tag(elem.tag) != "Relationship":
            continue
        mode = (elem.attrib.get("TargetMode") or "").strip().lower()
        target = (elem.attrib.get("Target") or "").strip()
        rel_type = (elem.attrib.get("Type") or "").strip().lower()
        if mode == "external":
            raise UploadValidationError(
                f"{kind_label} contains external relationship ({target or 'External'}) and is refused."
            )
        if "externallinks" in target.lower():
            raise UploadValidationError(
                f"{kind_label} references external link ({target}) and is refused."
            )
        if target.startswith(("\\\\", "//")) or target.lower().startswith("file:"):
            raise UploadValidationError(
                f"{kind_label} contains unsafe relationship target ({target}) and is refused."
            )
        if any(rel_type.endswith(bad) for bad in _FORBIDDEN_REL_TYPES):
            raise UploadValidationError(
                f"{kind_label} contains forbidden relationship type ({rel_type}) and is refused."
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


def _read_zip_members_safe(
    data: bytes,
    *,
    clean_name: str,
    kind_label: str,
    forbidden_parts: tuple[str, ...],
) -> list[tuple[zipfile.ZipInfo, str, bytes]]:
    """Open a ZIP archive and read every member under shared 50 MB / 100x ratio / magic checks."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        raise UploadValidationError(
            f"File '{clean_name}' is not a valid {kind_label} archive."
        ) from exc

    with zf:
        total_uncompressed = 0
        for info in zf.infolist():
            norm_name = info.filename.replace("\\", "/")
            if norm_name.startswith("/") or ".." in norm_name.split("/"):
                raise UploadValidationError(
                    f"{kind_label} '{clean_name}' contains unsafe archive path ({info.filename})."
                )
            file_sz = max(0, info.file_size)
            comp_sz = max(0, info.compress_size)
            total_uncompressed += file_sz
            if total_uncompressed > _MAX_ZIP_UNCOMPRESSED_BYTES:
                raise UploadValidationError(
                    f"{kind_label} '{clean_name}' uncompressed contents exceed safety limits."
                )
            if file_sz > 65536 and (comp_sz == 0 or (file_sz / comp_sz) > _MAX_ZIP_COMPRESSION_RATIO):
                raise UploadValidationError(
                    f"{kind_label} '{clean_name}' compression ratio exceeds zip-bomb safety limits."
                )
            lower_name = norm_name.lower()
            if any(part in lower_name for part in _MACRO_NAME_PARTS):
                raise UploadValidationError(
                    f"{kind_label} '{clean_name}' contains macros ({info.filename}) and is refused."
                )
            if any(part in lower_name for part in forbidden_parts):
                if any(part in lower_name for part in _XLSX_EXTERNAL_PARTS):
                    raise UploadValidationError(
                        f"{kind_label} '{clean_name}' contains an external link part "
                        f"({info.filename}) and is refused."
                    )
                raise UploadValidationError(
                    f"{kind_label} '{clean_name}' contains an embedded object or control "
                    f"({info.filename}) and is refused."
                )

        remaining_budget = _MAX_ZIP_UNCOMPRESSED_BYTES
        actual_total_read = 0
        entries: list[tuple[zipfile.ZipInfo, str, bytes]] = []
        for info in zf.infolist():
            norm_name = info.filename.replace("\\", "/")
            lower_name = norm_name.lower()
            raw = _read_zip_member_bounded(
                zf,
                info,
                remaining_budget,
                clean_name=clean_name,
                kind_label=kind_label,
            )
            remaining_budget -= len(raw)
            actual_total_read += len(raw)
            comp_sz = max(0, info.compress_size)
            if len(raw) > 65536 and (comp_sz == 0 or (len(raw) / comp_sz) > _MAX_ZIP_COMPRESSION_RATIO):
                raise UploadValidationError(
                    f"{kind_label} '{clean_name}' compression ratio exceeds zip-bomb safety limits."
                )
            if (
                actual_total_read > 1024 * 1024
                and (actual_total_read / max(len(data), 1)) > _MAX_ZIP_COMPRESSION_RATIO
            ):
                raise UploadValidationError(
                    f"{kind_label} '{clean_name}' overall compression ratio exceeds safety limits."
                )
            if raw.startswith(_OLE_MAGIC):
                raise UploadValidationError(
                    f"{kind_label} '{clean_name}' contains an embedded OLE object "
                    f"({info.filename}) and is refused."
                )
            entries.append((info, lower_name, raw))
        return entries


def _resolve_xl_target(target: str) -> str:
    cleaned = target.replace("\\", "/").strip()
    if cleaned.startswith("/"):
        return posixpath.normpath(cleaned.lstrip("/")).lower()
    return posixpath.normpath(posixpath.join("xl", cleaned)).lower()


def _validate_xlsx_worksheet(
    raw_xml: bytes,
    member_name: str,
    *,
    clean_name: str,
    shared_strings: list[str],
) -> tuple[int, int]:
    """Validate worksheet XML and return ``(change_table_data_rows, raw_non_empty_rows)``."""
    root = _parse_safe_xml(raw_xml, member_name, kind_label="Excel .xlsx")
    non_empty_rows: list[list[str]] = []
    for elem in root.iter():
        if _local_tag(elem.tag) != "row":
            continue
        row_texts: list[str] = []
        for child in elem:
            if _local_tag(child.tag) != "c":
                continue
            f_elem = None
            v_elem = None
            is_elem = None
            for sub in child:
                stag = _local_tag(sub.tag)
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
            cell_text = ""
            if is_elem is not None:
                inline_text = "".join(t.text or "" for t in is_elem.iter() if _local_tag(t.tag) == "t")
                if len(inline_text) > MAX_CELL_LEN:
                    raise UploadValidationError(
                        f"Excel .xlsx '{clean_name}' cell exceeds {MAX_CELL_LEN} characters."
                    )
                cell_text = inline_text
            elif v_elem is not None and v_elem.text is not None:
                if len(v_elem.text) > MAX_CELL_LEN:
                    raise UploadValidationError(
                        f"Excel .xlsx '{clean_name}' cell exceeds {MAX_CELL_LEN} characters."
                    )
                if child.attrib.get("t") == "s":
                    try:
                        sst_idx = int(v_elem.text.strip())
                    except ValueError as exc:
                        raise UploadValidationError(
                            f"Excel .xlsx '{clean_name}' has invalid shared string reference."
                        ) from exc
                    if sst_idx < 0 or sst_idx >= len(shared_strings):
                        raise UploadValidationError(
                            f"Excel .xlsx '{clean_name}' references missing shared string index {sst_idx}."
                        )
                    cell_text = shared_strings[sst_idx]
                else:
                    cell_text = v_elem.text
            elif f_elem is not None:
                cell_text = ""
            if cell_text.strip():
                row_texts.append(cell_text)
            elif f_elem is not None:
                row_texts.append(" ")

        non_empty_cells = sum(1 for t in row_texts if t)
        if non_empty_cells > MAX_XLSX_COLS:
            raise UploadValidationError(
                f"Excel .xlsx '{clean_name}' exceeds {MAX_XLSX_COLS} columns in a row."
            )
        if non_empty_cells > 0:
            non_empty_rows.append(row_texts)

    data_rows = _count_table_data_rows(non_empty_rows)
    if _detect_header_idx(non_empty_rows) is None and len(non_empty_rows) > MAX_XLSX_DATA_ROWS:
        raise UploadValidationError(
            f"Excel .xlsx '{clean_name}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
        )
    if data_rows > MAX_XLSX_DATA_ROWS:
        raise UploadValidationError(
            f"Excel .xlsx '{clean_name}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
        )
    return data_rows, len(non_empty_rows)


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

    entries = _read_zip_members_safe(
        data,
        clean_name=clean_name,
        kind_label="Excel .xlsx",
        forbidden_parts=_XLSX_ACTIVE_CONTENT_PARTS + _XLSX_EXTERNAL_PARTS,
    )
    by_lower = {lower: (info.filename, raw) for info, lower, raw in entries}
    if "[content_types].xml" not in by_lower or "xl/workbook.xml" not in by_lower:
        raise UploadValidationError(
            f"File '{clean_name}' is missing required Excel .xlsx structure."
        )

    for info, lower_name, raw in entries:
        if lower_name.endswith(".rels"):
            _check_xml_relationships(raw, info.filename, kind_label="Excel .xlsx")
        elif lower_name.endswith(".xml"):
            _assert_safe_xml_bytes(raw, info.filename, kind_label="Excel .xlsx")

    worksheet_paths: set[str] = {
        lower for _, lower, _ in entries if lower.startswith("xl/worksheets/") and lower.endswith(".xml")
    }

    ct_name, ct_raw = by_lower["[content_types].xml"]
    ct_root = _parse_safe_xml(ct_raw, ct_name, kind_label="Excel .xlsx")
    for elem in ct_root.iter():
        ct = (elem.attrib.get("ContentType") or "").lower()
        if any(bad in ct for bad in _FORBIDDEN_XLSX_CONTENT_TYPES):
            raise UploadValidationError(
                f"Excel .xlsx '{clean_name}' declares forbidden content type ({ct})."
            )
        if "spreadsheetml.worksheet" in ct:
            part = (elem.attrib.get("PartName") or "").replace("\\", "/").lstrip("/").lower()
            if part:
                worksheet_paths.add(part)

    wb_rels_targets: dict[str, str] = {}
    if "xl/_rels/workbook.xml.rels" in by_lower:
        rels_name, rels_raw = by_lower["xl/_rels/workbook.xml.rels"]
        rels_root = _parse_safe_xml(rels_raw, rels_name, kind_label="Excel .xlsx")
        for elem in rels_root.iter():
            if _local_tag(elem.tag) == "Relationship":
                rid = elem.attrib.get("Id")
                target = elem.attrib.get("Target")
                rel_type = (elem.attrib.get("Type") or "").lower()
                if rid and target:
                    resolved = _resolve_xl_target(target)
                    wb_rels_targets[rid] = resolved
                    if rel_type.endswith("/worksheet"):
                        worksheet_paths.add(resolved)

    wb_name, wb_raw = by_lower["xl/workbook.xml"]
    wb_root = _parse_safe_xml(wb_raw, wb_name, kind_label="Excel .xlsx")
    sheet_count = 0
    for elem in wb_root.iter():
        if _local_tag(elem.tag) == "sheet":
            sheet_count += 1
            rid = next(
                (v for k, v in elem.attrib.items() if k.endswith("}id") or k == "r:id"),
                "",
            )
            if rid and rid in wb_rels_targets:
                worksheet_paths.add(wb_rels_targets[rid])
    if sheet_count > MAX_XLSX_SHEETS:
        raise UploadValidationError(
            f"Excel .xlsx '{clean_name}' has {sheet_count} sheets (maximum {MAX_XLSX_SHEETS})."
        )

    shared_strings: list[str] = []
    if "xl/sharedstrings.xml" in by_lower:
        ss_name, ss_raw = by_lower["xl/sharedstrings.xml"]
        ss_root = _parse_safe_xml(ss_raw, ss_name, kind_label="Excel .xlsx")
        for elem in ss_root.iter():
            if _local_tag(elem.tag) == "si":
                txt = "".join(t.text or "" for t in elem.iter() if _local_tag(t.tag) == "t")
                if len(txt) > MAX_CELL_LEN:
                    raise UploadValidationError(
                        f"Excel .xlsx '{clean_name}' shared string exceeds {MAX_CELL_LEN} characters."
                    )
                shared_strings.append(txt)

    total_data_rows = 0
    total_raw_rows = 0
    for info, lower_name, raw in entries:
        if lower_name in worksheet_paths:
            d_rows, r_rows = _validate_xlsx_worksheet(
                raw, info.filename, clean_name=clean_name, shared_strings=shared_strings
            )
            total_data_rows += d_rows
            total_raw_rows += r_rows
            if total_data_rows > MAX_XLSX_DATA_ROWS:
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
                )
            if total_raw_rows > MAX_XLSX_DATA_ROWS + MAX_XLSX_SHEETS * 30:
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
                )


def _check_docx_active_fields_and_altchunk(
    root: ET.Element,
    member_name: str,
    *,
    clean_name: str,
) -> None:
    """Refuse active Word field codes (any prefix/charref/quoting) and altChunk elements."""
    field_buf: list[str] = []
    in_field = False
    para_buf: list[str] = []
    in_para = False

    def _check_text(txt: str) -> None:
        if txt and _ACTIVE_FIELD_RE.search(txt):
            raise UploadValidationError(
                f"Word .docx '{clean_name}' contains a field that opens another file or "
                f"runs a command ({member_name}) and is refused."
            )

    def _walk(elem: ET.Element) -> None:
        nonlocal in_field, in_para
        ns, local = _split_tag(elem.tag)
        is_wml = ns in _WML_NAMESPACES or ns == ""
        if is_wml and local == "altChunk":
            raise UploadValidationError(
                f"Word .docx '{clean_name}' contains an altChunk external-content block "
                f"({member_name}) and is refused."
            )
        if is_wml and local == "fldSimple":
            for attr_k, attr_v in elem.attrib.items():
                a_ns, a_local = _split_tag(attr_k)
                if a_local == "instr" and (a_ns in _WML_NAMESPACES or a_ns == ""):
                    _check_text(attr_v)
        if is_wml and local == "fldChar":
            for attr_k, attr_v in elem.attrib.items():
                a_ns, a_local = _split_tag(attr_k)
                if a_local == "fldCharType" and (a_ns in _WML_NAMESPACES or a_ns == ""):
                    ft = attr_v.strip().lower()
                    if ft == "begin":
                        in_field = True
                        field_buf.clear()
                    elif ft in ("separate", "end"):
                        if field_buf:
                            _check_text("".join(field_buf))
                            _check_text(" ".join(field_buf))
                        field_buf.clear()
                        in_field = False
        if is_wml and local == "instrText":
            txt = "".join(elem.itertext())
            _check_text(txt)
            if in_field:
                field_buf.append(txt)
            if in_para:
                para_buf.append(txt)

        started_para = is_wml and local == "p" and not in_para
        if started_para:
            in_para = True
            para_buf.clear()
        for child in elem:
            _walk(child)
        if started_para:
            if para_buf:
                _check_text("".join(para_buf))
                _check_text(" ".join(para_buf))
            para_buf.clear()
            in_para = False

    _walk(root)
    if field_buf:
        _check_text("".join(field_buf))
        _check_text(" ".join(field_buf))


def _direct_tc_text(tc_elem: ET.Element) -> str:
    """Extract cell text from direct paragraph children of ``w:tc`` (ignoring nested tables)."""
    chunks: list[str] = []
    for child in tc_elem:
        ns, local = _split_tag(child.tag)
        if (ns in _WML_NAMESPACES or ns == "") and local == "p":
            chunks.append("".join(t.text or "" for t in child.iter() if _split_tag(t.tag)[1] == "t"))
    return " ".join(" ".join(chunks).split())


def _validate_docx_tables(doc_root: ET.Element, *, clean_name: str) -> None:
    """Validate .docx table column/cell/data-row limits consistently with the reader."""
    total_data_rows = 0
    total_raw_rows = 0
    for elem in doc_root.iter():
        ns, local = _split_tag(elem.tag)
        if not ((ns in _WML_NAMESPACES or ns == "") and local == "tbl"):
            continue
        non_empty_rows: list[list[str]] = []
        for row_el in elem:
            r_ns, r_local = _split_tag(row_el.tag)
            if not ((r_ns in _WML_NAMESPACES or r_ns == "") and r_local == "tr"):
                continue
            cells: list[str] = []
            for cell_el in row_el:
                c_ns, c_local = _split_tag(cell_el.tag)
                if (c_ns in _WML_NAMESPACES or c_ns == "") and c_local == "tc":
                    txt = _direct_tc_text(cell_el)
                    if len(txt) > MAX_CELL_LEN:
                        raise UploadValidationError(
                            f"Word .docx '{clean_name}' cell exceeds {MAX_CELL_LEN} characters."
                        )
                    cells.append(txt)
            if len(cells) > MAX_XLSX_COLS:
                raise UploadValidationError(
                    f"Word .docx '{clean_name}' table exceeds {MAX_XLSX_COLS} columns."
                )
            if any(c.strip() for c in cells):
                non_empty_rows.append(cells)

        if _detect_header_idx(non_empty_rows) is None and len(non_empty_rows) > MAX_XLSX_DATA_ROWS:
            raise UploadValidationError(
                f"Word .docx '{clean_name}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
            )
        total_data_rows += _count_table_data_rows(non_empty_rows)
        total_raw_rows += len(non_empty_rows)
        if total_data_rows > MAX_XLSX_DATA_ROWS or total_raw_rows > MAX_XLSX_DATA_ROWS + MAX_XLSX_SHEETS * 30:
            raise UploadValidationError(
                f"Word .docx '{clean_name}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
            )


def validate_docx_bytes(data: bytes, filename: str = "upload.docx") -> None:
    """Validate an uploaded .docx: size <= 10 MB, 50 MB / 100x zip bomb, XML/DTD, active fields."""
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

    entries = _read_zip_members_safe(
        data,
        clean_name=clean_name,
        kind_label="Word .docx",
        forbidden_parts=_ACTIVE_CONTENT_PARTS,
    )
    by_lower = {lower: (info.filename, raw) for info, lower, raw in entries}
    if "[content_types].xml" not in by_lower or "word/document.xml" not in by_lower:
        raise UploadValidationError(
            f"File '{clean_name}' is missing required Word .docx structure."
        )

    for info, lower_name, raw in entries:
        if lower_name.endswith(".rels"):
            _check_docx_relationships(raw, info.filename)
        elif lower_name.endswith(".xml"):
            root = _parse_safe_xml(raw, info.filename, kind_label="Word .docx")
            if lower_name.startswith("word/"):
                _check_docx_active_fields_and_altchunk(root, info.filename, clean_name=clean_name)
                if lower_name == "word/document.xml":
                    _validate_docx_tables(root, clean_name=clean_name)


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
