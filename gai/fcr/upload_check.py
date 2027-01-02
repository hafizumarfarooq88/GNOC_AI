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
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from pydantic import BaseModel, ConfigDict

from gai.fcr.word import fcr_id_is_file_name, read_word_fcr

MAX_WORD_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_XLSX_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_EMAIL_BYTES = 25 * 1024 * 1024  # 25 MB
_MAX_ZIP_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # Zip-bomb guard (50 MB) for .xlsx and .docx
_MAX_ZIP_COMPRESSION_RATIO = 100
_MAX_XML_TEXT_NODE_BYTES = 9 * 1024 * 1024  # Guard against multi-MB XML text nodes crashing lxml
_MAX_XML_DEPTH = 200  # Safely below libxml2's 256 limit and Python's recursion limit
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
_WML_MAIN_CONTENT_TYPE = (
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
)
_XLSX_MAIN_CONTENT_TYPES = frozenset(
    {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
    }
)
_XLSX_SHARED_STRINGS_CONTENT_TYPE = (
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sharedstrings+xml"
)
_XML_CONTENT_TYPE_MARKERS = ("+xml", "application/xml", "text/xml")
# Strict allowlist of safe Word field names (all other field names and nested instructions refused).
_SAFE_WORD_FIELD_NAMES = frozenset(
    {
        "PAGE",
        "NUMPAGES",
        "SECTIONPAGES",
        "DATE",
        "TIME",
        "CREATEDATE",
        "SAVEDATE",
        "PRINTDATE",
        "TOC",
        "TC",
        "REF",
        "PAGEREF",
        "NOTEREF",
        "SEQ",
        "STYLEREF",
        "FORMTEXT",
        "FORMCHECKBOX",
        "FORMDROPDOWN",
        "HYPERLINK",
        # Passive display fields common in Word FCR templates (headers, footers, check boxes, table
        # sums). None of them reads another file, a database, a URL or the clipboard, or runs code;
        # main's blocklist accepted them, so refusing them would break released Word FCR uploads.
        "DOCPROPERTY",
        "DOCVARIABLE",
        "FILENAME",
        "AUTHOR",
        "TITLE",
        "SUBJECT",
        "KEYWORDS",
        "COMMENTS",
        "LASTSAVEDBY",
        "NUMWORDS",
        "NUMCHARS",
        "FILESIZE",
        "REVNUM",
        "EDITTIME",
        "TEMPLATE",
        "USERNAME",
        "USERINITIALS",
        "SECTION",
        "SYMBOL",
        "LISTNUM",
        "AUTONUM",
        "AUTONUMLGL",
        "AUTONUMOUT",
        "EQ",
        "ADVANCE",
        "XE",
        "INDEX",
        "TA",
        "TOA",
        "CITATION",
        "BIBLIOGRAPHY",
    }
)
_SAFE_HYPERLINK_SCHEMES = frozenset({"http", "https", "mailto"})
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
    """Parse raw XML with expat forbidding DTD/ENTITY in any encoding and bounding text/depth."""
    parser = xml.parsers.expat.ParserCreate()
    text_node_bytes = 0
    depth = 0

    def _reject_dtd(*_args: object) -> None:
        raise UploadValidationError(
            f"{kind_label} '{member_name}' contains forbidden XML entity declarations."
        )

    def _reject_external(*_args: object) -> int:
        raise UploadValidationError(
            f"{kind_label} '{member_name}' contains forbidden XML external entity reference."
        )

    def _on_start(*_args: object) -> None:
        nonlocal text_node_bytes, depth
        depth += 1
        if depth > _MAX_XML_DEPTH:
            raise UploadValidationError(
                f"{kind_label} '{member_name}' XML nesting exceeds safety limit ({_MAX_XML_DEPTH} levels)."
            )
        text_node_bytes = 0

    def _on_end(*_args: object) -> None:
        nonlocal text_node_bytes, depth
        depth -= 1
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


def _looks_like_xml(raw: bytes) -> bool:
    """Detect XML payloads by content across UTF-8, UTF-16, and UTF-32 encodings."""
    if not raw:
        return False
    head = raw[:512]
    encoding = "utf-8"
    _xml_lead = (0x3C, 0x20, 0x09, 0x0A, 0x0D)
    if head.startswith((b"\x00\x00\xfe\xff", b"\x00\x00\x00<")):
        encoding = "utf-32-be"
    elif head.startswith((b"\xff\xfe\x00\x00", b"<\x00\x00\x00")):
        encoding = "utf-32-le"
    elif head.startswith(b"\xfe\xff") or (len(head) >= 4 and head[0] == 0 and head[1] in _xml_lead):
        encoding = "utf-16-be"
    elif head.startswith(b"\xff\xfe") or (len(head) >= 4 and head[1] == 0 and head[0] in _xml_lead):
        encoding = "utf-16-le"
    elif head.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8-sig"
    sample = head.decode(encoding, errors="ignore").lstrip()
    if sample.startswith(("<?xml", "<!")):
        return True
    return len(sample) >= 2 and sample[0] == "<" and (sample[1].isalpha() or sample[1] in "_:")


def _is_xml_member(lower_name: str, raw: bytes, content_type: str | None) -> bool:
    if lower_name.endswith((".xml", ".rels")):
        return True
    if content_type and any(marker in content_type for marker in _XML_CONTENT_TYPE_MARKERS):
        return True
    return _looks_like_xml(raw)


def _rels_path_for(part_path: str) -> str:
    clean = part_path.lstrip("/")
    if not clean:
        return "_rels/.rels"
    folder, obj = posixpath.split(clean)
    return posixpath.join(folder, "_rels", f"{obj}.rels")


def _resolve_rel_target(source_part: str, target: str, *, kind_label: str) -> str:
    cleaned = target.replace("\\", "/").strip()
    if not cleaned:
        raise UploadValidationError(f"{kind_label} contains an empty relationship target.")
    if cleaned.startswith("/"):
        norm = posixpath.normpath(cleaned.lstrip("/"))
    else:
        base_dir = posixpath.dirname(source_part.lstrip("/"))
        norm = posixpath.normpath(posixpath.join(base_dir, cleaned))
    if norm in ("", ".") or norm.startswith("../") or ".." in norm.split("/"):
        raise UploadValidationError(
            f"{kind_label} contains unsafe relationship target ({target}) and is refused."
        )
    return norm


def _parse_content_types(
    ct_raw: bytes,
    ct_name: str,
    *,
    clean_name: str,
    kind_label: str,
) -> tuple[dict[str, str], dict[str, str], list[tuple[str, str]]]:
    ct_root = _parse_safe_xml(ct_raw, ct_name, kind_label=kind_label)
    overrides: dict[str, str] = {}
    defaults: dict[str, str] = {}
    override_list: list[tuple[str, str]] = []
    for elem in ct_root.iter():
        tag = _local_tag(elem.tag)
        if tag == "Override":
            part = (elem.attrib.get("PartName") or "").replace("\\", "/").strip().lstrip("/").lower()
            ct = (elem.attrib.get("ContentType") or "").strip().lower()
            if part and ct:
                if part in overrides and overrides[part] != ct:
                    raise UploadValidationError(
                        f"{kind_label} '{clean_name}' has conflicting content types for '{part}'."
                    )
                overrides[part] = ct
                override_list.append((part, ct))
        elif tag == "Default":
            ext = (elem.attrib.get("Extension") or "").strip().lstrip(".").lower()
            ct = (elem.attrib.get("ContentType") or "").strip().lower()
            if ext and ct:
                if ext in defaults and defaults[ext] != ct:
                    raise UploadValidationError(
                        f"{kind_label} '{clean_name}' has conflicting default content types for '.{ext}'."
                    )
                defaults[ext] = ct
    return overrides, defaults, override_list


def _lookup_content_type(
    part_path: str,
    overrides: dict[str, str],
    defaults: dict[str, str],
) -> str | None:
    norm = part_path.lstrip("/").lower()
    if norm in overrides:
        return overrides[norm]
    ext = posixpath.splitext(norm)[1].lstrip(".")
    return defaults.get(ext)


def _index_zip_entries(
    entries: list[tuple[zipfile.ZipInfo, str, bytes]],
    *,
    clean_name: str,
    kind_label: str,
) -> tuple[dict[str, tuple[str, bytes]], dict[str, list[tuple[str, bytes]]]]:
    exact: dict[str, tuple[str, bytes]] = {}
    lower_map: dict[str, list[tuple[str, bytes]]] = {}
    for info, lower_name, raw in entries:
        exact[info.filename] = (info.filename, raw)
        lower_map.setdefault(lower_name, []).append((info.filename, raw))
    for lower_name, items in lower_map.items():
        if len({name for name, _ in items}) > 1:
            raise UploadValidationError(
                f"{kind_label} '{clean_name}' contains ambiguous archive entries for '{lower_name}'."
            )
    return exact, lower_map


def _find_zip_member(
    part_path: str,
    exact: dict[str, tuple[str, bytes]],
    lower_map: dict[str, list[tuple[str, bytes]]],
) -> tuple[str, bytes] | None:
    norm = part_path.lstrip("/")
    if norm in exact:
        return exact[norm]
    matches = lower_map.get(norm.lower())
    if matches:
        return matches[-1]
    return None


def _resolve_office_document_part(
    *,
    exact: dict[str, tuple[str, bytes]],
    lower_map: dict[str, list[tuple[str, bytes]]],
    overrides: dict[str, str],
    defaults: dict[str, str],
    override_list: list[tuple[str, str]],
    expected_main_types: frozenset[str],
    clean_name: str,
    kind_label: str,
) -> tuple[str, bytes]:
    rels_entry = _find_zip_member("_rels/.rels", exact, lower_map)
    if rels_entry is None:
        raise UploadValidationError(
            f"File '{clean_name}' is missing required {kind_label} package relationships."
        )
    rels_name, rels_raw = rels_entry
    rels_root = _parse_safe_xml(rels_raw, rels_name, kind_label=kind_label)
    office_targets: list[str] = []
    for elem in rels_root.iter():
        if _local_tag(elem.tag) != "Relationship":
            continue
        rel_type = (elem.attrib.get("Type") or "").strip().lower()
        if rel_type.endswith("/officedocument"):
            target = elem.attrib.get("Target") or ""
            office_targets.append(_resolve_rel_target("", target, kind_label=kind_label))

    if not office_targets:
        raise UploadValidationError(
            f"File '{clean_name}' is missing an officeDocument relationship."
        )
    if len(office_targets) > 1:
        raise UploadValidationError(
            f"{kind_label} '{clean_name}' has ambiguous officeDocument relationships."
        )

    main_target = office_targets[0]
    member = _find_zip_member(main_target, exact, lower_map)
    if member is None:
        raise UploadValidationError(
            f"{kind_label} '{clean_name}' references missing main part ({main_target})."
        )
    main_name, main_raw = member

    declared_mains = [part for part, ct in override_list if ct in expected_main_types]
    if len(set(declared_mains)) > 1:
        raise UploadValidationError(
            f"{kind_label} '{clean_name}' declares ambiguous main document parts."
        )
    if declared_mains and declared_mains[0] != main_target.lower():
        raise UploadValidationError(
            f"{kind_label} '{clean_name}' has ambiguous main part ({main_target} vs {declared_mains[0]})."
        )

    resolved_ct = _lookup_content_type(main_target, overrides, defaults)
    if resolved_ct not in expected_main_types:
        raise UploadValidationError(
            f"{kind_label} '{clean_name}' main part '{main_target}' has invalid content type ({resolved_ct})."
        )
    return main_name, main_raw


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


def resolve_xlsx_workbook_part(data: bytes, filename: str = "upload.xlsx") -> tuple[str, str]:
    """Return ``(workbook_part_name, workbook_rels_path)`` using OPC relationships."""
    clean_name = Path(filename).name or "upload.xlsx"
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        entries = [(info, info.filename.replace("\\", "/").lower(), zf.read(info)) for info in zf.infolist()]
    exact, lower_map = _index_zip_entries(entries, clean_name=clean_name, kind_label="Excel .xlsx")
    ct_entry = _find_zip_member("[Content_Types].xml", exact, lower_map)
    if ct_entry is None:
        raise UploadValidationError(f"File '{clean_name}' is missing required Excel .xlsx structure.")
    overrides, defaults, override_list = _parse_content_types(
        ct_entry[1], ct_entry[0], clean_name=clean_name, kind_label="Excel .xlsx"
    )
    wb_name, _ = _resolve_office_document_part(
        exact=exact,
        lower_map=lower_map,
        overrides=overrides,
        defaults=defaults,
        override_list=override_list,
        expected_main_types=_XLSX_MAIN_CONTENT_TYPES,
        clean_name=clean_name,
        kind_label="Excel .xlsx",
    )
    return wb_name, _rels_path_for(wb_name)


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
    exact, lower_map = _index_zip_entries(entries, clean_name=clean_name, kind_label="Excel .xlsx")
    ct_entry = _find_zip_member("[Content_Types].xml", exact, lower_map)
    if ct_entry is None:
        raise UploadValidationError(
            f"File '{clean_name}' is missing required Excel .xlsx structure."
        )

    ct_name, ct_raw = ct_entry
    overrides, defaults, override_list = _parse_content_types(
        ct_raw, ct_name, clean_name=clean_name, kind_label="Excel .xlsx"
    )
    for _part, ct in override_list:
        if any(bad in ct for bad in _FORBIDDEN_XLSX_CONTENT_TYPES):
            raise UploadValidationError(
                f"Excel .xlsx '{clean_name}' declares forbidden content type ({ct})."
            )
    for ct in defaults.values():
        if any(bad in ct for bad in _FORBIDDEN_XLSX_CONTENT_TYPES):
            raise UploadValidationError(
                f"Excel .xlsx '{clean_name}' declares forbidden content type ({ct})."
            )

    xml_roots: dict[str, ET.Element] = {}
    for info, lower_name, raw in entries:
        member_ct = _lookup_content_type(lower_name, overrides, defaults)
        if lower_name.endswith(".rels"):
            _check_xml_relationships(raw, info.filename, kind_label="Excel .xlsx")
        elif _is_xml_member(lower_name, raw, member_ct):
            xml_roots[lower_name] = _parse_safe_xml(raw, info.filename, kind_label="Excel .xlsx")

    wb_name, wb_raw = _resolve_office_document_part(
        exact=exact,
        lower_map=lower_map,
        overrides=overrides,
        defaults=defaults,
        override_list=override_list,
        expected_main_types=_XLSX_MAIN_CONTENT_TYPES,
        clean_name=clean_name,
        kind_label="Excel .xlsx",
    )
    wb_lower = wb_name.replace("\\", "/").lower()
    if wb_lower != "xl/workbook.xml" and "xl/workbook.xml" in lower_map:
        raise UploadValidationError(
            f"Excel .xlsx '{clean_name}' contains an unreferenced decoy workbook part (xl/workbook.xml)."
        )
    for lower_name, root in xml_roots.items():
        if lower_name != wb_lower and _local_tag(root.tag) == "workbook":
            raise UploadValidationError(
                f"Excel .xlsx '{clean_name}' contains a decoy workbook part ({lower_name})."
            )

    worksheet_paths: set[str] = {
        lower for _, lower, _ in entries if lower.startswith("xl/worksheets/") and lower.endswith(".xml")
    }
    for part, ct in override_list:
        if "spreadsheetml.worksheet" in ct:
            worksheet_paths.add(part)

    wb_rels_targets: dict[str, str] = {}
    wb_rels_path = _rels_path_for(wb_name)
    wb_rels_entry = _find_zip_member(wb_rels_path, exact, lower_map)
    shared_strings_rel_targets: list[str] = []
    if wb_rels_entry is not None:
        rels_name, rels_raw = wb_rels_entry
        rels_root = _parse_safe_xml(rels_raw, rels_name, kind_label="Excel .xlsx")
        for elem in rels_root.iter():
            if _local_tag(elem.tag) == "Relationship":
                rid = elem.attrib.get("Id")
                target = elem.attrib.get("Target")
                rel_type = (elem.attrib.get("Type") or "").lower()
                if rid and target:
                    resolved = _resolve_rel_target(wb_name, target, kind_label="Excel .xlsx").lower()
                    wb_rels_targets[rid] = resolved
                    if rel_type.endswith("/worksheet"):
                        worksheet_paths.add(resolved)
                    elif rel_type.endswith("/sharedstrings"):
                        shared_strings_rel_targets.append(resolved)

    wb_root = _parse_safe_xml(wb_raw, wb_name, kind_label="Excel .xlsx")
    sheet_count = 0
    seen_sheet_names: set[str] = set()
    for elem in wb_root.iter():
        if _local_tag(elem.tag) == "sheet":
            sheet_count += 1
            sheet_name = elem.attrib.get("name") or ""
            norm_sheet_name = sheet_name.casefold()
            if not sheet_name.strip():
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' contains a sheet with an empty name."
                )
            if norm_sheet_name in seen_sheet_names:
                raise UploadValidationError(
                    f"Excel .xlsx '{clean_name}' contains duplicate sheet name ({sheet_name!r})."
                )
            seen_sheet_names.add(norm_sheet_name)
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

    ss_parts = [part for part, ct in override_list if ct == _XLSX_SHARED_STRINGS_CONTENT_TYPE]
    if len(set(ss_parts)) > 1:
        raise UploadValidationError(
            f"Excel .xlsx '{clean_name}' declares ambiguous sharedStrings parts."
        )
    ss_target = (
        ss_parts[0]
        if ss_parts
        else (shared_strings_rel_targets[0] if shared_strings_rel_targets else "xl/sharedstrings.xml")
    )
    shared_strings: list[str] = []
    ss_entry = _find_zip_member(ss_target, exact, lower_map)
    if ss_entry is not None:
        ss_name, ss_raw = ss_entry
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


def _tokenize_field_args(rest: str, member_name: str, clean_name: str) -> list[tuple[str, bool]]:
    """Tokenize a Word field instruction argument list as ``(text, was_quoted)`` tuples."""
    tokens: list[tuple[str, bool]] = []
    i = 0
    n = len(rest)
    while i < n:
        while i < n and rest[i].isspace():
            i += 1
        if i >= n:
            break
        if rest[i] == '"':
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                ch = rest[i]
                if ch == "\\" and i + 1 < n and rest[i + 1] in ('"', "\\"):
                    buf.append(rest[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    i += 1
                    closed = True
                    break
                buf.append(ch)
                i += 1
            if not closed:
                raise UploadValidationError(
                    f"Word .docx '{clean_name}' contains a malformed field instruction ({member_name})."
                )
            tokens.append(("".join(buf), True))
        else:
            start = i
            while i < n and not rest[i].isspace():
                i += 1
            tokens.append((rest[start:i], False))
    return tokens


def _validate_hyperlink_args(rest: str, member_name: str, clean_name: str) -> None:
    tokens = _tokenize_field_args(rest, member_name, clean_name)
    targets: list[str] = []
    has_bookmark = False
    i = 0
    while i < len(tokens):
        tok, was_quoted = tokens[i]
        if not was_quoted and tok in ("\\m", "\\n"):
            i += 1
            continue
        if not was_quoted and tok == "\\l":
            if i + 1 >= len(tokens) or not tokens[i + 1][0].strip():
                raise UploadValidationError(
                    f"Word .docx '{clean_name}' contains an invalid HYPERLINK bookmark field ({member_name})."
                )
            bookmark = tokens[i + 1][0].strip()
            if any(bad in bookmark for bad in (":", "\\", "/")):
                raise UploadValidationError(
                    f"Word .docx '{clean_name}' contains an unsafe HYPERLINK bookmark field ({member_name})."
                )
            has_bookmark = True
            i += 2
            continue
        if not was_quoted and tok in ("\\o", "\\t", "\\*"):
            if i + 1 >= len(tokens):
                raise UploadValidationError(
                    f"Word .docx '{clean_name}' contains an incomplete HYPERLINK switch "
                    f"field ({member_name})."
                )
            i += 2
            continue
        if not was_quoted and tok.startswith("\\"):
            raise UploadValidationError(
                f"Word .docx '{clean_name}' contains a disallowed HYPERLINK switch field ({member_name})."
            )
        targets.append(tok)
        i += 1

    if len(targets) > 1 or (not targets and not has_bookmark):
        raise UploadValidationError(
            f"Word .docx '{clean_name}' contains an unsafe or empty HYPERLINK field ({member_name})."
        )
    if targets:
        target = targets[0]
        if not target or any(ch.isspace() or ord(ch) < 32 for ch in target):
            raise UploadValidationError(
                f"Word .docx '{clean_name}' contains an unsafe HYPERLINK target field ({member_name})."
            )
        if target.startswith("#"):
            if len(target) <= 1 or "://" in target or "\\" in target:
                raise UploadValidationError(
                    f"Word .docx '{clean_name}' contains an unsafe HYPERLINK target field ({member_name})."
                )
            return
        parsed = urlsplit(target)
        scheme = parsed.scheme.lower()
        if scheme not in _SAFE_HYPERLINK_SCHEMES:
            raise UploadValidationError(
                f"Word .docx '{clean_name}' contains a field that opens another file or "
                f"runs a command ({member_name}) and is refused."
            )
        if scheme in ("http", "https") and not parsed.netloc:
            raise UploadValidationError(
                f"Word .docx '{clean_name}' contains an invalid HYPERLINK URL field ({member_name})."
            )
        if scheme == "mailto" and not parsed.path:
            raise UploadValidationError(
                f"Word .docx '{clean_name}' contains an invalid mailto HYPERLINK field ({member_name})."
            )


def _validate_word_field_instruction(
    instr: str,
    member_name: str,
    *,
    clean_name: str,
) -> None:
    cleaned = instr.strip()
    if not cleaned:
        raise UploadValidationError(
            f"Word .docx '{clean_name}' contains an empty or unlisted field ({member_name}) and is refused."
        )
    match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?=$|[\s\\\"])", cleaned)
    if match is None:
        raise UploadValidationError(
            f"Word .docx '{clean_name}' contains a field that opens another file or "
            f"runs a command ({member_name}) and is refused."
        )
    field_name = match.group(1).upper()
    if field_name not in _SAFE_WORD_FIELD_NAMES:
        raise UploadValidationError(
            f"Word .docx '{clean_name}' contains a field that opens another file or "
            f"runs a command ({member_name}) and is refused."
        )
    if field_name == "HYPERLINK":
        _validate_hyperlink_args(cleaned[match.end() :], member_name, clean_name)


def _elem_text_iterative(elem: ET.Element) -> str:
    """Iterative equivalent of ``''.join(elem.itertext())`` (no recursion on untrusted XML)."""
    parts: list[str] = []
    stack: list[tuple[ET.Element, bool]] = [(elem, False)]
    while stack:
        node, exited = stack.pop()
        if not exited:
            if node.text:
                parts.append(node.text)
            if node is not elem and node.tail:
                stack.append((node, True))
            for child in reversed(list(node)):
                stack.append((child, False))
        else:
            if node.tail:
                parts.append(node.tail)
    return "".join(parts)


def _check_docx_active_fields_and_altchunk(
    root: ET.Element,
    member_name: str,
    *,
    clean_name: str,
) -> None:
    """Iteratively validate Word fields against strict allowlist and refuse altChunk/nested instructions."""
    # Each entry in field_stack is list[str] during the instruction phase, or None after separate.
    field_stack: list[list[str] | None] = []
    para_stack: list[list[str]] = []
    orphan_buf: list[str] = []

    stack: list[tuple[ET.Element, bool]] = [(root, False)]
    while stack:
        elem, exited = stack.pop()
        ns, local = _split_tag(elem.tag)
        is_wml = ns in _WML_NAMESPACES or ns == ""
        if exited:
            if is_wml and local == "p" and para_stack:
                p_buf = para_stack.pop()
                if p_buf:
                    _validate_word_field_instruction("".join(p_buf), member_name, clean_name=clean_name)
            continue

        if is_wml and local == "altChunk":
            raise UploadValidationError(
                f"Word .docx '{clean_name}' contains an altChunk external-content block "
                f"({member_name}) and is refused."
            )
        if is_wml and local == "fldSimple":
            if field_stack and field_stack[-1] is not None:
                raise UploadValidationError(
                    f"Word .docx '{clean_name}' contains a nested field inside a field instruction "
                    f"({member_name}) and is refused."
                )
            instr_val = next(
                (
                    attr_v
                    for attr_k, attr_v in elem.attrib.items()
                    if _split_tag(attr_k)[1] == "instr"
                    and (_split_tag(attr_k)[0] in _WML_NAMESPACES or _split_tag(attr_k)[0] == "")
                ),
                "",
            )
            _validate_word_field_instruction(instr_val, member_name, clean_name=clean_name)
        if is_wml and local == "fldChar":
            for attr_k, attr_v in elem.attrib.items():
                a_ns, a_local = _split_tag(attr_k)
                if a_local == "fldCharType" and (a_ns in _WML_NAMESPACES or a_ns == ""):
                    ft = attr_v.strip().lower()
                    if ft == "begin":
                        if field_stack and field_stack[-1] is not None:
                            raise UploadValidationError(
                                f"Word .docx '{clean_name}' contains a nested field inside a field "
                                f"instruction ({member_name}) and is refused."
                            )
                        field_stack.append([])
                    elif ft == "separate":
                        if field_stack and field_stack[-1] is not None:
                            buf = field_stack[-1]
                            field_stack[-1] = None
                            if buf:
                                _validate_word_field_instruction(
                                    "".join(buf), member_name, clean_name=clean_name
                                )
                    elif ft == "end":
                        if field_stack:
                            top = field_stack.pop()
                            if top is not None and top:
                                _validate_word_field_instruction(
                                    "".join(top), member_name, clean_name=clean_name
                                )
        if is_wml and local == "instrText":
            txt = _elem_text_iterative(elem)
            if field_stack and field_stack[-1] is not None:
                field_stack[-1].append(txt)
            elif para_stack:
                para_stack[-1].append(txt)
            else:
                orphan_buf.append(txt)

        if is_wml and local == "p":
            para_stack.append([])
            stack.append((elem, True))
        for child in reversed(list(elem)):
            stack.append((child, False))

    while field_stack:
        top = field_stack.pop()
        if top is not None and top:
            _validate_word_field_instruction("".join(top), member_name, clean_name=clean_name)
    if orphan_buf:
        _validate_word_field_instruction("".join(orphan_buf), member_name, clean_name=clean_name)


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


def _collect_reachable_opc_parts(
    start_part: str,
    *,
    exact: dict[str, tuple[str, bytes]],
    lower_map: dict[str, list[tuple[str, bytes]]],
    kind_label: str,
) -> set[str]:
    """Iteratively walk OPC relationships starting at ``start_part``."""
    visited: set[str] = {start_part.lower()}
    queue: list[str] = [start_part]
    while queue:
        current = queue.pop()
        rels_entry = _find_zip_member(_rels_path_for(current), exact, lower_map)
        if rels_entry is None:
            continue
        rels_name, rels_raw = rels_entry
        rels_root = _parse_safe_xml(rels_raw, rels_name, kind_label=kind_label)
        for elem in rels_root.iter():
            if _local_tag(elem.tag) != "Relationship":
                continue
            mode = (elem.attrib.get("TargetMode") or "").strip().lower()
            if mode == "external":
                continue
            target = elem.attrib.get("Target") or ""
            if not target:
                continue
            resolved = _resolve_rel_target(current, target, kind_label=kind_label)
            if resolved.lower() not in visited:
                visited.add(resolved.lower())
                queue.append(resolved)
    return visited


def validate_docx_bytes(
    data: bytes,
    filename: str = "upload.docx",
    *,
    change_table_limits: bool = False,
) -> None:
    """Validate an uploaded .docx: size <= 10 MB, 50 MB / 100x zip bomb, XML/DTD, safe fields."""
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
    exact, lower_map = _index_zip_entries(entries, clean_name=clean_name, kind_label="Word .docx")
    ct_entry = _find_zip_member("[Content_Types].xml", exact, lower_map)
    if ct_entry is None:
        raise UploadValidationError(
            f"File '{clean_name}' is missing required Word .docx structure."
        )

    ct_name, ct_raw = ct_entry
    overrides, defaults, override_list = _parse_content_types(
        ct_raw, ct_name, clean_name=clean_name, kind_label="Word .docx"
    )

    xml_roots: list[tuple[str, str, str | None, ET.Element]] = []
    for info, lower_name, raw in entries:
        ct = _lookup_content_type(lower_name, overrides, defaults)
        if lower_name.endswith(".rels"):
            _check_docx_relationships(raw, info.filename)
        elif _is_xml_member(lower_name, raw, ct):
            root = _parse_safe_xml(raw, info.filename, kind_label="Word .docx")
            xml_roots.append((info.filename, lower_name, ct, root))

    main_name, _main_raw = _resolve_office_document_part(
        exact=exact,
        lower_map=lower_map,
        overrides=overrides,
        defaults=defaults,
        override_list=override_list,
        expected_main_types=frozenset({_WML_MAIN_CONTENT_TYPE}),
        clean_name=clean_name,
        kind_label="Word .docx",
    )
    main_lower = main_name.replace("\\", "/").lower()
    reachable_parts = _collect_reachable_opc_parts(
        main_name, exact=exact, lower_map=lower_map, kind_label="Word .docx"
    )

    for orig_name, lower_name, ct, root in xml_roots:
        root_ns = _split_tag(root.tag)[0]
        is_wml_part = (
            lower_name == main_lower
            or lower_name in reachable_parts
            or lower_name.startswith("word/")
            or (ct is not None and "wordprocessingml" in ct)
            or root_ns in _WML_NAMESPACES
        )
        if is_wml_part:
            _check_docx_active_fields_and_altchunk(root, orig_name, clean_name=clean_name)
        if change_table_limits and lower_name == main_lower:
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
