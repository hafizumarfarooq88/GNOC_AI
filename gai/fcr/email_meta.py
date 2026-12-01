"""Worker-only deterministic email metadata extractor for .eml, .msg, and .pdf (WP-11 T7).

Extracts sender, date (ISO-8601 UTC when parseable), and subject from uploaded
approval emails inside the Temporal worker. Uses stdlib ``email`` for .eml,
``olefile`` (MIT) for Outlook .msg, and ``pypdf`` (BSD-3-Clause) for .pdf.
Zero LLM calls; never imported by ``gai/api``.
"""
from __future__ import annotations

import email
import email.policy
import re
import struct
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

import olefile  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict
from pypdf import PdfReader

_OLE_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

# MAPI property stream names in Outlook .msg CFB containers (Unicode 0x001F and ANSI 0x001E)
_MSG_SUBJECT_STREAMS = ("__substg1.0_0037001F", "__substg1.0_0037001E")
_MSG_SENDER_NAME_STREAMS = ("__substg1.0_0C1A001F", "__substg1.0_0C1A001E")
_MSG_SENDER_EMAIL_STREAMS = (
    "__substg1.0_0C1F001F",
    "__substg1.0_0C1F001E",
    "__substg1.0_0065001F",
    "__substg1.0_0065001E",
    "__substg1.0_5D01001F",
    "__substg1.0_5D01001E",
)
_MSG_HEADERS_STREAMS = ("__substg1.0_007D001F", "__substg1.0_007D001E")

_PDF_DATE_RE = re.compile(
    r"^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(Z|[+-]\d{2}'?\d{2}'?)?"
)
_LINE_FROM_RE = re.compile(r"(?im)^from\s*:\s*(.+)$")
_LINE_SUBJECT_RE = re.compile(r"(?im)^subject\s*:\s*(.+)$")
_LINE_DATE_RE = re.compile(r"(?im)^(?:date|sent)\s*:\s*(.+)$")

# 1601-01-01 to 1970-01-01 in 100-nanosecond FILETIME intervals
_FILETIME_EPOCH_DIFF = 116444736000000000


class EmailMetadata(BaseModel):
    """Extracted approval email envelope fields."""

    model_config = ConfigDict(extra="forbid")

    sender: str | None = None
    sent_at: str | None = None
    subject: str | None = None


def _normalize_date(raw: str | None) -> str | None:
    if not raw:
        return None
    text = " ".join(raw.strip().split())
    if not text:
        return None

    m = _PDF_DATE_RE.match(text)
    if m:
        year = int(m.group(1))
        month = int(m.group(2) or 1)
        day = int(m.group(3) or 1)
        hour = int(m.group(4) or 0)
        minute = int(m.group(5) or 0)
        sec = int(m.group(6) or 0)
        tz_raw = (m.group(7) or "Z").replace("'", "")
        try:
            if tz_raw == "Z":
                dt = datetime(year, month, day, hour, minute, sec, tzinfo=UTC)
            else:
                sign = 1 if tz_raw[0] == "+" else -1
                off_h = int(tz_raw[1:3])
                off_m = int(tz_raw[3:5]) if len(tz_raw) >= 5 else 0
                from datetime import timedelta, timezone

                tz = timezone(sign * timedelta(hours=off_h, minutes=off_m))
                dt = datetime(year, month, day, hour, minute, sec, tzinfo=tz).astimezone(UTC)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            return text

    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        pass

    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return text


def _read_mapi_text(ole: olefile.OleFileIO, names: tuple[str, ...]) -> str | None:
    for name in names:
        if ole.exists(name):
            raw = bytes(ole.openstream(name).read())
            encoding = "utf-16-le" if name.endswith("001F") else "latin-1"
            val = raw.decode(encoding, errors="replace").replace("\x00", "").strip()
            if val:
                return val
    return None


def _extract_filetime_from_properties(raw: bytes) -> str | None:
    # Outlook __properties_version1.0 root has 32-byte header followed by 16-byte property entries.
    # Property tag 0x00400039 (PR_CLIENT_SUBMIT_TIME, PT_SYSTIME=0x0040, id=0x0039)
    # or 0x00400E06 (PR_MESSAGE_DELIVERY_TIME).
    if len(raw) < 48:
        return None
    for offset in range(32, len(raw) - 15, 16):
        prop_tag, _flags, value = struct.unpack_from("<IIQ", raw, offset)
        prop_id = (prop_tag >> 16) & 0xFFFF
        prop_type = prop_tag & 0xFFFF
        if prop_type == 0x0040 and prop_id in (0x0039, 0x0E06) and value > _FILETIME_EPOCH_DIFF:
            unix_secs = (value - _FILETIME_EPOCH_DIFF) / 10_000_000.0
            try:
                dt = datetime.fromtimestamp(unix_secs, tz=UTC)
                return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            except (OverflowError, OSError, ValueError):
                continue
    return None


def _extract_eml(path: Path) -> EmailMetadata:
    raw = path.read_bytes()
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    sender = str(msg.get("From") or "").strip() or None
    subject = str(msg.get("Subject") or "").strip() or None
    sent_at = _normalize_date(str(msg.get("Date") or "").strip() or None)
    return EmailMetadata(sender=sender, sent_at=sent_at, subject=subject)


def _extract_msg(path: Path) -> EmailMetadata:
    with olefile.OleFileIO(str(path)) as ole:
        subject = _read_mapi_text(ole, _MSG_SUBJECT_STREAMS)
        sender_name = _read_mapi_text(ole, _MSG_SENDER_NAME_STREAMS)
        sender_email = _read_mapi_text(ole, _MSG_SENDER_EMAIL_STREAMS)
        headers_raw = _read_mapi_text(ole, _MSG_HEADERS_STREAMS)

        sent_at: str | None = None
        hdr_sender: str | None = None
        hdr_subject: str | None = None
        if headers_raw:
            hdr_msg = email.message_from_string(headers_raw, policy=email.policy.default)
            hdr_sender = str(hdr_msg.get("From") or "").strip() or None
            hdr_subject = str(hdr_msg.get("Subject") or "").strip() or None
            sent_at = _normalize_date(str(hdr_msg.get("Date") or "").strip() or None)

        if not sent_at and ole.exists("__properties_version1.0"):
            sent_at = _extract_filetime_from_properties(ole.openstream("__properties_version1.0").read())

        sender: str | None = None
        if sender_name and sender_email and sender_email.lower() not in sender_name.lower():
            sender = f"{sender_name} <{sender_email}>"
        else:
            sender = sender_email or sender_name or hdr_sender

        return EmailMetadata(
            sender=sender,
            sent_at=sent_at,
            subject=subject or hdr_subject,
        )


def _extract_pdf(path: Path) -> EmailMetadata:
    reader = PdfReader(str(path))
    info = reader.metadata
    sender = str(info.get("/Author") or "").strip() or None if info else None
    subject = str(info.get("/Title") or "").strip() or None if info else None
    created_raw = str(info.get("/CreationDate") or "").strip() or None if info else None
    sent_at = _normalize_date(created_raw)

    # Fallback: check printed email header lines on the first two pages when PDF Info lacks fields.
    if not (sender and subject and sent_at):
        text_parts: list[str] = []
        for page in reader.pages[:2]:
            txt = page.extract_text() or ""
            if txt:
                text_parts.append(txt)
        body = "\n".join(text_parts)
        if not sender:
            m = _LINE_FROM_RE.search(body)
            if m:
                sender = m.group(1).strip() or None
        if not subject:
            m = _LINE_SUBJECT_RE.search(body)
            if m:
                subject = m.group(1).strip() or None
        if not sent_at:
            m = _LINE_DATE_RE.search(body)
            if m:
                sent_at = _normalize_date(m.group(1))

    return EmailMetadata(sender=sender, sent_at=sent_at, subject=subject)


def extract_email_metadata(path: Path, media_type: str | None = None) -> EmailMetadata:
    """Extract sender, sent_at, and subject from an .eml, .msg, or .pdf approval file."""
    mt = (media_type or "").lower().strip()
    ext = path.suffix.lower()
    if mt == "message/rfc822" or (not mt and ext == ".eml"):
        return _extract_eml(path)
    if mt == "application/vnd.ms-outlook" or (not mt and ext == ".msg"):
        return _extract_msg(path)
    if mt == "application/pdf" or (not mt and ext == ".pdf"):
        return _extract_pdf(path)
    raise ValueError(f"Unsupported email metadata type: {media_type or ext}")


def build_test_msg_bytes(
    *,
    sender: str,
    subject: str,
    date_rfc2822: str,
) -> bytes:
    """Build a minimal valid MS-CFB (.msg) file in memory for deterministic unit/API tests."""
    # Encode standard MAPI Unicode streams padded to 4096 bytes so regular FAT sectors apply
    # without needing a separate MiniStream container; trailing NULs are stripped on read.
    streams: list[tuple[str, bytes]] = [
        ("__substg1.0_0037001F", subject.encode("utf-16-le")),
        ("__substg1.0_0C1F001F", sender.encode("utf-16-le")),
        (
            "__substg1.0_007D001F",
            f"From: {sender}\r\nSubject: {subject}\r\nDate: {date_rfc2822}\r\n\r\n".encode("utf-16-le"),
        ),
    ]

    sector_size = 512
    # Sector 0: FAT; Sector 1: Directory (4 entries x 128B); Sectors 2..: stream data (4096B each)
    fat_sector = 0
    dir_sector = 1
    first_data_sector = 2

    fat = [0xFFFFFFFF] * 128
    fat[fat_sector] = 0xFFFFFFFD  # FATSECT
    fat[dir_sector] = 0xFFFFFFFE  # ENDOFCHAIN

    dir_entries: list[bytes] = []
    # Entry 0: Root Entry (64+2+1+1+4+4+4+16+4+8+8+4+8 = 128 bytes)
    root_name = "Root Entry".encode("utf-16-le") + b"\x00\x00"
    dir_entries.append(
        struct.pack(
            "<64sHBBIII16sIQQIQ",
            root_name.ljust(64, b"\x00"),
            len(root_name),
            5,  # STGTY_ROOT
            1,  # black
            0xFFFFFFFF,  # left
            0xFFFFFFFF,  # right
            1,  # child = entry 1
            b"\x00" * 16,
            0,
            0,
            0,
            0xFFFFFFFE,  # startingSectorLocation
            0,
        )
    )

    data_sectors: list[bytes] = []
    cur_sec = first_data_sector
    for idx, (name, raw_payload) in enumerate(streams, start=1):
        padded = raw_payload.ljust(4096, b"\x00")
        start_sec = cur_sec
        for offset in range(0, len(padded), sector_size):
            data_sectors.append(padded[offset : offset + sector_size])
            fat[cur_sec] = cur_sec + 1 if offset + sector_size < len(padded) else 0xFFFFFFFE
            cur_sec += 1

        left = 0xFFFFFFFF
        right = idx + 1 if idx < len(streams) else 0xFFFFFFFF
        enc_name = name.encode("utf-16-le") + b"\x00\x00"
        dir_entries.append(
            struct.pack(
                "<64sHBBIII16sIQQIQ",
                enc_name.ljust(64, b"\x00"),
                len(enc_name),
                2,  # STGTY_STREAM
                1,  # black
                left,
                right,
                0xFFFFFFFF,
                b"\x00" * 16,
                0,
                0,
                0,
                start_sec,
                len(padded),
            )
        )

    if len(fat) != 128 or cur_sec > 128:
        raise ValueError("Test MSG streams exceed 1 FAT sector")
    while len(dir_entries) < 4:
        dir_entries.append(b"\x00" * 128)

    fat_bytes = struct.pack("<128I", *fat)
    dir_bytes = b"".join(dir_entries)

    difat = [fat_sector] + [0xFFFFFFFF] * 108
    header = struct.pack(
        "<8s16sHHHHH6sIIIIIIIII109I",
        _OLE_SIGNATURE,
        b"\x00" * 16,
        0x003E,
        0x0003,
        0xFFFE,
        9,
        6,
        b"\x00" * 6,
        0,
        1,
        dir_sector,
        0,
        4096,
        0xFFFFFFFE,
        0,
        0xFFFFFFFE,
        0,
        *difat,
    )
    return header + fat_bytes + dir_bytes + b"".join(data_sectors)
