"""Database connection, audit helper and tamper-evident audit chain verification."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, NamedTuple

import psycopg
from psycopg.types.json import Jsonb
from pydantic import BaseModel

from gai.config import get_settings

GENESIS_PREV_HASH = "0" * 64
DEFAULT_ANCHOR_PATH = Path(
    os.environ.get("GAI_AUDIT_ANCHOR_FILE", "/var/lib/gai-jobs/audit-chain-anchor.json")
)


class AuditEntry(NamedTuple):
    """Identifier and hash of a newly recorded audit_log row."""

    id: int
    row_hash: str


class AuditChainVerification(BaseModel):
    """Result of verifying the tamper-evident hash chain in gai.audit_log."""

    ok: bool
    row_count: int
    head_chain_seq: int
    head_row_hash: str
    broken_row_id: int | None = None
    broken_chain_seq: int | None = None
    error: str | None = None
    anchor_path: str | None = None


@contextmanager
def connect(url: str | None = None) -> Iterator[psycopg.Connection[Any]]:
    """Provide a managed psycopg 3 database connection."""
    db_url = url or get_settings().gai_database_url
    if not db_url:
        raise ValueError("GAI_DATABASE_URL is not set")

    clean_url = db_url.replace("postgresql+psycopg://", "postgresql://")
    with psycopg.connect(clean_url) as conn:
        yield conn


def audit(
    conn: psycopg.Connection[Any],
    actor: str,
    action: str,
    object_type: str | None = None,
    object_id: str | int | None = None,
    detail: dict[str, Any] | None = None,
) -> AuditEntry:
    """Record an audit row in gai.audit_log with actor_type='system'.

    The BEFORE INSERT trigger on gai.audit_log is the sole writer of chain_seq,
    prev_hash and row_hash. Callers should make audit() the last write in a
    transaction because the trigger holds an advisory lock until commit.
    """
    obj_id_str = str(object_id) if object_id is not None else None
    detail_val = Jsonb(detail) if detail is not None else None

    query = """
        INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, detail)
        VALUES ('system', %s, %s, %s, %s, %s)
        RETURNING id, row_hash
    """
    cur = conn.execute(query, (actor, action, object_type, obj_id_str, detail_val))
    row = cur.fetchone()
    if not row:
        return AuditEntry(id=0, row_hash="")
    return AuditEntry(id=int(row[0]), row_hash=str(row[1]))


def _pg_escape_json_string(value: str) -> str:
    """Encode a Python string identically to PostgreSQL jsonb::text (escape_json).

    PostgreSQL escapes \\b, \\f, \\n, \\r, \\t, \\", \\\\ and any remaining control character
    U+0000..U+001F as \\u00XX, leaving all non-ASCII UTF-8 characters unescaped.
    """
    return json.dumps(value, ensure_ascii=False)


def canonical_audit_row_json(
    *,
    row_id: int,
    chain_seq: int,
    at: datetime.datetime,
    actor_type: str,
    actor: str,
    action: str,
    object_type: str | None,
    object_id: str | None,
    fcr_id: int | None,
    detail_text: str | None,
) -> str:
    """Build the canonical JSON string for an audit_log row in pure Python.

    Matches PostgreSQL's jsonb_build_object(...)::text rule:
    - Top-level keys are ordered by (len(key_utf8_bytes), key_utf8_bytes).
    - Scalar values are JSON-encoded; detail_text (selected via detail::text)
      is inserted verbatim, or "null" when SQL NULL.
    """
    at_utc = at.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    rendered_fields: dict[str, str] = {
        "id": str(int(row_id)),
        "chain_seq": str(int(chain_seq)),
        "at": _pg_escape_json_string(at_utc),
        "actor_type": _pg_escape_json_string(actor_type),
        "actor": _pg_escape_json_string(actor),
        "action": _pg_escape_json_string(action),
        "object_type": "null" if object_type is None else _pg_escape_json_string(object_type),
        "object_id": "null" if object_id is None else _pg_escape_json_string(object_id),
        "fcr_id": "null" if fcr_id is None else str(int(fcr_id)),
        "detail": "null" if detail_text is None else detail_text,
    }
    ordered = sorted(
        rendered_fields.items(),
        key=lambda kv: (len(kv[0].encode("utf-8")), kv[0].encode("utf-8")),
    )
    return "{" + ", ".join(f"{_pg_escape_json_string(k)}: {v}" for k, v in ordered) + "}"


def compute_audit_row_hash(prev_hash: str, canonical_json: str) -> str:
    """Compute sha256(prev_hash || canonical_json) as a 64-character hex string."""
    return hashlib.sha256((prev_hash + canonical_json).encode("utf-8")).hexdigest()


def verify_audit_chain(
    conn: psycopg.Connection[Any],
    anchor_path: Path | str | None = DEFAULT_ANCHOR_PATH,
    dry_run: bool = False,
) -> AuditChainVerification:
    """Walk gai.audit_log in chain_seq order, verify hashes and anchor, and update the anchor."""
    anchor_file = Path(anchor_path) if anchor_path is not None else None
    cur = conn.execute(
        """
        SELECT id, chain_seq, at, actor_type, actor, action,
               object_type, object_id, fcr_id, detail::text AS detail_text,
               prev_hash, row_hash
          FROM gai.audit_log
         ORDER BY chain_seq ASC
        """
    )

    expected_seq = 1
    expected_prev = GENESIS_PREV_HASH
    row_count = 0
    head_seq = 0
    head_hash = GENESIS_PREV_HASH
    hashes_by_seq: dict[int, str] = {}

    for row in cur:
        (
            row_id,
            chain_seq,
            at,
            actor_type,
            actor,
            action,
            object_type,
            object_id,
            fcr_id,
            detail_text,
            prev_hash,
            row_hash,
        ) = row

        if chain_seq != expected_seq:
            missing = (
                f"{expected_seq}"
                if chain_seq == expected_seq + 1
                else f"{expected_seq}..{chain_seq - 1}"
            )
            return AuditChainVerification(
                ok=False,
                row_count=row_count,
                head_chain_seq=head_seq,
                head_row_hash=head_hash,
                broken_row_id=int(row_id),
                broken_chain_seq=int(chain_seq),
                error=(
                    f"chain_seq gap before row id={row_id} (chain_seq={chain_seq}): "
                    f"missing chain_seq {missing}"
                ),
                anchor_path=str(anchor_file) if anchor_file else None,
            )

        if prev_hash != expected_prev:
            return AuditChainVerification(
                ok=False,
                row_count=row_count,
                head_chain_seq=head_seq,
                head_row_hash=head_hash,
                broken_row_id=int(row_id),
                broken_chain_seq=int(chain_seq),
                error=(
                    f"prev_hash mismatch at row id={row_id} (chain_seq={chain_seq}): "
                    f"expected {expected_prev}, found {prev_hash}"
                ),
                anchor_path=str(anchor_file) if anchor_file else None,
            )

        canonical = canonical_audit_row_json(
            row_id=int(row_id),
            chain_seq=int(chain_seq),
            at=at,
            actor_type=str(actor_type),
            actor=str(actor),
            action=str(action),
            object_type=str(object_type) if object_type is not None else None,
            object_id=str(object_id) if object_id is not None else None,
            fcr_id=int(fcr_id) if fcr_id is not None else None,
            detail_text=str(detail_text) if detail_text is not None else None,
        )
        computed_hash = compute_audit_row_hash(str(prev_hash), canonical)
        if row_hash != computed_hash:
            return AuditChainVerification(
                ok=False,
                row_count=row_count,
                head_chain_seq=head_seq,
                head_row_hash=head_hash,
                broken_row_id=int(row_id),
                broken_chain_seq=int(chain_seq),
                error=(
                    f"row_hash mismatch at row id={row_id} (chain_seq={chain_seq}): "
                    f"expected {computed_hash}, found {row_hash}"
                ),
                anchor_path=str(anchor_file) if anchor_file else None,
            )

        row_count += 1
        head_seq = int(chain_seq)
        head_hash = str(row_hash)
        hashes_by_seq[head_seq] = head_hash
        expected_prev = head_hash
        expected_seq += 1

    # Check tail truncation and anchor consistency if an anchor file already exists
    if anchor_file is not None and anchor_file.is_file():
        try:
            anchor_doc = json.loads(anchor_file.read_text(encoding="utf-8"))
            anchor_seq = int(anchor_doc.get("chain_seq", 0))
            anchor_hash = str(anchor_doc.get("row_hash", ""))
        except (OSError, ValueError, TypeError) as exc:
            return AuditChainVerification(
                ok=False,
                row_count=row_count,
                head_chain_seq=head_seq,
                head_row_hash=head_hash,
                error=f"unreadable anchor file {anchor_file}: {exc}",
                anchor_path=str(anchor_file),
            )

        if head_seq < anchor_seq:
            return AuditChainVerification(
                ok=False,
                row_count=row_count,
                head_chain_seq=head_seq,
                head_row_hash=head_hash,
                broken_chain_seq=head_seq,
                error=(
                    f"tail truncation detected: current head chain_seq={head_seq} is lower than "
                    f"anchored chain_seq={anchor_seq} in {anchor_file}"
                ),
                anchor_path=str(anchor_file),
            )

        if anchor_seq > 0 and hashes_by_seq.get(anchor_seq) != anchor_hash:
            return AuditChainVerification(
                ok=False,
                row_count=row_count,
                head_chain_seq=head_seq,
                head_row_hash=head_hash,
                broken_chain_seq=anchor_seq,
                error=(
                    f"anchor hash mismatch at chain_seq={anchor_seq}: "
                    f"anchored {anchor_hash}, found {hashes_by_seq.get(anchor_seq)}"
                ),
                anchor_path=str(anchor_file),
            )

    # Save updated anchor unless --dry-run
    if not dry_run and anchor_file is not None:
        try:
            anchor_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_anchor = anchor_file.with_suffix(".tmp")
            payload = {
                "chain_seq": head_seq,
                "row_hash": head_hash,
                "row_count": row_count,
                "verified_at": datetime.datetime.now(datetime.UTC).isoformat(),
            }
            tmp_anchor.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            tmp_anchor.replace(anchor_file)
        except OSError:
            # When run by an unprivileged user without write access to /var/lib/gai-jobs,
            # only fail if an explicit non-default anchor path was given.
            if anchor_file != DEFAULT_ANCHOR_PATH:
                raise

    return AuditChainVerification(
        ok=True,
        row_count=row_count,
        head_chain_seq=head_seq,
        head_row_hash=head_hash,
        anchor_path=str(anchor_file) if anchor_file else None,
    )
