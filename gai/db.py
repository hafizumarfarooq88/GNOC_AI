"""Database connection, audit helper and tamper-evident audit chain verification."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal, NamedTuple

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
    *,
    actor_type: Literal["system", "user", "agent"] = "system",
    fcr_id: int | None = None,
) -> AuditEntry:
    """Record an audit row in gai.audit_log.

    The BEFORE INSERT trigger on gai.audit_log is the sole writer of chain_seq,
    prev_hash and row_hash. Callers should make audit() the last write in a
    transaction because the trigger holds an advisory lock until commit.
    """
    obj_id_str = str(object_id) if object_id is not None else None
    detail_val = Jsonb(detail) if detail is not None else None

    query = """
        INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, fcr_id, detail)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        RETURNING id, row_hash
    """
    cur = conn.execute(query, (actor_type, actor, action, object_type, obj_id_str, fcr_id, detail_val))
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


def _read_anchor(anchor_file: Path) -> tuple[int, str]:
    """Return (chain_seq, row_hash) from the anchor file; raise ValueError if it is malformed."""
    doc = json.loads(anchor_file.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("anchor file is not a JSON object")
    seq = doc.get("chain_seq")
    row_hash = doc.get("row_hash")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise ValueError("anchor chain_seq is missing or not a non-negative integer")
    if not isinstance(row_hash, str):
        raise ValueError("anchor row_hash is missing or not a string")
    return seq, row_hash


def verify_audit_chain(
    conn: psycopg.Connection[Any],
    anchor_path: Path | str | None = DEFAULT_ANCHOR_PATH,
    dry_run: bool = False,
) -> AuditChainVerification:
    """Walk gai.audit_log in chain_seq order, verify hashes and anchor, and update the anchor.

    Rows are streamed through a server-side cursor, so memory use does not grow with the
    table. Any failure to read or write the anchor file is reported as a failed verification:
    a missing anchor update silently disables tail-truncation detection.
    """
    anchor_file = Path(anchor_path) if anchor_path is not None else None
    anchor_str = str(anchor_file) if anchor_file else None

    def failed(error: str, row_id: int | None = None, seq: int | None = None) -> AuditChainVerification:
        return AuditChainVerification(
            ok=False,
            row_count=row_count,
            head_chain_seq=head_seq,
            head_row_hash=head_hash,
            broken_row_id=row_id,
            broken_chain_seq=seq,
            error=error,
            anchor_path=anchor_str,
        )

    expected_seq = 1
    expected_prev = GENESIS_PREV_HASH
    row_count = 0
    head_seq = 0
    head_hash = GENESIS_PREV_HASH

    anchor: tuple[int, str] | None = None
    if anchor_file is not None and anchor_file.exists():
        try:
            anchor = _read_anchor(anchor_file)
        except (OSError, ValueError) as exc:
            return failed(f"unreadable anchor file {anchor_file}: {exc}")
    hash_at_anchor: str | None = None

    with conn.transaction(), conn.cursor(name="gai_audit_chain_walk") as cur:
        cur.itersize = 5000
        cur.execute(
            """
            SELECT id, chain_seq, at, actor_type, actor, action,
                   object_type, object_id, fcr_id, detail::text AS detail_text,
                   prev_hash, row_hash
              FROM gai.audit_log
             ORDER BY chain_seq ASC
            """
        )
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
                return failed(
                    f"chain_seq gap before row id={row_id} (chain_seq={chain_seq}): "
                    f"missing chain_seq {missing}",
                    int(row_id),
                    int(chain_seq),
                )

            if prev_hash != expected_prev:
                return failed(
                    f"prev_hash mismatch at row id={row_id} (chain_seq={chain_seq}): "
                    f"expected {expected_prev}, found {prev_hash}",
                    int(row_id),
                    int(chain_seq),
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
                return failed(
                    f"row_hash mismatch at row id={row_id} (chain_seq={chain_seq}): "
                    f"expected {computed_hash}, found {row_hash}",
                    int(row_id),
                    int(chain_seq),
                )

            row_count += 1
            head_seq = int(chain_seq)
            head_hash = str(row_hash)
            if anchor is not None and head_seq == anchor[0]:
                hash_at_anchor = head_hash
            expected_prev = head_hash
            expected_seq += 1

    # Tail truncation and rewrite detection against the saved anchor
    if anchor is not None:
        anchor_seq, anchor_hash = anchor
        if head_seq < anchor_seq:
            return failed(
                f"tail truncation detected: current head chain_seq={head_seq} is lower than "
                f"anchored chain_seq={anchor_seq} in {anchor_file}",
                seq=head_seq,
            )
        if anchor_seq > 0 and hash_at_anchor != anchor_hash:
            return failed(
                f"anchor hash mismatch at chain_seq={anchor_seq}: "
                f"anchored {anchor_hash}, found {hash_at_anchor}",
                seq=anchor_seq,
            )

    # Save the updated anchor unless --dry-run. A failed write is a failed run.
    if not dry_run and anchor_file is not None:
        tmp_anchor = anchor_file.with_suffix(".tmp")
        payload = {
            "chain_seq": head_seq,
            "row_hash": head_hash,
            "row_count": row_count,
            "verified_at": datetime.datetime.now(datetime.UTC).isoformat(),
        }
        try:
            anchor_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_anchor.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            tmp_anchor.replace(anchor_file)
        except OSError as exc:
            return failed(
                f"chain verified but the anchor file {anchor_file} could not be written ({exc}); "
                "tail truncation can't be detected until it is. Fix the permissions, pass "
                "--anchor-file, or use --dry-run to verify without updating the anchor"
            )

    return AuditChainVerification(
        ok=True,
        row_count=row_count,
        head_chain_seq=head_seq,
        head_row_hash=head_hash,
        anchor_path=anchor_str,
    )
