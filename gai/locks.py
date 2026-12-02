"""PostgreSQL advisory locking for per-device execution mutual exclusion."""

import hashlib
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from gai.logging import get_logger

logger = get_logger("gai.locks")


class DeviceBusyError(Exception):
    """Raised when a device advisory lock cannot be acquired within wait_s."""

    def __init__(
        self,
        kind: str,
        key: str,
        wait_s: float,
        *,
        holder: str | None = None,
    ) -> None:
        self.kind = kind
        self.key = key
        self.wait_s = wait_s
        self.holder = holder
        holder_part = f" (held by {holder})" if holder else ""
        super().__init__(f"Device {kind}:{key} is busy{holder_part} (lock not acquired within {wait_s}s)")


def _lookup_advisory_lock_holder(conn: Any, lock_id: int) -> str | None:
    """Best-effort lookup of the PostgreSQL session holding an advisory lock."""
    try:
        cur = conn.execute(
            """
            SELECT COALESCE(
                NULLIF(a.application_name, ''),
                a.usename || ' (pid ' || a.pid::text || ')'
            )
            FROM pg_locks l
            JOIN pg_stat_activity a ON a.pid = l.pid
            WHERE l.locktype = 'advisory'
              AND l.objsubid = 1  -- bigint key: high half in classid, low half in objid
              AND ((l.classid::bigint << 32) | l.objid::bigint) = %s
              AND l.granted = true
            LIMIT 1
            """,
            (lock_id,),
        )
        row = cur.fetchone()
        if row and isinstance(row[0], str) and row[0].strip():
            return row[0].strip()
    except Exception as exc:  # noqa: BLE001 - holder lookup must never mask DeviceBusyError
        logger.debug("Failed to look up advisory lock holder for %s: %s", lock_id, exc)
    return None


def hash_lock_key(kind: str, key: str) -> int:
    """Derive a signed 64-bit integer advisory lock key from kind and device key."""
    raw = f"{kind}:{key}".encode()
    digest = hashlib.sha256(raw).digest()[:8]
    return int.from_bytes(digest, byteorder="big", signed=True)


@contextmanager
def device_lock(conn: Any, kind: str, key: str, wait_s: float = 300) -> Iterator[int]:
    """Acquire a PostgreSQL advisory lock on kind:key, holding it for the duration of the block.

    If not acquired within wait_s seconds, raises DeviceBusyError.
    Releases the lock on context manager exit or exception.
    """
    lock_id = hash_lock_key(kind, key)
    deadline = time.monotonic() + wait_s
    acquired = False

    while True:
        cur = conn.execute("SELECT pg_try_advisory_lock(%s)", (lock_id,))
        row = cur.fetchone()
        if row and row[0]:
            acquired = True
            break
        if time.monotonic() >= deadline:
            break
        remaining = deadline - time.monotonic()
        time.sleep(min(1.0, max(0.05, remaining)))

    if not acquired:
        holder = _lookup_advisory_lock_holder(conn, lock_id)
        raise DeviceBusyError(kind, key, wait_s, holder=holder)

    try:
        yield lock_id
    finally:
        try:
            conn.execute("SELECT pg_advisory_unlock(%s)", (lock_id,))
        except Exception as exc:  # noqa: BLE001
            logger.debug("Failed to release advisory lock %s: %s", lock_id, exc)
