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

    def __init__(self, kind: str, key: str, wait_s: float) -> None:
        self.kind = kind
        self.key = key
        self.wait_s = wait_s
        super().__init__(f"Device {kind}:{key} is busy (lock not acquired within {wait_s}s)")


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
        raise DeviceBusyError(kind, key, wait_s)

    try:
        yield lock_id
    finally:
        try:
            conn.execute("SELECT pg_advisory_unlock(%s)", (lock_id,))
        except Exception as exc:  # noqa: BLE001
            logger.debug("Failed to release advisory lock %s: %s", lock_id, exc)
