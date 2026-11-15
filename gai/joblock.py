"""One scheduled GAI job at a time on this server (the NetBox sync and the FCR inbox).

A file lock, so it needs no database: a second job finds it taken, says so and exits, and the next
timer run picks the work up. The lock goes away with the process, even if it crashes.
"""
from __future__ import annotations

import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

LOCK = Path(os.environ.get("GAI_JOB_LOCK", "output/.gai-jobs.lock"))


@contextmanager
def job_lock(name: str, path: Path = LOCK) -> Iterator[bool]:
    """Yields True if this job holds the lock, False if another job is running."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+", encoding="utf-8") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        fh.seek(0)
        fh.truncate()
        fh.write(f"{name} pid {os.getpid()}\n")
        fh.flush()
        try:
            yield True
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def holder(path: Path = LOCK) -> str:
    try:
        return path.read_text(encoding="utf-8").strip() or "another GAI job"
    except OSError:
        return "another GAI job"
