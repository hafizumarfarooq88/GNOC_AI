"""T12 lab gate D-3: the portal opens a backup job by its workflow id, backup-<run id>."""
from __future__ import annotations

import pytest

from gai.api.read_store import parse_backup_job_ref

RUN = "f411a7cb-0000-4000-8000-000000000001"


@pytest.mark.parametrize(
    ("ref", "expected"),
    [
        ("231", 231),
        (f"backup-{RUN}", RUN),
        (RUN, RUN),
        (f"  {RUN.upper()}  ", RUN),
        ("backup-231", 231),
    ],
)
def test_accepted_job_references(ref: str, expected: int | str) -> None:
    assert parse_backup_job_ref(ref) == expected


@pytest.mark.parametrize("ref", ["", "   ", "backup-", "backup-nope", "job-231", "-1", "1.5", "../231"])
def test_refused_job_references(ref: str) -> None:
    assert parse_backup_job_ref(ref) is None
