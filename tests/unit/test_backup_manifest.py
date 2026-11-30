"""Unit tests for WP-10 T8 backup manifest verification, pgBackRest JSON parsing, and C5 retention."""
from __future__ import annotations

import hashlib
import json
import pathlib
from datetime import UTC, datetime, timedelta

import pytest

from gai.backup.manifest import (
    BackupArtefact,
    BackupManifest,
    compute_retention_prune_list,
    parse_pgbackrest_info,
    verify_manifest_and_checksums,
    verify_restore_preflight,
)


def _sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_backup_manifest_round_trip_and_tamper_detection(tmp_path: pathlib.Path) -> None:
    snap_dir = tmp_path / "snapshots" / "20261129T021500Z"
    snap_dir.mkdir(parents=True)

    art1 = snap_dir / "openbao-snapshot.snap.age"
    art2 = snap_dir / "pgbackrest-cipher.pass.age"
    art1.write_bytes(b"age-encrypted-openbao-snapshot")
    art2.write_bytes(b"age-encrypted-cipher-pass")

    manifest = BackupManifest(
        schema_version=1,
        created_at_utc="2026-11-29T02:15:00Z",
        gai_version="0.1.0",
        pgbackrest_stanza="gai",
        pgbackrest_backup_label="20261129-021500F",
        openbao_init_included=True,
        artefacts=[
            BackupArtefact(filename=art1.name, sha256=_sha256(art1), size_bytes=len(art1.read_bytes())),
            BackupArtefact(filename=art2.name, sha256=_sha256(art2), size_bytes=len(art2.read_bytes())),
        ],
    )
    sums = snap_dir / "SHA256SUMS"
    sums.write_text(
        f"{_sha256(art1)}  {art1.name}\n{_sha256(art2)}  {art2.name}\n",
        encoding="utf-8",
    )

    verify_manifest_and_checksums(snap_dir, manifest)

    # Planted tamper: flip one byte in encrypted artefact while keeping filename.
    art1.write_bytes(b"age-encrypted-openbao-TAMPERED")
    with pytest.raises(ValueError, match=r"SHA256SUMS|checksum mismatch"):
        verify_manifest_and_checksums(snap_dir, manifest)


def test_parse_pgbackrest_info_and_preflight_c2() -> None:
    sample_info = [
        {
            "name": "gai",
            "status": {"code": 0, "message": "ok"},
            "archive": [
                {"id": "16-1", "min": "000000010000000000000001", "max": "000000010000000000000010"}
            ],
            "backup": [
                {
                    "label": "20261129-021500F",
                    "type": "full",
                    "timestamp": {"start": 1795918500, "stop": 1795918560},
                }
            ],
        }
    ]
    parsed = parse_pgbackrest_info(json.dumps(sample_info))
    assert parsed.stanza == "gai"
    assert parsed.latest_backup_label == "20261129-021500F"
    assert parsed.backup_labels == ["20261129-021500F"]
    assert parsed.wal_min == "000000010000000000000001"
    assert parsed.wal_max == "000000010000000000000010"

    # C2 pre-flight: matching label and valid PITR target pass.
    verify_restore_preflight(
        parsed,
        expected_label="20261129-021500F",
        until_utc="2026-11-29T02:20:00Z",
        wal_latest_epoch=1795918900,
    )

    # C2 pre-flight: missing label fails before touching volumes.
    with pytest.raises(ValueError, match="not found in pgBackRest repo"):
        verify_restore_preflight(parsed, expected_label="20261128-999999F")

    # C2 pre-flight: --until before backup start fails cleanly.
    with pytest.raises(ValueError, match="earlier than backup"):
        verify_restore_preflight(
            parsed,
            expected_label="20261129-021500F",
            until_utc="2026-11-29T02:10:00Z",
            wal_latest_epoch=1795918900,
        )

    # C2 pre-flight: --until beyond archived WAL latest timestamp fails cleanly.
    with pytest.raises(ValueError, match="exceeds latest archived WAL"):
        verify_restore_preflight(
            parsed,
            expected_label="20261129-021500F",
            until_utc="2026-11-29T03:00:00Z",
            wal_latest_epoch=1795918900,
        )


def test_retention_pruning_c5_daily_snapshots_and_single_old_snapshot() -> None:
    """C5: 20 daily snapshots @ 14d keeps boundary 0..14 (15 snapshots) and prunes 15..19; single 30d snapshot is kept."""
    now = datetime(2026, 11, 29, 2, 15, 0, tzinfo=UTC)

    # 20 daily snapshots: 0..19 days old.
    twenty_snaps = [
        (now - timedelta(days=d)).strftime("%Y%m%dT%H%M%SZ")
        for d in range(20)
    ]
    decision_20 = compute_retention_prune_list(twenty_snaps, retention_days=14, now=now)
    # Age <= 14 days keeps days 0..14 (15 snapshots at the 14-day boundary) and prunes days 15..19 (5).
    assert len(decision_20.keep) == 15
    assert len(decision_20.prune) == 5
    assert decision_20.keep[0] == twenty_snaps[0]  # newest always kept
    assert set(decision_20.prune) == set(twenty_snaps[15:])

    # Single snapshot that is 30 days old MUST still be kept (never leave zero snapshots).
    old_single = [(now - timedelta(days=30)).strftime("%Y%m%dT%H%M%SZ")]
    decision_single = compute_retention_prune_list(old_single, retention_days=14, now=now)
    assert decision_single.keep == old_single
    assert decision_single.prune == []

    with pytest.raises(ValueError, match="retention_days"):
        compute_retention_prune_list(old_single, retention_days=0, now=now)
