"""Backup manifest models, SHA-256 verification, pgBackRest info parsing, and time-based retention."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class BackupArtefact(BaseModel):
    """Encrypted artefact entry recorded inside ``manifest.json.age``."""

    model_config = ConfigDict(extra="forbid")

    filename: str = Field(min_length=1)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)


class BackupManifest(BaseModel):
    """Top-level manifest for one ``snapshots/<timestamp>/`` backup directory."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=1)
    created_at_utc: str = Field(min_length=1)
    gai_version: str = Field(min_length=1)
    pgbackrest_stanza: str = Field(default="gai", min_length=1)
    pgbackrest_backup_label: str = Field(min_length=1)
    openbao_init_included: bool = False
    artefacts: list[BackupArtefact] = Field(min_length=1)


class PgBackRestInfo(BaseModel):
    """Parsed subset of ``pgbackrest --output=json`` metadata needed for backup & restore."""

    model_config = ConfigDict(extra="forbid")

    stanza: str
    backup_labels: list[str]
    backup_timestamps: dict[str, tuple[int, int]]
    latest_backup_label: str | None = None
    wal_min: str | None = None
    wal_max: str | None = None


class RetentionDecision(BaseModel):
    """Ordered keep/prune snapshot lists ensuring the newest snapshot is never deleted."""

    model_config = ConfigDict(extra="forbid")

    keep: list[str]
    prune: list[str]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_manifest_and_checksums(snapshot_dir: str | Path, manifest: BackupManifest) -> None:
    """Verify every manifest artefact and ``SHA256SUMS`` entry matches on-disk ciphertext."""
    root = Path(snapshot_dir)
    sums_path = root / "SHA256SUMS"
    if not sums_path.is_file():
        raise ValueError(f"SHA256SUMS missing in {root}")

    sums_map: dict[str, str] = {}
    for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"Malformed SHA256SUMS line: {line}")
        sums_map[parts[1].strip()] = parts[0].lower()

    for entry in manifest.artefacts:
        if "/" in entry.filename or "\\" in entry.filename or entry.filename.startswith("."):
            raise ValueError(f"Invalid artefact filename in manifest: {entry.filename}")
        target = root / entry.filename
        if not target.is_file():
            raise ValueError(f"Missing backup artefact: {entry.filename}")
        actual = _sha256_file(target)
        if actual != entry.sha256.lower():
            raise ValueError(f"Manifest checksum mismatch for {entry.filename}")
        recorded_sum = sums_map.get(entry.filename)
        if recorded_sum != actual:
            raise ValueError(f"SHA256SUMS checksum mismatch for {entry.filename}")


def parse_pgbackrest_info(raw_json: str, *, stanza: str = "gai") -> PgBackRestInfo:
    """Parse ``pgbackrest --output=json`` output for the requested stanza."""
    payload = json.loads(raw_json)
    if not isinstance(payload, list):
        raise ValueError("Unexpected pgBackRest JSON structure (expected list)")
    entry = next((item for item in payload if isinstance(item, dict) and item.get("name") == stanza), None)
    if entry is None:
        raise ValueError(f"Stanza '{stanza}' not found in pgBackRest info output")

    labels: list[str] = []
    ranges: dict[str, tuple[int, int]] = {}
    for backup in entry.get("backup") or []:
        if not isinstance(backup, dict):
            continue
        label = str(backup.get("label") or "")
        if not label:
            continue
        labels.append(label)
        raw_ts = backup.get("timestamp")
        ts: dict[str, object] = raw_ts if isinstance(raw_ts, dict) else {}
        start_val = ts.get("start")
        stop_val = ts.get("stop")
        ranges[label] = (
            int(start_val) if isinstance(start_val, (int, str)) else 0,
            int(stop_val) if isinstance(stop_val, (int, str)) else 0,
        )

    archives = entry.get("archive")
    first_archive: dict[str, object] = {}
    if isinstance(archives, list) and archives and isinstance(archives[0], dict):
        first_archive = archives[0]
    return PgBackRestInfo(
        stanza=stanza,
        backup_labels=labels,
        backup_timestamps=ranges,
        latest_backup_label=labels[-1] if labels else None,
        wal_min=str(first_archive["min"]) if first_archive.get("min") else None,
        wal_max=str(first_archive["max"]) if first_archive.get("max") else None,
    )


def parse_utc_timestamp(value: str) -> datetime:
    """Parse an ISO-8601 / RFC3339 or ``YYYY-MM-DD HH:MM:SS`` UTC timestamp string."""
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def verify_restore_preflight(
    info: PgBackRestInfo,
    *,
    expected_label: str,
    until_utc: str | None = None,
    wal_latest_epoch: int | None = None,
) -> None:
    """Validate repo contains the snapshot's backup label and (if given) covers ``until_utc``."""
    if expected_label not in info.backup_labels:
        raise ValueError(
            f"Backup label '{expected_label}' not found in pgBackRest repo (found: {info.backup_labels})"
        )
    if not until_utc:
        return

    target_dt = parse_utc_timestamp(until_utc)
    target_epoch = int(target_dt.timestamp())
    b_start, _ = info.backup_timestamps.get(expected_label, (0, 0))
    earliest_start = min((s for s, _ in info.backup_timestamps.values() if s > 0), default=b_start)
    if earliest_start and target_epoch < earliest_start:
        raise ValueError(
            f"PITR target {until_utc} is earlier than backup range start epoch {earliest_start}"
        )
    if not info.wal_max:
        raise ValueError("pgBackRest repository contains no archived WAL segments for PITR --until")
    if wal_latest_epoch is not None and target_epoch > wal_latest_epoch:
        raise ValueError(
            f"PITR target {until_utc} exceeds latest archived WAL timestamp ({wal_latest_epoch})"
        )


def compute_retention_prune_list(
    snapshot_names: list[str],
    *,
    retention_days: int,
    now: datetime | None = None,
) -> RetentionDecision:
    """Partition ``YYYYMMDDTHHMMSSZ`` snapshots into keep/prune lists cleanly (Condition C5).

    Snapshots with age ``<= retention_days * 86400s`` are kept (e.g. 20 daily snapshots at
    14 days keep days 0..14 = 15 snapshots and prune days 15..19). The newest valid snapshot
    is always kept even when older than ``retention_days``.
    """
    if retention_days < 1:
        raise ValueError(f"retention_days must be >= 1 (got {retention_days})")

    ref_now = datetime.now(UTC) if now is None else now.astimezone(UTC)
    cutoff = ref_now - timedelta(days=retention_days)

    parsed: list[tuple[datetime, str]] = []
    for name in snapshot_names:
        try:
            dt = datetime.strptime(name, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        except ValueError:
            continue
        parsed.append((dt, name))

    parsed.sort(key=lambda item: item[0], reverse=True)
    keep: list[str] = []
    prune: list[str] = []
    for idx, (dt, name) in enumerate(parsed):
        if idx == 0 or dt >= cutoff:
            keep.append(name)
        else:
            prune.append(name)
    return RetentionDecision(keep=keep, prune=prune)


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GAI backup manifest helper CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_prune = sub.add_parser("prune-list")
    p_prune.add_argument("--retention-days", type=int, required=True)
    p_prune.add_argument("snapshots", nargs="*")

    p_info = sub.add_parser("latest-label")
    p_info.add_argument("--stanza", default="gai")
    p_info.add_argument("--info-file", required=True)

    p_pre = sub.add_parser("verify-preflight")
    p_pre.add_argument("--stanza", default="gai")
    p_pre.add_argument("--info-file", required=True)
    p_pre.add_argument("--expected-label", required=True)
    p_pre.add_argument("--until", default="")
    p_pre.add_argument("--wal-latest-epoch", type=int, default=-1)

    args = parser.parse_args(argv)
    if args.cmd == "prune-list":
        dec = compute_retention_prune_list(list(args.snapshots), retention_days=args.retention_days)
        for name in dec.prune:
            print(name)
        return 0
    if args.cmd == "latest-label":
        raw = Path(args.info_file).read_text(encoding="utf-8")
        info = parse_pgbackrest_info(raw, stanza=args.stanza)
        if not info.latest_backup_label:
            raise SystemExit("No pgBackRest backup label present")
        print(info.latest_backup_label)
        return 0
    if args.cmd == "verify-preflight":
        raw = Path(args.info_file).read_text(encoding="utf-8")
        info = parse_pgbackrest_info(raw, stanza=args.stanza)
        wal_ep = None if args.wal_latest_epoch < 0 else args.wal_latest_epoch
        verify_restore_preflight(
            info,
            expected_label=args.expected_label,
            until_utc=args.until or None,
            wal_latest_epoch=wal_ep,
        )
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv[1:]))
