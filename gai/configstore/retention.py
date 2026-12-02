"""Retention policy evaluation and pruning for config_versions, show_outputs, and gzip files."""
from __future__ import annotations

import datetime
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import psycopg
from pydantic import BaseModel, ConfigDict, Field

from gai.configstore.store import default_configs_root, raw_sibling_relative_path, resolve_stored_path
from gai.db import audit
from gai.logging import get_logger

logger = get_logger("gai.configstore.retention")


class RetentionPolicy(BaseModel):
    """Policy parameters loaded from ``gai.retention_policy``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    keep_every_days: int = 90
    keep_weekly_days: int = 365
    keep_monthly: bool = True
    min_latest_versions: int = 10
    protect_fcr_linked: bool = True
    protect_drift_resolved: bool = True


class RetentionCandidate(BaseModel):
    """One stored config version or show output considered for retention pruning."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: int
    group_key: tuple[Any, ...]
    collected_at: datetime.datetime
    storage_path: str
    protected: bool = False


class RetentionSummary(BaseModel):
    """Summary of a retention run (dry-run or applied)."""

    model_config = ConfigDict(extra="forbid")

    dry_run: bool
    config_versions_evaluated: int = 0
    config_versions_deleted: int = 0
    config_version_ids: list[int] = Field(default_factory=list)
    show_outputs_evaluated: int = 0
    show_outputs_deleted: int = 0
    show_output_ids: list[int] = Field(default_factory=list)
    files_deleted: int = 0
    deleted_paths: list[str] = Field(default_factory=list)


def select_prunable_items(
    items: Sequence[RetentionCandidate],
    *,
    policy: RetentionPolicy,
    now: datetime.datetime,
    min_latest: int,
) -> tuple[list[RetentionCandidate], list[RetentionCandidate]]:
    """Partition ``items`` into ``(keep, delete)`` per ``group_key`` according to ``policy``."""
    by_group: dict[tuple[Any, ...], list[RetentionCandidate]] = defaultdict(list)
    for item in items:
        by_group[item.group_key].append(item)

    keep: list[RetentionCandidate] = []
    delete: list[RetentionCandidate] = []

    every_cutoff = now - datetime.timedelta(days=policy.keep_every_days)
    weekly_cutoff = now - datetime.timedelta(days=policy.keep_weekly_days)

    for group_items in by_group.values():
        ordered = sorted(group_items, key=lambda x: (x.collected_at, x.id), reverse=True)
        seen_weeks: set[tuple[int, int]] = set()
        seen_months: set[tuple[int, int]] = set()

        for idx, cand in enumerate(ordered):
            ts_utc = cand.collected_at.astimezone(datetime.UTC)
            if idx < min_latest or cand.protected or ts_utc >= every_cutoff:
                keep.append(cand)
                continue

            if ts_utc >= weekly_cutoff:
                iso = ts_utc.isocalendar()
                wk_key = (iso.year, iso.week)
                if wk_key not in seen_weeks:
                    seen_weeks.add(wk_key)
                    keep.append(cand)
                else:
                    delete.append(cand)
                continue

            if policy.keep_monthly:
                mo_key = (ts_utc.year, ts_utc.month)
                if mo_key not in seen_months:
                    seen_months.add(mo_key)
                    keep.append(cand)
                else:
                    delete.append(cand)
            else:
                delete.append(cand)

    return keep, delete


def load_retention_policy(conn: psycopg.Connection[Any]) -> RetentionPolicy:
    """Load the ``default`` retention policy row from ``gai.retention_policy``."""
    row = conn.execute(
        """
        SELECT keep_every_days, keep_weekly_days, keep_monthly,
               min_latest_versions, protect_fcr_linked, protect_drift_resolved
          FROM gai.retention_policy
         WHERE name = 'default'
        """
    ).fetchone()
    if row is None:
        return RetentionPolicy()
    return RetentionPolicy(
        keep_every_days=int(row[0]),
        keep_weekly_days=int(row[1]),
        keep_monthly=bool(row[2]),
        min_latest_versions=int(row[3]),
        protect_fcr_linked=bool(row[4]),
        protect_drift_resolved=bool(row[5]),
    )


def _unlink_if_unreferenced(
    conn: psycopg.Connection[Any],
    *,
    configs_root: Path,
    storage_paths: Sequence[str],
    table: str,
) -> list[str]:
    deleted_files: list[str] = []
    for rel_path in sorted(set(storage_paths)):
        if not rel_path:
            continue
        if table == "gai.config_versions":
            still_used = conn.execute(
                "SELECT EXISTS (SELECT 1 FROM gai.config_versions WHERE storage_path = %s)",
                (rel_path,),
            ).fetchone()
        elif table == "gai.show_outputs":
            still_used = conn.execute(
                "SELECT EXISTS (SELECT 1 FROM gai.show_outputs WHERE storage_path = %s)",
                (rel_path,),
            ).fetchone()
        else:
            raise ValueError(f"Unsupported retention table {table!r}")
        if still_used and still_used[0]:
            continue

        for candidate_rel in (rel_path, raw_sibling_relative_path(rel_path)):
            try:
                p = resolve_stored_path(configs_root, candidate_rel)
            except ValueError as exc:
                logger.warning("Skipping unsafe storage_path %r during retention: %s", candidate_rel, exc)
                continue
            if p.is_file():
                p.unlink()
                deleted_files.append(str(p))
    return deleted_files


def apply_retention(
    conn: psycopg.Connection[Any],
    *,
    configs_root: Path | None = None,
    dry_run: bool = True,
    now: datetime.datetime | None = None,
    actor: str = "retention",
) -> RetentionSummary:
    """Evaluate and optionally prune old ``config_versions`` and ``show_outputs`` + backing files."""
    root = configs_root or default_configs_root()
    effective_now = (now or datetime.datetime.now(datetime.UTC)).astimezone(datetime.UTC)
    policy = load_retention_policy(conn)

    # 1. Config versions
    cv_rows = conn.execute(
        """
        SELECT cv.id,
               COALESCE(cv.device_id, cv.manager_id) AS target_id,
               CASE WHEN cv.device_id IS NOT NULL THEN 'device' ELSE 'manager' END AS target_type,
               cv.kind,
               cv.collected_at,
               cv.storage_path,
               COALESCE(cardinality(cv.matched_fcr_ids), 0) > 0 AS fcr_linked,
               EXISTS (
                 SELECT 1 FROM gai.drift_resolutions dr
                  WHERE dr.config_version_id = cv.id
                     OR dr.reverted_by_version_id = cv.id
               ) AS drift_resolved
          FROM gai.config_versions cv
         ORDER BY target_type, target_id, cv.kind, cv.collected_at DESC, cv.id DESC
        """
    ).fetchall()

    cv_candidates: list[RetentionCandidate] = []
    for r in cv_rows:
        is_protected = (policy.protect_fcr_linked and bool(r[6])) or (
            policy.protect_drift_resolved and bool(r[7])
        )
        cv_candidates.append(
            RetentionCandidate(
                id=int(r[0]),
                group_key=(str(r[2]), int(r[1]), str(r[3])),
                collected_at=r[4],
                storage_path=str(r[5]),
                protected=is_protected,
            )
        )

    _cv_keep, cv_delete = select_prunable_items(
        cv_candidates,
        policy=policy,
        now=effective_now,
        min_latest=policy.min_latest_versions,
    )

    # 2. Show outputs (keep at least latest 1 per device + command)
    so_rows = conn.execute(
        """
        SELECT so.id, so.device_id, so.command, so.collected_at, so.storage_path
          FROM gai.show_outputs so
         ORDER BY so.device_id, so.command, so.collected_at DESC, so.id DESC
        """
    ).fetchall()

    so_candidates = [
        RetentionCandidate(
            id=int(r[0]),
            group_key=(int(r[1]), str(r[2])),
            collected_at=r[3],
            storage_path=str(r[4]),
            protected=False,
        )
        for r in so_rows
    ]
    _so_keep, so_delete = select_prunable_items(
        so_candidates,
        policy=policy,
        now=effective_now,
        min_latest=1,
    )

    if dry_run:
        return RetentionSummary(
            dry_run=True,
            config_versions_evaluated=len(cv_candidates),
            config_versions_deleted=len(cv_delete),
            config_version_ids=[c.id for c in cv_delete],
            show_outputs_evaluated=len(so_candidates),
            show_outputs_deleted=len(so_delete),
            show_output_ids=[s.id for s in so_delete],
            files_deleted=0,
            deleted_paths=[],
        )

    deleted_cv_ids: list[int] = []
    deleted_cv_paths: list[str] = []
    deleted_so_ids: list[int] = []
    deleted_so_paths: list[str] = []

    with conn.transaction():
        if cv_delete:
            cand_ids = [c.id for c in cv_delete]
            del_rows = conn.execute(
                """
                DELETE FROM gai.config_versions
                 WHERE id = ANY(%s)
                   AND NOT gai.config_version_protected(id)
                RETURNING id, storage_path
                """,
                (cand_ids,),
            ).fetchall()
            deleted_cv_ids = [int(r[0]) for r in del_rows]
            deleted_cv_paths = [str(r[1]) for r in del_rows]

        if so_delete:
            cand_so_ids = [s.id for s in so_delete]
            del_so = conn.execute(
                "SELECT deleted_id, storage_path FROM gai.worker_delete_show_outputs(%s, %s)",
                (cand_so_ids, effective_now),
            ).fetchall()
            deleted_so_ids = [int(r[0]) for r in del_so]
            deleted_so_paths = [str(r[1]) for r in del_so]

        if deleted_cv_ids or deleted_so_ids:
            audit(
                conn,
                actor,
                "config.retention_applied",
                object_type="retention_policy",
                object_id="default",
                detail={
                    "config_versions_deleted": len(deleted_cv_ids),
                    "show_outputs_deleted": len(deleted_so_ids),
                },
                actor_type="system",
            )

    # Delete files ONLY after the DB transaction has committed and rows are gone.
    unlinked: list[str] = []
    if deleted_cv_paths:
        unlinked.extend(
            _unlink_if_unreferenced(
                conn,
                configs_root=root,
                storage_paths=deleted_cv_paths,
                table="gai.config_versions",
            )
        )
    if deleted_so_paths:
        unlinked.extend(
            _unlink_if_unreferenced(
                conn,
                configs_root=root,
                storage_paths=deleted_so_paths,
                table="gai.show_outputs",
            )
        )

    return RetentionSummary(
        dry_run=False,
        config_versions_evaluated=len(cv_candidates),
        config_versions_deleted=len(deleted_cv_ids),
        config_version_ids=deleted_cv_ids,
        show_outputs_evaluated=len(so_candidates),
        show_outputs_deleted=len(deleted_so_ids),
        show_output_ids=deleted_so_ids,
        files_deleted=len(unlinked),
        deleted_paths=unlinked,
    )
