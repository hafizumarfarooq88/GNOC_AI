"""Database tests for WP-20 T10 migration 0017 (api_resolve_drift, report indexes, EXPLAIN)."""
from __future__ import annotations

import datetime
import os
import pathlib
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest
from psycopg import errors

from gai.api.read_store import PostgresReadStore
from gai.db import verify_audit_chain

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
_GAI_API_TEST_PW = "gai-api-test-pw-only"
_GAI_WORKER_TEST_PW = "gai-worker-test-pw-only"

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")


def _clean_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def _role_url(role: str, pw: str) -> str:
    assert URL is not None
    parsed = urlparse(_clean_url(URL))
    host_port = parsed.hostname or "127.0.0.1"
    if parsed.port:
        host_port = f"{host_port}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=f"{role}:{pw}@{host_port}"))


def _alembic(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    assert URL is not None
    env = dict(os.environ, GAI_DATABASE_URL=URL)
    return subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(DB_DIR / "alembic.ini"), *args],
        check=check,
        env=env,
        capture_output=True,
        text=True,
    )


@pytest.fixture(scope="module")
def db() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    assert URL is not None
    with psycopg.connect(_clean_url(URL), autocommit=True) as c:
        c.execute("SELECT set_config('gai.api_db_pw', %s, false)", (_GAI_API_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_api_role.sql").read_text(encoding="utf-8"))
        c.execute("SELECT set_config('gai.worker_db_pw', %s, false)", (_GAI_WORKER_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_worker_role.sql").read_text(encoding="utf-8"))
        _alembic("upgrade", "head")
        yield c


@contextmanager
def _clean_test_rows(db: psycopg.Connection[tuple[Any, ...]]) -> Iterator[None]:
    def _wipe() -> None:
        db.execute(
            "SET session_replication_role = replica; "
            "DELETE FROM gai.drift_resolutions; "
            "DELETE FROM gai.show_outputs; "
            "DELETE FROM gai.backup_job_devices; "
            "DELETE FROM gai.backup_jobs; "
            "DELETE FROM gai.config_versions; "
            "DELETE FROM gai.runs; "
            "DELETE FROM gai.fcrs; "
            "DELETE FROM gai.devices; "
            "DELETE FROM gai.managers; "
            "SET session_replication_role = DEFAULT;"
        )

    _wipe()
    try:
        yield
    finally:
        _wipe()


def test_migration_0017_up_down_up_and_grants(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    """Migration 0017 round-trips cleanly and grants api_resolve_drift strictly to gai_api."""
    _alembic("downgrade", "0016")
    with psycopg.connect(_clean_url(URL or "")) as c:
        fn_cnt = c.execute(
            """
            SELECT count(*)
              FROM pg_proc p
              JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = 'gai' AND p.proname = 'api_resolve_drift'
            """
        ).fetchone()
    assert fn_cnt == (0,)

    _alembic("upgrade", "head")

    rows = db.execute(
        """
        SELECT r.rolname
          FROM pg_proc p
          JOIN pg_namespace n ON n.oid = p.pronamespace
          JOIN pg_roles r ON has_function_privilege(r.oid, p.oid, 'EXECUTE')
         WHERE n.nspname = 'gai'
           AND p.proname = 'api_resolve_drift'
           AND r.rolname IN ('gai_api', 'gai_worker')
        """
    ).fetchall()
    assert {str(r[0]) for r in rows} == {"gai_api"}


def test_api_resolve_drift_validation_append_only_and_audit(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """api_resolve_drift validates inputs, inserts append-only rows, and writes audit_log."""
    with _clean_test_rows(db):
        dev_id = db.execute(
            """
            INSERT INTO gai.devices (name, platform, role, site, mgmt_host, enabled)
            VALUES ('sw-drift-t10', 'iosxe', 'switch', 'DC1', '192.0.2.50', true)
            RETURNING id
            """
        ).fetchone()[0]
        other_dev_id = db.execute(
            """
            INSERT INTO gai.devices (name, platform, role, site, mgmt_host, enabled)
            VALUES ('sw-other-t10', 'iosxe', 'switch', 'DC1', '192.0.2.51', true)
            RETURNING id
            """
        ).fetchone()[0]
        fcr_id = db.execute(
            """
            INSERT INTO gai.fcrs (
              source, sd_ticket, email_subject, gcr_number, gnoc_cr_number,
              fcr_number, summary, requester, status, business_reason, rule_owner
            )
            VALUES (
              'word_upload', 'SD-7001', 'Approved', 'GCR-7001', 'GNOC-CR-7001',
              'FCR-7001', 'Switch VLAN change', 'NetOps', 'approved', 'Lab test', 'Platform Owner'
            )
            RETURNING id
            """
        ).fetchone()[0]

        v1 = db.execute(
            """
            INSERT INTO gai.config_versions
              (device_id, kind, normalised_sha256, raw_sha256, size, storage_path, os_version, drift)
            VALUES (%s, 'running', %s, %s, 100, 'sw-drift-t10/running/2026/v1.txt.gz', '17.9.4', false)
            RETURNING id
            """,
            (dev_id, "1" * 64, "1" * 64),
        ).fetchone()[0]
        v2 = db.execute(
            """
            INSERT INTO gai.config_versions
              (device_id, kind, normalised_sha256, raw_sha256, size, storage_path, os_version, previous_version_id, changed_lines, drift)
            VALUES (%s, 'running', %s, %s, 120, 'sw-drift-t10/running/2026/v2.txt.gz', '17.9.4', %s, 3, true)
            RETURNING id
            """,
            (dev_id, "2" * 64, "2" * 64, v1),
        ).fetchone()[0]
        v3 = db.execute(
            """
            INSERT INTO gai.config_versions
              (device_id, kind, normalised_sha256, raw_sha256, size, storage_path, os_version, previous_version_id, changed_lines, drift)
            VALUES (%s, 'running', %s, %s, 100, 'sw-drift-t10/running/2026/v3.txt.gz', '17.9.4', %s, 3, false)
            RETURNING id
            """,
            (dev_id, "3" * 64, "3" * 64, v2),
        ).fetchone()[0]
        v_other = db.execute(
            """
            INSERT INTO gai.config_versions
              (device_id, kind, normalised_sha256, raw_sha256, size, storage_path, os_version, drift)
            VALUES (%s, 'running', %s, %s, 100, 'sw-other-t10/running/2026/v1.txt.gz', '17.9.4', false)
            RETURNING id
            """,
            (other_dev_id, "4" * 64, "4" * 64),
        ).fetchone()[0]

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            # Direct table writes remain refused for gai_api.
            with pytest.raises(errors.InsufficientPrivilege):
                aconn.execute(
                    "INSERT INTO gai.drift_resolutions (config_version_id, resolution, reason, resolved_by) "
                    "VALUES (%s, 'expected', 'bypass', 'alice')",
                    (v2,),
                )
            aconn.rollback()

            # Invalid cases raise clear exceptions.
            for stmt, params in (
                ("SELECT gai.api_resolve_drift(%s, 'expected', NULL, NULL, '   ', 'alice')", (v2,)),
                ("SELECT gai.api_resolve_drift(%s, 'expected', NULL, NULL, 'valid reason', '   ')", (v2,)),
                ("SELECT gai.api_resolve_drift(%s, 'linked_fcr', NULL, NULL, NULL, 'alice')", (v2,)),
                ("SELECT gai.api_resolve_drift(%s, 'linked_fcr', 999999, NULL, NULL, 'alice')", (v2,)),
                ("SELECT gai.api_resolve_drift(%s, 'reverted', NULL, %s, NULL, 'alice')", (v2, v2)),
                ("SELECT gai.api_resolve_drift(%s, 'reverted', NULL, %s, NULL, 'alice')", (v2, v_other)),
                ("SELECT gai.api_resolve_drift(999999, 'expected', NULL, NULL, 'nope', 'alice')", ()),
            ):
                with pytest.raises(errors.RaiseException):
                    aconn.execute(stmt, params)
                aconn.rollback()

            # Valid 'expected' resolution succeeds and writes audit row.
            res1 = aconn.execute(
                "SELECT gai.api_resolve_drift(%s, 'expected', NULL, NULL, 'Planned maintenance rotation', 'alice.engineer')",
                (v2,),
            ).fetchone()[0]
            assert res1 > 0
            aconn.commit()

            # Append-only: a second resolution for the same version (e.g. linked_fcr or reverted) appends without updating.
            res2 = aconn.execute(
                "SELECT gai.api_resolve_drift(%s, 'linked_fcr', %s, NULL, 'Matched retrospective FCR', 'bob.senior')",
                (v2, fcr_id),
            ).fetchone()[0]
            assert res2 > res1
            aconn.commit()

            res3 = aconn.execute(
                "SELECT gai.api_resolve_drift(%s, 'reverted', NULL, %s, 'Rolled back cleanly', 'bob.senior')",
                (v2, v3),
            ).fetchone()[0]
            assert res3 > res2
            aconn.commit()

        # Verify audit chain integrity and rows.
        res_rows = db.execute(
            "SELECT id, resolution, resolved_by FROM gai.drift_resolutions WHERE config_version_id = %s ORDER BY id ASC",
            (v2,),
        ).fetchall()
        assert [(r[1], r[2]) for r in res_rows] == [
            ("expected", "alice.engineer"),
            ("linked_fcr", "bob.senior"),
            ("reverted", "bob.senior"),
        ]

        audit_rows = db.execute(
            """
            SELECT actor_type, actor, action, object_type, object_id, fcr_id
              FROM gai.audit_log
             WHERE action = 'config.drift_resolved' AND object_id = %s
             ORDER BY id ASC
            """,
            (str(v2),),
        ).fetchall()
        assert len(audit_rows) == 3
        assert audit_rows[0] == ("user", "alice.engineer", "config.drift_resolved", "config_version", str(v2), None)
        assert audit_rows[1] == ("user", "bob.senior", "config.drift_resolved", "config_version", str(v2), fcr_id)
        assert verify_audit_chain(db, anchor_path=None, dry_run=True).ok is True


def test_read_store_reports_devices_and_explain_no_seq_scan(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Report queries and device enrichment use bounded indexed plans (no Seq Scan) as gai_api."""
    now = datetime.datetime.now(datetime.UTC)
    with _clean_test_rows(db):
        d1 = db.execute(
            """
            INSERT INTO gai.devices (name, platform, role, site, mgmt_host, enabled, backup_enabled)
            VALUES ('sw-rep-01', 'iosxe', 'switch', 'DC1', '192.0.2.60', true, true)
            RETURNING id
            """
        ).fetchone()[0]
        d2 = db.execute(
            """
            INSERT INTO gai.devices (name, platform, role, site, mgmt_host, enabled, backup_enabled, not_configured_reason)
            VALUES ('sw-never-01', 'nxos', 'switch', 'DC2', '192.0.2.61', true, false, 'Missing gai_cred_ref in NetBox')
            RETURNING id
            """
        ).fetchone()[0]
        v1 = db.execute(
            """
            INSERT INTO gai.config_versions
              (device_id, kind, collected_at, normalised_sha256, raw_sha256, size, storage_path, os_version, changed_lines, drift)
            VALUES (%s, 'running', %s, %s, %s, 100, 'sw-rep-01/running/2026/v1.txt.gz', '17.9.4', 0, false)
            RETURNING id
            """,
            (d1, now - datetime.timedelta(days=10), "a" * 64, "a" * 64),
        ).fetchone()[0]
        v2 = db.execute(
            """
            INSERT INTO gai.config_versions
              (device_id, kind, collected_at, normalised_sha256, raw_sha256, size, storage_path, os_version, previous_version_id, changed_lines, drift)
            VALUES (%s, 'running', %s, %s, %s, 120, 'sw-rep-01/running/2026/v2.txt.gz', '17.9.4', %s, 4, true)
            RETURNING id
            """,
            (d1, now - datetime.timedelta(days=8), "b" * 64, "b" * 64, v1),
        ).fetchone()[0]
        job_id = db.execute(
            """
            INSERT INTO gai.backup_jobs (kind, trigger, actor, requested_device_count, started_at, status)
            VALUES ('config', 'portal', 'alice', 2, %s, 'running')
            RETURNING id
            """,
            (now - datetime.timedelta(hours=2),),
        ).fetchone()[0]
        db.execute(
            """
            INSERT INTO gai.backup_job_devices (job_id, device_id, status, started_at, finished_at, version_id)
            VALUES (%s, %s, 'stored', %s, %s, %s)
            """,
            (job_id, d1, now - datetime.timedelta(hours=2), now - datetime.timedelta(hours=1), v2),
        )
        db.execute(
            """
            INSERT INTO gai.backup_job_devices (job_id, device_id, status, error_class, error_message, started_at, finished_at)
            VALUES (%s, %s, 'failed', 'TimeoutError', 'SSH connect timeout', %s, %s)
            """,
            (job_id, d2, now - datetime.timedelta(hours=2), now - datetime.timedelta(hours=1)),
        )
        db.execute(
            "UPDATE gai.backup_jobs SET status = 'partial', finished_at = %s WHERE id = %s",
            (now - datetime.timedelta(hours=1), job_id),
        )

        store = PostgresReadStore(_role_url("gai_api", _GAI_API_TEST_PW))
        try:
            devs = store.list_devices(role="switch", include_managers=True, limit=50)
            by_name = {d.name: d for d in devs}
            assert by_name["sw-rep-01"].has_unresolved_drift is True
            assert by_name["sw-rep-01"].os_version == "17.9.4"
            assert by_name["sw-rep-01"].last_backup_status == "stored"
            assert by_name["sw-never-01"].not_configured_reason == "Missing gai_cred_ref in NetBox"

            reports = store.get_backup_reports(limit=50, days=30)
            assert any(item.version_id == v2 for item in reports.changed_since_last_backup)
            assert any(item.version_id == v2 and item.unresolved and item.age_days >= 7 for item in reports.unexpected_changes)
            assert any(item.device_name == "sw-never-01" and item.status == "failed" for item in reports.failures_24h)
            assert any(item.name == "sw-never-01" for item in reports.never_backed_up)

            # Resolve drift via API store helper and verify report reflects resolution.
            res = store.resolve_drift(
                version_id=v2,
                resolution="expected",
                reason="Checked in lab",
                actor="alice.engineer",
            )
            assert res.config_version_id == v2
            reports_after = store.get_backup_reports(limit=50, days=30)
            drift_row = next(item for item in reports_after.unexpected_changes if item.version_id == v2)
            assert drift_row.unresolved is False
            assert drift_row.resolution is not None
            assert drift_row.resolution.resolution == "expected"
        finally:
            store.close()

        # EXPLAIN with enable_seqscan = off as gai_api: zero Seq Scan on large tables.
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            aconn.execute("SET LOCAL enable_seqscan = off")
            explain_queries = [
                (
                    "changed_since_last_backup",
                    """
                    SELECT cv.id, cv.collected_at, cv.changed_lines
                      FROM gai.config_versions cv
                     WHERE cv.changed_lines > 0
                       AND cv.collected_at >= now() - interval '30 days'
                     ORDER BY cv.collected_at DESC, cv.id DESC
                     LIMIT 50
                    """,
                    ("config_versions",),
                ),
                (
                    "unexpected_drift",
                    """
                    SELECT cv.id, cv.collected_at, dr.id
                      FROM gai.config_versions cv
                      LEFT JOIN LATERAL (
                        SELECT id, resolution
                          FROM gai.drift_resolutions
                         WHERE config_version_id = cv.id
                         ORDER BY resolved_at DESC, id DESC
                         LIMIT 1
                      ) dr ON true
                     WHERE cv.drift = true
                     ORDER BY cv.collected_at DESC, cv.id DESC
                     LIMIT 50
                    """,
                    ("config_versions", "drift_resolutions"),
                ),
                (
                    "unresolved_drift (QA T10)",
                    """
                    SELECT cv.id FROM gai.config_versions cv
                     WHERE cv.drift = true
                       AND NOT EXISTS (
                         SELECT 1 FROM gai.drift_resolutions dr WHERE dr.config_version_id = cv.id
                       )
                     ORDER BY cv.collected_at DESC, cv.id DESC
                     LIMIT 50
                    """,
                    ("config_versions", "drift_resolutions"),
                ),
                (
                    "resolved_drift (QA T10)",
                    """
                    SELECT cv.id FROM gai.config_versions cv
                     WHERE cv.drift = true
                       AND cv.collected_at >= now() - make_interval(days => 30)
                       AND EXISTS (
                         SELECT 1 FROM gai.drift_resolutions dr WHERE dr.config_version_id = cv.id
                       )
                     ORDER BY cv.collected_at DESC, cv.id DESC
                     LIMIT 50
                    """,
                    ("config_versions", "drift_resolutions"),
                ),
                (
                    "unresolved_drift_count (QA T10)",
                    """
                    SELECT COUNT(*) FROM (
                      SELECT cv.collected_at FROM gai.config_versions cv
                       WHERE cv.drift = true
                         AND NOT EXISTS (
                           SELECT 1 FROM gai.drift_resolutions dr WHERE dr.config_version_id = cv.id
                         )
                       LIMIT 10001
                    ) capped
                    """,
                    ("config_versions", "drift_resolutions"),
                ),
                (
                    "failures_24h",
                    """
                    SELECT bjd.id, bjd.status, bjd.finished_at
                      FROM gai.backup_job_devices bjd
                     WHERE bjd.status IN ('failed', 'skipped_busy', 'unsupported')
                       AND bjd.finished_at >= now() - interval '24 hours'
                     ORDER BY bjd.finished_at DESC, bjd.id DESC
                     LIMIT 50
                    """,
                    ("backup_job_devices",),
                ),
            ]
            for label, sql_stmt, forbidden_seq in explain_queries:
                plan = "\n".join(
                    str(r[0]) for r in aconn.execute(f"EXPLAIN {sql_stmt}").fetchall()
                )
                for tbl in forbidden_seq:
                    assert f"Seq Scan on {tbl}" not in plan, f"{label}: unexpected Seq Scan on {tbl}\n{plan}"
