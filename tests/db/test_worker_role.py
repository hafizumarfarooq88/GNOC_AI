"""Database privilege and least-privilege role tests for WP-10 T6 (gai_worker) and worker_idempotency."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest
from psycopg import errors, sql

from gai.db import audit, verify_audit_chain
from gai.worker.ledger import PostgresExecutionLedger
from gai.worker.models import ScriptRunOutput

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
API_ROLE_SQL = DB_DIR / "ensure_gai_api_role.sql"
WORKER_ROLE_SQL = DB_DIR / "ensure_gai_worker_role.sql"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
_GAI_WORKER_TEST_PW = "gai-worker-test-pw-only"

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")

# Every table and view in schema gai MUST appear here explicitly.
EXPECTED_GAI_WORKER_TABLE_PRIVILEGES: dict[str, frozenset[str]] = {
    "managers": frozenset(),
    "devices": frozenset(),
    "collector_runs": frozenset(),
    "device_licenses": frozenset(),
    "device_license_current": frozenset(),
    "snapshots": frozenset(),
    "fcrs": frozenset(),
    "fcr_intents": frozenset(),
    "fcr_attachments": frozenset(),
    "fcr_attachment_metadata": frozenset({"SELECT", "INSERT", "UPDATE"}),
    "change_items": frozenset({"SELECT"}),  # plus column-level INSERT and UPDATE (status, error) (AUDIT-T2-1)
    "netstate_snapshots": frozenset({"SELECT", "INSERT"}),
    "topology_links": frozenset({"SELECT", "INSERT"}),
    "multichassis_pairs": frozenset({"SELECT", "INSERT"}),
    "topology_drift": frozenset({"SELECT"}),
    "network_check_results": frozenset({"SELECT", "INSERT"}),
    "coverage_results": frozenset(),
    "plans": frozenset(),
    "plan_changes": frozenset(),
    "approvals": frozenset(),
    "executions": frozenset(),
    "execution_checks": frozenset(),
    "rollbacks": frozenset(),
    "audit_log": frozenset({"SELECT", "INSERT"}),
    "settings": frozenset(),
    "knowledge_chunks": frozenset(),
    "worker_idempotency": frozenset({"SELECT", "INSERT", "UPDATE"}),
    "integration_settings": frozenset({"SELECT"}),
    "integration_checks": frozenset({"SELECT", "INSERT"}),
    "runs": frozenset({"SELECT", "INSERT", "UPDATE"}),
    "run_steps": frozenset({"SELECT", "INSERT", "UPDATE"}),
    "run_step_lines": frozenset({"SELECT", "INSERT"}),
    "artifacts": frozenset({"SELECT", "INSERT"}),
    "backup_schedules": frozenset({"SELECT"}),
    "backup_jobs": frozenset({"SELECT", "INSERT", "UPDATE"}),
    "backup_job_devices": frozenset({"SELECT", "INSERT", "UPDATE"}),
    "config_versions": frozenset({"SELECT", "INSERT", "DELETE"}),
    "show_command_sets": frozenset({"SELECT"}),
    "show_outputs": frozenset({"SELECT", "INSERT"}),
    "retention_policy": frozenset({"SELECT"}),
    "drift_resolutions": frozenset({"SELECT", "INSERT"}),
    "alembic_version": frozenset(),
}


def _clean_pg_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def _worker_url(superuser_url: str, password: str) -> str:
    parsed = urlparse(_clean_pg_url(superuser_url))
    host_port = parsed.hostname or "127.0.0.1"
    if parsed.port:
        host_port = f"{host_port}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=f"gai_worker:{password}@{host_port}"))


def _alembic(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, GAI_DATABASE_URL=URL or "")
    return subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(DB_DIR / "alembic.ini"), *args],
        check=check,
        env=env,
        capture_output=True,
        text=True,
    )


@contextmanager
def _connect_as_worker() -> Iterator[psycopg.Connection[tuple[object, ...]]]:
    assert URL is not None
    with psycopg.connect(_worker_url(URL, _GAI_WORKER_TEST_PW)) as conn:
        yield conn


@pytest.fixture(scope="module", autouse=True)
def ensured_worker_role_and_migrated() -> None:
    assert URL is not None
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        conn.execute("SELECT set_config('gai.api_db_pw', %s, true)", ("gai-api-test-pw-only",))
        conn.execute(API_ROLE_SQL.read_text(encoding="utf-8"))  # type: ignore[arg-type]
        conn.execute("SELECT set_config('gai.worker_db_pw', %s, true)", (_GAI_WORKER_TEST_PW,))
        conn.execute(WORKER_ROLE_SQL.read_text(encoding="utf-8"))  # type: ignore[arg-type]
    _alembic("upgrade", "head")


def test_gai_worker_role_attributes_and_zero_ownership() -> None:
    """Worker DB account has no superuser/DDL flags and owns zero objects."""
    assert URL is not None
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        row = conn.execute(
            """
            SELECT rolcanlogin, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolbypassrls
              FROM pg_roles
             WHERE rolname = 'gai_worker'
            """
        ).fetchone()
        assert row == (True, False, False, False, False, False)

        owned_schemas = conn.execute(
            "SELECT count(*) FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner WHERE r.rolname = 'gai_worker'"
        ).fetchone()
        owned_rels = conn.execute(
            "SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner WHERE r.rolname = 'gai_worker'"
        ).fetchone()
        owned_procs = conn.execute(
            "SELECT count(*) FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE r.rolname = 'gai_worker'"
        ).fetchone()
    assert owned_schemas == (0,)
    assert owned_rels == (0,)
    assert owned_procs == (0,)


def test_gai_worker_exact_privileges_match_expected_table() -> None:
    """Every table/view in schema gai matches EXPECTED_GAI_WORKER_TABLE_PRIVILEGES."""
    assert URL is not None
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        rows = conn.execute(
            """
            SELECT table_name
              FROM information_schema.tables
             WHERE table_schema = 'gai'
             ORDER BY table_name
            """
        ).fetchall()
        actual_relations = {str(r[0]) for r in rows}
        assert actual_relations == set(EXPECTED_GAI_WORKER_TABLE_PRIVILEGES.keys())

        grant_rows = conn.execute(
            """
            SELECT table_name, privilege_type
              FROM information_schema.role_table_grants
             WHERE grantee = 'gai_worker'
               AND table_schema = 'gai'
            """
        ).fetchall()
        seq_rows = conn.execute(
            """
            SELECT object_name, privilege_type
              FROM information_schema.usage_privileges
             WHERE grantee = 'gai_worker'
               AND object_schema = 'gai'
               AND object_type = 'SEQUENCE'
            """
        ).fetchall()

    actual: dict[str, set[str]] = {name: set() for name in EXPECTED_GAI_WORKER_TABLE_PRIVILEGES}
    for tbl, priv in grant_rows:
        actual.setdefault(str(tbl), set()).add(str(priv))

    assert {k: frozenset(v) for k, v in actual.items()} == EXPECTED_GAI_WORKER_TABLE_PRIVILEGES
    assert {(str(s), str(p)) for s, p in seq_rows} == {
        ("artifacts_id_seq", "USAGE"),
        ("audit_log_id_seq", "USAGE"),
        ("backup_job_devices_id_seq", "USAGE"),
        ("backup_jobs_id_seq", "USAGE"),
        ("change_items_id_seq", "USAGE"),
        ("config_versions_id_seq", "USAGE"),
        ("drift_resolutions_id_seq", "USAGE"),
        ("integration_checks_id_seq", "USAGE"),
        ("multichassis_pairs_id_seq", "USAGE"),
        ("netstate_snapshots_id_seq", "USAGE"),
        ("network_check_results_id_seq", "USAGE"),
        ("run_step_lines_id_seq", "USAGE"),
        ("run_steps_id_seq", "USAGE"),
        ("show_outputs_id_seq", "USAGE"),
        ("topology_links_id_seq", "USAGE"),
    }


def test_gai_worker_idempotency_and_audit_chain_insert_end_to_end() -> None:
    """PostgresExecutionLedger works end-to-end as least-privilege gai_worker and preserves audit chain."""
    assert URL is not None
    dsn = _worker_url(URL, _GAI_WORKER_TEST_PW)
    ledger = PostgresExecutionLedger(dsn)
    exec_key = f"wf-db-{uuid.uuid4().hex}:run1:act1"

    rec1 = ledger.begin_attempt(
        exec_key,
        workflow_id="wf-db-test",
        workflow_run_id="run1",
        activity_id="act1",
        script_name="netbox-ip-address-check.py",
        attempt=1,
    )
    assert rec1.status == "running"
    assert rec1.attempt == 1

    # Simulated retry after kill mid-run returns the prior running record (attempt=1)
    # while advancing the stored row attempt to 2.
    rec2 = ledger.begin_attempt(
        exec_key,
        workflow_id="wf-db-test",
        workflow_run_id="run1",
        activity_id="act1",
        script_name="netbox-ip-address-check.py",
        attempt=2,
    )
    assert rec2.status == "running"
    assert rec2.attempt == 1
    with _connect_as_worker() as conn:
        stored_attempt = conn.execute(
            "SELECT attempt FROM gai.worker_idempotency WHERE execution_key = %s",
            (exec_key,),
        ).fetchone()
    assert stored_attempt == (2,)

    out = ScriptRunOutput(
        run_id="wf-db-test",
        script="netbox-ip-address-check.py",
        ok=True,
        exit_code=0,
        result={"collector": "netbox-ip-address-check"},
        channel="gai:run:wf-db-test",
        step_lines_published=3,
    )
    ledger.complete_attempt(
        exec_key,
        output=out,
        actor="system",
        actor_type="system",
        detail={"workflow_id": "wf-db-test", "exit_code": 0},
    )

    # Attempt 3 sees completed row and returns persisted output.
    rec3 = ledger.begin_attempt(
        exec_key,
        workflow_id="wf-db-test",
        workflow_run_id="run1",
        activity_id="act1",
        script_name="netbox-ip-address-check.py",
        attempt=3,
    )
    assert rec3.status == "completed"
    assert rec3.result is not None
    assert rec3.result["ok"] is True

    exec_key_int = f"wf-db-int-{uuid.uuid4().hex}:run1:act1"
    ledger.begin_attempt(
        exec_key_int,
        workflow_id="wf-db-int",
        workflow_run_id="run1",
        activity_id="act1",
        script_name="fake-non-retry.py",
        attempt=1,
    )
    ledger.mark_interrupted(
        exec_key_int,
        actor="system",
        actor_type="system",
        detail={"workflow_id": "wf-db-int", "prior_attempt": 1},
        error="interrupted mid-run",
    )
    with _connect_as_worker() as conn:
        int_row = conn.execute(
            "SELECT status FROM gai.worker_idempotency WHERE execution_key = %s",
            (exec_key_int,),
        ).fetchone()
    assert int_row == ("interrupted",)

    with psycopg.connect(_clean_pg_url(URL)) as admin_conn:
        assert verify_audit_chain(admin_conn, anchor_path=None, dry_run=True).ok is True


def test_gai_worker_refused_destructive_audit_log_and_ddl_operations() -> None:
    """Worker account cannot tamper with audit_log, alter triggers, run DDL, or mutate other tables."""
    assert URL is not None
    with _connect_as_worker() as conn:
        e = audit(conn, "worker", "worker.t6_guard", actor_type="system")

    statements = [
        ("UPDATE gai.audit_log SET actor = 'tamper' WHERE id = %s", (e.id,)),
        ("DELETE FROM gai.audit_log WHERE id = %s", (e.id,)),
        ("TRUNCATE gai.audit_log", None),
        ("ALTER TABLE gai.audit_log DISABLE TRIGGER audit_log_chain", None),
        ("DELETE FROM gai.worker_idempotency", None),
        ("CREATE TABLE gai.evil_t6 (id int)", None),
        ("DROP TABLE gai.worker_idempotency", None),
        ("SELECT count(*) FROM gai.alembic_version", None),
        ("SELECT count(*) FROM gai.approvals", None),
        ("UPDATE gai.plans SET status = 'approved' WHERE id = 1", None),
        ("INSERT INTO gai.plans (fcr_id, intent_id, version, schema_version, plan, plan_sha256) VALUES (1, 1, 1, '1', '{}'::jsonb, '00')", None),
        ("INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload) VALUES (1, 1, 1, 'switch_cli_block', '{}'::jsonb)", None),
        ("UPDATE gai.network_check_results SET verdict = 'ok' WHERE id = 1", None),
        ("DELETE FROM gai.network_check_results WHERE id = 1", None),
    ]
    for stmt, params in statements:
        with _connect_as_worker() as conn, pytest.raises(errors.InsufficientPrivilege):
            conn.execute(sql.SQL(stmt), params)  # type: ignore[arg-type]


def test_migration_0006_fails_with_clear_message_when_worker_role_missing() -> None:
    """Migration 0006 refuses cleanly if gai_worker role is absent."""
    assert URL is not None
    _alembic("downgrade", "0005")
    renamed = False
    try:
        with psycopg.connect(_clean_pg_url(URL), autocommit=True) as conn:
            conn.execute("ALTER ROLE gai_worker RENAME TO gai_worker_missing_test")
            renamed = True
        res = _alembic("upgrade", "0006", check=False)
        assert res.returncode != 0
        combined = f"{res.stdout}\n{res.stderr}"
        assert "gai_worker" in combined
        assert "install.sh" in combined
    finally:
        if renamed:
            with psycopg.connect(_clean_pg_url(URL), autocommit=True) as conn:
                conn.execute(
                    """
                    DO $$
                    BEGIN
                      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker_missing_test')
                         AND NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
                        ALTER ROLE gai_worker_missing_test RENAME TO gai_worker;
                      END IF;
                    END $$;
                    """
                )
        _alembic("upgrade", "head")


def test_migration_0006_up_down_up_clean() -> None:
    """Migration 0006 cleanly drops worker_idempotency/revokes grants on downgrade and restores on upgrade."""
    assert URL is not None
    _alembic("downgrade", "0005")
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        tbl_exists = conn.execute(
            """
            SELECT count(*)
              FROM information_schema.tables
             WHERE table_schema = 'gai'
               AND table_name = 'worker_idempotency'
            """
        ).fetchone()
        grants = conn.execute(
            """
            SELECT count(*)
              FROM information_schema.role_table_grants
             WHERE grantee = 'gai_worker'
               AND table_schema = 'gai'
            """
        ).fetchone()
    assert tbl_exists == (0,)
    assert grants == (0,)

    _alembic("upgrade", "head")
    test_gai_worker_exact_privileges_match_expected_table()
