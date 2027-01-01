"""Database privilege and least-privilege role tests for WP-10 T12 (gai_api)."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest
from psycopg import errors, sql

from gai.db import audit, verify_audit_chain

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
ROLE_SQL = DB_DIR / "ensure_gai_api_role.sql"
WORKER_ROLE_SQL = DB_DIR / "ensure_gai_worker_role.sql"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
_GAI_API_TEST_PW = "gai-api-test-pw-only"

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")

# Every table and view in schema gai MUST appear here explicitly.
# Adding a new table or view without updating this table fails AC 2.
EXPECTED_GAI_API_TABLE_PRIVILEGES: dict[str, frozenset[str]] = {
    "managers": frozenset({"SELECT"}),
    "devices": frozenset({"SELECT"}),
    "collector_runs": frozenset({"SELECT"}),
    "device_licenses": frozenset({"SELECT"}),
    "device_license_current": frozenset({"SELECT"}),
    "snapshots": frozenset({"SELECT"}),
    "fcrs": frozenset({"SELECT", "INSERT"}),
    "fcr_intents": frozenset({"SELECT", "INSERT"}),
    "fcr_attachments": frozenset({"SELECT", "INSERT"}),
    "fcr_attachment_metadata": frozenset({"SELECT"}),
    "change_items": frozenset({"SELECT"}),
    "netstate_snapshots": frozenset({"SELECT"}),
    "topology_links": frozenset({"SELECT"}),
    "multichassis_pairs": frozenset({"SELECT"}),
    "topology_drift": frozenset({"SELECT"}),
    "network_check_results": frozenset({"SELECT"}),
    "coverage_results": frozenset({"SELECT"}),
    "plans": frozenset({"SELECT"}),
    "plan_changes": frozenset({"SELECT"}),
    "approvals": frozenset({"SELECT"}),
    "executions": frozenset({"SELECT"}),
    "execution_checks": frozenset({"SELECT"}),
    "rollbacks": frozenset({"SELECT"}),
    "audit_log": frozenset({"SELECT", "INSERT"}),
    "settings": frozenset({"SELECT"}),
    "knowledge_chunks": frozenset({"SELECT"}),
    "worker_idempotency": frozenset({"SELECT"}),
    "integration_settings": frozenset({"SELECT", "INSERT", "UPDATE"}),
    "integration_checks": frozenset({"SELECT"}),
    "runs": frozenset({"SELECT"}),
    "run_steps": frozenset({"SELECT"}),
    "run_step_lines": frozenset({"SELECT"}),
    "artifacts": frozenset({"SELECT"}),
    "backup_schedules": frozenset({"SELECT"}),
    "backup_jobs": frozenset({"SELECT"}),
    "backup_job_devices": frozenset({"SELECT"}),
    "config_versions": frozenset({"SELECT"}),
    "show_command_sets": frozenset({"SELECT"}),
    "show_outputs": frozenset({"SELECT"}),
    "retention_policy": frozenset({"SELECT"}),
    "drift_resolutions": frozenset({"SELECT"}),
    "alembic_version": frozenset(),
}


def _clean_pg_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def _api_url(superuser_url: str, password: str) -> str:
    parsed = urlparse(_clean_pg_url(superuser_url))
    host_port = parsed.hostname or "127.0.0.1"
    if parsed.port:
        host_port = f"{host_port}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=f"gai_api:{password}@{host_port}"))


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
def _connect_as_api() -> Iterator[psycopg.Connection[tuple[object, ...]]]:
    assert URL is not None
    with psycopg.connect(_api_url(URL, _GAI_API_TEST_PW)) as conn:
        yield conn


@pytest.fixture(scope="module", autouse=True)
def ensured_api_role_and_migrated() -> None:
    assert URL is not None
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        conn.execute("SELECT set_config('gai.api_db_pw', %s, true)", (_GAI_API_TEST_PW,))
        conn.execute(ROLE_SQL.read_text(encoding="utf-8"))  # type: ignore[arg-type]  # static trusted SQL file in repo
        if WORKER_ROLE_SQL.is_file():
            conn.execute("SELECT set_config('gai.worker_db_pw', %s, true)", ("gai-worker-test-pw-only",))
            conn.execute(WORKER_ROLE_SQL.read_text(encoding="utf-8"))  # type: ignore[arg-type]
    _alembic("upgrade", "head")


def test_gai_api_role_attributes_and_zero_ownership() -> None:
    assert URL is not None
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        row = conn.execute(
            """
            SELECT rolcanlogin, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolbypassrls
              FROM pg_roles
             WHERE rolname = 'gai_api'
            """
        ).fetchone()
        assert row == (True, False, False, False, False, False)

        owned_schemas = conn.execute(
            "SELECT count(*) FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner WHERE r.rolname = 'gai_api'"
        ).fetchone()
        owned_rels = conn.execute(
            "SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner WHERE r.rolname = 'gai_api'"
        ).fetchone()
        owned_procs = conn.execute(
            "SELECT count(*) FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE r.rolname = 'gai_api'"
        ).fetchone()
    assert owned_schemas == (0,)
    assert owned_rels == (0,)
    assert owned_procs == (0,)


def test_expected_grants_covers_every_table_and_view_in_gai_schema() -> None:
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
    assert actual_relations == set(EXPECTED_GAI_API_TABLE_PRIVILEGES.keys())


def test_gai_api_exact_privileges_match_expected_table() -> None:
    assert URL is not None
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        grant_rows = conn.execute(
            """
            SELECT table_name, privilege_type
              FROM information_schema.role_table_grants
             WHERE grantee = 'gai_api'
               AND table_schema = 'gai'
            """
        ).fetchall()
        seq_rows = conn.execute(
            """
            SELECT object_name, privilege_type
              FROM information_schema.usage_privileges
             WHERE grantee = 'gai_api'
               AND object_schema = 'gai'
               AND object_type = 'SEQUENCE'
            """
        ).fetchall()

    actual: dict[str, set[str]] = {name: set() for name in EXPECTED_GAI_API_TABLE_PRIVILEGES}
    for tbl, priv in grant_rows:
        actual.setdefault(str(tbl), set()).add(str(priv))

    assert {k: frozenset(v) for k, v in actual.items()} == EXPECTED_GAI_API_TABLE_PRIVILEGES
    assert {(str(s), str(p)) for s, p in seq_rows} == {
        ("audit_log_id_seq", "USAGE"),
        ("fcr_attachments_id_seq", "USAGE"),
        ("fcr_intents_id_seq", "USAGE"),
        ("fcrs_id_seq", "USAGE"),
        ("integration_settings_id_seq", "USAGE"),
    }

    # Also verify gai_api has zero UPDATE or SELECT privileges on any sequence in schema gai.
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        seq_mut_rows = conn.execute(
            """
            SELECT c.relname,
                   has_sequence_privilege('gai_api', c.oid, 'SELECT'),
                   has_sequence_privilege('gai_api', c.oid, 'UPDATE')
              FROM pg_class c
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'gai' AND c.relkind = 'S'
            """
        ).fetchall()
    for seq_name, can_select, can_update in seq_mut_rows:
        assert not can_select, f"gai_api should not have SELECT on sequence {seq_name}"
        assert not can_update, f"gai_api should not have UPDATE on sequence {seq_name}"


def test_gai_api_can_select_all_granted_tables_and_view() -> None:
    for rel, privs in EXPECTED_GAI_API_TABLE_PRIVILEGES.items():
        if "SELECT" not in privs:
            continue
        with _connect_as_api() as conn:
            row = conn.execute(
                sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier("gai", rel))
            ).fetchone()
        assert row is not None and row[0] >= 0

    with _connect_as_api() as conn, pytest.raises(errors.InsufficientPrivilege):
        conn.execute("SELECT count(*) FROM gai.alembic_version")


def test_gai_api_can_insert_audit_row_and_chain_trigger_populates_hashes() -> None:
    assert URL is not None
    with _connect_as_api() as conn:
        e1 = audit(
            conn,
            "alice.api",
            "api.post.t12_test_1",
            object_type="http_request",
            object_id="/api/v1/t12-1",
            detail={"seq": 1},
            actor_type="user",
        )
        e2 = audit(
            conn,
            "bob.api",
            "api.post.t12_test_2",
            object_type="http_request",
            object_id="/api/v1/t12-2",
            detail={"seq": 2},
            actor_type="user",
        )

    assert len(e1.row_hash) == 64 and len(e2.row_hash) == 64
    with _connect_as_api() as conn:
        r1 = conn.execute(
            "SELECT chain_seq, prev_hash, row_hash FROM gai.audit_log WHERE id = %s", (e1.id,)
        ).fetchone()
        r2 = conn.execute(
            "SELECT chain_seq, prev_hash, row_hash FROM gai.audit_log WHERE id = %s", (e2.id,)
        ).fetchone()
    assert r1 is not None and r2 is not None
    assert r2[0] == r1[0] + 1
    assert r2[1] == r1[2]

    with psycopg.connect(_clean_pg_url(URL)) as admin_conn:
        res = verify_audit_chain(admin_conn, anchor_path=None, dry_run=True)
    assert res.ok is True


def test_gai_api_refused_destructive_audit_log_and_ddl_operations() -> None:
    assert URL is not None
    with _connect_as_api() as conn:
        e = audit(conn, "alice.api", "api.post.t12_guard", actor_type="user")

    statements = [
        ("UPDATE gai.audit_log SET actor = 'tamper' WHERE id = %s", (e.id,)),
        ("DELETE FROM gai.audit_log WHERE id = %s", (e.id,)),
        ("TRUNCATE gai.audit_log", None),
        ("ALTER TABLE gai.audit_log DISABLE TRIGGER audit_log_chain", None),
        ("ALTER TABLE gai.audit_log DISABLE TRIGGER audit_log_no_update", None),
        ("CREATE TABLE gai.evil_t12 (id int)", None),
        ("CREATE TABLE public.evil_t12 (id int)", None),
        ("DROP TABLE gai.settings", None),
        (
            "INSERT INTO gai.approvals (plan_id, plan_sha256, decision, decided_by) "
            "VALUES (1, '00', 'approved', 'evil')",
            None,
        ),
        ("UPDATE gai.plans SET status = 'approved' WHERE id = 1", None),
        ("UPDATE gai.audit_log_id_seq SET is_called = false", None),
    ]
    for stmt, params in statements:
        with _connect_as_api() as conn, pytest.raises(errors.InsufficientPrivilege):
            conn.execute(stmt, params)


def test_migration_0005_fails_clearly_when_gai_api_role_missing() -> None:
    assert URL is not None
    _alembic("downgrade", "0004")
    renamed = False
    try:
        with psycopg.connect(_clean_pg_url(URL), autocommit=True) as conn:
            conn.execute("ALTER ROLE gai_api RENAME TO gai_api_missing_test")
            renamed = True
        res = _alembic("upgrade", "0005", check=False)
        assert res.returncode != 0
        combined = f"{res.stdout}\n{res.stderr}"
        assert "gai_api" in combined
        assert "install.sh" in combined
    finally:
        if renamed:
            with psycopg.connect(_clean_pg_url(URL), autocommit=True) as conn:
                conn.execute(
                    """
                    DO $$
                    BEGIN
                      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api_missing_test')
                         AND NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
                        ALTER ROLE gai_api_missing_test RENAME TO gai_api;
                      END IF;
                    END $$;
                    """
                )
        _alembic("upgrade", "head")


def test_migration_0005_upgrade_downgrade_upgrade_revokes_and_restores_grants() -> None:
    assert URL is not None
    _alembic("downgrade", "0004")
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        table_grants = conn.execute(
            """
            SELECT count(*)
              FROM information_schema.role_table_grants
             WHERE grantee = 'gai_api'
               AND table_schema = 'gai'
            """
        ).fetchone()
        seq_grants = conn.execute(
            """
            SELECT count(*)
              FROM information_schema.usage_privileges
             WHERE grantee = 'gai_api'
               AND object_schema = 'gai'
               AND object_type = 'SEQUENCE'
            """
        ).fetchone()
    assert table_grants == (0,)
    assert seq_grants == (0,)

    _alembic("upgrade", "head")
    test_gai_api_exact_privileges_match_expected_table()
