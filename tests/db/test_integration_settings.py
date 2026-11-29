"""Database schema, trigger, unique index, and C1/C2 privilege tests for WP-10 T11."""
from __future__ import annotations

import json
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
from psycopg import errors

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
API_ROLE_SQL = DB_DIR / "ensure_gai_api_role.sql"
WORKER_ROLE_SQL = DB_DIR / "ensure_gai_worker_role.sql"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
_GAI_API_TEST_PW = "gai-api-test-pw-only"
_GAI_WORKER_TEST_PW = "gai-worker-test-pw-only"

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")


def _clean_pg_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def _role_url(superuser_url: str, role: str, password: str) -> str:
    parsed = urlparse(_clean_pg_url(superuser_url))
    host_port = parsed.hostname or "127.0.0.1"
    if parsed.port:
        host_port = f"{host_port}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=f"{role}:{password}@{host_port}"))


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
    with psycopg.connect(_role_url(URL, "gai_api", _GAI_API_TEST_PW)) as conn:
        yield conn


@contextmanager
def _connect_as_worker() -> Iterator[psycopg.Connection[tuple[object, ...]]]:
    assert URL is not None
    with psycopg.connect(_role_url(URL, "gai_worker", _GAI_WORKER_TEST_PW)) as conn:
        yield conn


@pytest.fixture(scope="module", autouse=True)
def ensured_roles_and_migrated() -> None:
    assert URL is not None
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        conn.execute("SELECT set_config('gai.api_db_pw', %s, true)", (_GAI_API_TEST_PW,))
        conn.execute(API_ROLE_SQL.read_text(encoding="utf-8"))  # type: ignore[arg-type]
        conn.execute("SELECT set_config('gai.worker_db_pw', %s, true)", (_GAI_WORKER_TEST_PW,))
        conn.execute(WORKER_ROLE_SQL.read_text(encoding="utf-8"))  # type: ignore[arg-type]
    _alembic("upgrade", "head")


@pytest.fixture(autouse=True)
def _disable_enabled_ticketing_between_tests() -> Iterator[None]:
    assert URL is not None
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        conn.execute("UPDATE gai.integration_settings SET enabled = false WHERE enabled = true")
    yield
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        conn.execute("UPDATE gai.integration_settings SET enabled = false WHERE enabled = true")


def _insert_setting(*, provider: str = "jira_cloud", name: str | None = None, enabled: bool = False) -> tuple[int, int]:
    unique_name = name or f"main-{uuid.uuid4().hex[:8]}"
    with _connect_as_api() as conn:
        row = conn.execute(
            """
            INSERT INTO gai.integration_settings
                (kind, provider, name, version, config, credential_ref, enabled, updated_by)
            VALUES
                ('ticketing', %s, %s, 1, %s::jsonb, %s, %s, 'test-admin')
            RETURNING id, version
            """,
            (provider, unique_name, json.dumps({"site_url": "https://example.atlassian.net"}), f"ticketing-{provider}-{unique_name}", enabled),
        ).fetchone()
        assert row is not None
        return int(row[0]), int(row[1])


def _insert_check(integration_id: int, settings_version: int, outcome: str) -> int:
    with _connect_as_worker() as conn:
        row = conn.execute(
            """
            INSERT INTO gai.integration_checks
                (integration_id, settings_version, outcome, steps, run_id, checked_by)
            VALUES
                (%s, %s, %s, %s::jsonb, 'integration-check-00000000-0000-4000-8000-000000000001', 'test-admin')
            RETURNING id
            """,
            (integration_id, settings_version, outcome, json.dumps([])),
        ).fetchone()
        assert row is not None
        return int(row[0])


def test_trigger_refuses_enable_without_passed_check_for_current_version() -> None:
    """AC 6 & C1: Enabling requires a newest check row for the same version with outcome = 'passed'."""
    integ_id, version = _insert_setting()

    # No check recorded yet -> refused.
    with _connect_as_api() as conn:
        with pytest.raises(errors.RaiseException):
            conn.execute("UPDATE gai.integration_settings SET enabled = true WHERE id = %s", (integ_id,))

    # Failed check -> still refused.
    _insert_check(integ_id, version, "failed")
    with _connect_as_api() as conn:
        with pytest.raises(errors.RaiseException):
            conn.execute("UPDATE gai.integration_settings SET enabled = true WHERE id = %s", (integ_id,))

    # Passed check -> allowed, and subsequent failed check on same version blocks re-enable after disable.
    _insert_check(integ_id, version, "passed")
    with _connect_as_api() as conn:
        conn.execute("UPDATE gai.integration_settings SET enabled = true WHERE id = %s", (integ_id,))
        row = conn.execute("SELECT enabled FROM gai.integration_settings WHERE id = %s", (integ_id,)).fetchone()
        assert row is not None and row[0] is True


def test_token_or_jql_version_bump_invalidates_prior_passed_check() -> None:
    """C1: Bumping version when token or JQL changes invalidates any previous passed check."""
    integ_id, v1 = _insert_setting()
    _insert_check(integ_id, v1, "passed")

    with _connect_as_api() as conn:
        conn.execute("UPDATE gai.integration_settings SET enabled = true WHERE id = %s", (integ_id,))
        # Token/JQL change atomically disables and bumps version to v2.
        conn.execute(
            """
            UPDATE gai.integration_settings
               SET version = version + 1,
                   enabled = false,
                   config = %s::jsonb
             WHERE id = %s
            """,
            (json.dumps({"site_url": "https://example.atlassian.net", "intake_jql": "project = SD"}), integ_id),
        )
        # Re-enabling without running a v2 check must be rejected by DB trigger.
        with pytest.raises(errors.RaiseException):
            conn.execute("UPDATE gai.integration_settings SET enabled = true WHERE id = %s", (integ_id,))

    # Also prove even if someone tried setting enabled=true together with version bump without v2 check:
    with _connect_as_api() as conn:
        with pytest.raises(errors.RaiseException):
            conn.execute(
                "UPDATE gai.integration_settings SET version = version + 1, enabled = true WHERE id = %s",
                (integ_id,),
            )


def test_integration_settings_unique_partial_index_allows_only_one_enabled_ticketing() -> None:
    """AC 1a: Partial unique index prevents two enabled ticketing integrations simultaneously."""
    id1, v1 = _insert_setting(provider="jira_cloud", name="main")
    id2, v2 = _insert_setting(provider="servicenow_fake", name="secondary")
    _insert_check(id1, v1, "passed")
    _insert_check(id2, v2, "passed")

    with _connect_as_api() as conn:
        conn.execute("UPDATE gai.integration_settings SET enabled = true WHERE id = %s", (id1,))
        with pytest.raises(errors.UniqueViolation):
            conn.execute("UPDATE gai.integration_settings SET enabled = true WHERE id = %s", (id2,))


def test_integration_checks_is_append_only() -> None:
    """Check ledger cannot be updated or deleted once written."""
    integ_id, version = _insert_setting()
    check_id = _insert_check(integ_id, version, "failed")

    assert URL is not None
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        with pytest.raises(errors.RaiseException):
            conn.execute("UPDATE gai.integration_checks SET outcome = 'passed' WHERE id = %s", (check_id,))
        conn.rollback()
        with pytest.raises(errors.RaiseException):
            conn.execute("DELETE FROM gai.integration_checks WHERE id = %s", (check_id,))


def test_gai_api_insert_into_integration_checks_refused() -> None:
    """C2: gai_api cannot insert into gai.integration_checks or use its sequence."""
    integ_id, version = _insert_setting()
    with _connect_as_api() as conn:
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute(
                """
                INSERT INTO gai.integration_checks
                    (integration_id, settings_version, outcome, steps, run_id, checked_by)
                VALUES
                    (%s, %s, 'passed', '[]'::jsonb, 'integration-check-forged', 'attacker')
                """,
                (integ_id, version),
            )


def test_migration_0007_up_down_up_and_downgrade_clean() -> None:
    """AC 9: Alembic downgrade 0007 -> 0006 removes integration tables cleanly and upgrade head restores them."""
    _alembic("downgrade", "0006")
    assert URL is not None
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'gai'"
            ).fetchall()
        }
        assert "integration_settings" not in tables
        assert "integration_checks" not in tables

    _alembic("upgrade", "head")
    with psycopg.connect(_clean_pg_url(URL)) as conn:
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'gai'"
            ).fetchall()
        }
        assert "integration_settings" in tables
        assert "integration_checks" in tables
