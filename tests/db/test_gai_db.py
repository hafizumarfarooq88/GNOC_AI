"""Tests for gai.db against a real database (added in audit WP-01 T1, finding F8)."""
import os
import pathlib
import subprocess

import pytest

from gai.db import audit, connect

DB_DIR = pathlib.Path(__file__).resolve().parents[2] / "db"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")


@pytest.fixture(scope="module", autouse=True)
def migrated():
    env = dict(os.environ, GAI_DATABASE_URL=URL)
    subprocess.run(["alembic", "-c", str(DB_DIR / "alembic.ini"), "upgrade", "head"],
                   check=True, env=env, capture_output=True, text=True)


def test_audit_writes_a_system_row_and_commits():
    with connect(URL) as conn:
        entry = audit(conn, "fmc-inventory-collect", "collector.fmc", "manager", 7,
                      {"devices": 2})
    assert entry.id > 0
    assert len(entry.row_hash) == 64
    with connect(URL) as conn:
        row = conn.execute(
            "SELECT actor_type, actor, action, object_type, object_id, detail, row_hash "
            "FROM gai.audit_log WHERE id = %s", (entry.id,)).fetchone()
    assert row == ("system", "fmc-inventory-collect", "collector.fmc", "manager", "7",
                   {"devices": 2}, entry.row_hash)


def test_connect_rolls_back_on_error():
    with pytest.raises(RuntimeError), connect(URL) as conn:
        audit(conn, "test-rollback", "collector.test")
        raise RuntimeError("abort")
    with connect(URL) as conn:
        n = conn.execute("SELECT count(*) FROM gai.audit_log WHERE actor = 'test-rollback'").fetchone()
    assert n == (0,)


def test_connect_without_url_fails_clearly(monkeypatch):
    monkeypatch.delenv("GAI_DATABASE_URL", raising=False)
    from gai.config import get_settings
    get_settings.cache_clear()
    with pytest.raises(ValueError, match="GAI_DATABASE_URL"), connect():
        pass


def test_db_audit_writer_writes_user_row_with_chain(monkeypatch):
    from gai.api.audit import AuditRecord, DbAuditWriter
    from gai.config import get_settings

    monkeypatch.setenv("GAI_DATABASE_URL", URL)
    get_settings.cache_clear()
    DbAuditWriter().write(
        AuditRecord(
            actor_type="user",
            actor="alice.eng",
            action="api.post.api_v1_test",
            object_type="http_request",
            object_id="/api/v1/test",
            detail={"method": "POST", "path": "/api/v1/test", "status_code": 200},
        )
    )
    with connect(URL) as conn:
        row = conn.execute(
            "SELECT actor_type, actor, action, length(row_hash) "
            "FROM gai.audit_log WHERE actor = 'alice.eng' ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row == ("user", "alice.eng", "api.post.api_v1_test", 64)
