"""Database tests for gai.runs, gai.run_steps, gai.run_step_lines, gai.artifacts, and role grants."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import uuid
from contextlib import contextmanager
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest
from psycopg.types.json import Jsonb

DB_DIR = pathlib.Path(__file__).resolve().parents[2] / "db"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
_GAI_WORKER_TEST_PW = "gai-worker-test-pw-only"
_GAI_API_TEST_PW = "gai-api-test-pw-only"

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")


def _clean_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def _role_url(role: str, password: str) -> str:
    assert URL is not None
    parsed = urlparse(_clean_url(URL))
    host_port = parsed.hostname or "127.0.0.1"
    if parsed.port:
        host_port = f"{host_port}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=f"{role}:{password}@{host_port}"))


def _alembic(*args: str) -> subprocess.CompletedProcess[str]:
    assert URL is not None
    env = dict(os.environ, GAI_DATABASE_URL=URL)
    return subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(DB_DIR / "alembic.ini"), *args],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )


def _ensure_role_passwords(conn: psycopg.Connection) -> None:
    conn.execute("SELECT set_config('gai.api_db_pw', %s, false)", (_GAI_API_TEST_PW,))
    conn.execute((DB_DIR / "ensure_gai_api_role.sql").read_text())
    conn.execute("SELECT set_config('gai.worker_db_pw', %s, false)", (_GAI_WORKER_TEST_PW,))
    conn.execute((DB_DIR / "ensure_gai_worker_role.sql").read_text())


@pytest.fixture(scope="module")
def db():
    assert URL is not None
    _alembic("upgrade", "head")
    with psycopg.connect(_clean_url(URL), autocommit=True) as c:
        _ensure_role_passwords(c)
        yield c


@contextmanager
def _cleanup_runs(db: psycopg.Connection):
    yield
    db.execute(
        "SET session_replication_role = replica; "
        "DELETE FROM gai.artifacts; DELETE FROM gai.run_step_lines; DELETE FROM gai.run_steps; "
        "DELETE FROM gai.runs; DELETE FROM gai.collector_runs; "
        "DELETE FROM gai.audit_log WHERE action LIKE 'test.%'; "
        "SET session_replication_role = DEFAULT;"
    )


def test_migration_0008_up_down_up(db: psycopg.Connection) -> None:
    """Downgrading from head to 0007 and upgrading back to head cleanly removes and recreates 0008 objects."""
    with _cleanup_runs(db):
        _alembic("downgrade", "0007")
        try:
            tables_0007 = {
                r[0]
                for r in db.execute(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'gai'"
                )
            }
            assert "runs" not in tables_0007
            assert "run_steps" not in tables_0007
            assert "run_step_lines" not in tables_0007
            assert "artifacts" not in tables_0007
            assert "fcr_attachments" not in tables_0007
        finally:
            _alembic("upgrade", "head")

        tables_head = {
            r[0]
            for r in db.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'gai'"
            )
        }
        assert {"runs", "run_steps", "run_step_lines", "artifacts", "fcr_attachments"} <= tables_head


def test_run_lifecycle_lines_artifacts_and_finished_immutability(db: psycopg.Connection) -> None:
    """A run tracks steps, contiguous seq lines and artifacts, and becomes immutable once finished."""
    with _cleanup_runs(db):
        cr_id = db.execute(
            "INSERT INTO gai.collector_runs (collector, started_at, finished_at, status) "
            "VALUES ('netbox', now() - interval '10s', now(), 'ok') RETURNING id"
        ).fetchone()[0]

        run_id = uuid.uuid4()
        db.execute(
            "INSERT INTO gai.runs (id, workflow_id, kind, trigger, actor, collector_run_id) "
            "VALUES (%s, 'wf-netbox-1', 'netbox_sync', 'timer', 'netbox-sync', %s)",
            (run_id, cr_id),
        )
        step_id = db.execute(
            "INSERT INTO gai.run_steps (run_id, step_no, title, script, command_line) "
            "VALUES (%s, 1, 'Sync NetBox', 'netbox-inventory-sync.py', 'netbox-inventory-sync.py --json') "
            "RETURNING id",
            (run_id,),
        ).fetchone()[0]

        # Contiguous seq works explicitly or auto-assigned, while gaps/duplicates fail.
        s1 = db.execute(
            "INSERT INTO gai.run_step_lines (run_id, step_id, seq, text) "
            "VALUES (%s, %s, 1, 'starting sync') RETURNING seq",
            (run_id, step_id),
        ).fetchone()[0]
        s2 = db.execute(
            "INSERT INTO gai.run_step_lines (run_id, step_id, text) "
            "VALUES (%s, %s, 'fetched 3 devices') RETURNING seq",
            (run_id, step_id),
        ).fetchone()[0]
        assert (s1, s2) == (1, 2)

        with pytest.raises(psycopg.errors.RaiseException, match=r"gap-free|must be 3"):
            db.execute(
                "INSERT INTO gai.run_step_lines (run_id, step_id, seq, text) "
                "VALUES (%s, %s, 4, 'gap line')",
                (run_id, step_id),
            )
        with pytest.raises(psycopg.errors.RaiseException, match="must be 3"):
            db.execute(
                "INSERT INTO gai.run_step_lines (run_id, step_id, seq, text) "
                "VALUES (%s, %s, 2, 'dup line')",
                (run_id, step_id),
            )

        sha = "a" * 64
        art_id = db.execute(
            "INSERT INTO gai.artifacts (run_id, kind, path, sha256, size) "
            "VALUES (%s, 'summary', 'output/netbox/summary.json', %s, 128) RETURNING id",
            (run_id, sha),
        ).fetchone()[0]

        # Log lines and artifacts are immutable even while running.
        with pytest.raises(psycopg.errors.RaiseException, match="immutable"):
            db.execute("UPDATE gai.run_step_lines SET text = 'tampered' WHERE run_id = %s", (run_id,))
        with pytest.raises(psycopg.errors.RaiseException, match="immutable"):
            db.execute("DELETE FROM gai.artifacts WHERE id = %s", (art_id,))

        # Finish step and finish run.
        db.execute(
            "UPDATE gai.run_steps SET status = 'ok', finished_at = now(), result = %s WHERE id = %s",
            (Jsonb({"devices": 3}), step_id),
        )
        db.execute(
            "UPDATE gai.runs SET status = 'ok', finished_at = now(), summary = %s WHERE id = %s",
            (Jsonb({"ok": True}), run_id),
        )

        # Finished runs and all child rows reject UPDATE, DELETE, and late INSERTs.
        with pytest.raises(psycopg.errors.RaiseException, match="finished"):
            db.execute("UPDATE gai.runs SET summary = '{\"ok\": false}' WHERE id = %s", (run_id,))
        with pytest.raises(psycopg.errors.RaiseException, match="deleted"):
            db.execute("DELETE FROM gai.runs WHERE id = %s", (run_id,))
        with pytest.raises(psycopg.errors.RaiseException, match="finished"):
            db.execute("UPDATE gai.run_steps SET title = 'changed' WHERE id = %s", (step_id,))
        with pytest.raises(psycopg.errors.RaiseException, match="deleted"):
            db.execute("DELETE FROM gai.run_steps WHERE id = %s", (step_id,))
        with pytest.raises(psycopg.errors.RaiseException, match="finished run"):
            db.execute(
                "INSERT INTO gai.run_steps (run_id, step_no, title, script, command_line) "
                "VALUES (%s, 2, 'Late step', 'x.py', 'x.py')",
                (run_id,),
            )
        with pytest.raises(psycopg.errors.RaiseException, match="finished run"):
            db.execute(
                "INSERT INTO gai.run_step_lines (run_id, step_id, text) "
                "VALUES (%s, %s, 'late line')",
                (run_id, step_id),
            )
        with pytest.raises(psycopg.errors.RaiseException, match="finished run"):
            db.execute(
                "INSERT INTO gai.artifacts (run_id, kind, path, sha256, size) "
                "VALUES (%s, 'log', 'output/netbox/late.log', %s, 10)",
                (run_id, "b" * 64),
            )
        with pytest.raises(psycopg.errors.RaiseException, match="immutable"):
            db.execute("DELETE FROM gai.run_step_lines WHERE run_id = %s", (run_id,))


def test_gai_worker_and_gai_api_run_table_grants(db: psycopg.Connection) -> None:
    """Verify exact allowed and refused operations for gai_worker and gai_api on run tables."""
    with _cleanup_runs(db):
        worker_dsn = _role_url("gai_worker", _GAI_WORKER_TEST_PW)
        api_dsn = _role_url("gai_api", _GAI_API_TEST_PW)
        run_id = uuid.uuid4()

        with psycopg.connect(worker_dsn, autocommit=True) as wconn:
            wconn.execute(
                "INSERT INTO gai.runs (id, kind, trigger, actor) "
                "VALUES (%s, 'script', 'cli', 'worker-test')",
                (run_id,),
            )
            step_id = wconn.execute(
                "INSERT INTO gai.run_steps (run_id, step_no, title, script, command_line) "
                "VALUES (%s, 1, 'Check rules', 'asa-fcr-plan.py', 'asa-fcr-plan.py --json') "
                "RETURNING id",
                (run_id,),
            ).fetchone()[0]
            wconn.execute(
                "INSERT INTO gai.run_step_lines (run_id, step_id, seq, text) "
                "VALUES (%s, %s, 1, 'ok line')",
                (run_id, step_id),
            )
            wconn.execute(
                "INSERT INTO gai.artifacts (run_id, kind, path, sha256, size) "
                "VALUES (%s, 'check', 'output/fcr/check.json', %s, 42)",
                (run_id, "c" * 64),
            )
            # Worker may update unfinished step and unfinished run.
            wconn.execute(
                "UPDATE gai.run_steps SET status = 'ok', finished_at = now() WHERE id = %s",
                (step_id,),
            )
            wconn.execute(
                "UPDATE gai.runs SET status = 'ok', finished_at = now() WHERE id = %s",
                (run_id,),
            )
            # Finished runs and steps refuse UPDATE even for worker.
            with pytest.raises(psycopg.errors.RaiseException, match="finished"):
                wconn.execute("UPDATE gai.runs SET summary = '{}' WHERE id = %s", (run_id,))
            with pytest.raises(psycopg.errors.RaiseException, match="finished"):
                wconn.execute("UPDATE gai.run_steps SET title = 'edit' WHERE id = %s", (step_id,))
            # Worker cannot UPDATE artifacts/lines or DELETE any run table.
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                wconn.execute("DELETE FROM gai.runs WHERE id = %s", (run_id,))
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                wconn.execute("DELETE FROM gai.run_steps WHERE id = %s", (step_id,))
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                wconn.execute("DELETE FROM gai.run_step_lines WHERE run_id = %s", (run_id,))
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                wconn.execute("DELETE FROM gai.artifacts WHERE run_id = %s", (run_id,))
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                wconn.execute("UPDATE gai.artifacts SET path = 'other' WHERE run_id = %s", (run_id,))

        with psycopg.connect(api_dsn, autocommit=True) as aconn:
            # API may SELECT all four tables.
            assert aconn.execute("SELECT status FROM gai.runs WHERE id = %s", (run_id,)).fetchone()[0] == "ok"
            assert aconn.execute("SELECT COUNT(*) FROM gai.run_steps WHERE run_id = %s", (run_id,)).fetchone()[0] == 1
            assert aconn.execute("SELECT COUNT(*) FROM gai.run_step_lines WHERE run_id = %s", (run_id,)).fetchone()[0] == 1
            assert aconn.execute("SELECT COUNT(*) FROM gai.artifacts WHERE run_id = %s", (run_id,)).fetchone()[0] == 1

            # API may NOT INSERT, UPDATE, or DELETE any run table.
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                aconn.execute(
                    "INSERT INTO gai.runs (id, kind, trigger, actor) VALUES (%s, 'script', 'portal', 'api')",
                    (uuid.uuid4(),),
                )
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                aconn.execute("UPDATE gai.runs SET status = 'cancelled' WHERE id = %s", (run_id,))
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                aconn.execute("DELETE FROM gai.runs WHERE id = %s", (run_id,))
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                aconn.execute(
                    "INSERT INTO gai.run_steps (run_id, step_no, title, script, command_line) "
                    "VALUES (%s, 9, 'x', 'x', 'x')",
                    (run_id,),
                )
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                aconn.execute(
                    "INSERT INTO gai.run_step_lines (run_id, step_id, text) VALUES (%s, %s, 'x')",
                    (run_id, step_id),
                )
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                aconn.execute(
                    "INSERT INTO gai.artifacts (run_id, kind, path, sha256, size) "
                    "VALUES (%s, 'log', 'x', %s, 1)",
                    (run_id, "d" * 64),
                )
