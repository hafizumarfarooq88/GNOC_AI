"""Database tests for migration 0002: collector_runs table and devices.last_collected_at.

Needs GAI_TEST_DATABASE_URL pointing at an empty, disposable database, e.g.
postgresql+psycopg://postgres@localhost:5432/gai_test
"""
import datetime
import os
import pathlib
import subprocess

import psycopg
import pytest

DB_DIR = pathlib.Path(__file__).resolve().parents[2] / "db"
URL = os.environ.get("GAI_TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")


def _alembic(*args: str) -> None:
    env = dict(os.environ, GAI_DATABASE_URL=URL)
    subprocess.run(["alembic", "-c", str(DB_DIR / "alembic.ini"), *args],
                   check=True, env=env, capture_output=True, text=True)


def _conn() -> psycopg.Connection:
    assert URL is not None
    return psycopg.connect(URL.replace("postgresql+psycopg://", "postgresql://"), autocommit=True)


@pytest.fixture(scope="module")
def db():
    _alembic("upgrade", "head")
    with _conn() as c:
        yield c


def test_collector_runs_table(db):
    now = datetime.datetime.now(datetime.UTC)
    cur = db.execute(
        """
        INSERT INTO gai.collector_runs (collector, started_at, finished_at, status, dry_run, summary, results)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        RETURNING id, collector, status, dry_run, summary, results
        """,
        (
            "fmc-inventory",
            now,
            now,
            "ok",
            True,
            psycopg.types.json.Jsonb({"total": 2, "ok": 2}),
            psycopg.types.json.Jsonb([{"device": "ftd1", "status": "ok"}]),
        ),
    )
    row = cur.fetchone()
    assert row is not None
    assert row[1] == "fmc-inventory"
    assert row[2] == "ok"
    assert row[3] is True
    assert row[4]["total"] == 2
    assert row[5][0]["device"] == "ftd1"


def test_collector_runs_status_constraint(db):
    now = datetime.datetime.now(datetime.UTC)
    with pytest.raises(psycopg.errors.CheckViolation):
        db.execute(
            """
            INSERT INTO gai.collector_runs (collector, started_at, finished_at, status)
            VALUES (%s, %s, %s, %s)
            """,
            ("fmc-inventory", now, now, "invalid_status"),
        )


def test_devices_last_collected_at(db):
    cur = db.execute
    mgr = cur(
        "INSERT INTO gai.managers (name, host, sw_version) VALUES ('fmc-t01', '10.0.0.20', '7.0.5') "
        "RETURNING id"
    ).fetchone()[0]
    dev = cur(
        "INSERT INTO gai.devices (name, platform, role, manager_id, ha_mode) "
        "VALUES ('ftd-t01', 'ftd', 'perimeter', %s, 'standalone') RETURNING id",
        (mgr,),
    ).fetchone()[0]

    now = datetime.datetime.now(datetime.UTC)
    cur("UPDATE gai.devices SET last_collected_at = %s WHERE id = %s", (now, dev))

    res = cur("SELECT last_collected_at FROM gai.devices WHERE id = %s", (dev,)).fetchone()[0]
    assert res is not None


def test_collector_runs_downgrade_and_upgrade(db):
    # Downgrade 0002 to 0001
    _alembic("downgrade", "0001")

    # Assert collector_runs is dropped
    tables = {r[0] for r in db.execute(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'gai'")}
    assert "collector_runs" not in tables

    # Assert last_collected_at column is dropped
    cols = {r[0] for r in db.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = 'gai' AND table_name = 'devices'")}
    assert "last_collected_at" not in cols

    # Upgrade back to head (0002)
    _alembic("upgrade", "head")

    tables = {r[0] for r in db.execute(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'gai'")}
    assert "collector_runs" in tables

    cols = {r[0] for r in db.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = 'gai' AND table_name = 'devices'")}
    assert "last_collected_at" in cols
