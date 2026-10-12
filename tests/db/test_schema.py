"""Database tests: run every migration against a real Postgres with pgvector and
check that the safety rules are enforced by the database itself.

Needs GAI_TEST_DATABASE_URL pointing at an empty, disposable database, e.g.
postgresql+psycopg://postgres@localhost:5432/gai_test
"""
import os
import pathlib
import subprocess

import psycopg
import pytest

DB_DIR = pathlib.Path(__file__).resolve().parents[2] / "db"
URL = os.environ.get("GAI_TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")


def _alembic(*args):
    env = dict(os.environ, GAI_DATABASE_URL=URL)
    subprocess.run(["alembic", "-c", str(DB_DIR / "alembic.ini"), *args],
                   check=True, env=env, capture_output=True, text=True)


def _conn():
    return psycopg.connect(URL.replace("postgresql+psycopg://", "postgresql://"), autocommit=True)


@pytest.fixture(scope="module")
def db():
    _alembic("downgrade", "base")   # no-op on an empty database
    _alembic("upgrade", "head")
    with _conn() as c:
        c.execute((DB_DIR / "seed" / "settings.sql").read_text())
        yield c


@pytest.fixture
def fcr_with_plan(db):
    """An FTD device, an FCR, an intent and a proposed plan."""
    cur = db.execute
    cur("DELETE FROM gai.executions; DELETE FROM gai.approvals; DELETE FROM gai.plans;"
        "DELETE FROM gai.fcr_intents; DELETE FROM gai.fcrs; DELETE FROM gai.devices;"
        "DELETE FROM gai.managers;")
    mgr = cur("INSERT INTO gai.managers (name, host, sw_version) VALUES ('fmc-lab', '10.0.0.10', '7.0.5') "
              "RETURNING id").fetchone()[0]
    dev = cur("INSERT INTO gai.devices (name, platform, role, manager_id, ha_mode) "
              "VALUES ('ftd-perim-01', 'ftd', 'perimeter', %s, 'ha_pair') RETURNING id", (mgr,)).fetchone()[0]
    fcr = cur("INSERT INTO gai.fcrs (jira_key, summary) VALUES ('GNOC-1', 'test') RETURNING id").fetchone()[0]
    intent = cur("INSERT INTO gai.fcr_intents (fcr_id, version, schema_version, intent, created_by) "
                 "VALUES (%s, 1, '1', '{}', 'test') RETURNING id", (fcr,)).fetchone()[0]
    plan = cur("INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256) "
               "VALUES (%s, %s, 1, 'proposed', '1', '{\"changes\": []}', 'abc') RETURNING id",
               (fcr, intent)).fetchone()[0]
    return {"device": dev, "fcr": fcr, "plan": plan}


def test_extensions_and_tables(db):
    ext = {r[0] for r in db.execute("SELECT extname FROM pg_extension")}
    assert {"vector", "pgcrypto"} <= ext
    tables = {r[0] for r in db.execute(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'gai'")}
    for t in ("managers", "devices", "device_licenses", "snapshots", "fcrs", "fcr_intents",
              "coverage_results", "plans", "plan_changes", "approvals", "executions",
              "execution_checks", "rollbacks", "audit_log", "settings", "knowledge_chunks",
              "alembic_version"):
        assert t in tables


def test_seed_is_idempotent(db):
    db.execute("UPDATE gai.settings SET value = '20' WHERE key = 'fmc.max_batch_size'")
    db.execute((DB_DIR / "seed" / "settings.sql").read_text())
    v = db.execute("SELECT value FROM gai.settings WHERE key = 'fmc.max_batch_size'").fetchone()[0]
    assert v == 20  # GNOC's change survives a re-seed


def test_ftd_requires_manager(db):
    with pytest.raises(psycopg.errors.CheckViolation):
        db.execute("INSERT INTO gai.devices (name, platform) VALUES ('orphan-ftd', 'ftd')")


def test_audit_log_is_append_only(db):
    db.execute("INSERT INTO gai.audit_log (actor_type, actor, action) VALUES ('system', 'test', 'x')")
    with pytest.raises(psycopg.errors.RaiseException):
        db.execute("UPDATE gai.audit_log SET action = 'y'")
    with pytest.raises(psycopg.errors.RaiseException):
        db.execute("DELETE FROM gai.audit_log")


def test_approval_must_match_plan_hash(db, fcr_with_plan):
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        db.execute("INSERT INTO gai.approvals (plan_id, plan_sha256, decision, decided_by) "
                   "VALUES (%s, 'tampered', 'approved', 'eng1')", (fcr_with_plan["plan"],))


def test_execution_requires_approved_decision(db, fcr_with_plan):
    p, d = fcr_with_plan["plan"], fcr_with_plan["device"]
    rejected = db.execute("INSERT INTO gai.approvals (plan_id, plan_sha256, decision, decided_by) "
                          "VALUES (%s, 'abc', 'rejected', 'eng1') RETURNING id", (p,)).fetchone()[0]
    with pytest.raises(psycopg.errors.RaiseException):
        db.execute("INSERT INTO gai.executions (plan_id, approval_id, device_id) VALUES (%s, %s, %s)",
                   (p, rejected, d))


def test_execution_allowed_after_approval(db, fcr_with_plan):
    p, d = fcr_with_plan["plan"], fcr_with_plan["device"]
    ok = db.execute("INSERT INTO gai.approvals (plan_id, plan_sha256, decision, decided_by) "
                    "VALUES (%s, 'abc', 'approved', 'eng1') RETURNING id", (p,)).fetchone()[0]
    db.execute("INSERT INTO gai.executions (plan_id, approval_id, device_id) VALUES (%s, %s, %s)", (p, ok, d))


def test_proposed_plan_is_frozen(db, fcr_with_plan):
    p = fcr_with_plan["plan"]
    with pytest.raises(psycopg.errors.RaiseException):
        db.execute("UPDATE gai.plans SET plan = '{\"changes\": [1]}' WHERE id = %s", (p,))
    db.execute("UPDATE gai.plans SET status = 'approved' WHERE id = %s", (p,))  # status may move


def test_license_current_view(db, fcr_with_plan):
    d = fcr_with_plan["device"]
    db.execute("INSERT INTO gai.device_licenses (device_id, trigger, capabilities, checked_at) "
               "VALUES (%s, 'daily', '{BASE}', now() - interval '1 day')", (d,))
    db.execute("INSERT INTO gai.device_licenses (device_id, trigger, capabilities) "
               "VALUES (%s, 'daily', '{BASE,THREAT,URLFilter}')", (d,))
    caps = db.execute("SELECT capabilities FROM gai.device_license_current WHERE device_id = %s",
                      (d,)).fetchone()[0]
    assert caps == ["BASE", "THREAT", "URLFilter"]


def test_downgrade_then_upgrade(db):
    _alembic("downgrade", "base")
    _alembic("upgrade", "head")
