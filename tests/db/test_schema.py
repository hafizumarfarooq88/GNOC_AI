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
from psycopg import sql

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
    # Approvals and frozen plans can't be deleted by design, so cleanup runs with
    # triggers (and the cascades they drive) off, deleting children first.
    cur("SET session_replication_role = replica;"
        "DELETE FROM gai.executions; DELETE FROM gai.approvals; DELETE FROM gai.plan_changes;"
        "DELETE FROM gai.plans; DELETE FROM gai.fcr_intents; DELETE FROM gai.fcrs;"
        "DELETE FROM gai.devices; DELETE FROM gai.managers;"
        "SET session_replication_role = DEFAULT;")
    mgr = cur("INSERT INTO gai.managers (name, host, sw_version) VALUES ('fmc-lab', '10.0.0.10', '7.0.5') "
              "RETURNING id").fetchone()[0]
    dev = cur("INSERT INTO gai.devices (name, platform, role, manager_id, ha_mode) "
              "VALUES ('ftd-perim-01', 'ftd', 'perimeter', %s, 'ha_pair') RETURNING id", (mgr,)).fetchone()[0]
    fcr = cur(
        "INSERT INTO gai.fcrs (jira_key, gcr_number, gnoc_cr_number, business_reason, rule_owner, summary) "
        "VALUES ('GNOC-1', 'GCR-1', 'GNOC-CR-1', 'Schema verification', 'Platform Owner', 'test') RETURNING id"
    ).fetchone()[0]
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
    db.execute("UPDATE gai.plans SET status = 'superseded' WHERE id = %s", (p,))  # status may move


# ---------------------------------------------------------------- 0003: approval integrity
RAISES = psycopg.errors.RaiseException


def _approve(db, plan, decision="approved", sha="abc"):
    return db.execute("INSERT INTO gai.approvals (plan_id, plan_sha256, decision, decided_by) "
                      "VALUES (%s, %s, %s, 'eng1') RETURNING id", (plan, sha, decision)).fetchone()[0]


def _add_change(db, plan, device, seq=1, payload='["access-list X permit tcp host 192.0.2.1 host 192.0.2.2 eq 443"]'):
    db.execute("INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload) "
               "VALUES (%s, %s, %s, 'asa_cli_block', %s)", (plan, device, seq, payload))


@pytest.fixture
def approved_plan(db, fcr_with_plan):
    """A plan built as a draft with one change, proposed, then approved by an engineer."""
    f = fcr_with_plan
    plan = db.execute("INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256) "
                      "SELECT fcr_id, intent_id, 2, 'draft', '1', '{\"changes\": [1]}', 'def' "
                      "FROM gai.plans WHERE id = %s RETURNING id", (f["plan"],)).fetchone()[0]
    _add_change(db, plan, f["device"])
    db.execute("UPDATE gai.plans SET status = 'proposed' WHERE id = %s", (plan,))
    approval = _approve(db, plan, sha="def")
    db.execute("UPDATE gai.plans SET status = 'approved' WHERE id = %s", (plan,))
    return dict(f, approved=plan, approval=approval)


def test_draft_changes_are_editable(db, fcr_with_plan):
    f = fcr_with_plan
    plan = db.execute("INSERT INTO gai.plans (fcr_id, intent_id, version, schema_version, plan, plan_sha256) "
                      "SELECT fcr_id, intent_id, 3, '1', '{}', 'ghi' FROM gai.plans WHERE id = %s "
                      "RETURNING id", (f["plan"],)).fetchone()[0]
    _add_change(db, plan, f["device"])
    db.execute("UPDATE gai.plan_changes SET payload = '[\"x\"]' WHERE plan_id = %s", (plan,))
    db.execute("DELETE FROM gai.plan_changes WHERE plan_id = %s", (plan,))


@pytest.mark.parametrize("stmt", [
    "UPDATE gai.plan_changes SET payload = '[\"access-list X permit ip any any\"]' WHERE plan_id = %(p)s",
    "INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload) "
    "VALUES (%(p)s, %(d)s, 2, 'asa_cli_block', '[\"no access-list X\"]')",
    "DELETE FROM gai.plan_changes WHERE plan_id = %(p)s",
], ids=["edit", "add", "delete"])
def test_approved_changes_are_frozen(db, approved_plan, stmt):
    with pytest.raises(RAISES, match="frozen"):
        db.execute(stmt, {"p": approved_plan["approved"], "d": approved_plan["device"]})


def test_change_cant_move_into_frozen_plan(db, approved_plan, fcr_with_plan):
    f = fcr_with_plan
    draft = db.execute("INSERT INTO gai.plans (fcr_id, intent_id, version, schema_version, plan, plan_sha256) "
                       "SELECT fcr_id, intent_id, 4, '1', '{}', 'jkl' FROM gai.plans WHERE id = %s "
                       "RETURNING id", (f["plan"],)).fetchone()[0]
    _add_change(db, draft, f["device"], seq=9)
    with pytest.raises(RAISES, match="frozen"):
        db.execute("UPDATE gai.plan_changes SET plan_id = %s WHERE plan_id = %s",
                   (approved_plan["approved"], draft))


@pytest.mark.parametrize("status", ["draft", "proposed"])
def test_status_cant_move_backwards(db, approved_plan, status):
    with pytest.raises(RAISES, match="can't move"):
        db.execute("UPDATE gai.plans SET status = %s WHERE id = %s", (status, approved_plan["approved"]))


def test_frozen_plan_fields(db, approved_plan):
    with pytest.raises(RAISES, match="frozen"):
        db.execute("UPDATE gai.plans SET rejected_options = '[\"x\"]' WHERE id = %s", (approved_plan["approved"],))
    db.execute("UPDATE gai.plans SET reviewer_pack_path = 'packs/x.pdf' WHERE id = %s", (approved_plan["approved"],))


def test_plan_status_needs_matching_decision(db, fcr_with_plan):
    p = fcr_with_plan["plan"]
    with pytest.raises(RAISES, match="matching engineer decision"):
        db.execute("UPDATE gai.plans SET status = 'approved' WHERE id = %s", (p,))
    _approve(db, p, decision="rejected")
    with pytest.raises(RAISES, match="matching engineer decision"):
        db.execute("UPDATE gai.plans SET status = 'approved' WHERE id = %s", (p,))
    db.execute("UPDATE gai.plans SET status = 'rejected' WHERE id = %s", (p,))


def test_plan_cant_be_inserted_already_approved(db, fcr_with_plan):
    with pytest.raises(RAISES, match="draft or proposed"):
        db.execute("INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256) "
                   "SELECT fcr_id, intent_id, 5, 'approved', '1', '{}', 'mno' FROM gai.plans WHERE id = %s",
                   (fcr_with_plan["plan"],))


def test_full_lifecycle(db, approved_plan):
    p = approved_plan["approved"]
    for status in ("executed", "failed", "rolled_back"):
        db.execute("UPDATE gai.plans SET status = %s WHERE id = %s", (status, p))


def test_approvals_are_append_only(db, fcr_with_plan):
    a = _approve(db, fcr_with_plan["plan"], decision="rejected")
    with pytest.raises(RAISES, match="append-only"):
        db.execute("UPDATE gai.approvals SET decision = 'approved' WHERE id = %s", (a,))
    with pytest.raises(RAISES, match="append-only"):
        db.execute("DELETE FROM gai.approvals WHERE id = %s", (a,))
    with pytest.raises(RAISES, match="append-only"):
        db.execute("TRUNCATE gai.approvals CASCADE")


def test_draft_plan_cant_be_approved(db, fcr_with_plan):
    f = fcr_with_plan
    draft = db.execute("INSERT INTO gai.plans (fcr_id, intent_id, version, schema_version, plan, plan_sha256) "
                       "SELECT fcr_id, intent_id, 6, '1', '{}', 'pqr' FROM gai.plans WHERE id = %s "
                       "RETURNING id", (f["plan"],)).fetchone()[0]
    with pytest.raises(RAISES, match="only a proposed plan"):
        _approve(db, draft, sha="pqr")


@pytest.mark.parametrize("column", ["plan_id", "approval_id", "device_id"])
def test_execution_is_pinned(db, approved_plan, column):
    a = approved_plan
    other = {"plan_id": a["plan"], "approval_id": a["approval"], "device_id": a["device"]}
    e = db.execute("INSERT INTO gai.executions (plan_id, approval_id, device_id) VALUES (%s, %s, %s) "
                   "RETURNING id", (a["approved"], a["approval"], a["device"])).fetchone()[0]
    if column == "device_id":
        other["device_id"] = db.execute("INSERT INTO gai.devices (name, platform) VALUES ('asa-02', 'asa') "
                                        "RETURNING id").fetchone()[0]
    elif column == "approval_id":
        other["approval_id"] = _approve(db, a["plan"])
    with pytest.raises(RAISES, match="can't change"):
        db.execute(sql.SQL("UPDATE gai.executions SET {} = %s WHERE id = %s").format(sql.Identifier(column)),
                   (other[column], e))
    db.execute("UPDATE gai.executions SET status = 'running' WHERE id = %s", (e,))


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
