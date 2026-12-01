"""Database tests for WP-11 T7 migration 0011, worker/api grants, search indexes, and locks."""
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

from gai.api.read_store import PostgresReadStore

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


@pytest.fixture(scope="module")
def db():
    assert URL is not None
    _alembic("upgrade", "head")
    with psycopg.connect(_clean_url(URL), autocommit=True) as c:
        c.execute("SELECT set_config('gai.api_db_pw', %s, false)", (_GAI_API_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_api_role.sql").read_text())
        c.execute("SELECT set_config('gai.worker_db_pw', %s, false)", (_GAI_WORKER_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_worker_role.sql").read_text())
        yield c


@contextmanager
def _clean_rows(db: psycopg.Connection):
    try:
        yield
    finally:
        db.execute(
            "SET session_replication_role = replica; "
            "DELETE FROM gai.fcr_attachment_metadata; "
            "DELETE FROM gai.artifacts; DELETE FROM gai.run_step_lines; DELETE FROM gai.run_steps; DELETE FROM gai.runs; "
            "DELETE FROM gai.fcr_attachments; DELETE FROM gai.coverage_results; DELETE FROM gai.plans; "
            "DELETE FROM gai.fcr_intents; DELETE FROM gai.fcrs; DELETE FROM gai.devices; "
            "SET session_replication_role = DEFAULT;"
        )


def test_migration_0011_up_down_up(db: psycopg.Connection) -> None:
    _alembic("downgrade", "0010")
    try:
        tbl = db.execute(
            "SELECT to_regclass('gai.fcr_attachment_metadata')"
        ).fetchone()
        assert tbl == (None,)
    finally:
        _alembic("upgrade", "head")

    tbl_after = db.execute("SELECT to_regclass('gai.fcr_attachment_metadata')").fetchone()
    assert tbl_after is not None and tbl_after[0] is not None


def test_worker_writes_email_meta_and_api_reads_detail_search_and_duplicate(db: psycopg.Connection) -> None:
    with _clean_rows(db):
        dev_id = db.execute(
            "INSERT INTO gai.devices (name, platform, role, mgmt_host) "
            "VALUES ('fw-dc1-act01', 'asa', 'perimeter', '192.0.2.50') RETURNING id"
        ).fetchone()[0]
        fcr_id = db.execute(
            "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, "
            "fcr_number, summary, requester, status, business_reason, rule_owner, notes) "
            "VALUES ('word_upload', 'SD-7701', 'Approved Partner Access', 'GCR-7701', 'GNOC-CR-7701', "
            "'FCR-7701', 'Partner API', 'Web Team', 'received', 'Customer onboarding', 'Web Owner', 'Urgent window') "
            "RETURNING id"
        ).fetchone()[0]
        db.execute(
            "INSERT INTO gai.fcr_intents (fcr_id, version, schema_version, intent, created_by) "
            "VALUES (%s, 1, '1', '{\"flows\": [{\"row\": 1, \"source\": \"192.0.2.10\", "
            "\"destination\": \"198.51.100.20\", \"protocol\": \"tcp\", \"port\": \"443\"}]}', 'alice') ",
            (fcr_id,),
        )
        att_id = db.execute(
            "INSERT INTO gai.fcr_attachments (fcr_id, kind, original_name, stored_name, media_type, size, sha256, uploaded_by) "
            "VALUES (%s, 'approval_email', 'hod.eml', %s, 'message/rfc822', 120, %s, 'alice') RETURNING id",
            (fcr_id, str(uuid.uuid4()), "c" * 64),
        ).fetchone()[0]

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            wconn.execute(
                "INSERT INTO gai.fcr_attachment_metadata (attachment_id, fcr_id, sender, sent_at, subject) "
                "VALUES (%s, %s, 'hod@example.com', '2026-11-30T10:00:00Z', 'Approved Partner Access')",
                (att_id, fcr_id),
            )
            loaded = wconn.execute("SELECT gai.worker_load_fcr_intake(%s)", (fcr_id,)).fetchone()
            assert loaded is not None and loaded[0]["gnoc_cr_number"] == "GNOC-CR-7701"
            wconn.execute(
                "SELECT gai.worker_record_fcr_analysis(%s, 'awaiting_approval', %s::jsonb)",
                (
                    fcr_id,
                    '[{"device": "fw-dc1-act01", "verdict": "covered", '
                    '"result": {"flow": "192.0.2.10 -> 198.51.100.20 tcp/443"}}]',
                ),
            )
            wconn.commit()
            assert db.execute("SELECT status FROM gai.fcrs WHERE id = %s", (fcr_id,)).fetchone()[0] == (
                "awaiting_approval"
            )

            # A re-run on an approved FCR records coverage but never moves the FCR backwards.
            db.execute("UPDATE gai.fcrs SET status = 'approved' WHERE id = %s", (fcr_id,))
            wconn.execute(
                "SELECT gai.worker_record_fcr_analysis(%s, 'needs_clarification', '[]'::jsonb)", (fcr_id,)
            )
            wconn.commit()
            assert db.execute("SELECT status FROM gai.fcrs WHERE id = %s", (fcr_id,)).fetchone()[0] == "approved"

        store = PostgresReadStore(_role_url("gai_api", _GAI_API_TEST_PW))
        detail = store.get_fcr_detail(fcr_id)
        assert detail is not None
        assert detail.fcr.notes == "Urgent window"
        assert len(detail.attachments) == 1
        assert detail.attachments[0].email_metadata is not None
        assert detail.attachments[0].email_metadata.sender == "hod@example.com"

        dup = store.check_duplicate_gnoc_cr("GNOC-CR-7701")
        assert dup.duplicate is True
        assert dup.existing_fcr_id == fcr_id
        assert store.check_duplicate_gnoc_cr("GNOC-CR-999999").duplicate is False

        for q in ("SD-7701", "GCR-7701", "GNOC-CR-7701"):
            hits = store.search(q)
            assert any(h.kind == "fcr" and h.id == str(fcr_id) for h in hits), f"missing search hit for {q}"

        # Exact reference lookup and duplicate check must use indexes (no Seq Scan on fcrs).
        with db.transaction():
            db.execute("SET LOCAL enable_seqscan = off")
            dup_plan = "\n".join(
                r[0]
                for r in db.execute(
                    "EXPLAIN SELECT id, source, jira_key, gnoc_cr_number, fcr_number "
                    "FROM gai.fcrs WHERE gnoc_cr_number = ANY(%s) LIMIT 1",
                    (["GNOC-CR-7701", "gnoc-cr-7701"],),
                )
            )
            assert "Seq Scan on fcrs" not in dup_plan, dup_plan

            exact_search_plan = "\n".join(
                r[0]
                for r in db.execute(
                    "EXPLAIN SELECT id, fcr_number, jira_key, sd_ticket, gcr_number, gnoc_cr_number, summary, source "
                    "FROM gai.fcrs WHERE fcr_number = ANY(%s) OR jira_key = ANY(%s) OR sd_ticket = ANY(%s) "
                    "OR gcr_number = ANY(%s) OR gnoc_cr_number = ANY(%s) LIMIT 25",
                    (["SD-7701"], ["SD-7701"], ["SD-7701"], ["SD-7701"], ["SD-7701"]),
                )
            )
            assert "Seq Scan on fcrs" not in exact_search_plan, exact_search_plan

        # Active device lock lookup finds running netbox_sync / script run on device.
        run_id = uuid.uuid4()
        db.execute(
            "INSERT INTO gai.runs (id, kind, device_id, trigger, actor, status) "
            "VALUES (%s, 'netbox_sync', %s, 'portal', 'bob.engineer', 'running')",
            (run_id, dev_id),
        )
        lock = store.get_active_device_lock(dev_id, device_name="fw-dc1-act01", include_global_sync=True)
        assert lock is not None
        assert lock.holder == "bob.engineer"
        assert lock.run_id == str(run_id)
