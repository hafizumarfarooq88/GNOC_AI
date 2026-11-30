"""Database tests for WP-11 T1 FCR intake constraints, triggers, accept_intake(), and grants."""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import subprocess
import sys
import uuid
from contextlib import contextmanager
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest

from gai.fcr.intake import DuplicateIntakeError, FcrIntake, IntakeAttachment, accept_intake
from gai.fcr.intent import FcrFlow
from gai.fcr.word import read_word_fcr

DB_DIR = pathlib.Path(__file__).resolve().parents[2] / "db"
FIXTURES_DIR = pathlib.Path(__file__).resolve().parents[1] / "fixtures"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
_GAI_API_TEST_PW = "gai-api-test-pw-only"
_GAI_WORKER_TEST_PW = "gai-worker-test-pw-only"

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
def _clean_fcrs(db: psycopg.Connection):
    yield
    db.execute(
        "SET session_replication_role = replica; "
        "DELETE FROM gai.audit_log WHERE action = 'fcr.intake'; "
        "DELETE FROM gai.fcr_attachments; DELETE FROM gai.fcr_intents; DELETE FROM gai.fcrs; "
        "SET session_replication_role = DEFAULT;"
    )


def _future_date() -> datetime.date:
    return datetime.datetime.now(datetime.UTC).date() + datetime.timedelta(days=30)


def test_existing_rows_survive_0008_upgrade_with_source_jira(db: psycopg.Connection) -> None:
    """Pre-existing FCR rows written before migration 0008 survive upgrade with source='jira'."""
    with _clean_fcrs(db):
        _alembic("downgrade", "0007")
        try:
            fcr_id = db.execute(
                "INSERT INTO gai.fcrs (jira_key, summary) VALUES ('GNOC-LEGACY-1', 'pre-0008 fcr') RETURNING id"
            ).fetchone()[0]
        finally:
            _alembic("upgrade", "head")

        row = db.execute(
            "SELECT source, jira_key, gnoc_cr_number FROM gai.fcrs WHERE id = %s",
            (fcr_id,),
        ).fetchone()
        assert row == ("jira", "GNOC-LEGACY-1", None)


def test_word_and_jira_shaped_intakes_produce_equivalent_domain_rows(db: psycopg.Connection) -> None:
    """Word-shaped and Jira-shaped sanitized fixtures pass through accept_intake() equivalently."""
    with _clean_fcrs(db):
        word_path = FIXTURES_DIR / "fcr" / "FCR-2001-sample.docx"
        word_intent = read_word_fcr(word_path)
        jira_issue = json.loads((FIXTURES_DIR / "jira" / "issue_sample.json").read_text())
        jfields = jira_issue["fields"]
        access_until = _future_date()

        canonical_flows = [
            FcrFlow(
                row=1,
                source=jfields["customfield_10044"],
                destination=jfields["customfield_10045"],
                protocol=jfields["customfield_10047"]["value"].lower(),
                port=jfields["customfield_10046"],
                description=jfields["customfield_10052"],
                as_written="192.0.2.10 | 198.51.100.20 | TCP 443",
            )
        ]
        canonical_std = {
            "source": jfields["customfield_10044"],
            "destination": jfields["customfield_10045"],
            "ports": jfields["customfield_10046"],
            "protocol": jfields["customfield_10047"]["value"].lower(),
            "direction": jfields["customfield_10048"],
            "source_segment": jfields["customfield_10049"],
            "destination_segment": jfields["customfield_10050"],
            "access_duration": access_until.isoformat(),
            "business_justification": jfields["customfield_10052"],
            "gcr_number": jfields["customfield_10053"],
            "gnoc_cr_number": jfields["customfield_10054"],
            "rule_owner": "Web Platform Team",
        }

        word_intake = FcrIntake(
            source="word_upload",
            sd_ticket=jira_issue["key"],
            email_subject="FW: Approved FCR-2001 access",
            gcr_number="GCR-0001",
            gnoc_cr_number="GNOC-CR-0001",
            uploaded_by="engineer1@example.com",
            fcr_number=word_intent.fcr_id,
            summary="Example synthetic partner connectivity",
            requester="Web Platform Team",
            business_reason=jfields["customfield_10052"],
            rule_owner="Web Platform Team",
            access_until=access_until,
            flows=canonical_flows,
            standard_fields=canonical_std,
            attachments=[
                IntakeAttachment(
                    kind="fcr_word",
                    original_name=word_path.name,
                    stored_name=uuid.uuid4(),
                    media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    size=word_path.stat().st_size,
                    sha256="e" * 64,
                    uploaded_by="engineer1@example.com",
                )
            ],
            actor="engineer1@example.com",
            actor_type="user",
        )
        res_word = accept_intake(db, word_intake)

        jira_std = dict(canonical_std, gcr_number="GCR-0002", gnoc_cr_number="GNOC-CR-0002")
        jira_intake = FcrIntake(
            source="jira",
            jira_key="GNOC-2002",
            jira_url="https://jira.example.com/browse/GNOC-2002",
            sd_ticket=jira_issue["key"],
            gcr_number="GCR-0002",
            gnoc_cr_number="GNOC-CR-0002",
            summary="Example synthetic partner connectivity",
            requester="Web Platform Team",
            business_reason=jfields["customfield_10052"],
            rule_owner="Web Platform Team",
            access_until=access_until,
            flows=canonical_flows,
            standard_fields=jira_std,
            raw_payload=jira_issue,
            actor="jira-sync",
            actor_type="system",
        )
        res_jira = accept_intake(db, jira_intake)

        row_w = db.execute(
            "SELECT summary, requester, status, business_reason, rule_owner, access_until "
            "FROM gai.fcrs WHERE id = %s",
            (res_word.fcr_id,),
        ).fetchone()
        row_j = db.execute(
            "SELECT summary, requester, status, business_reason, rule_owner, access_until "
            "FROM gai.fcrs WHERE id = %s",
            (res_jira.fcr_id,),
        ).fetchone()
        assert row_w == row_j

        intent_w = db.execute(
            "SELECT version, schema_version, status, intent->'flows', intent->'title', intent->'purpose' "
            "FROM gai.fcr_intents WHERE id = %s",
            (res_word.intent_id,),
        ).fetchone()
        intent_j = db.execute(
            "SELECT version, schema_version, status, intent->'flows', intent->'title', intent->'purpose' "
            "FROM gai.fcr_intents WHERE id = %s",
            (res_jira.intent_id,),
        ).fetchone()
        assert intent_w == intent_j


def test_cross_source_duplicate_gnoc_cr_number_is_refused(db: psycopg.Connection) -> None:
    """A Jira ticket and Word upload with the same GNOC CR number are refused naming the existing FCR."""
    with _clean_fcrs(db):
        access_until = _future_date()
        first = accept_intake(
            db,
            FcrIntake(
                source="word_upload",
                sd_ticket="SD-201",
                email_subject="Approved CR 9001",
                gcr_number="GCR-9001",
                gnoc_cr_number="GNOC-CR-9001",
                uploaded_by="eng1@example.com",
                fcr_number="FCR-9001",
                summary="Partner web rule",
                requester="App Team",
                business_reason="Partner onboarding",
                rule_owner="App Owner",
                access_until=access_until,
                flows=[FcrFlow(row=1, source="192.0.2.10", destination="198.51.100.20", protocol="tcp", port="443")],
            ),
        )

        with pytest.raises(DuplicateIntakeError) as exc_info:
            accept_intake(
                db,
                FcrIntake(
                    source="jira",
                    jira_key="GNOC-9001",
                    gcr_number="GCR-9001",
                    gnoc_cr_number="GNOC-CR-9001",
                    summary="Partner web rule duplicate from Jira",
                    requester="App Team",
                    business_reason="Partner onboarding",
                    rule_owner="App Owner",
                    access_until=access_until,
                    flows=[FcrFlow(row=1, source="192.0.2.10", destination="198.51.100.20", protocol="tcp", port="443")],
                ),
            )
        assert exc_info.value.existing_fcr_id == first.fcr_id
        assert f"FCR #{first.fcr_id}" in str(exc_info.value)
        assert "GNOC-CR-9001" in str(exc_info.value)


def test_db_check_and_unique_constraints_enforced(db: psycopg.Connection) -> None:
    """Database constraints reject missing references, invalid dates, duplicate GNOC CRs, and bad metadata."""
    with _clean_fcrs(db):
        tomorrow = datetime.datetime.now(datetime.UTC).date() + datetime.timedelta(days=1)
        yesterday = datetime.datetime.now(datetime.UTC).date() - datetime.timedelta(days=1)
        today = datetime.datetime.now(datetime.UTC).date()

        # Word-upload without GNOC CR number -> rejected.
        with pytest.raises(psycopg.errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, business_reason, rule_owner, summary) "
                "VALUES ('word_upload', 'SD-301', 'Approved', 'GCR-301', 'Need access', 'App Owner', 'missing gnoc cr')"
            )

        # Word-upload without business_reason -> rejected (even if status='needs_clarification').
        with pytest.raises(psycopg.errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, rule_owner, summary) "
                "VALUES ('word_upload', 'SD-302', 'Approved', 'GCR-302', 'GNOC-CR-302', 'App Owner', 'no reason')"
            )
        with pytest.raises(psycopg.errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.fcrs (source, status, sd_ticket, email_subject, gcr_number, gnoc_cr_number, rule_owner, summary) "
                "VALUES ('word_upload', 'needs_clarification', 'SD-302', 'Approved', 'GCR-302', 'GNOC-CR-302', 'App Owner', 'bypass attempt')"
            )

        # Word-upload without rule_owner -> rejected.
        with pytest.raises(psycopg.errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, business_reason, summary) "
                "VALUES ('word_upload', 'SD-303', 'Approved', 'GCR-303', 'GNOC-CR-303', 'Need access', 'no owner')"
            )

        # access_until in the past or equal to upload date -> rejected.
        with pytest.raises(psycopg.errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, "
                "business_reason, rule_owner, access_until, summary) "
                "VALUES ('word_upload', 'SD-304', 'Approved', 'GCR-304', 'GNOC-CR-304', "
                "'Need access', 'App Owner', %s, 'past expiry')",
                (yesterday,),
            )
        with pytest.raises(psycopg.errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, "
                "business_reason, rule_owner, access_until, summary) "
                "VALUES ('word_upload', 'SD-305', 'Approved', 'GCR-305', 'GNOC-CR-305', "
                "'Need access', 'App Owner', %s, 'today expiry')",
                (today,),
            )

        # Bad SD ticket format -> rejected.
        with pytest.raises(psycopg.errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, "
                "business_reason, rule_owner, summary) "
                "VALUES ('word_upload', 'bad-ticket', 'Approved', 'GCR-306', 'GNOC-CR-306', "
                "'Need access', 'App Owner', 'bad sd')"
            )

        # Jira without rule_owner accepted ONLY as needs_clarification, blocked when transitioning out.
        clar_id = db.execute(
            "INSERT INTO gai.fcrs (source, jira_key, status, gcr_number, gnoc_cr_number, business_reason, summary) "
            "VALUES ('jira', 'GNOC-307', 'needs_clarification', 'GCR-307', 'GNOC-CR-307', 'Partner app', 'clar') RETURNING id"
        ).fetchone()[0]
        with pytest.raises(psycopg.errors.CheckViolation):
            db.execute("UPDATE gai.fcrs SET status = 'received' WHERE id = %s", (clar_id,))

        # Valid Word-upload FCR + duplicate GNOC CR check.
        fcr_id = db.execute(
            "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, "
            "business_reason, rule_owner, access_until, summary) "
            "VALUES ('word_upload', 'SD-308', 'Approved CR', 'GCR-308', 'GNOC-CR-308', "
            "'Partner access', 'App Owner', %s, 'valid word') RETURNING id",
            (tomorrow,),
        ).fetchone()[0]
        with pytest.raises(psycopg.errors.UniqueViolation):
            db.execute(
                "INSERT INTO gai.fcrs (source, jira_key, gcr_number, gnoc_cr_number, business_reason, rule_owner, summary) "
                "VALUES ('jira', 'GNOC-308-DUP', 'GCR-308', 'GNOC-CR-308', 'Partner access', 'App Owner', 'dup gnoc cr')"
            )

        # Attachments cannot be updated or deleted once inserted.
        att_id = db.execute(
            "INSERT INTO gai.fcr_attachments (fcr_id, kind, original_name, stored_name, media_type, size, sha256, uploaded_by) "
            "VALUES (%s, 'fcr_word', 'fcr.docx', %s, 'application/zip', 123, %s, 'eng1@example.com') RETURNING id",
            (fcr_id, uuid.uuid4(), "f" * 64),
        ).fetchone()[0]
        with pytest.raises(psycopg.errors.RaiseException, match="never change"):
            db.execute("UPDATE gai.fcr_attachments SET original_name = 'renamed.docx' WHERE id = %s", (att_id,))
        with pytest.raises(psycopg.errors.RaiseException, match="never change"):
            db.execute("DELETE FROM gai.fcr_attachments WHERE id = %s", (att_id,))


def test_gai_api_and_gai_worker_intake_grants(db: psycopg.Connection) -> None:
    """gai_api can execute accept_intake() (INSERT fcrs/fcr_intents/fcr_attachments) but cannot DELETE; gai_worker cannot write intake tables."""
    with _clean_fcrs(db):
        api_dsn = _role_url("gai_api", _GAI_API_TEST_PW)
        worker_dsn = _role_url("gai_worker", _GAI_WORKER_TEST_PW)
        tomorrow = _future_date()

        with psycopg.connect(api_dsn, autocommit=True) as aconn:
            res = accept_intake(
                aconn,
                FcrIntake(
                    source="word_upload",
                    sd_ticket="SD-401",
                    email_subject="Approved portal upload",
                    gcr_number="GCR-401",
                    gnoc_cr_number="GNOC-CR-401",
                    uploaded_by="portal-user@example.com",
                    fcr_number="FCR-401",
                    summary="Portal upload via gai_api",
                    requester="Portal Team",
                    business_reason="Portal workflow test",
                    rule_owner="Portal Owner",
                    access_until=tomorrow,
                    flows=[FcrFlow(row=1, source="192.0.2.20", destination="203.0.113.40", protocol="tcp", port="8443")],
                    attachments=[
                        IntakeAttachment(
                            kind="fcr_word",
                            original_name="FCR-401.docx",
                            stored_name=uuid.uuid4(),
                            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                            size=256,
                            sha256="1" * 64,
                            uploaded_by="portal-user@example.com",
                        )
                    ],
                    actor="portal-user@example.com",
                    actor_type="user",
                ),
            )
            assert res.fcr_id > 0
            assert len(res.attachment_ids) == 1

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                aconn.execute("DELETE FROM gai.fcrs WHERE id = %s", (res.fcr_id,))
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                aconn.execute("DELETE FROM gai.fcr_attachments WHERE id = %s", (res.attachment_ids[0],))
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                aconn.execute("UPDATE gai.fcrs SET summary = 'tamper' WHERE id = %s", (res.fcr_id,))

        with psycopg.connect(worker_dsn, autocommit=True) as wconn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                wconn.execute("SELECT COUNT(*) FROM gai.fcrs")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                wconn.execute("SELECT COUNT(*) FROM gai.fcr_attachments")


def _word_intake(cr: str) -> FcrIntake:
    return FcrIntake(
        source="word_upload",
        sd_ticket="SD-301",
        email_subject=f"Approved {cr}",
        gcr_number=f"GCR-{cr}",
        gnoc_cr_number=cr,
        uploaded_by="eng1@example.com",
        summary="Race test rule",
        business_reason="Partner onboarding",
        rule_owner="App Owner",
        flows=[FcrFlow(row=1, source="192.0.2.10", destination="198.51.100.20", protocol="tcp", port="443")],
    )


def test_legacy_rows_can_still_change_status_after_upgrade(db: psycopg.Connection) -> None:
    """A pre-0008 FCR (no CR numbers, no rule metadata) must not be frozen by the new intake rules."""
    with _clean_fcrs(db):
        _alembic("downgrade", "0007")
        try:
            fcr_id = db.execute(
                "INSERT INTO gai.fcrs (jira_key, summary) VALUES ('GNOC-LEGACY-2', 'pre-0008') RETURNING id"
            ).fetchone()[0]
        finally:
            _alembic("upgrade", "head")
        db.execute("UPDATE gai.fcrs SET status = 'analyzing' WHERE id = %s", (fcr_id,))
        assert db.execute("SELECT status, legacy FROM gai.fcrs WHERE id = %s", (fcr_id,)).fetchone() == (
            "analyzing",
            True,
        )
        with pytest.raises(psycopg.errors.RaiseException):
            db.execute("UPDATE gai.fcrs SET legacy = false WHERE id = %s", (fcr_id,))


def test_new_rows_cannot_claim_legacy(db: psycopg.Connection) -> None:
    """Only the migration marks rows legacy; an INSERT cannot use it to skip the intake rules."""
    with _clean_fcrs(db):
        with pytest.raises(psycopg.errors.RaiseException):
            db.execute(
                "INSERT INTO gai.fcrs (source, summary, legacy) VALUES ('word_upload', 'skip rules', true)"
            )


def test_downgrade_refuses_instead_of_deleting_word_uploads(db: psycopg.Connection) -> None:
    """Downgrading below 0008 must never silently delete FCRs that have no Jira key."""
    with _clean_fcrs(db):
        before_rev = db.execute("SELECT version_num FROM gai.alembic_version").fetchone()
        result = accept_intake(db, _word_intake("GNOC-CR-7001"))
        with pytest.raises(subprocess.CalledProcessError) as exc_info:
            _alembic("downgrade", "0007")
        assert "downgrade below 0008 refused" in exc_info.value.stderr
        assert db.execute("SELECT count(*) FROM gai.fcrs WHERE id = %s", (result.fcr_id,)).fetchone()[0] == 1
        assert db.execute("SELECT version_num FROM gai.alembic_version").fetchone() == before_rev


def test_concurrent_duplicate_intake_names_the_winner(db: psycopg.Connection) -> None:
    """Two intakes racing on one GNOC CR: the loser gets DuplicateIntakeError, not a DB error."""
    import threading

    assert URL is not None
    with _clean_fcrs(db):
        holder = psycopg.connect(_clean_url(URL))  # not autocommit: holds the first insert open
        loser_conn = psycopg.connect(_clean_url(URL), autocommit=True)
        outcome: dict[str, BaseException | None] = {}
        try:
            holder.execute("SELECT 1")  # opens the outer transaction, so accept_intake uses a savepoint
            first = accept_intake(holder, _word_intake("GNOC-CR-7002"))  # not committed yet

            def _second() -> None:
                try:
                    accept_intake(loser_conn, _word_intake("GNOC-CR-7002"))
                    outcome["error"] = None
                except BaseException as exc:  # noqa: BLE001 - recorded for the assertion below
                    outcome["error"] = exc

            t = threading.Thread(target=_second)
            t.start()
            t.join(timeout=2)  # it passes the pre-check, then blocks on the unique index
            assert t.is_alive(), "second intake should wait for the first transaction"
            holder.commit()
            t.join(timeout=10)
        finally:
            holder.close()
            loser_conn.close()
        assert isinstance(outcome.get("error"), DuplicateIntakeError), outcome
        assert outcome["error"].existing_fcr_id == first.fcr_id
