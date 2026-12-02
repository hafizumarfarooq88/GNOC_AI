"""Database integration tests for migration 0012 indexes and dashboard queries under gai_api."""
from __future__ import annotations

import datetime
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

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")


def _clean_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def _api_url() -> str:
    assert URL is not None
    parsed = urlparse(_clean_url(URL))
    host_port = parsed.hostname or "127.0.0.1"
    if parsed.port:
        host_port = f"{host_port}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=f"gai_api:{_GAI_API_TEST_PW}@{host_port}"))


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
        yield c


@contextmanager
def _clean_rows(db: psycopg.Connection):
    def _wipe() -> None:
        db.execute(
            "SET session_replication_role = replica; "
            "DELETE FROM gai.artifacts; DELETE FROM gai.run_step_lines; DELETE FROM gai.run_steps; "
            "DELETE FROM gai.runs; DELETE FROM gai.collector_runs; "
            "DELETE FROM gai.approvals; DELETE FROM gai.plans; "
            "DELETE FROM gai.fcr_attachment_metadata; DELETE FROM gai.fcr_attachments; "
            "DELETE FROM gai.coverage_results; DELETE FROM gai.fcr_intents; DELETE FROM gai.fcrs; "
            "DELETE FROM gai.snapshots; DELETE FROM gai.devices; "
            "SET session_replication_role = DEFAULT;"
        )

    _wipe()
    try:
        yield
    finally:
        _wipe()


def _insert_fcr(
    db: psycopg.Connection,
    idx: int,
    *,
    status: str,
    received_at: datetime.datetime,
    updated_at: datetime.datetime | None = None,
    uploaded_by: str | None = None,
    requester: str = "req@example.com",
) -> int:
    upd = updated_at or received_at
    row = db.execute(
        """
        INSERT INTO gai.fcrs (
          source, sd_ticket, email_subject, gcr_number, gnoc_cr_number,
          fcr_number, summary, requester, uploaded_by, status,
          business_reason, rule_owner, received_at, created_at, updated_at
        )
        VALUES (
          'word_upload', %s, 'Approved', %s, %s,
          %s, %s, %s, %s, %s,
          'Dashboard test access', 'Platform Owner', %s, %s, %s
        )
        RETURNING id
        """,
        (
            f"SD-{8000 + idx}",
            f"GCR-{8000 + idx}",
            f"GNOC-CR-{8000 + idx}",
            f"FCR-{8000 + idx}",
            f"Dashboard test FCR {idx}",
            requester,
            uploaded_by,
            status,
            received_at,
            received_at,
            upd,
        ),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _insert_intent_and_plan(
    db: psycopg.Connection,
    fcr_id: int,
    *,
    version: int,
    created_at: datetime.datetime,
) -> int:
    intent_id = db.execute(
        "INSERT INTO gai.fcr_intents (fcr_id, version, schema_version, intent, created_by) "
        "VALUES (%s, %s, '1', '{\"flows\": []}', 'test') "
        "ON CONFLICT (fcr_id, version) DO UPDATE SET schema_version = EXCLUDED.schema_version "
        "RETURNING id",
        (fcr_id, 1),
    ).fetchone()[0]
    plan_id = db.execute(
        """
        INSERT INTO gai.plans (
          fcr_id, intent_id, version, status, schema_version, plan, plan_sha256, created_at, updated_at
        )
        VALUES (%s, %s, %s, 'proposed', '1', '{}'::jsonb, %s, %s, %s)
        RETURNING id
        """,
        (fcr_id, intent_id, version, f"{fcr_id:032d}{version:032d}", created_at, created_at),
    ).fetchone()[0]
    return int(plan_id)


def test_migration_0012_up_down_up(db: psycopg.Connection) -> None:
    _alembic("downgrade", "0011")
    try:
        idx_0011 = {
            r[0]
            for r in db.execute(
                "SELECT indexname FROM pg_indexes WHERE schemaname = 'gai'"
            )
        }
        assert "fcrs_open_status_idx" not in idx_0011
        assert "runs_failed_started_idx" not in idx_0011
        assert "runs_actor_fcr_started_idx" not in idx_0011
    finally:
        _alembic("upgrade", "head")

    idx_0012 = {
        r[0]
        for r in db.execute(
            "SELECT indexname FROM pg_indexes WHERE schemaname = 'gai'"
        )
    }
    assert {
        "fcrs_open_status_idx",
        "fcrs_received_status_idx",
        "fcrs_updated_id_desc_idx",
        "fcrs_uploaded_by_received_idx",
        "fcrs_requester_lower_received_idx",
        "runs_failed_started_idx",
        "runs_actor_fcr_started_idx",
        "approvals_decided_by_idx",
        "fcr_attachments_uploaded_by_idx",
        "plans_fcr_created_idx",
    } <= idx_0012


def test_dashboard_queries_use_indexes_no_seq_scan_as_gai_api(db: psycopg.Connection) -> None:
    """Every dashboard SQL query must avoid Seq Scan on fcrs or runs when run as gai_api."""
    from gai.api.read_store import (
        _DASHBOARD_ACTIVITY_FCRS_SQL,
        _DASHBOARD_ACTIVITY_RUNS_SQL,
        _DASHBOARD_ALREADY_ALLOWED_SQL,
        _DASHBOARD_FAILED_RUNS_SQL,
        _DASHBOARD_FCRS_THIS_WEEK_SQL,
        _DASHBOARD_MEDIAN_PLAN_SQL,
        _DASHBOARD_MY_FCRS_APPROVALS_SQL,
        _DASHBOARD_MY_FCRS_ATTACHMENTS_SQL,
        _DASHBOARD_MY_FCRS_REQUESTER_SQL,
        _DASHBOARD_MY_FCRS_RUNS_SQL,
        _DASHBOARD_MY_FCRS_UPLOADED_SQL,
        _DASHBOARD_NETBOX_SYNC_SQL,
        _DASHBOARD_OPEN_FCRS_SQL,
        ANALYSED_FCR_STATUSES,
    )

    now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC)
    week_start = datetime.datetime(2026, 11, 30, 0, 0, tzinfo=datetime.UTC)
    win_30d = now - datetime.timedelta(days=30)
    win_24h = now - datetime.timedelta(hours=24)
    identities = ["alice.engineer", "alice@example.com"]

    queries: list[tuple[str, str, tuple[object, ...]]] = [
        ("fcrs_this_week", _DASHBOARD_FCRS_THIS_WEEK_SQL, (week_start,)),
        ("open_fcrs", _DASHBOARD_OPEN_FCRS_SQL, (10_001,)),
        (
            "already_allowed",
            _DASHBOARD_ALREADY_ALLOWED_SQL,
            (win_30d, list(ANALYSED_FCR_STATUSES)),
        ),
        ("median_plan", _DASHBOARD_MEDIAN_PLAN_SQL, (win_30d, win_30d)),
        ("failed_runs_24h", _DASHBOARD_FAILED_RUNS_SQL, (win_24h,)),
        ("netbox_sync", _DASHBOARD_NETBOX_SYNC_SQL, ()),
        ("activity_runs", _DASHBOARD_ACTIVITY_RUNS_SQL, ()),
        ("activity_fcrs", _DASHBOARD_ACTIVITY_FCRS_SQL, ()),
        ("my_fcrs_uploaded", _DASHBOARD_MY_FCRS_UPLOADED_SQL, (identities,)),
        ("my_fcrs_requester", _DASHBOARD_MY_FCRS_REQUESTER_SQL, (identities,)),
        ("my_fcrs_runs", _DASHBOARD_MY_FCRS_RUNS_SQL, (identities,)),
        ("my_fcrs_approvals", _DASHBOARD_MY_FCRS_APPROVALS_SQL, (identities,)),
        ("my_fcrs_attachments", _DASHBOARD_MY_FCRS_ATTACHMENTS_SQL, (identities,)),
    ]

    with psycopg.connect(_api_url()) as api_conn:
        for label, sql_stmt, params in queries:
            with api_conn.transaction():
                api_conn.execute("SET LOCAL enable_seqscan = off")
                plan = "\n".join(
                    r[0] for r in api_conn.execute("EXPLAIN " + sql_stmt, params)
                )
            assert "Seq Scan on fcrs" not in plan, f"{label} did Seq Scan on fcrs:\n{plan}"
            assert "Seq Scan on runs" not in plan, f"{label} did Seq Scan on runs:\n{plan}"


def test_dashboard_matches_independent_sql_and_window_edges(db: psycopg.Connection) -> None:
    """Seed window edges (week, 24h, 30d) and verify tiles match independent SQL and literals."""
    # Fixed Wednesday 2026-12-02 15:00:00 UTC -> Monday 00:00 is 2026-11-30 00:00:00 UTC
    now = datetime.datetime(2026, 12, 2, 15, 0, 0, tzinfo=datetime.UTC)
    week_start = datetime.datetime(2026, 11, 30, 0, 0, 0, tzinfo=datetime.UTC)
    win_24h = now - datetime.timedelta(hours=24)
    win_30d = now - datetime.timedelta(days=30)

    with _clean_rows(db):
        # 1. Exactly at week_start (inside week, open, not analysed)
        f1 = _insert_fcr(
            db, 1, status="received", received_at=week_start, uploaded_by="alice.engineer"
        )
        # 2. Just inside this week (+10s), awaiting_approval (open, analysed), 2 plans (+600s, +3600s)
        f2 = _insert_fcr(
            db, 2, status="awaiting_approval", received_at=week_start + datetime.timedelta(seconds=10),
            requester="alice@example.com"
        )
        _insert_intent_and_plan(db, f2, version=1, created_at=week_start + datetime.timedelta(seconds=610))
        _insert_intent_and_plan(db, f2, version=2, created_at=week_start + datetime.timedelta(seconds=3610))

        # 3. Just outside this week (-10s), no_change_needed (closed, inside 30d, allowed!)
        _insert_fcr(
            db, 3, status="no_change_needed", received_at=week_start - datetime.timedelta(seconds=10)
        )

        # 4. Just inside 30d (+10s), completed (closed, inside 30d, needed change), 1 plan (+1800s)
        f4 = _insert_fcr(
            db, 4, status="completed", received_at=win_30d + datetime.timedelta(seconds=10)
        )
        p4_id = _insert_intent_and_plan(
            db, f4, version=1, created_at=win_30d + datetime.timedelta(seconds=1810)
        )
        db.execute(
            "INSERT INTO gai.approvals (plan_id, plan_sha256, decision, decided_by, decided_at) "
            "VALUES (%s, %s, 'approved', 'alice.engineer', %s)",
            (p4_id, f"{f4:032d}{1:032d}", win_30d + datetime.timedelta(seconds=2000)),
        )

        # 5. Inside 30d, no_change_needed (allowed), closed
        _insert_fcr(
            db, 5, status="no_change_needed", received_at=now - datetime.timedelta(days=10)
        )

        # 6. Just outside 30d (-10s), no_change_needed -> must NOT count in 30d share or plan median!
        f6 = _insert_fcr(
            db, 6, status="no_change_needed", received_at=win_30d - datetime.timedelta(seconds=10)
        )
        _insert_intent_and_plan(
            db, f6, version=1, created_at=win_30d + datetime.timedelta(seconds=9000)
        )

        # 7. Closed statuses (rejected, cancelled, rolled_back) vs open statuses (analyzing, escalated)
        _insert_fcr(db, 7, status="rejected", received_at=now - datetime.timedelta(days=5))
        _insert_fcr(db, 8, status="cancelled", received_at=now - datetime.timedelta(days=6))
        _insert_fcr(db, 9, status="rolled_back", received_at=now - datetime.timedelta(days=7))
        f10 = _insert_fcr(
            db, 10, status="escalated", received_at=now - datetime.timedelta(days=8),
            uploaded_by="bob.engineer", requester="bob@example.com"
        )
        # Alice ran something on f10 -> f10 must be in Alice's my_fcrs!
        db.execute(
            "INSERT INTO gai.runs (id, kind, fcr_id, trigger, actor, status, started_at, finished_at) "
            "VALUES (%s, 'fcr_device', %s, 'portal', 'alice.engineer', 'ok', %s, %s)",
            (uuid.uuid4(), f10, now - datetime.timedelta(hours=2), now - datetime.timedelta(hours=1, minutes=59)),
        )
        # Bob's FCR that Alice never touched -> must NOT be in Alice's my_fcrs
        f11 = _insert_fcr(
            db, 11, status="analyzing", received_at=now - datetime.timedelta(days=9),
            uploaded_by="bob.engineer", requester="bob@example.com"
        )
        db.execute(
            "INSERT INTO gai.runs (id, kind, fcr_id, trigger, actor, status, started_at, finished_at) "
            "VALUES (%s, 'fcr_device', %s, 'portal', 'bob.engineer', 'ok', %s, %s)",
            (uuid.uuid4(), f11, now - datetime.timedelta(hours=3), now - datetime.timedelta(hours=2, minutes=59)),
        )

        # Runs across 24h boundary:
        # 2 failed inside 24h (one at exact boundary, one +1m), 1 failed outside 24h (-1m), 1 ok inside 24h
        db.execute(
            "INSERT INTO gai.runs (id, kind, trigger, actor, status, started_at, finished_at) "
            "VALUES (%s, 'script', 'cli', 'system', 'failed', %s, %s)",
            (uuid.uuid4(), win_24h, win_24h + datetime.timedelta(seconds=5)),
        )
        db.execute(
            "INSERT INTO gai.runs (id, kind, trigger, actor, status, started_at, finished_at) "
            "VALUES (%s, 'fcr_inbox', 'timer', 'inbox', 'failed', %s, %s)",
            (uuid.uuid4(), win_24h + datetime.timedelta(minutes=1), win_24h + datetime.timedelta(minutes=2)),
        )
        db.execute(
            "INSERT INTO gai.runs (id, kind, trigger, actor, status, started_at, finished_at) "
            "VALUES (%s, 'script', 'cli', 'system', 'failed', %s, %s)",
            (uuid.uuid4(), win_24h - datetime.timedelta(minutes=1), win_24h - datetime.timedelta(seconds=30)),
        )

        store = PostgresReadStore(_api_url())

        # Before any netbox_sync run finishes, netbox_sync must report "not_yet"
        dash_no_nb = store.get_dashboard(
            username="alice.engineer",
            email="alice@example.com",
            now=now,
            netbox_sync_interval_minutes=30,
        )
        assert dash_no_nb.netbox_sync.status == "not_yet"
        assert dash_no_nb.netbox_sync.next_sync_at is None

        # Seed a finished netbox_sync run
        nb_finished = now - datetime.timedelta(minutes=10)
        nb_run_id = uuid.uuid4()
        db.execute(
            "INSERT INTO gai.runs (id, kind, trigger, actor, status, started_at, finished_at) "
            "VALUES (%s, 'netbox_sync', 'timer', 'netbox-devices-sync', 'ok', %s, %s)",
            (nb_run_id, nb_finished - datetime.timedelta(minutes=1), nb_finished),
        )
        # A later one-device "Sync now" from the portal does not move the timer's schedule.
        db.execute(
            "INSERT INTO gai.runs (id, kind, trigger, actor, status, started_at, finished_at) "
            "VALUES (%s, 'netbox_sync', 'portal', 'bob.engineer', 'ok', %s, %s)",
            (uuid.uuid4(), now - datetime.timedelta(minutes=3), now - datetime.timedelta(minutes=2)),
        )

        dash = store.get_dashboard(
            username="alice.engineer",
            email="alice@example.com",
            now=now,
            netbox_sync_interval_minutes=30,
        )

        # Independent hand-written SQL assertions
        sql_week = db.execute(
            "SELECT COUNT(*) FROM gai.fcrs WHERE received_at >= %s",
            (week_start,),
        ).fetchone()[0]
        sql_open = db.execute(
            "SELECT COUNT(*) FROM gai.fcrs "
            "WHERE status NOT IN ('completed', 'rejected', 'cancelled', 'rolled_back', 'no_change_needed')",
        ).fetchone()[0]
        sql_allowed_row = db.execute(
            """
            SELECT COUNT(*) FILTER (WHERE status = 'no_change_needed'),
                   COUNT(*)
              FROM gai.fcrs
             WHERE received_at >= %s
               AND status IN (
                 'no_change_needed', 'awaiting_approval', 'approved', 'rejected',
                 'executing', 'pending_traffic_confirmation', 'completed', 'rolled_back', 'escalated'
               )
            """,
            (win_30d,),
        ).fetchone()
        sql_median = db.execute(
            """
            SELECT percentile_cont(0.5) WITHIN GROUP (
                     ORDER BY EXTRACT(EPOCH FROM (first_plan_at - f.received_at))
                   )
              FROM gai.fcrs f
              JOIN (
                SELECT fcr_id, MIN(created_at) AS first_plan_at
                  FROM gai.plans
                 GROUP BY fcr_id
              ) fp ON fp.fcr_id = f.id
             WHERE f.received_at >= %s
            """,
            (win_30d,),
        ).fetchone()[0]
        sql_failed_24h = db.execute(
            "SELECT COUNT(*) FROM gai.runs WHERE status = 'failed' AND started_at >= %s",
            (win_24h,),
        ).fetchone()[0]

        # Expected literals:
        # this week: f1, f2 -> 2
        assert dash.fcrs.received_this_week == sql_week == 2
        assert dash.fcrs.week_start == week_start
        # open now: f1 (received), f2 (awaiting_approval), f10 (escalated), f11 (analyzing) -> 4
        assert dash.fcrs.open_now == sql_open == 4
        assert dash.fcrs.open_now_exact is True
        # 30d analysed: f2 (awaiting_approval), f3 (no_change_needed), f4 (completed), f5 (no_change_needed),
        # f7 (rejected), f10 (escalated) -> 6 analysed (f1 received, f8 cancelled, f9 rolled_back excluded? Wait!)
        # Wait: let's assert equality with sql_allowed_row and exact expected counts:
        # f2 (awaiting_approval), f3 (no_change_needed), f4 (completed), f5 (no_change_needed),
        # f7 (rejected), f9 (rolled_back), f10 (escalated) -> numerator=2 (f3, f5), denominator=7
        assert dash.already_allowed.numerator == sql_allowed_row[0] == 2
        assert dash.already_allowed.denominator == sql_allowed_row[1] == 7
        assert dash.already_allowed.share == pytest.approx(2 / 7)
        # Median of [600, 1800] = 1200.0 seconds (f6 excluded because outside 30d)
        assert dash.median_intake_to_plan.median_seconds == pytest.approx(float(sql_median)) == pytest.approx(1200.0)
        assert dash.median_intake_to_plan.sample_count == 2
        # Failed runs in last 24h: 2
        assert dash.failed_runs.count_24h == sql_failed_24h == 2
        assert dash.failed_runs.link == "/runs?status=failed"
        # Next NetBox sync: nb_finished + 30 min
        assert dash.netbox_sync.status == "scheduled"
        assert dash.netbox_sync.last_run_id == str(nb_run_id)
        assert dash.netbox_sync.next_sync_at == nb_finished + datetime.timedelta(minutes=30)
        # Recent activity: <= 20 items, newest first
        assert 1 <= len(dash.recent_activity) <= 20
        ts_list = [item.occurred_at for item in dash.recent_activity]
        assert ts_list == sorted(ts_list, reverse=True)
        # My FCRs: f1 (uploaded), f2 (requested), f4 (approved), f10 (ran) -> 4; f11 (bob) excluded
        assert {item.id for item in dash.my_fcrs} == {f1, f2, f4, f10}


def test_dashboard_empty_database_returns_null_median_zero_share_and_not_yet(db: psycopg.Connection) -> None:
    with _clean_rows(db):
        store = PostgresReadStore(_api_url())
        dash = store.get_dashboard(username="alice.engineer", email="alice@example.com")
        assert dash.fcrs.received_this_week == 0
        assert dash.fcrs.open_now == 0
        assert dash.already_allowed.numerator == 0
        assert dash.already_allowed.denominator == 0
        assert dash.already_allowed.share is None
        assert dash.median_intake_to_plan.median_seconds is None
        assert dash.median_intake_to_plan.sample_count == 0
        assert dash.failed_runs.count_24h == 0
        assert dash.netbox_sync.status == "not_yet"
        assert dash.netbox_sync.next_sync_at is None
        assert dash.recent_activity == []
        assert dash.my_fcrs == []


def test_dashboard_shared_tiles_cached_briefly_but_my_fcrs_always_fresh(
    db: psycopg.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Load fix 2026-12-02: shared tiles are cached per process for a few seconds; "my FCRs" never is."""
    now = datetime.datetime.now(datetime.UTC)
    with _clean_rows(db):
        monkeypatch.setenv("GAI_API_DASHBOARD_CACHE_SECONDS", "60")
        store = PostgresReadStore(_api_url())
        first = store.get_dashboard(username="alice.engineer", email="alice@example.com")
        assert first.fcrs.open_now == 0 and first.my_fcrs == []

        _insert_fcr(db, 1, status="received", received_at=now, uploaded_by="alice.engineer")
        second = store.get_dashboard(username="alice.engineer", email="alice@example.com")
        assert second.fcrs.open_now == 0  # shared tile served from the cache
        assert [f.fcr_number for f in second.my_fcrs] == ["FCR-8001"]  # per-user list is fresh

        monkeypatch.setenv("GAI_API_DASHBOARD_CACHE_SECONDS", "0")
        third = store.get_dashboard(username="alice.engineer", email="alice@example.com")
        assert third.fcrs.open_now == 1  # cache disabled

        monkeypatch.setenv("GAI_API_DASHBOARD_CACHE_SECONDS", "60")
        pinned = store.get_dashboard(username="alice.engineer", email="alice@example.com", now=now)
        assert pinned.fcrs.open_now == 1  # an explicit `now` never uses the cache
