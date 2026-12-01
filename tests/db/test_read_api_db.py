"""Database integration tests for migration 0009 indexes and PostgresReadStore under gai_api."""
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
    try:
        yield
    finally:
        db.execute(
            "SET session_replication_role = replica; "
            "DELETE FROM gai.artifacts; DELETE FROM gai.run_step_lines; DELETE FROM gai.run_steps; DELETE FROM gai.runs; "
            "DELETE FROM gai.collector_runs; "
            "DELETE FROM gai.fcr_attachments; DELETE FROM gai.coverage_results; DELETE FROM gai.plans; "
            "DELETE FROM gai.fcr_intents; DELETE FROM gai.fcrs; DELETE FROM gai.snapshots; DELETE FROM gai.devices; "
            "SET session_replication_role = DEFAULT;"
        )


def test_migration_0009_up_down_up(db: psycopg.Connection) -> None:
    _alembic("downgrade", "0008")
    try:
        idx_0008 = {
            r[0]
            for r in db.execute(
                "SELECT indexname FROM pg_indexes WHERE schemaname = 'gai' AND tablename = 'fcrs'"
            )
        }
        assert "fcrs_received_id_desc_idx" not in idx_0008
    finally:
        _alembic("upgrade", "head")

    idx_0009 = {
        r[0]
        for r in db.execute(
            "SELECT indexname FROM pg_indexes WHERE schemaname = 'gai' AND tablename = 'fcrs'"
        )
    }
    assert {"fcrs_received_id_desc_idx", "fcrs_search_trgm_idx"} <= idx_0009


def test_postgres_read_store_works_as_least_privilege_gai_api(db: psycopg.Connection) -> None:
    with _clean_rows(db):
        dev_id = db.execute(
            "INSERT INTO gai.devices (name, platform, role, mgmt_host, netbox_id) "
            "VALUES ('fw-dc1-edge01', 'asa', 'perimeter', '192.0.2.1', 42) RETURNING id"
        ).fetchone()[0]
        fcr_id = db.execute(
            "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, "
            "fcr_number, summary, requester, status, business_reason, rule_owner) "
            "VALUES ('word_upload', 'SD-701', 'Approved', 'GCR-701', 'GNOC-CR-701', "
            "'FCR-701', 'Partner HTTPS', 'App Team', 'received', 'Customer onboarding', 'App Owner') RETURNING id"
        ).fetchone()[0]
        intent_id = db.execute(
            "INSERT INTO gai.fcr_intents (fcr_id, version, schema_version, intent, created_by) "
            "VALUES (%s, 1, '1', '{\"flows\": [{\"row\": 1, \"source\": \"192.0.2.10\", "
            "\"destination\": \"198.51.100.20\", \"protocol\": \"tcp\", \"port\": \"443\"}]}', 'intake') RETURNING id",
            (fcr_id,),
        ).fetchone()[0]
        db.execute(
            "INSERT INTO gai.coverage_results (fcr_id, intent_id, device_id, engine, verdict, result) "
            "VALUES (%s, %s, %s, 'asa_engine', 'uncovered', '{\"acl\": \"inside_in\", \"rule\": \"inside_deny\"}')",
            (fcr_id, intent_id, dev_id),
        )
        run_id = uuid.uuid4()
        db.execute(
            "INSERT INTO gai.runs (id, kind, fcr_id, device_id, trigger, actor, status, finished_at) "
            "VALUES (%s, 'fcr_device', %s, %s, 'timer', 'inbox', 'ok', now())",
            (run_id, fcr_id, dev_id),
        )

        store = PostgresReadStore(_api_url())
        page = store.list_fcrs(
            source="word_upload",
            device="fw-dc1-edge01",
            site="DC1",
            site_devices=["fw-dc1-edge01"],
        )
        assert page.total == 1 and page.items[0].fcr_number == "FCR-701"

        detail = store.get_fcr_detail(fcr_id)
        assert detail is not None and len(detail.flows_with_verdicts) == 1

        replay = store.get_run_replay(str(run_id), after_seq=0)
        assert replay is not None and replay.finished is True

        active_run_id = uuid.uuid4()
        db.execute(
            "INSERT INTO gai.runs (id, kind, fcr_id, device_id, trigger, actor, status, started_at) "
            "VALUES (%s, 'fcr_device', %s, %s, 'portal', 'alice.engineer', 'running', now() + interval '1 second')",
            (active_run_id, fcr_id, dev_id),
        )
        running_page = store.list_fcrs(source="word_upload")
        assert running_page.items[0].has_running_run is True
        assert running_page.items[0].active_run_id == str(active_run_id)
        detail_with_run = store.get_fcr_detail(fcr_id)
        assert detail_with_run is not None
        assert detail_with_run.fcr.has_running_run is True
        assert detail_with_run.fcr.active_run_id == str(active_run_id)

        recent_runs = store.list_runs(limit=10)
        assert recent_runs.total == 2
        assert recent_runs.items[0].id == str(active_run_id)
        assert recent_runs.items[0].status == "running"
        assert recent_runs.items[0].fcr_number == "FCR-701"
        only_running = store.list_runs(status="running", fcr_id=fcr_id)
        assert only_running.total == 1 and only_running.items[0].id == str(active_run_id)

        assert len(store.search("SD-701")) >= 1
        assert len(store.search("192.0.2.10")) >= 1
        assert store.search("'; DROP TABLE gai.fcrs; --") == []
        assert len(store.list_devices(site="DC1", site_devices=["fw-dc1-edge01"])) == 1
        assert len(store.list_devices(platform="asa")) == 1

        att_id = db.execute(
            "INSERT INTO gai.fcr_attachments (fcr_id, kind, original_name, stored_name, media_type, size, sha256, uploaded_by) "
            "VALUES (%s, 'fcr_word', 'FCR-701.docx', %s, 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 42, %s, 'alice') RETURNING id",
            (fcr_id, str(uuid.uuid4()), "b" * 64),
        ).fetchone()[0]
        att = store.get_fcr_attachment(fcr_id, att_id)
        assert att is not None and att.original_name == "FCR-701.docx" and att.sha256 == "b" * 64


def test_fcr_list_count_is_capped_and_never_scans_the_whole_table(
    db: psycopg.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    """QA F4: small tables count exactly; large ones use the estimate or a capped count."""
    import gai.api.read_store as rs

    with _clean_rows(db):
        for n in range(3):
            db.execute(
                "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, "
                "fcr_number, summary, requester, status, business_reason, rule_owner) "
                "VALUES ('word_upload', %s, 'Approved', %s, %s, %s, 'Load', 'App Team', 'received', "
                "'Reason', 'App Owner')",
                (f"SD-90{n}", f"GCR-90{n}", f"GNOC-CR-90{n}", f"FCR-90{n}"),
            )
        db.execute("ANALYZE gai.fcrs")
        store = PostgresReadStore(_api_url())

        page = store.list_fcrs()
        assert (page.total, page.total_exact) == (3, True)

        monkeypatch.setattr(rs, "_COUNT_CAP", 2)
        filtered = store.list_fcrs(status="received")
        assert (filtered.total, filtered.total_exact) == (2, False)
        assert len(filtered.items) == 3
        unfiltered = store.list_fcrs()
        assert (unfiltered.total, unfiltered.total_exact) == (3, False)


def test_run_list_count_is_capped_and_ordered_by_the_started_at_index(
    db: psycopg.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    """QA T5 F1: GET /runs (polled by the home page) never counts or sorts the whole table."""
    import gai.api.read_store as rs

    idx = {
        r[0]
        for r in db.execute(
            "SELECT indexname FROM pg_indexes WHERE schemaname = 'gai' AND tablename = 'runs'"
        )
    }
    assert "runs_running_started_idx" in idx

    with _clean_rows(db):
        for n, st in enumerate(["ok", "running", "failed"]):
            db.execute(
                "INSERT INTO gai.runs (id, kind, trigger, actor, status, started_at, finished_at) "
                "VALUES (%s, 'fcr_device', 'portal', 'alice.engineer', %s, "
                "now() - make_interval(mins => %s), CASE WHEN %s THEN NULL ELSE now() END)",
                (uuid.uuid4(), st, 10 - n, st == "running"),
            )
        store = PostgresReadStore(_api_url())
        page = store.list_runs()
        assert (page.total, page.total_exact) == (3, True)
        assert [i.status for i in page.items] == ["failed", "running", "ok"]

        monkeypatch.setattr(rs, "_COUNT_CAP", 2)
        capped = store.list_runs()
        assert (capped.total, capped.total_exact) == (2, False)
        assert len(capped.items) == 3
        assert store.list_runs(status="running").items[0].status == "running"


def test_time_machine_fcr_lookup_uses_indexes_not_a_full_scan(db: psycopg.Connection) -> None:
    """QA T6 F1: attribution looked FCRs up with upper()/regexp_replace() on every row."""
    from gai.api.read_store import _FCR_TOKEN_LOOKUP_SQL

    cands = ["FCR-2026-0001", "GNOC-1234"]
    with db.transaction():
        db.execute("SET LOCAL enable_seqscan = off")
        plan = "\n".join(
            r[0] for r in db.execute("EXPLAIN " + _FCR_TOKEN_LOOKUP_SQL, (cands, cands, cands))
        )
    assert "Seq Scan on fcrs" not in plan, plan


def test_migration_0010_up_down_up(db: psycopg.Connection) -> None:
    _alembic("downgrade", "0009")
    try:
        idx = {
            r[0]
            for r in db.execute(
                "SELECT indexname FROM pg_indexes WHERE schemaname = 'gai' AND tablename = 'runs'"
            )
        }
        assert "runs_running_started_idx" not in idx
    finally:
        _alembic("upgrade", "head")


def test_device_netbox_sync_and_snapshot_diff_attribution_as_gai_api(
    db: psycopg.Connection, tmp_path: pathlib.Path
) -> None:
    """WP-11 T6: gai_api reads last NetBox sync (runs + collector_runs) and attributes diff lines to gai.fcrs."""
    import hashlib
    import json

    from gai.api.snapshot_diff import SnapshotTooLargeError

    fx_dir = ROOT / "tests" / "fixtures" / "asa" / "snapshots"
    before_text = (fx_dir / "host-443-before.cfg").read_text(encoding="utf-8")
    after_text = (fx_dir / "host-443-after.cfg").read_text(encoding="utf-8")
    (tmp_path / "before.cfg").write_text(before_text, encoding="utf-8")
    (tmp_path / "after.cfg").write_text(after_text, encoding="utf-8")
    sha_before = hashlib.sha256(before_text.encode("utf-8")).hexdigest()
    sha_after = hashlib.sha256(after_text.encode("utf-8")).hexdigest()

    with _clean_rows(db):
        dev_id = db.execute(
            "INSERT INTO gai.devices (name, platform, role, mgmt_host, netbox_id) "
            "VALUES ('host-443.example.com', 'asa', 'perimeter', '192.0.2.1', 42) RETURNING id"
        ).fetchone()[0]
        fcr_id = db.execute(
            "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, "
            "fcr_number, summary, requester, status, business_reason, rule_owner) "
            "VALUES ('word_upload', 'SD-10002', 'Approved', 'GCR-01234', 'GNOC-CR-01234', "
            "'01234', 'Telemetry TCP', 'Alex Morgan', 'awaiting_approval', 'Lab telemetry', 'Platform Owner') "
            "RETURNING id"
        ).fetchone()[0]
        s1_id = db.execute(
            "INSERT INTO gai.snapshots (device_id, source, taken_at, storage_path, sha256, size_bytes) "
            "VALUES (%s, 'asa_cli', '2026-10-20T10:00:00Z', 'before.cfg', %s, %s) RETURNING id",
            (dev_id, sha_before, len(before_text.encode("utf-8"))),
        ).fetchone()[0]
        s2_id = db.execute(
            "INSERT INTO gai.snapshots (device_id, source, taken_at, storage_path, sha256, size_bytes) "
            "VALUES (%s, 'asa_cli', '2026-10-21T20:00:00Z', 'after.cfg', %s, %s) RETURNING id",
            (dev_id, sha_after, len(after_text.encode("utf-8"))),
        ).fetchone()[0]

        cr_id = db.execute(
            "INSERT INTO gai.collector_runs (collector, started_at, finished_at, status, dry_run, summary, results) "
            "VALUES ('netbox-devices-sync', '2026-10-21T20:05:00Z', '2026-10-21T20:06:00Z', 'ok', false, "
            "%s::jsonb, %s::jsonb) RETURNING id",
            (
                json.dumps({"devices": 1, "synced": 1}),
                json.dumps(
                    [
                        {
                            "device": "host-443.example.com",
                            "status": "ok",
                            "changes": ["read host-443.example.com: 4 interface(s)", "updated prefix 10.64.222.64/26"],
                        }
                    ]
                ),
            ),
        ).fetchone()[0]
        run_id = uuid.uuid4()
        db.execute(
            "INSERT INTO gai.runs (id, kind, started_at, finished_at, status, trigger, actor, summary, collector_run_id) "
            "VALUES (%s, 'netbox_sync', '2026-10-21T20:05:00Z', '2026-10-21T20:06:00Z', 'ok', 'timer', 'netbox-devices-sync', %s::jsonb, %s)",
            (run_id, json.dumps({"results": [{"device": "host-443.example.com", "status": "ok"}]}), cr_id),
        )

        store = PostgresReadStore(_api_url())
        detail = store.get_device_detail(dev_id)
        assert detail is not None
        assert detail.last_netbox_sync is not None
        assert detail.last_netbox_sync.run_id == str(run_id)
        assert detail.last_netbox_sync.collector_run_id == cr_id
        assert detail.last_netbox_sync.status == "ok"
        assert "4 interface(s)" in detail.last_netbox_sync.summary

        diff = store.get_snapshot_diff(dev_id, s1_id, s2_id, snapshots_root=tmp_path)
        assert diff is not None
        assert diff.added_lines == 6
        assert diff.removed_lines == 0
        assert len(diff.attributions) == 5
        assert all(a.fcr_id == fcr_id and a.fcr_number == "01234" for a in diff.attributions)

        with pytest.raises(SnapshotTooLargeError):
            store.get_snapshot_diff(dev_id, s1_id, s2_id, snapshots_root=tmp_path, max_bytes=100)

