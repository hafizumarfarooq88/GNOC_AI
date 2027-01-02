"""Database integration tests for change-table intake via gai.api_add_change_items (WP-22 T5)."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest
from psycopg import errors

from gai.netchange.tables import insert_change_items_via_api, read_change_table_file
from gai.netchange.template import TEMPLATE_ASSET_PATH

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


@pytest.fixture(scope="module")
def db() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    assert URL is not None
    env = dict(os.environ, GAI_DATABASE_URL=URL)
    subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(DB_DIR / "alembic.ini"), "upgrade", "head"],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    with psycopg.connect(_clean_url(URL), autocommit=True) as c:
        c.execute("SELECT set_config('gai.api_db_pw', %s, false)", (_GAI_API_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_api_role.sql").read_text(encoding="utf-8"))
        c.execute("SELECT set_config('gai.worker_db_pw', %s, false)", (_GAI_WORKER_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_worker_role.sql").read_text(encoding="utf-8"))
        yield c


@contextmanager
def _clean_fcrs(db: psycopg.Connection[tuple[Any, ...]]) -> Iterator[None]:
    def _wipe() -> None:
        db.execute(
            "SET session_replication_role = replica; "
            "DELETE FROM gai.change_items; "
            "DELETE FROM gai.fcrs; "
            "SET session_replication_role = DEFAULT;"
        )

    _wipe()
    try:
        yield
    finally:
        _wipe()


def test_insert_change_items_via_api_feeds_gai_change_items_as_gai_api(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Change-table reader feeds gai.change_items through gai.api_add_change_items as gai_api."""
    with _clean_fcrs(db):
        row = db.execute(
            """
            INSERT INTO gai.fcrs (
              source, gcr_number, gnoc_cr_number, fcr_number, summary,
              requester, business_reason, rule_owner, sd_ticket, email_subject
            )
            VALUES (
              'excel_upload', 'GCR-2250', 'GNOC-CR-2250', 'FCR-2250',
              'Excel change table test', 'NetOps', 'Add VLAN 120 and route',
              'App Owner', 'SD-2250', 'FW/SW change request'
            )
            RETURNING id
            """
        ).fetchone()
        assert row is not None
        fcr_id = int(row[0])

        parsed = read_change_table_file(TEMPLATE_ASSET_PATH)
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            inserted = insert_change_items_via_api(aconn, fcr_id, parsed, actor="alice.submit")
            aconn.commit()

        assert len(inserted) == len(parsed.rows)
        db_rows = db.execute(
            """
            SELECT item_no, kind, source, status, created_by
              FROM gai.change_items
             WHERE fcr_id = %s
             ORDER BY item_no
            """,
            (fcr_id,),
        ).fetchall()
        assert len(db_rows) == len(parsed.rows)
        assert all(r[2] == "excel_table" and r[3] == "unconfirmed" and r[4] == "alice.submit" for r in db_rows)


def test_import_script_populates_db_via_api_add_change_items(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """fcr-change-items-import.py --fcr-id inserts valid and not_understood rows via T2 API."""
    with _clean_fcrs(db):
        row = db.execute(
            """
            INSERT INTO gai.fcrs (
              source, gcr_number, gnoc_cr_number, fcr_number, summary,
              requester, business_reason, rule_owner
            )
            VALUES (
              'portal_form', 'GCR-2251', 'GNOC-CR-2251', 'FCR-2251',
              'Word change table test', 'NetOps', 'Decommission VLAN 119', 'App Owner'
            )
            RETURNING id
            """
        ).fetchone()
        assert row is not None
        fcr_id = int(row[0])

        fixture = ROOT / "tests" / "fixtures" / "change_tables" / "req04_l1_decommission_word.docx"
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "fcr-change-items-import.py"),
                "--input",
                str(fixture),
                "--fcr-id",
                str(fcr_id),
                "--actor",
                "alice.submit",
                "--database-url",
                _role_url("gai_api", _GAI_API_TEST_PW),
                "--json",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        # req04 has 2 valid rows and 1 not_understood row -> exit code 2 (partial)
        assert proc.returncode == 2
        doc = json.loads(proc.stdout)
        assert {r["status"] for r in doc["results"]} == {"ok", "failed"}

        db_rows = db.execute(
            "SELECT kind, status, raw_cells FROM gai.change_items WHERE fcr_id = %s ORDER BY item_no",
            (fcr_id,),
        ).fetchall()
        assert [(r[0], r[1]) for r in db_rows] == [
            ("trunk_vlan_remove", "unconfirmed"),
            ("vlan_remove", "unconfirmed"),
            (None, "not_understood"),
        ]
        assert db_rows[2][2] is not None


def test_import_is_idempotent_for_same_fcr_and_file_sha256_for_api_and_worker(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AUDIT-T5-5 & T5-14(a): importing the same file twice does not append duplicates; gai_worker works."""
    with _clean_fcrs(db):
        row = db.execute(
            """
            INSERT INTO gai.fcrs (
              source, gcr_number, gnoc_cr_number, fcr_number, summary,
              requester, business_reason, rule_owner
            )
            VALUES (
              'portal_form', 'GCR-2252', 'GNOC-CR-2252', 'FCR-2252',
              'Idempotent import test', 'NetOps', 'Decommission VLAN 119', 'App Owner'
            )
            RETURNING id
            """
        ).fetchone()
        assert row is not None
        fcr_id = int(row[0])

        fixture = ROOT / "tests" / "fixtures" / "change_tables" / "req04_l1_decommission_word.docx"
        # 1. Run twice as gai_worker via script.
        for _ in range(2):
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "fcr-change-items-import.py"),
                    "--input",
                    str(fixture),
                    "--fcr-id",
                    str(fcr_id),
                    "--database-url",
                    _role_url("gai_worker", _GAI_WORKER_TEST_PW),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert proc.returncode == 2, proc.stderr

        count_after_worker = db.execute(
            "SELECT count(*) FROM gai.change_items WHERE fcr_id = %s",
            (fcr_id,),
        ).fetchone()
        assert count_after_worker == (3,)

        # 2. Re-running as gai_api with the same file sha256 also returns existing rows without duplicating.
        parsed = read_change_table_file(fixture)
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            second = insert_change_items_via_api(aconn, fcr_id, parsed, actor="alice.submit")
            aconn.commit()
        assert len(second) == 3

        count_after_api = db.execute(
            "SELECT count(*) FROM gai.change_items WHERE fcr_id = %s",
            (fcr_id,),
        ).fetchone()
        assert count_after_api == (3,)


def test_import_script_repeated_run_reports_zero_new_and_worker_fn(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AUDIT-T5R-11(b): repeated import says 0 new items added and reports count + function name."""
    with _clean_fcrs(db):
        row = db.execute(
            """
            INSERT INTO gai.fcrs (
              source, gcr_number, gnoc_cr_number, fcr_number, summary,
              requester, business_reason, rule_owner
            )
            VALUES (
              'portal_form', 'GCR-2253', 'GNOC-CR-2253', 'FCR-2253',
              'Repeat message test', 'NetOps', 'Decommission VLAN 119', 'App Owner'
            )
            RETURNING id
            """
        ).fetchone()
        assert row is not None
        fcr_id = int(row[0])

        fixture = ROOT / "tests" / "fixtures" / "change_tables" / "req04_l1_decommission_word.docx"
        cmd = [
            sys.executable,
            str(ROOT / "scripts" / "fcr-change-items-import.py"),
            "--input",
            str(fixture),
            "--fcr-id",
            str(fcr_id),
            "--database-url",
            _role_url("gai_worker", _GAI_WORKER_TEST_PW),
            "--json",
        ]
        first = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=30)
        assert first.returncode == 2
        doc1 = json.loads(first.stdout)
        ok1 = next(r for r in doc1["results"] if r["status"] == "ok")
        assert any("worker_import_change_items" in c and "inserted 3 item(s)" in c for c in ok1["changes"])

        second = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=30)
        assert second.returncode == 2
        doc2 = json.loads(second.stdout)
        ok2 = next(r for r in doc2["results"] if r["status"] == "ok")
        assert any(
            "0 new" in c and "3" in c and "worker_import_change_items" in c for c in ok2["changes"]
        ), ok2["changes"]


@pytest.mark.parametrize("closed_status", ["cancelled", "completed", "rejected", "rolled_back"])
def test_worker_and_api_import_refuse_closed_fcr(
    db: psycopg.Connection[tuple[Any, ...]],
    closed_status: str,
) -> None:
    """AUDIT-T5R-8: worker_import_change_items and api_add_change_items refuse closed FCRs."""
    with _clean_fcrs(db):
        row = db.execute(
            """
            INSERT INTO gai.fcrs (
              source, gcr_number, gnoc_cr_number, fcr_number, summary,
              requester, business_reason, rule_owner, status
            )
            VALUES (
              'portal_form', %s, %s, %s,
              'Closed FCR test', 'NetOps', 'Test', 'App Owner', %s
            )
            RETURNING id
            """,
            (f"GCR-{closed_status}", f"GNOC-{closed_status}", f"FCR-{closed_status}", closed_status),
        ).fetchone()
        assert row is not None
        fcr_id = int(row[0])
        items_json = json.dumps([{"kind": "vlan_create", "params": {"vlan_id": 10}, "source": "excel_table"}])
        sha = "a" * 64

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            with pytest.raises(psycopg.errors.RaiseException, match="closed"):
                wconn.execute(
                    "SELECT * FROM gai.worker_import_change_items(%s, %s::jsonb, %s)",
                    (fcr_id, items_json, sha),
                )
            wconn.rollback()

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            with pytest.raises(psycopg.errors.RaiseException, match="closed"):
                aconn.execute(
                    "SELECT * FROM gai.api_add_change_items(%s, %s::jsonb, %s)",
                    (fcr_id, items_json, "alice.submit"),
                )
            aconn.rollback()


def test_worker_import_caps_bad_hash_and_2000_item_timing(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AUDIT-T5R-9: reject bad sha256, >2000 items, >16 MiB, and insert 2000 items in < 2 s."""
    import time

    with _clean_fcrs(db):
        row = db.execute(
            """
            INSERT INTO gai.fcrs (
              source, gcr_number, gnoc_cr_number, fcr_number, summary,
              requester, business_reason, rule_owner, sd_ticket, email_subject
            )
            VALUES (
              'excel_upload', 'GCR-2254', 'GNOC-CR-2254', 'FCR-2254',
              'Caps and timing', 'NetOps', 'Scale test', 'App Owner',
              'SD-2254', 'Excel change table scale test'
            )
            RETURNING id
            """
        ).fetchone()
        assert row is not None
        fcr_id = int(row[0])

        one_item = json.dumps([{"kind": "vlan_create", "params": {"vlan_id": 10}, "source": "excel_table"}])
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            for bad_sha in ("not-a-hash", "A" * 64, "a" * 63):
                with pytest.raises(psycopg.errors.RaiseException, match="64-character"):
                    wconn.execute(
                        "SELECT * FROM gai.worker_import_change_items(%s, %s::jsonb, %s)",
                        (fcr_id, one_item, bad_sha),
                    )
                wconn.rollback()

            too_many = json.dumps(
                [
                    {"kind": "vlan_create", "params": {"vlan_id": 10 + (i % 4000)}, "source": "excel_table"}
                    for i in range(2001)
                ]
            )
            with pytest.raises(psycopg.errors.RaiseException, match="2000"):
                wconn.execute(
                    "SELECT * FROM gai.worker_import_change_items(%s, %s::jsonb, %s)",
                    (fcr_id, too_many, "b" * 64),
                )
            wconn.rollback()

            oversized = json.dumps(
                [
                    {
                        "kind": "vlan_create",
                        "params": {"vlan_id": 10, "pad": "x" * 200000},
                        "source": "excel_table",
                    }
                    for _ in range(90)
                ]
            )
            with pytest.raises(psycopg.errors.RaiseException, match="16 MiB"):
                wconn.execute(
                    "SELECT * FROM gai.worker_import_change_items(%s, %s::jsonb, %s)",
                    (fcr_id, oversized, "c" * 64),
                )
            wconn.rollback()

            batch_2000 = json.dumps(
                [
                    {
                        "kind": "vlan_create",
                        "params": {"device": {"hostname": "sw-acc-01"}, "vlan_id": 10 + (i % 4000)},
                        "source": "excel_table",
                    }
                    for i in range(2000)
                ]
            )
            t0 = time.monotonic()
            inserted = wconn.execute(
                "SELECT id, item_no, row_version FROM gai.worker_import_change_items(%s, %s::jsonb, %s)",
                (fcr_id, batch_2000, "d" * 64),
            ).fetchall()
            wconn.commit()
            elapsed = time.monotonic() - t0
            assert len(inserted) == 2000
            assert elapsed < 2.0, f"2,000 items took {elapsed:.2f}s (must be well under 2 s)"


@pytest.mark.parametrize("isolation", ["REPEATABLE READ", "SERIALIZABLE"])
def test_concurrent_duplicate_import_under_strict_isolation(
    db: psycopg.Connection[tuple[Any, ...]],
    isolation: str,
) -> None:
    """AUDIT-T5R-12: concurrent duplicates under REPEATABLE READ / SERIALIZABLE never raise unique_violation."""
    import threading

    with _clean_fcrs(db):
        row = db.execute(
            """
            INSERT INTO gai.fcrs (
              source, gcr_number, gnoc_cr_number, fcr_number, summary,
              requester, business_reason, rule_owner, sd_ticket, email_subject
            )
            VALUES (
              'excel_upload', %s, %s, %s,
              'Concurrent import', 'NetOps', 'Concurrency test', 'App Owner',
              'SD-2255', 'Excel concurrent import test'
            )
            RETURNING id
            """,
            (f"GCR-CONC-{isolation[:3]}", f"GNOC-CONC-{isolation[:3]}", f"FCR-CONC-{isolation[:3]}"),
        ).fetchone()
        assert row is not None
        fcr_id = int(row[0])

        items_json = json.dumps(
            [
                {"kind": "vlan_create", "params": {"vlan_id": 10}, "source": "excel_table"},
                {"kind": "vlan_create", "params": {"vlan_id": 20}, "source": "excel_table"},
            ]
        )
        sha = "e" * 64
        barrier = threading.Barrier(2)
        errors_seen: list[BaseException] = []
        results_seen: list[list[tuple[int, int, int]]] = []

        def _worker() -> None:
            try:
                with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as conn:
                    conn.execute(f"BEGIN ISOLATION LEVEL {isolation}")
                    barrier.wait(timeout=10)
                    try:
                        rows = conn.execute(
                            "SELECT id, item_no, row_version FROM gai.worker_import_change_items(%s, %s::jsonb, %s)",
                            (fcr_id, items_json, sha),
                        ).fetchall()
                        conn.commit()
                    except errors.SerializationFailure:
                        if isolation != "SERIALIZABLE":
                            raise
                        conn.rollback()
                        conn.execute(f"BEGIN ISOLATION LEVEL {isolation}")
                        rows = conn.execute(
                            "SELECT id, item_no, row_version FROM gai.worker_import_change_items(%s, %s::jsonb, %s)",
                            (fcr_id, items_json, sha),
                        ).fetchall()
                        conn.commit()
                    results_seen.append([(int(r[0]), int(r[1]), int(r[2])) for r in rows])
            except BaseException as exc:  # noqa: BLE001
                errors_seen.append(exc)

        t1 = threading.Thread(target=_worker)
        t2 = threading.Thread(target=_worker)
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        assert not errors_seen, errors_seen
        assert len(results_seen) == 2
        total = db.execute("SELECT count(*) FROM gai.change_items WHERE fcr_id = %s", (fcr_id,)).fetchone()
        assert total == (2,)
