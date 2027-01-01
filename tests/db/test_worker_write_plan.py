"""Database tests for WP-22 T3 AC (9): gai.worker_write_plan and least-privilege plan writes."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest
from psycopg import errors

from gai.db import verify_audit_chain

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


def _sha(ch: str) -> str:
    return ch * 64


@pytest.fixture(scope="module")
def db() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    assert URL is not None
    env = dict(os.environ, GAI_DATABASE_URL=URL)
    with psycopg.connect(_clean_url(URL), autocommit=True) as c:
        c.execute("SELECT set_config('gai.api_db_pw', %s, false)", (_GAI_API_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_api_role.sql").read_text(encoding="utf-8"))
        c.execute("SELECT set_config('gai.worker_db_pw', %s, false)", (_GAI_WORKER_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_worker_role.sql").read_text(encoding="utf-8"))
    subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(DB_DIR / "alembic.ini"), "upgrade", "head"],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    with psycopg.connect(_clean_url(URL), autocommit=True) as c:
        yield c


@contextmanager
def _clean_rows(db: psycopg.Connection[tuple[Any, ...]]) -> Iterator[None]:
    def _wipe() -> None:
        db.execute(
            "SET session_replication_role = replica; "
            "DELETE FROM gai.executions; "
            "DELETE FROM gai.approvals; "
            "DELETE FROM gai.plan_changes; "
            "DELETE FROM gai.plans; "
            "DELETE FROM gai.change_items; "
            "DELETE FROM gai.fcr_intents; "
            "DELETE FROM gai.fcrs; "
            "DELETE FROM gai.runs; "
            "DELETE FROM gai.devices; "
            "SET session_replication_role = DEFAULT;"
        )

    _wipe()
    try:
        yield
    finally:
        _wipe()


def test_worker_write_plan_lifecycle_permissions_and_audit(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (9): worker_write_plan creates proposed plan + changes, supersedes prior proposed, writes 1 audit row."""
    with _clean_rows(db):
        dev_id = int(
            db.execute(
                "INSERT INTO gai.devices (name, platform, role, mgmt_host) "
                "VALUES ('sw-wp-01', 'iosxe', 'switch', '192.0.2.30') RETURNING id"
            ).fetchone()[0]
        )
        fcr_id = int(
            db.execute(
                """
                INSERT INTO gai.fcrs (
                  source, gcr_number, gnoc_cr_number, fcr_number, summary,
                  requester, business_reason, rule_owner
                )
                VALUES ('portal_form', 'GCR-WP-1', 'GNOC-CR-WP-1', 'FCR-WP-1',
                        'Add trunk VLAN', 'NetOps', 'Onboarding', 'Owner')
                RETURNING id
                """
            ).fetchone()[0]
        )
        intent_id = int(
            db.execute(
                "INSERT INTO gai.fcr_intents (fcr_id, version, schema_version, intent, created_by) "
                "VALUES (%s, 1, '1', '{}'::jsonb, 'test') RETURNING id",
                (fcr_id,),
            ).fetchone()[0]
        )
        run_id = str(uuid.uuid4())
        db.execute(
            "INSERT INTO gai.runs (id, kind, fcr_id, trigger, actor, status, finished_at) "
            "VALUES (%s, 'fcr_device', %s, 'portal', 'alice', 'ok', now())",
            (run_id, fcr_id),
        )

        # Create & confirm a change item as gai_api
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            added = api_conn.execute(
                "SELECT id, row_version FROM gai.api_add_change_items(%s, %s::jsonb, 'alice')",
                (fcr_id, json.dumps([{"kind": "vlan_create", "params": {"vlan_id": 150}}])),
            ).fetchone()
            assert added is not None
            item_id, item_ver = int(added[0]), int(added[1])
            api_conn.execute(
                "SELECT * FROM gai.api_confirm_change_items(%s, %s::jsonb, 'bob')",
                (fcr_id, json.dumps([{"id": item_id, "expected_row_version": item_ver}])),
            )
            api_conn.commit()

        # Direct INSERT into gai.plans or gai.plan_changes as gai_worker must fail with InsufficientPrivilege
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            with pytest.raises(errors.InsufficientPrivilege):
                wconn.execute(
                    """
                    INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256)
                    VALUES (%s, %s, 1, 'draft', '1', '{}'::jsonb, %s)
                    """,
                    (fcr_id, intent_id, _sha("a")),
                )
            wconn.rollback()
            with pytest.raises(errors.InsufficientPrivilege):
                wconn.execute(
                    """
                    INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload)
                    VALUES (1, %s, 1, 'switch_cli_block', '{}'::jsonb)
                    """,
                    (dev_id,),
                )
            wconn.rollback()

        # PUBLIC and gai_api cannot execute gai.worker_write_plan
        pub_priv = db.execute(
            """
            SELECT has_function_privilege('public', 'gai.worker_write_plan(bigint, jsonb, text, jsonb, uuid)', 'EXECUTE'),
                   has_function_privilege('gai_api', 'gai.worker_write_plan(bigint, jsonb, text, jsonb, uuid)', 'EXECUTE'),
                   has_function_privilege('gai_worker', 'gai.worker_write_plan(bigint, jsonb, text, jsonb, uuid)', 'EXECUTE')
            """
        ).fetchone()
        assert pub_priv == (False, False, True)

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            with pytest.raises(errors.InsufficientPrivilege):
                api_conn.execute(
                    "SELECT * FROM gai.worker_write_plan(%s, '{}'::jsonb, %s, '[]'::jsonb, NULL)",
                    (fcr_id, _sha("b")),
                )

        # Write plan v1 as gai_worker -> status='proposed', 1 audit row
        audit_before = int(db.execute("SELECT count(*) FROM gai.audit_log").fetchone()[0])
        changes_v1 = [
            {
                "device_id": dev_id,
                "seq": 1,
                "change_type": "switch_cli_block",
                "payload": {"change_item_ids": [item_id], "commands": ["vlan 150"]},
                "inverse": {"commands": ["no vlan 150"]},
                "dry_run_output": "would add vlan 150",
            }
        ]
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            row1 = wconn.execute(
                "SELECT plan_id, version, plan_sha256 FROM gai.worker_write_plan(%s, %s::jsonb, %s, %s::jsonb, %s)",
                (fcr_id, json.dumps({"schema_version": "1", "network": {}}), _sha("c"), json.dumps(changes_v1), run_id),
            ).fetchone()
            wconn.commit()
        assert row1 is not None
        p1_id, p1_ver, p1_sha = int(row1[0]), int(row1[1]), str(row1[2])
        assert p1_ver == 1
        assert p1_sha == _sha("c")

        assert db.execute("SELECT status, intent_id FROM gai.plans WHERE id = %s", (p1_id,)).fetchone() == (
            "proposed",
            intent_id,
        )
        assert db.execute("SELECT count(*) FROM gai.plan_changes WHERE plan_id = %s", (p1_id,)).fetchone() == (1,)
        audit_after_v1 = int(db.execute("SELECT count(*) FROM gai.audit_log").fetchone()[0])
        assert audit_after_v1 == audit_before + 1

        # Write plan v2 as gai_worker -> v1 becomes 'superseded', v2 is 'proposed', 1 more audit row
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            row2 = wconn.execute(
                "SELECT plan_id, version, plan_sha256 FROM gai.worker_write_plan(%s, %s::jsonb, %s, %s::jsonb, NULL)",
                (fcr_id, json.dumps({"schema_version": "1", "network": {"v": 2}}), _sha("d"), json.dumps(changes_v1)),
            ).fetchone()
            wconn.commit()
        assert row2 is not None
        p2_id, p2_ver, p2_sha = int(row2[0]), int(row2[1]), str(row2[2])
        assert p2_ver == 2
        assert p2_sha == _sha("d")

        assert db.execute("SELECT status FROM gai.plans WHERE id = %s", (p1_id,)).fetchone() == ("superseded",)
        assert db.execute("SELECT status FROM gai.plans WHERE id = %s", (p2_id,)).fetchone() == ("proposed",)
        audit_after_v2 = int(db.execute("SELECT count(*) FROM gai.audit_log").fetchone()[0])
        assert audit_after_v2 == audit_after_v1 + 1
        assert verify_audit_chain(db, anchor_path=None, dry_run=True).ok is True

        # Bad sha256 or unconfirmed item is refused atomically without creating a draft plan row
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            with pytest.raises(errors.RaiseException):
                wconn.execute(
                    "SELECT * FROM gai.worker_write_plan(%s, '{}'::jsonb, 'not-a-sha256', '[]'::jsonb, NULL)",
                    (fcr_id,),
                )
            wconn.rollback()
        assert db.execute("SELECT count(*) FROM gai.plans WHERE fcr_id = %s", (fcr_id,)).fetchone() == (2,)
