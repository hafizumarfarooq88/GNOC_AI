"""Database tests for WP-22 T3 AC (12): gai.worker_fcr_changes_for_device window & 0015 parity."""
from __future__ import annotations

import datetime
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


def _alembic(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    assert URL is not None
    env = dict(os.environ, GAI_DATABASE_URL=URL)
    return subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(DB_DIR / "alembic.ini"), *args],
        check=check,
        env=env,
        capture_output=True,
        text=True,
    )


def _sha(ch: str) -> str:
    return ch * 64


@pytest.fixture(scope="module")
def db() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    assert URL is not None
    with psycopg.connect(_clean_url(URL), autocommit=True) as c:
        c.execute("SELECT set_config('gai.api_db_pw', %s, false)", (_GAI_API_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_api_role.sql").read_text(encoding="utf-8"))
        c.execute("SELECT set_config('gai.worker_db_pw', %s, false)", (_GAI_WORKER_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_worker_role.sql").read_text(encoding="utf-8"))
        _alembic("upgrade", "head")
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
            "DELETE FROM gai.artifacts; "
            "DELETE FROM gai.runs; "
            "DELETE FROM gai.fcrs; "
            "DELETE FROM gai.devices; "
            "SET session_replication_role = DEFAULT;"
        )

    _wipe()
    try:
        yield
    finally:
        _wipe()


def _seed_firewall_and_network_fixtures(
    db: psycopg.Connection[tuple[Any, ...]],
    *,
    t_now: datetime.datetime,
) -> dict[str, int]:
    sw_id = int(
        db.execute(
            "INSERT INTO gai.devices (name, platform, role, mgmt_host) "
            "VALUES ('sw-win-01', 'iosxe', 'switch', '192.0.2.60') RETURNING id"
        ).fetchone()[0]
    )
    fw_id = int(
        db.execute(
            "INSERT INTO gai.devices (name, platform, role, mgmt_host) "
            "VALUES ('asa-win-01', 'asa', 'perimeter', '192.0.2.61') RETURNING id"
        ).fetchone()[0]
    )

    def _fcr(num: str) -> tuple[int, int]:
        fid = int(
            db.execute(
                """
                INSERT INTO gai.fcrs (
                  source, gcr_number, gnoc_cr_number, fcr_number, summary,
                  requester, business_reason, rule_owner
                )
                VALUES ('portal_form', %s, %s, %s, 'Window test', 'NetOps', 'Test', 'Owner')
                RETURNING id
                """,
                (f"GCR-{num}", f"GNOC-{num}", f"FCR-{num}"),
            ).fetchone()[0]
        )
        iid = int(
            db.execute(
                "INSERT INTO gai.fcr_intents (fcr_id, version, schema_version, intent, created_by) "
                "VALUES (%s, 1, '1', '{}'::jsonb, 'test') RETURNING id",
                (fid,),
            ).fetchone()[0]
        )
        return fid, iid

    def _confirmed_item(fid: int) -> int:
        # Network plan rows must name confirmed items (AUDIT-T3-1); make one the supported way.
        db.execute("SET ROLE gai_api")
        try:
            item_id = int(
                db.execute(
                    "SELECT id FROM gai.api_add_change_items(%s, %s::jsonb, 'alice')",
                    (fid, '[{"kind": "vlan_create", "params": {"vlan_id": 120}}]'),
                ).fetchone()[0]
            )
            ver = int(db.execute("SELECT row_version FROM gai.change_items WHERE id = %s", (item_id,)).fetchone()[0])
            db.execute(
                "SELECT * FROM gai.api_confirm_change_items(%s, %s::jsonb, 'bob')",
                (fid, json.dumps([{"id": item_id, "expected_row_version": ver}])),
            )
        finally:
            db.execute("RESET ROLE")
        return item_id

    # 1. Proposed switch_cli_block updated 3 days before [since, until] (inside 14d match window)
    fcr_3d, int_3d = _fcr("WIN-3D")
    p_3d = int(
        db.execute(
            "INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256) "
            "VALUES (%s, %s, 1, 'draft', '1', '{}'::jsonb, %s) RETURNING id",
            (fcr_3d, int_3d, _sha("1")),
        ).fetchone()[0]
    )
    db.execute(
        "INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload) "
        "VALUES (%s, %s, 1, 'switch_cli_block', %s::jsonb)",
        (p_3d, sw_id, json.dumps({"commands": ["vlan 120"], "change_item_ids": [_confirmed_item(fcr_3d)]})),
    )
    db.execute("UPDATE gai.plans SET status = 'proposed' WHERE id = %s", (p_3d,))
    db.execute("SET session_replication_role = replica")
    db.execute("UPDATE gai.plans SET updated_at = %s WHERE id = %s", (t_now - datetime.timedelta(days=4), p_3d))
    db.execute("SET session_replication_role = DEFAULT")

    # 2. Proposed switch_cli_block updated 15 days ago (outside 14d match window)
    fcr_15d, int_15d = _fcr("WIN-15D")
    p_15d = int(
        db.execute(
            "INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256) "
            "VALUES (%s, %s, 1, 'draft', '1', '{}'::jsonb, %s) RETURNING id",
            (fcr_15d, int_15d, _sha("2")),
        ).fetchone()[0]
    )
    db.execute(
        "INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload) "
        "VALUES (%s, %s, 1, 'switch_cli_block', %s::jsonb)",
        (p_15d, sw_id, json.dumps({"commands": ["vlan 121"], "change_item_ids": [_confirmed_item(fcr_15d)]})),
    )
    db.execute("UPDATE gai.plans SET status = 'proposed' WHERE id = %s", (p_15d,))
    db.execute("SET session_replication_role = replica")
    db.execute("UPDATE gai.plans SET updated_at = %s WHERE id = %s", (t_now - datetime.timedelta(days=15), p_15d))
    db.execute("SET session_replication_role = DEFAULT")

    # 3. Approved route_cli_block updated 10 days ago (inside 14d match window)
    fcr_10d, int_10d = _fcr("WIN-10D")
    p_10d = int(
        db.execute(
            "INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256) "
            "VALUES (%s, %s, 1, 'draft', '1', '{}'::jsonb, %s) RETURNING id",
            (fcr_10d, int_10d, _sha("3")),
        ).fetchone()[0]
    )
    db.execute(
        "INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload) "
        "VALUES (%s, %s, 1, 'route_cli_block', %s::jsonb)",
        (p_10d, sw_id, json.dumps({"commands": ["ip route 198.51.100.0 255.255.255.0 192.0.2.1"], "change_item_ids": [_confirmed_item(fcr_10d)]})),
    )
    db.execute("UPDATE gai.plans SET status = 'proposed' WHERE id = %s", (p_10d,))
    db.execute(
        "INSERT INTO gai.approvals (plan_id, plan_sha256, decision, decided_by) VALUES (%s, %s, 'approved', 'eng1')",
        (p_10d, _sha("3")),
    )
    db.execute("UPDATE gai.plans SET status = 'approved' WHERE id = %s", (p_10d,))
    db.execute("SET session_replication_role = replica")
    db.execute("UPDATE gai.plans SET updated_at = %s WHERE id = %s", (t_now - datetime.timedelta(days=10), p_10d))
    db.execute("SET session_replication_role = DEFAULT")

    # 4. Firewall changes (inside window vs 3d before window) + artifact on fw_id
    fcr_fw_in, int_fw_in = _fcr("FW-IN")
    p_fw_in = int(
        db.execute(
            "INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256) "
            "VALUES (%s, %s, 1, 'draft', '1', '{}'::jsonb, %s) RETURNING id",
            (fcr_fw_in, int_fw_in, _sha("4")),
        ).fetchone()[0]
    )
    db.execute(
        "INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload) "
        "VALUES (%s, %s, 1, 'asa_cli_block', '{\"commands\": [\"access-list INSIDE permit tcp any any eq 443\"]}'::jsonb)",
        (p_fw_in, fw_id),
    )
    db.execute("UPDATE gai.plans SET status = 'proposed' WHERE id = %s", (p_fw_in,))
    db.execute("SET session_replication_role = replica")
    db.execute("UPDATE gai.plans SET updated_at = %s WHERE id = %s", (t_now - datetime.timedelta(hours=6), p_fw_in))
    db.execute("SET session_replication_role = DEFAULT")

    fcr_fw_old, int_fw_old = _fcr("FW-OLD")
    p_fw_old = int(
        db.execute(
            "INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256) "
            "VALUES (%s, %s, 1, 'draft', '1', '{}'::jsonb, %s) RETURNING id",
            (fcr_fw_old, int_fw_old, _sha("5")),
        ).fetchone()[0]
    )
    db.execute(
        "INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload) "
        "VALUES (%s, %s, 1, 'asa_cli_block', '{\"commands\": [\"access-list INSIDE permit tcp any any eq 8443\"]}'::jsonb)",
        (p_fw_old, fw_id),
    )
    db.execute("UPDATE gai.plans SET status = 'proposed' WHERE id = %s", (p_fw_old,))
    db.execute("SET session_replication_role = replica")
    db.execute("UPDATE gai.plans SET updated_at = %s WHERE id = %s", (t_now - datetime.timedelta(days=4), p_fw_old))
    db.execute("SET session_replication_role = DEFAULT")

    run_id = str(uuid.uuid4())
    db.execute(
        "INSERT INTO gai.runs (id, kind, fcr_id, device_id, started_at, status, trigger, actor) "
        "VALUES (%s, 'fcr_device', %s, %s, %s, 'running', 'portal', 'alice')",
        (run_id, fcr_fw_in, fw_id, t_now - datetime.timedelta(hours=5)),
    )
    db.execute(
        "INSERT INTO gai.artifacts (run_id, kind, path, sha256, size) "
        "VALUES (%s, 'config', 'fcr/fw-in.cfg', %s, 42)",
        (run_id, _sha("6")),
    )
    db.execute(
        "UPDATE gai.runs SET status = 'ok', finished_at = %s WHERE id = %s",
        (t_now - datetime.timedelta(hours=4), run_id),
    )

    return {
        "sw_id": sw_id,
        "fw_id": fw_id,
        "fcr_3d": fcr_3d,
        "fcr_15d": fcr_15d,
        "fcr_10d": fcr_10d,
        "fcr_fw_in": fcr_fw_in,
        "fcr_fw_old": fcr_fw_old,
    }


def test_worker_fcr_changes_window_network_vs_firewall_and_downgrade_parity(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (12): network change types use netchange.plan_match_days; firewall changes match migration 0015."""
    t_now = datetime.datetime(2027, 1, 15, 12, 0, tzinfo=datetime.UTC)
    since = t_now - datetime.timedelta(days=1)
    until = t_now

    with _clean_rows(db):
        ids = _seed_firewall_and_network_fixtures(db, t_now=t_now)

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            sw_rows = wconn.execute(
                "SELECT fcr_id, source_kind, plan_change_type "
                "  FROM gai.worker_fcr_changes_for_device(%s, %s, %s) "
                " ORDER BY fcr_id",
                (ids["sw_id"], since, until),
            ).fetchall()
            fw_rows_0023 = wconn.execute(
                "SELECT fcr_id, fcr_number, source_kind, artifact_kind, artifact_path, plan_change_type, plan_payload "
                "  FROM gai.worker_fcr_changes_for_device(%s, %s, %s) "
                " ORDER BY fcr_id, source_kind, COALESCE(plan_change_type, '')",
                (ids["fw_id"], since, until),
            ).fetchall()

        assert sw_rows == [
            (ids["fcr_3d"], "plan_change", "switch_cli_block"),
            (ids["fcr_10d"], "plan_change", "route_cli_block"),
        ]
        # Verify firewall rows exclude the 4-day-old asa_cli_block and include the in-window ones.
        assert {int(r[0]) for r in fw_rows_0023} == {ids["fcr_fw_in"]}

        # Downgrade to 0022 (cannot keep switch_cli_block/route_cli_block rows only if 0022 check blocks;
        # clean network rows first, keep firewall fixtures, downgrade to 0022, and compare exact firewall rows!).
        db.execute(
            "SET session_replication_role = replica; "
            "DELETE FROM gai.plan_changes WHERE change_type IN ('switch_cli_block', 'route_cli_block'); "
            "SET session_replication_role = DEFAULT;"
        )
        _alembic("downgrade", "0022")

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            fw_rows_0015 = wconn.execute(
                "SELECT fcr_id, fcr_number, source_kind, artifact_kind, artifact_path, plan_change_type, plan_payload "
                "  FROM gai.worker_fcr_changes_for_device(%s, %s, %s) "
                " ORDER BY fcr_id, source_kind, COALESCE(plan_change_type, '')",
                (ids["fw_id"], since, until),
            ).fetchall()

        assert fw_rows_0023 == fw_rows_0015

        _alembic("upgrade", "head")
