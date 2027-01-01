"""QA audit WP-22 T3 (PR #94): failing tests for open findings in migration 0023.

Each test is ``xfail(strict=True)`` with the finding ID from ``docs/qa/audits/WP-22-T03.md``.
When a finding is fixed the test starts passing, strict xfail turns that into a failure, and the
marker must be removed in the fixing commit.

Most tests run inside one transaction that is rolled back, so no rows (and no audit rows) are
left behind. Roles are exercised with ``SET LOCAL ROLE`` from the admin connection, which checks
the same privileges as logging in as that role. The race test (AUDIT-T3-2) and the downgrade test
(AUDIT-T3-4) must commit; they remove their own rows afterwards.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import threading
import uuid
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest
from psycopg import errors

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
URL = os.environ.get("GAI_TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")

Conn = psycopg.Connection[tuple[Any, ...]]

REFUSED = (
    errors.InsufficientPrivilege,
    errors.CheckViolation,
    errors.RaiseException,
    errors.ForeignKeyViolation,
)


def _clean_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def _alembic(*args: str) -> subprocess.CompletedProcess[str]:
    assert URL is not None
    env = dict(os.environ, GAI_DATABASE_URL=URL)
    return subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(DB_DIR / "alembic.ini"), *args],
        check=False,
        env=env,
        capture_output=True,
        text=True,
    )


@pytest.fixture(scope="module", autouse=True)
def _migrated() -> None:
    res = _alembic("upgrade", "head")
    assert res.returncode == 0, res.stderr


@pytest.fixture()
def tx() -> Iterator[Conn]:
    """Admin connection in an open transaction that is always rolled back."""
    assert URL is not None
    with psycopg.connect(_clean_url(URL)) as c:
        try:
            yield c
        finally:
            c.rollback()


def _one(c: Conn, sql: str, params: tuple[Any, ...] = ()) -> Any:
    row = c.execute(sql, params).fetchone()
    assert row is not None
    return row[0]


def _fcr(c: Conn, tag: str = "T3") -> int:
    fcr_id = int(
        _one(
            c,
            """
            INSERT INTO gai.fcrs (
              source, gcr_number, gnoc_cr_number, fcr_number, summary,
              requester, business_reason, rule_owner
            )
            VALUES ('portal_form', %s, %s, %s, 'Add VLAN 120', 'NetOps', 'Audit test', 'Owner')
            RETURNING id
            """,
            (f"GCR-QA-{tag}", f"GNOC-CR-QA-{tag}", f"FCR-QA-{tag}"),
        )
    )
    c.execute(
        "INSERT INTO gai.fcr_intents (fcr_id, version, schema_version, intent, created_by) "
        "VALUES (%s, 1, '1', '{}'::jsonb, 'qa')",
        (fcr_id,),
    )
    return fcr_id


def _device(c: Conn, name: str) -> int:
    return int(
        _one(
            c,
            "INSERT INTO gai.devices (name, platform, role, mgmt_host) "
            "VALUES (%s, 'iosxe', 'switch', '192.0.2.40') RETURNING id",
            (name,),
        )
    )


def _confirmed_item(c: Conn, fcr_id: int) -> int:
    c.execute("SET LOCAL ROLE gai_api")
    item_id = int(
        _one(
            c,
            "SELECT id FROM gai.api_add_change_items(%s, %s::jsonb, 'alice')",
            (fcr_id, '[{"kind": "vlan_create", "params": {"vlan_id": 120}}]'),
        )
    )
    ver = int(_one(c, "SELECT row_version FROM gai.change_items WHERE id = %s", (item_id,)))
    c.execute(
        "SELECT * FROM gai.api_confirm_change_items(%s, %s::jsonb, 'bob')",
        (fcr_id, json.dumps([{"id": item_id, "expected_row_version": ver}])),
    )
    c.execute("RESET ROLE")
    return item_id


def _write_plan(c: Conn, fcr_id: int, changes: list[dict[str, Any]], sha: str = "a" * 64) -> int:
    c.execute("SET LOCAL ROLE gai_worker")
    plan_id = int(
        _one(
            c,
            "SELECT plan_id FROM gai.worker_write_plan(%s, %s::jsonb, %s, %s::jsonb, NULL)",
            (fcr_id, json.dumps({"schema_version": "1", "network": {}}), sha, json.dumps(changes)),
        )
    )
    c.execute("RESET ROLE")
    return plan_id


def _switch_change(dev_id: int, item_ids: list[int] | None) -> dict[str, Any]:
    payload: dict[str, Any] = {"commands": ["vlan 120", "name QA"]}
    if item_ids is not None:
        payload["change_item_ids"] = item_ids
    return {"device_id": dev_id, "seq": 1, "change_type": "switch_cli_block", "payload": payload}


# ---------------------------------------------------------------- AUDIT-T3-1 (S2)
@pytest.mark.parametrize("item_ids", [None, []], ids=["key-missing", "empty-array"])
def test_network_plan_change_must_reference_a_confirmed_item(tx: Conn, item_ids: list[int] | None) -> None:
    fcr_id = _fcr(tx)
    dev_id = _device(tx, "sw-qa-t3-1")
    with pytest.raises(REFUSED):
        _write_plan(tx, fcr_id, [_switch_change(dev_id, item_ids)])


# ---------------------------------------------------------------- AUDIT-T3-2 (S2)
def test_concurrent_item_edit_cannot_leave_proposed_plan_on_unconfirmed_item() -> None:
    assert URL is not None
    tag = uuid.uuid4().hex[:8]
    with psycopg.connect(_clean_url(URL), autocommit=True) as admin:
        with admin.transaction():
            fcr_id = _fcr(admin, f"T3-2-{tag}")
            dev_id = _device(admin, f"sw-qa-t3-2-{tag}")
            item_id = _confirmed_item(admin, fcr_id)
        ver = int(_one(admin, "SELECT row_version FROM gai.change_items WHERE id = %s", (item_id,)))
        plan_id: int | None = None
        try:
            with psycopg.connect(_clean_url(URL)) as a, psycopg.connect(_clean_url(URL)) as b:
                # A: worker writes the plan, transaction left open.
                plan_id = _write_plan(a, fcr_id, [_switch_change(dev_id, [item_id])])
                b_error: list[BaseException] = []

                def _edit() -> None:
                    try:
                        b.execute("SET lock_timeout = '10s'")
                        b.execute("SET ROLE gai_api")
                        b.execute(
                            "SELECT gai.api_update_change_item(%s, %s, NULL, %s::jsonb, 'carol')",
                            (item_id, ver, '{"vlan_id": 121}'),
                        )
                        b.commit()
                    except BaseException as exc:  # noqa: BLE001 - reported below
                        b_error.append(exc)
                        b.rollback()

                t = threading.Thread(target=_edit)
                t.start()
                t.join(timeout=1.0)  # a correct guard makes B wait for A here
                a.commit()
                t.join(timeout=15.0)
                assert not t.is_alive()
            plan_status = _one(admin, "SELECT status FROM gai.plans WHERE id = %s", (plan_id,))
            item_status = _one(admin, "SELECT status FROM gai.change_items WHERE id = %s", (item_id,))
            # Either the edit was refused/serialised (item still confirmed) or the plan was superseded.
            assert not (plan_status == "proposed" and item_status != "confirmed"), (
                f"plan {plan_id} is {plan_status} but item {item_id} is {item_status}; B errors: {b_error}"
            )
        finally:
            admin.execute("SET session_replication_role = replica")
            for sql, arg in (
                ("DELETE FROM gai.plan_changes WHERE plan_id IN (SELECT id FROM gai.plans WHERE fcr_id = %s)", fcr_id),
                ("DELETE FROM gai.plans WHERE fcr_id = %s", fcr_id),
                ("DELETE FROM gai.change_items WHERE fcr_id = %s", fcr_id),
                ("DELETE FROM gai.fcr_intents WHERE fcr_id = %s", fcr_id),
                ("DELETE FROM gai.fcrs WHERE id = %s", fcr_id),
                ("DELETE FROM gai.devices WHERE id = %s", dev_id),
            ):
                admin.execute(sql, (arg,))
            admin.execute("SET session_replication_role = DEFAULT")


# ---------------------------------------------------------------- AUDIT-T3-3 (S3)
def test_item_under_rolled_back_plan_can_be_edited(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    dev_id = _device(tx, "sw-qa-t3-3")
    item_id = _confirmed_item(tx, fcr_id)
    sha = "b" * 64
    plan_id = _write_plan(tx, fcr_id, [_switch_change(dev_id, [item_id])], sha=sha)
    tx.execute(
        "INSERT INTO gai.approvals (plan_id, plan_sha256, decision, decided_by) VALUES (%s, %s, 'approved', 'eng')",
        (plan_id, sha),
    )
    for status in ("approved", "executed", "rolled_back"):
        tx.execute("UPDATE gai.plans SET status = %s WHERE id = %s", (status, plan_id))
    ver = int(_one(tx, "SELECT row_version FROM gai.change_items WHERE id = %s", (item_id,)))
    tx.execute("SET LOCAL ROLE gai_api")
    tx.execute(
        "SELECT gai.api_update_change_item(%s, %s, NULL, %s::jsonb, 'alice')",
        (item_id, ver, '{"vlan_id": 122}'),
    )


# ---------------------------------------------------------------- AUDIT-T3-4 (S3)
def test_downgrade_after_admin_edit_of_l2l3_set_succeeds() -> None:
    assert URL is not None
    with psycopg.connect(_clean_url(URL), autocommit=True) as c:
        row = c.execute(
            "SELECT id, version, commands FROM gai.show_command_sets "
            "WHERE name = 'l2-l3-state' AND platform = 'ios' AND active"
        ).fetchone()
        assert row is not None
        v2_id, v2_ver, cmds = int(row[0]), int(row[1]), list(row[2])
        with c.transaction():
            c.execute("UPDATE gai.show_command_sets SET active = false WHERE id = %s", (v2_id,))
            v3_id = int(
                _one(
                    c,
                    "INSERT INTO gai.show_command_sets (name, platform, commands, created_by, version, active) "
                    "VALUES ('l2-l3-state', 'ios', %s, 'qa-admin', %s, true) RETURNING id",
                    ([*cmds, "show version"], v2_ver + 1),
                )
            )
        res = _alembic("downgrade", "0022")
        try:
            assert res.returncode == 0, [ln for ln in res.stderr.splitlines() if "psycopg.errors" in ln][:1]
            bad = c.execute(
                "SELECT platform, count(*) FROM gai.show_command_sets "
                "WHERE name = 'l2-l3-state' AND active GROUP BY platform HAVING count(*) <> 1"
            ).fetchall()
            assert bad == []
        finally:
            # Remove the admin row and bring the database back to head.
            with c.transaction():
                c.execute("UPDATE gai.show_command_sets SET active = false WHERE id = %s", (v3_id,))
                c.execute("DELETE FROM gai.show_command_sets WHERE id = %s", (v3_id,))
                if res.returncode != 0:
                    c.execute("UPDATE gai.show_command_sets SET active = true WHERE id = %s", (v2_id,))
                else:
                    c.execute(
                        "UPDATE gai.show_command_sets SET active = true WHERE id = ("
                        "SELECT id FROM gai.show_command_sets WHERE name = 'l2-l3-state' "
                        "AND platform = 'ios' ORDER BY version DESC LIMIT 1) "
                        "AND NOT EXISTS (SELECT 1 FROM gai.show_command_sets "
                        "WHERE name = 'l2-l3-state' AND platform = 'ios' AND active)"
                    )
            up = _alembic("upgrade", "head")
            assert up.returncode == 0, up.stderr[-800:]


# ---------------------------------------------------------------- AUDIT-T3-5 (S3)
def _other_plan(tx: Conn) -> tuple[int, int, int, int]:
    fcr_a = _fcr(tx, "T3-5A")
    fcr_b = _fcr(tx, "T3-5B")
    dev_id = _device(tx, "sw-qa-t3-5")
    item_b = _confirmed_item(tx, fcr_b)
    plan_b = _write_plan(tx, fcr_b, [_switch_change(dev_id, [item_b])], sha="c" * 64)
    return fcr_a, fcr_b, item_b, plan_b


@pytest.mark.parametrize("case", ["plan-of-other-fcr", "sha-mismatch", "item-of-other-fcr", "postcheck-without-plan"])
def test_worker_check_result_must_be_consistent_with_fcr_and_plan(tx: Conn, case: str) -> None:
    fcr_a, fcr_b, item_b, plan_b = _other_plan(tx)
    values: dict[str, Any] = {
        "plan-of-other-fcr": (fcr_a, None, plan_b, "c" * 64),
        "sha-mismatch": (fcr_b, None, plan_b, "d" * 64),
        "item-of-other-fcr": (fcr_a, item_b, None, None),
        "postcheck-without-plan": (fcr_b, None, None, None),
    }
    fcr_id, item_id, plan_id, sha = values[case]
    tx.execute("SET LOCAL ROLE gai_worker")
    with pytest.raises(REFUSED):
        tx.execute(
            "INSERT INTO gai.network_check_results (fcr_id, change_item_id, kind, plan_id, plan_sha256, verdict, result) "
            "VALUES (%s, %s, 'postcheck', %s, %s, 'pass', '{}'::jsonb)",
            (fcr_id, item_id, plan_id, sha),
        )


def test_worker_cannot_choose_check_result_created_at(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    tx.execute("SET LOCAL ROLE gai_worker")
    try:
        tx.execute(
            "INSERT INTO gai.network_check_results (fcr_id, kind, verdict, result, created_at) "
            "VALUES (%s, 'l2_path', 'ok', '{}'::jsonb, '2099-01-01T00:00:00Z')",
            (fcr_id,),
        )
    except REFUSED:
        return
    tx.execute("RESET ROLE")
    stored = _one(
        tx, "SELECT created_at < now() + interval '1 minute' FROM gai.network_check_results WHERE fcr_id = %s", (fcr_id,)
    )
    assert stored is True


# ---------------------------------------------------------------- AUDIT-T3-6 (S3)
@pytest.mark.parametrize("field", ["dry_run_output", "payload", "count"])
def test_worker_write_plan_bounds_changes(tx: Conn, field: str) -> None:
    fcr_id = _fcr(tx)
    dev_id = _device(tx, "sw-qa-t3-6")
    big = "x" * (6 * 1024 * 1024)
    if field == "dry_run_output":
        changes = [{"device_id": dev_id, "change_type": "asa_cli_block", "payload": {}, "dry_run_output": big}]
    elif field == "payload":
        changes = [{"device_id": dev_id, "change_type": "asa_cli_block", "payload": {"commands": [big]}}]
    else:
        changes = [{"device_id": dev_id, "change_type": "asa_cli_block", "payload": {}} for _ in range(20000)]
    with pytest.raises(REFUSED):
        _write_plan(tx, fcr_id, changes)


# ---------------------------------------------------------------- AUDIT-T3-7 (S3)
@pytest.mark.parametrize("status", ["cancelled", "completed", "rejected"])
def test_worker_write_plan_refuses_closed_fcr(tx: Conn, status: str) -> None:
    fcr_id = _fcr(tx)
    dev_id = _device(tx, "sw-qa-t3-7")
    tx.execute("UPDATE gai.fcrs SET status = %s WHERE id = %s", (status, fcr_id))
    with pytest.raises(REFUSED):
        _write_plan(tx, fcr_id, [{"device_id": dev_id, "change_type": "asa_cli_block", "payload": {}}])


# ---------------------------------------------------------------- AUDIT-T3-8 (S3)
@pytest.mark.parametrize("value", ["14.5", '"two weeks"', "99999999999"])
def test_bad_plan_match_days_setting_does_not_break_drift_helper(tx: Conn, value: str) -> None:
    tx.execute("UPDATE gai.settings SET value = %s::jsonb WHERE key = 'netchange.plan_match_days'", (value,))
    tx.execute("SET LOCAL ROLE gai_worker")
    tx.execute(
        "SELECT * FROM gai.worker_fcr_changes_for_device(1, now() - interval '4 hours', now())"
    ).fetchall()
