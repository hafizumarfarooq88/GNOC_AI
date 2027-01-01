"""QA audit WP-22 T2 (PR #91): failing tests for open findings in migration 0022.

Each test is ``xfail(strict=True)`` with the finding ID from ``docs/qa/audits/WP-22-T02.md``.
When a finding is fixed the test starts passing, strict xfail turns that into a failure, and the
marker must be removed in the fixing commit.

Every test runs inside one transaction that is rolled back, so no rows (and no audit rows) are
left behind. Roles are exercised with ``SET ROLE`` from the admin connection, which checks the
same privileges as logging in as that role.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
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


def _clean_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


@pytest.fixture(scope="module", autouse=True)
def _migrated() -> None:
    assert URL is not None
    env = dict(os.environ, GAI_DATABASE_URL=URL)
    subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(DB_DIR / "alembic.ini"), "upgrade", "head"],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )


@pytest.fixture()
def tx() -> Iterator[Conn]:
    """Admin connection in an open transaction that is always rolled back."""
    assert URL is not None
    with psycopg.connect(_clean_url(URL)) as c:
        try:
            yield c
        finally:
            c.rollback()


def _fcr(c: Conn) -> int:
    row = c.execute(
        """
        INSERT INTO gai.fcrs (
          source, gcr_number, gnoc_cr_number, fcr_number, summary,
          requester, business_reason, rule_owner
        )
        VALUES ('portal_form', 'GCR-QA-T2', 'GNOC-CR-QA-T2', 'FCR-QA-T2',
                'Add VLAN 120', 'NetOps', 'Audit test', 'Platform Owner')
        RETURNING id
        """
    ).fetchone()
    assert row is not None
    return int(row[0])


def _add_item(c: Conn, fcr_id: int, item: str = '{"kind": "vlan_create", "params": {"vlan_id": 120}}') -> int:
    c.execute("SET LOCAL ROLE gai_api")
    row = c.execute(
        "SELECT id FROM gai.api_add_change_items(%s, %s::jsonb, 'alice')",
        (fcr_id, f"[{item}]"),
    ).fetchone()
    c.execute("RESET ROLE")
    assert row is not None
    return int(row[0])


def _confirm(c: Conn, fcr_id: int, item_id: int, version: int) -> None:
    c.execute("SET LOCAL ROLE gai_api")
    c.execute(
        "SELECT * FROM gai.api_confirm_change_items(%s, %s::jsonb, 'bob')",
        (fcr_id, f'[{{"id": {item_id}, "expected_row_version": {version}}}]'),
    )
    c.execute("RESET ROLE")


def _row(c: Conn, item_id: int) -> tuple[Any, ...]:
    row = c.execute(
        "SELECT status, confirmed_by, uplink_reviewed, row_version "
        "FROM gai.change_items WHERE id = %s",
        (item_id,),
    ).fetchone()
    assert row is not None
    return row


REFUSED = (errors.InsufficientPrivilege, errors.CheckViolation, errors.RaiseException)


# ---------------------------------------------------------------- AUDIT-T2-1 (S2)
def test_worker_cannot_insert_a_confirmed_change_item(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    tx.execute("SET LOCAL ROLE gai_worker")
    with pytest.raises(REFUSED):
        tx.execute(
            """
            INSERT INTO gai.change_items (
              fcr_id, item_no, kind, params, source, status,
              confirmed_by, confirmed_at, created_by
            ) VALUES (%s, 1, 'port_mode_set', '{"interface": "Gi1/0/1"}', 'email_agent',
                      'confirmed', 'nobody-confirmed-this', now(), 'email-agent')
            """,
            (fcr_id,),
        )


def test_worker_cannot_insert_an_uplink_reviewed_change_item(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    tx.execute("SET LOCAL ROLE gai_worker")
    with pytest.raises(REFUSED):
        tx.execute(
            """
            INSERT INTO gai.change_items (
              fcr_id, item_no, kind, params, source,
              uplink_reviewed, uplink_review_reason, created_by
            ) VALUES (%s, 1, 'port_mode_set', '{"interface": "Gi1/0/1"}', 'email_agent',
                      true, 'agent says it is an edge port', 'email-agent')
            """,
            (fcr_id,),
        )


# ---------------------------------------------------------------- AUDIT-T2-2 (S2)
def test_worker_cannot_resurrect_a_withdrawn_item(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    item_id = _add_item(tx, fcr_id)
    tx.execute("SET LOCAL ROLE gai_api")
    tx.execute("SELECT gai.api_withdraw_change_item(%s, 1, 'alice')", (item_id,))
    tx.execute("SET LOCAL ROLE gai_worker")
    with pytest.raises(REFUSED):
        tx.execute("UPDATE gai.change_items SET status = 'unconfirmed' WHERE id = %s", (item_id,))


def test_worker_cannot_set_status_confirmed(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    item_id = _add_item(tx, fcr_id)
    _confirm(tx, fcr_id, item_id, 1)
    tx.execute("SET LOCAL ROLE gai_worker")
    # Even the first step (confirmed -> error) is refused: the worker never touches a confirmed item.
    with pytest.raises(REFUSED):
        tx.execute("UPDATE gai.change_items SET status = 'error' WHERE id = %s", (item_id,))


def test_worker_status_write_increments_row_version(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    item_id = _add_item(tx, fcr_id)
    before = _row(tx, item_id)[3]
    tx.execute("SET LOCAL ROLE gai_worker")
    tx.execute(
        "UPDATE gai.change_items SET status = 'error', error = 'device refused' WHERE id = %s",
        (item_id,),
    )
    tx.execute("RESET ROLE")
    assert _row(tx, item_id)[3] == before + 1


# ---------------------------------------------------------------- AUDIT-T2-3 (S3)
@pytest.mark.parametrize("blank", ["\u00a0", "\u200b", "\u2003", "\v\f", "\u3000"])
def test_visually_blank_uplink_reason_is_refused(tx: Conn, blank: str) -> None:
    fcr_id = _fcr(tx)
    item_id = _add_item(tx, fcr_id)
    tx.execute("SET LOCAL ROLE gai_api")
    with pytest.raises(REFUSED):
        tx.execute(
            "SELECT gai.api_mark_uplink_reviewed(%s, 1, %s, 'reviewer')", (item_id, blank)
        )


def test_visually_blank_actor_is_refused(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    item_id = _add_item(tx, fcr_id)
    tx.execute("SET LOCAL ROLE gai_api")
    with pytest.raises(REFUSED):
        tx.execute(
            "SELECT * FROM gai.api_confirm_change_items(%s, %s::jsonb, %s)",
            (fcr_id, f'[{{"id": {item_id}, "expected_row_version": 1}}]', "\u00a0"),
        )


# ---------------------------------------------------------------- AUDIT-T2-4 (S3)
def test_params_schema_version_change_resets_confirmation(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    item_id = _add_item(tx, fcr_id)
    _confirm(tx, fcr_id, item_id, 1)
    tx.execute("SET LOCAL ROLE gai_api")
    tx.execute(
        "SELECT gai.api_update_change_item(%s, 2, NULL, NULL, 'eve', '2', NULL)", (item_id,)
    )
    tx.execute("RESET ROLE")
    status, confirmed_by, _reviewed, _ver = _row(tx, item_id)
    assert status == "unconfirmed"
    assert confirmed_by is None


# ---------------------------------------------------------------- AUDIT-T2-5 (S3)
def test_add_change_items_refuses_oversized_params(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    tx.execute("SET LOCAL ROLE gai_api")
    with pytest.raises(REFUSED):
        tx.execute(
            """
            SELECT * FROM gai.api_add_change_items(
              %s,
              jsonb_build_array(jsonb_build_object(
                'kind', 'vlan_create',
                'params', jsonb_build_object('name', repeat('A', 2000000)))),
              'alice')
            """,
            (fcr_id,),
        )


def test_add_change_items_refuses_oversized_actor(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    tx.execute("SET LOCAL ROLE gai_api")
    with pytest.raises(REFUSED):
        tx.execute(
            "SELECT * FROM gai.api_add_change_items(%s, "
            "'[{\"kind\": \"vlan_create\", \"params\": {}}]'::jsonb, repeat('z', 100000))",
            (fcr_id,),
        )


# ---------------------------------------------------------------- AUDIT-T2-6 (S3)
def test_params_only_edit_of_not_understood_row_gives_clear_error(tx: Conn) -> None:
    fcr_id = _fcr(tx)
    item_id = _add_item(tx, fcr_id, '{"status": "not_understood", "raw_cells": {"A": "?"}}')
    tx.execute("SET LOCAL ROLE gai_api")
    with pytest.raises(errors.RaiseException):
        tx.execute(
            "SELECT gai.api_update_change_item(%s, 1, NULL, '{\"vlan_id\": 5}'::jsonb, 'alice')",
            (item_id,),
        )
