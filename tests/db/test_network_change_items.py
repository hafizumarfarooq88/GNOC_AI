"""Database tests for WP-22 T2 migration 0022 (gai.change_items, fcrs sources, optimistic locking)."""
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

from gai.db import verify_audit_chain

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
_GAI_API_TEST_PW = "gai-api-test-pw-only"
_GAI_WORKER_TEST_PW = "gai-worker-test-pw-only"

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")

SEVEN_KINDS = (
    "vlan_create",
    "vlan_remove",
    "trunk_vlan_add",
    "trunk_vlan_remove",
    "port_mode_set",
    "static_route_add",
    "static_route_remove",
)

SIX_SOURCES = (
    "portal_form",
    "word_table",
    "excel_table",
    "jira",
    "email_agent",
    "path_suggestion",
)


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


def _create_portal_fcr(
    db: psycopg.Connection[tuple[Any, ...]],
    *,
    gnoc_cr: str = "GNOC-CR-2201",
    gcr: str = "GCR-2201",
) -> int:
    row = db.execute(
        """
        INSERT INTO gai.fcrs (
          source, gcr_number, gnoc_cr_number, fcr_number, summary,
          requester, business_reason, rule_owner
        )
        VALUES (
          'portal_form', %s, %s, %s, 'Add VLAN 120 to access switch',
          'NetOps', 'New server onboarding', 'Platform Owner'
        )
        RETURNING id
        """,
        (gcr, gnoc_cr, f"FCR-{gnoc_cr}"),
    ).fetchone()
    assert row is not None
    return int(row[0])


def test_migration_0022_single_head_and_up_down_up_roundtrip(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (1): single Alembic head and clean upgrade/downgrade/upgrade round-trip."""
    heads = _alembic("heads")
    head_lines = [ln for ln in heads.stdout.splitlines() if ln.strip()]
    assert len(head_lines) == 1
    assert int(head_lines[0].split()[0]) >= 22

    with _clean_fcrs(db):
        _alembic("downgrade", "0021")
        with psycopg.connect(_clean_url(URL or "")) as c:
            tbl = c.execute(
                """
                SELECT count(*) FROM information_schema.tables
                 WHERE table_schema = 'gai' AND table_name = 'change_items'
                """
            ).fetchone()
            fns = c.execute(
                """
                SELECT count(*) FROM pg_proc p
                  JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = 'gai'
                   AND p.proname = ANY(%s)
                """,
                (
                    [
                        "api_add_change_items",
                        "api_update_change_item",
                        "api_withdraw_change_item",
                        "api_confirm_change_items",
                        "api_mark_uplink_reviewed",
                    ],
                ),
            ).fetchone()
        assert tbl == (0,)
        assert fns == (0,)

        _alembic("upgrade", "head")
        tbl_after = db.execute(
            """
            SELECT count(*) FROM information_schema.tables
             WHERE table_schema = 'gai' AND table_name = 'change_items'
            """
        ).fetchone()
        assert tbl_after == (1,)


def test_migration_0022_downgrade_refuses_when_new_source_fcrs_exist(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Downgrading below 0022 refuses clearly rather than deleting portal_form/excel_upload FCRs."""
    with _clean_fcrs(db):
        _create_portal_fcr(db, gnoc_cr="GNOC-CR-2202", gcr="GCR-2202")
        res = _alembic("downgrade", "0021", check=False)
        assert res.returncode != 0
        combined = f"{res.stdout}\n{res.stderr}"
        assert "0022" in combined
        assert "portal_form" in combined or "excel_upload" in combined


def test_gai_api_and_gai_worker_privileges_on_change_items_and_functions(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (2): gai_api cannot mutate table directly and can call all 5 functions; worker is restricted."""
    with _clean_fcrs(db):
        fcr_id = _create_portal_fcr(db)

        # Verify PUBLIC and gai_worker cannot execute any of the 5 API functions.
        fn_rows = db.execute(
            """
            SELECT p.proname,
                   has_function_privilege('public', p.oid, 'EXECUTE'),
                   has_function_privilege('gai_worker', p.oid, 'EXECUTE'),
                   has_function_privilege('gai_api', p.oid, 'EXECUTE')
              FROM pg_proc p
              JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = 'gai'
               AND p.proname = ANY(%s)
             ORDER BY p.proname
            """,
            (
                [
                    "api_add_change_items",
                    "api_update_change_item",
                    "api_withdraw_change_item",
                    "api_confirm_change_items",
                    "api_mark_uplink_reviewed",
                ],
            ),
        ).fetchall()
        assert len(fn_rows) == 5
        for name, pub_exec, worker_exec, api_exec in fn_rows:
            assert pub_exec is False, f"PUBLIC should not have EXECUTE on {name}"
            assert worker_exec is False, f"gai_worker should not have EXECUTE on {name}"
            assert api_exec is True, f"gai_api must have EXECUTE on {name}"

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            # Direct table writes must be refused.
            with pytest.raises(errors.InsufficientPrivilege):
                aconn.execute(
                    """
                    INSERT INTO gai.change_items (fcr_id, item_no, kind, params, source, created_by)
                    VALUES (%s, 1, 'vlan_create', '{"vlan": 120}'::jsonb, 'portal_form', 'alice')
                    """,
                    (fcr_id,),
                )
            aconn.rollback()

            # Add via SECURITY DEFINER works.
            added = aconn.execute(
                "SELECT id, item_no, row_version FROM gai.api_add_change_items(%s, %s::jsonb, %s)",
                (
                    fcr_id,
                    json.dumps(
                        [
                            {
                                "kind": "port_mode_set",
                                "params": {"device": "sw-01", "interface": "Gi1/0/10", "mode": "access", "vlan": 120},
                                "source": "portal_form",
                            }
                        ]
                    ),
                    "alice.submit",
                ),
            ).fetchall()
            assert len(added) == 1
            item_id, item_no, rv = int(added[0][0]), int(added[0][1]), int(added[0][2])
            assert item_no == 1
            assert rv == 1
            aconn.commit()

            # Direct UPDATE, DELETE, TRUNCATE as gai_api must be refused.
            for stmt in (
                "UPDATE gai.change_items SET status = 'confirmed' WHERE id = %s",
                "DELETE FROM gai.change_items WHERE id = %s",
            ):
                with pytest.raises(errors.InsufficientPrivilege):
                    aconn.execute(stmt, (item_id,))
                aconn.rollback()

            with pytest.raises(errors.InsufficientPrivilege):
                aconn.execute("TRUNCATE gai.change_items")
            aconn.rollback()

            # Remaining 4 functions callable by gai_api.
            rv = aconn.execute(
                "SELECT gai.api_update_change_item(%s, %s, %s, %s::jsonb, %s)",
                (
                    item_id,
                    rv,
                    "port_mode_set",
                    json.dumps({"device": "sw-01", "interface": "Gi1/0/11", "mode": "access", "vlan": 120}),
                    "alice.submit",
                ),
            ).fetchone()[0]
            assert rv == 2

            rv = aconn.execute(
                "SELECT gai.api_mark_uplink_reviewed(%s, %s, %s, %s)",
                (item_id, rv, "Confirmed host port via NetBox", "bob.review"),
            ).fetchone()[0]
            assert rv == 3

            confirmed = aconn.execute(
                "SELECT id, row_version FROM gai.api_confirm_change_items(%s, %s::jsonb, %s)",
                (fcr_id, json.dumps([{"id": item_id, "expected_row_version": rv}]), "bob.review"),
            ).fetchall()
            assert confirmed == [(item_id, 4)]
            rv = 4

            rv = aconn.execute(
                "SELECT gai.api_withdraw_change_item(%s, %s, %s)",
                (item_id, rv, "alice.submit"),
            ).fetchone()[0]
            assert rv == 5
            aconn.commit()

        # Worker privileges: can SELECT, INSERT, UPDATE (status, error); cannot UPDATE other columns or call API fns.
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            cnt = wconn.execute(
                "SELECT count(*) FROM gai.change_items WHERE fcr_id = %s", (fcr_id,)
            ).fetchone()
            assert cnt == (1,)

            w_id = wconn.execute(
                """
                INSERT INTO gai.change_items (fcr_id, item_no, kind, params, source, status, raw_cells, created_by)
                VALUES (%s, 2, NULL, '{}'::jsonb, 'excel_table', 'not_understood', '["sw-01", "??"]'::jsonb, 'import-job')
                RETURNING id
                """,
                (fcr_id,),
            ).fetchone()[0]

            wconn.execute(
                "UPDATE gai.change_items SET status = 'error', error = 'Bad cell' WHERE id = %s",
                (w_id,),
            )
            wconn.commit()

            for forbidden_stmt, params in (
                ("UPDATE gai.change_items SET params = '{}'::jsonb WHERE id = %s", (w_id,)),
                ("UPDATE gai.change_items SET confirmed_by = 'worker' WHERE id = %s", (w_id,)),
                ("UPDATE gai.change_items SET uplink_reviewed = true WHERE id = %s", (w_id,)),
                ("DELETE FROM gai.change_items WHERE id = %s", (w_id,)),
                ("SELECT gai.api_withdraw_change_item(%s, 1, 'worker')", (w_id,)),
            ):
                with pytest.raises(errors.InsufficientPrivilege):
                    wconn.execute(forbidden_stmt, params)
                wconn.rollback()

        # Verify column-level UPDATE privileges for gai_worker on gai.change_items are strictly (status, error).
        col_privs = db.execute(
            """
            SELECT column_name, privilege_type
              FROM information_schema.column_privileges
             WHERE grantee = 'gai_worker'
               AND table_schema = 'gai'
               AND table_name = 'change_items'
               AND privilege_type = 'UPDATE'
             ORDER BY column_name
            """
        ).fetchall()
        assert col_privs == [("error", "UPDATE"), ("status", "UPDATE")]


def test_editing_params_or_kind_resets_confirmation_and_uplink_review(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (3): editing params/kind of a confirmed+uplink_reviewed row resets status and clears fields."""
    with _clean_fcrs(db):
        fcr_id = _create_portal_fcr(db)
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            added = aconn.execute(
                "SELECT id, row_version FROM gai.api_add_change_items(%s, %s::jsonb, %s)",
                (
                    fcr_id,
                    json.dumps(
                        [
                            {
                                "kind": "port_mode_set",
                                "params": {"device": "sw-01", "interface": "Gi1/0/10", "mode": "access", "vlan": 120},
                                "source": "portal_form",
                            }
                        ]
                    ),
                    "alice.submit",
                ),
            ).fetchone()
            assert added is not None
            item_id, rv = int(added[0]), int(added[1])

            rv = aconn.execute(
                "SELECT gai.api_mark_uplink_reviewed(%s, %s, %s, %s)",
                (item_id, rv, "Verified non-uplink edge port", "bob.review"),
            ).fetchone()[0]

            confirmed = aconn.execute(
                "SELECT id, row_version FROM gai.api_confirm_change_items(%s, %s::jsonb, %s)",
                (fcr_id, json.dumps([{"id": item_id, "expected_row_version": rv}]), "bob.review"),
            ).fetchone()
            assert confirmed is not None
            rv = int(confirmed[1])
            aconn.commit()

            # Pre-check confirmed state.
            before = db.execute(
                """
                SELECT status, confirmed_by, confirmed_at, uplink_reviewed, uplink_review_reason
                  FROM gai.change_items WHERE id = %s
                """,
                (item_id,),
            ).fetchone()
            assert before is not None
            assert before[0] == "confirmed"
            assert before[1] == "bob.review"
            assert before[2] is not None
            assert before[3] is True
            assert before[4] == "Verified non-uplink edge port"

            # Edit params -> must reset status, confirmed_*, uplink_reviewed, uplink_review_reason.
            rv_after = aconn.execute(
                "SELECT gai.api_update_change_item(%s, %s, NULL, %s::jsonb, %s)",
                (
                    item_id,
                    rv,
                    json.dumps({"device": "sw-01", "interface": "Gi1/0/12", "mode": "access", "vlan": 120}),
                    "alice.submit",
                ),
            ).fetchone()[0]
            assert rv_after == rv + 1
            aconn.commit()

        after = db.execute(
            """
            SELECT status, confirmed_by, confirmed_at, uplink_reviewed, uplink_review_reason, row_version
              FROM gai.change_items WHERE id = %s
            """,
            (item_id,),
        ).fetchone()
        assert after == ("unconfirmed", None, None, False, None, rv + 1)

        # Also verify the BEFORE UPDATE trigger directly if kind changes while confirmed in SQL.
        db.execute(
            """
            UPDATE gai.change_items
               SET status = 'confirmed', confirmed_by = 'rev', confirmed_at = now(),
                   uplink_reviewed = true, uplink_review_reason = 'ok'
             WHERE id = %s
            """,
            (item_id,),
        )
        db.execute(
            "UPDATE gai.change_items SET kind = 'trunk_vlan_add' WHERE id = %s",
            (item_id,),
        )
        after_kind = db.execute(
            """
            SELECT status, confirmed_by, confirmed_at, uplink_reviewed, uplink_review_reason
              FROM gai.change_items WHERE id = %s
            """,
            (item_id,),
        ).fetchone()
        assert after_kind == ("unconfirmed", None, None, False, None)


def test_every_api_function_writes_one_audit_row_with_before_and_after(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (4): each of the 5 functions writes 1 hash-chained audit_log row with before & after."""
    with _clean_fcrs(db):
        fcr_id = _create_portal_fcr(db)

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            # 1. api_add_change_items
            rows = aconn.execute(
                "SELECT id, row_version FROM gai.api_add_change_items(%s, %s::jsonb, %s)",
                (
                    fcr_id,
                    json.dumps(
                        [
                            {"kind": "vlan_create", "params": {"device": "sw-01", "vlan": 120}},
                            {"kind": "vlan_create", "params": {"device": "sw-02", "vlan": 120}},
                        ]
                    ),
                    "alice.submit",
                ),
            ).fetchall()
            id1, rv1 = int(rows[0][0]), int(rows[0][1])
            id2, rv2 = int(rows[1][0]), int(rows[1][1])

            # 2. api_update_change_item
            rv1 = aconn.execute(
                "SELECT gai.api_update_change_item(%s, %s, NULL, %s::jsonb, %s)",
                (id1, rv1, json.dumps({"device": "sw-01", "vlan": 121}), "alice.submit"),
            ).fetchone()[0]

            # 3. api_mark_uplink_reviewed
            rv1 = aconn.execute(
                "SELECT gai.api_mark_uplink_reviewed(%s, %s, %s, %s)",
                (id1, rv1, "Not an uplink", "bob.review"),
            ).fetchone()[0]

            # 4. api_confirm_change_items (batch of 2 -> single audit row!)
            confirmed = aconn.execute(
                "SELECT id, row_version FROM gai.api_confirm_change_items(%s, %s::jsonb, %s) ORDER BY id",
                (
                    fcr_id,
                    json.dumps(
                        [
                            {"id": id1, "expected_row_version": rv1},
                            {"id": id2, "expected_row_version": rv2},
                        ]
                    ),
                    "bob.review",
                ),
            ).fetchall()
            rv1 = int(confirmed[0][1])

            # 5. api_withdraw_change_item
            aconn.execute(
                "SELECT gai.api_withdraw_change_item(%s, %s, %s)",
                (id1, rv1, "alice.submit"),
            )
            aconn.commit()

        audit_rows = db.execute(
            """
            SELECT actor_type, actor, action, object_type, object_id, detail
              FROM gai.audit_log
             WHERE fcr_id = %s
               AND action LIKE 'change_item%%'
             ORDER BY id ASC
            """,
            (fcr_id,),
        ).fetchall()
        assert len(audit_rows) == 5

        actions = [r[2] for r in audit_rows]
        assert actions == [
            "change_items.added",
            "change_item.updated",
            "change_item.uplink_reviewed",
            "change_items.confirmed",
            "change_item.withdrawn",
        ]

        for actor_type, _actor, action, _obj_type, _obj_id, detail in audit_rows:
            assert actor_type == "user"
            assert isinstance(detail, dict)
            assert "before" in detail and "after" in detail
            if action == "change_items.added":
                assert detail["before"] is None
                assert isinstance(detail["after"], list) and len(detail["after"]) == 2
            elif action == "change_items.confirmed":
                assert isinstance(detail["before"], list) and len(detail["before"]) == 2
                assert isinstance(detail["after"], list) and len(detail["after"]) == 2
                assert all(item["status"] == "unconfirmed" for item in detail["before"])
                assert all(item["status"] == "confirmed" for item in detail["after"])
            elif action == "change_item.updated":
                assert detail["before"]["params"]["vlan"] == 120
                assert detail["after"]["params"]["vlan"] == 121
            elif action == "change_item.uplink_reviewed":
                assert detail["before"]["uplink_reviewed"] is False
                assert detail["after"]["uplink_reviewed"] is True
                assert detail["after"]["uplink_review_reason"] == "Not an uplink"
            elif action == "change_item.withdrawn":
                assert detail["before"]["status"] == "confirmed"
                assert detail["after"]["status"] == "withdrawn"

        assert verify_audit_chain(db, anchor_path=None, dry_run=True).ok is True


def test_uplink_reviewed_requires_non_blank_reason(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (5): uplink_reviewed=true with NULL/empty/whitespace reason is refused at API fn and DB CHECK."""
    with _clean_fcrs(db):
        fcr_id = _create_portal_fcr(db)
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            row = aconn.execute(
                "SELECT id, row_version FROM gai.api_add_change_items(%s, %s::jsonb, %s)",
                (
                    fcr_id,
                    json.dumps([{"kind": "port_mode_set", "params": {"device": "sw-01", "interface": "Gi1/0/1"}}]),
                    "alice.submit",
                ),
            ).fetchone()
            assert row is not None
            item_id, rv = int(row[0]), int(row[1])
            aconn.commit()

            for bad_reason in (None, "", "   ", "\t\n "):
                with pytest.raises(errors.RaiseException):
                    aconn.execute(
                        "SELECT gai.api_mark_uplink_reviewed(%s, %s, %s, %s)",
                        (item_id, rv, bad_reason, "bob.review"),
                    )
                aconn.rollback()

        # Table CHECK constraint itself also refuses direct invalid state.
        for bad_reason in (None, "", "   ", "\t\n "):
            with pytest.raises(errors.CheckViolation):
                db.execute(
                    "UPDATE gai.change_items SET uplink_reviewed = true, uplink_review_reason = %s WHERE id = %s",
                    (bad_reason, item_id),
                )

        still = db.execute(
            "SELECT uplink_reviewed, uplink_review_reason, row_version FROM gai.change_items WHERE id = %s",
            (item_id,),
        ).fetchone()
        assert still == (False, None, rv)


def test_fcrs_sources_and_intake_constraints(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (6) & AC (9): portal_form and excel_upload accepted with valid metadata; invalid sources/refs refused."""
    with _clean_fcrs(db):
        # AC (6): portal_form accepted, 'other' refused.
        pf_id = _create_portal_fcr(db, gnoc_cr="GNOC-CR-2210", gcr="GCR-2210")
        assert pf_id > 0

        # excel_upload with valid sd_ticket, email_subject, business_reason, rule_owner accepted.
        ex_id = db.execute(
            """
            INSERT INTO gai.fcrs (
              source, sd_ticket, email_subject, gcr_number, gnoc_cr_number,
              summary, business_reason, rule_owner
            )
            VALUES (
              'excel_upload', 'SD-2211', 'Approved switch sheet', 'GCR-2211', 'GNOC-CR-2211',
              'Excel switch ports', 'Server migration', 'Platform Owner'
            )
            RETURNING id
            """
        ).fetchone()[0]
        assert ex_id > 0

        # 'other' source refused.
        with pytest.raises(errors.CheckViolation):
            db.execute(
                """
                INSERT INTO gai.fcrs (
                  source, gcr_number, gnoc_cr_number, summary, business_reason, rule_owner
                )
                VALUES ('other', 'GCR-2212', 'GNOC-CR-2212', 'Bad', 'Reason', 'Owner')
                """
            )

        # AC (9a): excel_upload missing sd_ticket or email_subject (NULL or blank) refused by fcrs_excel_upload_refs_chk.
        for bad_sd, bad_subj in (
            (None, "Subject"),
            ("SD-2213", None),
            ("SD-2213", ""),
            ("SD-2213", "   "),
        ):
            with pytest.raises(errors.CheckViolation, match="fcrs_excel_upload_refs_chk"):
                db.execute(
                    """
                    INSERT INTO gai.fcrs (
                      source, sd_ticket, email_subject, gcr_number, gnoc_cr_number,
                      summary, business_reason, rule_owner
                    )
                    VALUES ('excel_upload', %s, %s, 'GCR-2213', 'GNOC-CR-2213', 'Bad excel', 'Reason', 'Owner')
                    """,
                    (bad_sd, bad_subj),
                )

        # AC (9b): portal_form missing business_reason or rule_owner refused by fcrs_rule_metadata_req_chk.
        for bad_reason, bad_owner in (
            (None, "Owner"),
            ("", "Owner"),
            ("   ", "Owner"),
            ("Reason", None),
            ("Reason", ""),
            ("Reason", "   "),
        ):
            with pytest.raises(errors.CheckViolation, match="fcrs_rule_metadata_req_chk"):
                db.execute(
                    """
                    INSERT INTO gai.fcrs (
                      source, gcr_number, gnoc_cr_number, summary, business_reason, rule_owner
                    )
                    VALUES ('portal_form', 'GCR-2214', 'GNOC-CR-2214', 'Bad portal', %s, %s)
                    """,
                    (bad_reason, bad_owner),
                )


def test_optimistic_locking_rejects_stale_row_version_and_increments_on_match(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (8): update, withdraw, confirm (including batch), and uplink_reviewed enforce expected_row_version."""
    with _clean_fcrs(db):
        fcr_id = _create_portal_fcr(db)
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            rows = aconn.execute(
                "SELECT id, row_version FROM gai.api_add_change_items(%s, %s::jsonb, %s)",
                (
                    fcr_id,
                    json.dumps(
                        [
                            {"kind": "port_mode_set", "params": {"device": "sw-01", "interface": "Gi1/0/1"}},
                            {"kind": "vlan_create", "params": {"device": "sw-01", "vlan": 130}},
                        ]
                    ),
                    "alice.submit",
                ),
            ).fetchall()
            id1, rv1 = int(rows[0][0]), int(rows[0][1])
            id2, rv2 = int(rows[1][0]), int(rows[1][1])
            aconn.commit()

            audit_count_before = db.execute(
                "SELECT count(*) FROM gai.audit_log WHERE fcr_id = %s", (fcr_id,)
            ).fetchone()[0]

            # 1. Stale update -> row_version conflict (GA409), row unchanged, no audit row.
            for bad_rv in (0, rv1 + 1, None):
                with pytest.raises(psycopg.errors.DatabaseError) as exc_info:
                    aconn.execute(
                        "SELECT gai.api_update_change_item(%s, %s, NULL, %s::jsonb, %s)",
                        (id1, bad_rv, json.dumps({"device": "sw-01", "interface": "Gi1/0/99"}), "alice.submit"),
                    )
                assert exc_info.value.sqlstate == "GA409"
                aconn.rollback()

            # 2. Stale uplink_reviewed -> SerializationFailure, unchanged.
            with pytest.raises(psycopg.errors.DatabaseError):
                aconn.execute(
                    "SELECT gai.api_mark_uplink_reviewed(%s, %s, %s, %s)",
                    (id1, rv1 + 5, "Valid reason", "bob.review"),
                )
            aconn.rollback()

            # 3. Stale confirm (batch where id1 is current but id2 is stale!) -> SerializationFailure, NEITHER confirmed!
            with pytest.raises(psycopg.errors.DatabaseError):
                aconn.execute(
                    "SELECT id, row_version FROM gai.api_confirm_change_items(%s, %s::jsonb, %s)",
                    (
                        fcr_id,
                        json.dumps(
                            [
                                {"id": id1, "expected_row_version": rv1},
                                {"id": id2, "expected_row_version": rv2 + 1},
                            ]
                        ),
                        "bob.review",
                    ),
                )
            aconn.rollback()

            # 4. Stale withdraw -> SerializationFailure, unchanged.
            with pytest.raises(psycopg.errors.DatabaseError):
                aconn.execute(
                    "SELECT gai.api_withdraw_change_item(%s, %s, %s)",
                    (id1, rv1 + 1, "alice.submit"),
                )
            aconn.rollback()

            # Nothing changed and no new audit row was written during all failed attempts.
            assert (
                db.execute("SELECT count(*) FROM gai.audit_log WHERE fcr_id = %s", (fcr_id,)).fetchone()[0]
                == audit_count_before
            )
            state = db.execute(
                "SELECT id, status, uplink_reviewed, row_version FROM gai.change_items WHERE fcr_id = %s ORDER BY id",
                (fcr_id,),
            ).fetchall()
            assert state == [(id1, "unconfirmed", False, 1), (id2, "unconfirmed", False, 1)]

            # Matching versions increment row_version on every write:
            rv1 = aconn.execute(
                "SELECT gai.api_update_change_item(%s, %s, NULL, %s::jsonb, %s)",
                (id1, rv1, json.dumps({"device": "sw-01", "interface": "Gi1/0/2"}), "alice.submit"),
            ).fetchone()[0]
            assert rv1 == 2
            aconn.commit()

            # Using old rv1=1 now fails with SerializationFailure.
            with pytest.raises(psycopg.errors.DatabaseError):
                aconn.execute(
                    "SELECT gai.api_mark_uplink_reviewed(%s, %s, %s, %s)",
                    (id1, 1, "Valid reason", "bob.review"),
                )
            aconn.rollback()

            rv1 = aconn.execute(
                "SELECT gai.api_mark_uplink_reviewed(%s, %s, %s, %s)",
                (id1, rv1, "Valid reason", "bob.review"),
            ).fetchone()[0]
            assert rv1 == 3

            conf = aconn.execute(
                "SELECT id, row_version FROM gai.api_confirm_change_items(%s, %s::jsonb, %s) ORDER BY id",
                (
                    fcr_id,
                    json.dumps(
                        [
                            {"id": id1, "expected_row_version": rv1},
                            {"id": id2, "expected_row_version": rv2},
                        ]
                    ),
                    "bob.review",
                ),
            ).fetchall()
            assert conf == [(id1, 4), (id2, 2)]

            rv2_after = aconn.execute(
                "SELECT gai.api_withdraw_change_item(%s, %s, %s)",
                (id2, 2, "alice.submit"),
            ).fetchone()[0]
            assert rv2_after == 3
            aconn.commit()


def test_change_items_kinds_sources_statuses_and_invariants(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """Verify all 7 kinds, 6 sources, 5 statuses, JSON object checks, and cross-FCR/batch guards."""
    with _clean_fcrs(db):
        fcr1 = _create_portal_fcr(db, gnoc_cr="GNOC-CR-2220", gcr="GCR-2220")
        fcr2 = _create_portal_fcr(db, gnoc_cr="GNOC-CR-2221", gcr="GCR-2221")

        # All 7 kinds and 6 sources accepted.
        for idx, kind in enumerate(SEVEN_KINDS, start=1):
            src = SIX_SOURCES[(idx - 1) % len(SIX_SOURCES)]
            db.execute(
                """
                INSERT INTO gai.change_items (fcr_id, item_no, kind, params, source, source_ref, created_by)
                VALUES (%s, %s, %s, '{"vlan": 10}'::jsonb, %s, '{"row": 1}'::jsonb, 'tester')
                """,
                (fcr1, idx, kind, src),
            )

        # Invalid kind, invalid source, invalid status, non-object params, unconfirmed with NULL kind all refused.
        for bad_kind, bad_params, bad_source, bad_status in (
            ("bad_kind", "{}", "portal_form", "unconfirmed"),
            ("vlan_create", "{}", "bad_source", "unconfirmed"),
            ("vlan_create", "{}", "portal_form", "bogus"),
            ("vlan_create", "[]", "portal_form", "unconfirmed"),
            (None, "{}", "excel_table", "unconfirmed"),
        ):
            with pytest.raises(errors.CheckViolation):
                db.execute(
                    """
                    INSERT INTO gai.change_items
                      (fcr_id, item_no, kind, params, source, status, created_by)
                    VALUES (%s, 99, %s, %s::jsonb, %s, %s, 't')
                    """,
                    (fcr1, bad_kind, bad_params, bad_source, bad_status),
                )

        # Confirm only transitions unconfirmed -> confirmed, and refuses cross-FCR items.
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            r2 = aconn.execute(
                "SELECT id, row_version FROM gai.api_add_change_items(%s, %s::jsonb, %s)",
                (
                    fcr2,
                    json.dumps(
                        [
                            {"kind": "vlan_create", "params": {"device": "sw-01", "vlan": 200}},
                            {"status": "not_understood", "raw_cells": ["sw-01", "mystery action"]},
                        ]
                    ),
                    "alice.submit",
                ),
            ).fetchall()
            fcr2_ok_id, fcr2_ok_rv = int(r2[0][0]), int(r2[0][1])
            fcr2_nu_id, fcr2_nu_rv = int(r2[1][0]), int(r2[1][1])
            aconn.commit()

            # Cross-FCR item in api_confirm_change_items refused.
            with pytest.raises(errors.RaiseException):
                aconn.execute(
                    "SELECT id FROM gai.api_confirm_change_items(%s, %s::jsonb, %s)",
                    (fcr1, json.dumps([{"id": fcr2_ok_id, "expected_row_version": fcr2_ok_rv}]), "bob.review"),
                )
            aconn.rollback()

            # Confirming a not_understood item in a batch fails the whole batch.
            with pytest.raises(errors.RaiseException):
                aconn.execute(
                    "SELECT id FROM gai.api_confirm_change_items(%s, %s::jsonb, %s)",
                    (
                        fcr2,
                        json.dumps(
                            [
                                {"id": fcr2_ok_id, "expected_row_version": fcr2_ok_rv},
                                {"id": fcr2_nu_id, "expected_row_version": fcr2_nu_rv},
                            ]
                        ),
                        "bob.review",
                    ),
                )
            aconn.rollback()

        still_unconfirmed = db.execute(
            "SELECT status FROM gai.change_items WHERE id = %s", (fcr2_ok_id,)
        ).fetchone()
        assert still_unconfirmed == ("unconfirmed",)

        # Confirming an already confirmed or withdrawn item is refused; updating a withdrawn item is refused.
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            aconn.execute(
                "SELECT id FROM gai.api_confirm_change_items(%s, %s::jsonb, %s)",
                (fcr2, json.dumps([{"id": fcr2_ok_id, "expected_row_version": fcr2_ok_rv}]), "bob.review"),
            )
            aconn.commit()

            # Re-confirming already confirmed row (rv now +1) refused.
            with pytest.raises(errors.RaiseException, match="only unconfirmed items can be confirmed"):
                aconn.execute(
                    "SELECT id FROM gai.api_confirm_change_items(%s, %s::jsonb, %s)",
                    (fcr2, json.dumps([{"id": fcr2_ok_id, "expected_row_version": fcr2_ok_rv + 1}]), "bob.review"),
                )
            aconn.rollback()

            # Updating non-kind/params metadata (error) keeps confirmed status intact.
            rv_keep = aconn.execute(
                "SELECT gai.api_update_change_item(%s, %s, NULL, NULL, %s, NULL, %s)",
                (fcr2_ok_id, fcr2_ok_rv + 1, "alice.submit", "note"),
            ).fetchone()[0]
            aconn.commit()
            assert (
                db.execute("SELECT status FROM gai.change_items WHERE id = %s", (fcr2_ok_id,)).fetchone()
                == ("confirmed",)
            )

            # Withdraw, then confirm/update on withdrawn row refused.
            rv_wd = aconn.execute(
                "SELECT gai.api_withdraw_change_item(%s, %s, %s)",
                (fcr2_ok_id, rv_keep, "alice.submit"),
            ).fetchone()[0]
            aconn.commit()

            with pytest.raises(errors.RaiseException, match="withdrawn"):
                aconn.execute(
                    "SELECT gai.api_update_change_item(%s, %s, NULL, %s::jsonb, %s)",
                    (fcr2_ok_id, rv_wd, json.dumps({"device": "sw-01", "vlan": 201}), "alice.submit"),
                )
            aconn.rollback()

            with pytest.raises(errors.RaiseException, match="only unconfirmed items can be confirmed"):
                aconn.execute(
                    "SELECT id FROM gai.api_confirm_change_items(%s, %s::jsonb, %s)",
                    (fcr2, json.dumps([{"id": fcr2_ok_id, "expected_row_version": rv_wd}]), "bob.review"),
                )
            aconn.rollback()
