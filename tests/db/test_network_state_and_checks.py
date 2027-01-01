"""Database tests for WP-22 T3 migration 0023 (state, topology, checks, plan freeze, l2-l3-state v2, settings)."""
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
from gai.drivers.readonly import check as readonly_check

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
VECTORS_FILE = ROOT / "tests" / "fixtures" / "show_command_vectors.json"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
_GAI_API_TEST_PW = "gai-api-test-pw-only"
_GAI_WORKER_TEST_PW = "gai-worker-test-pw-only"

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")

IOS_AND_IOSXE_ADDITIONS = (
    "show interfaces switchport",
    "show etherchannel summary",
    "show spanning-tree",
    "show standby brief",
    "show vrrp brief",
)
NXOS_ADDITIONS = (
    "show interface switchport",
    "show port-channel summary",
    "show vpc",
    "show vpc brief",
    "show vpc consistency-parameters global",
    "show vpc consistency-parameters vlans",
    "show spanning-tree",
    "show hsrp all",
    "show vrrp",
    "show ip arp detail vrf all",
)
NEW_TABLES = (
    "netstate_snapshots",
    "topology_links",
    "multichassis_pairs",
    "network_check_results",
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


def _sha(ch: str) -> str:
    return ch * 64


def _ensure_0016_and_0023_seeds(c: psycopg.Connection[tuple[Any, ...]]) -> None:
    """Restore seeded show_command_sets if an earlier test module wiped non-migration rows."""
    row = c.execute(
        """
        SELECT count(*)
          FROM gai.show_command_sets
         WHERE name = 'l2-l3-state'
           AND created_by = 'migration-0023'
           AND active = true
        """
    ).fetchone()
    if row is None or int(row[0]) < 3:
        _alembic("downgrade", "0015")
        _alembic("upgrade", "head")


@pytest.fixture(scope="module")
def db() -> Iterator[psycopg.Connection[tuple[Any, ...]]]:
    assert URL is not None
    with psycopg.connect(_clean_url(URL), autocommit=True) as c:
        c.execute("SELECT set_config('gai.api_db_pw', %s, false)", (_GAI_API_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_api_role.sql").read_text(encoding="utf-8"))
        c.execute("SELECT set_config('gai.worker_db_pw', %s, false)", (_GAI_WORKER_TEST_PW,))
        c.execute((DB_DIR / "ensure_gai_worker_role.sql").read_text(encoding="utf-8"))
        _alembic("upgrade", "head")
        _ensure_0016_and_0023_seeds(c)
        yield c


@contextmanager
def _clean_data(db: psycopg.Connection[tuple[Any, ...]]) -> Iterator[None]:
    def _wipe() -> None:
        db.execute(
            "SET session_replication_role = replica; "
            "DELETE FROM gai.network_check_results; "
            "DELETE FROM gai.multichassis_pairs; "
            "DELETE FROM gai.topology_links; "
            "DELETE FROM gai.netstate_snapshots; "
            "DELETE FROM gai.executions; "
            "DELETE FROM gai.approvals; "
            "DELETE FROM gai.plan_changes; "
            "DELETE FROM gai.plans; "
            "DELETE FROM gai.change_items; "
            "DELETE FROM gai.fcr_intents; "
            "DELETE FROM gai.fcrs; "
            "DELETE FROM gai.show_outputs; "
            "DELETE FROM gai.backup_job_devices; "
            "DELETE FROM gai.backup_jobs; "
            "DELETE FROM gai.runs; "
            "DELETE FROM gai.devices; "
            "SET session_replication_role = DEFAULT;"
        )

    _wipe()
    try:
        yield
    finally:
        _wipe()


def _create_device(
    db: psycopg.Connection[tuple[Any, ...]],
    name: str,
    platform: str = "iosxe",
    role: str = "switch",
) -> int:
    row = db.execute(
        """
        INSERT INTO gai.devices (name, platform, role, mgmt_host)
        VALUES (%s, %s, %s, '192.0.2.10')
        RETURNING id
        """,
        (name, platform, role),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _create_fcr_and_intent(
    db: psycopg.Connection[tuple[Any, ...]],
    *,
    suffix: str = "2301",
) -> tuple[int, int]:
    fcr_row = db.execute(
        """
        INSERT INTO gai.fcrs (
          source, gcr_number, gnoc_cr_number, fcr_number, summary,
          requester, business_reason, rule_owner
        )
        VALUES (
          'portal_form', %s, %s, %s, 'Provision VLAN 120',
          'NetOps', 'New app onboarding', 'Platform Owner'
        )
        RETURNING id
        """,
        (f"GCR-{suffix}", f"GNOC-CR-{suffix}", f"FCR-{suffix}"),
    ).fetchone()
    assert fcr_row is not None
    fcr_id = int(fcr_row[0])
    intent_row = db.execute(
        """
        INSERT INTO gai.fcr_intents (fcr_id, version, schema_version, intent, created_by)
        VALUES (%s, 1, '1', '{}'::jsonb, 'test')
        RETURNING id
        """,
        (fcr_id,),
    ).fetchone()
    assert intent_row is not None
    return fcr_id, int(intent_row[0])


def _add_change_item(
    db: psycopg.Connection[tuple[Any, ...]],
    fcr_id: int,
    *,
    kind: str = "vlan_create",
    params: dict[str, Any] | None = None,
    confirm: bool = False,
) -> tuple[int, int]:
    payload = json.dumps([{"kind": kind, "params": params or {"vlan_id": 120}}])
    with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
        row = api_conn.execute(
            "SELECT id, row_version FROM gai.api_add_change_items(%s, %s::jsonb, 'alice')",
            (fcr_id, payload),
        ).fetchone()
        assert row is not None
        item_id, ver = int(row[0]), int(row[1])
        if confirm:
            conf_row = api_conn.execute(
                "SELECT id, row_version FROM gai.api_confirm_change_items(%s, %s::jsonb, 'bob')",
                (fcr_id, json.dumps([{"id": item_id, "expected_row_version": ver}])),
            ).fetchone()
            assert conf_row is not None
            ver = int(conf_row[1])
        api_conn.commit()
    return item_id, ver


def test_migration_0023_single_head_and_up_down_up_roundtrip(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (1): single Alembic head and clean upgrade/downgrade/upgrade round-trip."""
    heads = _alembic("heads")
    head_lines = [ln for ln in heads.stdout.splitlines() if ln.strip()]
    assert len(head_lines) == 1
    assert int(head_lines[0].split()[0]) >= 23

    with _clean_data(db):
        _alembic("downgrade", "0022")
        with psycopg.connect(_clean_url(URL or "")) as c:
            for tbl in NEW_TABLES:
                res = c.execute("SELECT to_regclass(%s)", (f"gai.{tbl}",)).fetchone()
                assert res == (None,), f"table {tbl} survived downgrade"
            view_res = c.execute("SELECT to_regclass('gai.topology_drift')").fetchone()
            assert view_res == (None,)
            fn_count = c.execute(
                """
                SELECT count(*) FROM pg_proc p
                  JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = 'gai'
                   AND p.proname = 'worker_write_plan'
                """
            ).fetchone()
            assert fn_count == (0,)
            settings_count = c.execute(
                """
                SELECT count(*) FROM gai.settings
                 WHERE key = ANY(%s)
                """,
                (
                    [
                        "netstate.max_state_age_h",
                        "netchange.edge_port_max_macs",
                        "netchange.plan_match_days",
                        "netchange.l2.mode",
                        "netchange.route.mode",
                    ],
                ),
            ).fetchone()
            assert settings_count == (0,)

        _alembic("upgrade", "head")

        with psycopg.connect(_clean_url(URL or "")) as c:
            for tbl in (*NEW_TABLES, "topology_drift"):
                res = c.execute("SELECT to_regclass(%s)", (f"gai.{tbl}",)).fetchone()
                assert res is not None and res[0] is not None, f"missing gai.{tbl} after re-upgrade"


def test_switch_and_route_cli_block_require_confirmed_same_fcr_items(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (2): switch_cli_block / route_cli_block refuse unconfirmed, wrong-FCR, missing, or malformed item IDs."""
    with _clean_data(db):
        dev_id = _create_device(db, "sw-t3-ac2", platform="iosxe")
        fcr_a, intent_a = _create_fcr_and_intent(db, suffix="2302A")
        fcr_b, _intent_b = _create_fcr_and_intent(db, suffix="2302B")

        unconf_id, _ = _add_change_item(db, fcr_a, confirm=False)
        conf_a_id, _ = _add_change_item(db, fcr_a, params={"vlan_id": 121}, confirm=True)
        conf_b_id, _ = _add_change_item(db, fcr_b, params={"vlan_id": 122}, confirm=True)

        # Withdrawn item on fcr_a
        withdrawn_id, withdrawn_ver = _add_change_item(db, fcr_a, params={"vlan_id": 123}, confirm=False)
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            api_conn.execute(
                "SELECT gai.api_withdraw_change_item(%s, %s, 'alice')",
                (withdrawn_id, withdrawn_ver),
            )
            api_conn.commit()

        plan_row = db.execute(
            """
            INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256)
            VALUES (%s, %s, 1, 'draft', '1', '{}'::jsonb, %s)
            RETURNING id
            """,
            (fcr_a, intent_a, _sha("a")),
        ).fetchone()
        assert plan_row is not None
        plan_id = int(plan_row[0])

        bad_payloads = [
            {"change_item_ids": [unconf_id], "commands": ["vlan 120"]},
            {"change_item_ids": [withdrawn_id], "commands": ["vlan 123"]},
            {"change_item_ids": [conf_b_id], "commands": ["vlan 122"]},
            {"change_item_ids": [999999999], "commands": ["vlan 999"]},
            {"change_item_ids": [conf_a_id, unconf_id], "commands": ["vlan 120"]},
            {"change_item_ids": "not-an-array", "commands": ["vlan 120"]},
            {"change_item_ids": ["120"], "commands": ["vlan 120"]},
        ]

        seq = 1
        for change_type in ("switch_cli_block", "route_cli_block"):
            for bad_payload in bad_payloads:
                with pytest.raises(errors.RaiseException):
                    db.execute(
                        """
                        INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload)
                        VALUES (%s, %s, %s, %s, %s::jsonb)
                        """,
                        (plan_id, dev_id, seq, change_type, json.dumps(bad_payload)),
                    )
                seq += 1

        # Confirmed item from same FCR is accepted for both switch_cli_block and route_cli_block
        db.execute(
            """
            INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload)
            VALUES (%s, %s, 100, 'switch_cli_block', %s::jsonb)
            """,
            (plan_id, dev_id, json.dumps({"change_item_ids": [conf_a_id], "commands": ["vlan 121"]})),
        )
        db.execute(
            """
            INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload)
            VALUES (%s, %s, 101, 'route_cli_block', %s::jsonb)
            """,
            (plan_id, dev_id, json.dumps({"change_item_ids": [conf_a_id], "commands": ["ip route ..."]})),
        )
        # UPDATE back to unconfirmed item must also be refused
        with pytest.raises(errors.RaiseException):
            db.execute(
                """
                UPDATE gai.plan_changes
                   SET payload = %s::jsonb
                 WHERE plan_id = %s AND seq = 100
                """,
                (json.dumps({"change_item_ids": [unconf_id], "commands": ["vlan 120"]}), plan_id),
            )


def test_network_check_results_is_append_only_and_checks_override_pair(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (3) & AC (11): network_check_results refuses UPDATE/DELETE/TRUNCATE and invalid override pairs."""
    with _clean_data(db):
        fcr_id, _ = _create_fcr_and_intent(db, suffix="2303")

        # AC (11): invalid override combinations refused
        bad_overrides = [
            ("Freshness overridden by netops", None),
            (None, "reviewer.alice"),
            ("", "reviewer.alice"),
            ("   ", "reviewer.alice"),
            ("\u00a0\u200b", "reviewer.alice"),
            ("Valid reason", "\u00a0"),
        ]
        for reason, actor in bad_overrides:
            with pytest.raises(errors.CheckViolation):
                db.execute(
                    """
                    INSERT INTO gai.network_check_results (
                      fcr_id, kind, verdict, result, override_reason, override_by
                    )
                    VALUES (%s, 'l2_path', 'ok', '{}'::jsonb, %s, %s)
                    """,
                    (fcr_id, reason, actor),
                )

        # Valid insert (no override) and valid insert (paired non-blank override)
        row = db.execute(
            """
            INSERT INTO gai.network_check_results (
              fcr_id, flow_no, kind, verdict, result, override_reason, override_by
            )
            VALUES (%s, 1, 'l2_path', 'ok', '{"hops": []}'::jsonb, 'Emergency MW', 'bob.reviewer')
            RETURNING id
            """,
            (fcr_id,),
        ).fetchone()
        assert row is not None
        res_id = int(row[0])

        # AC (3): UPDATE, DELETE, TRUNCATE refused
        with pytest.raises(errors.RaiseException, match="append-only"):
            db.execute(
                "UPDATE gai.network_check_results SET verdict = 'fail' WHERE id = %s",
                (res_id,),
            )
        with pytest.raises(errors.RaiseException, match="append-only"):
            db.execute("DELETE FROM gai.network_check_results WHERE id = %s", (res_id,))
        with pytest.raises(errors.RaiseException, match="append-only"):
            db.execute("TRUNCATE gai.network_check_results")


def test_l2_l3_state_v2_upgrade_preserves_admin_commands_and_downgrade_reactivates_v1(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (4), (5), (6): l2-l3-state v2 adds commands preserving admin edits, passes guards, and downgrades cleanly."""
    with _clean_data(db):
        # Downgrade to 0022, inject an admin-added command on active iosxe l2-l3-state, then upgrade to 0023.
        _alembic("downgrade", "0022")
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            iosxe_v1 = db.execute(
                "SELECT id, commands FROM gai.show_command_sets "
                "WHERE name = 'l2-l3-state' AND platform = 'iosxe' AND active = true"
            ).fetchone()
            assert iosxe_v1 is not None
            admin_cmd = "show platform hardware qfp active"
            api_conn.execute(
                "SELECT gai.api_update_show_command_set(%s, %s, 'admin.netops')",
                (int(iosxe_v1[0]), [*list(iosxe_v1[1]), admin_cmd]),
            )
            api_conn.commit()

        _alembic("upgrade", "head")

        # Verify ios, iosxe, nxos each have exactly one active set containing old + admin + additions.
        expected_additions = {
            "ios": IOS_AND_IOSXE_ADDITIONS,
            "iosxe": IOS_AND_IOSXE_ADDITIONS,
            "nxos": NXOS_ADDITIONS,
        }
        vectors_data = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))["vectors"]
        vector_set = {(v["platform"], v["command"]) for v in vectors_data if v["allowed"]}

        for plat, additions in expected_additions.items():
            active_rows = db.execute(
                """
                SELECT id, version, commands, created_by
                  FROM gai.show_command_sets
                 WHERE name = 'l2-l3-state' AND platform = %s AND active = true
                """,
                (plat,),
            ).fetchall()
            assert len(active_rows) == 1, f"{plat} must have exactly 1 active l2-l3-state set"
            _set_id, ver, cmds, created_by = active_rows[0]
            assert ver >= 2
            assert created_by == "migration-0023"
            for cmd in additions:
                assert cmd in cmds, f"{plat} missing {cmd!r}"
                assert (plat, cmd) in vector_set, f"{plat} {cmd!r} missing from show_command_vectors.json"
                # AC (6): passes both SQL and Python guards
                assert db.execute("SELECT gai.show_command_allowed(%s, %s)", (plat, cmd)).fetchone() == (True,)
                readonly_check(plat, cmd)
            if plat == "iosxe":
                assert admin_cmd in cmds, "Admin-added command must be preserved on l2-l3-state v2 upgrade"
            for cmd in cmds:
                assert db.execute("SELECT gai.show_command_allowed(%s, %s)", (plat, cmd)).fetchone() == (True,)
                readonly_check(plat, cmd)

        # AC (5): When show_outputs references v2, downgrade deactivates (does NOT delete) v2 and reactivates previous version.
        ios_v2_row = db.execute(
            "SELECT id, version FROM gai.show_command_sets "
            "WHERE name = 'l2-l3-state' AND platform = 'ios' AND active = true"
        ).fetchone()
        assert ios_v2_row is not None
        ios_v2_id, ios_v2_ver = int(ios_v2_row[0]), int(ios_v2_row[1])

        dev_id = _create_device(db, "sw-t3-ac5", platform="ios")
        job_id = int(
            db.execute(
                """
                INSERT INTO gai.backup_jobs (kind, trigger, actor, command_set_id, requested_device_count, status, finished_at)
                VALUES ('show', 'cli', 'test', %s, 1, 'succeeded', now())
                RETURNING id
                """,
                (ios_v2_id,),
            ).fetchone()[0]
        )
        db.execute(
            """
            INSERT INTO gai.show_outputs (
              job_id, device_id, command_set_id, command_set_version,
              command, sha256, storage_path, changed
            )
            VALUES (%s, %s, %s, %s, 'show vlan brief', %s, 'sw-t3-ac5/show/x.txt.gz', true)
            """,
            (job_id, dev_id, ios_v2_id, ios_v2_ver, _sha("b")),
        )

        _alembic("downgrade", "0022")

        # Previous version reactivated; referenced v2 deactivated (not deleted)
        ios_active_after_down = db.execute(
            "SELECT id, version, active FROM gai.show_command_sets "
            "WHERE name = 'l2-l3-state' AND platform = 'ios' AND active = true"
        ).fetchall()
        assert len(ios_active_after_down) == 1
        assert int(ios_active_after_down[0][1]) < ios_v2_ver

        v2_still_exists = db.execute(
            "SELECT active FROM gai.show_command_sets WHERE id = %s",
            (ios_v2_id,),
        ).fetchone()
        assert v2_still_exists == (False,), "Referenced v2 command set must be deactivated, never deleted"

        # Clean up synthetic show_outputs/backup_jobs so subsequent re-upgrade starts fresh
        db.execute("SET session_replication_role = replica; DELETE FROM gai.show_outputs; DELETE FROM gai.backup_jobs; SET session_replication_role = DEFAULT;")
        _alembic("upgrade", "head")
        # Restore pristine 0016+0023 seeds (removing the admin-added test command)
        db.execute("SET session_replication_role = replica; DELETE FROM gai.show_command_sets; DELETE FROM gai.backup_schedules; SET session_replication_role = DEFAULT;")
        _alembic("downgrade", "0015")
        _alembic("upgrade", "head")


def test_five_default_settings_rows_exist(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    """AC (8): the five netstate/netchange settings rows exist with expected defaults."""
    rows = db.execute(
        """
        SELECT key, value
          FROM gai.settings
         WHERE key = ANY(%s)
        """,
        (
            [
                "netstate.max_state_age_h",
                "netchange.edge_port_max_macs",
                "netchange.plan_match_days",
                "netchange.l2.mode",
                "netchange.route.mode",
            ],
        ),
    ).fetchall()
    by_key = {str(k): v for k, v in rows}
    assert by_key == {
        "netstate.max_state_age_h": 4,
        "netchange.edge_port_max_macs": 5,
        "netchange.plan_match_days": 14,
        "netchange.l2.mode": "off",
        "netchange.route.mode": "off",
    }


def test_editing_or_withdrawing_change_item_supersedes_proposed_and_refuses_approved_plan(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """AC (10): edit/withdraw under proposed plan supersedes it in same tx; under approved plan is refused."""
    with _clean_data(db):
        dev_id = _create_device(db, "sw-t3-ac10", platform="nxos")
        fcr_id, _ = _create_fcr_and_intent(db, suffix="2310")
        item1_id, item1_ver = _add_change_item(db, fcr_id, params={"vlan_id": 120}, confirm=True)
        item2_id, item2_ver = _add_change_item(db, fcr_id, params={"vlan_id": 121}, confirm=True)

        # Create proposed plan 1 referencing item1 and item2 via worker_write_plan
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            p1_row = wconn.execute(
                "SELECT plan_id, version, plan_sha256 FROM gai.worker_write_plan(%s, %s::jsonb, %s, %s::jsonb, NULL)",
                (
                    fcr_id,
                    json.dumps({"schema_version": "1", "steps": ["vlan 120", "vlan 121"]}),
                    _sha("1"),
                    json.dumps(
                        [
                            {
                                "device_id": dev_id,
                                "seq": 1,
                                "change_type": "switch_cli_block",
                                "payload": {"change_item_ids": [item1_id, item2_id], "commands": ["vlan 120"]},
                            }
                        ]
                    ),
                ),
            ).fetchone()
            assert p1_row is not None
            plan1_id = int(p1_row[0])
            wconn.commit()

        # Edit item1 -> plan1 becomes superseded in the same transaction, audit row written
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            item1_ver = int(
                api_conn.execute(
                    "SELECT gai.api_update_change_item(%s, %s, NULL, %s::jsonb, 'alice')",
                    (item1_id, item1_ver, json.dumps({"vlan_id": 125})),
                ).fetchone()[0]
            )
            api_conn.commit()

        assert db.execute("SELECT status FROM gai.plans WHERE id = %s", (plan1_id,)).fetchone() == ("superseded",)
        assert (
            db.execute(
                "SELECT count(*) FROM gai.audit_log WHERE object_type = 'plan' AND object_id = %s AND action = 'plan.superseded'",
                (str(plan1_id),),
            ).fetchone()
            == (1,)
        )

        # Create proposed plan 2 referencing item2, then withdraw item2 -> plan2 becomes superseded
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            p2_row = wconn.execute(
                "SELECT plan_id, version, plan_sha256 FROM gai.worker_write_plan(%s, %s::jsonb, %s, %s::jsonb, NULL)",
                (
                    fcr_id,
                    json.dumps({"schema_version": "1", "steps": ["vlan 121"]}),
                    _sha("2"),
                    json.dumps(
                        [
                            {
                                "device_id": dev_id,
                                "seq": 1,
                                "change_type": "switch_cli_block",
                                "payload": {"change_item_ids": [item2_id], "commands": ["vlan 121"]},
                            }
                        ]
                    ),
                ),
            ).fetchone()
            assert p2_row is not None
            plan2_id = int(p2_row[0])
            wconn.commit()

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            api_conn.execute(
                "SELECT gai.api_withdraw_change_item(%s, %s, 'alice')",
                (item2_id, item2_ver),
            )
            api_conn.commit()

        assert db.execute("SELECT status FROM gai.plans WHERE id = %s", (plan2_id,)).fetchone() == ("superseded",)

        # Re-confirm item1, create plan 3, approve it with gai.approvals, then verify edit & withdraw are refused!
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            item1_ver = int(
                api_conn.execute(
                    "SELECT row_version FROM gai.api_confirm_change_items(%s, %s::jsonb, 'bob')",
                    (fcr_id, json.dumps([{"id": item1_id, "expected_row_version": item1_ver}])),
                ).fetchone()[0]
            )
            api_conn.commit()

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            p3_row = wconn.execute(
                "SELECT plan_id, version, plan_sha256 FROM gai.worker_write_plan(%s, %s::jsonb, %s, %s::jsonb, NULL)",
                (
                    fcr_id,
                    json.dumps({"schema_version": "1", "steps": ["vlan 125"]}),
                    _sha("3"),
                    json.dumps(
                        [
                            {
                                "device_id": dev_id,
                                "seq": 1,
                                "change_type": "switch_cli_block",
                                "payload": {"change_item_ids": [item1_id], "commands": ["vlan 125"]},
                            }
                        ]
                    ),
                ),
            ).fetchone()
            assert p3_row is not None
            plan3_id, _v3, plan3_sha = int(p3_row[0]), int(p3_row[1]), str(p3_row[2])
            wconn.commit()

        db.execute(
            """
            INSERT INTO gai.approvals (plan_id, plan_sha256, decision, decided_by)
            VALUES (%s, %s, 'approved', 'senior.approver')
            """,
            (plan3_id, plan3_sha),
        )
        db.execute("UPDATE gai.plans SET status = 'approved' WHERE id = %s", (plan3_id,))

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            with pytest.raises(errors.RaiseException, match="approved"):
                api_conn.execute(
                    "SELECT gai.api_update_change_item(%s, %s, NULL, %s::jsonb, 'alice')",
                    (item1_id, item1_ver, json.dumps({"vlan_id": 199})),
                )
            api_conn.rollback()
            with pytest.raises(errors.RaiseException, match="approved"):
                api_conn.execute(
                    "SELECT gai.api_withdraw_change_item(%s, %s, 'alice')",
                    (item1_id, item1_ver),
                )
            api_conn.rollback()

        assert db.execute("SELECT status, params FROM gai.change_items WHERE id = %s", (item1_id,)).fetchone() == (
            "confirmed",
            {"vlan_id": 125},
        )
        assert db.execute("SELECT status FROM gai.plans WHERE id = %s", (plan3_id,)).fetchone() == ("approved",)
        assert verify_audit_chain(db, anchor_path=None, dry_run=True).ok is True


def test_topology_drift_view_and_netstate_tables(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    """Topology drift view detects missing_in_netbox and missing_in_discovery symmetrically; snapshots & pairs work."""
    with _clean_data(db):
        d1 = _create_device(db, "sw-leaf-01", platform="nxos")
        d2 = _create_device(db, "sw-leaf-02", platform="nxos")
        d3 = _create_device(db, "sw-core-01", platform="iosxe")
        topo_run = str(uuid.uuid4())

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            # Matching link (d1 Gi1/0/1 <-> d2 Gi1/0/2), recorded in reverse order between netbox_cable and cdp
            wconn.execute(
                """
                INSERT INTO gai.topology_links (topology_run_id, a_device_id, a_if, b_device_id, b_if, kind, source)
                VALUES
                  (%s, %s, 'Ethernet1/1', %s, 'Ethernet1/2', 'physical', 'netbox_cable'),
                  (%s, %s, 'ethernet1/2', %s, 'ethernet1/1', 'physical', 'cdp'),
                  (%s, %s, 'Ethernet1/3', %s, 'GigabitEthernet1/0/1', 'physical', 'lldp'),
                  (%s, %s, 'Ethernet1/4', %s, 'GigabitEthernet1/0/2', 'physical', 'netbox_cable')
                """,
                (topo_run, d1, d2, topo_run, d2, d1, topo_run, d1, d3, topo_run, d2, d3),
            )
            wconn.execute(
                """
                INSERT INTO gai.multichassis_pairs (
                  topology_run_id, kind, domain_id, device_a_id, device_b_id, peer_link_a, peer_link_b, role_a, role_b
                )
                VALUES (%s, 'vpc', '10', %s, %s, 'Po1', 'Po1', 'primary', 'secondary')
                """,
                (topo_run, d1, d2),
            )
            wconn.execute(
                """
                INSERT INTO gai.netstate_snapshots (
                  device_id, vendor_id, parser_version, state, state_sha256
                )
                VALUES (%s, 'nxos', '1', '{"vlans": [10]}'::jsonb, %s)
                """,
                (d1, _sha("f")),
            )
            wconn.commit()

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            drift = api_conn.execute(
                """
                SELECT drift_kind, source, a_device_id, b_device_id
                  FROM gai.topology_drift
                 WHERE topology_run_id = %s
                 ORDER BY drift_kind, a_device_id
                """,
                (topo_run,),
            ).fetchall()
        assert drift == [
            ("missing_in_discovery", "netbox_cable", d2, d3),
            ("missing_in_netbox", "lldp", d1, d3),
        ]
