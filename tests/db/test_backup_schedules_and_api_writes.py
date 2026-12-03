"""Database tests for WP-20 T9 migration 0016 (API SECURITY DEFINER writes, seeds, EXPLAIN)."""
from __future__ import annotations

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
from gai.drivers.readonly import check as readonly_check

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
_GAI_API_TEST_PW = "gai-api-test-pw-only"
_GAI_WORKER_TEST_PW = "gai-worker-test-pw-only"

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")

EXPECTED_PLATFORMS = ("asa", "ftd", "ios", "iosxe", "nxos", "onyx")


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
def _clean_nonseed_rows(db: psycopg.Connection[tuple[Any, ...]]) -> Iterator[None]:
    def _wipe() -> None:
        db.execute(
            "SET session_replication_role = replica; "
            "DELETE FROM gai.drift_resolutions; "
            "DELETE FROM gai.show_outputs; "
            "DELETE FROM gai.backup_job_devices; "
            "DELETE FROM gai.backup_jobs; "
            "DELETE FROM gai.backup_schedules WHERE created_by <> 'migration-0016'; "
            "DELETE FROM gai.show_command_sets WHERE created_by <> 'migration-0016'; "
            "UPDATE gai.backup_schedules SET active = true, enabled = true "
            " WHERE created_by = 'migration-0016' AND version = 1; "
            "UPDATE gai.show_command_sets SET active = true "
            " WHERE created_by = 'migration-0016' AND version = 1; "
            "DELETE FROM gai.config_versions; "
            "DELETE FROM gai.artifacts; "
            "DELETE FROM gai.run_step_lines; "
            "DELETE FROM gai.run_steps; "
            "DELETE FROM gai.runs; "
            "DELETE FROM gai.devices; "
            "DELETE FROM gai.managers; "
            "SET session_replication_role = DEFAULT;"
        )

    _wipe()
    try:
        yield
    finally:
        _wipe()


def test_migration_0016_up_down_up_roundtrip_and_seeds(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    """Migration 0016 upgrades/downgrades/upgrades cleanly and seeds baseline + l2-l3-state + defaults."""
    _alembic("downgrade", "0015")
    with psycopg.connect(_clean_url(URL or "")) as c:
        fn_count = c.execute(
            """
            SELECT count(*)
              FROM pg_proc p
              JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = 'gai'
               AND p.proname = ANY(%s)
            """,
            (
                [
                    "api_create_show_command_set",
                    "api_update_show_command_set",
                    "api_disable_show_command_set",
                    "api_create_backup_schedule",
                    "api_update_backup_schedule",
                    "api_set_backup_schedule_enabled",
                    "api_delete_backup_schedule",
                    "worker_list_backup_target_details",
                ],
            ),
        ).fetchone()
    assert fn_count == (0,)

    _alembic("upgrade", "head")

    for set_name in ("baseline", "l2-l3-state"):
        rows = db.execute(
            """
            SELECT platform, commands, version, active
              FROM gai.show_command_sets
             WHERE name = %s AND active = true
             ORDER BY platform
            """,
            (set_name,),
        ).fetchall()
        assert tuple(r[0] for r in rows) == EXPECTED_PLATFORMS
        for plat, cmds, ver, active in rows:
            assert ver >= 1
            assert active is True
            assert len(cmds) >= 3
            for cmd in cmds:
                # Must pass both SQL allowlist and Python driver allowlist.
                allowed = db.execute(
                    "SELECT gai.show_command_allowed(%s, %s)", (plat, cmd)
                ).fetchone()
                assert allowed == (True,), f"{set_name}/{plat}: SQL refused {cmd!r}"
                readonly_check(plat, cmd)

    sched_rows = db.execute(
        """
        SELECT name, kind, rrule, tz, enabled, active
          FROM gai.backup_schedules
         WHERE active = true
         ORDER BY name
        """
    ).fetchall()
    by_name = {r[0]: r for r in sched_rows}
    assert "daily-config-backup" in by_name
    assert by_name["daily-config-backup"][1] == "config"
    assert "BYHOUR=1" in by_name["daily-config-backup"][2]
    assert "BYMINUTE=0" in by_name["daily-config-backup"][2]
    assert by_name["daily-config-backup"][3] == "site"

    assert "daily-baseline-show" in by_name
    assert by_name["daily-baseline-show"][1] == "show"
    assert "BYHOUR=1" in by_name["daily-baseline-show"][2]
    assert "BYMINUTE=30" in by_name["daily-baseline-show"][2]
    assert by_name["daily-baseline-show"][3] == "site"

    assert "l2-l3-state-4h" in by_name
    assert by_name["l2-l3-state-4h"][1] == "show"
    assert "INTERVAL=4" in by_name["l2-l3-state-4h"][2]


def test_gai_api_command_set_security_definer_writes_and_allowlist(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """gai_api can create/update/disable command sets only through SECURITY DEFINER helpers with audit."""
    with _clean_nonseed_rows(db):
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            # Direct table writes remain refused.
            with pytest.raises(errors.InsufficientPrivilege):
                api_conn.execute(
                    "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
                    "VALUES ('evil', 'ios', ARRAY['show version'], 'alice')"
                )
            api_conn.rollback()

            # Allowlist violations refused inside SECURITY DEFINER.
            for bad_cmd in ("configure terminal", "reload", "show version; reload", "show run > bootflash:x"):
                with pytest.raises(psycopg.Error):
                    api_conn.execute(
                        "SELECT gai.api_create_show_command_set(%s, %s, %s, %s)",
                        ("bad-set", "ios", [bad_cmd], "alice.senior"),
                    )
                api_conn.rollback()

            # Valid create -> version 1.
            r1 = api_conn.execute(
                "SELECT gai.api_create_show_command_set(%s, %s, %s, %s)",
                ("custom-t9", "iosxe", ["show version", "show ip route"], "alice.senior"),
            ).fetchone()
            assert r1 is not None
            id_v1 = int(r1[0])

            # Valid update -> version 2 active, version 1 inactive.
            r2 = api_conn.execute(
                "SELECT gai.api_update_show_command_set(%s, %s, %s)",
                (id_v1, ["show version", "show ip route", "show vlan brief"], "bob.principal"),
            ).fetchone()
            assert r2 is not None
            id_v2 = int(r2[0])
            assert id_v2 != id_v1

            # Disable -> active = false.
            api_conn.execute(
                "SELECT gai.api_disable_show_command_set(%s, %s)",
                (id_v2, "carol.hod"),
            )
            api_conn.commit()

        versions = db.execute(
            "SELECT id, version, active, created_by FROM gai.show_command_sets "
            "WHERE name = 'custom-t9' AND platform = 'iosxe' ORDER BY version"
        ).fetchall()
        assert versions == [
            (id_v1, 1, False, "alice.senior"),
            (id_v2, 2, False, "bob.principal"),
        ]

        audits = db.execute(
            "SELECT actor, action, object_type FROM gai.audit_log "
            "WHERE object_type = 'show_command_set' AND object_id IN (%s, %s) "
            "ORDER BY id",
            (str(id_v1), str(id_v2)),
        ).fetchall()
        assert ("alice.senior", "show_command_set.created", "show_command_set") in audits
        assert ("bob.principal", "show_command_set.updated", "show_command_set") in audits
        assert ("carol.hod", "show_command_set.disabled", "show_command_set") in audits
        assert verify_audit_chain(db, anchor_path=None, dry_run=True).ok is True


def test_gai_api_backup_schedule_security_definer_versioned_writes(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """gai_api creates/updates/disables/deletes schedules via SECURITY DEFINER with new versions & audit."""
    with _clean_nonseed_rows(db):
        baseline_id = db.execute(
            "SELECT id FROM gai.show_command_sets WHERE name = 'baseline' AND platform = 'ios' AND active = true"
        ).fetchone()
        assert baseline_id is not None

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            with pytest.raises(errors.InsufficientPrivilege):
                api_conn.execute(
                    "INSERT INTO gai.backup_schedules (name, kind, rrule, tz, created_by) "
                    "VALUES ('evil', 'config', 'FREQ=DAILY', 'UTC', 'alice')"
                )
            api_conn.rollback()

            # Invalid timezone and kind/command_set mismatch refused.
            with pytest.raises(psycopg.Error):
                api_conn.execute(
                    "SELECT gai.api_create_backup_schedule(%s, %s, %s, %s::jsonb, %s, %s, NULL, true, %s)",
                    ("bad-tz", "config", None, "{}", "FREQ=DAILY;BYHOUR=1;BYMINUTE=0", "Mars/Olympus", "alice.senior"),
                )
            api_conn.rollback()

            with pytest.raises(psycopg.Error):
                api_conn.execute(
                    "SELECT gai.api_create_backup_schedule(%s, %s, %s, %s::jsonb, %s, %s, NULL, true, %s)",
                    ("bad-kind", "show", None, "{}", "FREQ=DAILY;BYHOUR=1;BYMINUTE=0", "UTC", "alice.senior"),
                )
            api_conn.rollback()

            # Create v1.
            s1 = api_conn.execute(
                "SELECT gai.api_create_backup_schedule(%s, %s, %s, %s::jsonb, %s, %s, NULL, true, %s)",
                (
                    "dc1-nightly",
                    "show",
                    int(baseline_id[0]),
                    '{"site":"DC1"}',
                    "FREQ=DAILY;BYHOUR=2;BYMINUTE=0",
                    "Asia/Karachi",
                    "alice.senior",
                ),
            ).fetchone()
            assert s1 is not None
            id_v1 = int(s1[0])

            # Update -> v2.
            s2 = api_conn.execute(
                "SELECT gai.api_update_backup_schedule(%s, %s, %s, %s::jsonb, %s, %s, NULL, true, %s)",
                (
                    id_v1,
                    "show",
                    int(baseline_id[0]),
                    '{"site":"DC1","role":"switch"}',
                    "FREQ=DAILY;BYHOUR=3;BYMINUTE=0",
                    "America/New_York",
                    "bob.principal",
                ),
            ).fetchone()
            assert s2 is not None
            id_v2 = int(s2[0])

            # Disable -> v3 (new version row with enabled=false, active=true).
            s3 = api_conn.execute(
                "SELECT gai.api_set_backup_schedule_enabled(%s, %s, %s)",
                (id_v2, False, "carol.hod"),
            ).fetchone()
            assert s3 is not None
            id_v3 = int(s3[0])

            # Delete -> v4 (enabled=false, active=false).
            s4 = api_conn.execute(
                "SELECT gai.api_delete_backup_schedule(%s, %s)",
                (id_v3, "alice.senior"),
            ).fetchone()
            assert s4 is not None
            id_v4 = int(s4[0])
            api_conn.commit()

        rows = db.execute(
            "SELECT id, version, enabled, active, tz, created_by "
            "FROM gai.backup_schedules WHERE name = 'dc1-nightly' ORDER BY version"
        ).fetchall()
        assert rows == [
            (id_v1, 1, True, False, "Asia/Karachi", "alice.senior"),
            (id_v2, 2, True, False, "America/New_York", "bob.principal"),
            (id_v3, 3, False, False, "America/New_York", "carol.hod"),
            (id_v4, 4, False, False, "America/New_York", "alice.senior"),
        ]
        assert verify_audit_chain(db, anchor_path=None, dry_run=True).ok is True


def test_worker_list_backup_target_details_permissions_and_filtering(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """gai_worker resolves target details via SECURITY DEFINER while gai_api cannot call it."""
    with _clean_nonseed_rows(db):
        db.execute(
            """
            INSERT INTO gai.devices (name, platform, role, site, mgmt_host, port, cred_ref, enabled, backup_enabled)
            VALUES
              ('sw-dc1-01', 'iosxe', 'switch', 'DC1', '192.0.2.10', 22, 'ios-ro', true, true),
              ('sw-dc2-01', 'nxos', 'switch', 'DC2', '192.0.2.11', 22, 'nxos-ro', true, true),
              ('cumulus-01', 'cumulus', 'switch', 'DC1', '192.0.2.12', 22, 'cumulus-ro', true, true)
            """
        )
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as api_conn:
            with pytest.raises(errors.InsufficientPrivilege):
                api_conn.execute("SELECT * FROM gai.worker_list_backup_target_details()")
            api_conn.rollback()

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as w_conn:
            dc1 = w_conn.execute(
                "SELECT name, platform, role, site, mgmt_host, cred_ref "
                "FROM gai.worker_list_backup_target_details('DC1', NULL, NULL, NULL)"
            ).fetchall()
            assert [r[0] for r in dc1] == ["cumulus-01", "sw-dc1-01"]
            iosxe = w_conn.execute(
                "SELECT name FROM gai.worker_list_backup_target_details(NULL, 'iosxe', 'switch', NULL)"
            ).fetchall()
            assert iosxe == [("sw-dc1-01",)]


def test_explain_plans_for_wp20_t9_queries_use_indexes_not_seq_scan(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """New API and worker queries use bounded index scans (no Seq Scan) with enable_seqscan = off."""
    with _clean_nonseed_rows(db):
        dev_id = db.execute(
            "INSERT INTO gai.devices (name, platform, role, site, mgmt_host, cred_ref) "
            "VALUES ('sw-explain-01', 'iosxe', 'switch', 'DC1', '192.0.2.99', 'ios-ro') RETURNING id"
        ).fetchone()
        assert dev_id is not None
        did = int(dev_id[0])

        queries = [
            (
                "SELECT id, name, platform, commands, version FROM gai.show_command_sets "
                "WHERE active = true AND platform = 'iosxe' ORDER BY name",
                (),
            ),
            (
                "SELECT id, name, kind, selector, rrule, tz, enabled, version FROM gai.backup_schedules "
                "WHERE active = true AND enabled = true ORDER BY name",
                (),
            ),
            (
                "SELECT id, status, run_id FROM gai.backup_jobs ORDER BY started_at DESC, id DESC LIMIT 50",
                (),
            ),
            (
                "SELECT id, device_id, status FROM gai.backup_job_devices WHERE job_id = %s ORDER BY id",
                (1,),
            ),
            (
                "SELECT id, kind, collected_at FROM gai.config_versions "
                "WHERE device_id = %s ORDER BY collected_at DESC, id DESC LIMIT 50",
                (did,),
            ),
            (
                "SELECT id, command, sha256 FROM gai.show_outputs WHERE job_id = %s ORDER BY id",
                (1,),
            ),
            (
                "SELECT id, sha256 FROM gai.show_outputs "
                "WHERE device_id = %s AND command_set_id = %s AND command = %s "
                "ORDER BY collected_at DESC, id DESC LIMIT 1",
                (did, 1, "show version"),
            ),
        ]
        with db.transaction():
            db.execute("SET LOCAL enable_seqscan = off")
            for sql_txt, params in queries:
                plan_rows = db.execute(f"EXPLAIN {sql_txt}", params).fetchall()
                plan_text = "\n".join(str(r[0]) for r in plan_rows)
                assert "Seq Scan" not in plan_text, f"Unexpected Seq Scan for:\n{sql_txt}\n{plan_text}"
