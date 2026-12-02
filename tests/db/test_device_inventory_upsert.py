"""Database tests for WP-20 T2 migration 0014 (device inventory columns & worker upsert)."""
from __future__ import annotations

import datetime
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
            "DELETE FROM gai.drift_resolutions; "
            "DELETE FROM gai.show_outputs; "
            "DELETE FROM gai.backup_job_devices; "
            "DELETE FROM gai.backup_jobs; "
            "DELETE FROM gai.backup_schedules; "
            "DELETE FROM gai.show_command_sets; "
            "DELETE FROM gai.config_versions; "
            "DELETE FROM gai.devices; "
            "DELETE FROM gai.managers; "
            "SET session_replication_role = DEFAULT;"
        )

    _wipe()
    try:
        yield
    finally:
        _wipe()


def test_migration_0014_up_down_up_and_columns(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    _alembic("downgrade", "0013")
    cols_after_down = {
        r[0]
        for r in db.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'gai' AND table_name = 'devices'"
        ).fetchall()
    }
    assert "netbox_platform_slug" not in cols_after_down
    assert "not_configured_reason" not in cols_after_down
    assert "last_inventory_at" not in cols_after_down
    assert "backup_enabled" not in cols_after_down

    _alembic("upgrade", "head")
    cols_after_up = {
        r[0]
        for r in db.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'gai' AND table_name = 'devices'"
        ).fetchall()
    }
    assert {
        "site",
        "netbox_platform_slug",
        "backup_enabled",
        "not_configured_reason",
        "last_inventory_at",
        "port",
        "cred_ref",
        "enable_ref",
    } <= cols_after_up


def test_worker_upsert_device_keyed_by_netbox_id_and_name_idempotent(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC)
    with _clean_rows(db):
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            dev_id_1 = wconn.execute(
                "SELECT gai.worker_upsert_device("
                "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    "sw-dc1-acc01",
                    "iosxe",
                    "switch",
                    "192.0.2.11",
                    101,
                    "DC1",
                    True,
                    "cisco-iosxe",
                    True,
                    None,
                    22,
                    "iosxe-lab",
                    None,
                    None,
                    now,
                ),
            ).fetchone()
            assert dev_id_1 is not None

            # Second call with same netbox_id but renamed in NetBox updates in place (same DB id).
            dev_id_2 = wconn.execute(
                "SELECT gai.worker_upsert_device("
                "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    "sw-dc1-acc01-renamed",
                    "iosxe",
                    "switch",
                    "192.0.2.12",
                    101,
                    "DC1",
                    True,
                    "cisco-iosxe",
                    False,
                    "backup_disabled: gai_backup is false in NetBox",
                    2222,
                    "iosxe-lab",
                    None,
                    None,
                    now,
                ),
            ).fetchone()
            assert dev_id_2 == dev_id_1

            # Device without netbox_id (devices.toml-only) is keyed by name and later adopts netbox_id.
            local_id_1 = wconn.execute(
                "SELECT gai.worker_upsert_device("
                "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    "sw-lab-replay-01",
                    "nxos",
                    "switch",
                    "198.51.100.10",
                    None,
                    "LAB",
                    True,
                    "cisco-nxos",
                    True,
                    None,
                    22,
                    "nxos-lab",
                    None,
                    None,
                    now,
                ),
            ).fetchone()
            local_id_2 = wconn.execute(
                "SELECT gai.worker_upsert_device("
                "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    "sw-lab-replay-01",
                    "nxos",
                    "switch",
                    "198.51.100.10",
                    202,
                    "LAB",
                    True,
                    "cisco-nxos",
                    True,
                    None,
                    22,
                    "nxos-lab",
                    None,
                    None,
                    now,
                ),
            ).fetchone()
            assert local_id_2 == local_id_1

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            row = aconn.execute(
                "SELECT name, platform, role, mgmt_host, netbox_id, site, enabled, "
                "netbox_platform_slug, backup_enabled, not_configured_reason, port, cred_ref, vault_path "
                "FROM gai.devices WHERE id = %s",
                (dev_id_1[0],),
            ).fetchone()
            assert row == (
                "sw-dc1-acc01-renamed",
                "iosxe",
                "switch",
                "192.0.2.12",
                101,
                "DC1",
                True,
                "cisco-iosxe",
                False,
                "backup_disabled: gai_backup is false in NetBox",
                2222,
                "iosxe-lab",
                "secret/data/gai/creds/iosxe-lab",
            )


def test_worker_upsert_device_refuses_firewall_platform_change_and_keeps_ftd_needs_manager(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    with _clean_rows(db):
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            # FTD without manager_id MUST still be refused by ftd_needs_manager CHECK.
            with pytest.raises(errors.CheckViolation, match="ftd_needs_manager"):
                wconn.execute(
                    "SELECT gai.worker_upsert_device('fw-ftd-orphan', 'ftd', 'perimeter', '192.0.2.30', 301)"
                )
            wconn.rollback()

            # Upsert FMC manager first, then FTD with manager_id succeeds.
            mgr_row = wconn.execute(
                "SELECT gai.worker_upsert_manager('fmc-dc1-01', '192.0.2.101', 'fmc', "
                "'secret/data/gai/creds/fmc-dc1', true, 501, 'DC1', NULL, now())"
            ).fetchone()
            assert mgr_row is not None
            mgr_id = mgr_row[0]

            ftd_row = wconn.execute(
                "SELECT gai.worker_upsert_device('fw-dc1-ftd01', 'ftd', 'perimeter', '192.0.2.31', 302, "
                "'DC1', true, 'cisco-ftd', true, NULL, 22, 'ftd-lab', NULL, %s, now())",
                (mgr_id,),
            ).fetchone()
            assert ftd_row is not None

            # Subsequent upsert omitting p_manager_id (NULL) preserves existing manager_id.
            wconn.execute(
                "SELECT gai.worker_upsert_device('fw-dc1-ftd01', 'ftd', 'perimeter', '192.0.2.31', 302, "
                "'DC1', true, 'cisco-ftd', true, NULL, 22, 'ftd-lab', NULL, NULL, now())"
            )

            # Changing a firewall's platform (asa -> ios or ftd -> asa) MUST raise.
            wconn.execute(
                "SELECT gai.worker_upsert_device('fw-dc1-asa01', 'asa', 'perimeter', '192.0.2.32', 303)"
            )
            wconn.commit()

            with pytest.raises(errors.RaiseException, match="firewall"):
                wconn.execute(
                    "SELECT gai.worker_upsert_device('fw-dc1-asa01', 'ios', 'switch', '192.0.2.32', 303)"
                )
            wconn.rollback()

            with pytest.raises(errors.RaiseException, match="firewall"):
                wconn.execute(
                    "SELECT gai.worker_upsert_device('fw-dc1-ftd01', 'asa', 'perimeter', '192.0.2.31', 302)"
                )
            wconn.rollback()


def test_worker_mark_missing_devices_disables_without_deleting_and_reenables(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    with _clean_rows(db):
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            id_keep = wconn.execute(
                "SELECT gai.worker_upsert_device('sw-keep', 'ios', 'switch', '192.0.2.40', 401)"
            ).fetchone()[0]
            id_gone = wconn.execute(
                "SELECT gai.worker_upsert_device('sw-gone', 'nxos', 'switch', '192.0.2.41', 402)"
            ).fetchone()[0]

            disabled = wconn.execute(
                "SELECT gai.worker_mark_missing_devices(%s::integer[], %s::text[], %s, now())",
                ([401], ["sw-keep"], "missing_from_netbox: removed or inactive in NetBox"),
            ).fetchone()[0]
            assert disabled == 1
            wconn.commit()

        rows = db.execute(
            "SELECT id, enabled, backup_enabled, not_configured_reason FROM gai.devices ORDER BY id"
        ).fetchall()
        assert rows == [
            (id_keep, True, True, None),
            (id_gone, False, False, "missing_from_netbox: removed or inactive in NetBox"),
        ]

        # Reappearing in NetBox re-enables the existing row instead of duplicating.
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            id_back = wconn.execute(
                "SELECT gai.worker_upsert_device('sw-gone', 'nxos', 'switch', '192.0.2.41', 402)"
            ).fetchone()[0]
            assert id_back == id_gone
            wconn.commit()
        row_back = db.execute(
            "SELECT enabled, backup_enabled, not_configured_reason FROM gai.devices WHERE id = %s",
            (id_gone,),
        ).fetchone()
        assert row_back == (True, True, None)


def test_role_isolation_and_cred_ref_validation(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        # gai_api stays strictly read-only: cannot execute worker upsert functions.
        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            for stmt in (
                "SELECT gai.worker_upsert_device('sw-x', 'ios', 'switch', '192.0.2.50', 501)",
                "SELECT gai.worker_upsert_manager('fmc-x', '192.0.2.51')",
                "SELECT gai.worker_mark_missing_devices(ARRAY[1], ARRAY['a'])",
            ):
                with pytest.raises(errors.InsufficientPrivilege):
                    aconn.execute(stmt)
                aconn.rollback()

        # Secrets / invalid cred_ref strings are rejected by CHECK constraint.
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            with pytest.raises(errors.CheckViolation):
                wconn.execute(
                    "SELECT gai.worker_upsert_device('sw-bad-ref', 'ios', 'switch', '192.0.2.52', 502, "
                    "'DC1', true, 'cisco-ios', false, 'bad', 22, 'Secret Password!', NULL, NULL, now())"
                )
            wconn.rollback()


def test_mark_missing_refuses_empty_inventory_and_mass_disable(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """QA WP-20 T2 F1: an empty or short NetBox answer must never switch the estate off."""
    with _clean_rows(db):
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            for i in range(10):
                wconn.execute(
                    "SELECT gai.worker_upsert_device(%s, 'ios', 'switch', %s, %s)",
                    (f"sw-{i:02d}", f"192.0.2.{50 + i}", 500 + i),
                )
            wconn.commit()

            with pytest.raises(errors.RaiseException, match="inventory is empty"):
                wconn.execute(
                    "SELECT gai.worker_mark_missing_devices(%s::integer[], %s::text[], %s, now())",
                    ([], [], "missing_from_netbox: removed or inactive in NetBox"),
                )
            wconn.rollback()

            # 6 of 10 missing > limit max(5, ceil(10 * 0.2)) = 5: refused, nothing changes.
            with pytest.raises(errors.RaiseException, match="refusing to mark 6 of 10"):
                wconn.execute(
                    "SELECT gai.worker_mark_missing_devices(%s::integer[], %s::text[], %s, now())",
                    ([500, 501, 502, 503], [], "missing_from_netbox: removed or inactive in NetBox"),
                )
            wconn.rollback()
            assert db.execute("SELECT count(*) FROM gai.devices WHERE enabled").fetchone()[0] == 10

            # 5 of 10 is within the limit.
            n = wconn.execute(
                "SELECT gai.worker_mark_missing_devices(%s::integer[], %s::text[], %s, now())",
                ([500, 501, 502, 503, 504], [], "missing_from_netbox: removed or inactive in NetBox"),
            ).fetchone()[0]
            assert n == 5
            wconn.rollback()

            # --allow-mass-disable passes a NULL fraction: no limit.
            n = wconn.execute(
                "SELECT gai.worker_mark_missing_devices(%s::integer[], %s::text[], %s, now(), NULL, 5)",
                ([500], [], "missing_from_netbox: removed or inactive in NetBox"),
            ).fetchone()[0]
            assert n == 9
            wconn.rollback()
