"""Database tests for WP-20 T1 migration 0013 (device config management schema, guards, retention, grants)."""
from __future__ import annotations

import datetime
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
from psycopg import errors, sql

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
VECTORS_FILE = ROOT / "tests" / "fixtures" / "show_command_vectors.json"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
_GAI_API_TEST_PW = "gai-api-test-pw-only"
_GAI_WORKER_TEST_PW = "gai-worker-test-pw-only"

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")

NEW_TABLES = (
    "backup_schedules",
    "backup_jobs",
    "backup_job_devices",
    "config_versions",
    "show_command_sets",
    "show_outputs",
    "retention_policy",
    "drift_resolutions",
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
            "DELETE FROM gai.fcr_intents; "
            "DELETE FROM gai.fcrs; "
            "DELETE FROM gai.devices; "
            "DELETE FROM gai.managers; "
            "SET session_replication_role = DEFAULT;"
        )

    _wipe()
    try:
        yield
    finally:
        _wipe()


def _insert_device(
    db: psycopg.Connection[tuple[Any, ...]],
    name: str,
    platform: str = "ios",
    role: str = "switch",
    manager_id: int | None = None,
) -> int:
    row = db.execute(
        "INSERT INTO gai.devices (name, platform, role, manager_id, mgmt_host) "
        "VALUES (%s, %s, %s, %s, '192.0.2.10') RETURNING id",
        (name, platform, role, manager_id),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _insert_manager(db: psycopg.Connection[tuple[Any, ...]], name: str = "fmc-lab-01") -> int:
    row = db.execute(
        "INSERT INTO gai.managers (name, host, sw_version) VALUES (%s, '192.0.2.20', '7.0.5') RETURNING id",
        (name,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _insert_fcr(db: psycopg.Connection[tuple[Any, ...]], idx: int = 1) -> int:
    row = db.execute(
        "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, "
        "fcr_number, summary, requester, status, business_reason, rule_owner) "
        "VALUES ('word_upload', %s, 'Approved', %s, %s, %s, 'Switch change', 'NetOps', "
        "'approved', 'Lab test', 'Platform Owner') RETURNING id",
        (f"SD-200{idx}", f"GCR-200{idx}", f"GNOC-CR-200{idx}", f"FCR-200{idx}"),
    ).fetchone()
    assert row is not None
    return int(row[0])


def test_migration_0013_up_down_up(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        _alembic("downgrade", "0012")
        try:
            for tbl in NEW_TABLES:
                res = db.execute("SELECT to_regclass(%s)", (f"gai.{tbl}",)).fetchone()
                assert res == (None,), f"table {tbl} survived downgrade"
            fn_res = db.execute(
                "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname = 'gai' AND p.proname IN ('show_command_allowed', 'config_version_protected')"
            ).fetchone()
            assert fn_res == (0,)
        finally:
            _alembic("upgrade", "head")

        for tbl in NEW_TABLES:
            res = db.execute("SELECT to_regclass(%s)", (f"gai.{tbl}",)).fetchone()
            assert res is not None and res[0] is not None, f"table {tbl} missing after re-upgrade"
        pol = db.execute(
            "SELECT keep_every_days, keep_weekly_days, keep_monthly, min_latest_versions "
            "FROM gai.retention_policy WHERE name = 'default'"
        ).fetchone()
        assert pol == (90, 365, True, 10)


def test_new_platforms_and_roles_and_ftd_manager_preserved(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        mgr = _insert_manager(db)
        _insert_device(db, "sw-ios-01", platform="ios", role="switch")
        _insert_device(db, "rtr-iosxe-01", platform="iosxe", role="router")
        _insert_device(db, "sw-nxos-01", platform="nxos", role="switch")
        _insert_device(db, "sw-onyx-01", platform="onyx", role="switch")
        _insert_device(db, "sw-cumulus-01", platform="cumulus", role="switch")
        _insert_device(db, "fw-asa-01", platform="asa", role="perimeter")
        _insert_device(db, "fw-ftd-01", platform="ftd", role="perimeter", manager_id=mgr)

        with pytest.raises(errors.CheckViolation):
            _insert_device(db, "orphan-ftd-01", platform="ftd", role="perimeter", manager_id=None)

        with pytest.raises(errors.CheckViolation):
            _insert_device(db, "bad-platform-01", platform="fmc", role="other")


def test_downgrade_refused_when_new_platform_or_role_exists(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        _insert_device(db, "sw-ios-block-01", platform="ios", role="other")
        res = _alembic("downgrade", "0012", check=False)
        assert res.returncode != 0
        combined = f"{res.stdout}\n{res.stderr}"
        assert "0013" in combined
        assert "platform" in combined.lower()

        # Verify database stayed at 0013 and row is intact.
        row = db.execute("SELECT platform FROM gai.devices WHERE name = 'sw-ios-block-01'").fetchone()
        assert row == ("ios",)

        # Also test new role ('switch') on an existing platform ('asa') refuses downgrade cleanly.
        db.execute("DELETE FROM gai.devices WHERE name = 'sw-ios-block-01'")
        _insert_device(db, "asa-role-block-01", platform="asa", role="switch")
        res_role = _alembic("downgrade", "0012", check=False)
        assert res_role.returncode != 0
        assert "role" in f"{res_role.stdout}\n{res_role.stderr}".lower()


def test_show_command_allowed_vectors(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    payload = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))
    vectors = payload["vectors"]
    assert len(vectors) >= 60, f"expected >= 60 command vectors, got {len(vectors)}"

    for idx, vec in enumerate(vectors):
        plat = vec["platform"]
        cmd = vec["command"]
        expected = bool(vec["allowed"])
        row = db.execute("SELECT gai.show_command_allowed(%s, %s)", (plat, cmd)).fetchone()
        assert row is not None
        assert row[0] is expected, f"vector #{idx} ({vec['reason']}): platform={plat!r}, cmd={cmd!r} got {row[0]}"

    assert db.execute("SELECT gai.show_command_allowed(NULL, 'show version')").fetchone() == (False,)
    assert db.execute("SELECT gai.show_command_allowed('ios', NULL)").fetchone() == (False,)


def test_show_command_sets_check_and_active_uniqueness(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        set_id = db.execute(
            "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
            "VALUES ('baseline', 'ios', ARRAY['show version', 'show running-config'], 'eng1') RETURNING id"
        ).fetchone()[0]

        for bad_cmd in (
            "configure terminal",
            "reload",
            "conf t",
            "write memory",
            "copy running-config startup-config",
            "delete flash:vlan.dat",
            "erase startup-config",
            "debug ip packet",
            "clear counters",
            "show running-config | redirect tftp://192.0.2.1/x",
            "show version; reload",
            "show version\nreload",
            "more system:running-config",
        ):
            with pytest.raises(errors.CheckViolation):
                db.execute(
                    "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
                    "VALUES ('bad-set', 'ios', %s, 'eng1')",
                    (["show version", bad_cmd],),
                )

        # Updating a command set to include a forbidden command is also refused.
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "UPDATE gai.show_command_sets SET commands = ARRAY['show version', 'reload'] WHERE id = %s",
                (set_id,),
            )

        # Empty command array is refused.
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
                "VALUES ('empty-set', 'ios', '{}'::text[], 'eng1')"
            )

        # ASA allows 'more system:running-config' in a command set, but refuses other 'more' paths.
        db.execute(
            "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
            "VALUES ('asa-full', 'asa', ARRAY['show running-config', 'more system:running-config'], 'eng1')"
        )
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
                "VALUES ('asa-bad-more', 'asa', ARRAY['more disk0:/secret'], 'eng1')"
            )

        # Two active versions for the same (name, platform) are refused.
        with pytest.raises(errors.UniqueViolation):
            db.execute(
                "INSERT INTO gai.show_command_sets (name, platform, commands, version, active, created_by) "
                "VALUES ('baseline', 'ios', ARRAY['show version'], 2, true, 'eng1')"
            )


def test_config_versions_dedup_fmc_target_check_and_immutability(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        dev = _insert_device(db, "sw-nxos-02", platform="nxos", role="switch")
        mgr = _insert_manager(db, "fmc-lab-02")

        # Device kinds cannot specify manager_id; FMC kinds cannot specify device_id.
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.config_versions "
                "(device_id, manager_id, kind, normalised_sha256, raw_sha256, size, storage_path) "
                "VALUES (%s, %s, 'running', %s, %s, 100, 'configs/bad.txt.zst')",
                (dev, mgr, _sha("a"), _sha("b")),
            )
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.config_versions "
                "(device_id, kind, normalised_sha256, raw_sha256, size, storage_path) "
                "VALUES (%s, 'fmc_policy_export', %s, %s, 100, 'configs/bad2.txt.zst')",
                (dev, _sha("a"), _sha("b")),
            )

        # Initial version (previous_version_id IS NULL) cannot be duplicated (UNIQUE NULLS NOT DISTINCT).
        v1 = db.execute(
            "INSERT INTO gai.config_versions "
            "(device_id, kind, normalised_sha256, raw_sha256, size, storage_path, os_version) "
            "VALUES (%s, 'running', %s, %s, 512, 'configs/sw-nxos-02/running/2026/a.txt.zst', '10.2(3)') "
            "RETURNING id",
            (dev, _sha("a"), _sha("1")),
        ).fetchone()[0]

        with pytest.raises(errors.UniqueViolation):
            db.execute(
                "INSERT INTO gai.config_versions "
                "(device_id, kind, normalised_sha256, raw_sha256, size, storage_path) "
                "VALUES (%s, 'running', %s, %s, 512, 'configs/sw-nxos-02/running/2026/a2.txt.zst')",
                (dev, _sha("a"), _sha("2")),
            )

        # Second version chained from v1 also blocks identical duplicate, while revert to 'a' from v2 succeeds.
        v2 = db.execute(
            "INSERT INTO gai.config_versions "
            "(device_id, kind, normalised_sha256, raw_sha256, size, storage_path, previous_version_id, changed_lines) "
            "VALUES (%s, 'running', %s, %s, 520, 'configs/sw-nxos-02/running/2026/b.txt.zst', %s, 4) "
            "RETURNING id",
            (dev, _sha("b"), _sha("3"), v1),
        ).fetchone()[0]

        with pytest.raises(errors.UniqueViolation):
            db.execute(
                "INSERT INTO gai.config_versions "
                "(device_id, kind, normalised_sha256, raw_sha256, size, storage_path, previous_version_id, changed_lines) "
                "VALUES (%s, 'running', %s, %s, 520, 'configs/sw-nxos-02/running/2026/b2.txt.zst', %s, 4)",
                (dev, _sha("b"), _sha("4"), v1),
            )

        db.execute(
            "INSERT INTO gai.config_versions "
            "(device_id, kind, normalised_sha256, raw_sha256, size, storage_path, previous_version_id, changed_lines) "
            "VALUES (%s, 'running', %s, %s, 512, 'configs/sw-nxos-02/running/2026/a3.txt.zst', %s, 4)",
            (dev, _sha("a"), _sha("5"), v2),
        )

        # FMC manager versions also enforce UNIQUE NULLS NOT DISTINCT.
        db.execute(
            "INSERT INTO gai.config_versions "
            "(manager_id, kind, normalised_sha256, raw_sha256, size, storage_path, os_version) "
            "VALUES (%s, 'fmc_policy_export', %s, %s, 1024, 'configs/fmc-lab-02/export.json.zst', '7.0.5')",
            (mgr, _sha("c"), _sha("6")),
        )
        with pytest.raises(errors.UniqueViolation):
            db.execute(
                "INSERT INTO gai.config_versions "
                "(manager_id, kind, normalised_sha256, raw_sha256, size, storage_path) "
                "VALUES (%s, 'fmc_policy_export', %s, %s, 1024, 'configs/fmc-lab-02/export2.json.zst')",
                (mgr, _sha("c"), _sha("7")),
            )

        # Rows are immutable against UPDATE and TRUNCATE.
        with pytest.raises(errors.RaiseException, match="immutable"):
            db.execute("UPDATE gai.config_versions SET drift = true WHERE id = %s", (v1,))
        with pytest.raises(errors.RaiseException, match=r"truncate|immutable"):
            db.execute("TRUNCATE gai.config_versions CASCADE")


def test_config_version_protection_and_retention_delete(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        dev = _insert_device(db, "sw-ios-ret-01", platform="ios", role="switch")
        fcr_id = _insert_fcr(db, idx=1)
        base_ts = datetime.datetime(2026, 1, 1, 0, 0, tzinfo=datetime.UTC)

        # Insert 13 versions oldest -> newest (v1..v13). Latest 10 are v4..v13.
        # Link v2 to an FCR; attach a drift resolution to v3; leave v1 unprotected.
        version_ids: list[int] = []
        prev_id: int | None = None
        for i in range(1, 14):
            fcr_arr = [fcr_id] if i == 2 else []
            drift_flag = i == 3
            digest = f"{i:064x}"
            vid = db.execute(
                "INSERT INTO gai.config_versions "
                "(device_id, kind, collected_at, normalised_sha256, raw_sha256, size, "
                "storage_path, previous_version_id, matched_fcr_ids, drift) "
                "VALUES (%s, 'running', %s, %s, %s, 200, %s, %s, %s, %s) RETURNING id",
                (
                    dev,
                    base_ts + datetime.timedelta(days=i),
                    digest,
                    digest,
                    f"configs/sw-ios-ret-01/running/2026/{i}.txt.zst",
                    prev_id,
                    fcr_arr,
                    drift_flag,
                ),
            ).fetchone()[0]
            version_ids.append(int(vid))
            prev_id = int(vid)

        db.execute(
            "INSERT INTO gai.drift_resolutions (config_version_id, resolution, reason, resolved_by) "
            "VALUES (%s, 'expected', 'Scheduled password rotation', 'eng1')",
            (version_ids[2],),
        )

        # Link a finished backup_job_devices row to v1 to confirm retention DELETE sets version_id NULL cleanly.
        job_id = db.execute(
            "INSERT INTO gai.backup_jobs (kind, trigger, actor, requested_device_count) "
            "VALUES ('config', 'timer', 'system', 1) RETURNING id"
        ).fetchone()[0]
        jdev_id = db.execute(
            "INSERT INTO gai.backup_job_devices (job_id, device_id, status, started_at, finished_at, version_id) "
            "VALUES (%s, %s, 'stored', now() - interval '1s', now(), %s) RETURNING id",
            (job_id, dev, version_ids[0]),
        ).fetchone()[0]
        db.execute("UPDATE gai.backup_jobs SET status = 'succeeded', finished_at = now() WHERE id = %s", (job_id,))

        # v1 is unprotected; v2 (FCR), v3 (drift resolution), and v4..v13 (latest 10) are protected.
        assert db.execute("SELECT gai.config_version_protected(%s)", (version_ids[0],)).fetchone() == (False,)
        for protected_id in version_ids[1:]:
            assert db.execute("SELECT gai.config_version_protected(%s)", (protected_id,)).fetchone() == (True,)
            with pytest.raises(errors.RaiseException, match="protected"):
                db.execute("DELETE FROM gai.config_versions WHERE id = %s", (protected_id,))

        # Deleting unprotected v1 succeeds and clears backup_job_devices.version_id via ON DELETE SET NULL.
        db.execute("DELETE FROM gai.config_versions WHERE id = %s", (version_ids[0],))
        assert db.execute("SELECT version_id FROM gai.backup_job_devices WHERE id = %s", (jdev_id,)).fetchone() == (None,)
        # Now v2..v13 remain (12 versions), and v2 is still protected by FCR, v3 by drift resolution.
        assert db.execute("SELECT gai.config_version_protected(%s)", (version_ids[1],)).fetchone() == (True,)
        assert db.execute("SELECT gai.config_version_protected(%s)", (version_ids[2],)).fetchone() == (True,)


def test_show_outputs_and_drift_resolutions_immutability_and_checks(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        dev = _insert_device(db, "sw-onyx-01", platform="onyx", role="switch")
        fcr_id = _insert_fcr(db, idx=2)
        cset_id = db.execute(
            "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
            "VALUES ('l2-l3-state', 'onyx', ARRAY['show vlan', 'show ip arp'], 'eng1') RETURNING id"
        ).fetchone()[0]
        job_id = db.execute(
            "INSERT INTO gai.backup_jobs (kind, trigger, actor, command_set_id, requested_device_count) "
            "VALUES ('show', 'cli', 'eng1', %s, 1) RETURNING id",
            (cset_id,),
        ).fetchone()[0]
        out_id = db.execute(
            "INSERT INTO gai.show_outputs "
            "(job_id, device_id, command_set_id, command_set_version, command, sha256, storage_path, changed) "
            "VALUES (%s, %s, %s, 1, 'show vlan', %s, 'shows/sw-onyx-01/vlan.txt.zst', true) RETURNING id",
            (job_id, dev, cset_id, _sha("d")),
        ).fetchone()[0]

        with pytest.raises(errors.RaiseException, match="immutable"):
            db.execute("UPDATE gai.show_outputs SET changed = false WHERE id = %s", (out_id,))
        with pytest.raises(errors.RaiseException, match="immutable"):
            db.execute("DELETE FROM gai.show_outputs WHERE id = %s", (out_id,))
        with pytest.raises(errors.RaiseException, match="immutable"):
            db.execute("TRUNCATE gai.show_outputs CASCADE")

        v1 = db.execute(
            "INSERT INTO gai.config_versions "
            "(device_id, kind, normalised_sha256, raw_sha256, size, storage_path, drift) "
            "VALUES (%s, 'running', %s, %s, 300, 'configs/sw-onyx-01/v1.txt.zst', true) RETURNING id",
            (dev, _sha("e"), _sha("e")),
        ).fetchone()[0]
        v2 = db.execute(
            "INSERT INTO gai.config_versions "
            "(device_id, kind, normalised_sha256, raw_sha256, size, storage_path, previous_version_id) "
            "VALUES (%s, 'running', %s, %s, 290, 'configs/sw-onyx-01/v2.txt.zst', %s) RETURNING id",
            (dev, _sha("f"), _sha("f"), v1),
        ).fetchone()[0]

        # Drift resolution CHECKs.
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.drift_resolutions (config_version_id, resolution, resolved_by) "
                "VALUES (%s, 'linked_fcr', 'eng1')",
                (v1,),
            )
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.drift_resolutions (config_version_id, resolution, reason, resolved_by) "
                "VALUES (%s, 'expected', '   ', 'eng1')",
                (v1,),
            )
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.drift_resolutions (config_version_id, resolution, reverted_by_version_id, resolved_by) "
                "VALUES (%s, 'reverted', %s, 'eng1')",
                (v1, v1),
            )

        res_id = db.execute(
            "INSERT INTO gai.drift_resolutions (config_version_id, resolution, fcr_id, resolved_by) "
            "VALUES (%s, 'linked_fcr', %s, 'eng1') RETURNING id",
            (v1, fcr_id),
        ).fetchone()[0]
        db.execute(
            "INSERT INTO gai.drift_resolutions "
            "(config_version_id, resolution, reverted_by_version_id, resolved_by) "
            "VALUES (%s, 'reverted', %s, 'eng1')",
            (v1, v2),
        )

        # Append-only enforcement on drift_resolutions.
        with pytest.raises(errors.RaiseException, match="append-only"):
            db.execute("UPDATE gai.drift_resolutions SET reason = 'tamper' WHERE id = %s", (res_id,))
        with pytest.raises(errors.RaiseException, match="append-only"):
            db.execute("DELETE FROM gai.drift_resolutions WHERE id = %s", (res_id,))
        with pytest.raises(errors.RaiseException, match="append-only"):
            db.execute("TRUNCATE gai.drift_resolutions CASCADE")


def test_backup_jobs_and_job_devices_forward_only_lifecycle(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        dev = _insert_device(db, "rtr-ios-01", platform="ios", role="router")
        cset_id = db.execute(
            "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
            "VALUES ('baseline', 'ios', ARRAY['show version'], 'eng1') RETURNING id"
        ).fetchone()[0]

        # Trigger must be timer/portal/cli (never 'schedule').
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.backup_jobs (kind, trigger, actor, requested_device_count) "
                "VALUES ('config', 'schedule', 'system', 1)"
            )
        # 'show' job requires command_set_id; 'config' job forbids command_set_id.
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.backup_jobs (kind, trigger, actor, requested_device_count) "
                "VALUES ('show', 'portal', 'eng1', 1)"
            )
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO gai.backup_jobs (kind, trigger, actor, command_set_id, requested_device_count) "
                "VALUES ('config', 'portal', 'eng1', %s, 1)",
                (cset_id,),
            )

        job_id = db.execute(
            "INSERT INTO gai.backup_jobs (kind, trigger, actor, requested_device_count) "
            "VALUES ('config', 'portal', 'eng1', 1) RETURNING id"
        ).fetchone()[0]
        jdev_id = db.execute(
            "INSERT INTO gai.backup_job_devices (job_id, device_id) VALUES (%s, %s) RETURNING id",
            (job_id, dev),
        ).fetchone()[0]

        # Provenance fields on job cannot change while running.
        with pytest.raises(errors.RaiseException, match="provenance"):
            db.execute("UPDATE gai.backup_jobs SET actor = 'other' WHERE id = %s", (job_id,))

        # Device moves queued -> running -> stored; cannot move backwards running -> queued.
        db.execute(
            "UPDATE gai.backup_job_devices SET status = 'running', started_at = now() WHERE id = %s",
            (jdev_id,),
        )
        with pytest.raises(errors.RaiseException, match=r"backwards|cannot move"):
            db.execute(
                "UPDATE gai.backup_job_devices SET status = 'queued', started_at = NULL WHERE id = %s",
                (jdev_id,),
            )
        db.execute(
            "UPDATE gai.backup_job_devices SET status = 'unchanged', finished_at = now() WHERE id = %s",
            (jdev_id,),
        )
        with pytest.raises(errors.RaiseException, match=r"finished|terminal"):
            db.execute(
                "UPDATE gai.backup_job_devices SET status = 'failed' WHERE id = %s",
                (jdev_id,),
            )
        with pytest.raises(errors.RaiseException, match="deleted"):
            db.execute("DELETE FROM gai.backup_job_devices WHERE id = %s", (jdev_id,))

        # Finish job; further updates or deletes or child inserts fail.
        db.execute("UPDATE gai.backup_jobs SET status = 'succeeded', finished_at = now() WHERE id = %s", (job_id,))
        with pytest.raises(errors.RaiseException, match="finished"):
            db.execute("UPDATE gai.backup_jobs SET status = 'running', finished_at = NULL WHERE id = %s", (job_id,))
        with pytest.raises(errors.RaiseException, match="deleted"):
            db.execute("DELETE FROM gai.backup_jobs WHERE id = %s", (job_id,))

        dev2 = _insert_device(db, "rtr-ios-02", platform="ios", role="router")
        with pytest.raises(errors.RaiseException, match="finished"):
            db.execute(
                "INSERT INTO gai.backup_job_devices (job_id, device_id) VALUES (%s, %s)",
                (job_id, dev2),
            )


def test_api_read_only_and_worker_grants(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        dev = _insert_device(db, "sw-grant-01", platform="nxos", role="switch")
        cset_id = db.execute(
            "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
            "VALUES ('baseline', 'nxos', ARRAY['show version'], 'eng1') RETURNING id"
        ).fetchone()[0]
        sched_id = db.execute(
            "INSERT INTO gai.backup_schedules (name, kind, rrule, tz, created_by) "
            "VALUES ('nightly-config', 'config', 'FREQ=DAILY;BYHOUR=1;BYMINUTE=0', 'UTC', 'eng1') RETURNING id"
        ).fetchone()[0]

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW), autocommit=True) as wconn:
            job_id = wconn.execute(
                "INSERT INTO gai.backup_jobs (kind, trigger, actor, schedule_id, requested_device_count) "
                "VALUES ('config', 'timer', 'scheduler', %s, 1) RETURNING id",
                (sched_id,),
            ).fetchone()[0]
            jdev_id = wconn.execute(
                "INSERT INTO gai.backup_job_devices (job_id, device_id, status, started_at) "
                "VALUES (%s, %s, 'running', now()) RETURNING id",
                (job_id, dev),
            ).fetchone()[0]
            v1 = wconn.execute(
                "INSERT INTO gai.config_versions "
                "(device_id, kind, normalised_sha256, raw_sha256, size, storage_path) "
                "VALUES (%s, 'running', %s, %s, 128, 'configs/sw-grant-01/v1.txt.zst') RETURNING id",
                (dev, _sha("1"), _sha("1")),
            ).fetchone()[0]
            wconn.execute(
                "UPDATE gai.backup_job_devices SET status = 'stored', finished_at = now(), version_id = %s "
                "WHERE id = %s",
                (v1, jdev_id),
            )
            wconn.execute(
                "UPDATE gai.backup_jobs SET status = 'succeeded', finished_at = now() WHERE id = %s",
                (job_id,),
            )

            # Worker cannot delete protected config_version (trigger) or mutate read-only tables.
            with pytest.raises(errors.RaiseException, match="protected"):
                wconn.execute("DELETE FROM gai.config_versions WHERE id = %s", (v1,))
            with pytest.raises(errors.InsufficientPrivilege):
                wconn.execute(
                    "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
                    "VALUES ('evil', 'nxos', ARRAY['show version'], 'worker')"
                )
            with pytest.raises(errors.InsufficientPrivilege):
                wconn.execute("DELETE FROM gai.backup_jobs WHERE id = %s", (job_id,))
            with pytest.raises(errors.InsufficientPrivilege):
                wconn.execute("UPDATE gai.retention_policy SET min_latest_versions = 0 WHERE name = 'default'")

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW), autocommit=True) as aconn:
            for tbl in NEW_TABLES:
                cnt = aconn.execute(
                    sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier("gai", tbl))
                ).fetchone()
                assert cnt is not None and cnt[0] >= 0
            assert aconn.execute("SELECT gai.show_command_allowed('nxos', 'show version')").fetchone() == (True,)
            assert aconn.execute("SELECT gai.config_version_protected(%s)", (v1,)).fetchone() == (True,)

            # API role cannot INSERT, UPDATE, or DELETE any of the 8 new tables.
            api_refused = [
                ("INSERT INTO gai.backup_jobs (kind, trigger, actor, requested_device_count) "
                 "VALUES ('config', 'portal', 'api', 1)", None),
                ("UPDATE gai.backup_jobs SET status = 'cancelled' WHERE id = %s", (job_id,)),
                ("DELETE FROM gai.backup_jobs WHERE id = %s", (job_id,)),
                ("INSERT INTO gai.backup_job_devices (job_id, device_id) VALUES (%s, %s)", (job_id, dev)),
                ("INSERT INTO gai.config_versions "
                 "(device_id, kind, normalised_sha256, raw_sha256, size, storage_path) "
                 "VALUES (%s, 'running', %s, %s, 1, 'x')", (dev, _sha("9"), _sha("9"))),
                ("DELETE FROM gai.config_versions WHERE id = %s", (v1,)),
                ("INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
                 "VALUES ('x', 'ios', ARRAY['show version'], 'api')", None),
                ("INSERT INTO gai.show_outputs "
                 "(job_id, device_id, command_set_id, command_set_version, command, sha256, storage_path) "
                 "VALUES (%s, %s, %s, 1, 'show version', %s, 'x')", (job_id, dev, cset_id, _sha("8"))),
                ("INSERT INTO gai.backup_schedules (name, kind, rrule, tz, created_by) "
                 "VALUES ('x', 'config', 'FREQ=DAILY', 'UTC', 'api')", None),
                ("UPDATE gai.retention_policy SET keep_every_days = 1 WHERE name = 'default'", None),
                ("INSERT INTO gai.drift_resolutions (config_version_id, resolution, reason, resolved_by) "
                 "VALUES (%s, 'expected', 'api bypass', 'api')", (v1,)),
            ]
            for stmt, params in api_refused:
                with pytest.raises(errors.InsufficientPrivilege):
                    aconn.execute(stmt, params)


def test_bounded_indexes_no_seq_scan(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        dev = _insert_device(db, "sw-idx-01", platform="iosxe", role="switch")
        cset_id = db.execute(
            "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
            "VALUES ('l2-l3-state', 'iosxe', ARRAY['show vlan brief'], 'eng1') RETURNING id"
        ).fetchone()[0]
        job_id = db.execute(
            "INSERT INTO gai.backup_jobs (kind, trigger, actor, command_set_id, requested_device_count) "
            "VALUES ('show', 'cli', 'eng1', %s, 1) RETURNING id",
            (cset_id,),
        ).fetchone()[0]
        db.execute(
            "INSERT INTO gai.backup_job_devices (job_id, device_id, status, started_at, finished_at) "
            "VALUES (%s, %s, 'stored', now() - interval '1s', now())",
            (job_id, dev),
        )
        db.execute(
            "INSERT INTO gai.config_versions "
            "(device_id, kind, normalised_sha256, raw_sha256, size, storage_path, drift) "
            "VALUES (%s, 'running', %s, %s, 100, 'configs/sw-idx-01/v1.txt.zst', true)",
            (dev, _sha("a"), _sha("a")),
        )
        db.execute(
            "INSERT INTO gai.show_outputs "
            "(job_id, device_id, command_set_id, command_set_version, command, sha256, storage_path) "
            "VALUES (%s, %s, %s, 1, 'show vlan brief', %s, 'shows/sw-idx-01/vlan.txt.zst')",
            (job_id, dev, cset_id, _sha("b")),
        )

        queries: list[tuple[str, tuple[Any, ...], str]] = [
            (
                "EXPLAIN SELECT id, normalised_sha256 FROM gai.config_versions "
                "WHERE device_id = %s AND kind = 'running' ORDER BY collected_at DESC, id DESC LIMIT 1",
                (dev,),
                "config_versions",
            ),
            (
                "EXPLAIN SELECT id, collected_at FROM gai.config_versions "
                "WHERE device_id = %s ORDER BY collected_at DESC, id DESC LIMIT 50",
                (dev,),
                "config_versions",
            ),
            (
                "EXPLAIN SELECT id, device_id, status FROM gai.backup_job_devices "
                "WHERE job_id = %s ORDER BY id ASC LIMIT 500",
                (job_id,),
                "backup_job_devices",
            ),
            (
                "EXPLAIN SELECT id, sha256 FROM gai.show_outputs "
                "WHERE device_id = %s AND command_set_id = %s AND command = 'show vlan brief' "
                "ORDER BY collected_at DESC, id DESC LIMIT 1",
                (dev, cset_id),
                "show_outputs",
            ),
            (
                "EXPLAIN SELECT cv.id, cv.collected_at FROM gai.config_versions cv "
                "WHERE cv.device_id = %s AND cv.drift = true "
                "AND NOT EXISTS (SELECT 1 FROM gai.drift_resolutions dr WHERE dr.config_version_id = cv.id) "
                "ORDER BY cv.collected_at DESC, cv.id DESC LIMIT 50",
                (dev,),
                "config_versions",
            ),
        ]

        with psycopg.connect(_role_url("gai_api", _GAI_API_TEST_PW)) as aconn:
            with aconn.transaction():
                aconn.execute("SET LOCAL enable_seqscan = off")
                for sql_stmt, params, target_table in queries:
                    plan = "\n".join(r[0] for r in aconn.execute(sql_stmt, params))
                    assert f"Seq Scan on {target_table}" not in plan, f"Unexpected Seq Scan:\n{plan}"
                    assert "Seq Scan on drift_resolutions" not in plan, f"Unexpected Seq Scan:\n{plan}"
