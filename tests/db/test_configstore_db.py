"""Database tests for WP-20 T8 migration 0015 (worker configstore helpers, show_outputs retention, EXPLAIN)."""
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

NEW_FUNCTIONS = (
    "worker_device_id",
    "worker_manager_id",
    "worker_resolve_target",
    "worker_list_backup_targets",
    "worker_record_config_version",
    "worker_fcr_changes_for_device",
    "worker_fcr_metadata",
    "worker_resolve_drift",
    "worker_unresolved_drift_counts",
    "worker_delete_show_outputs",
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
            "DELETE FROM gai.artifacts; "
            "DELETE FROM gai.run_step_lines; "
            "DELETE FROM gai.run_steps; "
            "DELETE FROM gai.runs; "
            "DELETE FROM gai.plan_changes; "
            "DELETE FROM gai.plans; "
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
    site: str = "dc1",
) -> int:
    row = db.execute(
        "INSERT INTO gai.devices (name, platform, role, mgmt_host, site) "
        "VALUES (%s, %s, %s, '192.0.2.10', %s) RETURNING id",
        (name, platform, role, site),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _insert_manager(
    db: psycopg.Connection[tuple[Any, ...]],
    name: str = "fmc-dc1",
    site: str = "dc1",
) -> int:
    row = db.execute(
        "INSERT INTO gai.managers (name, host, sw_version, site) "
        "VALUES (%s, '192.0.2.20', '7.0.5', %s) RETURNING id",
        (name, site),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _insert_fcr(db: psycopg.Connection[tuple[Any, ...]], idx: int = 1) -> int:
    row = db.execute(
        "INSERT INTO gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, "
        "fcr_number, summary, requester, status, business_reason, rule_owner) "
        "VALUES ('word_upload', %s, 'Approved', %s, %s, %s, 'Switch change', 'NetOps', "
        "'approved', 'Lab test', 'Platform Owner') RETURNING id",
        (f"SD-300{idx}", f"GCR-300{idx}", f"GNOC-CR-300{idx}", f"FCR-300{idx}"),
    ).fetchone()
    assert row is not None
    return int(row[0])


def test_migration_0015_up_down_up(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        _alembic("downgrade", "0014")
        try:
            cnt = db.execute(
                "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname = 'gai' AND p.proname = ANY(%s)",
                (list(NEW_FUNCTIONS),),
            ).fetchone()
            assert cnt == (0,)
        finally:
            _alembic("upgrade", "head")

        cnt_after = db.execute(
            "SELECT count(DISTINCT p.proname) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'gai' AND p.proname = ANY(%s)",
            (list(NEW_FUNCTIONS),),
        ).fetchone()
        assert cnt_after == (len(NEW_FUNCTIONS),)


def test_worker_device_and_version_record_helpers(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        dev_id = _insert_device(db, "sw-t8-01", platform="iosxe", role="switch", site="dc1")
        mgr_id = _insert_manager(db, "fmc-t8-01", site="dc1")

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW), autocommit=True) as wconn:
            # gai_worker has no direct SELECT on gai.devices/gai.managers, uses SECURITY DEFINER helpers.
            with pytest.raises(errors.InsufficientPrivilege):
                wconn.execute("SELECT id FROM gai.devices")

            assert wconn.execute("SELECT gai.worker_device_id('sw-t8-01')").fetchone() == (dev_id,)
            assert wconn.execute("SELECT gai.worker_device_id('SW-T8-01')").fetchone() == (dev_id,)
            assert wconn.execute("SELECT gai.worker_device_id('missing-dev')").fetchone() == (None,)
            assert wconn.execute("SELECT gai.worker_manager_id('fmc-t8-01')").fetchone() == (mgr_id,)

            tgt = wconn.execute(
                "SELECT target_type, target_id, name, platform, site FROM gai.worker_resolve_target('sw-t8-01')"
            ).fetchone()
            assert tgt == ("device", dev_id, "sw-t8-01", "iosxe", "dc1")

            targets = wconn.execute(
                "SELECT target_type, name FROM gai.worker_list_backup_targets('dc1') ORDER BY name"
            ).fetchall()
            assert targets == [("manager", "fmc-t8-01"), ("device", "sw-t8-01")]

            # Record first version -> inserted=true, then identical sha -> inserted=false.
            r1 = wconn.execute(
                "SELECT version_id, inserted, previous_version_id, target_type, target_id "
                "FROM gai.worker_record_config_version("
                "'sw-t8-01', 'running', %s, %s, 100, 'sw-t8-01/running/2026/a.txt.gz', '17.9.4')",
                (_sha("a"), _sha("1")),
            ).fetchone()
            assert r1 is not None and r1[1] is True and r1[2] is None and r1[3] == "device" and r1[4] == dev_id

            r2 = wconn.execute(
                "SELECT version_id, inserted, previous_version_id "
                "FROM gai.worker_record_config_version("
                "'sw-t8-01', 'running', %s, %s, 100, 'sw-t8-01/running/2026/a.txt.gz', '17.9.4')",
                (_sha("a"), _sha("2")),
            ).fetchone()
            assert r2 == (r1[0], False, None)

            # Record FMC policy export -> manager_id populated.
            r_fmc = wconn.execute(
                "SELECT version_id, inserted, target_type, target_id "
                "FROM gai.worker_record_config_version("
                "'fmc-t8-01', 'fmc_policy_export', %s, %s, 200, 'fmc-t8-01/fmc_policy_export/2026/c.txt.gz', '7.0.5')",
                (_sha("c"), _sha("3")),
            ).fetchone()
            assert r_fmc is not None and r_fmc[1] is True and r_fmc[2] == "manager" and r_fmc[3] == mgr_id


def test_worker_drift_resolution_and_expected_reason_check(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        _insert_device(db, "sw-drift-db-01", platform="nxos", role="switch")
        fcr_id = _insert_fcr(db, idx=1)

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW), autocommit=True) as wconn:
            v1 = wconn.execute(
                "SELECT version_id FROM gai.worker_record_config_version("
                "'sw-drift-db-01', 'running', %s, %s, 100, 'sw-drift-db-01/running/2026/a.txt.gz', '10.2', "
                "now() - interval '2 days', 0, '{}'::bigint[], false)",
                (_sha("a"), _sha("a")),
            ).fetchone()[0]
            v2 = wconn.execute(
                "SELECT version_id FROM gai.worker_record_config_version("
                "'sw-drift-db-01', 'running', %s, %s, 120, 'sw-drift-db-01/running/2026/b.txt.gz', '10.2', "
                "now() - interval '1 day', 2, '{}'::bigint[], true)",
                (_sha("b"), _sha("b")),
            ).fetchone()[0]
            assert v1 != v2

            assert wconn.execute(
                "SELECT device, unresolved_count FROM gai.worker_unresolved_drift_counts()"
            ).fetchall() == [("sw-drift-db-01", 1)]

            # Refused without reason for 'expected'.
            with pytest.raises(errors.RaiseException, match="reason"):
                wconn.execute(
                    "SELECT gai.worker_resolve_drift(%s, 'expected', NULL, NULL, '   ', 'eng1')",
                    (v2,),
                )
            with pytest.raises(errors.RaiseException, match="reason"):
                wconn.execute(
                    "SELECT gai.worker_resolve_drift(%s, 'expected', NULL, NULL, NULL, 'eng1')",
                    (v2,),
                )

            res_id = wconn.execute(
                "SELECT gai.worker_resolve_drift(%s, 'linked_fcr', %s, NULL, 'Matched ticket', 'eng1')",
                (v2, fcr_id),
            ).fetchone()[0]
            assert res_id > 0

            # Once resolved, unresolved count drops to 0.
            assert wconn.execute("SELECT device, unresolved_count FROM gai.worker_unresolved_drift_counts()").fetchall() == [
                ("sw-drift-db-01", 0)
            ]


def test_show_outputs_retention_preserves_latest_and_blocks_direct_delete(
    db: psycopg.Connection[tuple[Any, ...]],
) -> None:
    with _clean_rows(db):
        dev_id = _insert_device(db, "sw-show-ret-01", platform="ios", role="switch")
        cset_id = db.execute(
            "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
            "VALUES ('baseline', 'ios', ARRAY['show version', 'show vlan brief'], 'eng1') RETURNING id"
        ).fetchone()[0]
        job_id = db.execute(
            "INSERT INTO gai.backup_jobs (kind, trigger, actor, command_set_id, requested_device_count) "
            "VALUES ('show', 'cli', 'eng1', %s, 1) RETURNING id",
            (cset_id,),
        ).fetchone()[0]

        now = datetime.datetime(2026, 12, 1, 0, 0, tzinfo=datetime.UTC)
        # Insert 3 old 'show version' outputs (all >90 days old) chained via previous_id,
        # and 1 old 'show vlan brief' (the ONLY/latest one for that command).
        old1 = db.execute(
            "INSERT INTO gai.show_outputs (job_id, device_id, command_set_id, command_set_version, "
            "command, collected_at, sha256, storage_path, changed) "
            "VALUES (%s, %s, %s, 1, 'show version', %s, %s, 'sw-show-ret-01/show/2025/1.txt.gz', false) RETURNING id",
            (job_id, dev_id, cset_id, now - datetime.timedelta(days=200), _sha("1")),
        ).fetchone()[0]
        old2 = db.execute(
            "INSERT INTO gai.show_outputs (job_id, device_id, command_set_id, command_set_version, "
            "command, collected_at, sha256, storage_path, previous_id, changed) "
            "VALUES (%s, %s, %s, 1, 'show version', %s, %s, 'sw-show-ret-01/show/2026/2.txt.gz', %s, true) RETURNING id",
            (job_id, dev_id, cset_id, now - datetime.timedelta(days=120), _sha("2"), old1),
        ).fetchone()[0]
        latest_old = db.execute(
            "INSERT INTO gai.show_outputs (job_id, device_id, command_set_id, command_set_version, "
            "command, collected_at, sha256, storage_path, previous_id, changed) "
            "VALUES (%s, %s, %s, 1, 'show version', %s, %s, 'sw-show-ret-01/show/2026/3.txt.gz', %s, true) RETURNING id",
            (job_id, dev_id, cset_id, now - datetime.timedelta(days=100), _sha("3"), old2),
        ).fetchone()[0]
        only_vlan = db.execute(
            "INSERT INTO gai.show_outputs (job_id, device_id, command_set_id, command_set_version, "
            "command, collected_at, sha256, storage_path, changed) "
            "VALUES (%s, %s, %s, 1, 'show vlan brief', %s, %s, 'sw-show-ret-01/show/2025/4.txt.gz', false) RETURNING id",
            (job_id, dev_id, cset_id, now - datetime.timedelta(days=200), _sha("4")),
        ).fetchone()[0]

        # Direct DELETE remains refused even for owner, and gai_worker has no DELETE privilege.
        with pytest.raises(errors.RaiseException, match="immutable"):
            db.execute("DELETE FROM gai.show_outputs WHERE id = %s", (old1,))

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW), autocommit=True) as wconn:
            with pytest.raises(errors.InsufficientPrivilege):
                wconn.execute("DELETE FROM gai.show_outputs WHERE id = %s", (old1,))

            # Passing all 4 IDs still keeps latest_old and only_vlan (latest per device+command).
            deleted = wconn.execute(
                "SELECT deleted_id, storage_path FROM gai.worker_delete_show_outputs(%s, %s) ORDER BY deleted_id",
                ([old1, old2, latest_old, only_vlan], now),
            ).fetchall()
            assert deleted == [
                (old1, "sw-show-ret-01/show/2025/1.txt.gz"),
                (old2, "sw-show-ret-01/show/2026/2.txt.gz"),
            ]

            remaining = wconn.execute(
                "SELECT id, previous_id FROM gai.show_outputs WHERE device_id = %s ORDER BY id",
                (dev_id,),
            ).fetchall()
            assert remaining == [(latest_old, None), (only_vlan, None)]


def test_explain_no_seq_scan_for_configstore_queries(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    with _clean_rows(db):
        dev_id = _insert_device(db, "sw-exp-01", platform="ios", role="switch")
        mgr_id = _insert_manager(db, "fmc-exp-01")
        fcr_id = _insert_fcr(db, idx=2)
        cset_id = db.execute(
            "INSERT INTO gai.show_command_sets (name, platform, commands, created_by) "
            "VALUES ('baseline', 'ios', ARRAY['show version'], 'eng1') RETURNING id"
        ).fetchone()[0]
        job_id = db.execute(
            "INSERT INTO gai.backup_jobs (kind, trigger, actor, command_set_id, requested_device_count) "
            "VALUES ('show', 'cli', 'eng1', %s, 1) RETURNING id",
            (cset_id,),
        ).fetchone()[0]
        db.execute(
            "INSERT INTO gai.backup_job_devices (job_id, manager_id, status, started_at, finished_at) "
            "VALUES (%s, %s, 'stored', now() - interval '1s', now())",
            (job_id, mgr_id),
        )
        db.execute(
            "INSERT INTO gai.config_versions (device_id, kind, normalised_sha256, raw_sha256, size, storage_path, drift) "
            "VALUES (%s, 'running', %s, %s, 100, 'sw-exp-01/running/2026/a.txt.gz', true)",
            (dev_id, _sha("a"), _sha("a")),
        )
        db.execute(
            "INSERT INTO gai.show_outputs (job_id, device_id, command_set_id, command_set_version, command, sha256, storage_path) "
            "VALUES (%s, %s, %s, 1, 'show version', %s, 'sw-exp-01/show/2026/b.txt.gz')",
            (job_id, dev_id, cset_id, _sha("b")),
        )
        run_id = db.execute(
            "INSERT INTO gai.runs (kind, fcr_id, device_id, trigger, actor) "
            "VALUES ('fcr_device', %s, %s, 'cli', 'eng1') RETURNING id",
            (fcr_id, dev_id),
        ).fetchone()[0]
        db.execute(
            "INSERT INTO gai.artifacts (run_id, kind, path, sha256, size) "
            "VALUES (%s, 'config', '/tmp/cfg.txt', %s, 10)",
            (run_id, _sha("c")),
        )

        queries: list[tuple[str, tuple[Any, ...], tuple[str, ...]]] = [
            (
                "EXPLAIN SELECT id, collected_at, storage_path FROM gai.config_versions "
                "WHERE device_id = %s AND kind = 'running' AND collected_at <= now() "
                "ORDER BY collected_at DESC, id DESC LIMIT 1",
                (dev_id,),
                ("config_versions",),
            ),
            (
                "EXPLAIN SELECT id, collected_at, storage_path FROM gai.config_versions "
                "WHERE device_id = %s AND collected_at >= now() - interval '7 days' AND collected_at <= now() "
                "ORDER BY collected_at DESC, id DESC",
                (dev_id,),
                ("config_versions",),
            ),
            (
                "EXPLAIN SELECT id, collected_at, storage_path FROM gai.show_outputs "
                "WHERE collected_at < now() - interval '90 days' ORDER BY collected_at ASC, id ASC",
                (),
                ("show_outputs",),
            ),
            (
                "EXPLAIN SELECT id, finished_at FROM gai.backup_job_devices "
                "WHERE manager_id = %s AND finished_at >= now() - interval '7 days' AND finished_at <= now()",
                (mgr_id,),
                ("backup_job_devices",),
            ),
            (
                "EXPLAIN SELECT cv.id, cv.device_id, cv.manager_id FROM gai.config_versions cv "
                "WHERE cv.drift = true AND NOT EXISTS ("
                "SELECT 1 FROM gai.drift_resolutions dr WHERE dr.config_version_id = cv.id)",
                (),
                ("config_versions", "drift_resolutions"),
            ),
            (
                "EXPLAIN SELECT r.id, a.path FROM gai.runs r JOIN gai.artifacts a ON a.run_id = r.id "
                "WHERE r.device_id = %s AND r.fcr_id IS NOT NULL AND r.started_at >= now() - interval '1 day'",
                (dev_id,),
                ("runs", "artifacts"),
            ),
            # QA WP-20 T8 F1: retention's "still referenced?" checks.
            (
                "EXPLAIN SELECT EXISTS (SELECT 1 FROM gai.config_versions WHERE storage_path = %s)",
                ("sw/running/2026/x.txt.gz",),
                ("config_versions",),
            ),
            (
                "EXPLAIN SELECT EXISTS (SELECT 1 FROM gai.show_outputs WHERE storage_path = %s)",
                ("sw/show/2026/x.txt.gz",),
                ("show_outputs",),
            ),
        ]

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            with wconn.transaction():
                wconn.execute("SET LOCAL enable_seqscan = off")
                for stmt, params, tables in queries:
                    plan = "\n".join(r[0] for r in wconn.execute(stmt, params))
                    for tbl in tables:
                        assert f"Seq Scan on {tbl}" not in plan, f"Unexpected Seq Scan on {tbl}:\n{plan}"


def test_end_to_end_configstore_drift_retention_diff_and_evidence_report_as_worker(
    db: psycopg.Connection[tuple[Any, ...]],
    tmp_path: pathlib.Path,
) -> None:
    """Exercise full gai.configstore workflow as gai_worker against real PostgreSQL."""
    from gai.configstore.diff import diff_device_versions
    from gai.configstore.drift import resolve_drift
    from gai.configstore.report import build_evidence_report, render_evidence_csv, render_evidence_html
    from gai.configstore.retention import apply_retention
    from gai.configstore.store import read_gzip_text, store_config_artifact, store_fmc_policy_export
    from gai.drivers.base import ConfigArtifact

    configs_root = tmp_path / "configs"
    metrics_file = tmp_path / "metrics" / "config_drift.prom"
    artifacts_root = tmp_path / "artifacts"
    artifacts_root.mkdir()

    with _clean_rows(db):
        dev_id = _insert_device(db, "sw-e2e-01", platform="iosxe", role="switch", site="dc1")
        _insert_manager(db, "fmc-e2e-01", site="dc1")
        fcr_id = _insert_fcr(db, idx=5)

        t0 = datetime.datetime(2026, 1, 1, 1, 0, tzinfo=datetime.UTC)
        t1 = datetime.datetime(2026, 1, 2, 1, 0, tzinfo=datetime.UTC)
        t2 = datetime.datetime(2026, 1, 3, 1, 0, tzinfo=datetime.UTC)
        t3 = datetime.datetime(2026, 1, 4, 1, 0, tzinfo=datetime.UTC)

        # Create FCR config + rollback artifacts executed between t1 and t2
        art_file = artifacts_root / "fcr5_config.txt"
        art_file.write_text(
            "vlan 120\n name APP_NET\ninterface GigabitEthernet1/0/1\n switchport access vlan 120\n",
            encoding="utf-8",
        )
        rb_file = artifacts_root / "fcr5_rollback.txt"
        rb_file.write_text(
            "interface GigabitEthernet1/0/1\n switchport access vlan 100\n",
            encoding="utf-8",
        )
        run_id = db.execute(
            "INSERT INTO gai.runs (kind, fcr_id, device_id, started_at, status, trigger, actor) "
            "VALUES ('fcr_device', %s, %s, %s, 'running', 'cli', 'eng1') RETURNING id",
            (fcr_id, dev_id, t1 + datetime.timedelta(hours=2)),
        ).fetchone()[0]
        db.execute(
            "INSERT INTO gai.artifacts (run_id, kind, path, sha256, size, created_at) "
            "VALUES (%s, 'config', %s, %s, 64, %s), (%s, 'rollback', %s, %s, 48, %s)",
            (
                run_id,
                str(art_file),
                _sha("9"),
                t1 + datetime.timedelta(hours=3),
                run_id,
                str(rb_file),
                _sha("8"),
                t1 + datetime.timedelta(hours=3),
            ),
        )
        db.execute(
            "UPDATE gai.runs SET status = 'ok', finished_at = %s WHERE id = %s",
            (t1 + datetime.timedelta(hours=3), run_id),
        )

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            # 1. Baseline running + startup (matching)
            cfg_v1 = "hostname sw-e2e-01\ninterface GigabitEthernet1/0/1\n switchport access vlan 100\n"
            r1 = store_config_artifact(
                wconn,
                device_name="sw-e2e-01",
                platform="iosxe",
                artifact=ConfigArtifact(
                    kind="running",
                    content=f"! Last configuration change at 01:00:00 UTC Jan 1 2026\n{cfg_v1}",
                    os_version="17.9.4",
                    collected_at=t0,
                ),
                configs_root=configs_root,
                metrics_file=metrics_file,
            )
            assert r1.status == "stored" and r1.drift is False

            # Startup stored matching v1 initially, then stays at v1 so running later diverges -> mismatch!
            store_config_artifact(
                wconn,
                device_name="sw-e2e-01",
                platform="iosxe",
                artifact=ConfigArtifact(
                    kind="startup",
                    content=cfg_v1,
                    os_version="17.9.4",
                    collected_at=t0,
                ),
                configs_root=configs_root,
                metrics_file=metrics_file,
            )

            # 2. Timestamp-only change at t1 -> unchanged
            r1_dup = store_config_artifact(
                wconn,
                device_name="sw-e2e-01",
                platform="iosxe",
                artifact=ConfigArtifact(
                    kind="running",
                    content=f"! Last configuration change at 01:00:00 UTC Jan 2 2026\n{cfg_v1}",
                    os_version="17.9.4",
                    collected_at=t1,
                ),
                configs_root=configs_root,
                metrics_file=metrics_file,
            )
            assert r1_dup.status == "unchanged"

            # 3. FCR-matched change at t2 -> drift=False, matched_fcr_ids=[fcr_id]
            cfg_v2 = "hostname sw-e2e-01\ninterface GigabitEthernet1/0/1\n switchport access vlan 120\n"
            r2 = store_config_artifact(
                wconn,
                device_name="sw-e2e-01",
                platform="iosxe",
                artifact=ConfigArtifact(
                    kind="running",
                    content=cfg_v2,
                    os_version="17.9.4",
                    collected_at=t2,
                ),
                configs_root=configs_root,
                metrics_file=metrics_file,
                artifacts_root=artifacts_root,
            )
            assert r2.status == "stored"
            assert r2.drift is False
            assert r2.matched_fcr_ids == [fcr_id]

            # 4. Unmatched change at t3 -> drift=True, metric written, audit written
            cfg_v3 = (
                "hostname sw-e2e-01\n"
                "username rogue secret labtestword\n"
                "interface GigabitEthernet1/0/1\n"
                " switchport access vlan 120\n"
            )
            r3 = store_config_artifact(
                wconn,
                device_name="sw-e2e-01",
                platform="iosxe",
                artifact=ConfigArtifact(
                    kind="running",
                    content=cfg_v3,
                    os_version="17.9.4",
                    collected_at=t3,
                ),
                configs_root=configs_root,
                metrics_file=metrics_file,
                artifacts_root=artifacts_root,
            )
            assert r3.status == "stored"
            assert r3.drift is True
            assert "labtestword" not in read_gzip_text(configs_root / r3.storage_path)
            assert 'gai_config_drift_unresolved{device="sw-e2e-01"} 1' in metrics_file.read_text(encoding="utf-8")

            # Diff v1 -> v3
            diff_res = diff_device_versions(
                wconn,
                device_name="sw-e2e-01",
                from_selector="2026-01-01",
                to_selector=str(r3.version_id),
                configs_root=configs_root,
            )
            assert diff_res.changed_lines > 0
            assert "username rogue secret" in diff_res.unified

            # Evidence report before resolution shows unresolved drift + startup mismatch
            rep1 = build_evidence_report(
                wconn,
                from_at=t0,
                to_at=t3,
                site="dc1",
                devices=["sw-e2e-01"],
            )
            assert len(rep1.devices) == 1
            dev_rep = rep1.devices[0]
            assert dev_rep.startup_running_status == "mismatch"
            assert dev_rep.changed_versions[-1].status == "unresolved"
            assert "FCR-3005" in render_evidence_csv(rep1)
            assert "unresolved" in render_evidence_html(rep1).lower()

            # Resolve drift and confirm metric resets to 0
            resolve_drift(
                wconn,
                version_id=r3.version_id,
                resolution="expected",
                reason="Verified lab change",
                resolved_by="eng1",
                metrics_file=metrics_file,
            )
            assert 'gai_config_drift_unresolved{device="sw-e2e-01"} 0' in metrics_file.read_text(encoding="utf-8")

            # FMC export storage
            fmc_res = store_fmc_policy_export(
                wconn,
                manager_name="fmc-e2e-01",
                export_json='{"domain_uuid":"00000000-0000-0000-0000-000000000001","server_version":{"serverVersion":"7.0.5"}}',
                collected_at=t3,
                configs_root=configs_root,
            )
            assert fmc_res.status == "stored" and fmc_res.kind == "fmc_policy_export"

            # Retention dry-run & execute (>0 evaluated, latest 10 protected so 0 deleted)
            ret_dry = apply_retention(wconn, configs_root=configs_root, dry_run=True)
            assert ret_dry.dry_run is True and ret_dry.config_versions_evaluated >= 4
            ret_exec = apply_retention(wconn, configs_root=configs_root, dry_run=False)
            assert ret_exec.dry_run is False and ret_exec.config_versions_deleted == 0


def test_missing_previous_file_is_not_read_as_empty_config(
    db: psycopg.Connection[tuple[Any, ...]],
    tmp_path: pathlib.Path,
) -> None:
    """QA-C-16: a deleted previous version file must not turn a one-line change into full drift."""
    from gai.configstore.store import store_config_artifact
    from gai.drivers.base import ConfigArtifact

    configs_root = tmp_path / "configs"
    metrics_file = tmp_path / "metrics" / "config_drift.prom"
    with _clean_rows(db):
        _insert_device(db, "sw-c16-01", platform="iosxe", role="switch", site="dc1")
        t0 = datetime.datetime(2026, 2, 1, 1, 0, tzinfo=datetime.UTC)
        t1 = datetime.datetime(2026, 2, 2, 1, 0, tzinfo=datetime.UTC)
        base = "".join(f"interface GigabitEthernet1/0/{i}\n description port {i}\n" for i in range(1, 30))
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            r1 = store_config_artifact(
                wconn, device_name="sw-c16-01", platform="iosxe",
                artifact=ConfigArtifact(kind="running", content="hostname sw-c16-01\n" + base,
                                        os_version="17.9.4", collected_at=t0),
                configs_root=configs_root, metrics_file=metrics_file,
            )
            assert r1.status == "stored"
            (configs_root / r1.storage_path).unlink()
            r2 = store_config_artifact(
                wconn, device_name="sw-c16-01", platform="iosxe",
                artifact=ConfigArtifact(kind="running", content="hostname sw-c16-02\n" + base,
                                        os_version="17.9.4", collected_at=t1),
                configs_root=configs_root, metrics_file=metrics_file,
            )
            assert r2.status == "stored"
            assert r2.drift is False
            assert r2.changed_lines == 0


def test_mask_key_introduction_does_not_report_drift_but_later_secret_change_does(
    db: psycopg.Connection[tuple[Any, ...]],
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """QA-C-9: first backup after GAI_MASK_KEY arrives compares without tag values; later ones do."""
    from gai.configstore.store import store_config_artifact
    from gai.drivers.base import ConfigArtifact
    from gai.drivers.ios import mask_ios_secrets

    configs_root = tmp_path / "configs"
    metrics_file = tmp_path / "metrics" / "config_drift.prom"
    t0 = datetime.datetime(2026, 3, 1, 1, 0, tzinfo=datetime.UTC)
    cfg = "hostname sw-c9-01\nenable secret 9 $9$labsecretone\nsnmp-server community labcomm RO\n"
    with _clean_rows(db):
        _insert_device(db, "sw-c9-01", platform="iosxe", role="switch", site="dc1")
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            def store(content: str, when: datetime.datetime) -> Any:
                return store_config_artifact(
                    wconn, device_name="sw-c9-01", platform="iosxe",
                    artifact=ConfigArtifact(kind="running", content=mask_ios_secrets(content),
                                            os_version="17.9.4", collected_at=when),
                    configs_root=configs_root, metrics_file=metrics_file,
                )

            monkeypatch.delenv("GAI_MASK_KEY", raising=False)
            assert store(cfg, t0).status == "stored"
            monkeypatch.setenv("GAI_MASK_KEY", "installation-key-for-tests-only")
            monkeypatch.setenv("GAI_MASK_KEY_SINCE", (t0 + datetime.timedelta(hours=1)).isoformat())
            r2 = store(cfg, t0 + datetime.timedelta(days=1))
            assert r2.drift is False and r2.changed_lines == 0
            assert store(cfg, t0 + datetime.timedelta(days=2)).status == "unchanged"
            r4 = store(cfg.replace("labcomm", "labcomm2"), t0 + datetime.timedelta(days=3))
            assert r4.changed_lines > 0 and r4.drift is True


def test_reverted_by_must_be_a_newer_version_of_the_same_device(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    """QA-W-4: 'reverted' may only name a later version of the same device and kind."""
    with _clean_rows(db):
        _insert_device(db, "sw-w4-01", platform="nxos", role="switch")
        _insert_device(db, "sw-w4-02", platform="nxos", role="switch")
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW), autocommit=True) as wconn:
            def rec(dev: str, ch: str, days: int, drift: bool) -> int:
                return int(wconn.execute(
                    "SELECT version_id FROM gai.worker_record_config_version("
                    "%s, 'running', %s, %s, 100, %s, '10.2', "
                    "now() - make_interval(days => %s), 0, '{}'::bigint[], %s)",
                    (dev, _sha(ch), _sha(ch), f"{dev}/running/2026/{ch}.txt.gz", days, drift),
                ).fetchone()[0])

            v_old = rec("sw-w4-01", "c", 3, False)
            v_drift = rec("sw-w4-01", "d", 2, True)
            v_new = rec("sw-w4-01", "e", 1, False)
            v_other = rec("sw-w4-02", "f", 1, False)
            with pytest.raises(errors.RaiseException, match="not newer"):
                wconn.execute("SELECT gai.worker_resolve_drift(%s, 'reverted', NULL, %s, NULL, 'eng1')",
                              (v_drift, v_old))
            with pytest.raises(errors.RaiseException, match="same device"):
                wconn.execute("SELECT gai.worker_resolve_drift(%s, 'reverted', NULL, %s, NULL, 'eng1')",
                              (v_drift, v_other))
            ok = wconn.execute("SELECT gai.worker_resolve_drift(%s, 'reverted', NULL, %s, NULL, 'eng1')",
                               (v_drift, v_new)).fetchone()[0]
            assert ok > 0


def test_device_transport_column_and_worker_helpers(db: psycopg.Connection[tuple[Any, ...]]) -> None:
    """QA-D-1 phase 2: transport is ssh by default, telnet only for IOS/IOS-XE, listed for the runner."""
    with _clean_rows(db):
        _insert_device(db, "sw-tel-01", platform="ios", role="switch")
        _insert_device(db, "fw-tel-01", platform="asa", role="perimeter")
        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW), autocommit=True) as wconn:
            assert wconn.execute("SELECT * FROM gai.worker_device_transports()").fetchall() == []
            wconn.execute("SELECT gai.worker_set_device_transport('sw-tel-01', 'telnet')")
            assert wconn.execute("SELECT * FROM gai.worker_device_transports()").fetchall() == [
                ("sw-tel-01", "telnet")
            ]
            with pytest.raises(errors.CheckViolation):
                wconn.execute("SELECT gai.worker_set_device_transport('fw-tel-01', 'telnet')")
            with pytest.raises(errors.RaiseException, match="ssh or telnet"):
                wconn.execute("SELECT gai.worker_set_device_transport('sw-tel-01', 'rsh')")
            with pytest.raises(errors.RaiseException, match="does not exist"):
                wconn.execute("SELECT gai.worker_set_device_transport('nope', 'ssh')")
            wconn.execute("SELECT gai.worker_set_device_transport('sw-tel-01', 'ssh')")
            assert wconn.execute("SELECT * FROM gai.worker_device_transports()").fetchall() == []


def test_d6_migration_0024_and_fmc_manager_drift_detection(
    db: psycopg.Connection[tuple[Any, ...]],
    tmp_path: pathlib.Path,
) -> None:
    """D-6: migration 0024 up/down/up + FMC manager policy drift matches FTD FCRs without device_id collision."""
    import json

    from gai.configstore.store import store_fmc_policy_export

    with _clean_rows(db):
        _alembic("downgrade", "0023")
        try:
            cnt = db.execute(
                "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname = 'gai' AND p.proname = 'worker_fcr_changes_for_manager'"
            ).fetchone()
            assert cnt == (0,)
        finally:
            _alembic("upgrade", "head")

        # Create an unrelated device and two FMC managers (one without FCR match, one with FTD FCR match).
        unrelated_id = _insert_device(db, "rtr-unrelated-01", platform="ios", role="router", site="dc1")
        _insert_manager(db, "fmc-d6-01", site="dc1")
        mgr_matched = _insert_manager(db, "fmc-d6-02", site="dc1")
        ftd_id = int(
            db.execute(
                "INSERT INTO gai.devices (name, platform, role, manager_id, mgmt_host, site) "
                "VALUES ('ftd-d6-02', 'ftd', 'perimeter', %s, '192.0.2.30', 'dc1') RETURNING id",
                (mgr_matched,),
            ).fetchone()[0]
        )

        # Insert an FCR plan on the unrelated device (must NEVER match either FMC manager).
        fcr_unrel = _insert_fcr(db, idx=61)
        int_unrel = db.execute(
            "INSERT INTO gai.fcr_intents (fcr_id, version, schema_version, intent, created_by) "
            "VALUES (%s, 1, '1', '{}'::jsonb, 'test') RETURNING id",
            (fcr_unrel,),
        ).fetchone()[0]
        plan_unrel = db.execute(
            "INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256) "
            "VALUES (%s, %s, 1, 'draft', '1', '{}'::jsonb, %s) RETURNING id",
            (fcr_unrel, int_unrel, _sha("u")),
        ).fetchone()[0]
        db.execute(
            "INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload) "
            "VALUES (%s, %s, 1, 'edit_access_rule', %s::jsonb)",
            (
                plan_unrel,
                unrelated_id,
                json.dumps({"name": "Allow-Manual-NoMatch", "before": {"name": "Allow-Base"}}),
            ),
        )
        db.execute("UPDATE gai.plans SET status = 'proposed' WHERE id = %s", (plan_unrel,))

        # Insert an FCR plan on the managed FTD device under mgr_matched.
        fcr_ftd = _insert_fcr(db, idx=62)
        int_ftd = db.execute(
            "INSERT INTO gai.fcr_intents (fcr_id, version, schema_version, intent, created_by) "
            "VALUES (%s, 1, '1', '{}'::jsonb, 'test') RETURNING id",
            (fcr_ftd,),
        ).fetchone()[0]
        plan_ftd = db.execute(
            "INSERT INTO gai.plans (fcr_id, intent_id, version, status, schema_version, plan, plan_sha256) "
            "VALUES (%s, %s, 1, 'draft', '1', '{}'::jsonb, %s) RETURNING id",
            (fcr_ftd, int_ftd, _sha("m")),
        ).fetchone()[0]
        db.execute(
            "INSERT INTO gai.plan_changes (plan_id, device_id, seq, change_type, payload) "
            "VALUES (%s, %s, 1, 'edit_access_rule', %s::jsonb)",
            (
                plan_ftd,
                ftd_id,
                json.dumps({"name": "Allow-Approved-FTD-Rule", "before": {"name": "Allow-Base"}}),
            ),
        )
        db.execute("UPDATE gai.plans SET status = 'proposed' WHERE id = %s", (plan_ftd,))

        configs_root = tmp_path / "configs"
        metrics_file = tmp_path / "metrics" / "config_drift.prom"
        t0 = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=2)
        t1 = datetime.datetime.now(datetime.UTC) + datetime.timedelta(minutes=5)

        def _export(rule_name: str) -> str:
            return json.dumps(
                {
                    "server_version": {"serverVersion": "7.2.5"},
                    "version_family": "7.0",
                    "domain_uuid": "00000000-0000-0000-0000-000000000001",
                    "access_policies": [
                        {
                            "id": "acp-1",
                            "name": "Lab-ACP",
                            "rules": [{"id": "r-1", "name": rule_name, "action": "ALLOW"}],
                        }
                    ],
                }
            )

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            # 1. Unmatched FMC rule rename on fmc-d6-01 -> drift=True (unrelated device FCR ignored).
            assert (
                store_fmc_policy_export(
                    wconn, manager_name="fmc-d6-01", export_json=_export("Allow-Base"),
                    collected_at=t0, configs_root=configs_root, metrics_file=metrics_file,
                ).drift
                is False
            )
            r1 = store_fmc_policy_export(
                wconn, manager_name="fmc-d6-01", export_json=_export("Allow-Manual-NoMatch"),
                collected_at=t1, configs_root=configs_root, metrics_file=metrics_file,
            )
            assert r1.status == "stored"
            assert r1.drift is True
            assert r1.matched_fcr_ids == []

            # 2. Matched FTD FCR rule rename on fmc-d6-02 -> drift=False, matched_fcr_ids=[fcr_ftd].
            assert (
                store_fmc_policy_export(
                    wconn, manager_name="fmc-d6-02", export_json=_export("Allow-Base"),
                    collected_at=t0, configs_root=configs_root, metrics_file=metrics_file,
                ).drift
                is False
            )
            r2 = store_fmc_policy_export(
                wconn, manager_name="fmc-d6-02", export_json=_export("Allow-Approved-FTD-Rule"),
                collected_at=t1, configs_root=configs_root, metrics_file=metrics_file,
            )
            assert r2.status == "stored"
            assert r2.drift is False
            assert r2.matched_fcr_ids == [fcr_ftd]


def test_d19_revert_to_identical_hash_flags_drift_until_explicitly_resolved(
    db: psycopg.Connection[tuple[Any, ...]],
    tmp_path: pathlib.Path,
) -> None:
    """D-19 (per WP-20 spec): an unmatched revert to a prior hash flags drift until resolved by an engineer."""
    from gai.configstore.drift import resolve_drift
    from gai.configstore.store import store_config_artifact
    from gai.drivers.base import ConfigArtifact

    with _clean_rows(db):
        _insert_device(db, "rtr-d19-01", platform="ios", role="router", site="dc1")
        configs_root = tmp_path / "configs"
        metrics_file = tmp_path / "metrics" / "config_drift.prom"
        t0 = datetime.datetime(2026, 4, 1, 1, 0, tzinfo=datetime.UTC)
        base_cfg = "hostname rtr-d19-01\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\nend\n"
        changed_cfg = "hostname rtr-d19-01\ninterface Loopback0\n description GAI-LAB-TEST\n ip address 192.0.2.1 255.255.255.255\nend\n"

        with psycopg.connect(_role_url("gai_worker", _GAI_WORKER_TEST_PW)) as wconn:
            v1 = store_config_artifact(
                wconn, device_name="rtr-d19-01", platform="ios",
                artifact=ConfigArtifact(kind="running", content=base_cfg, os_version="15.9", collected_at=t0),
                configs_root=configs_root, metrics_file=metrics_file,
            )
            v2 = store_config_artifact(
                wconn, device_name="rtr-d19-01", platform="ios",
                artifact=ConfigArtifact(kind="running", content=changed_cfg, os_version="15.9",
                                        collected_at=t0 + datetime.timedelta(hours=1)),
                configs_root=configs_root, metrics_file=metrics_file,
            )
            v3 = store_config_artifact(
                wconn, device_name="rtr-d19-01", platform="ios",
                artifact=ConfigArtifact(kind="running", content=base_cfg, os_version="15.9",
                                        collected_at=t0 + datetime.timedelta(hours=2)),
                configs_root=configs_root, metrics_file=metrics_file,
            )
            assert v1.drift is False
            assert v2.drift is True
            assert v3.normalised_sha256 == v1.normalised_sha256
            assert v3.drift is True

            # Unresolved count is 2 until engineer explicitly resolves v2 (reverted) and v3 (expected).
            assert wconn.execute("SELECT device, unresolved_count FROM gai.worker_unresolved_drift_counts()").fetchall() == [
                ("rtr-d19-01", 2)
            ]
            resolve_drift(
                wconn, version_id=v2.version_id, resolution="reverted",
                reverted_by_version_id=v3.version_id, resolved_by="eng1", metrics_file=metrics_file,
            )
            resolve_drift(
                wconn, version_id=v3.version_id, resolution="expected",
                reason=f"Reverted drift v{v2.version_id}", resolved_by="eng1", metrics_file=metrics_file,
            )
            assert wconn.execute("SELECT device, unresolved_count FROM gai.worker_unresolved_drift_counts()").fetchall() == [
                ("rtr-d19-01", 0)
            ]

