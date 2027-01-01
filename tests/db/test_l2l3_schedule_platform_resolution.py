"""Database test for WP-22 T3 AC (7): mixed-platform l2-l3-state-4h schedule resolution."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest

from gai.asa.session import command_filename
from gai.backups.models import BackupTarget
from gai.backups.runner import PostgresBackupJobStore, run_fanout_job
from gai.worker.schedules import load_active_schedules

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
FIXTURES = ROOT / "tests" / "fixtures"
URL = os.environ.get("GAI_TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")


def _clean_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def _worker_url(url: str) -> str:
    parsed = urlparse(_clean_url(url))
    host_port = parsed.hostname or "127.0.0.1"
    if parsed.port:
        host_port = f"{host_port}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=f"gai_worker:gai-worker-test-pw-only@{host_port}"))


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


def _ensure_0016_and_0023_seeds(c: psycopg.Connection[tuple[Any, ...]]) -> None:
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
        c.execute("SELECT set_config('gai.api_db_pw', %s, false)", ("gai-api-test-pw-only",))
        c.execute((DB_DIR / "ensure_gai_api_role.sql").read_text(encoding="utf-8"))
        c.execute("SELECT set_config('gai.worker_db_pw', %s, false)", ("gai-worker-test-pw-only",))
        c.execute((DB_DIR / "ensure_gai_worker_role.sql").read_text(encoding="utf-8"))
        _alembic("upgrade", "head")
        _ensure_0016_and_0023_seeds(c)
        yield c


def _seed_replay_dir(
    root: pathlib.Path,
    *,
    name: str,
    source_fixture: pathlib.Path,
    commands: list[str],
) -> pathlib.Path:
    dest = root / name
    dest.mkdir(parents=True, exist_ok=True)
    for meta in ("prompt.txt", "show_version.txt", "banner.txt"):
        src = source_fixture / meta
        if src.is_file():
            (dest / meta).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    for cmd in commands:
        fname = command_filename(cmd)
        target = dest / fname
        if not target.is_file():
            src_cmd = source_fixture / fname
            if src_cmd.is_file():
                target.write_text(src_cmd.read_text(encoding="utf-8"), encoding="utf-8")
            else:
                target.write_text(f"! synthetic replay output for {name}: {cmd}\n", encoding="utf-8")
    return dest


def test_l2l3_4h_schedule_resolves_each_platform_active_command_set(
    db: psycopg.Connection[tuple[Any, ...]],
    tmp_path: pathlib.Path,
) -> None:
    """AC (7): scheduled l2-l3-state-4h over ios, nxos, onyx, asa stores outputs under each platform's set id."""
    assert URL is not None
    wipe_sql = (
        "SET session_replication_role = replica; "
        "DELETE FROM gai.show_outputs; "
        "DELETE FROM gai.backup_job_devices; "
        "DELETE FROM gai.backup_jobs; "
        "DELETE FROM gai.devices; "
        "SET session_replication_role = DEFAULT;"
    )
    db.execute(wipe_sql)
    try:
        schedules = {s.name: s for s in load_active_schedules(db)}
        sched = schedules["l2-l3-state-4h"]
        assert sched.command_set_name == "l2-l3-state"
        assert sched.command_set_id is not None

        # Lookup expected active set id, version, and commands per platform.
        expected_sets: dict[str, tuple[int, int, list[str]]] = {}
        for plat in ("ios", "nxos", "onyx", "asa"):
            row = db.execute(
                """
                SELECT id, version, commands
                  FROM gai.show_command_sets
                 WHERE name = 'l2-l3-state' AND platform = %s AND active = true
                """,
                (plat,),
            ).fetchone()
            assert row is not None
            expected_sets[plat] = (int(row[0]), int(row[1]), list(row[2]))

        assert expected_sets["ios"][1] >= 2
        assert expected_sets["nxos"][1] >= 2
        assert expected_sets["onyx"][1] == 1
        assert expected_sets["asa"][1] == 1

        # Insert 4 mixed-platform devices in Postgres.
        device_specs = [
            ("ios-sw-sched-01", "ios", "switch", FIXTURES / "ios" / "cat-core"),
            ("nxos-sw-sched-01", "nxos", "switch", FIXTURES / "nxos" / "n9k-leaf-01"),
            ("onyx-sw-sched-01", "onyx", "switch", FIXTURES / "onyx" / "sn2700-leaf-01"),
            ("asa-fw-sched-01", "asa", "perimeter", FIXTURES / "asa" / "asa-edge-01"),
        ]
        replay_root = tmp_path / "replay"
        configs_root = tmp_path / "configs"
        targets: list[BackupTarget] = []
        dev_ids: dict[str, int] = {}

        for dev_name, plat, role, fixture_dir in device_specs:
            did = int(
                db.execute(
                    """
                    INSERT INTO gai.devices (name, platform, role, site, mgmt_host, backup_enabled)
                    VALUES (%s, %s, %s, 'DC1', '192.0.2.50', true)
                    RETURNING id
                    """,
                    (dev_name, plat, role),
                ).fetchone()[0]
            )
            dev_ids[plat] = did
            rdir = _seed_replay_dir(
                replay_root,
                name=dev_name,
                source_fixture=fixture_dir,
                commands=expected_sets[plat][2],
            )
            targets.append(
                BackupTarget(
                    target_type="device",
                    target_id=did,
                    name=dev_name,
                    platform=plat,
                    role=role,
                    site="DC1",
                    mgmt_host="192.0.2.50",
                    enabled=True,
                    backup_enabled=True,
                    replay_dir=rdir,
                )
            )

        store = PostgresBackupJobStore(_worker_url(URL))
        for plat in ("ios", "nxos", "onyx", "asa"):
            resolved = store.resolve_command_set(sched.command_set_id, plat)
            assert resolved is not None
            assert resolved.id == expected_sets[plat][0]
            assert resolved.version == expected_sets[plat][1]

        res = run_fanout_job(
            store=store,
            targets=targets,
            kind="show",
            command_set_name=sched.command_set_name,
            schedule_id=sched.id,
            trigger="timer",
            actor="schedule:l2-l3-state-4h",
            parallel=4,
            configs_root=configs_root,
        )
        assert res.status == "succeeded", f"status={res.status} devices={res.devices}"
        assert res.exit_code == 0

        for plat, did in dev_ids.items():
            exp_set_id, exp_ver, exp_cmds = expected_sets[plat]
            rows = db.execute(
                """
                SELECT command_set_id, command_set_version, command
                  FROM gai.show_outputs
                 WHERE job_id = %s AND device_id = %s
                """,
                (res.job_id, did),
            ).fetchall()
            assert len(rows) == len(exp_cmds), f"{plat}: expected {len(exp_cmds)} outputs, got {len(rows)}"
            assert {int(r[0]) for r in rows} == {exp_set_id}
            assert {int(r[1]) for r in rows} == {exp_ver}
            assert {str(r[2]) for r in rows} == set(exp_cmds)
    finally:
        db.execute(wipe_sql)
