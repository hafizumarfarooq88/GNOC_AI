"""Real Temporal server + Postgres kill-restart integration test (WP-10 T6 AC 1, C4).

Connects to ``GAI_TEST_TEMPORAL_ADDRESS`` (provided by tools/qa/check.sh and CI) or falls back
to ``temporalio.testing.WorkflowEnvironment.start_local()`` when available. Explicitly SKIPs
if neither a Temporal server nor a downloadable local Temporal test server is reachable.
"""
from __future__ import annotations

import asyncio
import os
import pathlib
import signal
import subprocess
import sys
import time
import urllib.parse
import uuid

import psycopg
import pytest
from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter

from gai.worker.models import SCRIPT_TASK_QUEUE, ScriptRunInput, ScriptRunOutput
from gai.worker.workflows import ScriptRun
from tests.worker.helpers import fake_netbox_server

ROOT = pathlib.Path(__file__).resolve().parents[2]
ROLE_WORKER_SQL = ROOT / "db" / "ensure_gai_worker_role.sql"
ROLE_API_SQL = ROOT / "db" / "ensure_gai_api_role.sql"


def _worker_dsn(admin_url: str, password: str) -> str:
    clean = admin_url.replace("postgresql+psycopg://", "postgresql://")
    parsed = urllib.parse.urlparse(clean)
    host_port = parsed.hostname or "127.0.0.1"
    if parsed.port:
        host_port = f"{host_port}:{parsed.port}"
    return urllib.parse.urlunparse(parsed._replace(netloc=f"gai_worker:{password}@{host_port}"))


def _spawn_worker(env: dict[str, str]) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-m", "gai.worker.main"],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


async def _run_kill_restart_test(tmp_path: pathlib.Path) -> None:
    """C4: SIGKILL worker OS process mid-activity, start new worker, and assert workflow completes once."""
    db_url = os.environ.get("GAI_TEST_DATABASE_URL")
    if not db_url:
        pytest.skip("GAI_TEST_DATABASE_URL not set for real Postgres + Temporal kill-restart integration")

    temporal_addr = os.environ.get("GAI_TEST_TEMPORAL_ADDRESS")
    temporal_ns = os.environ.get("GAI_TEST_TEMPORAL_NAMESPACE", "gai")
    local_env = None

    if not temporal_addr:
        from temporalio.testing import WorkflowEnvironment

        try:
            local_env = await WorkflowEnvironment.start_local(namespace=temporal_ns)
            temporal_addr = local_env.client.service_client.config.target_host
        except Exception as exc:  # noqa: BLE001 - visible skip if offline and no server started
            pytest.skip(f"No Temporal server (GAI_TEST_TEMPORAL_ADDRESS) and start_local unavailable: {exc}")

    assert temporal_addr is not None
    clean_admin_url = db_url.replace("postgresql+psycopg://", "postgresql://")
    worker_pw = "gai-worker-integ-pw"
    with psycopg.connect(clean_admin_url) as conn:
        conn.execute("SELECT set_config('gai.api_db_pw', 'qa', true)")
        conn.execute(ROLE_API_SQL.read_text(encoding="utf-8"))  # type: ignore[arg-type]
        conn.execute("SELECT set_config('gai.worker_db_pw', %s, true)", (worker_pw,))
        conn.execute(ROLE_WORKER_SQL.read_text(encoding="utf-8"))  # type: ignore[arg-type]

    subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(ROOT / "db" / "alembic.ini"), "upgrade", "head"],
        cwd=str(ROOT),
        env=dict(os.environ, GAI_DATABASE_URL=db_url),
        check=True,
        capture_output=True,
        text=True,
    )

    worker_db_url = _worker_dsn(db_url, worker_pw)
    # Create an overlay scripts directory wrapping netbox-ip-address-check.py so Attempt 1 pauses
    # deterministically after signalling readiness, letting us SIGKILL Worker 1 mid-activity.
    overlay_scripts = tmp_path / "scripts"
    overlay_scripts.mkdir()
    real_script = ROOT / "scripts" / "netbox-ip-address-check.py"
    attempt1_ready = tmp_path / "attempt1.ready"
    attempt_count_file = tmp_path / "attempt.count"

    wrapper_code = f"""#!/usr/bin/env python3
import argparse, os, pathlib, runpy, sys, time
count_path = pathlib.Path({str(attempt_count_file)!r})
attempt_num = (int(count_path.read_text()) + 1) if count_path.exists() else 1
count_path.write_text(str(attempt_num), encoding="utf-8")
if attempt_num == 1:
    pathlib.Path({str(attempt1_ready)!r}).write_text(str(os.getpid()), encoding="utf-8")
    time.sleep(60)
sys.argv[0] = {str(real_script)!r}
runpy.run_path({str(real_script)!r}, run_name="__main__")
"""
    (overlay_scripts / "netbox-ip-address-check.py").write_text(wrapper_code, encoding="utf-8")

    wf_id = f"wp10-t6-kill-{uuid.uuid4().hex[:12]}"
    worker1: subprocess.Popen[str] | None = None
    worker2: subprocess.Popen[str] | None = None

    try:
        with fake_netbox_server() as (nb_url, _requests_seen):
            worker_env = dict(
                os.environ,
                PYTHONPATH=str(ROOT),
                GAI_TEMPORAL_ADDRESS=temporal_addr,
                GAI_TEMPORAL_NAMESPACE=temporal_ns,
                GAI_TEMPORAL_TASK_QUEUE=SCRIPT_TASK_QUEUE,
                GAI_DATABASE_URL=worker_db_url,
                GAI_SECRETS_BACKEND="env",
                NETBOX_URL=nb_url,
                GAI_CRED_NETBOX_USERNAME="netbox",
                GAI_CRED_NETBOX_PASSWORD="fake-netbox-token-integ",
                GAI_WORKER_SCRIPTS_DIR=str(overlay_scripts),
                GAI_WORKER_HEARTBEAT_INTERVAL_SECONDS="1.0",
            )

            worker1 = _spawn_worker(worker_env)
            client = await Client.connect(
                temporal_addr,
                namespace=temporal_ns,
                data_converter=pydantic_data_converter,
            )
            handle = await client.start_workflow(
                ScriptRun.run,
                ScriptRunInput(
                    script="netbox-ip-address-check.py",
                    args=["--ip", "192.0.2.10"],
                    run_id=wf_id,
                    actor="integ-tester",
                    heartbeat_timeout_seconds=3,
                ),
                id=wf_id,
                task_queue=SCRIPT_TASK_QUEUE,
            )

            deadline = time.monotonic() + 20.0
            while not attempt1_ready.exists() and time.monotonic() < deadline:
                assert worker1.poll() is None, (
                    f"worker1 exited prematurely: {worker1.stderr.read() if worker1.stderr else ''}"
                )
                time.sleep(0.05)
            assert attempt1_ready.exists(), "Attempt 1 child script did not reach mid-activity state"

            os.kill(worker1.pid, signal.SIGKILL)
            worker1.wait(timeout=5)
            worker1 = None

            worker2 = _spawn_worker(worker_env)
            out: ScriptRunOutput = await handle.result()
            assert out.ok is True
            assert out.script == "netbox-ip-address-check.py"
            assert out.result["results"][0]["status"] == "ok"

        with psycopg.connect(clean_admin_url) as conn:
            ledger_rows = conn.execute(
                "SELECT status FROM gai.worker_idempotency WHERE workflow_id = %s",
                (wf_id,),
            ).fetchall()
            audit_rows = conn.execute(
                """
                SELECT action
                  FROM gai.audit_log
                 WHERE action = 'worker.script_completed'
                   AND detail->>'workflow_id' = %s
                """,
                (wf_id,),
            ).fetchall()

        assert ledger_rows == [("completed",)]
        assert audit_rows == [("worker.script_completed",)]
    finally:
        for proc in (worker1, worker2):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if local_env is not None:
            await local_env.shutdown()


def test_worker_sigkill_mid_activity_retries_on_restart_and_completes_once_against_real_temporal(
    tmp_path: pathlib.Path,
) -> None:
    """C4: SIGKILL worker OS process mid-activity, start new worker, and assert workflow completes once."""
    asyncio.run(_run_kill_restart_test(tmp_path))
