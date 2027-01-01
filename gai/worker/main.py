"""Temporal worker entrypoint (`python -m gai.worker.main`)."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import sys
from pathlib import Path
from urllib.parse import urlparse

from prometheus_client import REGISTRY
from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.worker import Worker
from temporalio.worker.workflow_sandbox import SandboxedWorkflowRunner, SandboxRestrictions

import gai.steps as steps_mod
import gai.worker.allowlist as allowlist_mod
from gai.backups.runner import MemoryBackupJobStore, PostgresBackupJobStore
from gai.logging import configure_logging, get_logger, register_secret
from gai.runs import DbRecorder
from gai.worker.activities import (
    BackupWorkerRuntime,
    WorkerRuntime,
    configure_default_backup_runtime,
    configure_default_runtime,
    finalize_backup_job,
    prepare_backup_job,
    reconcile_schedules_activity,
    reconcile_schedules_with_runtime,
    run_backup_device,
    run_script,
)
from gai.worker.ledger import PostgresExecutionLedger
from gai.worker.metrics import (
    WorkerMetrics,
    WorkerMetricsServer,
    make_valkey_rq_probe,
    start_worker_metrics_server,
)
from gai.worker.models import WorkerSettings
from gai.worker.valkey_pub import NullStepPublisher, StepPublisher, ValkeyStepPublisher
from gai.worker.workflows import BackupJob, ReconcileBackupSchedules, ScriptRun

logger = get_logger("gai.worker.main")


def _register_runtime_secrets(settings: WorkerSettings) -> None:
    """Register database and Valkey passwords with the global log redactor."""
    if settings.valkey_password:
        register_secret(settings.valkey_password)
    if settings.database_url:
        parsed = urlparse(settings.database_url)
        if parsed.password:
            register_secret(parsed.password)


def _touch_heartbeat(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("ok\n", encoding="utf-8")



def workflow_runner() -> SandboxedWorkflowRunner:
    """The Temporal workflow sandbox with GAI's own modules passed through.

    T12 lab gate D-1: without this the sandbox loaded gai.backups.models a second time, so a
    BackupTarget built inside the workflow was not an instance of the class the activity input
    expected (pydantic ValidationError at FinalizeBackupJobInput) and every BackupJob from the
    portal, Retry or a schedule crashed before contacting a device. GAI's modules are
    deterministic models and helpers; the workflows themselves only call activities for I/O.
    """
    return SandboxedWorkflowRunner(restrictions=SandboxRestrictions.default.with_passthrough_modules("gai"))

async def _heartbeat_file_loop(
    path: Path,
    stop: asyncio.Event,
    *,
    metrics: WorkerMetrics | None = None,
) -> None:
    while not stop.is_set():
        with contextlib.suppress(OSError):
            _touch_heartbeat(path)
        if metrics is not None:
            metrics.record_heartbeat()
            metrics.refresh_rq_workers()
        try:
            await asyncio.wait_for(stop.wait(), timeout=5.0)
        except TimeoutError:
            continue


async def run_worker(
    settings: WorkerSettings | None = None,
    *,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Connect to Temporal, Valkey, and Postgres, and poll ``gai-scripts`` until shutdown."""
    cfg = settings or WorkerSettings.from_env()
    configure_logging(logging.INFO)
    _register_runtime_secrets(cfg)

    if not cfg.database_url:
        raise RuntimeError("GAI_DATABASE_URL must be set for the worker ledger and audit log.")

    if cfg.scripts_dir is not None:
        steps_mod.SCRIPTS = cfg.scripts_dir
        allowlist_mod.SCRIPTS_DIR = cfg.scripts_dir

    ledger = PostgresExecutionLedger(cfg.database_url)
    publisher: StepPublisher
    if cfg.valkey_host:
        publisher = ValkeyStepPublisher.from_params(
            host=cfg.valkey_host,
            port=cfg.valkey_port,
            db=cfg.valkey_db,
            password=cfg.valkey_password,
        )
    else:
        publisher = NullStepPublisher()

    rq_probe = make_valkey_rq_probe(
        host=cfg.valkey_host,
        port=cfg.valkey_port,
        password=cfg.valkey_password,
    )
    metrics = WorkerMetrics(registry=REGISTRY, rq_workers_probe=rq_probe)
    metrics.record_heartbeat()
    metrics.refresh_rq_workers()
    metrics_server: WorkerMetricsServer | None = (
        start_worker_metrics_server(cfg.metrics_port, metrics) if cfg.metrics_port > 0 else None
    )

    run_recorder = DbRecorder(cfg.database_url, publisher=NullStepPublisher())
    configure_default_runtime(
        WorkerRuntime(
            ledger=ledger,
            publisher=publisher,
            heartbeat_interval_seconds=cfg.heartbeat_interval_seconds,
            metrics=metrics,
            run_recorder=run_recorder,
        )
    )
    backup_store = (
        PostgresBackupJobStore(cfg.database_url)
        if cfg.database_url
        else MemoryBackupJobStore()
    )
    backup_runtime = BackupWorkerRuntime(
        store=backup_store,
        database_url=cfg.database_url,
        publisher=publisher,
        run_recorder=run_recorder,
        heartbeat_interval_seconds=cfg.heartbeat_interval_seconds,
        temporal_address=cfg.temporal_address,
        temporal_namespace=cfg.temporal_namespace,
        gai_tz=cfg.gai_tz,
        netbox_url=cfg.netbox_url,
        netbox_token_ref=cfg.netbox_token_ref,
    )
    configure_default_backup_runtime(backup_runtime)

    client = await Client.connect(
        cfg.temporal_address,
        namespace=cfg.temporal_namespace,
        data_converter=pydantic_data_converter,
    )
    if cfg.database_url:
        try:
            summary = await reconcile_schedules_with_runtime(backup_runtime, client=client)
            logger.info("Reconciled backup schedules at startup: %s", summary)
        except Exception as exc:  # noqa: BLE001, pragma: no cover - degraded startup path
            logger.warning("Startup backup schedule reconciliation skipped/failed: %s", exc)

    shutdown_event = stop_event or asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, shutdown_event.set)

    worker = Worker(
        client,
        task_queue=cfg.task_queue,
        workflow_runner=workflow_runner(),
        workflows=[ScriptRun, BackupJob, ReconcileBackupSchedules],
        activities=[
            run_script,
            prepare_backup_job,
            run_backup_device,
            finalize_backup_job,
            reconcile_schedules_activity,
        ],
    )

    hb_stop = asyncio.Event()
    hb_task = asyncio.create_task(
        _heartbeat_file_loop(cfg.heartbeat_file, hb_stop, metrics=metrics)
    )
    worker_task = asyncio.create_task(worker.run())
    logger.info(
        "GAI worker polling task_queue=%s namespace=%s",
        cfg.task_queue,
        cfg.temporal_namespace,
    )
    try:
        done, _ = await asyncio.wait(
            [worker_task, asyncio.create_task(shutdown_event.wait())],
            return_when=asyncio.FIRST_COMPLETED,
        )
        if worker_task in done:
            await worker_task
        else:
            await worker.shutdown()
            await worker_task
    finally:
        hb_stop.set()
        with contextlib.suppress(BaseException):
            await hb_task
        if metrics_server is not None:
            metrics_server.stop()
        with contextlib.suppress(OSError):
            cfg.heartbeat_file.unlink()


def main() -> int:
    """Process entrypoint returning 0 on clean shutdown."""
    try:
        asyncio.run(run_worker())
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
