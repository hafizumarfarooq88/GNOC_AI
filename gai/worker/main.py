"""Temporal worker entrypoint (`python -m gai.worker.main`)."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import sys
from pathlib import Path
from urllib.parse import urlparse

from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.worker import Worker

import gai.steps as steps_mod
import gai.worker.allowlist as allowlist_mod
from gai.logging import configure_logging, get_logger, register_secret
from gai.worker.activities import WorkerRuntime, configure_default_runtime, run_script
from gai.worker.ledger import PostgresExecutionLedger
from gai.worker.models import WorkerSettings
from gai.worker.valkey_pub import NullStepPublisher, StepPublisher, ValkeyStepPublisher
from gai.worker.workflows import ScriptRun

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


async def _heartbeat_file_loop(path: Path, stop: asyncio.Event) -> None:
    while not stop.is_set():
        with contextlib.suppress(OSError):
            _touch_heartbeat(path)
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

    configure_default_runtime(
        WorkerRuntime(
            ledger=ledger,
            publisher=publisher,
            heartbeat_interval_seconds=cfg.heartbeat_interval_seconds,
        )
    )

    client = await Client.connect(
        cfg.temporal_address,
        namespace=cfg.temporal_namespace,
        data_converter=pydantic_data_converter,
    )

    shutdown_event = stop_event or asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, shutdown_event.set)

    worker = Worker(
        client,
        task_queue=cfg.task_queue,
        workflows=[ScriptRun],
        activities=[run_script],
    )

    hb_stop = asyncio.Event()
    hb_task = asyncio.create_task(_heartbeat_file_loop(cfg.heartbeat_file, hb_stop))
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
