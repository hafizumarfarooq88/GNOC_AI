"""Temporal activity executing allowlisted GAI scripts with idempotency and Valkey streaming."""
from __future__ import annotations

import asyncio
import contextlib
import datetime
import json
import os
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import psycopg
from temporalio import activity
from temporalio.exceptions import ApplicationError

from gai.locks import DeviceBusyError, device_lock
from gai.logging import get_logger, redact_text
from gai.steps import Steps
from gai.worker.allowlist import (
    AllowedScriptSpec,
    ScriptValidationError,
    validate_run_id,
    validate_script_call,
)
from gai.worker.ledger import ExecutionLedger
from gai.worker.metrics import WorkerMetrics
from gai.worker.models import (
    BackupDeviceActivityInput,
    BackupDeviceActivityOutput,
    BackupJobInput,
    BackupJobOutput,
    BackupJobPrepared,
    FinalizeBackupJobInput,
    ScriptRunInput,
    ScriptRunOutput,
    ValkeyStepEvent,
)
from gai.worker.valkey_pub import NullStepPublisher, StepPublisher, channel_for_run

if TYPE_CHECKING:
    from gai.runs import DbRecorder

logger = get_logger("gai.worker.activities")


@dataclass
class WorkerRuntime:
    """Injected runtime dependencies for ``run_script``."""

    ledger: ExecutionLedger
    publisher: StepPublisher = field(default_factory=NullStepPublisher)
    allowlist: Mapping[str, AllowedScriptSpec] | None = None
    heartbeat_interval_seconds: float = 5.0
    metrics: WorkerMetrics | None = None
    run_recorder: DbRecorder | None = None


_default_runtime: WorkerRuntime | None = None


def configure_default_runtime(runtime: WorkerRuntime) -> None:
    """Set the module-level runtime used when Temporal invokes ``run_script``."""
    global _default_runtime
    _default_runtime = runtime


def get_default_runtime() -> WorkerRuntime:
    """Return the configured ``WorkerRuntime`` or raise if worker was not initialized."""
    if _default_runtime is None:
        raise RuntimeError("Worker runtime is not configured; call configure_default_runtime() first.")
    return _default_runtime


def _utc_iso() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z")


def _redact_obj(value: Any) -> Any:
    """Recursively redact registered secrets and credential patterns in JSON structures."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [_redact_obj(v) for v in value]
    if isinstance(value, dict):
        return {k: _redact_obj(v) for k, v in value.items()}
    return value


def _safe_publish(publisher: StepPublisher, channel: str, event: ValkeyStepEvent) -> None:
    try:
        publisher.publish(channel, event)
    except Exception as exc:  # noqa: BLE001 - streaming must not mask security refusals or DB commits
        logger.warning("Failed to publish Valkey event on %s: %s", channel, redact_text(str(exc)))


async def run_script_with_runtime(
    params: ScriptRunInput,
    runtime: WorkerRuntime,
) -> ScriptRunOutput:
    """Validate, idempotently execute, and audit an allowlisted script."""
    info = activity.info()
    workflow_id = info.workflow_id or ""
    workflow_run_id = info.workflow_run_id or ""
    actor = params.actor.strip() or "system"
    actor_type: Literal["system", "user"] = "system" if actor == "system" else "user"

    raw_run_id = params.run_id if params.run_id is not None else workflow_id
    try:
        run_id = validate_run_id(raw_run_id)
        channel = channel_for_run(run_id)
    except ScriptValidationError as exc:
        refusal_detail: dict[str, Any] = {
            "workflow_id": workflow_id,
            "reason": exc.error_type,
            "message": redact_text(str(exc)),
        }
        await asyncio.to_thread(
            runtime.ledger.record_refusal,
            actor=actor,
            actor_type=actor_type,
            action="worker.script_args_rejected",
            script=params.script,
            detail=refusal_detail,
        )
        if runtime.metrics is not None:
            runtime.metrics.record_refused(params.script)
        raise ApplicationError(redact_text(str(exc)), type=exc.error_type, non_retryable=True) from None

    try:
        spec, _script_path, clean_args = validate_script_call(
            params.script,
            params.args,
            allowlist=runtime.allowlist,
        )
    except ScriptValidationError as exc:
        action = (
            "worker.script_refused"
            if exc.error_type == "ScriptNotAllowed"
            else "worker.script_args_rejected"
        )
        refusal_detail = {
            "run_id": run_id,
            "workflow_id": workflow_id,
            "reason": exc.error_type,
            "message": redact_text(str(exc)),
            "arg_count": len(params.args),
        }
        await asyncio.to_thread(
            runtime.ledger.record_refusal,
            actor=actor,
            actor_type=actor_type,
            action=action,
            script=params.script,
            detail=refusal_detail,
        )
        if runtime.metrics is not None:
            runtime.metrics.record_refused(params.script)
        _safe_publish(
            runtime.publisher,
            channel,
            ValkeyStepEvent(
                seq=1,
                type="result",
                run_id=run_id,
                attempt=info.attempt,
                script=params.script[:128],
                ts=_utc_iso(),
                ok=False,
                exit_code=1,
                text=redact_text(str(exc)),
            ),
        )
        raise ApplicationError(redact_text(str(exc)), type=exc.error_type, non_retryable=True) from None

    execution_key = f"{workflow_id}:{workflow_run_id}:{info.activity_id}"
    rec = await asyncio.to_thread(
        runtime.ledger.begin_attempt,
        execution_key,
        workflow_id=workflow_id,
        workflow_run_id=workflow_run_id,
        activity_id=info.activity_id,
        script_name=spec.filename,
        attempt=info.attempt,
    )

    if rec.status == "completed" and rec.result is not None:
        return ScriptRunOutput.model_validate(rec.result)

    if rec.status == "interrupted":
        raise ApplicationError(
            rec.error or "Script previously interrupted and is not retry-safe",
            type="ScriptInterrupted",
            non_retryable=True,
        )

    # C1: if an earlier attempt was killed while running a non-retry-safe script, stop safely.
    if rec.status == "running" and rec.attempt < info.attempt and not spec.retry_safe:
        err_msg = (
            f"Script {spec.filename} was interrupted mid-run on attempt {rec.attempt} "
            "and is not marked retry-safe"
        )
        interrupt_detail: dict[str, Any] = {
            "run_id": run_id,
            "workflow_id": workflow_id,
            "prior_attempt": rec.attempt,
            "attempt": info.attempt,
        }
        await asyncio.to_thread(
            runtime.ledger.mark_interrupted,
            execution_key,
            actor=actor,
            actor_type=actor_type,
            detail=interrupt_detail,
            error=err_msg,
        )
        if runtime.metrics is not None:
            runtime.metrics.activities_completed_total.labels(
                script=spec.filename,
                outcome="interrupted",
            ).inc()
        _safe_publish(
            runtime.publisher,
            channel,
            ValkeyStepEvent(
                seq=1,
                type="result",
                run_id=run_id,
                attempt=info.attempt,
                script=spec.filename,
                ts=_utc_iso(),
                ok=False,
                exit_code=1,
                text=err_msg,
            ),
        )
        raise ApplicationError(err_msg, type="ScriptInterrupted", non_retryable=True)

    seq_box = [0]
    cancel_event = threading.Event()
    title = params.title or spec.filename

    active_recorder: DbRecorder | None = None
    if runtime.run_recorder is not None:
        try:
            uuid.UUID(run_id)
            active_recorder = runtime.run_recorder
        except ValueError:
            active_recorder = None

    def _on_line(line: str) -> None:
        # A Valkey outage must never fail or orphan the script: _safe_publish logs and continues
        # (an exception here would escape the stderr loop in gai.steps and leave the child running).
        seq_box[0] += 1
        _safe_publish(
            runtime.publisher,
            channel,
            ValkeyStepEvent(
                seq=seq_box[0],
                type="line",
                run_id=run_id,
                attempt=info.attempt,
                script=spec.filename,
                ts=_utc_iso(),
                text=line,
            ),
        )

    def _lookup_holder(conn: psycopg.Connection[Any]) -> str:
        row = conn.execute(
            """
            SELECT r.actor, r.id
              FROM gai.runs r
              LEFT JOIN gai.devices d ON d.id = r.device_id
             WHERE r.status = 'running'
               AND (r.device_id = %s OR d.name = %s OR r.kind = 'netbox_sync')
             ORDER BY r.started_at DESC
             LIMIT 1
            """,
            (params.device_id, params.lock_device),
        ).fetchone()
        if row is None:
            return "another active job"
        return f"{row[0]} (run {row[1]})"

    def _register_emitted_artifacts(artifacts_file: Path) -> None:
        if active_recorder is None or not artifacts_file.exists():
            return
        for raw_line in artifacts_file.read_text(encoding="utf-8").splitlines():
            if not raw_line.strip():
                continue
            try:
                rec_art = json.loads(raw_line)
                art_kind = str(rec_art.get("kind") or "summary")
                art_path = Path(str(rec_art.get("path") or ""))
                if art_path.is_file():
                    active_recorder.register_artifact(run_id, kind=art_kind, path=art_path)  # type: ignore[arg-type]
            except (ValueError, OSError):
                continue

    def _run_with_recorder(extra_env: dict[str, str], artifacts_file: Path) -> tuple[bool, dict[str, Any]]:
        if active_recorder is not None:
            active_recorder.open_run(
                run_id=run_id,
                workflow_id=workflow_id or None,
                kind=params.kind,
                fcr_id=params.fcr_id,
                device_id=params.device_id,
                trigger="portal",
                actor=actor,
            )
        steps = Steps(
            dry_run=params.dry_run,
            on_line=_on_line,
            cancel_event=cancel_event,
            recorder=active_recorder,
            run_id=run_id if active_recorder is not None else None,
            extra_env=extra_env,
        )
        try:
            ok_res, doc_res = steps.run(title, spec.filename, clean_args)
            _register_emitted_artifacts(artifacts_file)
        except BaseException:
            # Never leave the run "running" in the portal when the step itself blew up.
            if active_recorder is not None:
                active_recorder.finish_run(
                    run_id, status="failed", summary={"error": "The worker step raised an exception."}
                )
            raise
        if active_recorder is not None:
            active_recorder.finish_run(
                run_id,
                status="cancelled" if cancel_event.is_set() else ("ok" if ok_res else "failed"),
                summary=_redact_obj(doc_res),
            )
        return ok_res, doc_res

    def _execute_steps() -> tuple[bool, dict[str, Any]]:
        with tempfile.NamedTemporaryFile(
            mode="w+", prefix="gai-art-", suffix=".jsonl", delete=False, encoding="utf-8"
        ) as tf:
            artifacts_file = Path(tf.name)
        extra_env = {"GAI_WORKER_ARTIFACTS_FILE": str(artifacts_file)}
        db_dsn = getattr(runtime.run_recorder, "_dsn", None) or os.environ.get("GAI_DATABASE_URL")
        try:
            if params.lock_device and db_dsn:
                clean_dsn = str(db_dsn).replace("postgresql+psycopg://", "postgresql://")
                with psycopg.connect(clean_dsn, autocommit=True) as lock_conn:
                    try:
                        with device_lock(lock_conn, "device", params.lock_device, wait_s=0):
                            return _run_with_recorder(extra_env, artifacts_file)
                    except DeviceBusyError:
                        holder_desc = _lookup_holder(lock_conn)
                        busy_msg = f"Device '{params.lock_device}' is busy (held by {holder_desc})."
                        if active_recorder is not None:
                            active_recorder.open_run(
                                run_id=run_id,
                                workflow_id=workflow_id or None,
                                kind=params.kind,
                                fcr_id=params.fcr_id,
                                device_id=params.device_id,
                                trigger="portal",
                                actor=actor,
                            )
                            active_recorder.record_line(
                                run_id, step_no=None, seq=1, text=busy_msg, script=spec.filename
                            )
                            active_recorder.finish_run(
                                run_id, status="failed", summary={"error": busy_msg}
                            )
                        _safe_publish(
                            runtime.publisher,
                            channel,
                            ValkeyStepEvent(
                                seq=1,
                                type="result",
                                run_id=run_id,
                                attempt=info.attempt,
                                script=spec.filename,
                                ts=_utc_iso(),
                                ok=False,
                                exit_code=1,
                                text=busy_msg,
                            ),
                        )
                        raise ApplicationError(busy_msg, type="DeviceBusyError", non_retryable=True) from None
            return _run_with_recorder(extra_env, artifacts_file)
        finally:
            artifacts_file.unlink(missing_ok=True)

    stop_heartbeat = asyncio.Event()

    async def _heartbeat_loop() -> None:
        while not stop_heartbeat.is_set():
            activity.heartbeat({"attempt": info.attempt, "lines": seq_box[0]})
            try:
                await asyncio.wait_for(stop_heartbeat.wait(), timeout=runtime.heartbeat_interval_seconds)
            except TimeoutError:
                continue

    hb_task = asyncio.create_task(_heartbeat_loop())
    exec_task = asyncio.create_task(asyncio.to_thread(_execute_steps))
    start_mono = time.monotonic()
    if runtime.metrics is not None:
        runtime.metrics.record_started(spec.filename)
    try:
        ok, raw_doc = await exec_task
    except asyncio.CancelledError:
        cancel_event.set()
        with contextlib.suppress(TimeoutError, asyncio.CancelledError, OSError):
            await asyncio.wait_for(exec_task, timeout=3.0)
        if runtime.metrics is not None:
            runtime.metrics.record_completed(spec.filename, "interrupted", time.monotonic() - start_mono)
        raise
    except Exception:
        if runtime.metrics is not None:
            runtime.metrics.record_completed(spec.filename, "failed", time.monotonic() - start_mono)
        raise
    finally:
        stop_heartbeat.set()
        with contextlib.suppress(asyncio.CancelledError):
            await hb_task

    if cancel_event.is_set():
        if runtime.metrics is not None:
            runtime.metrics.record_completed(spec.filename, "interrupted", time.monotonic() - start_mono)
        raise asyncio.CancelledError()

    safe_doc = _redact_obj(raw_doc)
    exit_code = 0 if ok else int(safe_doc.get("exit_code") or 1)
    seq_box[0] += 1
    _safe_publish(
        runtime.publisher,
        channel,
        ValkeyStepEvent(
            seq=seq_box[0],
            type="result",
            run_id=run_id,
            attempt=info.attempt,
            script=spec.filename,
            ts=_utc_iso(),
            ok=ok,
            exit_code=exit_code,
            text=f"{'completed' if ok else 'failed'} (exit_code={exit_code})",
        ),
    )

    output = ScriptRunOutput(
        run_id=run_id,
        script=spec.filename,
        ok=ok,
        exit_code=exit_code,
        result=safe_doc,
        channel=channel,
        step_lines_published=seq_box[0],
    )
    complete_detail: dict[str, Any] = {
        "run_id": run_id,
        "workflow_id": workflow_id,
        "attempt": info.attempt,
        "exit_code": exit_code,
        "ok": ok,
        "channel": channel,
    }
    await asyncio.to_thread(
        runtime.ledger.complete_attempt,
        execution_key,
        output=output,
        actor=actor,
        actor_type=actor_type,
        detail=complete_detail,
    )
    if runtime.metrics is not None:
        runtime.metrics.record_completed(
            spec.filename,
            "succeeded" if ok else "failed",
            time.monotonic() - start_mono,
        )
    return output


@activity.defn(name="run_script")
async def run_script(params: ScriptRunInput) -> ScriptRunOutput:
    """Temporal activity entrypoint delegating to the configured ``WorkerRuntime``."""
    return await run_script_with_runtime(params, get_default_runtime())


# ---------------------------------------------------------------------------
# WP-20 T9: Fan-out backup/show device activities & schedule reconciliation
# ---------------------------------------------------------------------------


@dataclass
class BackupWorkerRuntime:
    """Injected runtime dependencies for ``BackupJob`` activities."""

    store: Any  # BackupJobStoreProtocol
    publisher: StepPublisher = field(default_factory=NullStepPublisher)
    run_recorder: DbRecorder | None = None
    configs_root: Path | None = None
    heartbeat_interval_seconds: float = 5.0
    lock_provider: Callable[[Any], Any] | None = None
    transport_factory: Callable[[Any], Any] | None = None
    temporal_address: str = "127.0.0.1:7233"
    temporal_namespace: str = "gai"
    database_url: str | None = None
    gai_tz: str = "UTC"
    netbox_url: str | None = None
    netbox_token_ref: str = "netbox"  # noqa: S105


_default_backup_runtime: BackupWorkerRuntime | None = None


def configure_default_backup_runtime(runtime: BackupWorkerRuntime) -> None:
    """Set the module-level runtime used when Temporal invokes backup activities."""
    global _default_backup_runtime
    _default_backup_runtime = runtime


def get_default_backup_runtime() -> BackupWorkerRuntime:
    """Return configured ``BackupWorkerRuntime`` or construct from environment settings."""
    if _default_backup_runtime is not None:
        return _default_backup_runtime
    from gai.backups.runner import PostgresBackupJobStore
    from gai.worker.models import WorkerSettings

    cfg = WorkerSettings.from_env()
    if not cfg.database_url:
        raise RuntimeError("BackupWorkerRuntime is not configured and GAI_DATABASE_URL is unset.")
    from gai.runs import DbRecorder

    return BackupWorkerRuntime(
        store=PostgresBackupJobStore(cfg.database_url),
        publisher=NullStepPublisher(),
        run_recorder=DbRecorder(cfg.database_url, publisher=NullStepPublisher()),
        heartbeat_interval_seconds=cfg.heartbeat_interval_seconds,
        temporal_address=cfg.temporal_address,
        temporal_namespace=cfg.temporal_namespace,
        database_url=cfg.database_url,
        gai_tz=cfg.gai_tz,
        netbox_url=cfg.netbox_url,
        netbox_token_ref=cfg.netbox_token_ref,
    )


def _record_run_progress_line(
    runtime: BackupWorkerRuntime,
    run_id: str,
    *,
    text: str,
    script: str,
) -> None:
    rec = runtime.run_recorder
    if rec is None:
        return
    if hasattr(rec, "append_line"):
        rec.append_line(run_id, step_no=1, text=text, script=script)
    else:
        rec.record_line(run_id, step_no=1, seq=1, text=text, script=script)


async def prepare_backup_job_with_runtime(
    params: BackupJobInput,
    runtime: BackupWorkerRuntime,
) -> BackupJobPrepared:
    """Resolve targets, open ``gai.runs``, and create ``backup_jobs`` + ``queued`` device rows."""
    from gai.backups.runner import resolve_targets
    from gai.drivers.common import normalise_platform_name
    from gai.worker.models import BackupJobPrepared

    info = activity.info()
    workflow_id = info.workflow_id or ""
    run_id = params.run_id or str(uuid.uuid4())
    replay_root = Path(params.replay_dir) if params.replay_dir else None

    def _prepare_sync() -> BackupJobPrepared:
        targets = resolve_targets(
            store=runtime.store,
            selector=dict(params.selector) if params.selector else None,
            device_names=params.device_names,
            device_ids=params.device_ids,
            all_targets=bool(
                params.all_targets
                or (not params.selector and not params.device_names and not params.device_ids)
            ),
            replay_root=replay_root,
        )
        cmd_set_id = params.command_set_id
        cmd_set_name = params.command_set_name
        if params.kind == "show" and cmd_set_name is None and cmd_set_id is not None:
            for t in targets:
                cs = runtime.store.resolve_command_set(cmd_set_id, normalise_platform_name(t.platform))
                if cs is not None:
                    cmd_set_name = cs.name
                    break

        if runtime.run_recorder is not None:
            runtime.run_recorder.open_run(
                run_id=run_id,
                workflow_id=workflow_id or None,
                kind="script",
                trigger=params.trigger,
                actor=params.actor,
            )
            runtime.run_recorder.start_step(
                run_id,
                step_no=1,
                title=f"Backup job ({params.kind}) across {len(targets)} target(s)",
                script="device-backups-run.py" if params.kind == "config" else "device-show-commands-run.py",
                command_line=f"BackupJob kind={params.kind} trigger={params.trigger} targets={len(targets)}",
            )

        job_id, jd_ids = runtime.store.create_job(
            kind=params.kind,
            trigger=params.trigger,
            actor=params.actor,
            requested_device_count=len(targets),
            schedule_id=params.schedule_id,
            command_set_id=cmd_set_id,
            run_id=run_id,
            targets=targets,
        )
        _record_run_progress_line(
            runtime,
            run_id,
            text=f"Queued backup job #{job_id} ({params.kind}) for {len(targets)} target(s)",
            script="BackupJob",
        )
        return BackupJobPrepared(
            job_id=job_id,
            run_id=run_id,
            kind=params.kind,
            backup_kind=params.backup_kind,
            command_set_id=cmd_set_id,
            command_set_name=cmd_set_name,
            targets=targets,
            job_device_ids=jd_ids,
        )

    return await asyncio.to_thread(_prepare_sync)


async def run_backup_device_with_runtime(
    params: BackupDeviceActivityInput,
    runtime: BackupWorkerRuntime,
) -> BackupDeviceActivityOutput:
    """Execute one device backup/show activity with heartbeats and clean session close on cancel."""
    from gai.backups.runner import run_single_device_backup, run_single_device_show
    from gai.configstore import default_configs_root
    from gai.worker.models import BackupDeviceActivityOutput

    info = activity.info()
    root = runtime.configs_root or default_configs_root()
    cancel_event = threading.Event()
    driver_lock = threading.Lock()
    active_driver_box: list[Any] = [None]

    def _on_driver(drv: Any) -> None:
        with driver_lock:
            active_driver_box[0] = drv

    def _close_active_driver() -> None:
        with driver_lock:
            drv = active_driver_box[0]
        if drv is not None:
            with contextlib.suppress(Exception):
                drv.close()

    def _execute_device() -> BackupDeviceActivityOutput:
        runtime.store.mark_device_running(params.job_device_id)
        cmd_lookup: str | int | None = params.command_set_name or params.command_set_id
        if params.kind == "config":
            out = run_single_device_backup(
                params.target,
                store=runtime.store,
                backup_kind=params.backup_kind,
                configs_root=root,
                actor=params.actor,
                dry_run=params.dry_run,
                cancel_event=cancel_event,
                lock_provider=runtime.lock_provider,
                transport_factory=runtime.transport_factory,
                on_driver_created=_on_driver,
            )
        else:
            out = run_single_device_show(
                params.target,
                job_id=params.job_id,
                store=runtime.store,
                command_set_name=cmd_lookup,
                configs_root=root,
                dry_run=params.dry_run,
                cancel_event=cancel_event,
                lock_provider=runtime.lock_provider,
                transport_factory=runtime.transport_factory,
                on_driver_created=_on_driver,
            )
        runtime.store.finish_device(
            params.job_device_id,
            status=out.status,
            error_class=out.error_class,
            error_message=out.error_message,
            version_id=out.version_id,
        )
        line = f"{params.target.name} [{params.target.platform}] {out.status}: {out.summary}"
        _record_run_progress_line(runtime, params.run_id, text=line, script="BackupJob")
        return BackupDeviceActivityOutput(
            device_name=out.device_name,
            site=out.site,
            status=out.status,
            error_class=out.error_class,
            error_message=out.error_message,
            version_id=out.version_id,
            summary=out.summary,
        )

    stop_hb = asyncio.Event()

    async def _hb_loop() -> None:
        while not stop_hb.is_set():
            activity.heartbeat({"device": params.target.name, "attempt": info.attempt})
            try:
                await asyncio.wait_for(stop_hb.wait(), timeout=runtime.heartbeat_interval_seconds)
            except TimeoutError:
                continue

    hb_task = asyncio.create_task(_hb_loop())
    exec_task = asyncio.create_task(asyncio.to_thread(_execute_device))
    try:
        return await exec_task
    except asyncio.CancelledError:
        cancel_event.set()
        _close_active_driver()
        with contextlib.suppress(TimeoutError, asyncio.CancelledError, OSError):
            await asyncio.wait_for(exec_task, timeout=3.0)
        _close_active_driver()
        await asyncio.to_thread(
            runtime.store.finish_device,
            params.job_device_id,
            status="failed",
            error_class="cancelled",
            error_message="Cancelled",
        )
        await asyncio.to_thread(
            _record_run_progress_line,
            runtime,
            params.run_id,
            text=f"{params.target.name} [{params.target.platform}] failed: cancelled",
            script="BackupJob",
        )
        return BackupDeviceActivityOutput(
            device_name=params.target.name,
            site=params.target.site,
            status="failed",
            error_class="cancelled",
            error_message="Cancelled",
            summary="failed (cancelled)",
        )
    finally:
        stop_hb.set()
        with contextlib.suppress(asyncio.CancelledError):
            await hb_task


async def finalize_backup_job_with_runtime(
    params: FinalizeBackupJobInput,
    runtime: BackupWorkerRuntime,
) -> BackupJobOutput:
    """Close remaining queued device rows on cancel, finalize ``backup_jobs``, and finish ``gai.runs``."""
    from gai.worker.models import BackupJobOutput

    def _finalize_sync() -> BackupJobOutput:
        outcomes_by_name = {o.device_name: o for o in params.outcomes}
        if params.cancelled:
            for t in params.all_targets:
                if t.name not in outcomes_by_name and t.name in params.job_device_ids:
                    runtime.store.finish_device(
                        params.job_device_ids[t.name],
                        status="failed",
                        error_class="cancelled",
                        error_message="Cancelled",
                    )

        stored = sum(1 for o in params.outcomes if o.status == "stored")
        unchanged = sum(1 for o in params.outcomes if o.status == "unchanged")
        failed = sum(1 for o in params.outcomes if o.status == "failed")
        skipped_busy = sum(1 for o in params.outcomes if o.status == "skipped_busy")
        unsupported = sum(1 for o in params.outcomes if o.status == "unsupported")
        total = max(len(params.all_targets), len(params.outcomes))
        if params.cancelled:
            failed = max(failed, total - stored - unchanged - skipped_busy - unsupported)

        if params.cancelled:
            job_status: Literal["succeeded", "partial", "failed", "cancelled"] = "cancelled"
            run_status: Literal["ok", "partial", "failed", "cancelled"] = "cancelled"
            exit_code = 1
        elif failed == 0:
            job_status = "succeeded"
            run_status = "ok"
            exit_code = 0
        elif failed == total and total > 0:
            job_status = "failed"
            run_status = "failed"
            exit_code = 1
        else:
            job_status = "partial"
            run_status = "partial"
            exit_code = 2

        runtime.store.finish_job(params.job_id, status=job_status)
        if runtime.run_recorder is not None:
            runtime.run_recorder.finish_step(
                params.run_id,
                step_no=1,
                status=run_status,
                result={
                    "job_id": params.job_id,
                    "status": job_status,
                    "stored": stored,
                    "unchanged": unchanged,
                    "failed": failed,
                    "skipped_busy": skipped_busy,
                    "unsupported": unsupported,
                },
            )
            runtime.run_recorder.finish_run(
                params.run_id,
                status=run_status,
                summary={
                    "job_id": params.job_id,
                    "status": job_status,
                    "total_devices": total,
                    "stored": stored,
                    "unchanged": unchanged,
                    "failed": failed,
                },
            )
        return BackupJobOutput(
            job_id=params.job_id,
            run_id=params.run_id,
            status=job_status,
            exit_code=exit_code,
            total_devices=total,
            stored=stored,
            unchanged=unchanged,
            failed=failed,
            skipped_busy=skipped_busy,
            unsupported=unsupported,
        )

    return await asyncio.to_thread(_finalize_sync)


async def reconcile_schedules_with_runtime(
    runtime: BackupWorkerRuntime,
    *,
    client: Any | None = None,
) -> dict[str, int]:
    """Connect to Temporal and Postgres and reconcile ``gai.backup_schedules``."""
    from temporalio.client import Client
    from temporalio.contrib.pydantic import pydantic_data_converter

    from gai.worker.schedules import reconcile_backup_schedules

    if not runtime.database_url:
        raise RuntimeError("GAI_DATABASE_URL is required for schedule reconciliation")
    temporal_client = client
    if temporal_client is None:
        temporal_client = await Client.connect(
            runtime.temporal_address,
            namespace=runtime.temporal_namespace,
            data_converter=pydantic_data_converter,
        )
    clean_dsn = runtime.database_url.replace("postgresql+psycopg://", "postgresql://")

    def _load_and_reconcile_prep() -> tuple[list[Any], dict[str, str]]:
        from gai.worker.schedules import (
            _fetch_netbox_site_timezones,
            _load_sites_from_db,
            load_active_schedules,
            resolve_site_timezones,
        )

        with psycopg.connect(clean_dsn, autocommit=True) as conn:
            rows = load_active_schedules(conn)
            sites = _load_sites_from_db(conn)
        nb_tzs = _fetch_netbox_site_timezones(runtime.netbox_url, runtime.netbox_token_ref)
        site_tz_map = resolve_site_timezones(sites, nb_tzs, default_tz=runtime.gai_tz)
        return rows, site_tz_map

    rows, site_tz_map = await asyncio.to_thread(_load_and_reconcile_prep)
    return await reconcile_backup_schedules(
        temporal_client,
        rows,
        site_tz_map=site_tz_map,
        default_tz=runtime.gai_tz,
    )


@activity.defn(name="prepare_backup_job")
async def prepare_backup_job(params: BackupJobInput) -> BackupJobPrepared:
    """Temporal activity preparing a backup/show job."""
    return await prepare_backup_job_with_runtime(params, get_default_backup_runtime())


@activity.defn(name="run_backup_device")
async def run_backup_device(params: BackupDeviceActivityInput) -> BackupDeviceActivityOutput:
    """Temporal activity backing up or running show commands on one device."""
    return await run_backup_device_with_runtime(params, get_default_backup_runtime())


@activity.defn(name="finalize_backup_job")
async def finalize_backup_job(params: FinalizeBackupJobInput) -> BackupJobOutput:
    """Temporal activity finalizing a backup/show job."""
    return await finalize_backup_job_with_runtime(params, get_default_backup_runtime())


@activity.defn(name="reconcile_schedules_activity")
async def reconcile_schedules_activity(_inp: Any) -> dict[str, int]:
    """Temporal activity reconciling ``gai.backup_schedules`` with Temporal schedules."""
    return await reconcile_schedules_with_runtime(get_default_backup_runtime())
