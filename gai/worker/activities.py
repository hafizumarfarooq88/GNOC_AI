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
from collections.abc import Mapping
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
from gai.worker.models import ScriptRunInput, ScriptRunOutput, ValkeyStepEvent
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
