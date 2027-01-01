"""Deterministic Temporal workflows for executing GAI platform scripts and backup jobs."""
from __future__ import annotations

import asyncio
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError, CancelledError

with workflow.unsafe.imports_passed_through():
    from gai.worker.activities import (
        finalize_backup_job,
        prepare_backup_job,
        reconcile_schedules_activity,
        run_backup_device,
        run_script,
    )
    from gai.worker.models import (
        SCRIPT_TASK_QUEUE,
        BackupDeviceActivityInput,
        BackupDeviceActivityOutput,
        BackupJobInput,
        BackupJobOutput,
        BackupJobPrepared,
        FinalizeBackupJobInput,
        ReconcileSchedulesInput,
        ScriptRunInput,
        ScriptRunOutput,
    )

ACTIVITY_START_TO_CLOSE_TIMEOUT = timedelta(minutes=15)
ACTIVITY_HEARTBEAT_TIMEOUT = timedelta(seconds=20)
BACKUP_PREPARE_TIMEOUT = timedelta(minutes=2)
BACKUP_DEVICE_TIMEOUT = timedelta(minutes=10)
BACKUP_FINALIZE_TIMEOUT = timedelta(minutes=2)
RECONCILE_SCHEDULES_TIMEOUT = timedelta(minutes=2)
ACTIVITY_RETRY_POLICY = RetryPolicy(
    initial_interval=timedelta(seconds=1),
    backoff_coefficient=2.0,
    maximum_interval=timedelta(seconds=30),
    maximum_attempts=5,
    non_retryable_error_types=[
        "ScriptNotAllowed",
        "ScriptArgumentError",
        "CredentialInInputError",
        "ScriptInterrupted",
    ],
)
BACKUP_DEVICE_RETRY_POLICY = RetryPolicy(
    initial_interval=timedelta(seconds=2),
    backoff_coefficient=2.0,
    maximum_interval=timedelta(seconds=10),
    maximum_attempts=2,
)


@workflow.defn(name="ScriptRun")
class ScriptRun:
    """Single-activity Temporal workflow executing an allowlisted GAI script."""

    @workflow.run
    async def run(self, params: ScriptRunInput) -> ScriptRunOutput:
        """Execute ``run_script`` with bounded heartbeats and safe retry policy."""
        return await workflow.execute_activity(
            run_script,
            params,
            task_queue=SCRIPT_TASK_QUEUE,
            start_to_close_timeout=ACTIVITY_START_TO_CLOSE_TIMEOUT,
            heartbeat_timeout=timedelta(seconds=params.heartbeat_timeout_seconds),
            retry_policy=ACTIVITY_RETRY_POLICY,
        )


@workflow.defn(name="BackupJob")
class BackupJob:
    """Fan-out Temporal workflow backing up or running show commands across devices."""

    @workflow.run
    async def run(self, params: BackupJobInput) -> BackupJobOutput:
        """Prepare job, dispatch bounded per-device activities, and finalize outcomes."""
        prepared: BackupJobPrepared = await workflow.execute_activity(
            prepare_backup_job,
            params,
            task_queue=SCRIPT_TASK_QUEUE,
            start_to_close_timeout=BACKUP_PREPARE_TIMEOUT,
            retry_policy=RetryPolicy(maximum_attempts=2),
        )

        global_sem = asyncio.Semaphore(max(1, params.parallel))
        site_sems: dict[str, asyncio.Semaphore] = {}

        def _site_sem(site: str | None) -> asyncio.Semaphore:
            key = site or "__default__"
            sem = site_sems.get(key)
            if sem is None:
                sem = asyncio.Semaphore(max(1, params.per_site_limit))
                site_sems[key] = sem
            return sem

        async def _run_one(target_idx: int) -> BackupDeviceActivityOutput:
            target = prepared.targets[target_idx]
            job_device_id = prepared.job_device_ids[target.name]
            site_sem = _site_sem(target.site)
            async with global_sem:
                async with site_sem:
                    act_input = BackupDeviceActivityInput(
                        job_id=prepared.job_id,
                        job_device_id=job_device_id,
                        run_id=prepared.run_id,
                        kind=prepared.kind,
                        backup_kind=prepared.backup_kind,
                        command_set_id=prepared.command_set_id,
                        command_set_name=prepared.command_set_name,
                        target=target,
                        actor=params.actor,
                        dry_run=params.dry_run,
                    )
                    return await workflow.execute_activity(
                        run_backup_device,
                        act_input,
                        task_queue=SCRIPT_TASK_QUEUE,
                        start_to_close_timeout=BACKUP_DEVICE_TIMEOUT,
                        heartbeat_timeout=timedelta(seconds=params.heartbeat_timeout_seconds),
                        retry_policy=BACKUP_DEVICE_RETRY_POLICY,
                        cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
                    )

        tasks = [asyncio.create_task(_run_one(idx)) for idx in range(len(prepared.targets))]
        outcomes: list[BackupDeviceActivityOutput] = []
        cancelled = False

        try:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for idx, res in enumerate(results):
                target = prepared.targets[idx]
                if isinstance(res, BackupDeviceActivityOutput):
                    outcomes.append(res)
                elif isinstance(res, (CancelledError, asyncio.CancelledError)) or (
                    isinstance(res, ActivityError) and isinstance(res.cause, CancelledError)
                ):
                    cancelled = True
                    outcomes.append(
                        BackupDeviceActivityOutput(
                            device_name=target.name,
                            site=target.site,
                            status="failed",
                            error_class="cancelled",
                            error_message="Cancelled",
                            summary="failed (cancelled)",
                        )
                    )
                elif isinstance(res, BaseException):
                    outcomes.append(
                        BackupDeviceActivityOutput(
                            device_name=target.name,
                            site=target.site,
                            status="failed",
                            error_class=type(res).__name__,
                            error_message=str(res)[:500],
                            summary=f"failed ({type(res).__name__})",
                        )
                    )
                else:
                    res_type = f"{type(res).__module__}.{type(res).__qualname__}"
                    if workflow.in_workflow():
                        workflow.logger.error(
                            "BackupJob received unexpected result type %s for target %s",
                            res_type,
                            target.name,
                        )
                    outcomes.append(
                        BackupDeviceActivityOutput(
                            device_name=target.name,
                            site=target.site,
                            status="failed",
                            error_class="UnexpectedActivityResult",
                            error_message=f"Unexpected activity result type: {res_type}"[:500],
                            summary=f"failed (unexpected result type {type(res).__name__})",
                        )
                    )
        except asyncio.CancelledError:
            cancelled = True
            for task in tasks:
                if not task.done():
                    task.cancel()
            settled = await asyncio.gather(*tasks, return_exceptions=True)
            for idx, res in enumerate(settled):
                target = prepared.targets[idx]
                if isinstance(res, BackupDeviceActivityOutput):
                    outcomes.append(res)
                else:
                    outcomes.append(
                        BackupDeviceActivityOutput(
                            device_name=target.name,
                            site=target.site,
                            status="failed",
                            error_class="cancelled",
                            error_message="Cancelled",
                            summary="failed (cancelled)",
                        )
                    )

        final_out: BackupJobOutput = await workflow.execute_activity(
            finalize_backup_job,
            FinalizeBackupJobInput(
                job_id=prepared.job_id,
                run_id=prepared.run_id,
                outcomes=outcomes,
                cancelled=cancelled,
                all_targets=prepared.targets,
                job_device_ids=prepared.job_device_ids,
            ),
            task_queue=SCRIPT_TASK_QUEUE,
            start_to_close_timeout=BACKUP_FINALIZE_TIMEOUT,
            retry_policy=RetryPolicy(maximum_attempts=3),
        )
        if cancelled:
            raise asyncio.CancelledError("BackupJob cancelled")
        return final_out


@workflow.defn(name="ReconcileBackupSchedules")
class ReconcileBackupSchedules:
    """Reconcile ``gai.backup_schedules`` rows into Temporal schedules."""

    @workflow.run
    async def run(self, params: ReconcileSchedulesInput) -> dict[str, int]:
        """Trigger immediate schedule reconciliation in the worker runtime."""
        return await workflow.execute_activity(
            reconcile_schedules_activity,
            params,
            task_queue=SCRIPT_TASK_QUEUE,
            start_to_close_timeout=RECONCILE_SCHEDULES_TIMEOUT,
            retry_policy=RetryPolicy(maximum_attempts=3),
        )
