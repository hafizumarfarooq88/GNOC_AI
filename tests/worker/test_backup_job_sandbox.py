"""T12 lab gate D-1: BackupJob must complete under the worker's real workflow sandbox.

The earlier workflow tests ran without the sandbox, so they never saw the sandbox load
gai.backups.models a second time (BackupTarget from the workflow was then "not an instance of
BackupTarget" in FinalizeBackupJobInput and every portal, Retry or scheduled backup crashed).
This test uses gai.worker.main.workflow_runner(), the runner the real worker uses, with stub
activities: no database, no devices.
"""
from __future__ import annotations

import asyncio
import uuid

import pytest
from temporalio import activity
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.worker import Worker

from gai.backups.models import BackupTarget
from gai.worker.main import workflow_runner
from gai.worker.models import (
    SCRIPT_TASK_QUEUE,
    BackupDeviceActivityInput,
    BackupDeviceActivityOutput,
    BackupJobInput,
    BackupJobOutput,
    BackupJobPrepared,
    FinalizeBackupJobInput,
)
from gai.worker.workflows import BackupJob


@activity.defn(name="prepare_backup_job")
async def _prepare(inp: BackupJobInput) -> BackupJobPrepared:
    targets = [BackupTarget(target_type="device", target_id=1, name="sw-1", platform="ios", site="DC1")]
    return BackupJobPrepared(job_id=1, run_id=str(uuid.uuid4()), kind="config", backup_kind="running",
                             targets=targets, job_device_ids={"sw-1": 1})


@activity.defn(name="run_backup_device")
async def _run_device(inp: BackupDeviceActivityInput) -> BackupDeviceActivityOutput:
    return BackupDeviceActivityOutput(device_name=inp.target.name, site=inp.target.site,
                                      status="stored", version_id=1)


@activity.defn(name="finalize_backup_job")
async def _finalize(inp: FinalizeBackupJobInput) -> BackupJobOutput:
    return BackupJobOutput(job_id=inp.job_id, run_id=inp.run_id, status="succeeded", exit_code=0,
                           total_devices=len(inp.outcomes), stored=len(inp.outcomes))


async def _run() -> BackupJobOutput:
    from temporalio.testing import WorkflowEnvironment

    try:
        env = await WorkflowEnvironment.start_time_skipping(data_converter=pydantic_data_converter)
    except Exception as exc:  # noqa: BLE001 - visible skip when the test server cannot start
        pytest.skip(f"Temporal test server unavailable: {exc}")
    async with env:
        async with Worker(env.client, task_queue=SCRIPT_TASK_QUEUE, workflows=[BackupJob],
                          workflow_runner=workflow_runner(), activities=[_prepare, _run_device, _finalize]):
            return await asyncio.wait_for(
                env.client.execute_workflow(
                    BackupJob.run,
                    BackupJobInput(kind="config", backup_kind="running", trigger="portal", actor="qa",
                                   parallel=2, per_site_limit=2),
                    id=f"sandbox-{uuid.uuid4().hex}", task_queue=SCRIPT_TASK_QUEUE,
                ),
                60,
            )


def test_backup_job_completes_under_the_real_workflow_sandbox() -> None:
    out = asyncio.run(_run())
    assert out.status == "succeeded"
    assert out.stored == 1
