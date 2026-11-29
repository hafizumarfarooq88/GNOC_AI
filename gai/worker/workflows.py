"""Deterministic Temporal workflows for executing GAI platform scripts."""
from __future__ import annotations

from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy

with workflow.unsafe.imports_passed_through():
    from gai.worker.activities import run_script
    from gai.worker.models import SCRIPT_TASK_QUEUE, ScriptRunInput, ScriptRunOutput

ACTIVITY_START_TO_CLOSE_TIMEOUT = timedelta(minutes=15)
ACTIVITY_HEARTBEAT_TIMEOUT = timedelta(seconds=20)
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
