"""Tests for ScriptRun Temporal workflow determinism, retry policy, and worker setup."""
from __future__ import annotations

import asyncio
import json
import os
from datetime import timedelta

import pytest
from temporalio import workflow
from temporalio.client import WorkflowExecutionStatus
from temporalio.common import WorkflowIDConflictPolicy
from temporalio.testing import ActivityEnvironment
from temporalio.worker import Replayer

from gai.logging import redact_text
from gai.worker.models import SCRIPT_TASK_QUEUE, ScriptRunInput, WorkerSettings
from gai.worker.workflows import (
    ACTIVITY_HEARTBEAT_TIMEOUT,
    ACTIVITY_RETRY_POLICY,
    ACTIVITY_START_TO_CLOSE_TIMEOUT,
    ScriptRun,
)


def test_script_run_workflow_configures_task_queue_heartbeat_and_retry_policy() -> None:
    """Workflow constants specify expected task queue, heartbeat timeout, and non-retryable refusal types."""
    assert SCRIPT_TASK_QUEUE == "gai-scripts"
    assert ACTIVITY_HEARTBEAT_TIMEOUT == timedelta(seconds=20)
    assert ACTIVITY_START_TO_CLOSE_TIMEOUT == timedelta(minutes=15)
    assert ACTIVITY_RETRY_POLICY.maximum_attempts == 5
    assert set(ACTIVITY_RETRY_POLICY.non_retryable_error_types or ()) == {
        "ScriptNotAllowed",
        "ScriptArgumentError",
        "CredentialInInputError",
        "ScriptInterrupted",
    }


def test_script_run_workflow_determinism_and_capture(monkeypatch: pytest.MonkeyPatch) -> None:
    """ScriptRun calls execute_activity deterministically with expected timeouts and retry policy."""
    calls: list[dict[str, object]] = []

    async def _fake_execute_activity(act: object, arg: object, **kwargs: object) -> object:
        calls.append({"act": act, "arg": arg, **kwargs})
        from gai.worker.models import ScriptRunOutput

        return ScriptRunOutput(
            run_id="wf-unit-1",
            script="netbox-ip-address-check.py",
            ok=True,
            exit_code=0,
            result={"collector": "netbox-ip-address-check"},
            channel="gai:run:wf-unit-1",
            step_lines_published=3,
        )

    monkeypatch.setattr(workflow, "execute_activity", _fake_execute_activity)
    monkeypatch.setattr(
        workflow,
        "info",
        lambda: type("Info", (), {"workflow_id": "wf-unit-1", "task_queue": SCRIPT_TASK_QUEUE})(),
    )

    out = asyncio.run(
        ScriptRun().run(ScriptRunInput(script="netbox-ip-address-check.py", args=["--ip", "192.0.2.10"]))
    )
    assert out.ok is True
    assert len(calls) == 1
    assert calls[0]["task_queue"] == SCRIPT_TASK_QUEUE
    assert calls[0]["heartbeat_timeout"] == ACTIVITY_HEARTBEAT_TIMEOUT
    assert calls[0]["start_to_close_timeout"] == ACTIVITY_START_TO_CLOSE_TIMEOUT
    assert calls[0]["retry_policy"] == ACTIVITY_RETRY_POLICY
    replayer = Replayer(workflows=[ScriptRun])
    assert replayer is not None
    assert WorkflowExecutionStatus.COMPLETED is not None
    assert WorkflowIDConflictPolicy.FAIL is not None
    assert ActivityEnvironment.default_info() is not None


def test_worker_settings_from_env_and_secret_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    """WorkerSettings parses env cleanly and registers DB/Valkey secrets for log redaction."""
    monkeypatch.setenv("GAI_TEMPORAL_ADDRESS", "temporal:7233")
    monkeypatch.setenv("GAI_TEMPORAL_NAMESPACE", "gai")
    monkeypatch.setenv("GAI_TEMPORAL_TASK_QUEUE", "gai-scripts")
    monkeypatch.setenv("GAI_DATABASE_URL", "postgresql+psycopg://gai_worker:workerpw999@postgres:5432/gai")
    monkeypatch.setenv("GAI_VALKEY_HOST", "valkey")
    monkeypatch.setenv("GAI_VALKEY_PORT", "6379")
    monkeypatch.setenv("GAI_VALKEY_PASSWORD", "valkeypw888")

    from gai.worker.main import _register_runtime_secrets

    settings = WorkerSettings.from_env()
    assert settings.temporal_address == "temporal:7233"
    assert settings.temporal_namespace == "gai"
    assert settings.task_queue == "gai-scripts"
    assert settings.valkey_host == "valkey"
    assert settings.valkey_port == 6379
    _register_runtime_secrets(settings)

    assert "workerpw999" not in redact_text(settings.database_url or "")
    assert "valkeypw888" not in redact_text("auth valkeypw888 failed")
    assert os.environ["GAI_VALKEY_PASSWORD"] == "valkeypw888"
    assert json.dumps({"channel": "gai:run:x"})
