"""Offline worker tests for WP-10 T5 Prometheus metrics and C3 pre-zeroing."""
from __future__ import annotations

import asyncio

import pytest
from prometheus_client import CollectorRegistry, generate_latest
from temporalio.exceptions import ApplicationError
from temporalio.testing import ActivityEnvironment

from gai.worker.activities import WorkerRuntime, run_script_with_runtime
from gai.worker.allowlist import ALLOWED_SCRIPTS
from gai.worker.ledger import MemoryExecutionLedger
from gai.worker.metrics import WorkerMetrics
from gai.worker.models import ScriptRunInput
from gai.worker.valkey_pub import MemoryStepPublisher


def test_worker_metrics_pre_zeros_allowlisted_scripts_and_tracks_outcomes() -> None:
    """C3 & C2: Every allowlisted script x outcome starts at 0, increments cleanly, and tracks RQ workers."""
    registry = CollectorRegistry()

    class _FakeValkey:
        def __init__(self, count: int) -> None:
            self.count = count

        def scard(self, key: str) -> int:
            assert key == "rq:workers"
            return self.count

    fake_valkey = _FakeValkey(count=1)
    metrics = WorkerMetrics(registry=registry, rq_workers_probe=lambda: fake_valkey.scard("rq:workers"))

    # C3: Every script x outcome must exist at 0.0 before any job runs so increase() catches the first failure.
    for script in ALLOWED_SCRIPTS:
        for outcome in ("succeeded", "failed", "interrupted", "refused"):
            val = registry.get_sample_value(
                "gai_worker_activities_completed_total",
                {"script": script, "outcome": outcome},
            )
            assert val == 0.0, f"Expected pre-zeroed counter for {script} {outcome}"

    ledger = MemoryExecutionLedger()
    publisher = MemoryStepPublisher()
    runtime = WorkerRuntime(ledger=ledger, publisher=publisher, metrics=metrics)

    # Disallowed script triggers refused increment cleanly with bounded label.
    env = ActivityEnvironment()
    with pytest.raises(ApplicationError):
        asyncio.run(
            env.run(
                run_script_with_runtime,
                ScriptRunInput(script="not-allowed.py", args=[], actor="tester"),
                runtime,
            )
        )
    assert (
        registry.get_sample_value(
            "gai_worker_activities_completed_total",
            {"script": "__disallowed__", "outcome": "refused"},
        )
        == 1.0
    )

    # Record completion metrics for a real allowlisted script.
    first_script = next(iter(ALLOWED_SCRIPTS))
    metrics.record_started(first_script)
    metrics.record_completed(first_script, "failed", 0.25)
    assert (
        registry.get_sample_value(
            "gai_worker_activities_completed_total",
            {"script": first_script, "outcome": "failed"},
        )
        == 1.0
    )

    # Export Prometheus text and check metrics updated & Valkey RQ worker count exposed.
    metrics.record_heartbeat(1700000000.0)
    metrics.refresh_rq_workers()
    assert registry.get_sample_value("gai_netbox_rq_workers") == 1.0
    fake_valkey.count = 0
    metrics.refresh_rq_workers()
    assert registry.get_sample_value("gai_netbox_rq_workers") == 0.0

    text = generate_latest(registry).decode("utf-8")
    assert "gai_worker_activities_completed_total" in text
    assert "gai_worker_heartbeat_timestamp_seconds" in text
    assert "not-allowed.py" not in text
