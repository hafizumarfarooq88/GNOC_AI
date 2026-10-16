"""Tests for clean cancellation and JobCancelled handling."""

import datetime
import json
from unittest.mock import MagicMock

import pytest

from gai.results import DeviceResult, RunResult
from gai.script_common import JobCancelled, build_parser, run, set_active_result


def test_device_result_cancelled_counts_as_failure():
    now = datetime.datetime.now(datetime.UTC)
    res = RunResult(
        collector="test",
        started_at=now,
        finished_at=now,
        results=[
            DeviceResult(device="dev-1", status="ok"),
            DeviceResult(device="dev-2", status="cancelled"),
        ],
    )
    # Partial failure because one ok and one cancelled (failed)
    assert res.exit_code() == 2

    # All cancelled -> exit code 1
    res_all_cancelled = RunResult(
        collector="test",
        started_at=now,
        finished_at=now,
        results=[
            DeviceResult(device="dev-1", status="cancelled"),
        ],
    )
    assert res_all_cancelled.exit_code() == 1


def test_run_result_cancelled_flag_exits_one():
    now = datetime.datetime.now(datetime.UTC)
    res = RunResult(
        collector="test",
        started_at=now,
        finished_at=now,
        cancelled=True,
        results=[
            DeviceResult(device="dev-1", status="ok"),
        ],
    )
    # Regardless of device statuses, cancelled run must return 1
    assert res.exit_code() == 1


def test_job_cancelled_unwinds_with_block():
    cleanup_mock = MagicMock()

    class Resource:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            cleanup_mock()
            return False

    with pytest.raises(JobCancelled):
        with Resource():
            raise JobCancelled("Terminated by signal")

    cleanup_mock.assert_called_once()


def test_run_handles_job_cancelled_json(monkeypatch, capsys):
    now = datetime.datetime.now(datetime.UTC)
    active_result = RunResult(
        collector="test-collector",
        started_at=now,
        finished_at=now,
        results=[
            DeviceResult(device="dev-1", status="ok"),
            DeviceResult(device="dev-2", status="cancelled"),
        ],
    )

    def dummy_main(args):
        set_active_result(active_result)
        raise JobCancelled("Received SIGTERM")

    parser = build_parser("Test script")
    parser.prog = "test-collector"

    code = run(dummy_main, parser=parser, argv=["--json"])
    assert code == 1

    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["cancelled"] is True
    assert data["collector"] == "test-collector"
    assert len(data["results"]) == 2
    assert data["results"][1]["status"] == "cancelled"


def test_run_handles_job_cancelled_text(monkeypatch, capsys):
    now = datetime.datetime.now(datetime.UTC)
    active_result = RunResult(
        collector="test-collector",
        started_at=now,
        finished_at=now,
        results=[
            DeviceResult(device="dev-1", status="cancelled"),
        ],
    )

    def dummy_main(args):
        set_active_result(active_result)
        raise JobCancelled("Received SIGINT")

    parser = build_parser("Test script")
    parser.prog = "test-collector"

    code = run(dummy_main, parser=parser, argv=[])
    assert code == 1

    captured = capsys.readouterr()
    assert "CANCELLED" in captured.out or "cancelled" in captured.out
