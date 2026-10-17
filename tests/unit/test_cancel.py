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


def test_sigterm_during_slow_fmc_get_revokes_token_and_exits_cleanly(capsys):
    """WP-01 T3 criterion 7, with a real SIGTERM delivered to this process."""
    import os
    import signal
    import threading
    import time

    import responses

    from gai.fmc.client import FmcClient
    from gai.secrets import Credential

    base = "https://fmc.example.com"

    def slow_get(_request):
        time.sleep(30)  # interrupted by the SIGTERM below
        return (200, {}, "{}")

    def main(_args):
        with FmcClient("fmc.example.com", Credential("gai-api-user", "dummy-test-password-123"), verify=False) as fmc:
            fmc.server_version()
        raise AssertionError("server_version should have been cancelled")

    parser = build_parser("Test script")
    parser.prog = "fmc-cancel-test"
    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.POST,
            f"{base}/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "token-xyz", "DOMAIN_UUID": "domain-123"},
            status=204,
        )
        rsps.add_callback(responses.GET, f"{base}/api/fmc_platform/v1/info/serverversion", callback=slow_get)
        revoke = rsps.add(responses.POST, f"{base}/api/fmc_platform/v1/auth/revokeaccess", status=204)

        timer = threading.Timer(0.5, os.kill, args=(os.getpid(), signal.SIGTERM))
        started = time.monotonic()
        timer.start()
        try:
            code = run(main, parser=parser, argv=["--json"])
        finally:
            timer.cancel()
        elapsed = time.monotonic() - started

    captured = capsys.readouterr()
    assert code == 1
    assert elapsed < 10
    assert revoke.call_count == 1
    assert json.loads(captured.out)["cancelled"] is True
    assert "Traceback" not in captured.err
