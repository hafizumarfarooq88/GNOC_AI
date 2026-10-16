"""Tests for gai.script_common and gai.results."""
import datetime
import json

from gai.results import DeviceResult, RunResult
from gai.script_common import build_parser, run


def test_build_parser_options():
    parser = build_parser("Test script", "Test epilog")

    # Default options
    args = parser.parse_args([])
    assert args.dry_run is False
    assert args.json is False
    assert args.devices is None
    assert args.verbose == 0

    # Explicit options
    args = parser.parse_args([
        "--dry-run",
        "--json",
        "--device", "dev1",
        "--device", "dev2",
        "-vv",
    ])
    assert args.dry_run is True
    assert args.json is True
    assert args.devices == ["dev1", "dev2"]
    assert args.verbose == 2


def test_run_result_exit_codes():
    now = datetime.datetime.now(datetime.UTC)

    # Empty results -> 0
    res_empty = RunResult(
        collector="test-collector",
        started_at=now,
        finished_at=now,
        results=[],
    )
    assert res_empty.exit_code() == 0

    # All ok -> 0
    res_ok = RunResult(
        collector="test-collector",
        started_at=now,
        finished_at=now,
        results=[
            DeviceResult(device="dev1", status="ok", changes=["updated interface"]),
            DeviceResult(device="dev2", status="skipped"),
        ],
    )
    assert res_ok.exit_code() == 0

    # Partial failure -> 2
    res_partial = RunResult(
        collector="test-collector",
        started_at=now,
        finished_at=now,
        results=[
            DeviceResult(device="dev1", status="ok"),
            DeviceResult(device="dev2", status="failed", error="connection timeout"),
        ],
    )
    assert res_partial.exit_code() == 2

    # All failed -> 1
    res_failed = RunResult(
        collector="test-collector",
        started_at=now,
        finished_at=now,
        results=[
            DeviceResult(device="dev1", status="failed", error="auth error"),
            DeviceResult(device="dev2", status="failed", error="network unreachable"),
        ],
    )
    assert res_failed.exit_code() == 1


def test_run_json_output(capsys):
    now = datetime.datetime.now(datetime.UTC)

    def sample_main(args) -> RunResult:
        return RunResult(
            collector="test-sample",
            started_at=now,
            finished_at=now,
            results=[
                DeviceResult(device="dev1", status="ok", changes=["added vlan 10"]),
            ],
        )

    exit_code = run(sample_main, argv=["--json"])
    assert exit_code == 0

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["collector"] == "test-sample"
    assert len(payload["results"]) == 1
    assert payload["results"][0]["device"] == "dev1"
    assert payload["results"][0]["status"] == "ok"


def test_run_table_output(capsys):
    now = datetime.datetime.now(datetime.UTC)

    def sample_main(args) -> RunResult:
        return RunResult(
            collector="test-sample",
            started_at=now,
            finished_at=now,
            results=[
                DeviceResult(device="dev1", status="ok", changes=["rule updated"]),
                DeviceResult(device="dev2", status="failed", error="unreachable"),
            ],
        )

    exit_code = run(sample_main, argv=[])
    assert exit_code == 2

    captured = capsys.readouterr()
    assert "test-sample" in captured.out
    assert "dev1" in captured.out
    assert "dev2" in captured.out
    assert "unreachable" in captured.out


# --- Added in audit WP-01 T1 (finding F4): --json always yields one JSON document ---

def test_run_json_on_exception_prints_error_document(capsys):
    from gai.logging import register_secret
    register_secret("test_exc_pw_77")

    def failing_main(args) -> RunResult:
        raise RuntimeError("login failed with test_exc_pw_77")

    exit_code = run(failing_main, argv=["--json"])
    assert exit_code == 1
    captured = capsys.readouterr()
    doc = json.loads(captured.out)
    assert doc["status"] == "error"
    assert "RuntimeError" in doc["error"]
    assert "test_exc_pw_77" not in captured.out
    assert "test_exc_pw_77" not in captured.err


def test_run_without_json_on_exception_prints_nothing_on_stdout(capsys):
    def failing_main(args) -> RunResult:
        raise RuntimeError("boom")

    assert run(failing_main, argv=[]) == 1
    assert capsys.readouterr().out == ""
