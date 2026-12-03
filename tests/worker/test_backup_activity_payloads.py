"""Backup activities must decode real Temporal payloads into their models.

The workflow tests mock ``workflow.execute_activity``, so they never pass data through the
Temporal data converter. Temporal decodes an activity's argument and result with the activity's
type hints; with ``Any`` hints the activity received a plain dict and every backup failed with
"'dict' object has no attribute 'run_id'". This test does the same encode/decode Temporal does.
"""
from __future__ import annotations

import typing

import pytest
from temporalio.contrib.pydantic import pydantic_data_converter

from gai.backups.models import BackupTarget
from gai.worker import activities
from gai.worker.models import (
    BackupDeviceActivityInput,
    BackupDeviceActivityOutput,
    BackupJobInput,
    BackupJobOutput,
    BackupJobPrepared,
    FinalizeBackupJobInput,
)

_TARGET = BackupTarget(target_type="device", target_id=1, name="sw-1", platform="iosxe", site="DC1")

CASES = [
    (
        activities.prepare_backup_job,
        BackupJobInput(kind="config", backup_kind="running", trigger="timer", actor="schedule"),
        BackupJobPrepared(
            job_id=1,
            run_id="11111111-1111-4111-8111-111111111111",
            kind="config",
            backup_kind="running",
            targets=[_TARGET],
            job_device_ids={"sw-1": 1},
        ),
    ),
    (
        activities.run_backup_device,
        BackupDeviceActivityInput(
            job_id=1,
            job_device_id=1,
            run_id="11111111-1111-4111-8111-111111111111",
            kind="config",
            backup_kind="running",
            target=_TARGET,
            actor="schedule",
        ),
        BackupDeviceActivityOutput(device_name="sw-1", site="DC1", status="stored", version_id=1),
    ),
    (
        activities.finalize_backup_job,
        FinalizeBackupJobInput(
            job_id=1, run_id="11111111-1111-4111-8111-111111111111", outcomes=[]
        ),
        BackupJobOutput(
            job_id=1,
            run_id="11111111-1111-4111-8111-111111111111",
            status="succeeded",
            exit_code=0,
            total_devices=0,
        ),
    ),
]


def _round_trip(value: object, hint: object) -> object:
    conv = pydantic_data_converter.payload_converter
    payloads = conv.to_payloads([value])
    return conv.from_payloads(payloads, [hint])[0]  # type: ignore[list-item]


@pytest.mark.parametrize(("fn", "arg", "result"), CASES, ids=lambda c: getattr(c, "__name__", ""))
def test_activity_argument_and_result_decode_to_models(fn, arg, result) -> None:  # type: ignore[no-untyped-def]
    hints = typing.get_type_hints(fn)
    params = [v for k, v in hints.items() if k != "return"]
    assert params == [type(arg)], f"{fn.__name__} argument must be typed {type(arg).__name__}"
    assert hints["return"] is type(result), f"{fn.__name__} must return {type(result).__name__}"

    decoded_arg = _round_trip(arg, params[0])
    assert isinstance(decoded_arg, type(arg))
    assert decoded_arg == arg

    decoded_result = _round_trip(result, hints["return"])
    assert isinstance(decoded_result, type(result))
    assert decoded_result == result
