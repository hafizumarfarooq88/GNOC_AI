"""Fan-out device configuration backup and show-command collection runner (WP-20 T9).

Only the light pydantic models load eagerly. The runner (SSH drivers, Netmiko, PyYAML, requests)
loads on first use, so ``gai.worker.models`` stays importable inside the Temporal workflow
sandbox and from the API image, which ships without the SSH stack.
"""
from __future__ import annotations

import importlib
from typing import Any

from gai.backups.models import (
    BackupDeviceOutcome,
    BackupJobResult,
    BackupTarget,
    CommandSetSpec,
)

_RUNNER_EXPORTS = frozenset(
    {
        "BackupJobStoreProtocol",
        "MemoryBackupJobStore",
        "PostgresBackupJobStore",
        "default_backup_parallel",
        "default_backup_per_site",
        "parse_select_expr",
        "resolve_targets",
        "run_fanout_job",
        "run_single_device_backup",
        "run_single_device_show",
    }
)


def __getattr__(name: str) -> Any:
    if name in _RUNNER_EXPORTS:
        return getattr(importlib.import_module("gai.backups.runner"), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "BackupDeviceOutcome",
    "BackupJobResult",
    "BackupJobStoreProtocol",
    "BackupTarget",
    "CommandSetSpec",
    "MemoryBackupJobStore",
    "PostgresBackupJobStore",
    "default_backup_parallel",
    "default_backup_per_site",
    "parse_select_expr",
    "resolve_targets",
    "run_fanout_job",
    "run_single_device_backup",
    "run_single_device_show",
]
