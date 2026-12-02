"""Fan-out device configuration backup and show-command collection runner (WP-20 T9)."""
from __future__ import annotations

from gai.backups.models import (
    BackupDeviceOutcome,
    BackupJobResult,
    BackupTarget,
    CommandSetSpec,
)
from gai.backups.runner import (
    BackupJobStoreProtocol,
    MemoryBackupJobStore,
    PostgresBackupJobStore,
    default_backup_parallel,
    default_backup_per_site,
    parse_select_expr,
    resolve_targets,
    run_fanout_job,
    run_single_device_backup,
    run_single_device_show,
)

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
