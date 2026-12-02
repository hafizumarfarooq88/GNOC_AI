"""GAI FMC client package.

The SFTP backup check (Paramiko) loads on first use so that importing ``gai.fmc.export`` from the
API image, which ships without Paramiko, does not need it.
"""
from __future__ import annotations

import importlib
from typing import Any

from gai.fmc.client import (
    FmcClient,
    FmcError,
    FmcSessionLostError,
    NonInteractiveError,
    ReadOnlyViolation,
)
from gai.fmc.export import (
    VERSION_ENDPOINT_DIFFERENCES,
    VOLATILE_FIELDS,
    FmcExportError,
    FmcPolicyExport,
    FmcTarget,
    ReplayFmcClient,
    canonical_json_dumps,
    canonicalise_fmc_value,
    export_fmc_policy,
    mask_fmc_secrets,
    resolve_fmc_targets,
    run_fmc_export_batch,
    write_fmc_export_files,
)
from gai.fmc.models import (
    FmcDevice,
    FmcInterface,
    FmcVersion,
    HaPair,
    LicenseInfo,
    PolicyRefs,
    SecurityZone,
)

_BACKUP_CHECK_EXPORTS = frozenset(
    {
        "FmcBackupCheckResult",
        "FmcBackupCheckRunResult",
        "FmcBackupError",
        "FmcBackupTarget",
        "check_one_fmc_backup",
        "resolve_fmc_backup_targets",
        "run_fmc_backup_check_batch",
    }
)


def __getattr__(name: str) -> Any:
    if name in _BACKUP_CHECK_EXPORTS:
        return getattr(importlib.import_module("gai.fmc.backup_check"), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "VERSION_ENDPOINT_DIFFERENCES",
    "VOLATILE_FIELDS",
    "FmcBackupCheckResult",
    "FmcBackupCheckRunResult",
    "FmcBackupError",
    "FmcBackupTarget",
    "FmcClient",
    "FmcDevice",
    "FmcError",
    "FmcExportError",
    "FmcInterface",
    "FmcPolicyExport",
    "FmcSessionLostError",
    "FmcTarget",
    "FmcVersion",
    "HaPair",
    "LicenseInfo",
    "NonInteractiveError",
    "PolicyRefs",
    "ReadOnlyViolation",
    "ReplayFmcClient",
    "SecurityZone",
    "canonical_json_dumps",
    "canonicalise_fmc_value",
    "check_one_fmc_backup",
    "export_fmc_policy",
    "mask_fmc_secrets",
    "resolve_fmc_backup_targets",
    "resolve_fmc_targets",
    "run_fmc_backup_check_batch",
    "run_fmc_export_batch",
    "write_fmc_export_files",
]
