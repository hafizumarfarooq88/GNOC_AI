"""GAI FMC client package.

Submodules load on first attribute access (PEP 562). ``gai.fmc.canonical`` (canonical JSON and
secret masking) is used by the API image, which ships only ``gai/``: it must not pull in the FMC
client (``fwexpert``) or the SFTP backup check (Paramiko).
"""
from __future__ import annotations

import importlib
from typing import Any

_EXPORTS: dict[str, str] = {
    "FmcBackupCheckResult": "gai.fmc.backup_check",
    "FmcBackupCheckRunResult": "gai.fmc.backup_check",
    "FmcBackupError": "gai.fmc.backup_check",
    "FmcBackupTarget": "gai.fmc.backup_check",
    "FmcClient": "gai.fmc.client",
    "FmcDevice": "gai.fmc.models",
    "FmcError": "gai.fmc.client",
    "FmcExportError": "gai.fmc.export",
    "FmcInterface": "gai.fmc.models",
    "FmcPolicyExport": "gai.fmc.export",
    "FmcSessionLostError": "gai.fmc.client",
    "FmcTarget": "gai.fmc.export",
    "FmcVersion": "gai.fmc.models",
    "HaPair": "gai.fmc.models",
    "LicenseInfo": "gai.fmc.models",
    "NonInteractiveError": "gai.fmc.client",
    "PolicyRefs": "gai.fmc.models",
    "ReadOnlyViolation": "gai.fmc.client",
    "ReplayFmcClient": "gai.fmc.export",
    "SecurityZone": "gai.fmc.models",
    "VERSION_ENDPOINT_DIFFERENCES": "gai.fmc.export",
    "VOLATILE_FIELDS": "gai.fmc.canonical",
    "canonical_json_dumps": "gai.fmc.canonical",
    "canonicalise_fmc_value": "gai.fmc.canonical",
    "check_one_fmc_backup": "gai.fmc.backup_check",
    "export_fmc_policy": "gai.fmc.export",
    "mask_fmc_secrets": "gai.fmc.canonical",
    "resolve_fmc_backup_targets": "gai.fmc.backup_check",
    "resolve_fmc_targets": "gai.fmc.export",
    "run_fmc_backup_check_batch": "gai.fmc.backup_check",
    "run_fmc_export_batch": "gai.fmc.export",
    "write_fmc_export_files": "gai.fmc.export",
}


def __getattr__(name: str) -> Any:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(module), name)
    globals()[name] = value
    return value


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
