"""Code-defined script allowlist and parser-backed argument validation for the worker."""
from __future__ import annotations

import argparse
import importlib.util
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import NoReturn
from urllib.parse import urlparse

from gai.secrets import SecretError, validate_ref

REPO_SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "scripts"
SCRIPTS_DIR = REPO_SCRIPTS_DIR

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_CRED_FLAG_RE = re.compile(r"(?i)^--?(password|passwd|secret|api[-_]?token|token)(?:=.*)?$")
_CRED_INLINE_RE = re.compile(
    r"(?i)(\b(password|passwd|secret|api_token|token)\s*[:=]\s*\S+|\bhvs\.[A-Za-z0-9_-]{8,}|\bATATT3[A-Za-z0-9_\-=]{10,})"
)


class ScriptValidationError(Exception):
    """Raised when a workflow requests a disallowed script, bad arguments, or secret inputs."""

    def __init__(self, message: str, *, error_type: str) -> None:
        super().__init__(message)
        self.error_type = error_type


@dataclass(frozen=True)
class AllowedScriptSpec:
    """Metadata and argument parser contract for one worker-runnable GAI script."""

    filename: str
    parser_factory: Callable[[], argparse.ArgumentParser]
    retry_safe: bool
    blocked_flags: frozenset[str] = frozenset({"-h", "--help", "--output"})
    url_flags: frozenset[str] = frozenset({"--netbox-url"})
    ref_flags: frozenset[str] = frozenset({"--token-ref", "--credential-ref", "--enable-ref"})
    path_flags: frozenset[str] = frozenset()


@lru_cache(maxsize=16)
def _load_script_parser_factory(script_name: str) -> Callable[[], argparse.ArgumentParser]:
    """Import ``make_parser`` from the canonical repository script without executing ``__main__``."""
    script_path = (REPO_SCRIPTS_DIR / script_name).resolve()
    spec = importlib.util.spec_from_file_location(
        f"_gai_worker_script_{script_name.replace('-', '_').removesuffix('.py')}",
        script_path,
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load parser from {script_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    factory = getattr(module, "make_parser", None)
    if not callable(factory):
        raise RuntimeError(f"Script {script_name} has no callable make_parser()")
    return factory  # type: ignore[no-any-return]


def _netbox_ip_address_check_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("netbox-ip-address-check.py")()


def _jira_connection_check_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("jira-connection-check.py")()


def _jira_fields_collect_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("jira-fields-collect.py")()


def _fcr_word_intent_import_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("fcr-word-intent-import.py")()


def _fcr_change_items_import_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("fcr-change-items-import.py")()


def _fcr_intake_plan_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("fcr-intake-plan.py")()


def _fcr_destinations_check_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("fcr-destinations-check.py")()


def _fcr_intent_validate_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("fcr-intent-validate.py")()


def _run_all_asa_fcr_steps_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("run-all-asa-fcr-steps.py")()


def _netbox_devices_sync_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("netbox-devices-sync.py")()


def _netbox_device_inventory_export_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("netbox-device-inventory-export.py")()


def _asa_fcr_coverage_check_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("asa-fcr-coverage-check.py")()


def _asa_packet_tracer_validate_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("asa-packet-tracer-validate.py")()


def _ios_config_backup_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("ios-config-backup.py")()


def _ios_show_commands_run_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("ios-show-commands-run.py")()


def _nxos_config_backup_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("nxos-config-backup.py")()


def _nxos_show_commands_run_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("nxos-show-commands-run.py")()


def _asa_config_backup_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("asa-config-backup.py")()


def _asa_show_commands_run_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("asa-show-commands-run.py")()


def _onyx_config_backup_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("onyx-config-backup.py")()


def _onyx_show_commands_run_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("onyx-show-commands-run.py")()


def _ftd_config_backup_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("ftd-config-backup.py")()


def _ftd_show_commands_run_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("ftd-show-commands-run.py")()


def _fmc_policy_config_backup_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("fmc-policy-config-backup.py")()


def _fmc_system_backup_check_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("fmc-system-backup-check.py")()


def _device_config_diff_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("device-config-diff.py")()


def _device_drift_resolve_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("device-drift-resolve.py")()


def _device_config_retention_apply_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("device-config-retention-apply.py")()


def _device_drift_evidence_report_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("device-drift-evidence-report.py")()


def _device_backups_run_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("device-backups-run.py")()


def _device_show_commands_run_parser() -> argparse.ArgumentParser:
    return _load_script_parser_factory("device-show-commands-run.py")()


_NO_HELP_FLAGS = frozenset({"-h", "--help"})


# Immutable code-only allowlist. Never constructed from user input, env vars, or database rows.
ALLOWED_SCRIPTS: Mapping[str, AllowedScriptSpec] = MappingProxyType(
    {
        "netbox-ip-address-check.py": AllowedScriptSpec(
            filename="netbox-ip-address-check.py",
            parser_factory=_netbox_ip_address_check_parser,
            retry_safe=True,
        ),
        "jira-connection-check.py": AllowedScriptSpec(
            filename="jira-connection-check.py",
            parser_factory=_jira_connection_check_parser,
            retry_safe=True,
        ),
        "jira-fields-collect.py": AllowedScriptSpec(
            filename="jira-fields-collect.py",
            parser_factory=_jira_fields_collect_parser,
            retry_safe=True,
        ),
        "fcr-word-intent-import.py": AllowedScriptSpec(
            filename="fcr-word-intent-import.py",
            parser_factory=_fcr_word_intent_import_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            path_flags=frozenset({"--input", "--output"}),
        ),
        "fcr-change-items-import.py": AllowedScriptSpec(
            filename="fcr-change-items-import.py",
            parser_factory=_fcr_change_items_import_parser,
            retry_safe=True,
            blocked_flags=frozenset({"-h", "--help", "--database-url", "--actor"}),
            path_flags=frozenset({"--input", "--output"}),
        ),
        "fcr-intake-plan.py": AllowedScriptSpec(
            filename="fcr-intake-plan.py",
            parser_factory=_fcr_intake_plan_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            path_flags=frozenset({"--word-file", "--email-file", "--out-dir", "--inventory"}),
        ),
        "fcr-destinations-check.py": AllowedScriptSpec(
            filename="fcr-destinations-check.py",
            parser_factory=_fcr_destinations_check_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            path_flags=frozenset({"--input", "--output"}),
        ),
        "fcr-intent-validate.py": AllowedScriptSpec(
            filename="fcr-intent-validate.py",
            parser_factory=_fcr_intent_validate_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            path_flags=frozenset({"--input"}),
        ),
        "run-all-asa-fcr-steps.py": AllowedScriptSpec(
            filename="run-all-asa-fcr-steps.py",
            parser_factory=_run_all_asa_fcr_steps_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            path_flags=frozenset({"--fcr-file", "--replay", "--out-dir"}),
        ),
        "netbox-devices-sync.py": AllowedScriptSpec(
            filename="netbox-devices-sync.py",
            parser_factory=_netbox_devices_sync_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            path_flags=frozenset({"--inventory"}),
        ),
        "netbox-device-inventory-export.py": AllowedScriptSpec(
            filename="netbox-device-inventory-export.py",
            parser_factory=_netbox_device_inventory_export_parser,
            retry_safe=True,
            blocked_flags=frozenset({"-h", "--help", "--database-url"}),
            path_flags=frozenset({"--inventory", "--output"}),
        ),
        "asa-fcr-coverage-check.py": AllowedScriptSpec(
            filename="asa-fcr-coverage-check.py",
            parser_factory=_asa_fcr_coverage_check_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            path_flags=frozenset({"--input", "--output"}),
        ),
        "asa-packet-tracer-validate.py": AllowedScriptSpec(
            filename="asa-packet-tracer-validate.py",
            parser_factory=_asa_packet_tracer_validate_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            path_flags=frozenset({"--input", "--discovery", "--replay", "--output"}),
        ),
        "ios-config-backup.py": AllowedScriptSpec(
            filename="ios-config-backup.py",
            parser_factory=_ios_config_backup_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            ref_flags=frozenset({"--token-ref", "--credential-ref", "--cred-ref", "--enable-ref"}),
            path_flags=frozenset({"--output", "--replay", "--inventory"}),
        ),
        "ios-show-commands-run.py": AllowedScriptSpec(
            filename="ios-show-commands-run.py",
            parser_factory=_ios_show_commands_run_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            ref_flags=frozenset({"--token-ref", "--credential-ref", "--cred-ref", "--enable-ref"}),
            path_flags=frozenset({"--output", "--replay", "--inventory", "--command-set"}),
        ),
        "nxos-config-backup.py": AllowedScriptSpec(
            filename="nxos-config-backup.py",
            parser_factory=_nxos_config_backup_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            ref_flags=frozenset({"--token-ref", "--credential-ref", "--cred-ref", "--enable-ref"}),
            path_flags=frozenset({"--output", "--replay", "--inventory"}),
        ),
        "nxos-show-commands-run.py": AllowedScriptSpec(
            filename="nxos-show-commands-run.py",
            parser_factory=_nxos_show_commands_run_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            ref_flags=frozenset({"--token-ref", "--credential-ref", "--cred-ref", "--enable-ref"}),
            path_flags=frozenset({"--output", "--replay", "--inventory", "--command-set"}),
        ),
        "asa-config-backup.py": AllowedScriptSpec(
            filename="asa-config-backup.py",
            parser_factory=_asa_config_backup_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            ref_flags=frozenset({"--token-ref", "--credential-ref", "--cred-ref", "--enable-ref"}),
            path_flags=frozenset({"--output", "--replay", "--inventory"}),
        ),
        "asa-show-commands-run.py": AllowedScriptSpec(
            filename="asa-show-commands-run.py",
            parser_factory=_asa_show_commands_run_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            ref_flags=frozenset({"--token-ref", "--credential-ref", "--cred-ref", "--enable-ref"}),
            path_flags=frozenset({"--output", "--replay", "--inventory", "--command-set"}),
        ),
        "onyx-config-backup.py": AllowedScriptSpec(
            filename="onyx-config-backup.py",
            parser_factory=_onyx_config_backup_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            ref_flags=frozenset({"--token-ref", "--credential-ref", "--cred-ref", "--enable-ref"}),
            path_flags=frozenset({"--output", "--replay", "--inventory"}),
        ),
        "onyx-show-commands-run.py": AllowedScriptSpec(
            filename="onyx-show-commands-run.py",
            parser_factory=_onyx_show_commands_run_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            ref_flags=frozenset({"--token-ref", "--credential-ref", "--cred-ref", "--enable-ref"}),
            path_flags=frozenset({"--output", "--replay", "--inventory", "--command-set"}),
        ),
        "ftd-config-backup.py": AllowedScriptSpec(
            filename="ftd-config-backup.py",
            parser_factory=_ftd_config_backup_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            ref_flags=frozenset({"--token-ref", "--credential-ref", "--cred-ref", "--enable-ref"}),
            path_flags=frozenset({"--output", "--replay", "--inventory"}),
        ),
        "ftd-show-commands-run.py": AllowedScriptSpec(
            filename="ftd-show-commands-run.py",
            parser_factory=_ftd_show_commands_run_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            ref_flags=frozenset({"--token-ref", "--credential-ref", "--cred-ref", "--enable-ref"}),
            path_flags=frozenset({"--output", "--replay", "--inventory", "--command-set"}),
        ),
        "fmc-policy-config-backup.py": AllowedScriptSpec(
            filename="fmc-policy-config-backup.py",
            parser_factory=_fmc_policy_config_backup_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS | frozenset({"--insecure"}),  # AUDIT-T12B-6
            ref_flags=frozenset({"--token-ref", "--credential-ref", "--cred-ref"}),
            path_flags=frozenset({"--output", "--replay", "--inventory"}),
        ),
        "fmc-system-backup-check.py": AllowedScriptSpec(
            filename="fmc-system-backup-check.py",
            parser_factory=_fmc_system_backup_check_parser,
            retry_safe=True,
            blocked_flags=_NO_HELP_FLAGS,
            path_flags=frozenset({"--output", "--metrics-file", "--known-hosts", "--store"}),
        ),
        "device-config-diff.py": AllowedScriptSpec(
            filename="device-config-diff.py",
            parser_factory=_device_config_diff_parser,
            retry_safe=True,
            blocked_flags=frozenset({"-h", "--help", "--database-url"}),
            path_flags=frozenset({"--configs-dir", "--output"}),
        ),
        "device-drift-resolve.py": AllowedScriptSpec(
            filename="device-drift-resolve.py",
            parser_factory=_device_drift_resolve_parser,
            retry_safe=True,
            blocked_flags=frozenset({"-h", "--help", "--database-url"}),
            path_flags=frozenset({"--metrics-file", "--output"}),
        ),
        "device-config-retention-apply.py": AllowedScriptSpec(
            filename="device-config-retention-apply.py",
            parser_factory=_device_config_retention_apply_parser,
            retry_safe=True,
            blocked_flags=frozenset({"-h", "--help", "--database-url"}),
            path_flags=frozenset({"--configs-dir", "--output"}),
        ),
        "device-drift-evidence-report.py": AllowedScriptSpec(
            filename="device-drift-evidence-report.py",
            parser_factory=_device_drift_evidence_report_parser,
            retry_safe=True,
            blocked_flags=frozenset({"-h", "--help", "--database-url"}),
            path_flags=frozenset({"--output"}),
        ),
        "device-backups-run.py": AllowedScriptSpec(
            filename="device-backups-run.py",
            parser_factory=_device_backups_run_parser,
            retry_safe=True,
            # AUDIT-T12B-6: a portal or agent job cannot turn TLS checking off; operators use
            # GAI_VERIFY_TLS / GAI_CA_BUNDLE on the VM.
            blocked_flags=frozenset({"-h", "--help", "--database-url", "--insecure"}),
            path_flags=frozenset({"--replay", "--inventory", "--configs-dir", "--output", "--ca-bundle"}),
        ),
        "device-show-commands-run.py": AllowedScriptSpec(
            filename="device-show-commands-run.py",
            parser_factory=_device_show_commands_run_parser,
            retry_safe=True,
            blocked_flags=frozenset({"-h", "--help", "--database-url"}),
            path_flags=frozenset({"--replay", "--inventory", "--configs-dir", "--output"}),
        ),
    }
)


def validate_run_id(run_id: str) -> str:
    """Validate and return a safe Valkey channel ``run_id`` segment."""
    if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
        raise ScriptValidationError(
            "Invalid run_id for Valkey channel (expected 1..128 chars of [A-Za-z0-9._:-])",
            error_type="ScriptArgumentError",
        )
    return run_id


def _allowed_path_roots() -> list[Path]:
    raw = os.environ.get("GAI_WORKER_ALLOWED_ROOTS", "").strip()
    roots: list[Path] = []
    if raw:
        for part in re.split(r"[:,]", raw):
            part = part.strip()
            if part:
                roots.append(Path(part).resolve())
    else:
        roots.extend([Path("/var/lib/gai-jobs").resolve(), Path("/etc/gai-jobs").resolve()])
    for env_var in ("GAI_JOBS", "GAI_RUN_SPOOL_DIR", "GAI_JOBS_ETC"):
        val = os.environ.get(env_var, "").strip()
        if val:
            roots.append(Path(val).resolve())
    devices_file = os.environ.get("GAI_DEVICES", "").strip()
    if devices_file:
        roots.append(Path(devices_file).resolve().parent)
    return roots


def _validate_path_arg(raw_val: str, flag_name: str) -> None:
    candidate = raw_val
    if flag_name == "--email-file" and ":" in raw_val and raw_val.split(":", 1)[0].isdigit():
        candidate = raw_val.split(":", 1)[1]
    if not candidate or "\x00" in candidate:
        raise ScriptValidationError(
            f"Empty or invalid path for {flag_name}",
            error_type="ScriptArgumentError",
        )
    p = Path(candidate)
    if ".." in p.parts or ".." in candidate:
        raise ScriptValidationError(
            f"Path traversal '..' is not allowed for {flag_name}",
            error_type="ScriptArgumentError",
        )
    resolved = p.resolve() if p.is_absolute() else (Path.cwd() / p).resolve()
    roots = _allowed_path_roots()
    if not any(resolved == root or resolved.is_relative_to(root) for root in roots):
        raise ScriptValidationError(
            f"Path for {flag_name} must be inside allowed GAI directories",
            error_type="ScriptArgumentError",
        )


def _reject_dangerous_args(raw_args: list[str], spec: AllowedScriptSpec) -> list[str]:
    cleaned: list[str] = []
    i = 0
    while i < len(raw_args):
        arg = raw_args[i]
        if not isinstance(arg, str):
            raise ScriptValidationError(
                "All script arguments must be strings",
                error_type="ScriptArgumentError",
            )
        if any(ch in arg for ch in ("\x00", "\r", "\n")):
            raise ScriptValidationError(
                "Control characters are not allowed in script arguments",
                error_type="ScriptArgumentError",
            )
        if _CRED_FLAG_RE.match(arg) or _CRED_INLINE_RE.search(arg):
            raise ScriptValidationError(
                "Credentials or tokens must not be passed in workflow arguments",
                error_type="CredentialInInputError",
            )
        flag_name = arg.split("=", 1)[0]
        if flag_name in spec.blocked_flags:
            raise ScriptValidationError(
                f"Flag {flag_name!r} is blocked from remote worker execution",
                error_type="ScriptArgumentError",
            )
        if flag_name == "--json":
            # Steps.run appends --json unconditionally; avoid duplicating it.
            i += 1
            continue
        if flag_name in spec.url_flags:
            val = arg.split("=", 1)[1] if "=" in arg else (raw_args[i + 1] if i + 1 < len(raw_args) else "")
            parsed = urlparse(val)
            if parsed.username or parsed.password:
                raise ScriptValidationError(
                    "Credentials must not be embedded in URLs passed to scripts",
                    error_type="CredentialInInputError",
                )
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ScriptValidationError(
                    f"Invalid URL scheme or host for {flag_name}",
                    error_type="ScriptArgumentError",
                )
        if flag_name in spec.ref_flags:
            val = arg.split("=", 1)[1] if "=" in arg else (raw_args[i + 1] if i + 1 < len(raw_args) else "")
            try:
                validate_ref(val)
            except SecretError as exc:
                raise ScriptValidationError(str(exc), error_type="ScriptArgumentError") from None
        if flag_name in spec.path_flags:
            val = arg.split("=", 1)[1] if "=" in arg else (raw_args[i + 1] if i + 1 < len(raw_args) else "")
            _validate_path_arg(val, flag_name)
        cleaned.append(arg)
        i += 1
    return cleaned


def validate_script_call(
    script: str,
    args: list[str],
    *,
    allowlist: Mapping[str, AllowedScriptSpec] | None = None,
) -> tuple[AllowedScriptSpec, Path, list[str]]:
    """Validate script name against allowlist and parse CLI arguments via the script's own parser."""
    active_allowlist = ALLOWED_SCRIPTS if allowlist is None else allowlist
    if not script or "/" in script or "\\" in script or ".." in script or script not in active_allowlist:
        raise ScriptValidationError(
            f"Script {script!r} is not on the worker allowlist",
            error_type="ScriptNotAllowed",
        )

    spec = active_allowlist[script]
    base_dir = SCRIPTS_DIR.resolve()
    script_path = (base_dir / spec.filename).resolve()
    if script_path.parent != base_dir or not script_path.is_file():
        raise ScriptValidationError(
            f"Allowlisted script path missing or invalid: {spec.filename}",
            error_type="ScriptNotAllowed",
        )

    clean_args = _reject_dangerous_args(args, spec)
    parser = spec.parser_factory()
    parser.exit_on_error = False
    # Only exact flag names: an abbreviation such as --out for --out-dir would skip the path check.
    parser.allow_abbrev = False

    def _raise_parse_error(message: str) -> NoReturn:
        raise ScriptValidationError(
            f"Invalid arguments for {script}: {message}",
            error_type="ScriptArgumentError",
        )

    parser.error = _raise_parse_error  # type: ignore[method-assign]  # override sys.exit(2) parser failure handler
    try:
        parser.parse_args(clean_args)
    except SystemExit as exc:
        raise ScriptValidationError(
            f"Parser exited while validating arguments for {script} (code={exc.code})",
            error_type="ScriptArgumentError",
        ) from None
    except argparse.ArgumentError as exc:
        raise ScriptValidationError(
            f"Invalid arguments for {script}: {exc}",
            error_type="ScriptArgumentError",
        ) from None

    return spec, script_path, clean_args
