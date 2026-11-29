"""Code-defined script allowlist and parser-backed argument validation for the worker."""
from __future__ import annotations

import argparse
import importlib.util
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
    ref_flags: frozenset[str] = frozenset({"--token-ref", "--credential-ref"})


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
