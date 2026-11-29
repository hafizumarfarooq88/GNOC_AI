"""Unit tests for worker script allowlist and script argument parser validation."""
from __future__ import annotations

import pytest

from gai.worker.allowlist import (
    ALLOWED_SCRIPTS,
    ScriptValidationError,
    validate_script_call,
)


def test_allows_netbox_ip_address_check_and_parses_args_via_script_parser() -> None:
    """Allowlisted read-only NetBox script parses valid CLI flags via its own parser."""
    assert "netbox-ip-address-check.py" in ALLOWED_SCRIPTS
    assert ALLOWED_SCRIPTS["netbox-ip-address-check.py"].retry_safe is True

    spec, path, clean_args = validate_script_call(
        "netbox-ip-address-check.py",
        ["--ip", "192.0.2.10", "--dry-run", "--json"],
    )
    assert spec.filename == "netbox-ip-address-check.py"
    assert spec.retry_safe is True
    assert path.name == "netbox-ip-address-check.py"
    assert path.is_file()
    assert "--json" not in clean_args
    assert clean_args == ["--ip", "192.0.2.10", "--dry-run"]


@pytest.mark.parametrize(
    "bad_script",
    [
        "",
        "../scripts/netbox-ip-address-check.py",
        "subdir/netbox-ip-address-check.py",
        "asa-change-apply.py",
        "netbox-ipam-sync.py",
        "bash",
        "python3",
    ],
)
def test_refuses_unknown_script_and_path_traversal_attempts(bad_script: str) -> None:
    """Any script not explicitly in ALLOWED_SCRIPTS or containing path separators is refused."""
    with pytest.raises(ScriptValidationError) as exc_info:
        validate_script_call(bad_script, ["--ip", "192.0.2.10"])
    assert exc_info.value.error_type == "ScriptNotAllowed"


@pytest.mark.parametrize(
    "bad_args",
    [
        [],  # missing required --ip
        ["--ip", "not-an-ip"],
        ["--unknown-flag", "1"],
        ["--ip", "192.0.2.10", "--help"],
        ["--ip", "192.0.2.10", "-h"],
        ["--ip", "192.0.2.10", "--output", "evil-output.json"],
        ["--ip", "192.0.2.10\nrm -rf /"],
        ["--ip", "192.0.2.10\x00"],
        ["--ip", "192.0.2.10", "--netbox-url", "file:///etc/passwd"],
    ],
)
def test_refuses_invalid_flags_help_output_and_malformed_ip(bad_args: list[str]) -> None:
    """Arguments are checked against the script's parser and blocked dangerous flags/schemes."""
    with pytest.raises(ScriptValidationError) as exc_info:
        validate_script_call("netbox-ip-address-check.py", bad_args)
    assert exc_info.value.error_type == "ScriptArgumentError"


@pytest.mark.parametrize(
    ("bad_args", "expected_type"),
    [
        (["--ip", "192.0.2.10", "--token-ref", "../secret"], "ScriptArgumentError"),
        (["--ip", "192.0.2.10", "--token-ref", "hvs.CAESIQfake"], "ScriptArgumentError"),
        (["--ip", "192.0.2.10", "password=hunter2"], "CredentialInInputError"),
        (["--ip", "192.0.2.10", "--password"], "CredentialInInputError"),
        (["--ip", "192.0.2.10", "--netbox-url", "https://user:pass@netbox.example.com"], "CredentialInInputError"),
    ],
)
def test_rejects_credential_patterns_and_invalid_token_ref_in_args(
    bad_args: list[str], expected_type: str
) -> None:
    """Credential values, embedded URL passwords, and invalid token refs are rejected."""
    with pytest.raises(ScriptValidationError) as exc_info:
        validate_script_call("netbox-ip-address-check.py", bad_args)
    assert exc_info.value.error_type == expected_type
