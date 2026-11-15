"""Offline CLI and validation unit tests for portal gaictl commands."""
from __future__ import annotations

import pathlib
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
GAICTL = ROOT / "bin" / "gaictl"
LIB_SH = ROOT / "deploy" / "lib.sh"


def test_gaictl_help_lists_portal_services_and_user_ldap_commands() -> None:
    res = subprocess.run(["bash", str(GAICTL), "--help"], capture_output=True, text=True, check=True)
    for cmd in ("user-add", "user-list", "user-disable", "user-reset", "ldap-test"):
        assert cmd in res.stdout

    gaictl_text = GAICTL.read_text(encoding="utf-8")
    for svc in ("caddy", "keycloak", "temporal", "temporal-ui", "opa"):
        assert svc in gaictl_text
    for probe in (
        "/admin/",
        "//admin/",
        "/%61dmin/",
        "/realms/%6Daster/",
        "/realms/gai/../master/",
        "gai-doctor-probe",
        "temporal:7233",
        "opa:8181",
        "final-approver",
    ):
        assert probe in gaictl_text


@pytest.mark.parametrize(
    ("username", "ok"),
    [
        ("alice.eng", True),
        ("bob_1-admin", True),
        ("", False),
        ("Alice", False),
        ("-leading", False),
        ("../escape", False),
        ("user space", False),
    ],
)
def test_validate_gai_username_helper(username: str, ok: bool) -> None:
    res = subprocess.run(
        ["bash", "-c", 'source "$1" && validate_gai_username "$2"', "_", str(LIB_SH), username],
        capture_output=True,
        text=True,
    )
    assert (res.returncode == 0) is ok


@pytest.mark.parametrize(
    ("role", "ok"),
    [
        ("gai-engineer", True),
        ("gai-senior", True),
        ("gai-principal", True),
        ("gai-hod", True),
        ("gai-change-manager", True),
        ("gai-auditor", True),
        ("gai-admin", True),
        ("final-approver", False),
        ("superadmin", False),
        ("", False),
    ],
)
def test_validate_gai_role_helper(role: str, ok: bool) -> None:
    res = subprocess.run(
        ["bash", "-c", 'source "$1" && validate_gai_role "$2"', "_", str(LIB_SH), role],
        capture_output=True,
        text=True,
    )
    assert (res.returncode == 0) is ok
