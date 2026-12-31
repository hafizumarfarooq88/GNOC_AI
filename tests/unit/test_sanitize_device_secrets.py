"""QA-C-29: the fixture sanitiser hides IOS line passwords and refuses any device secret left in clear."""
from __future__ import annotations

import pytest

from gai.sanitize import SanitizationRefusalError, Sanitizer, sanitize_content

IOS = (
    "hostname lab-x\nline vty 0 4\n password LabVtyPass1\n login local\n"
    "enable secret 5 $1$abc$def\nusername admin privilege 15 secret 0 PlainUser1\n"
    "snmp-server community labcomm RO\n"
)


def test_ios_line_and_user_passwords_are_hidden() -> None:
    out = sanitize_content(IOS, is_json=False)
    for secret in ("LabVtyPass1", "PlainUser1", "$1$abc$def", "labcomm"):
        assert secret not in out
    assert " password <masked sha256:" in out


def test_second_pass_is_stable() -> None:
    once = sanitize_content(IOS, is_json=False)
    assert sanitize_content(once, is_json=False) == once


@pytest.mark.parametrize("line", [" password Plain1", "enable secret 0 Plain2", "username u secret 0 Plain3",
                                  " key-string 0 Plain4", "snmp-server community plaincomm RO"])
def test_verify_safe_refuses_a_clear_device_secret(line: str) -> None:
    with pytest.raises(SanitizationRefusalError, match="clear text"):
        Sanitizer().verify_safe(f"hostname host-1.example.com\n{line}\n")


@pytest.mark.parametrize("line", [" password <masked sha256:0a1b2c3d>", "enable secret 5 <masked sha256:0a1b2c3d>",
                                  "snmp-server community REDACTED RO", "enable password ***** pbkdf2",
                                  "no service password-encryption"])
def test_verify_safe_accepts_hidden_values(line: str) -> None:
    Sanitizer().verify_safe(f"hostname host-1.example.com\n{line}\n")
