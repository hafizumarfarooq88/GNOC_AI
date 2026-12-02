"""Single read-only CLI command guard shared by every GAI driver and script.

Matches the PostgreSQL ``gai.show_command_allowed`` function in migration 0013
on every vector in ``tests/fixtures/show_command_vectors.json``.
"""
from __future__ import annotations

import re

SUPPORTED_PLATFORMS: frozenset[str] = frozenset({"asa", "ftd", "ios", "iosxe", "nxos", "onyx"})

# Fixed per-platform paging commands. These are the ONLY non-show commands a driver may send,
# strictly from this table during session setup and never through ``run()`` or user input.
PAGING_COMMANDS: dict[str, tuple[str, ...]] = {
    "ios": ("terminal width 511", "terminal length 0"),
    "iosxe": ("terminal width 511", "terminal length 0"),
    "nxos": ("terminal width 511", "terminal length 0"),
    "asa": ("terminal pager 0",),
    "ftd": (),
    "onyx": ("no cli session paging enable",),
}

ALL_PAGING_COMMANDS: frozenset[str] = frozenset(
    cmd for cmds in PAGING_COMMANDS.values() for cmd in cmds
)

_CONTROL_OR_SEPARATOR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_REDIRECT_CHAR_RE = re.compile(r"[;<>]")
_FORBIDDEN_WORDS_RE = re.compile(
    r"\b(conf|configure|write|copy|delete|erase|reload|debug|clear)\b",
    re.IGNORECASE,
)
_FORBIDDEN_PIPE_RE = re.compile(
    r"\|\s*(redirect|tee|append|save|email)\b",
    re.IGNORECASE,
)


class ReadOnlyViolation(Exception):
    """Raised when a CLI command fails the per-platform read-only allowlist."""


def check(platform: str, command: str) -> str:
    """Validate ``command`` for ``platform`` and return the normalised command string.

    Raises ``ReadOnlyViolation`` before any I/O if the platform or command is disallowed.
    """
    if not isinstance(platform, str) or not isinstance(command, str):
        raise ReadOnlyViolation("Platform and command must be strings")

    plat = platform.strip(" ").lower()
    if plat not in SUPPORTED_PLATFORMS:
        raise ReadOnlyViolation(f"Unsupported platform for read-only CLI commands: {platform!r}")

    if _CONTROL_OR_SEPARATOR_RE.search(command) or any(
        ch != " " and ch.isspace() for ch in command
    ):
        raise ReadOnlyViolation("Refused: control characters or line separators are not allowed")

    norm = re.sub(r" +", " ", command.strip(" "))
    if not norm:
        raise ReadOnlyViolation("Refused: empty command")

    if _REDIRECT_CHAR_RE.search(norm):
        raise ReadOnlyViolation("Refused: command chaining (;) and file redirection (<, >) are not allowed")

    low = norm.lower()
    if plat == "asa":
        prefix_ok = (
            low.startswith("show ")
            or low.startswith("dir ")
            or low == "more system:running-config"
        )
    else:
        prefix_ok = low.startswith("show ") or low.startswith("dir ")

    if not prefix_ok:
        raise ReadOnlyViolation(f"Refused: {norm!r} is not an allowed read-only command for {plat}")

    if match := _FORBIDDEN_WORDS_RE.search(low):
        raise ReadOnlyViolation(f"Refused: forbidden keyword {match.group(1)!r} in command")

    if match := _FORBIDDEN_PIPE_RE.search(low):
        raise ReadOnlyViolation(f"Refused: forbidden output pipe target {match.group(1)!r}")

    return norm


def is_allowed(platform: str, command: str) -> bool:
    """Return True if ``check(platform, command)`` accepts the command, else False."""
    try:
        check(platform, command)
    except ReadOnlyViolation:
        return False
    return True
