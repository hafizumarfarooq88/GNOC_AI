"""Read-only CLI show-command allowlist check matching PostgreSQL ``gai.show_command_allowed``."""
from __future__ import annotations

import re

from gai.drivers.readonly import pipe_or_path_violation

_ALLOWED_PLATFORMS = frozenset({"asa", "ftd", "ios", "iosxe", "nxos", "onyx"})
_CONTROL_OR_SEPARATOR_RE = re.compile(r"[\x00-\x1f\x7f\r\n\v\f]")
_FORBIDDEN_WORD_RE = re.compile(
    r"\b(conf|configure|write|copy|delete|erase|reload|debug|clear)\b",
    re.IGNORECASE,
)
_PIPE_WRITE_RE = re.compile(r"\|\s*(redirect|tee|append|save|email)\b", re.IGNORECASE)
_REDIRECT_CHAR_RE = re.compile(r"[;<>]")


class ShowCommandNotAllowedError(ValueError):
    """Raised when a command violates read-only show-command allowlist rules."""


def check_show_command_allowed(platform: str, command: str) -> str:
    """Validate ``command`` against ``gai.show_command_allowed`` rules and return normalised text."""
    if not isinstance(platform, str) or not isinstance(command, str):
        raise ShowCommandNotAllowedError("Platform and command must be strings")

    plat = platform.strip(" ").lower()
    if plat not in _ALLOWED_PLATFORMS:
        raise ShowCommandNotAllowedError(f"Unsupported platform for read-only commands: {platform!r}")

    if _CONTROL_OR_SEPARATOR_RE.search(command) or any(ch != " " and ch.isspace() for ch in command):
        raise ShowCommandNotAllowedError("Control characters or line separators are not allowed")

    if any(not (" " <= ch <= "~") for ch in command):  # QA-C-20
        raise ShowCommandNotAllowedError("Only plain printable ASCII characters are allowed in commands")
    if len(command) > 512:
        raise ShowCommandNotAllowedError("Command longer than 512 characters")

    norm = re.sub(r" +", " ", command.strip(" "))
    if not norm:
        raise ShowCommandNotAllowedError("Empty command is not allowed")

    if _REDIRECT_CHAR_RE.search(norm):
        raise ShowCommandNotAllowedError("Command chaining (;) and redirection (<, >) are not allowed")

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
        raise ShowCommandNotAllowedError(f"{norm!r} is not an allowed read-only command for {plat}")

    if _FORBIDDEN_WORD_RE.search(norm):
        raise ShowCommandNotAllowedError(f"{norm!r} contains a forbidden write/config keyword")

    if _PIPE_WRITE_RE.search(norm):
        raise ShowCommandNotAllowedError(f"{norm!r} contains a forbidden output pipe destination")

    if reason := pipe_or_path_violation(norm):
        raise ShowCommandNotAllowedError(f"{norm!r} contains {reason}")

    return norm
