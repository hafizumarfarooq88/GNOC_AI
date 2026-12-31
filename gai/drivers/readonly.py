"""Single read-only CLI command guard shared by every GAI driver and script.

Matches the PostgreSQL ``gai.show_command_allowed`` function (migration 0013, replaced in 0018 and 0020)
on every vector in ``tests/fixtures/show_command_vectors.json``.
"""
from __future__ import annotations

import re

MAX_COMMAND_LENGTH = 512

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

# QA-H-1: Cisco CLIs accept any unambiguous abbreviation of an output-modifier keyword, so
# ``| red tftp://…`` is ``| redirect``. After every ``|`` the first word must be an allowed
# read-only filter, written in full or as an abbreviation that cannot also mean a keyword
# outside the allowlist. Unknown words are refused. Mirrored in the PostgreSQL function
# ``gai.show_command_allowed`` (migration 0018).
PIPE_FILTERS_ALLOWED: tuple[str, ...] = (
    "begin", "count", "egrep", "exclude", "grep", "head", "include", "json", "last",
    "no-more", "section", "sort", "uniq", "wc", "xml",
)
# Every other output modifier the supported CLIs know (IOS, IOS-XE, NX-OS, ASA, FTD, Onyx).
PIPE_KEYWORDS_REFUSED: tuple[str, ...] = (
    "append", "cut", "diff", "email", "end", "format", "human", "less", "redirect", "save",
    "sed", "tee", "tr", "vsh", "xmlin", "xmlout",
)
# Device file systems and URL schemes. A path on one (``disk0:/x``, ``flash:x``) or any URL
# names a file to write or a server to send output to (QA-H-2: ``show tech-support file
# disk0:/x``). A bare file system (``dir flash:``) stays allowed.
FILESYSTEM_PREFIXES: tuple[str, ...] = (
    "archive", "bootdisk", "bootflash", "cache", "cns", "config", "crashinfo", "debug", "disk",
    "flash", "ftp", "harddisk", "http", "https", "image", "logflash", "logging", "modflash",
    "null", "nvram", "rcp", "running-config", "scp", "sftp", "slavebootflash", "slot", "smb",
    "startup-config", "sup-active", "sup-bootflash", "sup-local", "sup-remote", "sup-standby",
    "syslog", "system", "tar", "tftp", "tmpsys", "unix", "usb", "usbflash", "volatile",
    "webvpn", "xmodem", "ymodem",
)
_FS_ALT = "|".join(re.escape(p) for p in FILESYSTEM_PREFIXES)
_FS_PATH_RE = re.compile(rf"(?:^|[\s|=])(?:{_FS_ALT})[0-9]*:[^\s]", re.IGNORECASE)
_FILE_TO_FS_RE = re.compile(rf"\bfile\s+(?:{_FS_ALT})[0-9]*:", re.IGNORECASE)
_URL_RE = re.compile(r"[a-z][a-z0-9+.-]*://", re.IGNORECASE)
# The one file-system path that is a read-only command (ASA unmasked backup, exact match only).
_ALLOWED_FS_COMMANDS: frozenset[str] = frozenset({"more system:running-config"})


def pipe_filter_allowed(word: str) -> bool:
    """Return True if ``word`` (the first word after ``|``) can only mean an allowed filter."""
    w = word.lower()
    if not w:
        return False
    if w in PIPE_FILTERS_ALLOWED:
        return True
    if not any(k.startswith(w) for k in PIPE_FILTERS_ALLOWED):
        return False
    return not any(k.startswith(w) for k in PIPE_KEYWORDS_REFUSED)


def pipe_or_path_violation(command: str) -> str | None:
    """Return why ``command`` names an output destination or a non-filter pipe, else None.

    ``command`` is the normalised command (single spaces). Shared by every guard layer.
    """
    low = command.lower()
    if low in _ALLOWED_FS_COMMANDS:
        return None
    if _URL_RE.search(low):
        return "a URL (output sent off the device)"
    if _FILE_TO_FS_RE.search(low) or _FS_PATH_RE.search(low):
        return "a file path on the device (output written to a file)"
    refused = "output pipe {!r} (only filters such as include, exclude, begin, section are allowed)"
    segments = low.split("|")[1:]
    for i, segment in enumerate(segments):
        words = segment.split()
        word = words[0] if words else ""
        if i == 0:
            if not pipe_filter_allowed(word):
                return refused.format(word)
        # A later '|' is either regex alternation (``| include a|b`` on IOS and ASA) or a chained
        # pipe (NX-OS). Refuse any word the CLI could read as a non-filter modifier.
        elif not word or any(k.startswith(word) for k in PIPE_KEYWORDS_REFUSED):
            return refused.format(word)
    return None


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
    # QA-C-20: device commands are plain printable ASCII. Zero-width, BOM, bidi and look-alike
    # characters are refused, and so is a command longer than any real show command.
    if any(not (" " <= ch <= "~") for ch in command):
        raise ReadOnlyViolation("Refused: only plain printable ASCII characters are allowed in commands")
    if len(command) > MAX_COMMAND_LENGTH:
        raise ReadOnlyViolation(f"Refused: command longer than {MAX_COMMAND_LENGTH} characters")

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

    if reason := pipe_or_path_violation(norm):
        raise ReadOnlyViolation(f"Refused: {reason}")

    return norm


def is_allowed(platform: str, command: str) -> bool:
    """Return True if ``check(platform, command)`` accepts the command, else False."""
    try:
        check(platform, command)
    except ReadOnlyViolation:
        return False
    return True
