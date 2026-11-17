"""Regression test: install.sh warned about the lab's user timers on every upgrade, even after they
were disabled, because it only checked that ~/.config/systemd/user/gai-fcr-inbox.timer existed.
It must warn only while a user timer is enabled (its timers.target.wants link exists).

The test runs the real block from install.sh's setup_automation in bash, with a fake home folder.
"""
from __future__ import annotations

import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
INSTALL = ROOT / "install.sh"


def _warning_block() -> str:
    body = INSTALL.read_text(encoding="utf-8")
    fn = re.search(r"^setup_automation\(\) \{\n(.*?)^\}", body, re.S | re.M)
    assert fn, "setup_automation not found in install.sh"
    block = re.search(r'(  local wants\n  if \[\[ -n "\$\{SUDO_USER:-\}" \]\]; then\n.*?\n  fi\n)', fn.group(1), re.S)
    assert block, "user-timer warning block not found in setup_automation"
    return block.group(1)


def _run(home: pathlib.Path) -> str:
    script = (
        'warn() { echo "WARN $*"; }\n'
        f'getent() {{ echo "umar:x:1000:1000::{home}:/bin/bash"; }}\n'
        "f() {\n" + _warning_block() + "}\n"
        "SUDO_USER=umar f\n"
    )
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout


def test_no_warning_when_user_timer_files_remain_but_are_disabled(tmp_path: pathlib.Path) -> None:
    units = tmp_path / ".config" / "systemd" / "user"
    units.mkdir(parents=True)
    (units / "gai-fcr-inbox.timer").write_text("[Timer]\n")
    (units / "timers.target.wants").mkdir()
    assert _run(tmp_path) == ""


def test_warns_when_a_user_timer_is_enabled(tmp_path: pathlib.Path) -> None:
    units = tmp_path / ".config" / "systemd" / "user"
    wants = units / "timers.target.wants"
    wants.mkdir(parents=True)
    (units / "gai-netbox-sync.timer").write_text("[Timer]\n")
    (wants / "gai-netbox-sync.timer").symlink_to(units / "gai-netbox-sync.timer")
    out = _run(tmp_path)
    assert "gai-netbox-sync timer enabled" in out and "install-timers.sh --remove" in out
    assert "gai-fcr-inbox" not in out


def test_warns_on_dangling_enable_link(tmp_path: pathlib.Path) -> None:
    wants = tmp_path / ".config" / "systemd" / "user" / "timers.target.wants"
    wants.mkdir(parents=True)
    (wants / "gai-fcr-inbox.timer").symlink_to(tmp_path / "missing.timer")
    assert "gai-fcr-inbox timer enabled" in _run(tmp_path)


def test_no_warning_without_sudo_user(tmp_path: pathlib.Path) -> None:
    script = "warn() { echo WARN; }\nf() {\n" + _warning_block() + "}\nunset SUDO_USER; f\n"
    assert subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout == ""
