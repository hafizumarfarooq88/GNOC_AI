"""QA-B-1: the installer and doctor check that GAI_BIND_ADDR belongs to this host."""
from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _section(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i : text.index(end, i)]


def test_upgrade_checks_bind_address_before_changing_anything() -> None:
    upgrade = _section((ROOT / "install.sh").read_text(), "  upgrade)\n", ";;")
    assert upgrade.index("require_bind_addr_on_host") < upgrade.index("setup_openbao")
    assert upgrade.index("require_bind_addr_on_host") < upgrade.index("pre_upgrade_backup")


def test_fresh_install_checks_bind_address_before_installing() -> None:
    text = (ROOT / "install.sh").read_text()
    body = text[text.index("    preflight\n") :]
    assert body.index("require_bind_addr_on_host") < body.index("install_base")


def test_doctor_checks_bind_address_first() -> None:
    doctor = _section((ROOT / "bin/gaictl").read_text(), "cmd_doctor() {", "\n}\n")
    assert doctor.index("bind_addr_on_host") < doctor.index('check "Docker daemon running"')


def _run(addr: str) -> int:
    script = f'. "{ROOT}/deploy/lib.sh" >/dev/null 2>&1; GAI_BIND_ADDR={addr}; bind_addr_on_host'
    return subprocess.run(["bash", "-c", script], check=False).returncode


def test_bind_addr_on_host_accepts_loopback_and_any() -> None:
    assert _run("127.0.0.1") == 0
    assert _run("0.0.0.0") == 0  # noqa: S104 - the string is tested, nothing binds


def test_bind_addr_on_host_refuses_an_address_this_host_does_not_have() -> None:
    assert _run("198.51.100.254") != 0  # RFC 5737, never assigned to a CI runner


def _resolve(setting: str) -> str:
    script = (f'. "{ROOT}/deploy/lib.sh" >/dev/null 2>&1; GAI_ETC=/etc/gai; GAI_BIND_ADDR={setting}; '
              'resolve_bind_addr; printf %s "$GAI_BIND_ADDR"')
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False).stdout


def test_auto_resolves_to_an_address_of_this_host() -> None:
    addr = _resolve("auto")
    assert addr and addr.count(".") == 3
    assert _run(addr) == 0  # bind_addr_on_host accepts what auto found


def test_fixed_settings_pass_through() -> None:
    assert _resolve("127.0.0.1") == "127.0.0.1"
    assert _resolve("0.0.0.0") == "0.0.0.0"  # noqa: S104 - the string is tested, nothing binds


def test_new_installs_default_to_auto() -> None:
    text = (ROOT / "gai.env.example").read_text()
    assert "\nGAI_BIND_ADDR=auto\n" in text


def test_load_config_resolves_the_bind_address() -> None:
    lib = (ROOT / "deploy/lib.sh").read_text()
    body = lib[lib.index("load_config() {"):]
    body = body[: body.index("\n}\n")]
    assert "resolve_bind_addr" in body
