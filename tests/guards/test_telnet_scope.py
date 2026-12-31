"""QA-D-1 guard: Telnet stays an IOS / IOS-XE opt-in; never firewalls, FMC, NX-OS or Onyx."""
from __future__ import annotations

from pathlib import Path

from gai.drivers.base import NETMIKO_TELNET_DEVICE_TYPES, TELNET_PLATFORMS

ROOT = Path(__file__).resolve().parents[2]


def test_telnet_platforms_are_only_ios_and_iosxe() -> None:
    assert TELNET_PLATFORMS == frozenset({"ios", "iosxe"})
    assert set(NETMIKO_TELNET_DEVICE_TYPES) == {"ios", "iosxe"}
    assert set(NETMIKO_TELNET_DEVICE_TYPES.values()) == {"cisco_ios_telnet"}


def test_no_firewall_or_fmc_code_mentions_telnet_transport() -> None:
    for folder in ("gai/asa", "gai/fmc", "gai/drivers/asa.py", "gai/drivers/ftd.py", "fwexpert"):
        path = ROOT / folder
        files = [path] if path.is_file() else list(path.rglob("*.py"))
        for f in files:
            text = f.read_text(encoding="utf-8", errors="replace")
            assert "--transport" not in text and "cisco_ios_telnet" not in text, f


def test_only_ios_scripts_offer_the_transport_option() -> None:
    for script in (ROOT / "scripts").glob("*.py"):
        if "--transport" in script.read_text(encoding="utf-8"):
            assert script.name.startswith(("ios-", "device-")), script.name


def test_only_the_driver_transport_opens_telnet_and_only_for_cisco_ios() -> None:
    """The SSH host-key guard covers ConnectHandler; this covers the one Telnet class GAI may use."""
    import re

    hits = []
    for folder in ("gai", "scripts"):
        for f in (ROOT / folder).rglob("*.py"):
            text = f.read_text(encoding="utf-8", errors="replace")
            for m in re.finditer(r"\b(\w*Telnet)\b", text):
                if m.group(1) not in ("CiscoIosTelnet",):
                    continue
                hits.append(str(f.relative_to(ROOT)))
            assert not re.search(r"\b(?!CiscoIosTelnet\b)\w+Telnet\(", text), f
            assert "cisco_ios_telnet" not in text or str(f.relative_to(ROOT)) in (
                "gai/drivers/base.py", "gai/drivers/ssh.py"), f
    assert set(hits) == {"gai/drivers/ssh.py"}, hits
