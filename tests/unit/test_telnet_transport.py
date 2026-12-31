"""QA-D-1: opt-in Telnet transport for IOS / IOS-XE lab devices without SSH."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest
from pydantic import ValidationError

from gai.drivers.base import DeviceTarget, DriverConnectionError
from gai.drivers.readonly import ReadOnlyViolation
from gai.drivers.ssh import INSECURE_SESSIONS, BaseSshDriver


@dataclass
class FakeTransport:
    banner: str = ""
    prompt: str = "sw1#"
    connects: list[dict[str, Any]] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)

    def connect(self, **kwargs: Any) -> None:
        self.connects.append(kwargs)

    def send_paging(self, command: str, *, read_timeout: float) -> str:
        return ""

    def send_command(self, command: str, *, read_timeout: float) -> str:
        self.commands.append(command)
        return "ok"

    def close(self) -> None:
        return None


@pytest.fixture(autouse=True)
def _creds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_SW_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_SW_PASSWORD", "test_pw_only_123")


def test_default_transport_is_ssh_on_port_22() -> None:
    t = DeviceTarget(host="192.0.2.10", platform="ios")
    assert t.transport == "ssh" and t.port == 22


@pytest.mark.parametrize("platform", ["ios", "iosxe"])
def test_telnet_defaults_to_port_23(platform: str) -> None:
    t = DeviceTarget(host="192.0.2.10", platform=platform, transport="telnet")
    assert t.port == 23


def test_telnet_keeps_an_explicit_non_ssh_port() -> None:
    assert DeviceTarget(host="192.0.2.10", platform="ios", transport="telnet", port=2323).port == 2323


@pytest.mark.parametrize("platform", ["asa", "ftd", "nxos", "onyx", "fmc"])
def test_telnet_is_refused_for_every_other_platform(platform: str) -> None:
    with pytest.raises(ValidationError, match="Telnet is allowed only for IOS"):
        DeviceTarget(host="192.0.2.10", platform=platform, transport="telnet")


def test_telnet_needs_the_installation_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GAI_ALLOW_TELNET", raising=False)
    tr = FakeTransport()
    drv = BaseSshDriver(DeviceTarget(host="192.0.2.10", platform="ios", transport="telnet", cred_ref="lab-sw"),
                        transport=tr)
    with pytest.raises(DriverConnectionError, match="GAI_ALLOW_TELNET=1"):
        drv.connect()
    assert tr.connects == []  # refused before any connection


def test_telnet_session_uses_the_telnet_device_type_and_is_counted(monkeypatch: pytest.MonkeyPatch,
                                                                    caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.setenv("GAI_ALLOW_TELNET", "1")
    before = INSECURE_SESSIONS.get("ios", 0)
    tr = FakeTransport()
    drv = BaseSshDriver(DeviceTarget(host="192.0.2.10", platform="ios", transport="telnet", cred_ref="lab-sw"),
                        transport=tr)
    with caplog.at_level("WARNING"), drv:
        drv.run("show vlan brief")
    assert tr.connects[0]["device_type"] == "cisco_ios_telnet"
    assert tr.connects[0]["port"] == 23
    assert INSECURE_SESSIONS["ios"] == before + 1
    assert any("INSECURE transport: Telnet" in r.getMessage() for r in caplog.records)


def test_read_only_guard_still_applies_over_telnet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_ALLOW_TELNET", "1")
    tr = FakeTransport()
    drv = BaseSshDriver(DeviceTarget(host="192.0.2.10", platform="ios", transport="telnet", cred_ref="lab-sw"),
                        transport=tr)
    with drv:
        for bad in ("configure terminal", "show run | red tftp://192.0.2.1/x", "write memory"):
            with pytest.raises(ReadOnlyViolation):
                drv.run(bad)
    assert tr.commands == []


def test_ssh_session_never_uses_telnet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_ALLOW_TELNET", "1")
    tr = FakeTransport()
    drv = BaseSshDriver(DeviceTarget(host="192.0.2.10", platform="ios", cred_ref="lab-sw"), transport=tr)
    with drv:
        drv.run("show version")
    assert tr.connects[0]["device_type"] == "cisco_ios"


def test_netmiko_telnet_class_is_told_to_use_telnet(monkeypatch: pytest.MonkeyPatch) -> None:
    """Live lab finding: without device_type the Netmiko class opened SSH to port 23."""
    import netmiko.cisco

    from gai.drivers.ssh import NetmikoTransport
    from gai.secrets import Credential

    seen: dict[str, Any] = {}

    class FakeTelnet:
        base_prompt = "sw1"

        def __init__(self, **kwargs: Any) -> None:
            seen.update(kwargs)

        def enable(self) -> None:
            seen["enabled"] = True

        def disconnect(self) -> None:
            return None

    monkeypatch.setattr(netmiko.cisco, "CiscoIosTelnet", FakeTelnet)
    tr = NetmikoTransport()
    tr.connect(device_type="cisco_ios_telnet", host="192.0.2.10", port=23,
               credential=Credential("ro", "test_pw_only_123"), enable=Credential("enable", "test_en_only_456"),
               conn_timeout=5.0, timeout=10.0)
    assert seen["device_type"] == "cisco_ios_telnet"
    assert seen["port"] == 23 and seen["enabled"] is True
    assert "ssh_strict" not in seen and "alt_key_file" not in seen
