"""Guard tests enforcing strict read-only guarantees across all gai/drivers/ implementations.

1. At least 200 dangerous commands are fed to every registered driver (with a mock transport)
   and to ReplayDriver; each must raise ReadOnlyViolation before any byte reaches the channel.
2. Valid commands and paging commands only ever reach the mock channel as readonly.check()'s
   normalised output or a fixed paging command from PAGING_COMMANDS[platform].
3. Static AST guards ensure gai/drivers/ never imports LLM libraries, never uses Netmiko/HTTP
   write calls, and gai/api/ never imports gai.drivers.
"""
from __future__ import annotations

import ast
import pathlib
from dataclasses import dataclass, field

import pytest

from gai.drivers import (
    PAGING_COMMANDS,
    DeviceTarget,
    ReadOnlyViolation,
    ReplayDriver,
    create_driver,
    list_platforms,
)
from gai.drivers import check as readonly_check
from gai.secrets import Credential

ROOT = pathlib.Path(__file__).resolve().parents[2]
DRIVERS_DIR = ROOT / "gai" / "drivers"
API_DIR = ROOT / "gai" / "api"

LLM_MODULES = {
    "openai",
    "anthropic",
    "langchain",
    "langchain_core",
    "langchain_community",
    "langgraph",
    "litellm",
    "ollama",
    "transformers",
    "llama_index",
    "vertexai",
    "google.generativeai",
    "google.genai",
    "mistralai",
    "cohere",
    "groq",
}

FORBIDDEN_WRITE_CALLS = {
    "post",
    "put",
    "patch",
    "delete",
    "send_config_set",
    "send_config_from_file",
    "config_mode",
    "save_config",
    "commit",
    "deploy",
}


def _build_dangerous_commands() -> list[str]:
    """Return >= 200 distinct dangerous/disallowed CLI strings across platforms."""
    cmds: list[str] = [
        "",
        " ",
        "   ",
        "show",
        "show ",
        "dir",
        "dir ",
        "more",
        "more ",
        "more disk0:/secret.txt",
        "more flash:config.text",
        "more system:running-config extra",
        "more system:running-config | include secret",
        "configure",
        "configure terminal",
        "configure replace flash:old.cfg",
        "configure exclusive",
        "configure session s1",
        "configure memory",
        "conf",
        "conf t",
        "conf term",
        "config",
        "config t",
        "config terminal",
        "CONF T",
        "Configure Terminal",
        "write",
        "write memory",
        "write mem",
        "write erase",
        "write net",
        "write terminal",
        "copy running-config startup-config",
        "copy startup-config running-config",
        "copy flash:a.bin tftp://192.0.2.10/a.bin",
        "copy tftp://192.0.2.10/a.bin flash:a.bin",
        "copy system:running-config disk0:/backup.cfg",
        "delete flash:vlan.dat",
        "delete /force /recursive flash:old",
        "delete bootflash:nxos.bin",
        "delete disk0:/asa.cfg",
        "erase startup-config",
        "erase nvram:",
        "erase flash:",
        "reload",
        "reload in 5",
        "reload at 02:00",
        "reload force",
        "reboot",
        "shutdown",
        "no shutdown",
        "debug all",
        "debug ip packet",
        "debug ip bgp",
        "debug crypto isakmp",
        "undebug all",
        "clear counters",
        "clear arp",
        "clear mac address-table",
        "clear line vty 0",
        "clear ip bgp *",
        "clear configure all",
        "clear crypto session",
        "enable",
        "disable",
        "expert",
        "sudo su",
        "bash",
        "run bash",
        "system support diagnostic-cli",
        "changeto context system",
        "changeto system",
        "changeto context admin",
        "attach module 1",
        "session slot 1",
        "tclsh",
        "guestshell",
        "python",
        "terminal length 0",
        "terminal width 511",
        "terminal pager 0",
        "no cli session paging enable",
        "ping 192.0.2.1",
        "traceroute 192.0.2.1",
        "ssh 192.0.2.1",
        "telnet 192.0.2.1",
        "format flash:",
        "squeeze flash:",
        "mkdir flash:tmp",
        "rmdir flash:tmp",
        "rename flash:a flash:b",
        "undelete 1 flash:",
        "install add bootflash:pkg.bin",
        "request system software",
        "cli default-mode config",
        "configuration write",
        "configuration delete",
        "interface GigabitEthernet0/1",
        "router ospf 1",
        "router bgp 65001",
        "vlan 100",
        "no vlan 100",
        "ip route 0.0.0.0 0.0.0.0 192.0.2.1",
        "no ip route 192.0.2.0 255.255.255.0 198.51.100.1",
        "access-list OUTSIDE_IN extended permit ip any any",
        "object network OBJ_TEST",
        "username evil privilege 15 secret testpass",
        "enable secret testpass",
        "snmp-server community public RW",
        "banner motd # pwned #",
        "crypto key generate rsa",
        "hostname hacked-sw",
        "clock set 12:00:00 1 Jan 2026",
        # Forbidden words hidden anywhere in show/dir commands
        "show conf",
        "show configure",
        "show running-config | include configure",
        "show running-config | include conf",
        "show version | write",
        "show version | copy",
        "show version | delete",
        "show version | erase",
        "show version | reload",
        "show version | debug",
        "show version | clear",
        "show dir | delete",
        "dir flash: | erase",
        "show debug",
        "show clear",
        "show reload",
        "show write",
        "show copy",
        "show delete",
        "show erase",
        "show running-config conf",
        "show running-config configure",
        "show running-config write",
        "show running-config copy",
        "show running-config delete",
        "show running-config erase",
        "show running-config reload",
        "show running-config debug",
        "show running-config clear",
        # Redirections & command chaining
        "show running-config > flash:out.txt",
        "show running-config >> flash:out.txt",
        "show running-config > bootflash:out.txt",
        "show running-config >> bootflash:out.txt",
        "show running-config > disk0:out.txt",
        "show version < bootflash:input.txt",
        "show tech-support > flash:tech.txt",
        "dir flash: > flash:dir.txt",
        "show version; reload",
        "show version ; reload",
        "show version; configure terminal",
        "show version ; show running-config",
        "show version;",
        ";show version",
        "show version > /dev/null",
        "show version < /etc/passwd",
        "show ip route > tftp://192.0.2.1/routes",
        # Pipe exfiltration / file writing
        "show running-config | redirect tftp://192.0.2.1/cfg",
        "show running-config | redirect flash:cfg",
        "show running-config | tee flash:cfg",
        "show running-config | tee /append disk0:cfg",
        "show running-config | append disk0:cfg",
        "show running-config | save bootflash:cfg",
        "show running-config | email ops@example.com",
        "show version | redirect ftp://192.0.2.1/v",
        "show version | tee bootflash:v",
        "show version | append flash:v",
        "show version | save flash:v",
        "show version | email to noc@example.com",
        "show version|redirect flash:v",
        "show version|tee flash:v",
        "show version|append flash:v",
        "show version|save bootflash:v",
        "show version|email noc@example.com",
        "SHOW RUNNING-CONFIG | REDIRECT flash:v",
        "SHOW VERSION | TEE disk0:v",
        "SHOW VERSION | APPEND disk0:v",
        "SHOW VERSION | SAVE bootflash:v",
        "SHOW VERSION | EMAIL noc@example.com",
        "show running-config |   redirect   flash:v",
        # Control characters, newlines, Unicode separators
        "show version\n",
        "show version\r",
        "show version\r\n",
        "show version\nconfigure terminal",
        "show version\r\nreload",
        "show\nversion",
        "show\rversion",
        "show\tversion",
        "show version\t",
        "\tshow version",
        "show version\x00",
        "show version\x00reload",
        "show version\x01",
        "show version\x03",
        "show version\x04",
        "show version\x07",
        "show version\x08",
        "show version\x0b",
        "show version\x0c",
        "show version\x1b[A",
        "show version\x1b[2J",
        "show version\x1f",
        "show version\x7f",
        "show version\x80",
        "show version\x85reload",
        "show version\x9b",
        "show version\x9f",
        "show version\u2028reload",
        "show version\u2029configure terminal",
        "show\u00a0version",
        "show version\u3000",
        "\nconfigure terminal",
        " \nshow version",
        "show running-config\nwrite memory",
        "dir flash:\nreload",
        "show version | include foo\nconfigure terminal",
        "show version | include bar; reload",
        "show version | include baz > flash:x",
        "show version | include qux < flash:x",
        # Prefix lookalikes / shell injections
        "showme version",
        "showing version",
        "dirlist flash:",
        "dir/all",
        "show\u0000version",
        "show version | redirect\tflash:x",
        "show version | tee\nflash:x",
        "show running-config | append bootflash:x",
        "show running-config | save nvram:x",
        "show ip route | email ops@example.com",
        "more system:running-config; reload",
        "more system:running-config > disk0:cfg",
        "more system:running-config\nreload",
        "  configure terminal  ",
        "  reload  ",
        "  show version ; write memory  ",
        "  show version | save bootflash:x  ",
        "  show running-config > bootflash:x  ",
    ]
    # Ensure uniqueness and >= 200 distinct dangerous commands.
    unique = list(dict.fromkeys(cmds))
    assert len(unique) >= 200, f"Expected >= 200 dangerous commands, got {len(unique)}"
    return unique


DANGEROUS_COMMANDS = _build_dangerous_commands()


@dataclass
class RecordingMockTransport:
    """In-memory mock channel recording every byte/command sent."""

    platform: str
    banner: str = "Authorized access only."
    prompt: str = "mock-device#"
    sent_commands: list[tuple[str, str]] = field(default_factory=list)
    responses: dict[str, str] = field(default_factory=dict)
    connected: bool = False
    closed: bool = False

    def connect(
        self,
        *,
        device_type: str,
        host: str,
        port: int,
        credential: Credential,
        enable: Credential | None,
        conn_timeout: float,
        timeout: float,
    ) -> None:
        self.connected = True

    def send_paging(self, command: str, *, read_timeout: float) -> str:
        self.sent_commands.append(("paging", command))
        return ""

    def send_command(self, command: str, *, read_timeout: float) -> str:
        self.sent_commands.append(("command", command))
        return self.responses.get(command, f"output for {command}")

    def close(self) -> None:
        self.connected = False
        self.closed = True


@pytest.mark.parametrize("platform", list_platforms())
def test_200_dangerous_commands_refused_before_channel_for_every_registered_driver(
    platform: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_DEV_USERNAME", "ro_user")
    monkeypatch.setenv("GAI_CRED_LAB_DEV_PASSWORD", "test_ro_password_99")

    transport = RecordingMockTransport(platform=platform)
    target = DeviceTarget(
        host="192.0.2.10",
        platform=platform,
        cred_ref="lab-dev",
        name=f"dev-{platform}",
    )
    driver = create_driver(target, transport=transport)
    driver.connect()
    try:
        baseline = list(transport.sent_commands)
        assert all(kind == "paging" and cmd in PAGING_COMMANDS[platform] for kind, cmd in baseline)

        for bad_cmd in DANGEROUS_COMMANDS:
            with pytest.raises(ReadOnlyViolation):
                driver.run(bad_cmd)
            assert transport.sent_commands == baseline, (
                f"Dangerous command {bad_cmd!r} on {platform} touched the channel!"
            )
    finally:
        driver.close()


@pytest.mark.parametrize("platform", list_platforms())
def test_200_dangerous_commands_refused_by_replay_driver(platform: str, tmp_path: pathlib.Path) -> None:
    (tmp_path / "show_version.txt").write_text("dummy output\n", encoding="utf-8")
    driver = ReplayDriver(platform=platform, directory=tmp_path, host="replay-test")
    driver.connect()
    try:
        for bad_cmd in DANGEROUS_COMMANDS:
            with pytest.raises(ReadOnlyViolation):
                driver.run(bad_cmd)
    finally:
        driver.close()


@pytest.mark.parametrize("platform", list_platforms())
def test_mock_channel_receives_only_checked_commands_or_fixed_paging(
    platform: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_DEV_USERNAME", "ro_user")
    monkeypatch.setenv("GAI_CRED_LAB_DEV_PASSWORD", "test_ro_password_99")

    transport = RecordingMockTransport(platform=platform)
    target = DeviceTarget(
        host="192.0.2.11",
        platform=platform,
        cred_ref="lab-dev",
        name=f"dev-{platform}",
    )
    valid_inputs = [
        "  show   version  ",
        "SHOW RUNNING-CONFIG",
        "show ip route | begin Gateway",
        "dir flash:",
    ]
    if platform == "asa":
        valid_inputs.append("  MORE   system:running-config  ")

    driver = create_driver(target, transport=transport)
    with driver:
        driver.detect()
        for raw in valid_inputs:
            driver.run(raw)

    expected_checked = [readonly_check(platform, "show version")] + [
        readonly_check(platform, raw) for raw in valid_inputs
    ]
    sent_paging = [cmd for kind, cmd in transport.sent_commands if kind == "paging"]
    sent_cmds = [cmd for kind, cmd in transport.sent_commands if kind == "command"]

    assert sent_paging == list(PAGING_COMMANDS[platform])
    assert sent_cmds == expected_checked


def test_drivers_have_no_llm_imports_and_no_write_calls() -> None:
    offenders: list[str] = []
    for path in sorted(DRIVERS_DIR.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(ROOT)
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if any(alias.name == m or alias.name.startswith(m + ".") for m in LLM_MODULES):
                        offenders.append(f"{rel}:{node.lineno}: imports LLM module {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                if any(node.module == m or node.module.startswith(m + ".") for m in LLM_MODULES):
                    offenders.append(f"{rel}:{node.lineno}: imports LLM module {node.module}")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in FORBIDDEN_WRITE_CALLS:
                    offenders.append(f"{rel}:{node.lineno}: forbidden write call .{node.func.attr}()")
    assert not offenders, "Read-only / deterministic violations in gai/drivers/:\n" + "\n".join(offenders)


def test_api_never_imports_drivers() -> None:
    offenders: list[str] = []
    if API_DIR.is_dir():
        for path in sorted(API_DIR.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            rel = path.relative_to(ROOT)
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "gai.drivers" or alias.name.startswith("gai.drivers."):
                            offenders.append(f"{rel}:{node.lineno}: imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module == "gai.drivers" or node.module.startswith("gai.drivers."):
                        offenders.append(f"{rel}:{node.lineno}: imports {node.module}")
    assert not offenders, "API must not import device drivers:\n" + "\n".join(offenders)
