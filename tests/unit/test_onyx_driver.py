"""Unit tests for WP-20 T7a: Mellanox Onyx driver, normalisation, masking, Cumulus path, scripts, allowlist."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from gai.drivers import (
    PAGING_COMMANDS,
    DeviceTarget,
    Driver,
    ReadOnlyViolation,
    ReplayDriver,
    UnsupportedPlatformError,
    create_driver,
    get_registration,
)
from gai.drivers import (
    check as readonly_check,
)
from gai.drivers.onyx import (
    BACKUP_COMMANDS,
    OnyxDriver,
    mask_onyx_secrets,
    normalise_onyx_config,
    normalise_onyx_output,
    normalise_onyx_version,
    run_onyx_backup_batch,
    run_onyx_show_batch,
    sha256_hex,
)
from gai.secrets import Credential
from gai.worker.allowlist import ALLOWED_SCRIPTS, ScriptValidationError, validate_script_call

ROOT = pathlib.Path(__file__).resolve().parents[2]
ONYX_FIXTURES = ROOT / "tests" / "fixtures" / "onyx"
DETECT_FIXTURES = ROOT / "tests" / "fixtures" / "detect"


def _expected_mask(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]
    return f"<masked sha256:{digest}>"


@dataclass
class MockOnyxTransport:
    """In-memory transport capturing every paging and show command sent."""

    banner: str = ""
    prompt: str = "sn2700-leaf-01 [standalone: master] #"
    responses: dict[str, str] = field(default_factory=dict)
    sent_commands: list[tuple[str, str]] = field(default_factory=list)
    connect_exc: Exception | None = None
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
        if self.connect_exc is not None:
            raise self.connect_exc

    def send_paging(self, command: str, *, read_timeout: float) -> str:
        self.sent_commands.append(("paging", command))
        return ""

    def send_command(self, command: str, *, read_timeout: float) -> str:
        self.sent_commands.append(("command", command))
        if command in self.responses:
            return self.responses[command]
        return f"output for {command}"

    def close(self) -> None:
        self.closed = True


# ---------------------------------------------------------------------------
# 1. Registry, driver contract, Netmiko enable() & paging
# ---------------------------------------------------------------------------


def test_onyx_registered_with_backup_and_show_capabilities() -> None:
    reg = get_registration("onyx")
    assert reg.driver_cls is OnyxDriver
    assert reg.netmiko_device_type == "mellanox_mlnxos"
    assert reg.capabilities == frozenset({"show", "backup"})
    assert reg.pending_capabilities == frozenset()
    assert reg.paging_commands == ("no cli session paging enable",)

    drv = create_driver(
        DeviceTarget(host="192.0.2.10", platform="onyx", cred_ref="lab-onyx"),
        transport=MockOnyxTransport(),
    )
    assert isinstance(drv, OnyxDriver)
    assert isinstance(drv, Driver)
    assert drv.capabilities == frozenset({"show", "backup"})
    assert drv.pending_capabilities == frozenset()


def test_onyx_login_calls_netmiko_enable_and_fixed_paging_without_configure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_ONYX_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_ONYX_PASSWORD", "example-login-pw")

    mock_conn = MagicMock()
    mock_conn.base_prompt = "sn2700-leaf-01 [standalone: master] #"
    mock_conn.banner = "Mellanox Onyx"
    mock_conn.send_command.return_value = "Product name: Onyx\nProduct release: 3.10.4206\n"

    drv = create_driver(
        DeviceTarget(host="192.0.2.10", platform="onyx", cred_ref="lab-onyx", name="sn2700-leaf-01")
    )
    with patch("gai.drivers.ssh.verify_host_key", return_value="SHA256:fake"):
        with patch("netmiko.ConnectHandler", return_value=mock_conn) as ch:
            with drv:
                mock_conn.enable.assert_called_once()
                mock_conn.config_mode.assert_not_called()
                mock_conn.send_config_set.assert_not_called()
                mock_conn.send_command.assert_called_once_with(
                    "no cli session paging enable",
                    read_timeout=120.0,
                )
                assert ch.call_args.kwargs["device_type"] == "mellanox_mlnxos"
                assert ch.call_args.kwargs["ssh_strict"] is True
                assert "secret" not in ch.call_args.kwargs
                info = drv.detect()
                assert info.platform == "onyx"
                assert info.status == "ok"
    mock_conn.disconnect.assert_called_once()
    assert PAGING_COMMANDS["onyx"] == ("no cli session paging enable",)


# ---------------------------------------------------------------------------
# 2. Normalisation (pure functions & sha256 stability)
# ---------------------------------------------------------------------------


def test_normalise_onyx_config_strips_headers_whitespace_and_prompt_echo() -> None:
    raw = (
        "sn2700-leaf-01 [mlag-vip-domain: master] # show running-config   \r\n"
        "##\r\n"
        '## Running database "initial"   \r\n'
        "## Generated at 2026/12/01 10:15:32 +0000\t\r\n"
        "## Hostname: sn2700-leaf-01.example.com   \r\n"
        "## Generated by user admin   \r\n"
        "## Note: configuration snapshot   \r\n"
        "##\r\n"
        "   vlan 120   \r\n"
        "   interface ethernet 1/1 switchport mode trunk\t \r\n"
        "   switchport trunk allowed-vlan add 120   \r\n"
        "sn2700-leaf-01 [mlag-vip-domain: master] #   \r\n"
    )
    norm = normalise_onyx_config(raw, prompt="sn2700-leaf-01 [mlag-vip-domain: master] #")
    lines = norm.splitlines()

    assert not any("show running-config" in ln for ln in lines)
    assert not any("Running database" in ln for ln in lines)
    assert not any("Generated at" in ln for ln in lines)
    assert not any("Generated by" in ln for ln in lines)
    assert not any("Note:" in ln for ln in lines)
    assert "## Hostname: sn2700-leaf-01.example.com" in lines
    assert "   vlan 120" in lines
    assert "   interface ethernet 1/1 switchport mode trunk" in lines
    assert "   switchport trunk allowed-vlan add 120" in lines
    assert "sn2700-leaf-01 [mlag-vip-domain: master] #" not in lines
    assert all(ln == ln.rstrip(" \t") for ln in lines)


def test_normalise_onyx_config_strips_prompt_echo_without_explicit_prompt() -> None:
    raw = (
        "sn2700-leaf-01.example.com [standalone: master] # show running-config\n"
        '## Running database "active"\n'
        "## Generated at 2026/12/02 09:00:00 +0000\n"
        "## Generated by user netops\n"
        "## Note:\n"
        "hostname sn2700-leaf-01.example.com\n"
        "sn2700-leaf-01.example.com [standalone: master] #\n"
    )
    assert normalise_onyx_config(raw) == "hostname sn2700-leaf-01.example.com\n"


def test_normalise_onyx_version_and_output_strip_uptime_whitespace_and_prompt() -> None:
    v1 = (
        "sn2700-leaf-01 [standalone: master] # show version  \r\n"
        "Product name:      Onyx   \r\n"
        "Product release:   3.10.4206\t\r\n"
        "Product model:     MSN2700   \r\n"
        "Host ID:           sn2700-leaf-01.example.com   \r\n"
        "Uptime:            24d 7h 15m 42s   \r\n"
        "System uptime:     24 days, 7 hours   \r\n"
        "sn2700-leaf-01 [standalone: master] #\r\n"
    )
    v2 = (
        "Product name:      Onyx\n"
        "Product release:   3.10.4206\n"
        "Product model:     MSN2700\n"
        "Host ID:           sn2700-leaf-01.example.com\n"
        "Uptime:            25d 1h 02m 11s\n"
        "System uptime:     25 days, 1 hour\n"
    )
    n1 = normalise_onyx_version(v1)
    n2 = normalise_onyx_version(v2)
    assert n1 == n2
    assert sha256_hex(n1) == sha256_hex(n2)
    assert "uptime" not in n1.lower()
    assert "Product release:   3.10.4206" in n1

    inv_raw = (
        "sn2700-leaf-01 [standalone: master] # show inventory   \r\n"
        "CHASSIS  MSN2700  MSN2700-CB2F  REDACTED  A3   \r\n"
        "sn2700-leaf-01 [standalone: master] #\r\n"
    )
    assert (
        normalise_onyx_output(inv_raw, prompt="sn2700-leaf-01 [standalone: master] #")
        == "CHASSIS  MSN2700  MSN2700-CB2F  REDACTED  A3\n"
    )


def test_normalised_sha256_stable_across_transient_capture_differences() -> None:
    cap_a = (
        "sn2700-leaf-01 [mlag-vip-domain: master] # show running-config\r\n"
        '## Running database "initial"\r\n'
        "## Generated at 2026/12/01 08:00:00 +0000\r\n"
        "## Generated by user admin\r\n"
        "## Note: morning capture\r\n"
        "\r\n"
        "   hostname sn2700-leaf-01.example.com  \r\n"
        "   vlan 120\t\r\n"
        "   interface ethernet 1/1 switchport mode trunk   \r\n"
        "sn2700-leaf-01 [mlag-vip-domain: master] #\r\n"
    )
    cap_b = (
        '## Running database "active"\n'
        "## Generated at 2026/12/02 14:22:09 +0000\n"
        "## Generated by user backup\n"
        "## Note: afternoon capture\n"
        "\n"
        "   hostname sn2700-leaf-01.example.com\n"
        "   vlan 120\n"
        "   interface ethernet 1/1 switchport mode trunk\n"
    )
    assert sha256_hex(cap_a) != sha256_hex(cap_b)
    norm_a = normalise_onyx_config(cap_a)
    norm_b = normalise_onyx_config(cap_b)
    assert norm_a == norm_b
    assert sha256_hex(norm_a) == sha256_hex(norm_b)


# ---------------------------------------------------------------------------
# 3. Audit-style masking probe (>= 20 secret lines, >= 10 plain lines)
# ---------------------------------------------------------------------------


_AUDIT_ONYX_SECRET_LINES: list[tuple[str, str, list[str]]] = [
    (
        "username password 7",
        "   username admin password 7 example-onyx-user-seven\n",
        ["example-onyx-user-seven"],
    ),
    (
        "username password 0",
        "   username breakglass password 0 example-onyx-user-zero\n",
        ["example-onyx-user-zero"],
    ),
    (
        "username bare password",
        "   username netops capability admin password example-onyx-user-bare\n",
        ["example-onyx-user-bare"],
    ),
    (
        "snmp-server community",
        "   snmp-server community example-onyx-comm-one ro\n",
        ["example-onyx-comm-one"],
    ),
    (
        "snmp-server user auth md5 priv aes-128",
        "   snmp-server user monuser v3 encrypted auth md5 example-snmp-auth-one priv aes-128 example-snmp-priv-one\n",
        ["example-snmp-auth-one", "example-snmp-priv-one"],
    ),
    (
        "snmp-server user auth sha priv des",
        "   snmp-server user trapuser v3 auth sha example-snmp-auth-two priv des example-snmp-priv-two localizedkey\n",
        ["example-snmp-auth-two", "example-snmp-priv-two"],
    ),
    (
        "snmp-server user auth sha-256 only",
        "   snmp-server user polluser v3 auth sha-256 example-snmp-auth-three\n",
        ["example-snmp-auth-three"],
    ),
    (
        "snmp-server host traps version 2c community",
        "   snmp-server host 192.0.2.50 traps version 2c example-host-comm-one\n",
        ["example-host-comm-one"],
    ),
    (
        "snmp-server host version 2c community",
        "   snmp-server host 192.0.2.51 version 2c example-host-comm-two port 162\n",
        ["example-host-comm-two"],
    ),
    (
        "snmp-server host bare community",
        "   snmp-server host 192.0.2.52 example-host-comm-three\n",
        ["example-host-comm-three"],
    ),
    (
        "radius-server key 7",
        "   radius-server key 7 example-radius-global-seven\n",
        ["example-radius-global-seven"],
    ),
    (
        "radius-server host key 0",
        "   radius-server host 192.0.2.60 auth-port 1812 key 0 example-radius-host-zero\n",
        ["example-radius-host-zero"],
    ),
    (
        "radius-server host bare key",
        "   radius-server host 192.0.2.61 key example-radius-host-bare timeout 5\n",
        ["example-radius-host-bare"],
    ),
    (
        "tacacs-server key 7",
        "   tacacs-server key 7 example-tacacs-global-seven\n",
        ["example-tacacs-global-seven"],
    ),
    (
        "tacacs-server host key 0",
        "   tacacs-server host 192.0.2.62 auth-port 49 key 0 example-tacacs-host-zero\n",
        ["example-tacacs-host-zero"],
    ),
    (
        "tacacs-server host bare key",
        "   tacacs-server host 192.0.2.63 key example-tacacs-host-bare timeout 5\n",
        ["example-tacacs-host-bare"],
    ),
    (
        "ntp authentication-key",
        "   ntp authentication-key 1 md5 example-ntp-auth-one\n",
        ["example-ntp-auth-one"],
    ),
    (
        "ip ospf authentication-key",
        "   interface vlan 10 ip ospf authentication-key 7 example-ospf-auth-seven\n",
        ["example-ospf-auth-seven"],
    ),
    (
        "ip ospf message-digest-key",
        "   interface vlan 10 ip ospf message-digest-key 1 md5 7 example-ospf-md5-seven\n",
        ["example-ospf-md5-seven"],
    ),
    (
        "bgp neighbor inline password",
        "   router bgp 65010 neighbor 203.0.113.2 password 7 example-bgp-pw-seven\n",
        ["example-bgp-pw-seven"],
    ),
    (
        "bgp neighbor bare password",
        "   neighbor 203.0.113.3 password example-bgp-pw-bare\n",
        ["example-bgp-pw-bare"],
    ),
    (
        "ldap bind-password",
        "   ldap bind-password 7 example-ldap-bind-pw\n",
        ["example-ldap-bind-pw"],
    ),
    (
        "crypto key",
        "   crypto isakmp key 7 example-crypto-isakmp-key\n",
        ["example-crypto-isakmp-key"],
    ),
    (
        "web ssl private-key",
        "   web https ssl private-key example-web-ssl-key\n",
        ["example-web-ssl-key"],
    ),
    (
        "pem private key block",
        f"-----{'BEGIN'} PRIVATE KEY-----\nexample-pem-key-line-one\n-----{'END'} PRIVATE KEY-----\n",
        ["example-pem-key-line-one"],
    ),
    (
        "safety net password [type] VALUE",
        "   custom-service password 6 example-safety-pw-six\n",
        ["example-safety-pw-six"],
    ),
    (
        "safety net key 7 VALUE",
        "   custom-peer key 7 example-safety-key-seven\n",
        ["example-safety-key-seven"],
    ),
]

_AUDIT_ONYX_PLAIN_LINES: list[str] = [
    "   vlan 120",
    '   vlan 120 name "PROD_APP"',
    "   interface ethernet 1/1 switchport mode trunk",
    "   switchport trunk allowed-vlan add 120",
    "   interface port-channel 10",
    "   protocol mlag",
    "   mlag-vip mlag-vip-domain ip 198.51.100.10 /24 force",
    "   mlag system-mac 00:00:5e:00:53:10",
    "   interface mlag-port-channel 10 switchport mode trunk",
    "   ntp server 192.0.2.54 key 3 prefer",
    "   ldap bind-dn cn=readonly,dc=example,dc=com",
    "   web https ssl certificate name default-cert",
    "   snmp-server host 192.0.2.50 traps version 3 user monuser",
]


@pytest.mark.parametrize(("label", "snippet", "secrets"), _AUDIT_ONYX_SECRET_LINES)
def test_audit_onyx_secret_lines_are_masked(label: str, snippet: str, secrets: list[str]) -> None:
    assert len(_AUDIT_ONYX_SECRET_LINES) >= 20
    masked = mask_onyx_secrets(snippet)
    for sec in secrets:
        assert sec not in masked, f"{label}: secret {sec!r} survived in {masked!r}"
        assert _expected_mask(sec) in masked, f"{label}: missing expected hash tag for {sec!r}"
    assert mask_onyx_secrets(masked) == masked


@pytest.mark.parametrize("line", _AUDIT_ONYX_PLAIN_LINES)
def test_audit_onyx_plain_lines_are_unchanged(line: str) -> None:
    assert len(_AUDIT_ONYX_PLAIN_LINES) >= 10
    assert mask_onyx_secrets(line + "\n") == line + "\n"


def test_masking_happens_before_artifact_creation_and_disk_write(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_ONYX_MASK_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_ONYX_MASK_PASSWORD", "example-login-pw")

    full_cfg = "hostname sn2700-mask-01.example.com\n" + "".join(
        s for _, s, _ in _AUDIT_ONYX_SECRET_LINES
    )
    all_secrets = [sec for _, _, secs in _AUDIT_ONYX_SECRET_LINES for sec in secs]
    show_ver = (ONYX_FIXTURES / "sn2700-leaf-01" / "show_version.txt").read_text(encoding="utf-8")
    show_inv = (ONYX_FIXTURES / "sn2700-leaf-01" / "show_inventory.txt").read_text(encoding="utf-8")

    tr = MockOnyxTransport(
        prompt="sn2700-mask-01.example.com [standalone: master] #",
        responses={
            "show running-config": full_cfg,
            "show version": show_ver,
            "show inventory": show_inv,
        },
    )
    target = DeviceTarget(
        host="192.0.2.80",
        platform="onyx",
        cred_ref="lab-onyx-mask",
        name="sn2700-mask-01.example.com",
    )
    drv = create_driver(target, transport=tr)
    with drv:
        artifacts = drv.backup()

    assert [a.kind for a in artifacts] == ["running", "version", "inventory"]
    for art in artifacts:
        for sec in all_secrets:
            assert sec not in art.content, f"Secret {sec!r} survived in {art.kind} ConfigArtifact!"

    out_dir = tmp_path / "onyx_backup_out"
    res = run_onyx_backup_batch(
        [target],
        output_dir=out_dir,
        transport_factory=lambda _t: tr,
    )
    assert res.exit_code() == 0

    written_files = [p for p in out_dir.rglob("*") if p.is_file()]
    assert any(p.name == "running.txt" for p in written_files)
    assert not any(p.name == "startup.txt" for p in written_files)
    assert any(p.name == "manifest.json" for p in written_files)
    for file_path in written_files:
        text = file_path.read_text(encoding="utf-8")
        for sec in all_secrets:
            assert sec not in text, f"Secret {sec!r} survived on disk in {file_path}"

    show_dir = tmp_path / "onyx_show_out"
    show_res = run_onyx_show_batch(
        [target],
        inline_commands=["show running-config"],
        output_dir=show_dir,
        transport_factory=lambda _t: tr,
    )
    assert show_res.exit_code() == 0
    show_file = show_dir / "sn2700-mask-01.example.com" / "show_running-config.txt"
    assert show_file.is_file()
    show_text = show_file.read_text(encoding="utf-8")
    for sec in all_secrets:
        assert sec not in show_text, f"Secret {sec!r} survived in show output {show_file}"


# ---------------------------------------------------------------------------
# 4. backup() via run() only, no fake startup-config & ReplayDriver fixtures
# ---------------------------------------------------------------------------


def test_onyx_driver_backup_sends_only_three_commands_through_run_and_notes_no_startup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_ONYX_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_ONYX_PASSWORD", "example-onyx-ro-pw")

    show_ver = (ONYX_FIXTURES / "sn2700-leaf-01" / "show_version.txt").read_text(encoding="utf-8")
    show_run = (ONYX_FIXTURES / "sn2700-leaf-01" / "show_running-config.txt").read_text(encoding="utf-8")
    show_inv = (ONYX_FIXTURES / "sn2700-leaf-01" / "show_inventory.txt").read_text(encoding="utf-8")

    tr = MockOnyxTransport(
        prompt="sn2700-leaf-01.example.com [mlag-vip-domain: master] #",
        responses={
            "show version": show_ver,
            "show running-config": show_run,
            "show inventory": show_inv,
        },
    )
    drv = OnyxDriver(
        DeviceTarget(host="192.0.2.81", platform="onyx", cred_ref="lab-onyx", name="sn2700-leaf-01"),
        transport=tr,
    )

    seen_run_cmds: list[str] = []
    orig_run = drv.run

    def spy_run(cmd: str) -> str:
        seen_run_cmds.append(cmd)
        return orig_run(cmd)

    monkeypatch.setattr(drv, "run", spy_run)

    with drv:
        artifacts = drv.backup()

    assert BACKUP_COMMANDS == (
        ("running", "show running-config"),
        ("version", "show version"),
        ("inventory", "show inventory"),
    )
    assert set(seen_run_cmds) == {"show running-config", "show version", "show inventory"}
    assert "show startup-config" not in seen_run_cmds
    assert [cmd for kind, cmd in tr.sent_commands if kind == "command"] == seen_run_cmds
    assert [a.kind for a in artifacts] == ["running", "version", "inventory"]
    assert all(a.os_version == "3.10.4206" for a in artifacts)
    assert all("startup" not in a.kind for a in artifacts)
    running_art = next(a for a in artifacts if a.kind == "running")
    assert "no separate startup-config" in running_art.metadata.get("startup_config", "").lower()
    assert tr.closed is True


def test_replay_driver_on_sanitized_sn2700_fixture() -> None:
    drv = create_driver(
        DeviceTarget(
            host="sn2700-leaf-01.example.com",
            platform="onyx",
            name="sn2700-leaf-01.example.com",
            replay_dir=ONYX_FIXTURES / "sn2700-leaf-01",
        )
    )
    assert isinstance(drv, ReplayDriver)
    with drv:
        info = drv.detect()
        assert info.status == "ok"
        assert info.platform == "onyx"
        assert info.hostname == "sn2700-leaf-01.example.com"
        assert info.model == "MSN2700"
        assert info.version == "3.10.4206"

        artifacts = drv.backup()
        assert [a.kind for a in artifacts] == ["running", "version", "inventory"]
        assert all(a.os_version == "3.10.4206" for a in artifacts)
        assert all(a.metadata.get("normalised_sha256") for a in artifacts)


# ---------------------------------------------------------------------------
# 5. Cumulus unsupported path & error handling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "banner", "prompt", "show_ver", "expect_show_ver_sent"),
    [
        (
            "cumulus in banner",
            "Welcome to Cumulus Linux",
            "sw-spine#",
            "",
            False,
        ),
        (
            "nvue in banner",
            "NVIDIA NVUE Management Shell",
            "sw-spine#",
            "",
            False,
        ),
        (
            "cumulus keyword in show version",
            "Authorized access only.",
            "sw-spine#",
            "Version: cumulus 5.6.0\n",
            True,
        ),
        (
            "nvue in show version",
            "Authorized access only.",
            "sw-spine#",
            "NVIDIA NVUE 5.6.0\n",
            True,
        ),
    ],
)
def test_cumulus_detected_as_unsupported_and_nothing_else_sent(
    label: str,
    banner: str,
    prompt: str,
    show_ver: str,
    expect_show_ver_sent: bool,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_CU_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_CU_PASSWORD", "example-cu-pw")

    tr = MockOnyxTransport(
        banner=banner,
        prompt=prompt,
        responses={"show version": show_ver},
    )
    target = DeviceTarget(host="192.0.2.88", platform="onyx", cred_ref="lab-cu", name=f"cu-{label}")

    drv = create_driver(target, transport=tr)
    with drv:
        info = drv.detect()
        assert info.platform == "cumulus"
        assert info.status == "unsupported"
        assert info.mismatch_reason is not None
        assert "Cumulus Linux: no driver yet" in info.mismatch_reason
        with pytest.raises(UnsupportedPlatformError, match="Cumulus Linux: no driver yet"):
            drv.backup()

    sent_cmds = [cmd for kind, cmd in tr.sent_commands if kind == "command"]
    assert "show running-config" not in sent_cmds
    assert "show inventory" not in sent_cmds
    if not expect_show_ver_sent:
        assert sent_cmds == []

    # Batch backup and batch show both report skipped/unsupported and send nothing else.
    tr_batch = MockOnyxTransport(banner=banner, prompt=prompt, responses={"show version": show_ver})
    out_dir = tmp_path / "cu_out"
    res = run_onyx_backup_batch(
        [target],
        output_dir=out_dir,
        transport_factory=lambda _t: tr_batch,
    )
    assert res.exit_code() == 0
    assert res.results[0].status == "skipped"
    assert any("unsupported" in c and "Cumulus Linux: no driver yet" in c for c in res.results[0].changes)
    assert not (out_dir / target.display_name).exists()
    batch_cmds = [cmd for kind, cmd in tr_batch.sent_commands if kind == "command"]
    assert "show running-config" not in batch_cmds
    assert "show inventory" not in batch_cmds

    tr_show = MockOnyxTransport(banner=banner, prompt=prompt, responses={"show version": show_ver})
    show_res = run_onyx_show_batch(
        [target],
        inline_commands=["show vlan", "show running-config"],
        output_dir=out_dir,
        transport_factory=lambda _t: tr_show,
    )
    assert show_res.results[0].status == "skipped"
    assert any("Cumulus Linux: no driver yet" in c for c in show_res.results[0].changes)
    show_cmds = [cmd for kind, cmd in tr_show.sent_commands if kind == "command"]
    assert "show vlan" not in show_cmds
    assert "show running-config" not in show_cmds


def test_cumulus_unsupported_fixture_via_replay_driver(tmp_path: pathlib.Path) -> None:
    target = DeviceTarget(
        host="sw-spine-01.example.com",
        platform="onyx",
        name="sw-spine-01.example.com",
        replay_dir=ONYX_FIXTURES / "cumulus-unsupported",
    )
    res = run_onyx_backup_batch([target], output_dir=tmp_path / "cu_replay")
    assert res.exit_code() == 0
    assert res.results[0].status == "skipped"
    assert any("Cumulus Linux: no driver yet" in c for c in res.results[0].changes)


def test_onyx_backup_batch_error_handling_and_multi_device_isolation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_ONYX_ERR_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_ONYX_ERR_PASSWORD", "example-err-pass-nine")

    good = DeviceTarget(
        host="sn2700-leaf-01.example.com",
        platform="onyx",
        name="sn2700-leaf-01",
        replay_dir=ONYX_FIXTURES / "sn2700-leaf-01",
    )
    cumulus = DeviceTarget(
        host="sw-spine-01.example.com",
        platform="onyx",
        name="sw-spine-01",
        replay_dir=ONYX_FIXTURES / "cumulus-unsupported",
    )
    mismatch_dir = tmp_path / "ios_mislabelled"
    mismatch_dir.mkdir()
    (mismatch_dir / "show_version.txt").write_text(
        (DETECT_FIXTURES / "ios" / "show_version.txt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    mismatch = DeviceTarget(
        host="onyx-mismatch",
        platform="onyx",
        name="onyx-mismatch",
        replay_dir=mismatch_dir,
    )
    busy = DeviceTarget(
        host="192.0.2.90",
        platform="onyx",
        cred_ref="lab-onyx-err",
        name="onyx-busy",
    )
    failing = DeviceTarget(
        host="192.0.2.91",
        platform="onyx",
        cred_ref="lab-onyx-err",
        name="onyx-timeout",
    )

    busy_lock_conn = MagicMock()
    busy_lock_conn.execute.side_effect = [
        MagicMock(fetchone=MagicMock(return_value=(False,))),
        MagicMock(fetchone=MagicMock(return_value=("nightly-onyx-backup (pid 9401)",))),
    ]

    def _lock_factory(target: DeviceTarget) -> Any:
        if target.display_name == "onyx-busy":
            return busy_lock_conn
        return None

    def _transport_factory(target: DeviceTarget) -> MockOnyxTransport:
        if target.display_name == "onyx-timeout":
            return MockOnyxTransport(connect_exc=TimeoutError("timed out using example-err-pass-nine"))
        return MockOnyxTransport()

    out_dir = tmp_path / "out"
    res = run_onyx_backup_batch(
        [mismatch, cumulus, busy, failing, good],
        output_dir=out_dir,
        lock_conn_provider=_lock_factory,
        transport_factory=_transport_factory,
    )

    by_dev = {r.device: r for r in res.results}
    assert by_dev["onyx-mismatch"].status == "skipped"
    assert any("platform_mismatch" in c for c in by_dev["onyx-mismatch"].changes)
    assert not (out_dir / "onyx-mismatch").exists()

    assert by_dev["sw-spine-01"].status == "skipped"
    assert any("Cumulus Linux: no driver yet" in c for c in by_dev["sw-spine-01"].changes)
    assert not (out_dir / "sw-spine-01").exists()

    assert by_dev["onyx-busy"].status == "skipped_busy"
    assert any("nightly-onyx-backup (pid 9401)" in c for c in by_dev["onyx-busy"].changes)

    assert by_dev["onyx-timeout"].status == "failed"
    assert by_dev["onyx-timeout"].error is not None
    assert "example-err-pass-nine" not in by_dev["onyx-timeout"].error

    assert by_dev["sn2700-leaf-01"].status == "ok"
    assert (out_dir / "sn2700-leaf-01" / "running.txt").is_file()
    assert not (out_dir / "sn2700-leaf-01" / "startup.txt").exists()
    assert (out_dir / "sn2700-leaf-01" / "version.txt").is_file()
    assert (out_dir / "sn2700-leaf-01" / "inventory.txt").is_file()
    assert (out_dir / "sn2700-leaf-01" / "manifest.json").is_file()
    assert res.exit_code() == 2


# ---------------------------------------------------------------------------
# 6. Standalone scripts & worker allowlist
# ---------------------------------------------------------------------------


def test_onyx_config_backup_script_dry_run_and_replay_json(tmp_path: pathlib.Path) -> None:
    out_dir = tmp_path / "cli_onyx_backup"
    sub_env = {**os.environ, "PYTHONPATH": str(ROOT)}

    dry = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "onyx-config-backup.py"),
            "--host",
            "sn2700-leaf-01.example.com",
            "--platform",
            "onyx",
            "--replay",
            str(ONYX_FIXTURES / "sn2700-leaf-01"),
            "--output",
            str(out_dir),
            "--dry-run",
            "--json",
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    dry_doc = json.loads(dry.stdout)
    assert dry_doc["results"][0]["status"] == "ok"
    assert not out_dir.exists()

    real = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "onyx-config-backup.py"),
            "--host",
            "sn2700-leaf-01.example.com",
            "--replay",
            str(ONYX_FIXTURES / "sn2700-leaf-01"),
            "--output",
            str(out_dir),
            "--json",
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert real.returncode == 0, real.stderr
    real_doc = json.loads(real.stdout)
    assert real_doc["results"][0]["status"] == "ok"
    assert (out_dir / "sn2700-leaf-01.example.com" / "running.txt").is_file()
    assert not (out_dir / "sn2700-leaf-01.example.com" / "startup.txt").exists()
    assert (out_dir / "sn2700-leaf-01.example.com" / "version.txt").is_file()
    assert (out_dir / "sn2700-leaf-01.example.com" / "inventory.txt").is_file()


def test_onyx_show_commands_run_checks_every_command_and_supports_command_sets(
    tmp_path: pathlib.Path,
) -> None:
    cmd_file = tmp_path / "baseline.txt"
    cmd_file.write_text("# Onyx baseline\nshow version\nshow inventory\n", encoding="utf-8")

    for unsafe_cmd in (
        "configure terminal",
        "no cli session paging enable",
        "show running-config > flash:leak.cfg",
        "show running-config | email ops@example.com",
    ):
        bad_file = tmp_path / "bad.txt"
        bad_file.write_text(f"show version\n{unsafe_cmd}\n", encoding="utf-8")
        tr = MockOnyxTransport()
        with pytest.raises(ReadOnlyViolation):
            run_onyx_show_batch(
                [DeviceTarget(host="192.0.2.10", platform="onyx", cred_ref="lab-onyx")],
                command_set_path=bad_file,
                transport_factory=lambda _t, tr=tr: tr,
            )
        assert tr.sent_commands == []
        with pytest.raises(ReadOnlyViolation):
            readonly_check("onyx", unsafe_cmd)

    out_dir = tmp_path / "show_out"
    sub_env = {**os.environ, "PYTHONPATH": str(ROOT)}
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "onyx-show-commands-run.py"),
            "--host",
            "sn2700-leaf-01.example.com",
            "--platform",
            "onyx",
            "--replay",
            str(ONYX_FIXTURES / "sn2700-leaf-01"),
            "--command-set",
            str(cmd_file),
            "--command",
            "show running-config",
            "--output",
            str(out_dir),
            "--json",
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    assert doc["results"][0]["status"] == "ok"
    assert (out_dir / "sn2700-leaf-01.example.com" / "show_version.txt").is_file()
    assert (out_dir / "sn2700-leaf-01.example.com" / "show_inventory.txt").is_file()
    assert (out_dir / "sn2700-leaf-01.example.com" / "show_running-config.txt").is_file()

    bad_proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "onyx-show-commands-run.py"),
            "--host",
            "sn2700-leaf-01.example.com",
            "--platform",
            "onyx",
            "--replay",
            str(ONYX_FIXTURES / "sn2700-leaf-01"),
            "--command",
            "show running-config > flash:leak.cfg",
            "--json",
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 1
    bad_doc = json.loads(bad_proc.stdout)
    assert bad_doc["results"][0]["status"] == "failed"


def test_worker_allowlist_registers_onyx_scripts_with_path_and_ref_validation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "onyx-config-backup.py" in ALLOWED_SCRIPTS
    assert "onyx-show-commands-run.py" in ALLOWED_SCRIPTS

    backup_spec = ALLOWED_SCRIPTS["onyx-config-backup.py"]
    show_spec = ALLOWED_SCRIPTS["onyx-show-commands-run.py"]
    assert backup_spec.path_flags == frozenset({"--output", "--replay", "--inventory"})
    assert show_spec.path_flags == frozenset({"--output", "--replay", "--inventory", "--command-set"})
    assert "--cred-ref" in backup_spec.ref_flags
    assert "--enable-ref" in backup_spec.ref_flags

    monkeypatch.setenv("GAI_WORKER_ALLOWED_ROOTS", str(tmp_path))
    out_dir = tmp_path / "jobs"
    cmd_set = tmp_path / "cmds.txt"
    cmd_set.write_text("show version\n", encoding="utf-8")

    _, _, clean_b = validate_script_call(
        "onyx-config-backup.py",
        ["--device", "sn2700-leaf-01", "--output", str(out_dir), "--cred-ref", "onyx-ro", "--json"],
    )
    assert "--output" in clean_b
    assert "--json" not in clean_b

    _, _, clean_s = validate_script_call(
        "onyx-show-commands-run.py",
        [
            "--host",
            "192.0.2.10",
            "--platform",
            "onyx",
            "--command-set",
            str(cmd_set),
            "--output",
            str(out_dir),
        ],
    )
    assert "--command-set" in clean_s

    for bad_path in ("/etc/passwd", "../outside", str(tmp_path / ".." / "escape")):
        with pytest.raises(ScriptValidationError) as exc_b:
            validate_script_call("onyx-config-backup.py", ["--device", "sw1", "--output", bad_path])
        assert exc_b.value.error_type == "ScriptArgumentError"

        with pytest.raises(ScriptValidationError) as exc_s:
            validate_script_call("onyx-show-commands-run.py", ["--device", "sw1", "--command-set", bad_path])
        assert exc_s.value.error_type == "ScriptArgumentError"

    with pytest.raises(ScriptValidationError) as exc_ref:
        validate_script_call(
            "onyx-config-backup.py",
            ["--device", "sw1", "--cred-ref", "../bad-ref"],
        )
    assert exc_ref.value.error_type == "ScriptArgumentError"
