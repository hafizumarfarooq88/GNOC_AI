"""Unit tests for WP-20 T5: NX-OS driver, normalisation, masking, fixtures, scripts, allowlist."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import MagicMock

import pytest

from gai.drivers import (
    DeviceTarget,
    Driver,
    ReadOnlyViolation,
    ReplayDriver,
    create_driver,
    get_registration,
)
from gai.drivers import (
    check as readonly_check,
)
from gai.drivers.nxos import (
    NxosDriver,
    mask_nxos_secrets,
    normalise_nxos_config,
    normalise_nxos_output,
    normalise_nxos_version,
    run_nxos_backup_batch,
    run_nxos_show_batch,
    sha256_hex,
)
from gai.secrets import Credential
from gai.worker.allowlist import ALLOWED_SCRIPTS, ScriptValidationError, validate_script_call

ROOT = pathlib.Path(__file__).resolve().parents[2]
NXOS_FIXTURES = ROOT / "tests" / "fixtures" / "nxos"
DETECT_FIXTURES = ROOT / "tests" / "fixtures" / "detect"


def _expected_mask(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]
    return f"<masked sha256:{digest}>"


@dataclass
class MockNxosTransport:
    """In-memory transport capturing every paging and show command sent."""

    banner: str = ""
    prompt: str = "n9k-mock-01#"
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
# 1. Registry & driver contract
# ---------------------------------------------------------------------------


def test_nxos_registered_with_backup_and_show_capabilities() -> None:
    reg = get_registration("nxos")
    assert reg.driver_cls is NxosDriver
    assert reg.netmiko_device_type == "cisco_nxos"
    assert reg.capabilities == frozenset({"show", "backup"})
    assert reg.pending_capabilities == frozenset()

    drv = create_driver(
        DeviceTarget(host="192.0.2.10", platform="nxos", cred_ref="lab-nxos"),
        transport=MockNxosTransport(),
    )
    assert isinstance(drv, NxosDriver)
    assert isinstance(drv, Driver)
    assert drv.capabilities == frozenset({"show", "backup"})
    assert drv.pending_capabilities == frozenset()


# ---------------------------------------------------------------------------
# 2. Normalisation (line-by-line & sha256 stability)
# ---------------------------------------------------------------------------


def test_normalise_nxos_config_strips_transient_lines_whitespace_and_prompt_echo() -> None:
    raw = (
        "n9k-core-01# show running-config   \r\n"
        "!Command: show running-config   \r\n"
        "!Running configuration last done at: Mon Dec  1 10:15:00 2026   \r\n"
        "!Time: Mon Dec  1 10:16:00 2026\t\r\n"
        "!Startup config saved at: Mon Dec  1 10:15:30 2026   \r\n"
        "\r\n"
        "version 10.2(6) Bios:version 05.47  \r\n"
        "hostname n9k-core-01.example.com   \r\n"
        "interface Vlan10  \r\n"
        "  no shutdown   \r\n"
        "  ip address 10.244.10.2/24\t \r\n"
        "n9k-core-01#   \r\n"
    )
    norm = normalise_nxos_config(raw, prompt="n9k-core-01#")
    lines = norm.splitlines()

    assert "n9k-core-01# show running-config" not in lines
    assert not any(ln.startswith("!Command:") for ln in lines)
    assert not any("Running configuration last done at:" in ln for ln in lines)
    assert not any(ln.startswith("!Time:") for ln in lines)
    assert not any("Startup config saved at:" in ln for ln in lines)
    assert "version 10.2(6) Bios:version 05.47" in lines
    assert "  no shutdown" in lines
    assert "  ip address 10.244.10.2/24" in lines
    assert "n9k-core-01#" not in lines
    assert all(ln == ln.rstrip(" \t") for ln in lines)


def test_normalise_nxos_config_strips_prompt_echo_without_explicit_prompt() -> None:
    raw = (
        "n9k-leaf-01.example.com#show startup-config\n"
        "!Command: show startup-config\n"
        "!Startup config saved at: Tue Dec  2 08:00:00 2026\n"
        "!Time: Tue Dec  2 08:01:00 2026\n"
        "hostname n9k-leaf-01.example.com\n"
        "n9k-leaf-01.example.com#\n"
    )
    assert normalise_nxos_config(raw) == "hostname n9k-leaf-01.example.com\n"


def test_normalise_nxos_version_and_output_strip_uptime_whitespace_and_prompt() -> None:
    v1 = (
        "n9k-core-01.example.com# show version  \r\n"
        "Cisco Nexus Operating System (NX-OS) Software   \r\n"
        "  NXOS: version 10.2(6) [Feature Release]\t\r\n"
        "  cisco Nexus9000 C93180YC-FX Chassis   \r\n"
        "  Device name: n9k-core-01.example.com   \r\n"
        "n9k-core-01.example.com uptime is 10 day(s), 2 hour(s)  \r\n"
        "Kernel uptime is 45 day(s), 6 hour(s), 12 minute(s), 30 second(s)  \r\n"
        "n9k-core-01.example.com#\r\n"
    )
    v2 = (
        "Cisco Nexus Operating System (NX-OS) Software\n"
        "  NXOS: version 10.2(6) [Feature Release]\n"
        "  cisco Nexus9000 C93180YC-FX Chassis\n"
        "  Device name: n9k-core-01.example.com\n"
        "n9k-core-01.example.com uptime is 11 day(s), 9 hour(s)\n"
        "Kernel uptime is 46 day(s), 13 hour(s), 1 minute(s), 2 second(s)\n"
    )
    n1 = normalise_nxos_version(v1)
    n2 = normalise_nxos_version(v2)
    assert n1 == n2
    assert sha256_hex(n1) == sha256_hex(n2)
    assert "kernel uptime is" not in n1.lower()
    assert "uptime is" not in n1.lower()
    assert "NXOS: version 10.2(6)" in n1

    inv_raw = "n9k-core-01# show inventory   \r\nNAME: \"Chassis\"  \r\nn9k-core-01#\r\n"
    assert normalise_nxos_output(inv_raw, prompt="n9k-core-01#") == 'NAME: "Chassis"\n'


def test_normalised_sha256_stable_across_transient_capture_differences() -> None:
    cap_a = (
        "n9k-core-01# show running-config\n"
        "!Command: show running-config\n"
        "!Running configuration last done at: Mon Dec  1 08:00:00 2026\n"
        "!Time: Mon Dec  1 08:00:05 2026\n"
        "\n"
        "hostname n9k-core-01.example.com  \n"
        "interface Vlan10\t\n"
        "  ip address 10.244.10.2/24   \n"
        "n9k-core-01#\n"
    )
    cap_b = (
        "!Command: show running-config\n"
        "!Running configuration last done at: Tue Dec  2 14:22:09 2026\n"
        "!Time: Tue Dec  2 14:22:15 2026\n"
        "\n"
        "hostname n9k-core-01.example.com\n"
        "interface Vlan10\n"
        "  ip address 10.244.10.2/24\n"
    )
    assert sha256_hex(cap_a) != sha256_hex(cap_b)
    norm_a = normalise_nxos_config(cap_a)
    norm_b = normalise_nxos_config(cap_b)
    assert norm_a == norm_b
    assert sha256_hex(norm_a) == sha256_hex(norm_b)


# ---------------------------------------------------------------------------
# 3. Audit-style masking probe (>= 25 secret lines, >= 10 plain lines)
# ---------------------------------------------------------------------------


_AUDIT_NXOS_SECRET_LINES: list[tuple[str, str, list[str]]] = [
    (
        "username password 5",
        "username netops password 5 example-user-hash-one role network-admin\n",
        ["example-user-hash-one"],
    ),
    (
        "username password 0",
        "username breakglass password 0 example-user-plain-two\n",
        ["example-user-plain-two"],
    ),
    (
        "username secret 5",
        "username backupop secret 5 example-user-secret-three role network-operator\n",
        ["example-user-secret-three"],
    ),
    (
        "snmp-server user auth md5 priv aes-128 localizedkey",
        "snmp-server user monuser network-operator auth md5 example-snmp-auth-one priv aes-128 example-snmp-priv-one localizedkey\n",
        ["example-snmp-auth-one", "example-snmp-priv-one"],
    ),
    (
        "snmp-server user auth sha priv bare",
        "snmp-server user trapuser network-admin auth sha example-snmp-auth-two priv example-snmp-priv-two\n",
        ["example-snmp-auth-two", "example-snmp-priv-two"],
    ),
    (
        "snmp-server user auth sha-256 only",
        "snmp-server user polluser network-operator auth sha-256 example-snmp-auth-three\n",
        ["example-snmp-auth-three"],
    ),
    (
        "snmp-server community with group",
        "snmp-server community example-snmp-comm-one group network-operator\n",
        ["example-snmp-comm-one"],
    ),
    (
        "snmp-server community with acl",
        "snmp-server community example-snmp-comm-two use-acl MGMT_ACL\n",
        ["example-snmp-comm-two"],
    ),
    (
        "snmp-server host traps v2c community",
        "snmp-server host 192.0.2.50 traps version 2c example-host-comm-one udp-port 162\n",
        ["example-host-comm-one"],
    ),
    (
        "snmp-server host informs v1 community",
        "snmp-server host 192.0.2.51 informs version 1 example-host-comm-two\n",
        ["example-host-comm-two"],
    ),
    (
        "snmp-server host bare community",
        "snmp-server host 192.0.2.52 example-host-comm-three\n",
        ["example-host-comm-three"],
    ),
    (
        "tacacs-server key 7",
        "tacacs-server key 7 example-tacacs-global-one\n",
        ["example-tacacs-global-one"],
    ),
    (
        "tacacs-server key 0",
        "tacacs-server key 0 example-tacacs-global-two\n",
        ["example-tacacs-global-two"],
    ),
    (
        "tacacs-server host key 7",
        "tacacs-server host 192.0.2.60 key 7 example-tacacs-host-one port 49 timeout 5\n",
        ["example-tacacs-host-one"],
    ),
    (
        "radius-server key 7",
        "radius-server key 7 example-radius-global-one\n",
        ["example-radius-global-one"],
    ),
    (
        "radius-server host key 0",
        "radius-server host 192.0.2.61 auth-port 1812 acct-port 1813 key 0 example-radius-host-one\n",
        ["example-radius-host-one"],
    ),
    (
        "key-string 7 in key chain",
        "key chain OSPF_KEYS\n  key 1\n    key-string 7 example-keychain-seven\n",
        ["example-keychain-seven"],
    ),
    (
        "key-string bare in key chain",
        "key chain BGP_KEYS\n  key 2\n    key-string example-keychain-bare\n",
        ["example-keychain-bare"],
    ),
    (
        "ip ospf authentication-key 3",
        "interface Ethernet1/48\n  ip ospf authentication-key 3 example-ospf-auth-three\n",
        ["example-ospf-auth-three"],
    ),
    (
        "ip ospf message-digest-key md5 3",
        "interface Ethernet1/48\n  ip ospf message-digest-key 1 md5 3 example-ospf-md5-three\n",
        ["example-ospf-md5-three"],
    ),
    (
        "bgp neighbor indented password 3",
        "router bgp 65010\n  neighbor 203.0.113.2\n    password 3 example-bgp-pw-three\n",
        ["example-bgp-pw-three"],
    ),
    (
        "bgp neighbor inline password 7",
        "router bgp 65010\n  neighbor 203.0.113.3 password 7 example-bgp-pw-seven\n",
        ["example-bgp-pw-seven"],
    ),
    (
        "hsrp authentication text",
        "interface Vlan10\n  hsrp 10\n    authentication text example-hsrp-text-one\n",
        ["example-hsrp-text-one"],
    ),
    (
        "hsrp authentication md5 key-string",
        "interface Vlan20\n  hsrp 20\n    authentication md5 key-string 7 example-hsrp-md5-one\n",
        ["example-hsrp-md5-one"],
    ),
    (
        "vrrp authentication text",
        "interface Vlan30\n  vrrp 30\n    authentication text example-vrrp-text-one\n",
        ["example-vrrp-text-one"],
    ),
    (
        "key config-key password-encrypt",
        "key config-key password-encrypt example-master-key-one\n",
        ["example-master-key-one"],
    ),
    (
        "ntp authentication-key",
        "ntp authentication-key 1 md5 example-ntp-auth-one 7\n",
        ["example-ntp-auth-one"],
    ),
    (
        "safety net password [type] VALUE",
        "  aaa-custom password 6 example-safety-pw-one\n",
        ["example-safety-pw-one"],
    ),
    (
        "safety net key 3 VALUE",
        "  eigrp custom key 3 example-safety-key-three\n",
        ["example-safety-key-three"],
    ),
]

_AUDIT_NXOS_PLAIN_LINES: list[str] = [
    "feature password encryption aes",
    "vpc peer-keepalive destination 198.51.100.2 source 198.51.100.1 vrf management",
    "key chain HSRP_KC",
    "  key 1",
    "    authentication md5 key-chain HSRP_KC",
    "snmp-server host 192.0.2.50 use-vrf management",
    "snmp-server host 192.0.2.50 source-interface mgmt0",
    "tacacs-server directed-request",
    "switchport trunk allowed vlan add 120",
    "username admin role network-admin",
    "ntp trusted-key 1",
    "ip ospf authentication message-digest",
]


@pytest.mark.parametrize(("label", "snippet", "secrets"), _AUDIT_NXOS_SECRET_LINES)
def test_audit_nxos_secret_lines_are_masked(label: str, snippet: str, secrets: list[str]) -> None:
    assert len(_AUDIT_NXOS_SECRET_LINES) >= 25
    masked = mask_nxos_secrets(snippet)
    for sec in secrets:
        assert sec not in masked, f"{label}: secret {sec!r} survived in {masked!r}"
        assert _expected_mask(sec) in masked, f"{label}: missing expected hash tag for {sec!r}"
    # Idempotency: masking twice does not re-hash <masked sha256:xxxxxxxx>.
    assert mask_nxos_secrets(masked) == masked


@pytest.mark.parametrize("line", _AUDIT_NXOS_PLAIN_LINES)
def test_audit_nxos_plain_lines_are_unchanged(line: str) -> None:
    assert len(_AUDIT_NXOS_PLAIN_LINES) >= 10
    assert mask_nxos_secrets(line + "\n") == line + "\n"


def test_mask_nxos_secrets_preserves_options_and_detects_secret_changes() -> None:
    cfg1 = (
        "username admin password 5 example-pass-alpha role network-admin\n"
        "snmp-server user monuser network-operator auth md5 example-auth-alpha "
        "priv aes-128 example-priv-alpha localizedkey\n"
        "snmp-server community example-comm-alpha group network-operator\n"
    )
    cfg2 = cfg1.replace("example-pass-alpha", "example-pass-beta")
    m1 = mask_nxos_secrets(cfg1)
    m2 = mask_nxos_secrets(cfg2)

    assert "example-pass-alpha" not in m1
    assert "example-auth-alpha" not in m1
    assert "example-priv-alpha" not in m1
    assert "example-comm-alpha" not in m1
    assert "role network-admin" in m1
    assert "localizedkey" in m1
    assert "group network-operator" in m1
    assert m1 != m2


def test_masking_happens_before_artifact_creation_and_disk_write(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_NX_MASK_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_NX_MASK_PASSWORD", "example-login-pw")

    full_cfg = "hostname n9k-mask-01.example.com\n" + "".join(
        s for _, s, _ in _AUDIT_NXOS_SECRET_LINES
    )
    all_secrets = [sec for _, _, secs in _AUDIT_NXOS_SECRET_LINES for sec in secs]
    show_ver = (NXOS_FIXTURES / "n9k-core-01" / "show_version.txt").read_text(encoding="utf-8")
    show_inv = (NXOS_FIXTURES / "n9k-core-01" / "show_inventory.txt").read_text(encoding="utf-8")

    tr = MockNxosTransport(
        prompt="n9k-mask-01.example.com#",
        responses={
            "show running-config": full_cfg,
            "show startup-config": full_cfg,
            "show version": show_ver,
            "show inventory": show_inv,
        },
    )
    target = DeviceTarget(
        host="192.0.2.80",
        platform="nxos",
        cred_ref="lab-nx-mask",
        name="n9k-mask-01.example.com",
    )
    drv = create_driver(target, transport=tr)
    with drv:
        artifacts = drv.backup()

    assert len(artifacts) == 4
    for art in artifacts:
        for sec in all_secrets:
            assert sec not in art.content, f"Secret {sec!r} survived in {art.kind} ConfigArtifact!"

    out_dir = tmp_path / "nxos_backup_out"
    res = run_nxos_backup_batch(
        [target],
        output_dir=out_dir,
        transport_factory=lambda _t: tr,
    )
    assert res.exit_code() == 0

    written_files = [p for p in out_dir.rglob("*") if p.is_file()]
    assert any(p.name == "running.txt" for p in written_files)
    assert any(p.name == "startup.txt" for p in written_files)
    assert any(p.name == "manifest.json" for p in written_files)
    for file_path in written_files:
        text = file_path.read_text(encoding="utf-8")
        for sec in all_secrets:
            assert sec not in text, f"Secret {sec!r} survived on disk in {file_path}"

    # Also verify show-command output masking before disk write.
    show_dir = tmp_path / "nxos_show_out"
    show_res = run_nxos_show_batch(
        [target],
        inline_commands=["show running-config"],
        output_dir=show_dir,
        transport_factory=lambda _t: tr,
    )
    assert show_res.exit_code() == 0
    show_file = show_dir / "n9k-mask-01.example.com" / "show_running-config.txt"
    assert show_file.is_file()
    show_text = show_file.read_text(encoding="utf-8")
    for sec in all_secrets:
        assert sec not in show_text, f"Secret {sec!r} survived in show output {show_file}"


# ---------------------------------------------------------------------------
# 4. Driver backup() through run() only, VDC awareness & ReplayDriver fixtures
# ---------------------------------------------------------------------------


def test_nxos_driver_backup_sends_all_four_commands_through_run_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_NXOS_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_NXOS_PASSWORD", "example-nxos-ro-pw")

    show_ver = (NXOS_FIXTURES / "n9k-core-01" / "show_version.txt").read_text(encoding="utf-8")
    show_run = (NXOS_FIXTURES / "n9k-core-01" / "show_running-config.txt").read_text(encoding="utf-8")
    show_start = (NXOS_FIXTURES / "n9k-core-01" / "show_startup-config.txt").read_text(encoding="utf-8")
    show_inv = (NXOS_FIXTURES / "n9k-core-01" / "show_inventory.txt").read_text(encoding="utf-8")

    tr = MockNxosTransport(
        prompt="n9k-core-01.example.com#",
        responses={
            "show version": show_ver,
            "show running-config": show_run,
            "show startup-config": show_start,
            "show inventory": show_inv,
        },
    )
    drv = NxosDriver(
        DeviceTarget(host="192.0.2.81", platform="nxos", cred_ref="lab-nxos", name="n9k-core-01"),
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

    expected_cmds = [
        "show running-config",
        "show startup-config",
        "show version",
        "show inventory",
    ]
    assert seen_run_cmds == expected_cmds
    assert [cmd for kind, cmd in tr.sent_commands if kind == "command"] == expected_cmds
    assert [a.kind for a in artifacts] == ["running", "startup", "version", "inventory"]
    assert all(a.os_version == "10.2(6)" for a in artifacts)
    assert tr.closed is True


def test_nxos_vdc_per_device_and_switchto_vdc_refused(tmp_path: pathlib.Path) -> None:
    with pytest.raises(ReadOnlyViolation):
        readonly_check("nxos", "switchto vdc CORE_PROD")

    vdc_a = DeviceTarget(
        host="n9k-core-01.example.com",
        platform="nxos",
        name="n9k-core-01-vdc-a",
        replay_dir=NXOS_FIXTURES / "n9k-core-01",
    )
    vdc_b = DeviceTarget(
        host="n9k-leaf-01.example.com",
        platform="nxos",
        name="n9k-core-01-vdc-b",
        replay_dir=NXOS_FIXTURES / "n9k-leaf-01",
    )
    out_dir = tmp_path / "vdc_backups"
    res = run_nxos_backup_batch([vdc_a, vdc_b], output_dir=out_dir)
    assert res.exit_code() == 0
    assert (out_dir / "n9k-core-01-vdc-a" / "running.txt").is_file()
    assert (out_dir / "n9k-core-01-vdc-b" / "running.txt").is_file()


@pytest.mark.parametrize(
    ("fixture_name", "expected_hostname", "expected_model"),
    [
        ("n9k-core-01", "n9k-core-01.example.com", "Nexus9000 C93180YC-FX"),
        ("n9k-leaf-01", "n9k-leaf-01.example.com", "Nexus9000 C93108TC-FX"),
    ],
)
def test_replay_driver_on_sanitized_nxos_fixtures(
    fixture_name: str,
    expected_hostname: str,
    expected_model: str,
) -> None:
    drv = create_driver(
        DeviceTarget(
            host=expected_hostname,
            platform="nxos",
            name=expected_hostname,
            replay_dir=NXOS_FIXTURES / fixture_name,
        )
    )
    assert isinstance(drv, ReplayDriver)
    with drv:
        info = drv.detect()
        assert info.status == "ok"
        assert info.platform == "nxos"
        assert info.hostname == expected_hostname
        assert info.model == expected_model

        artifacts = drv.backup()
        assert [a.kind for a in artifacts] == ["running", "startup", "version", "inventory"]
        assert all(a.os_version == info.version for a in artifacts)
        assert all(a.metadata.get("normalised_sha256") for a in artifacts)


# ---------------------------------------------------------------------------
# 5. Error handling: platform_mismatch, DeviceBusyError, connect/timeout, multi-device
# ---------------------------------------------------------------------------


def test_nxos_backup_batch_error_handling_and_multi_device_isolation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_NX_ERR_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_NX_ERR_PASSWORD", "example-err-pass-nine")

    good = DeviceTarget(
        host="n9k-core-01.example.com",
        platform="nxos",
        name="n9k-core-01",
        replay_dir=NXOS_FIXTURES / "n9k-core-01",
    )
    mismatch_dir = tmp_path / "ios_mislabelled"
    mismatch_dir.mkdir()
    (mismatch_dir / "show_version.txt").write_text(
        (DETECT_FIXTURES / "ios" / "show_version.txt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    mismatch = DeviceTarget(
        host="n9k-mismatch",
        platform="nxos",
        name="n9k-mismatch",
        replay_dir=mismatch_dir,
    )
    busy = DeviceTarget(
        host="192.0.2.90",
        platform="nxos",
        cred_ref="lab-nx-err",
        name="n9k-busy",
    )
    failing = DeviceTarget(
        host="192.0.2.91",
        platform="nxos",
        cred_ref="lab-nx-err",
        name="n9k-timeout",
    )

    busy_lock_conn = MagicMock()
    busy_lock_conn.execute.side_effect = [
        MagicMock(fetchone=MagicMock(return_value=(False,))),
        MagicMock(fetchone=MagicMock(return_value=("nightly-nxos-backup (pid 9201)",))),
    ]

    def _lock_factory(target: DeviceTarget) -> Any:
        if target.display_name == "n9k-busy":
            return busy_lock_conn
        return None

    def _transport_factory(target: DeviceTarget) -> MockNxosTransport:
        if target.display_name == "n9k-timeout":
            return MockNxosTransport(connect_exc=TimeoutError("timed out using example-err-pass-nine"))
        return MockNxosTransport()

    out_dir = tmp_path / "out"
    res = run_nxos_backup_batch(
        [mismatch, busy, failing, good],
        output_dir=out_dir,
        lock_conn_provider=_lock_factory,
        transport_factory=_transport_factory,
    )

    by_dev = {r.device: r for r in res.results}
    assert by_dev["n9k-mismatch"].status == "skipped"
    assert any("platform_mismatch" in c for c in by_dev["n9k-mismatch"].changes)
    assert not (out_dir / "n9k-mismatch").exists()

    assert by_dev["n9k-busy"].status == "skipped_busy"
    assert any("nightly-nxos-backup (pid 9201)" in c for c in by_dev["n9k-busy"].changes)

    assert by_dev["n9k-timeout"].status == "failed"
    assert by_dev["n9k-timeout"].error is not None
    assert "example-err-pass-nine" not in by_dev["n9k-timeout"].error

    assert by_dev["n9k-core-01"].status == "ok"
    assert (out_dir / "n9k-core-01" / "running.txt").is_file()
    assert (out_dir / "n9k-core-01" / "manifest.json").is_file()
    assert res.exit_code() == 2


# ---------------------------------------------------------------------------
# 6. Standalone scripts & worker allowlist
# ---------------------------------------------------------------------------


def test_nxos_config_backup_script_dry_run_and_replay_json(tmp_path: pathlib.Path) -> None:
    out_dir = tmp_path / "cli_nxos_backup"
    sub_env = {**os.environ, "PYTHONPATH": str(ROOT)}

    dry = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "nxos-config-backup.py"),
            "--host",
            "n9k-core-01.example.com",
            "--platform",
            "nxos",
            "--replay",
            str(NXOS_FIXTURES / "n9k-core-01"),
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
            str(ROOT / "scripts" / "nxos-config-backup.py"),
            "--host",
            "n9k-core-01.example.com",
            "--replay",
            str(NXOS_FIXTURES / "n9k-core-01"),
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
    assert (out_dir / "n9k-core-01.example.com" / "running.txt").is_file()
    assert (out_dir / "n9k-core-01.example.com" / "startup.txt").is_file()
    assert (out_dir / "n9k-core-01.example.com" / "version.txt").is_file()
    assert (out_dir / "n9k-core-01.example.com" / "inventory.txt").is_file()


def test_nxos_show_commands_run_checks_every_command_and_supports_command_sets(
    tmp_path: pathlib.Path,
) -> None:
    cmd_file = tmp_path / "baseline.txt"
    cmd_file.write_text("# NX-OS baseline\nshow version\nshow inventory\n", encoding="utf-8")

    # Unsafe command (including switchto vdc) must raise ReadOnlyViolation BEFORE any I/O
    for unsafe_cmd in ("configure terminal", "switchto vdc PROD", "show running-config | email ops@example.com"):
        bad_file = tmp_path / "bad.txt"
        bad_file.write_text(f"show version\n{unsafe_cmd}\n", encoding="utf-8")
        tr = MockNxosTransport()
        with pytest.raises(ReadOnlyViolation):
            run_nxos_show_batch(
                [DeviceTarget(host="192.0.2.10", platform="nxos", cred_ref="lab-nxos")],
                command_set_path=bad_file,
                transport_factory=lambda _t, tr=tr: tr,
            )
        assert tr.sent_commands == []

    out_dir = tmp_path / "show_out"
    sub_env = {**os.environ, "PYTHONPATH": str(ROOT)}
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "nxos-show-commands-run.py"),
            "--host",
            "n9k-leaf-01.example.com",
            "--platform",
            "nxos",
            "--replay",
            str(NXOS_FIXTURES / "n9k-leaf-01"),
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
    assert (out_dir / "n9k-leaf-01.example.com" / "show_version.txt").is_file()
    assert (out_dir / "n9k-leaf-01.example.com" / "show_inventory.txt").is_file()
    assert (out_dir / "n9k-leaf-01.example.com" / "show_running-config.txt").is_file()

    bad_proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "nxos-show-commands-run.py"),
            "--host",
            "n9k-leaf-01.example.com",
            "--platform",
            "nxos",
            "--replay",
            str(NXOS_FIXTURES / "n9k-leaf-01"),
            "--command",
            "show running-config > bootflash:leak.cfg",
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


def test_worker_allowlist_registers_nxos_scripts_with_path_and_ref_validation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "nxos-config-backup.py" in ALLOWED_SCRIPTS
    assert "nxos-show-commands-run.py" in ALLOWED_SCRIPTS

    backup_spec = ALLOWED_SCRIPTS["nxos-config-backup.py"]
    show_spec = ALLOWED_SCRIPTS["nxos-show-commands-run.py"]
    assert backup_spec.path_flags == frozenset({"--output", "--replay", "--inventory"})
    assert show_spec.path_flags == frozenset({"--output", "--replay", "--inventory", "--command-set"})
    assert "--cred-ref" in backup_spec.ref_flags
    assert "--enable-ref" in backup_spec.ref_flags

    monkeypatch.setenv("GAI_WORKER_ALLOWED_ROOTS", str(tmp_path))
    out_dir = tmp_path / "jobs"
    cmd_set = tmp_path / "cmds.txt"
    cmd_set.write_text("show version\n", encoding="utf-8")

    _, _, clean_b = validate_script_call(
        "nxos-config-backup.py",
        ["--device", "n9k-core-01", "--output", str(out_dir), "--cred-ref", "nxos-ro", "--json"],
    )
    assert "--output" in clean_b
    assert "--json" not in clean_b

    _, _, clean_s = validate_script_call(
        "nxos-show-commands-run.py",
        [
            "--host",
            "192.0.2.10",
            "--platform",
            "nxos",
            "--command-set",
            str(cmd_set),
            "--output",
            str(out_dir),
        ],
    )
    assert "--command-set" in clean_s

    for bad_path in ("/etc/passwd", "../outside", str(tmp_path / ".." / "escape")):
        with pytest.raises(ScriptValidationError) as exc_b:
            validate_script_call("nxos-config-backup.py", ["--device", "sw1", "--output", bad_path])
        assert exc_b.value.error_type == "ScriptArgumentError"

        with pytest.raises(ScriptValidationError) as exc_s:
            validate_script_call("nxos-show-commands-run.py", ["--device", "sw1", "--command-set", bad_path])
        assert exc_s.value.error_type == "ScriptArgumentError"

    with pytest.raises(ScriptValidationError) as exc_ref:
        validate_script_call(
            "nxos-config-backup.py",
            ["--device", "sw1", "--cred-ref", "../bad-ref"],
        )
    assert exc_ref.value.error_type == "ScriptArgumentError"


# QA WP-20 T5 F1: these leaked before the fix.
@pytest.mark.parametrize(
    ("line", "secret"),
    [
        ("  ip pim hello-authentication ah-md5 3 example-pim-key", "example-pim-key"),
        ("  bfd authentication keyed-sha1 key-id 1 key example-bfd-key", "example-bfd-key"),
        ("  bfd authentication keyed-sha1 key-id 2 hex-key example-bfd-hex", "example-bfd-hex"),
    ],
)
def test_audit_pim_and_bfd_keys_are_masked(line: str, secret: str) -> None:
    from gai.drivers.nxos import mask_nxos_secrets

    out = mask_nxos_secrets(line + "\n")
    assert secret not in out
    assert "<masked sha256:" in out
