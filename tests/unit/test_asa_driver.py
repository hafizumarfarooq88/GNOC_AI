"""Unit tests for WP-20 T6: ASA driver, dual guard, normalisation, masking, fixtures, scripts, allowlist."""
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

from gai.asa import session as asa_session
from gai.asa.parse import parse_running_config, parse_show_version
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
from gai.drivers.asa import (
    AsaDriver,
    mask_asa_secrets,
    normalise_asa_config,
    normalise_asa_failover,
    normalise_asa_output,
    normalise_asa_version,
    parse_asa_failover,
    run_asa_backup_batch,
    run_asa_show_batch,
    sha256_hex,
)
from gai.secrets import Credential
from gai.worker.allowlist import ALLOWED_SCRIPTS, ScriptValidationError, validate_script_call

ROOT = pathlib.Path(__file__).resolve().parents[2]
ASA_FIXTURES = ROOT / "tests" / "fixtures" / "asa"
DETECT_FIXTURES = ROOT / "tests" / "fixtures" / "detect"


def _expected_mask(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]
    return f"<masked sha256:{digest}>"


@dataclass
class MockAsaTransport:
    """In-memory transport capturing every paging and show command sent."""

    banner: str = ""
    prompt: str = "fw-mock-01/pri/act#"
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
# 1. Registry, capabilities & dual read-only guard
# ---------------------------------------------------------------------------


def test_asa_registered_with_backup_and_show_capabilities() -> None:
    reg = get_registration("asa")
    assert reg.driver_cls is AsaDriver
    assert reg.netmiko_device_type == "cisco_asa"
    assert reg.capabilities == frozenset({"show", "backup"})
    assert reg.pending_capabilities == frozenset()

    drv = create_driver(
        DeviceTarget(host="192.0.2.10", platform="asa", cred_ref="lab-asa"),
        transport=MockAsaTransport(),
    )
    assert isinstance(drv, AsaDriver)
    assert isinstance(drv, Driver)
    assert drv.capabilities == frozenset({"show", "backup"})
    assert drv.pending_capabilities == frozenset()


def test_asa_dual_guard_refuses_command_rejected_by_either_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_ASA_GUARD_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_ASA_GUARD_PASSWORD", "example-asa-ro-pw")

    tr = MockAsaTransport()
    drv = AsaDriver(
        DeviceTarget(host="192.0.2.11", platform="asa", cred_ref="lab-asa-guard", name="fw-guard-01"),
        transport=tr,
    )
    with drv:
        baseline = list(tr.sent_commands)
        assert baseline == [("paging", "terminal pager 0")]

        # 1. Allowed by gai.asa.session.check_read_only, refused by gai.drivers.readonly.check("asa", ...).
        pt_cmd = "packet-tracer input inside tcp 192.0.2.1 10000 198.51.100.2 443"
        assert asa_session.check_read_only(pt_cmd) == pt_cmd
        with pytest.raises(ReadOnlyViolation):
            drv.run(pt_cmd)
        assert tr.sent_commands == baseline

        # 2. Refused by both (including changeto and config/write commands).
        for bad in ("changeto context admin", "configure terminal", "show run | redirect disk0:/x"):
            with pytest.raises(ReadOnlyViolation):
                drv.run(bad)
            assert tr.sent_commands == baseline

        # 3. Allowed by gai.drivers.readonly.check("asa", ...), refused by gai.asa.session.check_read_only.
        seen_by_session_guard: list[str] = []

        def _strict_session_guard(cmd: str) -> str:
            seen_by_session_guard.append(cmd)
            if "tech-support" in cmd.lower():
                raise asa_session.ReadOnlyViolation("Refused by session guard")
            return asa_session.check_read_only(cmd)

        monkeypatch.setattr("gai.drivers.asa.asa_session.check_read_only", _strict_session_guard)
        assert readonly_check("asa", "show tech-support") == "show tech-support"
        with pytest.raises(ReadOnlyViolation, match="session guard"):
            drv.run("show tech-support")
        assert tr.sent_commands == baseline
        assert seen_by_session_guard == ["show tech-support"]


# ---------------------------------------------------------------------------
# 2. Normalisation (line-by-line & sha256 stability)
# ---------------------------------------------------------------------------


def test_normalise_asa_config_strips_transient_lines_keeps_asa_version() -> None:
    raw = (
        "fw-edge-01/pri/act# show running-config   \r\n"
        ": Saved   \r\n"
        ":\r\n"
        ": Serial Number: REDACTED\r\n"
        ": Written by gai-ro at 08:12:44.120 UTC Mon Oct 19 2026   \r\n"
        "ASA Version 9.16(4)   \r\n"
        "!\r\n"
        "hostname fw-edge-01.example.com   \r\n"
        "interface GigabitEthernet0/2.210  \r\n"
        " vlan 210  \r\n"
        " nameif dmz-web\t \r\n"
        "Cryptochecksum:abcdef0123456789abcdef0123456789   \r\n"
        ": end   \r\n"
        "fw-edge-01/pri/act#   \r\n"
    )
    norm = normalise_asa_config(raw, prompt="fw-edge-01/pri/act#")
    lines = norm.splitlines()

    assert not any("show running-config" in ln for ln in lines)
    assert not any(ln.strip().startswith(": Saved") for ln in lines)
    assert not any(": Written by" in ln for ln in lines)
    assert not any(ln.startswith("Cryptochecksum:") for ln in lines)
    assert "ASA Version 9.16(4)" in lines
    assert "hostname fw-edge-01.example.com" in lines
    assert " vlan 210" in lines
    assert ": end" in lines
    assert "fw-edge-01/pri/act#" not in lines
    assert all(ln == ln.rstrip(" \t") for ln in lines)


def test_normalise_asa_config_strips_more_prompt_echo_without_explicit_prompt() -> None:
    raw = (
        "fw-mc-01/ctx-prod/act# more system:running-config\n"
        ": Saved\n"
        ": Written by admin at 10:00:00.000 UTC Tue Dec 1 2026\n"
        "ASA Version 9.16(4)\n"
        "hostname fw-ctx-prod.example.com\n"
        "Cryptochecksum:1122334455667788\n"
        ": end\n"
        "fw-mc-01/ctx-prod/act#\n"
    )
    norm = normalise_asa_config(raw)
    assert norm == (
        "ASA Version 9.16(4)\n"
        "hostname fw-ctx-prod.example.com\n"
        ": end\n"
    )


def test_normalise_asa_version_and_failover_strip_uptimes_and_cluster_up() -> None:
    v1 = (
        "fw-edge-01/pri/act# show version   \r\n"
        "Cisco Adaptive Security Appliance Software Version 9.16(4)   \r\n"
        "fw-edge-01.example.com up 41 days 3 hours   \r\n"
        "failover cluster up 41 days 3 hours   \r\n"
        "Model Id:   ASAv10   \r\n"
        "fw-edge-01/pri/act#\r\n"
    )
    v2 = (
        "Cisco Adaptive Security Appliance Software Version 9.16(4)\n"
        "fw-edge-01.example.com up 42 days 8 hours\n"
        "failover cluster up 42 days 8 hours\n"
        "Model Id:   ASAv10\n"
    )
    nv1 = normalise_asa_version(v1, prompt="fw-edge-01/pri/act#")
    nv2 = normalise_asa_version(v2)
    assert nv1 == nv2
    assert sha256_hex(nv1) == sha256_hex(nv2)
    assert "up 41 days" not in nv1
    assert "failover cluster up" not in nv1
    assert "Cisco Adaptive Security Appliance Software Version 9.16(4)" in nv1

    f1 = (
        "fw-edge-01/pri/act# show failover  \r\n"
        "Failover On   \r\n"
        "failover cluster up 41 days 3 hours  \r\n"
        "        This host: Primary - Active  \r\n"
        "                Active time: 3542400 (sec)  \r\n"
        "        Other host: Secondary - Standby Ready  \r\n"
        "                Active time: 0 (sec)  \r\n"
        "fw-edge-01/pri/act#\r\n"
    )
    f2 = (
        "Failover On\n"
        "failover cluster up 42 days 9 hours\n"
        "        This host: Primary - Active\n"
        "                Active time: 3628800 (sec)\n"
        "        Other host: Secondary - Standby Ready\n"
        "                Active time: 0 (sec)\n"
    )
    nf1 = normalise_asa_failover(f1, prompt="fw-edge-01/pri/act#")
    nf2 = normalise_asa_failover(f2)
    assert nf1 == nf2
    assert sha256_hex(nf1) == sha256_hex(nf2)
    assert "Active time:" not in nf1
    assert "failover cluster up" not in nf1
    assert "This host: Primary - Active" in nf1

    assert normalise_asa_output("fw-edge-01# show nameif  \r\noutside  \r\nfw-edge-01#\r\n") == "outside\n"


def test_normalised_sha256_stable_across_transient_capture_differences() -> None:
    cap_a = (
        "fw-edge-01/pri/act# show running-config\n"
        ": Saved\n"
        ": Written by netops at 08:00:00.000 UTC Mon Dec 1 2026\n"
        "ASA Version 9.16(4)   \n"
        "hostname fw-edge-01.example.com  \n"
        "interface GigabitEthernet0/0\t\n"
        " nameif outside   \n"
        "Cryptochecksum:1111222233334444\n"
        ": end\n"
        "fw-edge-01/pri/act#\n"
    )
    cap_b = (
        ": Saved\n"
        ": Written by cron-backup at 14:22:09.500 UTC Tue Dec 2 2026\n"
        "ASA Version 9.16(4)\n"
        "hostname fw-edge-01.example.com\n"
        "interface GigabitEthernet0/0\n"
        " nameif outside\n"
        "Cryptochecksum:9999aaaabbbbcccc\n"
        ": end\n"
    )
    assert sha256_hex(cap_a) != sha256_hex(cap_b)
    norm_a = normalise_asa_config(cap_a)
    norm_b = normalise_asa_config(cap_b)
    assert norm_a == norm_b
    assert sha256_hex(norm_a) == sha256_hex(norm_b)


# ---------------------------------------------------------------------------
# 3. Audit-style masking probe (>= 25 secret lines, ***** preserved, >= 10 plain lines)
# ---------------------------------------------------------------------------


_AUDIT_ASA_SECRET_LINES: list[tuple[str, str, list[str]]] = [
    (
        "enable password pbkdf2",
        "enable password example-enable-pbkdf2 pbkdf2\n",
        ["example-enable-pbkdf2"],
    ),
    (
        "enable password encrypted",
        "enable password example-enable-enc encrypted\n",
        ["example-enable-enc"],
    ),
    (
        "enable password plain level",
        "enable password level 15 example-enable-plain\n",
        ["example-enable-plain"],
    ),
    (
        "username password pbkdf2",
        "username netops password example-user-pbkdf2 pbkdf2 privilege 15\n",
        ["example-user-pbkdf2"],
    ),
    (
        "username password encrypted",
        "username backupop password example-user-enc encrypted privilege 5\n",
        ["example-user-enc"],
    ),
    (
        "username password plain",
        "username breakglass password example-user-plain\n",
        ["example-user-plain"],
    ),
    (
        "passwd plain",
        "passwd example-telnet-plain\n",
        ["example-telnet-plain"],
    ),
    (
        "passwd encrypted",
        "passwd example-telnet-enc encrypted\n",
        ["example-telnet-enc"],
    ),
    (
        "aaa-server host block key",
        "aaa-server TACACS_GRP (inside) host 192.0.2.50\n key example-aaa-tacacs-key\n timeout 5\n",
        ["example-aaa-tacacs-key"],
    ),
    (
        "aaa-server radius block key",
        "aaa-server RADIUS_GRP (inside) host 192.0.2.51\n key example-aaa-radius-key\n",
        ["example-aaa-radius-key"],
    ),
    (
        "ldap-login-password under aaa-server",
        "aaa-server LDAP_GRP (inside) host 192.0.2.52\n ldap-login-dn cn=svc,dc=example,dc=com\n ldap-login-password example-ldap-pw\n",
        ["example-ldap-pw"],
    ),
    (
        "ikev1 pre-shared-key",
        "tunnel-group 203.0.113.10 ipsec-attributes\n ikev1 pre-shared-key example-ikev1-psk\n",
        ["example-ikev1-psk"],
    ),
    (
        "ikev2 local-authentication pre-shared-key",
        "tunnel-group 203.0.113.11 ipsec-attributes\n ikev2 local-authentication pre-shared-key example-ikev2-local\n",
        ["example-ikev2-local"],
    ),
    (
        "ikev2 remote-authentication pre-shared-key",
        "tunnel-group 203.0.113.11 ipsec-attributes\n ikev2 remote-authentication pre-shared-key example-ikev2-remote\n",
        ["example-ikev2-remote"],
    ),
    (
        "tunnel-group bare pre-shared-key",
        "tunnel-group 203.0.113.12 ipsec-attributes\n pre-shared-key example-tg-bare-psk\n",
        ["example-tg-bare-psk"],
    ),
    (
        "snmp-server community",
        "snmp-server community example-snmp-comm-one\n",
        ["example-snmp-comm-one"],
    ),
    (
        "snmp-server host trap community",
        "snmp-server host inside 192.0.2.60 trap community example-snmp-host-trap version 2c\n",
        ["example-snmp-host-trap"],
    ),
    (
        "snmp-server host poll community",
        "snmp-server host management 192.0.2.61 poll community example-snmp-host-poll\n",
        ["example-snmp-host-poll"],
    ),
    (
        "snmp-server user auth sha priv aes 128",
        "snmp-server user monuser SNMP_GRP v3 auth sha example-snmp-auth-sha priv aes 128 example-snmp-priv-aes\n",
        ["example-snmp-auth-sha", "example-snmp-priv-aes"],
    ),
    (
        "snmp-server user encrypted auth md5 priv 3des",
        "snmp-server user trapuser SNMP_GRP v3 encrypted auth md5 example-snmp-auth-md5 priv 3des example-snmp-priv-3des\n",
        ["example-snmp-auth-md5", "example-snmp-priv-3des"],
    ),
    (
        "ntp authentication-key",
        "ntp authentication-key 1 md5 example-ntp-md5-key\n",
        ["example-ntp-md5-key"],
    ),
    (
        "failover key",
        "failover key example-failover-shared-key\n",
        ["example-failover-shared-key"],
    ),
    (
        "failover ipsec pre-shared-key",
        "failover ipsec pre-shared-key example-failover-ipsec-psk\n",
        ["example-failover-ipsec-psk"],
    ),
    (
        "ospf message-digest-key md5",
        "interface GigabitEthernet0/1\n ospf message-digest-key 1 md5 example-ospf-md5-key\n",
        ["example-ospf-md5-key"],
    ),
    (
        "ospf authentication-key",
        "interface GigabitEthernet0/1\n ospf authentication-key example-ospf-auth-key\n",
        ["example-ospf-auth-key"],
    ),
    (
        "bgp neighbor password",
        "router bgp 65010\n address-family ipv4 unicast\n  neighbor 203.0.113.2 password example-bgp-pw\n",
        ["example-bgp-pw"],
    ),
    (
        "crypto ca export password",
        "crypto ca export TP_EDGE pkcs12 example-ca-export-pw\n",
        ["example-ca-export-pw"],
    ),
    (
        "crypto ca import password",
        "crypto ca import TP_EDGE pkcs12 password example-ca-import-pw\n",
        ["example-ca-import-pw"],
    ),
    (
        "key config-key password-encryption",
        "key config-key password-encryption example-master-enc-key\n",
        ["example-master-enc-key"],
    ),
    (
        "safety net password [type] VALUE",
        "custom-feature password 6 example-safety-pw\n",
        ["example-safety-pw"],
    ),
    (
        "safety net key 7 VALUE",
        "custom-feature key 7 example-safety-key-seven\n",
        ["example-safety-key-seven"],
    ),
]

_AUDIT_ASA_PLAIN_LINES: list[str] = [
    "password encryption aes",
    "no failover",
    "crypto ikev2 enable outside",
    "object network DMZ_WEB_01",
    "object-group network DMZ_WEB_SERVERS",
    "access-list outside_access_in extended permit tcp any object DMZ_WEB_01 eq https",
    "access-list inside_access_in remark allow password portal traffic",
    "ntp server 192.0.2.10 key 3 source inside",
    "snmp-server host inside 192.0.2.54 version 3 monuser",
    "ospf authentication message-digest",
    "tunnel-group 203.0.113.50 type ipsec-l2l",
    "ikev2 local-authentication certificate TP_EDGE",
]

_AUDIT_ASA_ASTERISK_LINES: list[str] = [
    "enable password ***** pbkdf2",
    "username gai-ro password ***** pbkdf2 privilege 15",
    "passwd ***** encrypted",
    "aaa-server TACACS_GRP (inside) host 192.0.2.50\n key *****",
    " ikev1 pre-shared-key *****",
    " ikev2 local-authentication pre-shared-key *****",
    " ikev2 remote-authentication pre-shared-key *****",
    " pre-shared-key *****",
    "snmp-server community *****",
    "snmp-server host inside 192.0.2.60 trap community ***** version 2c",
    "snmp-server user monuser SNMP_GRP v3 auth sha ***** priv aes 128 *****",
    "ntp authentication-key 1 md5 *****",
    "failover key *****",
    "failover ipsec pre-shared-key *****",
    " ospf message-digest-key 1 md5 *****",
    " ospf authentication-key *****",
    "  neighbor 203.0.113.2 password *****",
    " ldap-login-password *****",
    "key config-key password-encryption *****",
]


@pytest.mark.parametrize(("label", "snippet", "secrets"), _AUDIT_ASA_SECRET_LINES)
def test_audit_asa_secret_lines_are_masked(label: str, snippet: str, secrets: list[str]) -> None:
    assert len(_AUDIT_ASA_SECRET_LINES) >= 25
    masked = mask_asa_secrets(snippet)
    for sec in secrets:
        assert sec not in masked, f"{label}: secret {sec!r} survived in {masked!r}"
        assert _expected_mask(sec) in masked, f"{label}: missing expected hash tag for {sec!r}"
    # Idempotency: masking twice does not re-hash <masked sha256:xxxxxxxx>.
    assert mask_asa_secrets(masked) == masked


@pytest.mark.parametrize("line", _AUDIT_ASA_PLAIN_LINES)
def test_audit_asa_plain_lines_are_unchanged(line: str) -> None:
    assert len(_AUDIT_ASA_PLAIN_LINES) >= 10
    assert mask_asa_secrets(line + "\n") == line + "\n"


@pytest.mark.parametrize("snippet", _AUDIT_ASA_ASTERISK_LINES)
def test_asa_asterisk_placeholders_are_kept_verbatim(snippet: str) -> None:
    assert mask_asa_secrets(snippet + "\n") == snippet + "\n"
    assert "<masked sha256:" not in mask_asa_secrets(snippet + "\n")


def test_masking_happens_before_artifact_creation_and_disk_write(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_ASA_MASK_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_ASA_MASK_PASSWORD", "example-asa-login-pw")
    monkeypatch.delenv("GAI_ASA_BACKUP_UNMASKED", raising=False)

    full_cfg = "ASA Version 9.16(4)\nhostname fw-mask-01.example.com\n" + "".join(
        s for _, s, _ in _AUDIT_ASA_SECRET_LINES
    )
    all_secrets = [sec for _, _, secs in _AUDIT_ASA_SECRET_LINES for sec in secs]
    show_ver = (ASA_FIXTURES / "asa-edge-01" / "show_version.txt").read_text(encoding="utf-8")
    show_fail = (ASA_FIXTURES / "asa-edge-01" / "show_failover.txt").read_text(encoding="utf-8")

    tr = MockAsaTransport(
        prompt="fw-mask-01/pri/act#",
        responses={
            "show running-config": full_cfg,
            "show version": show_ver,
            "show failover": show_fail,
        },
    )
    target = DeviceTarget(
        host="192.0.2.80",
        platform="asa",
        cred_ref="lab-asa-mask",
        name="fw-mask-01.example.com",
    )
    drv = create_driver(target, transport=tr)
    with drv:
        artifacts = drv.backup()

    assert len(artifacts) == 3
    for art in artifacts:
        for sec in all_secrets:
            assert sec not in art.content, f"Secret {sec!r} survived in {art.kind} ConfigArtifact!"

    out_dir = tmp_path / "asa_backup_out"
    res = run_asa_backup_batch(
        [target],
        output_dir=out_dir,
        transport_factory=lambda _t: tr,
    )
    assert res.exit_code() == 0

    written_files = [p for p in out_dir.rglob("*") if p.is_file()]
    assert any(p.name == "running.txt" for p in written_files)
    assert any(p.name == "version.txt" for p in written_files)
    assert any(p.name == "failover.txt" for p in written_files)
    assert any(p.name == "manifest.json" for p in written_files)
    for file_path in written_files:
        text = file_path.read_text(encoding="utf-8")
        for sec in all_secrets:
            assert sec not in text, f"Secret {sec!r} survived on disk in {file_path}"

    show_dir = tmp_path / "asa_show_out"
    show_res = run_asa_show_batch(
        [target],
        inline_commands=["show running-config"],
        output_dir=show_dir,
        transport_factory=lambda _t: tr,
    )
    assert show_res.exit_code() == 0
    show_file = show_dir / "fw-mask-01.example.com" / "show_running-config.txt"
    assert show_file.is_file()
    show_text = show_file.read_text(encoding="utf-8")
    for sec in all_secrets:
        assert sec not in show_text, f"Secret {sec!r} survived in show output {show_file}"


# ---------------------------------------------------------------------------
# 4. Driver backup() via run(), GAI_ASA_BACKUP_UNMASKED & fallback, failover, multi-context
# ---------------------------------------------------------------------------


def test_asa_driver_backup_uses_run_only_and_records_failover_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_ASA_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_ASA_PASSWORD", "example-asa-ro-pw")
    monkeypatch.delenv("GAI_ASA_BACKUP_UNMASKED", raising=False)

    show_ver = (ASA_FIXTURES / "asa-edge-01" / "show_version.txt").read_text(encoding="utf-8")
    show_run = (ASA_FIXTURES / "asa-edge-01" / "show_running-config.txt").read_text(encoding="utf-8")
    show_fail = (ASA_FIXTURES / "asa-edge-01" / "show_failover.txt").read_text(encoding="utf-8")

    tr = MockAsaTransport(
        prompt="fw-edge-01/pri/act#",
        responses={
            "show version": show_ver,
            "show running-config": show_run,
            "show failover": show_fail,
        },
    )
    drv = AsaDriver(
        DeviceTarget(host="192.0.2.81", platform="asa", cred_ref="lab-asa", name="fw-edge-01"),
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

    expected_cmds = ["show running-config", "show version", "show failover"]
    assert seen_run_cmds == expected_cmds
    assert [cmd for kind, cmd in tr.sent_commands if kind == "command"] == expected_cmds
    assert [a.kind for a in artifacts] == ["running", "version", "failover"]
    assert all(a.os_version == "9.16(4)" for a in artifacts)
    for art in artifacts:
        assert art.metadata["failover_mode"] == "on"
        assert art.metadata["failover_role"] == "Primary"
        assert art.metadata["failover_state"] == "Active"
        assert art.metadata["failover_peer_role"] == "Secondary"
        assert art.metadata["failover_peer_state"] == "Standby Ready"
    assert artifacts[0].metadata["running_config_command"] == "show running-config"
    assert tr.closed is True


def test_asa_unmasked_backup_uses_more_and_falls_back_on_error_or_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_ASA_UNMASK_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_ASA_UNMASK_PASSWORD", "example-asa-ro-pw")
    monkeypatch.setenv("GAI_ASA_BACKUP_UNMASKED", "1")

    show_ver = (ASA_FIXTURES / "asa-edge-01" / "show_version.txt").read_text(encoding="utf-8")
    show_run = (ASA_FIXTURES / "asa-edge-01" / "show_running-config.txt").read_text(encoding="utf-8")
    more_run = (ASA_FIXTURES / "asa-edge-01" / "more_system_running-config.txt").read_text(encoding="utf-8")
    show_fail = (ASA_FIXTURES / "asa-edge-01" / "show_failover.txt").read_text(encoding="utf-8")

    # 1. Allowed: uses `more system:running-config`, masks unmasked secrets before returning.
    tr_ok = MockAsaTransport(
        prompt="fw-edge-01/pri/act#",
        responses={
            "more system:running-config": more_run,
            "show running-config": show_run,
            "show version": show_ver,
            "show failover": show_fail,
        },
    )
    drv_ok = AsaDriver(
        DeviceTarget(host="192.0.2.82", platform="asa", cred_ref="lab-asa-unmask", name="fw-unmask-ok"),
        transport=tr_ok,
    )
    with drv_ok:
        arts_ok = drv_ok.backup()

    sent_ok = [cmd for kind, cmd in tr_ok.sent_commands if kind == "command"]
    assert sent_ok == ["more system:running-config", "show version", "show failover"]
    assert arts_ok[0].command == "more system:running-config"
    assert arts_ok[0].metadata["running_config_command"] == "more system:running-config"
    assert "unmasked_fallback" not in arts_ok[0].metadata
    assert "example-enable-pbkdf2" not in arts_ok[0].content
    assert _expected_mask("example-enable-pbkdf2") in arts_ok[0].content

    # 2. Denied/error responses fall back to `show running-config` and record fallback.
    for err_reply in (
        "ERROR: Command authorization failed\n",
        "% Invalid input detected at '^' marker.\n",
    ):
        tr_fb = MockAsaTransport(
            prompt="fw-edge-01/pri/act#",
            responses={
                "more system:running-config": err_reply,
                "show running-config": show_run,
                "show version": show_ver,
                "show failover": show_fail,
            },
        )
        drv_fb = AsaDriver(
            DeviceTarget(host="192.0.2.83", platform="asa", cred_ref="lab-asa-unmask", name="fw-unmask-fb"),
            transport=tr_fb,
        )
        with drv_fb:
            arts_fb = drv_fb.backup()

        sent_fb = [cmd for kind, cmd in tr_fb.sent_commands if kind == "command"]
        assert sent_fb == [
            "more system:running-config",
            "show running-config",
            "show version",
            "show failover",
        ]
        assert arts_fb[0].command == "show running-config"
        assert arts_fb[0].metadata["running_config_command"] == "show running-config"
        assert arts_fb[0].metadata["unmasked_fallback"] == "true"


def test_parse_asa_failover_active_standby_and_off() -> None:
    off_status = parse_asa_failover("Failover Off\n")
    assert off_status.mode == "off"
    assert off_status.this_state == "Off"
    assert off_status.peer_state is None

    stby_status = parse_asa_failover(
        "Failover On\n"
        "Failover unit Secondary\n"
        "        This host: Secondary - Standby Ready\n"
        "                Active time: 0 (sec)\n"
        "        Other host: Primary - Active\n"
        "                Active time: 1200 (sec)\n"
    )
    assert stby_status.mode == "on"
    assert stby_status.this_role == "Secondary"
    assert stby_status.this_state == "Standby Ready"
    assert stby_status.peer_role == "Primary"
    assert stby_status.peer_state == "Active"


def test_asa_multiple_context_per_device_and_changeto_refused(tmp_path: pathlib.Path) -> None:
    with pytest.raises(ReadOnlyViolation):
        readonly_check("asa", "changeto context ctx-prod")
    with pytest.raises(asa_session.ReadOnlyViolation):
        asa_session.check_read_only("changeto context ctx-prod")

    sys_ctx = DeviceTarget(
        host="192.0.2.10",
        platform="asa",
        name="fw-edge-01",
        replay_dir=ASA_FIXTURES / "asa-edge-01",
    )
    user_ctx = DeviceTarget(
        host="192.0.2.20",
        platform="asa",
        name="fw-ctx-prod",
        replay_dir=ASA_FIXTURES / "asa-ctx-prod",
    )
    out_dir = tmp_path / "asa_contexts"
    res = run_asa_backup_batch([sys_ctx, user_ctx], output_dir=out_dir)
    assert res.exit_code() == 0
    assert (out_dir / "fw-edge-01" / "running.txt").is_file()
    assert (out_dir / "fw-ctx-prod" / "running.txt").is_file()

    manifest = json.loads((out_dir / "fw-edge-01" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["artifacts"][0]["metadata"]["failover_state"] == "Active"
    assert manifest["artifacts"][0]["metadata"]["failover_peer_state"] == "Standby Ready"


@pytest.mark.parametrize(
    ("fixture_name", "expected_hostname", "expected_model"),
    [
        ("asa-edge-01", "fw-edge-01.example.com", "ASAv"),
        ("asa-ctx-prod", "fw-ctx-prod.example.com", "FPR2130-ASA-K9"),
    ],
)
def test_replay_driver_on_sanitized_asa_fixtures(
    fixture_name: str,
    expected_hostname: str,
    expected_model: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GAI_ASA_BACKUP_UNMASKED", raising=False)
    drv = create_driver(
        DeviceTarget(
            host=expected_hostname,
            platform="asa",
            name=expected_hostname,
            replay_dir=ASA_FIXTURES / fixture_name,
        )
    )
    assert isinstance(drv, ReplayDriver)
    with drv:
        info = drv.detect()
        assert info.status == "ok"
        assert info.platform == "asa"
        assert info.hostname == expected_hostname
        assert info.model == expected_model

        artifacts = drv.backup()
        assert [a.kind for a in artifacts] == ["running", "version", "failover"]
        assert all(a.os_version == info.version for a in artifacts)
        assert all(a.metadata.get("normalised_sha256") for a in artifacts)
        assert artifacts[0].metadata["failover_state"] == "Active"


def test_asa_edge_fixture_contains_wp22_facts() -> None:
    """Confirm asa-edge-01 fixture carries sub-interface VLANs, routes, object NAT, ACLs, tunnel-group."""
    run_text = (ASA_FIXTURES / "asa-edge-01" / "show_running-config.txt").read_text(encoding="utf-8")
    ver_text = (ASA_FIXTURES / "asa-edge-01" / "show_version.txt").read_text(encoding="utf-8")
    cfg = parse_running_config(run_text)
    ver = parse_show_version(ver_text)

    assert ver.version == "9.16(4)"
    vlans = sorted(i.vlan for i in cfg.interfaces if i.vlan is not None)
    assert vlans == [210, 220]
    assert "DMZ_WEB_01" in cfg.network_objects
    assert "nat (dmz-web,outside) static 203.0.113.20" in run_text
    assert "tunnel-group 203.0.113.50 ipsec-attributes" in run_text
    assert "outside" in cfg.access_groups_in


# ---------------------------------------------------------------------------
# 5. Error handling: platform_mismatch, DeviceBusyError, connect/timeout, multi-device
# ---------------------------------------------------------------------------


def test_asa_backup_batch_error_handling_and_multi_device_isolation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_ASA_ERR_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_ASA_ERR_PASSWORD", "example-err-pass-nine")

    good = DeviceTarget(
        host="fw-edge-01.example.com",
        platform="asa",
        name="fw-edge-01",
        replay_dir=ASA_FIXTURES / "asa-edge-01",
    )
    mismatch_dir = tmp_path / "ios_mislabelled"
    mismatch_dir.mkdir()
    (mismatch_dir / "show_version.txt").write_text(
        (DETECT_FIXTURES / "ios" / "show_version.txt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    mismatch = DeviceTarget(
        host="fw-mismatch",
        platform="asa",
        name="fw-mismatch",
        replay_dir=mismatch_dir,
    )
    busy = DeviceTarget(
        host="192.0.2.90",
        platform="asa",
        cred_ref="lab-asa-err",
        name="fw-busy",
    )
    failing = DeviceTarget(
        host="192.0.2.91",
        platform="asa",
        cred_ref="lab-asa-err",
        name="fw-timeout",
    )

    busy_lock_conn = MagicMock()
    busy_lock_conn.execute.side_effect = [
        MagicMock(fetchone=MagicMock(return_value=(False,))),
        MagicMock(fetchone=MagicMock(return_value=("nightly-asa-backup (pid 9301)",))),
    ]

    def _lock_factory(target: DeviceTarget) -> Any:
        if target.display_name == "fw-busy":
            return busy_lock_conn
        return None

    def _transport_factory(target: DeviceTarget) -> MockAsaTransport:
        if target.display_name == "fw-timeout":
            return MockAsaTransport(connect_exc=TimeoutError("timed out using example-err-pass-nine"))
        return MockAsaTransport()

    out_dir = tmp_path / "out"
    res = run_asa_backup_batch(
        [mismatch, busy, failing, good],
        output_dir=out_dir,
        lock_conn_provider=_lock_factory,
        transport_factory=_transport_factory,
    )

    by_dev = {r.device: r for r in res.results}
    assert by_dev["fw-mismatch"].status == "skipped"
    assert any("platform_mismatch" in c for c in by_dev["fw-mismatch"].changes)
    assert not (out_dir / "fw-mismatch").exists()

    assert by_dev["fw-busy"].status == "skipped_busy"
    assert any("nightly-asa-backup (pid 9301)" in c for c in by_dev["fw-busy"].changes)

    assert by_dev["fw-timeout"].status == "failed"
    assert by_dev["fw-timeout"].error is not None
    assert "example-err-pass-nine" not in by_dev["fw-timeout"].error

    assert by_dev["fw-edge-01"].status == "ok"
    assert (out_dir / "fw-edge-01" / "running.txt").is_file()
    assert (out_dir / "fw-edge-01" / "failover.txt").is_file()
    assert (out_dir / "fw-edge-01" / "manifest.json").is_file()
    assert res.exit_code() == 2


# ---------------------------------------------------------------------------
# 6. Standalone scripts & worker allowlist
# ---------------------------------------------------------------------------


def test_asa_config_backup_script_dry_run_and_replay_json(tmp_path: pathlib.Path) -> None:
    out_dir = tmp_path / "cli_asa_backup"
    sub_env = {**os.environ, "PYTHONPATH": str(ROOT)}

    dry = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "asa-config-backup.py"),
            "--host",
            "fw-edge-01.example.com",
            "--platform",
            "asa",
            "--replay",
            str(ASA_FIXTURES / "asa-edge-01"),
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
            str(ROOT / "scripts" / "asa-config-backup.py"),
            "--host",
            "fw-edge-01.example.com",
            "--replay",
            str(ASA_FIXTURES / "asa-edge-01"),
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
    assert (out_dir / "fw-edge-01.example.com" / "running.txt").is_file()
    assert (out_dir / "fw-edge-01.example.com" / "version.txt").is_file()
    assert (out_dir / "fw-edge-01.example.com" / "failover.txt").is_file()
    assert (out_dir / "fw-edge-01.example.com" / "manifest.json").is_file()


def test_asa_show_commands_run_checks_every_command_and_supports_command_sets(
    tmp_path: pathlib.Path,
) -> None:
    cmd_file = tmp_path / "baseline.txt"
    cmd_file.write_text("# ASA baseline\nshow version\nshow failover\n", encoding="utf-8")

    # Unsafe commands (including changeto and packet-tracer) must raise ReadOnlyViolation BEFORE any I/O
    for unsafe_cmd in (
        "configure terminal",
        "changeto context admin",
        "packet-tracer input inside tcp 192.0.2.1 1000 198.51.100.2 443",
        "show running-config | redirect disk0:/leak.cfg",
    ):
        bad_file = tmp_path / "bad.txt"
        bad_file.write_text(f"show version\n{unsafe_cmd}\n", encoding="utf-8")
        tr = MockAsaTransport()
        with pytest.raises(ReadOnlyViolation):
            run_asa_show_batch(
                [DeviceTarget(host="192.0.2.10", platform="asa", cred_ref="lab-asa")],
                command_set_path=bad_file,
                transport_factory=lambda _t, tr=tr: tr,
            )
        assert tr.sent_commands == []

    out_dir = tmp_path / "show_out"
    sub_env = {**os.environ, "PYTHONPATH": str(ROOT)}
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "asa-show-commands-run.py"),
            "--host",
            "fw-ctx-prod.example.com",
            "--platform",
            "asa",
            "--replay",
            str(ASA_FIXTURES / "asa-ctx-prod"),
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
    assert (out_dir / "fw-ctx-prod.example.com" / "show_version.txt").is_file()
    assert (out_dir / "fw-ctx-prod.example.com" / "show_failover.txt").is_file()
    assert (out_dir / "fw-ctx-prod.example.com" / "show_running-config.txt").is_file()

    bad_proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "asa-show-commands-run.py"),
            "--host",
            "fw-ctx-prod.example.com",
            "--platform",
            "asa",
            "--replay",
            str(ASA_FIXTURES / "asa-ctx-prod"),
            "--command",
            "changeto context system",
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


def test_worker_allowlist_registers_asa_scripts_with_path_and_ref_validation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "asa-config-backup.py" in ALLOWED_SCRIPTS
    assert "asa-show-commands-run.py" in ALLOWED_SCRIPTS

    backup_spec = ALLOWED_SCRIPTS["asa-config-backup.py"]
    show_spec = ALLOWED_SCRIPTS["asa-show-commands-run.py"]
    assert backup_spec.path_flags == frozenset({"--output", "--replay", "--inventory"})
    assert show_spec.path_flags == frozenset({"--output", "--replay", "--inventory", "--command-set"})
    assert "--cred-ref" in backup_spec.ref_flags
    assert "--enable-ref" in backup_spec.ref_flags

    monkeypatch.setenv("GAI_WORKER_ALLOWED_ROOTS", str(tmp_path))
    out_dir = tmp_path / "jobs"
    cmd_set = tmp_path / "cmds.txt"
    cmd_set.write_text("show version\n", encoding="utf-8")

    _, _, clean_b = validate_script_call(
        "asa-config-backup.py",
        ["--device", "fw-edge-01", "--output", str(out_dir), "--cred-ref", "asa-ro", "--json"],
    )
    assert "--output" in clean_b
    assert "--json" not in clean_b

    _, _, clean_s = validate_script_call(
        "asa-show-commands-run.py",
        [
            "--host",
            "192.0.2.10",
            "--platform",
            "asa",
            "--command-set",
            str(cmd_set),
            "--output",
            str(out_dir),
        ],
    )
    assert "--command-set" in clean_s

    for bad_path in ("/etc/passwd", "../outside", str(tmp_path / ".." / "escape")):
        with pytest.raises(ScriptValidationError) as exc_b:
            validate_script_call("asa-config-backup.py", ["--device", "fw1", "--output", bad_path])
        assert exc_b.value.error_type == "ScriptArgumentError"

        with pytest.raises(ScriptValidationError) as exc_s:
            validate_script_call("asa-show-commands-run.py", ["--device", "fw1", "--command-set", bad_path])
        assert exc_s.value.error_type == "ScriptArgumentError"

    with pytest.raises(ScriptValidationError) as exc_ref:
        validate_script_call(
            "asa-config-backup.py",
            ["--device", "fw1", "--cred-ref", "../bad-ref"],
        )
    assert exc_ref.value.error_type == "ScriptArgumentError"


def test_audit_fcr_path_guard_stays_show_and_packet_tracer_only() -> None:
    """QA WP-20 T6 F1: the FCR-path ASA guard is not widened by the backup driver."""
    from gai.asa import session as asa_session
    from gai.drivers.asa import check_asa_command
    from gai.drivers.readonly import ReadOnlyViolation

    for cmd in ("more system:running-config", "dir disk0:"):
        with pytest.raises(asa_session.ReadOnlyViolation):
            asa_session.check_read_only(cmd)
    assert check_asa_command("more system:running-config") == "more system:running-config"
    assert check_asa_command("dir disk0:") == "dir disk0:"
    for cmd in ("more system:running-config | include key", "more disk0:/startup.cfg", "dir disk0: > x"):
        with pytest.raises(ReadOnlyViolation):
            check_asa_command(cmd)


# QA WP-20 T6 F2: each of these leaked before the fix (type digits masked instead of the key, etc.).
@pytest.mark.parametrize(
    ("line", "secret"),
    [
        (" ikev2 remote-authentication pre-shared-key 8 example-ikev2-psk", "example-ikev2-psk"),
        (" ikev1 pre-shared-key 0 example-ikev1-psk", "example-ikev1-psk"),
        ("failover ipsec pre-shared-key 0 example-fo-psk", "example-fo-psk"),
        (" secondary-pre-shared-key example-secondary-psk", "example-secondary-psk"),
        ("aaa-server RAD (inside) host 192.0.2.30 key example-aaa-key", "example-aaa-key"),
        (" radius-common-pw example-radius-common", "example-radius-common"),
    ],
)
def test_audit_asa_secret_forms_are_masked(line: str, secret: str) -> None:
    from gai.drivers.asa import mask_asa_secrets

    out = mask_asa_secrets(line + "\n")
    assert secret not in out
    assert "<masked sha256:" in out
