"""Unit tests for WP-20 T4: IOS / IOS-XE driver, normalisation, masking, fixtures, scripts, allowlist."""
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
from gai.drivers.ios import (
    IosDriver,
    IosXeDriver,
    mask_ios_secrets,
    normalise_ios_config,
    normalise_ios_version,
    run_ios_backup_batch,
    run_ios_show_batch,
    sha256_hex,
)
from gai.secrets import Credential
from gai.worker.allowlist import ALLOWED_SCRIPTS, ScriptValidationError, validate_script_call

ROOT = pathlib.Path(__file__).resolve().parents[2]
IOS_FIXTURES = ROOT / "tests" / "fixtures" / "ios"
DETECT_FIXTURES = ROOT / "tests" / "fixtures" / "detect"


def _expected_mask(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]
    return f"<masked sha256:{digest}>"


@dataclass
class MockIosTransport:
    """In-memory transport capturing every paging and show command sent."""

    banner: str = ""
    prompt: str = "sw-mock-01#"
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


@pytest.mark.parametrize(
    ("platform", "expected_cls", "expected_netmiko"),
    [
        ("ios", IosDriver, "cisco_ios"),
        ("iosxe", IosXeDriver, "cisco_xe"),
    ],
)
def test_ios_and_iosxe_registered_with_backup_and_show_capabilities(
    platform: str, expected_cls: type[Any], expected_netmiko: str
) -> None:
    reg = get_registration(platform)
    assert reg.driver_cls is expected_cls
    assert reg.netmiko_device_type == expected_netmiko
    assert reg.capabilities == frozenset({"show", "backup"})
    assert reg.pending_capabilities == frozenset()

    drv = create_driver(
        DeviceTarget(host="192.0.2.10", platform=platform, cred_ref="lab-ios"),
        transport=MockIosTransport(),
    )
    assert isinstance(drv, expected_cls)
    assert isinstance(drv, Driver)
    assert drv.capabilities == frozenset({"show", "backup"})


# ---------------------------------------------------------------------------
# 2. Normalisation (line-by-line & sha256 stability)
# ---------------------------------------------------------------------------


def test_normalise_ios_config_strips_transient_lines_whitespace_and_prompt_echo() -> None:
    raw = (
        "sw-acc-01#show running-config   \r\n"
        "Building configuration...   \r\n"
        "\r\n"
        "Current configuration : 4096 bytes  \r\n"
        "!\r\n"
        "! Last configuration change at 10:15:00 UTC Mon Dec 1 2026 by netops   \r\n"
        "! NVRAM config last updated at 10:16:00 UTC Mon Dec 1 2026 by netops   \r\n"
        "!\r\n"
        "hostname sw-acc-01.example.com   \r\n"
        "ntp clock-period 36029209\t\r\n"
        "interface GigabitEthernet1/0/1  \r\n"
        " description uplink   \r\n"
        " switchport mode trunk\t \r\n"
        "banner motd #\r\n"
        "Authorized only\r\n"
        "#\r\n"
        "end  \r\n"
        "sw-acc-01#   \r\n"
    )
    norm = normalise_ios_config(raw, prompt="sw-acc-01#")
    lines = norm.splitlines()

    assert "sw-acc-01#show running-config" not in lines
    assert "Building configuration..." not in lines
    assert not any(ln.startswith("Current configuration") for ln in lines)
    assert not any("Last configuration change" in ln for ln in lines)
    assert not any("NVRAM config last updated" in ln for ln in lines)
    assert not any("ntp clock-period" in ln for ln in lines)
    assert lines[-1] == "end"
    # Interior banner delimiter '#' and leading indentation must be preserved.
    assert "#" in lines
    assert " description uplink" in lines
    assert " switchport mode trunk" in lines
    # No trailing whitespace on any line.
    assert all(ln == ln.rstrip(" \t") for ln in lines)


def test_normalise_ios_config_strips_prompt_echo_without_explicit_prompt() -> None:
    raw = (
        "rtr-edge-01.example.com# show running-config\n"
        "Building configuration...\n"
        "Current configuration : 512 bytes\n"
        "hostname rtr-edge-01.example.com\n"
        "end\n"
        "rtr-edge-01.example.com#\n"
    )
    assert normalise_ios_config(raw) == "hostname rtr-edge-01.example.com\nend\n"


def test_normalise_ios_version_strips_uptime_whitespace_and_prompt() -> None:
    v1 = (
        "sw-acc-01.example.com#show version  \r\n"
        "Cisco IOS XE Software, Version 17.09.04a   \r\n"
        "sw-acc-01.example.com uptime is 12 weeks, 3 days, 4 hours, 18 minutes  \r\n"
        "Uptime for this control processor is 12 weeks, 3 days, 4 hours, 19 minutes\t\r\n"
        "cisco C9300-48P (X86) processor with 819200K/6147K bytes of memory.\r\n"
        "sw-acc-01.example.com#\r\n"
    )
    v2 = (
        "Cisco IOS XE Software, Version 17.09.04a\n"
        "sw-acc-01.example.com uptime is 19 weeks, 1 day, 0 hours, 2 minutes\n"
        "Uptime for this control processor is 19 weeks, 1 day, 0 hours, 3 minutes\n"
        "cisco C9300-48P (X86) processor with 819200K/6147K bytes of memory.\n"
    )
    n1 = normalise_ios_version(v1)
    n2 = normalise_ios_version(v2)
    assert n1 == n2
    assert sha256_hex(n1) == sha256_hex(n2)
    assert "uptime is" not in n1.lower()
    assert "Cisco IOS XE Software, Version 17.09.04a" in n1


def test_normalised_sha256_stable_across_transient_capture_differences() -> None:
    capture_a = (
        "sw-core-01#show running-config\n"
        "Building configuration...\n"
        "\n"
        "Current configuration : 1200 bytes\n"
        "!\n"
        "! Last configuration change at 08:00:00 UTC Mon Dec 1 2026 by alice\n"
        "! NVRAM config last updated at 08:00:10 UTC Mon Dec 1 2026 by alice\n"
        "!\n"
        "hostname sw-core-01.example.com  \n"
        "ntp clock-period 36029110\n"
        "interface Vlan10\t\n"
        " ip address 10.10.10.1 255.255.255.0   \n"
        "end\n"
        "sw-core-01#\n"
    )
    capture_b = (
        "Building configuration...\n"
        "\n"
        "Current configuration : 1244 bytes\n"
        "!\n"
        "! Last configuration change at 14:22:09 UTC Tue Dec 2 2026 by bob\n"
        "! NVRAM config last updated at 14:22:55 UTC Tue Dec 2 2026 by bob\n"
        "!\n"
        "hostname sw-core-01.example.com\n"
        "ntp clock-period 36029999\n"
        "interface Vlan10\n"
        " ip address 10.10.10.1 255.255.255.0\n"
        "end\n"
    )
    assert sha256_hex(capture_a) != sha256_hex(capture_b)
    norm_a = normalise_ios_config(capture_a)
    norm_b = normalise_ios_config(capture_b)
    assert norm_a == norm_b
    assert sha256_hex(norm_a) == sha256_hex(norm_b)


def test_d12_normalise_ios_startup_strips_using_bytes_header() -> None:
    """D-12: IOS router and switch startup headers 'Using N out of M bytes...' must normalise away."""
    running = (
        "Building configuration...\n"
        "Current configuration : 1407 bytes\n"
        "!\n"
        "! Last configuration change at 05:30:00 UTC Fri Jan 1 2027\n"
        "hostname QA-RTR1\n"
        "end\n"
    )
    startup_router = (
        "Using 1398 out of 524288 bytes\n"
        "!\n"
        "! NVRAM config last updated at 05:31:00 UTC Fri Jan 1 2027\n"
        "hostname QA-RTR1\n"
        "end\n"
    )
    startup_switch = (
        "Using 909 out of 524288 bytes, uncompressed size = 1334 bytes\n"
        "!\n"
        "hostname QA-RTR1\n"
        "end\n"
    )
    norm_run = normalise_ios_config(running)
    norm_rtr = normalise_ios_config(startup_router)
    norm_sw = normalise_ios_config(startup_switch)
    assert "Using " not in norm_rtr
    assert "Using " not in norm_sw
    assert norm_run == norm_rtr == norm_sw
    assert sha256_hex(norm_run) == sha256_hex(norm_rtr) == sha256_hex(norm_sw)



# ---------------------------------------------------------------------------
# 3. Masking (all 18 forms + hash-change + idempotency + raw disk check)
# ---------------------------------------------------------------------------


ALL_SECRET_CASES: list[tuple[str, str, list[str]]] = [
    (
        "enable secret",
        "enable secret 9 $9$SecEnableHash01\n",
        ["$9$SecEnableHash01"],
    ),
    (
        "enable password",
        "enable password level 15 7 0822455D0A1601\n",
        ["0822455D0A1601"],
    ),
    (
        "username secret",
        "username netops privilege 15 secret 5 $1$UserSecretHash02\n",
        ["$1$UserSecretHash02"],
    ),
    (
        "username password",
        "username backupop password 7 094F471A1A0A02\n",
        ["094F471A1A0A02"],
    ),
    (
        "snmp-server community",
        "snmp-server community SnmpCommVal03 RW SNMP_MGMT_ACL\n",
        ["SnmpCommVal03"],
    ),
    (
        "snmp-server user auth+priv",
        "snmp-server user monuser MONGRP v3 auth sha SnmpAuthVal04 priv aes 128 SnmpPrivVal05\n",
        ["SnmpAuthVal04", "SnmpPrivVal05"],
    ),
    (
        "tacacs-server key",
        "tacacs-server key 7 045802150C2E06\n",
        ["045802150C2E06"],
    ),
    (
        "tacacs server block key",
        "tacacs server TAC1\n address ipv4 192.0.2.50\n key 0 TacBlockKey07\n",
        ["TacBlockKey07"],
    ),
    (
        "tacacs server plain block key",
        "tacacs server TAC2\n address ipv4 192.0.2.51\n key TacPlainBlock08\n",
        ["TacPlainBlock08"],
    ),
    (
        "radius-server key",
        "radius-server host 192.0.2.52 auth-port 1812 key 0 RadHostKey09\n",
        ["RadHostKey09"],
    ),
    (
        "radius server block key",
        "radius server RAD1\n address ipv4 192.0.2.53\n key 7 01100F17580410\n",
        ["01100F17580410"],
    ),
    (
        "key-string",
        "key chain OSPF_KC\n key 1\n  key-string 7 060506324F4111\n",
        ["060506324F4111"],
    ),
    (
        "key 7|0 in key chains",
        "key chain RIP_KC\n key 0 KeyChainZero12\n key 7 070C285F4D0613\n",
        ["KeyChainZero12", "070C285F4D0613"],
    ),
    (
        "crypto isakmp key",
        "crypto isakmp key IkeKeyVal14 address 198.51.100.10\n",
        ["IkeKeyVal14"],
    ),
    (
        "pre-shared-key",
        "crypto ikev2 keyring KR1\n peer P1\n  pre-shared-key local Ikev2Local15\n  pre-shared-key remote 6 EncIkev2Rem16\n",
        ["Ikev2Local15", "EncIkev2Rem16"],
    ),
    (
        "ppp chap password",
        "interface Serial0/0/0\n ppp chap password 7 02050D48080917\n",
        ["02050D48080917"],
    ),
    (
        "wpa-psk",
        "dot11 ssid CORP_WIFI\n wpa-psk ascii 0 WifiPskSecret18\n",
        ["WifiPskSecret18"],
    ),
    (
        "ip ospf authentication-key",
        "interface GigabitEthernet0/1\n ip ospf authentication-key 7 03075218050019\n",
        ["03075218050019"],
    ),
    (
        "ip ospf message-digest-key",
        "interface GigabitEthernet0/1\n ip ospf message-digest-key 1 md5 7 05080F1C224320\n",
        ["05080F1C224320"],
    ),
    (
        "neighbor password (BGP)",
        "router bgp 65010\n neighbor 203.0.113.1 password 7 045802150C2E21\n",
        ["045802150C2E21"],
    ),
    (
        "standby authentication (HSRP)",
        "interface Vlan10\n standby 10 authentication text HsrpTextVal22\n standby 20 authentication HsrpBareVal23\n standby 30 authentication md5 key-string 7 0822455D0A1624\n",
        ["HsrpTextVal22", "HsrpBareVal23", "0822455D0A1624"],
    ),
]


@pytest.mark.parametrize(("label", "snippet", "secrets"), ALL_SECRET_CASES)
def test_mask_ios_secrets_handles_every_form(label: str, snippet: str, secrets: list[str]) -> None:
    masked = mask_ios_secrets(snippet)
    for sec in secrets:
        assert sec not in masked, f"{label}: secret {sec!r} survived in {masked!r}"
        assert _expected_mask(sec) in masked, f"{label}: missing expected hash tag for {sec!r}"
    # Idempotency: masking twice does not re-hash <masked sha256:xxxxxxxx>.
    assert mask_ios_secrets(masked) == masked


def test_mask_ios_secrets_preserves_non_secret_context_and_detects_secret_changes() -> None:
    cfg1 = (
        "hostname sw-01.example.com\n"
        "snmp-server community SecretAlpha RO SNMP_ACL\n"
        "key chain KC1\n"
        " key 1\n"
        "  key-string 0 KeyAlpha\n"
        "interface Vlan10\n"
        " standby 10 authentication md5 key-chain KC1\n"
    )
    cfg2 = cfg1.replace("SecretAlpha", "SecretBeta")
    m1 = mask_ios_secrets(cfg1)
    m2 = mask_ios_secrets(cfg2)

    assert "SecretAlpha" not in m1
    assert "SecretBeta" not in m2
    assert m1 != m2  # Changed secret produces a changed masked line
    assert "RO SNMP_ACL" in m1
    assert " key 1\n" in m1  # key chain key-ID header is NOT masked
    assert "key-chain KC1" in m1  # key-chain name reference is NOT masked


def test_masking_happens_before_artifact_creation_and_disk_write(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_MASK_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_MASK_PASSWORD", "test_ro_pw_99")

    full_cfg = "hostname sw-mask-01.example.com\n" + "".join(s for _, s, _ in ALL_SECRET_CASES) + "end\n"
    all_secrets = [sec for _, _, secs in ALL_SECRET_CASES for sec in secs]
    show_ver = (IOS_FIXTURES / "cat9300-access" / "show_version.txt").read_text(encoding="utf-8")
    show_inv = (IOS_FIXTURES / "cat9300-access" / "show_inventory.txt").read_text(encoding="utf-8")

    tr = MockIosTransport(
        prompt="sw-mask-01.example.com#",
        responses={
            "show running-config": full_cfg,
            "show startup-config": full_cfg,
            "show version": show_ver,
            "show inventory": show_inv,
        },
    )
    target = DeviceTarget(
        host="192.0.2.80",
        platform="iosxe",
        cred_ref="lab-mask",
        name="sw-mask-01.example.com",
    )
    drv = create_driver(target, transport=tr)
    with drv:
        artifacts = drv.backup()

    assert len(artifacts) == 4
    for art in artifacts:
        for sec in all_secrets:
            assert sec not in art.content, f"Secret {sec!r} survived in {art.kind} ConfigArtifact!"

    out_dir = tmp_path / "backup_out"
    res = run_ios_backup_batch(
        [target],
        output_dir=out_dir,
        transport_factory=lambda _t: tr,
    )
    assert res.exit_code() == 0

    written_files = list(out_dir.rglob("*"))
    assert any(p.name == "running.txt" for p in written_files)
    assert any(p.name == "startup.txt" for p in written_files)
    assert any(p.name == "manifest.json" for p in written_files)
    for file_path in written_files:
        if file_path.is_file():
            text = file_path.read_text(encoding="utf-8")
            for sec in all_secrets:
                assert sec not in text, f"Secret {sec!r} survived on disk in {file_path}"


# ---------------------------------------------------------------------------
# 4. Driver backup() through run() only & sanitized fixtures replay
# ---------------------------------------------------------------------------


def test_ios_driver_backup_sends_all_four_commands_through_run_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_IOS_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_IOS_PASSWORD", "test_ro_pw_11")

    show_ver = (IOS_FIXTURES / "cat-core" / "show_version.txt").read_text(encoding="utf-8")
    show_run = (IOS_FIXTURES / "cat-core" / "show_running-config.txt").read_text(encoding="utf-8")
    show_start = (IOS_FIXTURES / "cat-core" / "show_startup-config.txt").read_text(encoding="utf-8")
    show_inv = (IOS_FIXTURES / "cat-core" / "show_inventory.txt").read_text(encoding="utf-8")

    tr = MockIosTransport(
        prompt="sw-core-01.example.com#",
        responses={
            "show version": show_ver,
            "show running-config": show_run,
            "show startup-config": show_start,
            "show inventory": show_inv,
        },
    )
    drv = IosDriver(
        DeviceTarget(host="192.0.2.81", platform="ios", cred_ref="lab-ios", name="sw-core-01"),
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
    assert all(a.os_version == "15.2(4)E10" for a in artifacts)
    assert tr.closed is True


@pytest.mark.parametrize(
    ("fixture_name", "platform", "expected_hostname", "expected_model"),
    [
        ("cat9300-access", "iosxe", "sw-acc-01.example.com", "C9300-48P"),
        ("cat-core", "ios", "sw-core-01.example.com", "WS-C3750X-48P-S"),
        ("isr-router", "iosxe", "rtr-edge-01.example.com", "ISR4331/K9"),
    ],
)
def test_replay_driver_on_sanitized_ios_fixtures(
    fixture_name: str,
    platform: str,
    expected_hostname: str,
    expected_model: str,
) -> None:
    drv = create_driver(
        DeviceTarget(
            host=expected_hostname,
            platform=platform,
            name=expected_hostname,
            replay_dir=IOS_FIXTURES / fixture_name,
        )
    )
    assert isinstance(drv, ReplayDriver)
    with drv:
        info = drv.detect()
        assert info.status == "ok"
        assert info.platform == platform
        assert info.hostname == expected_hostname
        assert info.model == expected_model

        artifacts = drv.backup()
        assert [a.kind for a in artifacts] == ["running", "startup", "version", "inventory"]
        assert all(a.os_version == info.version for a in artifacts)
        assert all(a.metadata.get("normalised_sha256") for a in artifacts)


# ---------------------------------------------------------------------------
# 5. Error handling: platform_mismatch, DeviceBusyError, connect/timeout, multi-device
# ---------------------------------------------------------------------------


def test_backup_batch_error_handling_and_multi_device_isolation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_ERR_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_ERR_PASSWORD", "SecretErrPass999!")

    # 1. Good device (replay)
    good = DeviceTarget(
        host="sw-acc-01.example.com",
        platform="iosxe",
        name="sw-acc-01",
        replay_dir=IOS_FIXTURES / "cat9300-access",
    )
    # 2. Platform mismatch (expected ios, fixture is nxos)
    mismatch_dir = tmp_path / "nxos_mislabelled"
    mismatch_dir.mkdir()
    (mismatch_dir / "show_version.txt").write_text(
        (DETECT_FIXTURES / "nxos" / "show_version.txt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    mismatch = DeviceTarget(
        host="sw-mismatch",
        platform="ios",
        name="sw-mismatch",
        replay_dir=mismatch_dir,
    )
    # 3. Busy device (DeviceBusyError from advisory lock)
    busy = DeviceTarget(
        host="192.0.2.90",
        platform="ios",
        cred_ref="lab-err",
        name="sw-busy",
    )
    # 4. Connection timeout device (leaking secret in raw exception -> must be redacted)
    failing = DeviceTarget(
        host="192.0.2.91",
        platform="iosxe",
        cred_ref="lab-err",
        name="sw-timeout",
    )

    busy_lock_conn = MagicMock()
    busy_lock_conn.execute.side_effect = [
        MagicMock(fetchone=MagicMock(return_value=(False,))),
        MagicMock(fetchone=MagicMock(return_value=("nightly-backup (pid 8123)",))),
    ]

    def _lock_factory(target: DeviceTarget) -> Any:
        if target.display_name == "sw-busy":
            return busy_lock_conn
        return None

    def _transport_factory(target: DeviceTarget) -> MockIosTransport:
        if target.display_name == "sw-timeout":
            return MockIosTransport(connect_exc=TimeoutError("timed out using SecretErrPass999!"))
        return MockIosTransport()

    out_dir = tmp_path / "out"
    res = run_ios_backup_batch(
        [mismatch, busy, failing, good],
        output_dir=out_dir,
        lock_conn_provider=_lock_factory,
        transport_factory=_transport_factory,
    )

    by_dev = {r.device: r for r in res.results}
    assert by_dev["sw-mismatch"].status == "skipped"
    assert any("platform_mismatch" in c for c in by_dev["sw-mismatch"].changes)
    assert not (out_dir / "sw-mismatch").exists()

    assert by_dev["sw-busy"].status == "skipped_busy"
    assert any("nightly-backup (pid 8123)" in c for c in by_dev["sw-busy"].changes)

    assert by_dev["sw-timeout"].status == "failed"
    assert by_dev["sw-timeout"].error is not None
    assert "SecretErrPass999!" not in by_dev["sw-timeout"].error

    # Good device ran after the failures and wrote its artifacts cleanly.
    assert by_dev["sw-acc-01"].status == "ok"
    assert (out_dir / "sw-acc-01" / "running.txt").is_file()
    assert (out_dir / "sw-acc-01" / "manifest.json").is_file()
    assert res.exit_code() == 2  # partial failure


# ---------------------------------------------------------------------------
# 6. Standalone scripts & worker allowlist
# ---------------------------------------------------------------------------


def test_ios_config_backup_script_dry_run_and_replay_json(tmp_path: pathlib.Path) -> None:
    out_dir = tmp_path / "cli_backup"
    sub_env = {**os.environ, "PYTHONPATH": str(ROOT)}

    # Dry-run writes nothing
    dry = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ios-config-backup.py"),
            "--host",
            "sw-acc-01.example.com",
            "--platform",
            "iosxe",
            "--replay",
            str(IOS_FIXTURES / "cat9300-access"),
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

    # Live replay run writes under --output only
    real = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ios-config-backup.py"),
            "--host",
            "sw-acc-01.example.com",
            "--platform",
            "iosxe",
            "--replay",
            str(IOS_FIXTURES / "cat9300-access"),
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
    assert (out_dir / "sw-acc-01.example.com" / "running.txt").is_file()
    assert (out_dir / "sw-acc-01.example.com" / "startup.txt").is_file()
    assert (out_dir / "sw-acc-01.example.com" / "version.txt").is_file()
    assert (out_dir / "sw-acc-01.example.com" / "inventory.txt").is_file()


def test_ios_show_commands_run_checks_every_command_and_supports_command_sets(
    tmp_path: pathlib.Path,
) -> None:
    cmd_file = tmp_path / "baseline.txt"
    cmd_file.write_text("# baseline checks\nshow version\nshow inventory\n", encoding="utf-8")

    # Unsafe command in command set must raise ReadOnlyViolation BEFORE any I/O
    bad_file = tmp_path / "bad.txt"
    bad_file.write_text("show version\nconfigure terminal\n", encoding="utf-8")
    tr = MockIosTransport()
    with pytest.raises(ReadOnlyViolation):
        run_ios_show_batch(
            [DeviceTarget(host="192.0.2.10", platform="ios", cred_ref="lab-ios")],
            command_set_path=bad_file,
            transport_factory=lambda _t: tr,
        )
    assert tr.sent_commands == []

    # Valid command set + --command via CLI against replay fixture
    out_dir = tmp_path / "show_out"
    sub_env = {**os.environ, "PYTHONPATH": str(ROOT)}
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ios-show-commands-run.py"),
            "--host",
            "rtr-edge-01.example.com",
            "--platform",
            "iosxe",
            "--replay",
            str(IOS_FIXTURES / "isr-router"),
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
    assert (out_dir / "rtr-edge-01.example.com" / "show_version.txt").is_file()
    assert (out_dir / "rtr-edge-01.example.com" / "show_inventory.txt").is_file()
    assert (out_dir / "rtr-edge-01.example.com" / "show_running-config.txt").is_file()

    # Dangerous --command refused cleanly with non-zero exit code
    bad_proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ios-show-commands-run.py"),
            "--host",
            "rtr-edge-01.example.com",
            "--platform",
            "iosxe",
            "--replay",
            str(IOS_FIXTURES / "isr-router"),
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


def test_worker_allowlist_registers_ios_scripts_with_path_and_ref_validation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "ios-config-backup.py" in ALLOWED_SCRIPTS
    assert "ios-show-commands-run.py" in ALLOWED_SCRIPTS

    backup_spec = ALLOWED_SCRIPTS["ios-config-backup.py"]
    show_spec = ALLOWED_SCRIPTS["ios-show-commands-run.py"]
    assert backup_spec.path_flags == frozenset({"--output", "--replay", "--inventory"})
    assert show_spec.path_flags == frozenset({"--output", "--replay", "--inventory", "--command-set"})
    assert "--cred-ref" in backup_spec.ref_flags
    assert "--enable-ref" in backup_spec.ref_flags

    monkeypatch.setenv("GAI_WORKER_ALLOWED_ROOTS", str(tmp_path))
    out_dir = tmp_path / "jobs"
    cmd_set = tmp_path / "cmds.txt"
    cmd_set.write_text("show version\n", encoding="utf-8")

    _, _, clean_b = validate_script_call(
        "ios-config-backup.py",
        ["--device", "sw-acc-01", "--output", str(out_dir), "--cred-ref", "ios-ro", "--json"],
    )
    assert "--output" in clean_b
    assert "--json" not in clean_b

    _, _, clean_s = validate_script_call(
        "ios-show-commands-run.py",
        [
            "--host",
            "192.0.2.10",
            "--platform",
            "iosxe",
            "--command-set",
            str(cmd_set),
            "--output",
            str(out_dir),
        ],
    )
    assert "--command-set" in clean_s

    for bad_path in ("/etc/passwd", "../outside", str(tmp_path / ".." / "escape")):
        with pytest.raises(ScriptValidationError) as exc_b:
            validate_script_call("ios-config-backup.py", ["--device", "sw1", "--output", bad_path])
        assert exc_b.value.error_type == "ScriptArgumentError"

        with pytest.raises(ScriptValidationError) as exc_s:
            validate_script_call("ios-show-commands-run.py", ["--device", "sw1", "--command-set", bad_path])
        assert exc_s.value.error_type == "ScriptArgumentError"

    with pytest.raises(ScriptValidationError) as exc_ref:
        validate_script_call(
            "ios-config-backup.py",
            ["--device", "sw1", "--cred-ref", "../bad-ref"],
        )
    assert exc_ref.value.error_type == "ScriptArgumentError"


# QA WP-20 T4 F1: every one of these leaked before the fix; none may survive masking.
_AUDIT_SECRET_LINES = {
    "enable secret 9 $9$EnAbLeSeCrEt": "$9$EnAbLeSeCrEt",
    "username bob password 0 PlainBob1": "PlainBob1",
    "snmp-server host 192.0.2.5 version 2c HostCommunity1": "HostCommunity1",
    "snmp-server host 192.0.2.5 informs version 3 priv v3user": "v3user",
    "tacacs-server host 192.0.2.6 key 7 TacKey77": "TacKey77",
    " pre-shared-key address 192.0.2.9 key PskKey1": "PskKey1",
    " pre-shared-key address 192.0.2.9 255.255.255.255 key PskKey2": "PskKey2",
    " ppp pap sent-username u1 password 0 PapPw1": "PapPw1",
    " password 7 LineVtyPw1": "LineVtyPw1",
    "ntp authentication-key 1 md5 NtpKey1 7": "NtpKey1",
    " authentication-key 0 VrrpKey1": "VrrpKey1",
    " vrrp 5 authentication text VrrpTxt1": "VrrpTxt1",
    "key config-key password-encrypt CfgKey1": "CfgKey1",
    " server-private 192.0.2.11 key 7 SrvPrivKey1": "SrvPrivKey1",
    " ip ospf message-digest-key 1 md5 7 OspfMd5Key1": "OspfMd5Key1",
    " neighbor 192.0.2.10 password 7 BgpPw1": "BgpPw1",
}

_AUDIT_PLAIN_LINES = [
    "service password-encryption",
    "password encryption aes",
    "key chain HSRP-KC",
    " key 1",
    "crypto key generate rsa modulus 2048",
    " switchport trunk allowed vlan add 120",
    " ip route 10.0.0.0 255.0.0.0 192.0.2.1",
    " standby 10 authentication md5 key-chain HSRP-KC",
    " description uplink to core password-free",
]


@pytest.mark.parametrize(("line", "secret"), sorted(_AUDIT_SECRET_LINES.items()))
def test_audit_secret_forms_are_masked(line: str, secret: str) -> None:
    from gai.drivers.ios import mask_ios_secrets

    out = mask_ios_secrets(line + "\n")
    assert secret not in out
    assert "<masked sha256:" in out


@pytest.mark.parametrize("line", _AUDIT_PLAIN_LINES)
def test_audit_plain_lines_are_not_masked(line: str) -> None:
    from gai.drivers.ios import mask_ios_secrets

    assert mask_ios_secrets(line + "\n") == line + "\n"
