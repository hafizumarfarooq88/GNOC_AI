"""Unit tests for WP-20 T7b: FTD driver, CLISH read-only guard, normalisation, masking, scripts, allowlist."""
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
    PAGING_COMMANDS,
    DeviceTarget,
    Driver,
    ReadOnlyViolation,
    ReplayDriver,
    create_driver,
    get_registration,
)
from gai.drivers.ftd import (
    FtdDriver,
    check_ftd_command,
    mask_ftd_secrets,
    normalise_ftd_config,
    normalise_ftd_failover,
    normalise_ftd_output,
    normalise_ftd_version,
    run_ftd_backup_batch,
    run_ftd_show_batch,
    sha256_hex,
)
from gai.secrets import Credential
from gai.worker.allowlist import ALLOWED_SCRIPTS, ScriptValidationError, validate_script_call

ROOT = pathlib.Path(__file__).resolve().parents[2]
FTD_FIXTURES = ROOT / "tests" / "fixtures" / "ftd"
DETECT_FIXTURES = ROOT / "tests" / "fixtures" / "detect"


def _expected_mask(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]
    return f"<masked sha256:{digest}>"


@dataclass
class MockFtdTransport:
    """In-memory mock FTD CLISH transport recording every command and connect call."""

    banner: str = ""
    prompt: str = "ftd-mock-01>"
    responses: dict[str, str] = field(default_factory=dict)
    sent_commands: list[tuple[str, str]] = field(default_factory=list)
    connect_calls: list[dict[str, Any]] = field(default_factory=list)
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
        self.connect_calls.append(
            {
                "device_type": device_type,
                "host": host,
                "port": port,
                "has_enable": enable is not None,
            }
        )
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
# 1. Registry, capabilities, cisco_ftd CLISH & forbidden mode refusal
# ---------------------------------------------------------------------------


def test_ftd_registered_with_backup_and_show_capabilities() -> None:
    reg = get_registration("ftd")
    assert reg.driver_cls is FtdDriver
    assert reg.netmiko_device_type == "cisco_ftd"
    assert reg.capabilities == frozenset({"show", "backup"})
    assert reg.pending_capabilities == frozenset()
    assert reg.paging_commands == ()
    assert PAGING_COMMANDS["ftd"] == ()

    drv = create_driver(
        DeviceTarget(host="192.0.2.20", platform="ftd", cred_ref="lab-ftd"),
        transport=MockFtdTransport(),
    )
    assert isinstance(drv, FtdDriver)
    assert isinstance(drv, Driver)
    assert drv.capabilities == frozenset({"show", "backup"})
    assert drv.pending_capabilities == frozenset()


def test_ftd_connects_with_cisco_ftd_and_never_sends_enable_or_paging(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_FTD_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_FTD_PASSWORD", "example-ftd-pw")
    monkeypatch.setenv("GAI_CRED_LAB_FTD_EN_USERNAME", "en")
    monkeypatch.setenv("GAI_CRED_LAB_FTD_EN_PASSWORD", "example-ftd-en")

    tr = MockFtdTransport()
    drv = FtdDriver(
        DeviceTarget(
            host="192.0.2.21",
            platform="ftd",
            cred_ref="lab-ftd",
            enable_ref="lab-ftd-en",
            name="ftd-clish-01",
        ),
        transport=tr,
    )
    with drv:
        assert len(tr.connect_calls) == 1
        assert tr.connect_calls[0]["device_type"] == "cisco_ftd"
        assert tr.sent_commands == []
        drv.run("show version")
    assert tr.sent_commands == [("command", "show version")]
    assert tr.closed is True


@pytest.mark.parametrize(
    "forbidden_cmd",
    [
        "expert",
        "  EXPERT  ",
        "system support",
        "system support diagnostic-cli",
        "system support trace",
        "configure",
        "configure terminal",
        "configure manager add 192.0.2.10 example-key",
        "diagnostic-cli",
        "enable",
        "enable 15",
        "show running-config | redirect disk0:/leak.cfg",
        "show version; expert",
        "show version\nexpert",
    ],
)
def test_ftd_refuses_forbidden_modes_and_commands_before_io(
    forbidden_cmd: str, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_FTD_GUARD_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_FTD_GUARD_PASSWORD", "example-ftd-guard-pw")

    tr = MockFtdTransport()
    drv = FtdDriver(
        DeviceTarget(host="192.0.2.22", platform="ftd", cred_ref="lab-ftd-guard", name="ftd-guard"),
        transport=tr,
    )
    with drv:
        assert tr.sent_commands == []
        with pytest.raises(ReadOnlyViolation):
            drv.run(forbidden_cmd)
        assert tr.sent_commands == []

    with pytest.raises(ReadOnlyViolation):
        check_ftd_command(forbidden_cmd)

    (tmp_path / "show_version.txt").write_text("dummy\n", encoding="utf-8")
    rdrv = ReplayDriver(platform="ftd", directory=tmp_path, host="ftd-replay-guard")
    with rdrv:
        with pytest.raises(ReadOnlyViolation):
            rdrv.run(forbidden_cmd)


# ---------------------------------------------------------------------------
# 2. Normalisation (reuse of asa.py & FTD/LINA version stripping)
# ---------------------------------------------------------------------------


def test_normalise_ftd_config_version_failover_and_sha256_stability() -> None:
    cfg_a = (
        "ftd-dc1-pri> show running-config   \r\n"
        ": Saved   \r\n"
        ":\r\n"
        ": Serial Number: REDACTED\r\n"
        ": Written by admin at 02:15:10.100 UTC Mon Nov 30 2026   \r\n"
        "ASA Version 9.16(4)10   \r\n"
        "!\r\n"
        "hostname ftd-dc1-pri.example.com   \r\n"
        "interface GigabitEthernet1/2.210  \r\n"
        " vlan 210  \r\n"
        " nameif dmz-app\t \r\n"
        "Cryptochecksum:1111222233334444   \r\n"
        ": end   \r\n"
        "ftd-dc1-pri>   \r\n"
    )
    cfg_b = (
        ": Saved\n"
        ":\n"
        ": Serial Number: REDACTED\n"
        ": Written by cron at 11:45:00.500 UTC Tue Dec 1 2026\n"
        "ASA Version 9.16(4)10\n"
        "!\n"
        "hostname ftd-dc1-pri.example.com\n"
        "interface GigabitEthernet1/2.210\n"
        " vlan 210\n"
        " nameif dmz-app\n"
        "Cryptochecksum:9999aaaabbbbcccc\n"
        ": end\n"
    )
    assert sha256_hex(cfg_a) != sha256_hex(cfg_b)
    norm_a = normalise_ftd_config(cfg_a, prompt="ftd-dc1-pri>")
    norm_b = normalise_ftd_config(cfg_b)
    assert norm_a == norm_b
    assert sha256_hex(norm_a) == sha256_hex(norm_b)
    assert ": Saved" not in norm_a
    assert ": Written by" not in norm_a
    assert "Cryptochecksum:" not in norm_a
    assert "ftd-dc1-pri>" not in norm_a
    assert "ASA Version 9.16(4)10" in norm_a

    ver_a = (
        "ftd-dc1-pri> show version   \r\n"
        "Model : Cisco Firepower 2130 Threat Defense (77) Version 7.0.5 (Build 72)\r\n"
        "ftd-dc1-pri.example.com up 28 days 5 hours   \r\n"
        "failover cluster up 28 days 5 hours   \r\n"
        "Up time: 28 days 5 hours\r\n"
        "ftd-dc1-pri>\r\n"
    )
    ver_b = (
        "Model : Cisco Firepower 2130 Threat Defense (77) Version 7.0.5 (Build 72)\n"
        "ftd-dc1-pri.example.com up 29 days 9 hours\n"
        "failover cluster up 29 days 9 hours\n"
        "Up time: 29 days 9 hours\n"
    )
    nv_a = normalise_ftd_version(ver_a, prompt="ftd-dc1-pri>")
    nv_b = normalise_ftd_version(ver_b)
    assert nv_a == nv_b
    assert "up 28 days" not in nv_a
    assert "failover cluster up" not in nv_a
    assert "Up time:" not in nv_a

    fo_a = (
        "ftd-dc1-pri> show failover\r\n"
        "Failover On\r\n"
        "failover cluster up 28 days 5 hours\r\n"
        "        This host: Primary - Active\r\n"
        "                Active time: 2437200 (sec)\r\n"
        "ftd-dc1-pri>\r\n"
    )
    fo_b = (
        "Failover On\n"
        "failover cluster up 29 days 1 hour\n"
        "        This host: Primary - Active\n"
        "                Active time: 2520000 (sec)\n"
    )
    assert normalise_ftd_failover(fo_a, prompt="ftd-dc1-pri>") == normalise_ftd_failover(fo_b)
    assert normalise_ftd_output("ftd-dc1-pri> show nameif  \r\noutside\r\nftd-dc1-pri>\r\n") == "outside\n"


# ---------------------------------------------------------------------------
# 3. Audit-style masking probe (>= 15 secret lines, >= 8 plain lines)
# ---------------------------------------------------------------------------


_SECRET_PROBE_CASES: list[tuple[str, str]] = [
    ("enable password example-enable-pw encrypted", "example-enable-pw"),
    ("passwd example-telnet-pw encrypted", "example-telnet-pw"),
    ("username netops password example-user-pw privilege 15", "example-user-pw"),
    ("username audit secret 5 example-user-secret", "example-user-secret"),
    ("aaa-server TACACS_CORP (inside) host 10.10.10.50 key example-aaa-inline", "example-aaa-inline"),
    ("aaa-server RAD_CORP (inside) host 10.10.10.51\n key example-aaa-block", "example-aaa-block"),
    ("tacacs-server host 10.10.10.52 key example-tacacs-key", "example-tacacs-key"),
    ("radius-server host 10.10.10.53 key 7 example-radius-key", "example-radius-key"),
    (" radius-common-pw example-radius-common", "example-radius-common"),
    (" ldap-login-password example-ldap-pw", "example-ldap-pw"),
    (" ikev1 pre-shared-key 0 example-ikev1-psk", "example-ikev1-psk"),
    (" ikev2 remote-authentication pre-shared-key 8 example-ikev2-psk", "example-ikev2-psk"),
    (" secondary-pre-shared-key example-secondary-psk", "example-secondary-psk"),
    ("failover key example-failover-key", "example-failover-key"),
    ("failover ipsec pre-shared-key 0 example-failover-psk", "example-failover-psk"),
    ("snmp-server community example-snmp-comm", "example-snmp-comm"),
    ("snmp-server host inside 10.10.10.60 community example-host-comm version 2c", "example-host-comm"),
    (
        "snmp-server user snmpuser v3 auth sha example-snmp-auth priv aes 128 example-snmp-priv",
        "example-snmp-auth",
    ),
    ("ntp authentication-key 1 md5 example-ntp-key", "example-ntp-key"),
    (" neighbor 10.10.10.254 password example-bgp-pw", "example-bgp-pw"),
]

_PLAIN_PROBE_LINES: list[str] = [
    "hostname ftd-dc1-pri.example.com",
    "interface GigabitEthernet1/2.210",
    " vlan 210",
    " nameif dmz-app",
    "object network HOST_WEB_01",
    "access-list CSM_FW_ACL_ extended permit tcp any any eq https",
    "nat (inside,outside) source dynamic NET_CORP interface",
    "route outside 0.0.0.0 0.0.0.0 198.51.100.254 1",
    "password encryption aes",
    "no failover",
    "ntp server 10.10.10.70 key 1",
]


def test_audit_ftd_masking_probe_secrets_and_plain_lines() -> None:
    assert len(_SECRET_PROBE_CASES) >= 15
    assert len(_PLAIN_PROBE_LINES) >= 8

    for line, secret in _SECRET_PROBE_CASES:
        masked = mask_ftd_secrets(line + "\n")
        assert secret not in masked, f"Secret leaked in {line!r} -> {masked!r}"
        assert _expected_mask(secret) in masked
        assert mask_ftd_secrets(masked) == masked, "Masking must be idempotent"

    # Also verify snmpv3 priv secret did not survive in line 18.
    snmp_line = _SECRET_PROBE_CASES[17][0] + "\n"
    snmp_masked = mask_ftd_secrets(snmp_line)
    assert "example-snmp-priv" not in snmp_masked
    assert _expected_mask("example-snmp-priv") in snmp_masked

    # Preserve existing ***** placeholders as-is.
    placeholder = "failover key *****\nusername admin password ***** privilege 15\n"
    assert mask_ftd_secrets(placeholder) == placeholder

    for plain in _PLAIN_PROBE_LINES:
        assert mask_ftd_secrets(plain + "\n") == plain + "\n", f"Over-masked plain line: {plain!r}"


# ---------------------------------------------------------------------------
# 4. Backup collection via run(), HA pair as separate devices, masking before disk
# ---------------------------------------------------------------------------


def test_ftd_backup_runs_through_run_masks_before_write_and_handles_ha_units(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_FTD_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_FTD_PASSWORD", "example-ftd-pw")

    run_calls: list[str] = []
    raw_cfg = (
        ": Saved\n"
        ": Written by admin at 02:15:10.100 UTC Mon Nov 30 2026\n"
        "ASA Version 9.16(4)10\n"
        "hostname ftd-dc1-pri.example.com\n"
        "snmp-server community example-live-comm\n"
        "failover key example-live-fo-key\n"
        "Cryptochecksum:12345678\n"
        ": end\n"
    )
    ver_out = (FTD_FIXTURES / "ftd-ha-pri" / "show_version.txt").read_text(encoding="utf-8")
    fo_out = (FTD_FIXTURES / "ftd-ha-pri" / "show_failover.txt").read_text(encoding="utf-8")

    tr = MockFtdTransport(
        prompt="ftd-dc1-pri>",
        responses={
            "show running-config": raw_cfg,
            "show version": ver_out,
            "show failover": fo_out,
        },
    )
    drv = FtdDriver(
        DeviceTarget(host="192.0.2.30", platform="ftd", cred_ref="lab-ftd", name="ftd-dc1-pri"),
        transport=tr,
    )
    orig_run = drv.run

    def _spy_run(cmd: str) -> str:
        run_calls.append(cmd)
        return orig_run(cmd)

    monkeypatch.setattr(drv, "run", _spy_run)
    with drv:
        artifacts = drv.backup()

    assert run_calls == ["show running-config", "show version", "show failover"]
    assert [a.kind for a in artifacts] == ["running", "version", "failover"]
    running_art = artifacts[0]
    assert "example-live-comm" not in running_art.content
    assert "example-live-fo-key" not in running_art.content
    assert _expected_mask("example-live-comm") in running_art.content
    assert running_art.os_version == "7.0.5"
    assert running_art.metadata["failover_mode"] == "on"
    assert running_art.metadata["failover_role"] == "Primary"
    assert running_art.metadata["failover_state"] == "Active"
    assert running_art.metadata["failover_peer_state"] == "Standby Ready"

    # Both HA units backed up independently via ReplayDriver as separate inventory devices.
    out_dir = tmp_path / "ftd_ha_backup"
    pri = DeviceTarget(
        host="192.0.2.31",
        platform="ftd",
        name="ftd-dc1-pri",
        replay_dir=FTD_FIXTURES / "ftd-ha-pri",
    )
    sec = DeviceTarget(
        host="192.0.2.32",
        platform="ftd",
        name="ftd-dc1-sec",
        replay_dir=FTD_FIXTURES / "ftd-ha-sec",
    )
    res = run_ftd_backup_batch([pri, sec], output_dir=out_dir)
    assert res.exit_code() == 0
    assert {r.device: r.status for r in res.results} == {
        "ftd-dc1-pri": "ok",
        "ftd-dc1-sec": "ok",
    }

    pri_manifest = json.loads((out_dir / "ftd-dc1-pri" / "manifest.json").read_text(encoding="utf-8"))
    sec_manifest = json.loads((out_dir / "ftd-dc1-sec" / "manifest.json").read_text(encoding="utf-8"))
    assert pri_manifest["artifacts"][0]["metadata"]["failover_state"] == "Active"
    assert sec_manifest["artifacts"][0]["metadata"]["failover_state"] == "Standby Ready"
    assert sec_manifest["artifacts"][0]["metadata"]["failover_role"] == "Secondary"


def test_ftd_show_batch_masks_secrets_before_disk_write(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_FTD_SHOW_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_FTD_SHOW_PASSWORD", "example-show-pw")

    tr = MockFtdTransport(
        prompt="ftd-dc1-pri>",
        responses={
            "show version": (FTD_FIXTURES / "ftd-ha-pri" / "show_version.txt").read_text(encoding="utf-8"),
            "show running-config": "hostname ftd-dc1-pri.example.com\nsnmp-server community example-show-secret\n",
        },
    )
    out_dir = tmp_path / "ftd_show"
    res = run_ftd_show_batch(
        [DeviceTarget(host="192.0.2.33", platform="ftd", cred_ref="lab-ftd-show", name="ftd-dc1-pri")],
        inline_commands=["show running-config"],
        output_dir=out_dir,
        transport_factory=lambda _t: tr,
    )
    assert res.exit_code() == 0
    saved = (out_dir / "ftd-dc1-pri" / "show_running-config.txt").read_text(encoding="utf-8")
    assert "example-show-secret" not in saved
    assert _expected_mask("example-show-secret") in saved


# ---------------------------------------------------------------------------
# 5. Error handling, CLI scripts & worker allowlist
# ---------------------------------------------------------------------------


def test_ftd_backup_batch_error_isolation_busy_mismatch_and_redacted_timeout(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_FTD_ERR_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_FTD_ERR_PASSWORD", "example-ftd-err-pw")

    good = DeviceTarget(
        host="ftd-dc1-pri.example.com",
        platform="ftd",
        name="ftd-dc1-pri",
        replay_dir=FTD_FIXTURES / "ftd-ha-pri",
    )
    mismatch_dir = tmp_path / "asa_mislabelled"
    mismatch_dir.mkdir()
    (mismatch_dir / "show_version.txt").write_text(
        (DETECT_FIXTURES / "asa" / "show_version.txt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    mismatch = DeviceTarget(
        host="fw-mismatch",
        platform="ftd",
        name="fw-mismatch",
        replay_dir=mismatch_dir,
    )
    busy = DeviceTarget(host="192.0.2.40", platform="ftd", cred_ref="lab-ftd-err", name="ftd-busy")
    failing = DeviceTarget(host="192.0.2.41", platform="ftd", cred_ref="lab-ftd-err", name="ftd-timeout")

    busy_lock_conn = MagicMock()
    busy_lock_conn.execute.side_effect = [
        MagicMock(fetchone=MagicMock(return_value=(False,))),
        MagicMock(fetchone=MagicMock(return_value=("nightly-ftd-backup (pid 4242)",))),
    ]

    def _lock_factory(target: DeviceTarget) -> Any:
        return busy_lock_conn if target.display_name == "ftd-busy" else None

    def _transport_factory(target: DeviceTarget) -> MockFtdTransport:
        if target.display_name == "ftd-timeout":
            return MockFtdTransport(connect_exc=TimeoutError("timed out with example-ftd-err-pw"))
        return MockFtdTransport()

    out_dir = tmp_path / "err_out"
    res = run_ftd_backup_batch(
        [mismatch, busy, failing, good],
        output_dir=out_dir,
        lock_conn_provider=_lock_factory,
        transport_factory=_transport_factory,
    )
    by_dev = {r.device: r for r in res.results}
    assert by_dev["fw-mismatch"].status == "skipped"
    assert any("platform_mismatch" in c for c in by_dev["fw-mismatch"].changes)
    assert by_dev["ftd-busy"].status == "skipped_busy"
    assert any("nightly-ftd-backup (pid 4242)" in c for c in by_dev["ftd-busy"].changes)
    assert by_dev["ftd-timeout"].status == "failed"
    assert by_dev["ftd-timeout"].error is not None
    assert "example-ftd-err-pw" not in by_dev["ftd-timeout"].error
    assert by_dev["ftd-dc1-pri"].status == "ok"
    assert (out_dir / "ftd-dc1-pri" / "running.txt").is_file()
    assert res.exit_code() == 2


def test_ftd_scripts_cli_and_worker_allowlist(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out_dir = tmp_path / "cli_ftd_backup"
    sub_env = {**os.environ, "PYTHONPATH": str(ROOT)}

    dry = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ftd-config-backup.py"),
            "--host",
            "ftd-dc1-pri.example.com",
            "--platform",
            "ftd",
            "--replay",
            str(FTD_FIXTURES / "ftd-ha-pri"),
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
    assert json.loads(dry.stdout)["results"][0]["status"] == "ok"
    assert not out_dir.exists()

    real = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ftd-config-backup.py"),
            "--host",
            "ftd-dc1-pri.example.com",
            "--replay",
            str(FTD_FIXTURES / "ftd-ha-pri"),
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
    assert (out_dir / "ftd-dc1-pri.example.com" / "running.txt").is_file()
    assert (out_dir / "ftd-dc1-pri.example.com" / "version.txt").is_file()
    assert (out_dir / "ftd-dc1-pri.example.com" / "failover.txt").is_file()
    assert (out_dir / "ftd-dc1-pri.example.com" / "manifest.json").is_file()

    show_out = tmp_path / "cli_ftd_show"
    cmd_file = tmp_path / "ftd_cmds.txt"
    cmd_file.write_text("show version\nshow failover\n", encoding="utf-8")
    show_ok = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ftd-show-commands-run.py"),
            "--host",
            "ftd-dc1-pri.example.com",
            "--replay",
            str(FTD_FIXTURES / "ftd-ha-pri"),
            "--command-set",
            str(cmd_file),
            "--output",
            str(show_out),
            "--json",
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert show_ok.returncode == 0, show_ok.stderr
    assert (show_out / "ftd-dc1-pri.example.com" / "show_version.txt").is_file()
    assert (show_out / "ftd-dc1-pri.example.com" / "show_failover.txt").is_file()

    show_bad = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ftd-show-commands-run.py"),
            "--host",
            "ftd-dc1-pri.example.com",
            "--replay",
            str(FTD_FIXTURES / "ftd-ha-pri"),
            "--command",
            "expert",
            "--json",
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert show_bad.returncode == 1
    assert json.loads(show_bad.stdout)["results"][0]["status"] == "failed"

    # Worker allowlist checks
    assert "ftd-config-backup.py" in ALLOWED_SCRIPTS
    assert "ftd-show-commands-run.py" in ALLOWED_SCRIPTS
    monkeypatch.setenv("GAI_WORKER_ALLOWED_ROOTS", str(tmp_path))
    allowed_out = tmp_path / "jobs"
    validate_script_call(
        "ftd-config-backup.py",
        ["--device", "ftd-dc1-pri", "--output", str(allowed_out), "--cred-ref", "ftd-ro"],
    )
    validate_script_call(
        "ftd-show-commands-run.py",
        ["--device", "ftd-dc1-pri", "--command-set", str(cmd_file), "--output", str(allowed_out)],
    )
    with pytest.raises(ScriptValidationError):
        validate_script_call("ftd-config-backup.py", ["--device", "ftd1", "--output", "/etc/passwd"])
    with pytest.raises(ScriptValidationError):
        validate_script_call("ftd-show-commands-run.py", ["--device", "ftd1", "--cred-ref", "../bad"])
