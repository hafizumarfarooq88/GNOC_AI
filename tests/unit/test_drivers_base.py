"""Unit tests for WP-20 T3 driver layer (readonly, registry, detect, timeouts, locks, secrets, replay)."""
from __future__ import annotations

import json
import logging
import pathlib
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from gai.asa.session import command_filename
from gai.config import Settings, get_settings
from gai.drivers import (
    NETMIKO_DEVICE_TYPES,
    PAGING_COMMANDS,
    BaseSshDriver,
    ConfigArtifact,
    DeviceTarget,
    Driver,
    DriverBusyError,
    DriverConnectionError,
    DriverError,
    DriverTimeoutError,
    DriverTimeouts,
    PlatformMismatchError,
    ReadOnlyViolation,
    ReplayDriver,
    UnsupportedPlatformError,
    create_driver,
    detect_os,
    get_registration,
    is_allowed,
    is_supported_platform,
    list_platforms,
    list_registrations,
    unsupported_reason,
)
from gai.drivers import check as readonly_check
from gai.drivers.ssh import NetmikoTransport
from gai.locks import DeviceBusyError, device_lock
from gai.secrets import SecretNotFoundError

ROOT = pathlib.Path(__file__).resolve().parents[2]
VECTORS_FILE = ROOT / "tests" / "fixtures" / "show_command_vectors.json"
DETECT_FIXTURES = ROOT / "tests" / "fixtures" / "detect"


# ---------------------------------------------------------------------------
# 1. Read-only guard parity with SQL vectors & normalisation
# ---------------------------------------------------------------------------


def test_readonly_matches_all_shared_sql_vectors() -> None:
    payload = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))
    vectors = payload["vectors"]
    assert len(vectors) >= 130

    for idx, vec in enumerate(vectors):
        plat = vec["platform"]
        cmd = vec["command"]
        expected = bool(vec["allowed"])
        actual = is_allowed(plat, cmd)
        assert actual is expected, (
            f"Vector #{idx} mismatch ({vec['reason']}): platform={plat!r}, cmd={cmd!r} -> {actual}"
        )
        if expected:
            normalised = readonly_check(plat, cmd)
            assert normalised == " ".join(cmd.strip(" ").split())
        else:
            with pytest.raises(ReadOnlyViolation):
                readonly_check(plat, cmd)


def test_readonly_normalisation_preserves_filter_case_and_blocks_controls() -> None:
    assert readonly_check("  IOS  ", "  show   ip   route | begin Gateway  ") == "show ip route | begin Gateway"
    assert readonly_check("nxos", "show interface | include Ethernet") == "show interface | include Ethernet"
    assert readonly_check("asa", "  MORE   SYSTEM:RUNNING-CONFIG  ") == "MORE SYSTEM:RUNNING-CONFIG"

    for bad in (
        None,
        123,
        "show version\x00",
        "show\u00a0version",
        "show version\u2028reload",
        "show version\u2029",
        "show version\x85",
    ):
        with pytest.raises(ReadOnlyViolation):
            readonly_check("ios", bad)  # type: ignore[arg-type]

    with pytest.raises(ReadOnlyViolation):
        readonly_check(None, "show version")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 2. Registry, Netmiko device types, capabilities & ASA pending
# ---------------------------------------------------------------------------


def test_registry_platforms_netmiko_types_and_capabilities() -> None:
    assert list_platforms() == ("asa", "ftd", "ios", "iosxe", "nxos", "onyx")
    assert NETMIKO_DEVICE_TYPES == {
        "ios": "cisco_ios",
        "iosxe": "cisco_xe",
        "nxos": "cisco_nxos",
        "asa": "cisco_asa",
        "ftd": "cisco_ftd",
        "onyx": "mellanox_mlnxos",
    }

    regs = {r.platform: r for r in list_registrations()}
    assert set(regs) == {"ios", "iosxe", "nxos", "asa", "ftd", "onyx"}

    for plat in ("ios", "iosxe", "nxos"):
        assert is_supported_platform(plat) is True
        reg = get_registration(plat)
        assert {"show", "backup"} <= reg.capabilities
        assert "backup" not in reg.pending_capabilities
        assert reg.netmiko_device_type == NETMIKO_DEVICE_TYPES[plat]
        assert reg.paging_commands == PAGING_COMMANDS[plat]

    for plat in ("ftd", "onyx"):
        assert is_supported_platform(plat) is True
        reg = get_registration(plat)
        assert "show" in reg.capabilities
        assert "backup" in reg.pending_capabilities
        assert reg.netmiko_device_type == NETMIKO_DEVICE_TYPES[plat]
        assert reg.paging_commands == PAGING_COMMANDS[plat]

    # ASA stays pending for T6 (existing gai/asa/session.py stays untouched for FCR scripts).
    asa_reg = get_registration("asa")
    assert asa_reg.netmiko_device_type == "cisco_asa"
    assert asa_reg.capabilities == frozenset()
    assert {"show", "backup"} <= asa_reg.pending_capabilities

    # Cumulus is unsupported (no driver).
    assert is_supported_platform("cumulus") is False
    reason = unsupported_reason("cumulus")
    assert reason is not None and "cumulus" in reason.lower()
    with pytest.raises(UnsupportedPlatformError):
        get_registration("cumulus")
    with pytest.raises(UnsupportedPlatformError):
        create_driver(DeviceTarget(host="192.0.2.99", platform="cumulus", cred_ref="lab"))


def test_backup_raises_not_implemented_in_t3(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_SW_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_SW_PASSWORD", "test_pw_only_123")

    @dataclass
    class DummyTransport:
        banner: str = ""
        prompt: str = "sw#"

        def connect(self, **kwargs: Any) -> None:
            return None

        def send_paging(self, command: str, *, read_timeout: float) -> str:
            return ""

        def send_command(self, command: str, *, read_timeout: float) -> str:
            return ""

        def close(self) -> None:
            return None

    for plat in ("ftd", "onyx", "asa"):
        drv = create_driver(
            DeviceTarget(host="192.0.2.20", platform=plat, cred_ref="lab-sw"),
            transport=DummyTransport(),
        )
        assert isinstance(drv, Driver)
        with drv:
            with pytest.raises(NotImplementedError):
                drv.backup()


# ---------------------------------------------------------------------------
# 3. OS detection across all 7 sanitized fixtures & mismatch handling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("os_name", "expected_hostname"),
    [
        ("ios", "sw-access-01.example.com"),
        ("iosxe", "sw-dist-01.example.com"),
        ("nxos", "sw-core-01.example.com"),
        ("asa", "fw-edge-01.example.com"),
        ("ftd", "fw-branch-01.example.com"),
        ("onyx", "sw-leaf-01.example.com"),
        ("cumulus", "sw-spine-01.example.com"),
    ],
)
def test_detect_os_from_sanitized_fixtures(os_name: str, expected_hostname: str) -> None:
    show_ver = (DETECT_FIXTURES / os_name / "show_version.txt").read_text(encoding="utf-8")
    info = detect_os(show_version=show_ver, expected_platform=os_name)
    assert info.platform == os_name
    assert info.version is not None
    assert info.hostname == expected_hostname
    if os_name == "cumulus":
        assert info.status == "unsupported"
        assert info.mismatch_reason and "cumulus" in info.mismatch_reason.lower()
    else:
        assert info.status == "ok"
        assert info.matches_expected is True
        assert info.mismatch_reason is None


def test_detect_os_distinguishes_banner_and_prompt_and_flags_mismatch() -> None:
    iosxe_ver = (DETECT_FIXTURES / "iosxe" / "show_version.txt").read_text(encoding="utf-8")
    mismatch = detect_os(show_version=iosxe_ver, expected_platform="ios")
    assert mismatch.platform == "iosxe"
    assert mismatch.status == "platform_mismatch"
    assert mismatch.matches_expected is False
    assert mismatch.mismatch_reason is not None

    cumulus_ver = (DETECT_FIXTURES / "cumulus" / "show_version.txt").read_text(encoding="utf-8")
    misclassified_onyx = detect_os(
        banner="NVIDIA Cumulus Linux 5.6.0",
        prompt="cumulus@sw-leaf:mgmt:~$",
        show_version=cumulus_ver,
        expected_platform="onyx",
    )
    assert misclassified_onyx.platform == "cumulus"
    assert misclassified_onyx.status == "unsupported"
    assert misclassified_onyx.matches_expected is False

    # Banner-only fallback if show_version is terse
    banner_only = detect_os(banner="Mellanox Onyx MLNX-OS", prompt="sw-leaf [standalone: master] >")
    assert banner_only.platform == "onyx"


def test_driver_detect_only_sends_checked_show_version(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_NX_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_NX_PASSWORD", "test_pw_only_123")
    nxos_ver = (DETECT_FIXTURES / "nxos" / "show_version.txt").read_text(encoding="utf-8")

    @dataclass
    class FakeTransport:
        banner: str = "Cisco NX-OS"
        prompt: str = "sw-core-01#"
        commands: list[str] = field(default_factory=list)

        def connect(self, **kwargs: Any) -> None:
            return None

        def send_paging(self, command: str, *, read_timeout: float) -> str:
            return ""

        def send_command(self, command: str, *, read_timeout: float) -> str:
            self.commands.append(command)
            if command == "show version":
                return nxos_ver
            return ""

        def close(self) -> None:
            return None

    tr = FakeTransport()
    drv = BaseSshDriver(
        DeviceTarget(host="192.0.2.30", platform="ios", cred_ref="lab-nx"),
        transport=tr,
    )
    with drv:
        info = drv.detect()
    assert tr.commands == ["show version"]
    assert info.platform == "nxos"
    assert info.status == "platform_mismatch"
    assert info.matches_expected is False


# ---------------------------------------------------------------------------
# 4. Timeouts from gai.env, connect timeout retry (1x only), total device budget
# ---------------------------------------------------------------------------


def test_timeouts_defaults_and_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "GAI_DRIVER_CONNECT_TIMEOUT_S",
        "GAI_DRIVER_COMMAND_TIMEOUT_S",
        "GAI_DRIVER_RUNNING_CONFIG_TIMEOUT_S",
        "GAI_DRIVER_DEVICE_TIMEOUT_S",
        "GAI_DRIVER_CONNECT_RETRIES",
    ):
        monkeypatch.delenv(var, raising=False)

    defaults = DriverTimeouts.from_env()
    assert defaults.connect_timeout_s == 15.0
    assert defaults.command_timeout_s == 120.0
    assert defaults.running_config_timeout_s == 300.0
    assert defaults.device_timeout_s == 600.0
    assert defaults.connect_retries == 1
    assert defaults.command_timeout_for("show running-config") == 300.0
    assert defaults.command_timeout_for("show startup-config") == 300.0
    assert defaults.command_timeout_for("more system:running-config") == 300.0
    assert defaults.command_timeout_for("show version") == 120.0

    monkeypatch.setenv("GAI_DRIVER_CONNECT_TIMEOUT_S", "25")
    monkeypatch.setenv("GAI_DRIVER_COMMAND_TIMEOUT_S", "90")
    monkeypatch.setenv("GAI_DRIVER_RUNNING_CONFIG_TIMEOUT_S", "420")
    monkeypatch.setenv("GAI_DRIVER_DEVICE_TIMEOUT_S", "900")
    monkeypatch.setenv("GAI_DRIVER_CONNECT_RETRIES", "1")
    custom = DriverTimeouts.from_env()
    assert custom.connect_timeout_s == 25.0
    assert custom.command_timeout_s == 90.0
    assert custom.running_config_timeout_s == 420.0
    assert custom.device_timeout_s == 900.0

    get_settings.cache_clear()
    try:
        cfg = Settings.from_env()
        assert cfg.gai_driver_connect_timeout_s == 25.0
        assert cfg.gai_driver_running_config_timeout_s == 420.0
    finally:
        get_settings.cache_clear()


def test_connect_retries_once_on_timeout_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_RETRY_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_RETRY_PASSWORD", "test_pw_only_123")

    class FlakyTimeoutTransport:
        banner = ""
        prompt = "sw#"

        def __init__(self, fail_times: int, exc_cls: type[Exception]) -> None:
            self.fail_times = fail_times
            self.exc_cls = exc_cls
            self.attempts = 0
            self.closed_calls = 0

        def connect(self, **kwargs: Any) -> None:
            self.attempts += 1
            if self.attempts <= self.fail_times:
                raise self.exc_cls("connect timed out")

        def send_paging(self, command: str, *, read_timeout: float) -> str:
            return ""

        def send_command(self, command: str, *, read_timeout: float) -> str:
            return "ok"

        def close(self) -> None:
            self.closed_calls += 1

    # 1st attempt times out, 2nd succeeds (1 retry).
    tr_ok = FlakyTimeoutTransport(fail_times=1, exc_cls=TimeoutError)
    drv_ok = BaseSshDriver(
        DeviceTarget(host="192.0.2.40", platform="ios", cred_ref="lab-retry"),
        transport=tr_ok,
    )
    with drv_ok:
        assert tr_ok.attempts == 2
        assert drv_ok.run("show version") == "ok"

    # 2 consecutive timeouts -> fails after 1 retry (2 total attempts).
    tr_fail = FlakyTimeoutTransport(fail_times=5, exc_cls=TimeoutError)
    drv_fail = BaseSshDriver(
        DeviceTarget(host="192.0.2.41", platform="ios", cred_ref="lab-retry"),
        transport=tr_fail,
    )
    with pytest.raises(DriverTimeoutError):
        drv_fail.connect()
    assert tr_fail.attempts == 2

    # Non-timeout connection/auth error must NOT retry.
    tr_auth = FlakyTimeoutTransport(fail_times=5, exc_cls=PermissionError)
    drv_auth = BaseSshDriver(
        DeviceTarget(host="192.0.2.42", platform="ios", cred_ref="lab-retry"),
        transport=tr_auth,
    )
    with pytest.raises(DriverConnectionError):
        drv_auth.connect()
    assert tr_auth.attempts == 1


def test_total_per_device_timeout_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_BUDGET_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_BUDGET_PASSWORD", "test_pw_only_123")

    @dataclass
    class SimpleTransport:
        banner: str = ""
        prompt: str = "sw#"
        seen_timeouts: list[float] = field(default_factory=list)

        def connect(self, **kwargs: Any) -> None:
            return None

        def send_paging(self, command: str, *, read_timeout: float) -> str:
            return ""

        def send_command(self, command: str, *, read_timeout: float) -> str:
            self.seen_timeouts.append(read_timeout)
            return "ok"

        def close(self) -> None:
            return None

    clock = [100.0]
    monkeypatch.setattr("gai.drivers.ssh.time.monotonic", lambda: clock[0])

    tr = SimpleTransport()
    drv = BaseSshDriver(
        DeviceTarget(host="192.0.2.43", platform="ios", cred_ref="lab-budget"),
        timeouts=DriverTimeouts(device_timeout_s=600.0),
        transport=tr,
    )
    with drv:
        clock[0] = 101.0
        assert drv.run("show version") == "ok"
        assert tr.seen_timeouts == [120.0]
        clock[0] = 705.0
        with pytest.raises(DriverTimeoutError, match="total per-device timeout"):
            drv.run("show running-config")


# ---------------------------------------------------------------------------
# 5. Per-device lock via gai.locks.device_lock and busy holder reporting
# ---------------------------------------------------------------------------


def test_driver_holds_device_lock_and_releases_on_close_and_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_LOCK_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_LOCK_PASSWORD", "test_pw_only_123")

    lock_conn = MagicMock()
    lock_conn.execute.return_value.fetchone.return_value = (True,)

    @dataclass
    class DummyTransport:
        banner: str = ""
        prompt: str = "sw#"
        closed: bool = False

        def connect(self, **kwargs: Any) -> None:
            return None

        def send_paging(self, command: str, *, read_timeout: float) -> str:
            return ""

        def send_command(self, command: str, *, read_timeout: float) -> str:
            raise RuntimeError("boom")

        def close(self) -> None:
            self.closed = True

    tr = DummyTransport()
    drv = BaseSshDriver(
        DeviceTarget(host="192.0.2.50", platform="ios", cred_ref="lab-lock", name="sw-lock-01"),
        transport=tr,
        lock_conn=lock_conn,
    )
    with pytest.raises(DriverError, match="boom"):
        with drv:
            # Lock acquired, not yet released while inside session
            queries = [c[0][0] for c in lock_conn.execute.call_args_list]
            assert any("pg_try_advisory_lock" in q for q in queries)
            assert not any("pg_advisory_unlock" in q for q in queries)
            drv.run("show version")

    assert tr.closed is True
    queries_after = [c[0][0] for c in lock_conn.execute.call_args_list]
    assert any("pg_advisory_unlock" in q for q in queries_after)


def test_driver_busy_raises_typed_error_with_holder_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_CRED_LAB_BUSY_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_BUSY_PASSWORD", "test_pw_only_123")

    # Simulate pg_try_advisory_lock returning False, then holder lookup returning holder name.
    lock_conn = MagicMock()
    lock_conn.execute.side_effect = [
        MagicMock(fetchone=MagicMock(return_value=(False,))),
        MagicMock(fetchone=MagicMock(return_value=("backup-worker (pid 4321)",))),
    ]

    drv = BaseSshDriver(
        DeviceTarget(host="192.0.2.51", platform="ios", cred_ref="lab-busy", name="sw-busy-01"),
        lock_conn=lock_conn,
    )
    with pytest.raises(DriverBusyError) as exc_info:
        drv.connect()

    assert exc_info.value.holder == "backup-worker (pid 4321)"
    assert exc_info.value.device == "sw-busy-01"
    assert "backup-worker (pid 4321)" in str(exc_info.value)

    # Also test gai.locks.device_lock directly carries holder when discovered.
    lock_conn2 = MagicMock()
    lock_conn2.execute.side_effect = [
        MagicMock(fetchone=MagicMock(return_value=(False,))),
        MagicMock(fetchone=MagicMock(return_value=("fcr-intake (pid 99)",))),
    ]
    with pytest.raises(DeviceBusyError) as lock_exc:
        with device_lock(lock_conn2, "device", "sw-busy-01", wait_s=0):
            pass
    assert lock_exc.value.holder == "fcr-intake (pid 99)"
    assert "fcr-intake (pid 99)" in str(lock_exc.value)


# ---------------------------------------------------------------------------
# 6. Credential safety: connect-time lookup, log capture (caplog + root), repr/str
# ---------------------------------------------------------------------------


def test_credentials_resolved_at_connect_only_and_never_in_logs_repr_or_errors(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_pw = "UniqueSecretPass98765!"
    enable_pw = "UniqueEnableSecret54321!"
    monkeypatch.setenv("GAI_CRED_LAB_SEC_USERNAME", "netops")
    monkeypatch.setenv("GAI_CRED_LAB_SEC_PASSWORD", secret_pw)
    monkeypatch.setenv("GAI_CRED_LAB_SEC_EN_USERNAME", "enable")
    monkeypatch.setenv("GAI_CRED_LAB_SEC_EN_PASSWORD", enable_pw)

    root_records: list[str] = []

    class CapturingHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            root_records.append(self.format(record))

    root_logger = logging.getLogger()
    handler = CapturingHandler()
    root_logger.addHandler(handler)
    old_level = root_logger.level
    root_logger.setLevel(logging.DEBUG)

    try:
        with caplog.at_level(logging.DEBUG):
            target = DeviceTarget(
                host="192.0.2.60",
                platform="iosxe",
                cred_ref="lab-sec",
                enable_ref="lab-sec-en",
                name="sw-sec-01",
            )
            timeouts = DriverTimeouts()

            # Constructing driver must NOT fetch credentials yet.
            with patch("gai.drivers.ssh.get_credential") as spy_get:
                drv_unconnected = BaseSshDriver(target, timeouts=timeouts)
                assert spy_get.call_count == 0

            # Now test connect failure leaking password in underlying Netmiko exception.
            mock_connect = MagicMock(
                side_effect=RuntimeError(f"auth failed with password={secret_pw} and {enable_pw}")
            )
            drv_fail = BaseSshDriver(target, timeouts=timeouts)
            with patch("netmiko.ConnectHandler", mock_connect):
                with pytest.raises(DriverConnectionError) as conn_exc:
                    drv_fail.connect()

            # Now test successful connect + run + close via mocked Netmiko.
            mock_conn = MagicMock()
            mock_conn.base_prompt = "sw-sec-01#"
            mock_conn.send_command.return_value = "Cisco IOS XE Software, Version 17.09.04a"
            drv_ok = BaseSshDriver(target, timeouts=timeouts)
            with patch("netmiko.ConnectHandler", return_value=mock_conn):
                with drv_ok:
                    info = drv_ok.detect()
                    res = drv_ok.run("show version")
                    mock_conn.enable.assert_called_once()
                    mock_conn.disconnect.assert_not_called()
                mock_conn.disconnect.assert_called_once()

            artifact = ConfigArtifact(
                kind="running",
                content=res,
                os_version=info.version,
                collected_at="2026-12-02T08:00:00Z",  # type: ignore[arg-type]
                command="show running-config",
            )
            other_errors = [
                DriverError(f"err {secret_pw}"),
                DriverTimeoutError(f"timeout {secret_pw}"),
                DriverBusyError("sw-sec-01", holder="other-job"),
                PlatformMismatchError("ios", "nxos"),
                UnsupportedPlatformError("cumulus"),
                ReadOnlyViolation("refused"),
            ]

            for obj in [
                target,
                timeouts,
                drv_unconnected,
                drv_fail,
                drv_ok,
                info,
                artifact,
                conn_exc.value,
                *other_errors,
            ]:
                for text in (str(obj), repr(obj)):
                    assert secret_pw not in text, f"Secret leaked in {type(obj).__name__}: {text}"
                    assert enable_pw not in text, f"Enable secret leaked in {type(obj).__name__}: {text}"

        combined_logs = caplog.text + "\n" + "\n".join(root_records)
        assert secret_pw not in combined_logs
        assert enable_pw not in combined_logs
    finally:
        root_logger.removeHandler(handler)
        root_logger.setLevel(old_level)


def test_missing_cred_ref_raises_secret_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GAI_CRED_MISSING_REF_USERNAME", raising=False)
    monkeypatch.delenv("GAI_CRED_MISSING_REF_PASSWORD", raising=False)
    drv = BaseSshDriver(DeviceTarget(host="192.0.2.61", platform="ios", cred_ref="missing-ref"))
    with pytest.raises(SecretNotFoundError):
        drv.connect()


def test_ftd_never_calls_enable_even_if_enable_ref_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_CRED_FTD_USER_USERNAME", "admin")
    monkeypatch.setenv("GAI_CRED_FTD_USER_PASSWORD", "test_ftd_pw_123")
    monkeypatch.setenv("GAI_CRED_FTD_EN_USERNAME", "enable")
    monkeypatch.setenv("GAI_CRED_FTD_EN_PASSWORD", "test_ftd_en_123")

    mock_conn = MagicMock()
    mock_conn.base_prompt = "firepower>"
    mock_conn.send_command.return_value = "Cisco Firepower 2130 Threat Defense (77) Version 7.0.5 (Build 72)"

    drv = BaseSshDriver(
        DeviceTarget(host="192.0.2.62", platform="ftd", cred_ref="ftd-user", enable_ref="ftd-en")
    )
    with patch("netmiko.ConnectHandler", return_value=mock_conn) as ch:
        with drv:
            info = drv.detect()
            assert info.platform == "ftd"
            assert info.status == "ok"
    mock_conn.enable.assert_not_called()
    assert ch.call_args.kwargs["device_type"] == "cisco_ftd"
    assert "secret" not in ch.call_args.kwargs


def test_netmiko_transport_send_paging_rejects_non_paging_commands() -> None:
    tr = NetmikoTransport()
    tr._conn = MagicMock()
    with pytest.raises(ReadOnlyViolation):
        tr.send_paging("configure terminal", read_timeout=10.0)
    tr._conn.send_command_timing.assert_not_called()


# ---------------------------------------------------------------------------
# 7. ReplayDriver using gai.asa.session.command_filename
# ---------------------------------------------------------------------------


def test_replay_driver_reads_by_command_filename_and_detects(tmp_path: pathlib.Path) -> None:
    nxos_ver = (DETECT_FIXTURES / "nxos" / "show_version.txt").read_text(encoding="utf-8")
    (tmp_path / command_filename("show version")).write_text(nxos_ver, encoding="utf-8")
    (tmp_path / command_filename("show running-config")).write_text("! NX-OS config\n", encoding="utf-8")

    drv = ReplayDriver(platform="nxos", directory=tmp_path, host="sw-core-01")
    assert isinstance(drv, Driver)
    with drv:
        info = drv.detect()
        assert info.platform == "nxos"
        assert info.status == "ok"
        assert drv.run("  SHOW   RUNNING-CONFIG  ") == "! NX-OS config\n"
        with pytest.raises(ReadOnlyViolation):
            drv.run("configure terminal")
        with pytest.raises(DriverError, match="No recorded output"):
            drv.run("show inventory")

    # Pending backup platform raises NotImplementedError on ReplayDriver.backup()
    onyx_ver = (DETECT_FIXTURES / "onyx" / "show_version.txt").read_text(encoding="utf-8")
    (tmp_path / command_filename("show version")).write_text(onyx_ver, encoding="utf-8")
    drv_pending = ReplayDriver(platform="onyx", directory=tmp_path, host="sw-leaf-01")
    with drv_pending:
        with pytest.raises(NotImplementedError):
            drv_pending.backup()
    (tmp_path / command_filename("show version")).write_text(nxos_ver, encoding="utf-8")

    # Mismatch via ReplayDriver when recorded output belongs to another OS
    drv_mismatch = create_driver(
        DeviceTarget(host="192.0.2.70", platform="ios", replay_dir=tmp_path, name="sw-core-01")
    )
    with drv_mismatch:
        mm_info = drv_mismatch.detect()
        assert mm_info.platform == "nxos"
        assert mm_info.status == "platform_mismatch"
        assert mm_info.matches_expected is False

    # str/repr safe
    assert "sw-core-01" in repr(drv)
    assert "nxos" in str(drv)
