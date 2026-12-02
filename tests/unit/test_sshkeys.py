"""Unit tests for gai.sshkeys and strict device SSH host-key verification."""
from __future__ import annotations

import logging
import os
import pathlib
import subprocess
import threading
from typing import Any
from unittest.mock import MagicMock, patch

import paramiko
import pytest

from gai.asa.session import AsaError, AsaSession, ReplaySession
from gai.drivers.base import DeviceTarget, DriverConnectionError
from gai.drivers.ssh import BaseSshDriver, NetmikoTransport
from gai.secrets import Credential
from gai.sshkeys import (
    DEFAULT_KNOWN_HOSTS,
    HostKeyChangedError,
    SshHostKeyConfigError,
    UnknownHostKeyError,
    get_ssh_host_key_mode,
    get_ssh_known_hosts,
    key_sha256_fingerprint,
    known_hosts_entry_name,
    verify_host_key,
)


class _FakeTransport:
    """Minimal Paramiko Transport fake for offline host-key verification tests."""

    def __init__(
        self,
        server_key: paramiko.PKey | None,
        *,
        on_start: Any = None,
        exc: Exception | None = None,
    ) -> None:
        self._server_key = server_key
        self._on_start = on_start
        self._exc = exc
        self.banner_timeout: float = 15.0
        self.handshake_timeout: float = 15.0
        self.closed = False
        self.auth_called = False
        self.started = False

    def start_client(self, event: Any = None, timeout: float | None = None) -> None:
        self.started = True
        if self._on_start is not None:
            self._on_start()
        if self._exc is not None:
            raise self._exc

    def get_remote_server_key(self) -> paramiko.PKey | None:
        return self._server_key

    def is_active(self) -> bool:
        return self._server_key is not None

    def get_exception(self) -> Exception | None:
        return self._exc

    def auth_password(self, *_args: Any, **_kwargs: Any) -> None:
        self.auth_called = True
        raise AssertionError("verify_host_key must never authenticate")

    def close(self) -> None:
        self.closed = True


def _patch_transport(
    monkeypatch: pytest.MonkeyPatch,
    keys_by_addr: dict[tuple[str, int], paramiko.PKey | None],
    *,
    created: list[tuple[tuple[str, int], _FakeTransport]] | None = None,
    on_start: Any = None,
    exc: Exception | None = None,
) -> None:
    def _factory(addr: Any, *_args: Any, **_kwargs: Any) -> _FakeTransport:
        host, port = addr
        tr = _FakeTransport(keys_by_addr[(host, port)], on_start=on_start, exc=exc)
        if created is not None:
            created.append(((host, port), tr))
        return tr

    monkeypatch.setattr(paramiko, "Transport", _factory)


def _write_known_hosts(path: pathlib.Path, entries: list[tuple[str, paramiko.PKey]]) -> None:
    lines = [f"{name} {key.get_name()} {key.get_base64()}\n" for name, key in entries]
    path.write_text("".join(lines), encoding="utf-8")
    os.chmod(path, 0o600)


def test_known_hosts_entry_name_and_env_settings(tmp_path: pathlib.Path) -> None:
    assert known_hosts_entry_name("192.0.2.10", 22) == "192.0.2.10"
    assert known_hosts_entry_name("fw-dc1.example.com", 22) == "fw-dc1.example.com"
    assert known_hosts_entry_name("192.0.2.10", 2222) == "[192.0.2.10]:2222"

    assert get_ssh_host_key_mode({}) == "tofu"
    assert get_ssh_host_key_mode({"GAI_SSH_HOST_KEY_MODE": ""}) == "tofu"
    assert get_ssh_host_key_mode({"GAI_SSH_HOST_KEY_MODE": "tofu"}) == "tofu"
    assert get_ssh_host_key_mode({"GAI_SSH_HOST_KEY_MODE": " STRICT "}) == "strict"
    assert get_ssh_known_hosts({}) == DEFAULT_KNOWN_HOSTS
    custom_kh = tmp_path / "custom_kh"
    assert get_ssh_known_hosts({"GAI_SSH_KNOWN_HOSTS": str(custom_kh)}) == custom_kh

    for bad in ("off", "false", "warn", "autoadd", "invalid"):
        with pytest.raises(SshHostKeyConfigError):
            get_ssh_host_key_mode({"GAI_SSH_HOST_KEY_MODE": bad})


def test_bad_mode_is_refused_without_connecting(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("Transport must not be opened on invalid mode")

    monkeypatch.setattr(paramiko, "Transport", _boom)
    with pytest.raises(SshHostKeyConfigError):
        verify_host_key("192.0.2.10", 22, known_hosts=tmp_path / "known_hosts", mode="invalid")  # type: ignore[arg-type]
    assert called is False


def test_verify_host_key_match(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = paramiko.ECDSAKey.generate()
    kh = tmp_path / "known_hosts"
    _write_known_hosts(kh, [("192.0.2.10", key)])
    before = kh.read_text(encoding="utf-8")

    created: list[tuple[tuple[str, int], _FakeTransport]] = []
    _patch_transport(monkeypatch, {("192.0.2.10", 22): key}, created=created)

    fp = verify_host_key("192.0.2.10", 22, known_hosts=kh, mode="strict")
    assert fp == key_sha256_fingerprint(key)
    assert fp.startswith("SHA256:")
    assert kh.read_text(encoding="utf-8") == before
    assert len(created) == 1
    assert created[0][1].started is True
    assert created[0][1].closed is True
    assert created[0][1].auth_called is False


def test_verify_host_key_mismatch_same_and_different_key_type(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded_rsa = paramiko.RSAKey.generate(2048)
    other_rsa = paramiko.RSAKey.generate(2048)
    other_ecdsa = paramiko.ECDSAKey.generate()
    kh = tmp_path / "known_hosts"
    _write_known_hosts(kh, [("192.0.2.20", recorded_rsa)])
    before = kh.read_text(encoding="utf-8")

    # 1. Same key type, different key -> HostKeyChangedError
    _patch_transport(monkeypatch, {("192.0.2.20", 22): other_rsa})
    with pytest.raises(HostKeyChangedError) as exc_same:
        verify_host_key("192.0.2.20", 22, known_hosts=kh, mode="tofu")
    msg_same = str(exc_same.value)
    assert "192.0.2.20" in msg_same
    assert "22" in msg_same
    assert key_sha256_fingerprint(other_rsa) in msg_same
    assert "ssh-key-forget" in msg_same
    assert kh.read_text(encoding="utf-8") == before

    # 2. Different key type offered for same host -> HostKeyChangedError (no silent downgrade/add)
    _patch_transport(monkeypatch, {("192.0.2.20", 22): other_ecdsa})
    with pytest.raises(HostKeyChangedError) as exc_diff_type:
        verify_host_key("192.0.2.20", 22, known_hosts=kh, mode="tofu")
    assert key_sha256_fingerprint(other_ecdsa) in str(exc_diff_type.value)
    assert kh.read_text(encoding="utf-8") == before


def test_verify_host_key_unknown_strict_refuses_and_never_creates_file(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = paramiko.ECDSAKey.generate()
    kh = tmp_path / "ssh" / "known_hosts"
    _patch_transport(monkeypatch, {("192.0.2.30", 22): key})

    with pytest.raises(UnknownHostKeyError) as exc:
        verify_host_key("192.0.2.30", 22, known_hosts=kh, mode="strict")
    msg = str(exc.value)
    assert "192.0.2.30" in msg
    assert "22" in msg
    assert key_sha256_fingerprint(key) in msg
    assert str(kh) in msg
    assert not kh.exists()


def test_verify_host_key_unknown_tofu_records_0660_warns_and_matches_next(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    key = paramiko.ECDSAKey.generate()
    kh_dir = tmp_path / "ssh"
    kh = kh_dir / "known_hosts"
    _patch_transport(monkeypatch, {("192.0.2.40", 22): key})

    with caplog.at_level(logging.WARNING, logger="gai.sshkeys"):
        fp = verify_host_key("192.0.2.40", 22, known_hosts=kh, mode="tofu")

    expected_fp = key_sha256_fingerprint(key)
    assert fp == expected_fp
    assert (kh_dir.stat().st_mode & 0o7777) == 0o2770
    assert (kh.stat().st_mode & 0o777) == 0o660
    assert len(kh.read_text(encoding="utf-8").splitlines()) == 1
    assert any(rec.levelno == logging.WARNING and expected_fp in rec.message for rec in caplog.records)

    # Second connection matches without appending a second line or emitting a TOFU warning.
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="gai.sshkeys"):
        fp2 = verify_host_key("192.0.2.40", 22, known_hosts=kh, mode="tofu")
    assert fp2 == expected_fp
    assert len(kh.read_text(encoding="utf-8").splitlines()) == 1
    assert not [r for r in caplog.records if r.levelno == logging.WARNING]


def test_verify_host_key_preserves_existing_2770_jobs_directory_mode(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = paramiko.ECDSAKey.generate()
    kh_dir = tmp_path / "ssh"
    kh_dir.mkdir(mode=0o770)
    subprocess.run(["chmod", "2770", str(kh_dir)], check=True)
    kh = kh_dir / "known_hosts"
    _patch_transport(monkeypatch, {("192.0.2.41", 22): key})

    verify_host_key("192.0.2.41", 22, known_hosts=kh, mode="tofu")
    assert (kh_dir.stat().st_mode & 0o7777) == 0o2770
    assert (kh.stat().st_mode & 0o777) == 0o660


def test_verify_host_key_non_22_port_naming(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_22 = paramiko.ECDSAKey.generate()
    key_2222 = paramiko.ECDSAKey.generate()
    kh = tmp_path / "known_hosts"
    _patch_transport(
        monkeypatch,
        {
            ("192.0.2.50", 22): key_22,
            ("192.0.2.50", 2222): key_2222,
        },
    )

    verify_host_key("192.0.2.50", 2222, known_hosts=kh, mode="tofu")
    content = kh.read_text(encoding="utf-8")
    assert f"[192.0.2.50]:2222 {key_2222.get_name()} {key_2222.get_base64()}" in content

    # Port 2222 matches in strict mode, while port 22 is still unknown.
    verify_host_key("192.0.2.50", 2222, known_hosts=kh, mode="strict")
    with pytest.raises(UnknownHostKeyError):
        verify_host_key("192.0.2.50", 22, known_hosts=kh, mode="strict")


def test_verify_host_key_hashed_known_hosts_entry(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key22 = paramiko.ECDSAKey.generate()
    key2222 = paramiko.ECDSAKey.generate()
    wrong_key = paramiko.ECDSAKey.generate()
    kh = tmp_path / "known_hosts"
    hashed_22 = paramiko.HostKeys.hash_host("192.0.2.60")
    hashed_2222 = paramiko.HostKeys.hash_host("[192.0.2.60]:2222")
    kh.write_text(
        f"{hashed_22} {key22.get_name()} {key22.get_base64()}\n"
        f"{hashed_2222} {key2222.get_name()} {key2222.get_base64()}\n",
        encoding="utf-8",
    )

    _patch_transport(
        monkeypatch,
        {
            ("192.0.2.60", 22): key22,
            ("192.0.2.60", 2222): key2222,
        },
    )
    assert verify_host_key("192.0.2.60", 22, known_hosts=kh, mode="strict") == key_sha256_fingerprint(key22)
    assert verify_host_key("192.0.2.60", 2222, known_hosts=kh, mode="strict") == key_sha256_fingerprint(key2222)

    _patch_transport(monkeypatch, {("192.0.2.60", 22): wrong_key})
    with pytest.raises(HostKeyChangedError):
        verify_host_key("192.0.2.60", 22, known_hosts=kh, mode="tofu")


def test_verify_host_key_concurrent_tofu_writes_from_two_threads(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key1 = paramiko.ECDSAKey.generate()
    key2 = paramiko.ECDSAKey.generate()
    kh = tmp_path / "known_hosts"

    # First test: two threads race to TOFU-record the SAME host simultaneously.
    barrier_same = threading.Barrier(2)
    _patch_transport(
        monkeypatch,
        {("192.0.2.70", 22): key1},
        on_start=barrier_same.wait,
    )
    errors: list[BaseException] = []

    def _worker(host: str) -> None:
        try:
            verify_host_key(host, 22, known_hosts=kh, mode="tofu")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=_worker, args=("192.0.2.70",))
    t2 = threading.Thread(target=_worker, args=("192.0.2.70",))
    t1.start()
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)
    assert not errors
    lines = kh.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1, f"Expected single entry without duplicate race: {lines}"
    hk = paramiko.HostKeys(str(kh))
    assert hk.check("192.0.2.70", key1)

    # Second test: two threads race to TOFU-record TWO DIFFERENT hosts simultaneously.
    barrier_diff = threading.Barrier(2)
    _patch_transport(
        monkeypatch,
        {("192.0.2.70", 22): key1, ("192.0.2.71", 22): key2},
        on_start=barrier_diff.wait,
    )
    t3 = threading.Thread(target=_worker, args=("192.0.2.70",))
    t4 = threading.Thread(target=_worker, args=("192.0.2.71",))
    t3.start()
    t4.start()
    t3.join(timeout=5)
    t4.join(timeout=5)
    assert not errors
    lines2 = kh.read_text(encoding="utf-8").splitlines()
    assert len(lines2) == 2
    hk2 = paramiko.HostKeys(str(kh))
    assert hk2.check("192.0.2.70", key1)
    assert hk2.check("192.0.2.71", key2)


def test_verify_host_key_timeout_without_server_key_raises_timeout_error(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    created: list[tuple[tuple[str, int], _FakeTransport]] = []
    _patch_transport(monkeypatch, {("192.0.2.75", 22): None}, created=created)
    with pytest.raises(TimeoutError):
        verify_host_key("192.0.2.75", 22, known_hosts=tmp_path / "known_hosts", mode="tofu", timeout=2.0)
    assert created[0][1].closed is True


def test_nothing_sent_to_netmiko_when_verification_fails(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old_key = paramiko.ECDSAKey.generate()
    new_key = paramiko.ECDSAKey.generate()
    kh = tmp_path / "known_hosts"
    _write_known_hosts(kh, [("192.0.2.80", old_key)])

    monkeypatch.setenv("GAI_SSH_KNOWN_HOSTS", str(kh))
    monkeypatch.setenv("GAI_SSH_HOST_KEY_MODE", "tofu")
    _patch_transport(monkeypatch, {("192.0.2.80", 22): new_key})

    cred = Credential(username="ro", password="SecretTestPassword123")

    # 1. NetmikoTransport.connect refuses changed key before calling netmiko.ConnectHandler
    tr = NetmikoTransport()
    with patch("netmiko.ConnectHandler") as ch:
        with pytest.raises(DriverConnectionError) as drv_exc:
            tr.connect(
                device_type="cisco_asa",
                host="192.0.2.80",
                port=22,
                credential=cred,
                enable=None,
                conn_timeout=5.0,
                timeout=10.0,
            )
    ch.assert_not_called()
    assert key_sha256_fingerprint(new_key) in str(drv_exc.value)
    assert "SecretTestPassword123" not in str(drv_exc.value)

    # 2. BaseSshDriver.connect refuses strict unknown key on 1st attempt without calling ConnectHandler
    monkeypatch.setenv("GAI_SSH_HOST_KEY_MODE", "strict")
    monkeypatch.setenv("GAI_CRED_LAB_STRICT_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_LAB_STRICT_PASSWORD", "SecretTestPassword456")
    _patch_transport(monkeypatch, {("192.0.2.81", 22): new_key})
    drv = BaseSshDriver(DeviceTarget(host="192.0.2.81", platform="asa", cred_ref="lab-strict"))
    with patch("netmiko.ConnectHandler") as ch2:
        with pytest.raises(DriverConnectionError) as strict_exc:
            drv.connect()
    ch2.assert_not_called()
    assert "UnknownHostKeyError" in str(strict_exc.value)
    assert "SecretTestPassword456" not in str(strict_exc.value)

    # 3. AsaSession.__enter__ refuses changed key before calling netmiko.ConnectHandler
    monkeypatch.setenv("GAI_SSH_HOST_KEY_MODE", "tofu")
    _patch_transport(monkeypatch, {("192.0.2.80", 22): new_key})
    with patch("netmiko.ConnectHandler") as ch3:
        with pytest.raises(AsaError) as asa_exc:
            with AsaSession("192.0.2.80", cred):
                pass
    ch3.assert_not_called()
    assert key_sha256_fingerprint(new_key) in str(asa_exc.value)
    assert "SecretTestPassword123" not in str(asa_exc.value)

    # 4. Invalid GAI_SSH_HOST_KEY_MODE refuses before calling netmiko.ConnectHandler
    monkeypatch.setenv("GAI_SSH_HOST_KEY_MODE", "disabled")
    with patch("netmiko.ConnectHandler") as ch4:
        with pytest.raises(AsaError, match="SshHostKeyConfigError"):
            with AsaSession("192.0.2.80", cred):
                pass
    ch4.assert_not_called()


def test_netmiko_transport_and_asa_session_pass_strict_params_after_verify(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = paramiko.ECDSAKey.generate()
    kh = tmp_path / "known_hosts"
    monkeypatch.setenv("GAI_SSH_KNOWN_HOSTS", str(kh))
    monkeypatch.setenv("GAI_SSH_HOST_KEY_MODE", "tofu")
    _patch_transport(monkeypatch, {("192.0.2.90", 2222): key})

    cred = Credential(username="ro", password="test-password-1")
    mock_conn = MagicMock()
    mock_conn.base_prompt = "fw#"

    with patch("netmiko.ConnectHandler", return_value=mock_conn) as ch:
        tr = NetmikoTransport()
        tr.connect(
            device_type="cisco_asa",
            host="192.0.2.90",
            port=2222,
            credential=cred,
            enable=None,
            conn_timeout=5.0,
            timeout=10.0,
        )
        kwargs = ch.call_args.kwargs
        assert kwargs["ssh_strict"] is True
        assert kwargs["system_host_keys"] is False
        assert kwargs["alt_host_keys"] is True
        assert kwargs["alt_key_file"] == str(kh)

    with patch("netmiko.ConnectHandler", return_value=mock_conn) as ch_asa:
        with AsaSession("192.0.2.90", cred, port=2222):
            pass
        asa_kwargs = ch_asa.call_args.kwargs
        assert asa_kwargs["ssh_strict"] is True
        assert asa_kwargs["system_host_keys"] is False
        assert asa_kwargs["alt_host_keys"] is True
        assert asa_kwargs["alt_key_file"] == str(kh)


def test_replay_session_does_no_host_key_work(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "show_version.txt").write_text("Cisco Adaptive Security Appliance Software Version 9.16\n", encoding="utf-8")
    monkeypatch.setenv("GAI_SSH_HOST_KEY_MODE", "bogus-should-not-be-read")
    monkeypatch.setenv("GAI_SSH_KNOWN_HOSTS", str(tmp_path / "missing"))
    monkeypatch.setattr(
        paramiko,
        "Transport",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("Replay must never open Transport")),
    )
    with ReplaySession(tmp_path, host="fw-replay") as sess:
        assert "9.16" in sess.run("show version")
