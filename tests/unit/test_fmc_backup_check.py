"""Unit tests for WP-20 T7c: FMC system backup check (SFTP method a)."""
from __future__ import annotations

import datetime
import hashlib
import io
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from typing import Any

import paramiko
import pytest

from gai import metrics_textfile
from gai.fmc.backup_check import (
    FmcBackupCheckRunResult,
    FmcBackupTarget,
    check_one_fmc_backup,
    is_fmc_backup_filename,
    resolve_fmc_backup_targets,
    run_fmc_backup_check_batch,
)
from gai.results import RunResult
from gai.secrets import Credential
from gai.worker.allowlist import ALLOWED_SCRIPTS, ScriptValidationError, validate_script_call

ROOT = pathlib.Path(__file__).resolve().parents[2]
AGE_RECIPIENT = "age1examplepublicrecipientkey0000000000000000000000000000"


@dataclass
class FakeSftpAttr:
    filename: str
    st_size: int
    st_mtime: float
    st_mode: int = stat.S_IFREG | 0o640


class FakeSftpFile:
    def __init__(self, payload: bytes) -> None:
        self._buf = io.BytesIO(payload)
        self.closed = False

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def __enter__(self) -> FakeSftpFile:
        return self

    def __exit__(self, *args: Any) -> None:
        self.closed = True


class FakeSftpClient:
    def __init__(
        self,
        files: dict[str, tuple[FakeSftpAttr, bytes]],
        *,
        expected_path: str = "/backups/fmc",
        fail_listdir: Exception | None = None,
        fail_open: Exception | None = None,
    ) -> None:
        self._files = files
        self._expected_path = expected_path
        self._fail_listdir = fail_listdir
        self._fail_open = fail_open
        self.listdir_calls: list[str] = []
        self.open_calls: list[str] = []
        self.closed = False

    def listdir_attr(self, remote_path: str) -> list[FakeSftpAttr]:
        self.listdir_calls.append(remote_path)
        if self._fail_listdir is not None:
            raise self._fail_listdir
        if remote_path != self._expected_path:
            raise FileNotFoundError(remote_path)
        return [attr for attr, _data in self._files.values()]

    def open(self, remote_file: str, mode: str = "rb") -> FakeSftpFile:
        assert "r" in mode
        self.open_calls.append(remote_file)
        if self._fail_open is not None:
            raise self._fail_open
        basename = remote_file.rsplit("/", 1)[-1]
        if basename not in self._files:
            raise FileNotFoundError(remote_file)
        return FakeSftpFile(self._files[basename][1])

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> FakeSftpClient:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


def _make_fake_age(tmp_path: pathlib.Path, *, fail: bool = False) -> pathlib.Path:
    """Create a fake `age` executable that records `-r` and wraps stdin with a header."""
    script = tmp_path / "fake-age"
    if fail:
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "sys.stderr.write('age: simulated encryption error\\n')\n"
            "sys.exit(2)\n",
            encoding="utf-8",
        )
    else:
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import argparse, pathlib, sys\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('-r', required=True)\n"
            "p.add_argument('-o', required=True)\n"
            "args = p.parse_args()\n"
            "raw = sys.stdin.buffer.read()\n"
            "out = f'FAKEAGE:{args.r}:'.encode('utf-8') + raw\n"
            "pathlib.Path(args.o).write_bytes(out)\n",
            encoding="utf-8",
        )
    script.chmod(0o755)
    return script


def _make_known_hosts(tmp_path: pathlib.Path) -> pathlib.Path:
    kh = tmp_path / "known_hosts"
    kh.write_text("sftp.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey\n", encoding="utf-8")
    return kh


# ---------------------------------------------------------------------------
# 1. Config parsing & target resolution
# ---------------------------------------------------------------------------


def test_resolve_fmc_backup_targets_and_filter() -> None:
    env = {
        "GAI_FMC_BACKUP_KNOWN_HOSTS": "/etc/gai/known_hosts",
        "GAI_FMC_BACKUP_STORE": "/var/lib/gai/backups/fmc",
        "GAI_FMC_BACKUP_MAX_GB": "20",
        "GAI_FMC_BACKUP_FMC_DC1_HOST": "sftp-dc1.example.com",
        "GAI_FMC_BACKUP_FMC_DC1_PATH": "/backups/fmc-dc1",
        "GAI_FMC_BACKUP_FMC_DC1_CRED_REF": "fmc-sftp-dc1",
        "GAI_FMC_BACKUP_FMC_DC2_HOST": "sftp-dc2.example.com",
        "GAI_FMC_BACKUP_FMC_DC2_PORT": "2222",
        "GAI_FMC_BACKUP_FMC_DC2_PATH": "/backups/fmc-dc2",
        "GAI_FMC_BACKUP_FMC_DC2_CRED_REF": "fmc-sftp-dc2",
        "GAI_FMC_BACKUP_FMC_DC2_MAX_AGE_H": "48",
    }
    targets, errors = resolve_fmc_backup_targets(env=env)
    assert errors == []
    assert [t.ref for t in targets] == ["fmc-dc1", "fmc-dc2"]
    assert targets[0].port == 22
    assert targets[0].max_age_h == 26.0
    assert targets[1].port == 2222
    assert targets[1].max_age_h == 48.0

    # --fmc filter limits targets and accepts hyphen or underscore
    only_dc2, err2 = resolve_fmc_backup_targets(["fmc-dc2"], env=env)
    assert err2 == []
    assert len(only_dc2) == 1
    assert only_dc2[0].ref == "fmc-dc2"

    # Unknown --fmc returns failed pre-result
    missing_t, err_missing = resolve_fmc_backup_targets(["fmc-unknown"], env=env)
    assert missing_t == []
    assert len(err_missing) == 1
    assert err_missing[0].status == "failed"


def test_resolve_rejects_invalid_cred_ref_or_embedded_host_creds() -> None:
    env = {
        "GAI_FMC_BACKUP_BAD1_HOST": "user:examplepass@sftp.example.com",
        "GAI_FMC_BACKUP_BAD1_PATH": "/backups",
        "GAI_FMC_BACKUP_BAD1_CRED_REF": "fmc-sftp",
        "GAI_FMC_BACKUP_BAD2_HOST": "sftp.example.com",
        "GAI_FMC_BACKUP_BAD2_PATH": "/backups",
        "GAI_FMC_BACKUP_BAD2_CRED_REF": "../not-a-ref",
    }
    targets, errors = resolve_fmc_backup_targets(env=env)
    assert targets == []
    assert len(errors) == 2
    assert all(e.status == "failed" for e in errors)
    assert "examplepass" not in (errors[0].error or "")


# ---------------------------------------------------------------------------
# 2. Naming & newest selection
# ---------------------------------------------------------------------------


def test_backup_filename_matching_and_newest_selection(tmp_path: pathlib.Path) -> None:
    assert is_fmc_backup_filename("FMC-Backup-2026-12-02.tar")
    assert is_fmc_backup_filename("fmc_system_backup.tar.gz")
    assert not is_fmc_backup_filename(".hidden.tar")
    assert not is_fmc_backup_filename("notes.txt")
    assert not is_fmc_backup_filename("../escape.tar")
    assert not is_fmc_backup_filename("dir/sub.tar")

    now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC)
    same_mtime = (now - datetime.timedelta(hours=2)).timestamp()
    older_mtime = (now - datetime.timedelta(hours=10)).timestamp()

    sftp = FakeSftpClient(
        {
            "subdir": (FakeSftpAttr("subdir", 0, now.timestamp(), st_mode=stat.S_IFDIR | 0o755), b""),
            "symlink.tar": (FakeSftpAttr("symlink.tar", 50, now.timestamp(), st_mode=stat.S_IFLNK | 0o777), b""),
            "readme.txt": (FakeSftpAttr("readme.txt", 10, now.timestamp()), b"hello"),
            "FMC-old.tar": (FakeSftpAttr("FMC-old.tar", 100, older_mtime), b"old-tar-bytes"),
            "FMC-tie-a.tar": (FakeSftpAttr("FMC-tie-a.tar", 100, same_mtime), b"tie-a-bytes"),
            "FMC-tie-b.tar.gz": (FakeSftpAttr("FMC-tie-b.tar.gz", 120, same_mtime), b"tie-b-bytes"),
        }
    )
    target = FmcBackupTarget(
        ref="fmc-dc1",
        host="sftp.example.com",
        path="/backups/fmc",
        cred_ref="fmc-sftp",
    )
    res = check_one_fmc_backup(
        target,
        known_hosts=_make_known_hosts(tmp_path),
        store_dir=tmp_path / "store",
        max_gb=20.0,
        age_recipient=AGE_RECIPIENT,
        now=now,
        sftp_factory=lambda _t, _c, _kh: sftp,
        age_bin=str(_make_fake_age(tmp_path)),
    )
    assert res.status == "ok"
    assert res.name == "FMC-tie-b.tar.gz"
    assert res.size == 120
    assert res.age_hours == pytest.approx(2.0, abs=1e-4)
    assert res.copied is True
    assert res.sha256 == hashlib.sha256(b"tie-b-bytes").hexdigest()
    assert sftp.closed is True


# ---------------------------------------------------------------------------
# 3. Host key verification (mandatory) & credential safety
# ---------------------------------------------------------------------------


def test_mandatory_known_hosts_refuses_missing_or_unknown_key(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GAI_CRED_FMC_SFTP_USERNAME", "gai-ro")
    monkeypatch.setenv("GAI_CRED_FMC_SFTP_PASSWORD", "example-sftp-pass-one")

    target = FmcBackupTarget(
        ref="fmc-dc1",
        host="192.0.2.10",
        path="/backups/fmc",
        cred_ref="fmc-sftp",
    )

    # Missing known_hosts file must fail before connecting
    res_missing_kh = check_one_fmc_backup(
        target,
        known_hosts=tmp_path / "missing_known_hosts",
        store_dir=tmp_path / "store",
        max_gb=20.0,
        age_recipient=AGE_RECIPIENT,
    )
    assert res_missing_kh.status == "failed"
    assert "known_hosts" in (res_missing_kh.error or "").lower()
    assert "example-sftp-pass-one" not in (res_missing_kh.error or "")

    # Mock Paramiko SSHClient to verify RejectPolicy is always used and unknown key fails
    kh = _make_known_hosts(tmp_path)
    recorded_policies: list[Any] = []
    loaded_files: list[str] = []

    class MockSSHClient:
        def load_host_keys(self, filename: str) -> None:
            loaded_files.append(filename)

        def load_system_host_keys(self, *_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("Must not load system host keys")

        def set_missing_host_key_policy(self, policy: Any) -> None:
            recorded_policies.append(policy)

        def connect(self, *_args: Any, **_kwargs: Any) -> None:
            class _FakeKey:
                def __init__(self, val: str) -> None:
                    self._val = val

                def get_base64(self) -> str:
                    return self._val

            raise paramiko.BadHostKeyException(
                "192.0.2.10",
                _FakeKey("got-key"),  # type: ignore[arg-type]
                _FakeKey("expected-key"),  # type: ignore[arg-type]
            )

        def close(self) -> None:
            pass

    monkeypatch.setattr(paramiko, "SSHClient", MockSSHClient)

    res_bad_key = check_one_fmc_backup(
        target,
        known_hosts=kh,
        store_dir=tmp_path / "store",
        max_gb=20.0,
        age_recipient=AGE_RECIPIENT,
    )
    assert loaded_files == [str(kh)]
    assert len(recorded_policies) == 1
    assert isinstance(recorded_policies[0], paramiko.RejectPolicy)
    assert res_bad_key.status == "failed"
    assert "host key" in (res_bad_key.error or "").lower()
    assert "example-sftp-pass-one" not in (res_bad_key.error or "")

    # Unknown host key (RejectPolicy raises SSHException) and auth failure scrub password
    class MockUnknownKeySSHClient(MockSSHClient):
        def connect(self, *_args: Any, **_kwargs: Any) -> None:
            raise paramiko.SSHException("Server '192.0.2.10' not found in known_hosts")

    monkeypatch.setattr(paramiko, "SSHClient", MockUnknownKeySSHClient)
    res_unknown = check_one_fmc_backup(
        target,
        known_hosts=kh,
        store_dir=tmp_path / "store",
        max_gb=20.0,
        age_recipient=AGE_RECIPIENT,
    )
    assert res_unknown.status == "failed"
    assert "known_hosts" in (res_unknown.error or "").lower()
    assert "example-sftp-pass-one" not in (res_unknown.error or "")

    class MockAuthFailSSHClient(MockSSHClient):
        def connect(self, *_args: Any, **_kwargs: Any) -> None:
            raise paramiko.AuthenticationException("Auth failed for password example-sftp-pass-one")

    monkeypatch.setattr(paramiko, "SSHClient", MockAuthFailSSHClient)
    res_auth = check_one_fmc_backup(
        target,
        known_hosts=kh,
        store_dir=tmp_path / "store",
        max_gb=20.0,
        age_recipient=AGE_RECIPIENT,
    )
    assert res_auth.status == "failed"
    assert "example-sftp-pass-one" not in (res_auth.error or "")


# ---------------------------------------------------------------------------
# 4. Streaming age encryption, unset recipient, caps, disk space, idempotency
# ---------------------------------------------------------------------------


def test_streaming_age_encryption_never_writes_plaintext_and_is_idempotent(
    tmp_path: pathlib.Path,
) -> None:
    now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC)
    payload = b"opaque-fmc-tar-stream-" * 4096
    mtime = (now - datetime.timedelta(hours=1)).timestamp()
    sftp = FakeSftpClient(
        {"FMC-daily.tar": (FakeSftpAttr("FMC-daily.tar", len(payload), mtime), payload)}
    )
    store_dir = tmp_path / "store"
    kh = _make_known_hosts(tmp_path)
    fake_age = _make_fake_age(tmp_path)
    target = FmcBackupTarget(
        ref="fmc-dc1",
        host="sftp.example.com",
        path="/backups/fmc",
        cred_ref="fmc-sftp",
    )

    res1 = check_one_fmc_backup(
        target,
        known_hosts=kh,
        store_dir=store_dir,
        max_gb=20.0,
        age_recipient=AGE_RECIPIENT,
        now=now,
        sftp_factory=lambda _t, _c, _kh: sftp,
        age_bin=str(fake_age),
    )
    assert res1.status == "ok"
    assert res1.copied is True
    assert res1.stored_path is not None
    stored_file = pathlib.Path(res1.stored_path)
    assert stored_file.name == "FMC-daily.tar.age"
    assert stored_file.is_file()
    assert stat.S_IMODE(stored_file.stat().st_mode) == 0o600
    assert stored_file.read_bytes() == f"FAKEAGE:{AGE_RECIPIENT}:".encode() + payload
    # Plaintext .tar file must never exist on disk
    assert not (store_dir / "fmc-dc1" / "FMC-daily.tar").exists()
    assert len(sftp.open_calls) == 1

    # Second run with same name and size must NOT copy again
    sftp2 = FakeSftpClient(
        {"FMC-daily.tar": (FakeSftpAttr("FMC-daily.tar", len(payload), mtime), payload)}
    )
    res2 = check_one_fmc_backup(
        target,
        known_hosts=kh,
        store_dir=store_dir,
        max_gb=20.0,
        age_recipient=AGE_RECIPIENT,
        now=now,
        sftp_factory=lambda _t, _c, _kh: sftp2,
        age_bin=str(fake_age),
    )
    assert res2.status == "ok"
    assert res2.copied is False
    assert res2.sha256 == res1.sha256
    assert res2.stored_path == res1.stored_path
    assert sftp2.open_calls == []


def test_unset_age_recipient_records_metadata_without_copying(tmp_path: pathlib.Path) -> None:
    now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC)
    mtime = (now - datetime.timedelta(hours=3)).timestamp()
    sftp = FakeSftpClient(
        {"FMC-daily.tar": (FakeSftpAttr("FMC-daily.tar", 512, mtime), b"x" * 512)}
    )
    store_dir = tmp_path / "store"
    target = FmcBackupTarget(
        ref="fmc-dc1",
        host="sftp.example.com",
        path="/backups/fmc",
        cred_ref="fmc-sftp",
    )
    res = check_one_fmc_backup(
        target,
        known_hosts=_make_known_hosts(tmp_path),
        store_dir=store_dir,
        max_gb=20.0,
        age_recipient=None,
        now=now,
        sftp_factory=lambda _t, _c, _kh: sftp,
    )
    assert res.status == "ok"
    assert res.name == "FMC-daily.tar"
    assert res.size == 512
    assert res.mtime is not None
    assert res.sha256 is None
    assert res.stored_path is None
    assert res.copied is False
    assert res.note == "not copied: GAI_BACKUP_AGE_RECIPIENT is not set"
    assert sftp.open_calls == []
    assert not store_dir.exists()


def test_size_cap_and_free_space_check_refuse_copy_before_open(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC)
    mtime = (now - datetime.timedelta(hours=1)).timestamp()
    target = FmcBackupTarget(
        ref="fmc-dc1",
        host="sftp.example.com",
        path="/backups/fmc",
        cred_ref="fmc-sftp",
    )
    kh = _make_known_hosts(tmp_path)
    fake_age = _make_fake_age(tmp_path)

    # Exceeds GAI_FMC_BACKUP_MAX_GB
    big_sftp = FakeSftpClient(
        {"FMC-huge.tar": (FakeSftpAttr("FMC-huge.tar", 2 * 1024 * 1024, mtime), b"")}
    )
    res_cap = check_one_fmc_backup(
        target,
        known_hosts=kh,
        store_dir=tmp_path / "store1",
        max_gb=0.001,  # ~1 MiB
        age_recipient=AGE_RECIPIENT,
        now=now,
        sftp_factory=lambda _t, _c, _kh: big_sftp,
        age_bin=str(fake_age),
    )
    assert res_cap.status == "failed"
    assert "GAI_FMC_BACKUP_MAX_GB" in (res_cap.error or "")
    assert big_sftp.open_calls == []

    # Insufficient free disk space
    sftp_ok = FakeSftpClient(
        {"FMC-ok.tar": (FakeSftpAttr("FMC-ok.tar", 10_000, mtime), b"x" * 10_000)}
    )
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _p: shutil._ntuple_diskusage(100_000, 99_500, 500),  # type: ignore[attr-defined]
    )
    res_space = check_one_fmc_backup(
        target,
        known_hosts=kh,
        store_dir=tmp_path / "store2",
        max_gb=20.0,
        age_recipient=AGE_RECIPIENT,
        now=now,
        sftp_factory=lambda _t, _c, _kh: sftp_ok,
        age_bin=str(fake_age),
    )
    assert res_space.status == "failed"
    assert "free" in (res_space.error or "").lower()
    assert sftp_ok.open_calls == []


def test_age_command_failure_leaves_no_partial_file(tmp_path: pathlib.Path) -> None:
    now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC)
    mtime = (now - datetime.timedelta(hours=1)).timestamp()
    sftp = FakeSftpClient(
        {"FMC-daily.tar": (FakeSftpAttr("FMC-daily.tar", 64, mtime), b"x" * 64)}
    )
    store_dir = tmp_path / "store"
    target = FmcBackupTarget(
        ref="fmc-dc1",
        host="sftp.example.com",
        path="/backups/fmc",
        cred_ref="fmc-sftp",
    )
    res = check_one_fmc_backup(
        target,
        known_hosts=_make_known_hosts(tmp_path),
        store_dir=store_dir,
        max_gb=20.0,
        age_recipient=AGE_RECIPIENT,
        now=now,
        sftp_factory=lambda _t, _c, _kh: sftp,
        age_bin=str(_make_fake_age(tmp_path, fail=True)),
    )
    assert res.status == "failed"
    assert "age" in (res.error or "").lower()
    assert not (store_dir / "fmc-dc1" / "FMC-daily.tar.age").exists()
    assert list((store_dir / "fmc-dc1").glob("*.tmp*")) == []


# ---------------------------------------------------------------------------
# 5. Stale / missing / failed isolation, batch exit codes & metrics
# ---------------------------------------------------------------------------


def test_batch_statuses_isolation_and_prometheus_metrics(tmp_path: pathlib.Path) -> None:
    now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC)
    fresh_mtime = (now - datetime.timedelta(hours=2)).timestamp()
    stale_mtime = (now - datetime.timedelta(hours=30)).timestamp()

    clients = {
        "fmc-ok": FakeSftpClient(
            {"FMC-ok.tar": (FakeSftpAttr("FMC-ok.tar", 32, fresh_mtime), b"ok-bytes" * 4)}
        ),
        "fmc-stale": FakeSftpClient(
            {"FMC-stale.tar": (FakeSftpAttr("FMC-stale.tar", 32, stale_mtime), b"stale-bytes"[:8] * 4)}
        ),
        "fmc-missing": FakeSftpClient({}),
    }

    def _factory(t: FmcBackupTarget, _c: Credential, _kh: pathlib.Path) -> FakeSftpClient:
        if t.ref == "fmc-fail":
            raise TimeoutError("timed out connecting to sftp://user:examplepass@192.0.2.99")
        return clients[t.ref]

    targets = [
        FmcBackupTarget(ref="fmc-ok", host="192.0.2.10", path="/backups/fmc", cred_ref="fmc-sftp"),
        FmcBackupTarget(ref="fmc-stale", host="192.0.2.11", path="/backups/fmc", cred_ref="fmc-sftp"),
        FmcBackupTarget(ref="fmc-missing", host="192.0.2.12", path="/backups/fmc", cred_ref="fmc-sftp"),
        FmcBackupTarget(ref="fmc-fail", host="192.0.2.13", path="/backups/fmc", cred_ref="fmc-sftp"),
    ]
    metrics_path = tmp_path / "metrics" / "fmc_backup.prom"
    res = run_fmc_backup_check_batch(
        targets,
        known_hosts=_make_known_hosts(tmp_path),
        store_dir=tmp_path / "store",
        max_gb=20.0,
        age_recipient=AGE_RECIPIENT,
        metrics_file=metrics_path,
        now=now,
        sftp_factory=_factory,
        age_bin=str(_make_fake_age(tmp_path)),
    )
    assert isinstance(res, RunResult)
    assert isinstance(res, FmcBackupCheckRunResult)
    assert res.exit_code() == 2  # partial: 1 failed out of 4

    by_fmc = {b.fmc: b for b in res.backups}
    assert by_fmc["fmc-ok"].status == "ok"
    assert by_fmc["fmc-stale"].status == "stale"
    assert by_fmc["fmc-stale"].age_hours == pytest.approx(30.0, abs=1e-4)
    assert by_fmc["fmc-missing"].status == "missing"
    assert by_fmc["fmc-fail"].status == "failed"
    assert "examplepass" not in (by_fmc["fmc-fail"].error or "")

    # Verify Prometheus textfile metrics written atomically
    prom_text = metrics_path.read_text(encoding="utf-8")
    assert 'gai_fmc_backup_age_hours{fmc="fmc-ok"} 2.000' in prom_text
    assert 'gai_fmc_backup_age_hours{fmc="fmc-stale"} 30.000' in prom_text
    assert 'gai_fmc_backup_status{fmc="fmc-ok",status="ok"} 1' in prom_text
    assert 'gai_fmc_backup_status{fmc="fmc-stale",status="stale"} 1' in prom_text
    assert 'gai_fmc_backup_status{fmc="fmc-missing",status="missing"} 1' in prom_text
    assert 'gai_fmc_backup_status{fmc="fmc-fail",status="failed"} 1' in prom_text

    # Partial --fmc merge preserves other FMCs in fmc_backup.prom
    metrics_textfile.write_fmc_backup_metrics(
        metrics_path,
        [{"fmc": "fmc-ok", "status": "ok", "age_hours": 1.0, "max_age_hours": 26.0}],
        merge_existing=True,
    )
    merged_text = metrics_path.read_text(encoding="utf-8")
    assert 'gai_fmc_backup_age_hours{fmc="fmc-ok"} 1.000' in merged_text
    assert 'gai_fmc_backup_status{fmc="fmc-stale",status="stale"} 1' in merged_text


# ---------------------------------------------------------------------------
# 6. CLI script (--dry-run lists only, --json, --output, --fmc) & allowlist
# ---------------------------------------------------------------------------


def test_cli_dry_run_and_worker_allowlist(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out_file = tmp_path / "out.json"
    metrics_file = tmp_path / "metrics" / "fmc_backup.prom"
    sub_env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "GAI_FMC_BACKUP_METRICS_FILE": str(metrics_file),
    }
    # Clear any ambient GAI_FMC_BACKUP_*_HOST vars from outer env
    for key in list(sub_env):
        if key.startswith("GAI_FMC_BACKUP_") and key.endswith("_HOST"):
            sub_env.pop(key)

    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "fmc-system-backup-check.py"),
            "--dry-run",
            "--json",
            "--output",
            str(out_file),
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    assert doc["collector"] == "fmc-system-backup-check"
    assert doc["results"][0]["status"] == "skipped"
    assert not out_file.exists()
    assert not metrics_file.exists()

    # Unknown --fmc fails cleanly with exit code 1 and writes --output
    proc_err = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "fmc-system-backup-check.py"),
            "--fmc",
            "fmc-unknown",
            "--json",
            "--output",
            str(out_file),
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_err.returncode == 1, proc_err.stderr
    err_doc = json.loads(proc_err.stdout)
    assert err_doc["results"][0]["status"] == "failed"
    assert err_doc["backups"][0]["status"] == "failed"
    assert out_file.is_file()

    # Worker allowlist registration
    assert "fmc-system-backup-check.py" in ALLOWED_SCRIPTS
    spec = ALLOWED_SCRIPTS["fmc-system-backup-check.py"]
    assert spec.retry_safe is True
    assert spec.path_flags == frozenset({"--output", "--metrics-file", "--known-hosts", "--store"})

    monkeypatch.setenv("GAI_WORKER_ALLOWED_ROOTS", str(tmp_path))
    validate_script_call(
        "fmc-system-backup-check.py",
        ["--fmc", "fmc-dc1", "--output", str(tmp_path / "check.json"), "--dry-run"],
    )
    with pytest.raises(ScriptValidationError):
        validate_script_call(
            "fmc-system-backup-check.py",
            ["--fmc", "fmc-dc1", "--output", "/etc/passwd"],
        )
    with pytest.raises(ScriptValidationError):
        validate_script_call(
            "fmc-system-backup-check.py",
            ["--known-hosts", "/etc/shadow"],
        )


def test_dry_run_lists_only_without_opening_tar_or_writing_metrics(tmp_path: pathlib.Path) -> None:
    now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC)
    mtime = (now - datetime.timedelta(hours=1)).timestamp()
    sftp = FakeSftpClient(
        {"FMC-daily.tar": (FakeSftpAttr("FMC-daily.tar", 1024, mtime), b"x" * 1024)}
    )
    store_dir = tmp_path / "store"
    metrics_file = tmp_path / "metrics" / "fmc_backup.prom"
    target = FmcBackupTarget(
        ref="fmc-dc1",
        host="sftp.example.com",
        path="/backups/fmc",
        cred_ref="fmc-sftp",
    )
    res = run_fmc_backup_check_batch(
        [target],
        known_hosts=_make_known_hosts(tmp_path),
        store_dir=store_dir,
        max_gb=20.0,
        age_recipient=AGE_RECIPIENT,
        dry_run=True,
        metrics_file=metrics_file,
        now=now,
        sftp_factory=lambda _t, _c, _kh: sftp,
        age_bin=str(_make_fake_age(tmp_path)),
    )
    assert res.exit_code() == 0
    assert len(res.backups) == 1
    assert res.backups[0].status == "ok"
    assert res.backups[0].name == "FMC-daily.tar"
    assert res.backups[0].copied is False
    assert sftp.listdir_calls == ["/backups/fmc"]
    assert sftp.open_calls == []
    assert not store_dir.exists()
    assert not metrics_file.exists()


def test_streaming_cap_aborts_if_stream_exceeds_max_gb_and_metrics_stdlib(
    tmp_path: pathlib.Path,
) -> None:
    now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC)
    mtime = (now - datetime.timedelta(hours=1)).timestamp()
    # Remote reports small st_size=100, but actually streams 2 MiB against 0.001 GiB cap (~1 MiB)
    payload = b"z" * (2 * 1024 * 1024)
    sftp = FakeSftpClient(
        {"FMC-lying.tar": (FakeSftpAttr("FMC-lying.tar", 100, mtime), payload)}
    )
    store_dir = tmp_path / "store"
    target = FmcBackupTarget(
        ref="fmc-dc1",
        host="sftp.example.com",
        path="/backups/fmc",
        cred_ref="fmc-sftp",
    )
    res = check_one_fmc_backup(
        target,
        known_hosts=_make_known_hosts(tmp_path),
        store_dir=store_dir,
        max_gb=0.001,
        age_recipient=AGE_RECIPIENT,
        now=now,
        sftp_factory=lambda _t, _c, _kh: sftp,
        age_bin=str(_make_fake_age(tmp_path)),
    )
    assert res.status == "failed"
    assert "GAI_FMC_BACKUP_MAX_GB" in (res.error or "")
    assert not (store_dir / "fmc-dc1" / "FMC-lying.tar.age").exists()

    # gai.metrics_textfile stays stdlib-only for host system Python
    system_py = "/usr/bin/python3" if pathlib.Path("/usr/bin/python3").exists() else sys.executable
    prom_path = tmp_path / "stdlib.prom"
    proc = subprocess.run(
        [
            system_py,
            "-c",
            (
                "import sys; from gai.metrics_textfile import write_fmc_backup_metrics; "
                f"write_fmc_backup_metrics({str(prom_path)!r}, "
                "[{'fmc': 'fmc-dc1', 'status': 'ok', 'age_hours': 2.5, 'max_age_hours': 26.0}])"
            ),
        ],
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert 'gai_fmc_backup_age_hours{fmc="fmc-dc1"} 2.500' in prom_path.read_text(encoding="utf-8")
