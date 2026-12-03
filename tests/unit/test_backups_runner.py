"""Unit and 300-device replay acceptance tests for WP-20 T9 fan-out backup & show runner."""
from __future__ import annotations

import json
import pathlib
import shutil
import threading
import time
from collections import defaultdict
from typing import Any

import pytest

from gai.backups.models import BackupTarget, CommandSetSpec
from gai.backups.runner import (
    MemoryBackupJobStore,
    parse_select_expr,
    run_fanout_job,
)
from gai.drivers.base import ChannelTransport, DriverBusyError
from gai.drivers.readonly import ReadOnlyViolation
from gai.drivers.ssh import NetmikoTransport
from gai.secrets import Credential

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"


def _copy_fixture_tree(src: pathlib.Path, dst: pathlib.Path) -> pathlib.Path:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst


class _TrackingFakeTransport(ChannelTransport):
    """Fake transport tracking open/closed sessions for host-key and cancellation checks."""

    def __init__(self, *, banner: str = "", prompt: str = "sw-01#", outputs: dict[str, str] | None = None) -> None:
        self._banner = banner
        self._prompt = prompt
        self._outputs = outputs or {}
        self.connect_calls = 0
        self.close_calls = 0
        self.open_sessions = 0
        self.commands_sent: list[str] = []

    @property
    def banner(self) -> str:
        return self._banner

    @property
    def prompt(self) -> str:
        return self._prompt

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
        self.connect_calls += 1
        self.open_sessions += 1

    def send_paging(self, command: str, *, read_timeout: float) -> str:
        return ""

    def send_command(self, command: str, *, read_timeout: float) -> str:
        self.commands_sent.append(command)
        return self._outputs.get(command, "")

    def close(self) -> None:
        if self.open_sessions > 0:
            self.open_sessions -= 1
        self.close_calls += 1


def test_parse_select_expr_handles_site_platform_role_and_slugs() -> None:
    sel = parse_select_expr(["site=DC1,platform=cisco-nxos", "role=switch"])
    assert sel["site"] == "DC1"
    assert sel["platform"] == "nxos"
    assert sel["role"] == "switch"

    with pytest.raises(ValueError):
        parse_select_expr(["invalid_without_equals"])
    with pytest.raises(ValueError):
        parse_select_expr(["unknown_key=foo"])


def test_300_device_replay_fanout_parallel_20_and_per_site_4_statuses(
    tmp_path: pathlib.Path,
) -> None:
    """AC: 300-device replay with --parallel 20 and <=4/site completes with exact fixture statuses."""
    configs_root = tmp_path / "configs"
    replay_root = tmp_path / "replay"
    replay_root.mkdir()

    # Build lightweight template dirs per fixture archetype (symlinks or copies).
    ios_src = FIXTURES / "ios" / "cat9300-access"
    nxos_src = FIXTURES / "nxos" / "n9k-leaf-01"
    asa_src = FIXTURES / "asa" / "asa-edge-01"
    ftd_src = FIXTURES / "ftd" / "ftd-ha-pri"
    onyx_src = FIXTURES / "onyx" / "sn2700-leaf-01"
    cumulus_src = FIXTURES / "onyx" / "cumulus-unsupported"

    # Platform mismatch fixture: inventory says iosxe, show version is NX-OS.
    mismatch_dir = _copy_fixture_tree(nxos_src, replay_root / "dev-mismatch")

    targets: list[BackupTarget] = []
    pre_unchanged_names: set[str] = set()
    fail_names: set[str] = set()
    busy_name = "dev-busy-001"
    cumulus_name = "dev-cumulus-001"
    mismatch_name = "dev-mismatch-001"

    archetypes = [
        ("iosxe", ios_src),
        ("nxos", nxos_src),
        ("asa", asa_src),
        ("ftd", ftd_src),
        ("onyx", onyx_src),
    ]

    for idx in range(1, 301):
        site = f"site-{(idx - 1) % 10 + 1:02d}"
        if idx == 1:
            # Busy device (simulates held lock).
            targets.append(
                BackupTarget(
                    target_type="device",
                    target_id=idx,
                    name=busy_name,
                    platform="iosxe",
                    role="switch",
                    site=site,
                    mgmt_host=f"192.0.2.{idx % 200 + 1}",
                    replay_dir=ios_src,
                )
            )
            continue
        if idx == 2:
            # Unsupported Cumulus device.
            targets.append(
                BackupTarget(
                    target_type="device",
                    target_id=idx,
                    name=cumulus_name,
                    platform="cumulus",
                    role="switch",
                    site=site,
                    mgmt_host=f"192.0.2.{idx % 200 + 1}",
                    replay_dir=cumulus_src,
                )
            )
            continue
        if idx == 3:
            # Platform mismatch device.
            targets.append(
                BackupTarget(
                    target_type="device",
                    target_id=idx,
                    name=mismatch_name,
                    platform="iosxe",
                    role="switch",
                    site=site,
                    mgmt_host=f"192.0.2.{idx % 200 + 1}",
                    replay_dir=mismatch_dir,
                )
            )
            continue
        if idx in (4, 5, 6):
            # Failing devices (non-existent replay dir).
            dname = f"dev-fail-{idx:03d}"
            fail_names.add(dname)
            targets.append(
                BackupTarget(
                    target_type="device",
                    target_id=idx,
                    name=dname,
                    platform="iosxe",
                    role="switch",
                    site=site,
                    mgmt_host=f"192.0.2.{idx % 200 + 1}",
                    replay_dir=replay_root / "does-not-exist",
                )
            )
            continue

        plat, src_dir = archetypes[idx % len(archetypes)]
        dname = f"dev-{plat}-{idx:03d}"
        if 7 <= idx <= 26:
            pre_unchanged_names.add(dname)
        targets.append(
            BackupTarget(
                target_type="device",
                target_id=idx,
                name=dname,
                platform=plat,
                role="switch" if plat in ("iosxe", "nxos", "onyx") else "perimeter",
                site=site,
                mgmt_host=f"192.0.2.{idx % 200 + 1}",
                replay_dir=src_dir,
            )
        )

    assert len(targets) == 300
    store = MemoryBackupJobStore(targets=targets, configs_root=configs_root)

    # Pre-seed unchanged devices by backing them up once beforehand.
    unchanged_targets = [t for t in targets if t.name in pre_unchanged_names]
    seed_res = run_fanout_job(
        store=store,
        targets=unchanged_targets,
        kind="config",
        backup_kind="running",
        trigger="cli",
        actor="tester",
        parallel=20,
        per_site_limit=4,
        configs_root=configs_root,
    )
    assert seed_res.exit_code == 0

    # Track concurrency globally and per site.
    concurrency_lock = threading.Lock()
    active_global = 0
    max_global = 0
    active_by_site: dict[str, int] = defaultdict(int)
    max_by_site: dict[str, int] = defaultdict(int)

    def _lock_provider(target: BackupTarget) -> Any:
        nonlocal active_global, max_global
        if target.name == busy_name:
            raise DriverBusyError(target.name, holder="alice (run 99)")
        with concurrency_lock:
            active_global += 1
            max_global = max(max_global, active_global)
            sk = target.site or "__none__"
            active_by_site[sk] += 1
            max_by_site[sk] = max(max_by_site[sk], active_by_site[sk])
        time.sleep(0.002)

        class _NullLock:
            def __enter__(self) -> None:
                return None

            def __exit__(self, *args: object) -> None:
                nonlocal active_global
                with concurrency_lock:
                    active_global -= 1
                    active_by_site[sk] -= 1

        return _NullLock()

    lines: list[str] = []
    res = run_fanout_job(
        store=store,
        targets=targets,
        kind="config",
        backup_kind="running",
        trigger="cli",
        actor="tester",
        parallel=20,
        per_site_limit=4,
        configs_root=configs_root,
        lock_provider=_lock_provider,
        on_line=lines.append,
    )

    assert len(res.devices) == 300
    assert len(lines) == 300
    assert res.exit_code == 2  # partial: stored/unchanged + failed
    assert max_global <= 20
    assert max(max_by_site.values()) <= 4

    by_name = {d.device_name: d for d in res.devices}
    assert by_name[busy_name].status == "skipped_busy"
    assert by_name[cumulus_name].status == "unsupported"
    assert by_name[mismatch_name].status == "failed"
    assert by_name[mismatch_name].error_class == "platform_mismatch"
    for fn in fail_names:
        assert by_name[fn].status == "failed"
    for un in pre_unchanged_names:
        assert by_name[un].status == "unchanged"

    stored_count = sum(1 for d in res.devices if d.status == "stored")
    assert stored_count == 300 - 1 - 1 - 1 - len(fail_names) - len(pre_unchanged_names)
    assert store.jobs[res.job_id]["status"] == "partial"
    assert len(store.job_devices[res.job_id]) == 300


def test_show_commands_fanout_stores_outputs_and_blocks_unsafe_commands(tmp_path: pathlib.Path) -> None:
    """device-show-commands-run stores gzipped outputs, tracks changed/unchanged, and blocks writes."""
    configs_root = tmp_path / "configs"
    ios_replay = _copy_fixture_tree(FIXTURES / "ios" / "cat9300-access", tmp_path / "ios-show")
    (ios_replay / "show_ip_interface_brief.txt").write_text(
        "Interface IP-Address OK? Method Status Protocol\nVlan10 192.0.2.1 YES manual up up\n",
        encoding="utf-8",
    )

    targets = [
        BackupTarget(
            target_type="device",
            target_id=1,
            name="sw-acc-01",
            platform="iosxe",
            role="switch",
            site="DC1",
            mgmt_host="192.0.2.10",
            replay_dir=ios_replay,
        )
    ]
    bad_set = CommandSetSpec(
        id=99,
        name="bad",
        platform="iosxe",
        version=1,
        commands=["configure terminal"],
    )
    good_set = CommandSetSpec(
        id=1,
        name="baseline",
        platform="iosxe",
        version=1,
        commands=["show version", "show ip interface brief"],
    )
    store = MemoryBackupJobStore(
        targets=targets,
        command_sets={("baseline", "iosxe"): good_set, ("bad", "iosxe"): bad_set},
        configs_root=configs_root,
    )

    # First run -> stored.
    res1 = run_fanout_job(
        store=store,
        targets=targets,
        kind="show",
        command_set_name="baseline",
        trigger="cli",
        actor="tester",
        parallel=4,
        per_site_limit=2,
        configs_root=configs_root,
    )
    assert res1.exit_code == 0
    assert res1.devices[0].status == "stored"
    assert len(store.show_outputs) == 2

    # Second identical run -> unchanged.
    res2 = run_fanout_job(
        store=store,
        targets=targets,
        kind="show",
        command_set_name="baseline",
        trigger="cli",
        actor="tester",
        parallel=4,
        per_site_limit=2,
        configs_root=configs_root,
    )
    assert res2.exit_code == 0
    assert res2.devices[0].status == "unchanged"

    # Dangerous command set rejected before any device login.
    res_bad = run_fanout_job(
        store=store,
        targets=targets,
        kind="show",
        command_set_name="bad",
        trigger="cli",
        actor="tester",
        parallel=4,
        per_site_limit=2,
        configs_root=configs_root,
    )
    assert res_bad.exit_code == 1
    assert res_bad.devices[0].status == "failed"
    assert res_bad.devices[0].error_class == ReadOnlyViolation.__name__


def test_live_ssh_backup_verifies_host_keys_before_netmiko_login(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Live SSH login path invokes gai.sshkeys.verify_host_key before Netmiko ConnectHandler."""
    verify_calls: list[tuple[str, int]] = []

    def _fake_verify(host: str, port: int = 22, **kwargs: Any) -> str:
        verify_calls.append((host, port))
        return "SHA256:fakefingerprint"

    class _FakeNetmikoConn:
        base_prompt = "sw-01#"
        banner = ""

        def enable(self) -> None:
            pass

        def send_command(self, cmd: str, read_timeout: float = 10.0) -> str:
            return (FIXTURES / "ios" / "cat9300-access" / "show_version.txt").read_text(encoding="utf-8")

        def disconnect(self) -> None:
            pass

    monkeypatch.setattr("gai.drivers.ssh.verify_host_key", _fake_verify)
    import netmiko

    connect_kwargs: list[dict[str, Any]] = []

    def _fake_connect(**kwargs: Any) -> _FakeNetmikoConn:
        connect_kwargs.append(kwargs)
        return _FakeNetmikoConn()

    monkeypatch.setattr(netmiko, "ConnectHandler", _fake_connect)

    transport = NetmikoTransport()
    transport.connect(
        device_type="cisco_xe",
        host="192.0.2.50",
        port=22,
        credential=Credential(username="ro", password="fake-ro-password"),
        enable=None,
        conn_timeout=5.0,
        timeout=10.0,
    )
    transport.close()
    assert verify_calls == [("192.0.2.50", 22)]
    assert connect_kwargs[0]["ssh_strict"] is True
    assert connect_kwargs[0]["system_host_keys"] is False
    assert connect_kwargs[0]["alt_host_keys"] is True


def test_cli_scripts_dry_run_and_json_output(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    """scripts/device-backups-run.py and device-show-commands-run.py work in --dry-run --json mode."""
    import importlib.util

    inv_toml = tmp_path / "devices.toml"
    inv_toml.write_text(
        f"""
[[device]]
host = "192.0.2.10"
name = "sw-acc-01"
platform = "cisco-iosxe"
site = "DC1"
cred_ref = "ios-ro"
replay = "{FIXTURES / 'ios' / 'cat9300-access'}"
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("GAI_DEVICES", str(inv_toml))
    monkeypatch.delenv("GAI_DATABASE_URL", raising=False)

    def _load_script(name: str) -> Any:
        spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / name)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    b_mod = _load_script("device-backups-run.py")
    b_parser = b_mod.make_parser()
    b_args = b_parser.parse_args(["--all", "--kind", "running", "--parallel", "5", "--dry-run", "--json"])
    b_res = b_mod.main(b_args)
    assert b_res.exit_code() == 0
    assert b_res.results[0].device == "sw-acc-01"
    assert b_res.results[0].status == "ok"

    cmd_file = tmp_path / "baseline.txt"
    cmd_file.write_text("show version\nshow inventory\n", encoding="utf-8")
    s_mod = _load_script("device-show-commands-run.py")
    s_parser = s_mod.make_parser()
    s_args = s_parser.parse_args(
        ["--select", "site=DC1", "--command-set", str(cmd_file), "--dry-run", "--json"]
    )
    s_res = s_mod.main(s_args)
    assert s_res.exit_code() == 0
    assert s_res.results[0].device == "sw-acc-01"
    assert json.loads(s_res.model_dump_json())["collector"] == "device-show-commands-run"
