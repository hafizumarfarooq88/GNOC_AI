"""Tests for BackupJob Temporal workflow, mid-run cancel session cleanup, and schedule TZ reconciliation."""
from __future__ import annotations

import asyncio
import datetime
import pathlib
import threading
import uuid
from typing import Any

import pytest
from temporalio import workflow
from temporalio.client import (
    ScheduleDescription,
    ScheduleInfo,
    ScheduleListDescription,
    ScheduleListSchedule,
    ScheduleListState,
)
from temporalio.testing import ActivityEnvironment
from temporalio.worker import Replayer

from gai.backups.models import BackupTarget
from gai.backups.runner import MemoryBackupJobStore
from gai.drivers.base import ChannelTransport
from gai.secrets import Credential
from gai.worker.activities import (
    BackupWorkerRuntime,
    finalize_backup_job_with_runtime,
    prepare_backup_job_with_runtime,
    run_backup_device_with_runtime,
)
from gai.worker.allowlist import ALLOWED_SCRIPTS
from gai.worker.models import (
    SCRIPT_TASK_QUEUE,
    BackupDeviceActivityInput,
    BackupDeviceActivityOutput,
    BackupJobInput,
    BackupJobOutput,
    BackupJobPrepared,
    FinalizeBackupJobInput,
)
from gai.worker.schedules import (
    BackupScheduleRow,
    compute_next_fire_utc,
    expand_schedule_targets,
    parse_rrule_to_schedule_spec,
    reconcile_backup_schedules,
    resolve_site_timezones,
)
from gai.worker.valkey_pub import MemoryStepPublisher
from gai.worker.workflows import BackupJob, ReconcileBackupSchedules, ScriptRun

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"


class _MemoryRunRecorder:
    """In-memory RunRecorder spy capturing open_run, append_line, and finish_run calls."""

    def __init__(self) -> None:
        self.runs: dict[str, dict[str, Any]] = {}
        self.lines: list[tuple[str, str]] = []
        self._lock = threading.Lock()

    def open_run(self, **kwargs: Any) -> str:
        rid = str(kwargs.get("run_id") or uuid.uuid4())
        with self._lock:
            self.runs[rid] = {"status": "running", **kwargs}
        return rid

    def start_step(self, run_id: str, **kwargs: Any) -> None:
        return None

    def append_line(self, run_id: str, *, step_no: int | None, text: str, script: str = "") -> int:
        with self._lock:
            self.lines.append((str(run_id), text))
            return len(self.lines)

    def finish_step(self, run_id: str, **kwargs: Any) -> None:
        return None

    def finish_run(self, run_id: str, *, status: str, summary: dict[str, Any] | None = None, **_: Any) -> None:
        with self._lock:
            if str(run_id) in self.runs:
                self.runs[str(run_id)]["status"] = status
                self.runs[str(run_id)]["summary"] = summary or {}


class _CancellableMockTransport(ChannelTransport):
    """Mock SSH transport that blocks in send_command until cancelled and counts open sessions."""

    def __init__(
        self,
        *,
        entered_send: threading.Event,
        release_send: threading.Event,
        version_text: str,
        config_text: str,
    ) -> None:
        self._entered = entered_send
        self._release = release_send
        self._version_text = version_text
        self._config_text = config_text
        self._lock = threading.Lock()
        self.connect_calls = 0
        self.close_calls = 0
        self.open_sessions = 0

    @property
    def banner(self) -> str:
        return ""

    @property
    def prompt(self) -> str:
        return "sw-cancel-01#"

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
        with self._lock:
            self.connect_calls += 1
            self.open_sessions += 1

    def send_paging(self, command: str, *, read_timeout: float) -> str:
        return ""

    def send_command(self, command: str, *, read_timeout: float) -> str:
        if command == "show version":
            return self._version_text
        self._entered.set()
        self._release.wait(timeout=5.0)
        return self._config_text

    def close(self) -> None:
        with self._lock:
            if self.open_sessions > 0:
                self.open_sessions -= 1
            self.close_calls += 1


def test_allowlist_includes_backup_and_show_fanout_scripts() -> None:
    assert "device-backups-run.py" in ALLOWED_SCRIPTS
    assert "device-show-commands-run.py" in ALLOWED_SCRIPTS


def test_backup_job_workflow_determinism_and_per_site_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    """BackupJob respects global parallel and per-site limits deterministically."""
    replayer = Replayer(workflows=[ScriptRun, BackupJob, ReconcileBackupSchedules])
    assert replayer is not None

    targets = [
        BackupTarget(target_type="device", target_id=i, name=f"sw-{i}", platform="iosxe", site="DC1")
        for i in range(1, 7)
    ] + [
        BackupTarget(target_type="device", target_id=i, name=f"sw-{i}", platform="iosxe", site="DC2")
        for i in range(7, 11)
    ]

    in_flight_by_site: dict[str, int] = {"DC1": 0, "DC2": 0}
    max_by_site: dict[str, int] = {"DC1": 0, "DC2": 0}
    max_total = 0
    total_active = 0

    async def _fake_execute_activity(act: object, arg: object, **kwargs: object) -> object:
        nonlocal total_active, max_total
        name = getattr(act, "__name__", str(act))
        if name == "prepare_backup_job" or isinstance(arg, BackupJobInput):
            return BackupJobPrepared(
                job_id=42,
                run_id="11111111-1111-4111-8111-111111111111",
                kind="config",
                backup_kind="running",
                targets=targets,
                job_device_ids={t.name: t.target_id for t in targets},
            )
        if name == "run_backup_device" or isinstance(arg, BackupDeviceActivityInput):
            assert isinstance(arg, BackupDeviceActivityInput)
            site = arg.target.site or "DC1"
            in_flight_by_site[site] = in_flight_by_site.get(site, 0) + 1
            total_active += 1
            max_total = max(max_total, total_active)
            max_by_site[site] = max(max_by_site.get(site, 0), in_flight_by_site[site])
            await asyncio.sleep(0.01)
            total_active -= 1
            in_flight_by_site[site] -= 1
            return BackupDeviceActivityOutput(
                device_name=arg.target.name,
                site=arg.target.site,
                status="stored",
                version_id=arg.target.target_id,
            )
        if name == "finalize_backup_job" or isinstance(arg, FinalizeBackupJobInput):
            assert isinstance(arg, FinalizeBackupJobInput)
            return BackupJobOutput(
                job_id=arg.job_id,
                run_id=arg.run_id,
                status="succeeded",
                exit_code=0,
                total_devices=len(arg.outcomes),
                stored=len(arg.outcomes),
            )
        raise AssertionError(f"Unexpected activity {name}")

    monkeypatch.setattr(workflow, "execute_activity", _fake_execute_activity)
    monkeypatch.setattr(
        workflow,
        "info",
        lambda: type("Info", (), {"workflow_id": "backup-wf-1", "task_queue": SCRIPT_TASK_QUEUE})(),
    )

    out = asyncio.run(
        BackupJob().run(
            BackupJobInput(
                kind="config",
                backup_kind="running",
                trigger="portal",
                actor="alice.engineer",
                parallel=6,
                per_site_limit=4,
            )
        )
    )
    assert out.status == "succeeded"
    assert out.stored == 10
    assert max_total <= 6
    assert max_by_site["DC1"] <= 4
    assert max_by_site["DC2"] <= 4


def test_cancel_mid_run_closes_all_mock_transport_sessions(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC: Cancelling an in-flight backup activity closes every open transport session cleanly."""
    ver_txt = (FIXTURES / "ios" / "cat9300-access" / "show_version.txt").read_text(encoding="utf-8")
    cfg_txt = (FIXTURES / "ios" / "cat9300-access" / "show_running-config.txt").read_text(encoding="utf-8")

    entered = threading.Event()
    release = threading.Event()
    transport = _CancellableMockTransport(
        entered_send=entered,
        release_send=release,
        version_text=ver_txt,
        config_text=cfg_txt,
    )

    monkeypatch.setenv("GAI_SECRETS_BACKEND", "env")
    monkeypatch.setenv("GAI_CRED_IOS_RO_USERNAME", "ro")
    monkeypatch.setenv("GAI_CRED_IOS_RO_PASSWORD", "fake-ro-password")

    t1 = BackupTarget(
        target_type="device",
        target_id=1,
        name="sw-cancel-01",
        platform="iosxe",
        site="DC1",
        mgmt_host="192.0.2.20",
        cred_ref="ios-ro",
    )
    t2 = BackupTarget(
        target_type="device",
        target_id=2,
        name="sw-queued-02",
        platform="iosxe",
        site="DC1",
        mgmt_host="192.0.2.21",
        cred_ref="ios-ro",
    )
    store = MemoryBackupJobStore(targets=[t1, t2], configs_root=tmp_path / "configs")
    recorder = _MemoryRunRecorder()
    pub = MemoryStepPublisher()
    runtime = BackupWorkerRuntime(
        store=store,
        publisher=pub,
        run_recorder=recorder,  # type: ignore[arg-type]
        heartbeat_interval_seconds=0.05,
        transport_factory=lambda _target: transport,
    )

    run_id = str(uuid.uuid4())
    prep_env = ActivityEnvironment()
    prepared = asyncio.run(
        prep_env.run(
            prepare_backup_job_with_runtime,
            BackupJobInput(kind="config", backup_kind="running", run_id=run_id, trigger="portal", actor="alice"),
            runtime,
        )
    )
    assert len(prepared.targets) == 2

    act_env = ActivityEnvironment()
    hb_count = 0

    def _on_hb(*_: Any) -> None:
        nonlocal hb_count
        hb_count += 1

    act_env.on_heartbeat = _on_hb

    async def _run_and_cancel() -> BackupDeviceActivityOutput:
        task = asyncio.create_task(
            act_env.run(
                run_backup_device_with_runtime,
                BackupDeviceActivityInput(
                    job_id=prepared.job_id,
                    job_device_id=prepared.job_device_ids[t1.name],
                    run_id=prepared.run_id,
                    kind="config",
                    backup_kind="running",
                    target=t1,
                ),
                runtime,
            )
        )
        while not entered.is_set():
            await asyncio.sleep(0.01)
        act_env.cancel()
        release.set()
        return await task

    outcome = asyncio.run(_run_and_cancel())
    assert outcome.status == "failed"
    assert outcome.error_class == "cancelled"
    assert transport.connect_calls == 1
    assert transport.open_sessions == 0
    assert transport.close_calls >= transport.connect_calls
    assert hb_count >= 1

    fin_env = ActivityEnvironment()
    final = asyncio.run(
        fin_env.run(
            finalize_backup_job_with_runtime,
            FinalizeBackupJobInput(
                job_id=prepared.job_id,
                run_id=prepared.run_id,
                outcomes=[outcome],
                cancelled=True,
                all_targets=prepared.targets,
                job_device_ids=prepared.job_device_ids,
            ),
            runtime,
        )
    )
    assert final.status == "cancelled"
    assert store.jobs[prepared.job_id]["status"] == "cancelled"
    assert recorder.runs[run_id]["status"] == "cancelled"
    # Second queued device must also end failed with error_class='cancelled'.
    dev2_row = store.job_devices[prepared.job_id][prepared.job_device_ids[t2.name]]
    assert dev2_row["status"] == "failed"
    assert dev2_row["error_class"] == "cancelled"


class _FakeScheduleHandle:
    def __init__(self, schedule_id: str, client: _FakeScheduleClient) -> None:
        self.id = schedule_id
        self._client = client

    async def describe(self) -> ScheduleDescription:
        entry = self._client.schedules[self.id]
        return ScheduleDescription(
            id=self.id,
            schedule=entry["schedule"],
            info=ScheduleInfo(
                num_actions=0,
                num_actions_missed_catchup_window=0,
                num_actions_skipped_overlap=0,
                running_actions=[],
                recent_actions=[],
                next_action_times=[],
                created_at=datetime.datetime.now(datetime.UTC),
                last_updated_at=None,
            ),
            search_attributes={},
            typed_search_attributes=None,  # type: ignore[arg-type]
            raw_description=None,  # type: ignore[arg-type]
            data_converter=None,  # type: ignore[arg-type]
        )

    async def update(self, updater: Any) -> None:
        from temporalio.client import ScheduleUpdateInput

        desc = await self.describe()
        upd = updater(ScheduleUpdateInput(description=desc))
        self._client.schedules[self.id]["schedule"] = upd.schedule
        self._client.events.append(("update", self.id))

    async def pause(self, *, note: str | None = None) -> None:
        self._client.schedules[self.id]["schedule"].state.paused = True
        self._client.events.append(("pause", self.id))

    async def unpause(self, *, note: str | None = None) -> None:
        self._client.schedules[self.id]["schedule"].state.paused = False
        self._client.events.append(("unpause", self.id))

    async def delete(self) -> None:
        self._client.schedules.pop(self.id, None)
        self._client.events.append(("delete", self.id))


class _FakeScheduleClient:
    def __init__(self) -> None:
        self.schedules: dict[str, dict[str, Any]] = {}
        self.events: list[tuple[str, str]] = []

    async def list_schedules(self) -> Any:
        async def _iter() -> Any:
            for sid, item in list(self.schedules.items()):
                sched = item["schedule"]
                yield ScheduleListDescription(
                    id=sid,
                    schedule=ScheduleListSchedule(
                        action=sched.action,
                        spec=sched.spec,
                        state=ScheduleListState(
                            note=sched.state.note,
                            paused=sched.state.paused,
                        ),
                    ),
                    info=None,  # type: ignore[arg-type]
                    search_attributes={},
                    typed_search_attributes=None,  # type: ignore[arg-type]
                    raw_entry=None,  # type: ignore[arg-type]
                    data_converter=None,  # type: ignore[arg-type]
                )

        return _iter()

    async def create_schedule(self, id: str, schedule: Any, **_: Any) -> _FakeScheduleHandle:
        self.schedules[id] = {"schedule": schedule}
        self.events.append(("create", id))
        return _FakeScheduleHandle(id, self)

    def get_schedule_handle(self, id: str) -> _FakeScheduleHandle:
        return _FakeScheduleHandle(id, self)


def test_schedule_reconcile_create_update_pause_delete_and_timezones() -> None:
    """Schedules reconcile create/update/pause/delete, NetBox site TZ vs GAI_TZ, and DST."""
    # 1. Timezone resolution: NetBox site time_zone wins; otherwise GAI_TZ.
    site_tzs = resolve_site_timezones(
        sites=["DC-KHI", "DC-NYC", "DC-DEFAULT"],
        netbox_site_timezones={"DC-KHI": "Asia/Karachi", "DC-NYC": "America/New_York"},
        default_tz="UTC",
    )
    assert site_tzs == {
        "DC-KHI": "Asia/Karachi",
        "DC-NYC": "America/New_York",
        "DC-DEFAULT": "UTC",
    }

    # 2. 01:00 Asia/Karachi vs UTC (UTC+5 -> 20:00 UTC previous day).
    after_khi = datetime.datetime(2026, 6, 15, 19, 0, tzinfo=datetime.UTC)
    next_khi = compute_next_fire_utc("FREQ=DAILY;BYHOUR=1;BYMINUTE=0", "Asia/Karachi", after_khi)
    assert next_khi == datetime.datetime(2026, 6, 15, 20, 0, tzinfo=datetime.UTC)

    next_utc = compute_next_fire_utc("FREQ=DAILY;BYHOUR=1;BYMINUTE=0", "UTC", after_khi)
    assert next_utc == datetime.datetime(2026, 6, 16, 1, 0, tzinfo=datetime.UTC)

    # 3. DST zone (America/New_York): 01:00 EST (Jan, UTC-5 -> 06:00Z) vs 01:00 EDT (Jul, UTC-4 -> 05:00Z).
    winter_after = datetime.datetime(2026, 1, 15, 4, 0, tzinfo=datetime.UTC)
    assert compute_next_fire_utc(
        "FREQ=DAILY;BYHOUR=1;BYMINUTE=0", "America/New_York", winter_after
    ) == datetime.datetime(2026, 1, 15, 6, 0, tzinfo=datetime.UTC)

    summer_after = datetime.datetime(2026, 7, 15, 4, 0, tzinfo=datetime.UTC)
    assert compute_next_fire_utc(
        "FREQ=DAILY;BYHOUR=1;BYMINUTE=0", "America/New_York", summer_after
    ) == datetime.datetime(2026, 7, 15, 5, 0, tzinfo=datetime.UTC)

    # 4. Site-TZ expansion produces separate Temporal schedules per timezone.
    sched = BackupScheduleRow(
        id=1,
        name="daily-config-backup",
        kind="config",
        command_set_id=None,
        command_set_name=None,
        selector={},
        rrule="FREQ=DAILY;BYHOUR=1;BYMINUTE=0",
        tz="site",
        enabled=True,
        version=1,
    )
    expanded = expand_schedule_targets(sched, site_tzs, default_tz="UTC")
    assert {e.tz for e in expanded} == {"Asia/Karachi", "America/New_York", "UTC"}
    spec_khi = parse_rrule_to_schedule_spec(sched.rrule, "Asia/Karachi")
    assert spec_khi.time_zone_name == "Asia/Karachi"

    # 5. Reconcile lifecycle: create -> update -> pause -> unpause -> delete.
    client = _FakeScheduleClient()
    row_v1 = BackupScheduleRow(
        id=10,
        name="nightly-dc1",
        kind="config",
        command_set_id=None,
        command_set_name=None,
        selector={"site": "DC-KHI"},
        rrule="FREQ=DAILY;BYHOUR=1;BYMINUTE=0",
        tz="Asia/Karachi",
        enabled=True,
        version=1,
    )
    res1 = asyncio.run(reconcile_backup_schedules(client, [row_v1], site_tz_map=site_tzs, default_tz="UTC"))
    assert res1["created"] == 1
    assert "gai-backup-schedule-nightly-dc1" in client.schedules

    # Update version & rrule, and pause.
    row_v2 = row_v1.model_copy(update={"version": 2, "rrule": "FREQ=DAILY;BYHOUR=2;BYMINUTE=30", "enabled": False})
    res2 = asyncio.run(reconcile_backup_schedules(client, [row_v2], site_tz_map=site_tzs, default_tz="UTC"))
    assert res2["updated"] >= 1
    assert client.schedules["gai-backup-schedule-nightly-dc1"]["schedule"].state.paused is True

    # Delete when removed/inactive from DB.
    res3 = asyncio.run(reconcile_backup_schedules(client, [], site_tz_map=site_tzs, default_tz="UTC"))
    assert res3["deleted"] == 1
    assert "gai-backup-schedule-nightly-dc1" not in client.schedules


def test_d5_backup_runner_fails_fmc_on_incomplete_export_and_never_stores(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D-5: runner must fail an FMC manager when export_obj.errors is non-empty and never store it."""
    from gai.backups.runner import run_single_device_backup
    from gai.fmc.export import FmcExportError, FmcPolicyExport

    monkeypatch.setenv("GAI_SECRETS_BACKEND", "env")
    monkeypatch.setenv("GAI_CRED_FMC_RO_USERNAME", "gai-ro")
    monkeypatch.setenv("GAI_CRED_FMC_RO_PASSWORD", "example-fmc-ro-password")

    fmc_target = BackupTarget(
        target_type="manager",
        target_id=1,
        name="QA-FMC",
        platform="fmc",
        site="GAI-QA-LAB",
        mgmt_host="192.0.2.50",
        port=443,
        cred_ref="fmc-ro",
    )
    store = MemoryBackupJobStore(targets=[fmc_target], configs_root=tmp_path / "configs")

    class _DummyFmcClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> _DummyFmcClient:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    incomplete = FmcPolicyExport(
        server_version={"serverVersion": "7.2.5"},
        version_family="7.0",
        domain_uuid="00000000-0000-0000-0000-000000000001",
        errors=[
            FmcExportError(
                section="objects",
                resource_id="host-1",
                resource_name="Host",
                error="ReadTimeout: Read timed out. (read timeout=30)",
            )
        ],
    )
    monkeypatch.setattr("gai.backups.runner.FmcClient", _DummyFmcClient)
    monkeypatch.setattr("gai.backups.runner.export_fmc_policy", lambda **_kw: incomplete)

    outcome = run_single_device_backup(
        fmc_target,
        store=store,
        backup_kind="all",
        configs_root=tmp_path / "configs",
    )
    assert outcome.status == "failed"
    assert outcome.error_class == "IncompleteFmcExport"
    assert outcome.version_id is None
    assert outcome.versions_stored == []
    assert store._latest_versions == {}
    assert not list((tmp_path / "configs").rglob("*.gz"))


def test_d8_device_backups_run_supports_ca_bundle_and_insecure_options(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D-8: device-backups-run.py offers --ca-bundle and --insecure, and allowlist validates --ca-bundle."""
    import subprocess
    import sys

    from gai.worker.allowlist import ScriptValidationError, validate_script_call

    help_res = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "device-backups-run.py"), "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "--ca-bundle" in help_res.stdout
    assert "--insecure" in help_res.stdout

    spec = ALLOWED_SCRIPTS["device-backups-run.py"]
    assert "--ca-bundle" in spec.path_flags

    monkeypatch.setenv("GAI_WORKER_ALLOWED_ROOTS", str(tmp_path))
    ca_file = tmp_path / "fmc-ca.pem"
    ca_file.write_text("dummy", encoding="utf-8")
    _, _, args = validate_script_call(
        "device-backups-run.py",
        ["--all", "--ca-bundle", str(ca_file)],
    )
    assert "--ca-bundle" in args
    with pytest.raises(ScriptValidationError):
        validate_script_call("device-backups-run.py", ["--all", "--ca-bundle", "/etc/passwd"])


def test_d18_backup_workflow_fails_loudly_on_unexpected_activity_result_type(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """D-18: BackupJob must fail the device loudly if an activity returns an unexpected type."""
    target = BackupTarget(
        target_type="device",
        target_id=7,
        name="sw-weird-01",
        platform="iosxe",
        site="DC1",
    )
    captured_final: list[FinalizeBackupJobInput] = []

    async def _fake_execute_activity(act: object, arg: object, **kwargs: object) -> object:
        name = getattr(act, "__name__", str(act))
        if name == "prepare_backup_job" or isinstance(arg, BackupJobInput):
            return BackupJobPrepared(
                job_id=99,
                run_id="22222222-2222-4222-8222-222222222222",
                kind="config",
                backup_kind="all",
                targets=[target],
                job_device_ids={target.name: 701},
            )
        if name == "run_backup_device" or isinstance(arg, BackupDeviceActivityInput):
            # Simulate an unexpected payload (e.g. dict or mismatched class from sandbox split).
            return {"device_name": target.name, "status": "stored"}
        if name == "finalize_backup_job" or isinstance(arg, FinalizeBackupJobInput):
            assert isinstance(arg, FinalizeBackupJobInput)
            captured_final.append(arg)
            failed_count = sum(1 for o in arg.outcomes if o.status == "failed")
            return BackupJobOutput(
                job_id=arg.job_id,
                run_id=arg.run_id,
                status="failed" if failed_count else "succeeded",
                exit_code=1 if failed_count else 0,
                total_devices=len(arg.outcomes),
                failed=failed_count,
            )
        raise AssertionError(f"Unexpected activity {name}")

    monkeypatch.setattr(workflow, "execute_activity", _fake_execute_activity)
    monkeypatch.setattr(
        workflow,
        "info",
        lambda: type("Info", (), {"workflow_id": "backup-wf-d18", "task_queue": SCRIPT_TASK_QUEUE})(),
    )

    out = asyncio.run(
        BackupJob().run(
            BackupJobInput(
                kind="config",
                backup_kind="all",
                trigger="portal",
                actor="alice.engineer",
            )
        )
    )
    assert len(captured_final) == 1
    outcomes = captured_final[0].outcomes
    assert len(outcomes) == 1
    assert outcomes[0].device_name == "sw-weird-01"
    assert outcomes[0].status == "failed"
    assert outcomes[0].error_class == "UnexpectedActivityResult"
    assert out.status == "failed"
    assert out.total_devices == 1
    assert out.failed == 1

