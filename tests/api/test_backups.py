"""API and RBAC tests for WP-20 T9 backups, schedules, command sets, versions, diff, and downloads."""
from __future__ import annotations

import datetime
import io
import json
import pathlib
import uuid
import zipfile
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings
from gai.api.rbac import ROLE_PERMISSIONS, Permission, Role
from gai.api.read_store import (
    BackupJobDetailData,
    BackupJobDeviceItem,
    BackupJobListPage,
    BackupJobSummary,
    BackupScheduleItem,
    BackupScheduleListPage,
    ConfigDiffData,
    ConfigVersionItem,
    ConfigVersionListPage,
    DeviceSummary,
    ReadStoreProtocol,
    ShowCommandSetItem,
    ShowCommandSetListPage,
    ShowOutputDownloadItem,
    SnapshotDiffData,
    SnapshotItem,
    VersionDownloadRecord,
)
from gai.api.routes.actions import ActionRunnerProtocol
from gai.api.routes.backups import BackupRunnerProtocol
from gai.api.routes.devices import NetBoxDeviceReaderProtocol
from gai.api.sse import RunEventPubSubProtocol, SseConnectionTracker
from gai.configstore.diff import diff_configs
from gai.configstore.store import config_storage_paths, read_gzip_text, resolve_stored_path, write_gzip_atomic
from gai.drivers.common import sha256_hex

from .helpers import ConfigurableReadinessChecker, KeyPair, MockJwksServer, RecordingAuditWriter

ALL_ROLES_AND_NONE: list[tuple[str, tuple[str, ...]]] = [
    (role.value, (role.value,)) for role in Role
] + [("ungrouped", ())]


class _NoopPubSub(RunEventPubSubProtocol):
    def subscribe(self, channel: str) -> Any:
        class _Sub:
            def get_message(self, timeout: float = 0.05) -> None:
                return None

            def close(self) -> None:
                return None

        return _Sub()


class _NbReader(NetBoxDeviceReaderProtocol):
    def get_device_ipam(self, netbox_device_id: int | None) -> Any:
        return None

    def get_device_sites(self) -> dict[str, str]:
        return {"sw-dc1-01": "DC1", "sw-dc2-01": "DC2"}


class _FakeActionRunner(ActionRunnerProtocol):
    def start_script(self, **kwargs: Any) -> dict[str, Any]:
        return {"run_id": kwargs["run_id"], "workflow_id": f"script-{kwargs['run_id']}", "channel": f"gai:run:{kwargs['run_id']}"}


class _FakeBackupRunner(BackupRunnerProtocol):
    def __init__(self) -> None:
        self.started_jobs: list[dict[str, Any]] = []
        self.cancelled: list[str] = []
        self.reconciled: list[str] = []

    def start_backup_job(self, **kwargs: Any) -> dict[str, Any]:
        self.started_jobs.append(kwargs)
        rid = kwargs["run_id"]
        return {"run_id": rid, "workflow_id": f"backup-{rid}", "channel": f"gai:run:{rid}"}

    def cancel_backup_job(self, workflow_id: str) -> None:
        self.cancelled.append(workflow_id)

    def reconcile_schedules(self, *, actor: str) -> None:
        self.reconciled.append(actor)


class _FakeBackupStore(ReadStoreProtocol):
    """In-memory store implementing WP-20 T9 read and SECURITY DEFINER write contracts."""

    def __init__(self, tmp_root: pathlib.Path) -> None:
        self.configs_root = tmp_root / "configs"
        self.configs_root.mkdir(parents=True, exist_ok=True)
        now = datetime.datetime(2026, 12, 1, 12, 0, tzinfo=datetime.UTC)
        self.run_uuid = uuid.UUID("55555555-5555-4555-8555-555555555555")

        self.devices: dict[int, DeviceSummary] = {
            1: DeviceSummary(
                id=1,
                name="sw-dc1-01",
                platform="iosxe",
                role="switch",
                site="DC1",
                mgmt_host="192.0.2.10",
                enabled=True,
            ),
            2: DeviceSummary(
                id=2,
                name="sw-dc2-01",
                platform="nxos",
                role="switch",
                site="DC2",
                mgmt_host="192.0.2.11",
                enabled=True,
            ),
        }

        cfg1 = "hostname sw-dc1-01\ninterface Vlan10\n description old\n"
        cfg2 = "hostname sw-dc1-01\ninterface Vlan10\n description new\n"
        sha1 = sha256_hex(cfg1)
        sha2 = sha256_hex(cfg2)
        p1, rp1, rel1 = config_storage_paths(self.configs_root, "sw-dc1-01", "running", now, sha1)
        p2, rp2, rel2 = config_storage_paths(self.configs_root, "sw-dc1-01", "running", now, sha2)
        write_gzip_atomic(p1, cfg1, configs_root=self.configs_root)
        write_gzip_atomic(rp1, cfg1, configs_root=self.configs_root)
        write_gzip_atomic(p2, cfg2, configs_root=self.configs_root)
        write_gzip_atomic(rp2, cfg2, configs_root=self.configs_root)

        self.versions: dict[int, VersionDownloadRecord] = {
            101: VersionDownloadRecord(
                id=101,
                device_id=1,
                manager_id=None,
                device_name="sw-dc1-01",
                platform="iosxe",
                kind="running",
                collected_at=now - datetime.timedelta(days=1),
                normalised_sha256=sha1,
                raw_sha256=sha1,
                size=len(cfg1.encode()),
                storage_path=rel1,
                os_version="17.9.4",
                previous_version_id=None,
                changed_lines=0,
                matched_fcr_ids=[],
                drift=False,
            ),
            102: VersionDownloadRecord(
                id=102,
                device_id=1,
                manager_id=None,
                device_name="sw-dc1-01",
                platform="iosxe",
                kind="running",
                collected_at=now,
                normalised_sha256=sha2,
                raw_sha256=sha2,
                size=len(cfg2.encode()),
                storage_path=rel2,
                os_version="17.9.4",
                previous_version_id=101,
                changed_lines=2,
                matched_fcr_ids=[],
                drift=True,
            ),
            103: VersionDownloadRecord(
                id=103,
                device_id=1,
                manager_id=None,
                device_name="sw-dc1-01",
                platform="iosxe",
                kind="running",
                collected_at=now,
                normalised_sha256=sha2,
                raw_sha256=sha2,
                size=len(cfg2.encode()),
                storage_path="../../etc/passwd",
                os_version="17.9.4",
                previous_version_id=101,
                changed_lines=0,
                matched_fcr_ids=[],
                drift=False,
            ),
            104: VersionDownloadRecord(
                id=104,
                device_id=1,
                manager_id=None,
                device_name="sw-dc1-01",
                platform="iosxe",
                kind="running",
                collected_at=now,
                normalised_sha256="0" * 64,
                raw_sha256="0" * 64,
                size=len(cfg2.encode()),
                storage_path=rel2,
                os_version="17.9.4",
                previous_version_id=101,
                changed_lines=0,
                matched_fcr_ids=[],
                drift=False,
            ),
        }

        self.command_sets: dict[int, ShowCommandSetItem] = {
            1: ShowCommandSetItem(
                id=1,
                name="baseline",
                platform="iosxe",
                commands=["show version", "show ip interface brief"],
                created_by="migration-0016",
                version=1,
                active=True,
                created_at=now,
                updated_at=now,
            )
        }
        self._next_set_id = 2

        self.schedules: dict[int, BackupScheduleItem] = {
            1: BackupScheduleItem(
                id=1,
                name="daily-config-backup",
                kind="config",
                command_set_id=None,
                selector={},
                rrule="FREQ=DAILY;BYHOUR=1;BYMINUTE=0",
                tz="site",
                retention_override=None,
                enabled=True,
                version=1,
                active=True,
                created_by="migration-0016",
                created_at=now,
                updated_at=now,
            )
        }
        self._next_sched_id = 2

        self.jobs: dict[int, BackupJobDetailData] = {
            10: BackupJobDetailData(
                job=BackupJobSummary(
                    id=10,
                    kind="config",
                    trigger="portal",
                    actor="alice.engineer",
                    schedule_id=None,
                    command_set_id=None,
                    requested_device_count=1,
                    started_at=now,
                    finished_at=now,
                    status="succeeded",
                    run_id=str(self.run_uuid),
                    channel=f"gai:run:{self.run_uuid}",
                ),
                devices=[
                    BackupJobDeviceItem(
                        id=1,
                        device_id=1,
                        manager_id=None,
                        device_name="sw-dc1-01",
                        platform="iosxe",
                        site="DC1",
                        status="stored",
                        started_at=now,
                        finished_at=now,
                        version_id=102,
                    )
                ],
            ),
            11: BackupJobDetailData(
                job=BackupJobSummary(
                    id=11,
                    kind="config",
                    trigger="portal",
                    actor="alice.engineer",
                    schedule_id=None,
                    command_set_id=None,
                    requested_device_count=1,
                    started_at=now,
                    finished_at=None,
                    status="running",
                    run_id=str(uuid.UUID("66666666-6666-4666-8666-666666666666")),
                    channel="gai:run:66666666-6666-4666-8666-666666666666",
                ),
                devices=[
                    BackupJobDeviceItem(
                        id=2,
                        device_id=1,
                        manager_id=None,
                        device_name="sw-dc1-01",
                        platform="iosxe",
                        site="DC1",
                        status="running",
                        started_at=now,
                    )
                ],
            ),
        }

    # --- Existing protocol methods needed for FastAPI app wiring ---
    def get_device_by_id(self, device_id: int) -> DeviceSummary | None:
        return self.devices.get(device_id)

    def resolve_backup_targets(
        self,
        *,
        device_ids: list[int] | None = None,
        selector: dict[str, Any] | None = None,
        all_devices: bool = False,
    ) -> list[DeviceSummary]:
        if all_devices:
            return list(self.devices.values())
        if device_ids:
            return [self.devices[did] for did in device_ids if did in self.devices]
        if selector:
            out = list(self.devices.values())
            if selector.get("site"):
                out = [d for d in out if (d.site or "").lower() == str(selector["site"]).lower()]
            if selector.get("platform"):
                out = [d for d in out if d.platform == selector["platform"]]
            if selector.get("role"):
                out = [d for d in out if d.role == selector["role"]]
            return out
        return []

    def list_backup_jobs(
        self, *, status: str | None = None, kind: str | None = None, limit: int = 50, offset: int = 0
    ) -> BackupJobListPage:
        items = [j.job for j in self.jobs.values()]
        return BackupJobListPage(items=items[offset : offset + limit], total=len(items), limit=limit, offset=offset)

    def get_backup_job(self, job_ref: str) -> BackupJobDetailData | None:
        if job_ref.isdigit():
            return self.jobs.get(int(job_ref))
        for j in self.jobs.values():
            if j.job.run_id == job_ref:
                return j
        return None

    def get_backup_job_download_items(
        self, job_ref: str, *, version_ids: list[int] | None = None
    ) -> tuple[BackupJobSummary, list[VersionDownloadRecord], list[ShowOutputDownloadItem]] | None:
        detail = self.get_backup_job(job_ref)
        if detail is None:
            return None
        vids = [d.version_id for d in detail.devices if d.version_id is not None]
        if version_ids:
            vids = [v for v in vids if v in set(version_ids)]
        vers = [self.versions[v] for v in vids if v in self.versions]
        return detail.job, vers, []

    def list_device_config_versions(
        self, device_id: int, *, kind: str | None = None, limit: int = 50, offset: int = 0
    ) -> ConfigVersionListPage | None:
        if device_id not in self.devices:
            return None
        items = [
            ConfigVersionItem.model_validate(v.model_dump(exclude={"device_name", "platform", "storage_path"}))
            for v in self.versions.values()
            if v.device_id == device_id and (kind is None or v.kind == kind)
        ]
        return ConfigVersionListPage(items=items[offset : offset + limit], total=len(items), limit=limit, offset=offset)

    def get_config_version_download(self, version_id: int) -> VersionDownloadRecord | None:
        return self.versions.get(version_id)

    def get_snapshot_diff(self, device_id: int, from_id: int, to_id: int, **_: Any) -> SnapshotDiffData | None:
        return None

    def get_config_version_diff(
        self,
        device_id: int,
        from_selector: str,
        to_selector: str,
        *,
        kind: str | None = None,
        configs_root: pathlib.Path,
        max_bytes: int = 5 * 1024 * 1024,
    ) -> SnapshotDiffData | None:
        if device_id not in self.devices or not from_selector.isdigit() or not to_selector.isdigit():
            return None
        v1 = self.versions.get(int(from_selector))
        v2 = self.versions.get(int(to_selector))
        if v1 is None or v2 is None or v1.device_id != device_id or v2.device_id != device_id:
            return None
        p1 = resolve_stored_path(configs_root, v1.storage_path)
        p2 = resolve_stored_path(configs_root, v2.storage_path)
        t1 = read_gzip_text(p1)
        t2 = read_gzip_text(p2)
        if len(t1.encode()) > max_bytes or len(t2.encode()) > max_bytes:
            from gai.api.snapshot_diff import SnapshotTooLargeError

            raise SnapshotTooLargeError("Config version exceeds max diff bytes")
        res = diff_configs(t1, t2, platform=v1.platform, kind=v1.kind, from_version_id=v1.id, to_version_id=v2.id)
        return SnapshotDiffData(
            device_id=device_id,
            from_snapshot=SnapshotItem(
                id=v1.id,
                device_id=device_id,
                source=v1.kind,
                taken_at=v1.collected_at,
                storage_path=v1.storage_path,
                sha256=v1.normalised_sha256,
                size_bytes=v1.size,
                versions={},
                created_at=v1.collected_at,
            ),
            to_snapshot=SnapshotItem(
                id=v2.id,
                device_id=device_id,
                source=v2.kind,
                taken_at=v2.collected_at,
                storage_path=v2.storage_path,
                sha256=v2.normalised_sha256,
                size_bytes=v2.size,
                versions={},
                created_at=v2.collected_at,
            ),
            added_lines=len(res.added_lines),
            removed_lines=len(res.removed_lines),
            diff=res.unified,
            from_content=t1,
            to_content=t2,
            attributions=[],
            config_diff=ConfigDiffData.model_validate(res.model_dump()),
        )

    def list_command_sets(self, *, platform: str | None = None, limit: int = 50, offset: int = 0) -> ShowCommandSetListPage:
        items = [s for s in self.command_sets.values() if s.active and (platform is None or s.platform == platform)]
        return ShowCommandSetListPage(items=items[offset : offset + limit], total=len(items), limit=limit, offset=offset)

    def get_command_set(self, set_id: int) -> ShowCommandSetItem | None:
        return self.command_sets.get(set_id)

    def create_command_set(self, *, name: str, platform: str, commands: list[str], actor: str) -> ShowCommandSetItem:
        now = datetime.datetime.now(datetime.UTC)
        sid = self._next_set_id
        self._next_set_id += 1
        item = ShowCommandSetItem(
            id=sid,
            name=name,
            platform=platform,
            commands=commands,
            created_by=actor,
            version=1,
            active=True,
            created_at=now,
            updated_at=now,
        )
        self.command_sets[sid] = item
        return item

    def update_command_set(self, set_id: int, *, commands: list[str], actor: str) -> ShowCommandSetItem | None:
        old = self.command_sets.get(set_id)
        if old is None or not old.active:
            return None
        self.command_sets[set_id] = old.model_copy(update={"active": False})
        now = datetime.datetime.now(datetime.UTC)
        sid = self._next_set_id
        self._next_set_id += 1
        new_item = old.model_copy(
            update={"id": sid, "commands": commands, "version": old.version + 1, "active": True, "created_by": actor, "updated_at": now}
        )
        self.command_sets[sid] = new_item
        return new_item

    def disable_command_set(self, set_id: int, *, actor: str) -> ShowCommandSetItem | None:
        old = self.command_sets.get(set_id)
        if old is None or not old.active:
            return None
        disabled = old.model_copy(update={"active": False})
        self.command_sets[set_id] = disabled
        return disabled

    def list_backup_schedules(self, *, limit: int = 50, offset: int = 0) -> BackupScheduleListPage:
        items = [s for s in self.schedules.values() if s.active]
        return BackupScheduleListPage(items=items[offset : offset + limit], total=len(items), limit=limit, offset=offset)

    def get_backup_schedule(self, schedule_id: int) -> BackupScheduleItem | None:
        return self.schedules.get(schedule_id)

    def create_backup_schedule(self, *, actor: str, **fields: Any) -> BackupScheduleItem:
        now = datetime.datetime.now(datetime.UTC)
        sid = self._next_sched_id
        self._next_sched_id += 1
        item = BackupScheduleItem(
            id=sid,
            version=1,
            active=True,
            created_by=actor,
            created_at=now,
            updated_at=now,
            **fields,
        )
        self.schedules[sid] = item
        return item

    def update_backup_schedule(self, schedule_id: int, *, actor: str, **fields: Any) -> BackupScheduleItem | None:
        old = self.schedules.get(schedule_id)
        if old is None or not old.active:
            return None
        self.schedules[schedule_id] = old.model_copy(update={"active": False})
        now = datetime.datetime.now(datetime.UTC)
        sid = self._next_sched_id
        self._next_sched_id += 1
        new_item = old.model_copy(
            update={"id": sid, "version": old.version + 1, "active": True, "created_by": actor, "updated_at": now, **fields}
        )
        self.schedules[sid] = new_item
        return new_item

    def set_backup_schedule_enabled(self, schedule_id: int, *, enabled: bool, actor: str) -> BackupScheduleItem | None:
        return self.update_backup_schedule(schedule_id, actor=actor, enabled=enabled)

    def delete_backup_schedule(self, schedule_id: int, *, actor: str) -> BackupScheduleItem | None:
        old = self.schedules.get(schedule_id)
        if old is None or not old.active:
            return None
        self.schedules[schedule_id] = old.model_copy(update={"active": False})
        now = datetime.datetime.now(datetime.UTC)
        sid = self._next_sched_id
        self._next_sched_id += 1
        deleted = old.model_copy(
            update={"id": sid, "version": old.version + 1, "enabled": False, "active": False, "created_by": actor, "updated_at": now}
        )
        self.schedules[sid] = deleted
        return deleted


def _build_env(tmp_path: pathlib.Path) -> tuple[TestClient, _FakeBackupStore, _FakeBackupRunner, KeyPair, RecordingAuditWriter]:
    kp = KeyPair.generate("kid-1")
    mock_jwks = MockJwksServer([kp])
    cfg = ApiSettings.model_validate(
        {
            "oidc_issuer": "https://auth.example.com/realms/gai",
            "oidc_jwks_url": "https://auth.example.com/realms/gai/protocol/openid-connect/certs",
            "configs_dir": str(tmp_path / "configs"),
            "snapshot_diff_max_bytes": 5 * 1024 * 1024,
        }
    )
    jwks_client = JwksClient(
        cfg.oidc_jwks_url,
        http_client=httpx.Client(transport=httpx.MockTransport(mock_jwks.handle)),
    )
    store = _FakeBackupStore(tmp_path)
    runner = _FakeBackupRunner()
    audit_spy = RecordingAuditWriter()
    app: FastAPI = create_app(
        settings=cfg,
        jwks_client=jwks_client,
        audit_writer=audit_spy,
        readiness_checker=ConfigurableReadinessChecker(),
        read_store=store,
        run_pubsub=_NoopPubSub(),
        netbox_reader=_NbReader(),
        sse_tracker=SseConnectionTracker(),
        action_runner=_FakeActionRunner(),
        backup_runner=runner,
    )
    return TestClient(app), store, runner, kp, audit_spy


def test_rbac_matrix_for_all_backup_routes_and_all_seven_roles(tmp_path: pathlib.Path) -> None:
    """Every WP-20 T9 endpoint enforces its exact RBAC permission across all 7 roles + ungrouped + 401."""
    client, _store, _runner, kp, _audit = _build_env(tmp_path)

    with client:
        # 1. Unauthenticated -> 401 on every endpoint.
        for method, path, body in (
            ("POST", "/api/v1/backups", {"kind": "config", "all": True}),
            ("GET", "/api/v1/backups", None),
            ("GET", "/api/v1/backups/10", None),
            ("POST", "/api/v1/backups/11/cancel", {}),
            ("POST", "/api/v1/backups/10/download", {}),
            ("GET", "/api/v1/backup-schedules", None),
            ("POST", "/api/v1/backup-schedules", {"name": "s1", "kind": "config", "rrule": "FREQ=DAILY", "tz": "UTC"}),
            ("GET", "/api/v1/command-sets", None),
            ("POST", "/api/v1/command-sets", {"name": "c1", "platform": "iosxe", "commands": ["show version"]}),
            ("GET", "/api/v1/devices/1/versions", None),
            ("GET", "/api/v1/devices/1/diff?from=101&to=102&source=versions", None),
            ("GET", "/api/v1/versions/101/download", None),
        ):
            r = client.request(method, path, json=body)
            assert r.status_code == 401, f"{method} {path} returned {r.status_code} without auth"

        # 2. Matrix across all 7 roles + ungrouped.
        for role_label, token_roles in ALL_ROLES_AND_NONE:
            tok = kp.mint_token(username=f"user.{role_label}", roles=list(token_roles))
            headers = {"Authorization": f"Bearer {tok}"}
            perms = ROLE_PERMISSIONS[Role(token_roles[0])] if token_roles else frozenset()

            r_cfg = client.post(
                "/api/v1/backups",
                json={"kind": "config", "device_ids": [1]},
                headers=headers,
            )
            assert r_cfg.status_code == (202 if Permission.DEVICE_BACKUP in perms else 403)

            r_show = client.post(
                "/api/v1/backups",
                json={"kind": "show", "device_ids": [1], "command_set_id": 1},
                headers=headers,
            )
            assert r_show.status_code == (202 if Permission.DEVICE_SHOW in perms else 403)

            r_get = client.get("/api/v1/backups/10", headers=headers)
            assert r_get.status_code == (200 if Permission.DEVICE_READ in perms else 403)

            r_cancel = client.post("/api/v1/backups/11/cancel", json={}, headers=headers)
            assert r_cancel.status_code == (202 if Permission.DEVICE_BACKUP in perms else 403)

            r_zip = client.post("/api/v1/backups/10/download", json={}, headers=headers)
            assert r_zip.status_code == (200 if Permission.DEVICE_READ in perms else 403)

            r_vers = client.get("/api/v1/devices/1/versions", headers=headers)
            assert r_vers.status_code == (200 if Permission.DEVICE_READ in perms else 403)

            r_diff = client.get("/api/v1/devices/1/diff?from=101&to=102&source=versions", headers=headers)
            assert r_diff.status_code == (200 if Permission.DEVICE_READ in perms else 403)

            r_dl = client.get("/api/v1/versions/101/download", headers=headers)
            assert r_dl.status_code == (200 if Permission.DEVICE_READ in perms else 403)

            r_s_list = client.get("/api/v1/backup-schedules", headers=headers)
            assert r_s_list.status_code == (200 if Permission.SCHEDULE_READ in perms else 403)

            r_s_post = client.post(
                "/api/v1/backup-schedules",
                json={
                    "name": f"sched-{role_label}",
                    "kind": "config",
                    "selector": {"site": "DC1"},
                    "rrule": "FREQ=DAILY;BYHOUR=1;BYMINUTE=0",
                    "tz": "Asia/Karachi",
                },
                headers=headers,
            )
            assert r_s_post.status_code == (201 if Permission.BACKUP_SCHEDULE_MANAGE in perms else 403)

            r_cs_list = client.get("/api/v1/command-sets", headers=headers)
            assert r_cs_list.status_code == (200 if Permission.DEVICE_READ in perms else 403)

            r_cs_post = client.post(
                "/api/v1/command-sets",
                json={"name": f"cs-{role_label}", "platform": "iosxe", "commands": ["show version"]},
                headers=headers,
            )
            assert r_cs_post.status_code == (201 if Permission.SHOW_SET_MANAGE in perms else 403)


def test_backups_schedules_command_sets_diff_and_download_behaviour(tmp_path: pathlib.Path) -> None:
    """Tests functional flows: backup trigger/cancel/ZIP, CRUD + reconcile, allowlist 422, traversal 403."""
    client, _store, runner, kp, audit_spy = _build_env(tmp_path)
    senior_tok = kp.mint_token(username="bob.senior", roles=[Role.SENIOR.value])
    headers = {"Authorization": f"Bearer {senior_tok}"}

    with client:
        # 1. Start backup job -> 202 and Temporal workflow triggered.
        start = client.post("/api/v1/backups", json={"kind": "config", "selector": {"site": "DC1"}}, headers=headers)
        assert start.status_code == 202
        body = start.json()
        assert body["requested_device_count"] == 1
        assert body["channel"] == f"gai:run:{body['run_id']}"
        assert runner.started_jobs[-1]["kind"] == "config"

        # 2. Cancel running job -> 202 and workflow handle cancelled.
        cancel = client.post("/api/v1/backups/11/cancel", json={}, headers=headers)
        assert cancel.status_code == 202
        assert "backup-66666666-6666-4666-8666-666666666666" in runner.cancelled

        # Cancel finished job -> 409 Conflict.
        cancel_done = client.post("/api/v1/backups/10/cancel", json={}, headers=headers)
        assert cancel_done.status_code == 409

        # 3. Schedule CRUD triggers worker reconciliation on every change.
        created = client.post(
            "/api/v1/backup-schedules",
            json={
                "name": "dc1-daily",
                "kind": "config",
                "selector": {"site": "DC1"},
                "rrule": "FREQ=DAILY;BYHOUR=2;BYMINUTE=0",
                "tz": "Asia/Karachi",
            },
            headers=headers,
        )
        assert created.status_code == 201
        sid = created.json()["id"]
        assert "bob.senior" in runner.reconciled

        paused = client.post(f"/api/v1/backup-schedules/{sid}/pause", json={}, headers=headers)
        assert paused.status_code == 200
        assert paused.json()["enabled"] is False
        assert paused.json()["version"] == 2
        sid2 = paused.json()["id"]

        deleted = client.delete(f"/api/v1/backup-schedules/{sid2}", headers=headers)
        assert deleted.status_code == 200
        assert deleted.json()["active"] is False

        # 4. Command set CRUD rejects unsafe commands via readonly.check.
        bad_cs = client.post(
            "/api/v1/command-sets",
            json={"name": "bad", "platform": "iosxe", "commands": ["configure terminal"]},
            headers=headers,
        )
        assert bad_cs.status_code == 422

        good_cs = client.post(
            "/api/v1/command-sets",
            json={"name": "ospf-health", "platform": "iosxe", "commands": ["show ip ospf neighbor"]},
            headers=headers,
        )
        assert good_cs.status_code == 201
        cs_id = good_cs.json()["id"]

        upd_cs = client.put(
            f"/api/v1/command-sets/{cs_id}",
            json={"commands": ["show ip ospf neighbor", "show ip route"]},
            headers=headers,
        )
        assert upd_cs.status_code == 200
        assert upd_cs.json()["version"] == 2

        # 5. Device versions (paged), diff, version download (with traversal/SHA guards), and backup ZIP.
        vers = client.get("/api/v1/devices/1/versions?limit=1&offset=0", headers=headers)
        assert vers.status_code == 200
        assert vers.json()["total"] == 4
        assert len(vers.json()["items"]) == 1

        diff = client.get("/api/v1/devices/1/diff?from=101&to=102&source=versions", headers=headers)
        assert diff.status_code == 200
        assert diff.json()["config_diff"]["changed_lines"] == 2
        assert "description new" in diff.json()["diff"]

        dl_ok = client.get("/api/v1/versions/101/download", headers=headers)
        assert dl_ok.status_code == 200
        assert "attachment" in dl_ok.headers["content-disposition"]
        assert dl_ok.headers["x-content-type-options"] == "nosniff"
        assert "description old" in dl_ok.text

        # Traversal path refused 403; SHA mismatch refused 409.
        assert client.get("/api/v1/versions/103/download", headers=headers).status_code == 403
        assert client.get("/api/v1/versions/104/download", headers=headers).status_code == 409

        zip_resp = client.post("/api/v1/backups/10/download", json={}, headers=headers)
        assert zip_resp.status_code == 200
        assert zip_resp.headers["x-content-type-options"] == "nosniff"
        zf = zipfile.ZipFile(io.BytesIO(zip_resp.content))
        names = set(zf.namelist())
        assert "manifest.json" in names
        manifest = json.loads(zf.read("manifest.json"))
        assert manifest["job_id"] == 10
        assert len(manifest["files"]) == 1

        assert len(audit_spy.records) >= 5


def test_audit_job_zip_streams_and_records_a_damaged_file_in_the_manifest(tmp_path: pathlib.Path) -> None:
    """QA WP-20 T9 F3: files are read while streaming; a SHA mismatch is listed, not fatal."""
    client, store, _runner, kp, _audit_spy = _build_env(tmp_path)
    detail = store.jobs[10]
    first = detail.devices[0]
    detail.devices.append(first.model_copy(update={"id": first.id + 1000, "version_id": 104}))
    tok = kp.mint_token(username="bob.senior", roles=[Role.SENIOR.value])
    with client:
        resp = client.post("/api/v1/backups/10/download", json={}, headers={"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 200
    zf = zipfile.ZipFile(io.BytesIO(resp.content))
    manifest = json.loads(zf.read("manifest.json"))
    errors = [f for f in manifest["files"] if "error" in f]
    ok = [f for f in manifest["files"] if "error" not in f]
    assert len(errors) == 1 and errors[0]["version_id"] == 104
    assert len(ok) == 1 and ok[0]["path"] in zf.namelist()
    assert errors[0]["path"] not in zf.namelist()


def test_audit_stored_file_cannot_expand_past_the_cap(monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path) -> None:
    """QA WP-20 T9 F2: a small gzip that expands past the cap is refused with 413."""
    import gzip

    from fastapi import HTTPException

    from gai.api.routes import backups as mod

    monkeypatch.setattr(mod, "_MAX_CONFIG_TEXT_BYTES", 1024)
    root = tmp_path / "configs"
    (root / "d").mkdir(parents=True)
    payload = b"a" * 10_000
    (root / "d" / "big.txt.gz").write_bytes(gzip.compress(payload))

    class _Req:
        app = None

    with pytest.raises(HTTPException) as exc_info:
        mod._read_verified_gzip_text_or_raise(
            _Req(),  # type: ignore[arg-type]
            principal=None,  # type: ignore[arg-type]
            configs_root=root,
            storage_path="d/big.txt.gz",
            expected_sha256="0" * 64,
            object_type="config_version",
            object_id="1",
        )
    assert exc_info.value.status_code == 413
