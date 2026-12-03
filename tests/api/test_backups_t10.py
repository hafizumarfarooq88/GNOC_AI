"""API and RBAC tests for WP-20 T10 (compare, command validation, show outputs, zip, reports, drift resolution)."""
from __future__ import annotations

import datetime
import io
import json
import pathlib
import zipfile
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings
from gai.api.rbac import ROLE_PERMISSIONS, Permission, Role
from gai.api.read_store import (
    BackupFailureReportItem,
    BackupReportsData,
    CompareConfigsData,
    ConfigChangeReportItem,
    ConfigDiffData,
    DeviceDetailData,
    DeviceSummary,
    DriftReportItem,
    DriftResolutionSummary,
    ReadStoreProtocol,
    ShowOutputDownloadItem,
    ShowOutputItem,
    ShowOutputListPage,
    SnapshotDiffData,
    SnapshotItem,
    VersionDownloadRecord,
)
from gai.api.routes.actions import ActionRunnerProtocol
from gai.api.routes.backups import BackupRunnerProtocol
from gai.api.routes.devices import NetBoxDeviceReaderProtocol
from gai.api.sse import RunEventPubSubProtocol, SseConnectionTracker
from gai.configstore.diff import diff_configs, extract_config_section, list_config_sections
from gai.configstore.store import config_storage_paths, write_gzip_atomic
from gai.drivers.common import sha256_hex

from .helpers import ConfigurableReadinessChecker, KeyPair, RecordingAuditWriter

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
    def start_backup_job(self, **kwargs: Any) -> dict[str, Any]:
        rid = kwargs["run_id"]
        return {"run_id": rid, "workflow_id": f"backup-{rid}", "channel": f"gai:run:{rid}"}

    def cancel_backup_job(self, workflow_id: str) -> None:
        return None

    def reconcile_schedules(self, *, actor: str) -> None:
        return None


class _FakeT10Store(ReadStoreProtocol):
    def __init__(self, tmp_root: pathlib.Path) -> None:
        self.configs_root = tmp_root / "configs"
        self.configs_root.mkdir(parents=True, exist_ok=True)
        now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC)
        self.now = now

        self.devices: dict[int, DeviceSummary] = {
            1: DeviceSummary(
                id=1,
                name="sw-dc1-01",
                platform="iosxe",
                role="switch",
                site="DC1",
                mgmt_host="192.0.2.10",
                enabled=True,
                os_version="17.9.4",
                last_backup_at=now,
                last_backup_status="stored",
                last_backup_changed=True,
                has_unresolved_drift=True,
                latest_version_id=102,
            ),
            2: DeviceSummary(
                id=2,
                name="sw-dc2-01",
                platform="iosxe",
                role="switch",
                site="DC2",
                mgmt_host="192.0.2.11",
                enabled=True,
                os_version="17.9.4",
                last_backup_at=now,
                last_backup_status="stored",
                last_backup_changed=False,
                has_unresolved_drift=False,
                latest_version_id=201,
            ),
            3: DeviceSummary(
                id=3,
                name="rt-never-01",
                platform="ios",
                role="router",
                site="DC1",
                mgmt_host="192.0.2.12",
                enabled=True,
                backup_enabled=False,
                not_configured_reason="Missing credential ref",
            ),
        }

        cfg1 = "hostname sw-dc1-01\ninterface Vlan200\n description old\n ip address 198.51.100.1 255.255.255.0\n"
        cfg2 = "hostname sw-dc1-01\ninterface Vlan200\n description new\n ip address 198.51.100.1 255.255.255.0\n"
        cfg3 = "hostname sw-dc2-01\ninterface Vlan200\n description dc2\n ip address 198.51.100.2 255.255.255.0\n"
        self.texts = {101: cfg1, 102: cfg2, 201: cfg3}

        self.versions: dict[int, VersionDownloadRecord] = {}
        for vid, did, dname, txt, prev, chg, dr in (
            (101, 1, "sw-dc1-01", cfg1, None, 0, False),
            (102, 1, "sw-dc1-01", cfg2, 101, 2, True),
            (201, 2, "sw-dc2-01", cfg3, None, 0, False),
        ):
            sha = sha256_hex(txt)
            p, rp, rel = config_storage_paths(self.configs_root, dname, "running", now, sha)
            write_gzip_atomic(p, txt, configs_root=self.configs_root)
            write_gzip_atomic(rp, txt, configs_root=self.configs_root)
            self.versions[vid] = VersionDownloadRecord(
                id=vid,
                device_id=did,
                manager_id=None,
                device_name=dname,
                platform="iosxe",
                kind="running",
                collected_at=now if vid != 101 else now - datetime.timedelta(days=1),
                normalised_sha256=sha,
                raw_sha256=sha,
                size=len(txt.encode()),
                storage_path=rel,
                os_version="17.9.4",
                previous_version_id=prev,
                changed_lines=chg,
                matched_fcr_ids=[],
                drift=dr,
            )

        so1_txt = "VLAN Name                             Status    Ports\n100  MGMT                             active    Gi1/0/1\n"
        so2_txt = "VLAN Name                             Status    Ports\n100  MGMT                             active    Gi1/0/1\n200  APP                              active    Gi1/0/2\n"
        self.show_records: dict[int, dict[str, Any]] = {}
        for sid, txt, prev, chg, ts in (
            (501, so1_txt, None, False, now - datetime.timedelta(hours=4)),
            (502, so2_txt, 501, True, now),
        ):
            sha = sha256_hex(txt)
            rel = f"sw-dc1-01/show/2026/{sid}-{sha[:8]}.txt.gz"
            p = self.configs_root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            write_gzip_atomic(p, txt, configs_root=self.configs_root)
            self.show_records[sid] = {
                "id": sid,
                "job_id": 10,
                "device_id": 1,
                "device_name": "sw-dc1-01",
                "platform": "iosxe",
                "command_set_id": 1,
                "command_set_name": "baseline",
                "command_set_version": 1,
                "command": "show vlan brief",
                "collected_at": ts,
                "sha256": sha,
                "storage_path": rel,
                "previous_id": prev,
                "changed": chg,
                "text": txt,
            }
        self.resolutions: dict[int, DriftResolutionSummary] = {}

    def list_devices(self, *, site: str | None = None, site_devices: list[str] | None = None, platform: str | None = None, role: str | None = None, limit: int = 100, offset: int = 0, include_managers: bool = False) -> list[DeviceSummary]:
        items = list(self.devices.values())
        if platform:
            items = [d for d in items if d.platform == platform]
        if role:
            items = [d for d in items if d.role == role]
        return items[offset : offset + limit]

    def get_device_by_id(self, device_id: int) -> DeviceSummary | None:
        return self.devices.get(device_id)

    def get_device_detail(self, device_id: int, *, target_type: str = "device") -> DeviceDetailData | None:
        dev = self.devices.get(device_id)
        return DeviceDetailData(device=dev) if dev else None

    def resolve_backup_targets(self, *, device_ids: list[int] | None = None, device_names: list[str] | None = None, selector: dict[str, Any] | None = None, all_devices: bool = False) -> list[DeviceSummary]:
        if all_devices:
            return [d for d in self.devices.values() if d.enabled]
        if device_names:
            wanted = {n.lower() for n in device_names}
            return [d for d in self.devices.values() if d.name.lower() in wanted]
        if device_ids:
            return [self.devices[i] for i in device_ids if i in self.devices]
        return []

    def get_config_version_download(self, version_id: int) -> VersionDownloadRecord | None:
        return self.versions.get(version_id)

    def get_latest_versions_for_targets(self, *, device_ids: list[int] | None = None, device_names: list[str] | None = None, selector: dict[str, Any] | None = None, all_devices: bool = False, version_ids: list[int] | None = None, kind: str | None = None) -> list[VersionDownloadRecord]:
        if version_ids:
            return [self.versions[v] for v in version_ids if v in self.versions]
        targets = self.resolve_backup_targets(device_ids=device_ids, device_names=device_names, selector=selector, all_devices=all_devices)
        out: list[VersionDownloadRecord] = []
        for t in targets:
            matches = [v for v in self.versions.values() if v.device_id == t.id and (kind is None or v.kind == kind)]
            if matches:
                out.append(sorted(matches, key=lambda x: x.id, reverse=True)[0])
        return out

    def list_device_show_outputs(self, device_id: int, *, command_set_id: int | None = None, command: str | None = None, limit: int = 50, offset: int = 0) -> ShowOutputListPage | None:
        if device_id not in self.devices:
            return None
        rows = [r for r in self.show_records.values() if r["device_id"] == device_id]
        if command_set_id is not None:
            rows = [r for r in rows if r["command_set_id"] == command_set_id]
        if command:
            rows = [r for r in rows if r["command"] == command]
        items = [
            ShowOutputItem(
                id=r["id"],
                job_id=r["job_id"],
                device_id=r["device_id"],
                command_set_id=r["command_set_id"],
                command_set_name=r["command_set_name"],
                command_set_version=r["command_set_version"],
                command=r["command"],
                collected_at=r["collected_at"],
                sha256=r["sha256"],
                previous_id=r["previous_id"],
                changed=r["changed"],
            )
            for r in rows[offset : offset + limit]
        ]
        return ShowOutputListPage(items=items, total=len(rows), limit=limit, offset=offset)

    def get_show_output_download(self, output_id: int) -> ShowOutputDownloadItem | None:
        r = self.show_records.get(output_id)
        if r is None:
            return None
        return ShowOutputDownloadItem(
            id=r["id"],
            device_id=r["device_id"],
            device_name=r["device_name"],
            platform=r["platform"],
            command_set_id=r["command_set_id"],
            command=r["command"],
            collected_at=r["collected_at"],
            sha256=r["sha256"],
            size=0,
            storage_path=r["storage_path"],
        )

    def get_show_output_diff(self, device_id: int, from_id: int, to_id: int, *, configs_root: pathlib.Path, max_bytes: int = 5 * 1024 * 1024) -> SnapshotDiffData | None:
        if device_id not in self.devices:
            return None
        r1 = self.show_records.get(from_id)
        r2 = self.show_records.get(to_id)
        if not r1 or not r2 or r1["device_id"] != device_id or r2["device_id"] != device_id:
            return None
        res = diff_configs(r1["text"], r2["text"], platform="iosxe", kind="show", from_version_id=from_id, to_version_id=to_id)
        return SnapshotDiffData(
            device_id=device_id,
            from_snapshot=SnapshotItem(id=from_id, device_id=device_id, source="show", taken_at=r1["collected_at"], storage_path=r1["storage_path"], sha256=r1["sha256"], created_at=r1["collected_at"]),
            to_snapshot=SnapshotItem(id=to_id, device_id=device_id, source="show", taken_at=r2["collected_at"], storage_path=r2["storage_path"], sha256=r2["sha256"], created_at=r2["collected_at"]),
            added_lines=len(res.added_lines),
            removed_lines=len(res.removed_lines),
            diff=res.unified,
            from_content=r1["text"],
            to_content=r2["text"],
            attributions=[],
            config_diff=ConfigDiffData.model_validate(res.model_dump()),
        )

    def compare_configs(
        self,
        *,
        left_ref: str,
        right_ref: str,
        section: str | None = None,
        kind: str | None = None,
        left_version_id: int | None = None,
        right_version_id: int | None = None,
        configs_root: pathlib.Path,
        max_bytes: int = 5 * 1024 * 1024,
    ) -> CompareConfigsData | None:
        def _resolve_dev(ref: str) -> DeviceSummary | None:
            if ref.isdigit():
                return self.devices.get(int(ref))
            return next((d for d in self.devices.values() if d.name == ref), None)

        ld = _resolve_dev(left_ref)
        rd = _resolve_dev(right_ref)
        if not ld or not rd:
            return None
        lv = self.versions.get(left_version_id) if left_version_id else max((v for v in self.versions.values() if v.device_id == ld.id), key=lambda x: x.id, default=None)
        rv = self.versions.get(right_version_id) if right_version_id else max((v for v in self.versions.values() if v.device_id == rd.id), key=lambda x: x.id, default=None)
        if not lv or not rv:
            return None
        l_full = self.texts[lv.id]
        r_full = self.texts[rv.id]
        avail = sorted(set(list_config_sections(l_full, platform=ld.platform, kind=lv.kind)) | set(list_config_sections(r_full, platform=rd.platform, kind=rv.kind)))
        l_txt = extract_config_section(l_full, section, platform=ld.platform, kind=lv.kind) if section else l_full
        r_txt = extract_config_section(r_full, section, platform=rd.platform, kind=rv.kind) if section else r_full
        res = diff_configs(l_txt, r_txt, platform=ld.platform, kind=lv.kind, from_label=ld.name, to_label=rd.name, from_version_id=lv.id, to_version_id=rv.id)
        return CompareConfigsData(
            left_device_id=ld.id,
            left_device_name=ld.name,
            left_platform=ld.platform,
            left_version_id=lv.id,
            left_kind=lv.kind,
            left_collected_at=lv.collected_at,
            right_device_id=rd.id,
            right_device_name=rd.name,
            right_platform=rd.platform,
            right_version_id=rv.id,
            right_kind=rv.kind,
            right_collected_at=rv.collected_at,
            section=section,
            available_sections=avail,
            left_content=l_txt,
            right_content=r_txt,
            config_diff=ConfigDiffData.model_validate(res.model_dump()),
        )

    def get_backup_reports(self, *, limit: int = 50, days: int = 30) -> BackupReportsData:
        v102 = self.versions[102]
        res = self.resolutions.get(102)
        return BackupReportsData(
            changed_since_last_backup=[
                ConfigChangeReportItem(
                    version_id=102,
                    device_id=1,
                    device_name="sw-dc1-01",
                    platform="iosxe",
                    site="DC1",
                    kind="running",
                    collected_at=v102.collected_at,
                    changed_lines=2,
                    previous_version_id=101,
                    matched_fcrs=[],
                    drift=True,
                    resolution=res,
                )
            ],
            unexpected_changes=[
                DriftReportItem(
                    version_id=102,
                    device_id=1,
                    device_name="sw-dc1-01",
                    platform="iosxe",
                    site="DC1",
                    kind="running",
                    collected_at=v102.collected_at,
                    changed_lines=2,
                    previous_version_id=101,
                    age_days=1,
                    unresolved=res is None,
                    resolution=res,
                )
            ],
            failures_24h=[
                BackupFailureReportItem(
                    job_id=10,
                    job_kind="config",
                    device_id=3,
                    device_name="rt-never-01",
                    platform="ios",
                    site="DC1",
                    status="failed",
                    error_class="TimeoutError",
                    error_message="SSH connect timeout",
                    finished_at=self.now,
                )
            ],
            never_backed_up=[self.devices[3]],
            unresolved_drift_count=0 if res else 1,
            escalated_drift_count=0,
            generated_at=self.now,
        )

    def resolve_drift(
        self,
        *,
        version_id: int,
        resolution: str,
        actor: str,
        fcr_id: int | None = None,
        reverted_by_version_id: int | None = None,
        reason: str | None = None,
    ) -> DriftResolutionSummary | None:
        if version_id not in self.versions:
            return None
        if resolution == "expected" and not (reason and reason.strip()):
            raise ValueError('Resolution "expected" requires a non-empty reason')
        if resolution == "linked_fcr" and fcr_id is None:
            raise ValueError('Resolution "linked_fcr" requires fcr_id')
        if resolution == "reverted" and (reverted_by_version_id is None or reverted_by_version_id == version_id):
            raise ValueError('Resolution "reverted" requires a different reverted_by_version_id')
        summary = DriftResolutionSummary(
            id=len(self.resolutions) + 1,
            config_version_id=version_id,
            resolution=resolution,  # type: ignore[arg-type]
            fcr_id=fcr_id,
            fcr_number=f"FCR-{fcr_id}" if fcr_id else None,
            reverted_by_version_id=reverted_by_version_id,
            reason=reason.strip() if reason else None,
            resolved_by=actor,
            resolved_at=self.now,
        )
        self.resolutions[version_id] = summary
        return summary

    def close(self) -> None:
        return None

    def __getattr__(self, name: str) -> Any:
        raise NotImplementedError(name)


def _build_app(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
) -> tuple[FastAPI, _FakeT10Store]:
    cfg = api_settings.model_copy(
        update={
            "configs_dir": str(tmp_path / "configs"),
            "snapshots_dir": str(tmp_path / "snapshots"),
            "metrics_enabled": False,
        }
    )
    store = _FakeT10Store(tmp_path)
    app = create_app(
        cfg,
        jwks_client=jwks_client,
        audit_writer=audit_spy,
        readiness_checker=readiness_checker,
        read_store=store,
        run_pubsub=_NoopPubSub(),
        netbox_reader=_NbReader(),
        sse_tracker=SseConnectionTracker(max_per_user=5),
        action_runner=_FakeActionRunner(),
        backup_runner=_FakeBackupRunner(),
    )
    return app, store


def test_t10_endpoints_require_auth_and_enforce_rbac_across_all_roles(
    tmp_path: pathlib.Path,
    primary_keypair: KeyPair,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
) -> None:
    app, _ = _build_app(tmp_path, api_settings, jwks_client, audit_spy, readiness_checker)
    cases = [
        ("GET", "/api/v1/compare?left=1&right=2", None, Permission.DEVICE_READ, 200),
        ("POST", "/api/v1/command-sets/validate", {"platform": "iosxe", "commands": ["show version"]}, Permission.SHOW_SET_MANAGE, 200),
        ("GET", "/api/v1/devices/1/show-outputs", None, Permission.DEVICE_READ, 200),
        ("GET", "/api/v1/devices/1/show-outputs/diff?from=501&to=502", None, Permission.DEVICE_READ, 200),
        ("GET", "/api/v1/show-outputs/501/download", None, Permission.DEVICE_READ, 200),
        ("POST", "/api/v1/versions/download-zip", {"device_ids": [1]}, Permission.DEVICE_READ, 200),
        ("GET", "/api/v1/backup-reports", None, Permission.DEVICE_READ, 200),
        ("POST", "/api/v1/versions/102/drift-resolution", {"resolution": "expected", "reason": "ok"}, Permission.FCR_REVIEW, 201),
    ]
    with TestClient(app) as client:
        for method, path, body, _, _ in cases:
            r = client.request(method, path, json=body)
            assert r.status_code == 401, f"{method} {path} expected 401 without auth, got {r.status_code}"

        for role_label, token_roles in ALL_ROLES_AND_NONE:
            perms = ROLE_PERMISSIONS[Role(token_roles[0])] if token_roles else frozenset()
            tok = primary_keypair.mint_token(username=f"u.{role_label}", roles=list(token_roles))
            headers = {"Authorization": f"Bearer {tok}"}
            for method, path, body, req_perm, ok_code in cases:
                r = client.request(method, path, json=body, headers=headers)
                expected = ok_code if req_perm in perms else 403
                assert r.status_code == expected, f"{role_label} {method} {path} -> {r.status_code} != {expected}"


def test_t10_functional_workflows_compare_validate_show_zip_and_drift_resolution(
    tmp_path: pathlib.Path,
    primary_keypair: KeyPair,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
) -> None:
    app, _ = _build_app(tmp_path, api_settings, jwks_client, audit_spy, readiness_checker)
    sr_tok = primary_keypair.mint_token(username="senior.user", roles=["gai-senior"])
    headers = {"Authorization": f"Bearer {sr_tok}"}

    with TestClient(app) as client:
        # 1. Cross-device compare with section filter
        cmp_resp = client.get("/api/v1/compare?left=1&right=2&section=interface%20Vlan200", headers=headers)
        assert cmp_resp.status_code == 200
        cmp_data = cmp_resp.json()
        assert cmp_data["left_device_name"] == "sw-dc1-01"
        assert cmp_data["right_device_name"] == "sw-dc2-01"
        assert "interface Vlan200" in cmp_data["available_sections"]
        assert "description new" in cmp_data["left_content"]
        assert "description dc2" in cmp_data["right_content"]
        assert cmp_data["config_diff"]["changed_lines"] == 4

        assert client.get("/api/v1/compare?left=999&right=2", headers=headers).status_code == 404

        # 2. Live command validation
        val_resp = client.post(
            "/api/v1/command-sets/validate",
            json={
                "platform": "iosxe",
                "commands": ["show version", "configure terminal", "show running-config | redirect tftp://192.0.2.1/x"],
            },
            headers=headers,
        )
        assert val_resp.status_code == 200
        val_data = val_resp.json()
        assert val_data["all_allowed"] is False
        assert val_data["results"][0]["allowed"] is True
        assert val_data["results"][1]["allowed"] is False
        assert "not an allowed read-only command" in val_data["results"][1]["reason"].lower()
        assert val_data["results"][2]["allowed"] is False
        assert "forbidden" in val_data["results"][2]["reason"].lower()

        # 3. Show outputs list, diff, and download
        so_list = client.get("/api/v1/devices/1/show-outputs", headers=headers)
        assert so_list.status_code == 200
        assert so_list.json()["total"] == 2
        so_diff = client.get("/api/v1/devices/1/show-outputs/diff?from=501&to=502", headers=headers)
        assert so_diff.status_code == 200
        assert "200  APP" in so_diff.json()["diff"]
        so_dl = client.get("/api/v1/show-outputs/501/download", headers=headers)
        assert so_dl.status_code == 200
        assert so_dl.headers["x-content-type-options"] == "nosniff"
        assert "attachment;" in so_dl.headers["content-disposition"]

        # 4. Download latest ZIP of selected devices
        zip_resp = client.post("/api/v1/versions/download-zip", json={"device_ids": [1, 2]}, headers=headers)
        assert zip_resp.status_code == 200
        assert zip_resp.headers["x-content-type-options"] == "nosniff"
        with zipfile.ZipFile(io.BytesIO(zip_resp.content)) as zf:
            names = zf.namelist()
            assert "manifest.json" in names
            manifest = json.loads(zf.read("manifest.json"))
            assert len(manifest["files"]) == 2

        assert client.post("/api/v1/versions/download-zip", json={"device_ids": [3]}, headers=headers).status_code == 404

        # 5. Reports and drift resolution
        rep = client.get("/api/v1/backup-reports", headers=headers)
        assert rep.status_code == 200
        assert rep.json()["unresolved_drift_count"] == 1
        assert len(rep.json()["never_backed_up"]) == 1

        # Expected without reason -> 422
        bad_res = client.post(
            "/api/v1/versions/102/drift-resolution",
            json={"resolution": "expected", "reason": "   "},
            headers=headers,
        )
        assert bad_res.status_code == 422

        # Valid resolution -> 201 and audit_spy sees no missing audit
        good_res = client.post(
            "/api/v1/versions/102/drift-resolution",
            json={"resolution": "expected", "reason": "Scheduled maintenance"},
            headers=headers,
        )
        assert good_res.status_code == 201
        assert good_res.json()["resolution"] == "expected"
        assert len(audit_spy.records) >= 1


@pytest.mark.parametrize(
    ("path", "extra"),
    [
        ("/api/v1/backups", {"kind": "config"}),
        ("/api/v1/versions/download-zip", {}),
    ],
)
def test_t10_unknown_selector_keys_are_refused_not_widened(
    tmp_path: pathlib.Path,
    primary_keypair: KeyPair,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    path: str,
    extra: dict[str, object],
) -> None:
    """QA WP-20 T10: a misspelt selector key used to be ignored, so the job covered every device."""
    app, _ = _build_app(tmp_path, api_settings, jwks_client, audit_spy, readiness_checker)
    tok = primary_keypair.mint_token(username="senior.user", roles=["gai-senior"])
    headers = {"Authorization": f"Bearer {tok}"}
    with TestClient(app) as client:
        r = client.post(path, json={**extra, "selector": {"platfroms": ["asa"]}}, headers=headers)
        assert r.status_code == 422, r.text
        assert "unknown selector key" in r.text
