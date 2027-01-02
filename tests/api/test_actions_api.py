"""Offline API tests for WP-11 T7 actions, upload validation, duplicate check, allowlist, and ZIP."""
from __future__ import annotations

import datetime
import hashlib
import io
import json
import os
import pathlib
import uuid
import zipfile
from typing import Any

import pytest
from docx import Document
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings
from gai.api.rbac import ROLE_PERMISSIONS, Permission, Role
from gai.api.read_store import (
    ActiveLockInfo,
    ArtifactRecord,
    AttachmentEmailMetadata,
    DeviceDetailData,
    DeviceSummary,
    DuplicateCheckResult,
    FcrAttachmentMeta,
    FcrDetailData,
    FcrListPage,
    FcrSummary,
    ReadStoreProtocol,
    RunDetailData,
    RunListPage,
    RunReplayData,
    SearchHit,
    SnapshotDiffData,
    SnapshotItem,
    StoredAttachmentRecord,
)
from gai.api.routes.actions import ActionRunnerProtocol
from gai.api.routes.devices import NetBoxDeviceReaderProtocol
from gai.fcr.intake import DuplicateIntakeError, FcrIntake, FcrIntakeResult
from gai.worker.allowlist import ALLOWED_SCRIPTS, validate_script_call

from .helpers import ConfigurableReadinessChecker, KeyPair, MockJwksServer, RecordingAuditWriter

ALL_ROLES_AND_NONE: list[tuple[str, tuple[str, ...]]] = [
    (role.value, (role.value,)) for role in Role
] + [("ungrouped", ())]


def _make_docx(with_vba: bool = False, with_external_rel: bool = False) -> bytes:
    doc = Document()
    t1 = doc.add_table(rows=4, cols=2)
    t1.cell(0, 0).text = "FCR Number:"
    t1.cell(0, 1).text = "FCR-8100"
    t1.cell(1, 0).text = "Business Justification:"
    t1.cell(1, 1).text = "Allow web partner API"
    t1.cell(2, 0).text = "Rule Owner:"
    t1.cell(2, 1).text = "App Team Owner"
    t1.cell(3, 0).text = "Access Needed Until:"
    t1.cell(3, 1).text = "2027-08-01"

    t2 = doc.add_table(rows=2, cols=6)
    for idx, h in enumerate(["Source IP", "Destination IP", "Port/Service", "Protocol", "Action", "Rule"]):
        t2.cell(0, idx).text = h
    for idx, v in enumerate(["192.0.2.10", "198.51.100.20", "443", "TCP", "Permit", "Add"]):
        t2.cell(1, idx).text = v

    buf = io.BytesIO()
    doc.save(buf)
    if not with_vba and not with_external_rel:
        return buf.getvalue()

    zin_buf = io.BytesIO(buf.getvalue())
    out_buf = io.BytesIO()
    with zipfile.ZipFile(zin_buf, "r") as zin, zipfile.ZipFile(out_buf, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if with_external_rel and item.filename == "word/_rels/document.xml.rels":
                data = (
                    b'<?xml version="1.0" encoding="UTF-8"?>'
                    b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                    b'<Relationship Id="rId99" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
                    b'Target="https://evil.example.com/t.dotm" TargetMode="External"/>'
                    b"</Relationships>"
                )
            zout.writestr(item, data)
        if with_vba:
            zout.writestr("word/vbaProject.bin", b"VBA")
    return out_buf.getvalue()


class FakeActionStore(ReadStoreProtocol):
    """In-memory ReadStore + intake spy for testing T7 actions without Postgres."""

    def __init__(self, tmp_root: pathlib.Path) -> None:
        self.tmp_root = tmp_root
        self.output_dir = tmp_root / "output"
        self.uploads_dir = tmp_root / "uploads"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.uploads_dir.mkdir(parents=True, exist_ok=True)

        now = datetime.datetime(2026, 11, 30, 12, 0, tzinfo=datetime.UTC)
        self.run_uuid = uuid.UUID("44444444-4444-4444-8444-444444444444")
        self.fcrs: dict[int, FcrSummary] = {
            1: FcrSummary(
                id=1,
                source="word_upload",
                sd_ticket="SD-8001",
                email_subject="Approved FCR-8001",
                gcr_number="GCR-8001",
                gnoc_cr_number="GNOC-CR-8001",
                uploaded_by="alice.engineer",
                fcr_number="FCR-8001",
                summary="Existing FCR",
                requester="App Team",
                status="awaiting_approval",
                business_reason="Business need",
                rule_owner="Owner A",
                received_at=now,
                devices=["fw-dc1-edge01"],
                flow_count=1,
            ),
            2: FcrSummary(
                id=2,
                source="jira",
                jira_key="GNOC-8002",
                jira_url="https://jira.example.com/browse/GNOC-8002",
                sd_ticket="SD-8002",
                gcr_number="GCR-8002",
                gnoc_cr_number="GNOC-CR-8002",
                fcr_number="FCR-8002",
                summary="Jira sourced FCR",
                requester="Net Team",
                status="received",
                business_reason="Jira reason",
                rule_owner="Owner J",
                received_at=now,
                devices=["fw-dc1-edge01"],
                flow_count=1,
            ),
        }
        self.intents_by_fcr: dict[int, dict[str, Any]] = {
            1: {"fcr_id": "FCR-8001", "flows": [{"row": 1, "source": "192.0.2.10", "destination": "198.51.100.20", "protocol": "tcp", "port": "443"}]},
            2: {"fcr_id": "FCR-8002", "flows": [{"row": 1, "source": "192.0.2.11", "destination": "198.51.100.21", "protocol": "tcp", "port": "8443"}]},
        }
        self.next_fcr_id = 3

        # Seed stored artifact & attachment for FCR 1 ZIP test.
        art_file = self.output_dir / "fcr" / "FCR-8001" / "review.md"
        art_file.parent.mkdir(parents=True, exist_ok=True)
        art_bytes = b"# FCR-8001 Review\nVerified.\n"
        art_file.write_bytes(art_bytes)
        self.artifacts: dict[int, list[ArtifactRecord]] = {
            1: [
                ArtifactRecord(
                    id=101,
                    run_id=str(self.run_uuid),
                    kind="review",
                    path="output/fcr/FCR-8001/review.md",
                    sha256=hashlib.sha256(art_bytes).hexdigest(),
                    size=len(art_bytes),
                    created_at=now,
                )
            ]
        }

        att_uuid = str(uuid.uuid4())
        att_bytes = _make_docx()
        (self.uploads_dir / att_uuid).write_bytes(att_bytes)
        self.attachments: dict[int, list[StoredAttachmentRecord]] = {
            1: [
                StoredAttachmentRecord(
                    id=201,
                    fcr_id=1,
                    kind="fcr_word",
                    original_name="FCR-8001.docx",
                    stored_name=att_uuid,
                    media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    size=len(att_bytes),
                    sha256=hashlib.sha256(att_bytes).hexdigest(),
                    uploaded_by="alice.engineer",
                    uploaded_at=now,
                )
            ]
        }

        self.devices: dict[int, DeviceSummary] = {
            1: DeviceSummary(
                id=1,
                name="fw-dc1-edge01",
                platform="asa",
                role="perimeter",
                site="DC1",
                mgmt_host="192.0.2.1",
            )
        }
        # Seed discovery file for flow-check.
        inv_dir = self.output_dir / "inventory"
        inv_dir.mkdir(parents=True, exist_ok=True)
        (inv_dir / "discovery-192.0.2.1.json").write_text("{}", encoding="utf-8")

        self.active_device_lock: ActiveLockInfo | None = None
        self.active_fcr_lock: ActiveLockInfo | None = None
        self.accepted_intakes: list[FcrIntake] = []

    def accept_intake(self, intake: FcrIntake) -> FcrIntakeResult:
        for fid, existing in self.fcrs.items():
            if existing.gnoc_cr_number == intake.gnoc_cr_number:
                raise DuplicateIntakeError(
                    f"Duplicate intake for GNOC CR {intake.gnoc_cr_number!r}",
                    existing_fcr_id=fid,
                    existing_source=existing.source,
                    existing_jira_key=existing.jira_key,
                    existing_gnoc_cr_number=existing.gnoc_cr_number,
                )
        fid = self.next_fcr_id
        self.next_fcr_id += 1
        self.accepted_intakes.append(intake)
        now = datetime.datetime.now(datetime.UTC)
        self.fcrs[fid] = FcrSummary(
            id=fid,
            source=intake.source,
            sd_ticket=intake.sd_ticket,
            email_subject=intake.email_subject,
            gcr_number=intake.gcr_number,
            gnoc_cr_number=intake.gnoc_cr_number,
            uploaded_by=intake.uploaded_by,
            fcr_number=intake.fcr_number,
            summary=intake.summary,
            requester=intake.requester,
            status="received",
            business_reason=intake.business_reason,
            rule_owner=intake.rule_owner,
            access_until=intake.access_until,
            received_at=now,
            flow_count=len(intake.flows),
        )
        self.attachments[fid] = [
            StoredAttachmentRecord(
                id=300 + idx,
                fcr_id=fid,
                kind=a.kind,
                original_name=a.original_name,
                stored_name=str(a.stored_name),
                media_type=a.media_type,
                size=a.size,
                sha256=a.sha256,
                uploaded_by=a.uploaded_by,
                uploaded_at=now,
            )
            for idx, a in enumerate(intake.attachments)
        ]
        self.intents_by_fcr[fid] = intake.build_intent().model_dump(mode="json")
        return FcrIntakeResult(
            fcr_id=fid,
            status="received",
            intent_id=fid * 10,
            attachment_ids=[a.id for a in self.attachments[fid]],
            gnoc_cr_number=intake.gnoc_cr_number,
            source=intake.source,
        )

    def check_duplicate_gnoc_cr(self, gnoc_cr_number: str) -> DuplicateCheckResult:
        clean = gnoc_cr_number.strip()
        for fid, row in self.fcrs.items():
            if row.gnoc_cr_number and row.gnoc_cr_number.lower() == clean.lower():
                return DuplicateCheckResult(
                    duplicate=True,
                    existing_fcr_id=fid,
                    existing_source=row.source,
                    existing_ref=row.fcr_number or row.jira_key or row.gnoc_cr_number,
                    existing_gnoc_cr_number=row.gnoc_cr_number,
                )
        return DuplicateCheckResult(duplicate=False)

    def get_active_device_lock(
        self,
        device_id: int | None = None,
        *,
        device_name: str | None = None,
        include_global_sync: bool = False,
    ) -> ActiveLockInfo | None:
        return self.active_device_lock

    def get_active_fcr_lock(self, fcr_id: int) -> ActiveLockInfo | None:
        return self.active_fcr_lock

    def get_device_by_id(self, device_id: int) -> DeviceSummary | None:
        return self.devices.get(device_id)

    def get_latest_fcr_artifacts(self, fcr_id: int) -> tuple[str | None, list[ArtifactRecord]]:
        return str(self.run_uuid), self.artifacts.get(fcr_id, [])

    def get_fcr_attachments_for_zip(self, fcr_id: int) -> list[StoredAttachmentRecord]:
        return self.attachments.get(fcr_id, [])

    # Unused ReadStoreProtocol stubs for actions test app:
    def list_fcrs(self, **kwargs: Any) -> FcrListPage:
        items = list(self.fcrs.values())
        return FcrListPage(items=items, total=len(items), limit=50, offset=0)

    def get_fcr_detail(self, fcr_id: int) -> FcrDetailData | None:
        fcr = self.fcrs.get(fcr_id)
        if fcr is None:
            return None
        atts = [
            FcrAttachmentMeta(
                id=a.id,
                kind=a.kind,
                original_name=a.original_name,
                media_type=a.media_type,
                size=a.size,
                sha256=a.sha256,
                uploaded_by=a.uploaded_by,
                uploaded_at=a.uploaded_at,
                email_metadata=(
                    AttachmentEmailMetadata(sender="hod@example.com", sent_at="2026-11-30", subject="OK")
                    if a.kind == "approval_email"
                    else None
                ),
            )
            for a in self.attachments.get(fcr_id, [])
        ]
        return FcrDetailData(
            fcr=fcr,
            intents=[{"id": fcr_id, "version": 1, "intent": self.intents_by_fcr.get(fcr_id, {})}],
            flows_with_verdicts=[],
            plans=[],
            runs=[],
            attachments=atts,
        )

    def list_runs(self, **kwargs: Any) -> RunListPage:
        return RunListPage(items=[], total=0, limit=25, offset=0)

    def get_run_detail(self, run_id: str) -> RunDetailData | None:
        return None

    def get_run_replay(self, run_id: str, *, after_seq: int = 0) -> RunReplayData | None:
        return None

    def get_artifact(self, artifact_id: int) -> ArtifactRecord | None:
        return None

    def get_fcr_attachment(self, fcr_id: int, attachment_id: int) -> StoredAttachmentRecord | None:
        for a in self.attachments.get(fcr_id, []):
            if a.id == attachment_id:
                return a
        return None

    def list_devices(self, **kwargs: Any) -> list[DeviceSummary]:
        return list(self.devices.values())

    def get_device_detail(self, device_id: int) -> DeviceDetailData | None:
        d = self.devices.get(device_id)
        return DeviceDetailData(device=d) if d else None

    def list_device_snapshots(self, device_id: int, *, limit: int = 100) -> list[SnapshotItem] | None:
        return []

    def get_snapshot_diff(self, *args: Any, **kwargs: Any) -> SnapshotDiffData | None:
        return None

    def search(self, query: str, *, limit: int = 25) -> list[SearchHit]:
        return []

    def get_dashboard(self, **kwargs: Any) -> Any:
        return None


class FakeActionRunner(ActionRunnerProtocol):
    """Records every Temporal ScriptRun dispatch and validates args against worker allowlist."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def start_script(
        self,
        *,
        run_id: str,
        script: str,
        args: list[str],
        actor: str,
        title: str,
        kind: str = "script",
        fcr_id: int | None = None,
        device_id: int | None = None,
        lock_device: str | None = None,
    ) -> dict[str, Any]:
        # Prove every API-dispatched run passes the real worker allowlist and parser.
        validate_script_call(script, args)
        self.calls.append(
            {
                "run_id": run_id,
                "script": script,
                "args": list(args),
                "actor": actor,
                "title": title,
                "kind": kind,
                "fcr_id": fcr_id,
                "device_id": device_id,
                "lock_device": lock_device,
            }
        )
        return {
            "run_id": run_id,
            "workflow_id": f"script-{run_id}",
            "channel": f"gai:run:{run_id}",
        }


class _NoopNetBoxReader(NetBoxDeviceReaderProtocol):
    def get_device_ipam(self, netbox_device_id: int | None) -> Any:
        raise NotImplementedError

    def get_device_sites(self) -> dict[str, str]:
        return {"fw-dc1-edge01": "DC1"}


def _build_env(tmp_path: pathlib.Path) -> tuple[TestClient, FakeActionStore, FakeActionRunner, KeyPair, RecordingAuditWriter]:
    kp = KeyPair.generate("kid-actions")
    jwks_server = MockJwksServer([kp])
    jwks = JwksClient(
        "https://auth.example.com/realms/gai/protocol/openid-connect/certs",
        http_client=None,
    )
    # Use transport from tests/api/conftest style:
    import httpx
    jwks = JwksClient(
        "https://auth.example.com/realms/gai/protocol/openid-connect/certs",
        http_client=httpx.Client(transport=httpx.MockTransport(jwks_server.handle)),
    )
    store = FakeActionStore(tmp_path)
    os.environ["GAI_WORKER_ALLOWED_ROOTS"] = str(tmp_path)
    runner = FakeActionRunner()
    audit_writer = RecordingAuditWriter()
    cfg = ApiSettings(
        oidc_issuer="https://auth.example.com/realms/gai",
        oidc_jwks_url="https://auth.example.com/realms/gai/protocol/openid-connect/certs",
        jobs_output_dir=str(store.output_dir),
        jobs_uploads_dir=str(store.uploads_dir),
        metrics_enabled=False,
    )
    app = create_app(
        cfg,
        jwks_client=jwks,
        audit_writer=audit_writer,
        readiness_checker=ConfigurableReadinessChecker(),
        read_store=store,
        netbox_reader=_NoopNetBoxReader(),
    )
    app.state.action_runner = runner
    return TestClient(app), store, runner, kp, audit_writer


@pytest.mark.parametrize("role_label,token_roles", ALL_ROLES_AND_NONE)
def test_action_routes_rbac_across_all_roles(
    tmp_path: pathlib.Path,
    role_label: str,
    token_roles: tuple[str, ...],
) -> None:
    client, _store, _runner, kp, _audit = _build_env(tmp_path)
    tok = kp.mint_token(username=f"user.{role_label}", roles=list(token_roles))
    headers = {"Authorization": f"Bearer {tok}"}

    perms = ROLE_PERMISSIONS[Role(token_roles[0])] if token_roles else frozenset()

    r_dup = client.get("/api/v1/fcrs/check-duplicate", params={"gnoc_cr_number": "GNOC-CR-999"}, headers=headers)
    assert r_dup.status_code == (200 if Permission.FCR_SUBMIT in perms else 403)

    r_analyse = client.post("/api/v1/fcrs/1/analyse", json={}, headers=headers)
    assert r_analyse.status_code == (202 if Permission.FCR_ANALYSE in perms else 403)

    r_sync = client.post("/api/v1/devices/1/sync", json={}, headers=headers)
    assert r_sync.status_code == (202 if Permission.NETBOX_SYNC in perms else 403)

    r_flow = client.post(
        "/api/v1/flow-check",
        json={"source": "192.0.2.10", "destination": "198.51.100.20", "service": "tcp/443", "device_id": 1},
        headers=headers,
    )
    assert r_flow.status_code == (202 if Permission.FLOW_CHECK in perms else 403)

    r_zip = client.get("/api/v1/fcrs/1/evidence.zip", headers=headers)
    assert r_zip.status_code == (200 if Permission.FCR_READ in perms else 403)


def test_upload_happy_path_prefill_duplicate_and_refusals(tmp_path: pathlib.Path) -> None:
    client, store, runner, kp, audit = _build_env(tmp_path)
    tok = kp.mint_token(username="alice.engineer", roles=["gai-engineer"])
    headers = {"Authorization": f"Bearer {tok}"}

    docx_bytes = _make_docx()
    eml_bytes = b"From: hod@example.com\r\nSubject: Approved\r\nDate: Mon, 30 Nov 2026 09:00:00 +0000\r\n\r\nOK\r\n"

    # 1. Word preview returns prefill.
    prev = client.post(
        "/api/v1/fcrs/preview-word",
        files={"word_file": ("FCR-8100.docx", docx_bytes, "application/octet-stream")},
        headers=headers,
    )
    assert prev.status_code == 200
    assert prev.json()["business_reason"] == "Allow web partner API"
    assert prev.json()["rule_owner"] == "App Team Owner"
    assert prev.json()["access_until"] == "2027-08-01"

    # 2. Macro docx refused.
    bad_macro = client.post(
        "/api/v1/fcrs/preview-word",
        files={"word_file": ("macro.docx", _make_docx(with_vba=True), "application/octet-stream")},
        headers=headers,
    )
    assert bad_macro.status_code == 422
    assert "macro" in bad_macro.json()["detail"].lower()

    # 3. Renamed .exe refused.
    bad_exe = client.post(
        "/api/v1/fcrs/upload",
        data={
            "sd_ticket": "SD-8100",
            "email_subject": "Approved access",
            "gcr_number": "GCR-8100",
            "gnoc_cr_number": "GNOC-CR-8100",
            "business_reason": "Partner access",
            "rule_owner": "Owner",
        },
        files=[
            ("word_file", ("evil.docx", b"MZ\x90\x00" + b"\x00" * 64, "application/octet-stream")),
            ("approval_emails", ("hod.eml", eml_bytes, "message/rfc822")),
        ],
        headers=headers,
    )
    assert bad_exe.status_code == 422

    # 4. Duplicate GNOC CR refused with link to existing FCR #1.
    dup = client.post(
        "/api/v1/fcrs/upload",
        data={
            "sd_ticket": "SD-8100",
            "email_subject": "Approved access",
            "gcr_number": "GCR-8100",
            "gnoc_cr_number": "GNOC-CR-8001",
            "business_reason": "Partner access",
            "rule_owner": "Owner",
        },
        files=[
            ("word_file", ("FCR-8100.docx", docx_bytes, "application/octet-stream")),
            ("approval_emails", ("hod.eml", eml_bytes, "message/rfc822")),
        ],
        headers=headers,
    )
    assert dup.status_code == 409
    assert dup.json()["existing_fcr_id"] == 1

    # 5. Happy upload persists UUID files, calls intake, starts worker run, writes audit.
    ok_resp = client.post(
        "/api/v1/fcrs/upload",
        data={
            "sd_ticket": "SD-8100",
            "email_subject": "Approved access",
            "gcr_number": "GCR-8100",
            "gnoc_cr_number": "GNOC-CR-8100",
            "business_reason": "Partner access",
            "rule_owner": "Owner",
            "access_until": "2027-08-01",
            "notes": "Cutover on Sunday",
        },
        files=[
            ("word_file", ("FCR-8100.docx", docx_bytes, "application/octet-stream")),
            ("approval_emails", ("hod.eml", eml_bytes, "message/rfc822")),
        ],
        headers=headers,
    )
    assert ok_resp.status_code == 202
    body = ok_resp.json()
    assert body["fcr_id"] == 3
    assert body["run_id"]
    assert len(store.accepted_intakes) == 1
    assert len(runner.calls) == 1
    assert runner.calls[0]["script"] == "fcr-intake-plan.py"
    assert runner.calls[0]["fcr_id"] == 3
    # Uploaded files exist under UUID names in uploads_dir.
    for att in store.accepted_intakes[0].attachments:
        assert (store.uploads_dir / str(att.stored_name)).is_file()
    assert any(rec.action == "fcr.upload_submitted" for rec in audit.records)


def test_rerun_sync_busy_lock_and_flow_check(tmp_path: pathlib.Path) -> None:
    client, store, runner, kp, _audit = _build_env(tmp_path)
    tok = kp.mint_token(username="alice.engineer", roles=["gai-engineer"])
    headers = {"Authorization": f"Bearer {tok}"}

    # Re-run works identically for Jira-sourced FCR (#2).
    rerun = client.post("/api/v1/fcrs/2/analyse", json={}, headers=headers)
    assert rerun.status_code == 202
    assert runner.calls[-1]["script"] == "fcr-intake-plan.py"
    assert "--fcr-id" in runner.calls[-1]["args"]

    # Sync now dispatches netbox-devices-sync.py for device 1.
    sync_ok = client.post("/api/v1/devices/1/sync", json={}, headers=headers)
    assert sync_ok.status_code == 202
    assert runner.calls[-1]["script"] == "netbox-devices-sync.py"
    assert "--device" in runner.calls[-1]["args"]

    # Second sync while busy refuses with holder's name.
    store.active_device_lock = ActiveLockInfo(
        holder="bob.senior",
        run_id=str(uuid.uuid4()),
        kind="netbox_sync",
        started_at=datetime.datetime.now(datetime.UTC),
    )
    sync_busy = client.post("/api/v1/devices/1/sync", json={}, headers=headers)
    assert sync_busy.status_code == 409
    assert "bob.senior" in sync_busy.json()["detail"]

    # Flow check also refuses when device is busy, then succeeds once free.
    flow_busy = client.post(
        "/api/v1/flow-check",
        json={"source": "192.0.2.10", "destination": "198.51.100.20", "service": "tcp/443", "device_id": 1},
        headers=headers,
    )
    assert flow_busy.status_code == 409
    assert "bob.senior" in flow_busy.json()["detail"]

    store.active_device_lock = None
    # The API sees the jobs output folder read-only, so it must not create folders there itself.
    flow_dir = store.output_dir / "flow-checks"
    assert not flow_dir.exists()
    store.output_dir.chmod(0o555)
    try:
        flow_ok = client.post(
        "/api/v1/flow-check",
            json={"source": "192.0.2.10", "destination": "198.51.100.20", "service": "HTTPS", "device_id": 1},
            headers=headers,
        )
    finally:
        store.output_dir.chmod(0o755)
    assert flow_ok.status_code == 202, flow_ok.text
    assert not flow_dir.exists()
    assert runner.calls[-1]["script"] == "asa-fcr-coverage-check.py"
    assert "--proto" in runner.calls[-1]["args"]
    assert "443" in runner.calls[-1]["args"]


def test_evidence_zip_streams_manifest_hashes_and_references(tmp_path: pathlib.Path) -> None:
    client, _store, _runner, kp, audit = _build_env(tmp_path)
    tok = kp.mint_token(username="auditor1", roles=["gai-auditor"])
    resp = client.get("/api/v1/fcrs/1/evidence.zip", headers={"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 200
    assert resp.headers["content-disposition"].startswith("attachment;")
    assert resp.headers["x-content-type-options"] == "nosniff"

    with zipfile.ZipFile(io.BytesIO(resp.content), "r") as zf:
        names = set(zf.namelist())
        assert "manifest.json" in names
        assert "references.txt" in names
        refs = zf.read("references.txt").decode("utf-8")
        assert "SD-8001" in refs
        assert "GCR-8001" in refs
        assert "GNOC-CR-8001" in refs

        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        entries = manifest["files"]
        assert len(entries) >= 2
        for entry in entries:
            payload = zf.read(entry["path"])
            assert hashlib.sha256(payload).hexdigest() == entry["sha256"]
            assert len(payload) == entry["size"]

    assert any(rec.action == "file.downloaded" and rec.object_type == "fcr_evidence_zip" for rec in audit.records)


def test_allowlist_cannot_reach_unlisted_scripts_or_crafted_paths() -> None:
    assert "netbox-ipam-sync.py" not in ALLOWED_SCRIPTS
    assert "asa-change-apply.py" not in ALLOWED_SCRIPTS
    with pytest.raises(Exception) as exc_info:
        validate_script_call("fcr-intake-plan.py", ["--input", "/var/lib/gai-jobs/output/../../etc/passwd"])
    assert exc_info.value.error_type == "ScriptArgumentError"
    # An abbreviated path flag must not slip past the folder check.
    for crafted in (["--fcr-id", "1", "--out=/srv/elsewhere"], ["--fcr-id", "1", "--out", "/srv/elsewhere"]):
        with pytest.raises(Exception) as abbrev_info:
            validate_script_call("fcr-intake-plan.py", crafted)
        assert abbrev_info.value.error_type == "ScriptArgumentError"


def test_evidence_zip_filename_is_ascii_safe_for_any_fcr_number(tmp_path: pathlib.Path) -> None:
    client, store, _runner, kp, _audit = _build_env(tmp_path)
    store.fcrs[1] = store.fcrs[1].model_copy(update={"fcr_number": 'FCR\u2013801 "ok"\r\nX: y'})
    tok = kp.mint_token(username="auditor1", roles=["gai-auditor"])
    resp = client.get("/api/v1/fcrs/1/evidence.zip", headers={"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 200
    disposition = resp.headers["content-disposition"]
    assert disposition.isascii()
    assert disposition == 'attachment; filename="FCR_801_ok_X_y-evidence.zip"'


def test_word_fcr_upload_and_preview_accept_300_addresses_in_one_cell(tmp_path: pathlib.Path) -> None:
    """AUDIT-T5R-3: firewall FCRs with > 4,096 chars (300 addresses) in one cell are accepted."""
    from docx import Document

    client, _store, _runner, kp, _audit = _build_env(tmp_path)
    tok = kp.mint_token(username="alice.engineer", roles=["gai-engineer"])
    headers = {"Authorization": f"Bearer {tok}"}

    doc = Document()
    doc.add_paragraph("FCR Number: FCR-8200")
    doc.add_paragraph("Requested By: NetOps")
    doc.add_paragraph("Purpose: Partner access")
    table = doc.add_table(rows=2, cols=4)
    for idx, heading in enumerate(["Source IP", "Destination IP", "Port", "Action"]):
        table.rows[0].cells[idx].text = heading
    table.rows[1].cells[0].text = ", ".join(f"198.51.100.{i % 254 + 1}/32" for i in range(300))
    table.rows[1].cells[1].text = "203.0.113.10"
    table.rows[1].cells[2].text = "tcp/443"
    table.rows[1].cells[3].text = "permit"
    buf = io.BytesIO()
    doc.save(buf)
    docx_bytes = buf.getvalue()
    eml_bytes = b"From: hod@example.com\r\nSubject: Approved\r\nDate: Mon, 30 Nov 2026 09:00:00 +0000\r\n\r\nOK\r\n"

    prev = client.post(
        "/api/v1/fcrs/preview-word",
        files={"word_file": ("FCR-8200.docx", docx_bytes, "application/octet-stream")},
        headers=headers,
    )
    assert prev.status_code == 200, prev.text

    resp = client.post(
        "/api/v1/fcrs/upload",
        data={
            "sd_ticket": "SD-8200",
            "email_subject": "Approved access",
            "gcr_number": "GCR-8200",
            "gnoc_cr_number": "GNOC-CR-8200",
            "business_reason": "Partner access",
            "rule_owner": "Owner",
        },
        files=[
            ("word_file", ("FCR-8200.docx", docx_bytes, "application/octet-stream")),
            ("approval_emails", ("hod.eml", eml_bytes, "message/rfc822")),
        ],
        headers=headers,
    )
    assert resp.status_code == 202, resp.text


def test_word_fcr_upload_and_preview_return_4xx_on_5000_nested_elements(tmp_path: pathlib.Path) -> None:
    """AUDIT-T5R-4: ~5,000 nested elements return 422 (4xx), never HTTP 500."""
    client, _store, _runner, kp, _audit = _build_env(tmp_path)
    tok = kp.mint_token(username="alice.engineer", roles=["gai-engineer"])
    headers = {"Authorization": f"Bearer {tok}"}

    base_docx = _make_docx()
    depth = 2500
    deep = b"<w:p>" + b"<w:sdt><w:sdtContent>" * depth + b"</w:sdtContent></w:sdt>" * depth + b"</w:p>"
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(base_docx), "r") as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            raw = zin.read(item.filename)
            if item.filename == "word/document.xml":
                raw = raw.replace(b"</w:body>", deep + b"</w:body>", 1)
            zout.writestr(item.filename, raw)
    deep_docx = out.getvalue()
    eml_bytes = b"From: hod@example.com\r\nSubject: Approved\r\nDate: Mon, 30 Nov 2026 09:00:00 +0000\r\n\r\nOK\r\n"

    prev = client.post(
        "/api/v1/fcrs/preview-word",
        files={"word_file": ("deep.docx", deep_docx, "application/octet-stream")},
        headers=headers,
    )
    assert prev.status_code == 422

    up = client.post(
        "/api/v1/fcrs/upload",
        data={
            "sd_ticket": "SD-8201",
            "email_subject": "Approved access",
            "gcr_number": "GCR-8201",
            "gnoc_cr_number": "GNOC-CR-8201",
            "business_reason": "Partner access",
            "rule_owner": "Owner",
        },
        files=[
            ("word_file", ("deep.docx", deep_docx, "application/octet-stream")),
            ("approval_emails", ("hod.eml", eml_bytes, "message/rfc822")),
        ],
        headers=headers,
    )
    assert up.status_code == 422
