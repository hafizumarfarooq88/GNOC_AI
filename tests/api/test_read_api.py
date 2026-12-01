"""Offline API tests for WP-11 T3 read routes, RBAC, SSE replay, artifact safety, and search."""
from __future__ import annotations

import asyncio
import datetime
import hashlib
import json
import pathlib
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings
from gai.api.rbac import ROLE_PERMISSIONS, Permission, Role
from gai.api.read_store import (
    OPEN_FCR_EXCLUDED_STATUSES,
    ArtifactRecord,
    DashboardActivityItem,
    DashboardAlreadyAllowedMetrics,
    DashboardData,
    DashboardFailedRunsMetrics,
    DashboardFcrMetrics,
    DashboardIntakeToPlanMetrics,
    DashboardNetBoxSyncMetrics,
    DeviceDetailData,
    DeviceSummary,
    FcrAttachmentMeta,
    FcrDetailData,
    FcrListPage,
    FcrSummary,
    NetBoxDeviceIpam,
    ReadStoreProtocol,
    RunDetailData,
    RunListPage,
    RunReplayData,
    RunStepItem,
    RunStepLineItem,
    RunSummary,
    SearchHit,
    SnapshotDiffData,
    SnapshotItem,
    StoredAttachmentRecord,
    compute_server_week_start,
)
from gai.api.routes.devices import NetBoxDeviceReaderProtocol
from gai.api.sse import RunEventPubSubProtocol, SseConnectionTracker

from .helpers import ConfigurableReadinessChecker, KeyPair, RecordingAuditWriter

ALL_ROLES_AND_NONE: list[tuple[str, tuple[str, ...]]] = [
    (role.value, (role.value,)) for role in Role
] + [("ungrouped", ())]


class InMemoryReadStore(ReadStoreProtocol):
    """In-memory read store test double matching PostgresReadStore contracts."""

    def __init__(self, tmp_root: pathlib.Path) -> None:
        self.tmp_root = tmp_root
        now = datetime.datetime(2026, 11, 30, 12, 0, tzinfo=datetime.UTC)
        self.run_uuid = uuid.UUID("11111111-1111-4111-8111-111111111111")
        self.finished_run_uuid = uuid.UUID("22222222-2222-4222-8222-222222222222")
        self.race_run_uuid = uuid.UUID("33333333-3333-4333-8333-333333333333")

        self.fcrs: list[FcrSummary] = [
            FcrSummary(
                id=1,
                source="word_upload",
                jira_key=None,
                jira_url=None,
                sd_ticket="SD-101",
                email_subject="Approved partner portal HTTPS",
                gcr_number="GCR-101",
                gnoc_cr_number="GNOC-CR-101",
                uploaded_by="alice@example.com",
                fcr_number="FCR-2001",
                summary="Partner web access",
                requester="Web Team",
                status="awaiting_approval",
                priority="Normal",
                business_reason="Customer portal v2 launch",
                rule_owner="Web Platform Owner",
                access_until=datetime.date(2027, 1, 31),
                received_at=now,
                closed_at=None,
                devices=["fw-dc1-edge01"],
                sites=["DC1"],
                flow_count=2,
            ),
            FcrSummary(
                id=2,
                source="jira",
                jira_key="GNOC-202",
                jira_url="https://jira.example.com/browse/GNOC-202",
                sd_ticket="SD-202",
                email_subject=None,
                gcr_number="GCR-202",
                gnoc_cr_number="GNOC-CR-202",
                uploaded_by=None,
                fcr_number="FCR-2002",
                summary="Partner DB sync",
                requester="Data Team",
                status="received",
                priority="High",
                business_reason="Reporting feed",
                rule_owner="Data Owner",
                access_until=None,
                received_at=now - datetime.timedelta(days=2),
                closed_at=None,
                devices=["fw-dc2-edge01"],
                sites=["DC2"],
                flow_count=1,
            ),
        ]

        self.valid_art_path = tmp_root / "FCR-2001" / "fw-dc1-edge01" / "review.md"
        self.valid_art_path.parent.mkdir(parents=True, exist_ok=True)
        self.valid_art_bytes = b"# FCR-2001 review pack\nEverything verified.\n"
        self.valid_art_path.write_bytes(self.valid_art_bytes)
        self.valid_sha = hashlib.sha256(self.valid_art_bytes).hexdigest()

        self.tampered_art_path = tmp_root / "FCR-2001" / "fw-dc1-edge01" / "tampered.txt"
        self.tampered_art_path.write_bytes(b"original content\n")
        self.tampered_recorded_sha = hashlib.sha256(b"original content\n").hexdigest()
        # Overwrite on disk to simulate post-recording tampering.
        self.tampered_art_path.write_bytes(b"TAMPERED BY SOMEONE ELSE\n")

        self.escape_outside = tmp_root.parent / "secret_outside.txt"
        self.escape_outside.write_bytes(b"top secret outside root\n")
        self.symlink_art = tmp_root / "FCR-2001" / "escape_link.txt"
        if not self.symlink_art.exists():
            self.symlink_art.symlink_to(self.escape_outside)

        self.artifacts: dict[int, ArtifactRecord] = {
            1: ArtifactRecord(
                id=1,
                run_id=str(self.run_uuid),
                kind="review",
                path=str(self.valid_art_path.relative_to(tmp_root)),
                sha256=self.valid_sha,
                size=len(self.valid_art_bytes),
                created_at=now,
            ),
            2: ArtifactRecord(
                id=2,
                run_id=str(self.run_uuid),
                kind="config",
                path=str(self.tampered_art_path.relative_to(tmp_root)),
                sha256=self.tampered_recorded_sha,
                size=len(b"original content\n"),
                created_at=now,
            ),
            3: ArtifactRecord(
                id=3,
                run_id=str(self.run_uuid),
                kind="log",
                path="../../etc/passwd",
                sha256="a" * 64,
                size=10,
                created_at=now,
            ),
            4: ArtifactRecord(
                id=4,
                run_id=str(self.run_uuid),
                kind="log",
                path=str(self.symlink_art.relative_to(tmp_root)),
                sha256="b" * 64,
                size=10,
                created_at=now,
            ),
        }

        self.run_lines: dict[str, list[RunStepLineItem]] = {
            str(self.run_uuid): [
                RunStepLineItem(id=1, step_id=1, seq=1, logged_at=now, text="step 1 started"),
                RunStepLineItem(id=2, step_id=1, seq=2, logged_at=now, text="collected interfaces"),
                RunStepLineItem(id=3, step_id=1, seq=3, logged_at=now, text="coverage ok"),
            ],
            str(self.finished_run_uuid): [
                RunStepLineItem(id=10, step_id=2, seq=1, logged_at=now, text="finished line 1"),
                RunStepLineItem(id=11, step_id=2, seq=2, logged_at=now, text="finished line 2"),
            ],
            str(self.race_run_uuid): [
                RunStepLineItem(id=20, step_id=3, seq=1, logged_at=now, text="race line 1"),
                RunStepLineItem(id=21, step_id=3, seq=2, logged_at=now, text="race line 2"),
            ],
        }
        self.run_finished_flags: dict[str, bool] = {
            str(self.run_uuid): False,
            str(self.finished_run_uuid): True,
            str(self.race_run_uuid): False,
        }
        self.on_before_replay: dict[str, Any] = {}

        snap1 = tmp_root / "snapshots" / "snap1.cfg"
        snap2 = tmp_root / "snapshots" / "snap2.cfg"
        snap1.parent.mkdir(parents=True, exist_ok=True)
        snap1_txt = "interface Ethernet1/1\n nameif inside\n"
        snap2_txt = (
            "interface Ethernet1/1\n nameif inside\naccess-list inside_in extended permit tcp any host 198.51.100.20 eq 443\n"
        )
        snap1.write_text(snap1_txt, encoding="utf-8")
        snap2.write_text(snap2_txt, encoding="utf-8")
        self.snapshots = [
            SnapshotItem(
                id=10,
                device_id=1,
                source="asa_cli",
                taken_at=now - datetime.timedelta(days=1),
                storage_path="snap1.cfg",
                sha256=hashlib.sha256(snap1_txt.encode("utf-8")).hexdigest(),
                size_bytes=snap1.stat().st_size,
                versions={"asa": "9.16"},
                created_at=now - datetime.timedelta(days=1),
            ),
            SnapshotItem(
                id=11,
                device_id=1,
                source="asa_cli",
                taken_at=now,
                storage_path="snap2.cfg",
                sha256=hashlib.sha256(snap2_txt.encode("utf-8")).hexdigest(),
                size_bytes=snap2.stat().st_size,
                versions={"asa": "9.16"},
                created_at=now,
            ),
        ]

    def list_fcrs(
        self,
        *,
        status: str | None = None,
        source: str | None = None,
        device: str | None = None,
        site: str | None = None,
        site_devices: list[str] | None = None,
        requester: str | None = None,
        date_from: datetime.date | None = None,
        date_to: datetime.date | None = None,
        open_only: bool = False,
        sort: str = "received_at_desc",
        limit: int = 50,
        offset: int = 0,
        cursor: int | None = None,
    ) -> FcrListPage:
        items = list(self.fcrs)
        if status:
            items = [f for f in items if f.status == status]
        if open_only:
            items = [f for f in items if f.status not in OPEN_FCR_EXCLUDED_STATUSES]
        if source:
            items = [f for f in items if f.source == source]
        if device:
            items = [f for f in items if device in f.devices]
        if site:
            items = [
                f
                for f in items
                if site in f.sites or (site_devices and any(d in site_devices for d in f.devices))
            ]
        if requester:
            items = [f for f in items if f.requester and requester.lower() in f.requester.lower()]
        if date_from:
            items = [f for f in items if f.received_at.date() >= date_from]
        if date_to:
            items = [f for f in items if f.received_at.date() <= date_to]
        if cursor is not None:
            items = [f for f in items if f.id < cursor]
        if sort == "id_asc":
            items.sort(key=lambda x: x.id)
        elif sort == "received_at_asc":
            items.sort(key=lambda x: (x.received_at, x.id))
        else:
            items.sort(key=lambda x: (x.received_at, x.id), reverse=True)
        total = len(items)
        sliced = [
            f.model_copy(
                update={
                    "has_running_run": (
                        f.id == 1 and not self.run_finished_flags.get(str(self.run_uuid), True)
                    ),
                    "active_run_id": (
                        str(self.run_uuid)
                        if f.id == 1 and not self.run_finished_flags.get(str(self.run_uuid), True)
                        else None
                    ),
                }
            )
            for f in items[offset : offset + limit]
        ]
        return FcrListPage(items=sliced, total=total, limit=limit, offset=offset)

    def get_fcr_detail(self, fcr_id: int) -> FcrDetailData | None:
        match = next((f for f in self.fcrs if f.id == fcr_id), None)
        if match is None:
            return None
        match = match.model_copy(
            update={
                "has_running_run": (
                    fcr_id == 1 and not self.run_finished_flags.get(str(self.run_uuid), True)
                ),
                "active_run_id": (
                    str(self.run_uuid)
                    if fcr_id == 1 and not self.run_finished_flags.get(str(self.run_uuid), True)
                    else None
                ),
            }
        )
        return FcrDetailData(
            fcr=match,
            intents=[
                {
                    "id": 1,
                    "version": 1,
                    "schema_version": "1",
                    "status": "draft",
                    "created_by": "intake",
                    "created_at": match.received_at.isoformat(),
                    "intent": {
                        "fcr_id": match.fcr_number or match.jira_key,
                        "flows": [
                            {
                                "row": 1,
                                "source": "192.0.2.10",
                                "destination": "198.51.100.20",
                                "protocol": "tcp",
                                "port": "443",
                            }
                        ],
                    },
                }
            ],
            flows_with_verdicts=[
                {
                    "row": 1,
                    "source": "192.0.2.10",
                    "destination": "198.51.100.20",
                    "protocol": "tcp",
                    "port": "443",
                    "verdicts": [
                        {
                            "device_id": 1,
                            "device_name": "fw-dc1-edge01",
                            "engine": "asa_engine",
                            "verdict": "uncovered",
                            "result": {"acl": "inside_in"},
                        }
                    ],
                }
            ],
            plans=[],
            runs=[],
            attachments=[
                FcrAttachmentMeta(
                    id=1,
                    kind="fcr_word",
                    original_name="FCR-2001.docx",
                    media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    size=4096,
                    sha256="a" * 64,
                    uploaded_by="alice@example.com",
                    uploaded_at=match.received_at,
                )
            ],
        )

    def get_run_detail(self, run_id: str) -> RunDetailData | None:
        if run_id not in self.run_lines:
            return None
        finished = self.run_finished_flags[run_id]
        now = datetime.datetime(2026, 11, 30, 12, 0, tzinfo=datetime.UTC)
        return RunDetailData(
            id=run_id,
            workflow_id=None,
            kind="fcr_device",
            parent_run_id=None,
            fcr_id=1,
            device_id=1,
            device_name="fw-dc1-edge01",
            started_at=now,
            finished_at=now if finished else None,
            status="ok" if finished else "running",
            trigger="timer",
            actor="fcr-inbox-poll",
            summary={"ok": True} if finished else {},
            collector_run_id=None,
            recorded=True,
            steps=[
                RunStepItem(
                    id=1,
                    step_no=1,
                    title="Discover config",
                    script="asa-firewall-config-collect.py",
                    command_line="scripts/asa-firewall-config-collect.py",
                    started_at=now,
                    finished_at=now if finished else None,
                    status="ok" if finished else "running",
                    result={"ok": True} if finished else None,
                )
            ],
            artifacts=[self.artifacts[1]],
        )

    def list_runs(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        fcr_id: int | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> RunListPage:
        now = datetime.datetime(2026, 11, 30, 12, 0, tzinfo=datetime.UTC)
        rows = [
            RunSummary(
                id=str(self.run_uuid),
                kind="fcr_device",
                parent_run_id=None,
                fcr_id=1,
                fcr_number="FCR-2001",
                device_id=1,
                device_name="fw-dc1-edge01",
                started_at=now,
                finished_at=now if self.run_finished_flags[str(self.run_uuid)] else None,
                status="ok" if self.run_finished_flags[str(self.run_uuid)] else "running",
                trigger="timer",
                actor="fcr-inbox-poll",
                summary={"ok": True} if self.run_finished_flags[str(self.run_uuid)] else {},
                recorded=True,
            ),
            RunSummary(
                id=str(self.finished_run_uuid),
                kind="fcr_inbox",
                parent_run_id=None,
                fcr_id=2,
                fcr_number="GNOC-42",
                device_id=None,
                device_name=None,
                started_at=now - datetime.timedelta(minutes=5),
                finished_at=now - datetime.timedelta(minutes=4),
                status="ok",
                trigger="portal",
                actor="alice.engineer",
                summary={"ok": True},
                recorded=True,
            ),
        ]
        if status:
            rows = [r for r in rows if r.status == status]
        if kind:
            rows = [r for r in rows if r.kind == kind]
        if fcr_id is not None:
            rows = [r for r in rows if r.fcr_id == fcr_id]
        total = len(rows)
        return RunListPage(
            items=rows[offset : offset + limit],
            total=total,
            limit=limit,
            offset=offset,
        )

    def get_run_replay(self, run_id: str, *, after_seq: int = 0) -> RunReplayData | None:
        cb = self.on_before_replay.pop(run_id, None)
        if cb is not None:
            cb()
        if run_id not in self.run_lines:
            return None
        finished = self.run_finished_flags[run_id]
        lines = [ln for ln in self.run_lines[run_id] if ln.seq > after_seq]
        return RunReplayData(
            run_id=run_id,
            status="ok" if finished else "running",
            finished=finished,
            summary={"ok": True} if finished else {},
            lines=lines,
        )

    def get_artifact(self, artifact_id: int) -> ArtifactRecord | None:
        return self.artifacts.get(artifact_id)

    def get_fcr_attachment(self, fcr_id: int, attachment_id: int) -> StoredAttachmentRecord | None:
        if fcr_id != 1 or attachment_id not in (1, 2):
            return None
        uploads_dir = self.tmp_root / "uploads"
        uploads_dir.mkdir(parents=True, exist_ok=True)
        good_uuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        tampered_uuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        good_bytes = b"PK\x03\x04synthetic-word-attachment"
        (uploads_dir / good_uuid).write_bytes(good_bytes)
        (uploads_dir / tampered_uuid).write_bytes(b"tampered-attachment")
        now = datetime.datetime(2026, 11, 30, 12, 0, tzinfo=datetime.UTC)
        if attachment_id == 1:
            return StoredAttachmentRecord(
                id=1,
                fcr_id=1,
                kind="fcr_word",
                original_name="FCR-2001.docx",
                stored_name=good_uuid,
                media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                size=len(good_bytes),
                sha256=hashlib.sha256(good_bytes).hexdigest(),
                uploaded_by="alice@example.com",
                uploaded_at=now,
            )
        return StoredAttachmentRecord(
            id=2,
            fcr_id=1,
            kind="fcr_word",
            original_name="FCR-2001-tampered.docx",
            stored_name=tampered_uuid,
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            size=19,
            sha256="0" * 64,
            uploaded_by="alice@example.com",
            uploaded_at=now,
        )

    def list_devices(
        self,
        *,
        site: str | None = None,
        site_devices: list[str] | None = None,
        platform: str | None = None,
        limit: int = 100,
    ) -> list[DeviceSummary]:
        items = [
            DeviceSummary(
                id=1,
                name="fw-dc1-edge01",
                platform="asa",
                role="perimeter",
                site="DC1",
                mgmt_host="192.0.2.1",
                manager_id=None,
                manager_name=None,
                ha_mode="standalone",
                netbox_id=42,
                enabled=True,
                smart_status="AUTHORIZED",
                capabilities=["BASE"],
                last_collected_at=datetime.datetime(2026, 11, 30, 12, 0, tzinfo=datetime.UTC),
            )
        ]
        if site:
            items = [
                d for d in items if d.site == site or (site_devices and d.name in site_devices)
            ]
        if platform:
            items = [d for d in items if d.platform == platform]
        return items[:limit]

    def get_device_detail(self, device_id: int) -> DeviceDetailData | None:
        devs = self.list_devices()
        dev = next((d for d in devs if d.id == device_id), None)
        if dev is None:
            return None
        return DeviceDetailData(
            device=dev,
            snapshots=self.snapshots,
            netbox=NetBoxDeviceIpam(available=False, interfaces=[], prefixes=[]),
        )

    def list_device_snapshots(self, device_id: int, *, limit: int = 100) -> list[SnapshotItem] | None:
        if device_id != 1:
            return None
        return self.snapshots[:limit]

    def get_snapshot_diff(
        self,
        device_id: int,
        from_id: int,
        to_id: int,
        *,
        snapshots_root: pathlib.Path,
        max_bytes: int = 5 * 1024 * 1024,
    ) -> SnapshotDiffData | None:
        from gai.api.snapshot_diff import (
            compute_unified_diff_and_added_lines,
            read_verified_snapshot_text,
        )

        if device_id != 1:
            return None
        s1 = next((s for s in self.snapshots if s.id == from_id), None)
        s2 = next((s for s in self.snapshots if s.id == to_id), None)
        if s1 is None or s2 is None:
            return None
        t1 = read_verified_snapshot_text(
            s1.storage_path,
            s1.sha256,
            snapshots_root=snapshots_root,
            max_bytes=max_bytes,
            snapshot_id=s1.id,
        )
        t2 = read_verified_snapshot_text(
            s2.storage_path,
            s2.sha256,
            snapshots_root=snapshots_root,
            max_bytes=max_bytes,
            snapshot_id=s2.id,
        )
        diff_text, added, removed, _ = compute_unified_diff_and_added_lines(
            t1, t2, from_label=f"snapshot-{s1.id}", to_label=f"snapshot-{s2.id}"
        )
        return SnapshotDiffData(
            device_id=device_id,
            from_snapshot=s1,
            to_snapshot=s2,
            added_lines=added,
            removed_lines=removed,
            diff=diff_text,
            from_content=t1,
            to_content=t2,
            attributions=[],
        )

    def search(self, query: str, *, limit: int = 25) -> list[SearchHit]:
        ql = query.lower()
        hits: list[SearchHit] = []
        for f in self.fcrs:
            fields = " ".join(
                str(v)
                for v in (
                    f.fcr_number or "",
                    f.jira_key or "",
                    f.sd_ticket or "",
                    f.gcr_number or "",
                    f.gnoc_cr_number or "",
                    f.summary or "",
                )
            )
            if ql in fields.lower():
                hits.append(
                    SearchHit(
                        kind="fcr",
                        id=str(f.id),
                        title=f.fcr_number or f.jira_key or f"FCR-{f.id}",
                        subtitle=f.summary or "",
                        source=f.source,
                    )
                )
        for d in self.list_devices():
            if ql in d.name.lower() or ql in (d.mgmt_host or "").lower() or ql in (d.site or "").lower():
                hits.append(
                    SearchHit(
                        kind="device",
                        id=str(d.id),
                        title=d.name,
                        subtitle=f"{d.platform} · {d.site}",
                    )
                )
        if "192.0.2.10" in ql or "inside_permit" in ql:
            hits.append(
                SearchHit(
                    kind="fcr",
                    id="1",
                    title="FCR-2001",
                    subtitle="Matched rule / flow IP",
                    source="word_upload",
                )
            )
        return hits[:limit]

    def get_dashboard(
        self,
        *,
        username: str,
        email: str | None = None,
        netbox_sync_interval_minutes: int = 30,
        now: datetime.datetime | None = None,
    ) -> DashboardData:
        week_start, tz_label = compute_server_week_start(now)
        ref_now = now or datetime.datetime.now(datetime.UTC)
        week_date = week_start.date().isoformat()
        date_30d = (ref_now - datetime.timedelta(days=30)).date().isoformat()
        my = [
            f
            for f in self.fcrs
            if (f.uploaded_by and f.uploaded_by.lower() in {username.lower(), (email or "").lower()})
            or (f.requester and f.requester.lower() in {username.lower(), (email or "").lower()})
        ][:20]
        return DashboardData(
            fcrs=DashboardFcrMetrics(
                received_this_week=len(self.fcrs),
                week_start=week_start,
                server_timezone=tz_label,
                open_now=sum(1 for f in self.fcrs if f.status not in OPEN_FCR_EXCLUDED_STATUSES),
                open_now_exact=True,
                this_week_link=f"/changes?date_from={week_date}",
                open_now_link="/changes?open=true",
            ),
            already_allowed=DashboardAlreadyAllowedMetrics(
                numerator=0,
                denominator=len(self.fcrs),
                share=0.0 if self.fcrs else None,
                window_days=30,
                link=f"/changes?status=no_change_needed&date_from={date_30d}",
            ),
            median_intake_to_plan=DashboardIntakeToPlanMetrics(
                median_seconds=None,
                sample_count=0,
                window_days=30,
                link=f"/changes?date_from={date_30d}",
            ),
            failed_runs=DashboardFailedRunsMetrics(
                count_24h=0,
                window_hours=24,
                link="/runs?status=failed",
            ),
            netbox_sync=DashboardNetBoxSyncMetrics(
                status="not_yet",
                interval_minutes=netbox_sync_interval_minutes,
                link="/firewalls",
            ),
            recent_activity=[
                DashboardActivityItem(
                    kind="fcr_status",
                    id=f"fcr-{f.id}",
                    occurred_at=f.received_at,
                    status=f.status,
                    title=f.fcr_number or f.jira_key or f"FCR-{f.id}",
                    subtitle=f.summary or "",
                    fcr_id=f.id,
                    fcr_number=f.fcr_number,
                    link=f"/changes/{f.id}",
                )
                for f in self.fcrs[:20]
            ],
            my_fcrs=my,
        )


class FakePubSubQueue(RunEventPubSubProtocol):
    """Deterministic async pubsub test double simulating Valkey Subscribe -> Replay -> Live races."""

    def __init__(self, queued: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self.queued = queued or {}
        self.subscribed_channels: list[str] = []

    async def subscribe(self, channel: str) -> AsyncIterator[dict[str, Any] | None]:
        self.subscribed_channels.append(channel)
        events = list(self.queued.get(channel, []))

        async def _gen() -> AsyncIterator[dict[str, Any] | None]:
            for item in events:
                await asyncio.sleep(0)
                yield item

        return _gen()


class FakeNetBoxReader(NetBoxDeviceReaderProtocol):
    """Fake NetBox reader returning SANITIZED RFC 5737 data cleanly."""

    def get_device_ipam(self, netbox_device_id: int | None) -> NetBoxDeviceIpam:
        return NetBoxDeviceIpam(
            available=True,
            interfaces=[{"name": "inside", "enabled": True, "ip_addresses": ["192.0.2.1/24"]}],
            prefixes=[{"prefix": "192.0.2.0/24", "status": "active", "vlan": 100}],
        )

    def get_device_sites(self) -> dict[str, str]:
        return {"fw-dc1-edge01": "DC1"}


def _build_harness(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    *,
    sse_events: dict[str, list[dict[str, Any]]] | None = None,
    max_sse_conns: int = 5,
    max_sse_duration: float = 5.0,
) -> tuple[TestClient, InMemoryReadStore, FakePubSubQueue, SseConnectionTracker]:
    store = InMemoryReadStore(tmp_path)
    pubsub = FakePubSubQueue(sse_events)
    tracker = SseConnectionTracker(max_per_user=max_sse_conns)
    cfg = api_settings.model_copy(
        update={
            "jobs_output_dir": str(tmp_path),
            "jobs_uploads_dir": str(tmp_path / "uploads"),
            "snapshots_dir": str(tmp_path / "snapshots"),
            "sse_max_duration_seconds": max_sse_duration,
            "sse_keepalive_seconds": 0.05,
        }
    )
    app: FastAPI = create_app(
        settings=cfg,
        jwks_client=jwks_client,
        audit_writer=audit_spy,
        readiness_checker=readiness_checker,
        read_store=store,
        run_pubsub=pubsub,
        netbox_reader=FakeNetBoxReader(),
        sse_tracker=tracker,
    )
    return TestClient(app), store, pubsub, tracker


@pytest.mark.parametrize("role_label,token_roles", ALL_ROLES_AND_NONE)
@pytest.mark.parametrize(
    "path,required_perm",
    [
        ("/api/v1/fcrs", Permission.FCR_READ),
        ("/api/v1/fcrs/1", Permission.FCR_READ),
        ("/api/v1/fcrs/1/attachments/1", Permission.FCR_READ),
        ("/api/v1/runs", Permission.FCR_READ),
        ("/api/v1/runs/22222222-2222-4222-8222-222222222222", Permission.FCR_READ),
        ("/api/v1/runs/22222222-2222-4222-8222-222222222222/events", Permission.FCR_READ),
        ("/api/v1/artifacts/1", Permission.FCR_READ),
        ("/api/v1/devices", Permission.DEVICE_READ),
        ("/api/v1/devices/1", Permission.DEVICE_READ),
        ("/api/v1/devices/1/snapshots", Permission.DEVICE_READ),
        ("/api/v1/devices/1/diff?from=10&to=11", Permission.DEVICE_READ),
        ("/api/v1/search?q=FCR", Permission.FCR_READ),
    ],
)
def test_read_api_per_role_rbac_across_all_seven_roles(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    primary_keypair: KeyPair,
    role_label: str,
    token_roles: tuple[str, ...],
    path: str,
    required_perm: Permission,
) -> None:
    client, _, _, _ = _build_harness(tmp_path, api_settings, jwks_client, audit_spy, readiness_checker)
    with client:
        assert client.get(path).status_code == 401

        tok = primary_keypair.mint_token(username=f"user.{role_label}", roles=list(token_roles))
        resp = client.get(path, headers={"Authorization": f"Bearer {tok}"})
        allowed = bool(token_roles) and required_perm in ROLE_PERMISSIONS[Role(token_roles[0])]
        assert resp.status_code == (200 if allowed else 403)


def test_fcrs_list_filters_paging_and_detail_fields(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    primary_keypair: KeyPair,
) -> None:
    client, _, _, _ = _build_harness(tmp_path, api_settings, jwks_client, audit_spy, readiness_checker)
    tok = primary_keypair.mint_token(roles=["gai-engineer"])
    headers = {"Authorization": f"Bearer {tok}"}
    with client:
        r = client.get("/api/v1/fcrs?source=word_upload&device=fw-dc1-edge01&site=DC1", headers=headers)
        assert r.status_code == 200
        body = r.json()
        assert body["total"] == 1
        assert body["items"][0]["sd_ticket"] == "SD-101"
        assert body["items"][0]["gnoc_cr_number"] == "GNOC-CR-101"

        # Max page size 200 enforced.
        assert client.get("/api/v1/fcrs?limit=201", headers=headers).status_code == 422

        detail = client.get("/api/v1/fcrs/1", headers=headers)
        assert detail.status_code == 200
        d = detail.json()
        assert d["fcr"]["source"] == "word_upload"
        assert len(d["intents"]) == 1
        assert len(d["flows_with_verdicts"]) == 1
        assert len(d["attachments"]) == 1

        assert client.get("/api/v1/fcrs/999999", headers=headers).status_code == 404


def test_sse_reconnect_last_event_id_deduplicates_and_finishes_cleanly(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    primary_keypair: KeyPair,
) -> None:
    """SSE subscribes first, replays lines > Last-Event-ID, drops live duplicates, and handles mid-replay finish."""
    run_id = "11111111-1111-4111-8111-111111111111"
    race_id = "33333333-3333-4333-8333-333333333333"
    queued = {
        f"gai:run:{run_id}": [
            {"seq": 2, "type": "line", "run_id": run_id, "text": "collected interfaces"},
            {"seq": 3, "type": "line", "run_id": run_id, "text": "coverage ok"},
            {"seq": 4, "type": "line", "run_id": run_id, "text": "live step 4"},
            {"seq": 5, "type": "result", "run_id": run_id, "ok": True, "exit_code": 0, "text": "done"},
        ],
        f"gai:run:{race_id}": [
            {"seq": 1, "type": "line", "run_id": race_id, "text": "race line 1"},
            {"seq": 2, "type": "line", "run_id": race_id, "text": "race line 2"},
            {"seq": 3, "type": "result", "run_id": race_id, "ok": True, "exit_code": 0, "text": "done"},
        ],
    }
    client, store, pubsub, tracker = _build_harness(
        tmp_path,
        api_settings,
        jwks_client,
        audit_spy,
        readiness_checker,
        sse_events=queued,
        max_sse_conns=1,
    )
    tok = primary_keypair.mint_token(roles=["gai-engineer"])
    headers = {"Authorization": f"Bearer {tok}"}

    with client:
        # 1. Reconnect with Last-Event-ID=1 on active run -> receives seq 2, 3 (DB), 4 (live), result (5), NO duplicate 2/3.
        resp = client.get(
            f"/api/v1/runs/{run_id}/events",
            headers={**headers, "Last-Event-ID": "1"},
        )
        assert resp.status_code == 200
        data_lines = [
            json.loads(line[6:])
            for line in resp.text.splitlines()
            if line.startswith("data: ")
        ]
        line_seqs = [d["seq"] for d in data_lines if d["kind"] == "line"]
        assert line_seqs == [2, 3, 4]
        assert data_lines[-1]["kind"] == "result"
        assert f"gai:run:{run_id}" in pubsub.subscribed_channels
        assert tracker.active_count("alice.engineer") == 0

        # 2. Finished run replays all lines and closes immediately without duplicate.
        fin_resp = client.get(
            "/api/v1/runs/22222222-2222-4222-8222-222222222222/events",
            headers=headers,
        )
        assert fin_resp.status_code == 200
        fin_events = [json.loads(line[6:]) for line in fin_resp.text.splitlines() if line.startswith("data: ")]
        assert [e["seq"] for e in fin_events if e["kind"] == "line"] == [1, 2]
        assert fin_events[-1]["kind"] == "result"

        # 3. Race: run finishes BETWEEN subscribe and DB replay -> replays exact lines and emits one result, closes immediately.
        store.on_before_replay[race_id] = lambda: store.run_finished_flags.__setitem__(race_id, True)
        race_resp = client.get(f"/api/v1/runs/{race_id}/events", headers=headers)
        assert race_resp.status_code == 200
        race_events = [json.loads(line[6:]) for line in race_resp.text.splitlines() if line.startswith("data: ")]
        assert [e["seq"] for e in race_events if e["kind"] == "line"] == [1, 2]
        assert sum(1 for e in race_events if e["kind"] == "result") == 1

        # 4. Per-user concurrent SSE connection cap returns 429 when slot held.
        assert tracker.try_acquire("alice.engineer") is True
        try:
            capped = client.get(f"/api/v1/runs/{run_id}/events", headers=headers)
            assert capped.status_code == 429
        finally:
            tracker.release("alice.engineer")


def test_artifact_download_sha256_tamper_traversal_and_audit(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    primary_keypair: KeyPair,
) -> None:
    client, store, _, _ = _build_harness(tmp_path, api_settings, jwks_client, audit_spy, readiness_checker)
    tok = primary_keypair.mint_token(roles=["gai-engineer"])
    headers = {"Authorization": f"Bearer {tok}"}

    with client:
        # 1. Valid artifact downloads cleanly, sets security headers, and records file.downloaded audit row.
        ok_resp = client.get("/api/v1/artifacts/1", headers=headers)
        assert ok_resp.status_code == 200
        assert ok_resp.content == store.valid_art_bytes
        assert "attachment" in ok_resp.headers["content-disposition"]
        assert ok_resp.headers["x-content-type-options"] == "nosniff"
        assert any(r.action == "file.downloaded" for r in audit_spy.records)

        # 2. Tampered file fails SHA-256 verification and audits artifact.integrity_failed.
        tampered = client.get("/api/v1/artifacts/2", headers=headers)
        assert tampered.status_code == 409
        assert "changed since it was recorded" in tampered.json()["detail"].lower()
        assert any(r.action == "artifact.integrity_failed" for r in audit_spy.records)

        # 3. Traversal ("..") and symlink escape are refused cleanly.
        assert client.get("/api/v1/artifacts/3", headers=headers).status_code in (400, 403)
        assert client.get("/api/v1/artifacts/4", headers=headers).status_code in (400, 403)

        # 4. Attachment download verifies SHA-256 and sets attachment + nosniff headers.
        att_ok = client.get("/api/v1/fcrs/1/attachments/1", headers=headers)
        assert att_ok.status_code == 200
        assert att_ok.content == b"PK\x03\x04synthetic-word-attachment"
        assert 'filename="FCR-2001.docx"' in att_ok.headers["content-disposition"]
        assert att_ok.headers["x-content-type-options"] == "nosniff"
        att_bad = client.get("/api/v1/fcrs/1/attachments/2", headers=headers)
        assert att_bad.status_code == 409
        assert "changed since it was recorded" in att_bad.json()["detail"].lower()
        assert any(r.action == "attachment.integrity_failed" for r in audit_spy.records)


def test_devices_netbox_snapshots_diff_and_search_injection_safety(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    primary_keypair: KeyPair,
) -> None:
    client, _, _, _ = _build_harness(tmp_path, api_settings, jwks_client, audit_spy, readiness_checker)
    tok = primary_keypair.mint_token(roles=["gai-engineer"])
    headers = {"Authorization": f"Bearer {tok}"}

    with client:
        devs = client.get("/api/v1/devices", headers=headers)
        assert devs.status_code == 200
        assert devs.json()[0]["name"] == "fw-dc1-edge01"

        detail = client.get("/api/v1/devices/1", headers=headers)
        assert detail.status_code == 200
        nb = detail.json()["netbox"]
        assert nb["available"] is True
        assert nb["interfaces"][0]["name"] == "inside"
        assert nb["prefixes"][0]["prefix"] == "192.0.2.0/24"

        snaps = client.get("/api/v1/devices/1/snapshots", headers=headers)
        assert snaps.status_code == 200 and len(snaps.json()) == 2

        diff = client.get("/api/v1/devices/1/diff?from=10&to=11", headers=headers)
        assert diff.status_code == 200
        assert diff.json()["added_lines"] >= 1
        assert "access-list inside_in" in diff.json()["diff"]

        # Search works and safely ignores/parameterizes SQL injection attempts + caps q length.
        s_ok = client.get("/api/v1/search?q=SD-101", headers=headers)
        assert s_ok.status_code == 200 and len(s_ok.json()["hits"]) == 1

        s_inj = client.get("/api/v1/search?q=' OR 1=1; DROP TABLE gai.fcrs; --", headers=headers)
        assert s_inj.status_code == 200
        assert s_inj.json()["hits"] == []

        assert client.get(f"/api/v1/search?q={'x' * 129}", headers=headers).status_code == 422


def test_runs_list_running_fcr_flag_and_cors_last_event_id(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    primary_keypair: KeyPair,
) -> None:
    """Recent/running runs endpoint, FCR active run metadata, and CORS Last-Event-ID header."""
    client, store, _, _ = _build_harness(tmp_path, api_settings, jwks_client, audit_spy, readiness_checker)
    tok = primary_keypair.mint_token(roles=["gai-engineer"])
    headers = {"Authorization": f"Bearer {tok}"}

    with client:
        # 1. GET /api/v1/runs supports status/kind/fcr_id filters & enforces limit <= 200.
        all_runs = client.get("/api/v1/runs?limit=10", headers=headers)
        assert all_runs.status_code == 200
        body = all_runs.json()
        assert body["total"] == 2
        assert body["items"][0]["status"] == "running"
        assert body["items"][0]["fcr_number"] == "FCR-2001"

        running_only = client.get("/api/v1/runs?status=running&fcr_id=1", headers=headers)
        assert running_only.status_code == 200
        assert running_only.json()["total"] == 1
        assert client.get("/api/v1/runs?limit=201", headers=headers).status_code == 422

        # 2. FCR list & detail carry has_running_run and active_run_id while run is running.
        fcrs_resp = client.get("/api/v1/fcrs", headers=headers)
        assert fcrs_resp.status_code == 200
        by_id = {item["id"]: item for item in fcrs_resp.json()["items"]}
        assert by_id[1]["has_running_run"] is True
        assert by_id[1]["active_run_id"] == str(store.run_uuid)
        assert by_id[2]["has_running_run"] is False
        assert by_id[2]["active_run_id"] is None

        # 3. Cross-origin SSE reconnect preflight permits Last-Event-ID.
        origin = api_settings.cors_origins[0]
        preflight = client.options(
            f"/api/v1/runs/{store.run_uuid}/events",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization, last-event-id",
            },
        )
        assert preflight.status_code == 200
        allow_headers = preflight.headers.get("access-control-allow-headers", "").lower()
        assert "last-event-id" in allow_headers
        assert "authorization" in allow_headers
