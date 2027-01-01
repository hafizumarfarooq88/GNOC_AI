"""Read-only API store models, protocol, and PostgreSQL implementation (least-privilege gai_api)."""
from __future__ import annotations

import datetime
import gzip
import hashlib
import json
import os
import pathlib
import queue
import threading
import time
import uuid
import zoneinfo
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from typing import Any, Literal, Protocol

import psycopg
from psycopg import sql
from pydantic import BaseModel, ConfigDict, Field

from gai.api._paths import resolve_safe_path as resolve_safe_path
from gai.api.snapshot_diff import (
    DiffLineAttribution,
    SnapshotIntegrityError,
    SnapshotMissingError,
    SnapshotTooLargeError,
    attribute_diff_lines,
    compute_unified_diff_and_added_lines,
    extract_diff_candidate_tokens,
    normalize_fcr_token,
    read_verified_snapshot_text,
)
from gai.config import get_settings
from gai.configstore.diff import (
    DiffHunk,
    SideBySideRow,
    diff_configs,
    extract_config_section,
    list_config_sections,
)
from gai.configstore.store import resolve_stored_path
from gai.device_selector import parse_selector
from gai.fcr.intake import FcrIntake, FcrIntakeResult
from gai.fcr.intake import accept_intake as db_accept_intake

FcrSortOrder = Literal[
    "received_at_desc",
    "received_at_asc",
    "status_asc",
    "status_desc",
    "id_desc",
    "id_asc",
]



def _like_escape(text: str) -> str:
    """Escape LIKE wildcards so user text matches literally (QA-H-23); use with ESCAPE '\\'."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _is_db_id(text: str) -> bool:
    """True for a plain ASCII number that fits a Postgres bigint (QA-H-15: '²' and 30 digits gave 500)."""
    return text.isascii() and text.isdigit() and len(text) <= 18


def parse_backup_job_ref(job_ref: str) -> int | str | None:
    """A backup job reference: the job number, its run id, or its workflow id ``backup-<run id>``.

    T12 lab gate D-3: the portal opens a job by the ``workflow_id`` the start call returns
    (``backup-<uuid>``), which the API used to answer with 404. Returns the job number (int), the
    canonical run id (str), or None when the reference is none of these.
    """
    clean = (job_ref or "").strip()
    if clean.startswith("backup-"):
        clean = clean[len("backup-"):]
    if not clean:
        return None
    if _is_db_id(clean):
        return int(clean)
    try:
        return str(uuid.UUID(clean))
    except ValueError:
        return None

class FcrSummary(BaseModel):
    """Unified FCR queue row independent of intake source."""

    model_config = ConfigDict(extra="forbid")

    id: int
    source: Literal["word_upload", "inbox", "jira"]
    jira_key: str | None = None
    jira_url: str | None = None
    sd_ticket: str | None = None
    email_subject: str | None = None
    gcr_number: str | None = None
    gnoc_cr_number: str | None = None
    uploaded_by: str | None = None
    fcr_number: str | None = None
    summary: str | None = None
    requester: str | None = None
    status: str
    priority: str | None = None
    business_reason: str | None = None
    rule_owner: str | None = None
    access_until: datetime.date | None = None
    notes: str | None = None
    received_at: datetime.datetime
    closed_at: datetime.datetime | None = None
    devices: list[str] = Field(default_factory=list)
    sites: list[str] = Field(default_factory=list)
    flow_count: int = 0
    has_running_run: bool = False
    active_run_id: str | None = None


class FcrListPage(BaseModel):
    """Bounded paginated list of FCRs."""

    model_config = ConfigDict(extra="forbid")

    items: list[FcrSummary]
    total: int
    total_exact: bool = True
    limit: int
    offset: int


class AttachmentEmailMetadata(BaseModel):
    """Sender/date/subject extracted in the worker for an uploaded approval email."""

    model_config = ConfigDict(extra="forbid")

    sender: str | None = None
    sent_at: str | None = None
    subject: str | None = None


class FcrAttachmentMeta(BaseModel):
    """Non-filesystem attachment metadata exposed by FCR detail."""

    model_config = ConfigDict(extra="forbid")

    id: int
    kind: Literal["fcr_word", "approval_email", "other"]
    original_name: str
    media_type: str
    size: int
    sha256: str
    uploaded_by: str
    uploaded_at: datetime.datetime
    email_metadata: AttachmentEmailMetadata | None = None


class DuplicateCheckResult(BaseModel):
    """Result of a live GNOC CR duplicate check."""

    model_config = ConfigDict(extra="forbid")

    duplicate: bool
    existing_fcr_id: int | None = None
    existing_source: str | None = None
    existing_ref: str | None = None
    existing_fcr_number: str | None = None
    existing_jira_key: str | None = None
    existing_gnoc_cr_number: str | None = None


class ActiveLockInfo(BaseModel):
    """Describes who holds an active job lock on a device or FCR."""

    model_config = ConfigDict(extra="forbid")

    device_id: int | None = None
    device_name: str | None = None
    run_id: str
    holder: str
    kind: str
    started_at: datetime.datetime | None = None


class StoredAttachmentRecord(FcrAttachmentMeta):
    """Server-side attachment record including generated UUID filename under uploads root."""

    fcr_id: int
    stored_name: str


class FcrDetailData(BaseModel):
    """Full FCR page payload: source references, intents, flows with verdicts, plans, runs, attachments."""

    model_config = ConfigDict(extra="forbid")

    fcr: FcrSummary
    intents: list[dict[str, Any]]
    flows_with_verdicts: list[dict[str, Any]]
    plans: list[dict[str, Any]]
    runs: list[dict[str, Any]]
    attachments: list[FcrAttachmentMeta]


class RunStepItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    step_no: int
    title: str
    script: str
    command_line: str
    started_at: datetime.datetime
    finished_at: datetime.datetime | None = None
    status: str
    result: dict[str, Any] | None = None


class RunStepLineItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    step_id: int | None = None
    seq: int
    logged_at: datetime.datetime
    text: str


class ArtifactRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    run_id: str
    kind: str
    path: str
    sha256: str
    size: int
    created_at: datetime.datetime


class RunDetailData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    workflow_id: str | None = None
    kind: str
    parent_run_id: str | None = None
    fcr_id: int | None = None
    device_id: int | None = None
    device_name: str | None = None
    started_at: datetime.datetime
    finished_at: datetime.datetime | None = None
    status: str
    trigger: str
    actor: str
    summary: dict[str, Any] = Field(default_factory=dict)
    collector_run_id: int | None = None
    recorded: bool = True
    steps: list[RunStepItem] = Field(default_factory=list)
    artifacts: list[ArtifactRecord] = Field(default_factory=list)


class RunSummary(BaseModel):
    """Run summary row rendered on HomePage recent/running runs and /runs list."""

    model_config = ConfigDict(extra="forbid")

    id: str
    kind: str
    parent_run_id: str | None = None
    fcr_id: int | None = None
    fcr_number: str | None = None
    device_id: int | None = None
    device_name: str | None = None
    started_at: datetime.datetime
    finished_at: datetime.datetime | None = None
    status: str
    trigger: str
    actor: str
    summary: dict[str, Any] = Field(default_factory=dict)
    recorded: bool = True


class RunListPage(BaseModel):
    """Bounded paginated list of execution runs."""

    model_config = ConfigDict(extra="forbid")

    items: list[RunSummary]
    total: int
    total_exact: bool = True
    limit: int
    offset: int


class RunReplayData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    status: str
    finished: bool
    summary: dict[str, Any] = Field(default_factory=dict)
    lines: list[RunStepLineItem] = Field(default_factory=list)


class DeviceSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    name: str
    platform: str
    role: str | None = None
    site: str | None = None
    mgmt_host: str | None = None
    manager_id: int | None = None
    manager_name: str | None = None
    ha_mode: str | None = None
    netbox_id: int | None = None
    enabled: bool = True
    smart_status: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    last_collected_at: datetime.datetime | None = None
    target_type: Literal["device", "manager"] = "device"
    os_version: str | None = None
    last_backup_at: datetime.datetime | None = None
    last_backup_status: str | None = None
    last_backup_changed: bool | None = None
    has_unresolved_drift: bool = False
    latest_version_id: int | None = None
    backup_enabled: bool = True
    not_configured_reason: str | None = None


class SnapshotItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    device_id: int
    source: str
    taken_at: datetime.datetime
    storage_path: str
    sha256: str
    size_bytes: int | None = None
    versions: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime.datetime


class NetBoxDeviceIpam(BaseModel):
    model_config = ConfigDict(extra="forbid")

    available: bool = False
    interfaces: list[dict[str, Any]] = Field(default_factory=list)
    prefixes: list[dict[str, Any]] = Field(default_factory=list)
    error: str | None = None


class NetBoxSyncSummary(BaseModel):
    """Latest NetBox sync run metadata for a device (from ``gai.runs`` and ``gai.collector_runs``)."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    collector_run_id: int | None = None
    status: str
    started_at: datetime.datetime
    finished_at: datetime.datetime | None = None
    device_status: str | None = None
    summary: str = ""


class DeviceDetailData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device: DeviceSummary
    snapshots: list[SnapshotItem] = Field(default_factory=list)
    netbox: NetBoxDeviceIpam = Field(default_factory=NetBoxDeviceIpam)
    last_netbox_sync: NetBoxSyncSummary | None = None


class ConfigDiffData(BaseModel):
    """Structured config version diff returned under ``SnapshotDiffData.config_diff``."""

    model_config = ConfigDict(extra="forbid")

    device: str | None = None
    kind: str | None = None
    from_label: str
    to_label: str
    from_version_id: int | None = None
    to_version_id: int | None = None
    identical: bool
    changed_lines: int
    added_lines: list[str] = Field(default_factory=list)
    removed_lines: list[str] = Field(default_factory=list)
    hunks: list[DiffHunk] = Field(default_factory=list)
    unified: str
    side_by_side: str
    side_by_side_rows: list[SideBySideRow] = Field(default_factory=list)


class SnapshotDiffData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_id: int
    from_snapshot: SnapshotItem
    to_snapshot: SnapshotItem
    added_lines: int
    removed_lines: int
    diff: str
    from_content: str = ""
    to_content: str = ""
    attributions: list[DiffLineAttribution] = Field(default_factory=list)
    config_diff: ConfigDiffData | None = None


class LinkedFcrRef(BaseModel):
    """Summary reference to an FCR linked to a configuration change or drift resolution."""

    model_config = ConfigDict(extra="forbid")

    fcr_id: int
    fcr_number: str | None = None
    gcr_number: str | None = None
    gnoc_cr_number: str | None = None
    jira_key: str | None = None


class DriftResolutionSummary(BaseModel):
    """Recorded drift resolution row attached to a drifted config version."""

    model_config = ConfigDict(extra="forbid")

    id: int
    config_version_id: int
    resolution: Literal["linked_fcr", "expected", "reverted"]
    fcr_id: int | None = None
    fcr_number: str | None = None
    reverted_by_version_id: int | None = None
    reason: str | None = None
    resolved_by: str
    resolved_at: datetime.datetime


class ConfigVersionItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    device_id: int | None = None
    manager_id: int | None = None
    kind: str
    collected_at: datetime.datetime
    normalised_sha256: str
    raw_sha256: str
    size: int
    os_version: str | None = None
    previous_version_id: int | None = None
    changed_lines: int = 0
    matched_fcr_ids: list[int] = Field(default_factory=list)
    drift: bool = False
    matched_fcrs: list[LinkedFcrRef] = Field(default_factory=list)
    drift_resolution: DriftResolutionSummary | None = None


class ShowOutputItem(BaseModel):
    """Paged show-command output record for a device."""

    model_config = ConfigDict(extra="forbid")

    id: int
    job_id: int
    device_id: int
    command_set_id: int
    command_set_name: str | None = None
    command_set_version: int
    command: str
    collected_at: datetime.datetime
    sha256: str
    previous_id: int | None = None
    changed: bool = False


class ShowOutputListPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ShowOutputItem]
    total: int
    limit: int
    offset: int


class CompareConfigsData(BaseModel):
    """Cross-device (or cross-version) configuration comparison payload."""

    model_config = ConfigDict(extra="forbid")

    left_device_id: int
    left_device_name: str
    left_platform: str
    left_version_id: int
    left_kind: str
    left_collected_at: datetime.datetime
    right_device_id: int
    right_device_name: str
    right_platform: str
    right_version_id: int
    right_kind: str
    right_collected_at: datetime.datetime
    section: str | None = None
    available_sections: list[str] = Field(default_factory=list)
    left_content: str = ""
    right_content: str = ""
    config_diff: ConfigDiffData


class ConfigChangeReportItem(BaseModel):
    """Row in the 'Changed since last backup' report."""

    model_config = ConfigDict(extra="forbid")

    version_id: int
    device_id: int | None = None
    manager_id: int | None = None
    target_type: Literal["device", "manager"] = "device"
    device_name: str
    platform: str
    site: str | None = None
    kind: str
    collected_at: datetime.datetime
    changed_lines: int = 0
    previous_version_id: int | None = None
    matched_fcrs: list[LinkedFcrRef] = Field(default_factory=list)
    drift: bool = False
    resolution: DriftResolutionSummary | None = None


class DriftReportItem(BaseModel):
    """Row in the 'Unexpected changes (drift)' report."""

    model_config = ConfigDict(extra="forbid")

    version_id: int
    device_id: int | None = None
    manager_id: int | None = None
    target_type: Literal["device", "manager"] = "device"
    device_name: str
    platform: str
    site: str | None = None
    kind: str
    collected_at: datetime.datetime
    changed_lines: int = 0
    previous_version_id: int | None = None
    age_days: int = 0
    unresolved: bool = True
    resolution: DriftResolutionSummary | None = None


class BackupFailureReportItem(BaseModel):
    """Row in the 'Backup failures in the last 24 h' report."""

    model_config = ConfigDict(extra="forbid")

    job_id: int
    job_kind: Literal["config", "show"]
    device_id: int | None = None
    manager_id: int | None = None
    target_type: Literal["device", "manager"] = "device"
    device_name: str
    platform: str
    site: str | None = None
    status: str
    error_class: str | None = None
    error_message: str | None = None
    finished_at: datetime.datetime


class BackupReportsData(BaseModel):
    """Combined payload for the four WP-20 T10 operational reports."""

    model_config = ConfigDict(extra="forbid")

    changed_since_last_backup: list[ConfigChangeReportItem] = Field(default_factory=list)
    unexpected_changes: list[DriftReportItem] = Field(default_factory=list)
    failures_24h: list[BackupFailureReportItem] = Field(default_factory=list)
    never_backed_up: list[DeviceSummary] = Field(default_factory=list)
    unresolved_drift_count: int = 0
    escalated_drift_count: int = 0
    generated_at: datetime.datetime


class ConfigVersionListPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ConfigVersionItem]
    total: int
    limit: int
    offset: int


class VersionDownloadRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    device_id: int | None = None
    manager_id: int | None = None
    device_name: str
    platform: str
    kind: str
    collected_at: datetime.datetime
    normalised_sha256: str
    raw_sha256: str
    size: int
    storage_path: str
    os_version: str | None = None
    previous_version_id: int | None = None
    changed_lines: int = 0
    matched_fcr_ids: list[int] = Field(default_factory=list)
    drift: bool = False


class ShowOutputDownloadItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    device_id: int
    device_name: str
    platform: str
    command_set_id: int | None = None
    command: str = ""
    collected_at: datetime.datetime
    sha256: str
    size: int = 0
    storage_path: str


class ShowCommandSetItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    name: str
    platform: str
    commands: list[str]
    created_by: str
    version: int
    active: bool
    created_at: datetime.datetime
    updated_at: datetime.datetime


class ShowCommandSetListPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ShowCommandSetItem]
    total: int
    limit: int
    offset: int


class BackupScheduleItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    name: str
    kind: Literal["config", "show"]
    command_set_id: int | None = None
    selector: dict[str, Any] = Field(default_factory=dict)
    rrule: str
    tz: str = "site"
    retention_override: dict[str, Any] | None = None
    enabled: bool = True
    version: int = 1
    active: bool = True
    created_by: str
    created_at: datetime.datetime
    updated_at: datetime.datetime


class BackupScheduleListPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[BackupScheduleItem]
    total: int
    limit: int
    offset: int


class BackupJobSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    kind: Literal["config", "show"]
    trigger: Literal["timer", "portal", "cli"]
    actor: str
    schedule_id: int | None = None
    command_set_id: int | None = None
    requested_device_count: int = 0
    started_at: datetime.datetime
    finished_at: datetime.datetime | None = None
    status: str
    run_id: str | None = None
    channel: str | None = None


class BackupJobDeviceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    device_id: int | None = None
    manager_id: int | None = None
    device_name: str
    platform: str | None = None
    site: str | None = None
    status: str
    error_class: str | None = None
    error_message: str | None = None
    started_at: datetime.datetime | None = None
    finished_at: datetime.datetime | None = None
    version_id: int | None = None


class BackupJobDetailData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job: BackupJobSummary
    devices: list[BackupJobDeviceItem] = Field(default_factory=list)


class BackupJobListPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[BackupJobSummary]
    total: int
    limit: int
    offset: int


class SearchHit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["fcr", "device", "rule"]
    id: str
    title: str
    subtitle: str = ""
    source: str | None = None


class SearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    hits: list[SearchHit]


class DashboardFcrMetrics(BaseModel):
    """Weekly intake and open FCR KPIs for the home dashboard."""

    model_config = ConfigDict(extra="forbid")

    received_this_week: int
    week_start: datetime.datetime
    server_timezone: str
    open_now: int
    open_now_exact: bool = True
    this_week_link: str
    open_now_link: str


class DashboardAlreadyAllowedMetrics(BaseModel):
    """30-day share of analysed FCRs whose outcome was no_change_needed."""

    model_config = ConfigDict(extra="forbid")

    numerator: int
    denominator: int
    share: float | None = None
    window_days: int = 30
    link: str


class DashboardIntakeToPlanMetrics(BaseModel):
    """30-day median time from intake (received_at) to first plan creation."""

    model_config = ConfigDict(extra="forbid")

    median_seconds: float | None = None
    sample_count: int = 0
    window_days: int = 30
    link: str


class DashboardFailedRunsMetrics(BaseModel):
    """24-hour failed execution runs count and filtered link."""

    model_config = ConfigDict(extra="forbid")

    count_24h: int
    window_hours: int = 24
    link: str = "/runs?status=failed"


class DashboardNetBoxSyncMetrics(BaseModel):
    """Next NetBox sync schedule derived from the last finished netbox_sync run."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["scheduled", "running", "not_yet"]
    interval_minutes: int
    last_run_id: str | None = None
    last_status: str | None = None
    last_finished_at: datetime.datetime | None = None
    next_sync_at: datetime.datetime | None = None
    running_run_id: str | None = None
    link: str = "/devices"


class DashboardActivityItem(BaseModel):
    """Recent execution run or FCR status change shown on the home dashboard."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["run", "fcr_status"]
    id: str
    occurred_at: datetime.datetime
    status: str
    title: str
    subtitle: str = ""
    fcr_id: int | None = None
    fcr_number: str | None = None
    run_id: str | None = None
    device_name: str | None = None
    actor: str | None = None
    link: str


class DashboardData(BaseModel):
    """Home dashboard payload returned by GET /api/v1/dashboard."""

    model_config = ConfigDict(extra="forbid")

    fcrs: DashboardFcrMetrics
    already_allowed: DashboardAlreadyAllowedMetrics
    median_intake_to_plan: DashboardIntakeToPlanMetrics
    failed_runs: DashboardFailedRunsMetrics
    netbox_sync: DashboardNetBoxSyncMetrics
    recent_activity: list[DashboardActivityItem] = Field(default_factory=list)
    my_fcrs: list[FcrSummary] = Field(default_factory=list)


class ReadStoreProtocol(Protocol):
    """Read-only persistence queries backing WP-11 T3 API routes."""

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
        sort: FcrSortOrder = "received_at_desc",
        limit: int = 50,
        offset: int = 0,
        cursor: int | None = None,
    ) -> FcrListPage: ...

    def get_fcr_detail(self, fcr_id: int) -> FcrDetailData | None: ...
    def list_runs(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        fcr_id: int | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> RunListPage: ...

    def get_run_detail(self, run_id: str) -> RunDetailData | None: ...
    def get_run_replay(self, run_id: str, *, after_seq: int = 0) -> RunReplayData | None: ...
    def get_artifact(self, artifact_id: int) -> ArtifactRecord | None: ...
    def get_fcr_attachment(self, fcr_id: int, attachment_id: int) -> StoredAttachmentRecord | None: ...

    def list_devices(
        self,
        *,
        site: str | None = None,
        site_devices: list[str] | None = None,
        platform: str | None = None,
        role: str | None = None,
        limit: int = 100,
        offset: int = 0,
        include_managers: bool = False,
    ) -> list[DeviceSummary]: ...

    def get_device_detail(
        self, device_id: int, *, target_type: Literal["device", "manager"] = "device"
    ) -> DeviceDetailData | None: ...
    def list_device_snapshots(self, device_id: int, *, limit: int = 100) -> list[SnapshotItem] | None: ...

    def get_snapshot_diff(
        self,
        device_id: int,
        from_id: int,
        to_id: int,
        *,
        snapshots_root: pathlib.Path,
        max_bytes: int = 5 * 1024 * 1024,
    ) -> SnapshotDiffData | None: ...

    def resolve_backup_targets(
        self,
        *,
        device_ids: list[int] | None = None,
        device_names: list[str] | None = None,
        selector: dict[str, Any] | None = None,
        all_devices: bool = False,
    ) -> list[DeviceSummary]: ...

    def get_latest_versions_for_targets(
        self,
        *,
        device_ids: list[int] | None = None,
        device_names: list[str] | None = None,
        selector: dict[str, Any] | None = None,
        all_devices: bool = False,
        version_ids: list[int] | None = None,
        kind: str | None = None,
    ) -> list[VersionDownloadRecord]: ...

    def list_backup_jobs(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> BackupJobListPage: ...

    def get_backup_job(self, job_ref: str) -> BackupJobDetailData | None: ...

    def get_backup_job_download_items(
        self,
        job_ref: str,
        *,
        version_ids: list[int] | None = None,
    ) -> tuple[BackupJobSummary, list[VersionDownloadRecord], list[ShowOutputDownloadItem]] | None: ...

    def list_device_config_versions(
        self,
        device_id: int,
        *,
        kind: str | None = None,
        target_type: Literal["device", "manager"] = "device",
        limit: int = 50,
        offset: int = 0,
    ) -> ConfigVersionListPage | None: ...

    def get_config_version_download(self, version_id: int) -> VersionDownloadRecord | None: ...

    def get_config_version_diff(
        self,
        device_id: int,
        from_selector: str,
        to_selector: str,
        *,
        kind: str | None = None,
        target_type: Literal["device", "manager"] = "device",
        configs_root: pathlib.Path,
        max_bytes: int = 5 * 1024 * 1024,
    ) -> SnapshotDiffData | None: ...

    def list_device_show_outputs(
        self,
        device_id: int,
        *,
        command_set_id: int | None = None,
        command: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> ShowOutputListPage | None: ...

    def get_show_output_download(self, output_id: int) -> ShowOutputDownloadItem | None: ...

    def get_show_output_diff(
        self,
        device_id: int,
        from_id: int,
        to_id: int,
        *,
        configs_root: pathlib.Path,
        max_bytes: int = 5 * 1024 * 1024,
    ) -> SnapshotDiffData | None: ...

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
    ) -> CompareConfigsData | None: ...

    def get_backup_reports(self, *, limit: int = 50, days: int = 30) -> BackupReportsData: ...

    def resolve_drift(
        self,
        *,
        version_id: int,
        resolution: str,
        actor: str,
        fcr_id: int | None = None,
        reverted_by_version_id: int | None = None,
        reason: str | None = None,
    ) -> DriftResolutionSummary | None: ...

    def list_command_sets(
        self,
        *,
        platform: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> ShowCommandSetListPage: ...

    def get_command_set(self, set_id: int) -> ShowCommandSetItem | None: ...

    def create_command_set(
        self,
        *,
        name: str,
        platform: str,
        commands: list[str],
        actor: str,
    ) -> ShowCommandSetItem: ...

    def update_command_set(
        self,
        set_id: int,
        *,
        commands: list[str],
        actor: str,
    ) -> ShowCommandSetItem | None: ...

    def disable_command_set(self, set_id: int, *, actor: str) -> ShowCommandSetItem | None: ...

    def list_backup_schedules(self, *, limit: int = 50, offset: int = 0) -> BackupScheduleListPage: ...
    def get_backup_schedule(self, schedule_id: int) -> BackupScheduleItem | None: ...
    def create_backup_schedule(self, *, actor: str, **fields: Any) -> BackupScheduleItem: ...
    def update_backup_schedule(
        self, schedule_id: int, *, actor: str, **fields: Any
    ) -> BackupScheduleItem | None: ...
    def set_backup_schedule_enabled(
        self, schedule_id: int, *, enabled: bool, actor: str
    ) -> BackupScheduleItem | None: ...
    def delete_backup_schedule(self, schedule_id: int, *, actor: str) -> BackupScheduleItem | None: ...

    def search(self, query: str, *, limit: int = 25) -> list[SearchHit]: ...
    def check_duplicate_gnoc_cr(self, gnoc_cr_number: str) -> DuplicateCheckResult: ...
    def get_active_device_lock(
        self,
        device_id: int | None,
        *,
        device_name: str | None = None,
        include_global_sync: bool = False,
    ) -> ActiveLockInfo | None: ...
    def get_active_fcr_lock(self, fcr_id: int) -> ActiveLockInfo | None: ...
    def get_device_by_id(self, device_id: int) -> DeviceSummary | None: ...
    def get_latest_fcr_artifacts(self, fcr_id: int) -> tuple[str | None, list[ArtifactRecord]]: ...
    def get_fcr_attachments_for_zip(self, fcr_id: int) -> list[StoredAttachmentRecord]: ...
    def accept_intake(self, intake: FcrIntake) -> FcrIntakeResult: ...
    def get_dashboard(
        self,
        *,
        username: str,
        email: str | None = None,
        netbox_sync_interval_minutes: int = 30,
        now: datetime.datetime | None = None,
    ) -> DashboardData: ...


_COUNT_CAP = 10_000

OPEN_FCR_EXCLUDED_STATUSES: tuple[str, ...] = (
    "completed",
    "rejected",
    "cancelled",
    "rolled_back",
    "no_change_needed",
)

ANALYSED_FCR_STATUSES: tuple[str, ...] = (
    "no_change_needed",
    "awaiting_approval",
    "approved",
    "rejected",
    "executing",
    "pending_traffic_confirmation",
    "completed",
    "rolled_back",
    "escalated",
)


def compute_server_week_start(
    now: datetime.datetime | None = None,
) -> tuple[datetime.datetime, str]:
    """Return Monday 00:00:00 in the server's time zone and a human-readable time zone label."""
    tz_env = os.environ.get("TZ", "").strip()
    tz_info: datetime.tzinfo | None = None
    if tz_env:
        with suppress(Exception):
            tz_info = zoneinfo.ZoneInfo(tz_env)
    now_local = (
        now.astimezone(tz_info)
        if now is not None
        else datetime.datetime.now(tz=tz_info).astimezone(tz_info)
    )
    week_start = (now_local - datetime.timedelta(days=now_local.weekday())).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    abbr = now_local.tzname() or "UTC"
    if tz_env and tz_env != abbr and "/" in tz_env:
        tz_label = f"{tz_env} ({abbr})"
    else:
        tz_label = tz_env or abbr
    return week_start, tz_label


def _verdicts_for_flow(fl: dict[str, Any], verdicts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Bind per-flow coverage results to their matching flow while preserving summary fallbacks."""
    per_flow = [v for v in verdicts if isinstance(v.get("result"), dict) and "flow" in v["result"]]
    if not per_flow:
        return verdicts
    src = str(fl.get("source") or "")
    dst = str(fl.get("destination") or "")
    proto = str(fl.get("protocol") or "").lower()
    port = str(fl.get("port") or "")
    matched = [
        v
        for v in verdicts
        if isinstance(v.get("result"), dict)
        and isinstance(v["result"].get("flow"), dict)
        and str(v["result"]["flow"].get("source") or "") == src
        and str(v["result"]["flow"].get("destination") or "") == dst
        and str(v["result"]["flow"].get("protocol") or "").lower() == proto
        and str(v["result"]["flow"].get("port") or "") == port
    ]
    if matched:
        return matched
    # No per-flow result for this flow: never borrow another flow's verdicts (QA F3). Keep only
    # summary-level results, which apply to every flow; with none, the flow shows as not checked.
    return [v for v in verdicts if v not in per_flow]

_SORT_CLAUSES: dict[str, sql.Composable] = {
    "received_at_desc": sql.SQL("f.received_at DESC, f.id DESC"),
    "received_at_asc": sql.SQL("f.received_at ASC, f.id ASC"),
    "status_asc": sql.SQL("f.status ASC, f.received_at DESC, f.id DESC"),
    "status_desc": sql.SQL("f.status DESC, f.received_at DESC, f.id DESC"),
    "id_desc": sql.SQL("f.id DESC"),
    "id_asc": sql.SQL("f.id ASC"),
}


# Time machine attribution: candidate FCR identifiers -> FCR rows, by exact match on indexed columns.
_FCR_ID_LOOKUP_SQL = """
    SELECT id, fcr_number, jira_key, gnoc_cr_number
      FROM gai.fcrs
     WHERE fcr_number = ANY(%s)
        OR jira_key = ANY(%s)
        OR gnoc_cr_number = ANY(%s)
     LIMIT 200
"""

# Bounded, indexed SQL queries backing GET /api/v1/dashboard (tested with EXPLAIN enable_seqscan=off).
_DASHBOARD_FCRS_THIS_WEEK_SQL = """
    SELECT COUNT(*)
      FROM gai.fcrs
     WHERE received_at >= %s
"""

_DASHBOARD_OPEN_FCRS_SQL = """
    SELECT COUNT(*)
      FROM (
        SELECT 1
          FROM gai.fcrs
         WHERE status NOT IN ('completed', 'rejected', 'cancelled', 'rolled_back', 'no_change_needed')
         LIMIT %s
      ) capped
"""

_DASHBOARD_ALREADY_ALLOWED_SQL = """
    SELECT COUNT(*) FILTER (WHERE status = 'no_change_needed'),
           COUNT(*)
      FROM gai.fcrs
     WHERE received_at >= %s
       AND status = ANY(%s)
"""

_DASHBOARD_MEDIAN_PLAN_SQL = """
    WITH recent_plans AS (
      SELECT p.fcr_id, MIN(p.created_at) AS first_plan_at
        FROM gai.plans p
       WHERE p.created_at >= %s
       GROUP BY p.fcr_id
    )
    SELECT percentile_cont(0.5) WITHIN GROUP (
             ORDER BY EXTRACT(EPOCH FROM (rp.first_plan_at - f.received_at))
           ),
           COUNT(*)
      FROM recent_plans rp
      JOIN gai.fcrs f ON f.id = rp.fcr_id
     WHERE f.received_at >= %s
"""

_DASHBOARD_FAILED_RUNS_SQL = """
    SELECT COUNT(*)
      FROM gai.runs
     WHERE status = 'failed'
       AND started_at >= %s
"""

# Only the systemd timer's syncs set the schedule: the timer fires 30 minutes after its own last run,
# so a one-device "Sync now" from the portal (trigger 'portal') must not move the next-sync time.
_DASHBOARD_NETBOX_SYNC_SQL = """
    SELECT id::text, status, started_at, finished_at
      FROM gai.runs
     WHERE kind = 'netbox_sync'
       AND trigger = 'timer'
     ORDER BY started_at DESC
     LIMIT 5
"""

_DASHBOARD_ACTIVITY_RUNS_SQL = """
    SELECT r.id::text, r.kind, r.fcr_id, coalesce(f.fcr_number, f.jira_key, f.gnoc_cr_number),
           d.name, r.started_at, r.status, r.actor
      FROM gai.runs r
      LEFT JOIN gai.fcrs f ON f.id = r.fcr_id
      LEFT JOIN gai.devices d ON d.id = r.device_id
     ORDER BY r.started_at DESC, r.id DESC
     LIMIT 20
"""

_DASHBOARD_ACTIVITY_FCRS_SQL = """
    SELECT f.id, coalesce(f.fcr_number, f.jira_key, f.gnoc_cr_number, 'FCR-' || f.id::text),
           f.status, f.summary, f.updated_at, coalesce(f.uploaded_by, f.requester)
      FROM gai.fcrs f
     ORDER BY f.updated_at DESC, f.id DESC
     LIMIT 20
"""

_DASHBOARD_MY_FCRS_UPLOADED_SQL = """
    SELECT sub.id
      FROM unnest(%s::text[]) AS u(ident)
      CROSS JOIN LATERAL (
        SELECT f.id, f.received_at
          FROM gai.fcrs f
         WHERE lower(f.uploaded_by) = u.ident
         ORDER BY f.received_at DESC, f.id DESC
         LIMIT 20
      ) sub
     ORDER BY sub.received_at DESC, sub.id DESC
     LIMIT 20
"""

_DASHBOARD_MY_FCRS_REQUESTER_SQL = """
    SELECT sub.id
      FROM unnest(%s::text[]) AS u(ident)
      CROSS JOIN LATERAL (
        SELECT f.id, f.received_at
          FROM gai.fcrs f
         WHERE lower(f.requester) = u.ident
         ORDER BY f.received_at DESC, f.id DESC
         LIMIT 20
      ) sub
     ORDER BY sub.received_at DESC, sub.id DESC
     LIMIT 20
"""

_DASHBOARD_MY_FCRS_RUNS_SQL = """
    SELECT r.fcr_id
      FROM gai.runs r
     WHERE lower(r.actor) = ANY(%s)
       AND r.fcr_id IS NOT NULL
     GROUP BY r.fcr_id
     ORDER BY MAX(r.started_at) DESC
     LIMIT 20
"""

_DASHBOARD_MY_FCRS_APPROVALS_SQL = """
    SELECT p.fcr_id
      FROM gai.approvals a
      JOIN gai.plans p ON p.id = a.plan_id
     WHERE lower(a.decided_by) = ANY(%s)
       AND a.decision = 'approved'
     GROUP BY p.fcr_id
     ORDER BY MAX(a.decided_at) DESC
     LIMIT 20
"""

_DASHBOARD_MY_FCRS_ATTACHMENTS_SQL = """
    SELECT a.fcr_id
      FROM gai.fcr_attachments a
     WHERE lower(a.uploaded_by) = ANY(%s)
     GROUP BY a.fcr_id
     ORDER BY MAX(a.uploaded_at) DESC
     LIMIT 20
"""


# One round trip for all five "my FCRs" candidate lookups (QA dashboard load fix, 2026-12-02).
_DASHBOARD_MY_FCRS_CANDIDATES_SQL = (  # built only from the fixed constants above, never input
    "SELECT DISTINCT cand.id FROM ("  # noqa: S608
    + " UNION ALL ".join(
        f"({q.strip()})"
        for q in (
            _DASHBOARD_MY_FCRS_UPLOADED_SQL,
            _DASHBOARD_MY_FCRS_REQUESTER_SQL,
            _DASHBOARD_MY_FCRS_RUNS_SQL,
            _DASHBOARD_MY_FCRS_APPROVALS_SQL,
            _DASHBOARD_MY_FCRS_ATTACHMENTS_SQL,
        )
    )
    + ") AS cand(id) WHERE cand.id IS NOT NULL"
)

# The tiles every user sees are the same; cache them briefly per API process. 0 disables.
_DASHBOARD_SHARED_CACHE_SECONDS_DEFAULT = 15.0


def _dashboard_cache_seconds() -> float:
    raw = os.environ.get("GAI_API_DASHBOARD_CACHE_SECONDS", "").strip()
    if not raw:
        return _DASHBOARD_SHARED_CACHE_SECONDS_DEFAULT
    try:
        return max(0.0, float(raw))
    except ValueError:
        return _DASHBOARD_SHARED_CACHE_SECONDS_DEFAULT


def _summarize_netbox_sync_entry(
    device_name: str,
    run_status: str,
    run_summary: dict[str, Any],
    cr_status: str | None,
    cr_summary: dict[str, Any],
    cr_results: list[Any],
) -> tuple[str, str | None, str]:
    """Extract effective status, device status, and plain-text summary from a netbox_sync run."""
    all_results: list[dict[str, Any]] = []
    for candidate in (cr_results, run_summary.get("results")):
        if isinstance(candidate, list):
            all_results.extend(item for item in candidate if isinstance(item, dict))

    dev_entry = next(
        (item for item in all_results if str(item.get("device") or "") == device_name),
        None,
    )
    eff_status = str(cr_status or run_status)
    if dev_entry is not None:
        dev_status = str(dev_entry.get("status") or eff_status)
        if dev_entry.get("error"):
            return eff_status, dev_status, str(dev_entry["error"])
        changes = dev_entry.get("changes")
        if isinstance(changes, list) and changes:
            return eff_status, dev_status, "; ".join(str(c) for c in changes[:4])
        return eff_status, dev_status, f"NetBox sync {dev_status} for {device_name}"

    if run_summary.get("error"):
        return eff_status, None, str(run_summary["error"])
    if cr_summary:
        parts = [f"{k}: {v}" for k, v in list(cr_summary.items())[:4]]
        if parts:
            return eff_status, None, ", ".join(parts)
    if run_summary:
        parts = [f"{k}: {v}" for k, v in list(run_summary.items())[:4] if k != "results"]
        if parts:
            return eff_status, None, ", ".join(parts)
    return eff_status, None, f"NetBox sync finished ({eff_status})"


class PostgresReadStore:
    """PostgreSQL read queries executed under least-privilege ``gai_api``."""

    def __init__(self, database_url: str | None = None, *, max_pool_size: int = 32) -> None:
        self._database_url = database_url
        self._pool: queue.LifoQueue[psycopg.Connection[Any]] = queue.LifoQueue(
            maxsize=max(1, max_pool_size)
        )
        self._dashboard_cache_lock = threading.Lock()
        self._dashboard_shared_cache: tuple[float, tuple[Any, ...], tuple[Any, ...]] | None = None

    @contextmanager
    def _conn(self) -> Iterator[psycopg.Connection[Any]]:
        raw_url = self._database_url or get_settings().gai_database_url
        if not raw_url:
            raise ValueError("GAI_DATABASE_URL is not set")
        clean_url = raw_url.replace("postgresql+psycopg://", "postgresql://")

        conn: psycopg.Connection[Any] | None = None
        while not self._pool.empty():
            with suppress(queue.Empty):
                cand = self._pool.get_nowait()
                if not cand.closed and not cand.broken:
                    conn = cand
                    break
                with suppress(Exception):
                    cand.close()

        if conn is None:
            conn = psycopg.connect(clean_url, autocommit=True)

        discard = False
        try:
            yield conn
        except psycopg.Error:
            discard = True
            raise
        finally:
            if discard or conn.closed or conn.broken:
                with suppress(Exception):
                    conn.close()
            else:
                try:
                    self._pool.put_nowait(conn)
                except queue.Full:
                    with suppress(Exception):
                        conn.close()

    def close(self) -> None:
        """Close all pooled read-only database connections."""
        while not self._pool.empty():
            with suppress(queue.Empty, Exception):
                self._pool.get_nowait().close()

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
        sort: FcrSortOrder = "received_at_desc",
        limit: int = 50,
        offset: int = 0,
        cursor: int | None = None,
    ) -> FcrListPage:
        where: list[sql.Composable] = [sql.SQL("TRUE")]
        params: list[Any] = []
        if status:
            where.append(sql.SQL("f.status = %s"))
            params.append(status)
        if open_only:
            where.append(
                sql.SQL(
                    "f.status NOT IN ('completed', 'rejected', 'cancelled', "
                    "'rolled_back', 'no_change_needed')"
                )
            )
        if source:
            where.append(sql.SQL("f.source = %s"))
            params.append(source)
        if requester:
            where.append(sql.SQL("lower(coalesce(f.requester, '')) LIKE %s ESCAPE '\\'"))
            params.append(f"%{_like_escape(requester.lower())}%")
        if date_from:
            where.append(sql.SQL("f.received_at >= %s::date"))
            params.append(date_from)
        if date_to:
            where.append(sql.SQL("f.received_at < (%s::date + interval '1 day')"))
            params.append(date_to)
        if device:
            where.append(
                sql.SQL(
                    "(EXISTS (SELECT 1 FROM gai.coverage_results cr "
                    "JOIN gai.devices d ON d.id = cr.device_id "
                    "WHERE cr.fcr_id = f.id AND d.name = %s) OR "
                    "EXISTS (SELECT 1 FROM gai.runs r JOIN gai.devices d ON d.id = r.device_id "
                    "WHERE r.fcr_id = f.id AND d.name = %s))"
                )
            )
            params.extend([device, device])
        if site:
            if not site_devices:
                return FcrListPage(items=[], total=0, limit=limit, offset=offset)
            where.append(
                sql.SQL(
                    "(EXISTS (SELECT 1 FROM gai.coverage_results cr "
                    "JOIN gai.devices d ON d.id = cr.device_id "
                    "WHERE cr.fcr_id = f.id AND d.name = ANY(%s)) OR "
                    "EXISTS (SELECT 1 FROM gai.runs r JOIN gai.devices d ON d.id = r.device_id "
                    "WHERE r.fcr_id = f.id AND d.name = ANY(%s)))"
                )
            )
            params.extend([site_devices, site_devices])
        if cursor is not None:
            where.append(sql.SQL("f.id < %s"))
            params.append(cursor)

        where_sql = sql.SQL(" AND ").join(where)
        order_sql = _SORT_CLAUSES.get(sort, _SORT_CLAUSES["received_at_desc"])

        with self._conn() as conn:
            # Never COUNT(*) the whole table per page load (34 ms at 100k rows, every request).
            # Unfiltered: the planner's row estimate once the table is large. Filtered: an exact
            # count capped at _COUNT_CAP; beyond that the total is reported as not exact.
            total_exact = True
            total = -1
            if len(where) == 1:
                est_row = conn.execute(
                    "SELECT reltuples::bigint FROM pg_class WHERE oid = 'gai.fcrs'::regclass"
                ).fetchone()
                estimate = int(est_row[0]) if est_row and est_row[0] is not None else -1
                if estimate > _COUNT_CAP:
                    total, total_exact = estimate, False
            if total < 0:
                cnt_query = sql.SQL(
                    "SELECT COUNT(*) FROM (SELECT 1 FROM gai.fcrs f WHERE {where} LIMIT %s) capped"
                ).format(where=where_sql)
                cnt_row = conn.execute(cnt_query, [*params, _COUNT_CAP + 1]).fetchone()
                total = int(cnt_row[0]) if cnt_row else 0
                if total > _COUNT_CAP:
                    total, total_exact = _COUNT_CAP, False

            list_query = sql.SQL(
                """
                SELECT f.id, f.source, f.jira_key, f.jira_url, f.sd_ticket, f.email_subject,
                       f.gcr_number, f.gnoc_cr_number, f.uploaded_by, f.fcr_number,
                       f.summary, f.requester, f.status, f.priority, f.business_reason,
                       f.rule_owner, f.access_until, f.notes, f.received_at, f.closed_at
                  FROM gai.fcrs f
                 WHERE {where}
                 ORDER BY {order}
                 LIMIT %s OFFSET %s
                """
            ).format(where=where_sql, order=order_sql)
            rows = conn.execute(list_query, [*params, limit, offset]).fetchall()
            items = self._hydrate_fcr_summaries(conn, rows)
        return FcrListPage(items=items, total=total, total_exact=total_exact, limit=limit, offset=offset)

    def _hydrate_fcr_summaries(self, conn: Any, rows: list[tuple[Any, ...]]) -> list[FcrSummary]:
        fcr_ids = [int(r[0]) for r in rows]
        devs_by_fcr: dict[int, list[str]] = {fid: [] for fid in fcr_ids}
        sites_by_fcr: dict[int, list[str]] = {fid: [] for fid in fcr_ids}
        flows_by_fcr: dict[int, int] = {fid: 0 for fid in fcr_ids}
        active_run_by_fcr: dict[int, str] = {}
        if fcr_ids:
            for (fid, dname) in conn.execute(
                """
                SELECT DISTINCT cr.fcr_id, d.name
                  FROM gai.coverage_results cr
                  JOIN gai.devices d ON d.id = cr.device_id
                 WHERE cr.fcr_id = ANY(%s)
                UNION
                SELECT DISTINCT r.fcr_id, d.name
                  FROM gai.runs r
                  JOIN gai.devices d ON d.id = r.device_id
                 WHERE r.fcr_id = ANY(%s)
                """,
                (fcr_ids, fcr_ids),
            ):
                if dname and dname not in devs_by_fcr[int(fid)]:
                    devs_by_fcr[int(fid)].append(str(dname))

            for fid, flow_len in conn.execute(
                """
                SELECT DISTINCT ON (fcr_id) fcr_id,
                       coalesce(jsonb_array_length(intent->'flows'), 0)
                  FROM gai.fcr_intents
                 WHERE fcr_id = ANY(%s)
                 ORDER BY fcr_id, version DESC
                """,
                (fcr_ids,),
            ):
                flows_by_fcr[int(fid)] = int(flow_len or 0)

            for fid, rid in conn.execute(
                """
                SELECT r.fcr_id, r.id::text
                  FROM gai.runs r
                 WHERE r.fcr_id = ANY(%s) AND r.status = 'running'
                 ORDER BY r.started_at DESC
                """,
                (fcr_ids,),
            ):
                fid_int = int(fid)
                if fid_int not in active_run_by_fcr:
                    active_run_by_fcr[fid_int] = str(rid)

        return [
            FcrSummary(
                id=int(r[0]),
                source=str(r[1]),  # type: ignore[arg-type]
                jira_key=r[2],
                jira_url=r[3],
                sd_ticket=r[4],
                email_subject=r[5],
                gcr_number=r[6],
                gnoc_cr_number=r[7],
                uploaded_by=r[8],
                fcr_number=r[9],
                summary=r[10],
                requester=r[11],
                status=str(r[12]),
                priority=r[13],
                business_reason=r[14],
                rule_owner=r[15],
                access_until=r[16],
                notes=r[17],
                received_at=r[18],
                closed_at=r[19],
                devices=sorted(devs_by_fcr[int(r[0])]),
                sites=sorted(sites_by_fcr[int(r[0])]),
                flow_count=flows_by_fcr[int(r[0])],
                has_running_run=int(r[0]) in active_run_by_fcr,
                active_run_id=active_run_by_fcr.get(int(r[0])),
            )
            for r in rows
        ]

    def get_fcr_detail(self, fcr_id: int) -> FcrDetailData | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT id, source, jira_key, jira_url, sd_ticket, email_subject,
                       gcr_number, gnoc_cr_number, uploaded_by, fcr_number,
                       summary, requester, status, priority, business_reason,
                       rule_owner, access_until, notes, received_at, closed_at
                  FROM gai.fcrs
                 WHERE id = %s
                """,
                (fcr_id,),
            ).fetchone()
            if row is None:
                return None

            intents_rows = conn.execute(
                """
                SELECT id, version, schema_version, status, created_by, created_at, intent
                  FROM gai.fcr_intents
                 WHERE fcr_id = %s
                 ORDER BY version DESC
                """,
                (fcr_id,),
            ).fetchall()
            cov_rows = conn.execute(
                """
                SELECT cr.id, cr.intent_id, cr.device_id, d.name, cr.engine, cr.verdict, cr.result
                  FROM gai.coverage_results cr
                  JOIN gai.devices d ON d.id = cr.device_id
                 WHERE cr.fcr_id = %s
                 ORDER BY cr.id ASC
                """,
                (fcr_id,),
            ).fetchall()
            plan_rows = conn.execute(
                """
                SELECT p.id, p.version, p.status, p.schema_version, p.plan_sha256, p.risk_score,
                       p.reviewer_pack_path, p.created_at, p.updated_at,
                       a.decision, a.decided_by, a.decided_at
                  FROM gai.plans p
                  LEFT JOIN gai.approvals a ON a.plan_id = p.id
                 WHERE p.fcr_id = %s
                 ORDER BY p.version DESC
                """,
                (fcr_id,),
            ).fetchall()
            run_rows = conn.execute(
                """
                SELECT r.id::text, r.kind, r.parent_run_id::text, r.device_id, d.name,
                       r.status, r.trigger, r.actor, r.started_at, r.finished_at, r.summary, r.recorded
                  FROM gai.runs r
                  LEFT JOIN gai.devices d ON d.id = r.device_id
                 WHERE r.fcr_id = %s
                 ORDER BY r.started_at DESC
                """,
                (fcr_id,),
            ).fetchall()
            att_rows = conn.execute(
                """
                SELECT a.id, a.kind, a.original_name, a.media_type, a.size, a.sha256,
                       a.uploaded_by, a.uploaded_at, m.sender, m.sent_at, m.subject
                  FROM gai.fcr_attachments a
                  LEFT JOIN gai.fcr_attachment_metadata m ON m.attachment_id = a.id
                 WHERE a.fcr_id = %s
                 ORDER BY a.id ASC
                """,
                (fcr_id,),
            ).fetchall()

        dev_names = sorted({str(r[3]) for r in cov_rows if r[3]} | {str(r[4]) for r in run_rows if r[4]})
        dev_sites: list[str] = []
        latest_intent = intents_rows[0][6] if intents_rows and isinstance(intents_rows[0][6], dict) else {}
        raw_flows = list(latest_intent.get("flows") or [])

        intents = [
            {
                "id": int(r[0]),
                "version": int(r[1]),
                "schema_version": r[2],
                "status": r[3],
                "created_by": r[4],
                "created_at": r[5].isoformat(),
                "intent": r[6],
            }
            for r in intents_rows
        ]
        verdicts = [
            {
                "coverage_id": int(r[0]),
                "device_id": int(r[2]),
                "device_name": r[3],
                "engine": r[4],
                "verdict": r[5],
                "result": r[6],
            }
            for r in cov_rows
        ]
        flows_with_verdicts = [
            {**fl, "verdicts": _verdicts_for_flow(fl, verdicts)} for fl in raw_flows
        ]
        plans = [
            {
                "id": int(r[0]),
                "version": int(r[1]),
                "status": r[2],
                "schema_version": r[3],
                "plan_sha256": r[4],
                "risk_score": float(r[5]) if r[5] is not None else None,
                "reviewer_pack_path": r[6],
                "created_at": r[7].isoformat(),
                "updated_at": r[8].isoformat(),
                "approval": (
                    {"decision": r[9], "decided_by": r[10], "decided_at": r[11].isoformat()}
                    if r[9] is not None
                    else None
                ),
            }
            for r in plan_rows
        ]
        runs = [
            {
                "id": r[0],
                "kind": r[1],
                "parent_run_id": r[2],
                "device_id": r[3],
                "device_name": r[4],
                "status": r[5],
                "trigger": r[6],
                "actor": r[7],
                "started_at": r[8].isoformat(),
                "finished_at": r[9].isoformat() if r[9] else None,
                "summary": r[10] or {},
                "recorded": bool(r[11]),
            }
            for r in run_rows
        ]
        attachments = [
            FcrAttachmentMeta(
                id=int(r[0]),
                kind=str(r[1]),  # type: ignore[arg-type]
                original_name=str(r[2]),
                media_type=str(r[3]),
                size=int(r[4]),
                sha256=str(r[5]),
                uploaded_by=str(r[6]),
                uploaded_at=r[7],
                email_metadata=(
                    AttachmentEmailMetadata(sender=r[8], sent_at=r[9], subject=r[10])
                    if (r[8] is not None or r[9] is not None or r[10] is not None)
                    else None
                ),
            )
            for r in att_rows
        ]
        active_run_id = next((str(r[0]) for r in run_rows if r[5] == "running"), None)
        summary = FcrSummary(
            id=int(row[0]),
            source=str(row[1]),  # type: ignore[arg-type]
            jira_key=row[2],
            jira_url=row[3],
            sd_ticket=row[4],
            email_subject=row[5],
            gcr_number=row[6],
            gnoc_cr_number=row[7],
            uploaded_by=row[8],
            fcr_number=row[9],
            summary=row[10],
            requester=row[11],
            status=str(row[12]),
            priority=row[13],
            business_reason=row[14],
            rule_owner=row[15],
            access_until=row[16],
            notes=row[17],
            received_at=row[18],
            closed_at=row[19],
            devices=dev_names,
            sites=dev_sites,
            flow_count=len(raw_flows),
            has_running_run=active_run_id is not None,
            active_run_id=active_run_id,
        )
        return FcrDetailData(
            fcr=summary,
            intents=intents,
            flows_with_verdicts=flows_with_verdicts,
            plans=plans,
            runs=runs,
            attachments=attachments,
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
        where: list[sql.Composable] = [sql.SQL("TRUE")]
        params: list[Any] = []
        if status:
            where.append(sql.SQL("r.status = %s"))
            params.append(status)
        if kind:
            where.append(sql.SQL("r.kind = %s"))
            params.append(kind)
        if fcr_id is not None:
            where.append(sql.SQL("r.fcr_id = %s"))
            params.append(fcr_id)
        where_sql = sql.SQL(" AND ").join(where)

        with self._conn() as conn:
            # The home page polls this every few seconds: never COUNT(*) or sort the whole table.
            # Count capped at _COUNT_CAP; order by the started_at index (running rows use the
            # partial index from migration 0010 when status='running' is asked for).
            cnt_row = conn.execute(
                sql.SQL(
                    "SELECT COUNT(*) FROM (SELECT 1 FROM gai.runs r WHERE {where} LIMIT %s) capped"
                ).format(where=where_sql),
                [*params, _COUNT_CAP + 1],
            ).fetchone()
            total = int(cnt_row[0]) if cnt_row else 0
            total_exact = total <= _COUNT_CAP
            if not total_exact:
                total = _COUNT_CAP
            rows = conn.execute(
                sql.SQL(
                    """
                    SELECT r.id::text, r.kind, r.parent_run_id::text, r.fcr_id,
                           coalesce(f.fcr_number, f.jira_key),
                           r.device_id, d.name, r.started_at, r.finished_at,
                           r.status, r.trigger, r.actor, r.summary, r.recorded
                      FROM gai.runs r
                      LEFT JOIN gai.fcrs f ON f.id = r.fcr_id
                      LEFT JOIN gai.devices d ON d.id = r.device_id
                     WHERE {where}
                     ORDER BY r.started_at DESC, r.id DESC
                     LIMIT %s OFFSET %s
                    """
                ).format(where=where_sql),
                [*params, limit, offset],
            ).fetchall()

        return RunListPage(
            items=[
                RunSummary(
                    id=str(r[0]),
                    kind=str(r[1]),
                    parent_run_id=r[2],
                    fcr_id=r[3],
                    fcr_number=r[4],
                    device_id=r[5],
                    device_name=r[6],
                    started_at=r[7],
                    finished_at=r[8],
                    status=str(r[9]),
                    trigger=str(r[10]),
                    actor=str(r[11]),
                    summary=dict(r[12] or {}),
                    recorded=bool(r[13]),
                )
                for r in rows
            ],
            total=total,
            total_exact=total_exact,
            limit=limit,
            offset=offset,
        )

    def get_run_detail(self, run_id: str) -> RunDetailData | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT r.id::text, r.workflow_id, r.kind, r.parent_run_id::text, r.fcr_id, r.device_id,
                       d.name, r.started_at, r.finished_at, r.status, r.trigger, r.actor,
                       r.summary, r.collector_run_id, r.recorded
                  FROM gai.runs r
                  LEFT JOIN gai.devices d ON d.id = r.device_id
                 WHERE r.id = %s::uuid
                """,
                (run_id,),
            ).fetchone()
            if row is None:
                return None

            steps_rows = conn.execute(
                """
                SELECT id, step_no, title, script, command_line, started_at, finished_at, status, result
                  FROM gai.run_steps
                 WHERE run_id = %s::uuid
                 ORDER BY step_no ASC
                """,
                (run_id,),
            ).fetchall()
            art_rows = conn.execute(
                """
                SELECT id, run_id::text, kind, path, sha256, size, created_at
                  FROM gai.artifacts
                 WHERE run_id = %s::uuid
                 ORDER BY id ASC
                """,
                (run_id,),
            ).fetchall()

        return RunDetailData(
            id=str(row[0]),
            workflow_id=row[1],
            kind=str(row[2]),
            parent_run_id=row[3],
            fcr_id=row[4],
            device_id=row[5],
            device_name=row[6],
            started_at=row[7],
            finished_at=row[8],
            status=str(row[9]),
            trigger=str(row[10]),
            actor=str(row[11]),
            summary=dict(row[12] or {}),
            collector_run_id=row[13],
            recorded=bool(row[14]),
            steps=[
                RunStepItem(
                    id=int(s[0]),
                    step_no=int(s[1]),
                    title=str(s[2]),
                    script=str(s[3]),
                    command_line=str(s[4]),
                    started_at=s[5],
                    finished_at=s[6],
                    status=str(s[7]),
                    result=s[8] if isinstance(s[8], dict) else None,
                )
                for s in steps_rows
            ],
            artifacts=[
                ArtifactRecord(
                    id=int(a[0]),
                    run_id=str(a[1]),
                    kind=str(a[2]),
                    path=str(a[3]),
                    sha256=str(a[4]),
                    size=int(a[5]),
                    created_at=a[6],
                )
                for a in art_rows
            ],
        )

    def get_run_replay(self, run_id: str, *, after_seq: int = 0) -> RunReplayData | None:
        with self._conn() as conn:
            run_row = conn.execute(
                "SELECT status, summary FROM gai.runs WHERE id = %s::uuid",
                (run_id,),
            ).fetchone()
            if run_row is None:
                return None
            line_rows = conn.execute(
                """
                SELECT id, step_id, seq, logged_at, text
                  FROM gai.run_step_lines
                 WHERE run_id = %s::uuid
                   AND seq > %s
                 ORDER BY seq ASC
                """,
                (run_id, after_seq),
            ).fetchall()
        status_str = str(run_row[0])
        return RunReplayData(
            run_id=run_id,
            status=status_str,
            finished=status_str != "running",
            summary=dict(run_row[1] or {}),
            lines=[
                RunStepLineItem(
                    id=int(r[0]),
                    step_id=r[1],
                    seq=int(r[2]),
                    logged_at=r[3],
                    text=str(r[4]),
                )
                for r in line_rows
            ],
        )

    def get_artifact(self, artifact_id: int) -> ArtifactRecord | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT id, run_id::text, kind, path, sha256, size, created_at
                  FROM gai.artifacts
                 WHERE id = %s
                """,
                (artifact_id,),
            ).fetchone()
        if row is None:
            return None
        return ArtifactRecord(
            id=int(row[0]),
            run_id=str(row[1]),
            kind=str(row[2]),
            path=str(row[3]),
            sha256=str(row[4]),
            size=int(row[5]),
            created_at=row[6],
        )

    def get_fcr_attachment(self, fcr_id: int, attachment_id: int) -> StoredAttachmentRecord | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT id, fcr_id, kind, original_name, stored_name::text,
                       media_type, size, sha256, uploaded_by, uploaded_at
                  FROM gai.fcr_attachments
                 WHERE fcr_id = %s AND id = %s
                """,
                (fcr_id, attachment_id),
            ).fetchone()
        if row is None:
            return None
        return StoredAttachmentRecord(
            id=int(row[0]),
            fcr_id=int(row[1]),
            kind=str(row[2]),  # type: ignore[arg-type]
            original_name=str(row[3]),
            stored_name=str(row[4]),
            media_type=str(row[5]),
            size=int(row[6]),
            sha256=str(row[7]),
            uploaded_by=str(row[8]),
            uploaded_at=row[9],
        )

    def list_devices(
        self,
        *,
        site: str | None = None,
        site_devices: list[str] | None = None,
        platform: str | None = None,
        role: str | None = None,
        limit: int = 100,
        offset: int = 0,
        include_managers: bool = False,
    ) -> list[DeviceSummary]:
        where: list[sql.Composable] = [sql.SQL("TRUE")]
        params: list[Any] = []
        if site:
            if site_devices:
                where.append(sql.SQL("(lower(COALESCE(d.site, '')) = lower(%s) OR d.name = ANY(%s))"))
                params.extend([site, site_devices])
            else:
                where.append(sql.SQL("lower(COALESCE(d.site, '')) = lower(%s)"))
                params.append(site)
        if platform and platform.lower() != "fmc":
            where.append(sql.SQL("d.platform = %s"))
            params.append(platform)
        if role:
            where.append(sql.SQL("lower(COALESCE(d.role, '')) = lower(%s)"))
            params.append(role)

        safe_limit = max(1, min(int(limit), 10_000))
        safe_offset = max(0, int(offset))

        devices_list: list[DeviceSummary] = []
        with self._conn() as conn:
            if not platform or platform.lower() != "fmc":
                dev_query = sql.SQL(
                    """
                    SELECT d.id, d.name, d.platform, d.role, d.site, d.mgmt_host,
                           d.manager_id, m.name, d.ha_mode, d.netbox_id, d.enabled,
                           lic.smart_status, lic.capabilities, d.last_collected_at,
                           COALESCE(cv_lat.os_version, d.sw_version) AS os_version,
                           cv_lat.id AS latest_version_id,
                           COALESCE(bjd_lat.finished_at, cv_lat.collected_at) AS last_backup_at,
                           bjd_lat.status AS last_backup_status,
                           CASE WHEN cv_lat.id IS NULL THEN NULL
                                ELSE (cv_lat.changed_lines > 0)
                           END AS last_backup_changed,
                           EXISTS (
                             SELECT 1
                               FROM gai.config_versions dcv
                              WHERE dcv.device_id = d.id
                                AND dcv.drift = true
                                AND NOT EXISTS (
                                  SELECT 1 FROM gai.drift_resolutions dr
                                   WHERE dr.config_version_id = dcv.id
                                )
                           ) AS has_unresolved_drift,
                           d.backup_enabled,
                           d.not_configured_reason
                      FROM gai.devices d
                      LEFT JOIN gai.managers m ON m.id = d.manager_id
                      LEFT JOIN gai.device_license_current lic ON lic.device_id = d.id
                      LEFT JOIN LATERAL (
                        SELECT cv.id, cv.collected_at, cv.os_version, cv.changed_lines
                          FROM gai.config_versions cv
                         WHERE cv.device_id = d.id
                         ORDER BY cv.collected_at DESC, cv.id DESC
                         LIMIT 1
                      ) cv_lat ON true
                      LEFT JOIN LATERAL (
                        SELECT bjd.status, bjd.finished_at
                          FROM gai.backup_job_devices bjd
                         WHERE bjd.device_id = d.id
                         ORDER BY bjd.finished_at DESC NULLS LAST, bjd.id DESC
                         LIMIT 1
                      ) bjd_lat ON true
                     WHERE {where}
                     ORDER BY d.name ASC
                     LIMIT %s OFFSET %s
                    """
                ).format(where=sql.SQL(" AND ").join(where))
                rows = conn.execute(dev_query, [*params, safe_limit, safe_offset]).fetchall()
                for r in rows:
                    devices_list.append(
                        DeviceSummary(
                            id=int(r[0]),
                            name=str(r[1]),
                            platform=str(r[2]),
                            role=r[3],
                            site=r[4],
                            mgmt_host=r[5],
                            manager_id=r[6],
                            manager_name=r[7],
                            ha_mode=r[8],
                            netbox_id=r[9],
                            enabled=bool(r[10]),
                            smart_status=r[11],
                            capabilities=list(r[12] or []),
                            last_collected_at=r[13],
                            target_type="device",
                            os_version=str(r[14]) if r[14] is not None else None,
                            latest_version_id=int(r[15]) if r[15] is not None else None,
                            last_backup_at=r[16],
                            last_backup_status=str(r[17]) if r[17] is not None else None,
                            last_backup_changed=bool(r[18]) if r[18] is not None else None,
                            has_unresolved_drift=bool(r[19]),
                            backup_enabled=bool(r[20]),
                            not_configured_reason=str(r[21]) if r[21] is not None else None,
                        )
                    )

            if include_managers and (not platform or platform.lower() == "fmc") and (
                not role or role.lower() == "other"
            ):
                mgr_where: list[sql.Composable] = [sql.SQL("TRUE")]
                mgr_params: list[Any] = []
                if site:
                    mgr_where.append(sql.SQL("lower(COALESCE(m.site, '')) = lower(%s)"))
                    mgr_params.append(site)
                mgr_rows = conn.execute(
                    sql.SQL(
                        """
                        SELECT m.id, m.name, m.site, m.host, m.enabled, m.not_configured_reason,
                               cv_lat.id, cv_lat.os_version,
                               COALESCE(bjd_lat.finished_at, cv_lat.collected_at) AS last_backup_at,
                               bjd_lat.status AS last_backup_status,
                               CASE WHEN cv_lat.id IS NULL THEN NULL
                                    ELSE (cv_lat.changed_lines > 0)
                               END AS last_backup_changed,
                               EXISTS (
                                 SELECT 1
                                   FROM gai.config_versions dcv
                                  WHERE dcv.manager_id = m.id
                                    AND dcv.drift = true
                                    AND NOT EXISTS (
                                      SELECT 1 FROM gai.drift_resolutions dr
                                       WHERE dr.config_version_id = dcv.id
                                    )
                               ) AS has_unresolved_drift
                          FROM gai.managers m
                          LEFT JOIN LATERAL (
                            SELECT cv.id, cv.collected_at, cv.os_version, cv.changed_lines
                              FROM gai.config_versions cv
                             WHERE cv.manager_id = m.id
                             ORDER BY cv.collected_at DESC, cv.id DESC
                             LIMIT 1
                          ) cv_lat ON true
                          LEFT JOIN LATERAL (
                            SELECT bjd.status, bjd.finished_at
                              FROM gai.backup_job_devices bjd
                             WHERE bjd.manager_id = m.id
                             ORDER BY bjd.finished_at DESC NULLS LAST, bjd.id DESC
                             LIMIT 1
                          ) bjd_lat ON true
                         WHERE {where}
                         ORDER BY m.name ASC
                         LIMIT %s
                        """
                    ).format(where=sql.SQL(" AND ").join(mgr_where)),
                    [*mgr_params, safe_limit],
                ).fetchall()
                for mr in mgr_rows:
                    devices_list.append(
                        DeviceSummary(
                            id=int(mr[0]),
                            name=str(mr[1]),
                            platform="fmc",
                            role="other",
                            site=mr[2],
                            mgmt_host=mr[3],
                            manager_id=int(mr[0]),
                            manager_name=str(mr[1]),
                            ha_mode=None,
                            netbox_id=None,
                            enabled=bool(mr[4]),
                            smart_status=None,
                            capabilities=[],
                            last_collected_at=mr[8],
                            target_type="manager",
                            os_version=str(mr[7]) if mr[7] is not None else None,
                            latest_version_id=int(mr[6]) if mr[6] is not None else None,
                            last_backup_at=mr[8],
                            last_backup_status=str(mr[9]) if mr[9] is not None else None,
                            last_backup_changed=bool(mr[10]) if mr[10] is not None else None,
                            has_unresolved_drift=bool(mr[11]),
                            backup_enabled=bool(mr[4]),
                            not_configured_reason=str(mr[5]) if mr[5] is not None else None,
                        )
                    )
                devices_list.sort(key=lambda d: d.name.lower())

        return devices_list

    def get_device_detail(
        self, device_id: int, *, target_type: Literal["device", "manager"] = "device"
    ) -> DeviceDetailData | None:
        with self._conn() as conn:
            if target_type == "manager":
                mrow = conn.execute(
                    """
                    SELECT m.id, m.name, m.site, m.host, m.enabled, m.not_configured_reason,
                           cv_lat.id, cv_lat.os_version, cv_lat.collected_at
                      FROM gai.managers m
                      LEFT JOIN LATERAL (
                        SELECT cv.id, cv.os_version, cv.collected_at
                          FROM gai.config_versions cv
                         WHERE cv.manager_id = m.id
                         ORDER BY cv.collected_at DESC, cv.id DESC
                         LIMIT 1
                      ) cv_lat ON true
                     WHERE m.id = %s
                    """,
                    (device_id,),
                ).fetchone()
                if mrow is None:
                    return None
                dev = DeviceSummary(
                    id=int(mrow[0]),
                    name=str(mrow[1]),
                    platform="fmc",
                    role="other",
                    site=mrow[2],
                    mgmt_host=mrow[3],
                    manager_id=int(mrow[0]),
                    manager_name=str(mrow[1]),
                    enabled=bool(mrow[4]),
                    target_type="manager",
                    latest_version_id=int(mrow[6]) if mrow[6] is not None else None,
                    os_version=str(mrow[7]) if mrow[7] is not None else None,
                    last_backup_at=mrow[8],
                    last_collected_at=mrow[8],
                    backup_enabled=bool(mrow[4]),
                    not_configured_reason=str(mrow[5]) if mrow[5] is not None else None,
                )
                return DeviceDetailData(device=dev, snapshots=[], last_netbox_sync=None)

            row = conn.execute(
                """
                SELECT d.id, d.name, d.platform, d.role, d.site, d.mgmt_host,
                       d.manager_id, m.name, d.ha_mode, d.netbox_id, d.enabled,
                       lic.smart_status, lic.capabilities, d.last_collected_at,
                       COALESCE(cv_lat.os_version, d.sw_version),
                       cv_lat.id, cv_lat.collected_at,
                       d.backup_enabled, d.not_configured_reason
                  FROM gai.devices d
                  LEFT JOIN gai.managers m ON m.id = d.manager_id
                  LEFT JOIN gai.device_license_current lic ON lic.device_id = d.id
                  LEFT JOIN LATERAL (
                    SELECT cv.id, cv.os_version, cv.collected_at
                      FROM gai.config_versions cv
                     WHERE cv.device_id = d.id
                     ORDER BY cv.collected_at DESC, cv.id DESC
                     LIMIT 1
                  ) cv_lat ON true
                 WHERE d.id = %s
                """,
                (device_id,),
            ).fetchone()
            if row is None:
                return None
            snaps = self._query_snapshots(conn, device_id, limit=50)
            last_sync = self._query_last_netbox_sync(conn, device_id, str(row[1]))
        dev = DeviceSummary(
            id=int(row[0]),
            name=str(row[1]),
            platform=str(row[2]),
            role=row[3],
            site=row[4],
            mgmt_host=row[5],
            manager_id=row[6],
            manager_name=row[7],
            ha_mode=row[8],
            netbox_id=row[9],
            enabled=bool(row[10]),
            smart_status=row[11],
            capabilities=list(row[12] or []),
            last_collected_at=row[13],
            target_type="device",
            os_version=str(row[14]) if row[14] is not None else None,
            latest_version_id=int(row[15]) if row[15] is not None else None,
            last_backup_at=row[16],
            backup_enabled=bool(row[17]),
            not_configured_reason=str(row[18]) if row[18] is not None else None,
        )
        return DeviceDetailData(device=dev, snapshots=snaps, last_netbox_sync=last_sync)

    def _query_last_netbox_sync(
        self, conn: Any, device_id: int, device_name: str
    ) -> NetBoxSyncSummary | None:
        rows = conn.execute(
            """
            SELECT r.id::text, r.collector_run_id, r.status, r.started_at, r.finished_at,
                   r.device_id, r.summary, cr.status, cr.summary, cr.results
              FROM gai.runs r
              LEFT JOIN gai.collector_runs cr ON cr.id = r.collector_run_id
             WHERE r.kind = 'netbox_sync'
               AND (r.device_id IS NULL OR r.device_id = %s)
             ORDER BY r.started_at DESC
             LIMIT 10
            """,
            (device_id,),
        ).fetchall()
        if not rows:
            return None

        chosen = rows[0]
        for r in rows:
            run_sum = r[6] if isinstance(r[6], dict) else {}
            cr_res = r[9] if isinstance(r[9], list) else []
            has_dev_result = any(
                isinstance(item, dict) and str(item.get("device") or "") == device_name
                for item in (cr_res or run_sum.get("results") or [])
            )
            if r[5] == device_id or has_dev_result:
                chosen = r
                break

        run_summary = dict(chosen[6] or {}) if isinstance(chosen[6], dict) else {}
        cr_summary = dict(chosen[8] or {}) if isinstance(chosen[8], dict) else {}
        cr_results = list(chosen[9] or []) if isinstance(chosen[9], list) else []
        eff_status, dev_status, summary_text = _summarize_netbox_sync_entry(
            device_name,
            str(chosen[2]),
            run_summary,
            str(chosen[7]) if chosen[7] is not None else None,
            cr_summary,
            cr_results,
        )
        return NetBoxSyncSummary(
            run_id=str(chosen[0]),
            collector_run_id=int(chosen[1]) if chosen[1] is not None else None,
            status=eff_status,
            started_at=chosen[3],
            finished_at=chosen[4],
            device_status=dev_status,
            summary=summary_text,
        )

    def _query_snapshots(self, conn: Any, device_id: int, *, limit: int) -> list[SnapshotItem]:
        rows = conn.execute(
            """
            SELECT id, device_id, source, taken_at, storage_path, sha256, size_bytes, versions, created_at
              FROM gai.snapshots
             WHERE device_id = %s
             ORDER BY taken_at DESC, id DESC
             LIMIT %s
            """,
            (device_id, limit),
        ).fetchall()
        return [
            SnapshotItem(
                id=int(r[0]),
                device_id=int(r[1]),
                source=str(r[2]),
                taken_at=r[3],
                storage_path=str(r[4]),
                sha256=str(r[5]),
                size_bytes=r[6],
                versions=dict(r[7] or {}),
                created_at=r[8],
            )
            for r in rows
        ]

    def list_device_snapshots(self, device_id: int, *, limit: int = 100) -> list[SnapshotItem] | None:
        with self._conn() as conn:
            exists = conn.execute("SELECT 1 FROM gai.devices WHERE id = %s", (device_id,)).fetchone()
            if exists is None:
                return None
            return self._query_snapshots(conn, device_id, limit=limit)

    def get_snapshot_diff(
        self,
        device_id: int,
        from_id: int,
        to_id: int,
        *,
        snapshots_root: pathlib.Path,
        max_bytes: int = 5 * 1024 * 1024,
    ) -> SnapshotDiffData | None:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT id, device_id, source, taken_at, storage_path, sha256, size_bytes, versions, created_at
                  FROM gai.snapshots
                 WHERE device_id = %s AND id IN (%s, %s)
                """,
                (device_id, from_id, to_id),
            ).fetchall()
        by_id = {
            int(r[0]): SnapshotItem(
                id=int(r[0]),
                device_id=int(r[1]),
                source=str(r[2]),
                taken_at=r[3],
                storage_path=str(r[4]),
                sha256=str(r[5]),
                size_bytes=r[6],
                versions=dict(r[7] or {}),
                created_at=r[8],
            )
            for r in rows
        }
        s1, s2 = by_id.get(from_id), by_id.get(to_id)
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
        diff_text, added, removed, added_map = compute_unified_diff_and_added_lines(
            t1, t2, from_label=f"snapshot-{s1.id}", to_label=f"snapshot-{s2.id}"
        )
        tokens = extract_diff_candidate_tokens(t2, added_map)
        resolved_fcrs: dict[str, tuple[int, str]] = {}
        if tokens:
            # Exact matches on the indexed columns only (never wrap them in a function: that
            # reads every FCR row). Candidates cover the token as written, upper and lower case,
            # and the sanitized form GAI uses in object names.
            cands = sorted(
                {v for t in tokens for v in (t, t.upper(), t.lower(), normalize_fcr_token(t)) if v}
            )[:200]
            with self._conn() as conn:
                fcr_rows = conn.execute(_FCR_ID_LOOKUP_SQL, (cands, cands, cands)).fetchall()
            for fid, fnum, jkey, gnoc_cr in fcr_rows:
                canonical = str(fnum or jkey or gnoc_cr or f"FCR-{fid}")
                pair = (int(fid), canonical)
                for cand in (fnum, jkey, gnoc_cr):
                    if cand:
                        resolved_fcrs[str(cand)] = pair

        attributions = attribute_diff_lines(t2, added_map, resolved_fcrs)
        return SnapshotDiffData(
            device_id=device_id,
            from_snapshot=s1,
            to_snapshot=s2,
            added_lines=added,
            removed_lines=removed,
            diff=diff_text,
            from_content=t1,
            to_content=t2,
            attributions=attributions,
        )

    def search(self, query: str, *, limit: int = 25) -> list[SearchHit]:
        clean = query.strip()
        if not clean:
            return []
        like_pat = f"%{_like_escape(clean)}%"
        hits: list[SearchHit] = []
        seen: set[tuple[str, str]] = set()

        with self._conn() as conn:
            # 0. Exact lookup across indexed columns (sd_ticket, gcr_number, gnoc_cr_number, jira_key).
            variants = list(dict.fromkeys([clean, clean.upper(), clean.lower()]))
            exact_rows = conn.execute(
                """
                SELECT id, fcr_number, jira_key, sd_ticket, gcr_number, gnoc_cr_number, summary, source
                  FROM gai.fcrs
                 WHERE fcr_number = ANY(%s)
                    OR jira_key = ANY(%s)
                    OR sd_ticket = ANY(%s)
                    OR gcr_number = ANY(%s)
                    OR gnoc_cr_number = ANY(%s)
                 LIMIT %s
                """,
                (variants, variants, variants, variants, variants, limit),
            ).fetchall()
            for r in exact_rows:
                key = ("fcr", str(r[0]))
                if key in seen:
                    continue
                seen.add(key)
                title = r[1] or r[2] or r[4] or r[5] or f"FCR-{r[0]}"
                hits.append(
                    SearchHit(
                        kind="fcr",
                        id=str(r[0]),
                        title=str(title),
                        subtitle=str(r[6] or ""),
                        source=str(r[7]),
                    )
                )

            # 1. Indexed FCR ticket / CR / summary / requester match (fcrs_search_trgm_idx).
            if len(hits) < limit:
                fcr_rows = conn.execute(
                    """
                    SELECT id, fcr_number, jira_key, sd_ticket, gcr_number, gnoc_cr_number, summary, source
                      FROM gai.fcrs
                     WHERE (
                       coalesce(fcr_number, '') || ' ' ||
                       coalesce(jira_key, '') || ' ' ||
                       coalesce(sd_ticket, '') || ' ' ||
                       coalesce(gcr_number, '') || ' ' ||
                       coalesce(gnoc_cr_number, '') || ' ' ||
                       coalesce(summary, '') || ' ' ||
                       coalesce(requester, '')
                     ) ILIKE %s ESCAPE '\\'
                     ORDER BY received_at DESC, id DESC
                     LIMIT %s
                    """,
                    (like_pat, limit - len(hits)),
                ).fetchall()
                for r in fcr_rows:
                    key = ("fcr", str(r[0]))
                    if key in seen:
                        continue
                    seen.add(key)
                    title = r[1] or r[2] or r[4] or r[5] or f"FCR-{r[0]}"
                    hits.append(
                        SearchHit(
                            kind="fcr",
                            id=str(r[0]),
                            title=str(title),
                            subtitle=str(r[6] or ""),
                            source=str(r[7]),
                        )
                    )

            # 2. Devices match.
            if len(hits) < limit:
                dev_rows = conn.execute(
                    """
                    SELECT id, name, platform, coalesce(role, ''), coalesce(mgmt_host, '')
                      FROM gai.devices
                     WHERE name ILIKE %s ESCAPE '\\' OR coalesce(mgmt_host, '') ILIKE %s ESCAPE '\\'
                        OR coalesce(role, '') ILIKE %s ESCAPE '\\'
                     ORDER BY name ASC
                     LIMIT %s
                    """,
                    (like_pat, like_pat, like_pat, limit - len(hits)),
                ).fetchall()
                for r in dev_rows:
                    key = ("device", str(r[0]))
                    if key not in seen:
                        seen.add(key)
                        hits.append(
                            SearchHit(
                                kind="device",
                                id=str(r[0]),
                                title=str(r[1]),
                                subtitle=f"{r[2]} · {r[3] or ''}".strip(" ·"),
                            )
                        )

            # 3. Flow IPs (JSONB containment index fcr_intents_gin_idx) & rule names on coverage_results.
            if len(hits) < limit:
                ip_rows = conn.execute(
                    """
                    SELECT DISTINCT ON (f.id) f.id, coalesce(f.fcr_number, f.jira_key, 'FCR-' || f.id::text),
                           f.summary, f.source
                      FROM gai.fcr_intents fi
                      JOIN gai.fcrs f ON f.id = fi.fcr_id
                    WHERE fi.intent @> %s::jsonb OR fi.intent @> %s::jsonb
                     ORDER BY f.id DESC
                     LIMIT %s
                    """,
                    (
                        json.dumps({"flows": [{"source": clean}]}),
                        json.dumps({"flows": [{"destination": clean}]}),
                        limit - len(hits),
                    ),
                ).fetchall()
                for r in ip_rows:
                    key = ("fcr", str(r[0]))
                    if key not in seen:
                        seen.add(key)
                        hits.append(
                            SearchHit(
                                kind="fcr",
                                id=str(r[0]),
                                title=str(r[1]),
                                subtitle=str(r[2] or ""),
                                source=str(r[3]),
                            )
                        )

            if len(hits) < limit:
                rule_rows = conn.execute(
                    """
                    SELECT DISTINCT ON (f.id) f.id, coalesce(f.fcr_number, f.jira_key, 'FCR-' || f.id::text),
                           cr.verdict, cr.result->>'rule', f.source
                      FROM gai.coverage_results cr
                      JOIN gai.fcrs f ON f.id = cr.fcr_id
                     WHERE coalesce(cr.result->>'rule', '') ILIKE %s ESCAPE '\\'
                     ORDER BY f.id DESC
                     LIMIT %s
                    """,
                    (like_pat, limit - len(hits)),
                ).fetchall()
                for r in rule_rows:
                    key = ("rule", f"{r[0]}:{r[3] or ''}")
                    if key not in seen:
                        seen.add(key)
                        hits.append(
                            SearchHit(
                                kind="rule",
                                id=str(r[0]),
                                title=str(r[3] or r[1]),
                                subtitle=f"{r[1]} · {r[2]}",
                                source=str(r[4]),
                            )
                        )

        return hits[:limit]

    def check_duplicate_gnoc_cr(self, gnoc_cr_number: str) -> DuplicateCheckResult:
        clean = gnoc_cr_number.strip()
        if not clean:
            return DuplicateCheckResult(duplicate=False)
        variants = list(dict.fromkeys([clean, clean.upper(), clean.lower()]))
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT id, source, jira_key, gnoc_cr_number, fcr_number
                  FROM gai.fcrs
                 WHERE gnoc_cr_number = ANY(%s)
                 LIMIT 1
                """,
                (variants,),
            ).fetchone()
        if row is None:
            return DuplicateCheckResult(duplicate=False)
        return DuplicateCheckResult(
            duplicate=True,
            existing_fcr_id=int(row[0]),
            existing_source=str(row[1]),
            existing_ref=str(row[4] or row[2] or row[3] or f"FCR-{row[0]}"),
            existing_jira_key=str(row[2]) if row[2] is not None else None,
            existing_gnoc_cr_number=str(row[3]) if row[3] is not None else None,
            existing_fcr_number=str(row[4]) if row[4] is not None else None,
        )

    def get_active_device_lock(
        self,
        device_id: int | None,
        *,
        device_name: str | None = None,
        include_global_sync: bool = False,
    ) -> ActiveLockInfo | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT r.device_id, d.name, r.id::text, r.actor, r.kind, r.started_at
                  FROM gai.runs r
                  LEFT JOIN gai.devices d ON d.id = r.device_id
                 WHERE r.status = 'running'
                   AND (
                     (%s::bigint IS NOT NULL AND r.device_id = %s::bigint)
                     OR (%s::text IS NOT NULL AND d.name = %s::text)
                     OR (%s::boolean AND r.kind = 'netbox_sync')
                   )
                 ORDER BY r.started_at DESC, r.id DESC
                 LIMIT 1
                """,
                (device_id, device_id, device_name, device_name, include_global_sync),
            ).fetchone()
        if row is None:
            return None
        return ActiveLockInfo(
            device_id=int(row[0]) if row[0] is not None else None,
            device_name=str(row[1]) if row[1] is not None else None,
            run_id=str(row[2]),
            holder=str(row[3]),
            kind=str(row[4]),
            started_at=row[5],
        )

    def get_active_fcr_lock(self, fcr_id: int) -> ActiveLockInfo | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT r.device_id, d.name, r.id::text, r.actor, r.kind, r.started_at
                  FROM gai.runs r
                  LEFT JOIN gai.devices d ON d.id = r.device_id
                 WHERE r.status = 'running'
                   AND (
                     r.fcr_id = %s
                     OR r.device_id IN (
                       SELECT DISTINCT cr.device_id FROM gai.coverage_results cr WHERE cr.fcr_id = %s
                     )
                   )
                 ORDER BY r.started_at DESC, r.id DESC
                 LIMIT 1
                """,
                (fcr_id, fcr_id),
            ).fetchone()
        if row is None:
            return None
        return ActiveLockInfo(
            device_id=int(row[0]) if row[0] is not None else None,
            device_name=str(row[1]) if row[1] is not None else None,
            run_id=str(row[2]),
            holder=str(row[3]),
            kind=str(row[4]),
            started_at=row[5],
        )

    def get_device_by_id(self, device_id: int) -> DeviceSummary | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT d.id, d.name, d.platform, d.role, d.mgmt_host, d.manager_id, m.name,
                       d.ha_mode, d.netbox_id, d.enabled, dl.status, dl.capabilities, d.last_collected_at
                  FROM gai.devices d
                  LEFT JOIN gai.managers m ON m.id = d.manager_id
                  LEFT JOIN gai.device_license_current dl ON dl.device_id = d.id
                 WHERE d.id = %s
                """,
                (device_id,),
            ).fetchone()
        if row is None:
            return None
        return DeviceSummary(
            id=int(row[0]),
            name=str(row[1]),
            platform=str(row[2]),
            role=row[3],
            mgmt_host=row[4],
            manager_id=row[5],
            manager_name=row[6],
            ha_mode=row[7],
            netbox_id=row[8],
            enabled=bool(row[9]),
            smart_status=row[10],
            capabilities=list(row[11] or []),
            last_collected_at=row[12],
        )

    def get_latest_fcr_artifacts(self, fcr_id: int) -> tuple[str | None, list[ArtifactRecord]]:
        with self._conn() as conn:
            run_row = conn.execute(
                """
                SELECT id::text
                  FROM gai.runs
                 WHERE fcr_id = %s
                 ORDER BY started_at DESC, id DESC
                 LIMIT 1
                """,
                (fcr_id,),
            ).fetchone()
            if run_row is None:
                return None, []
            latest_run_id = str(run_row[0])
            art_rows = conn.execute(
                """
                SELECT id, run_id::text, kind, path, sha256, size, created_at
                  FROM gai.artifacts
                 WHERE run_id = %s::uuid
                 ORDER BY id ASC
                """,
                (latest_run_id,),
            ).fetchall()
        return latest_run_id, [
            ArtifactRecord(
                id=int(a[0]),
                run_id=str(a[1]),
                kind=str(a[2]),
                path=str(a[3]),
                sha256=str(a[4]),
                size=int(a[5]),
                created_at=a[6],
            )
            for a in art_rows
        ]

    def get_fcr_attachments_for_zip(self, fcr_id: int) -> list[StoredAttachmentRecord]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT id, fcr_id, kind, original_name, stored_name::text,
                       media_type, size, sha256, uploaded_by, uploaded_at
                  FROM gai.fcr_attachments
                 WHERE fcr_id = %s
                 ORDER BY id ASC
                """,
                (fcr_id,),
            ).fetchall()
        return [
            StoredAttachmentRecord(
                id=int(r[0]),
                fcr_id=int(r[1]),
                kind=str(r[2]),  # type: ignore[arg-type]
                original_name=str(r[3]),
                stored_name=str(r[4]),
                media_type=str(r[5]),
                size=int(r[6]),
                sha256=str(r[7]),
                uploaded_by=str(r[8]),
                uploaded_at=r[9],
            )
            for r in rows
        ]

    def accept_intake(self, intake: FcrIntake) -> FcrIntakeResult:
        with self._conn() as conn:
            return db_accept_intake(conn, intake)

    def _dashboard_shared_rows(
        self,
        conn: psycopg.Connection[Any],
        week_start: datetime.datetime,
        win_30d: datetime.datetime,
        win_24h: datetime.datetime,
    ) -> tuple[Any, ...]:
        """Tiles that are the same for every user (cached briefly by get_dashboard)."""
        week_row = conn.execute(_DASHBOARD_FCRS_THIS_WEEK_SQL, (week_start,)).fetchone()
        received_this_week = int(week_row[0]) if week_row else 0

        open_row = conn.execute(_DASHBOARD_OPEN_FCRS_SQL, (_COUNT_CAP + 1,)).fetchone()
        open_raw = int(open_row[0]) if open_row else 0
        open_exact = open_raw <= _COUNT_CAP
        open_now = open_raw if open_exact else _COUNT_CAP

        allowed_row = conn.execute(
            _DASHBOARD_ALREADY_ALLOWED_SQL,
            (win_30d, list(ANALYSED_FCR_STATUSES)),
        ).fetchone()
        allowed_num = int(allowed_row[0]) if allowed_row and allowed_row[0] is not None else 0
        allowed_den = int(allowed_row[1]) if allowed_row and allowed_row[1] is not None else 0

        median_row = conn.execute(_DASHBOARD_MEDIAN_PLAN_SQL, (win_30d, win_30d)).fetchone()
        median_sec = float(median_row[0]) if median_row and median_row[0] is not None else None
        sample_count = int(median_row[1]) if median_row and median_row[1] is not None else 0

        failed_row = conn.execute(_DASHBOARD_FAILED_RUNS_SQL, (win_24h,)).fetchone()
        failed_24h = int(failed_row[0]) if failed_row else 0

        nb_rows = conn.execute(_DASHBOARD_NETBOX_SYNC_SQL).fetchall()
        act_run_rows = conn.execute(_DASHBOARD_ACTIVITY_RUNS_SQL).fetchall()
        act_fcr_rows = conn.execute(_DASHBOARD_ACTIVITY_FCRS_SQL).fetchall()
        return (
            received_this_week, open_now, open_exact, allowed_num, allowed_den, median_sec,
            sample_count, failed_24h, nb_rows, act_run_rows, act_fcr_rows,
        )

    def get_dashboard(
        self,
        *,
        username: str,
        email: str | None = None,
        netbox_sync_interval_minutes: int = 30,
        now: datetime.datetime | None = None,
    ) -> DashboardData:
        week_start, tz_label = compute_server_week_start(now)
        now_utc = (
            now.astimezone(datetime.UTC)
            if now is not None
            else datetime.datetime.now(datetime.UTC)
        )
        win_30d = now_utc - datetime.timedelta(days=30)
        win_24h = now_utc - datetime.timedelta(hours=24)
        week_date = week_start.date().isoformat()
        date_30d = win_30d.date().isoformat()

        user_identities = list(
            dict.fromkeys(
                u.strip().lower()
                for u in (username, email or "")
                if u and u.strip()
            )
        )

        cache_ttl = _dashboard_cache_seconds() if now is None else 0.0
        cache_key = (week_start.isoformat(), netbox_sync_interval_minutes)
        shared: tuple[Any, ...] | None = None
        if cache_ttl > 0:
            with self._dashboard_cache_lock:
                cached = self._dashboard_shared_cache
                if (
                    cached is not None
                    and cached[1] == cache_key
                    and time.monotonic() - cached[0] < cache_ttl
                ):
                    shared = cached[2]

        with self._conn() as conn:
            if shared is None:
                shared = self._dashboard_shared_rows(conn, week_start, win_30d, win_24h)
                if cache_ttl > 0:
                    with self._dashboard_cache_lock:
                        self._dashboard_shared_cache = (time.monotonic(), cache_key, shared)
            (received_this_week, open_now, open_exact, allowed_num, allowed_den, median_sec,
             sample_count, failed_24h, nb_rows, act_run_rows, act_fcr_rows) = shared
            allowed_share = (allowed_num / allowed_den) if allowed_den > 0 else None

            my_fcrs: list[FcrSummary] = []
            if user_identities:
                candidate_ids = {
                    int(r[0])
                    for r in conn.execute(_DASHBOARD_MY_FCRS_CANDIDATES_SQL, (user_identities,) * 5)
                    if r[0] is not None
                }
                if candidate_ids:
                    my_rows = conn.execute(
                        """
                        SELECT f.id, f.source, f.jira_key, f.jira_url, f.sd_ticket, f.email_subject,
                               f.gcr_number, f.gnoc_cr_number, f.uploaded_by, f.fcr_number,
                               f.summary, f.requester, f.status, f.priority, f.business_reason,
                               f.rule_owner, f.access_until, f.notes, f.received_at, f.closed_at
                          FROM gai.fcrs f
                         WHERE f.id = ANY(%s)
                         ORDER BY f.received_at DESC, f.id DESC
                         LIMIT 20
                        """,
                        (sorted(candidate_ids),),
                    ).fetchall()
                    my_fcrs = self._hydrate_fcr_summaries(conn, my_rows)

        running_nb = next((r for r in nb_rows if str(r[1]) == "running"), None)
        finished_nb = next((r for r in nb_rows if r[3] is not None), None)
        if finished_nb is not None:
            last_finished_at = finished_nb[3]
            next_sync_at = last_finished_at + datetime.timedelta(
                minutes=netbox_sync_interval_minutes
            )
            nb_metrics = DashboardNetBoxSyncMetrics(
                status="running" if running_nb is not None else "scheduled",
                interval_minutes=netbox_sync_interval_minutes,
                last_run_id=str(finished_nb[0]),
                last_status=str(finished_nb[1]),
                last_finished_at=last_finished_at,
                next_sync_at=next_sync_at,
                running_run_id=str(running_nb[0]) if running_nb is not None else None,
                link="/devices",
            )
        else:
            nb_metrics = DashboardNetBoxSyncMetrics(
                status="running" if running_nb is not None else "not_yet",
                interval_minutes=netbox_sync_interval_minutes,
                running_run_id=str(running_nb[0]) if running_nb is not None else None,
                link="/devices",
            )

        activity: list[DashboardActivityItem] = []
        for r in act_run_rows:
            run_id = str(r[0])
            fcr_id = int(r[2]) if r[2] is not None else None
            fcr_num = str(r[3]) if r[3] is not None else (f"FCR-{fcr_id}" if fcr_id else None)
            dev_name = str(r[4]) if r[4] is not None else None
            parts = [p for p in (fcr_num, dev_name) if p]
            activity.append(
                DashboardActivityItem(
                    kind="run",
                    id=run_id,
                    occurred_at=r[5],
                    status=str(r[6]),
                    title=str(r[1]),
                    subtitle=" · ".join(parts),
                    fcr_id=fcr_id,
                    fcr_number=fcr_num,
                    run_id=run_id,
                    device_name=dev_name,
                    actor=str(r[7]) if r[7] is not None else None,
                    link=f"/runs/{run_id}",
                )
            )
        for r in act_fcr_rows:
            fid = int(r[0])
            label = str(r[1])
            activity.append(
                DashboardActivityItem(
                    kind="fcr_status",
                    id=f"fcr-{fid}",
                    occurred_at=r[4],
                    status=str(r[2]),
                    title=label,
                    subtitle=str(r[3] or ""),
                    fcr_id=fid,
                    fcr_number=label,
                    run_id=None,
                    device_name=None,
                    actor=str(r[5]) if r[5] is not None else None,
                    link=f"/changes/{fid}",
                )
            )
        activity.sort(key=lambda item: item.occurred_at, reverse=True)
        activity = activity[:20]

        return DashboardData(
            fcrs=DashboardFcrMetrics(
                received_this_week=received_this_week,
                week_start=week_start,
                server_timezone=tz_label,
                open_now=open_now,
                open_now_exact=open_exact,
                this_week_link=f"/changes?date_from={week_date}",
                open_now_link="/changes?open=true",
            ),
            already_allowed=DashboardAlreadyAllowedMetrics(
                numerator=allowed_num,
                denominator=allowed_den,
                share=allowed_share,
                window_days=30,
                link=f"/changes?status=no_change_needed&date_from={date_30d}",
            ),
            median_intake_to_plan=DashboardIntakeToPlanMetrics(
                median_seconds=median_sec,
                sample_count=sample_count,
                window_days=30,
                link=f"/changes?date_from={date_30d}",
            ),
            failed_runs=DashboardFailedRunsMetrics(
                count_24h=failed_24h,
                window_hours=24,
                link="/runs?status=failed",
            ),
            netbox_sync=nb_metrics,
            recent_activity=activity,
            my_fcrs=my_fcrs,
        )

    # ------------------------------------------------------------------
    # WP-20 T9: Backups, schedules, command sets, config versions & diff
    # ------------------------------------------------------------------

    @staticmethod
    def _read_verified_config_text(
        configs_root: pathlib.Path,
        storage_path: str,
        expected_sha256: str,
        *,
        max_bytes: int = 5 * 1024 * 1024,
    ) -> str:
        safe_path = resolve_stored_path(configs_root, storage_path)
        if not safe_path.is_file():
            raise SnapshotMissingError(f"Stored config file missing: {storage_path}")
        fd = os.open(safe_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as fh:
            compressed = fh.read(max_bytes + 1)
        if len(compressed) > max_bytes:
            raise SnapshotTooLargeError("Stored config exceeds maximum read size")
        raw = gzip.decompress(compressed)
        if len(raw) > max_bytes:
            raise SnapshotTooLargeError("Decompressed config exceeds maximum diff size")
        text = raw.decode("utf-8")
        actual_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if actual_sha != expected_sha256:
            raise SnapshotIntegrityError(
                f"SHA-256 mismatch for {storage_path}: expected {expected_sha256}, got {actual_sha}"
            )
        return text

    @staticmethod
    def _row_to_command_set(row: tuple[Any, ...]) -> ShowCommandSetItem:
        return ShowCommandSetItem(
            id=int(row[0]),
            name=str(row[1]),
            platform=str(row[2]),
            commands=list(row[3] or []),
            created_by=str(row[4]),
            version=int(row[5]),
            active=bool(row[6]),
            created_at=row[7],
            updated_at=row[8],
        )

    @staticmethod
    def _row_to_schedule(row: tuple[Any, ...]) -> BackupScheduleItem:
        return BackupScheduleItem(
            id=int(row[0]),
            name=str(row[1]),
            kind="show" if str(row[2]) == "show" else "config",
            command_set_id=int(row[3]) if row[3] is not None else None,
            selector=dict(row[4] or {}),
            rrule=str(row[5]),
            tz=str(row[6]),
            retention_override=dict(row[7]) if isinstance(row[7], dict) else None,
            enabled=bool(row[8]),
            version=int(row[9]),
            active=bool(row[10]),
            created_by=str(row[11]),
            created_at=row[12],
            updated_at=row[13],
        )

    @staticmethod
    def _row_to_version_record(row: tuple[Any, ...]) -> VersionDownloadRecord:
        return VersionDownloadRecord(
            id=int(row[0]),
            device_id=int(row[1]) if row[1] is not None else None,
            manager_id=int(row[2]) if row[2] is not None else None,
            device_name=str(row[3]),
            platform=str(row[4]),
            kind=str(row[5]),
            collected_at=row[6],
            normalised_sha256=str(row[7]),
            raw_sha256=str(row[8]),
            size=int(row[9]),
            storage_path=str(row[10]),
            os_version=str(row[11]) if row[11] is not None else None,
            previous_version_id=int(row[12]) if row[12] is not None else None,
            changed_lines=int(row[13] or 0),
            matched_fcr_ids=[int(x) for x in (row[14] or [])],
            drift=bool(row[15]),
        )

    def resolve_backup_targets(
        self,
        *,
        device_ids: list[int] | None = None,
        device_names: list[str] | None = None,
        selector: dict[str, Any] | None = None,
        all_devices: bool = False,
    ) -> list[DeviceSummary]:
        if all_devices:
            return [d for d in self.list_devices(limit=10_000, include_managers=True) if d.enabled]
        if device_names:
            wanted = {n.strip().lower() for n in device_names if n.strip()}
            all_items = self.list_devices(limit=10_000, include_managers=True)
            return [d for d in all_items if d.enabled and d.name.lower() in wanted]
        if device_ids:
            # One query instead of one per id (the grid can send 5,000 ids).
            wanted_ids = set(device_ids)
            return [
                d
                for d in self.list_devices(limit=10_000)
                if d.target_type == "device" and d.enabled and d.id in wanted_ids
            ]
        if selector:
            sel = parse_selector(selector)
            candidates = self.list_devices(limit=10_000, include_managers=True)
            return [
                d
                for d in candidates
                if d.enabled
                and sel.matches(
                    name=d.name,
                    platform=d.platform,
                    role=d.role,
                    site=d.site,
                    backup_enabled=d.backup_enabled,
                )
            ]
        return []

    def get_latest_versions_for_targets(
        self,
        *,
        device_ids: list[int] | None = None,
        device_names: list[str] | None = None,
        selector: dict[str, Any] | None = None,
        all_devices: bool = False,
        version_ids: list[int] | None = None,
        kind: str | None = None,
    ) -> list[VersionDownloadRecord]:
        with self._conn() as conn:
            if version_ids:
                rows = conn.execute(
                    """
                    SELECT cv.id, cv.device_id, cv.manager_id,
                           COALESCE(d.name, m.name, 'unknown'),
                           COALESCE(d.platform, 'fmc'),
                           cv.kind, cv.collected_at, cv.normalised_sha256,
                           cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                           cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                      FROM gai.config_versions cv
                      LEFT JOIN gai.devices d ON d.id = cv.device_id
                      LEFT JOIN gai.managers m ON m.id = cv.manager_id
                     WHERE cv.id = ANY(%s)
                     ORDER BY cv.id ASC
                    """,
                    (list(version_ids),),
                ).fetchall()
                return [self._row_to_version_record(r) for r in rows]

        targets = self.resolve_backup_targets(
            device_ids=device_ids,
            device_names=device_names,
            selector=selector,
            all_devices=all_devices,
        )
        if not targets:
            return []
        dev_ids = [t.id for t in targets if t.target_type == "device"]
        mgr_ids = [t.id for t in targets if t.target_type == "manager"]
        out: list[VersionDownloadRecord] = []
        with self._conn() as conn:
            if dev_ids:
                kind_clause = sql.SQL("AND cv.kind = %s") if kind else sql.SQL("")
                params: list[Any] = [dev_ids]
                if kind:
                    params.append(kind)
                d_rows = conn.execute(
                    sql.SQL(
                        """
                        SELECT cv.id, cv.device_id, cv.manager_id,
                               d.name, d.platform,
                               cv.kind, cv.collected_at, cv.normalised_sha256,
                               cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                               cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                          FROM gai.devices d
                          JOIN LATERAL (
                            SELECT c.*
                              FROM gai.config_versions c
                             WHERE c.device_id = d.id {kc}
                             ORDER BY c.collected_at DESC, c.id DESC
                             LIMIT 1
                          ) cv ON true
                         WHERE d.id = ANY(%s)
                         ORDER BY d.name ASC
                        """
                    ).format(kc=sql.SQL("AND c.kind = %s") if kind else sql.SQL("")),
                    ([kind, dev_ids] if kind else [dev_ids]),
                ).fetchall()
                out.extend(self._row_to_version_record(r) for r in d_rows)
                _ = kind_clause, params
            if mgr_ids:
                m_rows = conn.execute(
                    sql.SQL(
                        """
                        SELECT cv.id, cv.device_id, cv.manager_id,
                               m.name, 'fmc'::text,
                               cv.kind, cv.collected_at, cv.normalised_sha256,
                               cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                               cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                          FROM gai.managers m
                          JOIN LATERAL (
                            SELECT c.*
                              FROM gai.config_versions c
                             WHERE c.manager_id = m.id {kc}
                             ORDER BY c.collected_at DESC, c.id DESC
                             LIMIT 1
                          ) cv ON true
                         WHERE m.id = ANY(%s)
                         ORDER BY m.name ASC
                        """
                    ).format(kc=sql.SQL("AND c.kind = %s") if kind else sql.SQL("")),
                    ([kind, mgr_ids] if kind else [mgr_ids]),
                ).fetchall()
                out.extend(self._row_to_version_record(r) for r in m_rows)
        return out

    def list_backup_jobs(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> BackupJobListPage:
        safe_limit = max(1, min(int(limit), 200))
        safe_offset = max(0, int(offset))
        clauses: list[sql.Composable] = []
        params: list[Any] = []
        if status:
            clauses.append(sql.SQL("bj.status = %s"))
            params.append(status)
        if kind:
            clauses.append(sql.SQL("bj.kind = %s"))
            params.append(kind)
        where_sql = (
            sql.SQL("WHERE ") + sql.SQL(" AND ").join(clauses) if clauses else sql.SQL("")
        )
        with self._conn() as conn:
            # QA WP-20 T9 F1: capped count, never a whole-table COUNT.
            total_row = conn.execute(
                sql.SQL(
                    "SELECT COUNT(*) FROM (SELECT 1 FROM gai.backup_jobs bj {w} LIMIT %s) capped"
                ).format(w=where_sql),
                [*params, _COUNT_CAP + 1],
            ).fetchone()
            rows = conn.execute(
                sql.SQL(
                    """
                    SELECT bj.id, bj.kind, bj.trigger, bj.actor, bj.schedule_id,
                           bj.command_set_id, bj.requested_device_count, bj.started_at,
                           bj.finished_at, bj.status, bj.run_id::text
                      FROM gai.backup_jobs bj
                      {w}
                     ORDER BY bj.started_at DESC, bj.id DESC
                     LIMIT %s OFFSET %s
                    """
                ).format(w=where_sql),
                [*params, safe_limit, safe_offset],
            ).fetchall()
        items = [
            BackupJobSummary(
                id=int(r[0]),
                kind="show" if str(r[1]) == "show" else "config",
                trigger=str(r[2]),  # type: ignore[arg-type]
                actor=str(r[3]),
                schedule_id=int(r[4]) if r[4] is not None else None,
                command_set_id=int(r[5]) if r[5] is not None else None,
                requested_device_count=int(r[6]),
                started_at=r[7],
                finished_at=r[8],
                status=str(r[9]),
                run_id=str(r[10]) if r[10] is not None else None,
                channel=f"gai:run:{r[10]}" if r[10] is not None else None,
            )
            for r in rows
        ]
        return BackupJobListPage(
            items=items,
            total=min(int(total_row[0]), _COUNT_CAP) if total_row else 0,
            limit=safe_limit,
            offset=safe_offset,
        )

    def get_backup_job(self, job_ref: str) -> BackupJobDetailData | None:
        ref = parse_backup_job_ref(job_ref)
        if ref is None:
            return None
        clean = str(ref)
        with self._conn() as conn:
            if isinstance(ref, int):
                job_row = conn.execute(
                    """
                    SELECT id, kind, trigger, actor, schedule_id, command_set_id,
                           requested_device_count, started_at, finished_at, status, run_id::text
                      FROM gai.backup_jobs
                     WHERE id = %s
                    """,
                    (int(clean),),
                ).fetchone()
            else:
                parsed_uuid = clean
                job_row = conn.execute(
                    """
                    SELECT id, kind, trigger, actor, schedule_id, command_set_id,
                           requested_device_count, started_at, finished_at, status, run_id::text
                      FROM gai.backup_jobs
                     WHERE run_id = %s::uuid
                     ORDER BY id DESC
                     LIMIT 1
                    """,
                    (parsed_uuid,),
                ).fetchone()
            if job_row is None:
                return None
            jid = int(job_row[0])
            dev_rows = conn.execute(
                """
                SELECT bjd.id, bjd.device_id, bjd.manager_id,
                       COALESCE(d.name, m.name, 'unknown'),
                       COALESCE(d.platform, 'fmc'),
                       NULL::text,
                       bjd.status, bjd.error_class, bjd.error_message,
                       bjd.started_at, bjd.finished_at, bjd.version_id
                  FROM gai.backup_job_devices bjd
                  LEFT JOIN gai.devices d ON d.id = bjd.device_id
                  LEFT JOIN gai.managers m ON m.id = bjd.manager_id
                 WHERE bjd.job_id = %s
                 ORDER BY bjd.id ASC
                """,
                (jid,),
            ).fetchall()

        job = BackupJobSummary(
            id=jid,
            kind="show" if str(job_row[1]) == "show" else "config",
            trigger=str(job_row[2]),  # type: ignore[arg-type]
            actor=str(job_row[3]),
            schedule_id=int(job_row[4]) if job_row[4] is not None else None,
            command_set_id=int(job_row[5]) if job_row[5] is not None else None,
            requested_device_count=int(job_row[6]),
            started_at=job_row[7],
            finished_at=job_row[8],
            status=str(job_row[9]),
            run_id=str(job_row[10]) if job_row[10] is not None else None,
            channel=f"gai:run:{job_row[10]}" if job_row[10] is not None else None,
        )
        devices = [
            BackupJobDeviceItem(
                id=int(r[0]),
                device_id=int(r[1]) if r[1] is not None else None,
                manager_id=int(r[2]) if r[2] is not None else None,
                device_name=str(r[3]),
                platform=str(r[4]) if r[4] is not None else None,
                site=str(r[5]) if r[5] is not None else None,
                status=str(r[6]),
                error_class=str(r[7]) if r[7] is not None else None,
                error_message=str(r[8]) if r[8] is not None else None,
                started_at=r[9],
                finished_at=r[10],
                version_id=int(r[11]) if r[11] is not None else None,
            )
            for r in dev_rows
        ]
        return BackupJobDetailData(job=job, devices=devices)

    def get_backup_job_download_items(
        self,
        job_ref: str,
        *,
        version_ids: list[int] | None = None,
    ) -> tuple[BackupJobSummary, list[VersionDownloadRecord], list[ShowOutputDownloadItem]] | None:
        detail = self.get_backup_job(job_ref)
        if detail is None:
            return None
        vids = [d.version_id for d in detail.devices if d.version_id is not None]
        if version_ids:
            wanted = set(version_ids)
            vids = [v for v in vids if v in wanted]

        versions: list[VersionDownloadRecord] = []
        show_items: list[ShowOutputDownloadItem] = []
        with self._conn() as conn:
            if vids:
                v_rows = conn.execute(
                    """
                    SELECT cv.id, cv.device_id, cv.manager_id,
                           COALESCE(d.name, m.name, 'unknown'),
                           COALESCE(d.platform, 'fmc'),
                           cv.kind, cv.collected_at, cv.normalised_sha256,
                           cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                           cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                      FROM gai.config_versions cv
                      LEFT JOIN gai.devices d ON d.id = cv.device_id
                      LEFT JOIN gai.managers m ON m.id = cv.manager_id
                     WHERE cv.id = ANY(%s)
                     ORDER BY cv.id ASC
                    """,
                    (vids,),
                ).fetchall()
                versions = [self._row_to_version_record(r) for r in v_rows]

            so_rows = conn.execute(
                """
                SELECT so.id, so.device_id, d.name, d.platform, so.command_set_id,
                       so.command, so.collected_at, so.sha256, so.storage_path
                  FROM gai.show_outputs so
                  JOIN gai.devices d ON d.id = so.device_id
                 WHERE so.job_id = %s
                 ORDER BY so.id ASC
                """,
                (detail.job.id,),
            ).fetchall()
            show_items = [
                ShowOutputDownloadItem(
                    id=int(r[0]),
                    device_id=int(r[1]),
                    device_name=str(r[2]),
                    platform=str(r[3]),
                    command_set_id=int(r[4]) if r[4] is not None else None,
                    command=str(r[5]),
                    collected_at=r[6],
                    sha256=str(r[7]),
                    size=0,
                    storage_path=str(r[8]),
                )
                for r in so_rows
            ]
        return detail.job, versions, show_items

    def _hydrate_version_extras(
        self, conn: Any, version_ids: list[int], fcr_ids: list[int]
    ) -> tuple[dict[int, LinkedFcrRef], dict[int, DriftResolutionSummary]]:
        fcr_map: dict[int, LinkedFcrRef] = {}
        if fcr_ids:
            f_rows = conn.execute(
                """
                SELECT id, fcr_number, gcr_number, gnoc_cr_number, jira_key
                  FROM gai.fcrs
                 WHERE id = ANY(%s)
                """,
                (fcr_ids,),
            ).fetchall()
            for fr in f_rows:
                fid = int(fr[0])
                fcr_map[fid] = LinkedFcrRef(
                    fcr_id=fid,
                    fcr_number=str(fr[1]) if fr[1] is not None else None,
                    gcr_number=str(fr[2]) if fr[2] is not None else None,
                    gnoc_cr_number=str(fr[3]) if fr[3] is not None else None,
                    jira_key=str(fr[4]) if fr[4] is not None else None,
                )

        res_map: dict[int, DriftResolutionSummary] = {}
        if version_ids:
            r_rows = conn.execute(
                """
                SELECT DISTINCT ON (dr.config_version_id)
                       dr.id, dr.config_version_id, dr.resolution, dr.fcr_id,
                       f.fcr_number, dr.reverted_by_version_id, dr.reason,
                       dr.resolved_by, dr.resolved_at
                  FROM gai.drift_resolutions dr
                  LEFT JOIN gai.fcrs f ON f.id = dr.fcr_id
                 WHERE dr.config_version_id = ANY(%s)
                 ORDER BY dr.config_version_id, dr.resolved_at DESC, dr.id DESC
                """,
                (version_ids,),
            ).fetchall()
            for rr in r_rows:
                cv_id = int(rr[1])
                res_map[cv_id] = DriftResolutionSummary(
                    id=int(rr[0]),
                    config_version_id=cv_id,
                    resolution=str(rr[2]),  # type: ignore[arg-type]
                    fcr_id=int(rr[3]) if rr[3] is not None else None,
                    fcr_number=str(rr[4]) if rr[4] is not None else None,
                    reverted_by_version_id=int(rr[5]) if rr[5] is not None else None,
                    reason=str(rr[6]) if rr[6] is not None else None,
                    resolved_by=str(rr[7]),
                    resolved_at=rr[8],
                )
        return fcr_map, res_map

    def list_device_config_versions(
        self,
        device_id: int,
        *,
        kind: str | None = None,
        target_type: Literal["device", "manager"] = "device",
        limit: int = 50,
        offset: int = 0,
    ) -> ConfigVersionListPage | None:
        safe_limit = max(1, min(int(limit), 200))
        safe_offset = max(0, int(offset))
        id_col = sql.Identifier("manager_id" if target_type == "manager" else "device_id")
        target_table = sql.Identifier("gai", "managers" if target_type == "manager" else "devices")
        with self._conn() as conn:
            dev_exists = conn.execute(
                sql.SQL("SELECT 1 FROM {tbl} WHERE id = %s").format(tbl=target_table),
                (device_id,),
            ).fetchone()
            if dev_exists is None:
                return None
            if kind:
                total_row = conn.execute(
                    sql.SQL(
                        "SELECT COUNT(*) FROM gai.config_versions WHERE {col} = %s AND kind = %s"
                    ).format(col=id_col),
                    (device_id, kind),
                ).fetchone()
                rows = conn.execute(
                    sql.SQL(
                        """
                        SELECT id, device_id, manager_id, kind, collected_at,
                               normalised_sha256, raw_sha256, size, os_version,
                               previous_version_id, changed_lines, matched_fcr_ids, drift
                          FROM gai.config_versions
                         WHERE {col} = %s AND kind = %s
                         ORDER BY collected_at DESC, id DESC
                         LIMIT %s OFFSET %s
                        """
                    ).format(col=id_col),
                    (device_id, kind, safe_limit, safe_offset),
                ).fetchall()
            else:
                total_row = conn.execute(
                    sql.SQL("SELECT COUNT(*) FROM gai.config_versions WHERE {col} = %s").format(col=id_col),
                    (device_id,),
                ).fetchone()
                rows = conn.execute(
                    sql.SQL(
                        """
                        SELECT id, device_id, manager_id, kind, collected_at,
                               normalised_sha256, raw_sha256, size, os_version,
                               previous_version_id, changed_lines, matched_fcr_ids, drift
                          FROM gai.config_versions
                         WHERE {col} = %s
                         ORDER BY collected_at DESC, id DESC
                         LIMIT %s OFFSET %s
                        """
                    ).format(col=id_col),
                    (device_id, safe_limit, safe_offset),
                ).fetchall()
            vids = [int(r[0]) for r in rows]
            all_fcr_ids = sorted({int(x) for r in rows for x in (r[11] or [])})
            fcr_map, res_map = self._hydrate_version_extras(conn, vids, all_fcr_ids)

        items = [
            ConfigVersionItem(
                id=int(r[0]),
                device_id=int(r[1]) if r[1] is not None else None,
                manager_id=int(r[2]) if r[2] is not None else None,
                kind=str(r[3]),
                collected_at=r[4],
                normalised_sha256=str(r[5]),
                raw_sha256=str(r[6]),
                size=int(r[7]),
                os_version=str(r[8]) if r[8] is not None else None,
                previous_version_id=int(r[9]) if r[9] is not None else None,
                changed_lines=int(r[10] or 0),
                matched_fcr_ids=[int(x) for x in (r[11] or [])],
                drift=bool(r[12]),
                matched_fcrs=[fcr_map[int(x)] for x in (r[11] or []) if int(x) in fcr_map],
                drift_resolution=res_map.get(int(r[0])),
            )
            for r in rows
        ]
        return ConfigVersionListPage(
            items=items,
            total=int(total_row[0]) if total_row else 0,
            limit=safe_limit,
            offset=safe_offset,
        )

    def get_config_version_download(self, version_id: int) -> VersionDownloadRecord | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT cv.id, cv.device_id, cv.manager_id,
                       COALESCE(d.name, m.name, 'unknown'),
                       COALESCE(d.platform, 'fmc'),
                       cv.kind, cv.collected_at, cv.normalised_sha256,
                       cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                       cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                  FROM gai.config_versions cv
                  LEFT JOIN gai.devices d ON d.id = cv.device_id
                  LEFT JOIN gai.managers m ON m.id = cv.manager_id
                 WHERE cv.id = %s
                """,
                (version_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_version_record(row)

    def get_config_version_diff(
        self,
        device_id: int,
        from_selector: str,
        to_selector: str,
        *,
        kind: str | None = None,
        target_type: Literal["device", "manager"] = "device",
        configs_root: pathlib.Path,
        max_bytes: int = 5 * 1024 * 1024,
    ) -> SnapshotDiffData | None:
        id_col = sql.Identifier("manager_id" if target_type == "manager" else "device_id")
        target_table = sql.Identifier("gai", "managers" if target_type == "manager" else "devices")
        with self._conn() as conn:
            dev_exists = conn.execute(
                sql.SQL("SELECT 1 FROM {tbl} WHERE id = %s").format(tbl=target_table),
                (device_id,),
            ).fetchone()
            if dev_exists is None:
                return None

            def _fetch_one_by_id(vid: int) -> VersionDownloadRecord | None:
                row = conn.execute(
                    sql.SQL(
                        """
                        SELECT cv.id, cv.device_id, cv.manager_id,
                               COALESCE(d.name, m.name, 'unknown'),
                               COALESCE(d.platform, 'fmc'),
                               cv.kind, cv.collected_at, cv.normalised_sha256,
                               cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                               cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                          FROM gai.config_versions cv
                          LEFT JOIN gai.devices d ON d.id = cv.device_id
                          LEFT JOIN gai.managers m ON m.id = cv.manager_id
                         WHERE cv.id = %s AND cv.{col} = %s
                        """
                    ).format(col=id_col),
                    (vid, device_id),
                ).fetchone()
                return self._row_to_version_record(row) if row is not None else None

            def _fetch_latest(target_kind: str | None) -> VersionDownloadRecord | None:
                if target_kind:
                    row = conn.execute(
                        sql.SQL(
                            """
                            SELECT cv.id, cv.device_id, cv.manager_id,
                                   COALESCE(d.name, m.name, 'unknown'),
                                   COALESCE(d.platform, 'fmc'),
                                   cv.kind, cv.collected_at, cv.normalised_sha256,
                                   cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                                   cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                              FROM gai.config_versions cv
                              LEFT JOIN gai.devices d ON d.id = cv.device_id
                              LEFT JOIN gai.managers m ON m.id = cv.manager_id
                             WHERE cv.{col} = %s AND cv.kind = %s
                             ORDER BY cv.collected_at DESC, cv.id DESC
                             LIMIT 1
                            """
                        ).format(col=id_col),
                        (device_id, target_kind),
                    ).fetchone()
                else:
                    row = conn.execute(
                        sql.SQL(
                            """
                            SELECT cv.id, cv.device_id, cv.manager_id,
                                   COALESCE(d.name, m.name, 'unknown'),
                                   COALESCE(d.platform, 'fmc'),
                                   cv.kind, cv.collected_at, cv.normalised_sha256,
                                   cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                                   cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                              FROM gai.config_versions cv
                              LEFT JOIN gai.devices d ON d.id = cv.device_id
                              LEFT JOIN gai.managers m ON m.id = cv.manager_id
                             WHERE cv.{col} = %s
                             ORDER BY cv.collected_at DESC, cv.id DESC
                             LIMIT 1
                            """
                        ).format(col=id_col),
                        (device_id,),
                    ).fetchone()
                return self._row_to_version_record(row) if row is not None else None

            if to_selector == "latest":
                v_to = _fetch_latest(kind)
            elif _is_db_id(to_selector):
                v_to = _fetch_one_by_id(int(to_selector))
            else:
                v_to = None
            if v_to is None:
                return None

            if from_selector == "previous":
                if v_to.previous_version_id is not None:
                    v_from = _fetch_one_by_id(v_to.previous_version_id)
                else:
                    prev_row = conn.execute(
                        sql.SQL(
                            """
                            SELECT cv.id, cv.device_id, cv.manager_id,
                                   COALESCE(d.name, m.name, 'unknown'),
                                   COALESCE(d.platform, 'fmc'),
                                   cv.kind, cv.collected_at, cv.normalised_sha256,
                                   cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                                   cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                              FROM gai.config_versions cv
                              LEFT JOIN gai.devices d ON d.id = cv.device_id
                              LEFT JOIN gai.managers m ON m.id = cv.manager_id
                             WHERE cv.{col} = %s AND cv.kind = %s AND cv.id < %s
                             ORDER BY cv.collected_at DESC, cv.id DESC
                             LIMIT 1
                            """
                        ).format(col=id_col),
                        (device_id, v_to.kind, v_to.id),
                    ).fetchone()
                    v_from = self._row_to_version_record(prev_row) if prev_row is not None else None
            elif _is_db_id(from_selector):
                v_from = _fetch_one_by_id(int(from_selector))
            else:
                v_from = None
            if v_from is None:
                return None

        text_from = self._read_verified_config_text(
            configs_root, v_from.storage_path, v_from.normalised_sha256, max_bytes=max_bytes
        )
        text_to = self._read_verified_config_text(
            configs_root, v_to.storage_path, v_to.normalised_sha256, max_bytes=max_bytes
        )
        res = diff_configs(
            text_from,
            text_to,
            device=v_to.device_name,
            platform=v_to.platform,
            kind=v_to.kind,
            from_version_id=v_from.id,
            to_version_id=v_to.id,
        )
        return SnapshotDiffData(
            device_id=device_id,
            from_snapshot=SnapshotItem(
                id=v_from.id,
                device_id=device_id,
                source=v_from.kind,
                taken_at=v_from.collected_at,
                storage_path=v_from.storage_path,
                sha256=v_from.normalised_sha256,
                size_bytes=v_from.size,
                versions={},
                created_at=v_from.collected_at,
            ),
            to_snapshot=SnapshotItem(
                id=v_to.id,
                device_id=device_id,
                source=v_to.kind,
                taken_at=v_to.collected_at,
                storage_path=v_to.storage_path,
                sha256=v_to.normalised_sha256,
                size_bytes=v_to.size,
                versions={},
                created_at=v_to.collected_at,
            ),
            added_lines=len(res.added_lines),
            removed_lines=len(res.removed_lines),
            diff=res.unified,
            from_content=text_from,
            to_content=text_to,
            attributions=[],
            config_diff=ConfigDiffData.model_validate(res.model_dump()),
        )

    def list_device_show_outputs(
        self,
        device_id: int,
        *,
        command_set_id: int | None = None,
        command: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> ShowOutputListPage | None:
        safe_limit = max(1, min(int(limit), 200))
        safe_offset = max(0, int(offset))
        with self._conn() as conn:
            dev_exists = conn.execute("SELECT 1 FROM gai.devices WHERE id = %s", (device_id,)).fetchone()
            if dev_exists is None:
                return None
            clauses: list[sql.Composable] = [sql.SQL("so.device_id = %s")]
            params: list[Any] = [device_id]
            if command_set_id is not None:
                clauses.append(sql.SQL("so.command_set_id = %s"))
                params.append(command_set_id)
            if command:
                clauses.append(sql.SQL("so.command = %s"))
                params.append(command)
            where_sql = sql.SQL(" AND ").join(clauses)
            total_row = conn.execute(
                sql.SQL("SELECT COUNT(*) FROM gai.show_outputs so WHERE {w}").format(w=where_sql),
                params,
            ).fetchone()
            rows = conn.execute(
                sql.SQL(
                    """
                    SELECT so.id, so.job_id, so.device_id, so.command_set_id, cs.name,
                           so.command_set_version, so.command, so.collected_at, so.sha256,
                           so.previous_id, so.changed
                      FROM gai.show_outputs so
                      LEFT JOIN gai.show_command_sets cs ON cs.id = so.command_set_id
                     WHERE {w}
                     ORDER BY so.collected_at DESC, so.id DESC
                     LIMIT %s OFFSET %s
                    """
                ).format(w=where_sql),
                [*params, safe_limit, safe_offset],
            ).fetchall()
        items = [
            ShowOutputItem(
                id=int(r[0]),
                job_id=int(r[1]),
                device_id=int(r[2]),
                command_set_id=int(r[3]),
                command_set_name=str(r[4]) if r[4] is not None else None,
                command_set_version=int(r[5]),
                command=str(r[6]),
                collected_at=r[7],
                sha256=str(r[8]),
                previous_id=int(r[9]) if r[9] is not None else None,
                changed=bool(r[10]),
            )
            for r in rows
        ]
        return ShowOutputListPage(
            items=items,
            total=int(total_row[0]) if total_row else 0,
            limit=safe_limit,
            offset=safe_offset,
        )

    def get_show_output_download(self, output_id: int) -> ShowOutputDownloadItem | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT so.id, so.device_id, d.name, d.platform, so.command_set_id,
                       so.command, so.collected_at, so.sha256, so.storage_path
                  FROM gai.show_outputs so
                  JOIN gai.devices d ON d.id = so.device_id
                 WHERE so.id = %s
                """,
                (output_id,),
            ).fetchone()
        if row is None:
            return None
        return ShowOutputDownloadItem(
            id=int(row[0]),
            device_id=int(row[1]),
            device_name=str(row[2]),
            platform=str(row[3]),
            command_set_id=int(row[4]) if row[4] is not None else None,
            command=str(row[5]),
            collected_at=row[6],
            sha256=str(row[7]),
            size=0,
            storage_path=str(row[8]),
        )

    def get_show_output_diff(
        self,
        device_id: int,
        from_id: int,
        to_id: int,
        *,
        configs_root: pathlib.Path,
        max_bytes: int = 5 * 1024 * 1024,
    ) -> SnapshotDiffData | None:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT so.id, so.device_id, d.name, d.platform, so.command,
                       so.collected_at, so.sha256, so.storage_path
                  FROM gai.show_outputs so
                  JOIN gai.devices d ON d.id = so.device_id
                 WHERE so.device_id = %s AND so.id IN (%s, %s)
                """,
                (device_id, from_id, to_id),
            ).fetchall()
        by_id = {int(r[0]): r for r in rows}
        r_from = by_id.get(from_id)
        r_to = by_id.get(to_id)
        if r_from is None or r_to is None:
            return None
        t_from = self._read_verified_config_text(
            configs_root, str(r_from[7]), str(r_from[6]), max_bytes=max_bytes
        )
        t_to = self._read_verified_config_text(
            configs_root, str(r_to[7]), str(r_to[6]), max_bytes=max_bytes
        )
        res = diff_configs(
            t_from,
            t_to,
            device=str(r_to[2]),
            platform=str(r_to[3]),
            kind="show",
            from_label=f"{r_from[4]} #{from_id}",
            to_label=f"{r_to[4]} #{to_id}",
            from_version_id=from_id,
            to_version_id=to_id,
        )
        return SnapshotDiffData(
            device_id=device_id,
            from_snapshot=SnapshotItem(
                id=from_id,
                device_id=device_id,
                source=str(r_from[4]),
                taken_at=r_from[5],
                storage_path=str(r_from[7]),
                sha256=str(r_from[6]),
                created_at=r_from[5],
            ),
            to_snapshot=SnapshotItem(
                id=to_id,
                device_id=device_id,
                source=str(r_to[4]),
                taken_at=r_to[5],
                storage_path=str(r_to[7]),
                sha256=str(r_to[6]),
                created_at=r_to[5],
            ),
            added_lines=len(res.added_lines),
            removed_lines=len(res.removed_lines),
            diff=res.unified,
            from_content=t_from,
            to_content=t_to,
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
        def _resolve_target_version(
            conn: Any, ref: str, explicit_vid: int | None
        ) -> VersionDownloadRecord | None:
            if explicit_vid is not None:
                row = conn.execute(
                    """
                    SELECT cv.id, cv.device_id, cv.manager_id,
                           COALESCE(d.name, m.name, 'unknown'),
                           COALESCE(d.platform, 'fmc'),
                           cv.kind, cv.collected_at, cv.normalised_sha256,
                           cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                           cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                      FROM gai.config_versions cv
                      LEFT JOIN gai.devices d ON d.id = cv.device_id
                      LEFT JOIN gai.managers m ON m.id = cv.manager_id
                     WHERE cv.id = %s
                    """,
                    (explicit_vid,),
                ).fetchone()
                return self._row_to_version_record(row) if row is not None else None

            clean = ref.strip()
            if not clean:
                return None
            if _is_db_id(clean):
                d_row = conn.execute("SELECT id FROM gai.devices WHERE id = %s", (int(clean),)).fetchone()
                ttype, tid = ("device", int(d_row[0])) if d_row else (None, None)
            else:
                d_row = conn.execute(
                    "SELECT id FROM gai.devices WHERE lower(name) = lower(%s) ORDER BY id ASC LIMIT 1",
                    (clean,),
                ).fetchone()
                if d_row:
                    ttype, tid = "device", int(d_row[0])
                else:
                    m_row = conn.execute(
                        "SELECT id FROM gai.managers WHERE lower(name) = lower(%s) ORDER BY id ASC LIMIT 1",
                        (clean,),
                    ).fetchone()
                    ttype, tid = ("manager", int(m_row[0])) if m_row else (None, None)
            if ttype is None or tid is None:
                return None
            id_col = sql.Identifier("manager_id" if ttype == "manager" else "device_id")
            if kind:
                vrow = conn.execute(
                    sql.SQL(
                        """
                        SELECT cv.id, cv.device_id, cv.manager_id,
                               COALESCE(d.name, m.name, 'unknown'),
                               COALESCE(d.platform, 'fmc'),
                               cv.kind, cv.collected_at, cv.normalised_sha256,
                               cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                               cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                          FROM gai.config_versions cv
                          LEFT JOIN gai.devices d ON d.id = cv.device_id
                          LEFT JOIN gai.managers m ON m.id = cv.manager_id
                         WHERE cv.{col} = %s AND cv.kind = %s
                         ORDER BY cv.collected_at DESC, cv.id DESC
                         LIMIT 1
                        """
                    ).format(col=id_col),
                    (tid, kind),
                ).fetchone()
            else:
                vrow = conn.execute(
                    sql.SQL(
                        """
                        SELECT cv.id, cv.device_id, cv.manager_id,
                               COALESCE(d.name, m.name, 'unknown'),
                               COALESCE(d.platform, 'fmc'),
                               cv.kind, cv.collected_at, cv.normalised_sha256,
                               cv.raw_sha256, cv.size, cv.storage_path, cv.os_version,
                               cv.previous_version_id, cv.changed_lines, cv.matched_fcr_ids, cv.drift
                          FROM gai.config_versions cv
                          LEFT JOIN gai.devices d ON d.id = cv.device_id
                          LEFT JOIN gai.managers m ON m.id = cv.manager_id
                         WHERE cv.{col} = %s
                         ORDER BY cv.collected_at DESC, cv.id DESC
                         LIMIT 1
                        """
                    ).format(col=id_col),
                    (tid,),
                ).fetchone()
            return self._row_to_version_record(vrow) if vrow is not None else None

        with self._conn() as conn:
            lv = _resolve_target_version(conn, left_ref, left_version_id)
            rv = _resolve_target_version(conn, right_ref, right_version_id)
        if lv is None or rv is None:
            return None

        l_full = self._read_verified_config_text(
            configs_root, lv.storage_path, lv.normalised_sha256, max_bytes=max_bytes
        )
        r_full = self._read_verified_config_text(
            configs_root, rv.storage_path, rv.normalised_sha256, max_bytes=max_bytes
        )

        avail_set = set(list_config_sections(l_full, platform=lv.platform, kind=lv.kind))
        avail_set.update(list_config_sections(r_full, platform=rv.platform, kind=rv.kind))
        avail = sorted(avail_set)[:500]

        sec_clean = section.strip() if section and section.strip() else None
        l_txt = (
            extract_config_section(l_full, sec_clean, platform=lv.platform, kind=lv.kind)
            if sec_clean
            else l_full
        )
        r_txt = (
            extract_config_section(r_full, sec_clean, platform=rv.platform, kind=rv.kind)
            if sec_clean
            else r_full
        )

        res = diff_configs(
            l_txt,
            r_txt,
            platform=lv.platform,
            kind=lv.kind,
            from_label=f"{lv.device_name} (v{lv.id})",
            to_label=f"{rv.device_name} (v{rv.id})",
            from_version_id=lv.id,
            to_version_id=rv.id,
        )
        return CompareConfigsData(
            left_device_id=lv.device_id if lv.device_id is not None else (lv.manager_id or 0),
            left_device_name=lv.device_name,
            left_platform=lv.platform,
            left_version_id=lv.id,
            left_kind=lv.kind,
            left_collected_at=lv.collected_at,
            right_device_id=rv.device_id if rv.device_id is not None else (rv.manager_id or 0),
            right_device_name=rv.device_name,
            right_platform=rv.platform,
            right_version_id=rv.id,
            right_kind=rv.kind,
            right_collected_at=rv.collected_at,
            section=sec_clean,
            available_sections=avail,
            left_content=l_txt,
            right_content=r_txt,
            config_diff=ConfigDiffData.model_validate(res.model_dump()),
        )

    def get_backup_reports(self, *, limit: int = 50, days: int = 30) -> BackupReportsData:
        safe_limit = max(1, min(int(limit), 200))
        safe_days = max(1, min(int(days), 365))
        now = datetime.datetime.now(datetime.UTC)
        with self._conn() as conn:
            chg_rows = conn.execute(
                """
                SELECT cv.id, cv.device_id, cv.manager_id,
                       COALESCE(d.name, m.name, 'unknown'),
                       COALESCE(d.platform, 'fmc'),
                       COALESCE(d.site, m.site),
                       cv.kind, cv.collected_at, cv.changed_lines,
                       cv.previous_version_id, cv.matched_fcr_ids, cv.drift
                  FROM gai.config_versions cv
                  LEFT JOIN gai.devices d ON d.id = cv.device_id
                  LEFT JOIN gai.managers m ON m.id = cv.manager_id
                 WHERE cv.changed_lines > 0
                   AND cv.collected_at >= now() - make_interval(days => %s)
                 ORDER BY cv.collected_at DESC, cv.id DESC
                 LIMIT %s
                """,
                (safe_days, safe_limit),
            ).fetchall()

            drift_rows = conn.execute(
                """
                SELECT cv.id, cv.device_id, cv.manager_id,
                       COALESCE(d.name, m.name, 'unknown'),
                       COALESCE(d.platform, 'fmc'),
                       COALESCE(d.site, m.site),
                       cv.kind, cv.collected_at, cv.changed_lines,
                       cv.previous_version_id
                  FROM gai.config_versions cv
                  LEFT JOIN gai.devices d ON d.id = cv.device_id
                  LEFT JOIN gai.managers m ON m.id = cv.manager_id
                 WHERE cv.drift = true
                   AND NOT EXISTS (
                     SELECT 1 FROM gai.drift_resolutions dr WHERE dr.config_version_id = cv.id
                   )
                 ORDER BY cv.collected_at DESC, cv.id DESC
                 LIMIT %s
                """,
                (safe_limit,),
            ).fetchall()

            # Recently resolved drift is listed after the unresolved rows, with who resolved it and how.
            drift_rows += conn.execute(
                """
                SELECT cv.id, cv.device_id, cv.manager_id,
                       COALESCE(d.name, m.name, 'unknown'),
                       COALESCE(d.platform, 'fmc'),
                       COALESCE(d.site, m.site),
                       cv.kind, cv.collected_at, cv.changed_lines,
                       cv.previous_version_id
                  FROM gai.config_versions cv
                  LEFT JOIN gai.devices d ON d.id = cv.device_id
                  LEFT JOIN gai.managers m ON m.id = cv.manager_id
                 WHERE cv.drift = true
                   AND cv.collected_at >= now() - make_interval(days => %s)
                   AND EXISTS (
                     SELECT 1 FROM gai.drift_resolutions dr WHERE dr.config_version_id = cv.id
                   )
                 ORDER BY cv.collected_at DESC, cv.id DESC
                 LIMIT %s
                """,
                (safe_days, safe_limit),
            ).fetchall()

            # QA WP-20 T10: the counts cover every unresolved drift, not only the rows shown (capped).
            drift_count_row = conn.execute(
                """
                SELECT COUNT(*) AS unresolved,
                       COUNT(*) FILTER (WHERE collected_at < now() - interval '7 days') AS escalated
                  FROM (
                    SELECT cv.collected_at
                      FROM gai.config_versions cv
                     WHERE cv.drift = true
                       AND NOT EXISTS (
                         SELECT 1 FROM gai.drift_resolutions dr WHERE dr.config_version_id = cv.id
                       )
                     LIMIT %s
                  ) capped
                """,
                (_COUNT_CAP + 1,),
            ).fetchone()

            fail_rows = conn.execute(
                """
                SELECT bjd.job_id, bj.kind, bjd.device_id, bjd.manager_id,
                       COALESCE(d.name, m.name, 'unknown'),
                       COALESCE(d.platform, 'fmc'),
                       COALESCE(d.site, m.site),
                       bjd.status, bjd.error_class, bjd.error_message, bjd.finished_at
                  FROM gai.backup_job_devices bjd
                  JOIN gai.backup_jobs bj ON bj.id = bjd.job_id
                  LEFT JOIN gai.devices d ON d.id = bjd.device_id
                  LEFT JOIN gai.managers m ON m.id = bjd.manager_id
                 WHERE bjd.status IN ('failed', 'skipped_busy', 'unsupported')
                   AND bjd.finished_at >= now() - interval '24 hours'
                 ORDER BY bjd.finished_at DESC, bjd.id DESC
                 LIMIT %s
                """,
                (safe_limit,),
            ).fetchall()

            never_rows = conn.execute(
                """
                SELECT d.id, d.name, d.platform, d.role, d.site, d.mgmt_host,
                       d.manager_id, m.name, d.ha_mode, d.netbox_id, d.enabled,
                       d.sw_version, d.backup_enabled, d.not_configured_reason
                  FROM gai.devices d
                  LEFT JOIN gai.managers m ON m.id = d.manager_id
                 WHERE NOT EXISTS (
                   SELECT 1 FROM gai.config_versions cv WHERE cv.device_id = d.id
                 )
                 ORDER BY d.name ASC
                 LIMIT %s
                """,
                (safe_limit,),
            ).fetchall()

            all_vids = sorted({int(r[0]) for r in chg_rows} | {int(r[0]) for r in drift_rows})
            all_fids = sorted({int(x) for r in chg_rows for x in (r[10] or [])})
            fcr_map, res_map = self._hydrate_version_extras(conn, all_vids, all_fids)

        changed_items = [
            ConfigChangeReportItem(
                version_id=int(r[0]),
                device_id=int(r[1]) if r[1] is not None else None,
                manager_id=int(r[2]) if r[2] is not None else None,
                target_type="manager" if r[2] is not None else "device",
                device_name=str(r[3]),
                platform=str(r[4]),
                site=str(r[5]) if r[5] is not None else None,
                kind=str(r[6]),
                collected_at=r[7],
                changed_lines=int(r[8] or 0),
                previous_version_id=int(r[9]) if r[9] is not None else None,
                matched_fcrs=[fcr_map[int(x)] for x in (r[10] or []) if int(x) in fcr_map],
                drift=bool(r[11]),
                resolution=res_map.get(int(r[0])),
            )
            for r in chg_rows
        ]
        drift_items: list[DriftReportItem] = []
        unresolved_cnt = min(int(drift_count_row[0]), _COUNT_CAP) if drift_count_row else 0
        escalated_cnt = min(int(drift_count_row[1]), _COUNT_CAP) if drift_count_row else 0
        for r in drift_rows:
            vid = int(r[0])
            res = res_map.get(vid)
            unresolved = res is None
            age_days = max(0, (now - r[7].astimezone(datetime.UTC)).days)
            drift_items.append(
                DriftReportItem(
                    version_id=vid,
                    device_id=int(r[1]) if r[1] is not None else None,
                    manager_id=int(r[2]) if r[2] is not None else None,
                    target_type="manager" if r[2] is not None else "device",
                    device_name=str(r[3]),
                    platform=str(r[4]),
                    site=str(r[5]) if r[5] is not None else None,
                    kind=str(r[6]),
                    collected_at=r[7],
                    changed_lines=int(r[8] or 0),
                    previous_version_id=int(r[9]) if r[9] is not None else None,
                    age_days=age_days,
                    unresolved=unresolved,
                    resolution=res,
                )
            )
        failures = [
            BackupFailureReportItem(
                job_id=int(r[0]),
                job_kind="show" if str(r[1]) == "show" else "config",
                device_id=int(r[2]) if r[2] is not None else None,
                manager_id=int(r[3]) if r[3] is not None else None,
                target_type="manager" if r[3] is not None else "device",
                device_name=str(r[4]),
                platform=str(r[5]),
                site=str(r[6]) if r[6] is not None else None,
                status=str(r[7]),
                error_class=str(r[8]) if r[8] is not None else None,
                error_message=str(r[9]) if r[9] is not None else None,
                finished_at=r[10],
            )
            for r in fail_rows
        ]
        never_items = [
            DeviceSummary(
                id=int(r[0]),
                name=str(r[1]),
                platform=str(r[2]),
                role=r[3],
                site=r[4],
                mgmt_host=r[5],
                manager_id=r[6],
                manager_name=r[7],
                ha_mode=r[8],
                netbox_id=r[9],
                enabled=bool(r[10]),
                target_type="device",
                os_version=str(r[11]) if r[11] is not None else None,
                backup_enabled=bool(r[12]),
                not_configured_reason=str(r[13]) if r[13] is not None else None,
            )
            for r in never_rows
        ]
        return BackupReportsData(
            changed_since_last_backup=changed_items,
            unexpected_changes=drift_items,
            failures_24h=failures,
            never_backed_up=never_items,
            unresolved_drift_count=unresolved_cnt,
            escalated_drift_count=escalated_cnt,
            generated_at=now,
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
        with self._conn() as conn:
            try:
                row = conn.execute(
                    "SELECT gai.api_resolve_drift(%s, %s, %s, %s, %s, %s)",
                    (version_id, resolution, fcr_id, reverted_by_version_id, reason, actor),
                ).fetchone()
                conn.commit()
            except psycopg.errors.Error as exc:
                conn.rollback()
                # Only the function's own message (no SQL context lines) goes back to the user.
                msg = (exc.diag.message_primary if exc.diag else None) or "Drift resolution was refused"
                if f"config_versions row {version_id} does not exist" in msg:
                    return None
                raise ValueError(msg) from exc
            if row is None:
                return None
            res_id = int(row[0])
            rec = conn.execute(
                """
                SELECT dr.id, dr.config_version_id, dr.resolution, dr.fcr_id,
                       f.fcr_number, dr.reverted_by_version_id, dr.reason,
                       dr.resolved_by, dr.resolved_at
                  FROM gai.drift_resolutions dr
                  LEFT JOIN gai.fcrs f ON f.id = dr.fcr_id
                 WHERE dr.id = %s
                """,
                (res_id,),
            ).fetchone()
        if rec is None:
            return None
        return DriftResolutionSummary(
            id=int(rec[0]),
            config_version_id=int(rec[1]),
            resolution=str(rec[2]),  # type: ignore[arg-type]
            fcr_id=int(rec[3]) if rec[3] is not None else None,
            fcr_number=str(rec[4]) if rec[4] is not None else None,
            reverted_by_version_id=int(rec[5]) if rec[5] is not None else None,
            reason=str(rec[6]) if rec[6] is not None else None,
            resolved_by=str(rec[7]),
            resolved_at=rec[8],
        )

    def list_command_sets(
        self,
        *,
        platform: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> ShowCommandSetListPage:
        safe_limit = max(1, min(int(limit), 200))
        safe_offset = max(0, int(offset))
        with self._conn() as conn:
            if platform:
                total_row = conn.execute(
                    """
                    SELECT COUNT(*) FROM gai.show_command_sets
                     WHERE active = true AND platform = %s
                    """,
                    (platform,),
                ).fetchone()
                rows = conn.execute(
                    """
                    SELECT id, name, platform, commands, created_by, version, active, created_at, updated_at
                      FROM gai.show_command_sets
                     WHERE active = true AND platform = %s
                     ORDER BY name ASC, platform ASC, id ASC
                     LIMIT %s OFFSET %s
                    """,
                    (platform, safe_limit, safe_offset),
                ).fetchall()
            else:
                total_row = conn.execute(
                    "SELECT COUNT(*) FROM gai.show_command_sets WHERE active = true",
                ).fetchone()
                rows = conn.execute(
                    """
                    SELECT id, name, platform, commands, created_by, version, active, created_at, updated_at
                      FROM gai.show_command_sets
                     WHERE active = true
                     ORDER BY name ASC, platform ASC, id ASC
                     LIMIT %s OFFSET %s
                    """,
                    (safe_limit, safe_offset),
                ).fetchall()
        return ShowCommandSetListPage(
            items=[self._row_to_command_set(r) for r in rows],
            total=int(total_row[0]) if total_row else 0,
            limit=safe_limit,
            offset=safe_offset,
        )

    def get_command_set(self, set_id: int) -> ShowCommandSetItem | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT id, name, platform, commands, created_by, version, active, created_at, updated_at
                  FROM gai.show_command_sets
                 WHERE id = %s
                """,
                (set_id,),
            ).fetchone()
        return self._row_to_command_set(row) if row is not None else None

    def create_command_set(
        self,
        *,
        name: str,
        platform: str,
        commands: list[str],
        actor: str,
    ) -> ShowCommandSetItem:
        with self._conn() as conn:
            try:
                new_id_row = conn.execute(
                    "SELECT gai.api_create_show_command_set(%s, %s, %s::text[], %s)",
                    (name, platform, commands, actor),
                ).fetchone()
                conn.commit()
            except psycopg.errors.Error as exc:
                conn.rollback()
                raise ValueError(str(exc)) from exc
        if new_id_row is None:
            raise RuntimeError("api_create_show_command_set returned no id")
        created = self.get_command_set(int(new_id_row[0]))
        if created is None:
            raise RuntimeError("Created command set vanished")
        return created

    def update_command_set(
        self,
        set_id: int,
        *,
        commands: list[str],
        actor: str,
    ) -> ShowCommandSetItem | None:
        with self._conn() as conn:
            try:
                new_id_row = conn.execute(
                    "SELECT gai.api_update_show_command_set(%s, %s::text[], %s)",
                    (set_id, commands, actor),
                ).fetchone()
                conn.commit()
            except psycopg.errors.Error as exc:
                conn.rollback()
                msg = str(exc)
                if "does not exist" in msg:
                    return None
                raise ValueError(msg) from exc
        if new_id_row is None:
            return None
        return self.get_command_set(int(new_id_row[0]))

    def disable_command_set(self, set_id: int, *, actor: str) -> ShowCommandSetItem | None:
        with self._conn() as conn:
            try:
                row = conn.execute(
                    "SELECT gai.api_disable_show_command_set(%s, %s)",
                    (set_id, actor),
                ).fetchone()
                conn.commit()
            except psycopg.errors.Error as exc:
                conn.rollback()
                msg = str(exc)
                if "does not exist" in msg:
                    return None
                raise ValueError(msg) from exc
        if row is None:
            return None
        return self.get_command_set(int(row[0]))

    def list_backup_schedules(self, *, limit: int = 50, offset: int = 0) -> BackupScheduleListPage:
        safe_limit = max(1, min(int(limit), 200))
        safe_offset = max(0, int(offset))
        with self._conn() as conn:
            total_row = conn.execute(
                "SELECT COUNT(*) FROM gai.backup_schedules WHERE active = true",
            ).fetchone()
            rows = conn.execute(
                """
                SELECT id, name, kind, command_set_id, selector, rrule, tz,
                       retention_override, enabled, version, active, created_by, created_at, updated_at
                  FROM gai.backup_schedules
                 WHERE active = true
                 ORDER BY name ASC, id ASC
                 LIMIT %s OFFSET %s
                """,
                (safe_limit, safe_offset),
            ).fetchall()
        return BackupScheduleListPage(
            items=[self._row_to_schedule(r) for r in rows],
            total=int(total_row[0]) if total_row else 0,
            limit=safe_limit,
            offset=safe_offset,
        )

    def get_backup_schedule(self, schedule_id: int) -> BackupScheduleItem | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT id, name, kind, command_set_id, selector, rrule, tz,
                       retention_override, enabled, version, active, created_by, created_at, updated_at
                  FROM gai.backup_schedules
                 WHERE id = %s
                """,
                (schedule_id,),
            ).fetchone()
        return self._row_to_schedule(row) if row is not None else None

    def create_backup_schedule(self, *, actor: str, **fields: Any) -> BackupScheduleItem:
        with self._conn() as conn:
            try:
                row = conn.execute(
                    """
                    SELECT gai.api_create_backup_schedule(
                        %s, %s, %s, %s::jsonb, %s, %s, %s::jsonb, %s, %s
                    )
                    """,
                    (
                        fields["name"],
                        fields["kind"],
                        fields.get("command_set_id"),
                        json.dumps(fields.get("selector") or {}),
                        fields["rrule"],
                        fields.get("tz", "site"),
                        json.dumps(fields["retention_override"])
                        if fields.get("retention_override") is not None
                        else None,
                        bool(fields.get("enabled", True)),
                        actor,
                    ),
                ).fetchone()
                conn.commit()
            except psycopg.errors.Error as exc:
                conn.rollback()
                raise ValueError(str(exc)) from exc
        if row is None:
            raise RuntimeError("api_create_backup_schedule returned no id")
        created = self.get_backup_schedule(int(row[0]))
        if created is None:
            raise RuntimeError("Created backup schedule vanished")
        return created

    def update_backup_schedule(
        self, schedule_id: int, *, actor: str, **fields: Any
    ) -> BackupScheduleItem | None:
        with self._conn() as conn:
            try:
                row = conn.execute(
                    """
                    SELECT gai.api_update_backup_schedule(
                        %s, %s, %s, %s::jsonb, %s, %s, %s::jsonb, %s, %s
                    )
                    """,
                    (
                        schedule_id,
                        fields["kind"],
                        fields.get("command_set_id"),
                        json.dumps(fields.get("selector") or {}),
                        fields["rrule"],
                        fields.get("tz", "site"),
                        json.dumps(fields["retention_override"])
                        if fields.get("retention_override") is not None
                        else None,
                        bool(fields.get("enabled", True)),
                        actor,
                    ),
                ).fetchone()
                conn.commit()
            except psycopg.errors.Error as exc:
                conn.rollback()
                msg = str(exc)
                if "does not exist" in msg:
                    return None
                raise ValueError(msg) from exc
        if row is None:
            return None
        return self.get_backup_schedule(int(row[0]))

    def set_backup_schedule_enabled(
        self, schedule_id: int, *, enabled: bool, actor: str
    ) -> BackupScheduleItem | None:
        with self._conn() as conn:
            try:
                row = conn.execute(
                    "SELECT gai.api_set_backup_schedule_enabled(%s, %s, %s)",
                    (schedule_id, enabled, actor),
                ).fetchone()
                conn.commit()
            except psycopg.errors.Error as exc:
                conn.rollback()
                msg = str(exc)
                if "does not exist" in msg:
                    return None
                raise ValueError(msg) from exc
        if row is None:
            return None
        return self.get_backup_schedule(int(row[0]))

    def delete_backup_schedule(self, schedule_id: int, *, actor: str) -> BackupScheduleItem | None:
        with self._conn() as conn:
            try:
                row = conn.execute(
                    "SELECT gai.api_delete_backup_schedule(%s, %s)",
                    (schedule_id, actor),
                ).fetchone()
                conn.commit()
            except psycopg.errors.Error as exc:
                conn.rollback()
                msg = str(exc)
                if "does not exist" in msg:
                    return None
                raise ValueError(msg) from exc
        if row is None:
            return None
        return self.get_backup_schedule(int(row[0]))
