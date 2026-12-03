"""Pydantic v2 models and runtime configuration for the GAI Temporal worker."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from gai.backups.models import BackupTarget

SCRIPT_TASK_QUEUE = "gai-scripts"
DEFAULT_TEMPORAL_NAMESPACE = "gai"


class ScriptRunInput(BaseModel):
    """Input payload for the Temporal ``ScriptRun`` workflow and ``run_script`` activity.

    Contains only script selection, non-secret CLI arguments, and run metadata. Firewall,
    OpenBao, Valkey, and database credentials are never accepted here.
    """

    model_config = ConfigDict(extra="forbid")

    script: str
    args: list[str] = Field(default_factory=list)
    run_id: str | None = None
    title: str | None = None
    dry_run: bool = False
    actor: str = "system"
    kind: Literal["fcr_inbox", "fcr_device", "netbox_sync", "script"] = "script"
    fcr_id: int | None = None
    device_id: int | None = None
    lock_device: str | None = None
    heartbeat_timeout_seconds: int = Field(default=20, ge=2, le=600)


class ScriptRunOutput(BaseModel):
    """Structured result returned by ``run_script`` and ``ScriptRun``."""

    run_id: str
    script: str
    ok: bool
    exit_code: int
    result: dict[str, Any] = Field(default_factory=dict)
    channel: str
    step_lines_published: int = 0


class BackupJobInput(BaseModel):
    """Input payload for the Temporal ``BackupJob`` fan-out workflow."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["config", "show"]
    backup_kind: Literal["running", "startup", "all"] = "all"
    command_set_id: int | None = None
    command_set_name: str | None = None
    schedule_id: int | None = None
    device_ids: list[int] | None = None
    device_names: list[str] | None = None
    selector: dict[str, Any] = Field(default_factory=dict)
    all_targets: bool = False
    trigger: Literal["timer", "portal", "cli"] = "portal"
    actor: str = "system"
    run_id: str | None = None
    parallel: int = Field(default=20, ge=1, le=200)
    per_site_limit: int = Field(default=4, ge=1, le=50)
    replay_dir: str | None = None
    dry_run: bool = False
    heartbeat_timeout_seconds: int = Field(default=30, ge=5, le=600)


class BackupJobPrepared(BaseModel):
    """Result of ``prepare_backup_job`` activity passed into ``BackupJob`` fan-out."""

    model_config = ConfigDict(extra="forbid")

    job_id: int
    run_id: str
    kind: Literal["config", "show"]
    backup_kind: Literal["running", "startup", "all"] = "all"
    command_set_id: int | None = None
    command_set_name: str | None = None
    targets: list[BackupTarget] = Field(default_factory=list)
    job_device_ids: dict[str, int] = Field(default_factory=dict)


class BackupDeviceActivityInput(BaseModel):
    """Single-device activity input for ``run_backup_device``."""

    model_config = ConfigDict(extra="forbid")

    job_id: int
    job_device_id: int
    run_id: str
    kind: Literal["config", "show"]
    backup_kind: Literal["running", "startup", "all"] = "all"
    command_set_id: int | None = None
    command_set_name: str | None = None
    target: BackupTarget
    actor: str = "system"
    dry_run: bool = False


class BackupDeviceActivityOutput(BaseModel):
    """Outcome returned by ``run_backup_device``."""

    model_config = ConfigDict(extra="forbid")

    device_name: str
    site: str | None = None
    status: Literal["stored", "unchanged", "failed", "skipped_busy", "unsupported"]
    error_class: str | None = None
    error_message: str | None = None
    version_id: int | None = None
    summary: str = ""


class FinalizeBackupJobInput(BaseModel):
    """Input for ``finalize_backup_job`` closing the job and ``gai.runs`` row."""

    model_config = ConfigDict(extra="forbid")

    job_id: int
    run_id: str
    outcomes: list[BackupDeviceActivityOutput] = Field(default_factory=list)
    cancelled: bool = False
    all_targets: list[BackupTarget] = Field(default_factory=list)
    job_device_ids: dict[str, int] = Field(default_factory=dict)


class BackupJobOutput(BaseModel):
    """Final result returned by the ``BackupJob`` Temporal workflow."""

    model_config = ConfigDict(extra="forbid")

    job_id: int
    run_id: str
    status: Literal["succeeded", "partial", "failed", "cancelled"]
    exit_code: int
    total_devices: int = 0
    stored: int = 0
    unchanged: int = 0
    failed: int = 0
    skipped_busy: int = 0
    unsupported: int = 0


class ReconcileSchedulesInput(BaseModel):
    """Input payload for the ``ReconcileBackupSchedules`` workflow."""

    model_config = ConfigDict(extra="forbid")

    actor: str = "system"


class ValkeyStepEvent(BaseModel):
    """Ordered JSON event published to Valkey Pub/Sub channel ``gai:run:<run_id>``."""

    seq: int
    type: Literal["line", "result"]
    run_id: str
    attempt: int
    script: str
    ts: str
    text: str
    ok: bool | None = None
    exit_code: int | None = None


class WorkerSettings(BaseModel):
    """Runtime settings for the worker process loaded from environment variables."""

    temporal_address: str = "127.0.0.1:7233"
    temporal_namespace: str = DEFAULT_TEMPORAL_NAMESPACE
    task_queue: str = SCRIPT_TASK_QUEUE
    database_url: str | None = None
    valkey_host: str | None = None
    valkey_port: int = 6379
    valkey_db: int = 0
    valkey_password: str | None = None
    heartbeat_file: Path = Field(
        default_factory=lambda: Path(tempfile.gettempdir()) / "gai-worker-heartbeat"
    )
    heartbeat_interval_seconds: float = 5.0
    scripts_dir: Path | None = None
    metrics_port: int = 0
    gai_tz: str = "UTC"
    backup_parallel: int = 20
    backup_per_site: int = 4
    netbox_url: str | None = None
    netbox_token_ref: str = "netbox"  # noqa: S105

    @classmethod
    def from_env(cls) -> WorkerSettings:
        """Load worker runtime settings from process environment variables."""
        hb_raw = os.environ.get("GAI_WORKER_HEARTBEAT_FILE", "").strip()
        hb_path = (
            Path(hb_raw)
            if hb_raw
            else Path(tempfile.gettempdir()) / "gai-worker-heartbeat"
        )
        scripts_raw = os.environ.get("GAI_WORKER_SCRIPTS_DIR", "").strip()
        scripts_dir = Path(scripts_raw) if scripts_raw else None
        host_raw = os.environ.get("GAI_VALKEY_HOST", "").strip()
        nb_url = os.environ.get("NETBOX_URL", "").strip() or None
        return cls(
            temporal_address=os.environ.get("GAI_TEMPORAL_ADDRESS", "127.0.0.1:7233").strip()
            or "127.0.0.1:7233",
            temporal_namespace=os.environ.get("GAI_TEMPORAL_NAMESPACE", DEFAULT_TEMPORAL_NAMESPACE).strip()
            or DEFAULT_TEMPORAL_NAMESPACE,
            task_queue=os.environ.get("GAI_TEMPORAL_TASK_QUEUE", SCRIPT_TASK_QUEUE).strip()
            or SCRIPT_TASK_QUEUE,
            database_url=os.environ.get("GAI_DATABASE_URL"),
            valkey_host=host_raw or None,
            valkey_port=int(os.environ.get("GAI_VALKEY_PORT", "6379")),
            valkey_db=int(os.environ.get("GAI_VALKEY_DB", "0")),
            valkey_password=os.environ.get("GAI_VALKEY_PASSWORD"),
            heartbeat_file=hb_path,
            heartbeat_interval_seconds=float(
                os.environ.get("GAI_WORKER_HEARTBEAT_INTERVAL_SECONDS", "5.0")
            ),
            scripts_dir=scripts_dir,
            metrics_port=int(os.environ.get("GAI_WORKER_METRICS_PORT", "0")),
            gai_tz=os.environ.get("GAI_TZ", "UTC").strip() or "UTC",
            backup_parallel=max(1, int(os.environ.get("GAI_BACKUP_PARALLEL", "20"))),
            backup_per_site=max(1, int(os.environ.get("GAI_BACKUP_PER_SITE", "4"))),
            netbox_url=nb_url,
            netbox_token_ref=os.environ.get("NETBOX_TOKEN_REF", "netbox").strip() or "netbox",
        )
