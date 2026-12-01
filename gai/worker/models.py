"""Pydantic v2 models and runtime configuration for the GAI Temporal worker."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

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
        )
