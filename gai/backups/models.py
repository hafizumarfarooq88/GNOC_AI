"""Pydantic v2 models for WP-20 T9 fan-out backup and show-command jobs."""
from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class BackupTarget(BaseModel):
    """Non-secret target specification for one managed device or FMC manager."""

    model_config = ConfigDict(extra="forbid")

    target_type: Literal["device", "manager"] = "device"
    target_id: int = 0
    name: str = Field(min_length=1)
    platform: str = Field(min_length=1)
    role: str | None = None
    site: str | None = None
    mgmt_host: str | None = None
    port: int = Field(default=22, ge=1, le=65535)
    transport: Literal["ssh", "telnet"] = "ssh"
    cred_ref: str | None = None
    enable_ref: str | None = None
    enabled: bool = True
    backup_enabled: bool = True
    not_configured_reason: str | None = None
    manager_id: int | None = None
    replay_dir: Path | None = None


class CommandSetSpec(BaseModel):
    """Resolved active show-command set for a specific platform."""

    model_config = ConfigDict(extra="forbid")

    id: int = Field(ge=1)
    name: str = Field(min_length=1)
    platform: str = Field(min_length=1)
    version: int = Field(default=1, ge=1)
    commands: list[str] = Field(default_factory=list)


class BackupDeviceOutcome(BaseModel):
    """Per-device outcome recorded in ``gai.backup_job_devices`` and CLI output."""

    model_config = ConfigDict(extra="forbid")

    device_name: str
    target_type: Literal["device", "manager"] = "device"
    target_id: int = 0
    platform: str
    site: str | None = None
    status: Literal["stored", "unchanged", "failed", "skipped_busy", "unsupported"]
    error_class: str | None = None
    error_message: str | None = None
    version_id: int | None = None
    versions_stored: list[int] = Field(default_factory=list)
    show_outputs_stored: int = 0
    summary: str = ""


class BackupJobResult(BaseModel):
    """Summary of one completed or cancelled fan-out backup or show job."""

    model_config = ConfigDict(extra="forbid")

    job_id: int
    kind: Literal["config", "show"]
    status: Literal["succeeded", "partial", "failed", "cancelled"]
    exit_code: int
    devices: list[BackupDeviceOutcome] = Field(default_factory=list)
