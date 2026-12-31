"""Backup jobs, backup schedules, show command sets, and config download endpoints (WP-20 T9)."""
from __future__ import annotations

import asyncio
import datetime
import hashlib
import json
import os
import pathlib
import uuid
import zipfile
import zlib
from typing import Annotated, Any, Literal, Protocol

import anyio.to_thread
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from gai.api.audit import AuditRecord
from gai.api.config import ApiSettings
from gai.api.models import Principal
from gai.api.rbac import Permission, permissions_for_roles, require, require_any
from gai.api.read_store import (
    BackupJobDetailData,
    BackupJobListPage,
    BackupReportsData,
    BackupScheduleItem,
    BackupScheduleListPage,
    CompareConfigsData,
    DriftResolutionSummary,
    ReadStoreProtocol,
    ShowCommandSetItem,
    ShowCommandSetListPage,
)
from gai.api.routes._download import (
    StreamingZipBuffer,
    content_disposition,
    safe_download_label,
    unique_arcname,
    write_download_audit,
)
from gai.api.snapshot_diff import (
    SnapshotIntegrityError,
    SnapshotMissingError,
    SnapshotTooLargeError,
)
from gai.configstore.allowlist import (
    ShowCommandNotAllowedError,
    check_show_command_allowed,
)
from gai.configstore.store import resolve_stored_path
from gai.device_selector import parse_selector
from gai.logging import get_logger, redact_text
from gai.worker.models import SCRIPT_TASK_QUEUE, BackupJobInput, ReconcileSchedulesInput

logger = get_logger("gai.api.backups")

router = APIRouter(tags=["backups"])

_REQUIRE_BACKUP_OR_SHOW = require_any(Permission.DEVICE_BACKUP, Permission.DEVICE_SHOW)
_REQUIRE_DEVICE_BACKUP = require(Permission.DEVICE_BACKUP)
_REQUIRE_DEVICE_READ = require(Permission.DEVICE_READ)
_REQUIRE_SCHEDULE_READ = require(Permission.SCHEDULE_READ)
_REQUIRE_SCHEDULE_MANAGE = require(Permission.BACKUP_SCHEDULE_MANAGE)
_REQUIRE_SHOW_SET_MANAGE = require(Permission.SHOW_SET_MANAGE)
_REQUIRE_FCR_REVIEW = require(Permission.FCR_REVIEW)

_MAX_CONFIG_READ_BYTES = 20 * 1024 * 1024
# QA WP-20 T9 F2: a stored file may never expand beyond this when gunzipped.
_MAX_CONFIG_TEXT_BYTES = 128 * 1024 * 1024


class BackupRunnerProtocol(Protocol):
    """Submits, cancels, and reconciles Temporal backup jobs and schedules."""

    def start_backup_job(
        self,
        *,
        run_id: str,
        kind: Literal["config", "show"],
        backup_kind: Literal["running", "startup", "all"] = "all",
        device_ids: list[int] | None = None,
        device_names: list[str] | None = None,
        selector: dict[str, Any] | None = None,
        all_devices: bool = False,
        command_set_id: int | None = None,
        command_set_name: str | None = None,
        actor: str,
        parallel: int = 20,
    ) -> dict[str, Any]: ...

    def cancel_backup_job(self, workflow_id: str) -> None: ...
    def reconcile_schedules(self, *, actor: str) -> None: ...


class TemporalBackupRunner(BackupRunnerProtocol):
    """Dispatches ``BackupJob`` and ``ReconcileBackupSchedules`` via Temporal."""

    def __init__(self, settings: ApiSettings) -> None:
        self._settings = settings

    def start_backup_job(
        self,
        *,
        run_id: str,
        kind: Literal["config", "show"],
        backup_kind: Literal["running", "startup", "all"] = "all",
        device_ids: list[int] | None = None,
        device_names: list[str] | None = None,
        selector: dict[str, Any] | None = None,
        all_devices: bool = False,
        command_set_id: int | None = None,
        command_set_name: str | None = None,
        actor: str,
        parallel: int = 20,
    ) -> dict[str, Any]:
        from temporalio.client import Client
        from temporalio.contrib.pydantic import pydantic_data_converter

        workflow_id = f"backup-{run_id}"
        inp = BackupJobInput(
            kind=kind,
            backup_kind=backup_kind,
            command_set_id=command_set_id,
            command_set_name=command_set_name,
            device_ids=device_ids,
            device_names=device_names,
            selector=dict(selector or {}),
            all_targets=all_devices,
            trigger="portal",
            actor=actor,
            run_id=run_id,
            parallel=parallel,
        )

        async def _launch() -> None:
            client = await Client.connect(
                self._settings.temporal_address,
                namespace=self._settings.temporal_namespace,
                data_converter=pydantic_data_converter,
            )
            await client.start_workflow(
                "BackupJob",
                inp,
                id=workflow_id,
                task_queue=self._settings.temporal_task_queue or SCRIPT_TASK_QUEUE,
            )

        asyncio.run(_launch())
        return {
            "run_id": run_id,
            "workflow_id": workflow_id,
            "channel": f"gai:run:{run_id}",
        }

    def cancel_backup_job(self, workflow_id: str) -> None:
        from temporalio.client import Client
        from temporalio.contrib.pydantic import pydantic_data_converter

        async def _cancel() -> None:
            client = await Client.connect(
                self._settings.temporal_address,
                namespace=self._settings.temporal_namespace,
                data_converter=pydantic_data_converter,
            )
            handle = client.get_workflow_handle(workflow_id)
            await handle.cancel()

        asyncio.run(_cancel())

    def reconcile_schedules(self, *, actor: str) -> None:
        from temporalio.client import Client
        from temporalio.contrib.pydantic import pydantic_data_converter

        async def _reconcile() -> None:
            client = await Client.connect(
                self._settings.temporal_address,
                namespace=self._settings.temporal_namespace,
                data_converter=pydantic_data_converter,
            )
            await client.start_workflow(
                "ReconcileBackupSchedules",
                ReconcileSchedulesInput(actor=actor),
                id=f"reconcile-schedules-{uuid.uuid4()}",
                task_queue=self._settings.temporal_task_queue or SCRIPT_TASK_QUEUE,
            )

        asyncio.run(_reconcile())



def _checked_selector(value: dict[str, Any] | None) -> dict[str, Any] | None:
    """Reject unknown selector keys and wrong types (422), so a typo never widens a job."""
    if value is not None:
        parse_selector(value)
    return value


class _SelectorChecked(BaseModel):
    @field_validator("selector", check_fields=False)
    @classmethod
    def _validate_selector(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return _checked_selector(value)


class BackupStartRequest(_SelectorChecked):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    kind: Literal["config", "show"]
    backup_kind: Literal["running", "startup", "all"] = "all"
    device_ids: list[int] | None = Field(default=None, max_length=5000)
    device_names: list[str] | None = Field(default=None, max_length=5000)
    selector: dict[str, Any] = Field(default_factory=dict)
    all_devices: bool = Field(default=False, alias="all")
    command_set_id: int | None = Field(default=None, ge=1)
    parallel: int = Field(default=20, ge=1, le=200)


class BackupStartedResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    workflow_id: str
    channel: str
    kind: Literal["config", "show"]
    requested_device_count: int


class BackupCancelResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_id: int
    run_id: str | None = None
    workflow_id: str
    status: str = "cancelling"


class BackupDownloadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version_ids: list[int] | None = None


class BackupScheduleCreateRequest(_SelectorChecked):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    kind: Literal["config", "show"]
    command_set_id: int | None = Field(default=None, ge=1)
    selector: dict[str, Any] = Field(default_factory=dict)
    rrule: str = Field(min_length=5, max_length=512)
    tz: str = Field(default="site", min_length=1, max_length=64)
    retention_override: dict[str, Any] | None = None
    enabled: bool = True


class BackupScheduleUpdateRequest(_SelectorChecked):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["config", "show"] | None = None
    command_set_id: int | None = Field(default=None, ge=1)
    selector: dict[str, Any] | None = None
    rrule: str | None = Field(default=None, min_length=5, max_length=512)
    tz: str | None = Field(default=None, min_length=1, max_length=64)
    retention_override: dict[str, Any] | None = None
    enabled: bool | None = None


class ShowCommandSetCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    platform: Literal["asa", "ftd", "ios", "iosxe", "nxos", "onyx"]
    commands: list[str] = Field(min_length=1, max_length=100)


class ShowCommandSetUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    commands: list[str] = Field(min_length=1, max_length=100)


class ShowCommandValidationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: Literal["asa", "ftd", "ios", "iosxe", "nxos", "onyx"]
    commands: list[str] = Field(min_length=1, max_length=100)


class ShowCommandValidationItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: str
    allowed: bool
    normalised: str | None = None
    reason: str | None = None


class ShowCommandValidationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: str
    all_allowed: bool
    results: list[ShowCommandValidationItem]


class VersionsDownloadZipRequest(_SelectorChecked):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    device_ids: list[int] | None = Field(default=None, max_length=5000)
    device_names: list[str] | None = Field(default=None, max_length=5000)
    selector: dict[str, Any] = Field(default_factory=dict)
    all_devices: bool = Field(default=False, alias="all")
    version_ids: list[int] | None = Field(default=None, max_length=5000)
    kind: Literal["running", "startup", "fmc_policy_export", "fmc_system_backup"] | None = None


class DriftResolutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    resolution: Literal["linked_fcr", "expected", "reverted"]
    fcr_id: int | None = Field(default=None, ge=1)
    reverted_by_version_id: int | None = Field(default=None, ge=1)
    reason: str | None = Field(default=None, max_length=1000)


def _write_audit(
    request: Request,
    *,
    principal: Principal,
    action: str,
    object_type: str,
    object_id: str,
    detail: dict[str, Any],
) -> None:
    writer = getattr(request.app.state, "audit_writer", None)
    if writer is not None:
        writer.write(
            AuditRecord(
                actor_type="user",
                actor=principal.username,
                action=action,
                object_type=object_type,
                object_id=object_id,
                detail=detail,
            )
        )
        request.state.audit_written = True


def _read_verified_gzip_text_or_raise(
    request: Request,
    *,
    principal: Principal,
    configs_root: pathlib.Path,
    storage_path: str,
    expected_sha256: str,
    object_type: str,
    object_id: str,
) -> bytes:
    try:
        safe_path = resolve_stored_path(configs_root, storage_path)
    except (ValueError, PermissionError) as exc:
        _write_audit(
            request,
            principal=principal,
            action="config_version.path_denied",
            object_type=object_type,
            object_id=object_id,
            detail={"reason": str(exc)},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    if not safe_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Stored file missing for {object_type} {object_id}",
        )

    fd = os.open(safe_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        compressed = fh.read(_MAX_CONFIG_READ_BYTES + 1)
    if len(compressed) > _MAX_CONFIG_READ_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Stored file exceeds maximum download size",
        )
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    text_bytes = decomp.decompress(compressed, _MAX_CONFIG_TEXT_BYTES + 1)
    if len(text_bytes) > _MAX_CONFIG_TEXT_BYTES or decomp.unconsumed_tail:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Stored file expands beyond the maximum download size",
        )
    actual_sha = hashlib.sha256(text_bytes).hexdigest()
    if actual_sha != expected_sha256:
        _write_audit(
            request,
            principal=principal,
            action="config_version.integrity_failed",
            object_type=object_type,
            object_id=object_id,
            detail={"expected_sha256": expected_sha256, "actual_sha256": actual_sha},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Stored config file changed since recorded (SHA-256 mismatch)",
        )
    return text_bytes


def _safe_reconcile_schedules(runner: BackupRunnerProtocol, actor: str) -> None:
    try:
        runner.reconcile_schedules(actor=actor)
    except Exception as exc:  # noqa: BLE001
        # Schedule DB write already committed; worker reconciles at startup if Temporal is momentarily down.
        logger.warning("Schedule reconciliation trigger skipped/failed: %s", redact_text(str(exc)))


@router.post("/backups", response_model=BackupStartedResponse, status_code=status.HTTP_202_ACCEPTED)
async def start_backup_job(
    body: BackupStartRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_BACKUP_OR_SHOW)],
) -> BackupStartedResponse:
    """Start a bounded device config backup or show-command fan-out workflow."""
    granted = permissions_for_roles(principal.roles)
    required_perm = Permission.DEVICE_BACKUP if body.kind == "config" else Permission.DEVICE_SHOW
    if required_perm not in granted:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Missing required permission: {required_perm.value}",
        )

    if not body.all_devices and not body.device_ids and not body.device_names and not body.selector:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Provide device_ids, device_names, selector, or all=true",
        )

    store: ReadStoreProtocol = request.app.state.read_store
    command_set_name: str | None = None
    if body.kind == "show":
        if body.command_set_id is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="command_set_id is required when kind='show'",
            )
        cs_id = body.command_set_id
        cs = await anyio.to_thread.run_sync(lambda: store.get_command_set(cs_id))
        if cs is None or not cs.active:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Active command set {cs_id} not found",
            )
        command_set_name = cs.name
    elif body.command_set_id is not None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="command_set_id must be omitted when kind='config'",
        )

    resolve_kwargs: dict[str, Any] = {
        "device_ids": body.device_ids,
        "selector": body.selector,
        "all_devices": body.all_devices,
    }
    if body.device_names:
        resolve_kwargs["device_names"] = body.device_names
    targets = await anyio.to_thread.run_sync(lambda: store.resolve_backup_targets(**resolve_kwargs))
    if not targets:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No enabled target devices matched",
        )

    run_id = str(uuid.uuid4())
    runner: BackupRunnerProtocol = request.app.state.backup_runner
    has_managers = any(d.target_type == "manager" for d in targets)
    start_kwargs: dict[str, Any] = {
        "run_id": run_id,
        "kind": body.kind,
        "backup_kind": body.backup_kind,
        "device_ids": None if has_managers else [d.id for d in targets],
        "selector": body.selector,
        "all_devices": body.all_devices,
        "command_set_id": body.command_set_id,
        "command_set_name": command_set_name,
        "actor": principal.username,
        "parallel": body.parallel,
    }
    if has_managers or body.device_names:
        start_kwargs["device_names"] = [d.name for d in targets]
    try:
        dispatch = await anyio.to_thread.run_sync(lambda: runner.start_backup_job(**start_kwargs))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Unable to dispatch backup job to Temporal: {redact_text(str(exc))}",
        ) from exc

    await anyio.to_thread.run_sync(
        lambda: _write_audit(
            request,
            principal=principal,
            action="backup_job.started",
            object_type="backup_job",
            object_id=run_id,
            detail={
                "kind": body.kind,
                "backup_kind": body.backup_kind,
                "requested_device_count": len(targets),
                "command_set_id": body.command_set_id,
                "workflow_id": dispatch["workflow_id"],
            },
        )
    )
    return BackupStartedResponse(
        run_id=dispatch["run_id"],
        workflow_id=dispatch["workflow_id"],
        channel=dispatch["channel"],
        kind=body.kind,
        requested_device_count=len(targets),
    )


@router.get("/backups", response_model=BackupJobListPage)
async def list_backups(
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    status_filter: Annotated[str | None, Query(alias="status", max_length=32)] = None,
    kind: Literal["config", "show"] | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> BackupJobListPage:
    """List paged backup and show-command jobs."""
    store: ReadStoreProtocol = request.app.state.read_store
    return await anyio.to_thread.run_sync(
        lambda: store.list_backup_jobs(status=status_filter, kind=kind, limit=limit, offset=offset)
    )


@router.get("/backups/{job_ref}", response_model=BackupJobDetailData)
async def get_backup_job(
    job_ref: str,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
) -> BackupJobDetailData:
    """Return a backup/show job summary, run SSE channel, and per-device statuses."""
    store: ReadStoreProtocol = request.app.state.read_store
    detail = await anyio.to_thread.run_sync(lambda: store.get_backup_job(job_ref))
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Backup job {job_ref} not found",
        )
    return detail


@router.post(
    "/backups/{job_ref}/cancel",
    response_model=BackupCancelResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def cancel_backup_job(
    job_ref: str,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_BACKUP)],
) -> BackupCancelResponse:
    """Request cooperative cancellation of an in-flight Temporal ``BackupJob`` workflow."""
    store: ReadStoreProtocol = request.app.state.read_store
    detail = await anyio.to_thread.run_sync(lambda: store.get_backup_job(job_ref))
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Backup job {job_ref} not found",
        )
    if detail.job.status != "running":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Backup job {detail.job.id} is already {detail.job.status}",
        )
    if not detail.job.run_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Backup job {detail.job.id} has no Temporal workflow run_id to cancel",
        )

    workflow_id = f"backup-{detail.job.run_id}"
    runner: BackupRunnerProtocol = request.app.state.backup_runner
    try:
        await anyio.to_thread.run_sync(lambda: runner.cancel_backup_job(workflow_id))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Unable to cancel backup workflow: {redact_text(str(exc))}",
        ) from exc

    await anyio.to_thread.run_sync(
        lambda: _write_audit(
            request,
            principal=principal,
            action="backup_job.cancel_requested",
            object_type="backup_job",
            object_id=str(detail.job.id),
            detail={"workflow_id": workflow_id, "run_id": detail.job.run_id},
        )
    )
    return BackupCancelResponse(
        job_id=detail.job.id,
        run_id=detail.job.run_id,
        workflow_id=workflow_id,
        status="cancelling",
    )


@router.post("/backups/{job_ref}/download")
async def download_backup_job_zip(
    job_ref: str,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    body: Annotated[BackupDownloadRequest | None, Body()] = None,
) -> StreamingResponse:
    """Download a backup/show job's stored configs and show outputs as a ZIP with ``manifest.json``."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings
    configs_root = pathlib.Path(settings.configs_dir)
    version_ids = body.version_ids if body is not None else None

    loaded = await anyio.to_thread.run_sync(
        lambda: store.get_backup_job_download_items(job_ref, version_ids=version_ids)
    )
    if loaded is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Backup job {job_ref} not found",
        )
    job, versions, show_items = loaded

    manifest_files: list[dict[str, Any]] = []
    used_names: set[str] = {"manifest.json"}

    # QA WP-20 T9 F3: files are read one at a time while the ZIP streams, never all held in memory.
    entries: list[dict[str, Any]] = []
    for ver in versions:
        dev_seg = safe_download_label(ver.device_name, fallback="device")
        entries.append(
            {
                "arcname": unique_arcname(f"configs/{dev_seg}/{ver.kind}-{ver.id}.txt", used_names),
                "storage_path": ver.storage_path,
                "sha256": ver.normalised_sha256,
                "object_type": "config_version",
                "object_id": str(ver.id),
                "manifest": {
                    "type": "config_version",
                    "version_id": ver.id,
                    "device": ver.device_name,
                    "platform": ver.platform,
                    "kind": ver.kind,
                    "sha256": ver.normalised_sha256,
                    "collected_at": ver.collected_at.isoformat(),
                },
            }
        )
    for item in show_items:
        dev_seg = safe_download_label(item.device_name, fallback="device")
        cmd_seg = safe_download_label(item.command or f"show-{item.id}", fallback=f"show-{item.id}")
        entries.append(
            {
                "arcname": unique_arcname(f"outputs/{dev_seg}/{cmd_seg}.txt", used_names),
                "storage_path": item.storage_path,
                "sha256": item.sha256,
                "object_type": "show_output",
                "object_id": str(item.id),
                "manifest": {
                    "type": "show_output",
                    "show_output_id": item.id,
                    "device": item.device_name,
                    "platform": item.platform,
                    "command": item.command,
                    "sha256": item.sha256,
                    "collected_at": item.collected_at.isoformat(),
                },
            }
        )

    await anyio.to_thread.run_sync(
        lambda: write_download_audit(
            request,
            principal=principal,
            action="backup_job.downloaded",
            object_type="backup_job",
            object_id=str(job.id),
            detail={"file_count": len(entries), "run_id": job.run_id},
        )
    )

    def _stream_zip() -> Any:
        buf = StreamingZipBuffer()
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for entry in entries:
                record = {"path": entry["arcname"], **entry["manifest"]}
                try:
                    data = _read_verified_gzip_text_or_raise(
                        request,
                        principal=principal,
                        configs_root=configs_root,
                        storage_path=entry["storage_path"],
                        expected_sha256=entry["sha256"],
                        object_type=entry["object_type"],
                        object_id=entry["object_id"],
                    )
                except HTTPException as exc:
                    record["error"] = str(exc.detail)
                    manifest_files.append(record)
                    continue
                zf.writestr(entry["arcname"], data)
                record["size"] = len(data)
                manifest_files.append(record)
                del data
                yield from buf.drain()
            manifest_bytes = json.dumps(
                {
                    "job_id": job.id,
                    "kind": job.kind,
                    "run_id": job.run_id,
                    "generated_at": datetime.datetime.now(datetime.UTC).isoformat(),
                    "files": manifest_files,
                },
                indent=2,
                sort_keys=True,
            ).encode("utf-8")
            zf.writestr("manifest.json", manifest_bytes)
            yield from buf.drain()
        yield from buf.drain_all()

    safe_label = safe_download_label(f"backup-job-{job.id}", fallback="backup-job")
    return StreamingResponse(
        _stream_zip(),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_label}.zip"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/versions/{version_id}/download")
async def download_config_version(
    version_id: int,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
) -> Response:
    """Download one stored config version after path-containment and SHA-256 verification."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings
    rec = await anyio.to_thread.run_sync(lambda: store.get_config_version_download(version_id))
    if rec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Config version {version_id} not found",
        )

    configs_root = pathlib.Path(settings.configs_dir)
    text_bytes = await anyio.to_thread.run_sync(
        lambda: _read_verified_gzip_text_or_raise(
            request,
            principal=principal,
            configs_root=configs_root,
            storage_path=rec.storage_path,
            expected_sha256=rec.normalised_sha256,
            object_type="config_version",
            object_id=str(version_id),
        )
    )
    filename = safe_download_label(
        f"{rec.device_name}-{rec.kind}-v{rec.id}.txt",
        fallback=f"config-v{rec.id}.txt",
    )
    await anyio.to_thread.run_sync(
        lambda: write_download_audit(
            request,
            principal=principal,
            action="file.downloaded",
            object_type="config_version",
            object_id=str(version_id),
            detail={"sha256": rec.normalised_sha256, "filename": filename},
        )
    )
    return Response(
        content=text_bytes,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": content_disposition(filename),
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/backup-schedules", response_model=BackupScheduleListPage)
async def list_backup_schedules(
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_SCHEDULE_READ)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> BackupScheduleListPage:
    """List active backup and show-command schedules."""
    store: ReadStoreProtocol = request.app.state.read_store
    return await anyio.to_thread.run_sync(lambda: store.list_backup_schedules(limit=limit, offset=offset))


@router.get("/backup-schedules/{schedule_id}", response_model=BackupScheduleItem)
async def get_backup_schedule(
    schedule_id: int,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_SCHEDULE_READ)],
) -> BackupScheduleItem:
    """Return one backup schedule by ID."""
    store: ReadStoreProtocol = request.app.state.read_store
    item = await anyio.to_thread.run_sync(lambda: store.get_backup_schedule(schedule_id))
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Schedule {schedule_id} not found")
    return item


@router.post("/backup-schedules", response_model=BackupScheduleItem, status_code=status.HTTP_201_CREATED)
async def create_backup_schedule(
    body: BackupScheduleCreateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_SCHEDULE_MANAGE)],
) -> BackupScheduleItem:
    """Create a new backup schedule via narrow SQL ``SECURITY DEFINER`` and reconcile Temporal."""
    store: ReadStoreProtocol = request.app.state.read_store
    runner: BackupRunnerProtocol = request.app.state.backup_runner
    try:
        created = await anyio.to_thread.run_sync(
            lambda: store.create_backup_schedule(
                actor=principal.username,
                name=body.name,
                kind=body.kind,
                command_set_id=body.command_set_id,
                selector=body.selector,
                rrule=body.rrule,
                tz=body.tz,
                retention_override=body.retention_override,
                enabled=body.enabled,
            )
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    request.state.audit_written = True
    await anyio.to_thread.run_sync(lambda: _safe_reconcile_schedules(runner, principal.username))
    return created


@router.put("/backup-schedules/{schedule_id}", response_model=BackupScheduleItem)
async def update_backup_schedule(
    schedule_id: int,
    body: BackupScheduleUpdateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_SCHEDULE_MANAGE)],
) -> BackupScheduleItem:
    """Create a new active version of an existing backup schedule and reconcile Temporal."""
    store: ReadStoreProtocol = request.app.state.read_store
    runner: BackupRunnerProtocol = request.app.state.backup_runner
    existing = await anyio.to_thread.run_sync(lambda: store.get_backup_schedule(schedule_id))
    if existing is None or not existing.active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Active schedule {schedule_id} not found",
        )

    try:
        updated = await anyio.to_thread.run_sync(
            lambda: store.update_backup_schedule(
                schedule_id,
                actor=principal.username,
                kind=body.kind if body.kind is not None else existing.kind,
                command_set_id=(
                    body.command_set_id
                    if "command_set_id" in body.model_fields_set
                    else existing.command_set_id
                ),
                selector=body.selector if body.selector is not None else existing.selector,
                rrule=body.rrule if body.rrule is not None else existing.rrule,
                tz=body.tz if body.tz is not None else existing.tz,
                retention_override=(
                    body.retention_override
                    if "retention_override" in body.model_fields_set
                    else existing.retention_override
                ),
                enabled=body.enabled if body.enabled is not None else existing.enabled,
            )
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Active schedule {schedule_id} not found",
        )

    request.state.audit_written = True
    await anyio.to_thread.run_sync(lambda: _safe_reconcile_schedules(runner, principal.username))
    return updated


@router.post("/backup-schedules/{schedule_id}/pause", response_model=BackupScheduleItem)
async def pause_backup_schedule(
    schedule_id: int,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_SCHEDULE_MANAGE)],
) -> BackupScheduleItem:
    """Pause a backup schedule (new version with ``enabled=false``) and reconcile Temporal."""
    store: ReadStoreProtocol = request.app.state.read_store
    runner: BackupRunnerProtocol = request.app.state.backup_runner
    try:
        updated = await anyio.to_thread.run_sync(
            lambda: store.set_backup_schedule_enabled(schedule_id, enabled=False, actor=principal.username)
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Active schedule {schedule_id} not found",
        )

    request.state.audit_written = True
    await anyio.to_thread.run_sync(lambda: _safe_reconcile_schedules(runner, principal.username))
    return updated


@router.post("/backup-schedules/{schedule_id}/resume", response_model=BackupScheduleItem)
async def resume_backup_schedule(
    schedule_id: int,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_SCHEDULE_MANAGE)],
) -> BackupScheduleItem:
    """Resume a backup schedule (new version with ``enabled=true``) and reconcile Temporal."""
    store: ReadStoreProtocol = request.app.state.read_store
    runner: BackupRunnerProtocol = request.app.state.backup_runner
    try:
        updated = await anyio.to_thread.run_sync(
            lambda: store.set_backup_schedule_enabled(schedule_id, enabled=True, actor=principal.username)
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Active schedule {schedule_id} not found",
        )

    request.state.audit_written = True
    await anyio.to_thread.run_sync(lambda: _safe_reconcile_schedules(runner, principal.username))
    return updated


@router.delete("/backup-schedules/{schedule_id}", response_model=BackupScheduleItem)
async def delete_backup_schedule(
    schedule_id: int,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_SCHEDULE_MANAGE)],
) -> BackupScheduleItem:
    """Deactivate a backup schedule (append-only version with ``active=false``) and reconcile Temporal."""
    store: ReadStoreProtocol = request.app.state.read_store
    runner: BackupRunnerProtocol = request.app.state.backup_runner
    try:
        deleted = await anyio.to_thread.run_sync(
            lambda: store.delete_backup_schedule(schedule_id, actor=principal.username)
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if deleted is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Active schedule {schedule_id} not found",
        )

    request.state.audit_written = True
    await anyio.to_thread.run_sync(lambda: _safe_reconcile_schedules(runner, principal.username))
    return deleted


@router.get("/command-sets", response_model=ShowCommandSetListPage)
async def list_command_sets(
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    platform: Literal["asa", "ftd", "ios", "iosxe", "nxos", "onyx"] | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ShowCommandSetListPage:
    """List active read-only show command sets."""
    store: ReadStoreProtocol = request.app.state.read_store
    return await anyio.to_thread.run_sync(
        lambda: store.list_command_sets(platform=platform, limit=limit, offset=offset)
    )


@router.get("/command-sets/{set_id}", response_model=ShowCommandSetItem)
async def get_command_set(
    set_id: int,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
) -> ShowCommandSetItem:
    """Return one show command set by ID."""
    store: ReadStoreProtocol = request.app.state.read_store
    item = await anyio.to_thread.run_sync(lambda: store.get_command_set(set_id))
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Command set {set_id} not found")
    return item


def _validate_show_commands_or_422(platform: str, commands: list[str]) -> list[str]:
    normalised: list[str] = []
    for cmd in commands:
        try:
            normalised.append(check_show_command_allowed(platform, cmd))
        except ShowCommandNotAllowedError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Command {cmd!r} rejected by read-only allowlist for {platform}: {exc}",
            ) from exc
    return normalised


@router.post("/command-sets", response_model=ShowCommandSetItem, status_code=status.HTTP_201_CREATED)
async def create_command_set(
    body: ShowCommandSetCreateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_SHOW_SET_MANAGE)],
) -> ShowCommandSetItem:
    """Create a show command set after validating every command against the read-only allowlist."""
    commands = _validate_show_commands_or_422(body.platform, body.commands)
    store: ReadStoreProtocol = request.app.state.read_store
    try:
        created = await anyio.to_thread.run_sync(
            lambda: store.create_command_set(
                name=body.name,
                platform=body.platform,
                commands=commands,
                actor=principal.username,
            )
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    request.state.audit_written = True
    return created


@router.put("/command-sets/{set_id}", response_model=ShowCommandSetItem)
async def update_command_set(
    set_id: int,
    body: ShowCommandSetUpdateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_SHOW_SET_MANAGE)],
) -> ShowCommandSetItem:
    """Publish a new active version of an existing show command set."""
    store: ReadStoreProtocol = request.app.state.read_store
    existing = await anyio.to_thread.run_sync(lambda: store.get_command_set(set_id))
    if existing is None or not existing.active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Active command set {set_id} not found",
        )

    commands = _validate_show_commands_or_422(existing.platform, body.commands)

    try:
        updated = await anyio.to_thread.run_sync(
            lambda: store.update_command_set(set_id, commands=commands, actor=principal.username)
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Active command set {set_id} not found",
        )

    request.state.audit_written = True
    return updated


@router.delete("/command-sets/{set_id}", response_model=ShowCommandSetItem)
async def disable_command_set(
    set_id: int,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_SHOW_SET_MANAGE)],
) -> ShowCommandSetItem:
    """Disable an active show command set unless an active enabled schedule depends on it."""
    store: ReadStoreProtocol = request.app.state.read_store
    try:
        disabled = await anyio.to_thread.run_sync(
            lambda: store.disable_command_set(set_id, actor=principal.username)
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if disabled is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Active command set {set_id} not found",
        )

    request.state.audit_written = True
    return disabled


@router.post("/command-sets/validate", response_model=ShowCommandValidationResponse)
async def validate_show_commands(
    body: ShowCommandValidationRequest,
    _principal: Annotated[Principal, Depends(_REQUIRE_SHOW_SET_MANAGE)],
) -> ShowCommandValidationResponse:
    """Validate candidate show commands against the read-only platform allowlist."""
    results: list[ShowCommandValidationItem] = []
    all_ok = True
    for raw_cmd in body.commands:
        try:
            norm = check_show_command_allowed(body.platform, raw_cmd)
            results.append(
                ShowCommandValidationItem(command=raw_cmd, allowed=True, normalised=norm, reason=None)
            )
        except ShowCommandNotAllowedError as exc:
            all_ok = False
            results.append(
                ShowCommandValidationItem(command=raw_cmd, allowed=False, normalised=None, reason=str(exc))
            )
    return ShowCommandValidationResponse(platform=body.platform, all_allowed=all_ok, results=results)


@router.get("/show-outputs/{output_id}/download")
async def download_show_output(
    output_id: int,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
) -> Response:
    """Download one stored show-command output after path-containment and SHA-256 verification."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings
    rec = await anyio.to_thread.run_sync(lambda: store.get_show_output_download(output_id))
    if rec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Show output {output_id} not found",
        )
    configs_root = pathlib.Path(settings.configs_dir)
    text_bytes = await anyio.to_thread.run_sync(
        lambda: _read_verified_gzip_text_or_raise(
            request,
            principal=principal,
            configs_root=configs_root,
            storage_path=rec.storage_path,
            expected_sha256=rec.sha256,
            object_type="show_output",
            object_id=str(output_id),
        )
    )
    filename = safe_download_label(
        f"{rec.device_name}-{rec.command}-s{rec.id}.txt",
        fallback=f"show-output-{rec.id}.txt",
    )
    await anyio.to_thread.run_sync(
        lambda: write_download_audit(
            request,
            principal=principal,
            action="file.downloaded",
            object_type="show_output",
            object_id=str(output_id),
            detail={"sha256": rec.sha256, "filename": filename},
        )
    )
    return Response(
        content=text_bytes,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": content_disposition(filename),
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/versions/download-zip")
async def download_latest_versions_zip(
    body: VersionsDownloadZipRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
) -> StreamingResponse:
    """Stream a SHA-256 verified ZIP of the latest stored config versions for selected devices."""
    if (
        not body.all_devices
        and not body.device_ids
        and not body.device_names
        and not body.selector
        and not body.version_ids
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Provide device_ids, device_names, selector, version_ids, or all=true",
        )
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings
    configs_root = pathlib.Path(settings.configs_dir)
    versions = await anyio.to_thread.run_sync(
        lambda: store.get_latest_versions_for_targets(
            device_ids=body.device_ids,
            device_names=body.device_names,
            selector=body.selector,
            all_devices=body.all_devices,
            version_ids=body.version_ids,
            kind=body.kind,
        )
    )
    if not versions:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No stored config versions found for the selected devices",
        )

    used_names: set[str] = {"manifest.json"}
    entries: list[dict[str, Any]] = []
    for ver in versions:
        dev_seg = safe_download_label(ver.device_name, fallback="device")
        entries.append(
            {
                "arcname": unique_arcname(f"configs/{dev_seg}/{ver.kind}-v{ver.id}.txt", used_names),
                "storage_path": ver.storage_path,
                "sha256": ver.normalised_sha256,
                "object_type": "config_version",
                "object_id": str(ver.id),
                "manifest": {
                    "type": "config_version",
                    "version_id": ver.id,
                    "device": ver.device_name,
                    "platform": ver.platform,
                    "kind": ver.kind,
                    "sha256": ver.normalised_sha256,
                    "collected_at": ver.collected_at.isoformat(),
                },
            }
        )

    await anyio.to_thread.run_sync(
        lambda: write_download_audit(
            request,
            principal=principal,
            action="config_versions.zip_downloaded",
            object_type="config_version",
            object_id=",".join(str(v.id) for v in versions[:50]),
            detail={"file_count": len(entries)},
        )
    )

    def _stream_zip() -> Any:
        manifest_files: list[dict[str, Any]] = []
        buf = StreamingZipBuffer()
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for entry in entries:
                record = {"path": entry["arcname"], **entry["manifest"]}
                try:
                    data = _read_verified_gzip_text_or_raise(
                        request,
                        principal=principal,
                        configs_root=configs_root,
                        storage_path=entry["storage_path"],
                        expected_sha256=entry["sha256"],
                        object_type=entry["object_type"],
                        object_id=entry["object_id"],
                    )
                except HTTPException as exc:
                    record["error"] = str(exc.detail)
                    manifest_files.append(record)
                    continue
                zf.writestr(entry["arcname"], data)
                record["size"] = len(data)
                manifest_files.append(record)
                del data
                yield from buf.drain()
            manifest_bytes = json.dumps(
                {
                    "generated_at": datetime.datetime.now(datetime.UTC).isoformat(),
                    "files": manifest_files,
                },
                indent=2,
                sort_keys=True,
            ).encode("utf-8")
            zf.writestr("manifest.json", manifest_bytes)
            yield from buf.drain()
        yield from buf.drain_all()

    return StreamingResponse(
        _stream_zip(),
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="gai-device-configs-latest.zip"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/compare", response_model=CompareConfigsData)
async def compare_device_configs(
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    left: Annotated[str, Query(min_length=1, max_length=128)],
    right: Annotated[str, Query(min_length=1, max_length=128)],
    section: Annotated[str | None, Query(max_length=256)] = None,
    kind: Literal["running", "startup", "fmc_policy_export", "fmc_system_backup"] | None = None,
    left_version_id: Annotated[int | None, Query(ge=1)] = None,
    right_version_id: Annotated[int | None, Query(ge=1)] = None,
) -> CompareConfigsData:
    """Compare stored configurations across two devices, optionally narrowed to a config section."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings
    try:
        compared = await anyio.to_thread.run_sync(
            lambda: store.compare_configs(
                left_ref=left,
                right_ref=right,
                section=section,
                kind=kind,
                left_version_id=left_version_id,
                right_version_id=right_version_id,
                configs_root=pathlib.Path(settings.configs_dir),
                max_bytes=settings.snapshot_diff_max_bytes,
            )
        )
    except SnapshotTooLargeError as exc:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)) from exc
    except SnapshotIntegrityError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except SnapshotMissingError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (PermissionError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    if compared is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unable to locate stored config versions for {left!r} and {right!r}",
        )
    return compared


@router.get("/backup-reports", response_model=BackupReportsData)
async def get_backup_reports(
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> BackupReportsData:
    """Return bounded reports: changed backups, drift, 24 h failures, and never-backed-up devices."""
    store: ReadStoreProtocol = request.app.state.read_store
    return await anyio.to_thread.run_sync(lambda: store.get_backup_reports(limit=limit, days=days))


@router.post(
    "/versions/{version_id}/drift-resolution",
    response_model=DriftResolutionSummary,
    status_code=status.HTTP_201_CREATED,
)
async def resolve_version_drift(
    version_id: int,
    body: DriftResolutionRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_FCR_REVIEW)],
) -> DriftResolutionSummary:
    """Append a drift resolution row (linked_fcr, expected with reason, or reverted) and audit it."""
    clean_reason = body.reason.strip() if body.reason is not None else None
    if body.resolution == "expected" and not clean_reason:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail='Resolution "expected" requires a non-empty reason',
        )
    if body.resolution == "linked_fcr" and body.fcr_id is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail='Resolution "linked_fcr" requires fcr_id',
        )
    if body.resolution == "reverted" and (
        body.reverted_by_version_id is None or body.reverted_by_version_id == version_id
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail='Resolution "reverted" requires a different reverted_by_version_id',
        )

    store: ReadStoreProtocol = request.app.state.read_store
    try:
        resolved = await anyio.to_thread.run_sync(
            lambda: store.resolve_drift(
                version_id=version_id,
                resolution=body.resolution,
                actor=principal.username,
                fcr_id=body.fcr_id,
                reverted_by_version_id=body.reverted_by_version_id,
                reason=clean_reason,
            )
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if resolved is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Config version {version_id} not found",
        )

    request.state.audit_written = True
    return resolved
