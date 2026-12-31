"""Read-only portal action endpoints dispatching exclusively via the Temporal worker (WP-11 T7).

No endpoint here ever connects to a firewall or writes firewall configurations. All executions go
through Temporal ``ScriptRun`` workflows on the allowlist in ``gai.worker.allowlist``.
"""
from __future__ import annotations

import asyncio
import datetime
import hashlib
import ipaddress
import os
import pathlib
import tempfile
import uuid
from contextlib import suppress
from typing import Annotated, Any, Protocol, cast

import anyio.to_thread
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from gai.api.audit import AuditRecord
from gai.api.config import ApiSettings
from gai.api.models import Principal
from gai.api.rbac import Permission, require
from gai.api.read_store import DuplicateCheckResult, ReadStoreProtocol
from gai.fcr.intake import (
    DuplicateIntakeError,
    FcrIntake,
    FcrIntakeResult,
    IntakeAttachment,
)
from gai.fcr.intent import parse_service
from gai.fcr.upload_check import (
    MAX_EMAIL_BYTES,
    MAX_WORD_BYTES,
    UploadValidationError,
    WordPrefill,
    extract_word_prefill,
    validate_docx_bytes,
    validate_email_bytes,
)
from gai.fcr.word import fcr_id_is_file_name, read_word_fcr
from gai.worker.models import SCRIPT_TASK_QUEUE, ScriptRunInput

# QA-H-11: one FCR needs a few approvals; bound the number of email files per upload.
MAX_APPROVAL_EMAILS = 10

router = APIRouter(tags=["actions"])

_REQUIRE_FCR_SUBMIT = require(Permission.FCR_SUBMIT)
_REQUIRE_FCR_ANALYSE = require(Permission.FCR_ANALYSE)
_REQUIRE_NETBOX_SYNC = require(Permission.NETBOX_SYNC)
_REQUIRE_FLOW_CHECK = require(Permission.FLOW_CHECK)

_READ_CHUNK = 65536


class ActionRunnerProtocol(Protocol):
    """Submits read-only action runs to the Temporal worker."""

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
    ) -> dict[str, Any]: ...


class TemporalActionRunner(ActionRunnerProtocol):
    """Dispatches allowlisted scripts as Temporal ``ScriptRun`` workflows."""

    def __init__(self, settings: ApiSettings) -> None:
        self._settings = settings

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
        from temporalio.client import Client  # lazy import so tests don't require Temporal runtime

        workflow_id = f"script-{run_id}"
        inp = ScriptRunInput(
            script=script,
            args=args,
            run_id=run_id,
            title=title,
            actor=actor,
            kind=kind,  # type: ignore[arg-type]
            fcr_id=fcr_id,
            device_id=device_id,
            lock_device=lock_device,
        )

        async def _launch() -> None:
            client = await Client.connect(
                self._settings.temporal_address,
                namespace=self._settings.temporal_namespace,
            )
            await client.start_workflow(
                "ScriptRun",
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


class ActionStartedResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    workflow_id: str
    channel: str
    fcr_id: int | None = None
    device_id: int | None = None
    output_path: str | None = None


class FlowCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1, max_length=128)
    destination: str = Field(min_length=1, max_length=128)
    service: str = Field(min_length=1, max_length=64)
    device_id: int = Field(ge=1)
    scope: str | None = Field(default=None, max_length=32)


def _write_action_audit(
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


async def _read_bounded_upload(upload: UploadFile, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        blk = await upload.read(_READ_CHUNK)
        if not blk:
            break
        total += len(blk)
        if total > max_bytes:
            mb = max_bytes // (1024 * 1024)
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"{label} exceeds the {mb} MB maximum upload size.",
            )
        chunks.append(blk)
    return b"".join(chunks)


def _atomic_write_upload(uploads_dir: pathlib.Path, data: bytes) -> uuid.UUID:
    uploads_dir.mkdir(parents=True, exist_ok=True)
    file_uuid = uuid.uuid4()
    dest = uploads_dir / str(file_uuid)
    fd, tmp_name = tempfile.mkstemp(prefix=".upload-", dir=str(uploads_dir))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp_name, 0o640)
        os.replace(tmp_name, dest)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_name)
        raise
    return file_uuid


def _find_discovery_path(
    settings: ApiSettings,
    device_id: int,
    dev_name: str,
    mgmt_host: str | None,
) -> pathlib.Path | None:
    inv_dir = pathlib.Path(settings.jobs_output_dir) / "inventory"
    candidates: list[pathlib.Path] = []
    if mgmt_host:
        candidates.append(inv_dir / f"discovery-{mgmt_host}.json")
    candidates.append(inv_dir / f"discovery-{dev_name}.json")
    for p in candidates:
        if p.is_file():
            return p
    return None


def _runner(request: Request) -> ActionRunnerProtocol:
    return cast(ActionRunnerProtocol, request.app.state.action_runner)


def _validate_endpoint(value: str, label: str) -> str:
    clean = value.strip()
    if clean.lower() in {"any", "any4"}:
        return clean.lower()
    try:
        net = ipaddress.ip_network(clean, strict=False)
        return clean if "/" in clean else str(net.network_address)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid {label} IP/network {value!r}: expected an IPv4/IPv6 address, CIDR, or 'any'.",
        ) from exc


@router.get("/fcrs/check-duplicate", response_model=DuplicateCheckResult)
async def check_duplicate_gnoc_cr(
    gnoc_cr_number: Annotated[str, Query(min_length=1, max_length=128)],
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_FCR_SUBMIT)],
) -> DuplicateCheckResult:
    """Live duplicate check on GNOC CR number before uploading an approved FCR."""
    store: ReadStoreProtocol = request.app.state.read_store
    return await anyio.to_thread.run_sync(store.check_duplicate_gnoc_cr, gnoc_cr_number)


@router.post("/fcrs/preview-word", response_model=WordPrefill)
async def preview_word_upload(
    word_file: Annotated[UploadFile, File(...)],
    _principal: Annotated[Principal, Depends(_REQUIRE_FCR_SUBMIT)],
) -> WordPrefill:
    """Validate an FCR Word (.docx) file and return prefilled metadata for the upload form."""
    filename = pathlib.Path(word_file.filename or "upload.docx").name
    data = await _read_bounded_upload(word_file, MAX_WORD_BYTES, f"Word .docx '{filename}'")
    try:
        validate_docx_bytes(data, filename)
    except UploadValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    def _parse_tmp() -> WordPrefill:
        fd, tmp_name = tempfile.mkstemp(prefix="gai-preview-", suffix=".docx")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            return extract_word_prefill(pathlib.Path(tmp_name), source_name=filename)
        finally:
            with suppress(OSError):
                os.unlink(tmp_name)

    return await anyio.to_thread.run_sync(_parse_tmp)


@router.post("/fcrs/upload", response_model=ActionStartedResponse, status_code=status.HTTP_202_ACCEPTED)
async def upload_approved_fcr(
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_FCR_SUBMIT)],
    sd_ticket: Annotated[str, Form(..., max_length=64)],
    email_subject: Annotated[str, Form(..., max_length=255)],
    gcr_number: Annotated[str, Form(..., max_length=64)],
    gnoc_cr_number: Annotated[str, Form(..., max_length=64)],
    business_reason: Annotated[str, Form(..., max_length=4000)],
    rule_owner: Annotated[str, Form(..., max_length=255)],
    word_file: Annotated[UploadFile, File(...)],
    approval_emails: Annotated[list[UploadFile], File(...)],
    access_until: Annotated[str | None, Form(max_length=32)] = None,
    notes: Annotated[str | None, Form(max_length=4000)] = None,
    fcr_number: Annotated[str | None, Form(max_length=64)] = None,
    summary: Annotated[str | None, Form(max_length=500)] = None,
    requester: Annotated[str | None, Form(max_length=255)] = None,
) -> ActionStartedResponse | JSONResponse:
    """Validate uploaded .docx and approval emails, persist intake, and start worker analysis."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings
    runner = _runner(request)

    if not approval_emails:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="At least one approval email (.msg, .eml, or .pdf) is required.",
        )
    if len(approval_emails) > MAX_APPROVAL_EMAILS:  # QA-H-11
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"At most {MAX_APPROVAL_EMAILS} approval emails can be attached to one FCR.",
        )

    word_name = pathlib.Path(word_file.filename or "fcr.docx").name
    word_bytes = await _read_bounded_upload(word_file, MAX_WORD_BYTES, f"Word .docx '{word_name}'")
    try:
        validate_docx_bytes(word_bytes, word_name)
    except UploadValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    email_payloads: list[tuple[str, bytes, str]] = []
    for em in approval_emails:
        em_name = pathlib.Path(em.filename or "approval.eml").name
        em_bytes = await _read_bounded_upload(em, MAX_EMAIL_BYTES, f"Approval email '{em_name}'")
        try:
            em_media = validate_email_bytes(em_bytes, em_name)
        except UploadValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
        email_payloads.append((em_name, em_bytes, em_media))

    dup = await anyio.to_thread.run_sync(store.check_duplicate_gnoc_cr, gnoc_cr_number)
    if dup.duplicate:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": f"GNOC CR {gnoc_cr_number.strip()!r} already exists as FCR #{dup.existing_fcr_id}.",
                **dup.model_dump(),
            },
        )

    parsed_until: datetime.date | None = None
    if access_until and access_until.strip():
        try:
            parsed_until = datetime.date.fromisoformat(access_until.strip())
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="access_until must be a valid YYYY-MM-DD date or left blank for permanent access.",
            ) from exc

    # Parse Word flows into structured intent so FcrIntake has valid flows before saving.
    def _parse_docx_intent() -> tuple[Any, str | None, str | None, str | None]:
        fd, tmp_name = tempfile.mkstemp(prefix="gai-intake-", suffix=".docx")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(word_bytes)
            intent = read_word_fcr(pathlib.Path(tmp_name), source_name=word_name)
            # A file-name fallback is not an FCR number: use the form or the GNOC CR number (QA-H-4).
            doc_fcr = None if fcr_id_is_file_name(intent) else intent.fcr_id or None
            return intent, doc_fcr, intent.title or None, intent.requester or None
        finally:
            with suppress(OSError):
                os.unlink(tmp_name)

    parsed_intent, doc_fcr_num, doc_summary, doc_requester = await anyio.to_thread.run_sync(
        _parse_docx_intent
    )
    if not parsed_intent.flows:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Uploaded Word .docx contains no readable firewall flows table.",
        )

    uploads_dir = pathlib.Path(settings.jobs_uploads_dir)
    written_files: list[pathlib.Path] = []
    try:
        word_uuid = await anyio.to_thread.run_sync(_atomic_write_upload, uploads_dir, word_bytes)
        written_files.append(uploads_dir / str(word_uuid))
        attachments: list[IntakeAttachment] = [
            IntakeAttachment(
                kind="fcr_word",
                original_name=word_name,
                stored_name=word_uuid,
                media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                size=len(word_bytes),
                sha256=hashlib.sha256(word_bytes).hexdigest(),
                uploaded_by=principal.username,
            )
        ]
        email_uuids: list[uuid.UUID] = []
        for em_name, em_bytes, em_media in email_payloads:
            em_uuid = await anyio.to_thread.run_sync(_atomic_write_upload, uploads_dir, em_bytes)
            written_files.append(uploads_dir / str(em_uuid))
            email_uuids.append(em_uuid)
            attachments.append(
                IntakeAttachment(
                    kind="approval_email",
                    original_name=em_name,
                    stored_name=em_uuid,
                    media_type=em_media,
                    size=len(em_bytes),
                    sha256=hashlib.sha256(em_bytes).hexdigest(),
                    uploaded_by=principal.username,
                )
            )

        try:
            intake = FcrIntake(
                source="word_upload",
                sd_ticket=sd_ticket,
                email_subject=email_subject,
                gcr_number=gcr_number,
                gnoc_cr_number=gnoc_cr_number,
                uploaded_by=principal.username,
                fcr_number=(fcr_number or "").strip() or doc_fcr_num or gnoc_cr_number.strip(),
                summary=(summary or "").strip() or doc_summary or email_subject.strip(),
                requester=(requester or "").strip() or doc_requester or principal.username,
                business_reason=business_reason,
                rule_owner=rule_owner,
                access_until=parsed_until,
                notes=notes,
                flows=list(parsed_intent.flows),
                intent=parsed_intent,
                attachments=attachments,
                actor=principal.username,
                actor_type="user",
            )
            res: FcrIntakeResult = await anyio.to_thread.run_sync(store.accept_intake, intake)
        except DuplicateIntakeError as exc:
            for wf in written_files:
                with suppress(OSError):
                    wf.unlink(missing_ok=True)
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={
                    "detail": str(exc),
                    "duplicate": True,
                    "existing_fcr_id": exc.existing_fcr_id,
                    "existing_source": exc.existing_source,
                    "existing_jira_key": exc.existing_jira_key,
                    "existing_gnoc_cr_number": exc.existing_gnoc_cr_number,
                },
            )
        except ValueError as exc:
            for wf in written_files:
                with suppress(OSError):
                    wf.unlink(missing_ok=True)
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc
    except HTTPException:
        for wf in written_files:
            with suppress(OSError):
                wf.unlink(missing_ok=True)
        raise

    run_id = str(uuid.uuid4())
    out_dir = str(pathlib.Path(settings.jobs_output_dir) / f"fcr-{res.fcr_id}")
    cli_args: list[str] = [
        "--fcr-id",
        str(res.fcr_id),
        "--word-file",
        str(uploads_dir / str(word_uuid)),
        "--out-dir",
        out_dir,
    ]
    email_att_ids = res.attachment_ids[1:]
    for em_att_id, em_uuid in zip(email_att_ids, email_uuids, strict=False):
        cli_args.extend(["--email-file", f"{em_att_id}:{uploads_dir / str(em_uuid)}"])

    launched = await anyio.to_thread.run_sync(
        lambda: runner.start_script(
            run_id=run_id,
            script="fcr-intake-plan.py",
            args=cli_args,
            actor=principal.username,
            title=f"Analyse uploaded FCR #{res.fcr_id} ({gnoc_cr_number.strip()})",
            kind="fcr_inbox",
            fcr_id=res.fcr_id,
        )
    )
    await anyio.to_thread.run_sync(
        lambda: _write_action_audit(
            request,
            principal=principal,
            action="fcr.upload_submitted",
            object_type="fcr",
            object_id=str(res.fcr_id),
            detail={
                "run_id": launched["run_id"],
                "sd_ticket": sd_ticket.strip(),
                "gcr_number": gcr_number.strip(),
                "gnoc_cr_number": gnoc_cr_number.strip(),
                "attachment_count": len(attachments),
            },
        )
    )
    return ActionStartedResponse(
        run_id=str(launched["run_id"]),
        workflow_id=str(launched["workflow_id"]),
        channel=str(launched["channel"]),
        fcr_id=res.fcr_id,
    )


@router.post(
    "/fcrs/{fcr_id}/analyse",
    response_model=ActionStartedResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def rerun_fcr_analysis(
    fcr_id: int,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_FCR_ANALYSE)],
) -> ActionStartedResponse:
    """Re-run deterministic read-only analysis for any stored FCR regardless of intake source."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings
    runner = _runner(request)

    detail = await anyio.to_thread.run_sync(store.get_fcr_detail, fcr_id)
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"FCR {fcr_id} not found")

    lock = await anyio.to_thread.run_sync(store.get_active_fcr_lock, fcr_id)
    if lock is not None:
        target = lock.device_name or f"FCR #{fcr_id}"
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot re-run analysis: {target} is busy (held by {lock.holder}, run {lock.run_id}).",
        )

    run_id = str(uuid.uuid4())
    out_dir = str(pathlib.Path(settings.jobs_output_dir) / f"fcr-{fcr_id}")
    cli_args = ["--fcr-id", str(fcr_id), "--out-dir", out_dir]

    launched = await anyio.to_thread.run_sync(
        lambda: runner.start_script(
            run_id=run_id,
            script="fcr-intake-plan.py",
            args=cli_args,
            actor=principal.username,
            title=f"Re-run analysis FCR #{fcr_id} ({detail.fcr.source})",
            kind="fcr_device",
            fcr_id=fcr_id,
        )
    )
    await anyio.to_thread.run_sync(
        lambda: _write_action_audit(
            request,
            principal=principal,
            action="fcr.analyse_started",
            object_type="fcr",
            object_id=str(fcr_id),
            detail={"run_id": launched["run_id"], "source": detail.fcr.source},
        )
    )
    return ActionStartedResponse(
        run_id=str(launched["run_id"]),
        workflow_id=str(launched["workflow_id"]),
        channel=str(launched["channel"]),
        fcr_id=fcr_id,
    )


@router.post(
    "/devices/{device_id}/sync",
    response_model=ActionStartedResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def sync_device_now(
    device_id: int,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_NETBOX_SYNC)],
) -> ActionStartedResponse:
    """Trigger a read-only firewall config collection + NetBox sync via the Temporal worker."""
    store: ReadStoreProtocol = request.app.state.read_store
    runner = _runner(request)

    dev = await anyio.to_thread.run_sync(store.get_device_by_id, device_id)
    if dev is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Device {device_id} not found")

    lock = await anyio.to_thread.run_sync(
        lambda: store.get_active_device_lock(device_id, device_name=dev.name, include_global_sync=True)
    )
    if lock is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Device '{dev.name}' is busy (held by {lock.holder}, run {lock.run_id}).",
        )

    run_id = str(uuid.uuid4())
    cli_args = ["--device", dev.name]
    launched = await anyio.to_thread.run_sync(
        lambda: runner.start_script(
            run_id=run_id,
            script="netbox-devices-sync.py",
            args=cli_args,
            actor=principal.username,
            title=f"Sync {dev.name} with NetBox",
            kind="netbox_sync",
            device_id=device_id,
            lock_device=dev.name,
        )
    )
    await anyio.to_thread.run_sync(
        lambda: _write_action_audit(
            request,
            principal=principal,
            action="netbox.sync_started",
            object_type="device",
            object_id=str(device_id),
            detail={"run_id": launched["run_id"], "device": dev.name},
        )
    )
    return ActionStartedResponse(
        run_id=str(launched["run_id"]),
        workflow_id=str(launched["workflow_id"]),
        channel=str(launched["channel"]),
        device_id=device_id,
    )


@router.post("/flow-check", response_model=ActionStartedResponse, status_code=status.HTTP_202_ACCEPTED)
async def check_single_flow(
    body: FlowCheckRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_FLOW_CHECK)],
) -> ActionStartedResponse:
    """Check one flow against a firewall's latest read-only discovery via asa-fcr-coverage-check.py."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings
    runner = _runner(request)

    src = _validate_endpoint(body.source, "source")
    dst = _validate_endpoint(body.destination, "destination")
    services, problems = parse_service(body.service)
    if not services:
        err_msg = problems[0][0] if problems else f"Invalid service {body.service!r}"
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=err_msg)
    proto, port = services[0]

    dev = await anyio.to_thread.run_sync(store.get_device_by_id, body.device_id)
    if dev is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Device {body.device_id} not found",
        )

    lock = await anyio.to_thread.run_sync(
        lambda: store.get_active_device_lock(dev.id, device_name=dev.name, include_global_sync=False)
    )
    if lock is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Device '{dev.name}' is busy (held by {lock.holder}, run {lock.run_id}).",
        )

    disc_path = await anyio.to_thread.run_sync(
        _find_discovery_path, settings, dev.id, dev.name, dev.mgmt_host
    )
    if disc_path is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"No collected discovery file exists yet for '{dev.name}'. Run Sync now first.",
        )

    run_id = str(uuid.uuid4())
    # The API mounts the jobs output folder read-only; the worker's script creates this folder.
    out_file = pathlib.Path(settings.jobs_output_dir) / "flow-checks" / f"{run_id}.json"

    cli_args: list[str] = [
        "--input",
        str(disc_path),
        "--src",
        src,
        "--dst",
        dst,
        "--proto",
        proto,
        "--port",
        str(port),
        "--output",
        str(out_file),
    ]
    if body.scope and body.scope in {"internal", "ours_public", "external"}:
        cli_args.extend(["--scope", body.scope])

    launched = await anyio.to_thread.run_sync(
        lambda: runner.start_script(
            run_id=run_id,
            script="asa-fcr-coverage-check.py",
            args=cli_args,
            actor=principal.username,
            title=f"Check flow {src} -> {dst} ({proto}/{port}) on {dev.name}",
            kind="fcr_device",
            device_id=dev.id,
            lock_device=dev.name,
        )
    )
    await anyio.to_thread.run_sync(
        lambda: _write_action_audit(
            request,
            principal=principal,
            action="flow.check_started",
            object_type="device",
            object_id=str(dev.id),
            detail={
                "run_id": launched["run_id"],
                "device": dev.name,
                "source": src,
                "destination": dst,
                "proto": proto,
                "port": str(port),
            },
        )
    )
    return ActionStartedResponse(
        run_id=str(launched["run_id"]),
        workflow_id=str(launched["workflow_id"]),
        channel=str(launched["channel"]),
        device_id=dev.id,
        output_path=str(out_file),
    )
