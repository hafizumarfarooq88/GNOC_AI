"""Read-only FCR queue and detail API endpoints."""
from __future__ import annotations

import datetime
import io
import json
import pathlib
import re
import zipfile
from collections.abc import Iterator
from typing import Annotated, Any, Literal

import anyio.to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse

from gai.api.config import ApiSettings
from gai.api.models import Principal
from gai.api.rbac import Permission, require
from gai.api.read_store import FcrDetailData, FcrListPage, FcrSortOrder, ReadStoreProtocol, resolve_safe_path
from gai.api.routes._download import serve_verified_file, stream_verified_chunks, write_download_audit
from gai.logging import redact_text

router = APIRouter(prefix="/fcrs", tags=["fcrs"])
_REQUIRE_FCR_READ = require(Permission.FCR_READ)


@router.get("", response_model=FcrListPage)
async def list_fcrs(
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
    status_filter: Annotated[str | None, Query(alias="status", max_length=64)] = None,
    source: Literal["word_upload", "inbox", "jira"] | None = None,
    device: Annotated[str | None, Query(max_length=128)] = None,
    site: Annotated[str | None, Query(max_length=64)] = None,
    requester: Annotated[str | None, Query(max_length=128)] = None,
    date_from: datetime.date | None = None,
    date_to: datetime.date | None = None,
    open_only: Annotated[bool, Query(alias="open")] = False,
    sort: FcrSortOrder = "received_at_desc",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
    cursor: Annotated[int | None, Query(ge=1)] = None,
) -> FcrListPage:
    """List FCRs with multi-source filters, safe sorting, and bounded pagination (max 200)."""
    store: ReadStoreProtocol = request.app.state.read_store
    site_map: dict[str, str] = {}
    site_devices: list[str] | None = None
    if site or True:
        nb_reader = getattr(request.app.state, "netbox_reader", None)
        if nb_reader is not None:
            site_map = await anyio.to_thread.run_sync(nb_reader.get_device_sites)
        if site:
            site_devices = [name for name, s in site_map.items() if s.lower() == site.lower()]
    page = await anyio.to_thread.run_sync(
        lambda: store.list_fcrs(
            status=status_filter,
            source=source,
            device=device,
            site=site,
            site_devices=site_devices,
            requester=requester,
            date_from=date_from,
            date_to=date_to,
            open_only=open_only,
            sort=sort,
            limit=limit,
            offset=offset,
            cursor=cursor,
        )
    )
    if site_map:
        enriched = [
            item.model_copy(
                update={
                    "sites": item.sites or sorted({site_map[d] for d in item.devices if d in site_map})
                }
            )
            for item in page.items
        ]
        return page.model_copy(update={"items": enriched})
    return page


@router.get("/{fcr_id}", response_model=FcrDetailData)
async def get_fcr_detail(
    fcr_id: int,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
) -> FcrDetailData:
    """Return one FCR with intent, flows with verdicts, plans, runs, and attachment metadata."""
    store: ReadStoreProtocol = request.app.state.read_store
    detail = await anyio.to_thread.run_sync(store.get_fcr_detail, fcr_id)
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"FCR {fcr_id} not found")
    nb_reader = getattr(request.app.state, "netbox_reader", None)
    if nb_reader is not None and not detail.fcr.sites and detail.fcr.devices:
        site_map = await anyio.to_thread.run_sync(nb_reader.get_device_sites)
        sites = sorted({site_map[d] for d in detail.fcr.devices if d in site_map})
        if sites:
            return detail.model_copy(update={"fcr": detail.fcr.model_copy(update={"sites": sites})})
    return detail


@router.get("/{fcr_id}/attachments/{attachment_id}")
async def download_fcr_attachment(
    fcr_id: int,
    attachment_id: int,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
) -> StreamingResponse:
    """Download a verified FCR intake attachment (.docx, approval email) by ID."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings

    att = await anyio.to_thread.run_sync(store.get_fcr_attachment, fcr_id, attachment_id)
    if att is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Attachment {attachment_id} not found for FCR {fcr_id}",
        )

    return await serve_verified_file(
        request,
        principal=principal,
        root=pathlib.Path(settings.jobs_uploads_dir),
        stored_path=att.stored_name,
        strip_output_prefix=False,
        expected_sha256=att.sha256,
        object_type="fcr_attachment",
        object_id=str(attachment_id),
        audit_extra={"fcr_id": fcr_id, "kind": att.kind},
        failure_action="attachment.integrity_failed",
        denied_action="attachment.path_denied",
        download_filename=att.original_name,
    )


class _StreamingZipBuffer(io.RawIOBase):
    """Non-seekable writable stream letting zipfile emit data descriptors in fixed chunks."""

    def __init__(self) -> None:
        super().__init__()
        self._buf = bytearray()
        self._pos = 0

    def writable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def tell(self) -> int:
        return self._pos

    def write(self, b: Any) -> int:
        view = memoryview(b)
        self._buf.extend(view)
        n = len(view)
        self._pos += n
        return n

    def drain(self, chunk_size: int = 65536) -> Iterator[bytes]:
        while len(self._buf) >= chunk_size:
            out = bytes(self._buf[:chunk_size])
            del self._buf[:chunk_size]
            yield out

    def drain_all(self, chunk_size: int = 65536) -> Iterator[bytes]:
        yield from self.drain(chunk_size)
        if self._buf:
            yield bytes(self._buf)
            self._buf.clear()


def _unique_arcname(candidate: str, used: set[str]) -> str:
    clean = candidate.lstrip("/") or "file"
    if clean not in used:
        used.add(clean)
        return clean
    stem, dot, ext = clean.rpartition(".")
    base = stem if dot else clean
    suffix = f".{ext}" if dot else ""
    idx = 2
    while f"{base}_{idx}{suffix}" in used:
        idx += 1
    unique = f"{base}_{idx}{suffix}"
    used.add(unique)
    return unique


@router.get("/{fcr_id}/evidence.zip")
async def download_fcr_evidence_zip(
    fcr_id: int,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
) -> StreamingResponse:
    """Stream a single ZIP of verified latest-run artifacts, attachments, references, and manifest."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings

    detail = await anyio.to_thread.run_sync(store.get_fcr_detail, fcr_id)
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"FCR {fcr_id} not found")

    latest_run_id, artifacts = await anyio.to_thread.run_sync(store.get_latest_fcr_artifacts, fcr_id)
    attachments = await anyio.to_thread.run_sync(store.get_fcr_attachments_for_zip, fcr_id)

    output_root = pathlib.Path(settings.jobs_output_dir)
    uploads_root = pathlib.Path(settings.jobs_uploads_dir)
    used_names: set[str] = {"manifest.json", "references.txt"}

    # Pre-verify containment and SHA-256 on single O_NOFOLLOW descriptors before opening response stream.
    verified_entries: list[dict[str, Any]] = []
    manifest_entries: list[dict[str, Any]] = []

    def _prepare_entries() -> None:
        for art in artifacts:
            try:
                safe_path = resolve_safe_path(art.path, output_root, strip_output_prefix=True)
            except PermissionError as exc:
                write_download_audit(
                    request,
                    principal=principal,
                    action="artifact.path_denied",
                    object_type="artifact",
                    object_id=str(art.id),
                    detail={"fcr_id": fcr_id, "path": redact_text(art.path), "reason": str(exc)},
                )
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
            if not safe_path.is_file():
                continue
            matched, actual_sha, chunk_iter, size = stream_verified_chunks(safe_path, art.sha256)
            if not matched or chunk_iter is None:
                write_download_audit(
                    request,
                    principal=principal,
                    action="artifact.integrity_failed",
                    object_type="artifact",
                    object_id=str(art.id),
                    detail={"fcr_id": fcr_id, "expected_sha256": art.sha256, "actual_sha256": actual_sha},
                )
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Artifact file changed since it was recorded (SHA-256 mismatch)",
                )
            arcname = _unique_arcname(f"artifacts/{safe_path.name}", used_names)
            verified_entries.append({"arcname": arcname, "chunks": chunk_iter})
            manifest_entries.append(
                {
                    "path": arcname,
                    "kind": art.kind,
                    "sha256": art.sha256,
                    "size": size,
                    "run": art.run_id,
                    "created": art.created_at.isoformat(),
                }
            )

        for att in attachments:
            try:
                safe_path = resolve_safe_path(att.stored_name, uploads_root, strip_output_prefix=False)
            except PermissionError as exc:
                write_download_audit(
                    request,
                    principal=principal,
                    action="attachment.path_denied",
                    object_type="fcr_attachment",
                    object_id=str(att.id),
                    detail={"fcr_id": fcr_id, "reason": str(exc)},
                )
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
            if not safe_path.is_file():
                continue
            matched, actual_sha, chunk_iter, size = stream_verified_chunks(safe_path, att.sha256)
            if not matched or chunk_iter is None:
                write_download_audit(
                    request,
                    principal=principal,
                    action="attachment.integrity_failed",
                    object_type="fcr_attachment",
                    object_id=str(att.id),
                    detail={"fcr_id": fcr_id, "expected_sha256": att.sha256, "actual_sha256": actual_sha},
                )
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Attachment file changed since it was recorded (SHA-256 mismatch)",
                )
            safe_orig = pathlib.Path(att.original_name).name or str(att.stored_name)
            arcname = _unique_arcname(f"attachments/{safe_orig}", used_names)
            verified_entries.append({"arcname": arcname, "chunks": chunk_iter})
            manifest_entries.append(
                {
                    "path": arcname,
                    "kind": att.kind,
                    "sha256": att.sha256,
                    "size": size,
                    "run": latest_run_id,
                    "created": att.uploaded_at.isoformat(),
                }
            )

    try:
        await anyio.to_thread.run_sync(_prepare_entries)
    except BaseException:
        for ent in verified_entries:
            close_fn = getattr(ent["chunks"], "close", None)
            if callable(close_fn):
                close_fn()
        raise

    fcr = detail.fcr
    ref_lines = [
        f"FCR ID: {fcr.id}",
        f"FCR Number: {fcr.fcr_number or '-'}",
        f"Source: {fcr.source}",
        f"Jira Key: {fcr.jira_key or '-'}",
        f"SD Ticket: {fcr.sd_ticket or '-'}",
        f"GCR Number: {fcr.gcr_number or '-'}",
        f"GNOC CR Number: {fcr.gnoc_cr_number or '-'}",
        f"Email Subject: {fcr.email_subject or '-'}",
        f"Rule Owner: {fcr.rule_owner or '-'}",
        f"Business Reason: {fcr.business_reason or '-'}",
        f"Access Until: {fcr.access_until.isoformat() if fcr.access_until else 'Permanent'}",
        f"Notes: {fcr.notes or '-'}",
        f"Latest Run: {latest_run_id or '-'}",
    ]
    for att_meta in detail.attachments:
        if att_meta.email_metadata:
            em = att_meta.email_metadata
            ref_lines.append(
                f"Approval Email ({att_meta.original_name}): "
                f"From={em.sender or '-'} | Date={em.sent_at or '-'} | Subject={em.subject or '-'}"
            )
    refs_bytes = ("\n".join(ref_lines) + "\n").encode("utf-8")
    manifest_bytes = (
        json.dumps(
            {
                "fcr_id": fcr_id,
                "run_id": latest_run_id,
                "generated_at": datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z"),
                "files": manifest_entries,
            },
            indent=2,
        )
        + "\n"
    ).encode("utf-8")

    await anyio.to_thread.run_sync(
        lambda: write_download_audit(
            request,
            principal=principal,
            action="file.downloaded",
            object_type="fcr_evidence_zip",
            object_id=str(fcr_id),
            detail={
                "fcr_id": fcr_id,
                "run_id": latest_run_id,
                "file_count": len(manifest_entries),
            },
        )
    )

    def _stream_zip() -> Iterator[bytes]:
        buf = _StreamingZipBuffer()
        try:
            with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
                for ent in verified_entries:
                    with zf.open(ent["arcname"], mode="w") as member:
                        for chunk in ent["chunks"]:
                            member.write(chunk)
                            yield from buf.drain()
                    yield from buf.drain()
                zf.writestr("references.txt", refs_bytes)
                yield from buf.drain()
                zf.writestr("manifest.json", manifest_bytes)
                yield from buf.drain()
            yield from buf.drain_all()
        finally:
            for ent in verified_entries:
                close_fn = getattr(ent["chunks"], "close", None)
                if callable(close_fn):
                    close_fn()

    # Header values must be plain ASCII: keep only filename-safe characters from user-entered numbers.
    raw_label = fcr.fcr_number or fcr.jira_key or ""
    safe_label = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_label).strip("._") or f"fcr-{fcr_id}"
    return StreamingResponse(
        _stream_zip(),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_label}-evidence.zip"',
            "X-Content-Type-Options": "nosniff",
        },
    )
