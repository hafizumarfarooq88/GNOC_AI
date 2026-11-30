"""Read-only FCR queue and detail API endpoints."""
from __future__ import annotations

import datetime
import pathlib
from typing import Annotated, Literal

import anyio.to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse

from gai.api.config import ApiSettings
from gai.api.models import Principal
from gai.api.rbac import Permission, require
from gai.api.read_store import FcrDetailData, FcrListPage, FcrSortOrder, ReadStoreProtocol
from gai.api.routes._download import serve_verified_file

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
