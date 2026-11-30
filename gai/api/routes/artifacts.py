"""Artifact download endpoint with strict path containment and streaming SHA-256 verification."""
from __future__ import annotations

import pathlib
from typing import Annotated

import anyio.to_thread
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse

from gai.api.config import ApiSettings
from gai.api.models import Principal
from gai.api.rbac import Permission, require
from gai.api.read_store import ReadStoreProtocol
from gai.api.routes._download import (
    ArtifactChangedWhileStreamingError,
    serve_verified_file,
    stream_verified_chunks,
)

router = APIRouter(prefix="/artifacts", tags=["artifacts"])
_REQUIRE_FCR_READ = require(Permission.FCR_READ)
_stream_verified_chunks = stream_verified_chunks

__all__ = [
    "ArtifactChangedWhileStreamingError",
    "_stream_verified_chunks",
    "download_artifact",
    "router",
]


@router.get("/{artifact_id}")
async def download_artifact(
    artifact_id: int,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
) -> StreamingResponse:
    """Download a recorded run artifact after root-containment and SHA-256 integrity checks."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings

    art = await anyio.to_thread.run_sync(store.get_artifact, artifact_id)
    if art is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"Artifact {artifact_id} not found"
        )

    return await serve_verified_file(
        request,
        principal=principal,
        root=pathlib.Path(settings.jobs_output_dir),
        stored_path=art.path,
        strip_output_prefix=True,
        expected_sha256=art.sha256,
        object_type="artifact",
        object_id=str(artifact_id),
        audit_extra={"run_id": art.run_id, "kind": art.kind},
        failure_action="artifact.integrity_failed",
        denied_action="artifact.path_denied",
    )
