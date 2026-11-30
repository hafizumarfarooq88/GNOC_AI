"""Artifact download endpoint with strict path containment and streaming SHA-256 verification."""
from __future__ import annotations

import hashlib
import pathlib
from collections.abc import Iterator
from typing import Annotated, Any

import anyio.to_thread
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse

from gai.api.audit import AuditRecord
from gai.api.config import ApiSettings
from gai.api.models import Principal
from gai.api.rbac import Permission, require
from gai.api.read_store import ReadStoreProtocol, resolve_safe_path
from gai.logging import redact_text

router = APIRouter(prefix="/artifacts", tags=["artifacts"])
_REQUIRE_FCR_READ = require(Permission.FCR_READ)
_CHUNK_SIZE = 65536


def _write_artifact_audit(
    request: Request,
    *,
    principal: Principal,
    action: str,
    artifact_id: int,
    detail: dict[str, Any],
) -> None:
    writer = getattr(request.app.state, "audit_writer", None)
    if writer is not None:
        writer.write(
            AuditRecord(
                actor_type="user",
                actor=principal.username,
                action=action,
                object_type="artifact",
                object_id=str(artifact_id),
                detail=detail,
            )
        )
        request.state.audit_written = True


def _stream_verified_chunks(
    file_path: pathlib.Path, expected_sha256: str
) -> tuple[bool, str, Iterator[bytes] | None]:
    """Stream-hash file in 64 KiB chunks before serving bytes; abort if hash differs from recorded value."""
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    actual = digest.hexdigest().lower()
    if actual != expected_sha256.lower():
        return False, actual, None

    def _iter() -> Iterator[bytes]:
        with file_path.open("rb") as fh:
            while True:
                blk = fh.read(_CHUNK_SIZE)
                if not blk:
                    break
                yield blk

    return True, actual, _iter()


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
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Artifact {artifact_id} not found")

    output_root = pathlib.Path(settings.jobs_output_dir)
    try:
        safe_path = resolve_safe_path(art.path, output_root, strip_output_prefix=True)
    except PermissionError as exc:
        err_msg = str(exc)
        await anyio.to_thread.run_sync(
            lambda: _write_artifact_audit(
                request,
                principal=principal,
                action="artifact.path_denied",
                artifact_id=artifact_id,
                detail={"path": redact_text(art.path), "reason": err_msg},
            )
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=err_msg) from exc

    if not safe_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact file not found on disk")

    matched, actual_sha, chunk_iter = await anyio.to_thread.run_sync(
        _stream_verified_chunks,
        safe_path,
        art.sha256,
    )
    if not matched or chunk_iter is None:
        await anyio.to_thread.run_sync(
            lambda: _write_artifact_audit(
                request,
                principal=principal,
                action="artifact.integrity_failed",
                artifact_id=artifact_id,
                detail={
                    "run_id": art.run_id,
                    "expected_sha256": art.sha256,
                    "actual_sha256": actual_sha,
                },
            )
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Artifact file changed since it was recorded (SHA-256 mismatch)",
        )

    await anyio.to_thread.run_sync(
        lambda: _write_artifact_audit(
            request,
            principal=principal,
            action="file.downloaded",
            artifact_id=artifact_id,
            detail={
                "run_id": art.run_id,
                "kind": art.kind,
                "sha256": art.sha256,
                "filename": safe_path.name,
            },
        )
    )
    safe_name = safe_path.name.replace('"', "")
    return StreamingResponse(
        chunk_iter,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
