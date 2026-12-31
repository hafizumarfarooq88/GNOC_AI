"""Shared single-descriptor SHA-256 verification and safe file streaming for read endpoints."""
from __future__ import annotations

import hashlib
import io
import os
import pathlib
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import quote

import anyio.to_thread
from fastapi import HTTPException, Request, status
from fastapi.responses import StreamingResponse

from gai.api.audit import AuditRecord
from gai.api.models import Principal
from gai.api.read_store import resolve_safe_path
from gai.logging import get_logger, redact_text

_CHUNK_SIZE = 65536
logger = get_logger("gai.api.download")


class ArtifactChangedWhileStreamingError(RuntimeError):
    """The file was rewritten between the integrity check and the end of the download."""


def write_download_audit(
    request: Request,
    *,
    principal: Principal,
    action: str,
    object_type: str,
    object_id: str,
    detail: dict[str, Any],
) -> None:
    """Persist an audit row on download attempt and suppress middleware duplicate."""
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


def stream_verified_chunks(
    file_path: pathlib.Path, expected_sha256: str
) -> tuple[bool, str, Iterator[bytes] | None, int]:
    """Hash one ``O_NOFOLLOW`` file descriptor, then stream the same descriptor while re-hashing."""
    fd = os.open(file_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    fh = os.fdopen(fd, "rb")
    try:
        size = os.fstat(fh.fileno()).st_size
        digest = hashlib.sha256()
        while chunk := fh.read(_CHUNK_SIZE):
            digest.update(chunk)
        actual = digest.hexdigest().lower()
        if actual != expected_sha256.lower():
            fh.close()
            return False, actual, None, size
    except BaseException:
        fh.close()
        raise

    def _iter() -> Iterator[bytes]:
        try:
            fh.seek(0)
            second = hashlib.sha256()
            sent = 0
            while blk := fh.read(_CHUNK_SIZE):
                second.update(blk)
                sent += len(blk)
                if sent > size:
                    break
                yield blk
            if sent != size or second.hexdigest().lower() != actual:
                logger.error(
                    "file %s changed while it was being downloaded; download aborted",
                    redact_text(str(file_path)),
                )
                raise ArtifactChangedWhileStreamingError(
                    "Artifact file changed since it was recorded (changed during download)"
                )
        finally:
            fh.close()

    return True, actual, _iter(), size


async def serve_verified_file(
    request: Request,
    *,
    principal: Principal,
    root: pathlib.Path,
    stored_path: str,
    strip_output_prefix: bool,
    expected_sha256: str,
    object_type: str,
    object_id: str,
    audit_extra: dict[str, Any],
    failure_action: str,
    denied_action: str,
    download_filename: str | None = None,
) -> StreamingResponse:
    """Verify containment inside ``root`` and streaming SHA-256 digest before serving bytes."""
    try:
        safe_path = resolve_safe_path(stored_path, root, strip_output_prefix=strip_output_prefix)
    except PermissionError as exc:
        err_msg = str(exc)
        await anyio.to_thread.run_sync(
            lambda: write_download_audit(
                request,
                principal=principal,
                action=denied_action,
                object_type=object_type,
                object_id=object_id,
                detail={"path": redact_text(stored_path), "reason": err_msg},
            )
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=err_msg) from exc

    if not safe_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found on disk")

    try:
        matched, actual_sha, chunk_iter, size = await anyio.to_thread.run_sync(
            stream_verified_chunks,
            safe_path,
            expected_sha256,
        )
    except OSError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="File could not be opened safely"
        ) from exc

    if not matched or chunk_iter is None:
        await anyio.to_thread.run_sync(
            lambda: write_download_audit(
                request,
                principal=principal,
                action=failure_action,
                object_type=object_type,
                object_id=object_id,
                detail={
                    **audit_extra,
                    "expected_sha256": expected_sha256,
                    "actual_sha256": actual_sha,
                },
            )
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Artifact file changed since it was recorded (SHA-256 mismatch)",
        )

    final_name = pathlib.Path(download_filename or safe_path.name).name.replace('"', "")
    await anyio.to_thread.run_sync(
        lambda: write_download_audit(
            request,
            principal=principal,
            action="file.downloaded",
            object_type=object_type,
            object_id=object_id,
            detail={
                **audit_extra,
                "sha256": expected_sha256,
                "filename": final_name,
            },
        )
    )
    return StreamingResponse(
        chunk_iter,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": content_disposition(final_name),
            "Content-Length": str(size),
            "X-Content-Type-Options": "nosniff",
        },
    )


class StreamingZipBuffer(io.RawIOBase):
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


def unique_arcname(candidate: str, used: set[str]) -> str:
    """Return a collision-free ZIP archive member name inside ``used``."""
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


def content_disposition(filename: str) -> str:
    """``Content-Disposition: attachment`` value safe for any file name (RFC 6266 / RFC 5987).

    HTTP header values must be Latin-1, so a name such as an Arabic attachment name made the
    response fail with HTTP 500 (QA-H-3). The quoted ``filename`` is an ASCII fallback; the
    real name travels percent-encoded in ``filename*``.
    """
    name = pathlib.Path(filename.replace("\\", "/")).name
    name = "".join(ch for ch in name if ch.isprintable() and ch not in "\r\n")
    if not name:
        return 'attachment; filename="download"'
    stem, dot, ext = name.rpartition(".") if "." in name.lstrip(".") else (name, "", "")
    ascii_stem = re.sub(r"[^A-Za-z0-9._ ()-]+", "_", stem).strip(" ._") or "download"
    ascii_ext = re.sub(r"[^A-Za-z0-9]+", "", ext)
    ascii_name = f"{ascii_stem}.{ascii_ext}" if dot and ascii_ext else ascii_stem
    if ascii_name == name:
        return f'attachment; filename="{ascii_name}"'
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name, safe='')}"


def safe_download_label(raw_label: str, *, fallback: str) -> str:
    """Sanitize a filename label to plain ASCII safe for ``Content-Disposition`` headers."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", raw_label).strip("._") or fallback
