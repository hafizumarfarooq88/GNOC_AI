"""Configuration normalisation/masking dispatcher, atomic gzip store, and DB version writer."""
from __future__ import annotations

import datetime
import grp
import gzip
import json
import os
import re
import stat
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import psycopg
from pydantic import BaseModel, ConfigDict, Field

from gai.configstore.diff import diff_configs
from gai.configstore.drift import (
    RemarkMatcherFn,
    detect_drift_for_device,
    fmc_changed_entities,
    refresh_drift_metrics,
)
from gai.db import audit
from gai.device_names import normalise_platform_name, sanitise_dir_segment, sha256_hex
from gai.drivers.asa import (
    mask_asa_secrets,
    normalise_asa_config,
    normalise_asa_failover,
    normalise_asa_output,
    normalise_asa_version,
)
from gai.drivers.base import ConfigArtifact
from gai.drivers.ftd import (
    mask_ftd_secrets,
    normalise_ftd_config,
    normalise_ftd_failover,
    normalise_ftd_output,
    normalise_ftd_version,
)
from gai.drivers.ios import (
    mask_ios_secrets,
    normalise_ios_config,
    normalise_ios_output,
    normalise_ios_version,
)
from gai.drivers.nxos import (
    mask_nxos_secrets,
    normalise_nxos_config,
    normalise_nxos_output,
    normalise_nxos_version,
)
from gai.drivers.onyx import (
    mask_onyx_secrets,
    normalise_onyx_config,
    normalise_onyx_output,
    normalise_onyx_version,
)
from gai.fmc.canonical import canonical_json_dumps, canonicalise_fmc_value, mask_fmc_secrets
from gai.logging import get_logger
from gai.masking_key import blank_masked_tags, mask_key_since

logger = get_logger("gai.configstore.store")
if TYPE_CHECKING:
    # Type only: gai.fmc.export needs the FMC client (fwexpert), which the API image does not ship.
    from gai.fmc.export import FmcPolicyExport

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_VALID_KINDS = frozenset({"running", "startup", "fmc_policy_export", "fmc_system_backup", "show"})

_MASKERS: dict[str, Callable[[str], str]] = {
    "ios": mask_ios_secrets,
    "iosxe": mask_ios_secrets,
    "nxos": mask_nxos_secrets,
    "asa": mask_asa_secrets,
    "ftd": mask_ftd_secrets,
    "onyx": mask_onyx_secrets,
}

_NORMALISERS: dict[str, dict[str, Callable[..., str]]] = {
    "ios": {
        "running": normalise_ios_config,
        "startup": normalise_ios_config,
        "version": normalise_ios_version,
        "default": normalise_ios_output,
    },
    "iosxe": {
        "running": normalise_ios_config,
        "startup": normalise_ios_config,
        "version": normalise_ios_version,
        "default": normalise_ios_output,
    },
    "nxos": {
        "running": normalise_nxos_config,
        "startup": normalise_nxos_config,
        "version": normalise_nxos_version,
        "default": normalise_nxos_output,
    },
    "asa": {
        "running": normalise_asa_config,
        "startup": normalise_asa_config,
        "version": normalise_asa_version,
        "failover": normalise_asa_failover,
        "default": normalise_asa_output,
    },
    "ftd": {
        "running": normalise_ftd_config,
        "startup": normalise_ftd_config,
        "version": normalise_ftd_version,
        "failover": normalise_ftd_failover,
        "default": normalise_ftd_output,
    },
    "onyx": {
        "running": normalise_onyx_config,
        "version": normalise_onyx_version,
        "default": normalise_onyx_output,
    },
}


class StoredVersionResult(BaseModel):
    """Outcome of storing or deduplicating a device or manager configuration artifact."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["stored", "unchanged"]
    version_id: int
    previous_version_id: int | None = None
    target_type: Literal["device", "manager"]
    target_id: int
    device_name: str
    kind: str
    normalised_sha256: str
    raw_sha256: str
    size: int
    storage_path: str
    raw_storage_path: str
    changed_lines: int = 0
    matched_fcr_ids: list[int] = Field(default_factory=list)
    drift: bool = False


def default_configs_root() -> Path:
    """Return ``$GAI_JOBS/configs`` (default ``/var/lib/gai-jobs/configs``)."""
    jobs_dir = Path(os.environ.get("GAI_JOBS", "/var/lib/gai-jobs"))
    return jobs_dir / "configs"


def mask_for_platform(platform: str, text: str, *, kind: str = "running") -> str:
    """Apply platform secret masking idempotently (reusing gai/drivers and gai/fmc/export)."""
    norm_plat = normalise_platform_name(platform)
    if norm_plat == "fmc" or kind == "fmc_policy_export":
        parsed = json.loads(text)
        return canonical_json_dumps(mask_fmc_secrets(parsed))
    mask_fn = _MASKERS.get(norm_plat)
    if mask_fn is None:
        raise ValueError(f"Unsupported platform for masking: {platform!r}")
    return mask_fn(text)


def normalise_for_platform(
    platform: str,
    kind: str,
    text: str,
    *,
    prompt: str | None = None,
) -> str:
    """Normalise config/output text using the platform's canonical normaliser."""
    norm_plat = normalise_platform_name(platform)
    if norm_plat == "fmc" or kind == "fmc_policy_export":
        parsed = json.loads(text)
        cleaned = mask_fmc_secrets(canonicalise_fmc_value(parsed))
        return canonical_json_dumps(cleaned)

    plat_map = _NORMALISERS.get(norm_plat)
    if plat_map is None:
        raise ValueError(f"Unsupported platform for normalisation: {platform!r}")
    norm_fn = plat_map.get(kind, plat_map["default"])
    return norm_fn(text, prompt=prompt)


def _jobs_gid(group_name: str | None = None) -> int | None:
    name = (group_name or os.environ.get("GAI_JOBS_GROUP") or "gai").strip()
    if not name:
        return None
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        return None


_DIR_MODE = stat.S_ISGID | stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP  # 2750 setgid group-rx


def _ensure_dir_2750(target_dir: Path, *, configs_root: Path, gid: int | None) -> None:
    root_resolved = configs_root.resolve()
    root_resolved.mkdir(parents=True, exist_ok=True)
    if gid is not None:
        try:
            os.chown(root_resolved, -1, gid)
        except PermissionError:
            pass
    try:
        os.chmod(root_resolved, _DIR_MODE)
    except PermissionError:
        pass

    target_resolved = target_dir.resolve()
    if target_resolved != root_resolved and not target_resolved.is_relative_to(root_resolved):
        raise ValueError(f"Directory {target_dir} escapes configs root {configs_root}")

    rel_parts = target_resolved.relative_to(root_resolved).parts
    cur = root_resolved
    for part in rel_parts:
        cur = cur / part
        cur.mkdir(exist_ok=True)
        if gid is not None:
            try:
                os.chown(cur, -1, gid)
            except PermissionError:
                pass
        os.chmod(cur, _DIR_MODE)


def raw_sibling_relative_path(storage_path: str) -> str:
    """Map ``<...>/<sha>.txt.gz`` to its raw sibling ``<...>/<sha>.raw.txt.gz``."""
    if storage_path.endswith(".raw.txt.gz"):
        return storage_path
    if storage_path.endswith(".txt.gz"):
        return storage_path.removesuffix(".txt.gz") + ".raw.txt.gz"
    return storage_path + ".raw.txt.gz"


def config_storage_paths(
    configs_root: Path,
    device_name: str,
    kind: str,
    collected_at: datetime.datetime,
    normalised_sha256: str,
) -> tuple[Path, Path, str]:
    """Build safe ``(normalised_gz_path, raw_gz_path, relative_storage_path)`` inside ``configs_root``."""
    if kind not in _VALID_KINDS or not _SAFE_SEGMENT_RE.fullmatch(kind):
        raise ValueError(f"Invalid config kind {kind!r}")
    digest = normalised_sha256.strip().lower()
    if not _SHA256_RE.fullmatch(digest):
        raise ValueError(f"Invalid SHA-256 digest {normalised_sha256!r}")

    dev_seg = re.sub(r"\.{2,}", "_", sanitise_dir_segment(device_name)).strip("._") or "device"
    yyyy = f"{collected_at.astimezone(datetime.UTC).year:04d}"
    rel = f"{dev_seg}/{kind}/{yyyy}/{digest}.txt.gz"
    norm_path = resolve_stored_path(configs_root, rel)
    raw_path = resolve_stored_path(configs_root, raw_sibling_relative_path(rel))
    return norm_path, raw_path, rel


def resolve_stored_path(configs_root: Path, storage_path: str) -> Path:
    """Resolve a stored relative path strictly inside ``configs_root`` (refusing traversal)."""
    cleaned = storage_path.strip()
    if not cleaned or "\x00" in cleaned or "\\" in cleaned or cleaned.startswith("/"):
        raise ValueError(f"Invalid config storage path {storage_path!r}")
    p = Path(cleaned)
    if ".." in p.parts:
        raise ValueError(f"Path traversal refused for {storage_path!r}")

    base = configs_root.resolve()
    candidate = (base / p).resolve()
    if candidate == base or not candidate.is_relative_to(base):
        raise ValueError(f"Storage path {storage_path!r} escapes configs root")
    return candidate


def write_gzip_atomic(
    path: Path,
    text: str,
    *,
    configs_root: Path | None = None,
    group_name: str | None = None,
) -> None:
    """Compress ``text`` as deterministic gzip and write atomically with 0640 file / 2750 dir perms."""
    gid = _jobs_gid(group_name)
    root = configs_root or path.parent
    if configs_root is not None:
        _ensure_dir_2750(path.parent, configs_root=root, gid=gid)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, _DIR_MODE)
        except PermissionError:
            pass

    compressed = gzip.compress(text.encode("utf-8"), mtime=0)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            handle.write(compressed)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o640)
        if gid is not None:
            try:
                os.chown(tmp_path, -1, gid)
            except PermissionError:
                pass
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def read_gzip_text(path: Path) -> str:
    """Read UTF-8 text from a gzip-compressed config file."""
    return gzip.decompress(path.read_bytes()).decode("utf-8")


def store_config_artifact(
    conn: psycopg.Connection[Any],
    *,
    device_name: str,
    platform: str,
    artifact: ConfigArtifact,
    configs_root: Path | None = None,
    metrics_file: Path | None = None,
    artifacts_root: Path | None = None,
    prompt: str | None = None,
    job_device_id: int | None = None,
    actor: str = "configstore",
    remark_matcher: RemarkMatcherFn | None = None,
) -> StoredVersionResult:
    """Mask (safety net), normalise, deduplicate, store gzipped files, detect drift, and record in DB."""
    if artifact.kind not in ("running", "startup", "fmc_policy_export", "fmc_system_backup"):
        raise ValueError(f"Kind {artifact.kind!r} is not a versioned config kind")

    norm_plat = normalise_platform_name(platform)
    masked_raw = mask_for_platform(norm_plat, artifact.content, kind=artifact.kind)
    normalised_text = normalise_for_platform(norm_plat, artifact.kind, masked_raw, prompt=prompt)

    raw_sha = sha256_hex(masked_raw)
    norm_sha = sha256_hex(normalised_text)
    size_bytes = len(normalised_text.encode("utf-8"))
    root = configs_root or default_configs_root()

    tgt = conn.execute(
        "SELECT target_type, target_id, name, platform, site, enabled "
        "FROM gai.worker_resolve_target(%s)",
        (device_name,),
    ).fetchone()
    if tgt is None:
        raise ValueError(f"Target {device_name!r} not found in gai.devices or gai.managers")

    target_type: Literal["device", "manager"] = "manager" if str(tgt[0]) == "manager" else "device"
    target_id = int(tgt[1])
    canonical_name = str(tgt[2])

    if target_type == "device":
        latest = conn.execute(
            """
            SELECT id, normalised_sha256, storage_path, collected_at
              FROM gai.config_versions
             WHERE device_id = %s AND kind = %s
             ORDER BY collected_at DESC, id DESC
             LIMIT 1
            """,
            (target_id, artifact.kind),
        ).fetchone()
    else:
        latest = conn.execute(
            """
            SELECT id, normalised_sha256, storage_path, collected_at
              FROM gai.config_versions
             WHERE manager_id = %s AND kind = %s
             ORDER BY collected_at DESC, id DESC
             LIMIT 1
            """,
            (target_id, artifact.kind),
        ).fetchone()

    if latest is not None and str(latest[1]) == norm_sha:
        latest_id = int(latest[0])
        latest_rel = str(latest[2])
        if job_device_id is not None:
            with conn.transaction():
                conn.execute(
                    "UPDATE gai.backup_job_devices "
                    "SET status = 'unchanged', finished_at = %s WHERE id = %s",
                    (artifact.collected_at, job_device_id),
                )
        return StoredVersionResult(
            status="unchanged",
            version_id=latest_id,
            previous_version_id=None,
            target_type=target_type,
            target_id=target_id,
            device_name=canonical_name,
            kind=artifact.kind,
            normalised_sha256=norm_sha,
            raw_sha256=raw_sha,
            size=size_bytes,
            storage_path=latest_rel,
            raw_storage_path=raw_sibling_relative_path(latest_rel),
            changed_lines=0,
            matched_fcr_ids=[],
            drift=False,
        )

    changed_lines_count = 0
    matched_fcr_ids: list[int] = []
    drift_flag = False
    if latest is not None:
        prev_rel = str(latest[2])
        prev_collected_at: datetime.datetime = latest[3]
        prev_path = resolve_stored_path(root, prev_rel)
        if not prev_path.is_file():
            # QA-C-16: a missing previous file is not an empty config. Comparing with "" stored
            # drift on every line; skip the comparison and say why.
            logger.warning(
                "Previous %s version of %s is missing on disk (%s); the change since then cannot "
                "be computed, so no drift is recorded for this version",
                artifact.kind, canonical_name, prev_rel,
            )
            changed_line_texts: list[str] = []
        else:
            prev_text = read_gzip_text(prev_path)
            # AUDIT-T12B-2: clean the stored previous version with today's normaliser, so a rule
            # added in an upgrade (e.g. the IOS startup size header) is not reported as drift.
            try:
                prev_text = normalise_for_platform(norm_plat, artifact.kind, prev_text)
            except (ValueError, KeyError):
                pass
            new_text = normalised_text
            since = mask_key_since()
            if since is not None and prev_collected_at < since:
                # QA-C-9: the previous version was masked before GAI_MASK_KEY existed, so every masked
                # tag differs. Compare without the tag values this once; a changed secret is
                # detected again from the next backup on.
                prev_text, new_text = blank_masked_tags(prev_text), blank_masked_tags(new_text)
            diff_res = diff_configs(
                prev_text,
                new_text,
                platform=norm_plat,
                kind=artifact.kind,
            )
            changed_lines_count = diff_res.changed_lines
            changed_line_texts = [*diff_res.added_lines, *diff_res.removed_lines]
            if changed_line_texts and (norm_plat == "fmc" or artifact.kind == "fmc_policy_export"):
                # AUDIT-T12B-1: match FMC changes per rule/object, not per JSON line.
                try:
                    changed_line_texts = fmc_changed_entities(prev_text, new_text) or changed_line_texts
                except (ValueError, TypeError):
                    pass
        if changed_line_texts:
            drift_res = detect_drift_for_device(
                conn,
                device_id=target_id,
                previous_collected_at=prev_collected_at,
                current_collected_at=artifact.collected_at,
                changed_lines=changed_line_texts,
                target_type=target_type,
                artifacts_root=artifacts_root,
                remark_matcher=remark_matcher,
            )
            matched_fcr_ids = drift_res.matched_fcr_ids
            drift_flag = drift_res.drift

    norm_path, raw_path, rel_path = config_storage_paths(
        root,
        canonical_name,
        artifact.kind,
        artifact.collected_at,
        norm_sha,
    )
    write_gzip_atomic(norm_path, normalised_text, configs_root=root)
    write_gzip_atomic(raw_path, masked_raw, configs_root=root)

    with conn.transaction():
        rec = conn.execute(
            """
            SELECT version_id, inserted, previous_version_id, target_type, target_id
              FROM gai.worker_record_config_version(
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
              )
            """,
            (
                canonical_name,
                artifact.kind,
                norm_sha,
                raw_sha,
                size_bytes,
                rel_path,
                artifact.os_version,
                artifact.collected_at,
                changed_lines_count,
                matched_fcr_ids,
                drift_flag,
                target_type,
                job_device_id,
            ),
        ).fetchone()
        if rec is None:
            raise RuntimeError("gai.worker_record_config_version returned no row")

        version_id = int(rec[0])
        inserted = bool(rec[1])
        prev_vid = int(rec[2]) if rec[2] is not None else None

        if inserted and drift_flag:
            audit(
                conn,
                actor,
                "config.drift_detected",
                object_type="config_version",
                object_id=version_id,
                detail={
                    "device": canonical_name,
                    "kind": artifact.kind,
                    "changed_lines": changed_lines_count,
                    "matched_fcr_ids": matched_fcr_ids,
                },
                actor_type="system",
            )

    if inserted and drift_flag:
        refresh_drift_metrics(conn, metrics_file=metrics_file, device_hint=canonical_name)

    return StoredVersionResult(
        status="stored" if inserted else "unchanged",
        version_id=version_id,
        previous_version_id=prev_vid,
        target_type=target_type,
        target_id=target_id,
        device_name=canonical_name,
        kind=artifact.kind,
        normalised_sha256=norm_sha,
        raw_sha256=raw_sha,
        size=size_bytes,
        storage_path=rel_path,
        raw_storage_path=raw_sibling_relative_path(rel_path),
        changed_lines=changed_lines_count if inserted else 0,
        matched_fcr_ids=matched_fcr_ids if inserted else [],
        drift=drift_flag if inserted else False,
    )


def store_fmc_policy_export(
    conn: psycopg.Connection[Any],
    *,
    manager_name: str,
    export_json: str | FmcPolicyExport,
    collected_at: datetime.datetime | None = None,
    os_version: str | None = None,
    configs_root: Path | None = None,
    metrics_file: Path | None = None,
    artifacts_root: Path | None = None,
    job_device_id: int | None = None,
    actor: str = "configstore",
) -> StoredVersionResult:
    """Store a canonical masked FMC policy export under kind ``fmc_policy_export``."""
    if not isinstance(export_json, str):
        if export_json.errors:
            raise ValueError(
                f"Refusing to store incomplete FMC policy export for {manager_name!r} "
                f"({len(export_json.errors)} error(s))"
            )
        content = canonical_json_dumps(export_json.model_dump(mode="json"))
        resolved_ver = os_version or str(export_json.server_version.get("serverVersion") or "") or None
    else:
        parsed = json.loads(export_json)
        if isinstance(parsed, dict) and parsed.get("errors"):
            raise ValueError(
                f"Refusing to store incomplete FMC policy export for {manager_name!r} "
                f"({len(parsed['errors'])} error(s))"
            )
        content = export_json
        resolved_ver = os_version

    artifact = ConfigArtifact(
        kind="fmc_policy_export",
        content=content,
        os_version=resolved_ver,
        collected_at=collected_at or datetime.datetime.now(datetime.UTC),
        command="fmc-policy-export",
    )
    return store_config_artifact(
        conn,
        device_name=manager_name,
        platform="fmc",
        artifact=artifact,
        configs_root=configs_root,
        metrics_file=metrics_file,
        artifacts_root=artifacts_root,
        job_device_id=job_device_id,
        actor=actor,
    )
