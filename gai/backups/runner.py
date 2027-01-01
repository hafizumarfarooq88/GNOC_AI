"""Fan-out backup and show-command runner, Postgres/memory job stores, and target resolution."""
from __future__ import annotations

import concurrent.futures
import datetime
import os
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, Protocol

import psycopg

from gai.backups.models import (
    BackupDeviceOutcome,
    BackupJobResult,
    BackupTarget,
    CommandSetSpec,
)
from gai.config import get_settings
from gai.configstore import (
    StoredVersionResult,
    config_storage_paths,
    default_configs_root,
    mask_for_platform,
    normalise_for_platform,
    store_config_artifact,
    store_fmc_policy_export,
    write_gzip_atomic,
)
from gai.device_selector import parse_selector
from gai.drivers.base import (
    ChannelTransport,
    ConfigArtifact,
    DeviceTarget,
    Driver,
    DriverBusyError,
    DriverError,
    UnsupportedPlatformError,
)
from gai.drivers.common import (
    check_os_match,
    normalise_platform_name,
    open_lock_context,
    sanitise_dir_segment,
    sha256_hex,
)
from gai.drivers.readonly import ReadOnlyViolation
from gai.drivers.readonly import check as readonly_check
from gai.drivers.registry import create_driver, is_supported_platform, unsupported_reason
from gai.fmc.client import FmcClient, FmcError
from gai.fmc.export import FmcPolicyExport, FmcTarget, ReplayFmcClient, export_fmc_policy
from gai.inventory import Inventory, load_optional
from gai.locks import DeviceBusyError
from gai.logging import get_logger, redact_text
from gai.secrets import SecretError
from gai.secrets import get as get_credential

logger = get_logger("gai.backups.runner")

_ALLOWED_SELECTOR_KEYS = frozenset({"site", "platform", "role"})


def default_backup_parallel() -> int:
    """Return global fan-out concurrency limit from ``GAI_BACKUP_PARALLEL`` (default 20)."""
    raw = os.environ.get("GAI_BACKUP_PARALLEL", "20").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        return 20


def default_backup_per_site() -> int:
    """Return per-site fan-out concurrency limit from ``GAI_BACKUP_PER_SITE`` (default 4)."""
    raw = os.environ.get("GAI_BACKUP_PER_SITE", "4").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        return 4


def parse_select_expr(raw_selectors: Sequence[str] | None) -> dict[str, str]:
    """Parse ``site=..,platform=..,role=..`` expressions into a normalised selector dict."""
    selector: dict[str, str] = {}
    if not raw_selectors:
        return selector
    for expr in raw_selectors:
        for part in expr.split(","):
            part = part.strip()
            if not part:
                continue
            if "=" not in part:
                raise ValueError(f"Invalid --select clause {part!r}: expected key=value")
            key, val = part.split("=", 1)
            k = key.strip().lower()
            v = val.strip()
            if k not in _ALLOWED_SELECTOR_KEYS:
                allowed = ", ".join(sorted(_ALLOWED_SELECTOR_KEYS))
                raise ValueError(f"Unsupported --select key {k!r}; expected one of: {allowed}")
            if not v:
                raise ValueError(f"Empty value for --select {k}=")
            if k == "platform":
                v = normalise_platform_name(v)
            elif k == "role":
                v = v.lower()
            selector[k] = v
    return selector


class BackupJobStoreProtocol(Protocol):
    """Persistence contract for backup/show jobs, device statuses, and stored config/show outputs."""

    def list_targets(
        self,
        *,
        selector: Mapping[str, Any] | None = None,
        device_names: Sequence[str] | None = None,
        device_ids: Sequence[int] | None = None,
        all_targets: bool = False,
        replay_root: Path | None = None,
        inventory_path: str | None = None,
    ) -> list[BackupTarget]: ...

    def resolve_command_set(self, name_or_id: str | int, platform: str) -> CommandSetSpec | None: ...

    def create_job(
        self,
        *,
        kind: Literal["config", "show"],
        trigger: Literal["timer", "portal", "cli"],
        actor: str,
        requested_device_count: int,
        schedule_id: int | None = None,
        command_set_id: int | None = None,
        run_id: str | None = None,
        targets: Sequence[BackupTarget] = (),
    ) -> tuple[int, dict[str, int]]: ...

    def mark_device_running(self, job_device_id: int) -> None: ...

    def finish_device(
        self,
        job_device_id: int,
        *,
        status: Literal["stored", "unchanged", "failed", "skipped_busy", "unsupported"],
        error_class: str | None = None,
        error_message: str | None = None,
        version_id: int | None = None,
        finished_at: datetime.datetime | None = None,
    ) -> None: ...

    def finish_job(
        self,
        job_id: int,
        *,
        status: Literal["succeeded", "partial", "failed", "cancelled"],
        finished_at: datetime.datetime | None = None,
    ) -> None: ...

    def store_config_artifact(
        self,
        target: BackupTarget,
        artifact: ConfigArtifact,
        *,
        configs_root: Path,
        prompt: str | None,
        actor: str,
    ) -> StoredVersionResult: ...

    def store_fmc_export(
        self,
        target: BackupTarget,
        export_obj: FmcPolicyExport,
        *,
        configs_root: Path,
        actor: str,
    ) -> StoredVersionResult: ...

    def store_show_output(
        self,
        *,
        job_id: int,
        target: BackupTarget,
        command_set: CommandSetSpec,
        command: str,
        content: str,
        prompt: str | None,
        collected_at: datetime.datetime,
        configs_root: Path,
    ) -> tuple[int, bool]: ...


def _replay_dir_for_target(
    name: str, replay_root: Path | None, toml_replay: str | None = None
) -> Path | None:
    if replay_root is not None:
        sub = replay_root / sanitise_dir_segment(name)
        return sub if sub.is_dir() else replay_root
    if toml_replay:
        return Path(toml_replay)
    return None


def _overlay_toml_targets(
    inv: Inventory | None,
    targets: list[BackupTarget],
    *,
    replay_root: Path | None,
) -> list[BackupTarget]:
    toml_by_name = {}
    if inv is not None:
        for td in inv.devices:
            key = (td.name or td.host).strip().lower()
            toml_by_name[key] = td
            toml_by_name[td.host.strip().lower()] = td

    out: list[BackupTarget] = []
    for t in targets:
        matched_td = toml_by_name.get(t.name.lower()) or (
            toml_by_name.get(t.mgmt_host.lower()) if t.mgmt_host else None
        )
        rdir = _replay_dir_for_target(t.name, replay_root, matched_td.replay if matched_td else None)
        if matched_td is not None:
            out.append(
                t.model_copy(
                    update={
                        "mgmt_host": matched_td.host or t.mgmt_host,
                        "port": matched_td.port or t.port,
                        "cred_ref": matched_td.cred_ref or t.cred_ref,
                        "enable_ref": matched_td.enable_ref or t.enable_ref,
                        "replay_dir": rdir,
                    }
                )
            )
        else:
            out.append(t.model_copy(update={"replay_dir": rdir}))
    return out


class PostgresBackupJobStore:
    """PostgreSQL-backed backup job store using least-privilege ``gai_worker`` grants."""

    def __init__(self, database_url: str, *, metrics_file: Path | None = None) -> None:
        self._dsn = database_url.replace("postgresql+psycopg://", "postgresql://")
        self._metrics_file = metrics_file

    def _connect(self) -> psycopg.Connection[Any]:
        return psycopg.connect(self._dsn, autocommit=True)

    def list_targets(
        self,
        *,
        selector: Mapping[str, Any] | None = None,
        device_names: Sequence[str] | None = None,
        device_ids: Sequence[int] | None = None,
        all_targets: bool = False,
        replay_root: Path | None = None,
        inventory_path: str | None = None,
    ) -> list[BackupTarget]:
        sel = parse_selector(selector)
        names = [n.strip() for n in (device_names or ()) if n.strip()] or None
        id_set = set(device_ids or ())

        with self._connect() as conn:
            rows = conn.execute(
                "SELECT target_type, target_id, name, platform, role, site, mgmt_host, "
                "       port, cred_ref, enable_ref, enabled, backup_enabled, "
                "       not_configured_reason, manager_id "
                "  FROM gai.worker_list_backup_target_details(%s, %s, %s, %s)",
                (None, None, None, names),
            ).fetchall()

        with self._connect() as conn:
            # QA-D-1 phase 2: devices whose transport is not ssh (telnet lab IOS).
            transports = dict(
                conn.execute("SELECT name, transport FROM gai.worker_device_transports()").fetchall()
            )

        targets: list[BackupTarget] = []
        for r in rows:
            t_type: Literal["device", "manager"] = "manager" if str(r[0]) == "manager" else "device"
            t_id = int(r[1])
            enabled = bool(r[10])
            row_site = str(r[5]) if r[5] is not None else None
            if not sel.is_empty and not sel.matches(
                name=str(r[2]),
                platform=str(r[3]),
                role=str(r[4]) if r[4] is not None else None,
                site=row_site,
                backup_enabled=bool(r[11]),
            ):
                continue
            if id_set and (t_type != "device" or t_id not in id_set):
                continue
            if not enabled and not names and not id_set:
                continue
            targets.append(
                BackupTarget(
                    target_type=t_type,
                    target_id=t_id,
                    name=str(r[2]),
                    platform=str(r[3]),
                    role=str(r[4]) if r[4] is not None else None,
                    site=str(r[5]) if r[5] is not None else None,
                    mgmt_host=str(r[6]) if r[6] is not None else None,
                    port=int(r[7]) if r[7] is not None else 22,
                    transport="telnet" if transports.get(str(r[2])) == "telnet" else "ssh",
                    cred_ref=str(r[8]) if r[8] is not None else None,
                    enable_ref=str(r[9]) if r[9] is not None else None,
                    enabled=enabled,
                    backup_enabled=bool(r[11]),
                    not_configured_reason=str(r[12]) if r[12] is not None else None,
                    manager_id=int(r[13]) if r[13] is not None else None,
                )
            )

        inv = load_optional(inventory_path)
        return _overlay_toml_targets(inv, targets, replay_root=replay_root)

    def resolve_command_set(self, name_or_id: str | int, platform: str) -> CommandSetSpec | None:
        norm_plat = normalise_platform_name(platform)
        with self._connect() as conn:
            set_name: str | None = None
            if isinstance(name_or_id, int) or (isinstance(name_or_id, str) and name_or_id.isdigit()):
                row = conn.execute(
                    "SELECT id, name, platform, version, commands, active "
                    "  FROM gai.show_command_sets WHERE id = %s",
                    (int(name_or_id),),
                ).fetchone()
                if row is None:
                    return None
                if str(row[2]) == norm_plat and bool(row[5]):
                    return CommandSetSpec(
                        id=int(row[0]),
                        name=str(row[1]),
                        platform=str(row[2]),
                        version=int(row[3]),
                        commands=list(row[4] or []),
                    )
                set_name = str(row[1])
            else:
                set_name = str(name_or_id).strip()

            row = conn.execute(
                """
                SELECT id, name, platform, version, commands
                  FROM gai.show_command_sets
                 WHERE name = %s AND platform = %s AND active = true
                 ORDER BY version DESC
                 LIMIT 1
                """,
                (set_name, norm_plat),
            ).fetchone()
            if row is None:
                return None
            return CommandSetSpec(
                id=int(row[0]),
                name=str(row[1]),
                platform=str(row[2]),
                version=int(row[3]),
                commands=list(row[4] or []),
            )

    def create_job(
        self,
        *,
        kind: Literal["config", "show"],
        trigger: Literal["timer", "portal", "cli"],
        actor: str,
        requested_device_count: int,
        schedule_id: int | None = None,
        command_set_id: int | None = None,
        run_id: str | None = None,
        targets: Sequence[BackupTarget] = (),
    ) -> tuple[int, dict[str, int]]:
        with self._connect() as conn, conn.transaction():
            row = conn.execute(
                """
                INSERT INTO gai.backup_jobs (
                  kind, trigger, actor, schedule_id, command_set_id,
                  requested_device_count, status, run_id
                )
                VALUES (%s, %s, %s, %s, %s, %s, 'running', %s)
                RETURNING id
                """,
                (
                    kind,
                    trigger,
                    actor[:256] or "system",
                    schedule_id,
                    command_set_id,
                    requested_device_count,
                    run_id,
                ),
            ).fetchone()
            if row is None:
                raise RuntimeError("Failed to create backup_jobs row")
            job_id = int(row[0])
            dev_map: dict[str, int] = {}
            for t in targets:
                dev_id = t.target_id if t.target_type == "device" else None
                mgr_id = t.target_id if t.target_type == "manager" else None
                drow = conn.execute(
                    """
                    INSERT INTO gai.backup_job_devices (job_id, device_id, manager_id, status)
                    VALUES (%s, %s, %s, 'queued')
                    RETURNING id
                    """,
                    (job_id, dev_id, mgr_id),
                ).fetchone()
                if drow is None:
                    raise RuntimeError(f"Failed to create backup_job_devices row for {t.name}")
                dev_map[t.name] = int(drow[0])
        return job_id, dev_map

    def mark_device_running(self, job_device_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE gai.backup_job_devices
                   SET status = 'running',
                       started_at = COALESCE(started_at, now())
                 WHERE id = %s
                   AND status = 'queued'
                """,
                (job_device_id,),
            )

    def finish_device(
        self,
        job_device_id: int,
        *,
        status: Literal["stored", "unchanged", "failed", "skipped_busy", "unsupported"],
        error_class: str | None = None,
        error_message: str | None = None,
        version_id: int | None = None,
        finished_at: datetime.datetime | None = None,
    ) -> None:
        ts = finished_at or datetime.datetime.now(datetime.UTC)
        safe_msg = redact_text(error_message)[:1000] if error_message else None
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE gai.backup_job_devices
                   SET status = %s,
                       error_class = %s,
                       error_message = %s,
                       version_id = COALESCE(%s, version_id),
                       started_at = COALESCE(started_at, %s),
                       finished_at = %s
                 WHERE id = %s
                   AND status IN ('queued', 'running')
                """,
                (status, error_class, safe_msg, version_id, ts, ts, job_device_id),
            )

    def finish_job(
        self,
        job_id: int,
        *,
        status: Literal["succeeded", "partial", "failed", "cancelled"],
        finished_at: datetime.datetime | None = None,
    ) -> None:
        ts = finished_at or datetime.datetime.now(datetime.UTC)
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE gai.backup_jobs
                   SET status = %s,
                       finished_at = %s
                 WHERE id = %s
                   AND status = 'running'
                """,
                (status, ts, job_id),
            )

    def store_config_artifact(
        self,
        target: BackupTarget,
        artifact: ConfigArtifact,
        *,
        configs_root: Path,
        prompt: str | None,
        actor: str,
    ) -> StoredVersionResult:
        with self._connect() as conn:
            return store_config_artifact(
                conn,
                device_name=target.name,
                platform=target.platform,
                artifact=artifact,
                configs_root=configs_root,
                metrics_file=self._metrics_file,
                prompt=prompt,
                job_device_id=None,
                actor=actor,
            )

    def store_fmc_export(
        self,
        target: BackupTarget,
        export_obj: FmcPolicyExport,
        *,
        configs_root: Path,
        actor: str,
    ) -> StoredVersionResult:
        with self._connect() as conn:
            return store_fmc_policy_export(
                conn,
                manager_name=target.name,
                export_json=export_obj,
                configs_root=configs_root,
                metrics_file=self._metrics_file,
                job_device_id=None,
                actor=actor,
            )

    def store_show_output(
        self,
        *,
        job_id: int,
        target: BackupTarget,
        command_set: CommandSetSpec,
        command: str,
        content: str,
        prompt: str | None,
        collected_at: datetime.datetime,
        configs_root: Path,
    ) -> tuple[int, bool]:
        if target.target_type != "device":
            raise ValueError("show_outputs requires a device target")
        masked = mask_for_platform(target.platform, content, kind="show")
        norm = normalise_for_platform(target.platform, "default", masked, prompt=prompt)
        digest = sha256_hex(norm)
        norm_path, raw_path, rel_path = config_storage_paths(
            configs_root, target.name, "show", collected_at, digest
        )
        write_gzip_atomic(norm_path, norm, configs_root=configs_root)
        write_gzip_atomic(raw_path, masked, configs_root=configs_root)

        with self._connect() as conn, conn.transaction():
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtext('gai.show_outputs:' || %s::text || ':' || %s))",
                (target.target_id, command),
            )
            prev = conn.execute(
                """
                SELECT id, sha256
                  FROM gai.show_outputs
                 WHERE device_id = %s
                   AND command_set_id = %s
                   AND command = %s
                 ORDER BY collected_at DESC, id DESC
                 LIMIT 1
                """,
                (target.target_id, command_set.id, command),
            ).fetchone()
            prev_id = int(prev[0]) if prev is not None else None
            changed = prev is None or str(prev[1]) != digest
            row = conn.execute(
                """
                INSERT INTO gai.show_outputs (
                  job_id, device_id, command_set_id, command_set_version,
                  command, collected_at, sha256, storage_path, previous_id, changed
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    job_id,
                    target.target_id,
                    command_set.id,
                    command_set.version,
                    command,
                    collected_at,
                    digest,
                    rel_path,
                    prev_id,
                    changed,
                ),
            ).fetchone()
            if row is None:
                raise RuntimeError("Failed to insert show_outputs row")
            return int(row[0]), changed


class MemoryBackupJobStore:
    """Thread-safe in-memory job/version/show store for offline tests and no-DB replay runs."""

    def __init__(
        self,
        *,
        targets: Sequence[BackupTarget] = (),
        command_sets: Mapping[tuple[str, str], CommandSetSpec] | None = None,
        configs_root: Path | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._targets = list(targets)
        self._command_sets = dict(command_sets or {})
        self._configs_root = configs_root or default_configs_root()
        self.jobs: dict[int, dict[str, Any]] = {}
        self.job_devices: dict[int, dict[int, dict[str, Any]]] = {}
        self._latest_versions: dict[tuple[str, int, str], tuple[int, str]] = {}
        self._latest_show: dict[tuple[int, int, str], tuple[int, str]] = {}
        self.show_outputs: list[dict[str, Any]] = []
        self._next_job_id = 1
        self._next_jd_id = 1
        self._next_ver_id = 1
        self._next_show_id = 1

    def list_targets(
        self,
        *,
        selector: Mapping[str, Any] | None = None,
        device_names: Sequence[str] | None = None,
        device_ids: Sequence[int] | None = None,
        all_targets: bool = False,
        replay_root: Path | None = None,
        inventory_path: str | None = None,
    ) -> list[BackupTarget]:
        sel = parse_selector(selector)
        names = {n.strip().lower() for n in (device_names or ()) if n.strip()}
        id_set = set(device_ids or ())
        out: list[BackupTarget] = []
        for t in self._targets:
            if names and t.name.lower() not in names:
                continue
            if id_set and (t.target_type != "device" or t.target_id not in id_set):
                continue
            if not names and not id_set and not t.enabled:
                continue
            if not sel.is_empty and not sel.matches(
                name=t.name, platform=t.platform, role=t.role, site=t.site, backup_enabled=t.backup_enabled
            ):
                continue
            rdir = _replay_dir_for_target(
                t.name, replay_root, str(t.replay_dir) if t.replay_dir else None
            )
            out.append(t.model_copy(update={"replay_dir": rdir}))
        return out

    def resolve_command_set(self, name_or_id: str | int, platform: str) -> CommandSetSpec | None:
        norm_plat = normalise_platform_name(platform)
        if isinstance(name_or_id, int) or (isinstance(name_or_id, str) and name_or_id.isdigit()):
            target_id = int(name_or_id)
            for cs in self._command_sets.values():
                if cs.id == target_id and cs.platform == norm_plat:
                    return cs
            for cs in self._command_sets.values():
                if cs.id == target_id:
                    return self._command_sets.get((cs.name, norm_plat))
            return None
        return self._command_sets.get((str(name_or_id).strip(), norm_plat))

    def create_job(
        self,
        *,
        kind: Literal["config", "show"],
        trigger: Literal["timer", "portal", "cli"],
        actor: str,
        requested_device_count: int,
        schedule_id: int | None = None,
        command_set_id: int | None = None,
        run_id: str | None = None,
        targets: Sequence[BackupTarget] = (),
    ) -> tuple[int, dict[str, int]]:
        with self._lock:
            jid = self._next_job_id
            self._next_job_id += 1
            self.jobs[jid] = {
                "id": jid,
                "kind": kind,
                "trigger": trigger,
                "actor": actor,
                "schedule_id": schedule_id,
                "command_set_id": command_set_id,
                "requested_device_count": requested_device_count,
                "status": "running",
                "run_id": run_id,
                "started_at": datetime.datetime.now(datetime.UTC),
                "finished_at": None,
            }
            self.job_devices[jid] = {}
            dev_map: dict[str, int] = {}
            for t in targets:
                jdid = self._next_jd_id
                self._next_jd_id += 1
                self.job_devices[jid][jdid] = {
                    "id": jdid,
                    "job_id": jid,
                    "device_name": t.name,
                    "device_id": t.target_id if t.target_type == "device" else None,
                    "manager_id": t.target_id if t.target_type == "manager" else None,
                    "status": "queued",
                    "error_class": None,
                    "error_message": None,
                    "version_id": None,
                    "started_at": None,
                    "finished_at": None,
                }
                dev_map[t.name] = jdid
            return jid, dev_map

    def mark_device_running(self, job_device_id: int) -> None:
        with self._lock:
            for jd_map in self.job_devices.values():
                if job_device_id in jd_map and jd_map[job_device_id]["status"] == "queued":
                    jd_map[job_device_id]["status"] = "running"
                    jd_map[job_device_id]["started_at"] = datetime.datetime.now(datetime.UTC)
                    return

    def finish_device(
        self,
        job_device_id: int,
        *,
        status: Literal["stored", "unchanged", "failed", "skipped_busy", "unsupported"],
        error_class: str | None = None,
        error_message: str | None = None,
        version_id: int | None = None,
        finished_at: datetime.datetime | None = None,
    ) -> None:
        ts = finished_at or datetime.datetime.now(datetime.UTC)
        with self._lock:
            for jd_map in self.job_devices.values():
                if job_device_id in jd_map and jd_map[job_device_id]["status"] in ("queued", "running"):
                    row = jd_map[job_device_id]
                    row["status"] = status
                    row["error_class"] = error_class
                    row["error_message"] = redact_text(error_message) if error_message else None
                    if version_id is not None:
                        row["version_id"] = version_id
                    if row["started_at"] is None:
                        row["started_at"] = ts
                    row["finished_at"] = ts
                    return

    def finish_job(
        self,
        job_id: int,
        *,
        status: Literal["succeeded", "partial", "failed", "cancelled"],
        finished_at: datetime.datetime | None = None,
    ) -> None:
        ts = finished_at or datetime.datetime.now(datetime.UTC)
        with self._lock:
            if job_id in self.jobs and self.jobs[job_id]["status"] == "running":
                self.jobs[job_id]["status"] = status
                self.jobs[job_id]["finished_at"] = ts

    def store_config_artifact(
        self,
        target: BackupTarget,
        artifact: ConfigArtifact,
        *,
        configs_root: Path,
        prompt: str | None,
        actor: str,
    ) -> StoredVersionResult:
        norm_plat = normalise_platform_name(target.platform)
        masked_raw = mask_for_platform(norm_plat, artifact.content, kind=artifact.kind)
        normalised_text = normalise_for_platform(norm_plat, artifact.kind, masked_raw, prompt=prompt)
        raw_sha = sha256_hex(masked_raw)
        norm_sha = sha256_hex(normalised_text)
        size_bytes = len(normalised_text.encode("utf-8"))
        key = (target.target_type, target.target_id, artifact.kind)

        with self._lock:
            prev = self._latest_versions.get(key)
            if prev is not None and prev[1] == norm_sha:
                _, _, rel_path = config_storage_paths(
                    configs_root, target.name, artifact.kind, artifact.collected_at, norm_sha
                )
                return StoredVersionResult(
                    status="unchanged",
                    version_id=prev[0],
                    previous_version_id=None,
                    target_type=target.target_type,
                    target_id=target.target_id,
                    device_name=target.name,
                    kind=artifact.kind,
                    normalised_sha256=norm_sha,
                    raw_sha256=raw_sha,
                    size=size_bytes,
                    storage_path=rel_path,
                    raw_storage_path=rel_path,
                )

        norm_path, raw_path, rel_path = config_storage_paths(
            configs_root, target.name, artifact.kind, artifact.collected_at, norm_sha
        )
        write_gzip_atomic(norm_path, normalised_text, configs_root=configs_root)
        write_gzip_atomic(raw_path, masked_raw, configs_root=configs_root)

        with self._lock:
            prev = self._latest_versions.get(key)
            if prev is not None and prev[1] == norm_sha:
                return StoredVersionResult(
                    status="unchanged",
                    version_id=prev[0],
                    previous_version_id=None,
                    target_type=target.target_type,
                    target_id=target.target_id,
                    device_name=target.name,
                    kind=artifact.kind,
                    normalised_sha256=norm_sha,
                    raw_sha256=raw_sha,
                    size=size_bytes,
                    storage_path=rel_path,
                    raw_storage_path=rel_path,
                )
            vid = self._next_ver_id
            self._next_ver_id += 1
            prev_vid = prev[0] if prev is not None else None
            self._latest_versions[key] = (vid, norm_sha)

        return StoredVersionResult(
            status="stored",
            version_id=vid,
            previous_version_id=prev_vid,
            target_type=target.target_type,
            target_id=target.target_id,
            device_name=target.name,
            kind=artifact.kind,
            normalised_sha256=norm_sha,
            raw_sha256=raw_sha,
            size=size_bytes,
            storage_path=rel_path,
            raw_storage_path=rel_path,
        )

    def store_fmc_export(
        self,
        target: BackupTarget,
        export_obj: FmcPolicyExport,
        *,
        configs_root: Path,
        actor: str,
    ) -> StoredVersionResult:
        from gai.fmc.export import canonical_json_dumps

        content = canonical_json_dumps(export_obj.model_dump(mode="json"))
        artifact = ConfigArtifact(
            kind="fmc_policy_export",
            content=content,
            os_version=str(export_obj.server_version.get("serverVersion") or "") or None,
            collected_at=datetime.datetime.now(datetime.UTC),
            command="fmc-policy-export",
        )
        return self.store_config_artifact(
            target, artifact, configs_root=configs_root, prompt=None, actor=actor
        )

    def store_show_output(
        self,
        *,
        job_id: int,
        target: BackupTarget,
        command_set: CommandSetSpec,
        command: str,
        content: str,
        prompt: str | None,
        collected_at: datetime.datetime,
        configs_root: Path,
    ) -> tuple[int, bool]:
        masked = mask_for_platform(target.platform, content, kind="show")
        norm = normalise_for_platform(target.platform, "default", masked, prompt=prompt)
        digest = sha256_hex(norm)
        norm_path, raw_path, rel_path = config_storage_paths(
            configs_root, target.name, "show", collected_at, digest
        )
        write_gzip_atomic(norm_path, norm, configs_root=configs_root)
        write_gzip_atomic(raw_path, masked, configs_root=configs_root)
        with self._lock:
            key = (target.target_id, command_set.id, command)
            prev = self._latest_show.get(key)
            changed = prev is None or prev[1] != digest
            sid = self._next_show_id
            self._next_show_id += 1
            self._latest_show[key] = (sid, digest)
            self.show_outputs.append(
                {
                    "id": sid,
                    "job_id": job_id,
                    "device_id": target.target_id,
                    "command_set_id": command_set.id,
                    "command": command,
                    "sha256": digest,
                    "storage_path": rel_path,
                    "changed": changed,
                }
            )
            return sid, changed


def _targets_from_toml(
    *,
    selector: Mapping[str, Any] | None,
    device_names: Sequence[str] | None,
    all_targets: bool,
    replay_root: Path | None,
    inventory_path: str | None,
) -> list[BackupTarget]:
    inv = load_optional(inventory_path)
    if inv is None:
        return []
    sel = parse_selector(selector)
    names = {n.strip().lower() for n in (device_names or ()) if n.strip()}
    out: list[BackupTarget] = []
    for idx, td in enumerate(inv.devices, 1):
        name = td.name or td.host
        plat = normalise_platform_name(td.platform)
        role = (td.role or "other").lower()
        if names and name.lower() not in names and td.host.lower() not in names:
            continue
        if not sel.is_empty and not sel.matches(
            name=name, platform=plat, role=role, site=td.site, backup_enabled=td.backup
        ):
            continue
        rdir = _replay_dir_for_target(name, replay_root, td.replay)
        out.append(
            BackupTarget(
                target_type="device",
                target_id=idx,
                name=name,
                platform=plat,
                role=role,
                site=td.site,
                mgmt_host=td.host,
                port=td.port,
                transport=td.transport,
                cred_ref=td.cred_ref,
                enable_ref=td.enable_ref,
                enabled=True,
                backup_enabled=td.backup,
                replay_dir=rdir,
            )
        )
    return out


def resolve_targets(
    *,
    store: BackupJobStoreProtocol | None = None,
    selector: Mapping[str, Any] | None = None,
    device_names: Sequence[str] | None = None,
    device_ids: Sequence[int] | None = None,
    all_targets: bool = False,
    replay_root: Path | None = None,
    inventory_path: str | None = None,
) -> list[BackupTarget]:
    """Resolve targets from DB store or fallback ``devices.toml``."""
    if not all_targets and not selector and not device_names and not device_ids:
        raise ValueError("Specify --select, --devices, or --all")
    if store is not None:
        return store.list_targets(
            selector=selector,
            device_names=device_names,
            device_ids=device_ids,
            all_targets=all_targets,
            replay_root=replay_root,
            inventory_path=inventory_path,
        )
    return _targets_from_toml(
        selector=selector,
        device_names=device_names,
        all_targets=all_targets,
        replay_root=replay_root,
        inventory_path=inventory_path,
    )


def _to_driver_target(target: BackupTarget) -> DeviceTarget:
    return DeviceTarget(
        host=target.mgmt_host or target.name,
        platform=target.platform,
        port=target.port,
        cred_ref=None if target.replay_dir is not None else target.cred_ref,
        enable_ref=target.enable_ref,
        name=target.name,
        replay_dir=target.replay_dir,
        transport=target.transport,
    )


def _check_cancelled(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise InterruptedError("Backup job cancelled")


def _run_fmc_config_backup(
    *,
    target: BackupTarget,
    backup_kind: Literal["running", "startup", "all"],
    store: BackupJobStoreProtocol,
    configs_root: Path,
    actor: str,
    cancel_event: threading.Event | None = None,
    fmc_verify: bool | str | None = None,
) -> BackupDeviceOutcome:
    if backup_kind == "startup":
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type="manager",
            target_id=target.target_id,
            platform="fmc",
            site=target.site,
            status="unsupported",
            error_class="UnsupportedKind",
            error_message="FMC does not have a startup configuration",
            summary="unsupported (no startup config on FMC)",
        )
    _check_cancelled(cancel_event)
    resolved_verify = get_settings().gai_verify_tls if fmc_verify is None else fmc_verify
    fmc_target = FmcTarget(
        name=target.name,
        host=target.mgmt_host or target.name,
        port=target.port if target.port != 22 else 443,
        cred_ref=None if target.replay_dir is not None else target.cred_ref,
        verify=resolved_verify,
        replay_dir=target.replay_dir,
    )
    if fmc_target.replay_dir is not None:
        client: Any = ReplayFmcClient(fmc_target.replay_dir, host=fmc_target.host)
        export_obj = export_fmc_policy(client=client, host=fmc_target.host)
    else:
        if not fmc_target.cred_ref:
            return BackupDeviceOutcome(
                device_name=target.name,
                target_type="manager",
                target_id=target.target_id,
                platform="fmc",
                site=target.site,
                status="failed",
                error_class="MissingCredentialRef",
                error_message=target.not_configured_reason or "FMC credential ref is not configured",
                summary="failed: missing credential ref",
            )
        cred = get_credential(fmc_target.cred_ref)
        with FmcClient(
            fmc_target.host,
            cred,
            port=fmc_target.port,
            verify=fmc_target.verify if fmc_target.verify is not None else True,
            timeout=fmc_target.timeout,
        ) as live_client:
            export_obj = export_fmc_policy(client=live_client, credential=cred)

    _check_cancelled(cancel_event)
    if export_obj.errors:
        first = export_obj.errors[0]
        loc = f"{first.section} {first.resource_name or first.resource_id or ''}".strip()
        msg = redact_text(
            f"Incomplete FMC policy export ({len(export_obj.errors)} error(s), "
            f"first at {loc}: {first.error}); refusing to store partial export"
        )[:500]
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type="manager",
            target_id=target.target_id,
            platform="fmc",
            site=target.site,
            status="failed",
            error_class="IncompleteFmcExport",
            error_message=msg,
            summary=f"failed (IncompleteFmcExport: {len(export_obj.errors)} error(s))",
        )

    stored = store.store_fmc_export(target, export_obj, configs_root=configs_root, actor=actor)
    return BackupDeviceOutcome(
        device_name=target.name,
        target_type="manager",
        target_id=target.target_id,
        platform="fmc",
        site=target.site,
        status=stored.status,
        version_id=stored.version_id,
        versions_stored=[stored.version_id] if stored.status == "stored" else [],
        summary=f"{stored.status} (fmc_policy_export v{stored.version_id})",
    )


def run_single_device_backup(
    target: BackupTarget,
    *,
    store: BackupJobStoreProtocol,
    backup_kind: Literal["running", "startup", "all"] = "all",
    configs_root: Path | None = None,
    actor: str = "cli",
    dry_run: bool = False,
    cancel_event: threading.Event | None = None,
    lock_provider: Callable[[BackupTarget], Any] | None = None,
    transport_factory: Callable[[BackupTarget], ChannelTransport] | None = None,
    on_driver_created: Callable[[Driver | None], None] | None = None,
    fmc_verify: bool | str | None = None,
) -> BackupDeviceOutcome:
    """Back up one device or FMC manager using per-platform library functions and store via configstore."""
    root = configs_root or default_configs_root()
    if cancel_event is not None and cancel_event.is_set():
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=target.platform,
            site=target.site,
            status="failed",
            error_class="cancelled",
            error_message="Cancelled before connecting",
            summary="failed (cancelled)",
        )

    norm_plat = normalise_platform_name(target.platform)
    if target.target_type == "manager" or norm_plat == "fmc":
        if dry_run:
            return BackupDeviceOutcome(
                device_name=target.name,
                target_type="manager",
                target_id=target.target_id,
                platform="fmc",
                site=target.site,
                status="unchanged",
                summary="dry-run: would export FMC policy",
            )
        try:
            return _run_fmc_config_backup(
                target=target,
                backup_kind=backup_kind,
                store=store,
                configs_root=root,
                actor=actor,
                cancel_event=cancel_event,
                fmc_verify=fmc_verify,
            )
        except InterruptedError:
            return BackupDeviceOutcome(
                device_name=target.name,
                target_type="manager",
                target_id=target.target_id,
                platform="fmc",
                site=target.site,
                status="failed",
                error_class="cancelled",
                error_message="Cancelled",
                summary="failed (cancelled)",
            )
        except (FmcError, SecretError, OSError, ValueError) as exc:
            return BackupDeviceOutcome(
                device_name=target.name,
                target_type="manager",
                target_id=target.target_id,
                platform="fmc",
                site=target.site,
                status="failed",
                error_class=type(exc).__name__,
                error_message=redact_text(str(exc)),
                summary=f"failed ({type(exc).__name__})",
            )

    if not is_supported_platform(norm_plat):
        reason = unsupported_reason(norm_plat) or f"Unsupported platform: {norm_plat}"
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="unsupported",
            error_class="UnsupportedPlatformError",
            error_message=reason,
            summary=f"unsupported: {reason}",
        )

    if target.replay_dir is None and (
        not target.backup_enabled or not target.cred_ref or not target.mgmt_host
    ):
        reason = target.not_configured_reason or "Device is not configured for backup"
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="failed",
            error_class="NotConfiguredError",
            error_message=reason,
            summary=f"failed: {reason}",
        )

    if dry_run:
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="unchanged",
            summary=f"dry-run: would back up ({backup_kind})",
        )

    drv_target = _to_driver_target(target.model_copy(update={"platform": norm_plat}))
    driver: Driver | None = None
    try:
        lock_cm = (
            lock_provider(target)
            if lock_provider is not None
            else open_lock_context(drv_target, None)
        )
        with lock_cm as lock_conn:
            _check_cancelled(cancel_event)
            transport = transport_factory(target) if transport_factory is not None else None
            driver = create_driver(drv_target, transport=transport, lock_conn=lock_conn)
            if on_driver_created is not None:
                on_driver_created(driver)
            with driver:
                _check_cancelled(cancel_event)
                os_info = check_os_match(driver, drv_target, allow_missing_replay_ver=False)
                if os_info is not None and os_info.status == "unsupported":
                    reason = os_info.mismatch_reason or "Cumulus Linux: no driver yet"
                    return BackupDeviceOutcome(
                        device_name=target.name,
                        target_type=target.target_type,
                        target_id=target.target_id,
                        platform=norm_plat,
                        site=target.site,
                        status="unsupported",
                        error_class="UnsupportedPlatformError",
                        error_message=reason,
                        summary=f"unsupported: {reason}",
                    )
                if os_info is not None and os_info.status == "platform_mismatch":
                    reason = os_info.mismatch_reason or f"Platform mismatch ({os_info.platform})"
                    return BackupDeviceOutcome(
                        device_name=target.name,
                        target_type=target.target_type,
                        target_id=target.target_id,
                        platform=norm_plat,
                        site=target.site,
                        status="failed",
                        error_class="platform_mismatch",
                        error_message=reason,
                        summary=f"failed (platform_mismatch: {reason})",
                    )

                _check_cancelled(cancel_event)
                artifacts = driver.backup()
                _check_cancelled(cancel_event)

                wanted_kinds = ("running", "startup") if backup_kind == "all" else (backup_kind,)
                matching = [a for a in artifacts if a.kind in wanted_kinds]
                if not matching and backup_kind == "startup":
                    return BackupDeviceOutcome(
                        device_name=target.name,
                        target_type=target.target_type,
                        target_id=target.target_id,
                        platform=norm_plat,
                        site=target.site,
                        status="unsupported",
                        error_class="UnsupportedKind",
                        error_message=f"Platform {norm_plat} does not support startup-config backup",
                        summary=f"unsupported: no startup config on {norm_plat}",
                    )

                results: list[StoredVersionResult] = []
                for art in matching:
                    _check_cancelled(cancel_event)
                    results.append(
                        store.store_config_artifact(
                            target,
                            art,
                            configs_root=root,
                            prompt=None,
                            actor=actor,
                        )
                    )

                any_stored = any(r.status == "stored" for r in results)
                primary = next((r for r in results if r.kind == "running"), results[0] if results else None)
                stored_ids = [r.version_id for r in results if r.status == "stored"]
                status_str: Literal["stored", "unchanged"] = "stored" if any_stored else "unchanged"
                summary_parts = [f"{r.kind}:{r.status}" for r in results]
                return BackupDeviceOutcome(
                    device_name=target.name,
                    target_type=target.target_type,
                    target_id=target.target_id,
                    platform=norm_plat,
                    site=target.site,
                    status=status_str,
                    version_id=primary.version_id if primary is not None else None,
                    versions_stored=stored_ids,
                    summary=f"{status_str} ({', '.join(summary_parts)})",
                )
    except InterruptedError:
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="failed",
            error_class="cancelled",
            error_message="Cancelled",
            summary="failed (cancelled)",
        )
    except (DriverBusyError, DeviceBusyError) as exc:
        holder = exc.holder or "another active job"
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="skipped_busy",
            error_class="DeviceBusyError",
            error_message=f"held by {holder}",
            summary=f"skipped_busy (held by {holder})",
        )
    except UnsupportedPlatformError as exc:
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="unsupported",
            error_class="UnsupportedPlatformError",
            error_message=str(exc),
            summary=f"unsupported: {exc}",
        )
    except (DriverError, SecretError, OSError, ValueError) as exc:
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="failed",
            error_class=type(exc).__name__,
            error_message=redact_text(str(exc)),
            summary=f"failed ({type(exc).__name__}: {redact_text(str(exc))})",
        )
    finally:
        if driver is not None:
            driver.close()
        if on_driver_created is not None:
            on_driver_created(None)


def run_single_device_show(
    target: BackupTarget,
    *,
    job_id: int,
    store: BackupJobStoreProtocol,
    command_set: CommandSetSpec | None = None,
    command_set_name: str | int | None = None,
    configs_root: Path | None = None,
    dry_run: bool = False,
    cancel_event: threading.Event | None = None,
    lock_provider: Callable[[BackupTarget], Any] | None = None,
    transport_factory: Callable[[BackupTarget], ChannelTransport] | None = None,
    on_driver_created: Callable[[Driver | None], None] | None = None,
    fmc_verify: bool | str | None = None,
) -> BackupDeviceOutcome:
    """Run an allowlisted show command set on one device and store outputs through configstore."""
    root = configs_root or default_configs_root()
    if cancel_event is not None and cancel_event.is_set():
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=target.platform,
            site=target.site,
            status="failed",
            error_class="cancelled",
            error_message="Cancelled before connecting",
            summary="failed (cancelled)",
        )

    norm_plat = normalise_platform_name(target.platform)
    if target.target_type == "manager" or not is_supported_platform(norm_plat):
        reason = unsupported_reason(norm_plat) or f"Unsupported platform: {norm_plat}"
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="unsupported",
            error_class="UnsupportedPlatformError",
            error_message=reason,
            summary=f"unsupported: {reason}",
        )

    resolved_set = command_set
    if resolved_set is None and command_set_name is not None:
        resolved_set = store.resolve_command_set(command_set_name, norm_plat)
    if resolved_set is None:
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="unsupported",
            error_class="CommandSetNotFound",
            error_message=f"No active command set {command_set_name!r} for platform {norm_plat}",
            summary=f"unsupported: no command set for {norm_plat}",
        )

    try:
        checked_cmds = [readonly_check(norm_plat, cmd) for cmd in resolved_set.commands]
    except ReadOnlyViolation as exc:
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="failed",
            error_class="ReadOnlyViolation",
            error_message=str(exc),
            summary=f"failed (ReadOnlyViolation: {exc})",
        )

    if target.replay_dir is None and (
        not target.backup_enabled or not target.cred_ref or not target.mgmt_host
    ):
        reason = target.not_configured_reason or "Device is not configured for show commands"
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="failed",
            error_class="NotConfiguredError",
            error_message=reason,
            summary=f"failed: {reason}",
        )

    if dry_run:
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="unchanged",
            summary=f"dry-run: would run {len(checked_cmds)} commands from {resolved_set.name}",
        )

    drv_target = _to_driver_target(target.model_copy(update={"platform": norm_plat}))
    driver: Driver | None = None
    try:
        lock_cm = (
            lock_provider(target)
            if lock_provider is not None
            else open_lock_context(drv_target, None)
        )
        with lock_cm as lock_conn:
            _check_cancelled(cancel_event)
            transport = transport_factory(target) if transport_factory is not None else None
            driver = create_driver(drv_target, transport=transport, lock_conn=lock_conn)
            if on_driver_created is not None:
                on_driver_created(driver)
            with driver:
                _check_cancelled(cancel_event)
                os_info = check_os_match(driver, drv_target, allow_missing_replay_ver=True)
                if os_info is not None and os_info.status == "unsupported":
                    reason = os_info.mismatch_reason or "Cumulus Linux: no driver yet"
                    return BackupDeviceOutcome(
                        device_name=target.name,
                        target_type=target.target_type,
                        target_id=target.target_id,
                        platform=norm_plat,
                        site=target.site,
                        status="unsupported",
                        error_class="UnsupportedPlatformError",
                        error_message=reason,
                        summary=f"unsupported: {reason}",
                    )
                if os_info is not None and os_info.status == "platform_mismatch":
                    reason = os_info.mismatch_reason or f"Platform mismatch ({os_info.platform})"
                    return BackupDeviceOutcome(
                        device_name=target.name,
                        target_type=target.target_type,
                        target_id=target.target_id,
                        platform=norm_plat,
                        site=target.site,
                        status="failed",
                        error_class="platform_mismatch",
                        error_message=reason,
                        summary=f"failed (platform_mismatch: {reason})",
                    )

                any_changed = False
                collected_at = datetime.datetime.now(datetime.UTC)
                for cmd in checked_cmds:
                    _check_cancelled(cancel_event)
                    raw_out = driver.run(cmd)
                    _sid, changed = store.store_show_output(
                        job_id=job_id,
                        target=target,
                        command_set=resolved_set,
                        command=cmd,
                        content=raw_out,
                        prompt=None,
                        collected_at=collected_at,
                        configs_root=root,
                    )
                    if changed:
                        any_changed = True

                status_str: Literal["stored", "unchanged"] = "stored" if any_changed else "unchanged"
                return BackupDeviceOutcome(
                    device_name=target.name,
                    target_type=target.target_type,
                    target_id=target.target_id,
                    platform=norm_plat,
                    site=target.site,
                    status=status_str,
                    show_outputs_stored=len(checked_cmds),
                    summary=f"{status_str} ({len(checked_cmds)} commands, set={resolved_set.name})",
                )
    except InterruptedError:
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="failed",
            error_class="cancelled",
            error_message="Cancelled",
            summary="failed (cancelled)",
        )
    except (DriverBusyError, DeviceBusyError) as exc:
        holder = exc.holder or "another active job"
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="skipped_busy",
            error_class="DeviceBusyError",
            error_message=f"held by {holder}",
            summary=f"skipped_busy (held by {holder})",
        )
    except UnsupportedPlatformError as exc:
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="unsupported",
            error_class="UnsupportedPlatformError",
            error_message=str(exc),
            summary=f"unsupported: {exc}",
        )
    except (DriverError, ReadOnlyViolation, SecretError, OSError, ValueError) as exc:
        return BackupDeviceOutcome(
            device_name=target.name,
            target_type=target.target_type,
            target_id=target.target_id,
            platform=norm_plat,
            site=target.site,
            status="failed",
            error_class=type(exc).__name__,
            error_message=redact_text(str(exc)),
            summary=f"failed ({type(exc).__name__}: {redact_text(str(exc))})",
        )
    finally:
        if driver is not None:
            driver.close()
        if on_driver_created is not None:
            on_driver_created(None)


def _compute_job_status(
    outcomes: Sequence[BackupDeviceOutcome], *, cancelled: bool = False
) -> tuple[Literal["succeeded", "partial", "failed", "cancelled"], int]:
    if cancelled:
        return "cancelled", 1
    if not outcomes:
        return "succeeded", 0
    failed = sum(1 for o in outcomes if o.status == "failed")
    if failed == 0:
        return "succeeded", 0
    if failed == len(outcomes):
        return "failed", 1
    return "partial", 2


def run_fanout_job(
    *,
    store: BackupJobStoreProtocol,
    targets: Sequence[BackupTarget],
    kind: Literal["config", "show"],
    backup_kind: Literal["running", "startup", "all"] = "all",
    command_set_name: str | int | None = None,
    schedule_id: int | None = None,
    trigger: Literal["timer", "portal", "cli"] = "cli",
    actor: str = "cli",
    parallel: int | None = None,
    per_site_limit: int | None = None,
    configs_root: Path | None = None,
    run_id: str | None = None,
    dry_run: bool = False,
    cancel_event: threading.Event | None = None,
    lock_provider: Callable[[BackupTarget], Any] | None = None,
    transport_factory: Callable[[BackupTarget], ChannelTransport] | None = None,
    on_line: Callable[[str], None] | None = None,
    fmc_verify: bool | str | None = None,
) -> BackupJobResult:
    """Execute a bounded-concurrency, per-site-capped backup or show job across targets."""
    max_parallel = max(1, parallel if parallel is not None else default_backup_parallel())
    site_cap = max(1, per_site_limit if per_site_limit is not None else default_backup_per_site())
    root = configs_root or default_configs_root()

    cmd_set_id: int | None = None
    if kind == "show" and command_set_name is not None:
        if isinstance(command_set_name, int) or (
            isinstance(command_set_name, str) and command_set_name.isdigit()
        ):
            cmd_set_id = int(command_set_name)
        else:
            for t in targets:
                cs = store.resolve_command_set(command_set_name, t.platform)
                if cs is not None:
                    cmd_set_id = cs.id
                    break

    job_id, jd_ids = store.create_job(
        kind=kind,
        trigger=trigger,
        actor=actor,
        requested_device_count=len(targets),
        schedule_id=schedule_id,
        command_set_id=cmd_set_id,
        run_id=run_id,
        targets=targets,
    )

    pending: deque[BackupTarget] = deque(targets)
    in_flight: dict[concurrent.futures.Future[BackupDeviceOutcome], BackupTarget] = {}
    site_active: dict[str, int] = defaultdict(int)
    outcomes_by_name: dict[str, BackupDeviceOutcome] = {}

    def _run_target(t: BackupTarget) -> BackupDeviceOutcome:
        jd_id = jd_ids[t.name]
        store.mark_device_running(jd_id)
        if kind == "config":
            out = run_single_device_backup(
                t,
                store=store,
                backup_kind=backup_kind,
                configs_root=root,
                actor=actor,
                dry_run=dry_run,
                cancel_event=cancel_event,
                lock_provider=lock_provider,
                transport_factory=transport_factory,
                fmc_verify=fmc_verify,
            )
        else:
            out = run_single_device_show(
                t,
                job_id=job_id,
                store=store,
                command_set_name=command_set_name,
                configs_root=root,
                dry_run=dry_run,
                cancel_event=cancel_event,
                lock_provider=lock_provider,
                transport_factory=transport_factory,
            )
        store.finish_device(
            jd_id,
            status=out.status,
            error_class=out.error_class,
            error_message=out.error_message,
            version_id=out.version_id,
        )
        return out

    def _next_eligible() -> BackupTarget | None:
        for _ in range(len(pending)):
            cand = pending[0]
            sk = (cand.site or "__nosite__").strip().lower()
            if site_active[sk] < site_cap:
                pending.popleft()
                return cand
            pending.rotate(-1)
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_parallel) as pool:
        while pending or in_flight:
            if cancel_event is not None and cancel_event.is_set():
                while pending:
                    rem = pending.popleft()
                    jd_id = jd_ids[rem.name]
                    store.finish_device(
                        jd_id,
                        status="failed",
                        error_class="cancelled",
                        error_message="Cancelled",
                    )
                    out = BackupDeviceOutcome(
                        device_name=rem.name,
                        target_type=rem.target_type,
                        target_id=rem.target_id,
                        platform=rem.platform,
                        site=rem.site,
                        status="failed",
                        error_class="cancelled",
                        error_message="Cancelled",
                        summary="failed (cancelled)",
                    )
                    outcomes_by_name[rem.name] = out
                    if on_line is not None:
                        on_line(f"{rem.name} [{rem.platform}] {out.status}: {out.summary}")
            else:
                while len(in_flight) < max_parallel and pending:
                    nxt = _next_eligible()
                    if nxt is None:
                        break
                    sk = (nxt.site or "__nosite__").strip().lower()
                    site_active[sk] += 1
                    fut = pool.submit(_run_target, nxt)
                    in_flight[fut] = nxt

            if not in_flight:
                if pending:
                    time.sleep(0.005)
                continue

            done, _ = concurrent.futures.wait(
                in_flight.keys(),
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            for fut in done:
                finished_target = in_flight.pop(fut)
                sk = (finished_target.site or "__nosite__").strip().lower()
                site_active[sk] = max(0, site_active[sk] - 1)
                try:
                    out = fut.result()
                except Exception as exc:  # noqa: BLE001 - isolate single-device unexpected crash
                    jd_id = jd_ids[finished_target.name]
                    msg = redact_text(str(exc))
                    store.finish_device(
                        jd_id,
                        status="failed",
                        error_class=type(exc).__name__,
                        error_message=msg,
                    )
                    out = BackupDeviceOutcome(
                        device_name=finished_target.name,
                        target_type=finished_target.target_type,
                        target_id=finished_target.target_id,
                        platform=finished_target.platform,
                        site=finished_target.site,
                        status="failed",
                        error_class=type(exc).__name__,
                        error_message=msg,
                        summary=f"failed ({type(exc).__name__})",
                    )
                outcomes_by_name[finished_target.name] = out
                if on_line is not None:
                    on_line(
                        f"{finished_target.name} [{finished_target.platform}] "
                        f"{out.status}: {out.summary}"
                    )

    ordered_outcomes = [outcomes_by_name[t.name] for t in targets if t.name in outcomes_by_name]
    is_cancelled = bool(cancel_event is not None and cancel_event.is_set())
    job_status, exit_code = _compute_job_status(ordered_outcomes, cancelled=is_cancelled)
    store.finish_job(job_id, status=job_status)
    return BackupJobResult(
        job_id=job_id,
        kind=kind,
        status=job_status,
        exit_code=exit_code,
        devices=ordered_outcomes,
    )
