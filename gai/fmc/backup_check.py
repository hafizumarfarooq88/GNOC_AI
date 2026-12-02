"""Read-only FMC system backup check over SFTP with mandatory host-key verification (WP-20 T7c)."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final, Literal, Protocol

import paramiko  # type: ignore[import-untyped]  # paramiko==4.0.0 ships without PEP 561 stubs
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from gai.config import get_settings
from gai.drivers.common import sanitise_dir_segment
from gai.fmc.export import sanitise_fmc_error
from gai.logging import get_logger
from gai.metrics_textfile import write_fmc_backup_metrics
from gai.results import DeviceResult, RunResult
from gai.secrets import Credential, SecretError, validate_ref
from gai.secrets import get as get_credential

logger = get_logger("gai.fmc.backup_check")

DEFAULT_PORT: Final[int] = 22
DEFAULT_MAX_AGE_H: Final[float] = 26.0
DEFAULT_KNOWN_HOSTS: Final[Path] = Path("/etc/gai/known_hosts")
DEFAULT_STORE_DIR: Final[Path] = Path("/var/lib/gai/backups/fmc")
DEFAULT_MAX_GB: Final[float] = 20.0
DEFAULT_METRICS_FILENAME: Final[str] = "fmc_backup.prom"

_CHUNK_SIZE: Final[int] = 65536
_AGE_SUBPROCESS_TIMEOUT_S: Final[int] = 600
_AGE_RECIPIENT_RE = re.compile(r"^age1[0-9a-z]{10,}$")
_ENV_FMC_VAR_RE = re.compile(
    r"^GAI_FMC_BACKUP_([A-Z0-9][A-Z0-9_]*)_(HOST|PORT|PATH|CRED_REF|MAX_AGE_H)$"
)
_REF_NORM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_SCHEME_USERINFO_RE = re.compile(r"([a-z][a-z0-9+.-]*://)([^/@\s]+@)", re.IGNORECASE)
_BARE_USERPASS_RE = re.compile(r"(?<![A-Za-z0-9._-])([^\s/:@]+:[^\s/@]+@)")
_GLOBAL_BACKUP_PREFIXES: Final[frozenset[str]] = frozenset(
    {"KNOWN_HOSTS", "STORE", "MAX_GB", "METRICS_FILE", "AGE_BIN"}
)


class FmcBackupError(Exception):
    """Raised on configuration, host-key, SFTP, size-cap, disk-space, or age failures."""


class SftpClientProtocol(Protocol):
    """Minimal SFTP client protocol satisfied by ``paramiko.SFTPClient`` and test fakes."""

    def listdir_attr(self, path: str) -> Sequence[Any]: ...

    def open(self, filename: str, mode: str = "rb") -> Any: ...

    def close(self) -> None: ...


class FmcBackupTarget(BaseModel):
    """Per-FMC SFTP backup storage configuration parsed from environment variables."""

    model_config = ConfigDict(extra="forbid")

    ref: str = Field(min_length=1)
    host: str = Field(min_length=1)
    port: int = Field(default=DEFAULT_PORT, ge=1, le=65535)
    path: str = Field(min_length=1)
    cred_ref: str = Field(min_length=1)
    max_age_h: float = Field(default=DEFAULT_MAX_AGE_H, gt=0)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        clean = value.strip()
        if not clean or any(ch.isspace() for ch in clean) or "@" in clean or "/" in clean:
            raise ValueError("SFTP host must be a plain hostname or IP without whitespace, '/', or '@'")
        return clean

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        clean = value.strip()
        if not clean or any(ch in clean for ch in ("\x00", "\r", "\n")):
            raise ValueError("SFTP path must be non-empty and free of control characters")
        return clean

    @field_validator("cred_ref")
    @classmethod
    def _validate_cred_ref(cls, value: str) -> str:
        return validate_ref(value.strip())


class FmcBackupCheckResult(BaseModel):
    """Structured result for one FMC's system backup check."""

    model_config = ConfigDict(extra="forbid")

    fmc: str
    status: Literal["ok", "stale", "missing", "failed"]
    name: str | None = None
    size: int | None = None
    mtime: datetime.datetime | None = None
    sha256: str | None = None
    stored_path: str | None = None
    age_hours: float | None = None
    max_age_hours: float = DEFAULT_MAX_AGE_H
    copied: bool = False
    note: str | None = None
    error: str | None = None


class FmcBackupCheckRunResult(RunResult):
    """RunResult carrying per-FMC structured backup check details."""

    backups: list[FmcBackupCheckResult] = Field(default_factory=list)


FmcBackupCheckRunResult.model_rebuild()


def sanitise_backup_error(message: str, *credentials: Credential | None) -> str:
    """Scrub passwords, tokens, and URL/bare userinfo credentials from an error message."""
    cleaned = _SCHEME_USERINFO_RE.sub(r"\1[REDACTED]@", str(message))
    cleaned = _BARE_USERPASS_RE.sub("[REDACTED]@", cleaned)
    return sanitise_fmc_error(cleaned, *credentials)


def _normalise_env_key(ref: str) -> str:
    clean = ref.strip()
    if not clean or not _REF_NORM_RE.match(clean):
        raise ValueError(f"Invalid FMC ref {ref!r}: use letters, digits, '-' and '_' only")
    return clean.upper().replace("-", "_")


def _parse_positive_float(raw: str | None, default: float, name: str) -> float:
    if raw is None or raw.strip() == "":
        return default
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive number") from exc
    if val <= 0:
        raise ValueError(f"{name} must be > 0")
    return val


def _parse_port(raw: str | None, name: str) -> int:
    if raw is None or raw.strip() == "":
        return DEFAULT_PORT
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer TCP port (1..65535)") from exc
    if not (1 <= val <= 65535):
        raise ValueError(f"{name} must be between 1 and 65535")
    return val


def resolve_fmc_backup_targets(
    fmcs: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[list[FmcBackupTarget], list[FmcBackupCheckResult]]:
    """Discover and validate ``GAI_FMC_BACKUP_<FMCREF>_*`` targets from environment variables."""
    environ = os.environ if env is None else env
    raw_by_key: dict[str, dict[str, str]] = {}

    for key, value in environ.items():
        match = _ENV_FMC_VAR_RE.match(key)
        if not match:
            continue
        fmc_key, suffix = match.group(1), match.group(2)
        if fmc_key in _GLOBAL_BACKUP_PREFIXES:
            continue
        raw_by_key.setdefault(fmc_key, {})[suffix] = value

    requested: list[tuple[str, str]] = []
    if fmcs:
        seen_keys: set[str] = set()
        for raw_ref in fmcs:
            stripped = raw_ref.strip()
            if not stripped:
                continue
            try:
                norm = _normalise_env_key(stripped)
            except ValueError as exc:
                return [], [
                    FmcBackupCheckResult(
                        fmc=stripped or "target",
                        status="failed",
                        error=sanitise_backup_error(str(exc)),
                    )
                ]
            if norm not in seen_keys:
                seen_keys.add(norm)
                requested.append((stripped, norm))
    else:
        for norm in sorted(raw_by_key):
            requested.append((norm.lower().replace("_", "-"), norm))

    targets: list[FmcBackupTarget] = []
    errors: list[FmcBackupCheckResult] = []

    for display_ref, norm in requested:
        fields = raw_by_key.get(norm)
        if not fields:
            errors.append(
                FmcBackupCheckResult(
                    fmc=display_ref,
                    status="failed",
                    error=(
                        f"FMC backup target {display_ref!r} is not configured "
                        f"(expected GAI_FMC_BACKUP_{norm}_HOST, _PATH, _CRED_REF)"
                    ),
                )
            )
            continue

        max_age_h = DEFAULT_MAX_AGE_H
        try:
            max_age_h = _parse_positive_float(
                fields.get("MAX_AGE_H"),
                DEFAULT_MAX_AGE_H,
                f"GAI_FMC_BACKUP_{norm}_MAX_AGE_H",
            )
            host = (fields.get("HOST") or "").strip()
            path = (fields.get("PATH") or "").strip()
            cred_ref = (fields.get("CRED_REF") or "").strip()
            missing_vars = [
                suffix
                for suffix, val in (("HOST", host), ("PATH", path), ("CRED_REF", cred_ref))
                if not val
            ]
            if missing_vars:
                joined = ", ".join(f"GAI_FMC_BACKUP_{norm}_{s}" for s in missing_vars)
                raise ValueError(f"Missing required FMC backup setting(s): {joined}")

            port = _parse_port(fields.get("PORT"), f"GAI_FMC_BACKUP_{norm}_PORT")
            targets.append(
                FmcBackupTarget(
                    ref=display_ref,
                    host=host,
                    port=port,
                    path=path,
                    cred_ref=cred_ref,
                    max_age_h=max_age_h,
                )
            )
        except ValidationError as exc:
            first_msg = exc.errors()[0].get("msg", "invalid FMC backup target")
            errors.append(
                FmcBackupCheckResult(
                    fmc=display_ref,
                    status="failed",
                    max_age_hours=max_age_h,
                    error=sanitise_backup_error(first_msg),
                )
            )
        except (SecretError, ValueError) as exc:
            errors.append(
                FmcBackupCheckResult(
                    fmc=display_ref,
                    status="failed",
                    max_age_hours=max_age_h,
                    error=sanitise_backup_error(str(exc)),
                )
            )

    return targets, errors


def is_fmc_backup_filename(name: str) -> bool:
    """Return True if ``name`` is a safe single filename matching ``*.tar`` or ``*.tar.gz``."""
    if not name or name.startswith("."):
        return False
    if "/" in name or "\\" in name or ".." in name:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        return False
    low = name.lower()
    return low.endswith(".tar") or low.endswith(".tar.gz")


def select_newest_backup(entries: Sequence[Any]) -> Any | None:
    """Pick the newest regular ``*.tar`` / ``*.tar.gz`` file by ``(mtime, filename)``."""
    candidates: list[Any] = []
    for attr in entries:
        filename = str(getattr(attr, "filename", "") or "")
        if not is_fmc_backup_filename(filename):
            continue
        mode = getattr(attr, "st_mode", None)
        if mode is not None:
            if stat.S_ISDIR(mode) or stat.S_ISLNK(mode):
                continue
            fmt = stat.S_IFMT(mode)
            if fmt != 0 and not stat.S_ISREG(mode):
                continue
        candidates.append(attr)
    if not candidates:
        return None
    return max(
        candidates,
        key=lambda item: (
            float(item.st_mtime) if getattr(item, "st_mtime", None) is not None else 0.0,
            str(item.filename),
        ),
    )


class _ParamikoSftpSession:
    """Context-managed Paramiko SFTP session enforcing strict known_hosts verification."""

    def __init__(
        self,
        target: FmcBackupTarget,
        credential: Credential,
        known_hosts: Path,
        *,
        connect_timeout_s: float = 15.0,
        retries: int = 1,
    ) -> None:
        self._target = target
        self._credential = credential
        self._known_hosts = known_hosts
        self._connect_timeout_s = connect_timeout_s
        self._retries = max(0, retries)
        self._ssh: paramiko.SSHClient | None = None
        self._sftp: paramiko.SFTPClient | None = None

    def __enter__(self) -> paramiko.SFTPClient:
        if not self._known_hosts.is_file():
            raise FmcBackupError(
                f"known_hosts file not found: {self._known_hosts} "
                "(add the FMC SFTP host key before checking)"
            )
        try:
            self._known_hosts.read_text(encoding="utf-8")
        except OSError as exc:
            raise FmcBackupError(f"Cannot read known_hosts file {self._known_hosts}: {exc}") from exc

        last_timeout: Exception | None = None
        for attempt in range(self._retries + 1):
            client = paramiko.SSHClient()
            try:
                client.load_host_keys(str(self._known_hosts))
                # Strict host-key verification: unknown or changed keys are always refused.
                client.set_missing_host_key_policy(paramiko.RejectPolicy())
                client.connect(
                    hostname=self._target.host,
                    port=self._target.port,
                    username=self._credential.username,
                    password=self._credential.password,
                    timeout=self._connect_timeout_s,
                    banner_timeout=self._connect_timeout_s,
                    auth_timeout=self._connect_timeout_s,
                    allow_agent=False,
                    look_for_keys=False,
                )
                sftp = client.open_sftp()
                channel = sftp.get_channel()
                if channel is not None:
                    channel.settimeout(max(self._connect_timeout_s, 60.0))
                self._ssh = client
                self._sftp = sftp
                return sftp
            except (TimeoutError, OSError) as exc:
                client.close()
                if isinstance(exc, paramiko.SSHException):
                    raise
                last_timeout = exc
                if attempt >= self._retries:
                    raise
            except BaseException:
                client.close()
                raise

        if last_timeout is not None:
            raise last_timeout
        raise FmcBackupError("Failed to establish SFTP connection")

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            if self._sftp is not None:
                self._sftp.close()
        finally:
            self._sftp = None
            if self._ssh is not None:
                self._ssh.close()
                self._ssh = None


def _remote_join(base_dir: str, filename: str) -> str:
    if base_dir == "/":
        return f"/{filename}"
    return f"{base_dir.rstrip('/')}/{filename}"


def _nearest_existing_dir(path: Path) -> Path:
    cur = path
    while not cur.exists():
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return cur


def _validate_age_recipient(recipient: str) -> str:
    clean = recipient.strip()
    if not _AGE_RECIPIENT_RE.match(clean):
        raise FmcBackupError(
            "Invalid GAI_BACKUP_AGE_RECIPIENT (expected age1... public recipient key)"
        )
    return clean


def _read_existing_stored_meta(dest_age: Path, dest_meta: Path, name: str, size: int) -> str | None:
    """Return stored SHA-256 hex digest if ``dest_age`` + metadata already match ``name`` and ``size``."""
    if not dest_age.is_file() or not dest_meta.is_file():
        return None
    try:
        meta = json.loads(dest_meta.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(meta, dict):
        return None
    if meta.get("name") == name and meta.get("size") == size and isinstance(meta.get("sha256"), str):
        return str(meta["sha256"])
    return None


def _write_meta_atomic(dest_meta: Path, payload: dict[str, Any]) -> None:
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=dest_meta.parent,
            prefix=f".{dest_meta.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dest_meta)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _stream_sftp_to_age(
    sftp: SftpClientProtocol,
    *,
    remote_file: str,
    remote_size: int,
    max_bytes: int,
    dest_age: Path,
    recipient: str,
    age_bin: str | None = None,
) -> str:
    """Stream remote SFTP file directly into ``age`` stdin while computing SHA-256."""
    age_cmd = age_bin or os.environ.get("GAI_FMC_BACKUP_AGE_BIN") or "age"
    age_exe = shutil.which(age_cmd)
    if not age_exe:
        raise FmcBackupError(f"age encryption binary {age_cmd!r} not found in PATH")

    dest_age.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(dest_age.parent, 0o700)

    tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{dest_age.name}.", suffix=".tmp", dir=dest_age.parent)
    os.close(tmp_fd)
    tmp_age = Path(tmp_name)
    proc: subprocess.Popen[bytes] | None = None
    digest = hashlib.sha256()
    bytes_read = 0

    try:
        proc = subprocess.Popen(  # noqa: S603 - fixed binary + validated age1 recipient, shell=False
            [age_exe, "-r", recipient, "-o", str(tmp_age)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc.stdin is None:
            raise FmcBackupError("Failed to open stdin pipe to age subprocess")
        with sftp.open(remote_file, "rb") as remote_handle:
            while True:
                chunk = remote_handle.read(_CHUNK_SIZE)
                if not chunk:
                    break
                bytes_read += len(chunk)
                if bytes_read > max_bytes:
                    raise FmcBackupError(
                        f"Remote backup stream exceeded GAI_FMC_BACKUP_MAX_GB limit ({max_bytes} bytes)"
                    )
                digest.update(chunk)
                try:
                    proc.stdin.write(chunk)
                except BrokenPipeError as exc:
                    raise FmcBackupError("age exited unexpectedly while reading backup stream") from exc

        proc.stdin.close()
        proc.stdin = None
        _stdout_data, stderr_data = proc.communicate(timeout=_AGE_SUBPROCESS_TIMEOUT_S)
        if proc.returncode != 0:
            err_msg = stderr_data.decode("utf-8", errors="replace").strip() or f"exit code {proc.returncode}"
            raise FmcBackupError(f"age encryption failed: {err_msg}")
        if not tmp_age.is_file():
            raise FmcBackupError("age did not produce the encrypted output file")
        os.chmod(tmp_age, 0o600)
        os.replace(tmp_age, dest_age)
        return digest.hexdigest()
    except BaseException:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        tmp_age.unlink(missing_ok=True)
        raise


def check_one_fmc_backup(
    target: FmcBackupTarget,
    *,
    known_hosts: Path = DEFAULT_KNOWN_HOSTS,
    store_dir: Path = DEFAULT_STORE_DIR,
    max_gb: float = DEFAULT_MAX_GB,
    age_recipient: str | None = None,
    dry_run: bool = False,
    now: datetime.datetime | None = None,
    credential: Credential | None = None,
    sftp_factory: Callable[[FmcBackupTarget, Credential, Path], Any] | None = None,
    age_bin: str | None = None,
    connect_timeout_s: float | None = None,
    connect_retries: int | None = None,
) -> FmcBackupCheckResult:
    """Check one FMC's remote SFTP backup directory and optionally stream-encrypt newest archive."""
    check_now = now or datetime.datetime.now(datetime.UTC)
    cred = credential
    try:
        if sftp_factory is None:
            if cred is None:
                cred = get_credential(target.cred_ref)
            settings = get_settings()
            timeout_s = (
                connect_timeout_s
                if connect_timeout_s is not None
                else settings.gai_driver_connect_timeout_s
            )
            retries = (
                connect_retries if connect_retries is not None else settings.gai_driver_connect_retries
            )
            session_ctx: Any = _ParamikoSftpSession(
                target,
                cred,
                known_hosts,
                connect_timeout_s=timeout_s,
                retries=retries,
            )
        else:
            if cred is None:
                cred = Credential(username="mock", password="")
            session_ctx = sftp_factory(target, cred, known_hosts)

        with session_ctx as sftp:
            entries = list(sftp.listdir_attr(target.path))
            newest = select_newest_backup(entries)
            if newest is None:
                return FmcBackupCheckResult(
                    fmc=target.ref,
                    status="missing",
                    max_age_hours=target.max_age_h,
                    note=f"No matching *.tar or *.tar.gz backup found in {target.path}",
                )

            remote_name = str(newest.filename)
            remote_size = int(getattr(newest, "st_size", 0) or 0)
            raw_mtime = getattr(newest, "st_mtime", None)
            if raw_mtime is None:
                raise FmcBackupError(f"Remote backup {remote_name} has no mtime")
            mtime = datetime.datetime.fromtimestamp(float(raw_mtime), tz=datetime.UTC)
            age_hours = max(0.0, (check_now - mtime).total_seconds() / 3600.0)
            status: Literal["ok", "stale"] = "stale" if age_hours > target.max_age_h else "ok"

            if dry_run:
                return FmcBackupCheckResult(
                    fmc=target.ref,
                    status=status,
                    name=remote_name,
                    size=remote_size,
                    mtime=mtime,
                    age_hours=age_hours,
                    max_age_hours=target.max_age_h,
                    copied=False,
                    note="dry-run: list only, not copied",
                )

            recipient_clean = (age_recipient or "").strip()
            if not recipient_clean:
                return FmcBackupCheckResult(
                    fmc=target.ref,
                    status=status,
                    name=remote_name,
                    size=remote_size,
                    mtime=mtime,
                    age_hours=age_hours,
                    max_age_hours=target.max_age_h,
                    copied=False,
                    note="not copied: GAI_BACKUP_AGE_RECIPIENT is not set",
                )

            validated_recipient = _validate_age_recipient(recipient_clean)
            fmc_dir = store_dir / sanitise_dir_segment(target.ref)
            dest_age = fmc_dir / f"{remote_name}.age"
            dest_meta = fmc_dir / f"{remote_name}.age.meta.json"

            existing_sha = _read_existing_stored_meta(dest_age, dest_meta, remote_name, remote_size)
            if existing_sha is not None:
                return FmcBackupCheckResult(
                    fmc=target.ref,
                    status=status,
                    name=remote_name,
                    size=remote_size,
                    mtime=mtime,
                    sha256=existing_sha,
                    stored_path=str(dest_age),
                    age_hours=age_hours,
                    max_age_hours=target.max_age_h,
                    copied=False,
                    note="already stored (same name and size)",
                )

            max_bytes = int(max_gb * 1024 * 1024 * 1024)
            if remote_size > max_bytes:
                raise FmcBackupError(
                    f"Remote backup {remote_name} ({remote_size} bytes) exceeds "
                    f"GAI_FMC_BACKUP_MAX_GB ({max_gb} GiB)"
                )

            probe_dir = _nearest_existing_dir(fmc_dir)
            free_bytes = shutil.disk_usage(probe_dir).free
            required_bytes = remote_size + max(4096, remote_size // 100)
            if free_bytes < required_bytes:
                raise FmcBackupError(
                    f"Insufficient free space in {probe_dir}: "
                    f"{free_bytes} bytes free, {required_bytes} bytes required"
                )

            sha256_digest = _stream_sftp_to_age(
                sftp,
                remote_file=_remote_join(target.path, remote_name),
                remote_size=remote_size,
                max_bytes=max_bytes,
                dest_age=dest_age,
                recipient=validated_recipient,
                age_bin=age_bin,
            )
            _write_meta_atomic(
                dest_meta,
                {
                    "fmc": target.ref,
                    "name": remote_name,
                    "size": remote_size,
                    "mtime": mtime.isoformat(),
                    "sha256": sha256_digest,
                    "stored_path": str(dest_age),
                    "copied_at": check_now.isoformat(),
                },
            )
            return FmcBackupCheckResult(
                fmc=target.ref,
                status=status,
                name=remote_name,
                size=remote_size,
                mtime=mtime,
                sha256=sha256_digest,
                stored_path=str(dest_age),
                age_hours=age_hours,
                max_age_hours=target.max_age_h,
                copied=True,
                note="copied and age-encrypted",
            )
    except (
        FmcBackupError,
        SecretError,
        paramiko.SSHException,
        OSError,
        subprocess.SubprocessError,
        ValueError,
    ) as exc:
        err_prefix = (
            "SFTP host key verification failed: "
            if isinstance(exc, paramiko.BadHostKeyException)
            else ""
        )
        try:
            exc_text = str(exc)
        except Exception:  # noqa: BLE001 - paramiko BadHostKeyException.__str__ fails if keys are None
            exc_text = "host key mismatch"
        return FmcBackupCheckResult(
            fmc=target.ref,
            status="failed",
            max_age_hours=target.max_age_h,
            error=sanitise_backup_error(f"{err_prefix}{type(exc).__name__}: {exc_text}", cred),
        )


def _to_device_result(item: FmcBackupCheckResult) -> DeviceResult:
    changes: list[str] = []
    if item.name is not None:
        changes.append(f"name={item.name}")
    if item.size is not None:
        changes.append(f"size={item.size}")
    if item.mtime is not None:
        changes.append(f"mtime={item.mtime.isoformat()}")
    if item.age_hours is not None:
        changes.append(f"age_hours={item.age_hours:.2f}")
    if item.sha256 is not None:
        changes.append(f"sha256={item.sha256}")
    if item.stored_path is not None:
        changes.append(f"stored_path={item.stored_path}")
    if item.note:
        changes.append(item.note)

    error = item.error
    if error is None and item.status == "stale" and item.age_hours is not None:
        error = f"backup age {item.age_hours:.2f}h exceeds threshold {item.max_age_hours:g}h"
    elif error is None and item.status == "missing":
        error = item.note or "no matching backup file found"

    return DeviceResult(
        device=item.fmc,
        status=item.status,
        changes=changes,
        error=error,
    )


def default_metrics_path(env: Mapping[str, str] | None = None) -> tuple[Path, bool]:
    """Return ``(metrics_file_path, explicitly_configured)`` from environment variables."""
    environ = os.environ if env is None else env
    explicit_file = (environ.get("GAI_FMC_BACKUP_METRICS_FILE") or "").strip()
    if explicit_file:
        return Path(explicit_file), True
    jobs_dir = (environ.get("GAI_JOBS") or "").strip()
    if jobs_dir:
        return Path(jobs_dir) / "metrics" / DEFAULT_METRICS_FILENAME, True
    return Path("/var/lib/gai-jobs/metrics") / DEFAULT_METRICS_FILENAME, False


def run_fmc_backup_check_batch(
    targets: Sequence[FmcBackupTarget],
    *,
    pre_results: Sequence[FmcBackupCheckResult] = (),
    known_hosts: Path | None = None,
    store_dir: Path | None = None,
    max_gb: float | None = None,
    age_recipient: str | None = None,
    dry_run: bool = False,
    metrics_file: Path | None = None,
    merge_metrics: bool = False,
    metrics_required: bool = False,
    now: datetime.datetime | None = None,
    sftp_factory: Callable[[FmcBackupTarget, Credential, Path], Any] | None = None,
    age_bin: str | None = None,
    env: Mapping[str, str] | None = None,
) -> FmcBackupCheckRunResult:
    """Check all configured FMCs with per-FMC error isolation and optional Prometheus metrics."""
    started = datetime.datetime.now(datetime.UTC)
    environ = os.environ if env is None else env

    kh_path = known_hosts or Path(
        (environ.get("GAI_FMC_BACKUP_KNOWN_HOSTS") or "").strip() or str(DEFAULT_KNOWN_HOSTS)
    )
    st_dir = store_dir or Path(
        (environ.get("GAI_FMC_BACKUP_STORE") or "").strip() or str(DEFAULT_STORE_DIR)
    )
    resolved_max_gb = (
        max_gb
        if max_gb is not None
        else _parse_positive_float(
            environ.get("GAI_FMC_BACKUP_MAX_GB"),
            DEFAULT_MAX_GB,
            "GAI_FMC_BACKUP_MAX_GB",
        )
    )
    recipient = age_recipient if age_recipient is not None else environ.get("GAI_BACKUP_AGE_RECIPIENT")

    backups: list[FmcBackupCheckResult] = list(pre_results)
    for target in targets:
        backups.append(
            check_one_fmc_backup(
                target,
                known_hosts=kh_path,
                store_dir=st_dir,
                max_gb=resolved_max_gb,
                age_recipient=recipient,
                dry_run=dry_run,
                now=now,
                sftp_factory=sftp_factory,
                age_bin=age_bin,
            )
        )

    device_results = [_to_device_result(item) for item in backups]
    if not device_results:
        device_results.append(
            DeviceResult(
                device="fmc-backup",
                status="skipped",
                changes=["no GAI_FMC_BACKUP_<FMCREF>_HOST configured"],
            )
        )

    if not dry_run and backups:
        target_metrics_path = metrics_file
        required = metrics_required
        if target_metrics_path is None:
            target_metrics_path, required = default_metrics_path(environ)
        metric_entries = [
            {
                "fmc": item.fmc,
                "status": item.status,
                "age_hours": item.age_hours,
                "max_age_hours": item.max_age_hours,
            }
            for item in backups
        ]
        try:
            write_fmc_backup_metrics(
                target_metrics_path,
                metric_entries,
                merge_existing=merge_metrics,
            )
        except OSError as exc:
            if required:
                raise FmcBackupError(
                    f"Failed writing FMC backup metrics to {target_metrics_path}: {exc}"
                ) from exc
            logger.warning(
                "Could not write FMC backup metrics to %s: %s",
                target_metrics_path,
                exc,
            )

    return FmcBackupCheckRunResult(
        collector="fmc-system-backup-check",
        started_at=started,
        finished_at=datetime.datetime.now(datetime.UTC),
        results=device_results,
        backups=backups,
    )


__all__ = [
    "DEFAULT_KNOWN_HOSTS",
    "DEFAULT_MAX_AGE_H",
    "DEFAULT_MAX_GB",
    "DEFAULT_METRICS_FILENAME",
    "DEFAULT_PORT",
    "DEFAULT_STORE_DIR",
    "FmcBackupCheckResult",
    "FmcBackupCheckRunResult",
    "FmcBackupError",
    "FmcBackupTarget",
    "SftpClientProtocol",
    "check_one_fmc_backup",
    "default_metrics_path",
    "is_fmc_backup_filename",
    "resolve_fmc_backup_targets",
    "run_fmc_backup_check_batch",
    "sanitise_backup_error",
    "select_newest_backup",
]
