"""Run recording models and sinks (`SpoolRecorder` on host, `DbRecorder` in worker/recorder)."""
from __future__ import annotations

import contextlib
import datetime
import hashlib
import os
import threading
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any, Literal, Protocol

import psycopg
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from gai.logging import get_logger, redact_text
from gai.results import RunResult
from gai.worker.models import ValkeyStepEvent
from gai.worker.valkey_pub import NullStepPublisher, StepPublisher, channel_for_run

logger = get_logger("gai.runs")

RunKind = Literal["fcr_inbox", "fcr_device", "netbox_sync", "script"]
RunStatus = Literal["ok", "partial", "failed", "cancelled"]
RunTrigger = Literal["timer", "portal", "cli"]
StepStatus = Literal["ok", "partial", "failed", "skipped", "cancelled"]
ArtifactKind = Literal[
    "config",
    "rollback",
    "review",
    "evidence",
    "summary",
    "trace",
    "check",
    "discovery",
    "log",
]

MAX_SPOOL_LINE_BYTES = 64 * 1024
MAX_SPOOL_FILE_BYTES = 64 * 1024 * 1024
SPOOL_DONE_RETENTION_DAYS = 7
DEFAULT_SPOOL_DIR = Path("/var/lib/gai-jobs/runs-spool")


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def _utc_iso(ts: datetime.datetime | None = None) -> str:
    dt = (ts or _utc_now()).astimezone(datetime.UTC)
    return dt.isoformat().replace("+00:00", "Z")


def _redact_obj(value: Any) -> Any:
    """Recursively redact secrets inside JSON payloads before spooling or storing."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [_redact_obj(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _redact_obj(v) for k, v in value.items()}
    return value


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def run_status_from_result(result: RunResult) -> RunStatus:
    """Map a script RunResult exit state onto a terminal gai.runs status."""
    if result.cancelled:
        return "cancelled"
    code = result.exit_code()
    if code == 0:
        return "ok"
    if code == 2:
        return "partial"
    return "failed"


def _parse_uuid(value: str | uuid.UUID, *, label: str = "run_id") -> uuid.UUID:
    if isinstance(value, uuid.UUID):
        return value
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a UUID string")
    return uuid.UUID(value.strip())


def _resolve_trigger(explicit: RunTrigger | None = None) -> RunTrigger:
    if explicit is not None:
        return explicit
    raw = os.environ.get("GAI_RUN_TRIGGER", "").strip()
    if raw in ("timer", "portal", "cli"):
        return raw  # type: ignore[return-value]
    return "cli"


def _parent_run_id_from_env() -> str | None:
    raw = os.environ.get("GAI_PARENT_RUN_ID", "").strip()
    if not raw:
        return None
    try:
        return str(uuid.UUID(raw))
    except ValueError:
        return None


def default_spool_recorder_from_env() -> SpoolRecorder | None:
    """Return a SpoolRecorder when GAI_RUNS_SPOOL_DIR is set, else None."""
    raw = os.environ.get("GAI_RUNS_SPOOL_DIR", "").strip()
    if not raw:
        return None
    return SpoolRecorder(Path(raw))


class RunOpenedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event: Literal["run_opened"] = "run_opened"
    run_id: uuid.UUID
    kind: RunKind
    trigger: RunTrigger
    actor: str = Field(min_length=1, max_length=256)
    started_at: datetime.datetime
    workflow_id: str | None = Field(default=None, max_length=256)
    parent_run_id: uuid.UUID | None = None
    fcr_id: int | None = None
    device_id: int | None = None
    collector_run_id: int | None = None
    recorded: bool = True


class StepStartedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event: Literal["step_started"] = "step_started"
    run_id: uuid.UUID
    step_no: int = Field(ge=1)
    title: str = Field(min_length=1, max_length=512)
    script: str = Field(min_length=1, max_length=256)
    command_line: str = Field(max_length=4096)
    started_at: datetime.datetime


class StepLineEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event: Literal["step_line"] = "step_line"
    run_id: uuid.UUID
    step_no: int | None = Field(default=None, ge=1)
    seq: int = Field(ge=1)
    logged_at: datetime.datetime
    text: str = Field(max_length=16384)
    script: str = Field(default="", max_length=256)


class StepFinishedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event: Literal["step_finished"] = "step_finished"
    run_id: uuid.UUID
    step_no: int = Field(ge=1)
    status: StepStatus
    finished_at: datetime.datetime
    result: dict[str, Any] = Field(default_factory=dict)


class ArtifactRegisteredEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event: Literal["artifact"] = "artifact"
    run_id: uuid.UUID
    kind: ArtifactKind
    path: str = Field(min_length=1, max_length=1024)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=0)
    created_at: datetime.datetime


class RunFinishedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event: Literal["run_finished"] = "run_finished"
    run_id: uuid.UUID
    status: RunStatus
    finished_at: datetime.datetime
    summary: dict[str, Any] = Field(default_factory=dict)
    collector_run_id: int | None = None
    fcr_id: int | None = None
    device_id: int | None = None


SpoolEvent = Annotated[
    RunOpenedEvent
    | StepStartedEvent
    | StepLineEvent
    | StepFinishedEvent
    | ArtifactRegisteredEvent
    | RunFinishedEvent,
    Field(discriminator="event"),
]
_SPOOL_EVENT_ADAPTER: TypeAdapter[SpoolEvent] = TypeAdapter(SpoolEvent)


def parse_spool_event(raw_line: str) -> SpoolEvent:
    """Parse and strictly validate one untrusted spool JSON line."""
    if len(raw_line.encode("utf-8")) > MAX_SPOOL_LINE_BYTES:
        raise ValueError(f"spool line exceeds {MAX_SPOOL_LINE_BYTES} bytes")
    return _SPOOL_EVENT_ADAPTER.validate_json(raw_line)


class RunRecorder(Protocol):
    """Unified run-event sink implemented by SpoolRecorder and DbRecorder."""

    def open_run(
        self,
        *,
        run_id: str | uuid.UUID | None = None,
        kind: RunKind,
        trigger: RunTrigger | None = None,
        actor: str,
        workflow_id: str | None = None,
        parent_run_id: str | uuid.UUID | None = None,
        fcr_id: int | None = None,
        device_id: int | None = None,
        collector_run_id: int | None = None,
        started_at: datetime.datetime | None = None,
        recorded: bool = True,
    ) -> str:
        ...

    def start_step(
        self,
        run_id: str | uuid.UUID,
        *,
        step_no: int,
        title: str,
        script: str,
        command_line: str,
        started_at: datetime.datetime | None = None,
    ) -> None:
        ...

    def record_line(
        self,
        run_id: str | uuid.UUID,
        *,
        step_no: int | None,
        seq: int,
        text: str,
        script: str = "",
        logged_at: datetime.datetime | None = None,
    ) -> None:
        ...

    def finish_step(
        self,
        run_id: str | uuid.UUID,
        *,
        step_no: int,
        status: StepStatus,
        result: dict[str, Any] | None = None,
        finished_at: datetime.datetime | None = None,
    ) -> None:
        ...

    def register_artifact(
        self,
        run_id: str | uuid.UUID,
        *,
        kind: ArtifactKind,
        path: str | Path,
        sha256: str | None = None,
        size: int | None = None,
        created_at: datetime.datetime | None = None,
    ) -> None:
        ...

    def finish_run(
        self,
        run_id: str | uuid.UUID,
        *,
        status: RunStatus,
        summary: dict[str, Any] | None = None,
        collector_run_id: int | None = None,
        fcr_id: int | None = None,
        device_id: int | None = None,
        finished_at: datetime.datetime | None = None,
    ) -> None:
        ...


class SpoolRecorder:
    """Append-only fsync JSON-lines recorder for host timer/CLI jobs with zero DB/Valkey secrets."""

    def __init__(self, spool_dir: Path | str = DEFAULT_SPOOL_DIR) -> None:
        self._spool_dir = Path(spool_dir)
        self._lock = threading.Lock()
        self._warned = False

    def _warn_once(self, message: str, exc: Exception) -> None:
        with self._lock:
            if self._warned:
                return
            self._warned = True
        logger.warning("%s: %s", message, redact_text(str(exc)))

    def _append_event(self, run_uuid: uuid.UUID, event: SpoolEvent) -> None:
        line = event.model_dump_json() + "\n"
        try:
            with self._lock:
                self._spool_dir.mkdir(parents=True, exist_ok=True)
                target = self._spool_dir / f"{run_uuid}.jsonl"
                with target.open("a", encoding="utf-8") as fh:
                    fh.write(line)
                    fh.flush()  # visible to gai-recorder at once (shared page cache)
                    # fsync only at run/step boundaries: an fsync per output line would slow long
                    # steps; a crash loses at most the last lines, never the run's structure.
                    if not isinstance(event, StepLineEvent):
                        os.fsync(fh.fileno())
        except OSError as exc:
            self._warn_once("Spool write failed; continuing without recording", exc)

    def open_run(
        self,
        *,
        run_id: str | uuid.UUID | None = None,
        kind: RunKind,
        trigger: RunTrigger | None = None,
        actor: str,
        workflow_id: str | None = None,
        parent_run_id: str | uuid.UUID | None = None,
        fcr_id: int | None = None,
        device_id: int | None = None,
        collector_run_id: int | None = None,
        started_at: datetime.datetime | None = None,
        recorded: bool = True,
    ) -> str:
        run_uuid = _parse_uuid(run_id) if run_id is not None else uuid.uuid4()
        parent_raw = parent_run_id if parent_run_id is not None else _parent_run_id_from_env()
        parent_uuid = _parse_uuid(parent_raw, label="parent_run_id") if parent_raw else None
        event = RunOpenedEvent(
            run_id=run_uuid,
            kind=kind,
            trigger=_resolve_trigger(trigger),
            actor=redact_text(actor)[:256] or "system",
            started_at=started_at or _utc_now(),
            workflow_id=workflow_id[:256] if workflow_id else None,
            parent_run_id=parent_uuid,
            fcr_id=fcr_id,
            device_id=device_id,
            collector_run_id=collector_run_id,
            recorded=recorded,
        )
        self._append_event(run_uuid, event)
        return str(run_uuid)

    def start_step(
        self,
        run_id: str | uuid.UUID,
        *,
        step_no: int,
        title: str,
        script: str,
        command_line: str,
        started_at: datetime.datetime | None = None,
    ) -> None:
        run_uuid = _parse_uuid(run_id)
        event = StepStartedEvent(
            run_id=run_uuid,
            step_no=step_no,
            title=redact_text(title)[:512] or script,
            script=script[:256],
            command_line=redact_text(command_line)[:4096],
            started_at=started_at or _utc_now(),
        )
        self._append_event(run_uuid, event)

    def record_line(
        self,
        run_id: str | uuid.UUID,
        *,
        step_no: int | None,
        seq: int,
        text: str,
        script: str = "",
        logged_at: datetime.datetime | None = None,
    ) -> None:
        run_uuid = _parse_uuid(run_id)
        safe_text = redact_text(text)[:16384]
        event = StepLineEvent(
            run_id=run_uuid,
            step_no=step_no,
            seq=seq,
            logged_at=logged_at or _utc_now(),
            text=safe_text,
            script=script[:256],
        )
        self._append_event(run_uuid, event)

    def finish_step(
        self,
        run_id: str | uuid.UUID,
        *,
        step_no: int,
        status: StepStatus,
        result: dict[str, Any] | None = None,
        finished_at: datetime.datetime | None = None,
    ) -> None:
        run_uuid = _parse_uuid(run_id)
        event = StepFinishedEvent(
            run_id=run_uuid,
            step_no=step_no,
            status=status,
            finished_at=finished_at or _utc_now(),
            result=_redact_obj(result or {}),
        )
        self._append_event(run_uuid, event)

    def register_artifact(
        self,
        run_id: str | uuid.UUID,
        *,
        kind: ArtifactKind,
        path: str | Path,
        sha256: str | None = None,
        size: int | None = None,
        created_at: datetime.datetime | None = None,
    ) -> None:
        run_uuid = _parse_uuid(run_id)
        p = Path(path)
        try:
            if sha256 is None or size is None:
                calc_sha, calc_size = _sha256_file(p)
                sha256 = sha256 or calc_sha
                size = calc_size if size is None else size
        except OSError as exc:
            self._warn_once("Could not hash artifact; continuing without recording artifact", exc)
            return
        event = ArtifactRegisteredEvent(
            run_id=run_uuid,
            kind=kind,
            path=str(p)[:1024],
            sha256=sha256.lower(),
            size=size,
            created_at=created_at or _utc_now(),
        )
        self._append_event(run_uuid, event)

    def finish_run(
        self,
        run_id: str | uuid.UUID,
        *,
        status: RunStatus,
        summary: dict[str, Any] | None = None,
        collector_run_id: int | None = None,
        fcr_id: int | None = None,
        device_id: int | None = None,
        finished_at: datetime.datetime | None = None,
    ) -> None:
        run_uuid = _parse_uuid(run_id)
        event = RunFinishedEvent(
            run_id=run_uuid,
            status=status,
            finished_at=finished_at or _utc_now(),
            summary=_redact_obj(summary or {}),
            collector_run_id=collector_run_id,
            fcr_id=fcr_id,
            device_id=device_id,
        )
        self._append_event(run_uuid, event)


class DbRecorder:
    """PostgreSQL + Valkey run recorder using least-privilege ``gai_worker`` grants."""

    def __init__(
        self,
        database_url: str,
        *,
        publisher: StepPublisher | None = None,
        raise_on_db_error: bool = False,
    ) -> None:
        self._database_url = database_url
        self._publisher = publisher or NullStepPublisher()
        self._raise_on_db_error = raise_on_db_error
        self._lock = threading.Lock()
        self._warned_db = False
        self._warned_valkey = False
        # One long-lived connection (not one per event): a step can print thousands of lines.
        self._conn: psycopg.Connection[Any] | None = None
        self._conn_lock = threading.Lock()

    @contextlib.contextmanager
    def _tx(self) -> Iterator[psycopg.Connection[Any]]:
        """Run one transaction on the shared connection, reconnecting after a connection failure."""
        with self._conn_lock:
            if self._conn is None or self._conn.closed:
                self._conn = psycopg.connect(
                    self._database_url.replace("postgresql+psycopg://", "postgresql://"),
                    autocommit=True,
                )
            conn = self._conn
            try:
                with conn.transaction():
                    yield conn
            except (psycopg.OperationalError, psycopg.InterfaceError):
                with contextlib.suppress(Exception):
                    conn.close()
                self._conn = None
                raise

    def close(self) -> None:
        """Close the shared database connection, if open."""
        with self._conn_lock:
            if self._conn is not None:
                with contextlib.suppress(Exception):
                    self._conn.close()
                self._conn = None

    def _handle_db_error(self, msg: str, exc: Exception) -> None:
        if self._raise_on_db_error:
            raise exc
        with self._lock:
            if self._warned_db:
                return
            self._warned_db = True
        logger.warning("%s: %s", msg, redact_text(str(exc)))

    def _safe_publish(self, run_uuid: uuid.UUID, event: ValkeyStepEvent) -> None:
        try:
            ch = channel_for_run(str(run_uuid))
            self._publisher.publish(ch, event)
        except Exception as exc:  # noqa: BLE001 - Valkey failures never block DB writes or jobs
            with self._lock:
                already_warned = self._warned_valkey
                self._warned_valkey = True
            if not already_warned:
                logger.warning("Valkey step publish failed: %s", redact_text(str(exc)))

    def open_run(
        self,
        *,
        run_id: str | uuid.UUID | None = None,
        kind: RunKind,
        trigger: RunTrigger | None = None,
        actor: str,
        workflow_id: str | None = None,
        parent_run_id: str | uuid.UUID | None = None,
        fcr_id: int | None = None,
        device_id: int | None = None,
        collector_run_id: int | None = None,
        started_at: datetime.datetime | None = None,
        recorded: bool = True,
    ) -> str:
        run_uuid = _parse_uuid(run_id) if run_id is not None else uuid.uuid4()
        parent_raw = parent_run_id if parent_run_id is not None else _parent_run_id_from_env()
        parent_uuid = _parse_uuid(parent_raw, label="parent_run_id") if parent_raw else None
        trig = _resolve_trigger(trigger)
        safe_actor = redact_text(actor)[:256] or "system"
        ts = started_at or _utc_now()
        try:
            with self._tx() as conn:
                conn.execute(
                    """
                    INSERT INTO gai.runs (
                      id, workflow_id, kind, parent_run_id, fcr_id, device_id,
                      started_at, status, trigger, actor, collector_run_id, recorded
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, 'running', %s, %s, %s, %s)
                    ON CONFLICT (id) DO NOTHING
                    """,
                    (
                        run_uuid,
                        workflow_id,
                        kind,
                        parent_uuid,
                        fcr_id,
                        device_id,
                        ts,
                        trig,
                        safe_actor,
                        collector_run_id,
                        recorded,
                    ),
                )
        except Exception as exc:  # noqa: BLE001
            self._handle_db_error("DbRecorder.open_run failed", exc)
        return str(run_uuid)

    def start_step(
        self,
        run_id: str | uuid.UUID,
        *,
        step_no: int,
        title: str,
        script: str,
        command_line: str,
        started_at: datetime.datetime | None = None,
    ) -> None:
        run_uuid = _parse_uuid(run_id)
        ts = started_at or _utc_now()
        safe_title = redact_text(title)[:512] or script
        safe_cmd = redact_text(command_line)[:4096]
        try:
            with self._tx() as conn:
                row = conn.execute(
                    "SELECT status FROM gai.runs WHERE id = %s",
                    (run_uuid,),
                ).fetchone()
                if row is None or row[0] != "running":
                    return
                conn.execute(
                    """
                    INSERT INTO gai.run_steps (
                      run_id, step_no, title, script, command_line, started_at, status
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, 'running')
                    ON CONFLICT (run_id, step_no) DO NOTHING
                    """,
                    (run_uuid, step_no, safe_title, script[:256], safe_cmd, ts),
                )
        except Exception as exc:  # noqa: BLE001
            self._handle_db_error("DbRecorder.start_step failed", exc)

    def record_line(
        self,
        run_id: str | uuid.UUID,
        *,
        step_no: int | None,
        seq: int,
        text: str,
        script: str = "",
        logged_at: datetime.datetime | None = None,
    ) -> None:
        run_uuid = _parse_uuid(run_id)
        ts = logged_at or _utc_now()
        safe_text = redact_text(text)[:16384]
        inserted = False
        try:
            with self._tx() as conn:
                row = conn.execute(
                    "SELECT status FROM gai.runs WHERE id = %s",
                    (run_uuid,),
                ).fetchone()
                if row is None or row[0] != "running":
                    return

                step_id: int | None = None
                if step_no is not None:
                    step_row = conn.execute(
                        "SELECT id FROM gai.run_steps WHERE run_id = %s AND step_no = %s",
                        (run_uuid, step_no),
                    ).fetchone()
                    if step_row is not None:
                        step_id = int(step_row[0])

                max_row = conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) FROM gai.run_step_lines WHERE run_id = %s",
                    (run_uuid,),
                ).fetchone()
                current_max = int(max_row[0]) if max_row else 0
                if seq <= current_max:
                    return
                if seq != current_max + 1:
                    raise ValueError(
                        f"run_step_lines.seq must be contiguous ({current_max + 1}, got {seq}) "
                        f"for run {run_uuid}"
                    )

                conn.execute(
                    """
                    INSERT INTO gai.run_step_lines (run_id, step_id, seq, logged_at, text)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (run_uuid, step_id, seq, ts, safe_text),
                )
                inserted = True
        except Exception as exc:  # noqa: BLE001
            self._handle_db_error("DbRecorder.record_line failed", exc)
            return

        if inserted:
            self._safe_publish(
                run_uuid,
                ValkeyStepEvent(
                    seq=seq,
                    type="line",
                    run_id=str(run_uuid),
                    attempt=1,
                    script=script[:128],
                    ts=_utc_iso(ts),
                    text=safe_text,
                ),
            )

    def append_line(
        self,
        run_id: str | uuid.UUID,
        *,
        step_no: int | None,
        text: str,
        script: str = "",
        logged_at: datetime.datetime | None = None,
    ) -> int | None:
        """Atomically append a redacted line using DB trigger gap-free ``seq`` assignment."""
        run_uuid = _parse_uuid(run_id)
        ts = logged_at or _utc_now()
        safe_text = redact_text(text)[:16384]
        assigned_seq: int | None = None
        try:
            with self._tx() as conn:
                row = conn.execute(
                    "SELECT status FROM gai.runs WHERE id = %s",
                    (run_uuid,),
                ).fetchone()
                if row is None or row[0] != "running":
                    return None

                step_id: int | None = None
                if step_no is not None:
                    step_row = conn.execute(
                        "SELECT id FROM gai.run_steps WHERE run_id = %s AND step_no = %s",
                        (run_uuid, step_no),
                    ).fetchone()
                    if step_row is not None:
                        step_id = int(step_row[0])

                ins = conn.execute(
                    """
                    INSERT INTO gai.run_step_lines (run_id, step_id, seq, logged_at, text)
                    VALUES (%s, %s, NULL, %s, %s)
                    RETURNING seq
                    """,
                    (run_uuid, step_id, ts, safe_text),
                ).fetchone()
                if ins is not None:
                    assigned_seq = int(ins[0])
        except Exception as exc:  # noqa: BLE001
            self._handle_db_error("DbRecorder.append_line failed", exc)
            return None

        if assigned_seq is not None:
            self._safe_publish(
                run_uuid,
                ValkeyStepEvent(
                    seq=assigned_seq,
                    type="line",
                    run_id=str(run_uuid),
                    attempt=1,
                    script=script[:128],
                    ts=_utc_iso(ts),
                    text=safe_text,
                ),
            )
        return assigned_seq

    def finish_step(
        self,
        run_id: str | uuid.UUID,
        *,
        step_no: int,
        status: StepStatus,
        result: dict[str, Any] | None = None,
        finished_at: datetime.datetime | None = None,
    ) -> None:
        run_uuid = _parse_uuid(run_id)
        ts = finished_at or _utc_now()
        safe_res = _redact_obj(result or {})
        try:
            with self._tx() as conn:
                row = conn.execute(
                    "SELECT status FROM gai.runs WHERE id = %s",
                    (run_uuid,),
                ).fetchone()
                if row is None or row[0] != "running":
                    return
                conn.execute(
                    """
                    UPDATE gai.run_steps
                       SET status = %s,
                           finished_at = %s,
                           result = %s
                     WHERE run_id = %s
                       AND step_no = %s
                       AND status = 'running'
                    """,
                    (status, ts, Jsonb(safe_res), run_uuid, step_no),
                )
        except Exception as exc:  # noqa: BLE001
            self._handle_db_error("DbRecorder.finish_step failed", exc)

    def register_artifact(
        self,
        run_id: str | uuid.UUID,
        *,
        kind: ArtifactKind,
        path: str | Path,
        sha256: str | None = None,
        size: int | None = None,
        created_at: datetime.datetime | None = None,
    ) -> None:
        run_uuid = _parse_uuid(run_id)
        p = Path(path)
        ts = created_at or _utc_now()
        try:
            if sha256 is None or size is None:
                calc_sha, calc_size = _sha256_file(p)
                sha256 = sha256 or calc_sha
                size = calc_size if size is None else size
        except OSError as exc:
            logger.warning("Could not hash artifact %s: %s", p, redact_text(str(exc)))
            return
        try:
            with self._tx() as conn:
                row = conn.execute(
                    "SELECT status FROM gai.runs WHERE id = %s",
                    (run_uuid,),
                ).fetchone()
                if row is None or row[0] != "running":
                    return
                conn.execute(
                    """
                    INSERT INTO gai.artifacts (run_id, kind, path, sha256, size, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (run_id, path) DO NOTHING
                    """,
                    (run_uuid, kind, str(p)[:1024], sha256.lower(), size, ts),
                )
        except Exception as exc:  # noqa: BLE001
            self._handle_db_error("DbRecorder.register_artifact failed", exc)

    def finish_run(
        self,
        run_id: str | uuid.UUID,
        *,
        status: RunStatus,
        summary: dict[str, Any] | None = None,
        collector_run_id: int | None = None,
        fcr_id: int | None = None,
        device_id: int | None = None,
        finished_at: datetime.datetime | None = None,
    ) -> None:
        run_uuid = _parse_uuid(run_id)
        ts = finished_at or _utc_now()
        safe_summary = _redact_obj(summary or {})
        finished_now = False
        next_seq = 1
        try:
            with self._tx() as conn:
                row = conn.execute(
                    "SELECT status FROM gai.runs WHERE id = %s FOR UPDATE",
                    (run_uuid,),
                ).fetchone()
                if row is None or row[0] != "running":
                    return
                max_row = conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) FROM gai.run_step_lines WHERE run_id = %s",
                    (run_uuid,),
                ).fetchone()
                next_seq = (int(max_row[0]) if max_row else 0) + 1
                conn.execute(
                    """
                    UPDATE gai.runs
                       SET status = %s,
                           finished_at = %s,
                           summary = %s,
                           collector_run_id = COALESCE(%s, collector_run_id),
                           fcr_id = COALESCE(%s, fcr_id),
                           device_id = COALESCE(%s, device_id)
                     WHERE id = %s
                       AND status = 'running'
                    """,
                    (status, ts, Jsonb(safe_summary), collector_run_id, fcr_id, device_id, run_uuid),
                )
                finished_now = True
        except Exception as exc:  # noqa: BLE001
            self._handle_db_error("DbRecorder.finish_run failed", exc)
            return

        if finished_now:
            self._safe_publish(
                run_uuid,
                ValkeyStepEvent(
                    seq=next_seq,
                    type="result",
                    run_id=str(run_uuid),
                    attempt=1,
                    script="",
                    ts=_utc_iso(ts),
                    text="",
                    ok=status in ("ok", "partial"),
                    exit_code=0 if status == "ok" else (2 if status == "partial" else 1),
                ),
            )
