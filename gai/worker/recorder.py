"""Spool tailer daemon (`python -m gai.worker.recorder`) replaying host run logs to DB and Valkey."""
from __future__ import annotations

import contextlib
import datetime
import logging
import os
import shutil
import signal
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

import psycopg
from prometheus_client import REGISTRY, CollectorRegistry, Counter, Gauge, make_wsgi_app
from pydantic import BaseModel, Field

from gai.logging import configure_logging, get_logger, redact_text, register_secret
from gai.runs import (
    DEFAULT_SPOOL_DIR,
    MAX_SPOOL_FILE_BYTES,
    MAX_SPOOL_LINE_BYTES,
    SPOOL_DONE_RETENTION_DAYS,
    ArtifactRegisteredEvent,
    DbRecorder,
    RunFinishedEvent,
    RunOpenedEvent,
    RunRecorder,
    StepFinishedEvent,
    StepLineEvent,
    StepStartedEvent,
    parse_spool_event,
)
from gai.worker.valkey_pub import NullStepPublisher, StepPublisher, ValkeyStepPublisher

logger = get_logger("gai.worker.recorder")


class RecorderMetrics:
    """Prometheus metrics for the host run-spool recorder service."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry or CollectorRegistry()
        self.events_total = Counter(
            "gai_recorder_events_total",
            "Total spool run events replayed by event kind",
            ["event"],
            registry=self.registry,
        )
        self.errors_total = Counter(
            "gai_recorder_errors_total",
            "Total spool recorder errors or quarantined files by reason",
            ["reason"],
            registry=self.registry,
        )
        self.spool_backlog = Gauge(
            "gai_recorder_spool_backlog",
            "Pending spool files awaiting completion in runs-spool",
            registry=self.registry,
        )
        self.heartbeat_timestamp_seconds = Gauge(
            "gai_recorder_heartbeat_timestamp_seconds",
            "Unix timestamp of the latest gai-recorder heartbeat",
            registry=self.registry,
        )
        for ev_name in (
            "run_opened",
            "step_started",
            "step_line",
            "step_finished",
            "artifact",
            "run_finished",
        ):
            self.events_total.labels(event=ev_name)
        for err_reason in ("malformed", "oversized", "db_error"):
            self.errors_total.labels(reason=err_reason)

    def record_heartbeat(self, ts: float | None = None) -> None:
        self.heartbeat_timestamp_seconds.set(time.time() if ts is None else ts)


class _QuietHandler(WSGIRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return None


def _start_metrics_server(port: int, metrics: RecorderMetrics) -> tuple[WSGIServer, threading.Thread]:
    app = make_wsgi_app(metrics.registry)
    httpd = make_server("0.0.0.0", port, app, handler_class=_QuietHandler)  # noqa: S104 - compose internal metrics
    thread = threading.Thread(target=httpd.serve_forever, daemon=True, name="gai-recorder-metrics")
    thread.start()
    return httpd, thread


# A host job that is killed (OOM, reboot, systemd timeout) never writes run_finished. The longest
# timer job is allowed 3 h (gai-fcr-inbox TimeoutStartSec), so 4 h with no new output means it is gone.
STALE_RUN_HOURS = 4.0


class RecorderSettings(BaseModel):
    """Runtime settings loaded from environment variables for ``gai-recorder``."""

    database_url: str | None = None
    valkey_host: str | None = None
    valkey_port: int = 6379
    valkey_db: int = 0
    valkey_password: str | None = None
    spool_dir: Path = DEFAULT_SPOOL_DIR
    poll_interval_seconds: float = Field(default=0.2, gt=0.02, le=0.25)
    done_retention_days: int = Field(default=SPOOL_DONE_RETENTION_DAYS, ge=1, le=365)
    heartbeat_file: Path = Field(
        default_factory=lambda: Path(tempfile.gettempdir()) / "gai-recorder-heartbeat"
    )
    metrics_port: int = 9103
    stale_hours: float = Field(default=STALE_RUN_HOURS, gt=0, le=168)

    @classmethod
    def from_env(cls) -> RecorderSettings:
        hb_raw = os.environ.get("GAI_RECORDER_HEARTBEAT_FILE", "").strip()
        spool_raw = os.environ.get("GAI_RUNS_SPOOL_DIR", "").strip()
        host_raw = os.environ.get("GAI_VALKEY_HOST", "").strip()
        return cls(
            database_url=os.environ.get("GAI_DATABASE_URL"),
            valkey_host=host_raw or None,
            valkey_port=int(os.environ.get("GAI_VALKEY_PORT", "6379")),
            valkey_db=int(os.environ.get("GAI_VALKEY_DB", "0")),
            valkey_password=os.environ.get("GAI_VALKEY_PASSWORD"),
            spool_dir=Path(spool_raw) if spool_raw else DEFAULT_SPOOL_DIR,
            poll_interval_seconds=float(os.environ.get("GAI_RECORDER_POLL_SECONDS", "0.2")),
            done_retention_days=int(
                os.environ.get("GAI_RECORDER_RETENTION_DAYS", str(SPOOL_DONE_RETENTION_DAYS))
            ),
            heartbeat_file=(
                Path(hb_raw) if hb_raw else Path(tempfile.gettempdir()) / "gai-recorder-heartbeat"
            ),
            metrics_port=int(os.environ.get("GAI_RECORDER_METRICS_PORT", "9103")),
            stale_hours=float(os.environ.get("GAI_RECORDER_STALE_HOURS", str(STALE_RUN_HOURS))),
        )


@dataclass
class _FileCursor:
    offset: int = 0
    done: bool = False
    skipped: bool = False
    fk_retries: int = 0
    last_db_warn_ts: float = field(default=0.0)


def _spool_sort_key(path: Path) -> tuple[int, str, str]:
    """Order top-level parent runs before child runs, and oldest started_at first."""
    try:
        with path.open("rb") as fh:
            first = fh.readline(4096)
        if first.endswith(b"\n"):
            ev = parse_spool_event(first.decode("utf-8", errors="replace").rstrip("\r\n"))
            if isinstance(ev, RunOpenedEvent):
                return (1 if ev.parent_run_id is not None else 0, ev.started_at.isoformat(), path.name)
    except Exception as exc:  # noqa: BLE001 - malformed files will be handled cleanly by _process_file
        logger.debug("Unparsed spool header for %s during sort: %s", path.name, redact_text(str(exc)))
    try:
        return (2, f"{path.stat().st_mtime:020.6f}", path.name)
    except OSError:
        return (2, "", path.name)


class SpoolTailer:
    """Tails host run spool JSONL files, validates untrusted events, and replays into DbRecorder."""

    def __init__(
        self,
        spool_dir: Path,
        sink: RunRecorder,
        *,
        poll_interval_seconds: float = 0.2,
        max_line_bytes: int = MAX_SPOOL_LINE_BYTES,
        max_file_bytes: int = MAX_SPOOL_FILE_BYTES,
        done_retention_days: int = SPOOL_DONE_RETENTION_DAYS,
        metrics: RecorderMetrics | None = None,
        stale_seconds: float = STALE_RUN_HOURS * 3600,
    ) -> None:
        self._stale_seconds = stale_seconds
        self._spool_dir = Path(spool_dir)
        self._sink = sink
        self._poll_interval_seconds = min(0.25, max(0.02, poll_interval_seconds))
        self._max_line_bytes = max_line_bytes
        self._max_file_bytes = max_file_bytes
        self._done_retention_days = done_retention_days
        self._metrics = metrics
        self._cursors: dict[Path, _FileCursor] = {}

    @property
    def _done_dir(self) -> Path:
        return self._spool_dir / "done"

    @property
    def _failed_dir(self) -> Path:
        return self._spool_dir / "failed"

    def _quarantine(self, path: Path, cursor: _FileCursor, reason: str, metric_reason: str) -> None:
        cursor.skipped = True
        if self._metrics is not None:
            self._metrics.errors_total.labels(reason=metric_reason).inc()
        logger.warning("Skipping spool file %s: %s", path.name, redact_text(reason))
        try:
            self._failed_dir.mkdir(parents=True, exist_ok=True)
            dest = self._failed_dir / path.name
            if dest.exists():
                stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%d%H%M%S")
                dest = self._failed_dir / f"{path.stem}_{stamp}{path.suffix}"
            shutil.move(str(path), dest)
            dest.with_name(dest.name + ".reason.txt").write_text(
                redact_text(reason).rstrip() + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("Could not move bad spool file %s: %s", path.name, redact_text(str(exc)))

    def _archive_done(self, path: Path, cursor: _FileCursor) -> None:
        cursor.done = True
        try:
            self._done_dir.mkdir(parents=True, exist_ok=True)
            dest = self._done_dir / path.name
            if dest.exists():
                dest.unlink()
            shutil.move(str(path), dest)
        except OSError as exc:
            logger.warning("Could not archive completed spool file %s: %s", path.name, redact_text(str(exc)))
        finally:
            self._cursors.pop(path, None)

    def _prune_old_archives(self) -> None:
        cutoff = time.time() - (self._done_retention_days * 86400)
        for folder in (self._done_dir, self._failed_dir):
            if not folder.is_dir():
                continue
            for p in folder.iterdir():
                if not p.is_file() or p.is_symlink():
                    continue
                try:
                    if p.stat().st_mtime < cutoff:
                        p.unlink(missing_ok=True)
                except OSError:
                    continue

    def _dispatch_event(self, raw_line: str, expected_run_id: uuid.UUID) -> bool:
        if len(raw_line.encode("utf-8")) > self._max_line_bytes:
            raise ValueError(f"spool line exceeds {self._max_line_bytes} bytes")
        ev = parse_spool_event(raw_line)
        if ev.run_id != expected_run_id:
            raise ValueError(f"event run_id {ev.run_id} does not match file {expected_run_id}")

        if isinstance(ev, RunOpenedEvent):
            self._sink.open_run(
                run_id=ev.run_id,
                kind=ev.kind,
                trigger=ev.trigger,
                actor=redact_text(ev.actor),
                workflow_id=ev.workflow_id,
                parent_run_id=ev.parent_run_id,
                fcr_id=ev.fcr_id,
                device_id=ev.device_id,
                collector_run_id=ev.collector_run_id,
                started_at=ev.started_at,
                recorded=ev.recorded,
            )
        elif isinstance(ev, StepStartedEvent):
            self._sink.start_step(
                ev.run_id,
                step_no=ev.step_no,
                title=redact_text(ev.title),
                script=ev.script,
                command_line=redact_text(ev.command_line),
                started_at=ev.started_at,
            )
        elif isinstance(ev, StepLineEvent):
            self._sink.record_line(
                ev.run_id,
                step_no=ev.step_no,
                seq=ev.seq,
                text=redact_text(ev.text),
                script=ev.script,
                logged_at=ev.logged_at,
            )
        elif isinstance(ev, StepFinishedEvent):
            self._sink.finish_step(
                ev.run_id,
                step_no=ev.step_no,
                status=ev.status,
                result=ev.result,
                finished_at=ev.finished_at,
            )
        elif isinstance(ev, ArtifactRegisteredEvent):
            self._sink.register_artifact(
                ev.run_id,
                kind=ev.kind,
                path=ev.path,
                sha256=ev.sha256,
                size=ev.size,
                created_at=ev.created_at,
            )
        elif isinstance(ev, RunFinishedEvent):
            self._sink.finish_run(
                ev.run_id,
                status=ev.status,
                summary=ev.summary,
                collector_run_id=ev.collector_run_id,
                fcr_id=ev.fcr_id,
                device_id=ev.device_id,
                finished_at=ev.finished_at,
            )

        if self._metrics is not None:
            self._metrics.events_total.labels(event=ev.event).inc()
        return isinstance(ev, RunFinishedEvent)

    def _process_file(self, path: Path) -> None:
        cursor = self._cursors.setdefault(path, _FileCursor())
        if cursor.skipped or cursor.done:
            return

        if path.is_symlink() or not path.is_file():
            self._quarantine(path, cursor, "refusing non-regular or symlink spool entry", "malformed")
            return

        try:
            expected_run_id = uuid.UUID(path.stem)
        except ValueError:
            self._quarantine(path, cursor, f"spool filename {path.name!r} is not a valid UUID", "malformed")
            return

        try:
            size = path.stat().st_size
        except OSError:
            return
        if size > self._max_file_bytes:
            self._quarantine(
                path,
                cursor,
                f"spool file exceeds {self._max_file_bytes} bytes ({size} bytes)",
                "oversized",
            )
            return

        if size < cursor.offset:
            cursor.offset = 0

        try:
            fh = path.open("rb")
        except OSError:
            return

        with fh:
            fh.seek(cursor.offset)
            while True:
                line_start = fh.tell()
                raw_bytes = fh.readline(self._max_line_bytes + 2)
                if not raw_bytes:
                    break
                if len(raw_bytes) > self._max_line_bytes and not raw_bytes.endswith(b"\n"):
                    self._quarantine(
                        path,
                        cursor,
                        f"spool line exceeds {self._max_line_bytes} bytes",
                        "oversized",
                    )
                    return
                if not raw_bytes.endswith(b"\n"):
                    # Half-written line still being flushed by the writer; wait until next poll.
                    fh.seek(line_start)
                    break

                raw_text = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                if not raw_text.strip():
                    cursor.offset = fh.tell()
                    continue

                try:
                    finished = self._dispatch_event(raw_text, expected_run_id)
                    cursor.fk_retries = 0
                except (psycopg.OperationalError, psycopg.InterfaceError) as exc:
                    if self._metrics is not None:
                        self._metrics.errors_total.labels(reason="db_error").inc()
                    now_ts = time.monotonic()
                    if now_ts - cursor.last_db_warn_ts > 15.0:
                        cursor.last_db_warn_ts = now_ts
                        logger.warning(
                            "Database unavailable while replaying %s (will retry): %s",
                            path.name,
                            redact_text(str(exc)),
                        )
                    fh.seek(line_start)
                    return
                except psycopg.errors.ForeignKeyViolation as exc:
                    cursor.fk_retries += 1
                    if cursor.fk_retries <= 20:
                        fh.seek(line_start)
                        return
                    self._quarantine(path, cursor, f"invalid spool event: {exc}", "malformed")
                    return
                except Exception as exc:  # noqa: BLE001 - untrusted/corrupt event must never crash recorder
                    self._quarantine(path, cursor, f"invalid spool event: {exc}", "malformed")
                    return

                cursor.offset = fh.tell()
                if finished:
                    self._archive_done(path, cursor)
                    return

        self._finish_if_stale(path, cursor, expected_run_id)

    def _finish_if_stale(self, path: Path, cursor: _FileCursor, run_id: uuid.UUID) -> None:
        """Mark a fully replayed run failed when its job stopped writing without finishing."""
        try:
            st = path.stat()
        except OSError:
            return
        if cursor.offset < st.st_size or time.time() - st.st_mtime < self._stale_seconds:
            return
        hours = self._stale_seconds / 3600
        try:
            self._sink.finish_run(
                run_id,
                status="failed",
                summary={
                    "error": (
                        f"The job stopped without finishing (no new output for {hours:g} hours); "
                        "marked failed by gai-recorder."
                    )
                },
            )
        except (psycopg.OperationalError, psycopg.InterfaceError):
            return  # database down: try again on the next poll
        logger.warning("Run %s had no output for %g hours; marked failed", run_id, hours)
        self._archive_done(path, cursor)

    def poll_once(self) -> int:
        """Scan open spool files once, replay ready events, prune old done files, and return backlog count."""
        self._spool_dir.mkdir(parents=True, exist_ok=True)
        candidates = sorted(
            (
                p
                for p in self._spool_dir.iterdir()
                if p.name not in ("done", "failed") and p.suffix == ".jsonl"
            ),
            key=_spool_sort_key,
        )
        for path in candidates:
            if not path.exists():
                continue
            self._process_file(path)

        self._prune_old_archives()
        backlog = sum(
            1
            for p in self._spool_dir.iterdir()
            if p.is_file() and not p.is_symlink() and p.suffix == ".jsonl"
        )
        if self._metrics is not None:
            self._metrics.spool_backlog.set(backlog)
        return backlog

    def serve(
        self,
        *,
        stop_event: threading.Event | None = None,
        heartbeat_file: Path | None = None,
    ) -> None:
        """Continuously tail ``spool_dir`` until ``stop_event`` is set."""
        shutdown = stop_event or threading.Event()
        while not shutdown.is_set():
            try:
                self.poll_once()
            except Exception as exc:  # noqa: BLE001 - top-level loop never exits on transient errors
                logger.warning("Recorder poll error: %s", redact_text(str(exc)))
            if heartbeat_file is not None:
                with contextlib.suppress(OSError):
                    heartbeat_file.parent.mkdir(parents=True, exist_ok=True)
                    heartbeat_file.write_text("ok\n", encoding="utf-8")
            if self._metrics is not None:
                self._metrics.record_heartbeat()
            shutdown.wait(self._poll_interval_seconds)


def run_recorder_daemon(
    settings: RecorderSettings | None = None,
    *,
    stop_event: threading.Event | None = None,
) -> None:
    """Entrypoint for the ``gai-recorder`` compose service."""
    cfg = settings or RecorderSettings.from_env()
    configure_logging(logging.INFO)
    if cfg.valkey_password:
        register_secret(cfg.valkey_password)
    if cfg.database_url:
        parsed = urlparse(cfg.database_url)
        if parsed.password:
            register_secret(parsed.password)
    else:
        raise RuntimeError("GAI_DATABASE_URL must be set for gai-recorder.")

    publisher: StepPublisher
    if cfg.valkey_host:
        publisher = ValkeyStepPublisher.from_params(
            host=cfg.valkey_host,
            port=cfg.valkey_port,
            db=cfg.valkey_db,
            password=cfg.valkey_password,
        )
    else:
        publisher = NullStepPublisher()

    metrics = RecorderMetrics(registry=REGISTRY)
    metrics.record_heartbeat()
    httpd: WSGIServer | None = None
    if cfg.metrics_port > 0:
        httpd, _ = _start_metrics_server(cfg.metrics_port, metrics)

    sink = DbRecorder(cfg.database_url, publisher=publisher, raise_on_db_error=True)
    tailer = SpoolTailer(
        cfg.spool_dir,
        sink,
        poll_interval_seconds=cfg.poll_interval_seconds,
        done_retention_days=cfg.done_retention_days,
        metrics=metrics,
        stale_seconds=cfg.stale_hours * 3600,
    )

    shutdown = stop_event or threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(ValueError, OSError):
            signal.signal(sig, lambda _s, _f: shutdown.set())

    logger.info("GAI run recorder watching %s (poll=%.2fs)", cfg.spool_dir, cfg.poll_interval_seconds)
    try:
        tailer.serve(stop_event=shutdown, heartbeat_file=cfg.heartbeat_file)
    finally:
        sink.close()
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    run_recorder_daemon()
