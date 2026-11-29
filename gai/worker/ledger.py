"""Activity idempotency ledger and tamper-evident audit persistence for the GAI worker."""
from __future__ import annotations

import threading
from typing import Any, Literal, Protocol

from psycopg.types.json import Jsonb
from pydantic import BaseModel

from gai.db import audit, connect
from gai.worker.models import ScriptRunOutput


class LedgerRecord(BaseModel):
    """State of a single workflow activity execution inside ``gai.worker_idempotency``."""

    execution_key: str
    workflow_id: str
    workflow_run_id: str
    activity_id: str
    script_name: str
    attempt: int
    status: Literal["running", "completed", "failed", "interrupted"]
    result: dict[str, Any] | None = None
    error: str | None = None


class ExecutionLedger(Protocol):
    """Persistence contract for activity idempotency and worker audit events."""

    def begin_attempt(
        self,
        execution_key: str,
        *,
        workflow_id: str,
        workflow_run_id: str,
        activity_id: str,
        script_name: str,
        attempt: int,
    ) -> LedgerRecord:
        """Insert or lock the execution key and return its current persisted state."""
        ...

    def complete_attempt(
        self,
        execution_key: str,
        *,
        output: ScriptRunOutput,
        actor: str,
        actor_type: Literal["system", "user"],
        detail: dict[str, Any],
    ) -> None:
        """Atomically record script completion and write one audit_log row."""
        ...

    def mark_interrupted(
        self,
        execution_key: str,
        *,
        actor: str,
        actor_type: Literal["system", "user"],
        detail: dict[str, Any],
        error: str,
    ) -> None:
        """Mark a non-retry-safe execution as interrupted and write one audit_log row."""
        ...

    def record_refusal(
        self,
        *,
        actor: str,
        actor_type: Literal["system", "user"],
        action: str,
        script: str,
        detail: dict[str, Any],
    ) -> None:
        """Write one tamper-evident audit_log row for a refused script or bad argument call."""
        ...


class PostgresExecutionLedger:
    """PostgreSQL implementation backed by ``gai_worker`` least-privilege grants."""

    def __init__(self, database_url: str) -> None:
        self._database_url = database_url

    def begin_attempt(
        self,
        execution_key: str,
        *,
        workflow_id: str,
        workflow_run_id: str,
        activity_id: str,
        script_name: str,
        attempt: int,
    ) -> LedgerRecord:
        """Atomically read prior state or claim ``execution_key`` for this attempt.

        Runs in its own short READ COMMITTED transaction so no DB lock is held while the
        script subprocess executes.
        """
        with connect(self._database_url) as conn:
            conn.execute(
                """
                INSERT INTO gai.worker_idempotency (
                    execution_key, workflow_id, workflow_run_id, activity_id, script_name, attempt, status
                ) VALUES (%s, %s, %s, %s, %s, %s, 'running')
                ON CONFLICT (execution_key) DO NOTHING
                """,
                (execution_key, workflow_id, workflow_run_id, activity_id, script_name, attempt),
            )
            row = conn.execute(
                """
                SELECT execution_key, workflow_id, workflow_run_id, activity_id, script_name,
                       attempt, status, result, error
                  FROM gai.worker_idempotency
                 WHERE execution_key = %s
                   FOR UPDATE
                """,
                (execution_key,),
            ).fetchone()
            if row is None:
                raise RuntimeError(f"worker_idempotency row missing after INSERT for {execution_key}")
            rec = LedgerRecord(
                execution_key=str(row[0]),
                workflow_id=str(row[1]),
                workflow_run_id=str(row[2]),
                activity_id=str(row[3]),
                script_name=str(row[4]),
                attempt=int(row[5]),
                status=str(row[6]),  # type: ignore[arg-type]
                result=row[7] if isinstance(row[7], dict) else None,
                error=str(row[8]) if row[8] is not None else None,
            )
            if rec.status == "completed":
                return rec
            if rec.attempt < attempt:
                # Preserve prior status/attempt in returned record so the caller can detect
                # retry-of-running (C1 retry_safe check), while advancing stored attempt.
                conn.execute(
                    """
                    UPDATE gai.worker_idempotency
                       SET attempt = %s, updated_at = now()
                     WHERE execution_key = %s
                    """,
                    (attempt, execution_key),
                )
            conn.commit()
            return rec

    def complete_attempt(
        self,
        execution_key: str,
        *,
        output: ScriptRunOutput,
        actor: str,
        actor_type: Literal["system", "user"],
        detail: dict[str, Any],
    ) -> None:
        """Persist completion output and write the completion audit_log row as the final write."""
        action = "worker.script_completed" if output.ok else "worker.script_failed"
        with connect(self._database_url) as conn:
            conn.execute(
                """
                UPDATE gai.worker_idempotency
                   SET status = 'completed',
                       result = %s,
                       error = NULL,
                       updated_at = now(),
                       finished_at = now()
                 WHERE execution_key = %s
                """,
                (Jsonb(output.model_dump()), execution_key),
            )
            audit(
                conn,
                actor,
                action,
                object_type="worker_script",
                object_id=output.script,
                detail=detail,
                actor_type=actor_type,
            )
            conn.commit()

    def mark_interrupted(
        self,
        execution_key: str,
        *,
        actor: str,
        actor_type: Literal["system", "user"],
        detail: dict[str, Any],
        error: str,
    ) -> None:
        """Mark a non-retry-safe execution interrupted and append an audit row."""
        with connect(self._database_url) as conn:
            row = conn.execute(
                """
                UPDATE gai.worker_idempotency
                   SET status = 'interrupted',
                       error = %s,
                       updated_at = now(),
                       finished_at = now()
                 WHERE execution_key = %s
                RETURNING script_name
                """,
                (error, execution_key),
            ).fetchone()
            script_name = str(row[0]) if row else "unknown"
            audit(
                conn,
                actor,
                "worker.script_interrupted",
                object_type="worker_script",
                object_id=script_name,
                detail=detail,
                actor_type=actor_type,
            )
            conn.commit()

    def record_refusal(
        self,
        *,
        actor: str,
        actor_type: Literal["system", "user"],
        action: str,
        script: str,
        detail: dict[str, Any],
    ) -> None:
        """Write a single tamper-evident audit_log row when a script or its args are refused."""
        with connect(self._database_url) as conn:
            audit(
                conn,
                actor,
                action,
                object_type="worker_script",
                object_id=script[:128],
                detail=detail,
                actor_type=actor_type,
            )
            conn.commit()


class MemoryExecutionLedger:
    """Thread-safe in-memory ledger double for offline unit and ActivityEnvironment tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.rows: dict[str, LedgerRecord] = {}
        self.audits: list[dict[str, Any]] = []

    def begin_attempt(
        self,
        execution_key: str,
        *,
        workflow_id: str,
        workflow_run_id: str,
        activity_id: str,
        script_name: str,
        attempt: int,
    ) -> LedgerRecord:
        with self._lock:
            existing = self.rows.get(execution_key)
            if existing is None:
                rec = LedgerRecord(
                    execution_key=execution_key,
                    workflow_id=workflow_id,
                    workflow_run_id=workflow_run_id,
                    activity_id=activity_id,
                    script_name=script_name,
                    attempt=attempt,
                    status="running",
                )
                self.rows[execution_key] = rec
                return rec
            if existing.status == "completed":
                return existing
            snapshot = existing.model_copy()
            if existing.attempt < attempt:
                self.rows[execution_key] = existing.model_copy(update={"attempt": attempt})
            return snapshot

    def complete_attempt(
        self,
        execution_key: str,
        *,
        output: ScriptRunOutput,
        actor: str,
        actor_type: Literal["system", "user"],
        detail: dict[str, Any],
    ) -> None:
        action = "worker.script_completed" if output.ok else "worker.script_failed"
        with self._lock:
            rec = self.rows[execution_key]
            self.rows[execution_key] = rec.model_copy(
                update={"status": "completed", "result": output.model_dump(), "error": None}
            )
            self.audits.append(
                {
                    "actor": actor,
                    "actor_type": actor_type,
                    "action": action,
                    "object_type": "worker_script",
                    "object_id": output.script,
                    "detail": detail,
                }
            )

    def mark_interrupted(
        self,
        execution_key: str,
        *,
        actor: str,
        actor_type: Literal["system", "user"],
        detail: dict[str, Any],
        error: str,
    ) -> None:
        with self._lock:
            rec = self.rows[execution_key]
            self.rows[execution_key] = rec.model_copy(
                update={"status": "interrupted", "error": error}
            )
            self.audits.append(
                {
                    "actor": actor,
                    "actor_type": actor_type,
                    "action": "worker.script_interrupted",
                    "object_type": "worker_script",
                    "object_id": rec.script_name,
                    "detail": detail,
                }
            )

    def record_refusal(
        self,
        *,
        actor: str,
        actor_type: Literal["system", "user"],
        action: str,
        script: str,
        detail: dict[str, Any],
    ) -> None:
        with self._lock:
            self.audits.append(
                {
                    "actor": actor,
                    "actor_type": actor_type,
                    "action": action,
                    "object_type": "worker_script",
                    "object_id": script[:128],
                    "detail": detail,
                }
            )
