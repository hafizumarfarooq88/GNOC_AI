"""Shared FCR intake contract across Word uploads, inbox polling, and Jira.

All FCR creation goes through :func:`accept_intake` with an :class:`FcrIntake` payload so
Word-sourced and Jira-sourced requests apply identical validation, duplicate detection
on ``gnoc_cr_number``, metadata storage, and transactional persistence.
"""
from __future__ import annotations

import datetime
import re
import uuid
from typing import Any, Literal

import psycopg
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, field_validator, model_validator

from gai.db import audit
from gai.fcr.intent import FcrFlow, FcrIntent
from gai.ticketing.fcr_fields import STANDARD_FCR_FIELDS

FcrSource = Literal["word_upload", "inbox", "jira"]
AttachmentKind = Literal["fcr_word", "approval_email", "other"]

_SD_TICKET_RE = re.compile(r"^[A-Z][A-Z0-9]+-[0-9]+$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_STANDARD_FIELD_KEYS = frozenset(spec.key for spec in STANDARD_FCR_FIELDS)


class DuplicateIntakeError(ValueError):
    """Raised when an intake conflicts with an already-recorded FCR."""

    def __init__(
        self,
        message: str,
        *,
        existing_fcr_id: int,
        existing_source: str,
        existing_jira_key: str | None,
        existing_gnoc_cr_number: str | None,
    ) -> None:
        super().__init__(message)
        self.existing_fcr_id = existing_fcr_id
        self.existing_source = existing_source
        self.existing_jira_key = existing_jira_key
        self.existing_gnoc_cr_number = existing_gnoc_cr_number


class IntakeAttachment(BaseModel):
    """Metadata for a sanitized uploaded or imported attachment belonging to an FCR."""

    kind: AttachmentKind
    original_name: str
    stored_name: uuid.UUID = Field(default_factory=uuid.uuid4)
    media_type: str
    size: int = Field(ge=0)
    sha256: str
    uploaded_by: str

    @field_validator("original_name", "media_type", "uploaded_by")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must not be empty")
        return cleaned

    @field_validator("sha256")
    @classmethod
    def _valid_sha256(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not _SHA256_RE.fullmatch(normalized):
            raise ValueError("sha256 must be 64 lowercase hex characters")
        return normalized


class FcrIntake(BaseModel):
    """Source-neutral FCR intake contract validated before DB insertion."""

    source: FcrSource
    jira_key: str | None = None
    jira_url: str | None = None
    sd_ticket: str | None = None
    email_subject: str | None = None
    gcr_number: str
    gnoc_cr_number: str
    uploaded_by: str | None = None
    fcr_number: str | None = None

    summary: str
    requester: str = ""
    priority: str | None = None
    business_reason: str | None = None
    rule_owner: str | None = None
    access_until: datetime.date | None = None
    notes: str | None = None
    received_at: datetime.datetime | None = None

    flows: list[FcrFlow] = Field(default_factory=list)
    standard_fields: dict[str, str] = Field(default_factory=dict)
    intent: FcrIntent | None = None
    raw_payload: dict[str, Any] | None = None
    attachments: list[IntakeAttachment] = Field(default_factory=list)

    actor: str = "intake"
    actor_type: Literal["system", "user", "agent"] = "system"

    @field_validator("gcr_number", "gnoc_cr_number", "summary", "actor")
    @classmethod
    def _require_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must not be empty")
        return cleaned

    @field_validator(
        "jira_key",
        "jira_url",
        "sd_ticket",
        "email_subject",
        "uploaded_by",
        "fcr_number",
        "priority",
        "business_reason",
        "rule_owner",
        "notes",
    )
    @classmethod
    def _strip_optional(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("standard_fields")
    @classmethod
    def _validate_standard_field_keys(cls, value: dict[str, str]) -> dict[str, str]:
        unknown = sorted(k for k in value if k not in _VALID_STANDARD_FIELD_KEYS)
        if unknown:
            raise ValueError(
                f"standard_fields keys must belong to STANDARD_FCR_FIELDS; unexpected: {', '.join(unknown)}"
            )
        return value

    @model_validator(mode="after")
    def _validate_source_and_dates(self) -> FcrIntake:
        if self.sd_ticket is not None and not _SD_TICKET_RE.fullmatch(self.sd_ticket):
            raise ValueError(f"sd_ticket {self.sd_ticket!r} must match ^[A-Z][A-Z0-9]+-[0-9]+$")
        if self.email_subject is not None and len(self.email_subject) > 500:
            raise ValueError("email_subject must be at most 500 characters")

        if self.source == "jira" and not self.jira_key:
            raise ValueError("jira_key is required when source='jira'")
        if self.source == "word_upload":
            if not self.sd_ticket:
                raise ValueError("sd_ticket is required when source='word_upload'")
            if not self.email_subject:
                raise ValueError("email_subject is required when source='word_upload'")

        if self.source != "jira":
            if not self.business_reason:
                raise ValueError(f"business_reason is required when source={self.source!r}")
            if not self.rule_owner:
                raise ValueError(f"rule_owner is required when source={self.source!r}")

        if self.access_until is not None:
            ref_dt = self.received_at or datetime.datetime.now(datetime.UTC)
            upload_date = ref_dt.astimezone(datetime.UTC).date()
            if self.access_until <= upload_date:
                raise ValueError(
                    f"access_until ({self.access_until.isoformat()}) must be strictly after "
                    f"upload date ({upload_date.isoformat()})"
                )

        if not self.flows and (self.intent is None or not self.intent.flows):
            raise ValueError("intake must include at least one flow")

        return self

    @property
    def resolved_status(self) -> Literal["received", "needs_clarification"]:
        """Return initial FCR status; Jira tickets missing rule_owner/business_reason need clarification."""
        if self.source == "jira" and (not self.rule_owner or not self.business_reason):
            return "needs_clarification"
        return "received"

    def build_intent(self) -> FcrIntent:
        """Build or normalize the canonical FcrIntent written to gai.fcr_intents."""
        if self.intent is not None:
            return self.intent
        return FcrIntent(
            fcr_id=self.fcr_number or self.jira_key or self.gnoc_cr_number,
            title=self.summary,
            purpose=self.business_reason or "",
            requester=self.requester,
            fields=dict(self.standard_fields),
            flows=list(self.flows),
            source_file="",
            read_by=self.source,
        )


class FcrIntakeResult(BaseModel):
    """Database identifiers created by :func:`accept_intake`."""

    fcr_id: int
    status: str
    intent_id: int
    attachment_ids: list[int]
    gnoc_cr_number: str
    source: FcrSource


def _duplicate_error_from_row(row: tuple[Any, ...]) -> DuplicateIntakeError:
    existing_id, existing_source, existing_jira, existing_cr, existing_fcr_num = row
    ref = existing_jira or existing_fcr_num or existing_cr or str(existing_id)
    return DuplicateIntakeError(
        f"Duplicate intake for GNOC CR {existing_cr!r}: already registered as FCR #{existing_id} "
        f"(source={existing_source}, ref={ref})",
        existing_fcr_id=int(existing_id),
        existing_source=str(existing_source),
        existing_jira_key=str(existing_jira) if existing_jira is not None else None,
        existing_gnoc_cr_number=str(existing_cr) if existing_cr is not None else None,
    )


def accept_intake(conn: psycopg.Connection[Any], intake: FcrIntake) -> FcrIntakeResult:
    """Validate an intake payload, reject cross-source duplicates, and persist it atomically."""
    fcr_status = intake.resolved_status
    intent_status = "needs_clarification" if fcr_status == "needs_clarification" else "draft"
    intent_doc = intake.build_intent().model_dump(mode="json")

    with conn.transaction():
        existing = conn.execute(
            """
            SELECT id, source, jira_key, gnoc_cr_number, fcr_number
              FROM gai.fcrs
             WHERE gnoc_cr_number = %s
                OR (%s::text IS NOT NULL AND jira_key = %s::text)
             LIMIT 1
            """,
            (intake.gnoc_cr_number, intake.jira_key, intake.jira_key),
        ).fetchone()
        if existing is not None:
            raise _duplicate_error_from_row(existing)

        try:
            # Savepoint: if a concurrent intake wins the race, the unique index raises here and only
            # the savepoint rolls back, so the lookup below can still run and name the winner.
            with conn.transaction():
                row = conn.execute(
                    """
                    INSERT INTO gai.fcrs (
                      source, jira_key, jira_url, sd_ticket, email_subject,
                      gcr_number, gnoc_cr_number, uploaded_by, fcr_number,
                      summary, requester, status, priority,
                      business_reason, rule_owner, access_until, notes,
                      received_at, jira_payload
                    )
                    VALUES (
                      %s, %s, %s, %s, %s,
                      %s, %s, %s, %s,
                      %s, %s, %s, %s,
                      %s, %s, %s, %s,
                      COALESCE(%s, now()), %s
                    )
                    RETURNING id
                    """,
                    (
                        intake.source,
                        intake.jira_key,
                        intake.jira_url,
                        intake.sd_ticket,
                        intake.email_subject,
                        intake.gcr_number,
                        intake.gnoc_cr_number,
                        intake.uploaded_by,
                        intake.fcr_number,
                        intake.summary,
                        intake.requester or None,
                        fcr_status,
                        intake.priority,
                        intake.business_reason,
                        intake.rule_owner,
                        intake.access_until,
                        intake.notes,
                        intake.received_at,
                        Jsonb(intake.raw_payload) if intake.raw_payload is not None else None,
                    ),
                ).fetchone()
        except psycopg.errors.UniqueViolation as exc:
            conflict = conn.execute(
                """
                SELECT id, source, jira_key, gnoc_cr_number, fcr_number
                  FROM gai.fcrs
                 WHERE gnoc_cr_number = %s
                    OR (%s::text IS NOT NULL AND jira_key = %s::text)
                 LIMIT 1
                """,
                (intake.gnoc_cr_number, intake.jira_key, intake.jira_key),
            ).fetchone()
            if conflict is not None:
                raise _duplicate_error_from_row(conflict) from exc
            raise

        if row is None:
            raise RuntimeError("INSERT INTO gai.fcrs returned no row")
        fcr_id = int(row[0])

        intent_row = conn.execute(
            """
            INSERT INTO gai.fcr_intents (
              fcr_id, version, schema_version, intent, status, created_by
            )
            VALUES (%s, 1, '1', %s, %s, %s)
            RETURNING id
            """,
            (fcr_id, Jsonb(intent_doc), intent_status, intake.actor),
        ).fetchone()
        if intent_row is None:
            raise RuntimeError("INSERT INTO gai.fcr_intents returned no row")
        intent_id = int(intent_row[0])

        attachment_ids: list[int] = []
        for att in intake.attachments:
            att_row = conn.execute(
                """
                INSERT INTO gai.fcr_attachments (
                  fcr_id, kind, original_name, stored_name, media_type, size, sha256, uploaded_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    fcr_id,
                    att.kind,
                    att.original_name,
                    att.stored_name,
                    att.media_type,
                    att.size,
                    att.sha256,
                    att.uploaded_by,
                ),
            ).fetchone()
            if att_row is None:
                raise RuntimeError("INSERT INTO gai.fcr_attachments returned no row")
            attachment_ids.append(int(att_row[0]))

        audit(
            conn,
            intake.actor,
            "fcr.intake",
            object_type="fcr",
            object_id=fcr_id,
            detail={
                "source": intake.source,
                "gnoc_cr_number": intake.gnoc_cr_number,
                "gcr_number": intake.gcr_number,
                "status": fcr_status,
                "attachments": len(attachment_ids),
            },
            actor_type=intake.actor_type,
            fcr_id=fcr_id,
        )

    return FcrIntakeResult(
        fcr_id=fcr_id,
        status=fcr_status,
        intent_id=intent_id,
        attachment_ids=attachment_ids,
        gnoc_cr_number=intake.gnoc_cr_number,
        source=intake.source,
    )
