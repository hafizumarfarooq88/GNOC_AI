"""Fact-level provenance and SHA-256 evidence models for NetState (WP-22 T7)."""
from __future__ import annotations

import datetime
import hashlib
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

EvidenceSourceKind = Literal[
    "config_version",
    "show_output",
    "artifact",
    "netbox",
    "derived",
]


def compute_sha256(text: str) -> str:
    """Return lowercase hexadecimal SHA-256 digest of UTF-8 ``text``."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_sha256_hex(value: str) -> str:
    """Validate a lowercase 64-character SHA-256 hex digest."""
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError("sha256 must be a 64-character lowercase hexadecimal string")
    return value


class Evidence(BaseModel):
    """Provenance attached to every parsed fact in ``NetState``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_kind: EvidenceSourceKind
    config_version_id: int | None = Field(default=None, ge=1)
    show_output_id: int | None = Field(default=None, ge=1)
    artifact_id: int | None = Field(default=None, ge=1)
    command: str | None = Field(default=None, max_length=256)
    line_no: int | None = Field(default=None, ge=1)
    text: str = Field(max_length=4096)
    sha256: str
    collected_at: datetime.datetime | None = None

    @field_validator("sha256")
    @classmethod
    def _check_sha256(cls, value: str) -> str:
        return validate_sha256_hex(value)

    @field_validator("collected_at")
    @classmethod
    def _check_tz_aware(cls, value: datetime.datetime | None) -> datetime.datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("collected_at must be timezone-aware (UTC)")
        return value

    @field_validator("text", "command")
    @classmethod
    def _check_single_line(cls, value: str | None) -> str | None:
        # AUDIT-T7-5: NUL is refused by Postgres text/jsonb; evidence is one quoted line.
        if value is not None and re.search(r"[\x00-\x08\x0a-\x1f\x7f]", value):
            raise ValueError("evidence text must be one line without control characters")
        return value

    @model_validator(mode="after")
    def _check_source_ids(self) -> Evidence:
        # Source ids are required when evidence is stored (T12); parsers and fixtures may omit them.
        if self.source_kind == "config_version":
            if self.show_output_id is not None or self.artifact_id is not None:
                raise ValueError(
                    "config_version evidence cannot set show_output_id or artifact_id"
                )
        elif self.source_kind == "show_output":
            if self.config_version_id is not None or self.artifact_id is not None:
                raise ValueError(
                    "show_output evidence cannot set config_version_id or artifact_id"
                )
        elif self.source_kind == "artifact":
            if self.config_version_id is not None or self.show_output_id is not None:
                raise ValueError(
                    "artifact evidence cannot set config_version_id or show_output_id"
                )
        elif any(
            x is not None
            for x in (self.config_version_id, self.show_output_id, self.artifact_id)
        ):
            raise ValueError(
                f"{self.source_kind} evidence cannot set config_version_id, show_output_id, or artifact_id"
            )
        return self
