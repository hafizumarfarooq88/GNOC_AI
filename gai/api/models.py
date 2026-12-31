"""Pydantic response and identity models for the GAI HTTP API."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

CheckState = Literal["ok", "fail"]


class HealthResponse(BaseModel):
    """Process liveness probe payload."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"


class ReadyChecks(BaseModel):
    """Minimal per-dependency readiness states (no hosts, URLs, or error text)."""

    model_config = ConfigDict(extra="forbid")

    database: CheckState
    keycloak: CheckState
    temporal: CheckState


class ReadyResponse(BaseModel):
    """Service readiness probe payload."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "degraded"]
    checks: ReadyChecks


class Principal(BaseModel):
    """Verified Keycloak user identity extracted from an OIDC bearer JWT."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    subject: str
    username: str
    email: str | None = None
    roles: tuple[str, ...] = ()
    acr: str | None = None
    auth_time: int | None = None
    # Token expiry (Unix seconds); long-lived streams end here (QA-H-17).
    expires_at: int | None = None


class MeResponse(BaseModel):
    """Current authenticated user's identity, GAI roles, and effective permissions."""

    model_config = ConfigDict(extra="forbid")

    username: str
    subject: str
    email: str | None = None
    roles: list[str]
    permissions: list[str]
    acr: str | None = None
    step_up_valid: bool


class ErrorResponse(BaseModel):
    """Standard API error payload."""

    model_config = ConfigDict(extra="forbid")

    detail: str
