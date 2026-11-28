"""Liveness (/api/v1/health) and readiness (/api/v1/ready) probes."""
from __future__ import annotations

import socket
from typing import Protocol

import psycopg
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from gai.api.auth import JwksClient
from gai.api.config import ApiSettings
from gai.api.models import CheckState, HealthResponse, ReadyChecks, ReadyResponse
from gai.config import get_settings

router = APIRouter(tags=["health"])


class ReadinessChecker(Protocol):
    """Probe contract verified by /api/v1/ready."""

    def check_database(self) -> CheckState: ...

    def check_keycloak(self) -> CheckState: ...

    def check_temporal(self) -> CheckState: ...


class LiveReadinessChecker:
    """Checks Postgres, Keycloak JWKS, and Temporal gRPC reachability with bounded timeouts."""

    def __init__(self, settings: ApiSettings, jwks_client: JwksClient) -> None:
        self._settings = settings
        self._jwks = jwks_client

    def check_database(self) -> CheckState:
        """Run a short ``SELECT 1`` against Postgres using ``GAI_DATABASE_URL``."""
        db_url = get_settings().gai_database_url
        if not db_url:
            return "fail"
        clean_url = db_url.replace("postgresql+psycopg://", "postgresql://")
        timeout = max(1, round(self._settings.readiness_timeout_seconds))
        try:
            with psycopg.connect(clean_url, connect_timeout=timeout) as conn:
                conn.execute("SELECT 1").fetchone()
            return "ok"
        except Exception:  # noqa: BLE001 - readiness never leaks raw DB exceptions
            return "fail"

    def check_keycloak(self) -> CheckState:
        """Verify Keycloak JWKS endpoint returns HTTP 200 with a JSON key list."""
        ok = self._jwks.check_reachable(timeout=self._settings.readiness_timeout_seconds)
        return "ok" if ok else "fail"

    def check_temporal(self) -> CheckState:
        """Verify TCP reachability to Temporal gRPC endpoint."""
        raw = self._settings.temporal_address.strip()
        if ":" not in raw:
            return "fail"
        host, port_str = raw.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            return "fail"
        if not host or port <= 0 or port > 65535:
            return "fail"
        try:
            with socket.create_connection(
                (host, port), timeout=self._settings.readiness_timeout_seconds
            ):
                return "ok"
        except OSError:
            return "fail"


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Liveness probe: returns HTTP 200 without contacting external services."""
    return HealthResponse(status="ok")


@router.get(
    "/ready",
    response_model=ReadyResponse,
    responses={503: {"model": ReadyResponse}},
)
def ready(request: Request) -> JSONResponse:
    """Readiness probe: verifies Postgres, Keycloak, and Temporal without exposing internal details."""
    checker: ReadinessChecker = request.app.state.readiness_checker
    checks = ReadyChecks(
        database=checker.check_database(),
        keycloak=checker.check_keycloak(),
        temporal=checker.check_temporal(),
    )
    all_ok = checks.database == "ok" and checks.keycloak == "ok" and checks.temporal == "ok"
    payload = ReadyResponse(status="ok" if all_ok else "degraded", checks=checks)
    return JSONResponse(
        status_code=200 if all_ok else 503,
        content=payload.model_dump(),
    )
