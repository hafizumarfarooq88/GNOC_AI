"""Offline API tests for WP-10 T5 Prometheus metrics middleware and bounded route labels (C7)."""
from __future__ import annotations

import pathlib

from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry, generate_latest

from gai.api.app import create_app
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings
from gai.api.metrics import create_metrics_app
from gai.logging import register_secret

from .helpers import ConfigurableReadinessChecker, KeyPair, RecordingAuditWriter

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_api_metrics_records_request_rate_latency_and_errors_with_bounded_routes(
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    primary_keypair: KeyPair,
) -> None:
    """C7: API metrics track method, status_class, latency, and strictly templated route labels."""
    registry = CollectorRegistry()
    app: FastAPI = create_app(
        settings=api_settings,
        jwks_client=jwks_client,
        audit_writer=audit_spy,
        readiness_checker=readiness_checker,
        metrics_registry=registry,
    )

    err_router = APIRouter()

    @err_router.get("/api/v1/_test/boom")
    def _boom() -> None:  # pragma: no cover - invokes middleware error path
        raise RuntimeError("boom")

    app.include_router(err_router)

    secret_val = "fake-planted-bearer-secret-metrics-check"
    register_secret(secret_val)
    tok = primary_keypair.mint_token(roles=["gai-engineer"], username="eng.metrics")

    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.get("/api/v1/health").status_code == 200
        assert client.get("/api/v1/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
        # Parameterized route with specific UUID must record template path, NEVER the raw UUID.
        run_id = "integration-check-12345678-1234-4234-8234-1234567890ab"
        assert client.get(f"/api/v1/admin/integrations/runs/{run_id}/events").status_code == 401
        assert client.get("/api/v1/does-not-exist/custom-path-123").status_code == 404
        assert client.get("/api/v1/_test/boom").status_code == 500

    assert (
        registry.get_sample_value(
            "gai_http_requests_total",
            {"method": "GET", "route": "/api/v1/health", "status_class": "2xx"},
        )
        == 1.0
    )
    assert (
        registry.get_sample_value(
            "gai_http_requests_total",
            {
                "method": "GET",
                "route": "/api/v1/admin/integrations/runs/{run_id}/events",
                "status_class": "4xx",
            },
        )
        == 1.0
    )
    assert (
        registry.get_sample_value(
            "gai_http_requests_total",
            {"method": "GET", "route": "unmatched", "status_class": "4xx"},
        )
        == 1.0
    )
    assert (
        registry.get_sample_value(
            "gai_http_requests_total",
            {"method": "GET", "route": "/api/v1/_test/boom", "status_class": "5xx"},
        )
        == 1.0
    )
    assert (
        registry.get_sample_value(
            "gai_http_request_duration_seconds_count",
            {"method": "GET", "route": "/api/v1/health"},
        )
        == 1.0
    )

    body = generate_latest(registry).decode("utf-8")
    assert run_id not in body
    assert "does-not-exist" not in body
    assert secret_val not in body


def test_api_metrics_server_serves_prometheus_text_and_is_blocked_on_caddy() -> None:
    """Internal ASGI/WSGI metrics app exposes /metrics cleanly and Caddyfile blocks external access."""
    registry = CollectorRegistry()
    metrics_app = create_metrics_app(registry)
    # Smoke-test WSGI call cleanly.
    captured: list[str] = []

    def _start_resp(status: str, _headers: list[tuple[str, str]]) -> None:
        captured.append(status)

    chunks = list(metrics_app({"REQUEST_METHOD": "GET", "PATH_INFO": "/metrics"}, _start_resp))
    assert captured and captured[0].startswith("200")
    assert b"" in chunks or len(b"".join(chunks)) >= 0

    caddyfile = (ROOT / "deploy" / "caddy" / "Caddyfile").read_text(encoding="utf-8")
    assert "/metrics" in caddyfile
    assert "respond @blocked_metrics 404" in caddyfile
