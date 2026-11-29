"""Health, readiness, boundary guard, and minimal-exposure tests."""
from __future__ import annotations

import ast
import pathlib

import pytest
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.config import ApiSettings
from gai.api.health import LiveReadinessChecker
from gai.api.models import CheckState

from .helpers import ConfigurableReadinessChecker

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_health_returns_200_when_dependencies_are_down(
    api_settings: ApiSettings, jwks_client
) -> None:
    broken = ConfigurableReadinessChecker(db="fail", keycloak="fail", temporal="fail")
    app = create_app(settings=api_settings, jwks_client=jwks_client, readiness_checker=broken)
    with TestClient(app) as tc:
        resp = tc.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_ready_returns_200_and_minimal_payload_when_all_ok(client: TestClient) -> None:
    resp = client.get("/api/v1/ready")
    assert resp.status_code == 200
    body = resp.json()
    assert set(body.keys()) == {"status", "checks"}
    assert body == {
        "status": "ok",
        "checks": {"database": "ok", "keycloak": "ok", "temporal": "ok"},
    }


@pytest.mark.parametrize("failing", ["database", "keycloak", "temporal"])
def test_ready_returns_503_with_exact_fail_check_on_dependency_failure(
    api_settings: ApiSettings,
    jwks_client,
    failing: str,
) -> None:
    kwargs: dict[str, CheckState] = {"db": "ok", "keycloak": "ok", "temporal": "ok"}
    key_arg = "db" if failing == "database" else failing
    kwargs[key_arg] = "fail"
    checker = ConfigurableReadinessChecker(**kwargs)
    app = create_app(settings=api_settings, jwks_client=jwks_client, readiness_checker=checker)
    with TestClient(app) as tc:
        resp = tc.get("/api/v1/ready")
    assert resp.status_code == 503
    body = resp.json()
    assert set(body.keys()) == {"status", "checks"}
    assert body["status"] == "degraded"
    assert set(body["checks"].keys()) == {"database", "keycloak", "temporal"}
    assert body["checks"][failing] == "fail"
    assert all(body["checks"][k] == "ok" for k in ("database", "keycloak", "temporal") if k != failing)


def test_ready_response_omits_hosts_urls_versions_and_error_text(
    api_settings: ApiSettings, jwks_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    from gai.config import get_settings

    monkeypatch.setenv("GAI_DATABASE_URL", "postgresql+psycopg://gai:secret_db_pw@198.51.100.9:5432/gai")
    get_settings.cache_clear()
    try:
        live_checker = LiveReadinessChecker(api_settings, jwks_client)
        app = create_app(settings=api_settings, jwks_client=jwks_client, readiness_checker=live_checker)
        with TestClient(app) as tc:
            resp = tc.get("/api/v1/ready")
    finally:
        get_settings.cache_clear()
    assert resp.status_code == 503
    raw = resp.text
    for forbidden in ("secret_db_pw", "198.51.100.9", "postgres", "auth.example.com", "5432", "7233", "0.1.0"):
        assert forbidden not in raw


def test_api_package_never_imports_gai_secrets_or_firewall_drivers() -> None:
    forbidden = {"gai.secrets", "netmiko", "paramiko", "gai.fmc", "gai.asa", "gai.ftd", "gai.collectors"}
    offenders: list[str] = []
    for py_file in (ROOT / "gai" / "api").rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if any(alias.name == f or alias.name.startswith(f + ".") for f in forbidden):
                        offenders.append(f"{py_file}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if any(node.module == f or node.module.startswith(f + ".") for f in forbidden):
                    offenders.append(f"{py_file}: from {node.module}")
    assert not offenders, "\n".join(offenders)


def test_ready_result_is_cached_briefly(api_settings: ApiSettings, jwks_client) -> None:
    """Regression (QA PR #14): anonymous /ready calls can't multiply dependency probes."""

    class CountingChecker(ConfigurableReadinessChecker):
        calls = 0

        def check_database(self) -> CheckState:
            CountingChecker.calls += 1
            return "ok"

    app = create_app(
        settings=api_settings, jwks_client=jwks_client, readiness_checker=CountingChecker()
    )
    with TestClient(app) as tc:
        for _ in range(20):
            assert tc.get("/api/v1/ready").status_code == 200
    assert CountingChecker.calls == 1
