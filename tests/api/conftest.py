"""Shared pytest fixtures for offline GAI API tests."""
from __future__ import annotations

from collections.abc import Iterator

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings

from .helpers import (
    TEST_AUDIENCE,
    TEST_ISSUER,
    TEST_JWKS_URL,
    ConfigurableReadinessChecker,
    FakeClock,
    KeyPair,
    MockJwksServer,
    RecordingAuditWriter,
)


@pytest.fixture(scope="session")
def primary_keypair() -> KeyPair:
    return KeyPair.generate("kid-primary")


@pytest.fixture(scope="session")
def secondary_keypair() -> KeyPair:
    return KeyPair.generate("kid-secondary")


@pytest.fixture
def api_settings() -> ApiSettings:
    return ApiSettings(
        oidc_issuer=TEST_ISSUER,
        oidc_jwks_url=TEST_JWKS_URL,
        oidc_audience=TEST_AUDIENCE,
        jwks_cache_ttl_seconds=300,
        jwks_refresh_cooldown_seconds=10,
        step_up_acr="gai-step-up",
        step_up_max_age_seconds=300,
        temporal_address="198.51.100.10:7233",
        cors_origins=("https://portal.example.com",),
        readiness_timeout_seconds=1.0,
    )


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock(initial=1000.0)


@pytest.fixture
def mock_jwks_server(primary_keypair: KeyPair) -> MockJwksServer:
    return MockJwksServer(active_keys=[primary_keypair])


@pytest.fixture
def jwks_client(
    api_settings: ApiSettings,
    mock_jwks_server: MockJwksServer,
    fake_clock: FakeClock,
) -> Iterator[JwksClient]:
    http_client = httpx.Client(transport=httpx.MockTransport(mock_jwks_server.handle))
    client = JwksClient(
        jwks_url=api_settings.oidc_jwks_url,
        cache_ttl_seconds=api_settings.jwks_cache_ttl_seconds,
        cooldown_seconds=api_settings.jwks_refresh_cooldown_seconds,
        http_client=http_client,
        clock=fake_clock,
    )
    try:
        yield client
    finally:
        client.close()


@pytest.fixture
def audit_spy() -> RecordingAuditWriter:
    return RecordingAuditWriter()


@pytest.fixture
def readiness_checker() -> ConfigurableReadinessChecker:
    return ConfigurableReadinessChecker()


@pytest.fixture
def api_app(
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
) -> FastAPI:
    return create_app(
        settings=api_settings,
        jwks_client=jwks_client,
        audit_writer=audit_spy,
        readiness_checker=readiness_checker,
    )


@pytest.fixture
def client(api_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(api_app) as test_client:
        yield test_client
