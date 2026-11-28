"""Shared fixtures for offline GAI API tests (ephemeral keys, mock JWKS, audit spy)."""
from __future__ import annotations

import base64
import datetime
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.audit import AuditRecord
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings
from gai.api.health import ReadinessChecker
from gai.api.models import CheckState
from gai.api.rbac import Permission, require, require_step_up_permission

TEST_ISSUER = "https://auth.example.com/realms/gai"
TEST_JWKS_URL = f"{TEST_ISSUER}/protocol/openid-connect/certs"
TEST_AUDIENCE = "gai-api"


def _b64url_uint(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@dataclass
class KeyPair:
    """In-memory RSA test signing keypair (never written to disk or committed)."""

    kid: str
    private_key: rsa.RSAPrivateKey

    @classmethod
    def generate(cls, kid: str) -> KeyPair:
        return cls(
            kid=kid,
            private_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        )

    def public_jwk(self) -> dict[str, Any]:
        pub = self.private_key.public_key().public_numbers()
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": self.kid,
            "n": _b64url_uint(pub.n),
            "e": _b64url_uint(pub.e),
        }

    def mint_token(
        self,
        *,
        sub: str = "user-123",
        username: str = "alice.engineer",
        email: str | None = "alice.engineer@example.com",
        roles: list[str] | Any = ("gai-engineer",),
        aud: str | list[str] | None = TEST_AUDIENCE,
        iss: str | None = TEST_ISSUER,
        exp_offset: int = 300,
        iat_offset: int = 0,
        acr: str | None = "loa-1",
        auth_time_offset: int | None = 0,
        kid: str | None = None,
        alg: str = "RS256",
        extra_claims: dict[str, Any] | None = None,
    ) -> str:
        now = int(time.time())
        payload: dict[str, Any] = {
            "sub": sub,
            "preferred_username": username,
            "exp": now + exp_offset,
            "iat": now + iat_offset,
        }
        if email is not None:
            payload["email"] = email
        if roles is not None:
            payload["realm_access"] = {"roles": list(roles) if isinstance(roles, tuple) else roles}
        if aud is not None:
            payload["aud"] = aud
        if iss is not None:
            payload["iss"] = iss
        if acr is not None:
            payload["acr"] = acr
        if auth_time_offset is not None:
            payload["auth_time"] = now + auth_time_offset
        if extra_claims:
            payload.update(extra_claims)

        headers: dict[str, Any] = {}
        effective_kid = self.kid if kid is None else kid
        if effective_kid:
            headers["kid"] = effective_kid
        return jwt.encode(payload, self.private_key, algorithm=alg, headers=headers)


@dataclass
class MockJwksServer:
    """In-memory mock JWKS HTTP transport supporting runtime key rotation."""

    active_keys: list[KeyPair]
    status_code: int = 200
    request_count: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def handle(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            self.request_count += 1
            if self.status_code != 200:
                return httpx.Response(self.status_code, json={"error": "jwks_unavailable"})
            return httpx.Response(
                200,
                json={"keys": [kp.public_jwk() for kp in self.active_keys]},
            )


class FakeClock:
    """Deterministic monotonic/wall clock for JWKS cache and auth_time tests."""

    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class RecordingAuditWriter:
    """In-memory AuditWriter spy for unit tests without live Postgres."""

    def __init__(self, *, should_fail: bool = False) -> None:
        self.records: list[AuditRecord] = []
        self.should_fail = should_fail

    def write(self, record: AuditRecord) -> None:
        if self.should_fail:
            raise RuntimeError("simulated audit_log insert failure")
        self.records.append(record)


class ConfigurableReadinessChecker(ReadinessChecker):
    """Test double returning explicit ok/fail states without network I/O."""

    def __init__(
        self,
        *,
        db: CheckState = "ok",
        keycloak: CheckState = "ok",
        temporal: CheckState = "ok",
    ) -> None:
        self.db: CheckState = db
        self.keycloak: CheckState = keycloak
        self.temporal: CheckState = temporal

    def check_database(self) -> CheckState:
        return self.db

    def check_keycloak(self) -> CheckState:
        return self.keycloak

    def check_temporal(self) -> CheckState:
        return self.temporal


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


def mount_rbac_probe_routes(app: FastAPI) -> None:
    """Attach permission-guarded GET/POST probe routes on a test app copy."""
    for perm in Permission:
        slug = perm.value.replace(".", "_")

        @app.get(f"/api/v1/_probe/{slug}", dependencies=[Depends(require(perm))])
        def _probe_get(p: str = perm.value) -> dict[str, str]:
            return {"permission": p}

        @app.post(f"/api/v1/_probe/{slug}", dependencies=[Depends(require(perm))])
        def _probe_post(p: str = perm.value) -> dict[str, str]:
            return {"permission": p}

    @app.post(
        "/api/v1/_probe/step_up_approve",
        dependencies=[Depends(require_step_up_permission(Permission.FCR_FINAL_APPROVE))],
    )
    def _probe_step_up() -> dict[str, str]:
        return {"approved": "yes", "ts": datetime.datetime.now(datetime.UTC).isoformat()}
