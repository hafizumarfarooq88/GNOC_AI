"""Shared test doubles, keypairs, and probe route helpers for offline GAI API tests."""
from __future__ import annotations

import base64
import datetime
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi import Depends, FastAPI

from gai.api.audit import AuditRecord
from gai.api.health import ReadinessChecker
from gai.api.models import CheckState
from gai.api.rbac import Permission, require, require_step_up_permission

TEST_ISSUER = "https://auth.example.com/realms/gai"
TEST_JWKS_URL = f"{TEST_ISSUER}/protocol/openid-connect/certs"
TEST_AUDIENCE = "gai-api"
TEST_AZP = "gai-portal"


def _b64url_uint(n: int, length: int | None = None) -> str:
    size = length if length is not None else (n.bit_length() + 7) // 8
    raw = n.to_bytes(size, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@dataclass
class KeyPair:
    """In-memory RSA/EC test signing keypair (never written to disk or committed)."""

    kid: str
    private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey
    jwk_alg: str = "RS256"

    @classmethod
    def generate(cls, kid: str, *, jwk_alg: str = "RS256") -> KeyPair:
        return cls(
            kid=kid,
            private_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
            jwk_alg=jwk_alg,
        )

    @classmethod
    def generate_ec(cls, kid: str, *, jwk_alg: str = "ES256") -> KeyPair:
        return cls(
            kid=kid,
            private_key=ec.generate_private_key(ec.SECP256R1()),
            jwk_alg=jwk_alg,
        )

    def public_jwk(self) -> dict[str, Any]:
        if isinstance(self.private_key, ec.EllipticCurvePrivateKey):
            ec_pub = self.private_key.public_key().public_numbers()
            return {
                "kty": "EC",
                "crv": "P-256",
                "use": "sig",
                "alg": self.jwk_alg,
                "kid": self.kid,
                "x": _b64url_uint(ec_pub.x, 32),
                "y": _b64url_uint(ec_pub.y, 32),
            }
        pub = self.private_key.public_key().public_numbers()
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": self.jwk_alg,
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
        azp: str | None = TEST_AZP,
        iss: str | None = TEST_ISSUER,
        exp_offset: int = 300,
        iat_offset: int = 0,
        acr: str | None = "loa-1",
        auth_time_offset: int | None = 0,
        kid: str | None = None,
        alg: str | None = None,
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
        if azp is not None:
            payload["azp"] = azp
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
        return jwt.encode(payload, self.private_key, algorithm=alg or self.jwk_alg, headers=headers)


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
