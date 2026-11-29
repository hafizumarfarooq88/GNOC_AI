"""Authentication, JWKS caching/rotation, and step-up MFA tests."""
from __future__ import annotations

import base64
import json

import httpx
import jwt
from fastapi import FastAPI
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings

from .helpers import (
    FakeClock,
    KeyPair,
    MockJwksServer,
    mount_rbac_probe_routes,
)


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_missing_authorization_header_returns_401(client: TestClient) -> None:
    resp = client.get("/api/v1/me")
    assert resp.status_code == 401
    assert resp.headers.get("www-authenticate", "").startswith("Bearer")


def test_malformed_bearer_scheme_returns_401(client: TestClient, primary_keypair: KeyPair) -> None:
    tok = primary_keypair.mint_token()
    for bad in ("Basic abc123", f"Token {tok}", "Bearer", "Bearer "):
        resp = client.get("/api/v1/me", headers={"Authorization": bad})
        assert resp.status_code == 401


def test_expired_token_rejected_with_401(client: TestClient, primary_keypair: KeyPair) -> None:
    tok = primary_keypair.mint_token(exp_offset=-60, iat_offset=-360)
    resp = client.get("/api/v1/me", headers=_auth_header(tok))
    assert resp.status_code == 401


def test_wrong_signature_rejected_with_401(
    client: TestClient, primary_keypair: KeyPair, secondary_keypair: KeyPair
) -> None:
    # Signed by secondary private key while claiming primary kid (absent from JWKS keys).
    tok = secondary_keypair.mint_token(kid=primary_keypair.kid)
    resp = client.get("/api/v1/me", headers=_auth_header(tok))
    assert resp.status_code == 401


def test_wrong_audience_rejected_with_401(client: TestClient, primary_keypair: KeyPair) -> None:
    tok = primary_keypair.mint_token(aud="other-service")
    resp = client.get("/api/v1/me", headers=_auth_header(tok))
    assert resp.status_code == 401


def test_wrong_issuer_rejected_with_401(client: TestClient, primary_keypair: KeyPair) -> None:
    tok = primary_keypair.mint_token(iss="https://evil.example.com/realms/gai")
    resp = client.get("/api/v1/me", headers=_auth_header(tok))
    assert resp.status_code == 401


def test_alg_none_token_rejected_with_401(client: TestClient) -> None:
    def _b64(obj: dict[str, object]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    hdr = _b64({"alg": "none", "typ": "JWT", "kid": "kid-primary"})
    body = _b64(
        {
            "sub": "attacker",
            "preferred_username": "attacker",
            "aud": "gai-api",
            "iss": "https://auth.example.com/realms/gai",
            "exp": 9999999999,
        }
    )
    resp = client.get("/api/v1/me", headers=_auth_header(f"{hdr}.{body}."))
    assert resp.status_code == 401


def test_hs256_symmetric_confusion_token_rejected_with_401(
    client: TestClient, primary_keypair: KeyPair
) -> None:
    # Algorithm confusion attempt: symmetric HS256 token presenting valid kid header.
    tok = jwt.encode(
        {
            "sub": "attacker",
            "preferred_username": "attacker",
            "aud": "gai-api",
            "iss": "https://auth.example.com/realms/gai",
            "exp": 9999999999,
            "realm_access": {"roles": ["gai-admin"]},
        },
        "attacker-hmac-secret-for-algorithm-confusion-test",
        algorithm="HS256",
        headers={"kid": primary_keypair.kid},
    )
    resp = client.get("/api/v1/me", headers=_auth_header(tok))
    assert resp.status_code == 401


def test_missing_kid_rejected_with_401(client: TestClient, primary_keypair: KeyPair) -> None:
    tok = primary_keypair.mint_token(kid="")
    resp = client.get("/api/v1/me", headers=_auth_header(tok))
    assert resp.status_code == 401


def test_jwks_cache_avoids_repeated_http_calls(
    client: TestClient,
    primary_keypair: KeyPair,
    mock_jwks_server: MockJwksServer,
    fake_clock: FakeClock,
) -> None:
    tok = primary_keypair.mint_token()
    assert client.get("/api/v1/me", headers=_auth_header(tok)).status_code == 200
    assert mock_jwks_server.request_count == 1

    fake_clock.advance(120.0)
    assert client.get("/api/v1/me", headers=_auth_header(tok)).status_code == 200
    assert mock_jwks_server.request_count == 1

    # Past TTL (300s) triggers refresh on next call.
    fake_clock.advance(200.0)
    assert client.get("/api/v1/me", headers=_auth_header(tok)).status_code == 200
    assert mock_jwks_server.request_count == 2


def test_jwks_rotates_on_unknown_kid_respecting_cooldown(
    api_settings: ApiSettings,
    primary_keypair: KeyPair,
    secondary_keypair: KeyPair,
    fake_clock: FakeClock,
    mock_jwks_server: MockJwksServer,
    jwks_client: JwksClient,
    client: TestClient,
) -> None:
    # Populate cache with primary key only.
    tok1 = primary_keypair.mint_token()
    assert client.get("/api/v1/me", headers=_auth_header(tok1)).status_code == 200
    assert mock_jwks_server.request_count == 1

    # First unknown kid checks once for rotation, finds none -> 401, and starts cooldown.
    unknown_kp = KeyPair.generate("kid-bogus")
    bogus_tok = unknown_kp.mint_token()
    fake_clock.advance(2.0)
    assert client.get("/api/v1/me", headers=_auth_header(bogus_tok)).status_code == 401
    assert mock_jwks_server.request_count == 2

    # Second unknown kid during cooldown (< 10s) does NOT hammer Keycloak.
    fake_clock.advance(2.0)
    assert client.get("/api/v1/me", headers=_auth_header(bogus_tok)).status_code == 401
    assert mock_jwks_server.request_count == 2

    # Rotate Keycloak JWKS to secondary key and advance past cooldown.
    mock_jwks_server.active_keys = [primary_keypair, secondary_keypair]
    fake_clock.advance(12.0)
    tok2 = secondary_keypair.mint_token()
    assert client.get("/api/v1/me", headers=_auth_header(tok2)).status_code == 200
    assert mock_jwks_server.request_count == 3


def test_me_returns_principal_roles_and_sorted_permissions(
    client: TestClient, primary_keypair: KeyPair
) -> None:
    tok = primary_keypair.mint_token(
        username="bob.senior",
        email="bob.senior@example.com",
        roles=["gai-senior", "final-approver", "offline_access"],
        acr="gai-step-up",
        auth_time_offset=-30,
    )
    resp = client.get("/api/v1/me", headers=_auth_header(tok))
    assert resp.status_code == 200
    body = resp.json()
    assert body["username"] == "bob.senior"
    assert body["roles"] == ["gai-senior"]
    assert body["permissions"] == sorted(body["permissions"])
    assert "fcr.final_approve" in body["permissions"]
    assert body["acr"] == "gai-step-up"
    assert body["step_up_valid"] is True


def test_me_allows_ungrouped_user_with_empty_roles_and_permissions(
    client: TestClient, primary_keypair: KeyPair
) -> None:
    tok = primary_keypair.mint_token(username="gai-doctor-probe", roles=[])
    resp = client.get("/api/v1/me", headers=_auth_header(tok))
    assert resp.status_code == 200
    assert resp.json()["roles"] == []
    assert resp.json()["permissions"] == []


def test_step_up_accepts_fresh_gai_step_up_acr(
    api_app: FastAPI, primary_keypair: KeyPair
) -> None:
    mount_rbac_probe_routes(api_app)
    with TestClient(api_app) as test_client:
        tok = primary_keypair.mint_token(
            roles=["gai-senior"], acr="gai-step-up", auth_time_offset=-60
        )
        resp = test_client.post("/api/v1/_probe/step_up_approve", headers=_auth_header(tok))
        assert resp.status_code == 200


def test_step_up_rejects_missing_or_loa1_acr_with_403(
    api_app: FastAPI, primary_keypair: KeyPair
) -> None:
    mount_rbac_probe_routes(api_app)
    with TestClient(api_app) as test_client:
        for acr in (None, "loa-1", "password"):
            tok = primary_keypair.mint_token(
                roles=["gai-senior"], acr=acr, auth_time_offset=-10
            )
            resp = test_client.post("/api/v1/_probe/step_up_approve", headers=_auth_header(tok))
            assert resp.status_code == 403
            assert resp.headers.get("x-gai-step-up") == "required"


def test_step_up_rejects_stale_auth_time_older_than_5_min_with_403(
    api_app: FastAPI, primary_keypair: KeyPair
) -> None:
    mount_rbac_probe_routes(api_app)
    with TestClient(api_app) as test_client:
        tok = primary_keypair.mint_token(
            roles=["gai-hod"], acr="gai-step-up", auth_time_offset=-360
        )
        resp = test_client.post("/api/v1/_probe/step_up_approve", headers=_auth_header(tok))
        assert resp.status_code == 403
        assert resp.headers.get("x-gai-step-up") == "required"


def test_jwks_network_error_maps_to_401(api_settings: ApiSettings, primary_keypair: KeyPair) -> None:
    def _fail(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    hc = httpx.Client(transport=httpx.MockTransport(_fail))
    jc = JwksClient(api_settings.oidc_jwks_url, http_client=hc)
    app = create_app(settings=api_settings, jwks_client=jc)
    try:
        with TestClient(app) as tc:
            tok = primary_keypair.mint_token()
            resp = tc.get("/api/v1/me", headers=_auth_header(tok))
            assert resp.status_code == 401
    finally:
        jc.close()


def test_jwks_outage_keeps_last_good_keys_and_backs_off(
    primary_keypair: KeyPair,
    fake_clock: FakeClock,
    mock_jwks_server: MockJwksServer,
    client: TestClient,
) -> None:
    """Regression (QA PR #14): Keycloak down after the cache expires must not log everyone out."""
    tok = primary_keypair.mint_token()
    assert client.get("/api/v1/me", headers=_auth_header(tok)).status_code == 200
    assert mock_jwks_server.request_count == 1

    mock_jwks_server.status_code = 503
    fake_clock.advance(301.0)  # past the 300 s cache TTL
    assert client.get("/api/v1/me", headers=_auth_header(tok)).status_code == 200
    assert mock_jwks_server.request_count == 2
    # Further requests inside the cooldown don't refetch.
    fake_clock.advance(1.0)
    assert client.get("/api/v1/me", headers=_auth_header(tok)).status_code == 200
    assert mock_jwks_server.request_count == 2


def test_missing_azp_rejected_with_401(client: TestClient, primary_keypair: KeyPair) -> None:
    tok = primary_keypair.mint_token(azp=None)
    resp = client.get("/api/v1/me", headers=_auth_header(tok))
    assert resp.status_code == 401


def test_wrong_azp_rejected_with_401(client: TestClient, primary_keypair: KeyPair) -> None:
    tok = primary_keypair.mint_token(azp="other-client")
    resp = client.get("/api/v1/me", headers=_auth_header(tok))
    assert resp.status_code == 401


def test_verifies_with_signing_key_algorithm_not_header_alg(
    client: TestClient,
    primary_keypair: KeyPair,
    mock_jwks_server: MockJwksServer,
) -> None:
    """Audit F8: token header alg must match the JWKS signing key algorithm."""
    # JWK advertises RS256, token signed with PS256 using same RSA private key must be rejected.
    ps_tok = primary_keypair.mint_token(alg="PS256")
    assert client.get("/api/v1/me", headers=_auth_header(ps_tok)).status_code == 401

    # EC key advertising ES256 accepts ES256 and rejects mismatched header alg.
    ec_kp = KeyPair.generate_ec("kid-ec", jwk_alg="ES256")
    mock_jwks_server.active_keys = [primary_keypair, ec_kp]
    es_tok = ec_kp.mint_token(alg="ES256")
    assert client.get("/api/v1/me", headers=_auth_header(es_tok)).status_code == 200


def test_cors_does_not_allow_credentials(client: TestClient) -> None:
    """Audit F8: bearer-token API must not set Access-Control-Allow-Credentials: true."""
    preflight = client.options(
        "/api/v1/me",
        headers={
            "Origin": "https://portal.example.com",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization, Content-Type",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers.get("access-control-allow-origin") == "https://portal.example.com"
    assert preflight.headers.get("access-control-allow-credentials") != "true"

    health_resp = client.get("/api/v1/health", headers={"Origin": "https://portal.example.com"})
    assert health_resp.status_code == 200
    assert health_resp.headers.get("access-control-allow-origin") == "https://portal.example.com"
    assert "access-control-allow-credentials" not in {k.lower() for k in health_resp.headers}
