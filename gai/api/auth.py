"""Keycloak OIDC JWT verification, JWKS caching/rotation, and step-up MFA checks."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Annotated, Any

import httpx
import jwt
from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from gai.api.config import ApiSettings
from gai.api.models import Principal
from gai.logging import get_logger

logger = get_logger("gai.api.auth")

ALLOWED_JWT_ALGORITHMS: tuple[str, ...] = ("RS256", "PS256", "ES256")
GAI_REALM_ROLES: frozenset[str] = frozenset(
    {
        "gai-engineer",
        "gai-senior",
        "gai-principal",
        "gai-hod",
        "gai-change-manager",
        "gai-auditor",
        "gai-admin",
    }
)
_CLOCK_SKEW_SECONDS = 5
_bearer_scheme = HTTPBearer(auto_error=False, scheme_name="HTTPBearer")


class TokenValidationError(Exception):
    """Raised when a bearer token fails verification."""


class JwksUnavailableError(TokenValidationError):
    """Raised when Keycloak JWKS keys cannot be retrieved."""


class JwksClient:
    """Thread-safe Keycloak JWKS fetcher with TTL caching and cooldown-guarded key rotation."""

    def __init__(
        self,
        jwks_url: str,
        *,
        cache_ttl_seconds: int = 300,
        cooldown_seconds: int = 10,
        http_client: httpx.Client | None = None,
        verify_tls: bool | str = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._jwks_url = jwks_url
        self._cache_ttl = max(1, cache_ttl_seconds)
        self._cooldown = max(1, cooldown_seconds)
        self._clock = clock
        self._owns_client = http_client is None
        self._http = http_client or httpx.Client(
            timeout=5.0,
            verify=verify_tls,
            follow_redirects=False,
        )
        self._lock = threading.Lock()
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at: float | None = None
        self._last_forced_refresh: float | None = None

    def close(self) -> None:
        """Close the owned HTTP client if constructed internally."""
        if self._owns_client:
            self._http.close()

    def _fetch_jwks(self) -> dict[str, jwt.PyJWK]:
        try:
            resp = self._http.get(self._jwks_url, headers={"Accept": "application/json"})
        except httpx.HTTPError as exc:
            logger.warning("Keycloak JWKS fetch failed")
            raise JwksUnavailableError("Keycloak JWKS fetch failed") from exc
        if resp.status_code != 200:
            logger.warning("Keycloak JWKS endpoint returned HTTP %s", resp.status_code)
            raise JwksUnavailableError("Keycloak JWKS endpoint returned unexpected status")
        try:
            payload = resp.json()
        except ValueError as exc:
            raise JwksUnavailableError("Keycloak JWKS response is not valid JSON") from exc

        raw_keys = payload.get("keys") if isinstance(payload, dict) else None
        if not isinstance(raw_keys, list):
            raise JwksUnavailableError("Keycloak JWKS response missing keys list")

        parsed: dict[str, jwt.PyJWK] = {}
        for entry in raw_keys:
            if not isinstance(entry, dict):
                continue
            kid = entry.get("kid")
            use = entry.get("use")
            kty = entry.get("kty")
            if not isinstance(kid, str) or not kid:
                continue
            if use not in (None, "sig") or kty not in ("RSA", "EC"):
                continue
            try:
                parsed[kid] = jwt.PyJWK.from_dict(entry)
            except jwt.PyJWKError:
                continue
        return parsed

    def get_signing_key(self, kid: str) -> jwt.PyJWK:
        """Return the signing key for ``kid``, refreshing on expiry or key rotation."""
        with self._lock:
            now = self._clock()
            cache_valid = (
                self._fetched_at is not None and (now - self._fetched_at) < self._cache_ttl
            )
            if cache_valid and kid in self._keys:
                return self._keys[kid]

            if not cache_valid:
                try:
                    self._keys = self._fetch_jwks()
                    self._fetched_at = now
                except JwksUnavailableError:
                    if not self._keys:
                        raise
                    # Keycloak unreachable: keep the last good keys and retry after the
                    # cooldown instead of refetching (and holding the lock) on every request.
                    logger.warning("Keycloak JWKS refresh failed; using cached keys")
                    self._fetched_at = now - self._cache_ttl + self._cooldown
                if kid in self._keys:
                    return self._keys[kid]
                raise TokenValidationError("Unknown signing key id")

            # Cache is within TTL but kid is unknown: treat as potential key rotation if cooldown elapsed.
            cooldown_ok = (
                self._last_forced_refresh is None
                or (now - self._last_forced_refresh) >= self._cooldown
            )
            if cooldown_ok:
                self._last_forced_refresh = now
                try:
                    self._keys = self._fetch_jwks()
                    self._fetched_at = now
                except JwksUnavailableError:
                    logger.warning("Keycloak JWKS refresh failed; using cached keys")
                if kid in self._keys:
                    return self._keys[kid]
            raise TokenValidationError("Unknown signing key id")

    def check_reachable(self, timeout: float = 2.0) -> bool:
        """Probe Keycloak's JWKS endpoint for readiness checks.

        QA-H-22: the first probe after an idle period could fail on a keep-alive connection the
        server had already closed; one retry on a transport error avoids a false "keycloak: fail".
        """
        for attempt in (1, 2):
            try:
                resp = self._http.get(
                    self._jwks_url,
                    headers={"Accept": "application/json"},
                    timeout=timeout,
                )
                if resp.status_code != 200:
                    return False
                data = resp.json()
                return isinstance(data, dict) and isinstance(data.get("keys"), list)
            except httpx.TransportError:
                if attempt == 2:
                    return False
            except (httpx.HTTPError, ValueError):
                return False
        return False


def _int_claim(value: Any) -> int | None:
    """An integer JWT claim (``bool`` is not an int here), else None."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class OidcTokenVerifier:
    """Verifies Keycloak OIDC JWT signatures, standard claims, GAI roles, and step-up state."""

    def __init__(
        self,
        settings: ApiSettings,
        jwks_client: JwksClient,
        now_fn: Callable[[], float] = time.time,
    ) -> None:
        self._settings = settings
        self._jwks = jwks_client
        self._now = now_fn

    def verify_token(self, token: str) -> Principal:
        """Verify ``token`` cryptographically and validate issuer, audience, expiry, and claims."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise TokenValidationError("Malformed JWT header") from exc

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in ALLOWED_JWT_ALGORITHMS:
            raise TokenValidationError("Unsupported JWT algorithm")

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            raise TokenValidationError("JWT header missing kid")

        signing_key = self._jwks.get_signing_key(kid)
        key_alg = getattr(signing_key, "algorithm_name", None)
        if not isinstance(key_alg, str) or key_alg not in ALLOWED_JWT_ALGORITHMS:
            raise TokenValidationError("Unsupported signing key algorithm")

        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                signing_key.key,
                algorithms=[key_alg],
                issuer=self._settings.oidc_issuer,
                audience=self._settings.oidc_audience,
                leeway=_CLOCK_SKEW_SECONDS,
                options={
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iss": True,
                    "verify_aud": True,
                    "verify_nbf": True,
                    "require": ["exp", "iss", "sub", "aud", "azp"],
                },
            )
        except jwt.PyJWTError as exc:
            raise TokenValidationError("Token claim or signature check failed") from exc

        azp = claims.get("azp")
        if not isinstance(azp, str) or azp != self._settings.oidc_authorized_party:
            raise TokenValidationError("Token authorized party mismatch")

        now = self._now()
        iat = claims.get("iat")
        if iat is not None:
            if isinstance(iat, bool) or not isinstance(iat, (int, float)):
                raise TokenValidationError("Invalid iat claim")
            if float(iat) > now + _CLOCK_SKEW_SECONDS:
                raise TokenValidationError("Token issued in the future")

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise TokenValidationError("Token missing sub claim")

        raw_user = claims.get("preferred_username") or sub
        if not isinstance(raw_user, str) or not raw_user.strip():
            raise TokenValidationError("Token missing valid username")
        username = raw_user.strip()

        email = claims.get("email")
        if email is not None and not isinstance(email, str):
            raise TokenValidationError("Invalid email claim")

        roles = self._extract_roles(claims)

        acr = claims.get("acr")
        if acr is not None and not isinstance(acr, str):
            raise TokenValidationError("Invalid acr claim")

        auth_time = claims.get("auth_time")
        if auth_time is not None:
            if isinstance(auth_time, bool) or not isinstance(auth_time, int):
                raise TokenValidationError("Invalid auth_time claim")

        return Principal(
            subject=sub,
            username=username,
            email=email,
            roles=roles,
            acr=acr,
            auth_time=auth_time,
            expires_at=_int_claim(claims.get("exp")),
        )

    @staticmethod
    def _extract_roles(claims: dict[str, Any]) -> tuple[str, ...]:
        realm_access = claims.get("realm_access")
        if realm_access is None:
            return ()
        if not isinstance(realm_access, dict):
            raise TokenValidationError("Malformed realm_access claim")
        raw_roles = realm_access.get("roles", [])
        if not isinstance(raw_roles, list) or not all(isinstance(r, str) for r in raw_roles):
            raise TokenValidationError("Malformed realm_access.roles claim")
        return tuple(sorted({r for r in raw_roles if r in GAI_REALM_ROLES}))

    def is_step_up_valid(self, principal: Principal) -> bool:
        """True when ``principal`` completed ``gai-step-up`` within the configured max age."""
        if principal.acr != self._settings.step_up_acr:
            return False
        if principal.auth_time is None:
            return False
        age = self._now() - float(principal.auth_time)
        return -_CLOCK_SKEW_SECONDS <= age <= float(self._settings.step_up_max_age_seconds)


def _unauthorized(detail: str = "Not authenticated") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(_bearer_scheme)],
) -> Principal:
    """Validate the Bearer JWT and store the verified Principal on ``request.state``."""
    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials.strip()
    ):
        raise _unauthorized("Missing or malformed Bearer token")

    verifier: OidcTokenVerifier = request.app.state.verifier
    try:
        principal = verifier.verify_token(credentials.credentials)
    except TokenValidationError as exc:
        raise _unauthorized("Invalid or expired token") from exc

    request.state.principal = principal
    return principal


def require_step_up(
    request: Request,
    principal: Annotated[Principal, Depends(get_current_user)],
) -> Principal:
    """Enforce fresh step-up MFA (``acr == 'gai-step-up'`` and ``auth_time <= 300s``)."""
    verifier: OidcTokenVerifier = request.app.state.verifier
    if not verifier.is_step_up_valid(principal):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Step-up MFA confirmation required",
            headers={"X-GAI-Step-Up": "required"},
        )
    return principal
