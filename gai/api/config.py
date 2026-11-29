"""Configuration settings for the GAI HTTP API."""
from __future__ import annotations

import os
from functools import lru_cache

from pydantic import BaseModel

from gai.config import get_settings


def _default_issuer() -> str:
    explicit = os.environ.get("GAI_OIDC_ISSUER", "").strip()
    if explicit:
        return explicit.rstrip("/")
    auth_host = os.environ.get("GAI_AUTH_HOST", "").strip()
    if auth_host:
        return f"https://{auth_host}/realms/gai"
    domain = os.environ.get("GAI_DOMAIN", "gai.internal").strip() or "gai.internal"
    return f"https://auth.{domain}/realms/gai"


def _default_cors_origins() -> tuple[str, ...]:
    raw = os.environ.get("GAI_CORS_ORIGINS", "").strip()
    if raw:
        return tuple(origin.strip() for origin in raw.split(",") if origin.strip())
    portal_host = os.environ.get("GAI_PORTAL_HOST", "").strip()
    if portal_host:
        return (f"https://{portal_host}",)
    domain = os.environ.get("GAI_DOMAIN", "gai.internal").strip() or "gai.internal"
    return (f"https://portal.{domain}",)


class ApiSettings(BaseModel):
    """Settings for the FastAPI portal API loaded from environment variables."""

    oidc_issuer: str
    oidc_jwks_url: str
    oidc_audience: str = "gai-api"
    oidc_authorized_party: str = "gai-portal"
    jwks_cache_ttl_seconds: int = 300
    jwks_refresh_cooldown_seconds: int = 10
    step_up_acr: str = "gai-step-up"
    step_up_max_age_seconds: int = 300
    temporal_address: str = "127.0.0.1:7233"
    cors_origins: tuple[str, ...] = ("https://portal.gai.internal",)
    readiness_timeout_seconds: float = 2.0
    tls_verify: bool | str = True
    version: str = "0.1.0"

    @classmethod
    def from_env(cls) -> ApiSettings:
        """Build ApiSettings from environment variables (without reading OpenBao directly)."""
        issuer = _default_issuer()
        jwks_url = os.environ.get("GAI_OIDC_JWKS_URL", "").strip() or (
            f"{issuer}/protocol/openid-connect/certs"
        )
        return cls(
            oidc_issuer=issuer,
            oidc_jwks_url=jwks_url,
            oidc_audience=os.environ.get("GAI_OIDC_AUDIENCE", "gai-api").strip() or "gai-api",
            oidc_authorized_party=os.environ.get("GAI_OIDC_AZP", "gai-portal").strip() or "gai-portal",
            jwks_cache_ttl_seconds=int(os.environ.get("GAI_JWKS_CACHE_TTL_SECONDS", "300")),
            jwks_refresh_cooldown_seconds=int(
                os.environ.get("GAI_JWKS_REFRESH_COOLDOWN_SECONDS", "10")
            ),
            step_up_acr=os.environ.get("GAI_STEP_UP_ACR", "gai-step-up").strip() or "gai-step-up",
            step_up_max_age_seconds=int(os.environ.get("GAI_STEP_UP_MAX_AGE_SECONDS", "300")),
            temporal_address=os.environ.get("GAI_TEMPORAL_ADDRESS", "127.0.0.1:7233").strip()
            or "127.0.0.1:7233",
            cors_origins=_default_cors_origins(),
            readiness_timeout_seconds=float(
                os.environ.get("GAI_API_READINESS_TIMEOUT_SECONDS", "2.0")
            ),
            tls_verify=get_settings().gai_verify_tls,
            version=os.environ.get("GAI_VERSION", "0.1.0").strip() or "0.1.0",
        )


@lru_cache(maxsize=1)
def get_api_settings() -> ApiSettings:
    """Return cached API settings."""
    return ApiSettings.from_env()
