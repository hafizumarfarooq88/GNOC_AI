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
    temporal_namespace: str = "default"
    temporal_task_queue: str = "gai-scripts"
    valkey_host: str = "127.0.0.1"
    valkey_port: int = 6379
    valkey_password: str = ""
    bao_addr: str = "http://openbao:8200"
    bao_api_write_token_file: str = "/run/gai/bao-api-secret-write.token"  # noqa: S105
    jira_allowed_hosts: tuple[str, ...] = ()
    jira_ca_bundle: str | None = None
    cors_origins: tuple[str, ...] = ("https://portal.gai.internal",)
    readiness_timeout_seconds: float = 2.0
    tls_verify: bool | str = True
    version: str = "0.1.0"
    metrics_enabled: bool = True
    metrics_port: int = 0
    jobs_output_dir: str = "/var/lib/gai-jobs/output"
    jobs_uploads_dir: str = "/var/lib/gai-jobs/uploads"
    configs_dir: str = "/var/lib/gai-jobs/configs"
    snapshots_dir: str = "/var/lib/gai/snapshots"
    snapshot_diff_max_bytes: int = 5 * 1024 * 1024
    netbox_url: str = ""
    netbox_read_token: str = ""
    sse_keepalive_seconds: float = 15.0
    sse_max_duration_seconds: float = 1800.0
    sse_max_connections_per_user: int = 5
    netbox_sync_interval_minutes: int = 30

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
            temporal_namespace=os.environ.get("GAI_TEMPORAL_NAMESPACE", "default").strip() or "default",
            bao_addr=os.environ.get("BAO_ADDR", "http://openbao:8200").strip() or "http://openbao:8200",
            bao_api_write_token_file=(
                os.environ.get("BAO_API_WRITE_TOKEN_FILE", "/run/gai/bao-api-secret-write.token").strip()
                or "/run/gai/bao-api-secret-write.token"
            ),
            temporal_task_queue=(
                os.environ.get("GAI_TEMPORAL_TASK_QUEUE", "gai-scripts").strip() or "gai-scripts"
            ),
            valkey_host=os.environ.get("GAI_VALKEY_HOST", "127.0.0.1").strip() or "127.0.0.1",
            valkey_port=int(os.environ.get("GAI_VALKEY_PORT", "6379")),
            valkey_password=os.environ.get("GAI_VALKEY_PASSWORD", ""),
            jira_allowed_hosts=tuple(
                h.strip() for h in os.environ.get("GAI_JIRA_ALLOWED_HOSTS", "").split(",") if h.strip()
            ),
            jira_ca_bundle=os.environ.get("GAI_JIRA_CA_BUNDLE", "").strip() or None,
            cors_origins=_default_cors_origins(),
            readiness_timeout_seconds=float(
                os.environ.get("GAI_API_READINESS_TIMEOUT_SECONDS", "2.0")
            ),
            tls_verify=get_settings().gai_verify_tls,
            version=os.environ.get("GAI_VERSION", "0.1.0").strip() or "0.1.0",
            metrics_enabled=os.environ.get("GAI_API_METRICS_ENABLED", "true").strip().lower()
            not in {"0", "false", "no", "off"},
            metrics_port=int(os.environ.get("GAI_API_METRICS_PORT", "0")),
            jobs_output_dir=(
                os.environ.get("GAI_API_JOBS_OUTPUT_DIR", "/var/lib/gai-jobs/output").strip()
                or "/var/lib/gai-jobs/output"
            ),
            jobs_uploads_dir=(
                os.environ.get("GAI_API_JOBS_UPLOADS_DIR", "/var/lib/gai-jobs/uploads").strip()
                or "/var/lib/gai-jobs/uploads"
            ),
            configs_dir=(
                os.environ.get("GAI_API_CONFIGS_DIR", "").strip()
                or (
                    os.path.join(os.environ["GAI_JOBS"].strip(), "configs")
                    if os.environ.get("GAI_JOBS", "").strip()
                    else "/var/lib/gai-jobs/configs"
                )
            ),
            snapshots_dir=(
                os.environ.get("GAI_API_SNAPSHOTS_DIR", "/var/lib/gai/snapshots").strip()
                or "/var/lib/gai/snapshots"
            ),
            snapshot_diff_max_bytes=max(
                1024, int(os.environ.get("GAI_API_SNAPSHOT_DIFF_MAX_BYTES", str(5 * 1024 * 1024)))
            ),
            netbox_url=os.environ.get("NETBOX_URL", "").strip(),
            netbox_read_token=os.environ.get("GAI_NETBOX_READ_TOKEN", "").strip(),
            sse_keepalive_seconds=float(os.environ.get("GAI_SSE_KEEPALIVE_SECONDS", "15.0")),
            sse_max_duration_seconds=float(os.environ.get("GAI_SSE_MAX_DURATION_SECONDS", "1800.0")),
            sse_max_connections_per_user=int(os.environ.get("GAI_SSE_MAX_CONNECTIONS_PER_USER", "5")),
            netbox_sync_interval_minutes=max(
                1, int(os.environ.get("GAI_API_NETBOX_SYNC_INTERVAL_MIN", "30"))
            ),
        )


@lru_cache(maxsize=1)
def get_api_settings() -> ApiSettings:
    """Return cached API settings."""
    return ApiSettings.from_env()
