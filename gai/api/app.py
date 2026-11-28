"""FastAPI application factory, /api/v1/me route, and OpenAPI 3.1 export."""
from __future__ import annotations

import argparse
import json
import logging
import pathlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from gai.api.audit import AuditMiddleware, AuditWriter
from gai.api.auth import JwksClient, OidcTokenVerifier, get_current_user
from gai.api.config import ApiSettings, get_api_settings
from gai.api.health import LiveReadinessChecker, ReadinessChecker
from gai.api.health import router as health_router
from gai.api.models import MeResponse, Principal
from gai.api.rbac import permissions_for_roles
from gai.logging import RedactingFilter


def _install_redaction_filters() -> None:
    """Attach RedactingFilter to API and HTTP library loggers without replacing handlers."""
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "httpx", "httpcore"):
        lgr = logging.getLogger(name)
        if not any(isinstance(f, RedactingFilter) for f in lgr.filters):
            lgr.addFilter(RedactingFilter())


def create_app(
    settings: ApiSettings | None = None,
    *,
    jwks_client: JwksClient | None = None,
    audit_writer: AuditWriter | None = None,
    readiness_checker: ReadinessChecker | None = None,
) -> FastAPI:
    """Build and configure the FastAPI application instance."""
    _install_redaction_filters()
    cfg = settings or get_api_settings()
    owns_jwks = jwks_client is None
    jwks = jwks_client or JwksClient(
        cfg.oidc_jwks_url,
        cache_ttl_seconds=cfg.jwks_cache_ttl_seconds,
        cooldown_seconds=cfg.jwks_refresh_cooldown_seconds,
        verify_tls=cfg.tls_verify,
    )
    verifier = OidcTokenVerifier(cfg, jwks)
    checker: ReadinessChecker = readiness_checker or LiveReadinessChecker(cfg, jwks)

    @asynccontextmanager
    async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if owns_jwks:
                jwks.close()

    application = FastAPI(
        title="GAI Portal API",
        version=cfg.version,
        openapi_url="/api/v1/openapi.json",
        docs_url=None,
        redoc_url=None,
        lifespan=_lifespan,
    )
    application.openapi_version = "3.1.0"
    application.state.settings = cfg
    application.state.jwks_client = jwks
    application.state.verifier = verifier
    application.state.readiness_checker = checker

    # Middleware order: CORSMiddleware outermost, AuditMiddleware wrapping routing & exceptions.
    application.add_middleware(AuditMiddleware, writer=audit_writer)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    application.include_router(health_router, prefix="/api/v1")

    @application.get("/api/v1/me", response_model=MeResponse, tags=["auth"])
    def read_me(
        request: Request,
        principal: Annotated[Principal, Depends(get_current_user)],
    ) -> MeResponse:
        """Return the signed-in user's verified GAI roles, permissions, and step-up MFA state."""
        active_verifier: OidcTokenVerifier = request.app.state.verifier
        perms = sorted(p.value for p in permissions_for_roles(principal.roles))
        return MeResponse(
            username=principal.username,
            subject=principal.subject,
            email=principal.email,
            roles=list(principal.roles),
            permissions=perms,
            acr=principal.acr,
            step_up_valid=active_verifier.is_step_up_valid(principal),
        )

    return application


def dump_openapi(output_path: pathlib.Path, *, app_instance: FastAPI | None = None) -> dict[str, Any]:
    """Generate deterministic OpenAPI 3.1 JSON to ``output_path`` without running a server."""
    target = app_instance or create_app()
    schema = target.openapi()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return schema


app = create_app()


def main(argv: list[str] | None = None) -> int:
    """CLI utility for offline OpenAPI 3.1 schema export."""
    parser = argparse.ArgumentParser(description="GAI API utilities")
    parser.add_argument(
        "--dump-openapi",
        type=pathlib.Path,
        required=True,
        help="Write OpenAPI 3.1 JSON schema to this path",
    )
    args = parser.parse_args(argv)
    dump_openapi(args.dump_openapi, app_instance=app)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
