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
from prometheus_client import CollectorRegistry

from gai.api.admin import (
    IntegrationScriptRunnerProtocol,
    RunEventStreamProtocol,
    TemporalIntegrationScriptRunner,
    ValkeyRunEventStream,
)
from gai.api.admin import router as admin_integrations_router
from gai.api.audit import AuditMiddleware, AuditWriter, DbAuditWriter
from gai.api.auth import JwksClient, OidcTokenVerifier, get_current_user
from gai.api.config import ApiSettings, get_api_settings
from gai.api.health import LiveReadinessChecker, ReadinessChecker
from gai.api.health import router as health_router
from gai.api.metrics import ApiMetrics, MetricsMiddleware, get_default_api_metrics, start_metrics_server
from gai.api.models import MeResponse, Principal
from gai.api.rbac import permissions_for_roles
from gai.api.read_store import PostgresReadStore, ReadStoreProtocol
from gai.api.routes import (
    actions_router,
    artifacts_router,
    backups_router,
    dashboard_router,
    devices_router,
    fcrs_router,
    network_router,
    runs_router,
    search_router,
)
from gai.api.routes.actions import ActionRunnerProtocol, TemporalActionRunner
from gai.api.routes.backups import BackupRunnerProtocol, TemporalBackupRunner
from gai.api.routes.devices import LiveNetBoxDeviceReader, NetBoxDeviceReaderProtocol
from gai.api.sse import RunEventPubSubProtocol, SseConnectionTracker, ValkeyRunEventPubSub
from gai.integrations import (
    IntegrationStoreProtocol,
    OpenBaoWriteOnlySecretSink,
    PostgresIntegrationStore,
    SecretSinkProtocol,
)
from gai.logging import RedactingFilter, redact_text


class RedactingArgsFilter(logging.Filter):
    """Redact each string argument but keep ``record.args`` as a tuple.

    uvicorn's AccessFormatter unpacks ``record.args`` (client, method, path, version, status),
    so the message-collapsing RedactingFilter (which sets ``args = None``) breaks every access
    log line. This filter redacts the arguments in place instead.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_text(a) if isinstance(a, str) else a for a in record.args
                )
            if isinstance(record.msg, str):
                record.msg = redact_text(record.msg)
        except Exception:  # noqa: BLE001 - redaction must never break logging
            record.msg = "[log message dropped: could not be redacted]"
            record.args = None
        return True


def _install_redaction_filters() -> None:
    """Attach redaction filters to API and HTTP library loggers without replacing handlers."""
    for name in ("uvicorn", "uvicorn.error", "httpx", "httpcore"):
        lgr = logging.getLogger(name)
        if not any(isinstance(f, RedactingFilter) for f in lgr.filters):
            lgr.addFilter(RedactingFilter())
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, RedactingArgsFilter) for f in access.filters):
        access.addFilter(RedactingArgsFilter())


def create_app(
    settings: ApiSettings | None = None,
    *,
    jwks_client: JwksClient | None = None,
    audit_writer: AuditWriter | None = None,
    readiness_checker: ReadinessChecker | None = None,
    integration_store: IntegrationStoreProtocol | None = None,
    secret_sink: SecretSinkProtocol | None = None,
    script_runner: IntegrationScriptRunnerProtocol | None = None,
    event_stream: RunEventStreamProtocol | None = None,
    read_store: ReadStoreProtocol | None = None,
    run_pubsub: RunEventPubSubProtocol | None = None,
    netbox_reader: NetBoxDeviceReaderProtocol | None = None,
    sse_tracker: SseConnectionTracker | None = None,
    action_runner: ActionRunnerProtocol | None = None,
    backup_runner: BackupRunnerProtocol | None = None,
    metrics_registry: CollectorRegistry | None = None,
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
    effective_audit_writer = audit_writer or DbAuditWriter()
    effective_store = integration_store or PostgresIntegrationStore()
    effective_sink = secret_sink or OpenBaoWriteOnlySecretSink(
        bao_addr=cfg.bao_addr,
        token_file=cfg.bao_api_write_token_file,
    )
    effective_runner = script_runner or TemporalIntegrationScriptRunner(cfg)
    effective_stream = event_stream or ValkeyRunEventStream(cfg)
    effective_read_store = read_store or PostgresReadStore()
    effective_run_pubsub = run_pubsub or ValkeyRunEventPubSub(cfg)
    effective_netbox_reader = netbox_reader or LiveNetBoxDeviceReader(cfg)
    effective_sse_tracker = sse_tracker or SseConnectionTracker(max_per_user=cfg.sse_max_connections_per_user)
    effective_action_runner = action_runner or TemporalActionRunner(cfg)
    effective_backup_runner = backup_runner or TemporalBackupRunner(cfg)
    api_metrics = (
        ApiMetrics(registry=metrics_registry)
        if metrics_registry is not None
        else get_default_api_metrics()
    )

    @asynccontextmanager
    async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
        metrics_server = (
            start_metrics_server(cfg.metrics_port, registry=api_metrics.registry)
            if cfg.metrics_enabled and cfg.metrics_port > 0
            else None
        )
        try:
            yield
        finally:
            if metrics_server is not None:
                metrics_server.stop()
            if owns_jwks:
                jwks.close()
            close_store = getattr(effective_read_store, "close", None)
            if callable(close_store):
                close_store()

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
    application.state.audit_writer = effective_audit_writer
    application.state.integration_store = effective_store
    application.state.secret_sink = effective_sink
    application.state.script_runner = effective_runner
    application.state.event_stream = effective_stream
    application.state.read_store = effective_read_store
    application.state.run_pubsub = effective_run_pubsub
    application.state.netbox_reader = effective_netbox_reader
    application.state.sse_tracker = effective_sse_tracker
    application.state.action_runner = effective_action_runner
    application.state.backup_runner = effective_backup_runner
    application.state.metrics = api_metrics

    # Middleware order: MetricsMiddleware outermost, then CORSMiddleware, then AuditMiddleware.
    application.add_middleware(AuditMiddleware, writer=effective_audit_writer)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Last-Event-ID"],
    )
    application.add_middleware(MetricsMiddleware, metrics=api_metrics)

    application.include_router(health_router, prefix="/api/v1")
    application.include_router(admin_integrations_router, prefix="/api/v1")
    application.include_router(dashboard_router, prefix="/api/v1")
    application.include_router(actions_router, prefix="/api/v1")
    application.include_router(backups_router, prefix="/api/v1")
    application.include_router(fcrs_router, prefix="/api/v1")
    application.include_router(runs_router, prefix="/api/v1")
    application.include_router(artifacts_router, prefix="/api/v1")
    application.include_router(devices_router, prefix="/api/v1")
    application.include_router(network_router, prefix="/api/v1")
    application.include_router(search_router, prefix="/api/v1")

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
