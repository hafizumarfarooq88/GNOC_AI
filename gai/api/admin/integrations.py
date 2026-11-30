"""Admin -> External Integrations API router (provider registry, write-only secrets, checks, SSE)."""
from __future__ import annotations

import asyncio
import json
import re
import uuid
from collections.abc import AsyncIterator, Callable
from datetime import date, datetime
from typing import Annotated, Any, Literal, Protocol

import anyio.to_thread
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from gai.api.audit import AuditRecord
from gai.api.config import ApiSettings
from gai.api.models import Principal
from gai.api.rbac import Permission, require, require_step_up_permission
from gai.api.sse import (
    ReplaySnapshot,
    SseConnectionTracker,
    ValkeyRunEventPubSub,
    parse_last_event_id,
    stream_run_events,
)
from gai.integrations import (
    ConnectionStatus,
    IntegrationConflictError,
    IntegrationGroupView,
    IntegrationStoreProtocol,
    SecretSinkError,
    SecretSinkProtocol,
    StoredIntegrationSettings,
    build_credential_ref,
    build_integration_groups,
    compute_connection_status,
)
from gai.logging import get_logger, redact_text, register_secret
from gai.ticketing import ensure_builtin_providers_registered, get_provider
from gai.ticketing.fcr_fields import STANDARD_FCR_FIELDS, FcrFieldSpec
from gai.worker.models import ScriptRunInput

logger = get_logger("gai.api.admin.integrations")

_CHILD_LINE_PREFIX = "    | "

_VALID_SSE_RUN_ID_RE = re.compile(
    r"^integration-(?:check|fields)-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


class IntegrationsOverviewResponse(BaseModel):
    """Grouped External Integrations view across all 5 categories."""

    model_config = ConfigDict(extra="forbid")

    groups: list[IntegrationGroupView]


class CheckSummaryResponse(BaseModel):
    """Latest persisted connection check outcome (sanitized)."""

    model_config = ConfigDict(extra="forbid")

    settings_version: int
    outcome: Literal["passed", "failed"]
    steps: list[dict[str, Any]]
    run_id: str | None = None
    checked_by: str
    checked_at: datetime | str | None = None


class TicketingProviderDetailResponse(BaseModel):
    """Provider contract, schema, non-secret settings metadata, and latest check status."""

    model_config = ConfigDict(extra="forbid")

    provider: str
    display_name: str
    description: str
    capabilities: list[str]
    json_schema: dict[str, Any]
    secret_fields: list[str]
    standard_fcr_fields: list[FcrFieldSpec]
    configured: bool
    version: int
    enabled: bool
    status: ConnectionStatus
    status_label: str
    config: dict[str, Any]
    token_set: bool
    token_set_at: datetime | None = None
    token_set_by: str | None = None
    token_expires_on: date | None = None
    updated_at: datetime | None = None
    updated_by: str | None = None
    latest_check: CheckSummaryResponse | None = None
    can_enable: bool
    enable_blocked_reason: str | None = None


class SaveTicketingSettingsRequest(BaseModel):
    """Save non-secret ticketing settings and optionally write-only API token."""

    model_config = ConfigDict(extra="forbid")

    site_url: str
    token_type: Literal["classic", "scoped"] = "classic"  # noqa: S105
    account_email: str
    api_token: str | None = Field(
        default=None,
        description="Write-only API token; never stored in DB or returned.",
    )
    token_expires_on: date | None = None
    project_key: str = ""
    request_type_id: str = ""
    intake_jql: str = ""
    business_approved_status: str = ""
    field_mapping: dict[str, str] = Field(default_factory=dict)


class ReplaceTokenRequest(BaseModel):
    """Write-only token replacement payload (always step-up protected)."""

    model_config = ConfigDict(extra="forbid")

    account_email: str | None = None
    api_token: str
    token_expires_on: date | None = None


class StartCheckRequest(BaseModel):
    """Start a worker connection check workflow with optional transient sample ticket preview."""

    model_config = ConfigDict(extra="forbid")

    sample_issue_key: str | None = Field(default=None, max_length=64)


class StartCheckResponse(BaseModel):
    """Accepted background check run reference."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    workflow_id: str
    channel: str
    settings_version: int


class DiscoverFieldsResponse(BaseModel):
    """Jira/ticketing fields, issue types, and workflow statuses returned by discovery script."""

    model_config = ConfigDict(extra="forbid")

    provider: str
    fields: list[dict[str, Any]]
    issue_types: list[dict[str, Any]]
    statuses: list[dict[str, Any]]


class SetEnabledRequest(BaseModel):
    """Toggle ticketing integration enabled state."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool


class IntegrationScriptRunnerProtocol(Protocol):
    """Interface for triggering integration check and field-discovery workflows."""

    def start_check(
        self,
        *,
        run_id: str,
        provider: str,
        settings: StoredIntegrationSettings,
        checked_by: str,
        sample_issue_key: str | None,
    ) -> dict[str, Any]: ...

    def discover_fields(
        self,
        *,
        run_id: str,
        provider: str,
        settings: StoredIntegrationSettings,
    ) -> dict[str, Any]: ...


class RunEventStreamProtocol(Protocol):
    """Interface reading Valkey Pub/Sub check events for one run_id."""

    def read_events(self, run_id: str) -> list[dict[str, Any]]: ...


class TemporalIntegrationScriptRunner:
    """Dispatches integration scripts via Temporal ``ScriptRun`` workflow without secrets in history."""

    def __init__(self, settings: ApiSettings) -> None:
        self._settings = settings

    async def _connect_temporal(self) -> Any:
        from temporalio.client import Client

        return await Client.connect(
            self._settings.temporal_address,
            namespace=self._settings.temporal_namespace,
        )

    def start_check(
        self,
        *,
        run_id: str,
        provider: str,
        settings: StoredIntegrationSettings,
        checked_by: str,
        sample_issue_key: str | None,
    ) -> dict[str, Any]:
        argv = [
            "--provider",
            provider,
            "--settings-version",
            str(settings.version),
            "--run-id",
            run_id,
            "--checked-by",
            checked_by,
        ]
        if sample_issue_key and sample_issue_key.strip():
            argv.extend(["--sample-issue", sample_issue_key.strip()])

        workflow_id = f"script-{run_id}"
        inp = ScriptRunInput(
            script="jira-connection-check.py",
            args=argv,
            actor=checked_by,
            run_id=run_id,
            title=f"Ticketing check ({provider} v{settings.version})",
        )

        async def _launch() -> None:
            client = await self._connect_temporal()
            await client.start_workflow(
                "ScriptRun",
                inp,
                id=workflow_id,
                task_queue=self._settings.temporal_task_queue,
            )

        asyncio.run(_launch())
        return {
            "run_id": run_id,
            "workflow_id": workflow_id,
            "channel": f"gai:run:{run_id}",
        }

    def discover_fields(
        self,
        *,
        run_id: str,
        provider: str,
        settings: StoredIntegrationSettings,
    ) -> dict[str, Any]:
        workflow_id = f"script-{run_id}"
        inp = ScriptRunInput(
            script="jira-fields-collect.py",
            args=[
                "--provider",
                provider,
                "--settings-version",
                str(settings.version),
            ],
            actor="system",
            run_id=run_id,
            title=f"Ticketing field discovery ({provider} v{settings.version})",
        )

        async def _execute() -> dict[str, Any]:
            client = await self._connect_temporal()
            out = await client.execute_workflow(
                "ScriptRun",
                inp,
                id=workflow_id,
                task_queue=self._settings.temporal_task_queue,
            )
            if isinstance(out, dict):
                out_payload = out.get("result") or out.get("output") or {}
                results = out_payload.get("results") or [] if isinstance(out_payload, dict) else []
            else:
                out_payload = getattr(out, "result", None)
                if out_payload is None:
                    out_payload = getattr(out, "output", None)
                results = out_payload.get("results", []) if isinstance(out_payload, dict) else []
            if not results or results[0].get("status") != "ok":
                err = results[0].get("error") if results else "Field discovery failed"
                raise RuntimeError(str(err))
            parsed = json.loads(results[0]["changes"][0])
            return dict(parsed) if isinstance(parsed, dict) else {}

        return asyncio.run(_execute())


class ValkeyRunEventStream:
    """Streams transient check steps and preview rows from Valkey ``gai:run:<run_id>``."""

    def __init__(self, settings: ApiSettings) -> None:
        self._settings = settings

    def read_events(self, run_id: str) -> list[dict[str, Any]]:
        return []

    async def stream_sse(
        self,
        run_id: str,
        *,
        store: IntegrationStoreProtocol,
        last_event_id: int = 0,
        on_close: Callable[[], None] | None = None,
    ) -> AsyncIterator[str]:
        del store  # transient integration check steps live in Valkey pubsub only
        pubsub = ValkeyRunEventPubSub(self._settings)
        async for frame in stream_run_events(
            channel=f"gai:run:{run_id}",
            last_event_id=last_event_id,
            pubsub=pubsub,
            replay_fetcher=lambda _cursor: ReplaySnapshot(finished=False, lines=[]),
            message_parser=parse_integration_doc,
            keepalive_seconds=min(2.0, float(self._settings.sse_keepalive_seconds)),
            max_duration_seconds=min(120.0, float(self._settings.sse_max_duration_seconds)),
            on_close=on_close,
        ):
            yield frame


def parse_integration_doc(doc: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """Convert one decoded Valkey JSON document into ``(event_kind, payload)`` for check streams."""
    msg_type = doc.get("type")
    if msg_type == "line":
        text = str(doc.get("text") or "")
        # gai.steps forwards a child script's stderr lines as "    | <line>" (transient PREVIEW
        # lines are forwarded bare), so strip that prefix before matching STEP / PREVIEW.
        text = text.removeprefix(_CHILD_LINE_PREFIX)
        if text.startswith("STEP "):
            try:
                return "step", {"kind": "step", "step": json.loads(text[5:])}
            except ValueError:
                return None
        if text.startswith("PREVIEW "):
            try:
                payload = json.loads(text[8:])
                return "preview", {"kind": "preview", "rows": payload.get("rows", [])}
            except ValueError:
                return None
        return "line", {"kind": "line", "text": text}
    if msg_type == "result":
        payload = {
            "kind": "result",
            "ok": bool(doc.get("ok")),
            "outcome": "passed" if doc.get("ok") else "failed",
            "text": doc.get("text"),
        }
        return "result", payload
    return None


def _parse_valkey_message(raw_data: str) -> dict[str, Any] | None:
    try:
        doc = json.loads(raw_data)
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    parsed = parse_integration_doc(doc)
    return parsed[1] if parsed is not None else None


def _get_provider_or_404(provider_id: str) -> Any:
    ensure_builtin_providers_registered()
    try:
        return get_provider(provider_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Unknown ticketing provider '{provider_id}'") from exc


def _record_domain_audit(
    request: Request,
    *,
    principal: Principal,
    action: str,
    object_id: str,
    detail: dict[str, Any],
) -> None:
    writer = getattr(request.app.state, "audit_writer", None)
    if writer is not None:
        writer.write(
            AuditRecord(
                actor_type="user",
                actor=principal.username,
                action=action,
                object_type="integration_settings",
                object_id=redact_text(object_id),
                detail={k: redact_text(str(v)) if isinstance(v, str) else v for k, v in detail.items()},
            )
        )
        request.state.audit_written = True


def _build_detail_response(
    provider_impl: Any,
    store: IntegrationStoreProtocol,
) -> TicketingProviderDetailResponse:
    setting = store.get_setting("ticketing", provider_impl.provider_id, "main")
    latest = store.get_latest_check(setting.id) if setting is not None else None
    status_code, status_label = compute_connection_status(setting, latest)

    can_enable = False
    enable_blocked_reason: str | None = None
    if setting is None:
        enable_blocked_reason = "Save settings and pass a connection check before enabling."
    elif setting.enabled:
        can_enable = True
    else:
        same_version_check = store.get_latest_check_for_version(setting.id, setting.version)
        if same_version_check is None or same_version_check.get("outcome") != "passed":
            enable_blocked_reason = (
                "Run and pass a connection check on the current settings version before enabling."
            )
        else:
            other_enabled = [
                row for row in store.list_by_kind("ticketing") if row.id != setting.id and row.enabled
            ]
            if other_enabled:
                enable_blocked_reason = (
                    f"Another ticketing provider ({other_enabled[0].provider}) is already enabled in Release 1."  # noqa: E501
                )
            else:
                can_enable = True

    latest_summary = (
        CheckSummaryResponse(
            settings_version=int(latest["settings_version"]),
            outcome=latest["outcome"],
            steps=list(latest["steps"]),
            run_id=latest.get("run_id"),
            checked_by=str(latest["checked_by"]),
            checked_at=latest.get("checked_at"),
        )
        if latest is not None
        else None
    )

    return TicketingProviderDetailResponse(
        provider=provider_impl.provider_id,
        display_name=provider_impl.display_name,
        description=provider_impl.description,
        capabilities=sorted(provider_impl.capabilities),
        json_schema=provider_impl.json_schema(),
        secret_fields=list(provider_impl.secret_fields()),
        standard_fcr_fields=list(STANDARD_FCR_FIELDS),
        configured=setting is not None,
        version=setting.version if setting else 0,
        enabled=setting.enabled if setting else False,
        status=status_code,
        status_label=status_label,
        config=dict(setting.config) if setting else {},
        token_set=bool(setting and setting.token_set_at is not None),
        token_set_at=setting.token_set_at if setting else None,
        token_set_by=setting.token_set_by if setting else None,
        token_expires_on=setting.token_expires_on if setting else None,
        updated_at=setting.updated_at if setting else None,
        updated_by=setting.updated_by if setting else None,
        latest_check=latest_summary,
        can_enable=can_enable,
        enable_blocked_reason=enable_blocked_reason,
    )


router = APIRouter(prefix="/admin/integrations", tags=["admin-integrations"])

_REQUIRE_READ = require(Permission.ADMIN_INTEGRATIONS_READ)
_REQUIRE_MANAGE = require(Permission.ADMIN_INTEGRATIONS_MANAGE)
_REQUIRE_STEP_UP_MANAGE = require_step_up_permission(Permission.ADMIN_INTEGRATIONS_MANAGE)


@router.get("", response_model=IntegrationsOverviewResponse)
async def list_external_integrations(
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_READ)],
) -> IntegrationsOverviewResponse:
    """List all 5 Admin External Integrations groups using the ticketing provider registry."""
    store: IntegrationStoreProtocol = request.app.state.integration_store
    groups = await anyio.to_thread.run_sync(build_integration_groups, store)
    return IntegrationsOverviewResponse(groups=groups)


@router.get("/ticketing/{provider}", response_model=TicketingProviderDetailResponse)
async def get_ticketing_provider_detail(
    provider: str,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_READ)],
) -> TicketingProviderDetailResponse:
    """Return dynamic schema metadata, saved non-secret settings, and latest check status."""
    provider_impl = _get_provider_or_404(provider)
    store: IntegrationStoreProtocol = request.app.state.integration_store
    return await anyio.to_thread.run_sync(_build_detail_response, provider_impl, store)


@router.put("/ticketing/{provider}", response_model=TicketingProviderDetailResponse)
async def save_ticketing_provider_settings(
    provider: str,
    payload: SaveTicketingSettingsRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_MANAGE)],
) -> TicketingProviderDetailResponse:
    """Validate and save ticketing configuration; requires step-up MFA for token or site_url changes."""
    provider_impl = _get_provider_or_404(provider)
    store: IntegrationStoreProtocol = request.app.state.integration_store
    sink: SecretSinkProtocol = request.app.state.secret_sink
    app_cfg: ApiSettings = request.app.state.settings
    verifier = request.app.state.verifier

    if payload.api_token:
        register_secret(payload.api_token)

    raw_non_secret = {
        "site_url": payload.site_url,
        "token_type": payload.token_type,
        "account_email": payload.account_email,
        "project_key": payload.project_key,
        "request_type_id": payload.request_type_id,
        "intake_jql": payload.intake_jql,
        "business_approved_status": payload.business_approved_status,
        "field_mapping": payload.field_mapping,
    }
    try:
        validated_config = provider_impl.validate_config(
            raw_non_secret,
            allowed_hosts=app_cfg.jira_allowed_hosts,
        )
    except (ValueError, ValidationError) as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    existing = await anyio.to_thread.run_sync(store.get_setting, "ticketing", provider, "main")
    site_url_changed = existing is None or str(existing.config.get("site_url", "")) != str(
        validated_config.get("site_url", "")
    )
    has_token = bool(payload.api_token and payload.api_token.strip())
    if (has_token or site_url_changed) and not verifier.is_step_up_valid(principal):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Step-up MFA confirmation (gai-step-up) is required to set credentials "
                "or change the site URL."
            ),
        )

    cred_ref = (
        existing.credential_ref
        if existing is not None
        else build_credential_ref("ticketing", provider, "main")
    )
    if has_token and payload.api_token is not None:
        try:
            await anyio.to_thread.run_sync(
                sink.write_token,
                cred_ref,
                str(validated_config.get("account_email") or payload.account_email),
                payload.api_token,
            )
        except SecretSinkError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to store API token in OpenBao secret sink.",
            ) from exc

    def _save_and_build() -> TicketingProviderDetailResponse:
        saved = store.save_settings(
            kind="ticketing",
            provider=provider,
            name="main",
            config=validated_config,
            credential_ref=cred_ref,
            updated_by=principal.username,
            token_expires_on=payload.token_expires_on,
            token_replaced=has_token,
        )
        _record_domain_audit(
            request,
            principal=principal,
            action="integration.token_replaced" if has_token else "integration.settings_changed",
            object_id=f"{provider}:{saved.version}",
            detail={
                "provider": provider,
                "version": saved.version,
                "site_url": validated_config.get("site_url"),
                "token_replaced": has_token,
            },
        )
        return _build_detail_response(provider_impl, store)

    return await anyio.to_thread.run_sync(_save_and_build)


@router.post("/ticketing/{provider}/token", response_model=TicketingProviderDetailResponse)
async def replace_ticketing_token(
    provider: str,
    payload: ReplaceTokenRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_STEP_UP_MANAGE)],
) -> TicketingProviderDetailResponse:
    """Write-only token replacement with mandatory step-up MFA; bumps version & disables connection (C1)."""
    provider_impl = _get_provider_or_404(provider)
    store: IntegrationStoreProtocol = request.app.state.integration_store
    sink: SecretSinkProtocol = request.app.state.secret_sink

    if not payload.api_token or not payload.api_token.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="API token cannot be empty",
        )
    register_secret(payload.api_token)

    existing = await anyio.to_thread.run_sync(store.get_setting, "ticketing", provider, "main")
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Save connection settings before replacing the API token.",
        )

    username = (payload.account_email or str(existing.config.get("account_email") or "")).strip()
    if not username or "@" not in username:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Valid account email is required when writing token",
        )

    try:
        await anyio.to_thread.run_sync(sink.write_token, existing.credential_ref, username, payload.api_token)
    except SecretSinkError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to store API token in OpenBao secret sink.",
        ) from exc

    def _update_meta() -> TicketingProviderDetailResponse:
        try:
            saved = store.record_token_metadata(
                kind="ticketing",
                provider=provider,
                name="main",
                updated_by=principal.username,
                token_expires_on=payload.token_expires_on,
                account_email=username,
            )
        except IntegrationConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        _record_domain_audit(
            request,
            principal=principal,
            action="integration.token_replaced",
            object_id=f"{provider}:{saved.version}",
            detail={"provider": provider, "version": saved.version},
        )
        return _build_detail_response(provider_impl, store)

    return await anyio.to_thread.run_sync(_update_meta)


@router.post(
    "/ticketing/{provider}/check",
    response_model=StartCheckResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def start_ticketing_connection_check(
    provider: str,
    payload: StartCheckRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_MANAGE)],
) -> StartCheckResponse:
    """Trigger asynchronous worker connection check with Valkey SSE streaming."""
    _get_provider_or_404(provider)
    store: IntegrationStoreProtocol = request.app.state.integration_store
    runner: IntegrationScriptRunnerProtocol = request.app.state.script_runner

    setting = await anyio.to_thread.run_sync(store.get_setting, "ticketing", provider, "main")
    if setting is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Save integration settings before running a connection check.",
        )

    run_id = f"integration-check-{uuid.uuid4()}"

    def _dispatch() -> StartCheckResponse:
        info = runner.start_check(
            run_id=run_id,
            provider=provider,
            settings=setting,
            checked_by=principal.username,
            sample_issue_key=payload.sample_issue_key,
        )
        _record_domain_audit(
            request,
            principal=principal,
            action="integration.check_run",
            object_id=f"{provider}:{setting.version}",
            detail={"provider": provider, "version": setting.version, "run_id": run_id},
        )
        return StartCheckResponse(
            run_id=run_id,
            workflow_id=str(info.get("workflow_id") or f"script-{run_id}"),
            channel=str(info.get("channel") or f"gai:run:{run_id}"),
            settings_version=setting.version,
        )

    return await anyio.to_thread.run_sync(_dispatch)


@router.post("/ticketing/{provider}/fields", response_model=DiscoverFieldsResponse)
async def discover_ticketing_fields(
    provider: str,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_MANAGE)],
) -> DiscoverFieldsResponse:
    """Run synchronous Temporal discovery script returning fields, issue types, and workflow statuses."""
    _get_provider_or_404(provider)
    store: IntegrationStoreProtocol = request.app.state.integration_store
    runner: IntegrationScriptRunnerProtocol = request.app.state.script_runner

    setting = await anyio.to_thread.run_sync(store.get_setting, "ticketing", provider, "main")
    if setting is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Save Jira settings and API token before refreshing fields.",
        )

    run_id = f"integration-fields-{uuid.uuid4()}"

    def _run_discovery() -> DiscoverFieldsResponse:
        try:
            raw = runner.discover_fields(run_id=run_id, provider=provider, settings=setting)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=redact_text(str(exc)),
            ) from exc
        _record_domain_audit(
            request,
            principal=principal,
            action="integration.fields_refreshed",
            object_id=f"{provider}:{setting.version}",
            detail={"provider": provider, "version": setting.version, "run_id": run_id},
        )
        return DiscoverFieldsResponse(
            provider=str(raw.get("provider") or provider),
            fields=list(raw.get("fields") or []),
            issue_types=list(raw.get("issue_types") or []),
            statuses=list(raw.get("statuses") or []),
        )

    return await anyio.to_thread.run_sync(_run_discovery)


@router.put("/ticketing/{provider}/enabled", response_model=TicketingProviderDetailResponse)
async def set_ticketing_provider_enabled(
    provider: str,
    payload: SetEnabledRequest,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_MANAGE)],
) -> TicketingProviderDetailResponse:
    """Enable/disable ticketing integration (requires step-up, passed check on version, single enabled)."""
    provider_impl = _get_provider_or_404(provider)
    store: IntegrationStoreProtocol = request.app.state.integration_store
    verifier = request.app.state.verifier

    if payload.enabled and not verifier.is_step_up_valid(principal):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Step-up MFA confirmation (gai-step-up) is required to enable a ticketing integration.",
        )

    def _toggle() -> TicketingProviderDetailResponse:
        try:
            updated = store.set_enabled(
                kind="ticketing",
                provider=provider,
                name="main",
                enabled=payload.enabled,
                updated_by=principal.username,
            )
        except IntegrationConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        _record_domain_audit(
            request,
            principal=principal,
            action="integration.enabled" if payload.enabled else "integration.disabled",
            object_id=f"{provider}:{updated.version}",
            detail={"provider": provider, "version": updated.version, "enabled": payload.enabled},
        )
        return _build_detail_response(provider_impl, store)

    return await anyio.to_thread.run_sync(_toggle)


@router.get("/runs/{run_id}/events")
async def stream_integration_run_events(
    run_id: str,
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_READ)],
) -> StreamingResponse:
    """Stream live check steps and transient sample-ticket previews via authenticated SSE (C5)."""
    if not _VALID_SSE_RUN_ID_RE.match(run_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Integration run not found")

    event_stream: Any = request.app.state.event_stream
    store: IntegrationStoreProtocol = request.app.state.integration_store
    tracker: SseConnectionTracker | None = getattr(request.app.state, "sse_tracker", None)
    if tracker is not None and not tracker.try_acquire(principal.username):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many concurrent SSE streams open for user",
        )
    on_close = (lambda: tracker.release(principal.username)) if tracker is not None else None
    last_event_id = parse_last_event_id(request.headers.get("last-event-id"))

    if hasattr(event_stream, "stream_sse"):
        return StreamingResponse(
            event_stream.stream_sse(
                run_id,
                store=store,
                last_event_id=last_event_id,
                on_close=on_close,
            ),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    events = event_stream.read_events(run_id)

    async def _memory_sse() -> AsyncIterator[str]:
        try:
            for ev in events:
                ev_kind = str(ev.get("kind") or "message")
                yield f"event: {ev_kind}\ndata: {json.dumps(ev)}\n\n"
        finally:
            if on_close is not None:
                on_close()

    return StreamingResponse(
        _memory_sse(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
