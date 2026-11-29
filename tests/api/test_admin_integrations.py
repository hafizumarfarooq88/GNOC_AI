"""API tests for WP-10 T11 External Integrations, RBAC, step-up MFA, C1/C2/C3/C5, and token redaction."""
from __future__ import annotations

import logging
import pathlib
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, date, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings
from gai.api.rbac import Role
from gai.integrations.settings import (
    CheckRecordInput,
    IntegrationConflictError,
    StoredIntegrationSettings,
)
from gai.secrets import Credential
from gai.ticketing.base import (
    ConnectionCheckReport,
    ConnectionCheckStep,
    FieldDiscoveryResult,
    ProviderCapability,
    SamplePreviewRow,
    register_provider,
    unregister_provider,
)

from .helpers import (
    ConfigurableReadinessChecker,
    KeyPair,
    RecordingAuditWriter,
)

ALL_ROLES = [role.value for role in Role]

FIXTURES = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "jira"


class InMemoryIntegrationStore:
    """In-memory integration store enforcing the exact DB triggers/indexes of 0007."""

    def __init__(self) -> None:
        self._next_id = 1
        self._next_check_id = 1
        self.rows: dict[tuple[str, str, str], StoredIntegrationSettings] = {}
        self.checks: list[dict[str, Any]] = []

    def list_by_kind(self, kind: str) -> list[StoredIntegrationSettings]:
        return [r for r in self.rows.values() if r.kind == kind]

    def get_setting(self, kind: str, provider: str, name: str = "main") -> StoredIntegrationSettings | None:
        return self.rows.get((kind, provider, name))

    def get_latest_check(self, integration_id: int) -> dict[str, Any] | None:
        matches = [c for c in self.checks if c["integration_id"] == integration_id]
        return matches[-1] if matches else None

    def get_latest_check_for_version(self, integration_id: int, settings_version: int) -> dict[str, Any] | None:
        matches = [
            c
            for c in self.checks
            if c["integration_id"] == integration_id and c["settings_version"] == settings_version
        ]
        return matches[-1] if matches else None

    def save_settings(
        self,
        *,
        kind: str,
        provider: str,
        name: str = "main",
        config: dict[str, Any],
        credential_ref: str,
        updated_by: str,
        token_expires_on: date | None = None,
        token_replaced: bool = False,
    ) -> StoredIntegrationSettings:
        key = (kind, provider, name)
        now = datetime.now(UTC)
        existing = self.rows.get(key)
        if existing is None:
            row = StoredIntegrationSettings(
                id=self._next_id,
                kind=kind,
                provider=provider,
                name=name,
                version=1,
                config=dict(config),
                credential_ref=credential_ref,
                token_set_at=now if token_replaced else None,
                token_set_by=updated_by if token_replaced else None,
                token_expires_on=token_expires_on,
                enabled=False,
                updated_at=now,
                updated_by=updated_by,
            )
            self._next_id += 1
            self.rows[key] = row
            return row

        row = StoredIntegrationSettings(
            id=existing.id,
            kind=existing.kind,
            provider=existing.provider,
            name=existing.name,
            version=existing.version + 1,
            config=dict(config),
            credential_ref=credential_ref,
            token_set_at=now if token_replaced else existing.token_set_at,
            token_set_by=updated_by if token_replaced else existing.token_set_by,
            token_expires_on=token_expires_on if token_replaced else existing.token_expires_on,
            enabled=False,
            updated_at=now,
            updated_by=updated_by,
        )
        self.rows[key] = row
        return row

    def record_token_metadata(
        self,
        *,
        kind: str,
        provider: str,
        name: str = "main",
        updated_by: str,
        token_expires_on: date | None,
        account_email: str | None = None,
    ) -> StoredIntegrationSettings:
        existing = self.rows.get((kind, provider, name))
        if existing is None:
            raise IntegrationConflictError("Save connection settings before replacing the API token.")
        now = datetime.now(UTC)
        cfg = dict(existing.config)
        if account_email is not None:
            cfg["account_email"] = account_email
        row = StoredIntegrationSettings(
            id=existing.id,
            kind=existing.kind,
            provider=existing.provider,
            name=existing.name,
            version=existing.version + 1,
            config=cfg,
            credential_ref=existing.credential_ref,
            token_set_at=now,
            token_set_by=updated_by,
            token_expires_on=token_expires_on,
            enabled=False,
            updated_at=now,
            updated_by=updated_by,
        )
        self.rows[(kind, provider, name)] = row
        return row

    def record_check_worker_only(self, item: CheckRecordInput) -> dict[str, Any]:
        rec = {
            "id": self._next_check_id,
            "integration_id": item.integration_id,
            "settings_version": item.settings_version,
            "outcome": item.outcome,
            "steps": list(item.steps),
            "run_id": item.run_id,
            "checked_by": item.checked_by,
            "checked_at": datetime.now(UTC).isoformat(),
        }
        self._next_check_id += 1
        self.checks.append(rec)
        return rec

    def set_enabled(
        self,
        *,
        kind: str,
        provider: str,
        name: str = "main",
        enabled: bool,
        updated_by: str,
    ) -> StoredIntegrationSettings:
        existing = self.rows.get((kind, provider, name))
        if existing is None:
            raise IntegrationConflictError("Integration settings must be saved first.")
        if enabled:
            latest = self.get_latest_check_for_version(existing.id, existing.version)
            if latest is None or latest["outcome"] != "passed":
                raise IntegrationConflictError(
                    "Connection cannot be enabled until a connection check passes for the current settings version."
                )
            for other in self.rows.values():
                if other.kind == kind and other.id != existing.id and other.enabled:
                    raise IntegrationConflictError(
                        f"Another {kind} integration ({other.provider}) is already enabled in Release 1."
                    )
        now = datetime.now(UTC)
        row = existing.model_copy(update={"enabled": enabled, "updated_at": now, "updated_by": updated_by})
        self.rows[(kind, provider, name)] = row
        return row

    def get_netbox_collector_summary(self) -> dict[str, Any] | None:
        return None


class RecordingSecretSink:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []

    def write_token(self, ref: str, username: str, secret: str) -> None:
        self.calls.append((ref, username, secret))


class FakeEventStream:
    def __init__(self) -> None:
        self.channels: dict[str, list[dict[str, Any]]] = {}

    def publish(self, run_id: str, event: dict[str, Any]) -> None:
        self.channels.setdefault(run_id, []).append(event)

    def read_events(self, run_id: str) -> list[dict[str, Any]]:
        return list(self.channels.get(run_id, []))


class FakeScriptRunner:
    def __init__(self, store: InMemoryIntegrationStore, events: FakeEventStream) -> None:
        self.store = store
        self.events = events
        self.temporal_histories: list[dict[str, Any]] = []
        self.ledger_rows: list[dict[str, Any]] = []
        self.sample_preview_value: str | None = None
        self.next_check_outcome: str = "passed"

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
            "jira-connection-check.py",
            "--provider",
            provider,
            "--settings-version",
            str(settings.version),
            "--run-id",
            run_id,
        ]
        if sample_issue_key:
            argv.extend(["--sample-issue", sample_issue_key])
        self.temporal_histories.append({"workflow_id": f"script-{run_id}", "argv": argv})
        self.ledger_rows.append({"run_id": run_id, "script": "jira-connection-check.py", "status": "succeeded"})

        steps = [
            {"id": "connectivity", "label": "Connectivity & TLS", "status": "pass", "summary": "TLS verified"},
            {"id": "auth", "label": "Sign-in", "status": "pass", "summary": "Signed in as GAI Automation Bot"},
            {"id": "project", "label": "Project", "status": "pass", "summary": "Project SD found"},
            {"id": "issue_type", "label": "Request type", "status": "pass", "summary": "Issue type ok"},
            {"id": "fields", "label": "Mapped fields", "status": "pass", "summary": "Fields valid"},
            {"id": "jql", "label": "Intake JQL", "status": "pass", "summary": "JQL syntax ok"},
            {"id": "sample_preview", "label": "Sample ticket preview", "status": "pass", "summary": "3 fields present"},
            {"id": "permissions", "label": "WP-13 permissions", "status": "pass", "summary": "All permissions present"},
        ]
        for s in steps:
            self.events.publish(run_id, {"kind": "step", "step": s})
        if sample_issue_key and self.sample_preview_value:
            # C3: preview value ONLY exists on transient Valkey/SSE channel, never stored in ledger/checks/history/audit.
            self.events.publish(
                run_id,
                {
                    "kind": "preview",
                    "rows": [
                        {
                            "field_key": "source",
                            "jira_field_id": "customfield_10042",
                            "present": True,
                            "preview_value": self.sample_preview_value,
                        }
                    ],
                },
            )
        self.store.record_check_worker_only(
            CheckRecordInput(
                integration_id=settings.id,
                settings_version=settings.version,
                outcome=self.next_check_outcome,
                steps=steps,
                run_id=run_id,
                checked_by=checked_by,
            )
        )
        self.events.publish(run_id, {"kind": "result", "outcome": self.next_check_outcome, "steps": steps})
        return {"run_id": run_id, "workflow_id": f"script-{run_id}", "channel": f"gai:run:{run_id}"}

    def discover_fields(
        self,
        *,
        run_id: str,
        provider: str,
        settings: StoredIntegrationSettings,
    ) -> dict[str, Any]:
        return {
            "provider": provider,
            "fields": [
                {
                    "id": "customfield_10042",
                    "name": "Source Addresses",
                    "custom": True,
                    "schema_type": "string",
                    "compatible_with": {"source": True, "destination": True, "ports": True},
                    "incompatible_reason": {},
                },
                {
                    "id": "customfield_10050",
                    "name": "Rule Direction",
                    "custom": True,
                    "schema_type": "option",
                    "compatible_with": {"direction": True, "source": False},
                    "incompatible_reason": {"source": "Field schema 'option' is not readable as a plain string"},
                },
            ],
            "issue_types": [{"id": "10002", "name": "Firewall Change Request", "description": "FCR intake"}],
            "statuses": [{"id": "10010", "name": "Approved by CAB", "category": "indeterminate"}],
        }


@pytest.fixture
def integrations_harness(
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
) -> Iterator[tuple[TestClient, InMemoryIntegrationStore, RecordingSecretSink, FakeScriptRunner, FakeEventStream]]:
    store = InMemoryIntegrationStore()
    sink = RecordingSecretSink()
    events = FakeEventStream()
    runner = FakeScriptRunner(store, events)
    app = create_app(
        settings=api_settings,
        jwks_client=jwks_client,
        audit_writer=audit_spy,
        readiness_checker=readiness_checker,
        integration_store=store,
        secret_sink=sink,
        script_runner=runner,
        event_stream=events,
    )
    with TestClient(app) as client:
        yield client, store, sink, runner, events


def _valid_jira_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "site_url": "https://example.atlassian.net",
        "token_type": "classic",
        "account_email": "gai-bot@example.com",
        "token_expires_on": "2027-06-01",
        "project_key": "SD",
        "request_type_id": "10002",
        "intake_jql": 'project = SD AND status = "Approved by CAB"',
        "business_approved_status": "Approved by CAB",
        "field_mapping": {"source": "customfield_10042"},
    }
    payload.update(overrides)
    return payload


def test_admin_integrations_rbac_all_seven_roles_and_auditor_readonly(
    integrations_harness: tuple[TestClient, InMemoryIntegrationStore, RecordingSecretSink, FakeScriptRunner, FakeEventStream],
    primary_keypair: KeyPair,
) -> None:
    """AC 4: Admin manages, Auditor reads only, all other 5 roles receive 403."""
    client, _, _, _, _ = integrations_harness
    for role in ALL_ROLES:
        tok = primary_keypair.mint_token(roles=[role], username=f"user.{role}")
        headers = {"Authorization": f"Bearer {tok}"}
        list_resp = client.get("/api/v1/admin/integrations", headers=headers)
        detail_resp = client.get("/api/v1/admin/integrations/ticketing/jira_cloud", headers=headers)
        if role in {"gai-admin", "gai-auditor"}:
            assert list_resp.status_code == 200, role
            assert detail_resp.status_code == 200, role
            groups = [g["key"] for g in list_resp.json()["groups"]]
            assert groups == ["ticketing", "directory", "notification", "security", "ipam"]
        else:
            assert list_resp.status_code == 403, role
            assert detail_resp.status_code == 403, role

        if role != "gai-admin":
            step_tok = primary_keypair.mint_token(roles=[role], acr="gai-step-up", auth_time_offset=0)
            put_resp = client.put(
                "/api/v1/admin/integrations/ticketing/jira_cloud",
                json=_valid_jira_payload(api_token="fake-synthetic-token"),
                headers={"Authorization": f"Bearer {step_tok}"},
            )
            assert put_resp.status_code == 403, f"Role {role} must be refused manage access"


def test_admin_integrations_step_up_mfa_enforced_for_token_site_url_and_enable(
    integrations_harness: tuple[TestClient, InMemoryIntegrationStore, RecordingSecretSink, FakeScriptRunner, FakeEventStream],
    primary_keypair: KeyPair,
) -> None:
    """AC 4: Step-up MFA (`gai-step-up`) is enforced on saving a new token, changing site URL, replacing token, and enabling."""
    client, store, _, _, _ = integrations_harness
    plain_admin = primary_keypair.mint_token(roles=["gai-admin"], username="admin.one", acr="loa-1")
    step_admin = primary_keypair.mint_token(roles=["gai-admin"], username="admin.one", acr="gai-step-up", auth_time_offset=0)

    # First save creates site_url + sets token -> must require step-up MFA.
    resp_no_step = client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud",
        json=_valid_jira_payload(api_token="fake-first-token"),
        headers={"Authorization": f"Bearer {plain_admin}"},
    )
    assert resp_no_step.status_code == 403

    # With step-up -> succeeds.
    resp_step = client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud",
        json=_valid_jira_payload(api_token="fake-first-token"),
        headers={"Authorization": f"Bearer {step_admin}"},
    )
    assert resp_step.status_code == 200

    # Changing only intake_jql without token/site_url change works with normal admin session.
    resp_jql = client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud",
        json=_valid_jira_payload(intake_jql="project = SD ORDER BY created DESC"),
        headers={"Authorization": f"Bearer {plain_admin}"},
    )
    assert resp_jql.status_code == 200

    # Changing site_url without step-up -> refused 403.
    resp_site_no_step = client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud",
        json=_valid_jira_payload(site_url="https://other-org.atlassian.net"),
        headers={"Authorization": f"Bearer {plain_admin}"},
    )
    assert resp_site_no_step.status_code == 403

    # Replacing token without step-up -> refused 403.
    resp_tok_no_step = client.post(
        "/api/v1/admin/integrations/ticketing/jira_cloud/token",
        json={"account_email": "gai-bot@example.com", "api_token": "second-secret", "token_expires_on": "2027-07-01"},
        headers={"Authorization": f"Bearer {plain_admin}"},
    )
    assert resp_tok_no_step.status_code == 403

    # Pass a check for current version, then test enable requires step-up.
    check_resp = client.post(
        "/api/v1/admin/integrations/ticketing/jira_cloud/check",
        json={},
        headers={"Authorization": f"Bearer {plain_admin}"},
    )
    assert check_resp.status_code == 202
    assert store.checks[-1]["outcome"] == "passed"

    enable_no_step = client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud/enabled",
        json={"enabled": True},
        headers={"Authorization": f"Bearer {plain_admin}"},
    )
    assert enable_no_step.status_code == 403

    enable_with_step = client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud/enabled",
        json={"enabled": True},
        headers={"Authorization": f"Bearer {step_admin}"},
    )
    assert enable_with_step.status_code == 200
    assert enable_with_step.json()["enabled"] is True


def test_admin_integrations_stale_check_after_token_or_jql_change_refuses_enable_with_409(
    integrations_harness: tuple[TestClient, InMemoryIntegrationStore, RecordingSecretSink, FakeScriptRunner, FakeEventStream],
    primary_keypair: KeyPair,
) -> None:
    """C1: Replacing the token or editing JQL after a passed check disables and refuses enable (409) until re-checked."""
    client, _, _, _, _ = integrations_harness
    step_admin = primary_keypair.mint_token(roles=["gai-admin"], username="admin.one", acr="gai-step-up", auth_time_offset=0)
    headers = {"Authorization": f"Bearer {step_admin}"}

    assert client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud",
        json=_valid_jira_payload(api_token="fake-tok-v1"),
        headers=headers,
    ).status_code == 200

    # Enable before any check -> 409.
    assert client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud/enabled",
        json={"enabled": True},
        headers=headers,
    ).status_code == 409

    # Run check v1 -> pass -> enable succeeds.
    assert client.post("/api/v1/admin/integrations/ticketing/jira_cloud/check", json={}, headers=headers).status_code == 202
    assert client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud/enabled",
        json={"enabled": True},
        headers=headers,
    ).status_code == 200

    # Replace token -> auto-disabled & version increments; enable must be refused with 409!
    tok_resp = client.post(
        "/api/v1/admin/integrations/ticketing/jira_cloud/token",
        json={"account_email": "gai-bot@example.com", "api_token": "tok-v2", "token_expires_on": "2027-08-01"},
        headers=headers,
    )
    assert tok_resp.status_code == 200
    assert tok_resp.json()["enabled"] is False
    assert client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud/enabled",
        json={"enabled": True},
        headers=headers,
    ).status_code == 409

    # Re-check v2 -> enable -> then edit ONLY intake_jql -> auto-disabled & enable refused with 409!
    assert client.post("/api/v1/admin/integrations/ticketing/jira_cloud/check", json={}, headers=headers).status_code == 202
    assert client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud/enabled",
        json={"enabled": True},
        headers=headers,
    ).status_code == 200

    jql_resp = client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud",
        json=_valid_jira_payload(intake_jql="project = SD AND priority = High"),
        headers=headers,
    )
    assert jql_resp.status_code == 200
    assert jql_resp.json()["enabled"] is False
    assert client.put(
        "/api/v1/admin/integrations/ticketing/jira_cloud/enabled",
        json={"enabled": True},
        headers=headers,
    ).status_code == 409


def test_admin_integrations_invalid_site_url_returns_422(
    integrations_harness: tuple[TestClient, InMemoryIntegrationStore, RecordingSecretSink, FakeScriptRunner, FakeEventStream],
    primary_keypair: KeyPair,
) -> None:
    """AC 5 & C4: Non-HTTPS or disallowed Jira host is rejected with HTTP 422."""
    client, _, _, _, _ = integrations_harness
    step_admin = primary_keypair.mint_token(roles=["gai-admin"], acr="gai-step-up", auth_time_offset=0)
    headers = {"Authorization": f"Bearer {step_admin}"}

    for bad_url in (
        "http://example.atlassian.net",
        "https://evilatlassian.net",
        "https://atlassian.net.evil.example",
        "https://user:pass@example.atlassian.net",
    ):
        resp = client.put(
            "/api/v1/admin/integrations/ticketing/jira_cloud",
            json=_valid_jira_payload(site_url=bad_url, api_token="tok"),
            headers=headers,
        )
        assert resp.status_code == 422, bad_url


def test_admin_integrations_test_provider_framework_end_to_end_without_code_changes(
    integrations_harness: tuple[TestClient, InMemoryIntegrationStore, RecordingSecretSink, FakeScriptRunner, FakeEventStream],
    primary_keypair: KeyPair,
) -> None:
    """AC 1a & AC 6: Registering a synthetic second ticketing provider dynamically surfaces it on API and enforces single-enabled ticketing."""
    client, _, _, _, _ = integrations_harness
    step_admin = primary_keypair.mint_token(roles=["gai-admin"], acr="gai-step-up", auth_time_offset=0)
    headers = {"Authorization": f"Bearer {step_admin}"}

    class _DummySecondProvider:
        provider_id = "dummy_second_ticketing"
        display_name = "Dummy Ticketing Engine"
        description = "Test-only second ticketing provider."
        capabilities: frozenset[ProviderCapability] = frozenset({"connection_check"})

        def json_schema(self) -> dict[str, Any]:
            return {
                "type": "object",
                "properties": {
                    "site_url": {"type": "string", "title": "Instance URL"},
                    "account_email": {"type": "string", "title": "Service account"},
                    "api_token": {"type": "string", "title": "API token", "format": "password", "writeOnly": True},
                },
                "required": ["site_url", "account_email"],
            }

        def secret_fields(self) -> tuple[str, ...]:
            return ("api_token",)

        def validate_config(self, config: dict[str, Any], *, allowed_hosts: Sequence[str] = ()) -> dict[str, Any]:
            return {"site_url": config["site_url"], "account_email": config["account_email"]}

        def run_check(
            self,
            config: dict[str, Any],
            credential: Credential,
            *,
            sample_issue_key: str | None = None,
            step_callback: Callable[[ConnectionCheckStep], None] | None = None,
            preview_callback: Callable[[list[SamplePreviewRow]], None] | None = None,
            allowed_hosts: Sequence[str] = (),
            ca_bundle: str | None = None,
        ) -> ConnectionCheckReport:
            return ConnectionCheckReport(
                provider=self.provider_id,
                outcome="passed",
                steps=[],
                checked_at=datetime.now(UTC),
            )

        def discover_fields(
            self,
            config: dict[str, Any],
            credential: Credential,
            *,
            allowed_hosts: Sequence[str] = (),
            ca_bundle: str | None = None,
        ) -> FieldDiscoveryResult:
            return FieldDiscoveryResult(provider=self.provider_id, fields=[], issue_types=[], statuses=[])

    register_provider(_DummySecondProvider())
    try:
        listing = client.get("/api/v1/admin/integrations", headers=headers)
        assert listing.status_code == 200
        ticketing_group = next(g for g in listing.json()["groups"] if g["key"] == "ticketing")
        assert {c["provider"] for c in ticketing_group["cards"]} == {"jira_cloud", "dummy_second_ticketing"}

        # Enable jira_cloud first.
        assert client.put(
            "/api/v1/admin/integrations/ticketing/jira_cloud",
            json=_valid_jira_payload(api_token="tok-a"),
            headers=headers,
        ).status_code == 200
        assert client.post("/api/v1/admin/integrations/ticketing/jira_cloud/check", json={}, headers=headers).status_code == 202
        assert client.put(
            "/api/v1/admin/integrations/ticketing/jira_cloud/enabled",
            json={"enabled": True},
            headers=headers,
        ).status_code == 200

        # Configure & check dummy provider -> enabling it must be refused with 409 because jira_cloud is already enabled.
        assert client.put(
            "/api/v1/admin/integrations/ticketing/dummy_second_ticketing",
            json={"site_url": "https://dummy.example.com", "account_email": "bot@example.com", "api_token": "tok-b"},
            headers=headers,
        ).status_code == 200
        assert client.post(
            "/api/v1/admin/integrations/ticketing/dummy_second_ticketing/check",
            json={},
            headers=headers,
        ).status_code == 202
        enable_second = client.put(
            "/api/v1/admin/integrations/ticketing/dummy_second_ticketing/enabled",
            json={"enabled": True},
            headers=headers,
        )
        assert enable_second.status_code == 409
    finally:
        unregister_provider("dummy_second_ticketing")


def test_admin_integrations_sse_endpoint_rejects_non_integration_run_id_with_404(
    integrations_harness: tuple[TestClient, InMemoryIntegrationStore, RecordingSecretSink, FakeScriptRunner, FakeEventStream],
    primary_keypair: KeyPair,
) -> None:
    """C5: SSE events route rejects non-integration run IDs (like NetBox or path traversal) with 404."""
    client, _, _, _, _ = integrations_harness
    tok = primary_keypair.mint_token(roles=["gai-admin"])
    headers = {"Authorization": f"Bearer {tok}"}

    for bad_run_id in (
        "netbox-00000000-0000-4000-8000-000000000001",
        "arbitrary-run-id",
        "integration-check-not-a-uuid",
    ):
        resp = client.get(f"/api/v1/admin/integrations/runs/{bad_run_id}/events", headers=headers)
        assert resp.status_code == 404, bad_run_id


def test_planted_token_and_sample_value_absent_from_persistent_stores_logs_and_temporal_history(
    integrations_harness: tuple[TestClient, InMemoryIntegrationStore, RecordingSecretSink, FakeScriptRunner, FakeEventStream],
    primary_keypair: KeyPair,
    audit_spy: RecordingAuditWriter,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """AC 3 & C3: Planted API token and sample-ticket value never persist in API responses, logs, audit, DB, ledger, or Temporal history; sample value reaches SSE only."""
    client, store, sink, runner, _ = integrations_harness
    step_admin = primary_keypair.mint_token(roles=["gai-admin"], acr="gai-step-up", auth_time_offset=0)
    headers = {"Authorization": f"Bearer {step_admin}"}

    planted_token = "PLANTED-JIRA-API-TOKEN-XYZZY-84729"
    planted_sample = "PLANTED-SAMPLE-TICKET-FIELD-VALUE-91823"
    runner.sample_preview_value = planted_sample

    with caplog.at_level(logging.DEBUG):
        save_resp = client.put(
            "/api/v1/admin/integrations/ticketing/jira_cloud",
            json=_valid_jira_payload(api_token=planted_token),
            headers=headers,
        )
        assert save_resp.status_code == 200
        check_resp = client.post(
            "/api/v1/admin/integrations/ticketing/jira_cloud/check",
            json={"sample_issue_key": "SD-42"},
            headers=headers,
        )
        assert check_resp.status_code == 202
        run_id = check_resp.json()["run_id"]
        assert run_id.startswith("integration-check-")
        sse_resp = client.get(f"/api/v1/admin/integrations/runs/{run_id}/events", headers=headers)
        assert sse_resp.status_code == 200
        detail_resp = client.get("/api/v1/admin/integrations/ticketing/jira_cloud", headers=headers)
        assert detail_resp.status_code == 200

    # Secret sink got the token once (never stored anywhere else).
    assert sink.calls == [("ticketing-jira-cloud-main", "gai-bot@example.com", planted_token)]

    # Persistent stores + logs + Temporal history + audit + SSE for token; persistent stores for sample value.
    serialized_db = repr(list(store.rows.values())) + repr(store.checks)
    serialized_audits = repr(audit_spy.records)
    serialized_temporal = repr(runner.temporal_histories)
    serialized_ledger = repr(runner.ledger_rows)
    serialized_logs = caplog.text
    serialized_responses = save_resp.text + check_resp.text + detail_resp.text

    for haystack in (
        serialized_db,
        serialized_audits,
        serialized_temporal,
        serialized_ledger,
        serialized_logs,
        serialized_responses,
        sse_resp.text,
    ):
        assert planted_token not in haystack

    for persistent in (serialized_db, serialized_audits, serialized_temporal, serialized_ledger, detail_resp.text):
        assert planted_sample not in persistent

    # Verify the transient sample preview actually reached SSE pass-through (C3).
    assert planted_sample in sse_resp.text


def test_temporal_runner_discover_fields_reads_script_run_output_result_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression (caught by WP-10 T7 compose E2E): ScriptRunOutput exposes .result, not .output."""
    import json
    from types import SimpleNamespace

    from gai.api.admin.integrations import StoredIntegrationSettings, TemporalIntegrationScriptRunner
    from gai.api.config import ApiSettings

    discovered = {"provider": "jira_cloud", "fields": [{"id": "customfield_10010", "name": "Source CIDR"}], "issue_types": [], "statuses": []}

    class _FakeTemporalClient:
        async def execute_workflow(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return {
                "run_id": "integration-fields-1",
                "script": "jira-fields-collect.py",
                "ok": True,
                "exit_code": 0,
                "result": {
                    "results": [
                        {
                            "device": "https://mock-jira.example.com",
                            "status": "ok",
                            "changes": [json.dumps(discovered)],
                        }
                    ]
                },
                "channel": "gai:run:integration-fields-1",
                "step_lines_published": 0,
            }

    runner = TemporalIntegrationScriptRunner(
        ApiSettings(
            database_url="",
            oidc_issuer="https://auth.example.com/realms/gai",
            oidc_jwks_url="https://auth.example.com/realms/gai/protocol/openid-connect/certs",
            temporal_address="temporal:7233",
        )
    )

    async def _connect() -> Any:
        return _FakeTemporalClient()

    monkeypatch.setattr(runner, "_connect_temporal", _connect)
    settings = StoredIntegrationSettings(
        id=1,
        kind="ticketing",
        provider="jira_cloud",
        name="main",
        config={"site_url": "https://mock-jira.example.com"},
        credential_ref="ticketing-jira-cloud-main",
        enabled=False,
        version=1,
    )
    out = runner.discover_fields(run_id="integration-fields-1", provider="jira_cloud", settings=settings)
    assert out == discovered

    class _FakeAttrClient:
        async def execute_workflow(self, *args: Any, **kwargs: Any) -> Any:
            return SimpleNamespace(
                result={
                    "results": [
                        {
                            "device": "https://mock-jira.example.com",
                            "status": "ok",
                            "changes": [json.dumps(discovered)],
                        }
                    ]
                }
            )

    async def _connect_attr() -> Any:
        return _FakeAttrClient()

    monkeypatch.setattr(runner, "_connect_temporal", _connect_attr)
    assert runner.discover_fields(run_id="integration-fields-2", provider="jira_cloud", settings=settings) == discovered
