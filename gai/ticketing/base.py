"""Provider contract, shared check/discovery models, and registry for ticketing backends."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from gai.secrets import Credential

ProviderCapability = Literal["connection_check", "field_discovery"]
CheckStepStatus = Literal["pass", "warn", "fail", "skipped"]


class ConnectionCheckStep(BaseModel):
    """Single step outcome produced while validating a ticketing connection."""

    model_config = ConfigDict(extra="forbid")

    id: str
    label: str
    status: CheckStepStatus
    summary: str
    detail: str | None = None
    hint: str | None = None


class ConnectionCheckReport(BaseModel):
    """Persisted summary of a ticketing connection check (never holds secrets or ticket values)."""

    model_config = ConfigDict(extra="forbid")

    provider: str
    outcome: Literal["passed", "failed"]
    steps: list[ConnectionCheckStep]
    checked_at: datetime


class SamplePreviewRow(BaseModel):
    """Transient sample-ticket preview row streamed to the browser and never stored."""

    model_config = ConfigDict(extra="forbid")

    field_key: str
    jira_field_id: str
    present: bool
    preview_value: str | None = None


class ProviderFieldInfo(BaseModel):
    """Discovered ticketing field metadata and neutral FCR compatibility map."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    custom: bool = False
    schema_type: str | None = None
    compatible_with: dict[str, bool] = Field(default_factory=dict)
    incompatible_reason: dict[str, str] = Field(default_factory=dict)


class ProviderIssueTypeInfo(BaseModel):
    """Discovered project issue/request type."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    description: str = ""


class ProviderStatusInfo(BaseModel):
    """Discovered project workflow status."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    category: str | None = None


class FieldDiscoveryResult(BaseModel):
    """Collected fields, issue types, and workflow statuses for UI pickers."""

    model_config = ConfigDict(extra="forbid")

    provider: str
    fields: list[ProviderFieldInfo]
    issue_types: list[ProviderIssueTypeInfo]
    statuses: list[ProviderStatusInfo]


class TicketingProvider(Protocol):
    """Interface implemented by every pluggable ticketing provider backend."""

    provider_id: str
    display_name: str
    description: str
    capabilities: frozenset[ProviderCapability]

    def json_schema(self) -> dict[str, Any]:
        """Return JSON Schema metadata (non-secret fields + writeOnly secret inputs) for dynamic forms."""

    def secret_fields(self) -> tuple[str, ...]:
        """Return field names treated as write-only credentials."""

    def validate_config(self, config: dict[str, Any], *, allowed_hosts: Sequence[str] = ()) -> dict[str, Any]:
        """Validate and normalize non-secret configuration dictionary."""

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
        """Execute a read-only connection check without mutating external tickets."""

    def discover_fields(
        self,
        config: dict[str, Any],
        credential: Credential,
        *,
        allowed_hosts: Sequence[str] = (),
        ca_bundle: str | None = None,
    ) -> FieldDiscoveryResult:
        """Fetch fields, issue types, and statuses for UI picker population."""


_REGISTRY: dict[str, TicketingProvider] = {}


def register_provider(provider: TicketingProvider) -> None:
    """Register a ticketing provider by its ``provider_id``."""
    _REGISTRY[provider.provider_id] = provider


def unregister_provider(provider_id: str) -> None:
    """Remove a ticketing provider from the registry (primarily for tests)."""
    _REGISTRY.pop(provider_id, None)


def get_provider(provider_id: str) -> TicketingProvider:
    """Look up a registered ticketing provider, raising KeyError if unknown."""
    if provider_id not in _REGISTRY:
        raise KeyError(f"Unknown ticketing provider: {provider_id}")
    return _REGISTRY[provider_id]


def list_providers() -> list[TicketingProvider]:
    """Return registered ticketing providers in deterministic order."""
    return [_REGISTRY[key] for key in sorted(_REGISTRY)]
