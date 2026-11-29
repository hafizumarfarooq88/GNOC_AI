"""Pluggable ticketing provider registry and neutral FCR field contract."""
from __future__ import annotations

from gai.ticketing.base import (
    CheckStepStatus,
    ConnectionCheckReport,
    ConnectionCheckStep,
    FieldDiscoveryResult,
    ProviderCapability,
    ProviderFieldInfo,
    ProviderIssueTypeInfo,
    ProviderStatusInfo,
    SamplePreviewRow,
    TicketingProvider,
    get_provider,
    list_providers,
    register_provider,
    unregister_provider,
)
from gai.ticketing.fcr_fields import STANDARD_FCR_FIELDS, FcrFieldSpec, is_jira_schema_compatible

_INITIALIZED = False


def ensure_builtin_providers_registered() -> None:
    """Register built-in Release 1 ticketing providers exactly once."""
    global _INITIALIZED
    if _INITIALIZED:
        return
    # Register Jira Cloud via provider module.
    from gai.ticketing.jira_cloud import register_jira_cloud_provider

    register_jira_cloud_provider()
    _INITIALIZED = True


__all__ = [
    "STANDARD_FCR_FIELDS",
    "CheckStepStatus",
    "ConnectionCheckReport",
    "ConnectionCheckStep",
    "FcrFieldSpec",
    "FieldDiscoveryResult",
    "ProviderCapability",
    "ProviderFieldInfo",
    "ProviderIssueTypeInfo",
    "ProviderStatusInfo",
    "SamplePreviewRow",
    "TicketingProvider",
    "ensure_builtin_providers_registered",
    "get_provider",
    "is_jira_schema_compatible",
    "list_providers",
    "register_provider",
    "unregister_provider",
]
