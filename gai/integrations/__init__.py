"""External integration settings persistence and write-only secret sink."""
from __future__ import annotations

from gai.integrations.secret_sink import OpenBaoWriteOnlySecretSink, SecretSinkError, SecretSinkProtocol
from gai.integrations.settings import (
    CheckRecordInput,
    ConnectionStatus,
    IntegrationCardView,
    IntegrationConflictError,
    IntegrationGroupView,
    IntegrationKind,
    IntegrationStoreProtocol,
    PostgresIntegrationStore,
    StoredIntegrationSettings,
    build_credential_ref,
    build_integration_groups,
    compute_connection_status,
    load_ticketing_settings,
    record_check_outcome,
)

__all__ = [
    "CheckRecordInput",
    "ConnectionStatus",
    "IntegrationCardView",
    "IntegrationConflictError",
    "IntegrationGroupView",
    "IntegrationKind",
    "IntegrationStoreProtocol",
    "OpenBaoWriteOnlySecretSink",
    "PostgresIntegrationStore",
    "SecretSinkError",
    "SecretSinkProtocol",
    "StoredIntegrationSettings",
    "build_credential_ref",
    "build_integration_groups",
    "compute_connection_status",
    "load_ticketing_settings",
    "record_check_outcome",
]
