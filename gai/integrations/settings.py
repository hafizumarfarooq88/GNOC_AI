"""Persistence, C1 version/enablement state machine, and grouped card models for External Integrations."""
from __future__ import annotations

import json
import re
from datetime import UTC, date, datetime
from typing import Any, Literal, Protocol

import psycopg
from psycopg.errors import RaiseException, UniqueViolation
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict

from gai.db import connect as db_connect
from gai.ticketing import ensure_builtin_providers_registered
from gai.ticketing.base import list_providers

IntegrationKind = Literal["ticketing", "directory", "notification", "siem", "ipam"]
GroupKey = Literal["ticketing", "directory", "notification", "security", "ipam"]
ConnectionStatus = Literal[
    "not_configured",
    "saved_not_checked",
    "connected",
    "check_failed",
    "token_expires_soon",
    "disabled",
]

_EXPIRY_WARN_DAYS = 30
_CRED_REF_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class IntegrationConflictError(RuntimeError):
    """Raised on C1/AC6 conflict (e.g. enable without passed check or second enabled ticketing)."""


class StoredIntegrationSettings(BaseModel):
    """Database representation of one row in ``gai.integration_settings`` (never stores raw tokens)."""

    model_config = ConfigDict(extra="forbid")

    id: int
    kind: IntegrationKind
    provider: str
    name: str
    version: int
    config: dict[str, Any]
    credential_ref: str
    token_set_at: datetime | None = None
    token_set_by: str | None = None
    token_expires_on: date | None = None
    enabled: bool
    updated_at: datetime | None = None
    updated_by: str | None = None


class CheckRecordInput(BaseModel):
    """Structured input written ONLY by worker scripts running as ``gai_worker``."""

    model_config = ConfigDict(extra="forbid")

    integration_id: int
    settings_version: int
    outcome: Literal["passed", "failed"]
    steps: list[dict[str, Any]]
    run_id: str | None = None
    checked_by: str


class IntegrationCardView(BaseModel):
    """Summary card displayed under one of the 5 Admin -> External Integrations groups."""

    model_config = ConfigDict(extra="forbid")

    kind: IntegrationKind
    provider: str
    display_name: str
    description: str
    status: ConnectionStatus
    status_label: str
    enabled: bool
    configurable: bool = True
    read_only_reason: str | None = None
    phase_note: str | None = None
    version: int | None = None
    last_checked_at: datetime | None = None
    token_expires_on: date | None = None
    summary: str | None = None


class IntegrationGroupView(BaseModel):
    """One section on the External Integrations overview page."""

    model_config = ConfigDict(extra="forbid")

    key: GroupKey
    title: str
    description: str
    cards: list[IntegrationCardView]


class IntegrationStoreProtocol(Protocol):
    """Storage interface implemented by PostgresIntegrationStore and offline API test doubles."""

    def list_by_kind(self, kind: str) -> list[StoredIntegrationSettings]: ...
    def get_setting(
        self, kind: str, provider: str, name: str = "main"
    ) -> StoredIntegrationSettings | None: ...
    def get_latest_check(self, integration_id: int) -> dict[str, Any] | None: ...
    def get_latest_check_for_version(
        self, integration_id: int, settings_version: int
    ) -> dict[str, Any] | None: ...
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
    ) -> StoredIntegrationSettings: ...
    def record_token_metadata(
        self,
        *,
        kind: str,
        provider: str,
        name: str = "main",
        updated_by: str,
        token_expires_on: date | None,
        account_email: str | None = None,
    ) -> StoredIntegrationSettings: ...
    def set_enabled(
        self,
        *,
        kind: str,
        provider: str,
        name: str = "main",
        enabled: bool,
        updated_by: str,
    ) -> StoredIntegrationSettings: ...
    def get_netbox_collector_summary(self) -> dict[str, Any] | None: ...


def build_credential_ref(kind: str, provider: str, name: str = "main") -> str:
    """Return canonical safe OpenBao secret reference key (e.g. ``ticketing-jira-cloud-main``)."""
    slug = f"{kind}-{provider.replace('_', '-')}-{name.replace('_', '-')}".lower()
    if not _CRED_REF_RE.match(slug):
        raise ValueError(f"Cannot build valid credential_ref from {kind}/{provider}/{name}")
    return slug


def _row_to_stored(row: tuple[Any, ...]) -> StoredIntegrationSettings:
    raw_cfg = row[5]
    if isinstance(raw_cfg, str):
        raw_cfg = json.loads(raw_cfg)
    return StoredIntegrationSettings(
        id=int(row[0]),
        kind=row[1],
        provider=str(row[2]),
        name=str(row[3]),
        version=int(row[4]),
        config=dict(raw_cfg or {}),
        credential_ref=str(row[6]),
        token_set_at=row[7],
        token_set_by=row[8],
        token_expires_on=row[9],
        enabled=bool(row[10]),
        updated_at=row[11],
        updated_by=row[12],
    )


def load_ticketing_settings(
    conn: psycopg.Connection[Any],
    provider: str = "jira_cloud",
    name: str = "main",
) -> StoredIntegrationSettings | None:
    """Load persisted settings row for a ticketing provider (usable by both gai_api and gai_worker)."""
    row = conn.execute(
        """
        SELECT id, kind, provider, name, version, config, credential_ref,
               token_set_at, token_set_by, token_expires_on, enabled, updated_at, updated_by
          FROM gai.integration_settings
         WHERE kind = 'ticketing' AND provider = %s AND name = %s
        """,
        (provider, name),
    ).fetchone()
    return _row_to_stored(row) if row else None


def record_check_outcome(
    conn: psycopg.Connection[Any],
    *,
    integration_id: int,
    settings_version: int,
    outcome: Literal["passed", "failed"],
    steps: list[dict[str, Any]],
    run_id: str | None,
    checked_by: str,
) -> int:
    """Insert an append-only check result into ``gai.integration_checks`` (requires ``gai_worker`` grants)."""
    row = conn.execute(
        """
        INSERT INTO gai.integration_checks
            (integration_id, settings_version, outcome, steps, run_id, checked_by)
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (integration_id, settings_version, outcome, Jsonb(steps), run_id, checked_by),
    ).fetchone()
    return int(row[0]) if row else 0


class PostgresIntegrationStore:
    """Database-backed store using ``gai.db.connect()`` (runs under ``gai_api`` grants)."""

    def __init__(self, database_url: str | None = None) -> None:
        self._database_url = database_url

    def list_by_kind(self, kind: str) -> list[StoredIntegrationSettings]:
        with db_connect(self._database_url) as conn:
            rows = conn.execute(
                """
                SELECT id, kind, provider, name, version, config, credential_ref,
                       token_set_at, token_set_by, token_expires_on, enabled, updated_at, updated_by
                  FROM gai.integration_settings
                 WHERE kind = %s
                 ORDER BY provider, name
                """,
                (kind,),
            ).fetchall()
            return [_row_to_stored(r) for r in rows]

    def get_setting(self, kind: str, provider: str, name: str = "main") -> StoredIntegrationSettings | None:
        with db_connect(self._database_url) as conn:
            row = conn.execute(
                """
                SELECT id, kind, provider, name, version, config, credential_ref,
                       token_set_at, token_set_by, token_expires_on, enabled, updated_at, updated_by
                  FROM gai.integration_settings
                 WHERE kind = %s AND provider = %s AND name = %s
                """,
                (kind, provider, name),
            ).fetchone()
            return _row_to_stored(row) if row else None

    def get_latest_check(self, integration_id: int) -> dict[str, Any] | None:
        with db_connect(self._database_url) as conn:
            row = conn.execute(
                """
                SELECT id, integration_id, settings_version, outcome, steps, run_id, checked_by, checked_at
                  FROM gai.integration_checks
                 WHERE integration_id = %s
                 ORDER BY id DESC
                 LIMIT 1
                """,
                (integration_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "id": int(row[0]),
                "integration_id": int(row[1]),
                "settings_version": int(row[2]),
                "outcome": str(row[3]),
                "steps": list(row[4] or []),
                "run_id": row[5],
                "checked_by": str(row[6]),
                "checked_at": row[7],
            }

    def get_latest_check_for_version(
        self, integration_id: int, settings_version: int
    ) -> dict[str, Any] | None:
        with db_connect(self._database_url) as conn:
            row = conn.execute(
                """
                SELECT id, integration_id, settings_version, outcome, steps, run_id, checked_by, checked_at
                  FROM gai.integration_checks
                 WHERE integration_id = %s AND settings_version = %s
                 ORDER BY id DESC
                 LIMIT 1
                """,
                (integration_id, settings_version),
            ).fetchone()
            if row is None:
                return None
            return {
                "id": int(row[0]),
                "integration_id": int(row[1]),
                "settings_version": int(row[2]),
                "outcome": str(row[3]),
                "steps": list(row[4] or []),
                "run_id": row[5],
                "checked_by": str(row[6]),
                "checked_at": row[7],
            }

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
        """Upsert settings, bumping version and setting ``enabled = false`` atomically (C1)."""
        with db_connect(self._database_url) as conn:
            row = conn.execute(
                """
                INSERT INTO gai.integration_settings (
                    kind, provider, name, version, config, credential_ref,
                    token_set_at, token_set_by, token_expires_on,
                    enabled, updated_at, updated_by
                )
                VALUES (
                    %s, %s, %s, 1, %s, %s,
                    CASE WHEN %s THEN now() ELSE NULL END,
                    CASE WHEN %s THEN %s ELSE NULL END,
                    %s,
                    false, now(), %s
                )
                ON CONFLICT (kind, provider, name) DO UPDATE SET
                    version = gai.integration_settings.version + 1,
                    config = EXCLUDED.config,
                    credential_ref = EXCLUDED.credential_ref,
                    token_set_at = CASE
                        WHEN %s THEN now()
                        ELSE gai.integration_settings.token_set_at
                    END,
                    token_set_by = CASE
                        WHEN %s THEN %s
                        ELSE gai.integration_settings.token_set_by
                    END,
                    token_expires_on = COALESCE(%s, gai.integration_settings.token_expires_on),
                    enabled = false,
                    updated_at = now(),
                    updated_by = %s
                RETURNING id, kind, provider, name, version, config, credential_ref,
                          token_set_at, token_set_by, token_expires_on, enabled, updated_at, updated_by
                """,
                (
                    kind,
                    provider,
                    name,
                    Jsonb(config),
                    credential_ref,
                    token_replaced,
                    token_replaced,
                    updated_by,
                    token_expires_on,
                    updated_by,
                    token_replaced,
                    token_replaced,
                    updated_by,
                    token_expires_on,
                    updated_by,
                ),
            ).fetchone()
            if row is None:
                raise IntegrationConflictError("Database failed to return saved integration settings")
            return _row_to_stored(row)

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
        """Bump version, reset ``enabled = false``, and record non-secret token metadata (C1)."""
        with db_connect(self._database_url) as conn:
            existing = conn.execute(
                """
                SELECT config FROM gai.integration_settings
                 WHERE kind = %s AND provider = %s AND name = %s
                 FOR UPDATE
                """,
                (kind, provider, name),
            ).fetchone()
            if existing is None:
                raise IntegrationConflictError("Save connection settings before replacing the API token.")
            cfg = dict(existing[0] or {})
            if account_email is not None:
                cfg["account_email"] = account_email
            row = conn.execute(
                """
                UPDATE gai.integration_settings
                   SET version = version + 1,
                       config = %s,
                       token_set_at = now(),
                       token_set_by = %s,
                       token_expires_on = %s,
                       enabled = false,
                       updated_at = now(),
                       updated_by = %s
                 WHERE kind = %s AND provider = %s AND name = %s
                RETURNING id, kind, provider, name, version, config, credential_ref,
                          token_set_at, token_set_by, token_expires_on, enabled, updated_at, updated_by
                """,
                (Jsonb(cfg), updated_by, token_expires_on, updated_by, kind, provider, name),
            ).fetchone()
            if row is None:
                raise IntegrationConflictError("Database failed to return saved integration settings")
            return _row_to_stored(row)

    def set_enabled(
        self,
        *,
        kind: str,
        provider: str,
        name: str = "main",
        enabled: bool,
        updated_by: str,
    ) -> StoredIntegrationSettings:
        """Enable/disable an integration; relies on API validation + DB trigger + unique index."""
        with db_connect(self._database_url) as conn:
            existing = conn.execute(
                """
                SELECT id, version FROM gai.integration_settings
                 WHERE kind = %s AND provider = %s AND name = %s
                 FOR UPDATE
                """,
                (kind, provider, name),
            ).fetchone()
            if existing is None:
                raise IntegrationConflictError("Integration settings must be saved before enabling.")
            integ_id, version = int(existing[0]), int(existing[1])
            if enabled:
                check_row = conn.execute(
                    """
                    SELECT outcome FROM gai.integration_checks
                     WHERE integration_id = %s AND settings_version = %s
                     ORDER BY id DESC
                     LIMIT 1
                    """,
                    (integ_id, version),
                ).fetchone()
                if check_row is None or str(check_row[0]) != "passed":
                    raise IntegrationConflictError(
                        "Connection cannot be enabled until a connection check passes "
                        "for the current settings version."
                    )
            try:
                row = conn.execute(
                    """
                    UPDATE gai.integration_settings
                       SET enabled = %s,
                           updated_at = now(),
                           updated_by = %s
                     WHERE id = %s
                    RETURNING id, kind, provider, name, version, config, credential_ref,
                              token_set_at, token_set_by, token_expires_on, enabled, updated_at, updated_by
                    """,
                    (enabled, updated_by, integ_id),
                ).fetchone()
                if row is None:
                    raise IntegrationConflictError("Database failed to return updated integration settings")
                return _row_to_stored(row)
            except UniqueViolation as exc:
                raise IntegrationConflictError(
                    "Another ticketing integration is already enabled in Release 1."
                ) from exc
            except RaiseException as exc:
                raise IntegrationConflictError(str(exc)) from exc

    def get_netbox_collector_summary(self) -> dict[str, Any] | None:
        try:
            with db_connect(self._database_url) as conn:
                row = conn.execute(
                    """
                    SELECT status, finished_at
                      FROM gai.collector_runs
                     WHERE collector_name LIKE 'netbox%'
                     ORDER BY started_at DESC
                     LIMIT 1
                    """
                ).fetchone()
                if row is None:
                    return None
                return {"status": str(row[0]), "finished_at": row[1]}
        except psycopg.Error:
            return None


def compute_connection_status(
    setting: StoredIntegrationSettings | None,
    latest_check: dict[str, Any] | None,
    *,
    today: date | None = None,
) -> tuple[ConnectionStatus, str]:
    """Derive one of the 6 canonical UI/OpenAPI connection status badges."""
    if setting is None:
        return "not_configured", "Not configured"

    ref_today = today or datetime.now(UTC).date()
    check_for_current = (
        latest_check
        if latest_check is not None and latest_check.get("settings_version") == setting.version
        else None
    )

    if setting.token_expires_on is not None:
        days_left = (setting.token_expires_on - ref_today).days
        if days_left <= _EXPIRY_WARN_DAYS and (
            setting.enabled or (check_for_current and check_for_current.get("outcome") == "passed")
        ):
            return "token_expires_soon", "Token expires soon"

    if check_for_current is not None and check_for_current.get("outcome") == "failed":
        return "check_failed", "Check failed"

    if setting.enabled:
        return "connected", "Connected"

    if check_for_current is not None and check_for_current.get("outcome") == "passed":
        return "disabled", "Disabled"

    if (
        latest_check is not None
        and latest_check.get("outcome") == "failed"
        and latest_check.get("settings_version") != setting.version
    ):
        return "saved_not_checked", "Saved, not checked"

    return "saved_not_checked", "Saved, not checked"


def build_integration_groups(store: IntegrationStoreProtocol) -> list[IntegrationGroupView]:
    """Assemble all 5 Admin External Integrations groups from registry + DB state."""
    ensure_builtin_providers_registered()
    saved_ticketing = {row.provider: row for row in store.list_by_kind("ticketing")}

    ticketing_cards: list[IntegrationCardView] = []
    for provider in list_providers():
        setting = saved_ticketing.get(provider.provider_id)
        latest = store.get_latest_check(setting.id) if setting is not None else None
        status, status_label = compute_connection_status(setting, latest)
        site_url = str(setting.config.get("site_url")) if setting and setting.config.get("site_url") else None
        ticketing_cards.append(
            IntegrationCardView(
                kind="ticketing",
                provider=provider.provider_id,
                display_name=provider.display_name,
                description=provider.description,
                status=status,
                status_label=status_label,
                enabled=bool(setting.enabled) if setting else False,
                configurable=True,
                version=setting.version if setting else None,
                last_checked_at=latest.get("checked_at") if latest else None,
                token_expires_on=setting.token_expires_on if setting else None,
                summary=site_url,
            )
        )

    netbox = store.get_netbox_collector_summary()
    ipam_status: ConnectionStatus = (
        "connected" if netbox and netbox.get("status") == "ok" else "saved_not_checked"
    )
    ipam_label = "Connected" if ipam_status == "connected" else "Configured via gaictl"
    ipam_note = (
        f"Latest NetBox sync: {netbox['status']}"
        if netbox
        else "Managed by gaictl & gai.env (NETBOX_URL); collector sync runs on schedule."
    )

    return [
        IntegrationGroupView(
            key="ticketing",
            title="Ticketing",
            description="Service desk systems that trigger and track Firewall Change Requests (FCRs).",
            cards=ticketing_cards,
        ),
        IntegrationGroupView(
            key="directory",
            title="Directory / Identity",
            description="Enterprise directory & group synchronization beyond Portal OIDC login.",
            cards=[
                IntegrationCardView(
                    kind="directory",
                    provider="active_directory",
                    display_name="Active Directory / LDAP",
                    description="Direct group lookup and host/owner directory enrichment.",
                    status="disabled",
                    status_label="Phase 2",
                    enabled=False,
                    configurable=False,
                    read_only_reason="Scheduled for Phase 2",
                    phase_note="Coming in Phase 2 — Portal authentication uses Keycloak OIDC.",
                )
            ],
        ),
        IntegrationGroupView(
            key="notification",
            title="Notifications",
            description="Outbound approval alerts and execution status delivery.",
            cards=[
                IntegrationCardView(
                    kind="notification",
                    provider="email_teams",
                    display_name="Email / MS Teams",
                    description="Notify change owners when plans await approval or finish execution.",
                    status="disabled",
                    status_label="Phase 2",
                    enabled=False,
                    configurable=False,
                    read_only_reason="Scheduled for Phase 2",
                    phase_note="Coming in Phase 2",
                )
            ],
        ),
        IntegrationGroupView(
            key="security",
            title="Security / SIEM",
            description="Audit log forwarding and threat/telemetry lookups.",
            cards=[
                IntegrationCardView(
                    kind="siem",
                    provider="siem_syslog",
                    display_name="SIEM Syslog / Webhook",
                    description="Stream tamper-evident audit entries to enterprise SIEM.",
                    status="disabled",
                    status_label="Phase 2",
                    enabled=False,
                    configurable=False,
                    read_only_reason="Scheduled for Phase 2",
                    phase_note="Coming in Phase 2",
                )
            ],
        ),
        IntegrationGroupView(
            key="ipam",
            title="IPAM / Source of truth",
            description="Network prefix, VLAN, and segment truth powering topology & ownership checks.",
            cards=[
                IntegrationCardView(
                    kind="ipam",
                    provider="netbox",
                    display_name="NetBox IPAM",
                    description="Self-hosted NetBox instance synced into GAI coverage and lookup caches.",
                    status=ipam_status,
                    status_label=ipam_label,
                    enabled=True,
                    configurable=False,
                    read_only_reason="Configured at deploy time via gai.env and gaictl",
                    phase_note=ipam_note,
                    last_checked_at=netbox.get("finished_at") if netbox else None,
                    summary="Internal NetBox stack",
                )
            ],
        ),
    ]
