"""Unit tests for the neutral ticketing FCR field definitions and provider registry."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any

import pytest

from gai.secrets import Credential
from gai.ticketing import ensure_builtin_providers_registered
from gai.ticketing.base import (
    ConnectionCheckReport,
    ConnectionCheckStep,
    FieldDiscoveryResult,
    ProviderCapability,
    SamplePreviewRow,
    get_provider,
    list_providers,
    register_provider,
    unregister_provider,
)
from gai.ticketing.fcr_fields import STANDARD_FCR_FIELDS, is_jira_schema_compatible

EXPECTED_KEYS = {
    "change_type",
    "environment",
    "source",
    "destination",
    "ports",
    "protocol",
    "direction",
    "source_segment",
    "destination_segment",
    "access_duration",
    "business_justification",
    "gcr_number",
    "gnoc_cr_number",
    "rule_owner",
}


class _FakeProvider:
    provider_id = "fake_ticketing_unit"
    display_name = "Fake Ticketing (Unit)"
    description = "Dummy provider used only in unit tests."
    capabilities: frozenset[ProviderCapability] = frozenset({"connection_check"})

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "site_url": {"type": "string", "title": "Site URL"},
                "api_token": {"type": "string", "format": "password", "writeOnly": True},
            },
            "required": ["site_url"],
        }

    def secret_fields(self) -> tuple[str, ...]:
        return ("api_token",)

    def validate_config(self, config: dict[str, Any], *, allowed_hosts: Sequence[str] = ()) -> dict[str, Any]:
        return dict(config)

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


def test_fcr_fields_and_compatibility_rules() -> None:
    keys = {f.key for f in STANDARD_FCR_FIELDS}
    assert keys == EXPECTED_KEYS
    assert len(STANDARD_FCR_FIELDS) == 14

    ok_str, err_str = is_jira_schema_compatible("source", "string")
    assert ok_str is True
    assert err_str is None

    # Mapping a plain text GAI field (source IPs) to a select option or ADF-heavy/user type is rejected.
    ok_select, err_select = is_jira_schema_compatible("source", "option")
    assert ok_select is False
    assert err_select is not None and "string" in err_select.lower()

    ok_user, err_user = is_jira_schema_compatible("ports", "user")
    assert ok_user is False
    assert err_user is not None

    # Enumerated fields accept string OR option.
    ok_enum_opt, _ = is_jira_schema_compatible("change_type", "option")
    assert ok_enum_opt is True
    ok_enum_str, _ = is_jira_schema_compatible("protocol", "string")
    assert ok_enum_str is True


def test_custom_test_provider_registers_and_unregisters_cleanly() -> None:
    ensure_builtin_providers_registered()
    initial_ids = {p.provider_id for p in list_providers()}
    assert initial_ids == {"jira_cloud"}

    fake = _FakeProvider()
    register_provider(fake)
    try:
        ids = {p.provider_id for p in list_providers()}
        assert "fake_ticketing_unit" in ids
        assert get_provider("fake_ticketing_unit").display_name == "Fake Ticketing (Unit)"
    finally:
        unregister_provider("fake_ticketing_unit")

    assert {p.provider_id for p in list_providers()} == {"jira_cloud"}
    with pytest.raises(KeyError):
        get_provider("fake_ticketing_unit")
