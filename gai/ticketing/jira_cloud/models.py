"""Pydantic settings, C4 label-boundary site URL validation, and JSON Schema for Jira Cloud."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from datetime import date
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

TokenType = Literal["classic", "scoped"]

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def validate_jira_site_url(raw_url: str, *, allowed_hosts: Sequence[str] = ()) -> str:
    """Validate and normalize a Jira Cloud ``site_url`` with strict label-boundary matching (C4)."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("Jira site URL is required")

    candidate = raw_url.strip()
    parts = urlsplit(candidate)
    if parts.scheme.lower() != "https":
        raise ValueError("Jira site URL must use https://")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Jira site URL must not include userinfo credentials")
    if parts.query or parts.fragment:
        raise ValueError("Jira site URL must not include query parameters or fragments")
    if parts.path not in ("", "/"):
        raise ValueError("Jira site URL must be an origin without a path")

    netloc = parts.netloc
    if not netloc or "@" in netloc:
        raise ValueError("Jira site URL host is invalid")
    if netloc.startswith("["):
        raise ValueError("IPv6 literals are not allowed in Jira site URL")

    if ":" in netloc:
        host_raw, port_raw = netloc.split(":", 1)
        if not port_raw.isdigit() or int(port_raw) != 443:
            raise ValueError("Jira site URL must use default HTTPS port 443")
    else:
        host_raw = netloc

    host = host_raw.lower()
    if host.endswith(".") or _is_ip_literal(host):
        raise ValueError("Jira site URL must be a valid DNS hostname (not an IP or trailing dot)")

    labels = host.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise ValueError("Jira site URL hostname contains invalid DNS labels")

    normalized_allowlist = {
        item.strip().lower()
        for item in allowed_hosts
        if item and item.strip() and not _is_ip_literal(item.strip()) and not item.strip().endswith(".")
    }

    is_atlassian_cloud = len(labels) >= 3 and labels[-2:] == ["atlassian", "net"]
    if not (is_atlassian_cloud or host in normalized_allowlist):
        raise ValueError(
            "Jira site URL host must be '<tenant>.atlassian.net' or listed in GAI_JIRA_ALLOWED_HOSTS"
        )

    return f"https://{host}"


class JiraCloudSettings(BaseModel):
    """Non-secret Jira Cloud configuration persisted in ``gai.integration_settings.config``."""

    model_config = ConfigDict(extra="forbid")

    site_url: str
    token_type: TokenType = "classic"  # noqa: S105
    account_email: str
    project_key: str = ""
    request_type_id: str = ""
    intake_jql: str = ""
    business_approved_status: str = ""
    field_mapping: dict[str, str] = Field(default_factory=dict)

    @field_validator("account_email")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        trimmed = value.strip()
        if not trimmed or "@" not in trimmed or any(c.isspace() for c in trimmed):
            raise ValueError("Account email must be a valid email address")
        return trimmed

    @field_validator("project_key", "request_type_id", "intake_jql", "business_approved_status")
    @classmethod
    def _strip_optional_strings(cls, value: str) -> str:
        return value.strip()

    @field_validator("field_mapping")
    @classmethod
    def _clean_mapping(cls, value: dict[str, str]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for k, v in value.items():
            key = str(k).strip()
            val = str(v).strip()
            if key and val:
                cleaned[key] = val
        return cleaned


class JiraTokenMeta(BaseModel):
    """Non-secret token lifecycle metadata."""

    model_config = ConfigDict(extra="forbid")

    token_expires_on: date | None = None


def build_jira_cloud_json_schema() -> dict[str, Any]:
    """Return UI JSON Schema metadata (strictly flagging secret fields with ``writeOnly: true``)."""
    return {
        "type": "object",
        "properties": {
            "site_url": {
                "type": "string",
                "title": "Jira Cloud site URL",
                "description": "HTTPS origin only, e.g. https://example.atlassian.net",
                "placeholder": "https://example.atlassian.net",
                "order": 1,
            },
            "token_type": {
                "type": "string",
                "title": "API token type",
                "enum": ["classic", "scoped"],
                "enumLabels": {
                    "classic": "Classic API token (calls site URL directly)",
                    "scoped": "Scoped API token (uses api.atlassian.com gateway with read scopes)",
                },
                "default": "classic",
                "description": (
                    "Scoped tokens resolve cloudId via /_edge/tenant_info and require classic scopes "
                    "read:jira-work + read:jira-user (or granular read:project:jira, read:field:jira, "
                    "read:issue:jira, read:jql:jira)."
                ),
                "order": 2,
            },
            "account_email": {
                "type": "string",
                "title": "Atlassian account email",
                "description": (
                    "Service account email paired with the API token via HTTP Basic auth."
                ),
                "placeholder": "gai-bot@example.com",
                "order": 3,
            },
            "api_token": {
                "type": "string",
                "title": "Jira API token",
                "format": "password",
                "writeOnly": True,
                "description": "Stored write-only in OpenBao; never returned to the browser.",
                "order": 4,
            },
            "token_expires_on": {
                "type": "string",
                "format": "date",
                "title": "Token expiry date",
                "description": "Optional reminder date; flags expiring tokens 30 days ahead.",
                "order": 5,
            },
            "project_key": {
                "type": "string",
                "title": "Project key",
                "placeholder": "SD",
                "order": 6,
            },
            "request_type_id": {
                "type": "string",
                "title": "Request / issue type",
                "description": "Run 'Refresh fields' to populate project issue types.",
                "order": 7,
            },
            "intake_jql": {
                "type": "string",
                "title": "Intake JQL filter",
                "placeholder": 'project = SD AND status = "Approved by CAB"',
                "order": 8,
            },
            "business_approved_status": {
                "type": "string",
                "title": "Business-approved workflow status",
                "description": "Run 'Refresh fields' to populate project workflow statuses.",
                "order": 9,
            },
        },
        "required": ["site_url", "token_type", "account_email"],
    }
