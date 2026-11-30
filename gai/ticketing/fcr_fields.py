"""Neutral FCR field definitions and ticketing field-type compatibility rules."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

FcrFieldKind = Literal["text", "ip_list", "port_list", "protocol", "direction", "enum"]


class FcrFieldSpec(BaseModel):
    """Definition of one neutral GAI Firewall Change Request (FCR) field."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    key: str
    label: str
    description: str
    value_kind: FcrFieldKind
    required: bool = True


STANDARD_FCR_FIELDS: tuple[FcrFieldSpec, ...] = (
    FcrFieldSpec(
        key="change_type",
        label="Change type",
        description="Requested firewall change action (e.g. permit, modify, decommission).",
        value_kind="enum",
    ),
    FcrFieldSpec(
        key="environment",
        label="Environment",
        description="Target network environment (e.g. production, staging, lab).",
        value_kind="enum",
    ),
    FcrFieldSpec(
        key="source",
        label="Source addresses",
        description="Source IP addresses, CIDRs, or object names.",
        value_kind="ip_list",
    ),
    FcrFieldSpec(
        key="destination",
        label="Destination addresses",
        description="Destination IP addresses, CIDRs, or object names.",
        value_kind="ip_list",
    ),
    FcrFieldSpec(
        key="ports",
        label="Ports / services",
        description="TCP/UDP destination ports or ranges.",
        value_kind="port_list",
    ),
    FcrFieldSpec(
        key="protocol",
        label="Protocol",
        description="IP protocol (e.g. tcp, udp, icmp).",
        value_kind="enum",
    ),
    FcrFieldSpec(
        key="direction",
        label="Traffic direction",
        description="Ingress, egress, or internal zone-to-zone direction.",
        value_kind="enum",
    ),
    FcrFieldSpec(
        key="source_segment",
        label="Source segment",
        description="Origin security zone or network segment name.",
        value_kind="text",
    ),
    FcrFieldSpec(
        key="destination_segment",
        label="Destination segment",
        description="Target security zone or network segment name.",
        value_kind="text",
    ),
    FcrFieldSpec(
        key="access_duration",
        label="Access duration",
        description="Permanent or temporary expiry period for the rule.",
        value_kind="text",
        required=False,
    ),
    FcrFieldSpec(
        key="business_justification",
        label="Business justification",
        description="Requester justification for the firewall change.",
        value_kind="text",
    ),
    FcrFieldSpec(
        key="gcr_number",
        label="GCR number",
        description="Governance / Global Change Record reference.",
        value_kind="text",
        required=False,
    ),
    FcrFieldSpec(
        key="gnoc_cr_number",
        label="GNOC CR number",
        description="GNOC change request ticket reference.",
        value_kind="text",
        required=False,
    ),
    FcrFieldSpec(
        key="rule_owner",
        label="Rule owner",
        description="Application or business owner responsible at recertification.",
        value_kind="text",
        required=False,
    ),
)

_FIELD_BY_KEY: dict[str, FcrFieldSpec] = {spec.key: spec for spec in STANDARD_FCR_FIELDS}

_SCALAR_READABLE_TYPES: frozenset[str] = frozenset({"string", "number", "date", "datetime"})
_ENUM_READABLE_TYPES: frozenset[str] = frozenset({"string", "option", "array"})


def is_jira_schema_compatible(field_key: str, jira_schema_type: str | None) -> tuple[bool, str | None]:
    """Check whether a Jira field schema type can be safely parsed into a neutral FCR field."""
    spec = _FIELD_BY_KEY.get(field_key)
    if spec is None:
        return False, f"Unknown standard FCR field '{field_key}'"
    if not jira_schema_type:
        return False, f"Jira field schema type is unknown and cannot be mapped to '{spec.label}'"

    normalized = jira_schema_type.strip().lower()
    if spec.value_kind == "enum":
        if normalized in _ENUM_READABLE_TYPES:
            return True, None
        return (
            False,
            f"Field schema '{jira_schema_type}' cannot be mapped to '{spec.label}' "
            "(expected string, option, or array).",
        )

    if normalized in _SCALAR_READABLE_TYPES:
        return True, None
    return (
        False,
        f"Field schema '{jira_schema_type}' is not readable as a plain string for '{spec.label}' "
        "(select options, users, and complex structures are not supported for text/IP/port fields).",
    )
