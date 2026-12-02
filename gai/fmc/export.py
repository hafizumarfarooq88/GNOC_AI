"""Read-only Cisco FMC policy, object, routing, and interface export (WP-20 T7b)."""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import tomllib
from collections import deque
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Final, Protocol

import requests
from pydantic import BaseModel, ConfigDict, Field, field_validator

from gai.config import get_settings
from gai.drivers.common import device_output_dir, sanitise_dir_segment, sha256_hex
from gai.fmc.client import FmcClient, FmcError
from gai.fmc.endpoints import (
    CONFIG_ENDPOINTS,
    DEVICE_INTERFACE_ENDPOINTS,
    DEVICE_ROUTING_ENDPOINTS,
    ENDPOINT_SERVER_VERSION,
    OBJECT_ENDPOINTS,
    POLICY_NAME_ENDPOINTS,
    POLICY_RULE_ENDPOINTS,
    VERSION_ENDPOINT_DIFFERENCES,
)
from gai.fmc.models import FmcVersion
from gai.inventory import InventoryError
from gai.inventory import path as inventory_path_resolve
from gai.logging import get_logger, redact_text
from gai.results import DeviceResult, RunResult
from gai.secrets import Credential, SecretError, validate_ref
from gai.secrets import get as get_credential

logger = get_logger("gai.fmc.export")

# Single constant listing every volatile field dropped during canonical JSON normalisation.
VOLATILE_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "links",
        "paging",
        "metadata.timestamp",
        "metadata.lastUser",
        "metadata.lastUpdated",
        "metadata.task",
    }
)

FMC_SECRET_KEY_SUBSTRINGS: Final[tuple[str, ...]] = (
    "key",
    "secret",
    "password",
    "community",
    "communities",
    "psk",
    "token",  # QA WP-20 T7b F1: token / apiToken fields leaked in the audit probe
)

_ALREADY_MASKED_RE = re.compile(r"^<masked sha256:[0-9a-f]{8}>$")
_URL_USERINFO_RE = re.compile(r"(https?://)([^/@\s]+@)", re.IGNORECASE)
_URL_QUERY_SECRET_RE = re.compile(
    r"([?&](?:token|access_token|api_key|key|secret|password|psk)=)([^&\s]+)",
    re.IGNORECASE,
)

_SORTABLE_REF_LIST_KEYS: frozenset[str] = frozenset(
    {
        "objects",
        "literals",
        "targets",
        "interfaces",
        "selectedNetworks",
        "countries",
        "continents",
        "vlans",
        "license_caps",
    }
)


class FmcReadClient(Protocol):
    """Read-only FMC client protocol satisfied by ``FmcClient`` and ``ReplayFmcClient``."""

    host: str

    def server_version(self) -> FmcVersion: ...

    def domain_uuid(self) -> str: ...

    def get_all(self, path: str, expanded: bool = True) -> list[dict[str, Any]]: ...

    def get_item(self, path: str) -> dict[str, Any]: ...


class FmcTarget(BaseModel):
    """Non-secret FMC target configuration (never stores passwords or tokens)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    host: str = Field(min_length=1)
    port: int = Field(default=443, ge=1, le=65535)
    cred_ref: str | None = None
    verify: bool | str | None = None
    timeout: int = Field(default=30, ge=1)
    replay_dir: Path | None = None

    @field_validator("cred_ref")
    @classmethod
    def _check_ref(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_ref(value)

    @property
    def display_name(self) -> str:
        return self.name or self.host


class FmcExportError(BaseModel):
    """Per-policy, per-object, or per-device error captured during an export run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    section: str
    resource_id: str | None = None
    resource_name: str | None = None
    error: str


class FmcPolicyExport(BaseModel):
    """Canonical, secret-masked FMC policy, object, interface, and routing export."""

    model_config = ConfigDict(extra="forbid")

    server_version: dict[str, Any]
    version_family: str
    domain_uuid: str
    devices: list[dict[str, Any]] = Field(default_factory=list)
    ha_pairs: list[dict[str, Any]] = Field(default_factory=list)
    policy_assignments: list[dict[str, Any]] = Field(default_factory=list)
    access_policies: list[dict[str, Any]] = Field(default_factory=list)
    nat_policies: list[dict[str, Any]] = Field(default_factory=list)
    prefilter_policies: list[dict[str, Any]] = Field(default_factory=list)
    objects: list[dict[str, Any]] = Field(default_factory=list)
    security_zones: list[dict[str, Any]] = Field(default_factory=list)
    intrusion_policies: list[dict[str, Any]] = Field(default_factory=list)
    file_policies: list[dict[str, Any]] = Field(default_factory=list)
    platform_settings: list[dict[str, Any]] = Field(default_factory=list)
    device_states: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[FmcExportError] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Error sanitisation, secret masking, and canonical JSON helpers
# ---------------------------------------------------------------------------


def sanitise_fmc_error(message: str, *credentials: Credential | None) -> str:
    """Scrub tokens, passwords, and embedded URL credentials from an error message."""
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", str(message))
    cleaned = _URL_QUERY_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = redact_text(cleaned)
    for cred in credentials:
        if cred is not None and cred.password:
            cleaned = cleaned.replace(cred.password, "[REDACTED]")
    return cleaned


def _format_masked_value(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]
    return f"<masked sha256:{digest}>"


def _is_secret_field_name(field_name: str) -> bool:
    low = field_name.lower()
    return any(tok in low for tok in FMC_SECRET_KEY_SUBSTRINGS)


def _mask_scalar(value: Any) -> Any:
    if value is None or isinstance(value, bool):
        return value
    text = str(value)
    if text == "" or _ALREADY_MASKED_RE.match(text):
        return value
    return _format_masked_value(text)


def mask_fmc_secrets(data: Any, *, _parent_secret_list: bool = False) -> Any:
    """Recursively mask any field whose name contains key/secret/password/community/psk."""
    if isinstance(data, dict):
        masked: dict[str, Any] = {}
        for key, val in data.items():
            key_str = str(key)
            if _is_secret_field_name(key_str):
                if isinstance(val, dict):
                    sub = mask_fmc_secrets(val)
                    if isinstance(sub, dict) and "value" in sub and isinstance(
                        sub["value"], (str, int, float)
                    ) and not isinstance(sub["value"], bool):
                        sub["value"] = _mask_scalar(sub["value"])
                    masked[key_str] = sub
                elif isinstance(val, list):
                    masked[key_str] = mask_fmc_secrets(val, _parent_secret_list=True)
                else:
                    masked[key_str] = _mask_scalar(val)
            else:
                masked[key_str] = mask_fmc_secrets(val)
        return masked
    if isinstance(data, list):
        if _parent_secret_list:
            return [
                mask_fmc_secrets(item) if isinstance(item, (dict, list)) else _mask_scalar(item)
                for item in data
            ]
        return [mask_fmc_secrets(item) for item in data]
    return data


def _ref_sort_key(item: Any) -> tuple[str, str, str, str]:
    if isinstance(item, dict):
        return (
            str(item.get("type", "")),
            str(item.get("name", "")),
            str(item.get("id", "")),
            str(item.get("value", "")),
        )
    return ("", "", "", str(item))


def canonicalise_fmc_value(value: Any, *, _in_metadata: bool = False) -> Any:
    """Strip volatile FMC fields listed in ``VOLATILE_FIELDS`` and sort reference lists."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, val in value.items():
            key_str = str(key)
            if not _in_metadata and key_str in VOLATILE_FIELDS:
                continue
            if _in_metadata and f"metadata.{key_str}" in VOLATILE_FIELDS:
                continue
            if key_str == "metadata" and isinstance(val, dict):
                meta_clean = canonicalise_fmc_value(val, _in_metadata=True)
                if isinstance(meta_clean, dict) and meta_clean:
                    cleaned[key_str] = meta_clean
                continue
            sub_val = canonicalise_fmc_value(val, _in_metadata=False)
            if isinstance(sub_val, list) and key_str in _SORTABLE_REF_LIST_KEYS:
                sub_val = sorted(sub_val, key=_ref_sort_key)
            cleaned[key_str] = sub_val
        return cleaned
    if isinstance(value, list):
        return [canonicalise_fmc_value(item, _in_metadata=False) for item in value]
    return value


def canonical_json_dumps(data: Any) -> str:
    """Serialise canonical JSON with sorted keys and deterministic formatting."""
    return json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def _item_sort_key(item: dict[str, Any]) -> tuple[str, str]:
    return (str(item.get("name", "")), str(item.get("id", "")))


def _object_sort_key(item: dict[str, Any]) -> tuple[str, str, str]:
    return (str(item.get("type", "")), str(item.get("name", "")), str(item.get("id", "")))


def _rule_index(rule: dict[str, Any]) -> int:
    meta = rule.get("metadata")
    raw_idx = meta.get("ruleIndex") if isinstance(meta, dict) else None
    if raw_idx is None:
        raw_idx = rule.get("ruleIndex")
    if raw_idx is None:
        return 0
    try:
        return int(raw_idx)
    except (TypeError, ValueError):
        return 0


def _rule_sort_key(policy_id: str, rule: dict[str, Any]) -> tuple[str, int, str, str, str]:
    meta = rule.get("metadata")
    section = str(meta.get("section", "")) if isinstance(meta, dict) else ""
    return (
        policy_id,
        _rule_index(rule),
        section,
        str(rule.get("name", "")),
        str(rule.get("id", "")),
    )


def _interface_sort_key(item: dict[str, Any]) -> tuple[int, int, str, str, str]:
    sub_id = int(item["subIntfId"]) if isinstance(item.get("subIntfId"), int) else 0
    vlan_id = int(item["vlanId"]) if isinstance(item.get("vlanId"), int) else 0
    return (
        sub_id,
        vlan_id,
        str(item.get("name", "")),
        str(item.get("ifname", "")),
        str(item.get("id", "")),
    )


def _route_sort_key(item: dict[str, Any]) -> tuple[str, int, str, str]:
    metric = int(item["metricValue"]) if isinstance(item.get("metricValue"), int) else 0
    return (
        str(item.get("virtual_router", "")),
        metric,
        str(item.get("interfaceName", "")),
        str(item.get("id", "")),
    )


# ---------------------------------------------------------------------------
# Offline replay client for recorded FMC API responses (--replay DIR)
# ---------------------------------------------------------------------------


class ReplayFmcClient:
    """Offline read-only FMC client serving recorded JSON responses from a directory."""

    def __init__(self, directory: Path | str, host: str = "replay-fmc") -> None:
        self.directory = Path(directory)
        self.host = host
        if not self.directory.is_dir():
            raise FmcError(f"FMC replay directory {self.directory} does not exist")
        self._domain_uuid: str = "00000000-0000-0000-0000-000000000000"

    def _read_json(self, path: Path) -> dict[str, Any]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise FmcError(f"Failed reading replay fixture {path.name}: {exc}") from None
        if not isinstance(data, dict):
            raise FmcError(f"Replay fixture {path.name} must contain a JSON object")
        return data

    def server_version(self) -> FmcVersion:
        for candidate in ("serverversion.json", "server_version.json"):
            p = self.directory / candidate
            if p.is_file():
                return FmcVersion.from_api(self._read_json(p))
        raise FmcError(f"No serverversion.json found in {self.directory}")

    def domain_uuid(self) -> str:
        return self._domain_uuid

    @staticmethod
    def _strip_domain_prefix(path: str) -> str:
        clean = path.split("?", 1)[0].strip("/")
        if "/domain/" in clean:
            after = clean.split("/domain/", 1)[1]
            if "/" in after:
                clean = after.split("/", 1)[1]
        return clean

    def _resolve_list_file(self, path: str) -> Path | None:
        clean = self._strip_domain_prefix(path)

        direct_map = {
            "devices/devicerecords": "devices.json",
            "devicehapairs/ftddevicehapairs": "ha_pairs.json",
            "assignment/policyassignments": "policy_assignments.json",
            "object/securityzones": "security_zones.json",
            "policy/accesspolicies": "access_policies.json",
            "policy/ftdnatpolicies": "nat_policies.json",
            "policy/prefilterpolicies": "prefilter_policies.json",
            "policy/intrusionpolicies": "intrusion_policies.json",
            "policy/filepolicies": "file_policies.json",
            "policy/ftdplatformsettingspolicies": "platform_settings.json",
        }
        if clean in direct_map:
            p = self.directory / direct_map[clean]
            return p if p.is_file() else None

        if m := re.match(r"^policy/accesspolicies/([^/]+)/accessrules$", clean):
            p = self.directory / f"access_policies_{m.group(1)}_accessrules.json"
            return p if p.is_file() else None
        if m := re.match(r"^policy/ftdnatpolicies/([^/]+)/(manualnatrules|autonatrules)$", clean):
            p = self.directory / f"nat_policies_{m.group(1)}_{m.group(2)}.json"
            return p if p.is_file() else None
        if m := re.match(r"^policy/prefilterpolicies/([^/]+)/prefilterrules$", clean):
            p = self.directory / f"prefilter_policies_{m.group(1)}_prefilterrules.json"
            return p if p.is_file() else None
        if m := re.match(
            r"^devices/devicerecords/([^/]+)/(physicalinterfaces|subinterfaces|etherchannelinterfaces|redundantinterfaces)$",
            clean,
        ):
            p = self.directory / "devices" / m.group(1) / f"{m.group(2)}.json"
            return p if p.is_file() else None
        if m := re.match(r"^devices/devicerecords/([^/]+)/routing/virtualrouters$", clean):
            p = self.directory / "devices" / m.group(1) / "virtualrouters.json"
            return p if p.is_file() else None
        if m := re.match(
            r"^devices/devicerecords/([^/]+)/routing/virtualrouters/([^/]+)/(ipv4staticroutes|ipv6staticroutes)$",
            clean,
        ):
            p = self.directory / "devices" / m.group(1) / f"vr_{m.group(2)}_{m.group(3)}.json"
            return p if p.is_file() else None
        if m := re.match(
            r"^devices/devicerecords/([^/]+)/routing/(ipv4staticroutes|ipv6staticroutes)$",
            clean,
        ):
            p = self.directory / "devices" / m.group(1) / f"{m.group(2)}.json"
            return p if p.is_file() else None
        return None

    def get_all(self, path: str, expanded: bool = True) -> list[dict[str, Any]]:
        _ = expanded
        p = self._resolve_list_file(path)
        if p is None:
            return []
        items: list[dict[str, Any]] = []
        base = p.stem
        page_idx = 1
        current: Path | None = p
        while current is not None and current.is_file():
            data = self._read_json(current)
            raw_items = data.get("items", [])
            if isinstance(raw_items, list):
                items.extend(it for it in raw_items if isinstance(it, dict))
            paging = data.get("paging")
            has_next = isinstance(paging, dict) and bool(paging.get("next"))
            page_idx += 1
            candidate = current.parent / f"{base}_page{page_idx}.json"
            current = candidate if (has_next and candidate.is_file()) else None
        return items

    def get_item(self, path: str) -> dict[str, Any]:
        clean = self._strip_domain_prefix(path)
        if m := re.match(r"^object/([^/]+)/([^/]+)$", clean):
            segment, obj_id = m.group(1), m.group(2)
            for cand in (
                self.directory / "objects" / segment / f"{obj_id}.json",
                self.directory / "objects" / f"{obj_id}.json",
            ):
                if cand.is_file():
                    return self._read_json(cand)
            list_file = self.directory / f"{segment}.json"
            if list_file.is_file():
                for it in self._read_json(list_file).get("items", []):
                    if isinstance(it, dict) and str(it.get("id")) == obj_id:
                        return it
        raise FmcError(f"Replay fixture missing for GET {path}")


# ---------------------------------------------------------------------------
# Policy export core logic (read-only GETs, object cache, version handling)
# ---------------------------------------------------------------------------


def _version_family(version: FmcVersion) -> str:
    try:
        major = int(version.major)
        minor = int(version.minor)
    except ValueError:
        return "7.0" if version.major.startswith("7") else "6.6"
    if (major, minor) < (7, 0):
        return "6.6"
    return "7.0"


def _collect_object_refs(node: Any, out: deque[tuple[str, str]]) -> None:
    """Walk an arbitrary FMC JSON tree and enqueue referenced (type, id) object pairs."""
    if isinstance(node, dict):
        obj_type = node.get("type")
        obj_id = node.get("id")
        if (
            isinstance(obj_type, str)
            and isinstance(obj_id, str)
            and obj_id
            and obj_type in OBJECT_ENDPOINTS
        ):
            out.append((obj_type, obj_id))
        for val in node.values():
            if isinstance(val, (dict, list)):
                _collect_object_refs(val, out)
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, (dict, list)):
                _collect_object_refs(item, out)


def _safe_get_all(
    client: FmcReadClient,
    path: str,
    *,
    section: str,
    errors: list[FmcExportError],
    resource_id: str | None = None,
    resource_name: str | None = None,
    expanded: bool = True,
    credential: Credential | None = None,
) -> list[dict[str, Any]]:
    try:
        return client.get_all(path, expanded=expanded)
    except (FmcError, requests.RequestException, ValueError) as exc:
        errors.append(
            FmcExportError(
                section=section,
                resource_id=resource_id,
                resource_name=resource_name,
                error=sanitise_fmc_error(f"{type(exc).__name__}: {exc}", credential),
            )
        )
        return []


def _export_with_client(
    client: FmcReadClient,
    *,
    credential: Credential | None = None,
) -> FmcPolicyExport:
    version = client.server_version()
    family = _version_family(version)
    domain = client.domain_uuid()
    errors: list[FmcExportError] = []

    raw_devices = _safe_get_all(
        client, CONFIG_ENDPOINTS["devices"], section="devices", errors=errors, credential=credential
    )
    raw_ha_pairs = _safe_get_all(
        client, CONFIG_ENDPOINTS["ha_pairs"], section="ha_pairs", errors=errors, credential=credential
    )
    raw_assignments = _safe_get_all(
        client,
        CONFIG_ENDPOINTS["policy_assignments"],
        section="policy_assignments",
        errors=errors,
        credential=credential,
    )
    raw_zones = _safe_get_all(
        client,
        CONFIG_ENDPOINTS["security_zones"],
        section="security_zones",
        errors=errors,
        credential=credential,
    )

    # Access policies + expanded rules
    raw_access_policies = _safe_get_all(
        client,
        CONFIG_ENDPOINTS["access_policies"],
        section="access_policies",
        errors=errors,
        credential=credential,
    )
    access_policies: list[dict[str, Any]] = []
    for pol in raw_access_policies:
        pol_id = str(pol.get("id", ""))
        pol_name = str(pol.get("name", ""))
        rules = (
            _safe_get_all(
                client,
                POLICY_RULE_ENDPOINTS["access_rules"].format(id=pol_id),
                section="access_policies",
                resource_id=pol_id,
                resource_name=pol_name,
                errors=errors,
                credential=credential,
            )
            if pol_id
            else []
        )
        pol_copy = dict(pol)
        pol_copy["rules"] = sorted(rules, key=lambda r: _rule_sort_key(pol_id, r))
        access_policies.append(pol_copy)

    # NAT policies + manual and auto rules
    raw_nat_policies = _safe_get_all(
        client,
        CONFIG_ENDPOINTS["nat_policies"],
        section="nat_policies",
        errors=errors,
        credential=credential,
    )
    nat_policies: list[dict[str, Any]] = []
    for pol in raw_nat_policies:
        pol_id = str(pol.get("id", ""))
        pol_name = str(pol.get("name", ""))
        manual_rules = (
            _safe_get_all(
                client,
                POLICY_RULE_ENDPOINTS["manual_nat"].format(id=pol_id),
                section="nat_policies",
                resource_id=pol_id,
                resource_name=f"{pol_name}:manualnatrules",
                errors=errors,
                credential=credential,
            )
            if pol_id
            else []
        )
        auto_rules = (
            _safe_get_all(
                client,
                POLICY_RULE_ENDPOINTS["auto_nat"].format(id=pol_id),
                section="nat_policies",
                resource_id=pol_id,
                resource_name=f"{pol_name}:autonatrules",
                errors=errors,
                credential=credential,
            )
            if pol_id
            else []
        )
        pol_copy = dict(pol)
        pol_copy["manual_rules"] = sorted(manual_rules, key=lambda r: _rule_sort_key(pol_id, r))
        pol_copy["auto_rules"] = sorted(auto_rules, key=lambda r: _rule_sort_key(pol_id, r))
        nat_policies.append(pol_copy)

    # Prefilter policies + rules
    raw_prefilter_policies = _safe_get_all(
        client,
        CONFIG_ENDPOINTS["prefilter_policies"],
        section="prefilter_policies",
        errors=errors,
        credential=credential,
    )
    prefilter_policies: list[dict[str, Any]] = []
    for pol in raw_prefilter_policies:
        pol_id = str(pol.get("id", ""))
        pol_name = str(pol.get("name", ""))
        rules = (
            _safe_get_all(
                client,
                POLICY_RULE_ENDPOINTS["prefilter_rules"].format(id=pol_id),
                section="prefilter_policies",
                resource_id=pol_id,
                resource_name=pol_name,
                errors=errors,
                credential=credential,
            )
            if pol_id
            else []
        )
        pol_copy = dict(pol)
        pol_copy["rules"] = sorted(rules, key=lambda r: _rule_sort_key(pol_id, r))
        prefilter_policies.append(pol_copy)

    # Intrusion, file, and platform settings policies
    intrusion_policies = _safe_get_all(
        client,
        POLICY_NAME_ENDPOINTS["intrusion_policies"],
        section="intrusion_policies",
        errors=errors,
        credential=credential,
    )
    file_policies = _safe_get_all(
        client,
        POLICY_NAME_ENDPOINTS["file_policies"],
        section="file_policies",
        errors=errors,
        credential=credential,
    )
    platform_settings = _safe_get_all(
        client,
        POLICY_NAME_ENDPOINTS["platform_settings"],
        section="platform_settings",
        errors=errors,
        credential=credential,
    )

    # Per-device interfaces and static routes (IPv4/IPv6) for WP-22
    device_states: list[dict[str, Any]] = []
    sorted_devices = sorted(raw_devices, key=_item_sort_key)
    for dev in sorted_devices:
        dev_id = str(dev.get("id", ""))
        dev_name = str(dev.get("name", dev_id))
        if not dev_id:
            continue

        interfaces: dict[str, list[dict[str, Any]]] = {}
        for if_kind, tmpl in DEVICE_INTERFACE_ENDPOINTS.items():
            raw_ifs = _safe_get_all(
                client,
                tmpl.format(id=dev_id),
                section=f"device_interfaces:{if_kind}",
                resource_id=dev_id,
                resource_name=dev_name,
                errors=errors,
                credential=credential,
            )
            interfaces[if_kind] = sorted(raw_ifs, key=_interface_sort_key)

        virtual_routers: list[dict[str, Any]] = []
        ipv4_routes: list[dict[str, Any]] = []
        ipv6_routes: list[dict[str, Any]] = []

        if family == "7.0":
            try:
                virtual_routers = client.get_all(
                    DEVICE_ROUTING_ENDPOINTS["virtual_routers"].format(id=dev_id),
                    expanded=True,
                )
            except (FmcError, requests.RequestException, ValueError) as exc:
                # Some virtual/minimal devices fall back to direct static-route endpoints.
                logger.debug(
                    "virtualrouters lookup for %s (%s) fell back to direct routes: %s",
                    dev_name,
                    dev_id,
                    sanitise_fmc_error(str(exc), credential),
                )
                virtual_routers = []

            if virtual_routers:
                for vr in sorted(virtual_routers, key=_item_sort_key):
                    vr_id = str(vr.get("id", ""))
                    vr_name = str(vr.get("name", vr_id))
                    if not vr_id:
                        continue
                    v4 = _safe_get_all(
                        client,
                        DEVICE_ROUTING_ENDPOINTS["vr_ipv4_static_routes"].format(
                            id=dev_id, vr_id=vr_id
                        ),
                        section="device_routing:ipv4",
                        resource_id=f"{dev_id}:{vr_id}",
                        resource_name=f"{dev_name}:{vr_name}",
                        errors=errors,
                        credential=credential,
                    )
                    for r in v4:
                        rc = dict(r)
                        rc["virtual_router"] = vr_name
                        ipv4_routes.append(rc)
                    v6 = _safe_get_all(
                        client,
                        DEVICE_ROUTING_ENDPOINTS["vr_ipv6_static_routes"].format(
                            id=dev_id, vr_id=vr_id
                        ),
                        section="device_routing:ipv6",
                        resource_id=f"{dev_id}:{vr_id}",
                        resource_name=f"{dev_name}:{vr_name}",
                        errors=errors,
                        credential=credential,
                    )
                    for r in v6:
                        rc = dict(r)
                        rc["virtual_router"] = vr_name
                        ipv6_routes.append(rc)
            else:
                ipv4_routes = _safe_get_all(
                    client,
                    DEVICE_ROUTING_ENDPOINTS["ipv4_static_routes"].format(id=dev_id),
                    section="device_routing:ipv4",
                    resource_id=dev_id,
                    resource_name=dev_name,
                    errors=errors,
                    credential=credential,
                )
                ipv6_routes = _safe_get_all(
                    client,
                    DEVICE_ROUTING_ENDPOINTS["ipv6_static_routes"].format(id=dev_id),
                    section="device_routing:ipv6",
                    resource_id=dev_id,
                    resource_name=dev_name,
                    errors=errors,
                    credential=credential,
                )
        else:
            ipv4_routes = _safe_get_all(
                client,
                DEVICE_ROUTING_ENDPOINTS["ipv4_static_routes"].format(id=dev_id),
                section="device_routing:ipv4",
                resource_id=dev_id,
                resource_name=dev_name,
                errors=errors,
                credential=credential,
            )
            ipv6_routes = _safe_get_all(
                client,
                DEVICE_ROUTING_ENDPOINTS["ipv6_static_routes"].format(id=dev_id),
                section="device_routing:ipv6",
                resource_id=dev_id,
                resource_name=dev_name,
                errors=errors,
                credential=credential,
            )

        device_states.append(
            {
                "device_id": dev_id,
                "device_name": dev_name,
                "interfaces": interfaces,
                "routing": {
                    "virtual_routers": sorted(virtual_routers, key=_item_sort_key),
                    "ipv4_static_routes": sorted(ipv4_routes, key=_route_sort_key),
                    "ipv6_static_routes": sorted(ipv6_routes, key=_route_sort_key),
                },
            }
        )

    # Resolve every object referenced by policies and routes, caching by (type, id) per run.
    pending: deque[tuple[str, str]] = deque()
    for tree in (access_policies, nat_policies, prefilter_policies, device_states):
        _collect_object_refs(tree, pending)

    object_cache: dict[tuple[str, str], dict[str, Any]] = {}
    attempted: set[tuple[str, str]] = set()
    for zone in raw_zones:
        z_id = zone.get("id")
        if isinstance(z_id, str) and z_id:
            z_key = ("SecurityZone", z_id)
            object_cache[z_key] = zone
            attempted.add(z_key)

    while pending:
        obj_type, obj_id = pending.popleft()
        key = (obj_type, obj_id)
        if key in attempted:
            continue
        attempted.add(key)
        base_seg = OBJECT_ENDPOINTS.get(obj_type)
        if not base_seg:
            continue
        try:
            obj = client.get_item(f"{base_seg}/{obj_id}")
        except (FmcError, requests.RequestException, ValueError) as exc:
            errors.append(
                FmcExportError(
                    section="objects",
                    resource_id=obj_id,
                    resource_name=obj_type,
                    error=sanitise_fmc_error(f"{type(exc).__name__}: {exc}", credential),
                )
            )
            continue
        object_cache[key] = obj
        _collect_object_refs(obj, pending)

    # Canonicalise volatile fields and mask secrets across every exported section.
    def _clean(val: Any) -> Any:
        return mask_fmc_secrets(canonicalise_fmc_value(val))

    export = FmcPolicyExport(
        server_version=_clean(version.model_dump(mode="json")),
        version_family=family,
        domain_uuid=domain,
        devices=sorted(_clean(raw_devices), key=_item_sort_key),
        ha_pairs=sorted(_clean(raw_ha_pairs), key=_item_sort_key),
        policy_assignments=sorted(
            _clean(raw_assignments),
            key=lambda a: (
                str((a.get("policy") or {}).get("id", "")),
                str(a.get("id", "")),
            ),
        ),
        access_policies=sorted(_clean(access_policies), key=_item_sort_key),
        nat_policies=sorted(_clean(nat_policies), key=_item_sort_key),
        prefilter_policies=sorted(_clean(prefilter_policies), key=_item_sort_key),
        objects=sorted(_clean(list(object_cache.values())), key=_object_sort_key),
        security_zones=sorted(_clean(raw_zones), key=_item_sort_key),
        intrusion_policies=sorted(_clean(intrusion_policies), key=_item_sort_key),
        file_policies=sorted(_clean(file_policies), key=_item_sort_key),
        platform_settings=sorted(_clean(platform_settings), key=_item_sort_key),
        device_states=sorted(
            _clean(device_states),
            key=lambda ds: (str(ds.get("device_name", "")), str(ds.get("device_id", ""))),
        ),
        errors=sorted(
            errors,
            key=lambda e: (e.section, e.resource_id or "", e.resource_name or "", e.error),
        ),
    )
    return export


def export_fmc_policy(
    *,
    host: str | None = None,
    credential: Credential | None = None,
    port: int = 443,
    verify: bool | str = True,
    timeout: int = 30,
    replay_dir: Path | str | None = None,
    client: FmcReadClient | None = None,
) -> FmcPolicyExport:
    """Export policies, objects, interfaces, and routing from an FMC or replay directory."""
    if client is not None:
        return _export_with_client(client, credential=credential)
    if replay_dir is not None:
        rclient = ReplayFmcClient(replay_dir, host=host or "replay-fmc")
        return _export_with_client(rclient)
    if not host or credential is None:
        raise FmcError("FMC host and Credential are required when --replay is not used")
    with FmcClient(host, credential, verify=verify, timeout=timeout, port=port) as fmc:
        return _export_with_client(fmc, credential=credential)


# ---------------------------------------------------------------------------
# Canonical file writer, target resolution, and batch runner
# ---------------------------------------------------------------------------


def write_fmc_export_files(
    output_dir: Path,
    fmc_name: str,
    export: FmcPolicyExport,
    *,
    host: str,
) -> list[str]:
    """Write deterministic canonical JSON files under ``output_dir/<fmc_name>/``."""
    target_dir = device_output_dir(output_dir, fmc_name)
    full_payload = mask_fmc_secrets(export.model_dump(mode="json"))

    file_payloads: dict[str, dict[str, Any]] = {
        "export.json": full_payload,
        "devices.json": {
            "domain_uuid": full_payload["domain_uuid"],
            "devices": full_payload["devices"],
            "ha_pairs": full_payload["ha_pairs"],
            "policy_assignments": full_payload["policy_assignments"],
            "device_states": full_payload["device_states"],
        },
        "policies.json": {
            "domain_uuid": full_payload["domain_uuid"],
            "access_policies": full_payload["access_policies"],
            "nat_policies": full_payload["nat_policies"],
            "prefilter_policies": full_payload["prefilter_policies"],
            "intrusion_policies": full_payload["intrusion_policies"],
            "file_policies": full_payload["file_policies"],
            "platform_settings": full_payload["platform_settings"],
        },
        "objects.json": {
            "domain_uuid": full_payload["domain_uuid"],
            "objects": full_payload["objects"],
            "security_zones": full_payload["security_zones"],
        },
    }

    written_meta: dict[str, dict[str, Any]] = {}
    changes: list[str] = []
    for fname, payload in sorted(file_payloads.items()):
        text = canonical_json_dumps(payload)
        (target_dir / fname).write_text(text, encoding="utf-8")
        digest = sha256_hex(text)
        written_meta[fname] = {"sha256": digest, "bytes": len(text.encode("utf-8"))}
        changes.append(f"{fname}:{digest[:8]}")

    manifest = {
        "fmc": fmc_name,
        "host": host,
        "domain_uuid": full_payload["domain_uuid"],
        "version_family": full_payload["version_family"],
        "server_version": full_payload["server_version"],
        "counts": {
            "devices": len(full_payload["devices"]),
            "ha_pairs": len(full_payload["ha_pairs"]),
            "access_policies": len(full_payload["access_policies"]),
            "nat_policies": len(full_payload["nat_policies"]),
            "prefilter_policies": len(full_payload["prefilter_policies"]),
            "objects": len(full_payload["objects"]),
            "security_zones": len(full_payload["security_zones"]),
            "intrusion_policies": len(full_payload["intrusion_policies"]),
            "file_policies": len(full_payload["file_policies"]),
            "platform_settings": len(full_payload["platform_settings"]),
            "errors": len(full_payload["errors"]),
        },
        "errors": full_payload["errors"],
        "files": written_meta,
    }
    (target_dir / "manifest.json").write_text(canonical_json_dumps(manifest), encoding="utf-8")
    changes.append(f"saved {target_dir}")
    return changes


def _load_toml_managers(inventory_path: str | None) -> dict[str, dict[str, Any]]:
    p = inventory_path_resolve(inventory_path)
    if not p.exists():
        if inventory_path is not None:
            raise InventoryError(f"{p} does not exist")
        return {}
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise InventoryError(f"{p} is not valid TOML: {exc}") from None
    managers: dict[str, dict[str, Any]] = {}
    for entry in data.get("manager") or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or entry.get("host") or "").strip()
        if name:
            managers[name.lower()] = entry
    return managers


def resolve_fmc_targets(
    *,
    fmcs: Sequence[str] | None = None,
    host: str | None = None,
    port: int = 443,
    cred_ref: str | None = None,
    replay: str | Path | None = None,
    inventory_path: str | None = None,
    verify: bool | str | None = None,
) -> tuple[list[FmcTarget], list[DeviceResult]]:
    """Resolve CLI flags (``--fmc``, ``--host``, ``--replay``, ``devices.toml``) into ``FmcTarget``s."""
    targets: list[FmcTarget] = []
    errors: list[DeviceResult] = []
    replay_path = Path(replay) if replay else None
    fmc_names = [n for n in (fmcs or ()) if n.strip()]

    if host:
        if len(fmc_names) > 1:
            raise ValueError("Cannot pass multiple --fmc names together with --host")
        display = fmc_names[0] if fmc_names else host
        targets.append(
            FmcTarget(
                name=display,
                host=host,
                port=port,
                cred_ref=cred_ref,
                verify=verify,
                replay_dir=replay_path,
            )
        )
        return targets, errors

    if not fmc_names:
        raise ValueError("Specify --host H or at least one --fmc NAME")

    toml_managers = _load_toml_managers(inventory_path)
    for name in fmc_names:
        mgr = toml_managers.get(name.lower())
        if mgr is not None:
            mgr_host = str(mgr.get("host") or "").strip()
            if not mgr_host:
                errors.append(
                    DeviceResult(
                        device=name,
                        status="failed",
                        error=f"FMC manager {name!r} in devices.toml is missing 'host'",
                    )
                )
                continue
            mgr_replay: Path | None = None
            if replay_path is not None:
                sub = replay_path / sanitise_dir_segment(name)
                mgr_replay = sub if sub.is_dir() else replay_path
            elif mgr.get("replay"):
                mgr_replay = Path(str(mgr["replay"]))
            targets.append(
                FmcTarget(
                    name=name,
                    host=mgr_host,
                    port=int(mgr.get("port", port)),
                    cred_ref=cred_ref or (None if mgr_replay is not None else mgr.get("cred_ref")),
                    verify=verify,
                    replay_dir=mgr_replay,
                )
            )
            continue

        if replay_path is not None:
            sub = replay_path / sanitise_dir_segment(name)
            mgr_replay = sub if sub.is_dir() else replay_path
            targets.append(
                FmcTarget(
                    name=name,
                    host=name,
                    port=port,
                    cred_ref=cred_ref,
                    verify=verify,
                    replay_dir=mgr_replay,
                )
            )
            continue

        errors.append(
            DeviceResult(
                device=name,
                status="failed",
                error=f"FMC manager {name!r} not found in devices.toml; pass --host or --replay",
            )
        )

    return targets, errors


def run_fmc_export_batch(
    targets: Sequence[FmcTarget],
    *,
    pre_results: Sequence[DeviceResult] = (),
    output_dir: str | Path | None = None,
    dry_run: bool = False,
    client_factory: Callable[[FmcTarget], FmcReadClient] | None = None,
) -> RunResult:
    """Export policy configs across one or more FMCs with sanitised per-FMC error isolation."""
    started = datetime.datetime.now(datetime.UTC)
    results: list[DeviceResult] = list(pre_results)
    out_path = Path(output_dir) if output_dir is not None else None
    default_verify = get_settings().gai_verify_tls

    for target in targets:
        fmc_name = target.display_name
        if dry_run:
            planned = [
                f"would GET {ENDPOINT_SERVER_VERSION}",
                (
                    "would export devices, ha_pairs, access/nat/prefilter/intrusion/file/platform "
                    "policies, objects, routing, interfaces"
                ),
            ]
            if out_path is not None:
                planned.append(
                    f"would write canonical JSON under {out_path / sanitise_dir_segment(fmc_name)}"
                )
            results.append(DeviceResult(device=fmc_name, status="ok", changes=planned))
            continue

        cred: Credential | None = None
        try:
            verify = default_verify if target.verify is None else target.verify
            if client_factory is not None:
                export = export_fmc_policy(client=client_factory(target))
            elif target.replay_dir is not None:
                export = export_fmc_policy(host=target.host, replay_dir=target.replay_dir)
            else:
                if not target.cred_ref:
                    raise FmcError(
                        f"Credential reference (--cred-ref) is required to connect to FMC {fmc_name}"
                    )
                cred = get_credential(target.cred_ref)
                export = export_fmc_policy(
                    host=target.host,
                    credential=cred,
                    port=target.port,
                    verify=verify,
                    timeout=target.timeout,
                )

            if out_path is not None:
                changes = write_fmc_export_files(out_path, fmc_name, export, host=target.host)
            else:
                changes = [
                    f"version={export.version_family}",
                    f"devices={len(export.devices)}",
                    f"access_policies={len(export.access_policies)}",
                    f"nat_policies={len(export.nat_policies)}",
                    f"prefilter_policies={len(export.prefilter_policies)}",
                    f"objects={len(export.objects)}",
                ]
            if export.errors:
                changes.append(f"partial_errors={len(export.errors)}")
            results.append(DeviceResult(device=fmc_name, status="ok", changes=changes))
        except (FmcError, SecretError, requests.RequestException, OSError, ValueError) as exc:
            results.append(
                DeviceResult(
                    device=fmc_name,
                    status="failed",
                    error=sanitise_fmc_error(f"{type(exc).__name__}: {exc}", cred),
                )
            )

    return RunResult(
        collector="fmc-policy-config-backup",
        started_at=started,
        finished_at=datetime.datetime.now(datetime.UTC),
        results=results,
    )


__all__ = [
    "FMC_SECRET_KEY_SUBSTRINGS",
    "VERSION_ENDPOINT_DIFFERENCES",
    "VOLATILE_FIELDS",
    "FmcExportError",
    "FmcPolicyExport",
    "FmcReadClient",
    "FmcTarget",
    "ReplayFmcClient",
    "canonical_json_dumps",
    "canonicalise_fmc_value",
    "export_fmc_policy",
    "mask_fmc_secrets",
    "resolve_fmc_targets",
    "run_fmc_export_batch",
    "sanitise_fmc_error",
    "write_fmc_export_files",
]
