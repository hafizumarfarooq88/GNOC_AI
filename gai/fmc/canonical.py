"""FMC canonical JSON and secret masking, with no FMC client or network imports.

``gai.configstore.diff`` (and so the API image, which ships only ``gai/``) uses these; the
export and its client stay in ``gai.fmc.export``.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Final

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


def _format_masked_value(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]
    return f"<masked sha256:{digest}>"


# QA-C-8: more secret field names, matched exactly or by a specific part, so "passive" or
# "bypass..." policy fields are not hidden.
_FMC_SECRET_FIELD_RE = re.compile(r"^(?:pass|pwd)$|passphrase|credential|pkcs12", re.IGNORECASE)


def _is_secret_field_name(field_name: str) -> bool:
    low = field_name.lower()
    return any(tok in low for tok in FMC_SECRET_KEY_SUBSTRINGS) or bool(_FMC_SECRET_FIELD_RE.search(low))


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
