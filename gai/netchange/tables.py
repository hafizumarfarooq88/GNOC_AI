"""Deterministic Word (.docx) and Excel (.xlsx) change-table reader (WP-22 T5).

Security first:
- Validates untrusted bytes with ``gai.fcr.upload_check`` before opening.
- Uses ``defusedxml`` for XML inspection and ``openpyxl(..., read_only=True, data_only=True)``.
- Enforces strict caps on sheets, rows, columns, and cell lengths.
- Never evaluates Excel formulas; unevaluated formulas are refused and cached-formula rows
  keep only the cached value and are flagged ``not_understood``.
- Formula-injection payloads (``=``, ``+``, ``-``, ``@``, tab, CR, even after leading whitespace)
  are kept as raw text and never confirmed as typed.
- Feeds ``gai.change_items`` exclusively through the T2 ``gai.api_add_change_items`` function.
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import posixpath
import re
import tomllib
import zipfile
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

import defusedxml.ElementTree as DefusedET
import openpyxl
import psycopg
from defusedxml.common import DefusedXmlException
from docx import Document
from docx.table import Table
from openpyxl.utils.cell import range_boundaries
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from gai.fcr.upload_check import (
    MAX_CELL_LEN,
    MAX_XLSX_COLS,
    MAX_XLSX_DATA_ROWS,
    MAX_XLSX_SHEETS,
    UploadValidationError,
    resolve_xlsx_workbook_part,
    validate_docx_bytes,
    validate_xlsx_bytes,
)
from gai.netchange.items import CHANGE_ITEM_KINDS, ChangeItem, ChangeItemKind, parse_change_item

HEADERS_TOML_PATH = Path(__file__).resolve().parent / "table_headers.toml"

# Explicit deterministic action phrase -> ChangeItemKind mapping (never guessed).
ACTION_MAP: dict[str, ChangeItemKind] = {
    "vlan_create": "vlan_create",
    "create vlan": "vlan_create",
    "add vlan": "vlan_create",
    "new vlan": "vlan_create",
    "vlan create": "vlan_create",
    "vlan_remove": "vlan_remove",
    "remove vlan": "vlan_remove",
    "delete vlan": "vlan_remove",
    "drop vlan": "vlan_remove",
    "vlan remove": "vlan_remove",
    "vlan delete": "vlan_remove",
    "trunk_vlan_add": "trunk_vlan_add",
    "add vlan to trunk": "trunk_vlan_add",
    "add trunk vlan": "trunk_vlan_add",
    "trunk add": "trunk_vlan_add",
    "trunk vlan add": "trunk_vlan_add",
    "allow vlan": "trunk_vlan_add",
    "allow vlan on trunk": "trunk_vlan_add",
    "add allowed vlan": "trunk_vlan_add",
    "trunk_vlan_remove": "trunk_vlan_remove",
    "remove vlan from trunk": "trunk_vlan_remove",
    "remove trunk vlan": "trunk_vlan_remove",
    "trunk remove": "trunk_vlan_remove",
    "trunk vlan remove": "trunk_vlan_remove",
    "disallow vlan": "trunk_vlan_remove",
    "remove allowed vlan": "trunk_vlan_remove",
    "port_mode_set": "port_mode_set",
    "set port mode": "port_mode_set",
    "port mode set": "port_mode_set",
    "port mode": "port_mode_set",
    "set mode": "port_mode_set",
    "change port mode": "port_mode_set",
    "configure port": "port_mode_set",
    "access port": "port_mode_set",
    "trunk port": "port_mode_set",
    "static_route_add": "static_route_add",
    "add static route": "static_route_add",
    "static route add": "static_route_add",
    "add route": "static_route_add",
    "new route": "static_route_add",
    "create route": "static_route_add",
    "static_route_remove": "static_route_remove",
    "remove static route": "static_route_remove",
    "static route remove": "static_route_remove",
    "delete static route": "static_route_remove",
    "remove route": "static_route_remove",
    "delete route": "static_route_remove",
}

_FORMULA_PREFIX_CHARS = ("=", "+", "-", "@")
_TRUE_STRINGS = frozenset({"true", "yes", "y", "1", "on"})
_FALSE_STRINGS = frozenset({"false", "no", "n", "0", "off"})


class TableImportError(ValueError):
    """Raised when a change-table file cannot be safely opened or contains no change table."""


class ChangeTableRow(BaseModel):
    """One parsed row from a Word or Excel change table."""

    model_config = ConfigDict(extra="forbid")

    row_no: int = Field(ge=1)
    status: Literal["unconfirmed", "not_understood", "error"]
    kind: ChangeItemKind | None = None
    item: ChangeItem | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    source: Literal["word_table", "excel_table"]
    source_ref: dict[str, Any] = Field(default_factory=dict)
    raw_cells: dict[str, str] = Field(default_factory=dict)
    error: str | None = None

    def to_api_item(self) -> dict[str, Any]:
        """Serialize into the exact JSON object accepted by ``gai.api_add_change_items``."""
        return {
            "kind": self.kind,
            "params": self.params,
            "params_schema_version": "1",
            "source": self.source,
            "source_ref": self.source_ref,
            "status": self.status,
            "raw_cells": self.raw_cells,
            "error": self.error,
        }


class ParsedChangeTable(BaseModel):
    """Result of reading all change tables in an uploaded Word or Excel file."""

    model_config = ConfigDict(extra="forbid")

    source: Literal["word_table", "excel_table"]
    file_name: str
    file_sha256: str
    rows: list[ChangeTableRow] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    @property
    def valid_count(self) -> int:
        return sum(1 for r in self.rows if r.status == "unconfirmed")

    @property
    def not_understood_count(self) -> int:
        return sum(1 for r in self.rows if r.status == "not_understood")

    @property
    def error_count(self) -> int:
        return sum(1 for r in self.rows if r.status == "error")

    def to_api_items(self) -> list[dict[str, Any]]:
        """Serialize all rows for ``gai.api_add_change_items``."""
        return [row.to_api_item() for row in self.rows]


def is_formula_like_cell(value: str) -> bool:
    """Return True if a cell looks like an Excel/CSV formula-injection attempt."""
    if not value:
        return False
    if value.startswith(("\t", "\r")):
        return True
    if value.lstrip(" \n").startswith(("\t", "\r")):
        return True
    stripped = value.lstrip(" \t\r\n")
    return stripped.startswith(_FORMULA_PREFIX_CHARS)


def _norm_header(text: str) -> str:
    cleaned = text.strip().lower().rstrip(":*")
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned


def _load_header_synonyms() -> dict[str, str]:
    raw = tomllib.loads(HEADERS_TOML_PATH.read_text(encoding="utf-8"))
    headers_cfg = raw.get("headers", {})
    synonym_map: dict[str, str] = {}
    for canonical, aliases in headers_cfg.items():
        canon_key = _norm_header(canonical)
        synonym_map.setdefault(canon_key, canonical)
        for alias in aliases:
            synonym_map[_norm_header(str(alias))] = canonical
    return synonym_map


_HEADER_SYNONYMS: dict[str, str] = _load_header_synonyms()


def _norm_action(text: str) -> str:
    cleaned = re.sub(r"[_-]+", " ", text.strip().lower())
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned


_NORMALIZED_ACTION_MAP: dict[str, ChangeItemKind] = {
    _norm_action(k): v for k, v in ACTION_MAP.items()
}
for _k in CHANGE_ITEM_KINDS:
    _NORMALIZED_ACTION_MAP[_k] = _k
    _NORMALIZED_ACTION_MAP[_norm_action(_k)] = _k


def _map_action(raw_action: str) -> ChangeItemKind | None:
    if not raw_action or not raw_action.strip():
        return None
    low = raw_action.strip().lower()
    if low in ACTION_MAP:
        return ACTION_MAP[low]
    return _NORMALIZED_ACTION_MAP.get(_norm_action(raw_action))


def _cell_to_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        if not math.isfinite(value):
            raise TableImportError(f"Cell contains non-finite numeric value {value!r}.")
        text = str(int(value)) if value.is_integer() else str(value).strip()
    else:
        text = str(value).strip()
    if len(text) > MAX_CELL_LEN:
        raise UploadValidationError(f"Cell value exceeds {MAX_CELL_LEN} characters.")
    return text


_META_ROLES = frozenset({"device_ip", "current_config", "note", "description"})
_CONSUMED_ROLES_BY_KIND: dict[ChangeItemKind, frozenset[str]] = {
    "vlan_create": frozenset({"device", "action", "vlans", "vlan_name", "description"}),
    "vlan_remove": frozenset({"device", "action", "vlans"}),
    "trunk_vlan_add": frozenset({"device", "action", "interface", "vlans", "allowed_vlans"}),
    "trunk_vlan_remove": frozenset({"device", "action", "interface", "vlans", "allowed_vlans"}),
    "static_route_add": frozenset(
        {"device", "action", "prefix", "next_hop", "vrf", "distance", "route_tag", "description"}
    ),
    "static_route_remove": frozenset({"device", "action", "prefix", "next_hop", "vrf"}),
}


def _consumed_roles_for_row(kind: ChangeItemKind, vals: Mapping[str, str]) -> frozenset[str] | None:
    if kind != "port_mode_set":
        return _CONSUMED_ROLES_BY_KIND[kind]
    mode_raw = vals.get("mode", "").strip().lower()
    if not mode_raw:
        action_norm = _norm_action(vals.get("action", ""))
        if action_norm == "access port":
            mode_raw = "access"
        elif action_norm == "trunk port":
            mode_raw = "trunk"
    if mode_raw == "access":
        return frozenset(
            {
                "device",
                "action",
                "interface",
                "mode",
                "vlans",
                "voice_vlan",
                "description",
                "no_shutdown",
                "edge_protection",
            }
        )
    if mode_raw == "trunk":
        return frozenset(
            {
                "device",
                "action",
                "interface",
                "mode",
                "native_vlan",
                "allowed_vlans",
                "vlans",
                "description",
                "no_shutdown",
                "edge_protection",
            }
        )
    return None


def _detect_header_row(rows: list[list[str]]) -> tuple[int, dict[int, str], list[str]] | None:
    """Locate the first header row matching >= 2 distinct canonical change-table columns."""
    limit = min(len(rows), 30)
    for idx in range(limit):
        row = rows[idx]
        non_empty = [c for c in row if c.strip()]
        if len(non_empty) < 2:
            continue
        # Merged banner rows repeat the same single label across all columns.
        if len(set(non_empty)) < 2:
            continue
        col_map: dict[int, str] = {}
        role_to_headers: dict[str, list[str]] = {}
        for col_idx, cell in enumerate(row):
            role = _HEADER_SYNONYMS.get(_norm_header(cell))
            if role:
                hdr_label = cell.strip() or f"col_{col_idx + 1}"
                role_to_headers.setdefault(role, []).append(hdr_label)
                col_map.setdefault(col_idx, role)
        seen_roles = set(role_to_headers)
        # Require at least 2 mapped roles including a core identifier (device/action/interface/prefix).
        if len(col_map) >= 2 and (seen_roles & {"device", "action", "interface", "prefix", "vlans"}):
            conflicts = [
                f"{hdrs[0]!r} and {hdrs[1]!r} both map to '{role}'"
                for role, hdrs in role_to_headers.items()
                if len(hdrs) > 1
            ]
            if conflicts:
                raise TableImportError(
                    f"Ambiguous change table headers: {'; '.join(conflicts)}. "
                    "Keep only one column per role."
                )
            headers = [c.strip() or f"col_{i + 1}" for i, c in enumerate(row)]
            return idx, col_map, headers
    return None


def _parse_optional_int(raw: str, field_name: str) -> int | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    if not re.fullmatch(r"[0-9]+", cleaned):
        raise ValueError(f"{field_name} must be a positive integer, got {cleaned!r}")
    return int(cleaned)


def _parse_optional_bool(raw: str, field_name: str) -> bool:
    cleaned = raw.strip().lower()
    if not cleaned:
        return False
    if cleaned in _TRUE_STRINGS:
        return True
    if cleaned in _FALSE_STRINGS:
        return False
    raise ValueError(f"{field_name} must be true/false or yes/no, got {raw!r}")


def _build_item_payload(kind: ChangeItemKind, vals: Mapping[str, str]) -> dict[str, Any]:
    device_name = vals.get("device", "").strip()
    if not device_name:
        raise ValueError("device / switch hostname is required")
    payload: dict[str, Any] = {
        "kind": kind,
        "device": {"hostname": device_name},
    }
    desc = vals.get("description", "").strip() or None

    if kind == "vlan_create":
        vlan_raw = vals.get("vlans", "").strip()
        if not vlan_raw:
            raise ValueError("vlan_id is required for vlan_create")
        payload["vlan_id"] = vlan_raw
        payload["name"] = vals.get("vlan_name", "").strip()
        if not payload["name"]:
            raise ValueError("vlan_name is required for vlan_create")
        if desc is not None:
            payload["description"] = desc
        return payload

    if kind == "vlan_remove":
        vlan_raw = vals.get("vlans", "").strip()
        if not vlan_raw:
            raise ValueError("vlan_id is required for vlan_remove")
        payload["vlan_id"] = vlan_raw
        return payload

    if kind in ("trunk_vlan_add", "trunk_vlan_remove"):
        iface = vals.get("interface", "").strip()
        if not iface:
            raise ValueError(f"interface is required for {kind}")
        vlans_raw = vals.get("allowed_vlans", "").strip() or vals.get("vlans", "").strip()
        if not vlans_raw:
            raise ValueError(f"vlans is required for {kind}")
        payload["interface"] = iface
        payload["vlans"] = vlans_raw
        return payload

    if kind == "port_mode_set":
        iface = vals.get("interface", "").strip()
        if not iface:
            raise ValueError("interface is required for port_mode_set")
        mode_raw = vals.get("mode", "").strip().lower()
        if not mode_raw:
            # Explicit phrases "access port" / "trunk port" can supply mode if action said so.
            action_norm = _norm_action(vals.get("action", ""))
            if action_norm == "access port":
                mode_raw = "access"
            elif action_norm == "trunk port":
                mode_raw = "trunk"
        if mode_raw not in ("access", "trunk"):
            raise ValueError("mode must be 'access' or 'trunk' for port_mode_set")
        payload["interface"] = iface
        payload["mode"] = mode_raw
        if mode_raw == "access":
            access_vlan = vals.get("vlans", "").strip()
            if not access_vlan:
                raise ValueError("access_vlan is required when mode='access'")
            payload["access_vlan"] = access_vlan
            voice_vlan = vals.get("voice_vlan", "").strip()
            if voice_vlan:
                payload["voice_vlan"] = voice_vlan
        else:
            native_vlan = vals.get("native_vlan", "").strip()
            if native_vlan:
                payload["native_vlan"] = native_vlan
            allowed = vals.get("allowed_vlans", "").strip() or vals.get("vlans", "").strip()
            if allowed:
                payload["allowed_vlans"] = allowed
        if desc is not None:
            payload["description"] = desc
        if vals.get("no_shutdown", "").strip():
            payload["no_shutdown"] = _parse_optional_bool(vals["no_shutdown"], "no_shutdown")
        if vals.get("edge_protection", "").strip():
            payload["edge_protection"] = _parse_optional_bool(
                vals["edge_protection"], "edge_protection"
            )
        return payload

    if kind == "static_route_add":
        prefix = vals.get("prefix", "").strip()
        next_hop = vals.get("next_hop", "").strip()
        if not prefix:
            raise ValueError("prefix is required for static_route_add")
        if not next_hop:
            raise ValueError("next_hop is required for static_route_add")
        payload["prefix"] = prefix
        payload["next_hop"] = next_hop
        if vals.get("vrf", "").strip():
            payload["vrf"] = vals["vrf"].strip()
        dist = _parse_optional_int(vals.get("distance", ""), "distance")
        if dist is not None:
            payload["distance"] = dist
        tag = _parse_optional_int(vals.get("route_tag", ""), "tag")
        if tag is not None:
            payload["tag"] = tag
        if desc is not None:
            payload["description"] = desc
        return payload

    # static_route_remove
    prefix = vals.get("prefix", "").strip()
    if not prefix:
        raise ValueError("prefix is required for static_route_remove")
    payload["prefix"] = prefix
    if vals.get("next_hop", "").strip():
        payload["next_hop"] = vals["next_hop"].strip()
    if vals.get("vrf", "").strip():
        payload["vrf"] = vals["vrf"].strip()
    return payload


def _parse_table_rows(
    *,
    raw_rows: list[list[str]],
    source: Literal["word_table", "excel_table"],
    file_sha256: str,
    location_key: str,
    location_val: str | int,
    start_row_no: int,
    cached_formula_coords: set[tuple[int, int]] | None = None,
    hidden_rows: set[int] | None = None,
    hidden_cols: set[int] | None = None,
    sheet_state: str = "visible",
) -> tuple[list[ChangeTableRow], list[str]]:
    detected = _detect_header_row(raw_rows)
    if detected is None:
        return [], []
    header_idx, col_map, headers = detected
    role_to_header = {role: headers[c_idx] for c_idx, role in col_map.items()}
    metric_cols = [c_idx for c_idx, hdr in enumerate(headers) if _norm_header(hdr) == "metric"]

    parsed: list[ChangeTableRow] = []
    warnings: list[str] = []
    seen_hidden_row_or_col = False
    seen_metric_warn = False
    row_counter = start_row_no

    if sheet_state in ("hidden", "veryHidden"):
        warnings.append(
            f"Sheet '{location_val}' is {sheet_state} in Excel; rows from hidden sheets require review."
        )

    for rel_r_idx, row in enumerate(raw_rows[header_idx + 1 :], start=header_idx + 1):
        if len(row) > MAX_XLSX_COLS:
            raise UploadValidationError(f"Table row exceeds {MAX_XLSX_COLS} columns.")
        if not any(cell.strip() for cell in row):
            continue

        raw_cells: dict[str, str] = {}
        role_vals: dict[str, str] = {}
        for c_idx, cell_text in enumerate(row):
            if c_idx < len(headers):
                key = headers[c_idx]
            else:
                key = f"col_{c_idx + 1}"
            if cell_text:
                raw_cells[key] = cell_text
            role = col_map.get(c_idx)
            if role:
                role_vals[role] = cell_text

        excel_row_no = rel_r_idx + 1
        has_cached_formula = bool(
            cached_formula_coords
            and any((excel_row_no, c_idx + 1) in cached_formula_coords for c_idx in range(len(row)))
        )
        is_hidden_row = bool(hidden_rows and excel_row_no in hidden_rows)
        is_hidden_col = bool(
            hidden_cols and any(cell.strip() and (c_idx + 1) in hidden_cols for c_idx, cell in enumerate(row))
        )

        src_ref: dict[str, Any] = {
            "file_sha256": file_sha256,
            location_key: location_val,
            "row": excel_row_no,
        }
        for meta_key in ("device_ip", "current_config", "note"):
            if role_vals.get(meta_key, "").strip():
                src_ref[meta_key] = role_vals[meta_key].strip()
        if has_cached_formula:
            src_ref["formula_cached"] = True
        if sheet_state in ("hidden", "veryHidden"):
            src_ref["hidden"] = True
            src_ref["sheet_state"] = sheet_state
        if is_hidden_row or is_hidden_col:
            src_ref["hidden"] = True
            seen_hidden_row_or_col = True

        if metric_cols and any(
            c_idx < len(row) and row[c_idx].strip() for c_idx in metric_cols
        ):
            src_ref["unmapped_metric"] = True
            if not seen_metric_warn:
                warnings.append(
                    f"Column 'Metric' in {location_val!r} is not mapped to administrative distance; "
                    "use 'Distance' or 'AD' if administrative distance is intended."
                )
                seen_metric_warn = True

        if sheet_state == "veryHidden":
            parsed.append(
                ChangeTableRow(
                    row_no=row_counter,
                    status="not_understood",
                    kind=None,
                    item=None,
                    params={},
                    source=source,
                    source_ref=src_ref,
                    raw_cells=raw_cells,
                    error=f"Row is on veryHidden sheet '{location_val}'; review raw cells.",
                )
            )
            row_counter += 1
            continue

        # Formula-injection text or cached Excel formulas stay raw and never become typed.
        formula_like_cols = [k for k, v in raw_cells.items() if is_formula_like_cell(v)]
        if has_cached_formula or formula_like_cols:
            reason = (
                "Row contains an Excel formula (only cached value retained); verify and enter plain values."
                if has_cached_formula
                else f"Row contains formula-like cell value in {formula_like_cols!r}; kept as raw text."
            )
            parsed.append(
                ChangeTableRow(
                    row_no=row_counter,
                    status="not_understood",
                    kind=None,
                    item=None,
                    params={},
                    source=source,
                    source_ref=src_ref,
                    raw_cells=raw_cells,
                    error=reason,
                )
            )
            row_counter += 1
            continue

        raw_action = role_vals.get("action", "")
        kind = _map_action(raw_action)
        if kind is None:
            parsed.append(
                ChangeTableRow(
                    row_no=row_counter,
                    status="not_understood",
                    kind=None,
                    item=None,
                    params={},
                    source=source,
                    source_ref=src_ref,
                    raw_cells=raw_cells,
                    error=f"Unrecognised action {raw_action!r}; review raw cells.",
                )
            )
            row_counter += 1
            continue

        consumed = _consumed_roles_for_row(kind, role_vals)
        if consumed is not None:
            unused_cols = [
                role_to_header[r]
                for r, val in role_vals.items()
                if val.strip() and r not in consumed and r not in _META_ROLES
            ]
            if unused_cols:
                parsed.append(
                    ChangeTableRow(
                        row_no=row_counter,
                        status="not_understood",
                        kind=None,
                        item=None,
                        params={},
                        source=source,
                        source_ref=src_ref,
                        raw_cells=raw_cells,
                        error=(
                            f"Column(s) {unused_cols!r} are not applicable to {kind}; "
                            "review raw cells so values are not silently dropped."
                        ),
                    )
                )
                row_counter += 1
                continue

        try:
            payload = _build_item_payload(kind, role_vals)
            item = parse_change_item(payload)
        except (ValueError, ValidationError) as exc:
            parsed.append(
                ChangeTableRow(
                    row_no=row_counter,
                    status="error",
                    kind=kind,
                    item=None,
                    params={},
                    source=source,
                    source_ref=src_ref,
                    raw_cells=raw_cells,
                    error=str(exc),
                )
            )
            row_counter += 1
            continue

        params_dict = item.model_dump(mode="json", exclude={"kind"})
        parsed.append(
            ChangeTableRow(
                row_no=row_counter,
                status="unconfirmed",
                kind=kind,
                item=item,
                params=params_dict,
                source=source,
                source_ref=src_ref,
                raw_cells=raw_cells,
                error=None,
            )
        )
        row_counter += 1

    if seen_hidden_row_or_col:
        warnings.append(
            f"Sheet '{location_val}' contains hidden rows or hidden columns that were imported; "
            "verify hidden cells."
        )
    return parsed, warnings


def _resolve_xl_target(target: str, *, base_dir: str = "xl") -> str:
    cleaned = target.replace("\\", "/").strip()
    if cleaned.startswith("/"):
        return posixpath.normpath(cleaned.lstrip("/"))
    return posixpath.normpath(posixpath.join(base_dir, cleaned))


def _is_xml_truthy(val: str | None) -> bool:
    return (val or "").strip().lower() in ("1", "true", "yes")


def _parse_xml_float(raw: str, *, field_name: str, filename: str) -> float:
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise TableImportError(f"Excel .xlsx '{filename}' has an invalid {field_name} ({raw!r}).") from exc
    if not math.isfinite(val):
        raise TableImportError(f"Excel .xlsx '{filename}' has a non-finite {field_name} ({raw!r}).")
    return val


def _parse_xlsx_xml_part(raw_xml: bytes, filename: str) -> Any:
    try:
        return DefusedET.fromstring(raw_xml, forbid_dtd=True)
    except DefusedXmlException as exc:
        raise UploadValidationError(
            f"Excel .xlsx '{filename}' contains forbidden XML entity declarations."
        ) from exc


def _inspect_xlsx_xml(
    data: bytes,
    filename: str,
) -> dict[str, tuple[list[tuple[int, int, int, int]], set[tuple[int, int]], set[int], set[int]]]:
    """Inspect workbook/worksheet XML via defusedxml for merges, formulas, and hidden rows/cols."""
    out: dict[str, tuple[list[tuple[int, int, int, int]], set[tuple[int, int]], set[int], set[int]]] = {}
    wb_part, rels_path = resolve_xlsx_workbook_part(data, filename)
    wb_dir = posixpath.dirname(wb_part)
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        names_exact = set(zf.namelist())
        names_lower = {n.lower(): n for n in names_exact}
        actual_wb = wb_part if wb_part in names_exact else names_lower.get(wb_part.lower(), wb_part)
        wb_xml = zf.read(actual_wb)
        wb_root = _parse_xlsx_xml_part(wb_xml, filename)
        actual_rels = rels_path if rels_path in names_exact else names_lower.get(rels_path.lower(), "")
        rid_to_target: dict[str, str] = {}
        if actual_rels:
            rels_root = _parse_xlsx_xml_part(zf.read(actual_rels), filename)
            for elem in rels_root.iter():
                if elem.tag.rsplit("}", 1)[-1] == "Relationship":
                    rid = elem.attrib.get("Id")
                    target = elem.attrib.get("Target")
                    if rid and target:
                        rid_to_target[rid] = _resolve_xl_target(target, base_dir=wb_dir)

        sheet_targets: list[tuple[str, str]] = []
        for elem in wb_root.iter():
            if elem.tag.rsplit("}", 1)[-1] == "sheet":
                name = elem.attrib.get("name") or ""
                rid = next(
                    (v for k, v in elem.attrib.items() if k.endswith("}id") or k == "r:id"),
                    "",
                )
                target = rid_to_target.get(rid, "")
                if name and target:
                    actual_target = target if target in names_exact else names_lower.get(target.lower(), "")
                    if actual_target:
                        sheet_targets.append((name, actual_target))

        for sheet_name, target in sheet_targets:
            ws_root = _parse_xlsx_xml_part(zf.read(target), filename)
            merges: list[tuple[int, int, int, int]] = []
            formula_coords: set[tuple[int, int]] = set()
            hidden_rows: set[int] = set()
            hidden_cols: set[int] = set()
            current_row = 0

            sheet_zero_height = any(
                _is_xml_truthy(el.attrib.get("zeroHeight"))
                for el in ws_root.iter()
                if el.tag.rsplit("}", 1)[-1] == "sheetFormatPr"
            )

            for elem in ws_root.iter():
                tag = elem.tag.rsplit("}", 1)[-1]
                if tag == "col":
                    col_hidden = _is_xml_truthy(elem.attrib.get("hidden"))
                    if not col_hidden and "width" in elem.attrib:
                        col_width = _parse_xml_float(
                            elem.attrib["width"], field_name="column width", filename=filename
                        )
                        if col_width <= 0:
                            col_hidden = True
                    if col_hidden:
                        try:
                            c_min = int(elem.attrib.get("min", "0"))
                            c_max = int(elem.attrib.get("max", str(c_min)))
                        except ValueError as exc:
                            raise TableImportError(
                                f"Excel .xlsx '{filename}' has an invalid column range."
                            ) from exc
                        if c_min >= 1 and c_max >= c_min:
                            for c_idx in range(c_min, min(c_max, MAX_XLSX_COLS) + 1):
                                hidden_cols.add(c_idx)
                elif tag == "mergeCell":
                    ref = elem.attrib.get("ref")
                    if ref:
                        try:
                            min_col, min_row, max_col, max_row = range_boundaries(ref)
                        except (ValueError, TypeError) as exc:
                            raise TableImportError(
                                f"Excel .xlsx '{filename}' contains an invalid mergeCell ref ({ref})."
                            ) from exc
                        if min_row is None or min_col is None or max_row is None or max_col is None:
                            raise TableImportError(
                                f"Excel .xlsx '{filename}' contains an incomplete mergeCell ref ({ref})."
                            )
                        merges.append((min_row, min_col, max_row, max_col))
                elif tag == "row":
                    r_attr = elem.attrib.get("r")
                    if r_attr is not None:
                        try:
                            current_row = int(r_attr)
                        except ValueError:
                            current_row += 1
                    else:
                        current_row += 1
                    row_hidden = _is_xml_truthy(elem.attrib.get("hidden"))
                    ht_attr = elem.attrib.get("ht")
                    if ht_attr is not None:
                        ht_val = _parse_xml_float(ht_attr, field_name="row height", filename=filename)
                        if ht_val <= 0:
                            row_hidden = True
                    elif sheet_zero_height:
                        row_hidden = True
                    if row_hidden:
                        hidden_rows.add(current_row)

                    current_col = 0
                    for child in elem:
                        if child.tag.rsplit("}", 1)[-1] != "c":
                            continue
                        c_ref = child.attrib.get("r") or ""
                        if c_ref:
                            try:
                                c1, r1, _, _ = range_boundaries(c_ref)
                            except (ValueError, TypeError) as exc:
                                raise TableImportError(
                                    f"Excel .xlsx '{filename}' contains an invalid cell ref ({c_ref})."
                                ) from exc
                            if r1 is None or c1 is None:
                                raise TableImportError(
                                    f"Excel .xlsx '{filename}' contains an invalid cell ref ({c_ref})."
                                )
                            current_col = c1
                        else:
                            current_col += 1
                            r1 = current_row
                            c1 = current_col
                        for sub in child:
                            if sub.tag.rsplit("}", 1)[-1] == "f":
                                formula_coords.add((r1, c1))
                                f_ref = sub.attrib.get("ref")
                                if f_ref:
                                    try:
                                        fc1, fr1, fc2, fr2 = range_boundaries(f_ref)
                                    except (ValueError, TypeError):
                                        fc1 = fr1 = fc2 = fr2 = None
                                    if (
                                        fc1 is not None
                                        and fr1 is not None
                                        and fc2 is not None
                                        and fr2 is not None
                                    ):
                                        for rr in range(fr1, min(fr2, fr1 + MAX_XLSX_DATA_ROWS) + 1):
                                            for cc in range(fc1, min(fc2, MAX_XLSX_COLS) + 1):
                                                formula_coords.add((rr, cc))
            out[sheet_name] = (merges, formula_coords, hidden_rows, hidden_cols)
    return out


def _apply_xlsx_merges(
    grid: list[list[str]],
    merges: list[tuple[int, int, int, int]],
) -> None:
    """Propagate top-left value of each merge range across non-empty cells in the grid."""
    num_rows = len(grid)
    for min_row, min_col, max_row, max_col in merges:
        if min_row < 1 or min_col < 1 or min_row > num_rows:
            continue
        top_row = grid[min_row - 1]
        if min_col > len(top_row):
            continue
        val = top_row[min_col - 1]
        if not val:
            continue
        for r in range(min_row, min(max_row, num_rows) + 1):
            row_cells = grid[r - 1]
            while len(row_cells) < min(max_col, MAX_XLSX_COLS):
                row_cells.append("")
            for c in range(min_col, min(max_col, MAX_XLSX_COLS) + 1):
                if not row_cells[c - 1]:
                    row_cells[c - 1] = val


def _read_xlsx_change_tables(data: bytes, filename: str, sha256: str) -> ParsedChangeTable:
    validate_xlsx_bytes(data, filename)
    xml_meta = _inspect_xlsx_xml(data, filename)
    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    try:
        if len(wb.sheetnames) > MAX_XLSX_SHEETS:
            raise UploadValidationError(
                f"Excel .xlsx '{filename}' has {len(wb.sheetnames)} sheets (maximum {MAX_XLSX_SHEETS})."
            )
        all_rows: list[ChangeTableRow] = []
        all_warnings: list[str] = []
        total_data_rows = 0
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            ws.reset_dimensions()
            grid: list[list[str]] = []
            sheet_non_empty = 0
            for raw_row in ws.iter_rows(values_only=True):
                if len(grid) > 50000:
                    raise UploadValidationError(
                        f"Excel .xlsx '{filename}' exceeds maximum row scan limit."
                    )
                if len(raw_row) > MAX_XLSX_COLS:
                    non_empty_past_limit = any(
                        c is not None and str(c).strip() for c in raw_row[MAX_XLSX_COLS:]
                    )
                    if non_empty_past_limit:
                        raise UploadValidationError(
                            f"Excel .xlsx '{filename}' exceeds {MAX_XLSX_COLS} columns."
                        )
                    raw_row = raw_row[:MAX_XLSX_COLS]
                str_row = [_cell_to_str(c) for c in raw_row]
                if any(str_row):
                    sheet_non_empty += 1
                grid.append(str_row)

            merges, formula_coords, hidden_rows, hidden_cols = xml_meta.get(
                sheet_name, ([], set(), set(), set())
            )
            if merges:
                _apply_xlsx_merges(grid, merges)

            sheet_rows, sheet_warnings = _parse_table_rows(
                raw_rows=grid,
                source="excel_table",
                file_sha256=sha256,
                location_key="sheet",
                location_val=sheet_name,
                start_row_no=len(all_rows) + 1,
                cached_formula_coords=formula_coords,
                hidden_rows=hidden_rows,
                hidden_cols=hidden_cols,
                sheet_state=str(getattr(ws, "sheet_state", "visible") or "visible"),
            )
            if not sheet_rows and sheet_non_empty > MAX_XLSX_DATA_ROWS:
                raise UploadValidationError(
                    f"Excel .xlsx '{filename}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
                )
            total_data_rows += len(sheet_rows)
            if total_data_rows > MAX_XLSX_DATA_ROWS:
                raise UploadValidationError(
                    f"Excel .xlsx '{filename}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
                )
            all_rows.extend(sheet_rows)
            all_warnings.extend(sheet_warnings)
    finally:
        wb.close()

    if not all_rows:
        raise TableImportError(f"No change table rows found in '{filename}'.")
    return ParsedChangeTable(
        source="excel_table",
        file_name=Path(filename).name,
        file_sha256=sha256,
        rows=all_rows,
        warnings=all_warnings,
    )


def _iter_docx_tables(doc: Any) -> Iterator[tuple[Table, bool]]:
    """Yield every top-level and nested ``Table`` in document order iteratively."""
    seen: set[int] = set()
    stack: list[tuple[Table, bool]] = [(tbl, False) for tbl in reversed(doc.tables)]
    while stack:
        tbl, nested = stack.pop()
        tbl_id = id(tbl._tbl)
        if tbl_id in seen:
            continue
        seen.add(tbl_id)
        yield tbl, nested
        children: list[Table] = []
        for row in tbl.rows:
            for cell in row.cells:
                children.extend(cell.tables)
        for child_tbl in reversed(children):
            stack.append((child_tbl, True))


def _read_docx_table_grid(table: Table) -> list[list[str]]:
    grid: list[list[str]] = []
    if len(table.rows) > MAX_XLSX_DATA_ROWS + 30:
        raise UploadValidationError(f"Word .docx table exceeds {MAX_XLSX_DATA_ROWS} data rows.")
    for r in table.rows:
        if len(r.cells) > MAX_XLSX_COLS:
            raise UploadValidationError(f"Word .docx table exceeds {MAX_XLSX_COLS} columns.")
        row_cells = [_cell_to_str(" ".join(c.text.split())) for c in r.cells]
        grid.append(row_cells)
    return grid


def _read_docx_change_tables(data: bytes, filename: str, sha256: str) -> ParsedChangeTable:
    validate_docx_bytes(data, filename, change_table_limits=True)
    doc = Document(io.BytesIO(data))
    all_rows: list[ChangeTableRow] = []
    all_warnings: list[str] = []
    total_data_rows = 0
    saw_nested = False

    for idx, (tbl, is_nested) in enumerate(_iter_docx_tables(doc), start=1):
        grid = _read_docx_table_grid(tbl)
        non_empty_count = sum(1 for r in grid if any(c.strip() for c in r))
        tbl_rows, tbl_warnings = _parse_table_rows(
            raw_rows=grid,
            source="word_table",
            file_sha256=sha256,
            location_key="table_index",
            location_val=idx,
            start_row_no=len(all_rows) + 1,
        )
        if not tbl_rows and non_empty_count > MAX_XLSX_DATA_ROWS:
            raise UploadValidationError(
                f"Word .docx '{filename}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
            )
        total_data_rows += len(tbl_rows)
        if total_data_rows > MAX_XLSX_DATA_ROWS:
            raise UploadValidationError(
                f"Word .docx '{filename}' exceeds {MAX_XLSX_DATA_ROWS} data rows."
            )
        if is_nested and tbl_rows:
            saw_nested = True
        all_rows.extend(tbl_rows)
        all_warnings.extend(tbl_warnings)

    if saw_nested:
        all_warnings.append(
            f"Word .docx '{Path(filename).name}' contains nested change table(s); verify all imported rows."
        )

    if not all_rows:
        raise TableImportError(f"No change table rows found in '{filename}'.")
    return ParsedChangeTable(
        source="word_table",
        file_name=Path(filename).name,
        file_sha256=sha256,
        rows=all_rows,
        warnings=all_warnings,
    )


def read_change_table_bytes(data: bytes, filename: str) -> ParsedChangeTable:
    """Validate and deterministically parse change tables from ``.xlsx`` or ``.docx`` bytes."""
    clean_name = Path(filename).name or "upload"
    suffix = Path(clean_name).suffix.lower()
    sha256 = hashlib.sha256(data).hexdigest()

    try:
        if suffix == ".xlsx":
            return _read_xlsx_change_tables(data, clean_name, sha256)
        if suffix == ".docx":
            return _read_docx_change_tables(data, clean_name, sha256)
    except (UploadValidationError, TableImportError):
        raise
    except Exception as exc:
        raise TableImportError(
            f"File '{clean_name}' could not be read as a change table ({type(exc).__name__})."
        ) from exc

    if suffix in (".xlsm", ".xls", ".xlsb"):
        raise UploadValidationError(f"File '{clean_name}' must be an Excel .xlsx file.")
    if suffix == ".doc":
        raise UploadValidationError(f"File '{clean_name}' must be a Word .docx file.")
    raise UploadValidationError(
        f"Unsupported file type '{clean_name}': upload an Excel .xlsx or Word .docx file."
    )


def read_change_table_file(path: str | Path) -> ParsedChangeTable:
    """Read and parse change tables from a local ``.xlsx`` or ``.docx`` path."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Change table file not found: {file_path}")
    return read_change_table_bytes(file_path.read_bytes(), file_path.name)


def insert_change_items_via_api(
    conn: psycopg.Connection[Any],
    fcr_id: int,
    parsed: ParsedChangeTable,
    *,
    actor: str,
) -> list[tuple[int, int, int]]:
    """Persist imported change-table rows strictly via ``gai.api_add_change_items``."""
    api_items = parsed.to_api_items()
    if not api_items:
        return []
    rows = conn.execute(
        "SELECT id, item_no, row_version FROM gai.api_add_change_items(%s, %s::jsonb, %s)",
        (fcr_id, json.dumps(api_items), actor),
    ).fetchall()
    return [(int(r[0]), int(r[1]), int(r[2])) for r in rows]


def insert_change_items_as_worker(
    conn: psycopg.Connection[Any],
    fcr_id: int,
    parsed: ParsedChangeTable,
) -> list[tuple[int, int, int]]:
    """Persist imported change-table rows idempotently as ``gai_worker``."""
    api_items = parsed.to_api_items()
    if not api_items:
        return []
    rows = conn.execute(
        "SELECT id, item_no, row_version FROM gai.worker_import_change_items(%s, %s::jsonb, %s)",
        (fcr_id, json.dumps(api_items), parsed.file_sha256),
    ).fetchall()
    return [(int(r[0]), int(r[1]), int(r[2])) for r in rows]


def load_custom_rows_input(path: str | Path) -> list[dict[str, Any]]:
    """Load custom JSON/YAML rows for template export or batch import descriptors."""
    import yaml

    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Input file not found: {file_path}")
    raw_text = file_path.read_text(encoding="utf-8")
    if file_path.suffix.lower() in (".yml", ".yaml"):
        try:
            loaded = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML input '{file_path.name}': {exc}") from exc
    else:
        loaded = json.loads(raw_text)
    if isinstance(loaded, dict) and isinstance(loaded.get("rows"), Sequence):
        return [dict(r) for r in loaded["rows"]]
    if isinstance(loaded, list):
        return [dict(r) for r in loaded]
    raise ValueError("Input JSON/YAML must be a list of row objects or {'rows': [...]}")
