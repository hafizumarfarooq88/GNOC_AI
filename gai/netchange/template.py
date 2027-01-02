"""Excel change-table template generator and CSV/Excel formula-injection guard (WP-22 T5)."""
from __future__ import annotations

import csv
import io
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import openpyxl
from openpyxl.styles import Font, PatternFill
from openpyxl.worksheet.datavalidation import DataValidation

from gai.netchange.items import (
    CHANGE_ITEM_KINDS,
    ChangeItem,
    DeviceRef,
    PortModeSet,
    StaticRouteAdd,
    StaticRouteRemove,
    TrunkVlanAdd,
    TrunkVlanRemove,
    VlanCreate,
    VlanRemove,
    list_kind_specs,
)

TEMPLATE_ASSET_PATH = Path(__file__).resolve().parent / "assets" / "change-table-template.xlsx"

TEMPLATE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("device", "Switch / Device"),
    ("action", "Action"),
    ("interface", "Port / Interface"),
    ("vlans", "VLAN / VLANs"),
    ("vlan_name", "VLAN Name"),
    ("mode", "Mode"),
    ("native_vlan", "Native VLAN"),
    ("voice_vlan", "Voice VLAN"),
    ("prefix", "Destination / Subnet"),
    ("next_hop", "Next Hop / Gateway"),
    ("vrf", "VRF"),
    ("distance", "Distance"),
    ("tag", "Route Tag"),
    ("description", "Description"),
    ("current_config", "Current Config"),
    ("note", "Note"),
)

TEMPLATE_HEADERS: tuple[str, ...] = tuple(label for _, label in TEMPLATE_COLUMNS)

_FORMULA_START_CHARS = ("=", "+", "-", "@")


def sanitize_spreadsheet_cell(value: Any) -> Any:
    """Prefix ``'`` on any string that could be interpreted as a spreadsheet formula.

    Checks for leading ``=``, ``+``, ``-``, ``@``, tab, or carriage return, including when
    preceded by spaces, tabs, or line breaks.
    """
    if not isinstance(value, str) or not value:
        return value
    if value.startswith(("\t", "\r")):
        return f"'{value}"
    if value.lstrip(" \n").startswith(("\t", "\r")):
        return f"'{value}"
    if value.lstrip(" \t\r\n").startswith(_FORMULA_START_CHARS):
        return f"'{value}"
    return value


def build_template_example_items() -> list[ChangeItem]:
    """Build RFC 5737 example items covering every registered ``ChangeItemKind``."""
    sw_acc = DeviceRef(hostname="sw-acc-01")
    sw_core = DeviceRef(hostname="sw-core-01")
    rtr_edge = DeviceRef(hostname="rtr-edge-01")
    return [
        VlanCreate(
            device=sw_acc,
            vlan_id=120,
            name="APP_VLAN_120",
            description="Application tier VLAN",
        ),
        TrunkVlanAdd(
            device=sw_acc,
            interface="GigabitEthernet1/0/48",
            vlans="120",  # type: ignore[arg-type]
        ),
        PortModeSet(
            device=sw_acc,
            interface="GigabitEthernet1/0/10",
            mode="access",
            access_vlan=120,
            description="App server NIC 1",
        ),
        PortModeSet(
            device=sw_core,
            interface="Port-channel10",
            mode="trunk",
            native_vlan=99,
            allowed_vlans="10,20,120",  # type: ignore[arg-type]
            description="Core trunk uplink",
        ),
        StaticRouteAdd(
            device=rtr_edge,
            prefix="198.51.100.0/24",
            next_hop="192.0.2.1",
            vrf="CORP",
            distance=10,
            tag=65001,
            description="Partner segment via edge router",
        ),
        TrunkVlanRemove(
            device=sw_acc,
            interface="GigabitEthernet1/0/47",
            vlans="119",  # type: ignore[arg-type]
        ),
        VlanRemove(
            device=sw_acc,
            vlan_id=119,
        ),
        StaticRouteRemove(
            device=rtr_edge,
            prefix="203.0.113.0/24",
            next_hop="192.0.2.1",
            vrf="CORP",
        ),
    ]


def _item_to_template_dict(item: ChangeItem) -> dict[str, Any]:
    row: dict[str, Any] = {
        "device": item.device.hostname,
        "action": item.kind,
    }
    if isinstance(item, VlanCreate):
        row["vlans"] = str(item.vlan_id)
        row["vlan_name"] = item.name
        row["description"] = item.description or ""
    elif isinstance(item, VlanRemove):
        row["vlans"] = str(item.vlan_id)
    elif isinstance(item, (TrunkVlanAdd, TrunkVlanRemove)):
        row["interface"] = item.interface
        row["vlans"] = item.vlans.compress()
    elif isinstance(item, PortModeSet):
        row["interface"] = item.interface
        row["mode"] = item.mode
        if item.mode == "access":
            row["vlans"] = str(item.access_vlan or "")
            row["voice_vlan"] = str(item.voice_vlan or "")
        else:
            row["native_vlan"] = str(item.native_vlan or "")
            row["vlans"] = item.allowed_vlans.compress() if item.allowed_vlans else ""
        row["description"] = item.description or ""
    elif isinstance(item, StaticRouteAdd):
        row["prefix"] = item.prefix
        row["next_hop"] = item.next_hop
        row["vrf"] = item.vrf or ""
        row["distance"] = str(item.distance or "")
        row["tag"] = str(item.tag or "")
        row["description"] = item.description or ""
    elif isinstance(item, StaticRouteRemove):
        row["prefix"] = item.prefix
        row["next_hop"] = item.next_hop or ""
        row["vrf"] = item.vrf or ""
    return row


def _row_dict_to_cells(row: Mapping[str, Any]) -> list[Any]:
    return [sanitize_spreadsheet_cell(row.get(key, "")) for key, _ in TEMPLATE_COLUMNS]


def generate_change_table_template(
    output_path: str | Path | None = None,
    *,
    extra_rows: Sequence[Mapping[str, Any]] | None = None,
) -> bytes:
    """Generate the canonical Excel change-table template workbook and return its bytes."""
    wb = openpyxl.Workbook()
    ws = wb.active
    if ws is None:
        raise RuntimeError("Workbook has no active worksheet")
    ws.title = "Change Items"

    header_fill = PatternFill(start_color="1D4ED8", end_color="1D4ED8", fill_type="solid")
    header_font = Font(bold=True, color="FFFFFF")

    ws.append([sanitize_spreadsheet_cell(label) for label in TEMPLATE_HEADERS])
    for col_idx in range(1, len(TEMPLATE_HEADERS) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = header_fill
        cell.font = header_font

    if extra_rows is not None:
        row_dicts = [dict(r) for r in extra_rows]
    else:
        row_dicts = [_item_to_template_dict(it) for it in build_template_example_items()]

    for row_dict in row_dicts:
        ws.append(_row_dict_to_cells(row_dict))

    # Data validation lists generated from CHANGE_ITEM_KINDS and PortModeSet modes.
    action_list = ",".join(CHANGE_ITEM_KINDS)
    dv_action = DataValidation(type="list", formula1=f'"{action_list}"', allow_blank=True)
    dv_action.promptTitle = "Action"
    dv_action.prompt = "Select one of the supported GAI change item kinds."
    ws.add_data_validation(dv_action)
    dv_action.add("B2:B2000")

    dv_mode = DataValidation(type="list", formula1='"access,trunk"', allow_blank=True)
    dv_mode.promptTitle = "Port Mode"
    dv_mode.prompt = "Select access or trunk for port_mode_set."
    ws.add_data_validation(dv_mode)
    dv_mode.add("F2:F2000")

    ws.freeze_panes = "A2"

    # Reference sheet (has no change-table header row, so the importer ignores it).
    ref_ws = wb.create_sheet(title="Reference")
    ref_ws.append(["Kind", "Label", "Category", "Destructive", "Standard Change Candidate"])
    for spec in list_kind_specs():
        ref_ws.append(
            [
                sanitize_spreadsheet_cell(spec.kind),
                sanitize_spreadsheet_cell(spec.label),
                sanitize_spreadsheet_cell(spec.category),
                "yes" if spec.destructive else "no",
                "yes" if spec.standard_change_candidate else "no",
            ]
        )

    buf = io.BytesIO()
    wb.save(buf)
    payload = buf.getvalue()
    if output_path is not None:
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
    return payload


def read_template_summary(data: bytes) -> dict[str, Any]:
    """Read template headers, data-validation lists, and rows for content comparison."""
    wb = openpyxl.load_workbook(io.BytesIO(data), data_only=True)
    try:
        ws = wb["Change Items"]
        rows = [
            [("" if c is None else str(c)) for c in row]
            for row in ws.iter_rows(values_only=True)
        ]
        headers = rows[0] if rows else []
        data_rows = [r for r in rows[1:] if any(cell for cell in r)]
        validations = sorted(
            f"{dv.sqref}:{dv.formula1}"
            for dv in ws.data_validations.dataValidation
        )
        return {
            "headers": headers,
            "validations": validations,
            "rows": data_rows,
        }
    finally:
        wb.close()


def export_change_items_csv(
    rows: Sequence[Mapping[str, Any]],
    output_path: str | Path | None = None,
) -> str:
    """Export change-table rows as CSV with formula-injection protection on every cell."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([sanitize_spreadsheet_cell(label) for label in TEMPLATE_HEADERS])
    for row in rows:
        writer.writerow(_row_dict_to_cells(row))
    csv_text = buf.getvalue()
    if output_path is not None:
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(csv_text, encoding="utf-8")
    return csv_text
