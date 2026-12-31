#!/usr/bin/env python3
"""Idempotently ensure GAI's five device custom fields exist in NetBox.

Adds ``gai_cred_ref``, ``gai_enable_ref``, ``gai_backup``, ``gai_port``, and
``gai_mgmt_host`` on ``dcim.device`` when missing, leaving existing fields untouched.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from pydantic import BaseModel, Field  # noqa: E402

from gai.ipam_sync.netbox import NetBox, NetBoxError, connect  # noqa: E402
from gai.secrets import SecretError  # noqa: E402

CUSTOM_FIELDS: tuple[dict[str, Any], ...] = (
    {
        "name": "gai_cred_ref",
        "label": "GAI credential ref",
        "type": "text",
        "object_types": ["dcim.device"],
        "group_name": "GAI",
        "required": False,
        "validation_regex": r"^[a-z0-9][a-z0-9_-]{0,63}$",
        "description": "OpenBao / GAI credential reference name (never store a password or token here).",
    },
    {
        "name": "gai_enable_ref",
        "label": "GAI enable ref",
        "type": "text",
        "object_types": ["dcim.device"],
        "group_name": "GAI",
        "required": False,
        "validation_regex": r"^[a-z0-9][a-z0-9_-]{0,63}$",
        "description": "Optional OpenBao / GAI enable credential reference name.",
    },
    {
        "name": "gai_backup",
        "label": "GAI backup enabled",
        "type": "boolean",
        "object_types": ["dcim.device"],
        "group_name": "GAI",
        "required": False,
        "default": True,
        "description": "Whether GAI backs up this device (defaults to true).",
    },
    {
        "name": "gai_port",
        "label": "GAI management port",
        "type": "integer",
        "object_types": ["dcim.device"],
        "group_name": "GAI",
        "required": False,
        "validation_minimum": 1,
        "validation_maximum": 65535,
        "description": "Optional SSH/API TCP port override (defaults to 22 for devices, 443 for FMC).",
    },
    {
        "name": "gai_transport",
        "label": "GAI transport",
        "type": "text",
        "object_types": ["dcim.device"],
        "group_name": "GAI",
        "required": False,
        "validation_regex": r"^(ssh|telnet)$",
        "description": "ssh (default) or telnet. telnet only for IOS/IOS-XE lab devices without SSH; "
        "needs GAI_ALLOW_TELNET=1.",
    },
    {
        "name": "gai_mgmt_host",
        "label": "GAI management host",
        "type": "text",
        "object_types": ["dcim.device"],
        "group_name": "GAI",
        "required": False,
        "description": "Optional management IP or hostname override when primary IPv4 is not used.",
    },
)


class CustomFieldsResult(BaseModel):
    """Summary of NetBox custom-field creation vs already-present fields."""

    created: list[str] = Field(default_factory=list)
    existing: list[str] = Field(default_factory=list)


def ensure_custom_fields(nb: NetBox) -> CustomFieldsResult:
    """Create missing GAI device custom fields in NetBox; leave existing ones untouched."""
    existing_by_name = {
        str(item["name"]): item
        for item in nb.list("extras/custom-fields/")
        if isinstance(item, dict) and item.get("name")
    }
    res = CustomFieldsResult()
    for field in CUSTOM_FIELDS:
        name = str(field["name"])
        if name in existing_by_name:
            res.existing.append(name)
            continue
        if not nb.dry_run:
            nb.create("extras/custom-fields/", dict(field))
        res.created.append(name)
    return res


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__ or "")
    parser.add_argument("--netbox-url", help="NetBox base URL (default NETBOX_URL)")
    parser.add_argument(
        "--token-ref",
        default=os.environ.get("NETBOX_TOKEN_REF", "netbox"),
        help="Credential reference holding the NetBox API token (default netbox)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Report missing fields without creating them")
    parser.add_argument("--json", action="store_true", help="Print JSON summary on stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = make_parser().parse_args(argv)
    try:
        nb = connect(args.netbox_url, args.token_ref, dry_run=args.dry_run)
        res = ensure_custom_fields(nb)
    except (NetBoxError, SecretError) as exc:
        if args.json:
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, indent=2) + "\n")
        else:
            sys.stderr.write(f"Failed to ensure NetBox custom fields: {exc}\n")
        return 1

    if args.json:
        sys.stdout.write(res.model_dump_json(indent=2) + "\n")
    else:
        sys.stdout.write(
            f"NetBox custom fields: created={len(res.created)} ({', '.join(res.created) or 'none'}), "
            f"existing={len(res.existing)} ({', '.join(res.existing) or 'none'})\n"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
