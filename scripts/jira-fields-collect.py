#!/usr/bin/env python3
"""Collect Jira Cloud fields, issue types, and workflow statuses for admin mapping pickers.

Reads Jira Cloud REST v3 metadata using saved integration settings (`--settings-version N`)
or a manual JSON config (`--input FILE`) and prints structured discovery JSON.

Changes firewalls: no (reads Jira metadata only)
Database locks: none

Before running:
- Configure Jira site URL, account email, project key, and API token.

Examples:
    scripts/jira-fields-collect.py --settings-version 1 --json
    scripts/jira-fields-collect.py --input /tmp/jira.json --dry-run --json
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from typing import Any

from gai.asa.cli import now, write_json
from gai.db import connect as db_connect
from gai.integrations.settings import load_ticketing_settings
from gai.results import DeviceResult, RunResult
from gai.script_common import build_parser, run
from gai.secrets import Credential, SecretError
from gai.secrets import get as get_secret
from gai.ticketing import ensure_builtin_providers_registered
from gai.ticketing.base import get_provider


def _allowed_hosts() -> tuple[str, ...]:
    raw = os.environ.get("GAI_JIRA_ALLOWED_HOSTS", "")
    return tuple(h.strip() for h in raw.split(",") if h.strip())


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    ensure_builtin_providers_registered()
    provider_impl = get_provider(args.provider)

    allowed_hosts = _allowed_hosts()
    ca_bundle = os.environ.get("GAI_JIRA_CA_BUNDLE") or None

    config: dict[str, Any]
    cred_ref = args.credential_ref

    if args.input:
        raw = json.loads(pathlib.Path(args.input).read_text(encoding="utf-8"))
        config = dict(raw) if isinstance(raw, dict) else {}
    else:
        with db_connect() as conn:
            setting_row = load_ticketing_settings(conn, args.provider, args.name)
        if setting_row is None:
            return RunResult(
                collector="jira-fields-collect",
                started_at=started,
                finished_at=now(),
                results=[
                    DeviceResult(
                        device=args.provider,
                        status="failed",
                        error="Integration settings not saved",
                    )
                ],
            )
        if args.settings_version is not None and setting_row.version != args.settings_version:
            return RunResult(
                collector="jira-fields-collect",
                started_at=started,
                finished_at=now(),
                results=[
                    DeviceResult(
                        device=args.provider,
                        status="failed",
                        error=(
                            f"Settings version mismatch: expected {args.settings_version}, "
                            f"got {setting_row.version}"
                        ),
                    )
                ],
            )
        config = dict(setting_row.config)
        cred_ref = setting_row.credential_ref

    if args.dry_run:
        # QA-C-18: a dry run checks the configuration exactly like the real run.
        try:
            config = provider_impl.validate_config(config, allowed_hosts=allowed_hosts)
        except ValueError as exc:
            return RunResult(
                collector="jira-fields-collect",
                started_at=started,
                finished_at=now(),
                results=[DeviceResult(device=args.provider, status="failed",
                                      error=f"invalid configuration: {exc}")],
            )
        return RunResult(
            collector="jira-fields-collect",
            started_at=started,
            finished_at=now(),
            results=[
                DeviceResult(
                    device=str(config.get("site_url") or args.provider),
                    status="ok",
                    changes=["dry-run: field discovery skipped"],
                )
            ],
        )

    try:
        cred: Credential = get_secret(cred_ref)
    except SecretError as exc:
        return RunResult(
            collector="jira-fields-collect",
            started_at=started,
            finished_at=now(),
            results=[DeviceResult(device=args.provider, status="failed", error=str(exc))],
        )

    discovery = provider_impl.discover_fields(
        config,
        cred,
        allowed_hosts=allowed_hosts,
        ca_bundle=ca_bundle,
    )
    payload = discovery.model_dump(mode="json")

    if args.output:
        write_json(args.output, payload)

    return RunResult(
        collector="jira-fields-collect",
        started_at=started,
        finished_at=now(),
        results=[
            DeviceResult(
                device=str(config.get("site_url") or args.provider),
                status="ok",
                changes=[json.dumps(payload)],
            )
        ],
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--provider", default="jira_cloud", help="Ticketing provider ID")
    parser.add_argument("--name", default="main", help="Connection profile name (default: main)")
    parser.add_argument("--settings-version", type=int, default=None, help="Expected settings version")
    parser.add_argument(
        "--credential-ref",
        default="ticketing-jira-cloud-main",
        help="Credential ref used when running with --input",
    )
    parser.add_argument("--input", help="Manual non-secret JSON config file")
    parser.add_argument("--output", help="Write FieldDiscoveryResult JSON here")
    return parser


def main_cli(argv: list[str] | None = None) -> int:
    """Testable CLI entry point."""
    return run(main, parser=make_parser(), argv=argv)


if __name__ == "__main__":
    sys.exit(main_cli())
