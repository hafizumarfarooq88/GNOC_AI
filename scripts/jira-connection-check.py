#!/usr/bin/env python3
"""Verify Jira Cloud connectivity, credentials, project, fields, JQL, and permissions.

Executes all 8 read-only Jira Cloud verification checks against saved settings
(`--settings-version N`) or a manual config file (`--input FILE`) and writes
sanitized step outcomes to `gai.integration_checks`. Sample-ticket preview values
are streamed transiently to stderr (for live browser SSE) and never saved.

Changes firewalls: no (reads ticketing API and GAI database only)
Database locks: none

Before running:
- Save Jira Cloud integration settings in GAI Portal (or pass `--input FILE`).
- Store the Jira API token under the integration credential reference (`BAO_TOKEN_FILE`
  or environment provider for local testing).

Examples:
    scripts/jira-connection-check.py --settings-version 1 --json
    scripts/jira-connection-check.py --input /tmp/jira.json --dry-run --json
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from typing import Any

from gai.asa.cli import now, write_json
from gai.db import audit
from gai.db import connect as db_connect
from gai.integrations.settings import load_ticketing_settings, record_check_outcome
from gai.logging import get_logger
from gai.results import DeviceResult, RunResult
from gai.script_common import build_parser, run
from gai.secrets import Credential, SecretError
from gai.secrets import get as get_secret
from gai.ticketing import ensure_builtin_providers_registered
from gai.ticketing.base import ConnectionCheckStep, SamplePreviewRow, get_provider

logger = get_logger("gai.scripts.jira_connection_check")


def _allowed_hosts() -> tuple[str, ...]:
    raw = os.environ.get("GAI_JIRA_ALLOWED_HOSTS", "")
    return tuple(h.strip() for h in raw.split(",") if h.strip())


def _emit_step_line(step: ConnectionCheckStep) -> None:
    print(f"STEP {step.model_dump_json()}", file=sys.stderr, flush=True)


def _emit_preview_line(rows: list[SamplePreviewRow]) -> None:
    payload = {"rows": [r.model_dump(mode="json") for r in rows]}
    print(f"PREVIEW {json.dumps(payload)}", file=sys.stderr, flush=True)


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    ensure_builtin_providers_registered()
    provider_impl = get_provider(args.provider)

    allowed_hosts = _allowed_hosts()
    ca_bundle = os.environ.get("GAI_JIRA_CA_BUNDLE") or None

    config: dict[str, Any]
    cred_ref = args.credential_ref
    setting_row = None

    if args.input:
        raw = json.loads(pathlib.Path(args.input).read_text(encoding="utf-8"))
        config = dict(raw) if isinstance(raw, dict) else {}
    else:
        with db_connect() as conn:
            setting_row = load_ticketing_settings(conn, args.provider, args.name)
        if setting_row is None:
            return RunResult(
                collector="jira-connection-check",
                started_at=started,
                finished_at=now(),
                results=[
                    DeviceResult(
                        device=args.provider,
                        status="failed",
                        error=f"No saved settings found for {args.provider} ({args.name})",
                    )
                ],
            )
        if args.settings_version is not None and setting_row.version != args.settings_version:
            return RunResult(
                collector="jira-connection-check",
                started_at=started,
                finished_at=now(),
                results=[
                    DeviceResult(
                        device=args.provider,
                        status="failed",
                        error=(
                            f"Settings version mismatch: expected {args.settings_version}, "
                            f"current DB version is {setting_row.version}"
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
                collector="jira-connection-check",
                started_at=started,
                finished_at=now(),
                results=[DeviceResult(device=args.provider, status="failed",
                                      error=f"invalid configuration: {exc}")],
            )
        return RunResult(
            collector="jira-connection-check",
            started_at=started,
            finished_at=now(),
            results=[
                DeviceResult(
                    device=str(config.get("site_url") or args.provider),
                    status="ok",
                    changes=["dry-run: connection check skipped"],
                )
            ],
        )

    try:
        cred: Credential = get_secret(cred_ref)
    except SecretError as exc:
        err_step = ConnectionCheckStep(
            id="auth",
            label="Sign-in",
            status="fail",
            summary=f"API token not loaded for credential ref '{cred_ref}'",
            detail=str(exc),
            hint="Enter and save the Jira API token via External Integrations.",
        )
        _emit_step_line(err_step)
        if setting_row is not None:
            with db_connect() as conn:
                record_check_outcome(
                    conn,
                    integration_id=setting_row.id,
                    settings_version=setting_row.version,
                    outcome="failed",
                    steps=[err_step.model_dump(mode="json")],
                    run_id=args.run_id,
                    checked_by=args.checked_by,
                )
        return RunResult(
            collector="jira-connection-check",
            started_at=started,
            finished_at=now(),
            results=[DeviceResult(device=args.provider, status="failed", error=str(exc))],
        )

    report = provider_impl.run_check(
        config,
        cred,
        sample_issue_key=args.sample_issue,
        step_callback=_emit_step_line,
        preview_callback=_emit_preview_line,
        allowed_hosts=allowed_hosts,
        ca_bundle=ca_bundle,
    )

    # C3: Persist sanitized check steps ONLY (no sample preview values ever touch DB or stdout).
    step_dicts = [s.model_dump(mode="json") for s in report.steps]
    if setting_row is not None:
        with db_connect() as conn:
            record_check_outcome(
                conn,
                integration_id=setting_row.id,
                settings_version=setting_row.version,
                outcome=report.outcome,
                steps=step_dicts,
                run_id=args.run_id,
                checked_by=args.checked_by,
            )
            audit(
                conn,
                actor=args.checked_by,
                action="integration.check_completed",
                object_type="integration_settings",
                object_id=setting_row.id,
                detail={
                    "provider": args.provider,
                    "settings_version": setting_row.version,
                    "outcome": report.outcome,
                    "run_id": args.run_id,
                },
                actor_type="user" if args.checked_by != "system" else "system",
            )

    if args.output:
        write_json(args.output, report.model_dump(mode="json"))

    dev_status = "ok" if report.outcome == "passed" else "failed"
    changes = [f"{s.id}: {s.status}" for s in report.steps]
    error_msg = (
        None
        if report.outcome == "passed"
        else next((s.summary for s in report.steps if s.status == "fail"), "Jira connection check failed")
    )
    return RunResult(
        collector="jira-connection-check",
        started_at=started,
        finished_at=now(),
        results=[
            DeviceResult(
                device=str(config.get("site_url") or args.provider),
                status=dev_status,
                changes=changes,
                error=error_msg,
            )
        ],
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--provider", default="jira_cloud", help="Ticketing provider ID")
    parser.add_argument("--name", default="main", help="Connection profile name (default: main)")
    parser.add_argument(
        "--settings-version",
        type=int,
        default=None,
        help="Expected settings version to verify",
    )
    parser.add_argument("--sample-issue", default=None, help="Optional Jira issue key for transient preview")
    parser.add_argument("--run-id", default=None, help="Portal run identifier for correlation")
    parser.add_argument("--checked-by", default="system", help="Actor initiating the check")
    parser.add_argument(
        "--credential-ref",
        default="ticketing-jira-cloud-main",
        help="Credential ref used when running with --input",
    )
    parser.add_argument("--input", help="Manual non-secret JSON config file (bypasses DB lookup)")
    parser.add_argument("--output", help="Write sanitized ConnectionCheckReport JSON here")
    return parser


def main_cli(argv: list[str] | None = None) -> int:
    """Testable CLI entry point."""
    return run(main, parser=make_parser(), argv=argv)


if __name__ == "__main__":
    sys.exit(main_cli())
