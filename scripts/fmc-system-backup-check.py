#!/usr/bin/env python3
"""Check scheduled Cisco FMC system backups on remote SFTP storage and copy encrypted archives locally.

Reads per-FMC SFTP targets (``GAI_FMC_BACKUP_<FMCREF>_HOST``, ``_PORT``, ``_PATH``,
``_CRED_REF``, ``_MAX_AGE_H``) from the environment, verifies the remote host key strictly against
``GAI_FMC_BACKUP_KNOWN_HOSTS`` (default ``/etc/gai/known_hosts``), picks the newest ``*.tar`` or
``*.tar.gz`` archive by mtime (name tie-break), checks age against the threshold, streams the
archive directly through ``age`` to ``GAI_BACKUP_AGE_RECIPIENT`` under ``GAI_FMC_BACKUP_STORE``
while computing SHA-256 (without ever writing unencrypted ``.tar`` bytes or opening the archive),
and updates Prometheus textfile metrics in ``$GAI_JOBS/metrics/fmc_backup.prom``.

Changes firewalls: no (GAI never starts an FMC backup; read-only SFTP listing and download only)
Database locks: none

Before running:
- Configure ``GAI_FMC_BACKUP_<FMCREF>_HOST``, ``_PATH``, and ``_CRED_REF`` (plus optional
  ``_PORT`` and ``_MAX_AGE_H``) in ``/etc/gai/gai.env`` (or environment).
- Ensure each SFTP credential reference exists in ``gai.secrets`` and add each server's SSH host
  key to ``/etc/gai/known_hosts`` (or ``GAI_FMC_BACKUP_KNOWN_HOSTS``).
- Set ``GAI_BACKUP_AGE_RECIPIENT`` to your public ``age1...`` key to enable encrypted copies.

Examples:
    scripts/fmc-system-backup-check.py --json
    scripts/fmc-system-backup-check.py --fmc fmc-dc1 --dry-run --json
    scripts/fmc-system-backup-check.py --fmc fmc-dc1 --output /tmp/fmc-backup-check.json --json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gai.fmc.backup_check import (  # noqa: E402
    DEFAULT_KNOWN_HOSTS,
    DEFAULT_MAX_GB,
    DEFAULT_STORE_DIR,
    FmcBackupCheckRunResult,
    resolve_fmc_backup_targets,
    run_fmc_backup_check_batch,
)
from gai.script_common import build_parser, run  # noqa: E402

NAME = "fmc-system-backup-check"


def main(args: argparse.Namespace) -> FmcBackupCheckRunResult:
    fmc_refs = list(args.fmcs or ())
    if not fmc_refs and args.devices:
        fmc_refs = list(args.devices)

    targets, pre_errors = resolve_fmc_backup_targets(fmc_refs or None)

    known_hosts = Path(args.known_hosts) if args.known_hosts else None
    store_dir = Path(args.store) if args.store else None
    metrics_file = Path(args.metrics_file) if args.metrics_file else None
    metrics_required = bool(args.metrics_file or os.environ.get("GAI_FMC_BACKUP_METRICS_FILE"))

    res = run_fmc_backup_check_batch(
        targets,
        pre_results=pre_errors,
        known_hosts=known_hosts,
        store_dir=store_dir,
        max_gb=args.max_gb,
        dry_run=args.dry_run,
        metrics_file=metrics_file,
        merge_metrics=bool(fmc_refs),
        metrics_required=metrics_required,
    )

    if args.output and not args.dry_run:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(res.model_dump(mode="json"), indent=2) + "\n",
            encoding="utf-8",
        )
    return res


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    group = parser.add_argument_group("FMC backup check")
    group.add_argument(
        "--fmc",
        action="append",
        dest="fmcs",
        metavar="REF",
        default=None,
        help="Limit check to the named FMC ref from GAI_FMC_BACKUP_<FMCREF>_* (repeatable)",
    )
    group.add_argument(
        "--known-hosts",
        metavar="FILE",
        default=None,
        help=f"SSH known_hosts file (default $GAI_FMC_BACKUP_KNOWN_HOSTS or {DEFAULT_KNOWN_HOSTS})",
    )
    group.add_argument(
        "--store",
        metavar="DIR",
        default=None,
        help=f"Encrypted FMC backup store directory (default $GAI_FMC_BACKUP_STORE or {DEFAULT_STORE_DIR})",
    )
    group.add_argument(
        "--max-gb",
        type=float,
        default=None,
        help=f"Maximum allowed archive size in GiB (default $GAI_FMC_BACKUP_MAX_GB or {DEFAULT_MAX_GB:g})",
    )
    group.add_argument(
        "--metrics-file",
        metavar="FILE",
        default=None,
        help=(
            "Prometheus textfile path "
            "(default $GAI_FMC_BACKUP_METRICS_FILE or $GAI_JOBS/metrics/fmc_backup.prom)"
        ),
    )
    group.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Write the full JSON result payload to FILE",
    )
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
