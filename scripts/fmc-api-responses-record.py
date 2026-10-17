#!/usr/bin/env python3
"""Record sanitized FMC API responses as test fixtures.

Changes firewalls: no
Database locks: none (runs without database)

Before running:
- FMC must be reachable over HTTPS on port 443.
- An FMC API credential must be available in environment (e.g. GAI_CRED_FMC_LAB_USERNAME/PASSWORD).

Examples:
- Dry run:
    scripts/fmc-api-responses-record.py --host 198.51.100.10 --cred-ref fmc-lab --out tests/fixtures/fmc/7.0/ --dry-run
- Live recording:
    scripts/fmc-api-responses-record.py --host 198.51.100.10 --cred-ref fmc-lab --out tests/fixtures/fmc/7.0/
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from gai.record import record_fmc_api
from gai.results import RunResult
from gai.script_common import build_parser, run
from gai.secrets import get as get_credential


def main(args: argparse.Namespace) -> RunResult:
    cred = get_credential(args.cred_ref)
    out_dir = Path(args.out)
    return record_fmc_api(
        host=args.host,
        credential=cred,
        out_dir=out_dir,
        dry_run=args.dry_run,
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__)
    parser.add_argument("--host", required=True, help="FMC management hostname or IP address")
    parser.add_argument("--cred-ref", required=True, help="Credential reference (e.g. fmc-lab)")
    parser.add_argument(
        "--out",
        required=True,
        help="Target directory to write sanitized fixtures (e.g. tests/fixtures/fmc/7.0/)",
    )
    return parser


if __name__ == "__main__":
    parser = make_parser()
    sys.exit(run(main, parser=parser))
