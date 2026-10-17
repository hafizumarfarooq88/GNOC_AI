#!/usr/bin/env python3
"""Record sanitized ASA show command outputs as test fixtures.

Changes firewalls: no
Database locks: none (runs without database)

Before running:
- ASA must be reachable over SSH on port 22.
- An ASA credential must be available in environment (e.g. GAI_CRED_ASA_LAB_USERNAME/PASSWORD).

Examples:
- Dry run:
    scripts/asa-command-outputs-record.py --host 198.51.100.20 --cred-ref asa-lab --out tests/fixtures/asa/ --dry-run
- Live recording:
    scripts/asa-command-outputs-record.py --host 198.51.100.20 --cred-ref asa-lab --out tests/fixtures/asa/
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from gai.record import record_asa_outputs
from gai.results import RunResult
from gai.script_common import build_parser, run
from gai.secrets import get as get_credential


def main(args: argparse.Namespace) -> RunResult:
    cred = get_credential(args.cred_ref)
    out_dir = Path(args.out)
    return record_asa_outputs(
        host=args.host,
        credential=cred,
        out_dir=out_dir,
        dry_run=args.dry_run,
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__)
    parser.add_argument("--host", required=True, help="ASA management hostname or IP address")
    parser.add_argument("--cred-ref", required=True, help="Credential reference (e.g. asa-lab)")
    parser.add_argument(
        "--out",
        required=True,
        help="Target directory to write sanitized fixtures (e.g. tests/fixtures/asa/)",
    )
    return parser


if __name__ == "__main__":
    parser = make_parser()
    sys.exit(run(main, parser=parser))
