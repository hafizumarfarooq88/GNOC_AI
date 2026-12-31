#!/usr/bin/env python3
"""Record sanitized ASA command outputs as test fixtures (or to replay a firewall offline).

Runs read-only commands on the ASA (show and packet-tracer only), sanitizes every output in
memory and writes only the sanitized files. One recording shares one mapping: a nameif, object,
ACL or address is replaced the same way in every file, network structure is kept (a subnet still
contains its hosts), and descriptions, remarks, serials and keys are redacted. If any output
can't be made safe, nothing is written. Files are named as `--replay` expects, so the folder can
replay discovery and packet-tracer offline.

Changes firewalls: no
Database locks: none (runs without database)

Before running:
- ASA must be reachable over SSH.
- An ASA credential must be available in environment (e.g. GAI_CRED_ASA_LAB_USERNAME/PASSWORD).
- Read the files before committing any of them: the sanitizer replaces what it knows about;
  a person checks for anything else that identifies a customer.

Examples:
- Dry run:
    scripts/asa-command-outputs-record.py --host 198.51.100.20 --cred-ref asa-lab --out /tmp/asa --dry-run
- Live recording (discovery commands and context):
    scripts/asa-command-outputs-record.py --host 198.51.100.20 --cred-ref asa-lab --out /tmp/asa
- One packet-tracer (the running configuration is read only to learn the names):
    scripts/asa-command-outputs-record.py --host 198.51.100.20 --cred-ref asa-lab --out /tmp/trace \\
        --command "packet-tracer input inside tcp 10.1.1.5 40000 10.2.2.8 443"
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from gai.record import record_asa_outputs
from gai.results import RunResult
from gai.script_common import build_parser, run
from gai.secrets import Credential
from gai.secrets import get as get_credential


def main(args: argparse.Namespace) -> RunResult:
    # QA-C-22: a dry run contacts nothing, so it needs no credential.
    cred = Credential("dry-run", "dry-run") if args.dry_run else get_credential(args.cred_ref)
    enable = get_credential(args.enable_ref) if args.enable_ref and not args.dry_run else None
    return record_asa_outputs(
        host=args.host,
        credential=cred,
        out_dir=Path(args.out),
        commands=args.command,
        dry_run=args.dry_run,
        enable=enable,
        port=args.port,
    )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--host", required=True, help="ASA management hostname or IP address")
    parser.add_argument("--cred-ref", required=True, help="Credential reference (e.g. asa-lab)")
    parser.add_argument("--enable-ref", help="Credential whose password is the enable secret, if needed")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default 22)")
    parser.add_argument(
        "--out",
        required=True,
        help="Target directory to write sanitized fixtures (e.g. tests/fixtures/asa/)",
    )
    parser.add_argument("--command", action="append",
                        help="Record only this show or packet-tracer command (repeatable); "
                             "default: the discovery commands and context")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
