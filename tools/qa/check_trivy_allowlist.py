#!/usr/bin/env python3
"""Validate Trivy allowlist reasons/expiry dates and write an active Trivy --ignorefile."""
from __future__ import annotations

import argparse
import datetime
import pathlib
import re
import sys

import yaml

_ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$")


def validate_trivy_allowlist(
    path: pathlib.Path,
    *,
    today: datetime.date | None = None,
) -> tuple[list[str], list[str]]:
    """Return (validation_issues, active_cve_ids) for ``deploy/qa/trivy-ignore.yml``."""
    ref_today = today or datetime.datetime.now(datetime.UTC).date()
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        return ([f"{path}: expected mapping with 'vulnerabilities' list"], [])

    issues: list[str] = []
    active_ids: list[str] = []
    for idx, item in enumerate(doc["vulnerabilities"], 1):
        if not isinstance(item, dict):
            issues.append(f"{path} entry #{idx}: must be a mapping")
            continue
        cve_id = str(item.get("id", "")).strip()
        target = str(item.get("target", "")).strip()
        reason = str(item.get("reason", "")).strip()
        raw_exp = str(item.get("expires", "")).strip()

        if not _ID_RE.match(cve_id):
            issues.append(f"{path} entry #{idx}: invalid vulnerability id {cve_id!r}")
        if not target:
            issues.append(f"{path} entry #{idx} ({cve_id}): missing 'target'")
        if len(reason) < 15:
            issues.append(f"{path} entry #{idx} ({cve_id}): 'reason' must explain mitigation (>= 15 chars)")
        try:
            exp_date = datetime.date.fromisoformat(raw_exp)
        except ValueError:
            issues.append(f"{path} entry #{idx} ({cve_id}): invalid ISO 'expires' date {raw_exp!r}")
            continue
        if exp_date < ref_today:
            issues.append(f"{path} entry #{idx} ({cve_id}): allowlist expired on {exp_date.isoformat()}")
            continue
        active_ids.append(cve_id)

    return issues, active_ids


def write_ignorefile(active_ids: list[str], out_path: pathlib.Path) -> None:
    lines = ["# Generated from deploy/qa/trivy-ignore.yml (validated non-expired)"]
    lines.extend(active_ids)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Trivy CVE allowlist and emit ignorefile.")
    parser.add_argument(
        "--allowlist",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parents[2] / "deploy" / "qa" / "trivy-ignore.yml",
    )
    parser.add_argument("--emit-ignorefile", type=pathlib.Path, default=None)
    args = parser.parse_args(argv)

    issues, active_ids = validate_trivy_allowlist(args.allowlist)
    if issues:
        for issue in issues:
            print(f"TRIVY ALLOWLIST FAIL: {issue}", file=sys.stderr)
        return 1
    if args.emit_ignorefile is not None:
        write_ignorefile(active_ids, args.emit_ignorefile)
    print(f"Trivy allowlist OK ({len(active_ids)} active entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
