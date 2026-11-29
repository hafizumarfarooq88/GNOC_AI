#!/usr/bin/env python3
"""Verify OWASP ZAP baseline JSON report contains zero High/Critical findings."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys


def check_report(report_path: pathlib.Path, *, min_fail_riskcode: int = 3) -> list[str]:
    """Return error strings for any ZAP alert with riskcode >= min_fail_riskcode (3 = High)."""
    doc = json.loads(report_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    for site in doc.get("site", []):
        site_name = site.get("@name", "unknown")
        for alert in site.get("alerts", []):
            raw_risk = str(alert.get("riskcode", "0")).strip()
            try:
                risk = int(raw_risk)
            except ValueError:
                risk = 0
            if risk >= min_fail_riskcode:
                errors.append(
                    f"{site_name}: plugin={alert.get('pluginid')} risk={alert.get('riskdesc')} "
                    f"alert={alert.get('alert')}"
                )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail if ZAP report contains High/Critical alerts.")
    parser.add_argument("report", type=pathlib.Path)
    args = parser.parse_args(argv)
    errors = check_report(args.report)
    if errors:
        for err in errors:
            print(f"ZAP REPORT FAIL: {err}", file=sys.stderr)
        return 1
    print(f"ZAP report OK: zero High/Critical alerts in {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
