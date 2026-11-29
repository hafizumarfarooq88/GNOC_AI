#!/usr/bin/env python3
"""Check resolved dependencies across gai and web/ against copyleft/unknown licence policy (C6)."""
from __future__ import annotations

import argparse
import importlib.metadata as md
import json
import pathlib
import re
import sys

import yaml

_PIN_RE = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s;#\\]+)")
_STRONG_COPYLEFT_RE = re.compile(
    r"(?<![A-Za-z0-9])(A?GPL(?:-[0-9.+A-Za-z]+)?|SSPL(?:-[0-9.+A-Za-z]+)?|"
    r"GNU\s+(?:Affero\s+)?General\s+Public\s+License)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_WEAK_COPYLEFT_RE = re.compile(
    r"(?<![A-Za-z0-9])(LGPL(?:v?[0-9.+A-Za-z-]+)?|MPL(?:-[0-9.]+)?|EPL(?:-[0-9.]+)?|"
    r"CDDL(?:-[0-9.]+)?|CPL(?:-[0-9.]+)?|OSL(?:-[0-9.]+)?|"
    r"GNU\s+(?:Library\s+or\s+)?Lesser\s+General\s+Public\s+License|"
    r"Mozilla\s+Public\s+License)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_PERMISSIVE_RE = re.compile(
    r"(?<![A-Za-z0-9])(MIT|BSD(?:-[0-9]+-Clause)?|Apache(?:-2\.0|\s+2\.0|\s+Software\s+License)?|"
    r"ISC|PSF(?:-2\.0)?|Python-2\.0|0BSD|OFL-1\.1|BlueOak-1\.0\.0|CC0-1\.0|CC-BY-[0-9.]+|"
    r"Unlicense|Zlib|Artistic-2\.0|WTFPL)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_HAFIZ_APPROVAL_RE = re.compile(r"Hafiz.*\b20\d{2}-\d{2}-\d{2}\b")


def _norm_pkg(name: str) -> str:
    return name.lower().replace("_", "-")


def _classify_license(expr: str) -> tuple[str, str]:
    """Classify a normalized license string into (permissive|weak_copyleft|strong_copyleft|unknown, label)."""
    clean = " ".join(expr.split()).strip()
    if not clean or clean.upper() in {"UNKNOWN", "NONE"}:
        return ("unknown", "UNKNOWN")

    # Handle SPDX OR expressions (e.g. "(MPL-2.0 OR Apache-2.0)"): permissive if any branch is permissive.
    if " OR " in clean:
        branches = [b.strip("() ") for b in re.split(r"\s+OR\s+", clean)]
        branch_kinds = [_classify_license(b) for b in branches]
        for kind, lbl in branch_kinds:
            if kind == "permissive":
                return ("permissive", lbl)

    strong = _STRONG_COPYLEFT_RE.search(clean)
    if strong:
        return ("strong_copyleft", clean)
    weak = _WEAK_COPYLEFT_RE.search(clean)
    if weak:
        return ("weak_copyleft", clean)
    if _PERMISSIVE_RE.search(clean):
        return ("permissive", clean)
    return ("unknown", clean)


def _dist_license_summary(dist: md.Distribution) -> str:
    """Extract concise licence string from Distribution metadata without triggering false text hits."""
    expr = dist.metadata.get("License-Expression")
    if expr and expr.strip():
        return expr.strip()

    classifiers = [
        c.split("License ::", 1)[-1].strip()
        for c in dist.metadata.get_all("Classifier", [])
        if "License ::" in c
    ]
    # Prefer specific OSI / license classifiers over short ambiguous text when available.
    specific_cls = [c for c in classifiers if "OSI Approved ::" in c or "Public Domain" in c]
    if specific_cls:
        return "; ".join(specific_cls)

    raw_lic = (dist.metadata.get("License") or "").strip()
    if raw_lic and raw_lic.upper() != "UNKNOWN":
        return raw_lic.splitlines()[0][:200] if len(raw_lic) > 200 else raw_lic

    return "; ".join(classifiers) if classifiers else "UNKNOWN"


def _find_dist(pkg: str, site_packages: list[pathlib.Path] | None) -> md.Distribution | None:
    """Find an installed distribution, optionally only inside the given site-packages dirs.

    Each lock file is installed into its own venv in CI (their pins differ, e.g. pyyaml), so the
    checker reads that venv's metadata instead of the interpreter running this script.
    """
    if site_packages is None:
        try:
            return md.distribution(pkg)
        except md.PackageNotFoundError:
            return None
    paths = [str(sp) for sp in site_packages]
    for candidate in {pkg, pkg.replace("-", "_")}:
        found = next(iter(md.distributions(name=candidate, path=paths)), None)
        if found is not None:
            return found
    return None


def validate_allowlist(path: pathlib.Path) -> list[str]:
    """Validate license-allowlist.yml structure and C6 strong-copyleft approval rules."""
    issues: list[str] = []
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("packages"), list):
        return [f"{path}: expected mapping with 'packages' list"]

    for idx, entry in enumerate(doc["packages"], 1):
        for field in ("package", "ecosystem", "license", "scope", "approved_by", "reason"):
            if not str(entry.get(field, "")).strip():
                issues.append(f"{path} entry #{idx}: missing required field '{field}'")
        lic = str(entry.get("license", ""))
        kind, _ = _classify_license(lic)
        if kind == "strong_copyleft":
            if not _HAFIZ_APPROVAL_RE.search(str(entry.get("approved_by", ""))):
                issues.append(
                    f"{path} entry #{idx} ({entry.get('package')}): strong copyleft {lic!r} requires "
                    "approved_by naming 'Hafiz' and YYYY-MM-DD date"
                )
    return issues


def check_npm_lockfile(lock_path: pathlib.Path, *, allowlist: list[dict[str, str]]) -> list[str]:
    """Check every resolved npm package in web/package-lock.json against policy + allowlist."""
    allowed = {
        (_norm_pkg(str(e["package"])), str(e["ecosystem"]).lower()): e
        for e in allowlist
    }
    doc = json.loads(lock_path.read_text(encoding="utf-8"))
    issues: list[str] = []
    for pkg_path, meta in doc.get("packages", {}).items():
        if pkg_path == "":
            continue
        # Extract npm package name after last node_modules/ segment.
        pkg_name = str(meta.get("name") or pkg_path.rsplit("node_modules/", 1)[-1])
        lic_val = meta.get("license") or meta.get("licenses") or ""
        if isinstance(lic_val, list):
            lic_str = " OR ".join(str(x.get("type", x) if isinstance(x, dict) else x) for x in lic_val)
        elif isinstance(lic_val, dict):
            lic_str = str(lic_val.get("type", ""))
        else:
            lic_str = str(lic_val)

        kind, label = _classify_license(lic_str)
        if kind == "permissive":
            continue
        allow = allowed.get((_norm_pkg(pkg_name), "npm"))
        if allow is None:
            issues.append(
                f"npm {pkg_name}: disallowed {kind} license ({label}); not in license-allowlist.yml"
            )
    return issues


def check_pypi_lockfiles(
    lock_paths: list[pathlib.Path],
    *,
    allowlist: list[dict[str, str]],
    require_all_installed: bool = True,
    site_packages: list[pathlib.Path] | None = None,
) -> tuple[list[str], list[str]]:
    """Check resolved transitive packages across Python hashed lockfiles."""
    allowed = {
        (_norm_pkg(str(e["package"])), str(e["ecosystem"]).lower()): e
        for e in allowlist
    }
    pkgs: set[str] = set()
    for lp in lock_paths:
        for line in lp.read_text(encoding="utf-8").splitlines():
            m = _PIN_RE.match(line.strip())
            if m:
                pkgs.add(_norm_pkg(m.group(1)))

    issues: list[str] = []
    missing_pkgs: list[str] = []
    for pkg in sorted(pkgs):
        dist = _find_dist(pkg, site_packages)
        if dist is None:
            if require_all_installed:
                missing_pkgs.append(pkg)
            continue
        summary = _dist_license_summary(dist)
        kind, label = _classify_license(summary)
        if kind == "permissive":
            continue
        allow = allowed.get((pkg, "pypi"))
        if allow is None:
            issues.append(f"pypi {pkg}=={dist.version}: disallowed {kind} license ({label}); not allowlisted")
    return issues, missing_pkgs


def check_all_licenses(
    root: pathlib.Path,
    *,
    require_all_pypi_installed: bool = True,
    python_locks: list[pathlib.Path] | None = None,
    site_packages: list[pathlib.Path] | None = None,
) -> list[str]:
    allow_path = root / "deploy" / "qa" / "license-allowlist.yml"
    issues = validate_allowlist(allow_path)
    doc = yaml.safe_load(allow_path.read_text(encoding="utf-8"))
    entries = doc.get("packages", [])

    # C6: confirm currently zero strong-copyleft entries exist in the shipped allowlist.
    for entry in entries:
        kind, _ = _classify_license(str(entry.get("license", "")))
        if kind == "strong_copyleft":
            issues.append(
                f"Strong copyleft allowlist entry forbidden by policy: {entry.get('package')}"
            )

    npm_lock = root / "web" / "package-lock.json"
    if npm_lock.is_file():
        issues.extend(check_npm_lockfile(npm_lock, allowlist=entries))

    py_locks = python_locks or [root / "deploy" / s / "requirements.txt" for s in ("api", "worker", "tools")]
    py_issues, missing_pkgs = check_pypi_lockfiles(
        py_locks,
        allowlist=entries,
        require_all_installed=require_all_pypi_installed,
        site_packages=site_packages,
    )
    issues.extend(py_issues)
    for pkg in missing_pkgs:
        issues.append(f"pypi {pkg}: metadata missing from Python environment (install lockfiles first)")
    return issues


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check GAI resolved dependency licenses.")
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2])
    parser.add_argument(
        "--allow-uninstalled-pypi",
        action="store_true",
        help="Do not fail on lockfile PyPI packages absent from the current local venv",
    )
    parser.add_argument(
        "--python-lock",
        type=pathlib.Path,
        action="append",
        help="Check only this hashed lock file (repeatable); default: api, worker and tools locks",
    )
    parser.add_argument(
        "--site-packages",
        type=pathlib.Path,
        action="append",
        help="Read package metadata only from this site-packages dir (the venv the lock was installed into)",
    )
    args = parser.parse_args(argv)
    issues = check_all_licenses(
        args.root.resolve(),
        require_all_pypi_installed=not args.allow_uninstalled_pypi,
        python_locks=args.python_lock,
        site_packages=args.site_packages,
    )
    if issues:
        if all("metadata missing from Python environment" in i for i in issues):
            for issue in issues:
                print(f"LICENSE CHECK SKIP: {issue}", file=sys.stderr)
            return 2
        for issue in issues:
            print(f"LICENSE CHECK FAIL: {issue}", file=sys.stderr)
        return 1
    print("License check OK (web/package-lock.json + resolved Python lockfiles)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
