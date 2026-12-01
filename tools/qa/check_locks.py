#!/usr/bin/env python3
"""Verify hashed Python lockfiles (api, worker, tools), Dockerfiles, and uv compile sync."""
from __future__ import annotations

import argparse
import difflib
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

LOCK_SERVICES = ("api", "worker", "tools")
_PIN_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([^\s;#]+)")


def _norm_pkg(name: str) -> str:
    return name.lower().replace("_", "-")


def _pyproject_pins(root: pathlib.Path) -> dict[str, str]:
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    pins: dict[str, str] = {}
    for dep in data.get("project", {}).get("dependencies", []):
        m = _PIN_RE.match(dep.strip())
        if m:
            pins[_norm_pkg(m.group(1))] = m.group(2)
    return pins


def _in_pins(path: pathlib.Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _PIN_RE.match(line)
        if m:
            pins[_norm_pkg(m.group(1))] = m.group(2)
    return pins


def _uv_compile(in_path: pathlib.Path, out_path: pathlib.Path, svc: str, root: pathlib.Path) -> None:
    uv_bin = shutil.which("uv")
    custom_cmd = (
        "uv pip compile --generate-hashes --python-version 3.12 "
        "--python-platform x86_64-manylinux_2_28 "
        f"-o deploy/{svc}/requirements.txt deploy/{svc}/requirements.in"
    )
    if uv_bin:
        cmd = [
            uv_bin,
            "pip",
            "compile",
            "--generate-hashes",
            "--python-version",
            "3.12",
            "--python-platform",
            "x86_64-manylinux_2_28",
            "--custom-compile-command",
            custom_cmd,
            "-o",
            str(out_path),
            str(in_path),
        ]
        subprocess.run(cmd, cwd=root, check=True, capture_output=True, text=True)  # noqa: S603 - fixed args only
        return
    raise RuntimeError("uv CLI is not installed (install uv==0.13.10)")


def check_repo_locks(root: pathlib.Path, *, verify_compile: bool = False) -> list[str]:
    """Return a list of lockfile/Dockerfile violations, or empty list when clean."""
    issues: list[str] = []
    base_pins = _pyproject_pins(root)

    for svc in LOCK_SERVICES:
        in_file = root / "deploy" / svc / "requirements.in"
        txt_file = root / "deploy" / svc / "requirements.txt"
        dockerfile = root / "deploy" / svc / "Dockerfile"

        if not in_file.is_file():
            issues.append(f"Missing {in_file}")
            continue
        if not txt_file.is_file():
            issues.append(f"Missing {txt_file}")
            continue
        if not dockerfile.is_file():
            issues.append(f"Missing {dockerfile}")
            continue

        # 1. api and worker .in pins must stay aligned with pyproject.toml.
        svc_pins = _in_pins(in_file)
        if svc in ("api", "worker"):
            for pkg, ver in svc_pins.items():
                if pkg not in base_pins:
                    issues.append(
                        f"deploy/{svc}/requirements.in has {pkg}=={ver} missing from pyproject.toml"
                    )
                elif base_pins[pkg] != ver:
                    issues.append(
                        f"deploy/{svc}/requirements.in pin {pkg}=={ver} disagrees with "
                        f"pyproject.toml {base_pins[pkg]}"
                    )

        # 2. Every locked requirement line must have sha256 hashes.
        txt_content = txt_file.read_text(encoding="utf-8")
        if "--hash=sha256:" not in txt_content:
            issues.append(f"deploy/{svc}/requirements.txt does not contain --hash=sha256: entries")

        for lineno, raw in enumerate(txt_content.splitlines(), 1):
            stripped = raw.strip()
            if _PIN_RE.match(stripped) and "--hash=sha256:" not in raw and not stripped.endswith("\\"):
                issues.append(
                    f"deploy/{svc}/requirements.txt:{lineno}: pinned package lacks hash continuation"
                )

        # 3. Dockerfile must install with --require-hashes.
        df_text = dockerfile.read_text(encoding="utf-8")
        if "--require-hashes" not in df_text:
            issues.append(f"deploy/{svc}/Dockerfile must pass --require-hashes to pip install")

        # 4. Optional live compile check against uv pip compile --generate-hashes.
        if verify_compile:
            with tempfile.TemporaryDirectory() as tmpdir:
                compiled = pathlib.Path(tmpdir) / "requirements.txt"
                # Start from the committed lock: uv keeps its pins as preferences (as a developer's
                # re-lock does), so a new upstream release alone is not drift; a changed
                # requirements.in or a hand-edited lock still is.
                compiled.write_text(txt_content, encoding="utf-8")
                _uv_compile(in_file, compiled, svc, root)
                got = compiled.read_text(encoding="utf-8").splitlines()
                want = txt_content.splitlines()
                if got != want:
                    diff_lines = difflib.unified_diff(
                        want, got, fromfile=f"committed/{svc}", tofile=f"compiled/{svc}", n=3
                    )
                    diff = "\n".join(diff_lines)
                    issues.append(
                        f"deploy/{svc}/requirements.txt out of date with requirements.in:\n{diff[:1200]}"
                    )

    return issues


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify GAI hashed requirement lockfiles.")
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2])
    parser.add_argument(
        "--verify-compile",
        action="store_true",
        help="Re-run uv pip compile --generate-hashes and diff against committed requirements.txt",
    )
    args = parser.parse_args(argv)
    try:
        issues = check_repo_locks(args.root.resolve(), verify_compile=args.verify_compile)
    except (RuntimeError, subprocess.CalledProcessError) as exc:
        err = exc.stderr if isinstance(exc, subprocess.CalledProcessError) else str(exc)
        print(f"Lock compile check error: {err}", file=sys.stderr)
        return 2
    if issues:
        for issue in issues:
            print(f"LOCK CHECK FAIL: {issue}", file=sys.stderr)
        return 1
    print(f"Lock check OK ({len(LOCK_SERVICES)} services, compile_verified={args.verify_compile})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
