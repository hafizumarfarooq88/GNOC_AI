#!/usr/bin/env python3
"""Verify that the built gai-caddy binary uses patched Go and dependency versions."""
from __future__ import annotations

import argparse
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

MIN_GO_VERSION = (1, 27, 5)
EXPECTED_CADDY_VERSION = "v2.11.9"
MIN_MODULE_VERSIONS: dict[str, tuple[int, int, int]] = {
    "golang.org/x/net": (0, 64, 0),
    "github.com/klauspost/compress": (1, 20, 2),
}

_GO_VER_RE = re.compile(r":\s+go(\d+)\.(\d+)(?:\.(\d+))?")
_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


def _parse_semver(raw: str) -> tuple[int, int, int] | None:
    match = _SEMVER_RE.match(raw.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _fmt_ver(ver: tuple[int, int, int], prefix: str = "") -> str:
    return f"{prefix}{ver[0]}.{ver[1]}.{ver[2]}"


def parse_go_version(buildinfo_text: str) -> tuple[int, int, int] | None:
    """Extract the Go toolchain version from `go version -m` header output."""
    match = _GO_VER_RE.search(buildinfo_text)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def parse_module_versions(buildinfo_text: str) -> dict[str, str]:
    """Return resolved module -> version mapping from `go version -m`, applying `=>` replacements."""
    modules: dict[str, str] = {}
    for line in buildinfo_text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and parts[0] in ("dep", "=>"):
            modules[parts[1]] = parts[2]
    return modules


def check_caddy_build_info(buildinfo_text: str, caddy_version_text: str) -> list[str]:
    """Return error strings if the Caddy binary version, Go toolchain, or Go modules are vulnerable."""
    issues: list[str] = []

    caddy_token = (caddy_version_text.strip().split() or [""])[0]
    if caddy_token != EXPECTED_CADDY_VERSION:
        issues.append(
            f"`caddy version` reported {caddy_version_text.strip()!r}, expected {EXPECTED_CADDY_VERSION}"
        )

    go_ver = parse_go_version(buildinfo_text)
    if go_ver is None:
        issues.append("Could not parse Go version from `go version -m` output")
    elif go_ver < MIN_GO_VERSION:
        issues.append(
            f"Go toolchain {_fmt_ver(go_ver, 'go')} is older than minimum {_fmt_ver(MIN_GO_VERSION, 'go')}"
        )

    modules = parse_module_versions(buildinfo_text)
    for mod_name, min_ver in MIN_MODULE_VERSIONS.items():
        raw_ver = modules.get(mod_name)
        if not raw_ver:
            issues.append(f"Module {mod_name} missing from `go version -m` output")
            continue
        parsed = _parse_semver(raw_ver)
        if parsed is None:
            issues.append(f"Could not parse version {raw_ver!r} for module {mod_name}")
        elif parsed < min_ver:
            issues.append(
                f"Module {mod_name} {raw_ver} is older than minimum {_fmt_ver(min_ver, 'v')}"
            )

    return issues


def inspect_caddy_image(image: str, go_image: str) -> tuple[str, str]:
    """Extract `/usr/bin/caddy` from `image` and return (`go version -m`, `caddy version`)."""
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("docker CLI not found")

    ver_proc = subprocess.run(  # noqa: S603
        [docker, "run", "--rm", "--entrypoint", "caddy", image, "version"],
        capture_output=True,
        text=True,
        check=True,
    )

    with tempfile.TemporaryDirectory(prefix="gai-caddy-check-") as tmpdir:
        cid = subprocess.run(  # noqa: S603
            [docker, "create", image],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        try:
            caddy_bin = pathlib.Path(tmpdir) / "caddy"
            subprocess.run(  # noqa: S603
                [docker, "cp", f"{cid}:/usr/bin/caddy", str(caddy_bin)],
                check=True,
            )
            mod_proc = subprocess.run(  # noqa: S603
                [
                    docker,
                    "run",
                    "--rm",
                    "-v",
                    f"{tmpdir}:/bincheck:ro",
                    "--entrypoint",
                    "go",
                    go_image,
                    "version",
                    "-m",
                    "/bincheck/caddy",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
        finally:
            subprocess.run([docker, "rm", "-f", cid], capture_output=True, check=False)  # noqa: S603

    return mod_proc.stdout, ver_proc.stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify patched Caddy binary metadata inside image.")
    parser.add_argument("--image", required=True, help="Built Caddy Docker image tag (e.g. gai-caddy:qa-scan)")
    parser.add_argument("--go-image", required=True, help="Pinned Go Docker image providing `go version -m`")
    args = parser.parse_args(argv)

    buildinfo_text, caddy_version_text = inspect_caddy_image(args.image, args.go_image)
    issues = check_caddy_build_info(buildinfo_text, caddy_version_text)
    if issues:
        for issue in issues:
            print(f"FAIL: {issue}", file=sys.stderr)
        return 1

    go_ver = parse_go_version(buildinfo_text)
    modules = parse_module_versions(buildinfo_text)
    print(
        f"Caddy binary OK ({caddy_version_text.strip()}, "
        f"{_fmt_ver(go_ver, 'go') if go_ver else 'unknown'}, "
        f"x/net={modules.get('golang.org/x/net')}, "
        f"compress={modules.get('github.com/klauspost/compress')})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
