"""Guards and planted-problem self-tests for WP-10 T7 CI & security gates."""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tomllib

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT / "tools" / "qa"))

import check_caddy_binary  # type: ignore[import-not-found]  # noqa: E402
import check_licenses  # type: ignore[import-not-found]  # noqa: E402
import check_locks  # type: ignore[import-not-found]  # noqa: E402
import check_trivy_allowlist  # type: ignore[import-not-found]  # noqa: E402
import check_zap_report  # type: ignore[import-not-found]  # noqa: E402
from test_secret_sink_boundary import find_api_secret_violations, find_web_secret_violations  # noqa: E402


def _load_versions() -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (ROOT / "deploy" / "versions.env").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _docker_available() -> bool:
    return shutil.which("docker") is not None and (
        subprocess.run(["docker", "info"], capture_output=True, check=False).returncode == 0
    )


# ---------------------------------------------------------------------------
# Pinned tool versions
# ---------------------------------------------------------------------------
def test_versions_env_pins_t7_security_and_tooling_images_without_latest() -> None:
    versions = _load_versions()
    for key in ("TRIVY_IMAGE", "GITLEAKS_IMAGE", "ZAP_IMAGE", "UV_IMAGE"):
        assert key in versions, f"{key} missing from deploy/versions.env"
        val = versions[key]
        assert ":" in val and not val.endswith(":latest"), f"{key} must use an explicit tag: {val}"

    tools_df = (ROOT / "deploy" / "tools" / "Dockerfile").read_text(encoding="utf-8")
    assert ":3.12-slim\n" not in tools_df, "tools Dockerfile must use pinned PYTHON_BASE_IMAGE"
    assert "BASE_IMAGE=" in tools_df


# ---------------------------------------------------------------------------
# C1: E2E compose isolation from host GAI stack
# ---------------------------------------------------------------------------
def test_e2e_compose_isolation_from_host_stack_and_project_guard(tmp_path: pathlib.Path) -> None:
    """C1: merged gai-e2e config renames every network, removes all host ports, and drops /run/gai mounts."""
    base = yaml.safe_load((ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8"))
    base_net_names = {
        str(cfg.get("name", k))
        for k, cfg in (base.get("networks") or {}).items()
    }
    assert {"gai_core", "gai_netbox", "gai_events", "gai_observability"} <= base_net_names

    e2e_script = (ROOT / "tools" / "qa" / "ci-compose-e2e.sh").read_text(encoding="utf-8")
    assert 'COMPOSE_PROJECT_NAME:-}" == "gai"' in e2e_script or 'COMPOSE_PROJECT_NAME}" == "gai"' in e2e_script
    assert "-p gai-e2e" in e2e_script

    # Planted-problem self-test: COMPOSE_PROJECT_NAME=gai must be refused immediately before touching anything.
    refusal = subprocess.run(
        ["bash", str(ROOT / "tools" / "qa" / "ci-compose-e2e.sh")],
        env={**os.environ, "COMPOSE_PROJECT_NAME": "gai"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert refusal.returncode != 0
    assert "gai" in (refusal.stderr + refusal.stdout).lower()

    if shutil.which("docker") is None:
        pytest.skip("docker CLI not installed to evaluate merged compose config")

    versions = _load_versions()
    dummy_env = {**os.environ, **versions}
    for var in re.findall(
        r"\$\{([A-Z0-9_]+):\?",
        (ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8"),
    ):
        dummy_env[var] = "e2e-dummy"
    dummy_env["E2E_RUN_DIR"] = str(tmp_path)

    res = subprocess.run(
        [
            "docker",
            "compose",
            "-p",
            "gai-e2e",
            "-f",
            str(ROOT / "deploy" / "compose" / "docker-compose.yml"),
            "-f",
            str(ROOT / "deploy" / "compose" / "docker-compose.e2e.yml"),
            "config",
        ],
        env=dummy_env,
        capture_output=True,
        text=True,
        check=True,
    )
    merged = yaml.safe_load(res.stdout)
    for net_key, net_cfg in (merged.get("networks") or {}).items():
        merged_name = str(net_cfg.get("name", net_key))
        assert merged_name not in base_net_names, f"Network {net_key} keeps host name {merged_name}"

    base_gai_images = {
        str(cfg["image"])
        for cfg in (base.get("services") or {}).values()
        if str(cfg.get("image", "")).startswith("gai-")
    }
    assert {"gai-api:local", "gai-worker:local", "gai-caddy:local", "gai-tools:local"} <= base_gai_images
    for svc_name, svc_cfg in (merged.get("services") or {}).items():
        # Building under the lab's image names would retag the lab stack with branch code.
        assert svc_cfg.get("image") not in base_gai_images, (
            f"E2E service {svc_name} reuses lab image name {svc_cfg.get('image')}"
        )
        assert not svc_cfg.get("ports"), f"E2E service {svc_name} still publishes host ports: {svc_cfg.get('ports')}"
        for vol in svc_cfg.get("volumes") or []:
            src = str(vol.get("source") if isinstance(vol, dict) else str(vol).split(":")[0])
            for forbidden_prefix in ("/run/gai", "/opt/gai", "/etc/gai", "/var/lib/gai-jobs"):
                assert not src.startswith(forbidden_prefix), (
                    f"E2E service {svc_name} mounts forbidden host path {src}"
                )


# ---------------------------------------------------------------------------
# C2: Production Keycloak realm stays clean (E2E user/OTP is E2E-only)
# ---------------------------------------------------------------------------
def test_keycloak_realm_contains_no_test_users_with_credentials_or_otp_secrets() -> None:
    """C2: deploy/keycloak/gai-realm.json must remain free of E2E users, credentials, or OTP secrets."""
    realm = json.loads((ROOT / "deploy" / "keycloak" / "gai-realm.json").read_text(encoding="utf-8"))
    for user in realm.get("users", []):
        assert not user.get("credentials"), f"User {user.get('username')} must not ship credentials in realm JSON"
        for cred in user.get("credentials", []):
            assert cred.get("type") != "otp"
    raw_text = json.dumps(realm)
    assert '"secretData"' not in raw_text
    assert "e2e-admin" not in raw_text


# ---------------------------------------------------------------------------
# Guard planted-problem self-test: gai/api and web/ secret isolation
# ---------------------------------------------------------------------------
def test_planted_secret_imports_in_api_and_web_fail(tmp_path: pathlib.Path) -> None:
    bad_api = tmp_path / "gai" / "api" / "leaky.py"
    bad_api.parent.mkdir(parents=True)
    bad_api.write_text(
        "import os\nimport importlib\nfrom gai.secrets import get\n"
        "importlib.import_module('gai.fmc.client')\n_ = os.environ['GAI_CRED_ASA1']\n",
        encoding="utf-8",
    )
    api_hits = find_api_secret_violations([bad_api], root=tmp_path)
    assert len(api_hits) >= 3, f"Expected api guard to catch planted violations, got {api_hits}"

    bad_web = tmp_path / "web" / "src" / "bad.ts"
    bad_web.parent.mkdir(parents=True)
    bad_web.write_text(
        'import { get } from "../../../gai/secrets";\nconst p = "/run/gai/bao-worker.token";\n',
        encoding="utf-8",
    )
    web_hits = find_web_secret_violations([bad_web], root=tmp_path)
    assert len(web_hits) >= 2, f"Expected web guard to catch planted violations, got {web_hits}"


# ---------------------------------------------------------------------------
# F7: Hashed lock files + planted drift self-test
# ---------------------------------------------------------------------------
def test_hashed_lockfiles_valid_and_fail_on_planted_drift(tmp_path: pathlib.Path) -> None:
    issues = check_locks.check_repo_locks(ROOT, verify_compile=False)
    assert not issues, "Lockfile issues on repo:\n" + "\n".join(issues)

    # Planted-problem 1: requirements.txt missing sha256 hashes.
    bad_root = tmp_path / "repo"
    shutil.copytree(ROOT / "deploy", bad_root / "deploy")
    shutil.copy2(ROOT / "pyproject.toml", bad_root / "pyproject.toml")
    (bad_root / "deploy" / "api" / "requirements.txt").write_text("fastapi==0.165.0\n", encoding="utf-8")
    drift1 = check_locks.check_repo_locks(bad_root, verify_compile=False)
    assert any("--hash=sha256:" in msg for msg in drift1), drift1

    # Planted-problem 2: Dockerfile omits --require-hashes.
    shutil.copy2(ROOT / "deploy" / "api" / "requirements.txt", bad_root / "deploy" / "api" / "requirements.txt")
    (bad_root / "deploy" / "worker" / "Dockerfile").write_text(
        "FROM python:3.12.16-slim-bookworm\nRUN pip install -r /tmp/requirements.txt\n",
        encoding="utf-8",
    )
    drift2 = check_locks.check_repo_locks(bad_root, verify_compile=False)
    assert any("--require-hashes" in msg for msg in drift2), drift2

    # Planted-problem 3: requirements.in pin drifts from pyproject.toml.
    (bad_root / "deploy" / "worker" / "Dockerfile").write_text(
        (ROOT / "deploy" / "worker" / "Dockerfile").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (bad_root / "deploy" / "api" / "requirements.in").write_text("fastapi==0.1.0\n", encoding="utf-8")
    drift3 = check_locks.check_repo_locks(bad_root, verify_compile=False)
    assert any("pyproject.toml" in msg for msg in drift3), drift3


# ---------------------------------------------------------------------------
# C6: Licence check + planted copyleft / unapproved GPL / unknown tests
# ---------------------------------------------------------------------------
def test_license_check_passes_repo_and_fails_on_planted_copyleft(tmp_path: pathlib.Path) -> None:
    allowlist_doc = yaml.safe_load(
        (ROOT / "deploy" / "qa" / "license-allowlist.yml").read_text(encoding="utf-8")
    )
    entries = allowlist_doc["packages"]
    assert entries and entries[0]["package"] == "@axe-core/playwright"
    assert entries[0]["license"] == "MPL-2.0"
    assert entries[0]["scope"] == "test-only"

    # Real repo resolved packages (check web + Python metadata if installed in current env).
    issues = check_licenses.check_all_licenses(ROOT, require_all_pypi_installed=False)
    assert not issues, "License check failures:\n" + "\n".join(issues)

    # Planted-problem 1: GPL-3.0 package in package-lock.json fails.
    bad_lock = tmp_path / "package-lock.json"
    bad_lock.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "web", "version": "0.1.0"},
                    "node_modules/evil-gpl-pkg": {"version": "1.0.0", "license": "GPL-3.0-only"},
                },
            }
        ),
        encoding="utf-8",
    )
    npm_issues = check_licenses.check_npm_lockfile(bad_lock, allowlist=entries)
    assert any("evil-gpl-pkg" in msg and "GPL-3.0-only" in msg for msg in npm_issues), npm_issues

    # Planted-problem 2: unknown/missing license fails.
    unknown_lock = tmp_path / "unknown-lock.json"
    unknown_lock.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "web", "version": "0.1.0"},
                    "node_modules/mystery-pkg": {"version": "1.0.0"},
                },
            }
        ),
        encoding="utf-8",
    )
    unk_issues = check_licenses.check_npm_lockfile(unknown_lock, allowlist=entries)
    assert any("mystery-pkg" in msg for msg in unk_issues), unk_issues

    # Planted-problem 3: GPL entry without Hafiz + date approval fails allowlist validation.
    bad_allow = tmp_path / "bad-allowlist.yml"
    bad_allow.write_text(
        yaml.safe_dump(
            {
                "packages": [
                    {
                        "package": "evil-gpl-pkg",
                        "ecosystem": "npm",
                        "license": "GPL-3.0",
                        "scope": "runtime",
                        "approved_by": "self-approved",
                        "reason": "Testing rejection",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    allow_errs = check_licenses.validate_allowlist(bad_allow)
    assert any("Hafiz" in msg for msg in allow_errs), allow_errs


# ---------------------------------------------------------------------------
# C3: Narrow Gitleaks allowlist & planted deleted-secret full-history test
# ---------------------------------------------------------------------------
def test_gitleaksignore_strict_fingerprints_and_catches_planted_deleted_secret(tmp_path: pathlib.Path) -> None:
    ignore_file = ROOT / ".gitleaksignore"
    assert ignore_file.is_file(), ".gitleaksignore must exist"
    lines = ignore_file.read_text(encoding="utf-8").splitlines()
    for idx, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        assert idx > 0 and lines[idx - 1].strip().startswith("#"), (
            f".gitleaksignore line {idx + 1} must be preceded by a reason comment naming the commit"
        )
        assert "*" not in stripped, f"Wildcard forbidden in .gitleaksignore line {idx + 1}: {stripped}"
        parts = stripped.split(":")
        assert len(parts) == 4 and len(parts[0]) >= 7, (
            f"Expected <commit>:<file>:<rule>:<line> fingerprint on line {idx + 1}: {stripped}"
        )

    toml_doc = tomllib.loads((ROOT / "deploy" / "qa" / "gitleaks.toml").read_text(encoding="utf-8"))
    allow_cfg = toml_doc.get("allowlist") or {}
    assert not allow_cfg.get("paths"), f"Broad allowlist paths forbidden in gitleaks.toml: {allow_cfg}"
    assert not allow_cfg.get("regexes"), f"Broad allowlist regexes forbidden in gitleaks.toml: {allow_cfg}"

    if not _docker_available():
        pytest.skip("Docker daemon not available for planted gitleaks container self-test")

    versions = _load_versions()
    repo = tmp_path / "leak_repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "qa@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "QA"], cwd=repo, check=True)
    leaked = repo / "leaked.py"
    leaked.write_text('GH_TOKEN = "ghp_' + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + '"\n', encoding="utf-8")
    subprocess.run(["git", "add", "leaked.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "add planted secret"], cwd=repo, check=True)
    # Delete the secret in HEAD so only git history contains it.
    leaked.write_text("CLEAN = True\n", encoding="utf-8")
    subprocess.run(["git", "add", "leaked.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "remove secret"], cwd=repo, check=True)

    scan = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{repo}:/repo:ro",
            versions["GITLEAKS_IMAGE"],
            "git",
            "/repo",
            "--log-opts=--all",
            "--redact",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert scan.returncode != 0, "gitleaks must fail when a secret exists anywhere in git history"


# ---------------------------------------------------------------------------
# C4: Trivy allowlist expiry + SBOM CVE fixture self-test
# ---------------------------------------------------------------------------
def test_trivy_allowlist_valid_and_fails_on_expired_or_missing_reason(tmp_path: pathlib.Path) -> None:
    issues, active_ids = check_trivy_allowlist.validate_trivy_allowlist(
        ROOT / "deploy" / "qa" / "trivy-ignore.yml"
    )
    assert not issues, f"Repo trivy-ignore.yml invalid/expired: {issues}"
    assert isinstance(active_ids, list)

    expired_file = tmp_path / "expired-ignore.yml"
    expired_file.write_text(
        yaml.safe_dump(
            {
                "vulnerabilities": [
                    {
                        "id": "CVE-2024-35195",
                        "target": "requests==2.31.0",
                        "reason": "Expired test allowlist entry",
                        "expires": "2020-01-01",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    exp_issues, _ = check_trivy_allowlist.validate_trivy_allowlist(expired_file)
    assert any("expired" in m.lower() for m in exp_issues), exp_issues

    no_reason_file = tmp_path / "no-reason.yml"
    no_reason_file.write_text(
        yaml.safe_dump(
            {"vulnerabilities": [{"id": "CVE-2024-35195", "target": "pkg", "reason": "", "expires": "2099-01-01"}]}
        ),
        encoding="utf-8",
    )
    reason_issues, _ = check_trivy_allowlist.validate_trivy_allowlist(no_reason_file)
    assert any("reason" in m.lower() for m in reason_issues), reason_issues

    # Synthetic CycloneDX SBOM fixture exists for Trivy CVE detection self-test.
    sbom = json.loads((ROOT / "tests" / "fixtures" / "qa" / "vulnerable-sbom.cdx.json").read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["components"][0]["purl"] == "pkg:pypi/urllib3@1.26.4"


# ---------------------------------------------------------------------------
# ZAP rules & planted High-alert report failure test
# ---------------------------------------------------------------------------
def test_zap_rules_and_report_checker_fail_on_planted_high_alert(tmp_path: pathlib.Path) -> None:
    rules_path = ROOT / "deploy" / "qa" / "zap-rules.tsv"
    assert rules_path.is_file()
    rules_txt = rules_path.read_text(encoding="utf-8")
    assert "10038" in rules_txt  # CSP stays checked
    assert "10035" in rules_txt  # HSTS stays checked

    clean_report = tmp_path / "zap-clean.json"
    clean_report.write_text(
        json.dumps({"site": [{"@name": "https://portal.gai.internal", "alerts": []}]}),
        encoding="utf-8",
    )
    assert check_zap_report.check_report(clean_report) == []

    bad_report = tmp_path / "zap-high.json"
    bad_report.write_text(
        json.dumps(
            {
                "site": [
                    {
                        "@name": "https://portal.gai.internal",
                        "alerts": [
                            {
                                "pluginid": "40012",
                                "alert": "Cross Site Scripting (Reflected)",
                                "riskcode": "3",
                                "riskdesc": "High (Medium)",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    errs = check_zap_report.check_report(bad_report)
    assert any("High" in e or "40012" in e for e in errs), errs


# ---------------------------------------------------------------------------
# C4, C5, C7: Existing G1-G12, CI job names, --quick, and Trivy docs/CI split
# ---------------------------------------------------------------------------
def test_check_sh_and_ci_preserve_existing_gates_and_c4_c5_c7_rules() -> None:
    check_sh = (ROOT / "tools" / "qa" / "check.sh").read_text(encoding="utf-8")
    for expected_gate in (
        "G1 guard tests",
        "G2 fwexpert tests",
        "G3 unit tests",
        "G3a API tests",
        "G3b worker tests",
        "G4 ruff",
        "G4 mypy",
        "G5 shellcheck",
        "G6 compose config",
        "G7 database",
        "G7a worker integration",
        "G7b openbao ACL policy",
        "G8 how-to updated",
        "G9 opa policy tests",
        "G9a observability & promtool alerts",
        "G10 web design guard",
        "G11 web lint, typecheck, unit & build",
        "G12 web E2E, axe & Lighthouse",
        "G13 lockfiles",
        "G14 licenses",
        "G15 gitleaks history",
        "G16 trivy scan",
        "G17 compose E2E & ZAP",
    ):
        assert expected_gate in check_sh, f"Missing gate {expected_gate!r} in check.sh"

    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    jobs = ci["jobs"]
    for existing_job in (
        "quality",
        "openapi-client",
        "web",
        "fwexpert",
        "database",
        "worker-integration",
        "openbao-acl",
        "installer",
        "observability",
    ):
        assert existing_job in jobs, f"Required CI job {existing_job} removed/renamed"

    for new_job in ("lockfiles-and-licenses", "gitleaks", "trivy", "compose-e2e-and-zap"):
        assert new_job in jobs, f"Missing T7 CI job {new_job}"

    ci_raw = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "upload-artifact" in ci_raw
    assert "--ignore-unfixed" in ci_raw
    assert "--ignore-unfixed" in check_sh

    ops_doc = (ROOT / "docs" / "how-to" / "08-operate-the-portal.md").read_text(encoding="utf-8")
    assert "third-party" in ops_doc.lower() and "trivy" in ops_doc.lower()


def test_scan_builds_never_retag_lab_images() -> None:
    """The Trivy gate builds under gai-*:qa-scan, never the lab stack's gai-*:local tags (QA PR #21)."""
    for rel in ("tools/qa/check.sh", ".github/workflows/ci.yml"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        offenders = re.findall(r"docker build[^\n]*-t\s+(gai-[a-z]+:local)\b", text)
        assert not offenders, f"{rel} builds under lab image tags: {offenders}"
        assert "gai-api:qa-scan" in text, f"{rel} lost the qa-scan image tags"


# ---------------------------------------------------------------------------
# Security fix: compiled patched Caddy v2.11.9 binary (empty Trivy allowlist)
# ---------------------------------------------------------------------------
def test_caddy_patched_build_pins_and_compose_args() -> None:
    """deploy/versions.env, Dockerfile, compose, check.sh, and ci.yml pin and pass patched Caddy build args."""
    versions = _load_versions()
    for key in (
        "CADDY_IMAGE",
        "CADDY_GO_IMAGE",
        "XCADDY_VERSION",
        "CADDY_VERSION",
        "CADDY_X_NET_VERSION",
        "CADDY_COMPRESS_VERSION",
    ):
        assert key in versions, f"{key} missing from deploy/versions.env"
        val = versions[key]
        assert val and "latest" not in val.lower(), f"{key} must be an exact pinned version: {val!r}"

    m = re.match(r"^golang:(\d+)\.(\d+)\.(\d+)-alpine$", versions["CADDY_GO_IMAGE"])
    assert m is not None, f"Unexpected CADDY_GO_IMAGE format: {versions['CADDY_GO_IMAGE']!r}"
    assert (int(m.group(1)), int(m.group(2)), int(m.group(3))) >= (1, 27, 5)
    assert versions["CADDY_VERSION"] == "v2.11.9"

    dockerfile = (ROOT / "deploy" / "caddy" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM ${CADDY_GO_IMAGE} AS caddy-build" in dockerfile
    assert "xcaddy@${XCADDY_VERSION}" in dockerfile
    assert 'xcaddy build "${CADDY_VERSION}"' in dockerfile
    assert "golang.org/x/net@${CADDY_X_NET_VERSION}" in dockerfile
    assert "github.com/klauspost/compress@${CADDY_COMPRESS_VERSION}" in dockerfile
    assert "--with" not in dockerfile, "Keep only standard Caddy modules (no extra --with plugins)"
    assert "COPY --from=caddy-build" in dockerfile
    assert "/usr/bin/caddy" in dockerfile
    assert "FROM ${CADDY_IMAGE}" in dockerfile
    assert "apk upgrade --no-cache" in dockerfile

    compose = yaml.safe_load((ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8"))
    build_args = compose["services"]["caddy"]["build"]["args"]
    for key in (
        "CADDY_IMAGE",
        "CADDY_GO_IMAGE",
        "XCADDY_VERSION",
        "CADDY_VERSION",
        "CADDY_X_NET_VERSION",
        "CADDY_COMPRESS_VERSION",
    ):
        assert build_args.get(key) == f"${{{key}}}", f"compose caddy build.args missing {key}"

    for rel in ("tools/qa/check.sh", ".github/workflows/ci.yml"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "CADDY_GO_IMAGE" in text and "XCADDY_VERSION" in text, f"{rel} must pass Caddy build args"
        assert "check_caddy_binary.py" in text, f"{rel} must run check_caddy_binary.py"


def test_trivy_ignore_has_no_caddy_cves_and_empty_allowlist_is_valid(tmp_path: pathlib.Path) -> None:
    """deploy/qa/trivy-ignore.yml has 0 entries and empty vulnerabilities: [] passes allowlist validation."""
    issues, active_ids = check_trivy_allowlist.validate_trivy_allowlist(
        ROOT / "deploy" / "qa" / "trivy-ignore.yml"
    )
    assert not issues, f"trivy-ignore.yml invalid: {issues}"
    assert active_ids == [], f"Expected zero active CVEs after Caddy patched build, got: {active_ids}"

    empty_file = tmp_path / "empty-ignore.yml"
    empty_file.write_text("vulnerabilities: []\n", encoding="utf-8")
    empty_issues, empty_ids = check_trivy_allowlist.validate_trivy_allowlist(empty_file)
    assert empty_issues == []
    assert empty_ids == []

    bad_file = tmp_path / "bad-ignore.yml"
    bad_file.write_text("{}\n", encoding="utf-8")
    bad_issues, _ = check_trivy_allowlist.validate_trivy_allowlist(bad_file)
    assert bad_issues


def test_check_caddy_binary_accepts_patched_and_rejects_vulnerable() -> None:
    """Planted-problem test: check_caddy_binary passes patched buildinfo and fails on vulnerable versions."""
    patched_replace_info = """/usr/bin/caddy: go1.27.5
\tdep\tgithub.com/caddyserver/caddy/v2\tv2.11.9\th1:abc=
\tdep\tgithub.com/klauspost/compress\tv1.20.1
\t=>\tgithub.com/klauspost/compress\tv1.20.2\th1:def=
\tdep\tgolang.org/x/net\tv0.63.0
\t=>\tgolang.org/x/net\tv0.64.0\th1:ghi=
"""
    assert check_caddy_binary.check_caddy_build_info(patched_replace_info, "v2.11.9 h1:abc=") == []

    patched_direct_info = """/usr/bin/caddy: go1.27.6
\tdep\tgithub.com/klauspost/compress\tv1.20.3\th1:def=
\tdep\tgolang.org/x/net\tv0.65.0\th1:ghi=
"""
    assert check_caddy_binary.check_caddy_build_info(patched_direct_info, "v2.11.9") == []

    vuln_go = patched_replace_info.replace("go1.27.5", "go1.27.3")
    errs_go = check_caddy_binary.check_caddy_build_info(vuln_go, "v2.11.9")
    assert any("1.27.5" in e for e in errs_go), errs_go

    vuln_xnet = """/usr/bin/caddy: go1.27.5
\tdep\tgithub.com/klauspost/compress\tv1.20.2\th1:def=
\tdep\tgolang.org/x/net\tv0.60.0\th1:ghi=
"""
    errs_xnet = check_caddy_binary.check_caddy_build_info(vuln_xnet, "v2.11.9")
    assert any("golang.org/x/net" in e for e in errs_xnet), errs_xnet

    vuln_comp = """/usr/bin/caddy: go1.27.5
\tdep\tgithub.com/klauspost/compress\tv1.20.1\th1:def=
\tdep\tgolang.org/x/net\tv0.64.0\th1:ghi=
"""
    errs_comp = check_caddy_binary.check_caddy_build_info(vuln_comp, "v2.11.9")
    assert any("github.com/klauspost/compress" in e for e in errs_comp), errs_comp

    errs_caddy = check_caddy_binary.check_caddy_build_info(patched_replace_info, "v2.11.8")
    assert any("v2.11.9" in e for e in errs_caddy), errs_caddy
