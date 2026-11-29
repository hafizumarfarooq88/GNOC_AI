"""Regression tests: the daily audit-chain check must be able to run as installed.

The T2 timer ran scripts/gai-audit-chain-verify.py on the host with /etc/gai-jobs/jobs.env, which
never set GAI_DATABASE_URL, and Postgres is reachable only on the Docker network. Every run failed
with "GAI_DATABASE_URL is not set". It now runs as root through `gaictl audit-verify` in the
gai-tools container.
"""
from __future__ import annotations

import ast
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
GAICTL = ROOT / "bin" / "gaictl"
UNIT = ROOT / "deploy" / "systemd" / "gai-audit-chain-verify.service"
TOOLS_REQ = ROOT / "deploy" / "tools" / "requirements.txt"
SCRIPT = ROOT / "scripts" / "gai-audit-chain-verify.py"


def _unit_directives() -> dict[str, str]:
    out: dict[str, str] = {}
    for line in UNIT.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith(("#", "[")) and "=" in line:
            key, val = line.split("=", 1)
            out[key] = val
    return out


def test_unit_runs_gaictl_audit_verify_as_root_without_jobs_env() -> None:
    d = _unit_directives()
    assert d["ExecStart"] == "@GAI_ROOT@/bin/gaictl audit-verify"
    # gaictl needs root (stack secrets, Docker); a User= line would make every run fail.
    assert "User" not in d
    # jobs.env never carried GAI_DATABASE_URL; the unit must not depend on it.
    assert "EnvironmentFile" not in d
    assert "GAI_DATABASE_URL" not in UNIT.read_text(encoding="utf-8")


def test_gaictl_audit_verify_runs_in_tools_container_with_host_anchor() -> None:
    text = GAICTL.read_text(encoding="utf-8")
    body = text.split("cmd_audit_verify() {", 1)[1].split("\n}\n", 1)[0]
    assert "compose --profile tools run --rm -T" in body
    assert "-e PYTHONPATH=/gai" in body
    assert '-v "$GAI_JOBS:$GAI_JOBS"' in body
    assert 'GAI_AUDIT_ANCHOR_FILE="$AUDIT_ANCHOR_FILE"' in body
    assert "scripts/gai-audit-chain-verify.py" in body
    assert 'AUDIT_ANCHOR_FILE="$GAI_JOBS/audit-chain-anchor.json"' in text
    assert re.search(r"^\s+audit-verify\)\s+require_root; cmd_audit_verify \"\$@\" ;;$", text, re.M)


def test_gaictl_help_lists_audit_verify() -> None:
    res = subprocess.run(["bash", str(GAICTL), "--help"], capture_output=True, text=True, check=True)
    assert "audit-verify" in res.stdout


def test_doctor_checks_recent_successful_audit_verify() -> None:
    text = GAICTL.read_text(encoding="utf-8")
    doctor = text.split("cmd_doctor() {", 1)[1].split("\n}\n", 1)[0]
    assert "audit_verify_recent_ok" in doctor
    fn = text.split("audit_verify_recent_ok() {", 1)[1].split("\n}\n", 1)[0]
    assert "ExecMainStatus" in fn
    assert "26 * 3600" in fn


def test_installer_runs_audit_check_once_after_enabling_timers() -> None:
    text = (ROOT / "install.sh").read_text(encoding="utf-8")
    setup = text.split("setup_automation() {", 1)[1].split("\n}\n", 1)[0]
    assert "systemctl start gai-audit-chain-verify.service" in setup
    assert setup.index("enable --now") < setup.index("systemctl start gai-audit-chain-verify.service")


def test_lab_user_timers_no_longer_install_audit_check() -> None:
    text = (ROOT / "deploy" / "systemd" / "user" / "install-timers.sh").read_text(encoding="utf-8")
    m = re.search(r"^timers=\((.*)\)$", text, re.M)
    assert m and "gai-audit-chain-verify" not in m.group(1)
    assert "retired=(gai-audit-chain-verify)" in text
    assert not (ROOT / "deploy" / "systemd" / "user" / "gai-audit-chain-verify.service").exists()


def _third_party_imports(path: pathlib.Path, seen: set[pathlib.Path]) -> set[str]:
    """Top-level third-party modules imported by path and, recursively, by the gai modules it uses."""
    if path in seen:
        return set()
    seen.add(path)
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names = [node.module]
        for name in names:
            top = name.split(".")[0]
            if top == "gai":
                mod = ROOT / (name.replace(".", "/") + ".py")
                pkg = ROOT / name.replace(".", "/") / "__init__.py"
                for cand in (mod, pkg):
                    if cand.exists():
                        found |= _third_party_imports(cand, seen)
            elif top not in sys.stdlib_module_names and top != "__future__":
                found.add(top)
    return found


def _req_names(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and not line.startswith("--hash="):
            name, sep, ver = line.partition("==")
            if sep:
                clean_ver = ver.rstrip("\\").strip().split()[0]
                out[re.sub(r"\[.*\]", "", name).lower()] = clean_ver
    return out


def test_tools_image_has_every_package_the_verify_script_imports() -> None:
    """The gai-tools image lacked pydantic, so the script could not even import gai.db there."""
    imports = _third_party_imports(SCRIPT, set())
    assert "pydantic" in imports and "psycopg" in imports
    tools = _req_names(TOOLS_REQ.read_text(encoding="utf-8"))
    missing = {m for m in imports if m.lower() not in tools}
    assert not missing, f"deploy/tools/requirements.txt is missing {missing}"
    # Same pins as pyproject.toml, so the container runs what the tests ran.
    project = _req_names("\n".join(tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]))
    for name in imports:
        if name.lower() in project:
            assert tools[name.lower()] == project[name.lower()], name
