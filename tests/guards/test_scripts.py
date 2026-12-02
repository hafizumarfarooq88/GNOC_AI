"""Guards for scripts/: every GAI job must be a self-explanatory script that runs without AI.

See AGENTS.md, section "Scripts". These tests pass trivially until scripts exist.
"""
import ast
import os
import pathlib
import re
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS = sorted(p for p in (ROOT / "scripts").glob("*.py")) if (ROOT / "scripts").is_dir() else []
INDEX = ROOT / "docs" / "scripts" / "README.md"

PLATFORMS = r"(?:asa-to-fmc|fmc|ftd|asa|ios|nxos|onyx|device|netbox|jira|fcr|gai)"
ACTIONS = ("collect|check|snapshot|sync|poll|record|register|plan|generate|validate|apply|"
           "rollback|migrate|export|import|verify|backup|run|diff|resolve|report")
NAME_RE = re.compile(rf"^(?:{PLATFORMS}-[a-z0-9]+(?:-[a-z0-9]+)*-(?:{ACTIONS})"
                     r"|run-all-[a-z0-9]+(?:-[a-z0-9]+)*)\.py$")
WRITE_ACTIONS = ("-apply.py", "-rollback.py", "-migrate.py")
DOC_SECTIONS = ("Changes firewalls:", "Before running", "Examples")
ids = [p.name for p in SCRIPTS]


@pytest.mark.parametrize("script", SCRIPTS, ids=ids)
def test_name_is_self_explanatory(script):
    assert NAME_RE.match(script.name), (
        f"{script.name}: name scripts <platform>-<subject>-<action>.py (see AGENTS.md 'Scripts')")


@pytest.mark.parametrize("script", SCRIPTS, ids=ids)
def test_is_executable_with_shebang(script):
    assert script.read_text(encoding="utf-8").startswith("#!/usr/bin/env python3"), script.name
    assert os.access(script, os.X_OK), f"{script.name} is not executable (chmod +x)"


@pytest.mark.parametrize("script", SCRIPTS, ids=ids)
def test_docstring_is_a_manual(script):
    doc = ast.get_docstring(ast.parse(script.read_text(encoding="utf-8"))) or ""
    missing = [s for s in DOC_SECTIONS if s not in doc]
    assert not missing, f"{script.name}: docstring is missing {missing}"
    changes = re.search(r"Changes firewalls:\s*(yes|no)", doc, re.I)
    assert changes, f"{script.name}: say 'Changes firewalls: yes' or 'no'"
    if changes.group(1).lower() == "yes":
        assert script.name.endswith(WRITE_ACTIONS), (
            f"{script.name}: only apply/rollback/migrate scripts may change firewalls")
        assert "--execute" in doc, f"{script.name}: firewall-changing scripts need --execute"


@pytest.mark.parametrize("script", SCRIPTS, ids=ids)
def test_listed_in_index(script):
    assert f"`{script.name}`" in INDEX.read_text(encoding="utf-8"), (
        f"{script.name}: add a row to docs/scripts/README.md")


@pytest.mark.parametrize("script", SCRIPTS, ids=ids)
def test_help_runs(script):
    r = subprocess.run([sys.executable, str(script), "--help"], cwd=ROOT,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, f"{script.name} --help failed:\n{r.stderr[-2000:]}"
    for opt in ("--dry-run", "--json"):
        assert opt in r.stdout, f"{script.name} --help does not offer {opt}"


@pytest.mark.parametrize("script", SCRIPTS, ids=ids)
def test_does_not_import_the_agent_layer(script):
    tree = ast.parse(script.read_text(encoding="utf-8"))
    mods = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
    mods += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    bad = [m for m in mods if m == "agents" or m.startswith(("agents.", "gai.agents"))]
    assert not bad, f"{script.name} imports the agent layer {bad}; scripts must run without AI"
