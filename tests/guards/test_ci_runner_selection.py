"""Every CI job takes its machine from the GAI_CI_RUNNER repository variable (how-to 12).

Unset, jobs run on GitHub's ubuntu-24.04 machines; set to the self-hosted label, they all move to the
runner VM. A job with a hard-coded runner would silently stay behind (or burn GitHub minutes).
"""
from __future__ import annotations

import pathlib

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
EXPECTED = "${{ vars.GAI_CI_RUNNER || 'ubuntu-24.04' }}"


def test_every_ci_job_uses_the_runner_variable() -> None:
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    jobs = ci["jobs"]
    assert jobs, "ci.yml has no jobs"
    wrong = {name: job.get("runs-on") for name, job in jobs.items() if job.get("runs-on") != EXPECTED}
    assert not wrong, f"jobs must use runs-on: {EXPECTED}; fix: {wrong}"


def test_ci_needs_no_sudo_when_tools_are_preinstalled() -> None:
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for line in text.splitlines():
        if "sudo " in line:
            assert "command -v" in line and "||" in line, f"unconditional sudo breaks the runner: {line.strip()}"
