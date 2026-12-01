"""Guards enforcing CI Actions minutes budget rules in .github/workflows/ci.yml."""
from __future__ import annotations

import pathlib

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"

HEAVY_JOBS = (
    "compose-e2e-and-zap",
    "restore-roundtrip",
    "trivy",
    "load-test",
    "worker-integration",
    "openbao-acl",
    "observability",
    "installer",
)

LIGHT_JOBS = (
    "openapi-client",
    "web",
    "database",
    "lockfiles-and-licenses",
)


def _load_ci() -> dict[object, object]:
    loaded = yaml.safe_load(CI_PATH.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict), "ci.yml must parse as a YAML mapping"
    return loaded


def _get_triggers(ci: dict[object, object]) -> dict[str, object]:
    # PyYAML uses YAML 1.1 where unquoted `on:` parses as boolean True.
    triggers = ci.get("on", ci.get(True))
    assert isinstance(triggers, dict), "ci.yml must define an `on` trigger mapping"
    return {str(k): v for k, v in triggers.items()}


def test_ci_triggers_remove_push_and_add_schedule_and_dispatch() -> None:
    ci = _load_ci()
    triggers = _get_triggers(ci)

    assert "push" not in triggers, "push trigger must be removed to avoid re-running CI on main merges"
    assert "pull_request" in triggers, "pull_request trigger is required"
    pr_cfg = triggers["pull_request"]
    assert isinstance(pr_cfg, dict), "pull_request trigger must configure event types"
    assert set(pr_cfg.get("types") or []) >= {
        "opened",
        "synchronize",
        "reopened",
        "ready_for_review",
    }

    assert "schedule" in triggers, "weekly schedule trigger is required as full safety net"
    sched = triggers["schedule"]
    assert isinstance(sched, list) and len(sched) >= 1
    assert any(isinstance(item, dict) and item.get("cron") == "0 3 * * 1" for item in sched), (
        "schedule must run weekly on Monday at 03:00 UTC (0 3 * * 1)"
    )

    assert "workflow_dispatch" in triggers, "workflow_dispatch trigger is required for manual full runs"


def test_ci_concurrency_cancels_in_progress_pr_runs() -> None:
    ci = _load_ci()
    conc = ci.get("concurrency")
    assert isinstance(conc, dict), "top-level concurrency block is required"
    assert conc.get("cancel-in-progress") is True, "concurrency must set cancel-in-progress: true"
    group = str(conc.get("group") or "")
    assert "github.event.pull_request.number" in group and "github.ref" in group, (
        f"concurrency group must scope by PR number or ref, got: {group!r}"
    )


def test_ci_changes_job_exists_with_required_outputs_and_diff() -> None:
    ci = _load_ci()
    jobs = ci.get("jobs")
    assert isinstance(jobs, dict)
    assert "changes" in jobs, "`changes` path-filter job is required"
    changes = jobs["changes"]
    assert isinstance(changes, dict)

    outputs = changes.get("outputs")
    assert isinstance(outputs, dict)
    for flag in ("docs_only", "fwexpert", "restore", "deps", "load"):
        assert flag in outputs, f"`changes` job must output {flag!r}"

    steps = changes.get("steps")
    assert isinstance(steps, list) and steps
    checkout_steps = [s for s in steps if isinstance(s, dict) and str(s.get("uses", "")).startswith("actions/checkout@")]
    assert checkout_steps, "`changes` job must use actions/checkout"
    assert (checkout_steps[0].get("with") or {}).get("fetch-depth") == 0, (
        "`changes` checkout must set fetch-depth: 0 for git diff base...head"
    )

    raw_runs = "\n".join(str(s.get("run", "")) for s in steps if isinstance(s, dict))
    assert "git diff --name-only" in raw_runs, "`changes` job must run git diff --name-only"


def test_ci_heavy_jobs_skip_drafts_and_docs_only_but_always_run_on_schedule_or_dispatch() -> None:
    ci = _load_ci()
    jobs = ci.get("jobs")
    assert isinstance(jobs, dict)

    for job_name in HEAVY_JOBS:
        assert job_name in jobs, f"Missing heavy job {job_name!r}"
        job = jobs[job_name]
        assert isinstance(job, dict)
        cond = str(job.get("if") or "")
        assert cond, f"Heavy job {job_name!r} must have an `if:` condition"
        assert "draft" in cond, f"Heavy job {job_name!r} `if:` must check draft PR state: {cond!r}"
        assert "schedule" in cond and "workflow_dispatch" in cond, (
            f"Heavy job {job_name!r} `if:` must always allow schedule and workflow_dispatch: {cond!r}"
        )
        assert "docs_only" in cond, f"Heavy job {job_name!r} `if:` must skip when docs_only: {cond!r}"
        needs = job.get("needs")
        assert needs == "changes" or (isinstance(needs, list) and "changes" in needs), (
            f"Heavy job {job_name!r} must depend on `changes`"
        )

    assert "needs.changes.outputs.restore" in str(jobs["restore-roundtrip"]["if"])
    assert "needs.changes.outputs.deps" in str(jobs["trivy"]["if"])
    assert "needs.changes.outputs.load" in str(jobs["load-test"]["if"])


def test_ci_fwexpert_light_jobs_and_gitleaks_conditions() -> None:
    ci = _load_ci()
    jobs = ci.get("jobs")
    assert isinstance(jobs, dict)

    fw_cond = str(jobs["fwexpert"].get("if") or "")
    assert "needs.changes.outputs.fwexpert" in fw_cond
    assert "schedule" in fw_cond and "workflow_dispatch" in fw_cond

    for job_name in LIGHT_JOBS:
        assert job_name in jobs, f"Missing light job {job_name!r}"
        cond = str(jobs[job_name].get("if") or "")
        assert "docs_only" in cond, f"Light job {job_name!r} must skip when docs_only: {cond!r}"
        assert "schedule" in cond and "workflow_dispatch" in cond, (
            f"Light job {job_name!r} must always run on schedule/workflow_dispatch: {cond!r}"
        )
        assert "draft" not in cond, f"Light job {job_name!r} must still run on draft PRs: {cond!r}"

    for always_job in ("quality", "gitleaks"):
        always_cond = str(jobs[always_job].get("if") or "")  # type: ignore[union-attr]
        assert not always_cond, f"{always_job} must run on every event (its guards read docs): {always_cond!r}"

    gitleaks_job = jobs["gitleaks"]
    assert isinstance(gitleaks_job, dict)
    gitleaks_cond = str(gitleaks_job.get("if") or "")
    assert "docs_only" not in gitleaks_cond, "gitleaks must always run even on docs_only PRs"
    assert "draft" not in gitleaks_cond, "gitleaks must always run even on draft PRs"
