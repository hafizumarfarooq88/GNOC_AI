# AGENTS.md — rules for coding agents (Antigravity CLI and others)

You are working on **GAI (GNOC AI Agent)**. Read `CLAUDE.md` too: its rules apply to you in full.
This file adds how *you* work in this repo. If anything here conflicts with a work package, stop
and ask; do not pick one yourself.

## How work reaches you

- **Follow `docs/workpackages/WORKFLOW.md`.** Since 2026-12-31 you research and plan each new
  project independently of Claude (write your report where the prompt says, without reading
  Claude's report first), then compare plans with Claude. Claude writes the final plan and leads.
  You build every task, with your own aggressive QA, bug and code fixes, and you run the security
  scans, pen tests and hardening. Claude then does its own independent QA and security review.
- **Use the specialist roles** in `.agents/skills/` (for example `qa-engineer`,
  `security-pentester`, `network-lab-test-engineer`) for the matching part of each task.
- You may log in to the PNETLab lab devices named in the prompt to test GAI and its scripts. Never
  connect to any other device. Back up a device before changing it and restore it afterwards.
- Claude writes each work package in `docs/workpackages/WP-NN-*.md`. Do **only** the tasks in the
  work package you were given, in the order listed. Each task has: goal, files, interface,
  tests and acceptance criteria. Acceptance criteria are the definition of done.
- When the work package is silent on a detail, choose the simplest option that meets the
  acceptance criteria and record the choice in the PR description under **Decisions I made**.
- When the work package is wrong or impossible (an API does not behave as described, a test
  cannot pass), **stop that task**, write what you found under **Blocked** in the PR
  description, and continue with the next task that does not depend on it.

## Workflow (every task)

1. Branch from `main`: `wp-NN/tNN-short-name` (for example `wp-01/t03-fmc-inventory`).
2. **Plan first.** Write the implementation plan to `docs/workpackages/plans/WP-NN-TNN.md` and
   commit it as the branch's first commit. If the kickoff prompt says "wait for approval", stop
   there until Claude approves; if it says "proceed", continue straight away (Claude reviews the
   plan in the audit alongside the code).
3. Write the tests first, from the acceptance criteria. Then the code.
4. Run `tools/qa/check.sh`. Every gate must say PASS (or SKIP only for G7 when Docker is not
   running on your machine). Never weaken, skip, delete or mark-xfail a test or a guard to make
   it pass.
5. One task = one commit series = one pull request into `main`. Never push to `main` directly.
   Never force-push a branch that has review comments.
6. Fill in the PR template in `.github/pull_request_template.md` completely, including the pasted
   `check.sh` summary.

## CI minutes

This private repository has a 2,000-minute/month free GitHub Actions budget (`docs/qa/ci-minutes.md`).
To avoid burning it on draft iterations:

- **Open every PR as a DRAFT** (`gh pr create --draft`). Heavy CI jobs skip while a PR is a draft.
- **Run `tools/qa/check.sh` locally before pushing** (or `--quick` when Docker is unavailable), so
  CI is never used as a debug loop.
- **Push once per logical step**, not per tiny fix.
- **Leave the PR in draft** for the auditor. Claude marks the PR ready (`gh pr ready`) only after
  the local audit passes, which triggers the heavy CI jobs once.

## Hard rules (a PR that breaks one is rejected without review)

- **No LLM in the deterministic path.** Nothing under `fwexpert/`, `gai/fmc`, `gai/asa`,
  `gai/ftd`, `gai/fpa`, `gai/collectors`, `gai/ipam_sync` may import or call any LLM library or
  endpoint. `tests/guards` enforces this.
- **Collectors are read-only.** Code under `gai/collectors`, `gai/fmc`, `gai/asa` must never
  POST/PUT/PATCH/DELETE to a firewall or FMC, enter config mode, or deploy. The only exception is
  the FMC token request inside `fwexpert`. A line that must write (none are expected in WP-01)
  needs `# qa: allow-write <reason>` and is reviewed by Claude.
- **`fwexpert/` is frozen.** Do not edit it. Wrap it from `gai/`. If a wrapper is impossible
  without a change, stop and report it under **Blocked**.
- **Never edit a released migration** (`db/migrations/versions/0001_*` and any merged one).
  Schema changes are new Alembic revisions with a working `downgrade()`.
- **State `gai_api` grants on every new table or view.** Every migration that adds a table or
  view in schema `gai` must declare the exact `gai_api` grants it needs (with matching revokes in
  `downgrade()`) and update `EXPECTED_GAI_API_TABLE_PRIVILEGES` in `tests/db/test_api_role.py`.
  Never use `ALTER DEFAULT PRIVILEGES`.
- **No secrets, no customer data.** No passwords, tokens, real hostnames, real IPs or real
  configs in code, tests, fixtures, docs, commit messages or logs. Use `192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24` and `*.example.com`. Recorded FMC/ASA outputs must be
  sanitized with `tools/qa/sanitize_fixture.py` (WP-01 T2 creates it) before committing.
- **Credentials only through `gai.secrets` (write-only exception in `gai.integrations.secret_sink`).**
  Never read OpenBao, `/run/gai` or `gai.env` directly, never print or log a credential, never put
  one in a URL or exception message. The sole write-only exception is `gai/integrations/secret_sink.py`
  writing `secret/data/gai/creds/ticketing-*` via `BAO_API_WRITE_TOKEN_FILE` (`create`/`update`
  capabilities only); `gai/api` must never import `gai.secrets`.
- **Adding a ticketing provider:** Implement `gai.ticketing.base.TicketingProvider` in a new subpackage
  under `gai/ticketing/<provider>/` and register it in `gai/ticketing/__init__.py`. Code outside
  `gai/ticketing/` and `scripts/` must only talk to `gai.ticketing.base` (`list_providers`,
  `get_provider`, and neutral `STANDARD_FCR_FIELDS`), enforced by `tests/guards/test_ticketing_boundary.py`.
- **Do not touch the installed stack.** Never run `install.sh`, `gaictl`, `docker compose`
  against `/opt/gai`, or anything with `sudo`, unless the task says so. Develop in your own
  clone (for example `~/dev/gnoc_ai`).
- **No new dependency** without pinning it (`==`) in `pyproject.toml` and naming it in the PR
  under **New dependencies** with its licence. Copyleft (GPL/AGPL) dependencies need Hafiz's
  approval first.
- **Don't change** `install.sh`, `bin/gaictl`, `deploy/`, `.github/`, `tools/qa/`, `tests/guards/`,
  `AGENTS.md` or `CLAUDE.md` unless the task names that file.

## Scripts: runnable without AI, named so anyone understands them

GAI must keep working if AI is ever not allowed in production. Every job GAI does — collect,
check, plan, generate, apply, validate, roll back — is a standalone script in `scripts/` that
an engineer can run by hand. The agents only call these scripts; they never hold logic the
scripts don't have. `tests/guards/test_scripts.py` enforces the rules below.

- **One job per script**, in `scripts/`, executable, `#!/usr/bin/env python3`. The script is a
  thin wrapper: argument parsing and a call into the `gai/` library, where the logic and tests live.
- **Name = `<platform>-<subject>-<action>.py`**, lowercase words joined by hyphens:
  - *platform*: `fmc`, `ftd`, `asa`, `asa-to-fmc` (migration), `netbox`, `jira`, `fcr`
    (the request itself), `gai` (the platform), or `run-all-…` for a script that runs others.
  - *subject*: what it works on, in full words — `static-nat`, `network-objects`,
    `network-object-groups`, `access-rules`, `running-config`, `license`.
  - *action*, from this list only: `collect`, `check`, `snapshot`, `sync`, `poll`, `record`,
    `register`, `plan`, `generate`, `validate`, `apply`, `rollback`, `migrate`, `export`, `import`.
  - Good: `fmc-license-check.py`, `asa-to-fmc-static-nat-migrate.py`,
    `fmc-access-rules-apply.py`. Bad: `step5a.py`, `collector.py`, `fmc_utils.py`, `do_it.py`.
  - The name says whether it changes a firewall: only `apply`, `rollback` and `migrate` may, and
    those scripts default to `--dry-run` and need `--execute` to make a change.
- **`--help` is the manual.** The module docstring (shown by `--help`) has four parts:
  what it does in one sentence, **Changes firewalls: yes/no**, **Before running** (what must
  exist first), and **Examples** with at least one full command line.
- **Inputs and outputs are files or the database, never a conversation.** Anything an agent would
  normally pass in (for example an FCR's parsed intent) can be given as a JSON or YAML file with
  `--input FILE`, and every result can be saved with `--output FILE`.
- **Indexed.** Each script has a row in `docs/scripts/README.md` (same PR).

## Code standards

- Python 3.12, package `gai/` (created in WP-01 T1). Type hints on every public function;
  `mypy gai` and `ruff check` must pass with the config in `pyproject.toml`.
- Data crossing a module boundary is a Pydantic v2 model or a `TypedDict`, never a bare dict.
- Every script supports `--dry-run` and `--json` and returns exit code
  0 = success, 1 = failure, 2 = partial (some devices failed). `--json` prints exactly one JSON
  document on stdout; human messages go to stderr.
- Network calls have timeouts and bounded retries. One failing device never stops a run over
  many devices; it is reported in the result.
- Every script that connects to an FMC or ASA holds that device's lock (`gai.locks.device_lock`)
  for the whole session and opens the connection with `with`, so the FMC token is revoked and
  the ASA SSH session closed on success, on error and on cancellation (SIGTERM).
- Logging via `logging`, through `gai.logging.get_logger()`, which redacts secrets. Never call
  `logging.basicConfig()` or add handlers yourself: scripts get logging set up by
  `gai.script_common.run()` (`configure_logging`), which redacts every line on stderr, tracebacks
  and third-party libraries included.
- Credentials only as `gai.secrets.Credential` (created by a provider). Never copy a password
  into a dict, model, result, JSON document or exception message; pass the `Credential` itself.
- Database writes go through `gai.db` and run in one transaction per device; every collector
  run writes one `audit_log` row (`actor_type='system'`).
- Tests use recorded responses (fixtures) and must pass offline. Live tests against the lab are
  marked `@pytest.mark.lab` and skipped unless `GAI_LAB=1`.

## Commands

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"            # after WP-01 T1
tools/qa/check.sh                  # every gate; needs Docker for the database gate
tools/qa/check.sh --quick          # without the database gate
pytest -q tests/unit -k fmc        # one area
GAI_LAB=1 pytest -q -m lab         # live lab tests (Hafiz's lab only)
```
