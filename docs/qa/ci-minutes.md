# GitHub Actions CI Minutes & Job Schedule

This private repository uses GitHub's free tier of **2,000 Actions minutes per month**. In November
we exhausted all 2,000 minutes across 51 `pull_request` runs and 22 `push` runs to `main` because
every PR push and every merge re-ran all 15 jobs (~60 billed minutes per full run).

`.github/workflows/ci.yml` keeps every gate intact while gating expensive jobs on PR readiness and
changed paths, and dropping redundant `push` runs on `main`.

## Measured cost per job

| Job | Billed minutes (approx.) | Category |
| --- | --- | --- |
| `compose-e2e-and-zap` | 22 min | Heavy (Playwright E2E + OWASP ZAP) |
| `restore-roundtrip` | 11 min | Heavy (path-filtered: `restore`) |
| `trivy` | 9 min | Heavy (path-filtered: `deps`) |
| `quality` | 2.8 min | Light (`tools/qa/check.sh --quick`) |
| `web` | 2.8 min | Light (lint, unit, build, Playwright, axe, Lighthouse) |
| `database` | 2 min | Light (Alembic + `tests/db`) |
| `worker-integration` | 1.9 min | Heavy (Temporal kill-restart) |
| `openapi-client`, `fwexpert`, `openbao-acl`, `installer`, `observability`, `lockfiles-and-licenses`, `gitleaks`, `load-test` | ~1 min each | Mixed (`fwexpert` / `load-test` path-filtered) |
| **Full run total** | **~60 min** | All 15 jobs |

## Which job runs when

### Triggers and concurrency

- **`pull_request`** (`opened`, `synchronize`, `reopened`, `ready_for_review`): runs the `changes`
  job first (`git diff --name-only <base>...<head>`), then runs matching jobs.
- **No `push` trigger on `main`**: `main` only receives merges from PRs that already passed CI.
- **Concurrency**: grouped by `ci-<pr-number>` (or ref) with `cancel-in-progress: true`, so pushing
  a new commit cancels any older in-progress run for the same PR.
- **Weekly `schedule` (`0 3 * * 1`, Monday 03:00 UTC) and `workflow_dispatch`**: run **every** job
  unconditionally as a full safety net (including `trivy` against newly published CVEs).

### Job matrix

| Job(s) | Draft PR (code) | Docs-only PR (`docs/**`, `*.md`) | Ready PR (`draft == false`) | Weekly / Manual |
| --- | --- | --- | --- | --- |
| `gitleaks` | Runs | Runs (docs can leak secrets) | Runs | Runs |
| `quality` | Runs | Runs (its guards read the how-to guides and AGENTS.md) | Runs | Runs |
| `openapi-client`, `web`, `database`, `lockfiles-and-licenses` | Runs | Skips | Runs | Runs |
| `fwexpert` | Runs only if `fwexpert/**` changed | Skips (unless `fwexpert/*.md`) | Runs only if `fwexpert/**` changed | Runs |
| `compose-e2e-and-zap`, `worker-integration`, `openbao-acl`, `observability`, `installer` | Skips | Skips | Runs | Runs |
| `restore-roundtrip` | Skips | Skips | Runs only if `restore` paths changed | Runs |
| `trivy` | Skips | Skips | Runs only if `deps` paths changed | Runs |
| `load-test` | Skips | Skips | Runs only if `load` paths changed | Runs |

### Path-filter groups (`changes` job)

- **`docs_only`**: true only when every changed file is under `docs/` or ends in `.md`.
- **`fwexpert`**: anything under `fwexpert/`.
- **`restore`**: `deploy/**`, `db/**`, `install.sh`, `bin/gaictl`, `tools/qa/ci-restore-test.sh`,
  `gai/backup/**`, `gai/db.py`, `gai/metrics_textfile.py`, `scripts/gai-audit-chain-verify.py`.
- **`deps`**: any `requirements*.txt`, `requirements*.in`, `pyproject.toml`, `web/package*.json`,
  any `Dockerfile*`, `deploy/versions.env`, `deploy/compose/**`.
- **`load`**: `gai/api/**`, `db/**`, `gai/**/read_store*`, `tools/qa/ci-load-test.sh`,
  `tests/load/**`.

## Expected monthly budget

- **Draft pushes** (light jobs only): ~9–10 min per push.
- **Ready-for-review pass** (marked ready once after local audit): ~28–48 min depending on which
  path-filtered heavy jobs match.
- **Per task total**: **about 40–70 minutes** (down from ~180–240 minutes previously).
- **Weekly safety net**: 4 × ~60 min = ~240 min/month.
- **Monthly total** (at ~15–20 tasks/month): **about 1,000–1,300 minutes/month**, leaving headroom
  under the 2,000-minute limit.

## Workflow for builders and auditors

1. Builder runs `tools/qa/check.sh` locally, pushes once per logical step, and opens the PR as a
   **DRAFT** (`gh pr create --draft`).
2. Auditor (Claude) reviews and runs `tools/qa/check.sh` locally, then marks the PR ready
   (`gh pr ready`) once the audit passes — triggering the heavy CI jobs once before merge.
