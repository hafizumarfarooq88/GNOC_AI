# WP-10 — Portal Phase 0: platform foundation

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 0 |
| Planned by | Claude |
| Built by | **Antigravity, every task (T1–T9)** |
| Audited and fixed by | Claude, against `docs/qa/QA_AUDIT.md` (B1–B10); Claude fixes code errors and bugs |
| Escalated to Claude | None (record task, reason and date here if Antigravity fails a task or Hafiz asks Claude to build it) |
| Prerequisite | Lab VM resized to 8 vCPU / 32 GB RAM / 200 GB disk (full stack decided 2026-11-15) |
| Exit gate | Section "T10" below, signed by Hafiz |
| Changes firewalls | No |

## What this work package delivers

A GAI server where users sign in with MFA to an (empty) portal over HTTPS, every service is
monitored and backed up, the workflow engine runs a GAI script, and the audit log is
tamper-evident. Every later phase builds on it.

## Order and dependencies

```
T1 (stack: Caddy, Keycloak, Temporal) ─┬─ T3 (API skeleton) ─┬─ T4 (web shell) ─┐
T2 (audit chain migration) ────────────┤                     └─ T6 (worker)  ───┼─ T10 lab gate
T5 (observability) ────────────────────┘                                         │
T7 (CI: web + security gates) ── T8 (backup/restore) ── T9 (docs) ───────────────┘
```

---

## T1 — Stack: Caddy, Keycloak, Temporal, OPA (Antigravity)

**Files:** `deploy/compose.yaml` (new services), `deploy/versions.env` (pinned images),
`deploy/caddy/Caddyfile`, `deploy/keycloak/gai-realm.json` (realm import),
`install.sh` (secrets into OpenBao, databases, health), `bin/gaictl` (doctor checks).

- Caddy terminates TLS for `portal`, `auth` (Keycloak) and `api` on the bind address; internal
  CA by default, ACME or a corporate certificate as options in `gai.env`.
- Keycloak: realm `gai`, client `gai-portal` (public, PKCE) and `gai-api` (confidential);
  groups (PORTAL-PLAN §3, decided 2026-11-15) `gai-engineer`, `gai-senior` (Senior engineer),
  `gai-principal` (Principal engineer), `gai-hod`, `gai-change-manager`, `gai-auditor`,
  `gai-admin`. `gai-senior`, `gai-principal` and `gai-hod` carry the `final-approver`
  permission. Its database is a separate Postgres database.
- Step-up: a Keycloak authentication flow `gai-step-up` (re-enter OTP) whose `acr` value the API
  checks on final approval, immediate changes, NetBox reservations and the kill switch (WP-12, WP-21).
- **Local users first.** No AD, SSO provider, Jira or external MFA service is needed for this
  phase. Users live in Keycloak's own user store:
  `gaictl user-add <name> --role <role> [--email …]` (prints a one-time password, forces a change
  at first login), `gaictl user-list`, `gaictl user-disable <name>`, `gaictl user-reset <name>`
  (password and MFA). The installer creates one `gai-admin` user, its password in OpenBao.
- **MFA built in:** TOTP with any authenticator app (QR code at first login), WebAuthn security
  keys optional. `GAI_PORTAL_MFA=optional|required` in `gai.env`: `optional` is the lab default,
  `required` is mandatory before the production gate (T10 step 6).
- **On-prem AD over LDAPS later (decided 2026-11-15), no code change:** the realm export
  contains a disabled LDAP user-federation provider (`ldaps://`, port 636, `Use Truststore SPI:
  always`, connection pooling, read-only edit mode, periodic changed-users sync) and a
  group-ldap-mapper that maps AD groups named in `gai.env` (`GAI_AD_GROUP_ENGINEER=…` etc.) to
  the GAI groups. `gaictl ldap-test` checks the bind and a user lookup without enabling it.
  Turning it on is Keycloak configuration. Local users remain as break-glass accounts. Entra ID
  (OIDC identity provider) is documented as an alternative, not built.
- Temporal server with Postgres persistence (its own databases), namespace `gai`, Temporal UI
  bound to localhost only (engineers reach it through the portal later).
- OPA server (pinned image) with a `gai` policy bundle loaded from `deploy/opa/`; Release 1
  policies are fixed rules (separation of duties, final-approver roles, immediate-change second
  approver). The API asks OPA `data.gai.approval.allow`; the database triggers stay the last line
  of defence. The policy builder UI is Phase 8.
- All secrets generated into OpenBao, never in `gai.env`.

**Acceptance criteria**
1. Fresh install and `--upgrade` from the current release both end with `gaictl doctor` all OK.
2. `https://portal…` serves a placeholder over TLS; `http://` redirects to HTTPS.
3. A Keycloak user in no GAI group can sign in but gets no role claims.
3a. `gaictl user-add` creates a user who must change the password (and, with
   `GAI_PORTAL_MFA=required`, enrol TOTP) at first login; `user-disable` ends their sessions.
4. Second install run changes nothing (idempotent) and `shellcheck` is clean.

## T2 — Tamper-evident audit log (Antigravity)

**Files:** `db/migrations/versions/0004_audit_chain.py` (0003 is `approval_integrity`, already released), `gai/db.py` (`audit()` computes the
chain), `scripts/gai-audit-chain-verify.py`, `tests/db/test_audit_chain.py`, `docs/database.md`.

- Add `prev_hash` and `row_hash` to `gai.audit_log`. `row_hash = sha256(prev_hash || canonical
  JSON of the row)`. A `BEFORE INSERT` trigger fills both, so no writer can skip it; concurrent
  inserts are serialised by an advisory lock.
- The verify script walks the chain and reports the first broken row; a daily timer runs it.

**Acceptance criteria**
1. Up → down → up migration works; existing rows are chained on upgrade.
2. A row changed by a superuser (in a test database, triggers disabled) is detected by the
   verify script, which exits 1 and names the row.
3. 1,000 concurrent inserts produce a valid chain.

## T3 — API skeleton (Antigravity)

**Files:** `gai/api/` (`app.py`, `auth.py`, `rbac.py`, `audit.py`, `health.py`), `tests/api/`.

- FastAPI app under `/api/v1`. OIDC bearer tokens from Keycloak validated against its JWKS
  (cached, rotated). `require(permission)` dependency; permissions map to roles in one table
  (`gai/api/rbac.py`), so admins can later create custom roles.
- Every non-GET request writes an audit row (`actor_type='user'`, the user's Keycloak name).
- `/api/v1/health` (liveness), `/api/v1/ready` (database, Keycloak, Temporal reachable),
  `/api/v1/me` (user, roles, permissions).
- OpenAPI 3.1 at `/api/v1/openapi.json`; a CI step generates the TypeScript client from it.

**Acceptance criteria**
1. Requests without a token get 401; with a token lacking the permission, 403; each tested per role.
2. Expired, wrongly signed and wrong-audience tokens are rejected (tests with locally signed tokens).
3. No credential, token or password appears in logs (log capture test).

## T4 — Web shell (Antigravity)

**Files:** `web/` (Vite + React 18 + TypeScript, Tailwind CSS v3, shadcn/ui `new-york` on Radix,
Lucide, TanStack Router and Query, generated API client), `web/components.json`,
`web/tailwind.config.ts`, `web/src/styles/globals.css`, `web/src/lib/utils.ts` (`cn()`),
`web/src/lib/status.ts` + `web/src/components/StatusBadge.tsx`, `web/src/styles/ag-grid.css`,
`tools/qa/web-design-guard.sh`, `web/e2e/` (Playwright), `web/package.json` with exact versions and
`package-lock.json`.

The look is fixed by [docs/design/design-system.md](../design/design-system.md) (decision 22): the
Agentic ERP's tokens and `globals.css`, with GAI's `--primary` = deep blue `#045081`. Add shadcn
components only with `npx shadcn@2.3.0 add <component>`.

- Sign-in through Keycloak (OIDC code + PKCE), silent token refresh, sign-out.
- Layout (design system §6): the sticky charcoal top bar with the menus Home, My queue, Changes,
  Devices, IPAM, System (hidden when the role can't use them, greyed with "coming in phase N" until
  their phase), search (Ctrl K), notifications and the role pill; the `max-w-7xl` page container;
  light default with optional dark mode (§7); command palette (Ctrl+K), keyboard-shortcut help (?),
  error and 403 pages, "About" with version and build.
- `StatusBadge` and the one status table (§3), with a word and an icon on every badge.
- AG Grid, Monaco and FullCalendar themes mapped to the tokens, so third-party widgets match.

**Acceptance criteria**
1. Playwright: sign-in, sign-out, token refresh, role-based navigation, 403 page.
2. axe-core: no serious or critical violations on every page, light and dark.
3. Lighthouse performance ≥ 90 on the shell.
4. Design-system checks (design system §9): every API status value has a badge mapping; the
   contrast test passes (text ≥ 4.5:1, non-text ≥ 3:1, light and dark); `web-design-guard.sh`
   fails on `shadcn@latest` or a lost `--primary` override, and runs in `tools/qa/check.sh`.

## T5 — Observability: Prometheus, Grafana, Loki (Antigravity)

**Files:** `deploy/compose.yaml` (Prometheus, Grafana, Loki, OpenTelemetry collector, or the
Apache-licensed alternatives if Hafiz chooses them), `deploy/grafana/` (dashboards),
`deploy/prometheus/alerts.yml`.

- Metrics and logs from every service; API request rate, latency, errors; worker activity;
  job outcomes; backup age; certificate expiry.
- Alerts: service down, API error rate, failed job, backup older than 26 h, audit-chain
  verification failed, certificate expires within 14 days. Delivery by email (Teams in Phase 5).

**Acceptance criteria:** stopping any service raises its alert within 2 minutes; dashboards load
with real data in the lab.

## T6 — Worker and first workflow (Antigravity)

**Files:** `gai/worker/` (`main.py`, `activities.py`, `workflows.py`), `tests/worker/`.

- A Temporal worker whose activity `run_script(name, args)` runs a GAI script with
  `gai.steps.Steps` (the same runner the job scripts use), streams its step lines to Valkey
  (channel per run) and returns the script's JSON result.
- Workflow `ScriptRun` (one activity) used to prove the plumbing with
  `netbox-ip-address-check.py` against the lab NetBox.
- Only scripts on an allowlist can run; arguments are validated by each script's parser
  (`--help` contract), never passed through a shell.

**Acceptance criteria**
1. Killing the worker mid-activity: Temporal retries it on restart and the run completes once.
2. A script not on the allowlist is refused and audited.
3. The step lines arrive on the Valkey channel in order.

## T7 — CI gates for the portal (Antigravity)

**Files:** `.github/workflows/ci.yml`, `tools/qa/check.sh` (new gates), `tests/guards/` (new
guards only; nothing weakened).

- New gates: web lint and type-check, web unit tests, Playwright against a compose stack,
  axe-core, Trivy (images and dependencies, fail on high), gitleaks, licence check (no copyleft
  in `web/` or `gai/` without an allowlist entry), ZAP baseline against the running stack.
- Guard: nothing under `gai/api` or `web/` imports firewall credentials or `gai.secrets`.

**Acceptance criteria:** each gate fails on a planted problem (test branch) and passes on `main`.

## T8 — Backup and restore (Antigravity)

**Files:** `bin/gaictl` (`backup`, `restore`), `docs/operations.md`.

- Backs up Postgres (all GAI, Keycloak, Temporal, NetBox databases), the OpenBao snapshot, the
  Keycloak realm export, `/var/lib/gai-jobs/output`, Caddy certificates. Encrypted, with a
  retention setting; nightly timer.

**Acceptance criteria:** restore on a second VM gives a working portal with the same users,
audit chain intact (T2 verify passes), and NetBox data. RPO 15 min with WAL archiving enabled.

## T9 — Documentation (Antigravity)

- `docs/how-to/01-deploy-gai-on-a-new-vm.md`: the new services, certificates, first admin user.
- New `docs/how-to/08-operate-the-portal.md`: users and roles, MFA reset, certificates, backups,
  restore, monitoring, alerts, what to do when each alert fires.
- `docs/how-to/00-gai-in-plain-words.md`: what the portal is.

## T10 — Lab gate (Hafiz runs; Claude prepares the checklist and audits)

1. Fresh install on a clean VM, then upgrade the existing lab VM: `gaictl doctor` all OK on both.
2. Sign in with MFA as one user per role; each sees exactly its navigation.
3. Kill and restart each container; no data lost; alerts fired and cleared.
4. Restore drill on a second VM; audit chain verifies.
5. ZAP and Trivy reports: no high findings.
6. Extended lab validation (PORTAL-PLAN 8.1): switch the lab to `GAI_PORTAL_MFA=required`; each
   GNOC engineer gets a local user, enrols an authenticator app and uses the portal for two
   weeks; one restore drill from the nightly backup. (Corporate AD/SSO and a production server
   are later tracks, not gates for this phase.)

---

## Kickoff prompt for Antigravity

Start with **T2**: it needs only Postgres, so it can run before the lab VM is resized. T1 waits
for the resize (Prerequisite above). Order after T2: T5, T7, then T1 (after the resize), T3, T4,
T6, T8, T9. For each later task reuse this prompt with the task, branch and plan file changed.

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/README.md`, `docs/workpackages/PORTAL-PLAN.md`,
> `docs/workpackages/WP-10-portal-platform.md`, `docs/design/design-system.md` and
> `docs/qa/QA_AUDIT.md` (sections A, B and B9).
>
> Working model: you build; Claude plans, audits every pull request and fixes bugs. Do not change
> the plan or the scope. If the work package does not answer a question, record it under
> **Blocked** in your plan file and stop.
>
> Work on **WP-10 task T2 only** (tamper-evident audit log), on a new branch
> `wp-10/t02-audit-chain` created from the latest `main`.
>
> 1. Write your implementation plan to `docs/workpackages/plans/WP-10-T02.md`: the files you will
>    touch, the migration (`0004_audit_chain.py`, `down_revision` = `0003_approval_integrity`), the
>    trigger and advisory-lock design, the canonical-JSON rule for `row_hash`, the tests you will
>    write (named), and how you will meet each acceptance criterion. Commit it and **stop**. Wait
>    for approval before writing code.
> 2. After approval: tests first (`tests/db/test_audit_chain.py`, covering all three acceptance
>    criteria, including 1,000 concurrent inserts and a tampered row detected by
>    `scripts/gai-audit-chain-verify.py` with exit code 1), then implement.
> 3. Update `docs/database.md` and the matching `docs/how-to/` guide for the verify script and its
>    daily timer (each command, its purpose, the expected output, what to do if it fails).
> 4. Run `source .venv/bin/activate && tools/qa/check.sh` (the full gate; G7 database must run,
>    not be skipped) until it prints `RESULT: PASS`.
> 5. Open a pull request into `main` with `.github/pull_request_template.md` filled in.
>
> Rules: never edit a released migration; never weaken `tests/guards/`; no secrets, customer
> configs or real IP addresses (use RFC 5737 or private ranges); every new script is runnable by
> hand and named `<platform>-<subject>-<action>.py`. Do not start another task.
