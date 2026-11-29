# WP-10 — Portal Phase 0: platform foundation

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 0 |
| Planned by | Claude |
| Built by | **Antigravity, every task (T1–T9, T11, T12)** |
| Audited and fixed by | Claude, against `docs/qa/QA_AUDIT.md` (B1–B10); Claude fixes code errors and bugs |
| Escalated to Claude | None (record task, reason and date here if Antigravity fails a task or Hafiz asks Claude to build it) |
| Prerequisite | Lab VM resized to 8 vCPU / 32 GB RAM / 200 GB disk (full stack decided 2026-11-15) |
| Exit gate | Section "T10" below, signed by Hafiz |
| Changes firewalls | No |

## What this work package delivers

A GAI server where users sign in with MFA to an (empty) portal over HTTPS, every service is
monitored and backed up, the workflow engine runs a GAI script, and the audit log is
tamper-evident. Every later phase builds on it. An admin can also connect GAI to a ticketing
system (Jira Cloud first) on the Admin console's External Integrations page and prove the
connection works (T11, added 2026-11-28); nothing reads or writes tickets yet.

## Order and dependencies

```
T1 (stack: Caddy, Keycloak, Temporal) ─┬─ T3 (API skeleton) ─┬─ T4 (web shell) ─┐
T2 (audit chain migration) ────────────┤                     └─ T6 (worker)  ───┼─ T10 lab gate
T5 (observability) ────────────────────┘                                         │
T7 (CI: web + security gates) ── T8 (backup/restore) ── T9 (docs) ───────────────┤
T3 ── T12 (least-privilege database account for the API) ──┐                    │
T3 + T4 + T6 + T12 ── T11 (Admin console: External Integrations, Jira Cloud) ────┘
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
- Guard: nothing under `gai/api` or `web/` imports firewall credentials or `gai.secrets`. The one
  exception is `gai.integrations.secret_sink` (write-only, T11), which `gai/api` may import.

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
- `docs/how-to/08-operate-the-portal.md`, sections "External Integrations" and "Connect Jira
  Cloud" (T11): what each card means, create the API token, fill in the page, run the check, what each failed check means, replace an expiring token.

## T12 — Least-privilege database account for the API (Antigravity)

Added 2026-11-29 from the T3 audit (`docs/qa/audits/WP-10-T03.md`, finding F6). **Build it before
T11**, the first task in which the API saves data.

**Why:** the API connects to Postgres as `gai`, the owner of the `gai` schema. An owner can run
`ALTER TABLE … DISABLE TRIGGER`, `TRUNCATE` or `DROP`, so a bug or a compromise of the API, the
first network-facing service with database access, could switch off the rules that make the
audit log append-only and approved plans unchangeable (migrations 0003, 0004). The API gets its
own account that can only do what its endpoints need. Migrations and the scripts keep using `gai`.

**Files:** `install.sh` (database setup), `deploy/lib.sh` (new secret), `deploy/compose/docker-compose.yml`
(the `api` service), `db/migrations/versions/00NN_api_role_grants.py` (next free number,
`down_revision` = current head), `bin/gaictl` (doctor check), `tests/db/test_api_role.py`,
`tests/unit/test_portal_stack_config.py`, `docs/database.md`, `docs/how-to/08-operate-the-portal.md`.

- **Login role:** the installer creates `gai_api` (`LOGIN`, `NOSUPERUSER`, `NOCREATEDB`,
  `NOCREATEROLE`, `NOINHERIT`, `NOBYPASSRLS`) next to the existing roles, with a new generated
  secret `GAI_API_DB_PASSWORD` in OpenBao (same pattern as `GAI_DB_PASSWORD`). On `--upgrade` an
  existing install gets the role and the secret; re-running changes nothing.
- **Grants, in a migration** (run as `gai`, so it grants and never creates roles; it stops with a
  clear message if `gai_api` doesn't exist yet): `USAGE` on schema `gai`; `SELECT` on the existing
  tables and views; `INSERT` on `gai.audit_log` and `USAGE` on the sequences that insert needs.
  Nothing else: no `UPDATE`, `DELETE`, `TRUNCATE`, `TRIGGER`, `REFERENCES`, no `CREATE` on the
  schema, never the owner of anything. `downgrade()` revokes them.
- **Rule for every later migration** (added to `docs/database.md` and `AGENTS.md`): a migration
  that adds a table states the `gai_api` grants it needs, explicitly; no `ALTER DEFAULT
  PRIVILEGES`. `tests/db/test_api_role.py` compares the role's actual privileges on every table
  in schema `gai` with an expected table kept in that test, so a new table without a decision, or
  a grant nobody asked for, fails the test.
- **The API uses it:** the `api` service's `GAI_DATABASE_URL` uses `gai_api` and
  `GAI_API_DB_PASSWORD`. The `gai` password is no longer given to the `api` container.
- **`gaictl doctor`:** new check "API database account is least-privilege": `gai_api` exists, is
  not a superuser and owns nothing.

**Acceptance criteria**
1. Connected as `gai_api`, a test can `SELECT` from the tables and `INSERT` an audit row (the
   chain trigger still fills `prev_hash` and `row_hash`), and is refused for `UPDATE` / `DELETE` /
   `TRUNCATE` on `audit_log`, `ALTER TABLE … DISABLE TRIGGER`, `CREATE TABLE`, `DROP`, and writing
   to an approved plan.
2. The privilege test fails if a table in `gai` has no entry in the expected grants, or if
   `gai_api` has a privilege the table doesn't list.
3. Fresh install and `--upgrade` both end with `gaictl doctor` all OK, `/api/v1/ready` reports
   `database: ok`, and the `api` container's environment has no `GAI_DB_PASSWORD`.
4. Migration up → down → up works; running the installer twice changes nothing; `shellcheck`
   clean.

## T11 — Admin console: External Integrations and Jira Cloud connection setup (Antigravity)

Added 2026-11-28 (PORTAL-PLAN §11 items 23 and 24). **Scope:** the Admin console under System →
Admin; its **External Integrations** page, with every external system GAI uses grouped by kind;
a **ticketing provider framework** so other ticketing tools (ServiceNow and others) can be added
later as packages; and the first provider, **Jira Cloud**, where an admin enters, saves and tests
the connection through its REST API. **Out of scope (WP-13, deferred):** creating FCRs
from tickets, polling, webhooks, status write-back, comments and attachments. T11 only reads from
Jira, and only to prove the settings work.

**Depends on:** T3 (API), T4 (web shell), T6 (worker; the check runs as a script), T12 (the API's
least-privilege database account; T11 grants `gai_api` exactly the writes it needs on its new tables).

**Files:**
- `db/migrations/versions/00NN_integration_settings.py`: the next free revision at build time,
  `down_revision` = the current head (if WP-11 T1 has not merged yet, this is `0005` and WP-11 T1
  takes the next number).
- `gai/integrations/settings.py` (load, validate, save with a version number),
  `gai/integrations/secret_sink.py` (write-only OpenBao writer, below).
- `gai/ticketing/base.py` (the `TicketingProvider` contract, capabilities, registry),
  `gai/ticketing/fcr_fields.py` (GAI's standard FCR fields that every provider maps onto).
- `gai/ticketing/jira_cloud/` (`provider.py`, `client.py`, `models.py`): the Jira Cloud provider
  and its read-only client, `requests` + Pydantic v2, no third-party Jira library. WP-13 extends
  it later.
- `scripts/jira-connection-check.py`, `scripts/jira-fields-collect.py` (names pass
  `tests/guards/test_scripts.py` unchanged; "Changes firewalls: no").
- `gai/api/admin/integrations.py`; `deploy/opa/` (`system.authz` rules `integration.view`,
  `integration.manage`); `deploy/openbao/gai-api-secret-write.hcl`; `install.sh` and `bin/gaictl`
  (create that policy and the API's token, `gaictl doctor` check).
- `web/src/features/admin/` (`AdminLayout.tsx`, `ExternalIntegrationsPage.tsx`,
  `IntegrationCard.tsx`, `TicketingConnectionPage.tsx` (one page for every ticketing provider,
  its form drawn from the provider's settings schema), `FieldMapping.tsx`,
  `ConnectionCheckResult.tsx`).
- Tests: `tests/db/test_integration_settings.py`, `tests/unit/test_ticketing_registry.py`,
  `tests/unit/test_jira_client.py`, `tests/unit/test_jira_scripts.py`,
  `tests/api/test_admin_integrations.py`, `tests/guards/test_ticketing_readonly.py`,
  `tests/guards/test_ticketing_boundary.py`, `tests/guards/test_secret_sink_boundary.py`,
  `tests/fixtures/jira/` (synthetic only: `example.atlassian.net`, invented `customfield_1xxxx`
  IDs, RFC 5737 addresses), `web/e2e/admin-jira.spec.ts`.
- Docs: `docs/how-to/08-operate-the-portal.md` ("External Integrations" and "Connect Jira
  Cloud"), `docs/scripts/README.md`, `docs/database.md`; `AGENTS.md` (the secrets rule gains the
  write-only sink exception; a short "Adding a ticketing provider" rule, below).

### Admin console

- **System → Admin** opens a page with a left-hand section list (design system §6). Visible to
  `gai-admin` (edit) and `gai-auditor` (read-only); hidden for every other role.
- Sections: **External Integrations** (built now). Users and roles, Settings and the kill switch
  are listed greyed with "coming in phase N" until their task builds them (users stay in `gaictl`
  for now; the kill switch arrives with WP-12 T6).

### External Integrations page

One card per external system, with a `StatusBadge`, in groups (decided 2026-11-28):

| Group | Cards | Release 1 state |
| --- | --- | --- |
| **Ticketing** | One card per registered ticketing provider: **Jira Cloud** only | Live: configure, check, enable. A provider appears here only once its package is built; there are no "coming soon" cards for ticketing tools. |
| **Directory** | Active Directory (LDAPS) | Greyed, "coming in Phase 4" (WP-13) |
| **Notifications** | Email (SMTP), Microsoft Teams | Read-only status: configured or not, last send OK or failed. SMTP is set in `gai.env` (WP-12 T8); until WP-12 T8 is built the cards say "coming in Phase 2" |
| **Security** | SIEM | Greyed, "coming in Phase 4" (WP-13) |
| **IPAM / source of truth** | NetBox | Read-only status: reachable, last IPAM sync and its outcome |

- The status cards read state through the API only (`GET /api/v1/admin/integrations`); nothing
  outside the Ticketing group is editable in T11. When a later phase builds one of them, it turns
  its card into a configurable one on the same page; it does not add a new page.
- Ticketing connection statuses: *Not configured*, *Saved, not checked*, *Connected*, *Check
  failed*, *Token expires soon*, *Disabled*.

### Ticketing provider framework

Same idea as the platform module contract (PORTAL-PLAN §5a), for ticketing systems.

- A provider is one package, `gai/ticketing/<provider>/`, registered in `gai/ticketing/base.py`.
  It declares: an id and display name (`jira-cloud`, "Jira Cloud"), its **settings schema** (a
  Pydantic model; the page draws its form from the JSON Schema, with the secret fields marked
  write-only), and its **capabilities**. T11 builds `connection_check` and `field_discovery`;
  `intake`, `status_writeback`, `comments` and `attachments` are declared later (WP-13). The page
  shows only what a provider declares.
- **Field mapping is neutral:** every provider maps its own fields onto GAI's standard FCR fields
  in `gai/ticketing/fcr_fields.py` (change type, environment, source, destination, ports,
  protocol, direction, source segment, destination segment, access duration, business
  justification, GCR number, GNOC CR number). The rest of GAI only sees these fields and never
  knows which tool a ticket came from.
- **Keep the contract to what Jira needs.** Don't add methods or fields for a tool nobody has
  tested; the second provider extends the contract in its own reviewed PR.
- **Release 1: one enabled ticketing connection at a time** (enforced by a unique partial index).
  The schema already allows several connections (for example two Jira sites, or Jira and
  ServiceNow) for later.
- **Scripts stay per provider** and runnable by hand: `jira-connection-check.py`,
  `jira-fields-collect.py`. A new provider adds its own scripts and its platform name to
  `PLATFORMS` in `tests/guards/test_scripts.py` and to `AGENTS.md`, in its own PR.
- **Adding a provider** (rule in `AGENTS.md`): a new package under `gai/ticketing/`, its scripts,
  synthetic fixtures and tests, and its how-to section. No change to the API routes, the web
  page or the database schema. `tests/guards/test_ticketing_boundary.py` fails if code outside
  `gai/ticketing/<provider>/` and its scripts imports a provider package directly (everything
  else goes through the registry).

### Jira Cloud provider: connection page

The Ticketing card **Jira Cloud** opens the ticketing connection page with these fields (the
Jira Cloud settings schema):

| Field | Rules |
| --- | --- |
| Site URL | `https://<site>.atlassian.net`. HTTPS only; the host must end in `.atlassian.net` or be listed in `GAI_JIRA_ALLOWED_HOSTS` in `gai.env` (custom domains). No path, no query. |
| Token type | **Classic API token** (Basic auth to the site URL) or **Scoped API token** (Basic auth to `https://api.atlassian.com/ex/jira/<cloudId>`; GAI reads the cloudId from `https://<site>/_edge/tenant_info`). Build both; confirm the scoped-token base URL and the scopes needed against Atlassian's current docs when writing the plan. |
| Account email | The Jira account the token belongs to. A dedicated service account is recommended. |
| API token | Password field, **write-only**. After saving the page shows "Set · changed <date> by <user>" and a **Replace token** button, never the token. |
| Token expiry date | Required. Atlassian API tokens expire (one year at most); the admin enters the date shown when the token was created. |
| Project key | For example `SD`. Checked against Jira. |
| Request (issue) type | Picked from the project's issue types after the first successful check. |
| Intake JQL | Stored for WP-13; validated with `POST /rest/api/3/jql/parse`. |
| Field mapping | GAI field → Jira field, picked from a list collected from Jira (name, ID, type). GAI fields: change type, environment, source, destination, ports, protocol, direction, source segment, destination segment, access duration, business justification, GCR number, GNOC CR number. A GAI text field can't be mapped to a select or ADF field the parser can't read; the page says why. No tenant's real field IDs go in the repo: the admin picks them on the page. |
| Business-approved status | Which Jira status (from `GET /rest/api/3/project/<key>/statuses`) means the business approval is complete. Stored for WP-13. |
| Enabled | Can be switched on only when the last check of the **current** settings version passed. In Release 1 it only marks the connection as ready for WP-13. |

Outbound traffic uses `HTTPS_PROXY` from `gai.env`; `GAI_JIRA_CA_BUNDLE` names an extra CA file for
TLS-inspecting proxies. Timeouts 10 s; redirects to another host are not followed.

**Buttons:** Save (each save is a new settings version), **Run check**, **Refresh fields**,
Replace token, Enable / Disable. Saving a token, changing the site URL or enabling needs step-up
MFA (the `gai-step-up` `acr` from T1).

### Run check (`scripts/jira-connection-check.py`)

The API starts T6's `ScriptRun` workflow with `jira-connection-check.py --settings-version <n>
--json`; the page shows each step live (SSE) with pass, warn or fail and a plain fix hint:

1. DNS, TCP and TLS to the site (or `api.atlassian.com` for a scoped token).
2. Sign-in: `GET /rest/api/3/myself` shows the account's display name. 401 → "token wrong,
   revoked or expired"; 403 → "account has no Jira access".
3. Project: `GET /rest/api/3/project/<key>`. 404 → "project key wrong, or the account can't see
   it".
4. Request type exists in the project.
5. Every mapped field exists (`GET /rest/api/3/field`) and its type fits the GAI field.
6. Intake JQL parses (`POST /rest/api/3/jql/parse`).
7. Optional sample ticket key: `GET /rest/api/3/issue/<key>?fields=<mapped fields>` shows a
   preview of what GAI would read (GAI field, Jira field, value). The values go to the admin's
   browser only; the run's stored output keeps field names and present / missing, not values.
8. Permissions WP-13 will need: `GET /rest/api/3/mypermissions?projectKey=<key>&permissions=
   BROWSE_PROJECTS,ADD_COMMENTS,TRANSITION_ISSUES,CREATE_ATTACHMENTS`. Missing ones are a
   **warning**, not a failure.

429 honours `Retry-After` (at most 3 retries); 5xx retries twice with backoff. The script runs by
hand with the same output: `jira-connection-check.py --site … --email … --project … --json`, the
token read from the connection's OpenBao reference (for example `ticketing-jira-cloud-main`) through `gai.secrets`. `jira-fields-collect.py` collects
the field list, issue types and statuses that fill the page's pickers (**Refresh fields**).

### Where things are stored

- **Migration:** `gai.integration_settings` (one row per connection: `kind` (`ticketing`,
  `directory`, `notification`, `siem`, `ipam`), `provider` (`jira-cloud`), `name` (the
  connection's name, default `main`), `version`, `config jsonb` without secrets, `credential_ref`,
  `token_set_at`, `token_set_by`, `token_expires_on`, `enabled`, `updated_at`, `updated_by`;
  unique on `kind, provider, name`; a unique partial index allows one enabled `ticketing` row)
  and `gai.integration_checks` (append-only: connection, settings version, outcome, steps without
  ticket values, run id, who, when). A trigger refuses `enabled = true` unless the newest check
  for the current version passed. Every change writes an audit row
  (`integration.settings_changed` with the provider, connection and changed non-secret fields,
  `integration.token_replaced`, `integration.check_run`, `integration.enabled`).
- **Token:** OpenBao, `secret/data/gai/creds/ticketing-<provider>-<name>` (for example
  `ticketing-jira-cloud-main`; `username` = email, `password` = token), read by the scripts
  through `gai.secrets` like every other credential.
- **The API can write the token but never read it.** `gai/integrations/secret_sink.py` writes
  with an OpenBao token whose policy has only `create` and `update` on
  `secret/data/gai/creds/ticketing-*` (no `read`, no `list`). The API never imports `gai.secrets`; the worker's scripts read the token as every
  script does. Nothing returns, logs, audits or puts the token into Temporal history: the browser
  sends it once, the API writes it to OpenBao and drops it.
- **Read-only guard:** `tests/guards/test_ticketing_readonly.py` fails if any provider under
  `gai/ticketing/` calls anything but `GET`, or a `POST` that isn't on that provider's list of
  read endpoints (Jira Cloud: `jql/parse` and `search/jql`). WP-13 widens it on purpose, in
  its own reviewed PR.
- Backups: the settings are in the Postgres backup, the token in the OpenBao snapshot (T8).
- T5 alerts: token expires within 30 days (warning) and 7 days (critical); last check failed.

**Acceptance criteria**
1. Against the mock Jira (`tests/fixtures/jira/`), an admin saves the settings, runs the check
   and sees each step pass; the field, issue-type and status pickers fill from Refresh fields.
1a. External Integrations shows the five groups; Ticketing lists only Jira Cloud; the greyed and
   status cards show their phase or state and can't be edited. A test provider registered only
   in the test suite appears in the Ticketing group with its own form and no change to the API,
   web or schema (proves the framework). A second enabled ticketing connection is refused.
2. Each failure shows its own message: 401, 403, unknown project, unknown field, field type
   mismatch, bad JQL, 429 with `Retry-After`, TLS error, timeout (parametrised tests).
3. The token is never returned: the response schemas have no token field, and a planted token is
   not found in logs, audit rows, run outputs, Temporal history or the stored settings (test). The API's OpenBao token can't read the path (test against OpenBao dev).
4. RBAC: every other role gets 403 on every admin integration endpoint; Auditor can view, not
   save, check or enable; without step-up, saving a token or enabling is refused.
5. A site URL that isn't HTTPS or isn't an allowed host gets 422; a redirect to another host is
   not followed.
6. Enabling without a passed check of the current version is refused by the API and by the
   database trigger.
7. Both scripts run by hand with the same output; `tests/guards/test_scripts.py` passes unchanged;
   the read-only and secret-sink guards pass.
8. Playwright and axe on the Admin console, the External Integrations page and the Jira Cloud
   page, light and dark; no serious or critical violations.
9. Migration up → down → up works; `tests/db` passes.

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
7. External Integrations (T11): the page shows the five groups, Ticketing lists only Jira Cloud.
   As `gai-admin`, connect a Jira Cloud site with a read-only
   service account, map the fields, run the check: every step passes. Replace the token with a
   wrong one: the check fails with the "token wrong or expired" message and the connection can't
   be enabled. Sign in as Auditor: the page is read-only. Search the logs, audit rows, run outputs
   and Temporal history for the token: not found. **Decided 2026-11-28:** the Jira service
   account and outbound HTTPS to `*.atlassian.net` are requested later, so this step runs against
   the mock Jira at the WP-10 gate, and the same check against the real Jira site moves to the
   WP-13 lab gate.

---

## Kickoff prompt for Antigravity

Start with **T2**: it needs only Postgres, so it can run before the lab VM is resized. T1 waits
for the resize (Prerequisite above). Order after T2: T5, T7, then T1 (after the resize), T3, T4,
T6, T12, T11, T8, T9 (T12 can also run straight after T3). For each later task reuse this prompt with the task, branch and plan file changed.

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
