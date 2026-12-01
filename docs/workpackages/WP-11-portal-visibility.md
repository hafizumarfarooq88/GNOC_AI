# WP-11 — Portal Phase 1: visibility (the read-only portal)

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 1 |
| Depends on | WP-10 build tasks merged (2026-11-30). Hafiz chose on 2026-11-30 to start WP-11 while the WP-10 T10 lab checks run; anything they find becomes its own fix task |
| Planned by | Claude |
| Built by | **Antigravity, every task (T1–T9)** |
| Audited and fixed by | Claude, against `docs/qa/QA_AUDIT.md` (B1–B10); Claude fixes code errors and bugs |
| Escalated to Claude | None |
| Exit gate | T10 (lab) and T11 (production shadow), signed by Hafiz |
| Changes firewalls | No. Every action in this phase is read-only on firewalls |

## What this work package delivers

Everything GAI already does, visible and navigable in the portal: the FCR queue, each FCR with
its flows, verdicts, plans, proof and evidence, live runs, history, firewalls with their DMZs and
the time machine. Engineers stop reading folders and journal logs.

## Revision 2026-11-30 (Claude, against the code WP-10 delivered)

The plan of 2026-11-15 was written before WP-10 was built. These changes bring it in line with the code:

1. **Run IDs.** The worker and Valkey already use a string `run_id` (`gai:run:<run_id>`,
   `gai/worker/valkey_pub.py`). `gai.runs.id` is a UUID used as that `run_id`, so the live stream, the
   database and Temporal (`workflow_id` column) share one key.
2. **Lines in their own table.** Step lines go in `gai.run_step_lines` with a per-run sequence number, not
   in one growing column. The sequence number is the SSE event ID, so a browser that reconnects gets the
   missed lines from the database and then the live ones. This also closes WP-10 T11 audit note N2
   (Pub/Sub has no replay).
3. **Database accounts.** WP-10 made least-privilege roles (`gai_api` in 0005, `gai_worker` in 0006). Each
   new table gets explicit grants in the T1 migration, and a test proves what each role can and cannot do.
4. **No requester sign-in in Release 1.** The seven roles in `gai/api/rbac.py` have no requester role
   (requesters stay on email, decision of 2026-11-15). "Requesters see only their own FCRs" is removed
   from T3, and T9 is written for engineers and approvers.
5. **NetBox sync history.** `gai.collector_runs` (released in 0002) stays as it is. A NetBox sync also opens
   a `gai.runs` row (`kind = 'netbox_sync'`) that points to its `collector_runs` row.
6. **Worker allowlist.** It lists only three scripts today. T7 adds each script it runs by name, through
   that script's own `make_parser()`, and nothing else.
7. **Uploads must be backed up.** WP-10 T8 backs up `/var/lib/gai-jobs/output` only. T7 adds the uploads
   folder to `gaictl backup` and `gaictl restore`, and to the G18 restore round trip.
8. **Licences.** `.msg` emails are read without `extract-msg` (GPL-3.0); use `olefile` (BSD) or the
   standard library. The load test uses Locust (MIT) instead of k6 (AGPL). AG Grid Community only (MIT),
   never Enterprise. React Flow is `@xyflow/react` (MIT).
9. **Content Security Policy.** Monaco is bundled with the web shell and lazy-loaded; never the CDN
   loader. It must run under the current Caddy CSP (no `unsafe-eval`). A change to the CSP needs its own
   test and a line in the PR.
10. **Two ways in, one path (Hafiz, 2026-11-30).** An FCR can arrive as a Word file (portal upload or the
    inbox folder) or as a Jira ticket. Both go through one intake contract (`gai/fcr/intake.py`, T1/T7):
    the same checks, the same duplicate rule, the same FCR page. WP-11 builds the Word path and proves a
    Jira-shaped ticket goes through the same contract; the live Jira reader is WP-13 T4 and only has to
    call it. Neither source is hard-wired into the database, API or screens.
11. **Recording never breaks a job.** If the database or Valkey is down, the script still finishes and
    writes its files; the run is marked unrecorded and `gai-run-history-import.py` fills it in later.

## Order and dependencies

```
T1 (runs in the DB) ─ T2 (recording + import) ─ T3 (read API) ─┬─ T4 (FCR queue + page)
                                                               ├─ T5 (live console)
                                                               ├─ T6 (firewall page, time machine)
                                                               ├─ T7 (actions)
                                                               └─ T8 (dashboard)
                                                       T9 (docs) ─ T10 (lab) ─ T11 (prod shadow)
```

---

## T1 — Runs, steps, artifacts, intake references and FCR states in the database (Antigravity)

**Files:** `db/migrations/versions/<next>_runs_and_intake.py` (next free revision number; 0005 is taken by WP-10 T12), `docs/database.md`, `tests/db/test_runs.py`.

- `gai.runs`: id (UUID, also the worker and Valkey `run_id`), Temporal `workflow_id` (nullable), kind (`fcr_inbox`, `fcr_device`, `netbox_sync`, `script`), parent run, FCR,
  device, started/finished, status, trigger (`timer`, `portal`, `cli`), actor, summary JSON, `collector_run` (nullable link to
  `gai.collector_runs` for NetBox syncs), `recorded` (false when the run was filled in by the import).
- `gai.run_steps`: run, number, title, script, command line as shown, started/finished,
  status, the JSON result.
- `gai.run_step_lines`: run, step, `seq` (per-run, increasing, no gaps; the SSE event ID), time, text
  (already redacted with `gai.logging.redact_text`).
- `gai.artifacts`: run, kind (`config`, `rollback`, `review`, `evidence`, `summary`, `trace`,
  `check`, `discovery`, `log`), path, sha256, size, created.
- Rows of a finished run cannot change (trigger), like plans and approvals.
- **Grants**, in the same migration: `gai_worker` may INSERT runs, steps, lines and artifacts and UPDATE
  only unfinished runs and steps; `gai_api` may SELECT them, and INSERT `gai.fcrs` (Word uploads) and
  `gai.fcr_attachments`. Nobody but the migration owner may DELETE.
- **Intake contract** (`gai/fcr/intake.py`): one pydantic model, `FcrIntake`, for every source: the
  source, the source reference (Jira key or uploaded file), the references below, the rule metadata, the
  flows (the neutral fields of `gai/ticketing/fcr_fields.py`) and the attachments. One function,
  `accept_intake()`, validates it, refuses duplicates and writes `gai.fcrs`, `gai.fcr_intents` and the
  attachments in one transaction. The Word importer and (in WP-13 T4) the Jira reader both produce an
  `FcrIntake` and call it; nothing else writes an FCR.
- **Intake references** (decided 2026-11-15: business approval happens on email before GAI;
  GAI receives the approved FCR). New columns on `gai.fcrs`:
  `source text NOT NULL DEFAULT 'jira' CHECK (source IN ('word_upload','inbox','jira'))`,
  `sd_ticket text` (the Jira Service Management key, e.g. `SD-12345`, pattern
  `^[A-Z][A-Z0-9]+-[0-9]+$`), `email_subject text` (≤ 500 chars), `gcr_number text`,
  `gnoc_cr_number text`, `uploaded_by text`, `fcr_number text` (from the Word form).
  **Rule metadata** (added 2026-11-15 after the competitor research; it feeds the ASA remark in
  WP-12 T12 and the later recertification and expiry work): `business_reason text` (why the access
  is needed; from the Word form, or typed in the upload form), `rule_owner text` (the application
  or business owner who answers for the access at recertification), `access_until date` (the date
  the access may be removed; NULL = permanent). A CHECK requires `business_reason` and `rule_owner`
  for `source='word_upload'`, and `access_until` > the upload date when set.
  `jira_key` becomes nullable (a Word upload has no GNOC Jira key); a CHECK requires `jira_key`
  for `source='jira'`, and `gcr_number` and `gnoc_cr_number` for every source; `sd_ticket` and
  `email_subject` are required for `source='word_upload'` and optional for Jira (the ticket is the
  record). The business-reason and rule-owner CHECK applies to every source, not only Word uploads.
  A Jira ticket whose field mapping has no rule owner yet is accepted as `needs_clarification`, and an
  engineer fills it in on the FCR page; it is never silently left empty.
- `rule_owner` joins the neutral fields in `gai/ticketing/fcr_fields.py` (optional in the Jira field
  mapping, so existing mappings stay valid).
  `UNIQUE (gnoc_cr_number)` (partial index, where not null). Indexes on `sd_ticket` and
  `gcr_number` for search. Upgrade: existing rows get `source='jira'`.
- `gai.fcr_attachments`: id, fcr, kind (`fcr_word`, `approval_email`, `other`), original name
  (display only), stored name (generated UUID), media type (by magic bytes), size, sha256,
  uploaded by, uploaded at. Rows never change; files live under `/var/lib/gai-jobs/uploads/`.
- FCR statuses reused for this phase: `received` (uploaded), `analyzing`, `awaiting_approval`
  (shown as "In review"), `no_change_needed`. WP-12 adds the review, approval and implementation
  states.

**Acceptance criteria:** migration up/down/up; a Word-shaped and a Jira-shaped intake (sanitized
fixtures) both pass through `accept_intake()` and produce the same rows apart from the source fields; a
Jira ticket and a Word upload with the same GNOC CR number are refused as duplicates of each other; a finished run's rows reject UPDATE and DELETE;
each role's grants are tested (allowed and refused); a Word-upload FCR without a GNOC CR number is rejected by the database; a second FCR with the same
GNOC CR number is rejected; existing rows survive the upgrade with `source='jira'`; a Word-upload
FCR without a business reason or rule owner is rejected, and so is an `access_until` in the past.

## T2 — Recording every run, and importing past runs (Antigravity)

**Files:** `gai/runs.py`, `gai/worker/recorder.py`, `gai/worker/activities.py`, `gai/worker/main.py`,
changes to `gai/steps.py` (an optional recorder, off when no spool or database is configured, so
scripts still run by hand with no database), `scripts/fcr-inbox-poll.py`,
`scripts/netbox-devices-sync.py`, `scripts/run-all-asa-fcr-steps.py`,
`scripts/gai-run-history-import.py`, `deploy/compose/docker-compose.yml` (`gai-recorder`),
`deploy/compose/docker-compose.e2e.yml`, `deploy/compose/docker-compose.restore-test.yml`,
`deploy/prometheus/prometheus.yml`, `deploy/systemd/gai-job`, `deploy/systemd/*.service`,
`install.sh`, `deploy/lib.sh`, `bin/gaictl`, `docs/how-to/01-deploy-gai-on-a-new-vm.md`,
`docs/how-to/08-operate-the-portal.md`, `docs/scripts/README.md`, `tests/unit/test_runs.py`,
`tests/db/test_run_recording.py`.

- `Steps` reports each step's start, every line and its result to a recorder that writes
  `run_steps` and `run_step_lines` and publishes the lines on Valkey (`gai:run:<id>`), reusing
  `channel_for_run` and `ValkeyStepEvent` from `gai/worker/` so the API reads one event format.
- The recorder's database credential comes only through `gai.secrets`, for a least-privilege account.
- If the database or Valkey fails, the recorder logs one warning and the script carries on; the job's
  exit code and files never depend on the recorder.
- The inbox, the NetBox sync and `run-all-asa-fcr-steps.py` open a run (and child runs per
  device); artifacts are registered with their sha256 when written.
- The import script reads existing `output/fcr/<FCR>/` folders (summary.json, steps logs, files)
  into the tables; safe to run again.

**Acceptance criteria**
1. With no database configured, every existing test passes unchanged (scripts stay standalone).
2. A recorded inbox run of the demo fixture produces the expected runs, steps and artifacts.
3. Import of the same folder twice creates no duplicates; artifact hashes match the files.
4. With the database stopped mid-run, the script still exits 0 and writes the same files.

## T3 — Read API (Antigravity)

**Files:** `gai/api/routes/` (`fcrs.py`, `runs.py`, `artifacts.py`, `devices.py`, `search.py`),
`tests/api/`.

- `GET /fcrs` (filters: status, source, device, site, requester, date; sort; paging; saved-view ready),
  `GET /fcrs/{id}` (intent, flows with verdicts, per-device plan, runs), `GET /runs/{id}`,
  `GET /runs/{id}/events` (SSE: lines after `Last-Event-ID` from `run_step_lines`, then live from
  Valkey with no gap or duplicate, then the result), `GET /artifacts/{id}`
  (download; audited as `file.downloaded`), `GET /devices`, `GET /devices/{id}` (with NetBox
  interfaces and prefixes), `GET /devices/{id}/snapshots`, `GET /devices/{id}/diff?from&to`,
  `GET /search?q=` (FCR number, IP, rule name, device).
- Routes live in `gai/api/routes/` and use `gai.api.rbac.require`. Permission: `fcr.read`; downloads
  and device pages also check `device.read`. The OpenAPI TypeScript client is regenerated (CI gate).
- The same replay helper is used for the WP-10 integration-check stream
  (`gai/api/admin/integrations.py`), closing T11 audit note N2.

**Acceptance criteria:** contract tests against the OpenAPI schema; per-role access tests;
p95 < 300 ms on a database seeded with 100,000 FCRs (Locust in CI on the seed, 50 users); an SSE
client that drops and reconnects with `Last-Event-ID` receives every line exactly once.

## T4 — FCR queue and FCR page (Antigravity)

**Files:** `web/src/features/fcrs/` (`FcrQueuePage.tsx`, `FcrDetailPage.tsx`, `MonacoCodeViewer.tsx`, `PathDiagram.tsx`, `SavedViews.ts`, `verdicts.ts`, `api.ts`, `fcrs.test.tsx`), `web/src/routes/router.tsx`, `web/src/auth/rbac.ts`, `web/src/lib/monaco-theme.ts`, `web/src/api/schema.d.ts`, `web/package.json`, `web/package-lock.json`, `gai/api/routes/_download.py`, `gai/api/routes/artifacts.py`, `gai/api/routes/fcrs.py`, `gai/api/read_store.py`, `gai/api/config.py`, `tests/api/test_openapi_contract.py`, `tests/api/test_read_api.py`, `tests/db/test_read_api_db.py`, `tests/fixtures/fcr_runs/fcr_2/`, `tests/fixtures/fcr_runs/fcr_3/`, `web/e2e/fcrs.spec.ts`, `web/e2e/fixtures/fcr-fixtures.mjs`, `web/e2e/fixtures/mock-oidc-api.mjs`, `web/e2e/fixtures/mock-oidc-api.d.mts`, `docs/how-to/08-operate-the-portal.md`.

- **Queue:** AG Grid with status chips, firewalls, age, owner; column filters, quick search,
  saved views (per user), CSV export.
- **Source shown everywhere, built once:** the queue has a Source column (Word upload, Inbox, Jira) and
  the FCR page header links to the Jira ticket or the uploaded Word file. No screen has a Word-only or
  Jira-only layout.
- **FCR page:** header (number, requester, status, firewalls); **timeline** of every event;
  **flows table** (source, destination, service, verdict: "already allowed by <ACL> line n",
  "denied by <ACL> line n: <rule>", "needs a rule"), with the packet-tracer result per flow
  expandable; **per-firewall tabs**: the configuration and rollback in Monaco (read-only,
  syntax-coloured, copy button), review and evidence downloads; **path diagram** (React Flow):
  source DMZ → firewall(s) → destination, coloured by verdict.

- Monaco is bundled and lazy-loaded (see revision item 9). AG Grid Community only.

**Acceptance criteria:** Playwright: sanitized fixtures of the FCR_2 and FCR_3 lab runs (no real
IPs or names; `tools/qa/sanitize_fixture.py`) render with every verdict and
file matching what is on disk; axe clean; no CSP errors in the browser console; the Lighthouse budget still passes; works at
1280 px and tablet width.

## T5 — Live run console (Antigravity)

**Files:** `web/src/features/runs/` (`api.ts`, `RunConsolePage.tsx`, `RunsListPage.tsx`, `VirtualizedLogView.tsx`, `runs.test.tsx`), `web/src/features/fcrs/` (`FcrQueuePage.tsx`, `FcrDetailPage.tsx`, `fcrs.test.tsx`), `web/src/pages/HomePage.tsx`, `web/src/routes/router.tsx`, `web/src/auth/rbac.ts`, `web/src/lib/status.ts`, `web/src/lib/status.test.ts`, `web/src/api/schema.d.ts`, `web/e2e/runs.spec.ts`, `web/e2e/fixtures/fcr-fixtures.mjs`, `web/e2e/fixtures/mock-oidc-api.mjs`, `web/e2e/fixtures/mock-oidc-api.d.mts`, `gai/api/app.py`, `gai/api/read_store.py`, `gai/api/routes/runs.py`, `tests/api/test_openapi_contract.py`, `tests/api/test_read_api.py`, `tests/db/test_read_api_db.py`, `docs/how-to/08-operate-the-portal.md`.

- Step tracker (each step: waiting, running, done, failed, with elapsed time) and the log
  streaming beside it, auto-scroll with pause, search in the log, download the log.
- Reached from the FCR page, the queue (a running FCR shows a pulse), and the home page.

**Acceptance criteria:** a line printed by a script appears in the browser within 1 s (measured);
reconnect after a network drop resumes without losing lines (SSE `Last-Event-ID`).

## T6 — Firewall page and time machine (Antigravity)

**Files:** `web/src/features/devices/` (`api.ts`, `timeMachine.ts`, `MonacoDiffViewer.tsx`, `FirewallListPage.tsx`, `FirewallDetailPage.tsx`, `devices.test.tsx`), `web/src/features/fcrs/` (`FcrQueuePage.tsx`, `FcrDetailPage.tsx`, `MonacoCodeViewer.tsx`, `fcrs.test.tsx`), `web/src/lib/` (`monaco-asa.ts`, `status.ts`), `web/src/routes/router.tsx`, `web/src/auth/` (`rbac.ts`, `rbac.test.ts`), `web/src/api/schema.d.ts`, `web/e2e/devices.spec.ts`, `web/e2e/fixtures/` (`fcr-fixtures.mjs`, `mock-oidc-api.mjs`, `mock-oidc-api.d.mts`), `gai/api/` (`_paths.py`, `config.py`, `read_store.py`, `snapshot_diff.py`, `routes/devices.py`), `gai/netbox_readonly.py`, `tests/api/` (`test_read_api.py`, `test_snapshot_diff.py`), `tests/db/test_read_api_db.py`, `tests/unit/test_netbox_readonly.py`, `tests/fixtures/asa/snapshots/`, `docs/how-to/08-operate-the-portal.md`.

- Interfaces and DMZs (name, prefix, class with evidence, VLAN) from NetBox; recent FCRs; last
  sync and its result; "sync now" (T7).
- **Time machine:** pick two snapshots (or dates); Monaco diff of the ACLs and objects; each
  added line links to the FCR that added it (matched by the GAI remark and object names).

**Acceptance criteria:** the diff between the lab ASA's snapshots before and after a manual lab
change shows exactly the changed lines.

## T7 — Read-only actions (Antigravity)

**Files:** `db/migrations/versions/0011_actions_and_email_meta.py`, `gai/fcr/` (`intake.py`, `upload_check.py`, `email_meta.py`), `gai/worker/` (`models.py`, `allowlist.py`, `activities.py`), `gai/steps.py`, `scripts/` (`fcr-intake-plan.py`, `asa-fcr-coverage-check.py`, `netbox-devices-sync.py`), `gai/api/` (`app.py`, `read_store.py`, `routes/__init__.py`, `routes/fcrs.py`, `routes/actions.py`), `deploy/` (`caddy/Caddyfile`, `compose/docker-compose.yml`, `compose/docker-compose.e2e.yml`, `compose/docker-compose.restore-test.yml`, `lib.sh`), `install.sh`, `tools/qa/` (`ci-compose-e2e.sh`, `ci-restore-test.sh`), `web/src/features/actions/`, `web/src/features/fcrs/`, `web/src/features/devices/`, `web/src/routes/router.tsx`, `web/src/auth/rbac.ts`, `web/e2e/actions.spec.ts`, `tests/` (`unit/test_upload_and_email_meta.py`, `db/test_actions_db.py`, `db/test_api_role.py`, `db/test_worker_role.py`, `api/test_actions_api.py`, `worker/test_actions_scripts.py`), `docs/how-to/08-operate-the-portal.md`, `docs/scripts/README.md`.

- **Upload an approved FCR** (form, decided 2026-11-15): the Word FCR (.docx, required); the **SD
  ticket** (Jira SM key), the **email subject** of the approval thread, the **GCR ticket number** and
  the **GNOC CR number** (all four required); one or more **approval emails** (.msg, .eml or .pdf,
  required: evidence of HOD and InfoSec approval); the **business reason**, the **rule owner** and
  **access needed until** (a date, or "permanent"), prefilled from the Word form when it has them
  (reason and owner required); free-text notes. The form checks the GNOC CR number
  for duplicates as you type (it links to the existing FCR). Files are checked by magic bytes and
  size (Word ≤ 10 MB, each email ≤ 25 MB); .docx with macros (`vbaProject.bin`) or external
  relationships is refused. The Word file is imported by `scripts/fcr-word-intent-import.py` and the
  emails' sender, date and subject are extracted in the worker for display; the run starts and its
  console opens. Re-run the
  analysis of an FCR, run the NetBox sync now, check one flow (source, destination, service,
  firewall). All through the worker (WP-10 T6) using the existing scripts.
- Each script an action runs is added to `ALLOWED_SCRIPTS` in `gai/worker/allowlist.py` by name,
  with its own `make_parser()`; arguments come from the form fields, never as a raw command line.
- `.msg` is read with `olefile` or the standard library, never `extract-msg` (GPL-3.0); `.eml` with
  the standard `email` package; `.pdf` metadata with a permissively licensed library.
- Uploads live in `/var/lib/gai-jobs/uploads/` (the API writes, the worker reads). Add that folder to
  `gaictl backup` and `gaictl restore`, to the G18 restore round trip, and to how-to 08 Part F. Caddy
  and the API both enforce the size limits.
- One job at a time per device (the existing job lock); a busy device shows who holds it.
- Permissions: `fcr.submit` (engineer+), `fcr.analyse`, `netbox.sync`, `flow.check` (engineer+).
  Every action audited.

- **Re-run** works the same for every source (it re-reads the stored intake, not the original file or
  ticket).
- **Download:** each file individually, or **Download all** as a ZIP (`GET /fcrs/{id}/evidence.zip`):
  every artifact of the latest run, the uploaded Word FCR and approval emails, `manifest.json`
  (path, kind, sha256, size, run, created) and `references.txt` (SD ticket, email subject, GCR, GNOC
  CR). The ZIP is streamed (no temp file larger than 1 file at a time) and the download is audited.
- Reference fields are shown in the FCR page header and the queue columns, and are searchable
  (`GET /search?q=` matches SD ticket, GCR and GNOC CR numbers).

**Acceptance criteria:** each action produces the same files as the same script run by hand;
the ZIP's manifest hashes match the stored artifacts; a .docx with a macro, a renamed .exe and a
file over the limit are refused with a plain message; a duplicate GNOC CR number is refused with a
link to the existing FCR;
no action can reach a script outside the allowlist; a second sync while one runs is refused
with the holder's name; an uploaded file survives `gaictl backup` and `gaictl restore` (G18).

## T8 — Home dashboard (Antigravity)

**Files:** `db/migrations/versions/0012_dashboard_indexes.py`, `gai/api/config.py`, `gai/api/read_store.py`, `gai/api/routes/__init__.py`, `gai/api/routes/dashboard.py`, `gai/api/routes/fcrs.py`, `gai/api/app.py`, `web/src/features/dashboard/` (`api.ts`, `dashboard.test.tsx`), `web/src/pages/HomePage.tsx`, `web/src/pages/Pages.test.tsx`, `web/src/App.test.tsx`, `web/src/features/fcrs/` (`api.ts`, `FcrQueuePage.tsx`), `web/src/features/runs/RunsListPage.tsx`, `web/src/lib/status.ts`, `web/src/routes/router.tsx`, `web/src/api/schema.d.ts`, `web/e2e/dashboard.spec.ts`, `web/e2e/fixtures/mock-oidc-api.mjs`, `tests/db/test_dashboard_db.py`, `tests/api/test_dashboard_api.py`, `tests/api/test_openapi_contract.py`, `tests/api/test_read_api.py`, `tests/api/test_actions_api.py`, `tests/api/test_snapshot_diff.py`, `tests/load/seed.py`, `tests/load/locustfile.py`, `docs/database.md`, `docs/how-to/08-operate-the-portal.md`.

- Tiles: FCRs this week and open now, share already allowed, median time from intake to plan,
  runs failed in 24 h, next NetBox sync; recent activity; my FCRs.

**Acceptance criteria:** every number matches a SQL query in the test; loads < 1.5 s.

## T9 — Documentation (Antigravity)

**Files:** `docs/how-to/09-use-the-portal.md`, `docs/how-to/img/09/` (`01-sign-in.png` .. `09-time-machine.png`), `docs/how-to/08-operate-the-portal.md`, `docs/how-to/00-gai-in-plain-words.md`, `docs/how-to/README.md`, `docs/workpackages/WP-11-portal-visibility.md`, `web/e2e/docs-screenshots.mjs`, `web/package.json`, `tests/guards/test_docs_links_and_images.py`.

- New `docs/how-to/09-use-the-portal.md` (engineers, approvers and auditors; requesters do not sign
  in during Release 1), screenshots from the CI compose stack with sanitized fixtures.
- How-to 08: uploads in the backup, and the run history import.
- Plain-words guide: the portal section.

## T10 — Lab gate (Hafiz with two engineers; Claude prepares and audits)

1. Ten FCRs through the portal and through the inbox, including a two-firewall FCR, a fully
   already-allowed FCR, an FCR with a previously denied flow, and a malformed form.
2. Every screen matches the files on disk (checklist per FCR).
3. Live console within 1 s; reconnect test.
4. 50-user load test passes the targets; accessibility walkthrough by keyboard only.
5. UAT sign-off by both engineers.

## T11 — Extended lab validation: shadow mode (4 weeks or 40 FCRs)

Run in PNETLab (PORTAL-PLAN 8.1) until a production server exists.

- A set of 40 FCRs written for the lab topology (both ASA sites and the FTDs once Phase 6
  collectors exist): already allowed, needs a rule, previously denied, multi-firewall, objects to
  reuse, malformed, 200-flow. Engineers who did not write them decide each one by hand first.
- GAI analyses each through the portal; the engineer records in the portal whether GAI's
  verdicts and plan match their own, and why not.
- **Pass:** ≥ 95 % of verdicts agree; every disagreement explained and fixed or accepted; no
  wrong "already allowed" verdict.
- Hafiz signs the exit gate; WP-12 (Phase 2) and WP-13 (Phase 3) task packages are written next.

---

## Kickoff prompt for Antigravity

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/PORTAL-PLAN.md`,
> `docs/workpackages/WP-11-portal-visibility.md` and `docs/qa/QA_AUDIT.md`. Work on **WP-11
> task T1 only**, on branch `wp-11/t01-runs-and-intake`. First write your implementation plan to
> `docs/workpackages/plans/WP-11-T01.md`, commit it, then **proceed**: tests first, implement,
> `tools/qa/check.sh --quick` until `RESULT: PASS`, open a pull request with
> `.github/pull_request_template.md` filled in. Record anything the work package can't resolve
> under **Blocked** and stop. Do not start another task.
