# WP-11 — Portal Phase 1: visibility (the read-only portal)

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 1 |
| Depends on | WP-10 exit gate signed |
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

- `gai.runs`: id, kind (`fcr_inbox`, `fcr_device`, `netbox_sync`, `script`), parent run, FCR,
  device, started/finished, status, trigger (`timer`, `portal`, `cli`), actor, summary JSON.
- `gai.run_steps`: run, number, title, script, command line as shown, started/finished,
  status, the lines it printed, the JSON result.
- `gai.artifacts`: run, kind (`config`, `rollback`, `review`, `evidence`, `summary`, `trace`,
  `check`, `discovery`, `log`), path, sha256, size, created.
- Rows of a finished run cannot change (trigger), like plans and approvals.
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
  for `source='jira'` and `sd_ticket`, `gcr_number`, `gnoc_cr_number` for `source='word_upload'`.
  `UNIQUE (gnoc_cr_number)` (partial index, where not null). Indexes on `sd_ticket` and
  `gcr_number` for search. Upgrade: existing rows get `source='jira'`.
- `gai.fcr_attachments`: id, fcr, kind (`fcr_word`, `approval_email`, `other`), original name
  (display only), stored name (generated UUID), media type (by magic bytes), size, sha256,
  uploaded by, uploaded at. Rows never change; files live under `/var/lib/gai-jobs/uploads/`.
- FCR statuses reused for this phase: `received` (uploaded), `analyzing`, `awaiting_approval`
  (shown as "In review"), `no_change_needed`. WP-12 adds the review, approval and implementation
  states.

**Acceptance criteria:** migration up/down/up; a finished run's rows reject UPDATE and DELETE;
a Word-upload FCR without a GNOC CR number is rejected by the database; a second FCR with the same
GNOC CR number is rejected; existing rows survive the upgrade with `source='jira'`; a Word-upload
FCR without a business reason or rule owner is rejected, and so is an `access_until` in the past.

## T2 — Recording every run, and importing past runs (Antigravity)

**Files:** `gai/runs.py`, changes to `gai/steps.py` (an optional recorder, off when no database
is configured, so scripts still run by hand with no database), `scripts/gai-run-history-import.py`.

- `Steps` reports each step's start, every line and its result to a recorder that writes
  `run_steps` and publishes the lines on Valkey (`gai:run:<id>`).
- The inbox, the NetBox sync and `run-all-asa-fcr-steps.py` open a run (and child runs per
  device); artifacts are registered with their sha256 when written.
- The import script reads existing `output/fcr/<FCR>/` folders (summary.json, steps logs, files)
  into the tables; safe to run again.

**Acceptance criteria**
1. With no database configured, every existing test passes unchanged (scripts stay standalone).
2. A recorded inbox run of the demo fixture produces the expected runs, steps and artifacts.
3. Import of the same folder twice creates no duplicates; artifact hashes match the files.

## T3 — Read API (Antigravity)

**Files:** `gai/api/routes/` (`fcrs.py`, `runs.py`, `artifacts.py`, `devices.py`, `search.py`),
`tests/api/`.

- `GET /fcrs` (filters: status, device, site, requester, date; sort; paging; saved-view ready),
  `GET /fcrs/{id}` (intent, flows with verdicts, per-device plan, runs), `GET /runs/{id}`,
  `GET /runs/{id}/events` (SSE: the step lines live, then the result), `GET /artifacts/{id}`
  (download; audited as `file.downloaded`), `GET /devices`, `GET /devices/{id}` (with NetBox
  interfaces and prefixes), `GET /devices/{id}/snapshots`, `GET /devices/{id}/diff?from&to`,
  `GET /search?q=` (FCR number, IP, rule name, device).
- Permission: `fcr.read` for all; requesters see only their own FCRs.

**Acceptance criteria:** contract tests against the OpenAPI schema; per-role access tests;
p95 < 300 ms on a database seeded with 100,000 FCRs (k6 in CI on the seed).

## T4 — FCR queue and FCR page (Antigravity)

**Files:** `web/src/features/fcrs/`.

- **Queue:** AG Grid with status chips, firewalls, age, owner; column filters, quick search,
  saved views (per user), CSV export.
- **FCR page:** header (number, requester, status, firewalls); **timeline** of every event;
  **flows table** (source, destination, service, verdict: "already allowed by <ACL> line n",
  "denied by <ACL> line n: <rule>", "needs a rule"), with the packet-tracer result per flow
  expandable; **per-firewall tabs**: the configuration and rollback in Monaco (read-only,
  syntax-coloured, copy button), review and evidence downloads; **path diagram** (React Flow):
  source DMZ → firewall(s) → destination, coloured by verdict.

**Acceptance criteria:** Playwright: the FCR_2 and FCR_3 lab runs render with every verdict and
file matching what is on disk; axe clean; works at 1280 px and tablet width.

## T5 — Live run console (Antigravity)

**Files:** `web/src/features/runs/`.

- Step tracker (each step: waiting, running, done, failed, with elapsed time) and the log
  streaming beside it, auto-scroll with pause, search in the log, download the log.
- Reached from the FCR page, the queue (a running FCR shows a pulse), and the home page.

**Acceptance criteria:** a line printed by a script appears in the browser within 1 s (measured);
reconnect after a network drop resumes without losing lines (SSE `Last-Event-ID`).

## T6 — Firewall page and time machine (Antigravity)

**Files:** `web/src/features/devices/`.

- Interfaces and DMZs (name, prefix, class with evidence, VLAN) from NetBox; recent FCRs; last
  sync and its result; "sync now" (T7).
- **Time machine:** pick two snapshots (or dates); Monaco diff of the ACLs and objects; each
  added line links to the FCR that added it (matched by the GAI remark and object names).

**Acceptance criteria:** the diff between the lab ASA's snapshots before and after a manual lab
change shows exactly the changed lines.

## T7 — Read-only actions (Antigravity)

**Files:** `gai/api/routes/actions.py`, `web/src/features/actions/`.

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
- One job at a time per device (the existing job lock); a busy device shows who holds it.
- Permissions: `fcr.submit` (engineer+), `fcr.analyse`, `netbox.sync`, `flow.check` (engineer+).
  Every action audited.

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
with the holder's name.

## T8 — Home dashboard (Antigravity)

- Tiles: FCRs this week and open now, share already allowed, median time from intake to plan,
  runs failed in 24 h, next NetBox sync; recent activity; my FCRs.

**Acceptance criteria:** every number matches a SQL query in the test; loads < 1.5 s.

## T9 — Documentation (Antigravity)

- New `docs/how-to/09-use-the-portal.md` (engineers and requesters), screenshots from the lab.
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
> task T2 only**, on branch `wp-11/t02-run-recording`. First write your implementation plan to
> `docs/workpackages/plans/WP-11-T02.md`, commit it, then **proceed**: tests first, implement,
> `tools/qa/check.sh --quick` until `RESULT: PASS`, open a pull request with
> `.github/pull_request_template.md` filled in. Record anything the work package can't resolve
> under **Blocked** and stop. Do not start another task.
