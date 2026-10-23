# WP-11 — Portal Phase 1: visibility (the read-only portal)

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 1 |
| Depends on | WP-10 exit gate signed |
| Written by | Claude |
| Built by | Antigravity (T2–T8); Claude (T1 migration, T9 docs) |
| Audited by | Claude, against `docs/qa/QA_AUDIT.md` |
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

## T1 — Runs, steps and artifacts in the database (Claude)

**Files:** `db/migrations/versions/0004_runs.py`, `docs/database.md`, `tests/db/test_runs.py`.

- `gai.runs`: id, kind (`fcr_inbox`, `fcr_device`, `netbox_sync`, `script`), parent run, FCR,
  device, started/finished, status, trigger (`timer`, `portal`, `cli`), actor, summary JSON.
- `gai.run_steps`: run, number, title, script, command line as shown, started/finished,
  status, the lines it printed, the JSON result.
- `gai.artifacts`: run, kind (`config`, `rollback`, `review`, `evidence`, `summary`, `trace`,
  `check`, `discovery`, `log`), path, sha256, size, created.
- Rows of a finished run cannot change (trigger), like plans and approvals.

**Acceptance criteria:** migration up/down/up; a finished run's rows reject UPDATE and DELETE.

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

- Upload a Word FCR (stored in the inbox; the run starts and its console opens), re-run the
  analysis of an FCR, run the NetBox sync now, check one flow (source, destination, service,
  firewall). All through the worker (WP-10 T6) using the existing scripts.
- One job at a time per device (the existing job lock); a busy device shows who holds it.
- Permissions: `fcr.submit` (requester+), `fcr.analyse`, `netbox.sync`, `flow.check` (engineer+).
  Every action audited.

**Acceptance criteria:** each action produces the same files as the same script run by hand;
no action can reach a script outside the allowlist; a second sync while one runs is refused
with the holder's name.

## T8 — Home dashboard (Antigravity)

- Tiles: FCRs this week and open now, share already allowed, median time from intake to plan,
  runs failed in 24 h, next NetBox sync; recent activity; my FCRs.

**Acceptance criteria:** every number matches a SQL query in the test; loads < 1.5 s.

## T9 — Documentation (Claude)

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
