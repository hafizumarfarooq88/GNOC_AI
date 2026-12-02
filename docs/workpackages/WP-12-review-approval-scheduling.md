# WP-12 — Portal Phase 2: review, re-work, final approval, scheduling and implementation status

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 2 |
| Depends on | WP-11 lab gate (T10) signed |
| Planned by | Claude |
| Built by | **Antigravity, every task (T1–T10, T12–T15)** |
| Audited and fixed by | Claude, against `docs/qa/QA_AUDIT.md` (B1–B10); Claude fixes code errors and bugs |
| Escalated to Claude | None (record task, reason and date here if Antigravity fails a task or Hafiz asks Claude to build it) |
| Exit gate | T11 (lab), signed by Hafiz; GNOC manager co-signs |
| Changes firewalls | **No.** Engineers apply the change by hand. GAI only reads (post-check packet-tracer) |

## What this work package delivers

The technical approval of GAI's configuration, done in the portal. The business approval
(requester → HOD → InfoSec → SD ticket in Jira Service Management) has already happened on
email before the FCR reaches GAI (WP-11 intake).

1. An engineer reviews GAI's output and **approves**, **rejects** or **sends it back for re-work**
   with structured corrections. A re-work produces a new intent version, a new run and a
   v1 → v2 config diff.
2. **Final approval** by any one Senior engineer, Principal engineer or HOD. It can never be the
   uploader or the reviewer of that plan version.
3. **Scheduling:** next change window, a chosen window, or **immediate** (needs a second final
   approver, a reason, an incident/SD reference and step-up MFA).
4. An **implementation pack** for the engineer who applies the change by hand.
5. **Implementation status** against each GCR / GNOC CR number. The default is **Pending
   implementation**; the others are Implemented, Partially implemented, Deferred, Failed / Rolled
   back and Cancelled. "Implemented" needs a passing GAI post-check.
6. Notifications in the portal, by email and in Microsoft Teams.
7. **Audit-ready change records** (added 2026-11-15 after the competitor research, PORTAL-PLAN §2a):
   a deterministic impact summary and the back-out plan inside the hashed plan, the reviewer's risk
   rating and security-impact statement, the FCR / GCR / GNOC CR numbers and the expiry date in every
   ASA rule remark (T12); a post-implementation review sign-off and an emergency-change path,
   including retrospective registration of a change made during an incident (T13); a change-record
   export per FCR that maps to PCI DSS 4.0 6.5.1, ISO 27001:2022 A.8.32 and NIST 800-53 CM-3/CM-4
   (T14).
8. **Engineer findings and engineer-authored configuration** (added 2026-11-15): an engineer
   reports a gap or mistake in GAI's configuration, with or without their own config; GAI checks
   the finding and the engineer's config deterministically against a candidate copy of the
   firewall's running config, and a valid engineer config becomes a new plan version that goes
   through the normal approvals (T15).

Decisions behind it: PORTAL-PLAN §11, 2026-11-15 (items 8–15, 18–21).

## States

**FCR status** (`gai.fcrs.status`, extended by T1):

```
received → analyzing → awaiting_approval ("In review")
   awaiting_approval → rework_requested → analyzing (new intent version)
   awaiting_approval → final_approval → scheduled → implementation → post_implementation_review → closed
   awaiting_approval | final_approval → rejected
   final_approval → awaiting_approval (sent back by the final approver)
   any open state → cancelled
   analyzing → no_change_needed (all flows already allowed; closed with proof)
```

**Plan status** (`gai.plans.status`): `proposed → reviewed → approved`, or `rejected`;
`superseded` when a re-work creates a new version. `reviewed` is new.

**Implementation status** (per FCR and device, `gai.implementation_status_events`, T1):

| Status | Required fields | Rule |
| --- | --- | --- |
| `pending_implementation` | — | Set automatically when the FCR is scheduled. It's the default |
| `implemented` | implementer, implemented_at, post-check run id | The post-check run must have passed for every flow on that device |
| `partially_implemented` | the devices/flows done and not done, reason, next window (or TBD) | The not-done part stays pending |
| `deferred` | reason, new window id or `tbd` | The schedule moves; the owner and approvers are notified |
| `failed_rolled_back` | reason, rollback evidence (an upload or a post-rollback check run) | The FCR can be re-planned (new plan version, new approvals) |
| `cancelled` | reason | Final |

The FCR moves to `post_implementation_review` when every device is `implemented` (or the rest is
`cancelled`), and to `closed` when the review is signed (T13). A cancelled FCR closes without one.

## Order and dependencies

```
T1 (migration) ─ T2 (approval API + OPA) ─┬─ T3 (review UI + re-work) ─ T4 (agent-assist hook)
                                          ├─ T5 (final approval UI, step-up)
                                          └─ T6 (windows + scheduler) ─ T7 (implementation pack + status + post-check)
T8 (notifications) after T2 ─ T9 (dashboard tiles) ─ T10 (docs) ─ T11 (lab gate)
T12 (impact, back-out, remarks) after T1, before T3 · T13 (PIR, emergency) after T7 · T14 (change record) after T13
T15 (engineer findings and engineer config) after T3 and T12
```

T12–T15 were added on 2026-11-15; the lab gate T11 runs after them.

---

## T1 — Migration: review stages, schedules, windows, implementation status (Antigravity)

**Files:** `db/migrations/versions/<next>_review_and_scheduling.py` (next free number; set
`down_revision` to the head at branch time and rebase if another migration lands first),
`docs/database.md`, `tests/db/test_review_and_scheduling.py`.

- `gai.fcrs.status`: add `rework_requested`, `final_approval`, `scheduled`, `implementation`,
  `post_implementation_review`, `closed`. Keep the existing values. Add `retrospective boolean NOT
  NULL DEFAULT false` (T13).
- `gai.plans` (T15): add `origin text NOT NULL DEFAULT 'gai' CHECK (origin IN ('gai','engineer'))`
  and `authored_by text` (required when `origin='engineer'`); `origin`, `authored_by` and the
  engineer's source file hash are part of the canonical plan JSON, so they are covered by
  `plan_sha256`. Trigger: on an engineer-authored plan, `authored_by` can't be the `review`,
  `final` or `second` decider.
- `gai.engineer_findings` (T15): id, fcr, plan (the version the finding is about), device,
  `kind` (`gap`, `mistake`, `placement`, `too_broad`, `other`), target (flow number, config line or
  whole device), description, submitted config artifact id (nullable), submitted by, submitted at,
  validation run id, `verdict` (`pending`, `confirmed_gai_wrong`, `not_confirmed`,
  `engineer_config_invalid`), verdict details jsonb, resulting plan id (nullable). Append-only:
  a re-submission is a new row with `supersedes`. A view `gai.gai_defects` lists the
  `confirmed_gai_wrong` rows (the defects register).
- `gai.plans.status`: add `reviewed`. Extend the 0003 forward-only graph with:
  `proposed→reviewed`, `reviewed→approved`, `proposed|reviewed→rejected`,
  `proposed|reviewed→superseded`.
- `gai.approvals`: add `stage text NOT NULL DEFAULT 'final' CHECK (stage IN ('review','final','second'))`;
  replace `UNIQUE (plan_id)` with `UNIQUE (plan_id, stage)`. Add `decision` value `sent_back`.
  Add `risk text CHECK (risk IN ('low','medium','high'))` and `security_impact text`; a CHECK
  requires both on an approved `review` row (T12).
  Triggers:
  - `review` is allowed only on a `proposed` plan, `final` only on a `reviewed` plan, and
    `second` only when the schedule is `immediate`.
  - `decided_by` of `final` ≠ the `review` decider ≠ `gai.fcrs.uploaded_by`, and `second` ≠
    `final`. This is enforced in the trigger, not only in the API.
  - A plan becomes `approved` only with a `final` approved row (and a `second` approved row when
    the schedule is immediate).
- `gai.plan_corrections`: id, plan (the version being corrected), author, created, `items jsonb`
  (validated against `schemas/corrections.json`, T3), note, `source` (`engineer`, `agent_proposed`),
  `confirmed_by`, `confirmed_at`. Agent-proposed rows can't be used for a re-run until confirmed.
- `gai.change_windows`: id, name, scope (`default`, `site`, `device_group`, `device`),
  scope ref, `rrule text` (RFC 5545), start time, duration, `tz` (IANA, default
  `America/New_York`), active from/to, created by. `gai.freezes`: id, scope, scope ref, starts,
  ends, reason, allows_immediate bool. Every edit is a new row version (`superseded_by`), never an
  UPDATE of a used window.
- `gai.schedules`: id, fcr, plan, `mode` (`next_window`, `chosen_window`, `immediate`), window id
  (nullable for immediate), planned start, planned end, reason, incident ref, created by, created.
  `immediate` is the **emergency** path (T13): reason and incident ref are required by a CHECK.
- `gai.post_implementation_reviews` (T13): id, fcr, reviewed by, reviewed at, `outcome`
  (`as_expected`, `issues_resolved`, `issues_open`), incident refs, notes, `due_at`. Append-only.
  Trigger: the reviewer is not an implementer of that FCR; for an emergency or retrospective FCR the
  reviewer holds a final-approver role.
- `gai.implementation_status_events`: id, fcr, device (nullable = whole FCR), `status` (the six
  values above), set by, set at, reason, details jsonb (devices/flows done, next window,
  evidence artifact ids), post-check run id. Append-only (trigger rejects UPDATE/DELETE). A view
  `gai.implementation_status_current` gives the latest status per FCR and device.
  `pending_implementation` is inserted by trigger when a `gai.schedules` row is inserted.
- CHECKs enforce the required fields of each status (table above); `implemented` checks that
  the post-check run exists and finished `passed` (trigger).

**Acceptance criteria**
1. Up → down → up works; existing approvals become `stage='final'`.
2. Database tests (no API): self-approval in every pair (uploader/reviewer/final/second) is
   rejected; `final` on a `proposed` plan is rejected; `approved` without `final` is rejected;
   `implemented` without a passed post-check is rejected; an implementation event can't be
   updated or deleted.
3. Scheduling an FCR creates exactly one `pending_implementation` event per device in the plan.

## T2 — Approval and scheduling API, OPA policy (Antigravity)

**Files:** `gai/api/routes/reviews.py`, `gai/api/routes/schedules.py`,
`gai/api/routes/implementation.py`, `deploy/opa/gai/approval.rego`, `deploy/opa/gai/approval_test.rego`,
`tests/api/test_reviews.py`, `tests/api/test_schedules.py`, `tests/api/test_implementation.py`.

| Method and path | Permission | Body | Effect |
| --- | --- | --- | --- |
| `POST /fcrs/{id}/plans/{v}/review` | `plan.review` (engineer+) | `{decision: approved\|rejected\|rework, comment, plan_sha256, corrections?, risk?, security_impact?}` (risk and security_impact required with approved) | approved → plan `reviewed`, FCR `final_approval`; rejected → FCR `rejected` (comment required); rework → plan `superseded`, FCR `rework_requested`, corrections stored, re-run started |
| `POST /fcrs/{id}/plans/{v}/final` | `plan.final_approve` (senior, principal, hod) + step-up | `{decision: approved\|rejected\|sent_back, comment, plan_sha256, schedule}` | approved → schedule created (T6) and FCR `scheduled`; sent_back → FCR `awaiting_approval` |
| `POST /fcrs/{id}/plans/{v}/second` | `plan.final_approve` + step-up | `{decision, comment, plan_sha256}` | Only for immediate schedules; releases the change |
| `GET /approvals/inbox` | any engineer | — | Items waiting for me, split into "To review" and "Final approval" |
| `GET/POST /windows`, `/freezes` | `window.manage` (change manager, admin) | window/freeze | Versioned edits |
| `GET /windows/next?device=&count=10` | engineer+ | — | The next 10 windows for a device, with freezes applied |
| `POST /fcrs/{id}/reschedule` | `schedule.manage` (change manager, final approvers) | `{mode, window_id?, reason}` | New schedule row; the old one is superseded |
| `POST /fcrs/{id}/implementation` | `implementation.set` (engineer+) | `{device_id?, status, reason?, details?, post_check_run_id?}` | Appends an event; validates the required fields |
| `POST /fcrs/{id}/post-check` | `implementation.set` | `{device_id}` | Starts the post-check run (T7) |
| `POST /fcrs/{id}/pir` | `pir.sign` (engineer+; final-approver roles for emergency/retrospective) | `{outcome, notes, incident_refs?}` | Signs the post-implementation review; FCR `closed` (T13) |
| `GET /fcrs/{id}/change-record` | any engineer, auditor | — | The change record (T14), JSON or PDF (`?format=`) |
| `POST /fcrs/{id}/plans/{v}/findings` | `plan.review` (engineer+) | multipart: `{device_id, kind, target, description}` + optional config file (.txt ≤ 1 MB) or edited config text | Stores the finding, starts the validation run (T15) |
| `GET /fcrs/{id}/findings` | engineer+, auditor | — | Findings with verdicts and evidence |
| `POST /findings/{id}/adopt` | `plan.review`; the submitter only | `{plan_sha256}` (of the plan the finding was about) | Only for a valid engineer config: creates the engineer-authored plan version; the old one is `superseded`; FCR back to `awaiting_approval` |
| `GET /gai-defects` | engineer+, auditor | — | The defects register (T15) |

- `plan_sha256` in the body must equal the stored hash, or the API answers 409 ("the plan changed
  since you opened it").
- The API asks OPA (`data.gai.approval.allow` with input: user, roles, action, plan, FCR,
  previous deciders, schedule mode). The Release 1 rules are the separation of duties, the
  final-approver roles and the immediate second approver. The database triggers (T1) are the last
  line of defence, so a test calls the database directly to prove it.
- Step-up: final, second, immediate and reschedule-to-immediate require a token whose `acr`
  is `gai-step-up` and whose `auth_time` is < 5 min old, or they get 401 with
  `WWW-Authenticate: ... error="insufficient_user_authentication"`.
- Every call writes an audit row with the before and after status.

**Acceptance criteria**
1. A route × role table test covers every endpoint above.
2. An OPA unit test (`opa test deploy/opa`) covers every rule; the API refuses when OPA is down
   (fail closed) and `/ready` reports it.
3. A stale `plan_sha256` gives 409, and an old token gives a step-up challenge.
4. Mutation testing on `reviews.py` and `approval.rego` reaches a score ≥ 80 %.

## T3 — Review screen and re-work (Antigravity)

**Files:** `web/src/features/review/`, `schemas/corrections.json`, `gai/fcr/corrections.py`,
`scripts/fcr-corrections-apply.py`, `tests/unit/test_corrections.py`, `web/e2e/review.spec.ts`.

- On the FCR page, a **Review** panel: the plan version, its sha256 (short), the flows table, and
  per-firewall config/rollback (Monaco). Buttons: **Approve**, **Reject** (reason required),
  **Send back for re-work**.
- **Re-work form:** a list of corrections, each one of these types (`schemas/corrections.json`):
  - `flow.fix`: change a flow's source, destination, port or protocol (validated `ipaddress` / port range)
  - `flow.drop`: drop a flow, with a reason
  - `flow.add`: add a flow
  - `device.exclude` / `device.include`: change the firewalls in the path
  - `object.reuse`: use the existing object X instead of creating a new one
  - `placement.above`: place the rule above ACL line N, or above a named rule
  - `name.override`: object or remark naming
  - `note`: free text only (doesn't change the intent; it's kept for the record)
- `scripts/fcr-corrections-apply.py --fcr <n> --corrections file.json --output intent-vN.json`
  applies corrections to the latest intent deterministically and writes the new intent version.
  It runs by hand too. The worker then re-runs the usual GAI scripts on the new version.
- **Version compare:** pick v1 and v2; Monaco diff of each firewall's config, a list of the
  corrections applied, and the changed verdicts.

**Acceptance criteria**
1. Every correction type has a unit test (applied, invalid, conflicting).
2. Applying the same corrections twice gives the same intent (idempotent; sha256 compare).
3. Playwright: review → re-work with two corrections → v2 shown with its diff → approve.
4. Reject without a reason is impossible (UI and API).

## T4 — Agent-assist hook for re-work (Antigravity; the agent itself is Hafiz's `agents/` layer)

**Files:** `gai/api/routes/corrections.py`, `web/src/features/review/AgentProposal.tsx`,
`tests/api/test_agent_proposals.py`.

- `POST /fcrs/{id}/plans/{v}/corrections/propose {note}` queues the free-text note for the agent
  layer (a Temporal activity in `agents/`, behind a feature flag `GAI_AGENT_ASSIST=on|off`).
- The agent returns corrections in the `schemas/corrections.json` format. They're stored with
  `source='agent_proposed'` and shown as a proposal. The engineer must **confirm** (as is or edited)
  before the re-run. Nothing in this task generates configuration.
- When the flag is off or the agent fails, the UI says so, and the engineer enters the corrections by hand.

**Acceptance criteria:** an unconfirmed proposal can't start a re-run (API and DB); invalid agent
output is refused by schema validation and reported; the guard `tests/guards` confirms no LLM
import is in `gai/fcr/corrections.py` or any script.

## T5 — Final approval screen (Antigravity)

**Files:** `web/src/features/approvals/`, `web/e2e/final-approval.spec.ts`.

- **Approvals inbox** ("Waiting for me"): plan version, FCR, GCR and GNOC CR numbers, firewalls,
  flow count, reviewer, age. Filters and sorting.
- The final approval page shows the reviewer's decision and comments, the corrections history,
  the evidence, and the **schedule choice**: *Next change window* (shows the computed slot),
  *Choose a window* (a list of the next 10 windows for every device in the plan; only windows that
  fit the estimated duration are offered), *Immediate* (reason, incident/SD reference, and the
  request is sent to a second approver).
- Approve triggers the step-up prompt (Keycloak `gai-step-up` flow), then submits.

**Acceptance criteria:** Playwright: final approval by a Senior; the same user who reviewed sees
the button disabled with the reason; an immediate change waits for a second approver; a
`sent_back` returns it to the reviewer's inbox.

## T6 — Change windows and the scheduler (Antigravity)

**Files:** `gai/scheduling/windows.py`, `gai/worker/workflows/fcr_schedule.py`,
`web/src/features/calendar/`, `tests/unit/test_windows.py`, `tests/worker/test_fcr_schedule.py`.

- Window resolution: precedence per change > device > device group > site > default; freezes
  block `next_window` and `chosen_window` (and `immediate` unless `allows_immediate`). Time-zone
  maths uses `zoneinfo`, with tests across both daylight-saving changes.
- Estimated duration: from the plan (commands × the per-platform average from past manual
  implementations, at least 15 min). A slot is offered only if it fits before the window ends.
- Temporal workflow `FcrSchedule`: waits for the window start (timer), then sets the FCR to
  `implementation`, notifies the implementer group, and reminds 60 and 15 min before the start
  and at the window end if the status is still `pending_implementation`. If the window passes with
  the status still pending, it flags "window passed, not implemented" and asks for a deferral.
- Calendar (FullCalendar month/week/day/list): windows, freezes, scheduled FCRs coloured by
  implementation status; drag to reschedule (change manager; audited); ICS feed per user.
- The kill switch (admin) pauses every schedule workflow.

**Acceptance criteria:** property tests for window resolution; a Temporal replay test; a restart
of the worker while a change waits keeps its timer; the DST cases give the correct UTC times.

## T7 — Implementation pack, implementation status and post-check (Antigravity)

**Files:** `scripts/fcr-implementation-pack-export.py` (builds on `scripts/fcr-reviewer-pack-export.py`),
`scripts/asa-change-postcheck-validate.py` (reuses `scripts/asa-packet-tracer-validate.py` and
`gai/asa/proof.py`), `web/src/features/implementation/`, `tests/unit/test_implementation_pack.py`,
`web/e2e/implementation.spec.ts`.

- **Implementation pack** (per FCR, one folder and a ZIP): references (SD, email subject, GCR,
  GNOC CR), approvals (who, when, plan sha256), the window, per firewall `config.txt`,
  `rollback.txt`, pre-check and post-check commands, the expected packet-tracer result for each
  flow, the impact summary and the back-out plan (T12), and a step-by-step checklist. The pack's hash is recorded; the pack is regenerated only
  from an approved plan.
- **Implementation panel** on the FCR page and in the queue: per device a status selector with
  **Pending implementation** pre-selected, and the other five statuses. Each one opens a form with
  its required fields (States table). **Implemented** offers **Run post-check** first and stays
  disabled until the post-check passed for that device.
- The post-check runs packet-tracer read-only for every flow on that device and checks that the new
  lines are in the running config (`show running-config` section match). The result is stored as
  a run with artifacts; a failure shows which flow failed and suggests "Failed / Rolled back" or a fix.
- The queue has a filter: "Pending implementation, window passed".
- **Added 2026-12-02 (WP-22):** the pack and the post-check also cover switch and router items:
  per device the WP-22 commands, back-out and checks; the post-check re-runs the switch path check
  and the route walk on a fresh `l2-l3-state` collection instead of packet-tracer.

**Acceptance criteria**
1. The pack built by the script by hand equals the one the portal offers (same hashes).
2. `implemented` can't be set before a passing post-check (UI, API, DB).
3. A partially implemented FCR keeps the remaining devices pending, and the FCR stays open.
4. The post-check works against the lab ASA after a manual apply (lab), and against the replay
   fixture in CI.

## T8 — Notifications: portal, email, Microsoft Teams (Antigravity)

**Files:** `gai/notify/` (`portal.py`, `email.py`, `teams.py`, `templates/`),
`db/migrations/versions/<next>_notifications.py` (`gai.notifications`, `gai.subscriptions`),
`web/src/features/notifications/`, `tests/unit/test_notify.py`.

- Events: review needed, re-work done (v2 ready), final approval needed, second approval needed,
  approved and scheduled, reminder 60/15 min before the window, window passed with no
  implementation, status changed, post-check failed.
- **Portal:** a bell with an unread count (SSE), and "My queue".
- **Email:** SMTP relay settings in `gai.env` (host, port, STARTTLS) with credentials in OpenBao;
  HTML and plain-text templates; links to the portal; no configuration content in the email.
- **Teams:** an incoming webhook or Workflows URL per channel (stored in OpenBao) with an Adaptive
  Card (summary, buttons that open the portal; approving from Teams is out of scope for Release 1).
- Each user picks which events reach them by which channel; admins set channel defaults per site.
- Delivery runs as a Temporal activity with retries; failures are visible to admins.

**Acceptance criteria:** each event renders on every channel (snapshot tests); the SMTP and
Teams senders are tested against local fakes (smtp4dev / a mock HTTP server); no secret is in the
logs; a delivery failure retries and then alerts.

## T9 — Dashboard tiles (Antigravity)

- Waiting for review, waiting for final approval, scheduled this week, pending implementation
  with the window passed, deferred, implemented this month, median time from upload to final approval.
- **Change speed and quality** (added 2026-11-15): median and 90th-percentile time per stage
  (upload → GAI plan ready → reviewed → final approval → implemented → closed), the share of FCRs
  closed as "already allowed", the re-work rate, the post-check first-time pass rate, emergency
  changes this month, post-implementation reviews overdue, and **GAI accuracy**: findings
  confirmed (GAI was wrong) per 100 FCRs, and the share of plans approved without an
  engineer-authored version. Filter by site and month; CSV export.

**Acceptance criteria:** every number matches a SQL query in the test.

## T10 — Documentation (Antigravity; Claude audits)

- `docs/how-to/09-use-the-portal.md`: review (with the risk rating and security impact), re-work,
  final approval, scheduling, emergency and retrospective changes, implementation status,
  post-check, the post-implementation review and the change record, with screenshots from the lab.
- `docs/how-to/08-operate-the-portal.md`: change windows, freezes, the kill switch, and email and
  Teams settings (each command, its purpose, the expected output, and what to do if it fails).

## T11 — Lab gate (Hafiz with two engineers; Claude prepares the scenario sheet and audits)

1. 36 scenarios: approve; reject; re-work (each correction type); agent proposal confirmed and
   refused; self-approval attempts in every pair; immediate with and without a second approver; a
   chosen window; a freeze; DST; a window passed; every implementation status; a failed
   post-check; a worker restart while waiting; approve without a risk rating (refused); a remark
   check on the lab ASA after apply; a PIR by the implementer (refused); an overdue PIR; a
   retrospective FCR that resolves a drift alert; a change-record export checked against the
   PCI 6.5.1 field list.
2. Eight engineer-finding scenarios (T15): a real gap GAI missed (confirmed); a finding GAI's plan
   already covers (not confirmed, with the rule shown); an engineer config that is too broad; one
   that misses a flow; one with a forbidden command (`username`); one that changes a rule outside
   the FCR; a valid config adopted and approved by two other engineers; the author trying to
   approve their own config (refused).
3. Five lab FCRs end to end on the PNETLab ASAs, applied by hand from the pack, post-checked, closed.
4. Every email and Teams message received; no secret in any message or log.
5. UAT sign-off by two engineers and a senior approver.

## T12 — Impact summary, back-out plan and rule metadata in the hashed plan (Antigravity)

Added 2026-11-15 (competitor research, PORTAL-PLAN §2a). PCI DSS 4.0 6.5.1 and NIST 800-53 CM-4 ask
for the security impact and a back-out procedure **per change**; every NSPM product writes the
ticket number into the rule. Everything here is deterministic Python: no LLM in `gai/asa/`.

**Files:** `gai/remark.py` (new), `gai/asa/prepare.py` (`_remark` uses it), `gai/plan_impact.py`
(new), the canonical plan JSON writer, `schemas/plan.json`, `web/src/features/review/ImpactPanel.tsx`,
`tests/unit/test_remark.py`, `tests/unit/test_plan_impact.py`, the existing `tests/unit/test_fcr_names.py`
expectations.

- **Remark format** (`gai/remark.py`, one `format()` and one `parse()`, round-trip tested):
  `GAI <fcr> CR <gnoc_cr> GCR <gcr> EXP <yyyy-mm-dd> <description>`. `EXP` is left out for
  permanent access. The fixed part is never cut; the description is cut between words so the whole
  remark stays ≤ 100 characters (the ASA limit). If the fixed part alone is over 100, the plan
  fails with a plain error (no silent cut). `parse()` reads both this format and the current
  `<fcr> <description>` remarks, so the drift matcher (WP-20 T8) and the later expiry and
  recertification sweeps can read every GAI rule. The owner and business reason stay in the
  database (`gai.fcrs`, WP-11 T1), keyed by the FCR number in the remark.
- **Impact summary** (`gai/plan_impact.py`), computed from the plan and part of the canonical
  plan JSON, so it's covered by `plan_sha256`: firewalls and ACLs touched; rules added; objects
  added and reused; permits placed above an explicit deny (with the deny line and its hit count);
  internet-pattern rules; rules to a public address through a specific route; flows already
  allowed; the access expiry; and a computed level (`high` if any permit goes above a deny or
  to the internet, `medium` if any rule is to a public address or any object is new, else `low`).
  The rules for the level are a table in the code with a test per row.
- **Back-out plan** in the canonical plan JSON (hashed): per firewall the rollback commands
  (already produced), when to roll back (any post-check flow fails, or the implementer sees
  service impact), the post-rollback check (the same packet-tracer flows expecting the pre-change
  result), and the estimated rollback time.
- **Review form:** the impact panel shows the computed level; the reviewer picks the **risk**
  (`low`, `medium`, `high`; defaulting to the computed level, and a lower choice needs a comment)
  and writes the **security impact** statement (required). Both are stored on the review approval
  row (T1), which is bound to the plan hash.

**Acceptance criteria**
1. `parse(format(x)) == x` for generated metadata (Hypothesis), every remark ≤ 100 characters, and
   the old remark format still parses.
2. Changing the expiry, the impact or the back-out text changes `plan_sha256` (and so voids an
   approval).
3. Every impact-level row has a test; the lab ASA shows the new remark after a manual apply.
4. A review approval without risk or security impact is refused (UI, API and DB).

## T13 — Post-implementation review and the emergency-change path (Antigravity)

Added 2026-11-15. ISO 27001:2022 A.8.32 auditors look for a post-implementation review and a
controlled emergency path.

**Files:** `gai/api/routes/pir.py`, `gai/worker/workflows/pir_due.py`, `web/src/features/pir/`,
`web/src/features/retrospective/`, `tests/api/test_pir.py`, `web/e2e/pir.spec.ts`.

- **Post-implementation review (PIR):** when every device is implemented, the FCR moves to
  `post_implementation_review` and the reviewer of the plan (or any engineer who did not
  implement it) gets it in "My queue". The form: outcome (`as_expected`, `issues_resolved`,
  `issues_open`), incident references, notes. `issues_open` keeps the FCR open and notifies the
  final approver. Due within 5 working days (setting); overdue PIRs are notified and counted (T9).
- **Emergency change = immediate schedule** (already: second approver, reason, incident or SD
  reference, step-up MFA). In addition: it's labelled **Emergency** everywhere, its PIR is due
  within 2 working days and must be signed by a final-approver role.
- **Retrospective registration:** when a change was made by hand during an incident, an engineer
  uploads the FCR with **"Already applied during incident"** ticked (incident reference and the
  time it was applied are required). GAI runs the normal analysis, which should find every flow
  already allowed; the run is the evidence. Review and final approval happen as usual, marked
  retrospective, and the PIR is mandatory. A drift alert (WP-20 T8) can be resolved by linking it
  to the retrospective FCR.

**Acceptance criteria:** an implementer can't sign the PIR of their own change (API and DB); an
emergency PIR by an engineer without a final-approver role is refused; the PIR-due reminder fires
in a Temporal test with a time skip; a retrospective FCR closes only with a PIR and appears in the
emergency count.

## T14 — Change record export (Antigravity)

Added 2026-11-15.

**Files:** `scripts/fcr-change-record-export.py`, `gai/fcr/change_record.py`,
`docs/compliance/change-record-mapping.md` (new), `tests/unit/test_change_record.py`.

- One record per FCR, JSON and PDF (and inside the evidence ZIP): references (SD ticket, email
  subject, GCR, GNOC CR), business reason, rule owner, access expiry, the impact summary and risk
  rating, the security-impact statement, the approvals (who, when, role, plan sha256), the
  testing evidence (packet-tracer before and after), the back-out plan, the implementation status
  history, the PIR, the emergency or retrospective flag, and the audit-chain hash of each event.
- `docs/compliance/change-record-mapping.md` maps each field to PCI DSS 4.0 6.5.1 (reason, impact,
  approval, testing, back-out) and 1.2.2, ISO 27001:2022 A.8.32, and NIST 800-53 CM-3, CM-4 and
  CM-5. Claude reviews the mapping in the audit.
- Runs by hand: `fcr-change-record-export.py --fcr FCR-0148 --format pdf --output <dir>`.

**Acceptance criteria:** the record built by hand equals the portal download (same hash); a
field missing in the database is shown as "missing" (never left out silently); every mapped
requirement has at least one field.

## T15 — Engineer findings and engineer-authored configuration (Antigravity)

Added 2026-11-15 (decision 21). An engineer who finds, or suspects, a gap or a mistake in GAI's
configuration reports it, optionally with their own configuration, and GAI checks it. **The check
is deterministic Python** (no LLM in `gai/asa/` or the script). It runs on a candidate copy of the
firewall's configuration and never logs in to the firewall. Release 1 covers ASA; the same check
for FTD/FMC comes with Phase 6, when GAI writes FTD changes.

**Files:** `gai/asa/candidate.py` (new), `gai/asa/engineer_check.py` (new),
`scripts/asa-engineer-config-validate.py` (new), `gai/api/routes/findings.py`,
`web/src/features/review/Findings.tsx`, `tests/unit/test_candidate.py`,
`tests/unit/test_engineer_check.py`, `tests/api/test_findings.py`, `web/e2e/findings.spec.ts`,
`docs/scripts/README.md`.

**How the engineer submits** (a **Report a finding** panel on the review page, T3):
1. Flag a problem without a config: pick the flow, the config line or the whole firewall, the kind
   (`gap`, `mistake`, `placement`, `too_broad`, `other`) and describe it.
2. Edit GAI's configuration in the Monaco editor and submit the edited version.
3. Upload a `.txt` file with the commands they would apply on that firewall (≤ 1 MB, checked as
   text by magic bytes, UTF-8 or ASCII only).

**What the check does** (`asa-engineer-config-validate.py --fcr <n> --plan <v> --device <name>
--config <file>`; without `--config` it checks a finding against GAI's own plan):
1. **Command safety.** Parse with `gai/asa/parse.py`. Only the commands an FCR change can need are
   allowed: `object`, `object-group` and their members, `access-list` (including `line N`, `remark`
   and `no access-list`), `access-group` for an ACL already bound, `nat` (only when the FCR has NAT
   flows) and `write memory`. Anything else is refused with its line number: `username`, `crypto`,
   `aaa`, `interface`, `route`, `router`, `write erase`, `clear`, `reload`, `configure`, unknown or
   malformed lines. The allowlist is one table in the code with a test per row.
2. **Candidate config.** `gai/asa/candidate.py` applies the commands, in order, to a copy of the
   latest running config (the newest WP-20 backup, or the plan's discovery when newer; the source
   and its time are shown): new objects and groups, ACE insertion at `line N` or at the end,
   `no` removals, and renumbering exactly as the ASA does. A command that can't apply (an unknown
   object, a line number past the end) is a finding against the config.
3. **Coverage.** `check_flow` (`gai/asa/flow.py`) for every FCR flow on that firewall, against
   the candidate: each flow must be allowed. Missing flows are listed with the rule that denies them.
4. **Nothing extra.** Every new or widened permit must fall inside the union of the FCR's flows
   for that firewall (address ranges, protocols and port ranges, computed with `ipaddress` and
   integer ranges). Anything wider is reported with the exact extra traffic, for example "allows
   tcp 1–65535; the FCR asks for tcp 443".
5. **No collateral change.** Any removed or changed existing ACE, object or group that GAI's plan
   doesn't touch and the FCR doesn't need is reported.
6. **Same quality checks as GAI's own plans:** permits placed above an explicit deny, internet
   destinations (the route-aware rule of `gai/asa/prepare.py`), duplicate objects where an existing
   one could be reused, a new rule shadowed by an earlier deny, and the remark format (T12).
7. **Compare with GAI's plan.** A semantic diff per flow and per rule: `same_effect`, `narrower`,
   `broader`, `fixes_gap`, `introduces_gap`, plus the text diff in Monaco.

**Verdict** (per finding, stored with its evidence):
- `confirmed_gai_wrong`: GAI's plan fails a check that the engineer's config (or the engineer's
  description, re-checked) passes. For example: "flow 4 is not allowed by GAI's plan (denied by
  line 52); it is allowed by yours".
- `not_confirmed`: GAI's plan already passes, with the proof (for example "flow 4 is allowed by
  rule 41").
- `engineer_config_invalid`: the engineer's config fails one or more checks, listed.

A finding without a config is checked against GAI's plan only. The engineer fixes their config and
submits again as often as needed; every try is kept.

**After a valid engineer config:**
- The submitter can **adopt** it. GAI creates a new plan version with `origin='engineer'`: the
  engineer's commands, the rollback GAI derives from them (`gai/asa/candidate.py` knows what was
  added and removed), the impact summary and the back-out plan (T12), and a new `plan_sha256`.
- It goes through the normal review and final approval. The author can't review or approve it
  (API, OPA and the T1 trigger). It is labelled **Engineer-authored** everywhere, including the
  implementation pack and the change record (T14).
- The post-check after apply is the same live packet-tracer proof as for GAI's plans.

**Defects register:** every `confirmed_gai_wrong` finding appears in `gai.gai_defects` and on a
**GAI defects** page (FCR, device, kind, what failed, the evidence). Hafiz routes it to Claude as a
bug: Claude fixes the planner and adds a regression test built from the case (addresses sanitised
with `gai/sanitize.py`), as `AGENTS.md` describes for fixes.

**Acceptance criteria**
1. Every allowlist row has a test; a config containing `username` or `write erase` is refused with
   its line number.
2. Candidate tests: line insertion and renumbering match recorded ASA behaviour (fixtures from the
   lab ASA: the same commands applied for real, then `show access-list`); `no` removals; an
   unknown object is reported.
3. The eight T11 scenarios run in CI from fixtures, each giving the expected verdict.
4. "Nothing extra" property test (Hypothesis): a config made only of the FCR's own flows is never
   reported as broader; widening any one port or address is always reported.
5. The script run by hand gives the same verdict and evidence as the portal (same hash).
6. Adopting creates a plan whose hash covers `origin` and `authored_by`; the author's own review
   is refused by the database; `tests/guards` confirms no LLM import in the new modules.
7. Mutation score ≥ 80 % on `engineer_check.py` and `candidate.py`.

---

## Kickoff prompt for Antigravity

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/PORTAL-PLAN.md`,
> `docs/workpackages/WP-12-review-approval-scheduling.md` and `docs/qa/QA_AUDIT.md` (sections A, B9).
> Work on **WP-12 task T1 only**, on branch `wp-12/t01-review-scheduling-migration`. First write
> your implementation plan to `docs/workpackages/plans/WP-12-T01.md`, commit it, then **proceed**:
> tests first, implement, `tools/qa/check.sh` until `RESULT: PASS` (G7 must run), open a pull
> request with `.github/pull_request_template.md` filled in. Record anything the work package
> can't resolve under **Blocked** and stop. Do not start another task.
