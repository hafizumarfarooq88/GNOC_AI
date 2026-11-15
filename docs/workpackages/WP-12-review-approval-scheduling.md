# WP-12 — Portal Phase 2: review, re-work, final approval, scheduling and implementation status

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 2 |
| Depends on | WP-11 lab gate (T10) signed |
| Planned by | Claude |
| Built by | **Antigravity, every task (T1–T10)** |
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

Decisions behind it: PORTAL-PLAN §11, 2026-11-15 (items 8–15).

## States

**FCR status** (`gai.fcrs.status`, extended by T1):

```
received → analyzing → awaiting_approval ("In review")
   awaiting_approval → rework_requested → analyzing (new intent version)
   awaiting_approval → final_approval → scheduled → implementation → closed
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

The FCR moves to `closed` when every device is `implemented`, or the FCR is `cancelled`.

## Order and dependencies

```
T1 (migration) ─ T2 (approval API + OPA) ─┬─ T3 (review UI + re-work) ─ T4 (agent-assist hook)
                                          ├─ T5 (final approval UI, step-up)
                                          └─ T6 (windows + scheduler) ─ T7 (implementation pack + status + post-check)
T8 (notifications) after T2 ─ T9 (dashboard tiles) ─ T10 (docs) ─ T11 (lab gate)
```

---

## T1 — Migration: review stages, schedules, windows, implementation status (Antigravity)

**Files:** `db/migrations/versions/<next>_review_and_scheduling.py` (next free number; set
`down_revision` to the head at branch time and rebase if another migration lands first),
`docs/database.md`, `tests/db/test_review_and_scheduling.py`.

- `gai.fcrs.status`: add `rework_requested`, `final_approval`, `scheduled`, `implementation`,
  `closed`. Keep the existing values.
- `gai.plans.status`: add `reviewed`. Extend the 0003 forward-only graph with:
  `proposed→reviewed`, `reviewed→approved`, `proposed|reviewed→rejected`,
  `proposed|reviewed→superseded`.
- `gai.approvals`: add `stage text NOT NULL DEFAULT 'final' CHECK (stage IN ('review','final','second'))`;
  replace `UNIQUE (plan_id)` with `UNIQUE (plan_id, stage)`. Add `decision` value `sent_back`.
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
| `POST /fcrs/{id}/plans/{v}/review` | `plan.review` (engineer+) | `{decision: approved\|rejected\|rework, comment, plan_sha256, corrections?}` | approved → plan `reviewed`, FCR `final_approval`; rejected → FCR `rejected` (comment required); rework → plan `superseded`, FCR `rework_requested`, corrections stored, re-run started |
| `POST /fcrs/{id}/plans/{v}/final` | `plan.final_approve` (senior, principal, hod) + step-up | `{decision: approved\|rejected\|sent_back, comment, plan_sha256, schedule}` | approved → schedule created (T6) and FCR `scheduled`; sent_back → FCR `awaiting_approval` |
| `POST /fcrs/{id}/plans/{v}/second` | `plan.final_approve` + step-up | `{decision, comment, plan_sha256}` | Only for immediate schedules; releases the change |
| `GET /approvals/inbox` | any engineer | — | Items waiting for me, split into "To review" and "Final approval" |
| `GET/POST /windows`, `/freezes` | `window.manage` (change manager, admin) | window/freeze | Versioned edits |
| `GET /windows/next?device=&count=10` | engineer+ | — | The next 10 windows for a device, with freezes applied |
| `POST /fcrs/{id}/reschedule` | `schedule.manage` (change manager, final approvers) | `{mode, window_id?, reason}` | New schedule row; the old one is superseded |
| `POST /fcrs/{id}/implementation` | `implementation.set` (engineer+) | `{device_id?, status, reason?, details?, post_check_run_id?}` | Appends an event; validates the required fields |
| `POST /fcrs/{id}/post-check` | `implementation.set` | `{device_id}` | Starts the post-check run (T7) |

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
  flow, and a step-by-step checklist. The pack's hash is recorded; the pack is regenerated only
  from an approved plan.
- **Implementation panel** on the FCR page and in the queue: per device a status selector with
  **Pending implementation** pre-selected, and the other five statuses. Each one opens a form with
  its required fields (States table). **Implemented** offers **Run post-check** first and stays
  disabled until the post-check passed for that device.
- The post-check runs packet-tracer read-only for every flow on that device and checks that the new
  lines are in the running config (`show running-config` section match). The result is stored as
  a run with artifacts; a failure shows which flow failed and suggests "Failed / Rolled back" or a fix.
- The queue has a filter: "Pending implementation, window passed".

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

**Acceptance criteria:** every number matches a SQL query in the test.

## T10 — Documentation (Antigravity; Claude audits)

- `docs/how-to/09-use-the-portal.md`: review, re-work, final approval, scheduling, implementation
  status, and post-check, with screenshots from the lab.
- `docs/how-to/08-operate-the-portal.md`: change windows, freezes, the kill switch, and email and
  Teams settings (each command, its purpose, the expected output, and what to do if it fails).

## T11 — Lab gate (Hafiz with two engineers; Claude prepares the scenario sheet and audits)

1. 30 scenarios: approve; reject; re-work (each correction type); agent proposal confirmed and
   refused; self-approval attempts in every pair; immediate with and without a second approver; a
   chosen window; a freeze; DST; a window passed; every implementation status; a failed
   post-check; a worker restart while waiting.
2. Five lab FCRs end to end on the PNETLab ASAs, applied by hand from the pack, post-checked, closed.
3. Every email and Teams message received; no secret in any message or log.
4. UAT sign-off by two engineers and a senior approver.

---

## Kickoff prompt for Antigravity

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/PORTAL-PLAN.md`,
> `docs/workpackages/WP-12-review-approval-scheduling.md` and `docs/qa/QA_AUDIT.md` (sections A, B9).
> Work on **WP-12 task T1 only**, on branch `wp-12/t01-review-scheduling-migration`. First write
> your implementation plan to `docs/workpackages/plans/WP-12-T01.md`, commit it, then **proceed**:
> tests first, implement, `tools/qa/check.sh` until `RESULT: PASS` (G7 must run), open a pull
> request with `.github/pull_request_template.md` filled in. Record anything the work package
> can't resolve under **Blocked** and stop. Do not start another task.
