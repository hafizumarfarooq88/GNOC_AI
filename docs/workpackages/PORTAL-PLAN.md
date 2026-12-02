# GAI Portal — master plan

| | |
| --- | --- |
| What | The interactive web portal for firewall change requests: intake, review, approval, scheduling, execution, verification, rollback, history and audit |
| Written by | Claude (research, plan, QA audit) |
| Built by | **Antigravity CLI builds everything** (code, scripts, migrations, installer, CI, tests), one task and one PR at a time |
| Planned, audited and fixed by | Claude: plans every work package, audits every PR (`docs/qa/QA_AUDIT.md` B1–B10), fixes code errors and bugs. Claude builds only when Antigravity has failed a task or Hafiz asks |
| Owner | Hafiz (product owner, phase sign-off) |
| Status | Revised 2026-11-15 (Release 1 scope). Task-level work packages: WP-10, WP-11, WP-12, WP-20, WP-21 |

## 1. Goal

One web portal where GNOC engineers and requesters handle a firewall change request from start
to finish, at the standard of the market leaders (Tufin SecureChange, AlgoSec FireFlow, FireMon,
ServiceNow with Itential), plus capabilities they do not offer as standard (section 4).

- **Interactive:** every FCR, plan, approval, run and piece of evidence is a page with live
  updates, not a file in a folder.
- **Flexible:** approval rules, change windows, forms, notifications and roles are settings an
  admin changes in the portal, not code.
- **Operationally sound:** nothing reaches a firewall without a recorded approval of that exact
  plan, inside its window (or as an approved urgent change), with proof before and after and an
  automatic rollback.

**How FCRs reach GAI (2026-11-15).** The business approval stays on email: the requester sends
the FCR, the HOD approves or rejects, InfoSec reviews and approves or rejects, and the Service Desk
raises a ticket in Jira Service Management and assigns it to GNOC. GAI therefore receives an FCR
that is **already business-approved**: an engineer uploads the Word FCR with the SD ticket, the email
subject, the GCR ticket number and the GNOC CR number, and attaches the approval emails. The
approvals inside the portal are the **technical approval of GAI's configuration**: engineer review
(approve, reject or send back for re-work), then final approval by a Senior engineer, Principal
engineer or HOD. A web request form for requesters is in the backlog, not Release 1.

**Release 1** (phases 0–3b, section 9) also brings device configuration management
(CatTools-style backups, show commands and compare, for every NetBox device), and the IPAM planner
and public IP tracker.

The rules that already govern GAI stay in force: deterministic Python makes and checks every
firewall change; no LLM in the write path; every job is a script in `scripts/` that runs by hand
without the portal; secrets only through OpenBao.

## 2. What the market leaders offer (benchmark)

Every capability below is in scope. The column on the right says in which phase GAI gets it.

| # | Capability | Market leaders | GAI phase |
| --- | --- | --- | --- |
| M1 | Access request forms with business justification, attachments, custom fields | All | 2 |
| M2 | Topology / path analysis: which firewalls a flow crosses | Tufin, AlgoSec, FireMon | 1 (NetBox), 7 (Batfish path) |
| M3 | "Already allowed?" check before any change is designed | Tufin, AlgoSec | 1 (exists today) |
| M4 | Change design that reuses existing objects and places rules correctly | Tufin Designer, AlgoSec | 1 (exists today) |
| M5 | Risk analysis against a security policy / zone matrix (e.g. PCI) | Tufin USP, AlgoSec, FireMon | 7 |
| M6 | Multi-step approval workflows, configurable per request type | All | 3 |
| M7 | SLA timers, reminders, escalation, delegation (out of office) | ServiceNow, Tufin | 3 |
| M8 | Change calendar, maintenance windows, freezes / blackout periods | ServiceNow, JSM Premium | 3 |
| M9 | Automatic provisioning to the firewall | Tufin, AlgoSec, Itential | 4 (ASA), 6 (FTD) |
| M10 | Verification that the change works as designed | Tufin Verifier, Itential pre/post checks | 4 |
| M11 | Rollback on failure | Itential | 4 |
| M12 | Ticketing integration (Jira, ServiceNow), both directions | All | 5 |
| M13 | Rule recertification and expiry of temporary access | Tufin, AlgoSec, FireMon | 7 |
| M14 | Policy cleanup: unused, shadowed, redundant rules (hit counts) | Tufin, AlgoSec, FireMon | 7 |
| M15 | Rule removal / decommission requests | Tufin, AlgoSec | 7 |
| M16 | Compliance and audit reports | All | 1 (evidence), 7 (compliance) |
| M17 | Dashboards and KPIs (volume, lead time, SLA) | All | 1, 3 |
| M18 | Role-based access, SSO, MFA | All | 0 |
| M19 | REST API for everything | All | 0 onwards |
| M20 | Multi-vendor support | All | 6 (FTD), 8 (others) |

### 2a. Competitor research, 2026-11-15

A five-part review of Tufin, AlgoSec, FireMon (Skybox shut down in February 2025), Cisco Security
Cloud Control, the config backup tools (SolarWinds NCM, CatTools, ManageEngine, BackBox, Unimus,
rConfig, Oxidized), the IPAM suites (Infoblox, BlueCat, EfficientIP, NetBox Labs) and the network
model platforms (Forward, IP Fabric, NetBrain, Itential, Gluware, Batfish).

**Where GAI is ahead** (none of these appear in any vendor's public material): approval bound to
the sha256 of the plan; packet-tracer proof on the live ASA; FMC 6.6.4/7.0 policy handling with
the FMC policy export and system-backup check; drift matched to a change request; an IPAM planner
checked against firewall routes, ACL objects and NAT with a locked reservation; on-prem with no
per-device licence.

**Added to Release 1** (decided 2026-11-15, items 18–21 in §11):

| Addition | Why | Where |
| --- | --- | --- |
| Business reason, rule owner and access expiry captured at intake | Recertification and expiry need them later; PCI 6.5.1 asks for the reason | WP-11 T1, T7 |
| FCR / GNOC CR / GCR numbers and expiry in every ASA rule remark | Every later lifecycle feature (expiry sweeps, recertification, drift matching) reads it | WP-12 T12 |
| Deterministic impact summary and back-out plan inside the hashed plan; reviewer's risk rating and security-impact statement | PCI DSS 4.0 6.5.1, NIST 800-53 CM-4 | WP-12 T12 |
| Post-implementation review sign-off; emergency path; retrospective registration of incident changes | ISO 27001:2022 A.8.32 | WP-12 T13 |
| Change-record export mapped to PCI / ISO / NIST | Audit evidence per change | WP-12 T14 |
| Change speed and quality metrics | Every vendor reports lead time | WP-12 T9 |
| Drift resolution and a config-integrity evidence report | PCI DSS 4.0 1.2.8 | WP-20 T1, T8 |
| VLAN and subnet finders built on NetBox's available-vlans / available-prefixes | Standard in every IPAM; less code to own | WP-21 T3, T4 |
| Engineer findings: report a gap or mistake, optionally with their own config; GAI checks it deterministically (coverage, nothing extra, no collateral change, quality checks, compare with GAI's plan); a valid config becomes an engineer-authored plan version with the normal approvals; a GAI defects register and accuracy metric | Engineers must be able to correct GAI and prove it; GAI learns from every confirmed mistake | WP-12 T15 |

**Recommended next, after Release 1** (not decided yet): rule cleanup analytics (shadowed,
redundant, unused by hit count, in `fwexpert/`), recertification campaigns and expiry sweeps, rule
removal requests, a zone-matrix risk check, a Batfish-style "nothing outside the requested traffic
changed" proof for ASA, syslog-triggered backups, Jira write-back of evidence, and a read-only MCP
server over the scripts (in `agents/`). **Later:** automated push with automatic rollback, CVE
matching, ServiceNow. **Not planned:** other firewall vendors, cloud security groups, DNS/DHCP.

## 3. Who uses it (roles)

Roles are Keycloak groups mapped to permissions in GAI (revised 2026-11-15). Admins can create
custom roles. With AD over LDAPS (Phase 4), AD groups map to these groups.

| Role (Keycloak group) | Can |
| --- | --- |
| GNOC engineer (`gai-engineer`) | Upload FCRs, run GAI, review outputs, approve / reject / send back for re-work, apply scheduled changes by hand and set the implementation status, run backups and show commands, use the IPAM planner and reserve |
| Senior engineer (`gai-senior`), Principal engineer (`gai-principal`), HOD (`gai-hod`) | Everything an engineer can, plus **final approval** (any one of them), second approval of immediate changes, backup schedules and command sets |
| Change manager (`gai-change-manager`) | Change windows, freezes, the calendar, rescheduling |
| Auditor (`gai-auditor`) | Read everything, export evidence and audit trails; cannot change anything |
| Admin (`gai-admin`) | Users, roles, settings, integrations, kill switch |

Separation of duties is enforced by OPA, the API **and** database triggers: the uploader and the
plan's reviewer can't give its final approval; an immediate change needs a second, different final
approver, a reason and step-up MFA.

## 4. What GAI adds that the leaders do not offer as standard

These are GAI's differentiators. Each one is a requirement in the phase named. (Claims about
other products are from their public material; confirm in vendor demos before quoting them.)

| # | Differentiator | Why it matters | Phase |
| --- | --- | --- | --- |
| D1 | **Proof from the firewall itself, before and after.** Every flow is tested with the device's own packet-tracer before the change (expect deny) and after (expect allow by the new rule), and the trace is part of the evidence. | Others verify against their model of the policy; GAI shows what the firewall actually does. | 1, 4 |
| D2 | **Deny-aware placement with the exact deny quoted.** The plan names the rule that blocks the flow today (line, text, hit count) and places the permit just above it. | The approver sees why the rule goes where it goes. | 1 (exists) |
| D3 | **Every step is a script that runs without the portal.** The portal orchestrates the same scripts an engineer can run by hand from the log. | No lock-in; GNOC keeps working if the portal is down (break-glass parity). | All |
| D4 | **Plan fingerprint lock.** An approval is bound to the sha256 of the exact plan; any change to the plan voids the approval, enforced by the database. | No "approved one thing, deployed another". | 3 (exists in schema) |
| D5 | **Drift guard.** Seconds before applying, GAI re-reads the firewall; if the relevant ACL changed since planning, it stops and re-plans. | Out-of-band changes can't make an approved plan unsafe. | 4 |
| D6 | **Tamper-evident audit.** Every audit row carries the hash of the row before it; the chain is verified daily and its head is sent to the SIEM. | Auditors can prove nothing was edited or removed. | 0 |
| D7 | **Step-up approval.** Approving, and starting an urgent change, require a fresh MFA confirmation. | A stolen session can't approve changes. | 3 |
| D8 | **Window packing.** Routine changes are scheduled into windows by their measured duration, per-device concurrency and HA state; conflicting changes on the same ACL are detected and ordered. | Windows are used fully without collisions. | 3, 4 |
| D9 | **Blast-radius preview.** Before approval, Batfish shows everything the new rule would allow beyond the requested flows, and which existing rules it shadows. | Over-broad rules are caught at review, not at audit. | 7 |
| D10 | **Time machine.** Any firewall's ACL at any past snapshot, and the diff between two dates, linked to the FCRs that changed it. | Answers "who opened this and why" in seconds. | 1 |
| D11 | **Self-service "is my flow open?"** A requester checks a flow and gets the firewall's own answer instantly, before raising an FCR. | Removes FCRs for flows that are already allowed (FCR_1 was all already allowed). | 2 |
| D12 | **Read-only AI copilot.** Explains a plan in plain words for the CAB, answers "why is this denied?", drafts the change summary. It never approves or applies. | Faster reviews without putting an LLM in the write path. | 7 |
| D13 | **Staged rollout across firewalls.** An FCR that spans several firewalls applies to one, verifies, then continues; any failure halts the rest and rolls back. | Multi-device changes fail safe. | 4 |
| D14 | **Temporary access that removes itself.** A rule with an expiry date creates its own removal change, scheduled in a window, approved by policy. | No forgotten temporary rules. | 7 |

## 5. Architecture

```
 Browser (React SPA)  ──HTTPS──►  Caddy (TLS, reverse proxy)
                                     │
                     ┌───────────────┼──────────────────────┐
                     ▼               ▼                      ▼
               Keycloak (SSO,   GAI API (FastAPI)      Static web app
               MFA, roles)       │  REST /api/v1, SSE live events
                                 │  OPA policy checks (approval rules)
                                 ▼
          ┌──────────── Postgres (gai schema: FCRs, plans, approvals, executions, windows, audit)
          │             Valkey (live event fan-out)
          ▼
   Temporal (durable workflows: wait for approval, wait for window, run, verify, roll back)
          │
          ▼
   GAI worker ──runs──► scripts/*.py (the same scripts engineers run by hand)
          │                    │
          ▼                    ▼
       OpenBao            Firewalls (ASA, later FMC/FTD), NetBox, Batfish, Jira
```

### Technology decisions

| Decision | Choice | Licence | Why, and what was considered |
| --- | --- | --- | --- |
| Web UI | React 18 + TypeScript + Vite (static single-page app); **Tailwind CSS v3 + shadcn/ui (new-york, Radix primitives, CLI pinned to `shadcn@2.3.0`) + Lucide icons**; TanStack Router and Query | MIT | The same design system as the Agentic ERP (decision 22, [design system](../design/design-system.md)). Mantine was the first choice and is replaced. Next.js (the ERP's framework) was considered: not needed for a client-heavy console, and its route handlers would offer a second path to the database. Server-rendered HTMX was considered: not enough for calendars, diff editors and live dashboards. |
| Data grids | AG Grid Community | MIT | Filtering, grouping, saved views, export, millions of rows |
| Config and diff viewer | Monaco editor (diff mode) | MIT | Same editor as VS Code; side-by-side before/after with syntax colouring |
| Calendar | FullCalendar standard (month/week/day/list); vis-timeline for the per-device timeline | MIT | The premium FullCalendar resource views are commercial; vis-timeline covers that need for free |
| Path and topology views | React Flow (@xyflow/react) | MIT | Draws the flow's path across firewalls and DMZs |
| Charts | Apache ECharts | Apache 2.0 | Dashboards and KPIs |
| API | FastAPI + Pydantic v2, OpenAPI 3.1, `/api/v1` | MIT | Same language as the scripts; schema-first; generated TypeScript client |
| Live updates | Server-Sent Events from the API, fed by Valkey pub/sub | — | One-way live logs and status; Valkey is already in the stack |
| Workflow engine | Temporal (self-hosted, Postgres persistence) | MIT | The industry standard for durable execution: waits for approval (signals) and windows (timers) survive restarts, retries and compensation (rollback) are built in, and every workflow has a full event history. Considered: our own Postgres state machine (less robust, more code to get right), Windmill / AWX / Rundeck (generic, do not understand FCRs). |
| Identity | Keycloak (OIDC): local users and built-in MFA first, AD/LDAP federation later | Apache 2.0 | Already planned in GAI; works with no external directory; step-up authentication for approvals |
| Approval policy | Open Policy Agent (OPA) with rules generated from the portal's rule builder; advanced rules in Rego | Apache 2.0 | Policy-as-code standard; admins change rules without a release |
| Reverse proxy / TLS | Caddy | Apache 2.0 | Automatic TLS (internal CA or ACME), simple config |
| Observability | OpenTelemetry → Prometheus + Grafana (+ Loki for logs) | Apache 2.0 / AGPL-3.0 | Grafana and Loki are AGPL: run unmodified as separate services. **Approved by Hafiz** (§11 items 2 and 12; AGENTS.md copyleft rule); VictoriaMetrics/VictoriaLogs (Apache 2.0) remain the fallback. |
| E2E tests | Playwright; axe-core for accessibility; Locust for load (k6 dropped 2026-11-30: AGPL) | Apache 2.0 / MPL / MIT | |

Every image and package is pinned (`deploy/versions.env`, `pyproject.toml`, `package-lock.json`).

### 5a. Platform module contract

Every platform GAI supports is one package, `gai/drivers/<platform>.py` (connection, OS
detection, read-only guard), plus `gai/<platform>/` when it has FCR logic. Each package declares
its **capabilities**: `backup`, `show`, `discover`, `coverage`, `plan`, `trace`, `apply`, `verify`,
`rollback`. The portal shows only what a platform declares. Adding Catalyst, Nexus, ISR/ASR or
Mellanox FCR modules later means a new package and its scripts, with no portal change. Release 1
platforms for `backup` and `show`: IOS/IOS-XE, NX-OS, ASA, Onyx, FTD, FMC (WP-20). For the FCR
capabilities: ASA (today), with FMC/FTD in Phase 6. **Changed 2026-12-02:** `coverage`, `plan` and
`trace` for switches and routers (VLANs, trunks, access/trunk ports, static routes) move into
Release 1 as Phase 3c (WP-22), plan only; `apply`, `verify` and `rollback` for them stay in Phase 7.

### Data model additions (new migrations; the existing rules in `docs/database.md` stay)

| Table | Purpose | Phase |
| --- | --- | --- |
| `runs`, `run_steps`, `artifacts`, `fcr_attachments`; intake columns on `fcrs` (SD ticket, email subject, GCR no., GNOC CR no.) | Every job run, each step and file with its sha256; the uploaded FCR and approval emails | 1 |
| `approvals.stage`, `plan_corrections`, `change_windows`, `freezes`, `schedules`, `implementation_status_events` | Review and final approval, re-work, windows, scheduling, implementation status per GCR/CR | 2 |
| `backup_jobs`, `backup_job_devices`, `config_versions`, `show_command_sets`, `show_outputs`, `backup_schedules` | Device configuration management | 3 |
| `device_facts`, `ipam_reservations`, `public_ip_usage` | IPAM planner and public IP tracker | 3b |
| `fcr_forms`, `fcr_custom_fields` | Admin-defined request forms and fields | backlog |
| `approval_policies` | Policy builder (approval rules as data) | 8 |
| `notifications`, `subscriptions` | Who is told what, how (portal, email, Teams) | 2 |
| `execution_steps`, `execution_locks` | Per-step execution state; one change per device at a time | 5 |
| `rule_lifecycle` | Expiry, recertification due dates, owners per rule | 7 |
| `audit_log.prev_hash`, `audit_log.row_hash` | Tamper-evident chain (D6) | 0 |
| `integration_settings`, `integration_checks` | External integration connections by kind, provider and name (no secrets) and the history of connection checks; Jira Cloud first | 0 |

## 6. How change requests flow

```
Intake ─► Validate ─► Locate (NetBox) ─► Analyse (coverage + packet-tracer) ─► Plan
   │                                                                          │
   └─ already allowed? ─► close with proof                                    ▼
                                                    Review ─► Approval policy (OPA) decides
                                                              who must approve, how many
                                                                              │
                         ┌────────────── rejected / sent back ◄───────────────┤
                         ▼                                                    ▼
                    Re-plan                                   Approved: Standard / Routine / Urgent
                                                                              │
                         Standard + Routine: next fitting window ◄────────────┤
                         Urgent: now (2nd approver + reason + step-up MFA) ◄──┘
                                                                              ▼
            Execute: lock device ─► drift guard ─► apply ─► save ─► verify every flow
                                                                              │
                                    any check fails ─► automatic rollback ─► verify rollback
                                                                              ▼
                             Close: evidence pack, Jira updated, post-implementation review (urgent)
```

**Release 1 flow (2026-11-15).** The diagram above is the target. In Release 1 the *Execute* box
is done **by hand by the engineer** from GAI's implementation pack, and GAI runs the post-check:

```
Upload (Word FCR + SD ticket + email subject + GCR no. + GNOC CR no. + approval emails)
 → GAI run → Engineer review: approve | reject | re-work (structured corrections → v2 → diff)
 → Final approval (Senior / Principal / HOD; not the uploader or reviewer)
 → Schedule: next window | chosen window | immediate (2nd approver, reason, step-up MFA)
 → Implementation pack → engineer applies → status per device:
   Pending implementation (default) | Implemented (needs a passing post-check) |
   Partially implemented | Deferred | Failed / Rolled back | Cancelled
 → Closed, evidence pack ZIP
```

Change types (ITIL): **Standard** (pre-approved by policy, e.g. a flow inside one DMZ on an
approved port list), **Normal / Routine** (approved, runs in a window), **Emergency / Urgent**
(runs now; extra approver, reason, incident link, mandatory review afterwards).

### Change windows

Managed in the portal's calendar by change managers, stored in the database, every edit audited:

- **Default:** every day 02:00–06:00 `America/New_York` (daylight saving handled by the time zone).
- **Overrides** by site, by device, by device group; **one-off** extra windows; **freezes**
  (routine changes wait, urgent still possible with extra approval).
- **Per change:** an approver can pin a specific window.
- **Rules:** a change starts only if its measured duration plus a margin fits before the window
  ends; changes on the same device run one at a time; a missed window moves the change to the
  next window and tells its owner.
- **Precedence:** per change > device > device group > site > default; freezes block routine changes.

## 7. Quality and operations standards (apply to every phase)

| Area | Standard |
| --- | --- |
| Security | OWASP ASVS 4.0 Level 2; dependency and image scanning (Trivy) and secret scanning (gitleaks) in CI; DAST baseline (OWASP ZAP) on every release; penetration test before Phase 4 goes to production |
| Access | SSO + MFA; least privilege; firewall credentials only in the worker, never in the API or browser |
| Accessibility | WCAG 2.2 AA (axe-core in CI, keyboard-only walkthrough at each lab gate) |
| UX | The shared design system ([docs/design/design-system.md](../design/design-system.md)): charcoal top bar, deep-blue primary actions, one status-colour table; every action within 2 clicks of the FCR page; keyboard shortcuts and command palette; light default with optional dark mode; responsive down to tablet; plain-language messages with a next step |
| Performance | Page loads < 1.5 s (p95) and API < 300 ms (p95) at 50 concurrent users and 100,000 FCRs (Locust) |
| Reliability | Portal availability 99.9 %; a worker or server restart never loses an approval, schedule or run (Temporal durability tested by killing processes mid-run) |
| Safety | Zero changes without an approval of the exact plan; zero routine changes outside a window; kill switch stops all new executions within 5 s |
| Data | Backups: Postgres (base + WAL), OpenBao snapshot, Keycloak realm, evidence files. RPO 15 min, RTO 2 h. A restore drill at every phase gate |
| Observability | Metrics, traces and logs for every service; alerts for failed runs, stuck approvals, missed windows, failed backups, certificate expiry |
| Audit | Every user action and every system action in the append-only, hash-chained audit log; exportable per FCR |
| Docs | Every phase updates `docs/how-to/` (install, operate, use) and the plain-words guide |

## 8. Delivery model: how every phase runs

Every phase goes through the same six stages. A phase is not done until its exit gate is signed.

| Stage | What happens | Who | Output |
| --- | --- | --- | --- |
| 1. Plan | Task-level work package (`WP-NN`), reviewed | Claude writes, Hafiz approves | Work package |
| 2. Build | One task, one PR; tests first; `tools/qa/check.sh` green | Antigravity (every task) | Merged PRs |
| 3. Audit | Every PR audited against `docs/qa/QA_AUDIT.md` (B1–B10); Claude fixes code errors and bugs | Claude | Audit reports |
| 4. Lab test | Scripted acceptance scenarios on the lab firewalls, fault injection, restore drill, UAT with two engineers | Hafiz + engineers, Claude prepares the scripts | Lab test report |
| 5. Production validation | Pilot in production under the phase's rules (shadow, pilot device, limited users), measured against the phase's criteria | Hafiz, GNOC | Validation report |
| 6. Exit gate | Go/no-go: all criteria met, no open critical or high findings, docs updated, rollback tested | Hafiz signs; GNOC manager co-signs phases 3, 4, 6 | Signed gate; next phase starts |

**Environments:** DEV (developer machines and CI, recorded fixtures only) and LAB. A
production server is a later, separate track (section 8.1).

### 8.1 Build environment decision (2026-10-23)

The whole portal, all phases, is built and validated in the **lab**:

| Part | What |
| --- | --- |
| GAI server | The current lab VM (gnoc-ai). Resize to 8 vCPU / 24–32 GB RAM before the Phase 0 build; today 4 vCPU / 15 GB is enough for the scripts but tight once Keycloak, Temporal and monitoring run |
| Firewalls | The PNETLab topology: the lab ASAs (two sites) and FMC with FTD on 6.6.4 and 7.0.x |
| Identity | Local Keycloak users with built-in MFA |
| Tickets | The Word inbox and the portal form; Jira only when a Jira site is available (Phase 5) |

So stage 5 of every phase ("Production validation") is run as **extended lab validation** in
PNETLab until a production server exists:

- **Shadow and pilot periods** use FCR sets built for the lab topology (allowed, denied,
  previously denied, multi-firewall, malformed, large), reviewed by engineers exactly as real
  FCRs would be. The agreement targets stay the same.
- **Execution phases (4 and 6)** run their staged pilot on the PNETLab firewalls: first one
  firewall with an engineer watching every run, then all lab firewalls, then urgent changes.
  Lab traffic generators (hosts in the DMZs) prove the flows really pass after each change.
- The exit gate of each phase is signed on the lab results.

**Production rollout** becomes its own track after the lab build: a production server (8 vCPU,
32 GB, 200 GB, installed from a tagged release, never used for development), read-only
production credentials, and the production validation stages of each phase in order. Nothing
in the code changes for it: only `gai.env`, the device inventory and the users.

**Every phase ships behind a feature flag** and can be switched off without a reinstall. Every
release can be rolled back to the previous version (`install.sh --upgrade` to the previous tag,
and database migrations have working downgrades).

## 9. Phases

| Phase | Name | Changes devices? | Work package | Release |
| --- | --- | --- | --- | --- |
| 0 | Platform foundation (Keycloak local users + MFA, Caddy, API, web shell, Temporal, OPA, Prometheus/Grafana/Loki, audit chain, backups) | No | [WP-10](WP-10-portal-platform.md) | 1 |
| 1 | Intake and visibility: upload with references, run recording, live console, outputs in the browser, downloads and ZIP | No | [WP-11](WP-11-portal-visibility.md) | 1 |
| 2 | Review, re-work, final approval, change windows, scheduling, implementation pack, implementation status, post-check, notifications (portal, email, Teams) | No (manual apply) | [WP-12](WP-12-review-approval-scheduling.md) | 1 |
| 3 | Device configuration management: backups and show commands for IOS/IOS-XE, NX-OS, ASA, Onyx, FTD, FMC; schedules, run-now, select-all; compare; drift | No | [WP-20](WP-20-device-config-management.md) | 1 |
| 3b | IPAM planner (free VLANs, free subnets with VLANs, NetBox reservation) and public IP tracker | NetBox only | [WP-21](WP-21-ipam-planner-and-public-ip.md) | 1 |
| 3c | Switch and router changes, plan only: L2 path check for every flow (VLAN exists, allowed on trunks, port mode), VLAN/trunk/port plans, static routes on the required devices only; requests from email body, Word, Excel or the portal form | No (manual apply) | [WP-22](WP-22-switch-and-router-changes.md) | 1 |
| 4 | AD over LDAPS; Jira Service Management integration (read the SD ticket, post status and evidence); SIEM | No | WP-13 | 2 |
| 5 | Automated execution: ASA | **Yes** | WP-14 | 2 |
| 6 | Automated execution: FMC / FTD | **Yes** | WP-16 | 3 |
| 7 | Automated execution for Catalyst, Nexus, ISR/ASR, Mellanox (planning moved to Phase 3c, 2026-12-02) | **Yes** | WP-17 | 3 |
| 8 | Lifecycle and intelligence, approval policy builder, read-only AI copilot, scale and HA | Yes (removals) | WP-18 | later |
| backlog | Web request form for requesters, self-service "is my flow open?" (the old Phase 2) | No | — | — |

Phases 2 and 3 can be built in parallel (Phase 3 is read-only on devices). Phase 3b needs Phase 3's
backups. Phases 5 and 6 never overlap with anything else in production.

The phase descriptions below were written before the 2026-11-15 revision. Where a section says
otherwise, the table above and the work packages win. The mapping: old Phase 2 → backlog; old
Phase 3 → Phase 2 (fixed approval rules instead of the policy builder; manual apply instead of a dry
run); old Phase 4 → Phase 5; old Phase 5 → Phase 4; old Phase 7 → Phase 8.

---

### Phase 0 — Platform foundation

**Goal:** the secure, observable, backed-up base everything else runs on. Users can sign in and
see an empty portal; nothing else yet.

**Scope**
- Keycloak in the stack: realm, the seven roles, **local users** (no AD, Jira or external MFA
  service needed), built-in MFA with an authenticator app (optional in the lab, required in
  production), AD/LDAP federation ready to switch on later.
- Caddy with HTTPS for the portal, Keycloak and the API.
- API skeleton: OIDC login, role checks on every endpoint, audit middleware, health and
  readiness, OpenAPI, generated TypeScript client.
- Web shell: sign-in, navigation, layout, dark mode, command palette, error pages, about page.
- Temporal server and a GAI worker that runs one script as an activity (a "hello" workflow).
- Hash-chained audit log (D6) with a daily verification job.
- Observability stack, dashboards and alerts; `gaictl doctor` checks for every new service.
- Backup and restore for every new service; restore drill.
- CI: web build, Playwright, axe, Trivy, gitleaks, ZAP baseline.
- **Admin console** (System → Admin, added 2026-11-28) with its first page, **External
  Integrations**: every external system as a card, grouped (Ticketing, Directory, Notifications,
  Security, IPAM). Ticketing tools are provider packages (`gai/ticketing/<provider>/`), so
  ServiceNow and others can be added later without a portal change; Release 1 has one provider,
  **Jira Cloud**: the admin enters the site, account, API token (stored write-only in OpenBao),
  project, request type, intake JQL, field mapping onto GAI's standard FCR fields and the
  business-approved status, then runs a read-only connection check. The other groups are greyed
  or read-only status cards until their phase. No ticket is read into GAI or written back until
  Phase 4 (WP-10 T11).

**Lab test:** fresh install and upgrade from the current release both pass `gaictl doctor`; sign-in
as local users, with and without MFA; a user without a role sees nothing; kill and restart every service: no data lost;
restore drill on a second VM; audit chain verification detects a tampered row (planted in a
copy of the database).

**Production validation:** install on the production server; every GNOC engineer signs in as a
local user with MFA required (corporate SSO is connected later, when available); monitoring alerts reach the team; restore drill on production backup.

**Exit gate:** all of the above pass; ZAP and Trivy have no high findings; how-to guides 01
(install) and a new guide 08 (portal operations) updated.

---

### Phase 1 — Visibility: the read-only portal

**Goal:** everything GAI already does becomes visible and navigable in the portal. Engineers stop
reading folders and logs.

**Scope**
- Every run (inbox, NetBox sync, by-hand runs) recorded in the database as it happens: steps,
  commands, timings, outputs, files with sha256. Existing `output/` folders imported.
- **FCR queue:** all FCRs with status, firewalls, age, owner; filters, saved views, search, export.
- **FCR page:** timeline of everything that happened; flows table with verdicts (already allowed
  by rule X, denied by rule Y, needs a rule); per-firewall tabs with the plan, rollback,
  packet-tracer results and evidence documents; the path diagram (React Flow) across firewalls
  and DMZs.
- **Live run console:** steps appear as they run (the step stream exists since commit `030a4a5`),
  with a step tracker and elapsed time.
- **Firewall page:** interfaces and DMZs (from NetBox), recent FCRs, last sync, and the **time
  machine** (D10): ACL at any snapshot and the diff between two.
- **Actions (read-only on firewalls):** upload a Word FCR, re-run the analysis, run a NetBox sync
  now, run a "check one flow". Each is permission-checked and audited.
- **Home dashboard:** FCRs this week, % already allowed, median time from intake to plan, runs
  failed, next NetBox sync.

**Lab test:** ten FCRs (including FCR_1/2/3 equivalents, a two-firewall FCR, a malformed form)
processed through the portal and through the inbox; every screen matches the files on disk; live
console within 1 s of the log; 50-user load test; accessibility walkthrough; UAT by two engineers.

**Production validation (shadow mode, 4 weeks or 40 FCRs):** real FCRs are analysed by GAI in
parallel with the current manual process. Engineers record whether GAI's verdict and plan match
what they would do. **Pass:** ≥ 95 % of verdicts agree; every disagreement explained and either
fixed or accepted; no wrong "already allowed" verdict.

**Exit gate:** shadow criteria met; no open high findings; engineers sign the UAT.

---

### Backlog (was Phase 2) — Web request form and self-service

**Goal:** requests start in the portal (and still from Word and Jira), and requesters can answer
"is my flow open?" themselves.

**Scope**
- Web FCR form: flows table with paste-from-Excel, address/port validation as you type, NetBox
  lookup (which firewall and DMZ) shown inline, attachments, business justification, expiry date
  for temporary access, custom fields defined by admins (no code).
- Word FCR upload stays (the existing importer), shown as a form for confirmation.
- Clarification loop: the engineer asks a question on the FCR page; the requester answers there;
  the FCR's intent is versioned (`fcr_intents` already supports versions).
- **Self-service check (D11):** a requester enters a flow; GAI runs coverage and packet-tracer
  read-only and answers with the firewall's proof; one click turns a "no" into an FCR.
- Duplicate detection: a new FCR that matches an open or recent one is flagged.
- Requester view: "my requests" with status and plain-language next step.

**Lab test:** 30 form submissions covering every validation rule; paste of 200 flows; self-service
check on allowed, denied and unknown flows matches the CLI scripts; Word and web intake give
identical intents for the same request.

**Production validation (pilot group of requesters, 2 weeks):** requests submitted through the
portal; measure the share of incomplete requests (target: half of today's), and requests avoided
by the self-service check.

**Exit gate:** pilot targets met; requester guide published.

---

### Phase 2 (was Phase 3) — Review, approvals and the change calendar

**Revised 2026-11-15:** see [WP-12](WP-12-review-approval-scheduling.md). Release 1 uses fixed approval rules in OPA (the builder below moves to Phase 8), the engineer applies changes by hand from the implementation pack instead of a dry run, and implementation status is tracked per GCR / GNOC CR.

**Goal:** approvals and scheduling happen in the portal with full control and flexibility. The
execution step is a **dry run** in this phase: it records what it would apply, where and when.

**Scope**
- **Approval policy builder:** rules such as "changes on PCI firewalls need Security + GNOC
  lead", "urgent needs two approvers", "standard changes (inside one DMZ, approved port list) are
  pre-approved". Built in the UI, compiled to OPA policy, versioned, tested against past FCRs
  before activation ("this rule would have affected 12 of the last 100 FCRs").
- **Approval inbox:** plans waiting for me; approve / reject / send back with comment; approve
  routine (choose: next window or a specific window) or urgent (reason + incident number).
  Step-up MFA on approve (D7). Bulk approval for standard changes.
- Separation of duties, delegation (out-of-office), SLA timers with reminders and escalation.
- **Change calendar:** month / week / day / list views and a per-device timeline; windows,
  freezes and scheduled changes; drag a change to another window (change manager, audited);
  conflict warnings (two changes, same ACL); ICS feed for Outlook.
- **Window editor:** default, per site / device / group, one-off, freezes; preview "next 10
  windows for this device".
- **Scheduler (Temporal):** approved plans wait for their window; window packing by measured
  duration (D8); missed-window handling; kill switch.
- Notifications: email and Teams messages (approval needed, approved, scheduled, reminder,
  escalated), each user chooses which.

**Lab test:** scenario suite of 40 cases: every approval rule type, self-approval blocked,
delegation, SLA escalation, urgent with and without a second approver, windows across a daylight
saving change, freeze, missed window, conflicting changes, kill switch, server restart while a
change waits for its window; every dry-run execution happens at exactly the right time.

**Production validation (4 weeks):** real approvals are made in the portal; engineers implement by
hand from GAI's plan, inside the window GAI scheduled. Pass: every dry run matches what the
engineer applied, every scheduled time was inside the right window, zero policy violations.

**Exit gate:** criteria met; GNOC manager co-signs the approval policies.

---

### Phase 3 — Device configuration management (new, 2026-11-15)

**Goal:** CatTools-style backups, show commands and compare for every device in NetBox, from day
one: IOS/IOS-XE switches and routers, NX-OS, ASA, Mellanox Onyx, FTD and FMC. Scheduled, per device
(**Back up now**), and for a selection or all (**Back up selected**). A version is stored only when
it changed; any two dates can be compared; drift that matches no FCR is flagged. Read-only on
every device. Task level: [WP-20](WP-20-device-config-management.md).

### Phase 3b — IPAM planner and public IP tracker (new, 2026-11-15)

**Goal:** free VLANs per data centre in a range (1–1000, 1–3000 or custom); free subnets of a
chosen size inside a chosen range, each offered with the site's free VLANs; reservation of the
chosen pair in NetBox (status Reserved); public IP usage on interfaces and NAT, with free and drift
lists. Each answer is checked against NetBox and the latest device backups. Writes only to NetBox.
Task level: [WP-21](WP-21-ipam-planner-and-public-ip.md).

---

### Phase 5 (was Phase 4) — Execution: ASA

**Goal:** approved changes are applied to ASA firewalls by GAI, verified and rolled back
automatically when needed.

**Scope**
- `asa-change-apply.py` (runs by hand too): device lock; drift guard (D5); apply in config mode
  with per-command error checking; `write memory`; post-verification of every flow with
  packet-tracer (D1); show the new lines in the running config; automatic rollback with its own
  verification if anything fails.
- Failover pairs: apply on the active unit, confirm configuration sync to the standby.
- Staged rollout for multi-firewall FCRs (D13).
- Live execution console with Pause, Stop and Roll back buttons; the kill switch.
- Execution evidence pack: before/after config diff, both packet-tracer sets, timings, approvals.
- Post-implementation review task for urgent changes.

**Lab test (fault injection):** SSH drop mid-change; a command the ASA rejects; verification
failure; failover during the change; drift between plan and apply; window ending during a run;
kill switch mid-run; worker killed mid-run (Temporal resumes or rolls back). Each must end in a
known, safe, recorded state. 100 consecutive lab changes with zero unexplained outcomes.

**Penetration test** of the portal before production.

**Production validation (staged):**
1. One low-risk production ASA, routine changes only, engineer watching every run, 2 weeks.
2. All ASAs, routine changes, 4 weeks.
3. Urgent changes enabled.
Pass at each step: zero unapproved or out-of-window changes, 100 % of failed verifications
rolled back automatically, no incident caused by GAI.

**Exit gate:** criteria met at all three steps; GNOC manager and Security co-sign.

---

### Phase 4 (was Phase 5) — Integrations

**Revised 2026-11-15:** also on-prem AD over LDAPS (Keycloak federation, AD groups → GAI roles). The ticketing system is Jira Service Management: read the SD ticket from its key and post the status, implementation status and evidence back.

**Goal:** GAI fits into the systems GNOC already uses.

**Built on Phase 0 (2026-11-28):** the Jira Cloud connection is configured and checked in the Admin
console (WP-10 T11): the Jira Cloud provider in `gai/ticketing/jira_cloud/` (read-only client),
settings and field mapping in `integration_settings`, token in OpenBao. Phase 4 adds the `intake`,
`status_writeback`, `comments` and `attachments` capabilities to that provider, and the
ServiceNow adapter becomes a second provider package on the same contract; neither adds a second
place to configure ticketing. AD LDAPS and SIEM turn their greyed External Integrations cards
into configurable ones.

**Scope**
- **Jira (both directions):** FCR tickets create FCRs; plan, approvals, schedule, results and
  evidence posted back; Jira transitions can approve (if policy allows) and are mirrored.
- **ServiceNow adapter** (same interface as Jira) for teams on ServiceNow.
- **Teams / Slack:** approve or reject from an Adaptive Card with step-up confirmation; channel
  notifications per site or team.
- **SIEM:** audit events and the daily audit-chain head via syslog / HTTP.
- **Outbound webhooks** and the public API documented for other teams.

**Lab test:** against Jira Cloud and ServiceNow developer instances; message loss and retry;
signature verification of inbound webhooks.

**Production validation:** 2 weeks of mirrored tickets with no missed or duplicated update.

---

### Phase 6 — Execution: FMC / FTD

**Goal:** the same portal experience for FTD through FMC (6.6.4 and 7.0.x).

**Scope:** FPA coverage and FTD packet-tracer; plan through the FMC API (objects, access rules,
NAT, prefilter as needed); deploy through FMC with deployment-status tracking; verification and
rollback; deployment windows per FMC domain; one change per FTD HA pair at a time.

**Lab test, production validation, exit gate:** as Phase 4, on FMC/FTD.

---

### Phase 8 (was Phase 7) — Lifecycle and intelligence

**Goal:** keep the rule base healthy and make reviews faster.

The competitor research (§2a) recommends moving cleanup, recertification and expiry, removal
requests, the zone matrix and the Batfish proof forward to right after Release 1; the rule remark
metadata they need is already in Release 1 (WP-12 T12). To be decided when Release 1 closes.

**Scope**
- Temporary access with automatic removal (D14); rule recertification campaigns with owners and
  reminders; rule removal requests.
- Cleanup: unused rules (hit counts over time), shadowed and redundant rules, with removal plans
  that go through the normal approval and window process.
- Security policy / zone matrix and risk scoring of every plan; compliance reports.
- Blast-radius preview with Batfish (D9).
- Read-only AI copilot (D12), built by the agent layer, never in the write path.
- KPI dashboards: lead time per stage, SLA, change success rate, rollbacks, rules removed.

---

### Phase 8 (continued) — Scale, high availability and more vendors

FCR modules for Catalyst, Nexus, ISR/ASR and Mellanox are now **Phase 7** (WP-17), built on the platform module contract (§5a).

**Goal:** production-grade resilience and coverage beyond Cisco ASA/FTD.

**Scope:** two-node GAI (Postgres replication, Temporal and workers on both nodes); disaster
recovery site; collectors and execution for IOS / NX-OS ACLs and other vendors as needed;
multi-tenant views per region.

## 10. Risks

| Risk | Effect | Mitigation |
| --- | --- | --- |
| A wrong plan is approved and applied | Outage or exposure | Proof before and after (D1), drift guard (D5), auto-rollback, staged rollout (D13), human approval, standard changes limited by policy |
| Portal compromise | Unauthorised change | SSO + MFA + step-up (D7); separation of duties; credentials only in the worker; pen test; audit chain (D6) |
| Too much new infrastructure to run | Fragile operations | Every service in `gaictl doctor`, monitoring and backups from Phase 0; restore drills at each gate; runbooks |
| Scope creep | Late delivery | Fixed phase scope; new ideas go to a later phase's backlog |
| Engineers bypass the portal | Unrecorded changes | Drift detection on every NetBox sync flags out-of-band changes |
| Copyleft dependencies | Licence exposure | Licence check in CI; AGPL components only as unmodified separate services and only with approval |

## 11. Decisions needed from Hafiz (with recommended defaults)

| # | Decision | Recommended |
| --- | --- | --- |
| 1 | Approve the technology choices in section 5 (React, FastAPI, Temporal, Keycloak, OPA) | Yes |
| 2 | Grafana + Loki (AGPL, unmodified services) or VictoriaMetrics/VictoriaLogs (Apache 2.0) | Grafana + Loki |
| 3 | Where approvals count: portal only, or portal and Jira mirrored | Portal and Jira mirrored (Phase 5) |
| 4 | Urgent changes: number of approvers | Two, plus step-up MFA and a reason |
| 5 | ~~Production server~~ **Decided 2026-10-23:** build and validate every phase on the lab VM with the PNETLab ASAs and FMC/FTD (section 8.1); production is a later track | — |
| 6 | Shadow-mode target in Phase 1 (≥ 95 % agreement, 40 FCRs) | As written |
| 7 | Who co-signs the Phase 3, 4 and 6 gates | GNOC manager and Security |
| 8 | **Decided 2026-11-15:** business approval stays on email; GAI starts from the uploaded approved FCR with SD ticket, email subject, GCR no., GNOC CR no. and the approval emails | — |
| 9 | **Decided:** Release 1 doesn't push to devices; schedule + implementation pack + manual apply + GAI post-check; implementation status per GCR/CR (default Pending implementation) | — |
| 10 | **Decided:** final approval by any one Senior / Principal / HOD; immediate changes need a second approver, a reason and step-up MFA | — |
| 11 | **Decided:** re-work = structured corrections; the agent layer may propose corrections, which the engineer confirms | — |
| 12 | **Decided:** full stack in Phase 0 (Keycloak, Temporal, OPA, Prometheus/Grafana/Loki); lab VM resized to 8 vCPU / 32 GB first | — |
| 13 | **Decided:** local users first, then on-prem AD over LDAPS; Entra ID is an option later | — |
| 14 | **Decided:** Service Desk is Jira Service Management (manual reference in Release 1, integration in Phase 4); notifications in the portal, by email and in Teams | — |
| 15 | **Decided:** device configuration management with our own scripts (no Oxidized), every platform from day one: IOS/IOS-XE, NX-OS, ASA, Onyx (Cumulus detected), FTD running-config, FMC policy export, FMC system backup check | — |
| 16 | **Decided:** IPAM planner (VLANs 1–1000 / 1–3000 per DC, subnets in a chosen range and size with free VLANs, reservation in NetBox) and public IP tracker in Release 1 | — |
| 17 | **Decided:** Claude plans, audits and fixes; Antigravity builds every task | — |
| 18 | **Decided 2026-11-15:** audit-ready change records in Release 1: business reason, rule owner and access expiry at intake; impact summary, risk rating, security impact and back-out plan bound to the plan hash; post-implementation review; emergency and retrospective path; change-record export (§2a) | — |
| 19 | **Decided 2026-11-15:** every ASA rule remark carries the FCR, GNOC CR and GCR numbers and the expiry date (format in WP-12 T12) | — |
| 20 | **Decided 2026-11-15:** NetBox stays the IPAM; GAI adds the device cross-check, pairing, locked reservation and public IP tracker on top, using NetBox's available-vlans / available-prefixes lookups; drift resolution and a PCI 1.2.8 evidence report in WP-20 | — |
| 21 | **Decided 2026-11-15:** engineer findings and engineer-authored configuration in Release 1 (WP-12 T15): ASA first, FTD/FMC with Phase 6; the check is deterministic; the author can't approve their own config | — |
| 22 | **Decided 2026-11-15:** the portal uses the Agentic ERP's design system (Tailwind v3, shadcn/ui, Radix, Lucide, the ERP colour tokens, Lato, charcoal top bar, KPI strip) on GAI's own architecture: Vite single-page app, FastAPI as the only path to the database, Keycloak. Primary actions are deep blue `#045081`; brand red only for the logo and the active menu. Details: [design system](../design/design-system.md) | — |
| 23 | **Decided 2026-11-28:** the Admin console and its Jira Cloud connection setup (site, API token, project, request type, JQL, field mapping, business-approved status, read-only connection check) are built in Phase 0 (WP-10 T11). Jira ticket intake and write-back stay in Phase 4 (WP-13) and are not being worked on now | — |
| 24 | **Decided 2026-11-28:** the Admin console page is **External Integrations**, with every external system as a card grouped by kind (Ticketing, Directory, Notifications, Security, IPAM). Ticketing systems are provider packages on one contract with a neutral mapping onto GAI's standard FCR fields; Release 1 lists only **Jira Cloud** in Ticketing, other tools are added later as packages with no portal change. One enabled ticketing connection at a time in Release 1 | — |
