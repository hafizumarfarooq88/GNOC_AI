# WP-13 — Portal Phase 4: AD over LDAPS, Jira Service Management integration and SIEM forwarding

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 4 |
| Depends on | WP-10 (T1 Keycloak, T5 observability/Loki), WP-11 (T1 FCR intake), WP-12 (T1/T2/T7/T14 approval & implementation status, T11 lab gate signed) |
| Planned by | Antigravity (draft), audited and finalised by Claude |
| Built by | **Antigravity, every task (T1–T8)** |
| Audited and fixed by | Claude, against `docs/qa/QA_AUDIT.md` (B1–B10); Claude fixes code errors and bugs |
| Escalated to Claude | None |
| Exit gate | T9 (lab), signed by Hafiz; GNOC manager and Security co-sign (PORTAL-PLAN §11 item 7) |
| Changes firewalls | **No.** No firewall config, SSH/FMC write or LLM call in the deterministic path. |

## What this work package delivers

WP-13 connects Release 1 GAI to the enterprise directory, service desk and security logging systems
without loosening any control established in WP-10–WP-12:

1. **On-prem Active Directory over LDAPS:** Keycloak user federation over port `636` with a pinned
   AD CA certificate and a read-only bind account maps the seven AD groups (`GAI-Engineers`,
   `GAI-Senior-Engineers`, `GAI-Principal-Engineers`, `GAI-HoD`, `GAI-Change-Managers`,
   `GAI-Auditors`, `GAI-Admins`) to Keycloak groups/roles. Local `gai-admin` stays active as a
   break-glass account. Entra ID (OIDC identity provider) is out of scope for this package.
2. **Jira Cloud + Jira Service Management (JSM) intake verification and status write-back:**
   instead of trusting a hand-typed SD ticket key blindly, GAI verifies at intake that the SD
   ticket exists, is in an approved state, and matches the FCR's `gcr_number` and
   `gnoc_cr_number`. As the FCR moves through review, scheduling, implementation status changes and
   closure, Temporal invokes standalone `scripts/jira-*.py` jobs using Python `requests` (no third-party
   `jira` or `atlassian-python-api` packages), posting comments carrying the acting Keycloak
   engineer's name, executing workflow transitions, and attaching the evidence pack ZIP.
3. **Optional read-only Atlassian Remote MCP (agents only):** `agents/` may inspect linked Jira
   context via Atlassian's Remote MCP server in strictly read-only mode. All Jira writes stay in
   the deterministic `scripts/jira-*.py` path and never touch AI.
4. **SIEM forwarding:** streams tamper-evident `gai.audit_log` rows (with `chain_seq`,
   `row_hash`, approvals and kill-switch events), daily `gai-audit-chain-verify.py` anchor heads,
   and Keycloak/API/Caddy authentication events (reusing WP-10 T5's Loki/Alloy log pipeline) in
   RFC 5424 syslog over TLS (RFC 5425) or NDJSON over HTTPS, with durable cursor checkpoints and
   zero credentials in transit payloads.

Decisions behind it: PORTAL-PLAN §2a, Phase 4 row, §11 items 6, 7, 13, 14.

---

## Order and dependencies

```
T1 (migration: jira_sync_events + siem_export_cursors)
 ├── T2 (gai/jira REST client + models + jira-connection-check.py)
 │    ├── T4 (intake gate + status/evidence scripts + Temporal + API re-sync) ── T6 (portal UI)
 │    └── T7 (optional read-only Atlassian Remote MCP in agents/ + guards)
 ├── T3 (Keycloak AD LDAPS federation + pinned CA + role mapping + ldap-test)
 └── T5 (SIEM forwarder reusing T5 Loki/Alloy + RFC 5424 TLS / HTTPS)
                                                                       └── T8 (docs) ── T9 (lab gate)
```

---

## Jira API contract and status mapping

### Jira Cloud / JSM endpoints used

Authentication for every endpoint is HTTP Basic auth with the Jira service-account email
(`Credential.username`) and API token (`Credential.password`) loaded through `gai.secrets`
(`ref="jira"`), never from environment variables or files in production, and never logged.

| Operation | Method & Path | Fields Read / Written | Verification Status |
| --- | --- | --- | --- |
| Verify connectivity & service account | `GET /rest/api/3/myself` | Reads `accountId`, `emailAddress`, `active` | Standard Jira Cloud v3 |
| Fetch issue details & custom refs | `GET /rest/api/3/issue/{issueIdOrKey}` | Reads `key`, `fields.status.name`, `fields.reporter`, `fields.issuetype.name`, `fields.project.key`, configured custom fields (`GCR`, `GNOC CR`) | Custom field IDs (`customfield_*`) site-specific — **verify** on target Jira Cloud site |
| Fetch JSM customer request metadata | `GET /rest/servicedeskapi/request/{issueIdOrKey}` | Reads `currentStatus.status`, `requestTypeId`, `reporter.displayName` | **verify** payload shape on target JSM Cloud plan |
| Fetch JSM approval decisions | `GET /rest/servicedeskapi/request/{issueIdOrKey}/approval` | Reads `values[].finalDecision`, `completedDate`, `approvers` | **verify** whether business approval lives in JSM approval API or workflow status only |
| Discover allowed workflow transitions | `GET /rest/api/3/issue/{issueIdOrKey}/transitions` | Reads `transitions[].id`, `transitions[].name`, `transitions[].to.name` | Standard Jira Cloud v3 |
| Execute workflow transition | `POST /rest/api/3/issue/{issueIdOrKey}/transitions` | Writes `{"transition": {"id": "<id>"}}` | Standard Jira Cloud v3 (**verify** exact target transition names in JSM workflow) |
| Post status comment | `POST /rest/api/3/issue/{issueIdOrKey}/comment` | Writes ADF `body` (`version: 1, type: "doc", content: [...]`) + optional `properties` (`sd.public.comment`) | **verify** ADF vs `POST /rest/servicedeskapi/request/{issueIdOrKey}/comment` (`{"body": "...", "public": false}`) for JSM internal vs customer-visible comments |
| Upload evidence pack ZIP | `POST /rest/api/3/issue/{issueIdOrKey}/attachments` | Header `X-Atlassian-Token: no-check`, `multipart/form-data` `file` field (`<FCR>_evidence.zip`) | Standard Jira Cloud v3 attachment limit check (**verify** site max attachment size) |

### GAI FCR / implementation status → Jira transition + comment mapping

Target Jira transition names come from a validated mapping table in `gai/jira/mapping.py`
(overridable via config when Jira project workflows differ, never guessed). Every comment includes
the FCR ID, GCR / GNOC CR numbers, acting Keycloak engineer name, UTC timestamp, and plan `sha256`
(short 12-char prefix where applicable), and **never** raw firewall configs or credentials.

| GAI Event (`fcrs.status` or `implementation_status_events.status`) | Jira Target Transition | Comment Template (posted to SD ticket) | Idempotency Key Format |
| --- | --- | --- | --- |
| `fcr.awaiting_approval` (intake validated) | `In Technical Review` (**verify**) | `GAI <fcr_id> intake accepted by <actor> (GCR <gcr>, GNOC CR <gnoc_cr>). Analysis in progress / awaiting technical review.` | `<fcr_id>:fcr:awaiting_approval:v1` |
| `fcr.final_approval` (review approved) | `Awaiting Final Approval` (**verify**) | `Technical review approved by <actor>; risk=<risk>. Plan <sha12> awaiting senior/principal/HOD final approval.` | `<fcr_id>:fcr:final_approval:<plan_v>` |
| `fcr.rework_requested` | `Technical Review` / `Needs Rework` (**verify**) | `Sent back for re-work by <actor>: <summary_reason>. Generating plan v<next>.` | `<fcr_id>:fcr:rework_requested:<plan_v>` |
| `fcr.rejected` | `Declined` / `Rejected` (**verify**) | `Rejected in GAI by <actor>: <reason>.` | `<fcr_id>:fcr:rejected:<plan_v>` |
| `fcr.scheduled` / `impl.pending_implementation` | `Scheduled` (**verify**) | `Final approval by <actor>; scheduled for <window_start_utc>–<window_end_utc> (<mode>). Status: Pending implementation.` | `<fcr_id>:impl:pending:<schedule_id>` |
| `impl.implemented` (all devices passed post-check) | `Implemented` (**verify**) | `Implemented by <actor> on <devices>; post-check packet-tracer passed (run <run_id>). Evidence pack attached.` | `<fcr_id>:impl:implemented:<event_id>` |
| `impl.partially_implemented` | `In Progress` (**verify**) | `Partially implemented by <actor>: done=[<done>], pending=[<pending>]. Reason: <reason>.` | `<fcr_id>:impl:partial:<event_id>` |
| `impl.deferred` | `Deferred` (**verify**) | `Deferred by <actor>: <reason>. Next window: <next_window>.` | `<fcr_id>:impl:deferred:<event_id>` |
| `impl.failed_rolled_back` | `Rolled Back` (**verify**) | `Failed / rolled back by <actor>: <reason> (post-rollback check run <run_id>).` | `<fcr_id>:impl:rolled_back:<event_id>` |
| `fcr.closed` (PIR signed) | `Closed` / `Done` (**verify**) | `Post-implementation review signed by <actor> (outcome: <outcome>). Change record closed in GAI.` | `<fcr_id>:fcr:closed:<pir_id>` |
| `fcr.cancelled` | `Cancelled` (**verify**) | `FCR cancelled by <actor>: <reason>.` | `<fcr_id>:fcr:cancelled:<event_id>` |

### Failure handling policy (deterministic, audited)

| Failure Mode | Detection | Behaviour & Operator Visibility |
| --- | --- | --- |
| Jira unreachable / network timeout | `requests.Timeout` / `ConnectionError` | Client raises `JiraTransientError`; Temporal retries with exponential backoff (30s → 15m, max 8 attempts), recording each attempt in `gai.jira_sync_events` (`http_status=null`). Portal shows **Sync pending retry** chip; FCR state in GAI is never blocked on Jira write-back. |
| Rate limited (`HTTP 429`) | `resp.status_code == 429` | Respect `Retry-After` header (clamped `[1s, 300s]`), bounded retries in Temporal / script; never drops the update. |
| Server error (`HTTP 5xx`) | `500 <= resp.status_code < 600` | Retried with jittered backoff; permanent alert if exhausted after max attempts. |
| Token revoked / invalid (`HTTP 401` or `403`) | `resp.status_code in (401, 403)` | Raises `JiraAuthError` (non-retryable); marks sync event `failed_auth`, writes `audit_log` alert, surfaces banner to `gai-admin` ("Jira API token rejected — run `gaictl cred-put jira` and `jira-connection-check.py`"). |
| Ticket deleted / not found (`HTTP 404`) | `resp.status_code == 404` | Raises `JiraNotFoundError` (non-retryable); marks event `failed_not_found`; at intake refuses FCR upload immediately with `SD ticket <KEY> not found in Jira`. |
| Transition not allowed in Jira workflow | `target_transition` absent from `GET .../transitions`, or `400` on `POST .../transitions` | Posts the status comment anyway (preserving audit visibility on the ticket), records transition skip/mismatch in `jira_sync_events` (`error_code='transition_not_allowed'`), and warns admins without losing the status record. |
| Duplicate post (Temporal retry / manual re-sync) | `UNIQUE (idempotency_key)` on successful `gai.jira_sync_events` | Before calling Jira write endpoints, client/script checks `gai.jira_sync_events` for an existing `status='succeeded'` row with the same `(idempotency_key, payload_sha256)`; returns `already_synced` without double-commenting or double-uploading. |

---

## RBAC and separation of duties

| Action / Endpoint | Allowed Roles | Denied (HTTP 403) | Audit Action Written |
| --- | --- | --- | --- |
| View linked Jira ticket status & sync history (`GET /fcrs/{id}/jira-sync`) | `gai-engineer`, `gai-senior`, `gai-principal`, `gai-hod`, `gai-change-manager`, `gai-auditor`, `gai-admin` | Ungrouped (`401`/`403`) | Read-only (no mutation) |
| Manual Jira re-sync / retry (`POST /fcrs/{id}/jira-sync`) | `gai-engineer`, `gai-senior`, `gai-principal`, `gai-hod`, `gai-change-manager`, `gai-admin` | **`gai-auditor`** (strictly read-only), ungrouped | `jira.resync_requested` (`actor_type='user'`) |
| View AD LDAPS sync & SIEM export status (`GET /integrations/status`) | `gai-auditor`, `gai-admin` | Other non-admin roles | Read-only |
| Configure / test integration triggers (`POST /integrations/siem/flush`) | `gai-admin` only | **`gai-auditor`**, `gai-engineer`, `gai-senior`, `gai-principal`, `gai-hod`, `gai-change-manager` | `siem.flush_requested` |

---

## T1 — Alembic migration: `jira_sync_events` and `siem_export_cursors` (Antigravity)

**Files:** `db/migrations/versions/<next>_directory_jira_siem.py` (set `down_revision` to head at
branch time; never edit released migrations `0001`–`0004` or merged WP-11/WP-12 migrations),
`docs/database.md`, `tests/db/test_directory_jira_siem.py`.

- **`gai.jira_sync_events` (append-only log of outbound/inbound Jira calls):**
  - `id bigserial PRIMARY KEY`
  - `fcr_id bigint REFERENCES gai.fcrs(id)` (nullable for standalone connectivity tests)
  - `ticket_key text NOT NULL CHECK (ticket_key ~ '^[A-Z][A-Z0-9]+-[0-9]+$')`
  - `direction text NOT NULL CHECK (direction IN ('inbound', 'outbound'))`
  - `operation text NOT NULL CHECK (operation IN ('intake_check', 'fetch', 'comment', 'transition', 'attachment'))`
  - `idempotency_key text NOT NULL`
  - `payload_sha256 char(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$')`
  - `http_status integer` (nullable when connection timed out / refused)
  - `attempt integer NOT NULL DEFAULT 1 CHECK (attempt >= 1)`
  - `outcome text NOT NULL CHECK (outcome IN ('succeeded', 'retrying', 'failed_auth', 'failed_not_found', 'transition_not_allowed', 'failed'))`
  - `error_detail text`
  - `actor text NOT NULL` (Keycloak username or `system` for timer/worker)
  - `created_at timestamptz NOT NULL DEFAULT now()`
  - Indexes: `CREATE UNIQUE INDEX uq_jira_sync_succeeded ON gai.jira_sync_events (idempotency_key) WHERE outcome = 'succeeded';` and `INDEX ix_jira_sync_fcr_time ON gai.jira_sync_events (fcr_id, created_at DESC)`.
  - Trigger (`BEFORE UPDATE OR DELETE`): rejects mutation (`RAISE EXCEPTION 'gai.jira_sync_events is append-only'`), matching `gai.implementation_status_events`.
- **`gai.siem_export_cursors` (durable checkpoint per SIEM sink):**
  - `sink_name text PRIMARY KEY` (e.g. `primary_siem`)
  - `last_audit_chain_seq bigint NOT NULL DEFAULT 0`
  - `last_exported_at timestamptz NOT NULL DEFAULT now()`
  - `last_status text NOT NULL DEFAULT 'ok' CHECK (last_status IN ('ok', 'error'))`
  - `last_error text`
- **Add `gai.fcrs` Jira intake cache columns:**
  - `sd_ticket_verified_at timestamptz`, `sd_ticket_status text`, `sd_ticket_reporter text`.

**Tests (`tests/db/test_directory_jira_siem.py`):**
- `test_upgrade_downgrade_upgrade` (round-trip `upgrade` → `downgrade` → `upgrade` on clean + seeded DB)
- `test_jira_sync_events_append_only_rejects_update_and_delete`
- `test_jira_sync_succeeded_idempotency_index_prevents_duplicate_success`
- `test_jira_sync_allows_multiple_retry_attempts_for_same_idempotency_key`

**Acceptance criteria:**
1. Up → down → up migration passes cleanly with zero edits to released migrations.
2. Postgres rejects `UPDATE` / `DELETE` on `gai.jira_sync_events` and rejects a second `outcome='succeeded'` row with the same `idempotency_key` while allowing multiple `retrying` attempt rows.

---

## T2 — Jira Cloud + JSM client (`gai/jira/`) and `jira-connection-check.py` (Antigravity)

**Files:** `gai/jira/__init__.py`, `gai/jira/client.py`, `gai/jira/models.py`, `gai/jira/endpoints.py`,
`gai/jira/mapping.py`, `scripts/jira-connection-check.py`, `gai/config.py` (Jira URL & custom field IDs),
`tests/unit/test_jira_client.py`, `tests/fixtures/jira/` (sanitized recorded responses),
`tests/guards/test_jira_boundary.py`.

Modelled directly on [gai/fmc/client.py](file:///home/umar/dev/gnoc_ai/gai/fmc/client.py):
- `Credential` from `gai.secrets.get("jira")` (`username` = service account email, `password` = API token; registered with `gai.logging.register_secret`). Never accepts a raw token string, never copies secrets into Pydantic models or exceptions.
- `_non_interactive()` context manager blocking `input()` / `getpass()`.
- `TokenBucket` rate limiter + HTTP `429` (`Retry-After`) and `5xx` bounded retry/backoff, `timeout=30` (read) / `60` (attachment upload).
- Explicit exception hierarchy: `JiraError`, `JiraAuthError`, `JiraNotFoundError`, `JiraTransientError`, `JiraTransitionError`, `JiraIntakeRejectedError`.
- **Pydantic v2 models (`gai/jira/models.py`):**
  - `JiraUser(account_id: str, email_address: str | None = None, display_name: str, active: bool = True)`
  - `JiraIssue(key: str, project_key: str, issue_type: str, status_name: str, summary: str, reporter: JiraUser | None, gcr_number: str | None = None, gnoc_cr_number: str | None = None, jsm_approved: bool | None = None, raw_updated: str | None = None)`
  - `JiraTransition(id: str, name: str, to_status: str)`
  - `JiraSyncResult(ticket_key: str, operation: str, idempotency_key: str, payload_sha256: str, outcome: str, http_status: int | None = None, skipped_duplicate: bool = False, detail: str = "")`
  - `JiraIntakeCheckResult(ticket_key: str, valid: bool, reason: str, issue: JiraIssue | None = None)`
- **Mapping & intake check (`gai/jira/mapping.py`):**
  - Configurable approved Jira status set (`GAI_JIRA_APPROVED_STATUSES`, e.g. `{"Approved", "Ready for Implementation", "Scheduled"}`; **verify** against JSM project workflow).
  - `check_intake_ticket(issue: JiraIssue, gcr_number: str, gnoc_cr_number: str) -> JiraIntakeCheckResult`: refuses if ticket missing/not found, status not in approved set (or JSM approval not `approved` when approval gate is enabled), or `gcr_number` / `gnoc_cr_number` on the ticket differs from the FCR!
- **`scripts/jira-connection-check.py`** (`Changes firewalls: no`, `--dry-run`, `--json`, exit 0/1):
  - Calls `GET /rest/api/3/myself` using `gai.secrets.get("jira")` and `GAI_JIRA_URL`, optional `--ticket <KEY>` read check. Integrated into `bin/gaictl doctor` (prints `WARN` when `GAI_JIRA_URL` is unset/placeholder, `OK`/`FAILED` once configured).

**Tests (`tests/unit/test_jira_client.py`, `tests/guards/test_jira_boundary.py`):**
- `test_jira_client_requires_credential_instance_and_redacts_token_in_logs`
- `test_jira_client_retries_429_retry_after_and_5xx_then_succeeds`
- `test_jira_client_raises_non_retryable_on_401_403_404`
- `test_jira_intake_check_refuses_unapproved_status_or_cr_mismatch`
- `test_jira_transition_missing_posts_comment_and_records_mismatch`
- `test_only_jira_scripts_and_gai_jira_call_jira_api` (`tests/guards/test_jira_boundary.py`: AST/import guard ensuring no `web/`, `fwexpert/`, `gai/asa/`, `gai/fmc/`, or `agents/` module imports `gai.jira.client` for writes)

**Acceptance criteria:**
1. All unit tests pass completely offline using recorded fixtures in `tests/fixtures/jira/`.
2. API token never appears in `repr()`, exceptions, logs, or `--json` stdout (verified with caplog assertion).
3. `jira-connection-check.py --json` emits one valid JSON document and fails cleanly when OpenBao secret `jira` is missing or token is `401`.

---

## T3 — On-prem Active Directory over LDAPS in Keycloak (Antigravity)

**Files:** `deploy/keycloak/gai-realm.json` (sync helper in `install.sh`), `install.sh`,
`bin/gaictl` (`ldap-test` completion + `doctor` AD check), `deploy/lib.sh`, `gai.env.example`,
`tests/unit/test_ad_ldaps_config.py`.

Builds directly on WP-10 T1's disabled `ad-ldaps` UserStorageProvider and 7 `group-ldap-mapper`
components:
- **Pinning the AD CA certificate:** operator copies the enterprise AD Root/Issuing CA to
  `/etc/gai/ad-ca.crt` (when `GAI_AD_ENABLED=true`). `install.sh` validates the PEM certificate
  (`openssl x509 -noout`), mounts it read-only into Keycloak (`KC_TRUSTSTORE_PATHS=/opt/keycloak/conf/truststores`
  with `/etc/gai/ad-ca.crt` mapped when present) so LDAPS port `636` validates strictly against the
  pinned CA (`useTruststoreSpi=always`), never disabling TLS verification.
- **Bind credential in OpenBao:** operator runs `sudo gaictl cred-put ldap-bind` (stored at
  `secret/gai/creds/ldap-bind`). `install.sh` fetches the bind password via OpenBao and syncs
  `bindCredential` into `ad-ldaps` via stdin `kc_api` (never visible in `ps`, never committed to
  `gai-realm.json`, never in `gai.env`).
- **Group mapping & safety:**
  - `GAI_AD_ENABLED=false` (default in lab until AD is ready) keeps `ad-ldaps` disabled and safe.
  - When `GAI_AD_ENABLED=true`, `install.sh` enables `ad-ldaps` (`editMode=READ_ONLY`,
    `syncRegistrations=false`, `connectionPooling=true`), updates the 7 `group-ldap-mapper` filters
    from `GAI_AD_GROUP_*` in `gai.env`, and syncs AD groups cleanly to Keycloak groups
    `gai-engineer`, `gai-senior`, `gai-principal`, `gai-hod`, `gai-change-manager`, `gai-auditor`,
    `gai-admin`.
  - Existing WP-10 T1 final-approver check keeps enforcing `CONFIGURE_TOTP` for any AD user landing
    in `gai-senior`, `gai-principal`, or `gai-hod` without enrolled OTP/WebAuthn.
  - Break-glass local `gai-admin` stays in Keycloak's local store (`priority=0` vs federation) and
    remains usable if AD is unreachable.
- **`gaictl ldap-test [<username>]`:** completes the read-only LDAP user & group lookup verification
  using Keycloak's non-mutating admin endpoints (`testLDAPConnection` + preview/search when enabled
  or LDAP bind/TLS probe), reporting the resolved DN and matched GAI roles without modifying user
  state.

**Tests (`tests/unit/test_ad_ldaps_config.py`):**
- `test_ad_ca_truststore_mount_and_keycloak_env`
- `test_install_syncs_ad_group_mappers_and_never_logs_ldap_bind_secret`
- `test_local_gai_admin_preserved_alongside_ad_federation`

**Acceptance criteria:**
1. Invalid/untrusted AD CA certificate or plaintext `ldap://` URL is rejected by `install.sh` when `GAI_AD_ENABLED=true`.
2. Users in AD groups authenticate over LDAPS `636`, receive exact `realm_access.roles`, and ungrouped AD users receive `[]` (AC 3 preserved).
3. Shutting down AD still lets break-glass `gai-admin` sign in locally.

---

## T4 — Jira intake validation, status write-back, evidence attachment & Temporal workflow (Antigravity)

**Files:** `scripts/jira-ticket-fetch.py`, `scripts/jira-ticket-status-update.py`,
`scripts/jira-evidence-attach.py`, `gai/jira/sync.py`, `gai/worker/workflows/jira_sync.py`,
`gai/worker/activities/jira.py`, `gai/api/routes/intake.py` (hook intake gate),
`gai/api/routes/jira.py` (`GET/POST /fcrs/{id}/jira-sync`), `tests/unit/test_jira_scripts.py`,
`tests/api/test_jira_routes.py`, `tests/worker/test_jira_sync_workflow.py`.

*(See Open Question #1 regarding `tests/guards/test_scripts.py` `ACTIONS` verbs `fetch`, `update`, `attach`.)*

- **`scripts/jira-ticket-fetch.py`** (`--ticket SD-12345 [--gcr GCR-1 --gnoc-cr CR-1] --dry-run --json --output FILE`):
  - Fetches issue & JSM approval metadata, runs `check_intake_ticket()`, outputs validated JSON matching `JiraIntakeCheckResult`. Returns exit `0` when valid, exit `1` with human-readable refusal reason when missing/unapproved/mismatched.
- **Intake gate (`gai/api/routes/intake.py` & CLI intake):**
  - When `GAI_JIRA_ENABLED=true`, FCR upload / Word intake invokes `jira-ticket-fetch` check (or validates fetched snapshot) **before** creating `gai.fcrs`; refuses upload with HTTP `422` if SD ticket doesn't exist, is not in an approved status, or GCR/GNOC CR does not match!
- **`scripts/jira-ticket-status-update.py`** (`--fcr FCR-0148 --ticket SD-12345 --event impl.implemented --actor jane.senior [--reason ...] --idempotency-key ... --dry-run --json`):
  - Computes `payload_sha256`, checks `gai.jira_sync_events` (skip if already `succeeded` for same idempotency key & hash unless `--force`), discovers transitions, posts comment (identifying Keycloak actor `jane.senior`) and executes transition (`POST .../transitions`). Writes one `gai.jira_sync_events` row per attempt + one `audit_log` row. With `--dry-run`, shows intended comment & target transition without writing to Jira.
- **`scripts/jira-evidence-attach.py`** (`--fcr FCR-0148 --ticket SD-12345 --file <pack.zip> --actor jane.senior --dry-run --json`):
  - Verifies archive sha256 matches `gai.artifacts`, skips if `(fcr:attach:<sha256>)` already `succeeded` in `jira_sync_events`, uploads via `POST .../attachments` with `X-Atlassian-Token: no-check`.
- **Temporal workflow `JiraSyncWorkflow` (`gai/worker/workflows/jira_sync.py`):**
  - Triggered asynchronously on FCR state transitions and implementation status events (so slow/down Jira never blocks an engineer in the portal). Activity retry policy handles `429 Retry-After` and `5xx` exponential backoff, stops immediately on `JiraAuthError` / `JiraNotFoundError`.
- **API re-sync (`gai/api/routes/jira.py`):**
  - `GET /fcrs/{id}/jira-sync`: all roles including `gai-auditor`.
  - `POST /fcrs/{id}/jira-sync`: re-queues failed/pending status sync (`engineer+`, `change-manager`, `admin`; **`gai-auditor` gets `403`**).

**Tests (`tests/unit/test_jira_scripts.py`, `tests/api/test_jira_routes.py`, `tests/worker/test_jira_sync_workflow.py`):**
- `test_jira_fetch_script_dry_run_and_json_contract`
- `test_jira_status_update_idempotent_skips_duplicate_post`
- `test_jira_evidence_attach_sends_no_check_header_and_verifies_sha256`
- `test_intake_refuses_unapproved_or_mismatched_sd_ticket`
- `test_jira_resync_rbac_allows_engineers_and_forbids_auditor`
- `test_temporal_jira_sync_retries_transient_and_halts_on_401`

**Acceptance criteria:**
1. Uploading an FCR with a non-existent, unapproved, or GCR/CR-mismatched SD ticket is refused (`422`) and records no FCR row.
2. Re-running the same status update or attachment script with the same idempotency key creates zero duplicate comments/attachments in Jira.
3. Temporal retries a simulated `429` (`Retry-After`) + `503` sequence until success; a `401` halts without spinning and flags an admin alert.
4. `gai-auditor` can read `GET /fcrs/{id}/jira-sync` (`200`) and gets `403` on `POST /fcrs/{id}/jira-sync`.

---

## T5 — SIEM forwarding: `audit_log`, logins, approvals and kill switch (Antigravity)

**Files:** `gai/siem/__init__.py`, `gai/siem/formatter.py`, `gai/siem/sender.py`,
`scripts/gai-audit-siem-sync.py` (uses allowed verb `sync`), `deploy/alloy/config.alloy` (T5 log
pipeline hook when `GAI_SIEM_ENABLED=true`), `deploy/systemd/gai-siem-sync.{service,timer}`,
`tests/unit/test_siem_formatter.py`, `tests/unit/test_siem_sender.py`.

- **Events exported:**
  1. Every row in `gai.audit_log` (capturing portal & CLI writes, plan approvals/rejections/re-work, implementation status updates, `jira.resync_requested`, `ad.config_changed`, and **kill-switch** toggle events `kill_switch.engaged` / `kill_switch.released`), including `id`, `chain_seq`, `row_hash`, `prev_hash`, `actor`, `actor_type`, `action`, `object_type`, `object_id`, `at`.
  2. Daily `gai-audit-chain-verify.py` summary / anchor head (`chain_seq`, `row_hash`, `ok=1/0`).
  3. Authentication & security events (Keycloak login success/failure, MFA enrollment, `gai-step-up` challenges, session revocations, `user-disable`, API 401/403 security logs): extracted cleanly from WP-10 T5's **Grafana Alloy + Loki** log collection pipeline (`gai-keycloak-1`, `gai-api-1`, `gai-caddy-1`) without adding a second log tailer or mounting the Docker socket.
- **Wire formats (`GAI_SIEM_FORMAT=rfc5424_tls|https_json`):**
  - **Default `rfc5424_tls`:** RFC 5424 structured syslog framed per RFC 5425 (TLS 1.2+, CA verified against `/etc/gai/siem-ca.crt` or system store, optional mTLS client cert in OpenBao/root-only `/etc/gai/tls/`) with SD-ELEMENT `[gai@32473 chain_seq="..." row_hash="..." action="..." actor="..."]` and JSON message payload.
  - **Alternative `https_json`:** newline-delimited JSON / batch JSON over HTTPS with optional bearer token from `gai.secrets` (`ref="siem"`).
  - Secret redaction (`gai.logging.RedactingFilter` / sanitizer) runs before serialization so no credential or raw firewall config ever leaves GAI.
- **Checkpointing & reliability:**
  - `scripts/gai-audit-siem-sync.py` (1-minute timer `gai-siem-sync.timer` + on-demand Temporal trigger on critical events like kill-switch / failed audit verify) reads rows with `chain_seq > gai.siem_export_cursors.last_audit_chain_seq` in ascending `chain_seq` order and advances the cursor only after acknowledged delivery.

**Tests (`tests/unit/test_siem_formatter.py`, `tests/unit/test_siem_sender.py`):**
- `test_rfc5424_format_valid_header_sd_elements_and_redacts_secrets`
- `test_siem_tls_sender_against_local_tls_listener_delivers_and_advances_cursor`
- `test_siem_https_json_sender_against_local_server_retries_and_keeps_cursor_on_500`
- `test_siem_includes_login_approval_and_kill_switch_events`

**Acceptance criteria:**
1. Every `gai.audit_log` row (approvals, kill switch, chain verification) reaches a local mock TLS syslog / HTTPS receiver in exact `chain_seq` order with `row_hash` intact.
2. When the SIEM endpoint is down, `last_audit_chain_seq` stays unchanged and all buffered rows catch up in order once reachable.
3. Zero passwords, OpenBao tokens or Jira tokens ever appear in SIEM payloads.

---

## T6 — Portal UI: Jira status card, AD & SIEM status, manual re-sync (Antigravity)

**Files:** `web/src/features/integrations/JiraSyncCard.tsx`,
`web/src/features/integrations/IntegrationsStatusPage.tsx`, `web/e2e/integrations.spec.ts`.

- On the FCR detail page: **Service Desk (`SD-12345`)** badge showing verified status, last synced state, attempt history (`jira_sync_events`), and **Re-sync Jira** button (shown for engineers/admins, **hidden/disabled for `gai-auditor`**).
- Under **System → Integrations**: AD LDAPS status (`enabled/disabled`, last connection check), Jira Cloud link status, and SIEM cursor lag (`last_audit_chain_seq`, `last_exported_at`, `last_status`), following [design-system.md](../design/design-system.md) tokens (`StatusBadge`).

**Acceptance criteria:** Playwright verifies FCR Jira sync timeline renders, engineer can click **Re-sync Jira** (`POST` succeeds), Auditor sees the history with no re-sync control, and `axe-core` reports zero serious/critical violations.

---

## T7 — Optional read-only Atlassian Remote MCP for `agents/` only (Antigravity)

**Files:** `agents/mcp/jira_readonly.py` (or agent config under `agents/`),
`tests/guards/test_jira_mcp_guard.py`.

- Strictly optional (enabled only when Hafiz configures Atlassian Remote MCP in `agents/`).
- Only read-only Jira tools (`getJiraIssue`, `searchJiraIssuesUsingJql`) are permitted in the agent tool allowlist; write tools (`addCommentToJiraIssue`, `transitionJiraIssue`, etc.) are stripped/blocked.
- **Hard guard (`tests/guards/test_jira_mcp_guard.py`):** fails if any file under `gai/`, `scripts/`, `fwexpert/`, or `db/` references or imports any MCP client/config or calls AI. All Jira mutations go exclusively through `scripts/jira-*.py`.

**Acceptance criteria:** guard test fails on a planted MCP import in `gai/jira/` and passes on `main`; agent layer config contains no write tool names.

---

## T8 — Documentation (Antigravity; Claude audits)

**Files:** `docs/how-to/10-configure-ad-jira-and-siem.md` (new), `docs/how-to/README.md`,
`docs/scripts/README.md`, `docs/operations.md`.

Written for a reader new to Linux and Docker; every command includes **Purpose**, **Expected output**,
and **What to do if it fails**:
1. **Jira Cloud + JSM setup:** create dedicated Jira service account, generate Atlassian API token,
   store with `sudo gaictl cred-put jira`, verify OpenBao holds it, set `GAI_JIRA_URL` and custom
   field IDs in `/etc/gai/gai.env`, test with `scripts/jira-connection-check.py --json`.
2. **AD over LDAPS setup:** export AD root CA to `/etc/gai/ad-ca.crt`, create read-only bind
   account, run `sudo gaictl cred-put ldap-bind`, set `GAI_AD_*` and `GAI_AD_ENABLED=true`, verify
   with `sudo gaictl ldap-test <user>` before `sudo ./install.sh --upgrade`.
3. **SIEM forwarding setup:** configure `GAI_SIEM_HOST`, `GAI_SIEM_PORT`, `GAI_SIEM_FORMAT`, CA
   cert, and verify `gai-siem-sync.timer` delivery.
4. Update [docs/scripts/README.md](../scripts/README.md) with every new script and [docs/operations.md](../operations.md) troubleshooting table.

**Acceptance criteria:** `tools/qa/check.sh` G8 passes; every new command has Purpose, Expected output, and If it fails.

---

## T9 — Lab gate (Hafiz, GNOC manager, and Security co-sign)

All addresses in lab configs and fixtures stay in RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`) or RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`); test hostnames
use `*.example.com` and `*.example.atlassian.net`.

1. **Test Directory (PNETLab):** deploy a Samba AD DC or Windows Server AD DC in PNETLab with
   LDAPS (`636`) enabled, self-signed AD CA exported to `/etc/gai/ad-ca.crt`, and the 7 GAI test
   groups populated.
2. **Test Jira Cloud + JSM:** create a free/developer Jira Cloud JSM project with `Approved`,
   `In Technical Review`, `Awaiting Final Approval`, `Scheduled`, `Implemented`, `Deferred`,
   `Rolled Back`, `Closed` states and `GCR` / `GNOC CR` fields.
3. **Scenarios executed end to end:**
   - AD users in each of the 7 groups sign in over LDAPS -> correct Keycloak roles (`final-approver` enforced TOTP); ungrouped AD user signs in -> `realm_access.roles == []`; AD stopped -> break-glass `gai-admin` signs in.
   - Upload FCR with missing SD ticket, unapproved SD ticket, and mismatched GCR/CR -> all 3 refused at intake (`422`).
   - Upload valid FCR -> review → final approve → schedule → mark Implemented (post-check passed) → sign PIR: Jira ticket transitions automatically at each step, comments name the Keycloak engineer, and evidence pack ZIP is attached.
   - Revoke Jira token (`401`) and restore it + click **Re-sync Jira** -> alert raised cleanly, sync resumes cleanly, zero duplicate comments.
   - Auditor views Jira sync history -> allowed; clicks/calls re-sync -> `403`.
   - Confirm `audit_log` rows (login, approval, kill switch) and daily audit-chain anchor head arrive at a lab TLS syslog / HTTPS SIEM receiver in `chain_seq` order.

---

## Open questions (for Claude and Hafiz before building WP-13)

1. **Script action verbs in `tests/guards/test_scripts.py`:** `AGENTS.md` and [test_scripts.py](file:///home/umar/dev/gnoc_ai/tests/guards/test_scripts.py#L19-L20) currently allow only `{collect, check, snapshot, sync, poll, record, register, plan, generate, validate, apply, rollback, migrate, export, import, verify}`. The requested names `jira-ticket-fetch.py`, `jira-ticket-status-update.py`, and `jira-evidence-attach.py` use `fetch`, `update`, and `attach`. Should WP-13 add `fetch|update|attach` to the allowlist in `AGENTS.md` & `test_scripts.py`, or rename them to existing actions (`jira-ticket-collect.py`, `jira-ticket-status-sync.py`, `jira-evidence-export.py`)?
2. **Jira Cloud JSM exact workflow transitions & custom field IDs:** Before T2/T4 fixtures are finalized, confirm on the real Jira Cloud JSM project whether business approval is represented as a workflow status, a JSM approval step (`GET /rest/servicedeskapi/request/{key}/approval`), or both, and record the exact `customfield_*` IDs for `GCR` and `GNOC CR`, plus whether GAI status comments should be JSM internal notes (`sd.public.comment: {"internal": true}`) or customer-visible.
3. **SIEM log forwarder & transport detail (T5 alignment):** WP-10 T5 uses **Grafana Alloy** + **Loki** (replacing Promtail). Should Keycloak/API/Caddy auth logs forward to the SIEM via Alloy's syslog/OTLP/Loki output directly, or should `scripts/gai-audit-siem-sync.py` pull structured auth events from Loki + `gai.audit_log` together over a single RFC 5425 TLS syslog stream (or HTTPS JSON)?
4. **Target SIEM product / timestamp format:** Does Security's SIEM expect RFC 5424 over TLS (`tcp/6514`) with a custom SD-ELEMENT or HTTPS JSON ingestion (for example Sentinel / Splunk HEC / QRadar), and does it require mutual TLS client certificates?

---

## Kickoff prompts for Antigravity

### T1 kickoff prompt

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/PORTAL-PLAN.md`, `docs/workpackages/WP-13-directory-jira-siem.md` and `docs/qa/QA_AUDIT.md` (sections A, B). Work on **WP-13 task T1 only**, on branch `wp-13/t01-migration`. Write your plan to `docs/workpackages/plans/WP-13-T01.md`, commit it and stop for approval. After approval: tests first (`tests/db/test_directory_jira_siem.py`), new Alembic migration (never edit released migrations), `docs/database.md`, `tools/qa/check.sh` with G7 until `RESULT: PASS`, open PR with `.github/pull_request_template.md`.

### T2 kickoff prompt

> Read `AGENTS.md`, `CLAUDE.md`, `gai/fmc/client.py`, `gai/secrets.py`, `docs/workpackages/WP-13-directory-jira-siem.md` and `docs/qa/QA_AUDIT.md` (sections A, B). Work on **WP-13 task T2 only**, on branch `wp-13/t02-jira-client`. Write your plan to `docs/workpackages/plans/WP-13-T02.md`, commit it and stop for approval. Use `requests` + Pydantic v2 + `gai.secrets.Credential` only (no third-party Jira library); offline tests with sanitized fixtures in `tests/fixtures/jira/` + `tests/guards/test_jira_boundary.py`; run `tools/qa/check.sh` until `RESULT: PASS`; open PR.

### T3 kickoff prompt

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/WP-10-portal-platform.md`, `docs/workpackages/WP-13-directory-jira-siem.md` and `docs/qa/QA_AUDIT.md` (sections A, B, B9). Work on **WP-13 task T3 only**, on branch `wp-13/t03-ad-ldaps`. Write your plan to `docs/workpackages/plans/WP-13-T03.md`, commit it and stop for approval. Configure Keycloak LDAPS federation (`ad-ldaps`), pinned `/etc/gai/ad-ca.crt`, OpenBao `ldap-bind` sync via stdin, 7 AD group mappers, break-glass `gai-admin` preservation, and `gaictl ldap-test`; run `tools/qa/check.sh` until `RESULT: PASS`; verify on lab PNETLab AD; open PR.

### T4 kickoff prompt

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/WP-13-directory-jira-siem.md`, `docs/workpackages/WP-12-review-approval-scheduling.md` and `docs/qa/QA_AUDIT.md` (sections A, B, B9). Work on **WP-13 task T4 only**, on branch `wp-13/t04-jira-sync`. Write your plan to `docs/workpackages/plans/WP-13-T04.md`, commit it and stop for approval. Implement `jira-ticket-fetch.py`, `jira-ticket-status-update.py`, `jira-evidence-attach.py`, Temporal retry workflow (`429`/`5xx`), intake gate, idempotency deduplication, and Auditor-read-only re-sync API; offline unit/API/worker tests; `tools/qa/check.sh` until `RESULT: PASS`; open PR.

### T5 kickoff prompt

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/WP-13-directory-jira-siem.md` and `docs/qa/QA_AUDIT.md` (sections A, B, B9). Work on **WP-13 task T5 only**, on branch `wp-13/t05-siem`. Write your plan to `docs/workpackages/plans/WP-13-T05.md`, commit it and stop for approval. Implement RFC 5424 TLS + HTTPS JSON formatters, `gai.logging` secret redaction, `scripts/gai-audit-siem-sync.py` with durable `chain_seq` cursor, daily chain-head export, and Alloy/Loki auth-event forwarding; test against local TLS syslog/HTTPS listeners; `tools/qa/check.sh` until `RESULT: PASS`; open PR.

### T6 kickoff prompt

> Read `AGENTS.md`, `CLAUDE.md`, `docs/design/design-system.md`, `docs/workpackages/WP-13-directory-jira-siem.md` and `docs/qa/QA_AUDIT.md` (sections A, B, B9). Work on **WP-13 task T6 only**, on branch `wp-13/t06-integrations-ui`. Write your plan to `docs/workpackages/plans/WP-13-T06.md`, commit it and stop for approval. Build the FCR Jira sync panel and System Integrations status view with RBAC (re-sync hidden/disabled for Auditor) and Playwright + axe tests; `tools/qa/check.sh` until `RESULT: PASS`; open PR.

### T7 kickoff prompt

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/WP-13-directory-jira-siem.md` and `docs/qa/QA_AUDIT.md` (sections A, B). Work on **WP-13 task T7 only**, on branch `wp-13/t07-jira-readonly-mcp`. Write your plan to `docs/workpackages/plans/WP-13-T07.md`, commit it and stop for approval. Confine optional read-only Atlassian Remote MCP integration strictly to `agents/` and enforce isolation with `tests/guards/test_jira_mcp_guard.py`; run `tools/qa/check.sh` until `RESULT: PASS`; open PR.

### T8 kickoff prompt

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/WP-13-directory-jira-siem.md` and `docs/how-to/08-operate-the-portal.md`. Work on **WP-13 task T8 only**, on branch `wp-13/t08-docs`. Write your plan to `docs/workpackages/plans/WP-13-T08.md`, commit it and stop for approval. Write `docs/how-to/10-configure-ad-jira-and-siem.md` for a reader new to Linux/Docker (Purpose, Expected output, If it fails on every command) and update `docs/how-to/README.md`, `docs/scripts/README.md` and `docs/operations.md`; run `tools/qa/check.sh` until `RESULT: PASS`; open PR.
