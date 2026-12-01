# GAI database

PostgreSQL 16 with pgvector. GAI's own data lives in the `gai` schema of the `gai`
database. NetBox has its own database, and LangGraph's checkpoint tables go in a
`langgraph` schema, created by LangGraph itself.

## Tables

| Table | Holds |
| --- | --- |
| `managers` | FMCs (FMC 1600, FMCv): host, version, domain, OpenBao path of the API credential |
| `devices` | Changeable firewalls: FTD HA pairs (with their ACP/NAT/prefilter policy UUIDs) and ASAs; links to NetBox; `last_collected_at` timestamp |
| `collector_runs` | Execution history of each collector run (`collector`, `started_at`, `finished_at`, `status`, `dry_run`, `summary`, `results`) |
| `device_licenses` | Every license check (daily, per FCR, manual) with capabilities such as THREAT and URLFilter; the view `device_license_current` shows the latest check |
| `snapshots` | Versioned config snapshots per device (FMC API export, ASA/FTD CLI) with hash and FMC/VDB/Talos versions |
| `fcrs` | One row per FCR (from `word_upload`, `inbox`, or `jira`), its intake references (`sd_ticket`, `email_subject`, `gcr_number`, `gnoc_cr_number`, `fcr_number`, `uploaded_by`), rule metadata (`business_reason`, `rule_owner`, `access_until`), `legacy` (true only for rows that existed before 0008), and lifecycle status |
| `fcr_intents` | The structured request parsed from the ticket, versioned on each clarification |
| `fcr_attachments` | Immutable attachment metadata (`fcr_word`, `approval_email`, `other`) with UUID storage name, media type, size, and SHA-256 |
| `coverage_results` | Covered / partially covered / uncovered / blocked / conditional verdict per firewall, with the deciding rules |
| `plans`, `plan_changes` | Proposed change set with every API body or CLI block, its inverse, dry-run output, risk score and rejected options |
| `approvals` | The engineer's decision, tied to the exact plan hash they saw |
| `executions`, `execution_checks`, `rollbacks` | What was pushed, which IDs were created, pre/post checks, rollbacks |
| `audit_log` | Every action by people, agents and the system, including downloads, linked in a tamper-evident SHA-256 hash chain (`chain_seq`, `prev_hash`, `row_hash`) |
| `settings` | GNOC policy: naming prefix, batch size, edit rules, license re-check age, Jira mode |
| `knowledge_chunks` | Past FCRs and runbooks with embeddings, for agent retrieval |
| `worker_idempotency` | Temporal worker execution ledger preventing duplicate script runs or audit entries across crash/retry attempts (`running`, `completed`, `failed`, `interrupted`) |
| `runs` | Execution runs (`fcr_inbox`, `fcr_device`, `netbox_sync`, `script`), keyed by UUID shared with Temporal/Valkey |
| `run_steps` | Ordered steps per run (`step_no`, `title`, `script`, `command_line`, status, JSON result) |
| `run_step_lines` | Immutable redacted output lines per run with contiguous per-run `seq` (`1..N`, SSE `Last-Event-ID`) |
| `artifacts` | Immutable run outputs (`config`, `rollback`, `review`, `evidence`, `summary`, `trace`, `check`, `discovery`, `log`) with SHA-256 and byte size |

## Rules enforced by the database

These hold no matter which code writes to the database. Each has a test in `tests/db/`.

- **A proposed plan can't be edited.** Once a plan leaves draft, its JSON, hash, changes
  (`plan_changes`), risk score and rejected options are frozen; a new plan version is
  required. Only its status and reviewer pack path can change.
- **Plan status only moves forward.** draft → proposed → approved or rejected; approved →
  executed or failed; executed → failed or rolled back; failed → rolled back. Draft,
  proposed and approved plans can also be superseded. A plan is created as draft or
  proposed, never already approved.
- **Approved means an engineer approved it.** A plan can only become approved (or
  rejected) if its recorded decision says so.
- **An approval must match the plan hash.** The approval's plan hash must equal the plan's
  hash, so an engineer can't approve one plan while a different one runs.
- **Decisions are permanent.** A decision can only be recorded for a proposed plan, once,
  and can't be changed or deleted (UPDATE, DELETE and TRUNCATE are blocked).
- **Execution requires an approval.** An execution row can't be inserted unless its
  approval is "approved" and belongs to the same plan, and its plan, approval and device
  can't be changed afterwards.
- **The audit log is append-only and hash-chained.** UPDATE, DELETE and TRUNCATE are blocked.
  Every insert runs a `BEFORE INSERT` trigger (`audit_log_chain`) that takes a
  transaction-scoped advisory lock (`pg_advisory_xact_lock`), assigns `chain_seq` as the
  previous row's `chain_seq + 1` (`1` for the first row), sets `prev_hash` to the previous
  row's `row_hash` (64 hex zeros for the first row), and computes
  `row_hash = sha256(prev_hash || canonical JSON of the row)`, where the canonical JSON is
  PostgreSQL's `jsonb_build_object(...)` over `id`, `chain_seq`, `at` (UTC ISO-8601 with
  microseconds), `actor_type`, `actor`, `action`, `object_type`, `object_id`, `fcr_id` and
  `detail`.
  - **Call `gai.db.audit()` as the last write in a transaction:** because the trigger's
    advisory lock is held until the transaction commits or rolls back, placing `audit()` at
    the end of the transaction keeps the lock hold time minimal.
  - **Use `READ COMMITTED` for audit writers:** under `REPEATABLE READ` or `SERIALIZABLE`, a
    transaction whose snapshot started before another transaction committed will not see that
    just-committed audit row; `UNIQUE (chain_seq)` then rejects the insert with an error
    rather than allowing a fork in the chain.
  - **Daily verification:** `scripts/gai-audit-chain-verify.py` walks the chain in `chain_seq`
    order, recomputes every row's canonical JSON and `row_hash` in Python, checks against the
    saved head in `/var/lib/gai-jobs/audit-chain-anchor.json` (detecting edits, middle
    deletions and tail truncation), and exits `1` naming the first broken row.
- **Every FTD has a manager.** An FTD device can't exist without its FMC.
- **Seed data never overwrites GNOC's changes.** Re-running the seed keeps values GNOC
  has edited.
- **Least-privilege API and worker roles (`gai_api`, `gai_worker`).** Neither service connects
  as schema owner `gai` (`db/ensure_gai_api_role.sql`, `db/ensure_gai_worker_role.sql`, both
  `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS`). Every new migration that creates a
  table or view in schema `gai` must state the explicit `gai_api` (and any `gai_worker`) grants it
  needs (with matching `REVOKE` statements in `downgrade()`), and update
  `EXPECTED_GAI_API_TABLE_PRIVILEGES` in `tests/db/test_api_role.py` (and
  `EXPECTED_GAI_WORKER_TABLE_PRIVILEGES` in `tests/db/test_worker_role.py`). Never use
  `ALTER DEFAULT PRIVILEGES` or grant ownership to `gai_api` or `gai_worker`.
- **External integrations (`gai.integration_settings`, `gai.integration_checks`).** Saving settings or
  replacing an API token increments `version` and resets `enabled = false` in one transaction. Enabling a
  connection is enforced by both API and a `BEFORE INSERT OR UPDATE` trigger requiring the latest
  append-only `gai.integration_checks` row for `(integration_id, version)` to have `outcome = 'passed'`.
  In Release 1, a partial unique index allows at most one enabled `ticketing` integration.
  `gai_api` receives `SELECT, INSERT, UPDATE` on `gai.integration_settings` (plus sequence `USAGE`) and
  **`SELECT` only** on `gai.integration_checks` so the API cannot forge a passed check; only scripts running
  as `gai_worker` insert into `gai.integration_checks`.
- **Valkey Pub/Sub live stream semantics (not replayed).** The Temporal worker publishes live step
  lines to Valkey Pub/Sub channels using the `gai:run:` prefix (`gai:run:<run_id>`). Because Valkey
  Pub/Sub channels are server-wide across database numbers (ignoring DB selection) and fire-and-forget,
  subscribers receive only lines published after they subscribe; durable run storage (`gai.runs`,
  `gai.run_steps`, `gai.run_step_lines`, `gai.artifacts`) backs replay from `Last-Event-ID`.
- **Finished runs and attachments are immutable (`gai.runs`, `gai.run_steps`, `gai.run_step_lines`,
  `gai.artifacts`, `gai.fcr_attachments`).** Once a `gai.runs` row leaves `status = 'running'`,
  triggers block `UPDATE`/`DELETE` on the run and its steps and block late `INSERT`s of steps, lines,
  or artifacts; `run_step_lines`, `artifacts`, and `fcr_attachments` never allow `UPDATE` or `DELETE`,
  and `run_step_lines.seq` is enforced gap-free per `run_id` under a transaction advisory lock.
  `gai_worker` receives `SELECT, INSERT, UPDATE` on `runs` and `run_steps` and `SELECT, INSERT` on
  `run_step_lines` and `artifacts` (plus sequence `USAGE`); `gai_api` receives `SELECT` on all four
  run tables. Neither role receives `DELETE`.
- **Unified multi-source FCR intake (`gai.fcrs`, `gai.fcr_attachments`, `gai/fcr/intake.py`).**
  Pre-`0008` rows keep `source = 'jira'` and are marked `legacy = true` by the migration, so they
  survive the upgrade and can still change status. Only the migration sets `legacy` (a trigger refuses
  it on INSERT and refuses any change to it). Every non-legacy row must satisfy the validated CHECKs on
  insert and on every update: they enforce `gcr_number` and `gnoc_cr_number` for all sources, a partial `UNIQUE` index on
  `gnoc_cr_number` where not null (blocking cross-source duplicates), `jira_key` when `source = 'jira'`,
  `sd_ticket` + `email_subject` when `source = 'word_upload'`, `business_reason` + `rule_owner` across
  sources (exempting only `source = 'jira'` while `status = 'needs_clarification'`), and
  `access_until > (received_at AT TIME ZONE 'UTC')::date` when set. `gai_api` receives
  `SELECT, INSERT` on `gai.fcrs`, `gai.fcr_intents`, and `gai.fcr_attachments` (plus sequence `USAGE`).
- **Read API scale & search indexes (`0009`):** Migration `0009` enables `pg_trgm` and adds sorted B-tree
  and partial indexes on `gai.fcrs` (`fcrs_received_id_desc_idx`, `fcrs_status_received_idx`,
  `fcrs_source_received_idx`, `fcrs_fcr_number_idx`, `fcrs_requester_lower_idx`), trigram GIN indexes for
  substring search (`fcrs_search_trgm_idx`, `coverage_results_rule_trgm_idx`), a composite device/FCR
  coverage index (`coverage_results_device_fcr_idx`), and a `jsonb_path_ops` GIN index on
  `gai.fcr_intents(intent)` (`fcr_intents_gin_idx`). These keep filtered listing and search below
  300 ms at p95 under 100,000 FCRs and 50 concurrent users (`tests/load/locustfile.py`).

## Open items

- **Embedding dimension:** `knowledge_chunks.embedding` has no fixed dimension yet. Once the
  embedding model is chosen, a migration fixes the dimension and adds an HNSW index.
- **Retention:** how long snapshots, audit rows and executions are kept is a GNOC policy
  decision still to be made.

## Making a change

```
cd db
GAI_DATABASE_URL=postgresql+psycopg://... alembic revision -m "describe the change"
# edit the new file in migrations/versions/, then:
GAI_TEST_DATABASE_URL=postgresql+psycopg://... pytest -q ../tests/db
```

- **Downgrading below 0008** is refused while any FCR has no Jira key (a Word or inbox intake), instead
  of deleting those rows. Restore a pre-upgrade backup instead.
- **Migration 0011 (`0011_actions_and_email_meta.py`):** adds `gai.fcrs.notes`, creates `gai.fcr_attachment_metadata` (sender/sent_at/subject extracted by `gai-worker`), grants `SELECT` on `fcr_attachment_metadata` to `gai_api`, and grants `gai_worker` least-privilege access to read stored intakes and record analysis verdicts/metadata.
- **Migration 0012 (`0012_dashboard_indexes.py`):** adds partial and composite B-tree indexes (`fcrs_open_status_idx`, `fcrs_received_status_idx`, `fcrs_updated_id_desc_idx`, `fcrs_uploaded_by_received_idx`, `fcrs_requester_lower_received_idx`, `runs_failed_started_idx`, `runs_actor_fcr_started_idx`, `approvals_decided_by_idx`, `fcr_attachments_uploaded_by_idx`, `plans_fcr_created_idx`) so every `GET /api/v1/dashboard` tile and list uses bounded indexed scans with zero `Seq Scan` on `fcrs` or `runs`.
