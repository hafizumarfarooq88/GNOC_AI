# GAI database

PostgreSQL 16 with pgvector. GAI's own data lives in the `gai` schema of the `gai`
database. NetBox has its own database, and LangGraph's checkpoint tables go in a
`langgraph` schema, created by LangGraph itself.

## Tables

| Table | Holds |
| --- | --- |
| `managers` | FMCs (FMC 1600, FMCv): host, version, domain, OpenBao path of the API credential |
| `devices` | Managed network devices across all platforms (`asa`, `ftd`, `ios`, `iosxe`, `nxos`, `onyx`, `cumulus`) and roles (`perimeter`, `internal`, `vpn`, `switch`, `router`, `other`); FTD HA pairs link to `managers` and NetBox; `last_collected_at` timestamp |
| `collector_runs` | Execution history of each collector run (`collector`, `started_at`, `finished_at`, `status`, `dry_run`, `summary`, `results`) |
| `device_licenses` | Every license check (daily, per FCR, manual) with capabilities such as THREAT and URLFilter; the view `device_license_current` shows the latest check |
| `snapshots` | Versioned firewall config snapshots for the FCR analysis/discovery path (`fmc_api`, `asa_cli`, `ftd_cli`), separate from WP-20 `config_versions` backup history |
| `fcrs` | One row per FCR (from `word_upload`, `inbox`, `jira`, `portal_form`, or `excel_upload`), its intake references (`sd_ticket`, `email_subject`, `gcr_number`, `gnoc_cr_number`, `fcr_number`, `uploaded_by`), rule metadata (`business_reason`, `rule_owner`, `access_until`), `legacy` (true only for rows that existed before 0008), and lifecycle status |
| `fcr_intents` | The structured request parsed from the ticket, versioned on each clarification |
| `fcr_attachments` | Immutable attachment metadata (`fcr_word`, `approval_email`, `other`) with UUID storage name, media type, size, and SHA-256 |
| `change_items` | Switch and router change rows per FCR (`vlan_create`, `vlan_remove`, `trunk_vlan_add`, `trunk_vlan_remove`, `port_mode_set`, `static_route_add`, `static_route_remove`) with confirmation, uplink-review, and optimistic-locking (`row_version`) state |
| `netstate_snapshots` | Parsed vendor-neutral device state snapshots (`vendor_id`, `parser_version`, `state`, `state_sha256`, `oldest_input_at`, input version IDs) |
| `topology_links` | Discovered or NetBox-derived links (`physical`, `lag`, `vpc`, `mlag`, `peer_link`) per `topology_run_id` with evidence |
| `multichassis_pairs` | Multi-chassis LAG pairs (`vpc`, `mlag`) per `topology_run_id` with domain, peer links, and roles; view `topology_drift` surfaces CDP/LLDP vs NetBox cable mismatches |
| `network_check_results` | Append-only L2 path, route path, and post-check verdicts (`ok`, `needs_change`, `unknown`, `pass`, `fail`) with state-age override audit metadata |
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
| `show_command_sets` | Versioned, allowlist-checked read-only command sets per platform (`asa`, `ftd`, `ios`, `iosxe`, `nxos`, `onyx`) |
| `backup_schedules` | Versioned config and show-command schedules (`selector` JSONB, `rrule`, `tz`, optional `retention_override`) |
| `backup_jobs` | Configuration backup and show-command job runs (`kind`, `trigger` in `timer`/`portal`/`cli`, `schedule_id`, `command_set_id`, `status`, optional `run_id`) |
| `backup_job_devices` | Per-target (`device_id` XOR `manager_id`) progress and outcome (`queued`, `running`, `stored`, `unchanged`, `failed`, `skipped_busy`, `unsupported`) |
| `config_versions` | Immutable configuration backup history (`running`/`startup` keyed by `device_id`; `fmc_policy_export`/`fmc_system_backup` keyed by `manager_id`) with normalised/raw SHA-256, `previous_version_id`, `changed_lines`, `matched_fcr_ids`, and `drift` |
| `show_outputs` | Immutable collected show-command outputs per `(job_id, device_id, command_set_id, command)` with `sha256`, `previous_id`, and `changed` |
| `drift_resolutions` | Append-only engineer resolutions (`linked_fcr`, `expected`, `reverted`) for drifted `config_versions` rows |
| `retention_policy` | Backup retention policy (`default`: keep all versions 90 days, weekly 365 days, monthly thereafter; floor of latest 10 versions, FCR-linked, and drift-resolved) |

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
- **Migration 0013 (`0013_device_config_management.py`) — device config backups, show commands, drift, and retention:**
  - **`gai.snapshots` vs `gai.config_versions`, and FMC backups:** `gai.snapshots` remains unchanged for the FCR discovery/coverage path. `gai.config_versions` holds WP-20 backup history across all platforms and is read by WP-22. Because FMCs stay in `gai.managers` rather than `gai.devices`, `config_versions_target_chk` enforces that `running`/`startup` versions carry `device_id` (`manager_id IS NULL`) while `fmc_policy_export`/`fmc_system_backup` versions carry `manager_id` (`device_id IS NULL`); `backup_job_devices` enforces the same XOR split (`device_id` vs `manager_id`). `UNIQUE NULLS NOT DISTINCT (device_id, manager_id, kind, normalised_sha256, previous_version_id)` stops duplicate identical versions including initial (`previous_version_id IS NULL`) and manager-scoped rows.
  - **SQL read-only command functions (`gai.show_command_allowed`, `gai.all_show_commands_allowed`):** `IMMUTABLE` functions enforcing the CLI allowlist (`show ` and `dir ` prefixes on `asa`, `ftd`, `ios`, `iosxe`, `nxos`, `onyx`, plus exact `more system:running-config` on `asa` only; case-insensitive, space-trimmed) while refusing `;`, `>`/`>>`/`<` (file redirection on IOS-XE/NX-OS), newlines, ASCII/C1 control characters and Unicode line separators, `|` followed by `redirect`/`tee`/`append`/`save`/`email`, and `conf`/`configure`/`write`/`copy`/`delete`/`erase`/`reload`/`debug`/`clear` anywhere in the line. `gai.show_command_sets` enforces `gai.all_show_commands_allowed(platform, commands)` via a `CHECK` constraint.
  - **Immutability, forward-only jobs, and retention protection (`gai.config_version_protected`):** `config_versions`, `show_outputs`, and `drift_resolutions` reject `UPDATE` and `TRUNCATE`; `show_outputs` and `drift_resolutions` reject `DELETE`. `config_versions` permits `DELETE` only when `gai.config_version_protected(id)` returns `false` (protected versions are the latest 10 per `(device_id, kind)` or `(manager_id, kind)`, any version with non-empty `matched_fcr_ids`, and any version referenced by `drift_resolutions`). `backup_jobs` and `backup_job_devices` enforce forward-only status progression (`queued` → `running` → terminal) and refuse deletion.
  - **Bounded indexes and least-privilege grants:** bounded composite/partial indexes cover latest version per `(device, kind)` and `(manager, kind)`, versions per device by `collected_at DESC`, job devices by `job_id`, latest show output per `(device, command_set, command)`, and unresolved drift per device (`WHERE drift = true`). `gai_api` receives `SELECT` only on all eight tables plus `EXECUTE` on the three helper functions; `gai_worker` writes jobs, device statuses, versions (including retention deletes), show outputs, and drift resolutions.
  - **Downgrading below 0013** is refused while any `gai.devices` row uses a platform (`ios`, `iosxe`, `nxos`, `onyx`, `cumulus`) or role (`switch`, `router`) introduced in `0013`. Restore a pre-upgrade backup instead.
- **Migration 0014 (`0014_device_inventory_upsert.py`) — NetBox device & manager inventory sync:**
  - **Inventory columns:** adds `site`, `netbox_platform_slug`, `backup_enabled`, `not_configured_reason`, `last_inventory_at`, `port`, `cred_ref`, and `enable_ref` to `gai.devices` (with `CHECK` constraints validating `port` and credential reference names, plus partial unique index `devices_netbox_id_uq` on `netbox_id WHERE netbox_id IS NOT NULL`), and matching inventory metadata columns to `gai.managers`.
  - **Scoped `SECURITY DEFINER` worker functions (`gai.worker_upsert_device`, `gai.worker_upsert_manager`, `gai.worker_mark_missing_devices`):** keyed by `netbox_id` when present and falling back to `name`; never delete rows (devices missing from NetBox are set `enabled = false`, `backup_enabled = false` with `not_configured_reason`); refuse changing a firewall row's `platform` (`asa`/`ftd`); `worker_mark_missing_devices` refuses an empty inventory and refuses to disable more than 20% of the enabled devices (at least 5) unless called with a NULL fraction (`--allow-mass-disable`); preserve `ftd_needs_manager` (`CHECK (platform <> 'ftd' OR manager_id IS NOT NULL)`). `EXECUTE` is granted to `gai_worker` only; `gai_api` remains read-only.
- **Migration `0015` (`0015_configstore_worker_helpers.py`) — configstore worker helpers & `show_outputs` retention:**
  - **Narrow `SECURITY DEFINER` worker functions:** adds `gai.worker_device_id`, `gai.worker_manager_id`, `gai.worker_resolve_target`, `gai.worker_list_backup_targets`, `gai.worker_record_config_version`, `gai.worker_fcr_changes_for_device`, `gai.worker_fcr_metadata`, `gai.worker_resolve_drift`, and `gai.worker_unresolved_drift_counts` (`EXECUTE` granted to `gai_worker` only) so the store, drift detector, resolver, and evidence report work under `gai_worker` without granting `SELECT` on `devices`, `managers`, `fcrs`, `plans`, or `plan_changes`.
  - **`show_outputs` retention path (`gai.worker_delete_show_outputs`):** updates `show_outputs.previous_id` FK to `ON DELETE SET NULL` and updates `guard_show_outputs_immutable()` so direct `UPDATE`/`DELETE`/`TRUNCATE` remain refused while `gai.worker_delete_show_outputs` can prune rows older than `retention_policy.keep_every_days` except the latest row per `(device_id, command)` using transaction-local GUC `gai.show_outputs_retention_active`.
  - **Bounded indexes:** adds `show_outputs_collected_idx`, `show_outputs_previous_id_idx`, `backup_job_devices_manager_finished_idx`, `runs_device_fcr_started_idx`, and `plan_changes_device_idx` so all configstore, retention, drift, and evidence queries execute without `Seq Scan`.
- **Migration `0016` (`0016_backup_schedules_and_api_writes.py`) — narrow `gai_api` schedule/command-set writes & defaults:**
  - **Narrow `SECURITY DEFINER` API functions (`gai_api` only):** adds `gai.api_create_show_command_set`, `gai.api_update_show_command_set`, `gai.api_disable_show_command_set`, `gai.api_create_backup_schedule`, `gai.api_update_backup_schedule`, `gai.api_set_backup_schedule_enabled`, and `gai.api_delete_backup_schedule` (`SET search_path = pg_catalog, gai`). Every mutation re-validates inputs (including `gai.all_show_commands_allowed` and `pg_timezone_names` / `'site'`), creates a new immutable version row (`active = false` on the superseded version), and writes a hash-chained `audit_log` row with the user actor, while keeping `gai.show_command_sets` and `gai.backup_schedules` read-only for direct table writes.
  - **Worker target lookup (`gai.worker_list_backup_target_details`, `gai_worker` only):** returns non-secret target connection metadata (`role`, `site`, `mgmt_host`, `port`, `cred_ref`, `enable_ref`, `enabled`, `backup_enabled`) filtered by site/platform/role/name without granting `SELECT` on `devices` or `managers`.
  - **Idempotent defaults & bounded indexes:** seeds `baseline` and `l2-l3-state` command sets across all 6 CLI platforms (`ios`, `iosxe`, `nxos`, `onyx`, `asa`, `ftd`) and the three default schedules (`daily-config-backup` at 01:00 site time, `daily-baseline-show` at 01:30 site time, and `l2-l3-state-4h` every 4 hours UTC), preserving any GNOC edits, plus partial indexes `show_command_sets_active_name_idx` and `backup_schedules_active_idx`.
- **Migration `0022` (`0022_network_change_items.py`) — network change items & intake source extensions (WP-22 T2):**
  - **Intake source extension:** extends `gai.fcrs.source` CHECK with `portal_form` and `excel_upload`, adds `fcrs_excel_upload_refs_chk` (requiring `sd_ticket` and `email_subject` for `excel_upload`), and keeps `fcrs_rule_metadata_req_chk` enforcing `business_reason` and `rule_owner` on both new sources. Downgrading below `0022` is refused while any FCR uses `portal_form` or `excel_upload`.
  - **Change items (`gai.change_items`):** stores switch and router change rows (`UNIQUE (fcr_id, item_no)`) with `params` (JSON object), `source` (`portal_form`, `word_table`, `excel_table`, `jira`, `email_agent`, `path_suggestion`), `status` (`unconfirmed`, `confirmed`, `not_understood`, `error`, `withdrawn`), `uplink_reviewed` + non-blank `uplink_review_reason` CHECK, `confirmed_by`/`confirmed_at`, and `row_version`. A `BEFORE UPDATE` trigger (`change_items_edit_reset`) resets `status = 'unconfirmed'` and clears `confirmed_*` and `uplink_reviewed*` whenever `kind` or `params` changes.
  - **Narrow `SECURITY DEFINER` API functions (`gai_api` only) & optimistic locking:** `gai.api_add_change_items`, `gai.api_update_change_item`, `gai.api_withdraw_change_item`, `gai.api_confirm_change_items`, and `gai.api_mark_uplink_reviewed` each write one hash-chained `audit_log` row with `before` and `after` snapshots. Update, withdraw, confirm (per row), and uplink-reviewed enforce `expected_row_version` (raising SQLSTATE `GA409` without modifying rows on mismatch) and increment `row_version`. `gai_api` receives `SELECT` only on `gai.change_items` plus `EXECUTE` on the five functions; `gai_worker` receives `SELECT`, `INSERT`, column-level `UPDATE (status, error)`, and `USAGE` on `gai.change_items_id_seq`.
- **Migration `0023` (`0023_network_state_and_checks.py`) — network state, topology, checks, plan freeze, worker plan writer, drift window, `l2-l3-state` v2, and settings (WP-22 T3):**
  - **State, topology & append-only checks:** adds `gai.netstate_snapshots`, `gai.topology_links`, `gai.multichassis_pairs`, the `gai.topology_drift` view (symmetric CDP/LLDP vs NetBox cable mismatch detection), and append-only `gai.network_check_results` (refusing `UPDATE`/`DELETE`/`TRUNCATE` and requiring paired non-blank `override_reason` + `override_by`; an insert trigger sets `created_at` to the database time, requires `plan_id` + `plan_sha256` on a `postcheck`, and refuses a plan, hash or change item that does not belong to the row's FCR). `gai_api` receives `SELECT` only on all five relations; `gai_worker` receives `SELECT, INSERT` on the four tables (plus sequence `USAGE`) and `SELECT` on `topology_drift`.
  - **Network plan changes & item freeze:** extends `gai.plan_changes.change_type` with `switch_cli_block` and `route_cli_block`, validates via trigger that any referenced `payload.change_item_ids` belong to the same FCR and are `confirmed`, and adds `change_items_plan_freeze` so editing or withdrawing a referenced item supersedes `draft`/`proposed` plans in the same transaction (audited) while refusing edits under `approved` (or later) plans.
  - **Worker plan writer & drift window:** adds `gai.worker_write_plan` (`SECURITY DEFINER`, `gai_worker` only) to insert a `draft` plan + `plan_changes`, supersede prior `proposed` plans, promote to `proposed`, and log one audit row without granting direct write access on `plans`/`plan_changes` to `gai_worker`. It refuses closed FCRs (`cancelled`, `completed`, `rejected`, `rolled_back`) and bounds the changes (5,000 entries, 16 MiB in all, 1 MiB per payload, inverse or dry-run output). Every `switch_cli_block`/`route_cli_block` row must name a non-empty list of distinct confirmed `change_item_ids` (at most 1,000), each read `FOR SHARE` so a concurrent item edit cannot slip past the check; items are frozen only under live plans (`rolled_back` is final). A `netchange.plan_match_days` value that is not a whole number of days (0–3650) falls back to 14. Replaces `gai.worker_fcr_changes_for_device` so `switch_cli_block`/`route_cli_block` rows of `proposed`/`approved` plans younger than `netchange.plan_match_days` (default 14) remain drift-match candidates while firewall changes retain the 0015 window (downgrade restores the 0015 body).
  - **`l2-l3-state` v2 & defaults:** upgrades `l2-l3-state` for `ios`, `iosxe`, and `nxos` preserving any existing/admin-added commands (deactivating rather than deleting v2 on downgrade if referenced by `show_outputs`; the downgrade reactivates v1 only when no other version, such as an admin's edit, is active), and seeds `netstate.max_state_age_h`, `netchange.edge_port_max_macs`, `netchange.plan_match_days`, `netchange.l2.mode`, and `netchange.route.mode` in `gai.settings`.
- **Migration `0024` (`0024_manager_fcr_drift_matching.py`) — FMC manager FCR drift matching (WP-20 T12 D-6):**
  - **Manager FCR candidate lookup (`gai.worker_fcr_changes_for_manager`, `gai_worker` only):** adds a `SECURITY DEFINER` function matching `gai.worker_fcr_changes_for_device` (migration `0023`) that returns FCR artifacts and `plan_changes` for every `gai.devices` row with `manager_id = p_manager_id`. This lets `gai.configstore` check `fmc_policy_export` changes for drift against FTD FCRs managed by that FMC without colliding with unrelated `device_id` values.
- **Migration `0025` (`0025_worker_change_items_import.py`) — idempotent change-table import & worker import helper (WP-22 T5):**
  - **Worker import helper (`gai.worker_import_change_items`, `gai_worker` only):** adds a `SECURITY DEFINER` function (`actor_type = 'system'`, `actor = 'gai_worker'`, `action = 'change_items.imported'`) that acquires the FCR advisory lock and returns existing rows instead of appending duplicates when `(fcr_id, source_ref->>'file_sha256')` already exists.
  - **Idempotent API helper (`gai.api_add_change_items`, `gai_api` only):** updates `gai.api_add_change_items` so repeated `word_table`/`excel_table` batches carrying the same `source_ref->>'file_sha256'` return the existing rows instead of duplicating them (downgrade restores the `0022` body and drops `gai.worker_import_change_items`).
