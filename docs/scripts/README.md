# GAI scripts: index and manual operation

GAI is built so that every step can run **without any AI**. The agents only call these scripts;
if AI is not allowed or not available, an engineer runs the same scripts in the same order and
gets the same result. Every script is in `scripts/` and explains itself with `--help`.

## How to read a script's name

`<platform>-<subject>-<action>.py`, for example `fmc-license-check.py`:

| Part | Meaning |
| --- | --- |
| platform | Where it acts: `fmc`, `ftd`, `asa`, `asa-to-fmc` (migration), `netbox`, `jira`, `fcr` (the change request), `gai` (the platform). `run-all-…` runs other scripts. |
| subject | What it works on: `static-nat`, `network-objects`, `access-rules`, `running-config`, `license` … |
| action | What it does (below) |

| Action | Changes a firewall? | Meaning |
| --- | --- | --- |
| `collect`, `check`, `snapshot`, `record`, `poll`, `export` | No | Reads and records |
| `sync`, `import`, `register` | No (writes GAI or NetBox only) | Updates GAI's own data |
| `plan`, `generate`, `validate`, `verify` | No | Works out or verifies a change or audit trail |
| `apply`, `rollback`, `migrate` | **Yes** | Dry run by default; needs `--execute` |

Every script supports `--dry-run`, `--json` and `--help`, and exits 0 (success), 1 (failure)
or 2 (some devices failed).

**Step-by-step manual:** [how-to 13 – Run each GAI script by hand](../how-to/13-run-each-script.md)
covers every script below with worked examples (most replay recorded outputs, so they need no
devices), every option, the files each one writes, and what every error message means.

## Index

| Script | Changes firewalls | What it does | Run it when |
| --- | --- | --- | --- |
| `fmc-api-responses-record.py` | No | Saves sanitized FMC API responses as test fixtures | Recording offline test fixtures from an FMC |
| `asa-command-outputs-record.py` | No | Saves sanitized ASA outputs (show and packet-tracer) that replay offline: names and addresses mapped the same way in every file, network structure kept, nothing written if any output can't be made safe | Recording offline test fixtures, or a firewall to rehearse a demo offline |
| `asa-firewall-login-check.py` | No | Logs in over SSH and reports hostname, version, model, uptime | First contact with an ASA; checking GAI's credentials |
| `asa-firewall-config-collect.py` | No | Reads interfaces, routes, ACLs (object-groups expanded) and objects into one discovery file | Before checking any FCR on that ASA |
| `asa-fcr-coverage-check.py` | No | Says whether the ASA already allows a flow (inbound and outbound ACLs, after policy routing), which rules decide, and where new rules go (offline, on the discovery file) | For each flow in an FCR |
| `asa-packet-tracer-validate.py` | No | Runs packet-tracer on the ASA and compares allow/drop, egress interface and the ACL lines applied with GAI's check; any difference fails; keeps the full output as evidence | After the coverage check, before preparing a change |
| `asa-change-commands-generate.py` | No | Writes one configuration for the whole FCR (a permit in every ACL that blocks each flow, flows merged into as few rules as possible without allowing anything extra), reusing existing objects and object-groups that hold exactly the requested addresses or services (a single new host, network or port is written in the rule; only several get a new object-group), with rollback and before/after checks for an engineer to approve; a flow an explicit deny blocks gets its permit just above that deny, with a `! PREVIOUSLY DENIED by <ACL> line <n>: <rule>` line quoting it; an internet host (a public address, by class and RFC 1918 range, that the ASA reaches only by its default route; a specific route or policy route-map gets an exact rule) gets the GNOC internet pattern instead: a deny from the source to the existing object-group holding exactly the RFC 1918 ranges, then a permit to `any4` on the same ports (no such group: an engineer prepares it) | After the coverage check of every flow |
| `netbox-ipam-sync.py` | No (writes NetBox) | Puts each firewall's interfaces, IPs (and standby IPs), connected networks, VLANs and zones (nameif) into NetBox; classifies each segment (management, transit / uplink, DMZ); holds back a network another device already uses until a person approves it (tag `gai-needs-review` in NetBox; approve by adding the tag `Approved` in the NetBox web page, or `--approve-shared`, refused inside Claude Code); `--interface` syncs one DMZ at a time; marks what the firewall dropped as deprecated, never deletes | After collecting a firewall; on a schedule to keep NetBox current |
| `netbox-ip-address-check.py` | No | Says which DC, firewall and zone (DMZ) an IP lives in, from NetBox | Working out which firewall an FCR touches |
| `fcr-word-intent-import.py` | No | Reads an FCR Word document (the company FCR form or another layout: header fields, the flows table, the asset table) into the intent file GAI works from; reports what it could not read or had to assume, Deny/Remove/Modify rows, and addresses written outside the flows table | When an FCR arrives as a .docx |
| `fcr-change-items-import.py` | No (writes GAI DB with `--fcr-id`) | Validates an uploaded Word `.docx` or Excel `.xlsx` change table (size, magic bytes, 50 MB / 100x zip-bomb, XXE in any encoding, macro, active field code, external-link, and formula-cell guards), parses switch/router change rows using deterministic header synonyms and action mappings, preserves unmapped or formula-like rows as `not_understood` with raw cells, writes JSON output, and optionally feeds `gai.change_items` idempotently via `gai.api_add_change_items` (`gai_api`) or `gai.worker_import_change_items` (`gai_worker`) | Importing switch and router change tables from Word or Excel |
| `fcr-change-table-template-export.py` | No | Generates the Excel `.xlsx` change-table template (or `.csv` with `--format csv`) from GAI's typed change-item models with drop-down validation lists, RFC 5737 example rows, and a CSV/Excel formula-injection guard on every cell | Exporting a blank/example spreadsheet template for requesters or engineers |
| `fcr-intake-plan.py` | No | Analyses a single FCR from either a Word upload (`--word-file` + `--email-file`, via `fcr-word-intent-import.py`) or a stored intake (`--fcr-id`, same path for Word, inbox, and Jira), extracts email sender/date/subject metadata, classifies destinations, validates intent, runs `run-all-asa-fcr-steps.py` per firewall, writes summary files, and updates DB coverage verdicts | On portal FCR upload or Re-run analysis, or manually by an engineer |
| `fcr-destinations-check.py` | No | Resolves the DNS names and URLs in an intent file with the GAI VM's own DNS servers (several queries; every address seen becomes a flow) and classifies each destination: internal (RFC 1918), ours_public (a public address in a NetBox prefix) or external (an internet host); records the DNS evidence (servers, aliases, TTL, addresses) and highlights several, changing or CDN addresses; a name that doesn't resolve, resolves to both internal and public addresses, or a public source goes to an engineer | After the import, before checking the request |
| `fcr-intent-validate.py` | No | Checks an intent file (imported, or edited by a person or the AI agent): FCR number, addresses, protocols, ports | Before checking the firewall |
| `fcr-reviewer-pack-export.py` | No | Writes the evidence report (`<FCR>_<date>_<time>UTC_evidence.docx`), `..._review.md` and, when a change is needed, `..._config.txt` and `..._rollback.txt` from a run folder: the decision; per flow the proof (interfaces, route, ACL bindings, the deciding lines with hit counts, the objects they use, the full packet-tracer output); the configuration to approve | After the configuration is prepared |
| `run-all-asa-fcr-steps.py` | No | Runs all the steps above for one FCR (from `--fcr-file` or `--flow`) and writes the evidence report | Handling an ASA FCR end to end |
| `netbox-devices-sync.py` | No (writes NetBox) | Logs in to every device in the inventory (`~/.config/gai/devices.toml`), reads it and updates NetBox from it (interfaces, addresses, DMZs, VLANs); records each device's name; never approves shared networks | On a timer every 30 minutes, and after adding a device (how-to 07) |
| `netbox-device-inventory-export.py` | No (reads NetBox; writes JSON / optional GAI DB) | Exports the merged NetBox + `devices.toml` device inventory across switches, routers, and firewalls (reading every NetBox page, mapping platforms and roles, keeping unconfigured devices with their reason, never storing secrets); with `--apply`, upserts `gai.devices` and `gai.managers` via worker SECURITY DEFINER functions | When onboarding devices in NetBox or syncing the portal device inventory (how-to 10) |
| `fcr-inbox-poll.py` | No | Processes each new FCR .docx in the inbox folder: reads and checks it, asks NetBox which devices its addresses are on, runs `run-all-asa-fcr-steps.py` on each ASA on the path, writes a summary per FCR, files the document in `processed/` or `failed/` | On a timer every minute (how-to 07) |
| `gai-audit-chain-verify.py` | No | Walks `gai.audit_log` in `chain_seq` order, recomputes every row's canonical JSON and `row_hash`, checks for gaps and tail truncation against `/var/lib/gai-jobs/audit-chain-anchor.json`, and exits 1 naming the first broken row | Daily on a timer (`gai-audit-chain-verify.timer`), and before audits or after a restore |
| `gai-run-history-import.py` | No | Scans `output/fcr/` folders and idempotently backfills historical runs, steps, redacted log lines, and SHA-256 artifact records into `gai.runs` (`recorded=false`) | Backfilling runs created before WP-11 or recovering unrecorded runs after a DB outage |
| `jira-connection-check.py` | No | Verifies Jira Cloud connectivity, credentials (`gai.secrets`), project, request type, mapped fields, JQL, sample ticket preview (stream-only), and WP-13 permissions; records non-secret check steps in `gai.integration_checks` | On demand from Admin -> External Integrations or manually by an engineer |
| `jira-fields-collect.py` | No | Lists Jira Cloud custom/standard fields, project issue types, and workflow statuses for admin field-mapping pickers | When clicking Refresh fields in Admin -> External Integrations or manually by an engineer |
| `ios-config-backup.py` | No | Backs up Cisco IOS / IOS-XE `show running-config`, `show startup-config`, `show version`, and `show inventory` through the read-only driver layer, masks secrets before writing, and saves masked raw + normalised artifacts and `manifest.json` under `--output` | Backing up an IOS / IOS-XE switch or router by hand or from the worker |
| `ios-show-commands-run.py` | No | Runs allowlisted read-only `show`/`dir` commands from `--command-set` or `--command` on Cisco IOS / IOS-XE devices (each validated by `gai.drivers.readonly.check`), masks secrets, and saves outputs under `--output` | Collecting show-command outputs from IOS / IOS-XE devices by hand or from the worker |
| `nxos-config-backup.py` | No | Backs up Cisco Nexus (NX-OS) `show running-config`, `show startup-config`, `show version`, and `show inventory` (one device per VDC; never `switchto vdc`) through the read-only driver layer, masks secrets before writing, and saves masked raw + normalised artifacts and `manifest.json` under `--output` | Backing up an NX-OS switch or VDC by hand or from the worker |
| `nxos-show-commands-run.py` | No | Runs allowlisted read-only `show`/`dir` commands from `--command-set` or `--command` on Cisco Nexus (NX-OS) devices (each validated by `gai.drivers.readonly.check`), masks secrets, and saves outputs under `--output` | Collecting show-command outputs from NX-OS devices by hand or from the worker |
| `asa-config-backup.py` | No | Backs up Cisco ASA `show running-config` (or `more system:running-config` when `GAI_ASA_BACKUP_UNMASKED=1` and permitted, falling back on error), `show version`, and `show failover` (one device per context; never `changeto`), records failover active/standby state in metadata, masks secrets before writing (preserving `*****`), and saves masked raw + normalised artifacts and `manifest.json` under `--output` | Backing up a Cisco ASA firewall or security context by hand or from the worker |
| `asa-show-commands-run.py` | No | Runs allowlisted read-only `show`/`dir` commands from `--command-set` or `--command` on Cisco ASA devices (each validated by both `gai.drivers.readonly.check` and `gai.asa.session.check_read_only`), masks secrets, and saves outputs under `--output` | Collecting show-command outputs from Cisco ASA devices by hand or from the worker |
| `onyx-config-backup.py` | No | Backs up Mellanox / NVIDIA Onyx `show running-config`, `show version`, and `show inventory` through the read-only driver layer (no separate `startup-config` command in this scope; Cumulus devices are reported `unsupported` and skipped), masks secrets before writing, and saves masked raw + normalised artifacts and `manifest.json` under `--output` | Backing up a Mellanox / NVIDIA Onyx switch by hand or from the worker |
| `onyx-show-commands-run.py` | No | Runs allowlisted read-only `show`/`dir` commands from `--command-set` or `--command` on Mellanox / NVIDIA Onyx devices (each validated by `gai.drivers.readonly.check`), masks secrets, and saves outputs under `--output` | Collecting show-command outputs from Mellanox / NVIDIA Onyx switches by hand or from the worker |
| `ftd-config-backup.py` | No | Backs up Cisco FTD CLISH (`>` prompt, `cisco_ftd`) `show running-config`, `show version`, and `show failover` (one device per HA unit; never `expert`, `system support`, `configure`, `diagnostic-cli`, or `enable`), records failover active/standby state in metadata, masks secrets before writing, and saves masked raw + normalised artifacts and `manifest.json` under `--output` | Backing up a Cisco FTD firewall unit by hand or from the worker |
| `ftd-show-commands-run.py` | No | Runs allowlisted read-only CLISH `show`/`dir` commands from `--command-set` or `--command` on Cisco FTD devices (each validated by `gai.drivers.readonly.check('ftd', ...)`), masks secrets, and saves outputs under `--output` | Collecting CLISH show-command outputs from Cisco FTD devices by hand or from the worker |
| `fmc-policy-config-backup.py` | No | Exports Cisco FMC devices, HA pairs, policy assignments, access policies (with expanded rules), NAT policies (manual + auto rules), prefilter policies, resolved referenced objects, intrusion/file/platform settings names, and per-device interfaces and IPv4/IPv6 static routes via read-only GET (`gai.fmc.client`), masks key/secret/password/community/psk fields, drops volatile fields, and writes canonical JSON files under `--output` | Backing up Cisco FMC policies and network state for diffing or WP-22 by hand or from the worker |
| `fmc-system-backup-check.py` | No | Checks each FMC's scheduled system backup directory over SFTP (strict `known_hosts` host-key verification), selects the newest `*.tar` / `*.tar.gz`, verifies age against `GAI_FMC_BACKUP_<FMCREF>_MAX_AGE_H`, streams an `age`-encrypted copy into `GAI_FMC_BACKUP_STORE` while computing SHA-256 (skipping copy if `GAI_BACKUP_AGE_RECIPIENT` is unset or same name+size is already stored), and writes `fmc_backup.prom` metrics | Checking Cisco FMC scheduled backup freshness and archiving encrypted copies by hand or on a timer |
| `device-config-diff.py` | No | Compares two stored configuration versions for a device or FMC manager by version ID or UTC date (unified or `--side-by-side`), with section-aware context (CLI block header or FMC rule/object ID) | Inspecting what changed between two backups or verifying a config change by hand |
| `device-drift-resolve.py` | No | Appends an immutable resolution (`--linked-fcr ID`, `--expected --reason TEXT`, or `--reverted-by VERSION`) to `gai.drift_resolutions` via `gai.worker_resolve_drift`, writes an `audit_log` row, and refreshes `gai_config_drift_unresolved{device}` metrics | Closing out an unexpected configuration change (drift) after review |
| `device-config-retention-apply.py` | No | Evaluates `gai.retention_policy` (90 days all, weekly to 1 year, monthly thereafter; protecting latest 10 config versions, FCR-linked, drift-resolved, and latest show output per device+command); dry-run by default, deleting DB rows and unreferenced `.txt.gz`/`.raw.txt.gz` files with `--execute` | Reclaiming backup storage on a schedule or manually |
| `device-drift-evidence-report.py` | No | Builds a per-device configuration-integrity evidence report (`--format csv|html`) showing changed versions with matched FCR / GCR / GNOC CR or drift resolution (`unresolved` if open), backup coverage, and `startup` vs `running` mismatch for IOS, NX-OS, and ASA | Preparing PCI / audit evidence or reviewing unexpected changes across a site (how-to 11) |
| `device-backups-run.py` | No | Fans out read-only configuration backups across selected devices or sites (calling the per-platform driver library in-process, capped at `GAI_BACKUP_PARALLEL=20` and `GAI_BACKUP_PER_SITE=4`), verifies SSH host keys via `gai.sshkeys`, stores gzip/SHA-256 artefacts via `gai.configstore`, and writes `backup_jobs` / `backup_job_devices` rows | Running an ad-hoc or scheduled backup across a fleet or replaying fixtures by hand (how-to 11) |
| `device-show-commands-run.py` | No | Fans out allowlisted read-only `--command-set` show commands across selected devices or sites (re-checking `gai.drivers.readonly.check` per command), stores outputs under `$GAI_JOBS/configs`, and records per-device `backup_job_devices` / `show_outputs` rows | Collecting operational baselines or `l2-l3-state` snapshots across devices by hand (how-to 11) |

### Runnable examples: device configuration management (WP-20)

Every WP-20 device configuration management script can be run directly from the shell (replace
device/date/version values with your own):

```bash
# 1. Export merged NetBox + devices.toml inventory (dry run, then --apply)
scripts/netbox-device-inventory-export.py --output output/inventory/export.json --json

# 2. Fan out read-only configuration backups (dry run, then live)
scripts/device-backups-run.py --select site=DC1,platform=nxos --kind running --dry-run --json

# 3. Fan out an allowlisted show-command set
scripts/device-show-commands-run.py --select site=DC1,role=switch --command-set l2-l3-state --dry-run --json

# 4. Compare two stored config versions (by UTC date or version ID)
scripts/device-config-diff.py --device sw-core-01 --from 2026-11-01 --to 2026-11-30 --side-by-side

# 5. Resolve an unexpected configuration change (drift)
scripts/device-drift-resolve.py --version 43 --expected --reason "Scheduled key rotation" --json

# 6. Generate a configuration-integrity and drift evidence report (CSV or printable HTML)
scripts/device-drift-evidence-report.py --from 2026-11-01 --to 2026-11-30 --site DC1 --format html --output /tmp/drift-evidence.html

# 7. Preview or apply backup retention policy (dry run by default; pass --execute to delete)
scripts/device-config-retention-apply.py --dry-run --json

# 8. Check scheduled FMC system backups over SFTP and copy age-encrypted archives
scripts/fmc-system-backup-check.py --fmc fmc-dc1 --dry-run --json
```

## Manual FCR runbook without AI (target, filled in as scripts are built)

This is the order an engineer follows to implement an FCR by hand with GAI's scripts. Names
marked *planned* arrive in later work packages; the names are fixed now so docs and habits
don't change later.

| # | Script | Changes firewalls | Step |
| --- | --- | --- | --- |
| 1 | `jira-fcr-poll.py` | No | Pull the ticket into GAI (WP-01) |
| 2 | `fcr-word-intent-import.py`, `fcr-destinations-check.py` and `fcr-intent-validate.py` (built) | No | Read the FCR (a Word document today, structured Jira fields later) into the intent file, resolve DNS names and URLs and classify each destination (internal or internet), and check it: sources, destinations, protocols, ports. The AI agent may add flows from free text; a person or the agent can edit `intent-reviewed.json` |
| 3 | `fmc-license-check.py` / `fmc-policy-snapshot.py` / `asa-running-config-snapshot.py` | No | Fresh licences and policy (WP-01) |
| 4 | `asa-fcr-coverage-check.py` (built, with `asa-packet-tracer-validate.py`), `fmc-fcr-coverage-check.py` *planned* | No | Already allowed, partly allowed, or missing? |
| 5 | `asa-change-commands-generate.py` (built), `fmc-change-plan-generate.py` *planned* | No | Build the exact change and its undo |
| 6 | `fcr-reviewer-pack-export.py` (built) | No | One file for the reviewing engineer |
| 7 | `asa-change-commands-apply.py`, `fmc-change-plan-apply.py` *planned* | **Yes** (`--execute`) | Push after approval |
| 8 | `asa-fcr-change-validate.py`, `fmc-fcr-change-validate.py` *planned* | No | Prove the traffic is now allowed and nothing else changed |
| 9 | `asa-change-commands-rollback.py`, `fmc-change-plan-rollback.py` *planned* | **Yes** (`--execute`) | Undo if validation fails |

ASA→FMC migration scripts from Cisco Firewall Expert get the same treatment in the migration
work package, for example `asa-to-fmc-network-objects-migrate.py`,
`asa-to-fmc-network-object-groups-migrate.py`, `asa-to-fmc-static-nat-migrate.py`. The original
`fwexpert/scripts/standalone/step*.py` files stay unchanged underneath, so their tests keep
passing.

## Adding a platform driver

Per-platform backup and show-command scripts call into `gai/drivers/`. To add a new CLI platform:

1. Create `gai/drivers/<platform>.py` subclassing `gai.drivers.BaseSshDriver` (or wrapping a
   platform session while keeping `gai.drivers.readonly.check` on every command).
2. Add the platform key, Netmiko `device_type` (`gai/drivers/base.py`), and fixed paging tuple
   (`gai/drivers/readonly.py`), keeping `readonly.check` aligned with `gai.show_command_allowed`.
3. Declare `capabilities` / `pending_capabilities` and register the class in
   `gai/drivers/registry.py`.
4. Add sanitized OS-detection fixtures under `tests/fixtures/detect/<platform>/` and update
   `gai/drivers/detect.py`.
5. Keep `tests/guards/test_drivers_readonly.py` passing without weakening any check.
