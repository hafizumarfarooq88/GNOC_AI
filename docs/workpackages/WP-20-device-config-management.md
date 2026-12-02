# WP-20 — Portal Phase 3: device configuration management (backups, show commands, diff)

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 3 |
| Depends on | WP-10 exit gate (platform), WP-11 T1–T3 (runs, artifacts, read API). It can be built in parallel with WP-12 |
| Planned by | Claude |
| Built by | **Antigravity, every task (T1–T11)** |
| Audited and fixed by | Claude, against `docs/qa/QA_AUDIT.md` (B1–B10); Claude fixes code errors and bugs |
| Escalated to Claude | None |
| Exit gate | T12 (lab), signed by Hafiz |
| Changes devices | **No.** Show commands only, with a read-only guard in every driver. FMC is read through GET only |

## What this work package delivers

A CatTools-style module for every network device in NetBox, from day one:

- **Platforms:** Cisco IOS / IOS-XE (Catalyst switches, ISR/ASR routers), Cisco Nexus (NX-OS),
  Cisco ASA (single and multiple context, failover pairs), Mellanox / NVIDIA **Onyx (MLNX-OS)**
  (the OS is detected at login; a Cumulus device is reported as "unsupported platform: Cumulus"
  until a driver exists), Cisco FTD (CLISH running-config), and Cisco FMC (policy export through the
  REST API, plus the FMC system backup check).
- **Configuration backup:** scheduled; **Back up now** per device; checkboxes with **Select all**
  and select-filtered, plus a **Back up selected** button that runs one job across many devices.
- **Show-command collection:** the same three ways (scheduled, one device, selected/all), using
  named command sets from a read-only allowlist.
- **History and compare:** a version is stored only when it changed; diff any two dates of a
  device; compare a section across two devices; "changed since last backup" report; drift alert
  when a change matches no GAI FCR.

Decisions behind it: PORTAL-PLAN §11 (2026-11-15): own scripts, no Oxidized; all platforms in
Release 1; Onyx and OS detection; FTD running-config + FMC policy export + FMC system backup check.

## Order and dependencies

```
T1 (migration) ─ T2 (device list from NetBox) ─ T3 (driver layer) ─┬─ T4 (IOS/IOS-XE) ─┐
                                                                   ├─ T5 (NX-OS)       │
                                                                   ├─ T6 (ASA)         ├─ T8 (store, normalise, diff)
                                                                   ├─ T7a (Onyx)       │      │
                                                                   └─ T7b (FTD, FMC) ──┘      ├─ T9 (fan-out runner + schedules)
                                                                                              └─ T10 (portal screens)
T11 (docs) ─ T12 (lab gate)
```

---

## T1 — Migration (Antigravity)

**Files:** `db/migrations/versions/<next>_device_config_management.py`, `docs/database.md`,
`tests/db/test_device_config_management.py`.

- `gai.backup_jobs`: id, kind (`config`, `show`), trigger (`schedule`, `portal`, `cli`),
  actor, schedule id, command set id (for `show`), requested device count, started, finished,
  status (`running`, `succeeded`, `partial`, `failed`, `cancelled`), run id (→ `gai.runs`).
- `gai.backup_job_devices`: job, device, status (`queued`, `running`, `stored`, `unchanged`,
  `failed`, `skipped_busy`, `unsupported`), error class, error message (sanitised), started,
  finished, version id.
- `gai.config_versions`: id, device, kind (`running`, `startup`, `fmc_policy_export`,
  `fmc_system_backup`), collected at, normalised sha256, raw sha256, size, storage path, OS
  version, previous version id, `changed_lines int`, `matched_fcr_ids bigint[]`, `drift bool`.
  `UNIQUE (device, kind, normalised_sha256, previous version)` stops a second identical row.
  Rows never change.
- `gai.show_command_sets`: id, name, platform, commands (text[]), created by, version, active.
  A check trigger refuses any command that fails the platform allowlist (the same function the
  driver uses, mirrored in SQL by a list of allowed prefixes).
- `gai.show_outputs`: id, job, device, command set (+ version), command, collected at, sha256,
  storage path, previous id, changed bool.
- `gai.backup_schedules`: id, name, kind, command set, selector (jsonb: site, role, platform,
  tags, device ids), `rrule`, tz, retention override, enabled, created by. Versioned like windows.
- `gai.retention_policy` settings: keep every version for 90 days, then one per week for 1 year,
  then one per month; never delete the latest 10 versions, any version linked to an FCR, or any
  version with a drift resolution (PCI evidence).
- `gai.drift_resolutions` (T8): id, config version, `resolution` (`linked_fcr`, `expected`,
  `reverted`), fcr, reverted-by version, reason, resolved by, resolved at. Append-only; CHECKs
  require the fcr for `linked_fcr` and the reason for `expected`.

**Acceptance criteria:** up/down/up; rows are immutable; a command set containing `configure
terminal` or `reload` is refused by the database.

## T2 — Device list from NetBox (Antigravity)

**Files:** `gai/inventory.py` (extend), `scripts/netbox-device-inventory-export.py`,
`tests/unit/test_inventory_netbox.py`.

- Source: NetBox devices with status `active`, a primary IPv4 (or the custom field
  `gai_mgmt_host`), a **platform slug** in `cisco-ios`, `cisco-iosxe`, `cisco-nxos`, `cisco-asa`,
  `cisco-ftd`, `cisco-fmc`, `mellanox-onyx`, `nvidia-cumulus`, and the custom field
  `gai_cred_ref` (credential reference in OpenBao; never the secret). Optional custom fields:
  `gai_enable_ref`, `gai_backup` (bool, default true), `gai_port`.
- Merge rule: `devices.toml` entries override NetBox for the same host (lab replay devices).
  Devices without a credential ref are listed as "not configured for backup" in the portal, not
  silently dropped.
- The installer adds the custom fields to NetBox (idempotent; `deploy/netbox/`), and how-to 10
  explains how to fill them.
- `PLATFORMS` gains `cisco-iosxe`, `cisco-fmc`, `mellanox-onyx`, `nvidia-cumulus`.

**Acceptance criteria:** an export from the recorded NetBox fixture lists every device with its
platform and the reason for any device that is not backed up; the export doesn't contain secrets.

## T3 — Driver layer (Antigravity)

**Files:** `gai/drivers/` (`base.py`, `registry.py`, `readonly.py`, `detect.py`, `replay.py`),
`tests/unit/test_drivers_base.py`, `tests/guards/test_drivers_readonly.py`.

- `Driver` protocol: `connect()`, `detect() -> OsInfo`, `run(command) -> str`,
  `backup() -> list[ConfigArtifact]`, `close()`. `capabilities` (the platform module contract,
  PORTAL-PLAN §5a): `backup`, `show`, and later `discover`, `coverage`, `plan`, `trace`, `apply`,
  `verify`, `rollback`.
- SSH through Netmiko (pinned `netmiko==4.8.0`, `paramiko==4.0.0` as today) with the device types
  `cisco_ios`, `cisco_xe`, `cisco_nxos`, `cisco_asa`, `cisco_ftd`, `mellanox_mlnxos`. Every driver
  goes through `readonly.check(platform, command)`. The allowlist is per platform: prefixes
  `show `, `dir `, `more ` (only `system:running-config` on ASA); refused anywhere in the line:
  `conf`, `configure`, `write`, `copy`, `delete`, `erase`, `reload`, `debug`, `clear`, `|`
  followed by `redirect`/`tee`/`append`/`save`/`email`, `;`, `>`, `>>`, `<` (file redirection on
  IOS-XE and NX-OS), newline, ASCII/C1 control characters and Unicode line separators. The test vectors
  in `tests/fixtures/show_command_vectors.json` (WP-20 T1) are shared by the SQL and Python checks. The check
  lives in one function used by the driver, the scripts and the database trigger.
- Paging off per platform (`terminal length 0`, `terminal pager 0`, `no cli session paging enable`);
  this is the only non-`show` command allowed, from a fixed list per platform, never from input.
- **OS detection** (`detect.py`): from the login banner, the prompt and `show version`; Onyx vs
  Cumulus vs IOS vs NX-OS. A mismatch with the NetBox platform is reported (`platform_mismatch`)
  and the device is skipped.
- Timeouts: connect 15 s, command 120 s (`show running-config` 300 s), total per device 10 min;
  all in `gai.env`. One retry for a connect timeout. Credentials come from `gai.secrets.get()`,
  are never logged and are never passed on a command line.
- Per-device lock (`gai/locks.py`) for the whole session; a busy device is `skipped_busy` with the
  holder's name.
- `ReplayDriver` reads recorded outputs (fixtures produced with `tools/qa/sanitize_fixture.py`).

**Acceptance criteria:** the guard test feeds 200 dangerous strings (a list in the test) to every
driver and each is refused before any I/O; a mock transport proves that no unchecked command
reaches the channel; the credential never appears in logs (log capture test).

## T4 — IOS / IOS-XE (Catalyst, ISR/ASR) (Antigravity)

**Files:** `gai/drivers/ios.py`, `scripts/ios-config-backup.py`, `scripts/ios-show-commands-run.py`,
`tests/fixtures/ios/`, `tests/unit/test_ios_driver.py`.

- Backup: `show running-config`, `show startup-config`, `show version`, `show inventory`.
- Normalisation: strip `! Last configuration change at …`, `! NVRAM config last updated …`,
  `ntp clock-period`, `Current configuration : N bytes`, and the `Building configuration...` header.
- Masking: `enable secret`, `username … secret|password`, `snmp-server community`, `key`,
  `tacacs/radius key`, `crypto isakmp key`, `pre-shared-key` → `<masked sha256:8>` (the hash
  lets you see that a secret changed without storing it).

## T5 — NX-OS (Antigravity)

**Files:** `gai/drivers/nxos.py`, `scripts/nxos-config-backup.py`, `scripts/nxos-show-commands-run.py`,
fixtures, tests.

- Backup: `show running-config`, `show startup-config`, `show version`; VDC-aware (one device per VDC
  as NetBox lists it).
- Normalisation: `!Time:` and `!Running configuration last done at:` lines. Masking: `username …
  password 5`, `snmp-server user … auth`, `tacacs-server key`, `key-string`.

## T6 — ASA (Antigravity)

**Files:** `gai/drivers/asa.py` (wraps `gai/asa/session.py`, so `check_read_only` stays the one
guard), `scripts/asa-config-backup.py`, `scripts/asa-show-commands-run.py`, tests.

- Backup: `show running-config` (with `more system:running-config` when the user is allowed, for
  masked keys), `show version`, `show failover`; multiple context: `changeto` is **not** used;
  each context is backed up through its own management address as NetBox lists it, and the system
  context is backed up when NetBox lists it.
- Failover pair: back up the active unit and record the standby state; the standby can be
  backed up separately if listed.
- Normalisation: `: Saved`, `: Written by … at …`, `Cryptochecksum:`. Masking: `key`, `password`,
  `pre-shared-key`, `ikev1/ikev2 … authentication`.
- `scripts/asa-firewall-config-collect.py` (discovery for FCRs) is unchanged.

## T7a — Mellanox Onyx (Antigravity)

**Files:** `gai/drivers/onyx.py`, `scripts/onyx-config-backup.py`, `scripts/onyx-show-commands-run.py`,
tests.

- Login with `enable`; paging off with `no cli session paging enable`; backup
  `show running-config`, `show version`, `show inventory`.
- Normalisation: the `## Running database …` and `## Generated at …` headers. Masking:
  `username … password`, `snmp-server community`, `radius-server key`, `tacacs-server key`.
- If `detect.py` finds Cumulus, the device is `unsupported` with the reason "Cumulus Linux: no
  driver yet" (a follow-up in the backlog).

## T7b — FTD and FMC (Antigravity)

**Files:** `gai/drivers/ftd.py`, `gai/fmc/export.py`, `scripts/ftd-config-backup.py`,
`scripts/fmc-policy-config-backup.py`, `scripts/fmc-system-backup-check.py`, tests with
fixtures for FMC 6.6.4 and 7.0.x.

- **FTD:** SSH to the FTD's CLISH (`>` prompt), `show running-config`, `show version`,
  `show failover`. It never enters `expert` mode. Each unit of an HA pair is listed separately.
- **FMC policy export** (read-only `gai/fmc/client.py`, which already blocks non-GET): devices, HA
  pairs, access policies with all rules (expanded), NAT policies, prefilter policies, every object
  type referenced, intrusion and file policy names, and platform settings, as **canonical JSON**
  (keys sorted, `metadata.timestamp`/`lastUser` and link fields dropped, lists sorted by a stable
  key) so the diff shows only real changes. Pagination and the rate limit are handled as in the
  existing client.
- **FMC system backup check:** GAI doesn't start an FMC backup (no REST endpoint on 6.6/7.0). It
  reads the FMC's scheduled backup result in one of two ways (set per FMC in `gai.env`):
  (a) list the configured remote storage (SFTP/SCP/NFS share GAI can read) and copy the newest
  `.tar` off to GAI's backup store over SFTP, recording name, size, date and sha256; or (b) read
  FMC's task status through the REST API, **only if** the lab FMC (6.6.4 and 7.0.x) exposes backup
  tasks there. Antigravity verifies this on the lab FMC first and records it as Blocked if not; (a) is
  then the only method. It raises an
  alert when the newest backup is older than the threshold (default 26 h) or failed. The `.tar` is
  stored encrypted and never parsed.

**Split on 2026-12-02 (Claude):** T7b now covers the FTD driver and the FMC policy export only. The FMC
system backup check becomes **T7c**, built with method (a) (copy the newest `.tar` from the remote storage)
and tested against mocks. Method (b) (FMC REST task status) needs the lab FMC, which Antigravity never
connects to, so Hafiz checks it during the T12 lab gate; if the lab FMC exposes backup tasks there, Claude
plans a small follow-up for it.

## T8 — Store, normalise, diff, drift (Antigravity)

**Files:** `gai/configstore/` (`store.py`, `normalise.py`, `mask.py`, `diff.py`, `drift.py`),
`scripts/device-config-diff.py`, `scripts/device-config-retention-apply.py`,
`tests/unit/test_configstore.py` (with Hypothesis).

- Storage under `/var/lib/gai-jobs/configs/<device>/<kind>/<yyyy>/<sha256>.txt.zst`, plus the
  masked raw copy. The normalised text is what's hashed and diffed. A new version is written only
  when the normalised sha256 differs from the previous one; otherwise the job device row says
  `unchanged`.
- Diff: unified and side by side, with section-aware context (an IOS/NX-OS/ASA/Onyx block is the
  top-level line and its indented children; FMC JSON by rule/object id).
- **Drift:** for each changed version, the added and removed lines are matched against the plans
  of FCRs implemented in that interval (the GAI remark read with `gai/remark.py` from WP-12 T12,
  object names, the plan's lines). Unmatched changes set `drift=true`, notify (WP-12 T8 channels)
  and appear in the "Unexpected changes" report.
- **Drift resolution** (added 2026-11-15): an engineer resolves each drift as *linked to FCR X*
  (including a retrospective FCR, WP-12 T13), *expected, no FCR needed* (reason required; for
  example a password rotation) or *reverted* (with the version that shows it). Resolutions are
  stored in `gai.drift_resolutions` (T1: id, config version, resolution, fcr, reason, resolved by,
  resolved at; append-only) and audited. Unresolved drift older than 7 days is escalated to the
  final-approver roles.
- **Config-integrity evidence report** (added 2026-11-15; PCI DSS 4.0 1.2.8 asks that configuration
  files stay consistent with the active configuration, and 1.2.2 that changes follow the change
  process): `scripts/device-drift-evidence-report.py --from <date> --to <date> [--site X]` lists,
  per device, every changed version with its matched FCR / GCR / GNOC CR or its drift resolution,
  the backup coverage (days with a successful backup / days in the period) and any startup ≠
  running mismatch (IOS, NX-OS, ASA). CSV and PDF; the portal offers the same report.
- `device-config-diff.py --device X --from <date|version> --to <date|version>` runs by hand.

**Acceptance criteria:** normalisation property tests (a timestamp-only change produces no new
version); masking tests for every secret pattern per platform (a fixture line for each); diff of two
fixture versions shows exactly the changed lines; drift is false when the change matches a fixture
FCR plan and true otherwise; a drift can't be resolved "expected" without a reason; the evidence
report run by hand equals the portal download, and an unresolved drift shows as unresolved.

## T9 — Fan-out runner, schedules and run-now (Antigravity)

**Files:** `scripts/device-backups-run.py`, `scripts/device-show-commands-run.py`,
`gai/worker/workflows/backups.py`, `gai/api/routes/backups.py`, `tests/worker/test_backups.py`,
`tests/api/test_backups.py`.

- `device-backups-run.py --select site=DC1,platform=cisco-nxos | --devices a,b,c | --all
  [--kind running] [--parallel 20]` runs by hand and from the worker; it calls the per-platform
  scripts' library functions, writes one job row and one row per device, prints one line per
  device, exits 0 / 2 (partial) / 1.
- Temporal: one workflow per job; one activity per device; parallelism `GAI_BACKUP_PARALLEL`
  (default 20) and at most 4 per site; cancellable (open sessions close cleanly).
- Schedules: `gai.backup_schedules` become Temporal schedules (create/update/pause) whenever a
  row changes. The defaults the installer creates: config backup of all devices every day at 01:00
  site time; command set "baseline" every day at 01:30.
- API: `POST /backups {kind, device_ids | selector | all, command_set_id?}` (permission
  `backup.run`, engineer+), `GET /backups/{job}` (with SSE progress per device),
  `POST /backups/{job}/cancel`, CRUD `/backup-schedules` (`backup.schedule`, senior+, admin),
  CRUD `/command-sets` (`commandset.manage`, senior+), `GET /devices/{id}/versions`,
  `GET /devices/{id}/diff?from=&to=`, `GET /versions/{id}/download`,
  `POST /backups/{job}/download` (ZIP of the selected versions/outputs with a manifest).

**Acceptance criteria:** a 300-device replay run with parallel 20 completes, and the per-device
statuses match the fixtures (some failing, some unchanged, one busy, one unsupported, one platform
mismatch); a cancel mid-run leaves no open session; a schedule fires at the right local time (time-zone test).

## T10 — Portal screens (Antigravity)

**Files:** `web/src/features/backups/`, `web/src/features/showcommands/`,
`web/src/features/compare/`, `web/e2e/backups.spec.ts`.

- **Devices grid** (AG Grid): name, site, role, platform, OS version, last backup (time and
  status), changed?, drift?, next schedule. Filters for every column, quick search, saved views.
  A **checkbox column** with header **Select all** (all rows matching the filter, not just the page)
  and the selected count. Toolbar: **Back up selected**, **Run show commands on selected**
  (choose a command set), **Download latest of selected**. Each row has **Back up now** and **Run
  commands** buttons and opens the device page.
- **Job panel:** per-device progress (queued, running, stored, unchanged, failed with reason,
  busy), live through SSE; retry failed devices with one click; cancel.
- **Device page:** a version timeline (calendar heat strip + list), with a **Compare** button between
  any two versions (Monaco diff, side by side or inline, section filter, "ignore masked
  values"), download of a version, the FCRs linked to each change, and show-command outputs per
  command set with the same compare.
- **Compare across devices:** pick two devices and a section (for example `interface Vlan200` or
  an ACL name), shown as a diff.
- **Schedules tab:** list, create (selector builder with a live device count, the recurrence,
  the time zone), pause, run now.
- **Command sets tab:** create or edit a set per platform; each command is validated as you type
  against the same allowlist (an API call), and a refused command shows why.
- **Reports:** "Changed since last backup", "Unexpected changes (drift)", "Backup failures in the
  last 24 h", "Devices never backed up".

**Acceptance criteria:** Playwright: select all with a filter → back up selected → progress →
compare two versions → download a ZIP; keyboard-only operation; axe clean; a grid of 5,000 devices
scrolls smoothly (virtualised) and the select-all applies to the filtered set.

## T11 — Documentation (Antigravity; Claude audits)

- New `docs/how-to/10-device-backups.md`: preparing NetBox (platforms, custom fields,
  credential refs in OpenBao), the first backup, schedules, command sets, compare, restore a
  config by hand from a version, FMC backup storage settings, every alert and what to do.
- `docs/scripts/README.md`: every new script with an example.

**Added 2026-12-02 for WP-22:** T9 seeds one more named command set, `l2-l3-state`, for IOS/IOS-XE,
NX-OS, Onyx and ASA (VLANs, VTP, trunks, spanning tree summary, CDP/LLDP neighbours, MAC and ARP
tables, routing tables per VRF). The exact list is in WP-22 T3; every command goes through the same
read-only allowlist.

## T12 — Lab gate (Hafiz; Claude prepares and audits)

1. In PNETLab: at least one device of each platform (IOS-XE, NX-OS, ASA, Onyx if available in
   the lab image, FTD 6.6.4 and 7.0.x, FMC). Back up all; make a manual change on each; back up
   again; the diff shows exactly that change and drift is flagged.
2. Select-all runs, a schedule overnight, a device powered off mid-run, a wrong credential, a
   platform mismatch: each ends in a known, reported state.
3. Masking: no secret in any stored file (scan with gitleaks and the platform patterns).
4. The FMC system backup check finds the lab FMC's scheduled backup and copies it.
5. UAT by two engineers.

---

## Kickoff prompt for Antigravity

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/PORTAL-PLAN.md`,
> `docs/workpackages/WP-20-device-config-management.md` and `docs/qa/QA_AUDIT.md` (sections A, B9).
> Work on **WP-20 task T1 only**, on branch `wp-20/t01-config-management-migration`. First write
> your implementation plan to `docs/workpackages/plans/WP-20-T01.md`, commit it, then **proceed**:
> tests first, implement, `tools/qa/check.sh` until `RESULT: PASS` (G7 must run), open a pull
> request with `.github/pull_request_template.md` filled in. Record anything the work package
> can't resolve under **Blocked** and stop. Do not start another task.
