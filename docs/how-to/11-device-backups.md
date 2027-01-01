# Manage device backups, show commands, compare, and drift

This guide explains how GAI backs up switch, router, firewall, and FMC configurations, checks
device SSH host keys, runs read-only show-command sets, compares configurations, resolves
unexpected drift, checks scheduled FMC system backups, and prunes old backup history. Every
command is explained for a reader new to Linux and Docker.

| | |
| --- | --- |
| **For** | Network engineers, approvers (`Senior`, `Principal`, `HOD`), change managers, auditors, and portal administrators |
| **Changes firewalls or switches** | **No.** Every device command passes a strict read-only allowlist (`show` / `dir`, plus `more system:running-config` on ASA), and FMC policy exports use `GET` requests only. GAI never pushes configuration in this release. |
| **Before you start** | Your switches, routers, firewalls, and FMC managers are added in NetBox with their OpenBao credential references and synced into GAI (`netbox-device-inventory-export.py --apply`). See [10 – Add devices in NetBox for backup](10-add-devices-for-backup.md). |
| **Last updated** | 2026-12-03 |

**Conventions in this guide**

- Commands on the GAI VM run from `/opt/gai` using GAI's private Python environment
  (`/var/lib/gai-jobs/venv/bin/python`), which already has all required libraries installed.
- Before running database-backed scripts by hand on the VM, load your environment settings:
  ```bash
  cd /opt/gai
  set -a; source /etc/gai-jobs/jobs.env; set +a
  export GAI_DATABASE_URL="postgresql+psycopg://gai_worker:$(sudo gaictl secret GAI_WORKER_DB_PASSWORD)@127.0.0.1:5432/gai"
  export GAI_MASK_KEY="$(sudo gaictl secret GAI_MASK_KEY)" GAI_MASK_KEY_SINCE="$(sudo gaictl secret GAI_MASK_KEY_SINCE)"
  ```
  - **Purpose:** moves into `/opt/gai`, loads job defaults (`GAI_JOBS`, `NETBOX_URL`, `GAI_SSH_*`),
    and exports the least-privilege `gai_worker` database connection string from OpenBao without
    saving any password to shell history. The last line loads the installation's masking key:
    every hidden secret in a backup is shown as `<masked sha256:xxxxxxxx>`, and with the key that
    tag cannot be used to guess the secret. Backups stored by hand must use the same key as the
    scheduled ones; without it `device-backups-run.py` refuses to store and says so.
  - **If it fails:** if `OpenBao` is sealed, run `sudo gaictl unseal` first.

---

## 1. What device backups are (in plain words)

GAI collects configurations and read-only operational snapshots from your network fleet and stores a
clean, deduplicated history you can search, compare, audit, and download.

### Supported platforms

| Platform (`gai.devices` / NetBox slug) | What GAI collects | Notes |
| --- | --- | --- |
| **Cisco IOS / IOS-XE** (`ios` / `cisco-ios`, `iosxe` / `cisco-iosxe`) | `show running-config`, `show startup-config`, `show version`, `show inventory` | Covers Catalyst switches and ISR/ASR routers |
| **Cisco Nexus NX-OS** (`nxos` / `cisco-nxos`) | `show running-config`, `show startup-config`, `show version`, `show inventory` | VDC-aware: each VDC is backed up as its own NetBox device (never uses `switchto vdc`) |
| **Cisco ASA** (`asa` / `cisco-asa`) | `show running-config` (or `more system:running-config` when `GAI_ASA_BACKUP_UNMASKED=1` and permitted), `show version`, `show failover` | Multi-context aware: each context is backed up through its own management address (never uses `changeto`); failover active/standby state is recorded |
| **Cisco FTD** (`ftd` / `cisco-ftd`) | CLISH (`>` prompt): `show running-config`, `show version`, `show failover` | Never enters `expert`, `system support`, `diagnostic-cli`, `enable`, or `configure`; each HA unit is listed separately; no separate `startup` config |
| **Cisco FMC** (`fmc` / `cisco-fmc`, stored in `gai.managers`) | Policy export (`fmc_policy_export` via `GET`-only REST API for FMC 6.6.4 and 7.0.x) plus separate SFTP system backup check | Exports devices, HA pairs, policy assignments, expanded access/NAT/prefilter rules, referenced objects, intrusion/file/platform settings names, interfaces, and static routes as canonical JSON |
| **Mellanox / NVIDIA Onyx** (`onyx` / `mellanox-onyx`) | `show running-config`, `show version`, `show inventory` | No separate `startup-config` command in this scope |
| **NVIDIA Cumulus Linux** (`cumulus` / `nvidia-cumulus`) | Detected at login and skipped | Reported as `unsupported` (`Cumulus Linux: no driver yet`) until a driver exists |

### What is stored, where it lives, and how deduplication works

- **Normalised and raw files on disk:** Every stored version writes two gzipped files (`0640` file
  mode inside `2750` directories owned by group `gai`):
  - Normalised configuration: `/var/lib/gai-jobs/configs/<device>/<kind>/<yyyy>/<normalised-sha256>.txt.gz`
  - Masked raw output: `/var/lib/gai-jobs/configs/<device>/<kind>/<yyyy>/<normalised-sha256>.raw.txt.gz`
  - `<kind>` is `running`, `startup`, `fmc_policy_export`, or `show`.
- **No noisy timestamp versions:** Before hashing and comparing, GAI strips volatile lines such as
  `! Last configuration change at ...`, `! NVRAM config last updated ...`, `ntp clock-period`,
  `!Time:`, `: Saved`, `: Written by ...`, `Cryptochecksum:`, Onyx `## Running database` /
  `## Generated at` headers, and FMC `links`, `paging`, `metadata.timestamp`, and
  `metadata.lastUser` fields.
- **Deduplication:** A new `gai.config_versions` row is inserted **only** when the normalised
  SHA-256 differs from the previous version for that device and kind. If only timestamps or uptime
  changed, the job marks that device `unchanged` and avoids creating duplicate versions.

### Secret masking before storage

Every driver masks passwords, shared secrets, and keys **in memory before anything is written to
disk or the database** (and `gai.configstore` re-runs masking as a safety net):

- A secret value is replaced with `<masked sha256:8>`, where `8` is 8 lowercase hex characters
  made from the secret with this installation's masking key (HMAC-SHA256 with `GAI_MASK_KEY`, see
  guide 08 Part W). The same secret always gives the same tag, so a changed password still shows
  as a change, but the tag cannot be used to guess the secret. A script run by hand without the
  key uses a plain SHA-256 prefix and warns once. For example:
  ```text
  enable secret 5 <masked sha256:9f86d081>
  snmp-server community <masked sha256:3a7bd3e2> RO
  ```
- On Cisco ASA, native `*****` placeholders from `show running-config` are preserved as `*****`.
- Why keep the 8-character hash? You can tell whether a secret changed between two backups without
  GAI ever storing the secret itself.

### Read-only command allowlist

Every CLI command passes `gai.drivers.readonly.check` (mirrored in PostgreSQL by
`gai.show_command_allowed`) **before** any byte is sent over SSH:

- **Allowed prefixes:** `show ` and `dir ` on all CLI platforms, plus `more system:running-config`
  on ASA only.
- **Always refused:** `conf`, `configure`, `write`, `copy`, `delete`, `erase`, `reload`, `debug`,
  `clear`, output pipes to `redirect` / `tee` / `append` / `save` / `email`, `;`, `<`, `>`,
  newlines, control characters, and non-ASCII whitespace. On FTD, `expert`, `system support`,
  `diagnostic-cli`, `enable`, and `configure` are also explicitly blocked.
- **Output pipes (`|`):** the first word after `|` must be a read-only filter: `include`,
  `exclude`, `begin`, `section`, `count`, `grep`, `egrep`, `head`, `last`, `sort`, `uniq`, `wc`,
  `json`, `xml` or `no-more`. Short forms work when they can only mean one of these, for
  example `| i`, `| inc`, `| ex`, `| beg`, `| sec`. Short forms that a device could read as a
  writing keyword are refused, because Cisco devices accept any unambiguous short form:
  `| red`, `| redir` (redirect), `| t` (tee), `| app` (append), `| f` (format), `| e`, `| s`.
  A second `|` inside a pattern (`show version | include Software|uptime`) is allowed unless
  the word after it could start a writing keyword.
- **No file or server destinations:** any URL (`tftp://…`, `scp://…`) and any path on a device
  file system (`flash:x`, `disk0:/x`, `show tech-support file disk0:/x`) is refused. Listing a
  file system (`dir flash:`) stays allowed.
- **Paging commands:** The only non-`show` commands GAI ever sends are fixed per-platform paging
  commands during login (`terminal width 511`, `terminal length 0`, `terminal pager 0`, or
  `no cli session paging enable`), never taken from user input.

---

## 2. SSH host keys (`tofu` vs `strict`)

Before GAI sends any device username or password over SSH, it opens an unauthenticated SSH transport
to fetch and verify the device's host key against `/var/lib/gai-jobs/ssh/known_hosts`
(`GAI_SSH_KNOWN_HOSTS`), and then tells Netmiko to enforce strict verification (`ssh_strict=True`)
against that exact file. A spoofed device IP cannot collect GAI's credentials.

- **Where `known_hosts` lives:** `/var/lib/gai-jobs/ssh/known_hosts` (`0660` inside the `2770`
  setgid directory `/var/lib/gai-jobs/ssh`, shared between the `worker` container and host jobs via
  the `gai` group).
- **Host-key modes (`GAI_SSH_HOST_KEY_MODE` in `/etc/gai/gai.env`):**
  - `tofu` *(default)* — **Trust On First Use.** On first contact with a device, GAI saves its
    public host key in `known_hosts` and logs a `WARNING` with the `SHA256:...` fingerprint. Every
    later connection must match that recorded key.
  - `strict` — **Strict mode.** GAI never adds new keys automatically; any unknown or changed key is
    refused before sending credentials. Recommended for production once all devices are recorded and
    verified.

### List recorded device keys

```bash
sudo gaictl ssh-keys
```

- **Purpose:** lists every recorded device host key and its `SHA256:...` fingerprint from
  `/var/lib/gai-jobs/ssh/known_hosts`.
- **Plain explanation:** `gaictl` is GAI's admin command. `ssh-keys` runs `ssh-keygen -l -f` on the
  shared `known_hosts` file without exposing any secrets.
- **Expected output:**
  ```text
  2048 SHA256:9xExampleFingerprintValueForDisplayOnly012345 192.0.2.10 (RSA)
  256 SHA256:AnotherExampleFingerprintValueForDisplay6789 [192.0.2.11]:2222 (ECDSA)
  ```
  (Before the first device SSH run, it prints `No SSH host keys recorded yet (/var/lib/gai-jobs/ssh/known_hosts).`)
- **If it fails:** ensure `openssh-client` is installed and `/var/lib/gai-jobs/ssh` exists.

### Check before forgetting a changed host key

> [!WARNING]
> A changed SSH host key can mean an IP conflict or an attacker impersonating the device's
> management IP to capture credentials. **Never** run `ssh-key-forget` until you have checked the
> replacement key out of band on the device console.

1. Read the new `SHA256:...` fingerprint printed in GAI's `HostKeyChangedError` message.
2. Log in to the device out of band (console server or trusted jump host) and verify the device's
   own key fingerprint:
   - **IOS / IOS-XE / ASA:** `show crypto key mypubkey rsa` (to compare MD5 on older devices, run
     `sudo ssh-keygen -l -E md5 -f /var/lib/gai-jobs/ssh/known_hosts` on the GAI VM).
   - **NX-OS:** `show ssh key`.
3. Only after confirming a legitimate replacement or re-key, remove the old entry:

```bash
# Default SSH port 22:
sudo gaictl ssh-key-forget 192.0.2.10
# Custom SSH port (for example 2222):
sudo gaictl ssh-key-forget 192.0.2.11 2222
```

- **Purpose:** removes the stale entry for `<host>` (or `[<host>]:<port>` when port is not `22`)
  from `/var/lib/gai-jobs/ssh/known_hosts` while keeping `0660` group permissions.
- **Plain explanation:** `ssh-key-forget` wraps `ssh-keygen -R` safely, removes `.old` backups, and
  refuses malformed hostnames or out-of-range ports.
- **Expected output:**
  ```text
  [ OK ] Removed SSH host key for 192.0.2.10 from /var/lib/gai-jobs/ssh/known_hosts.
  ```
- **If it fails:** check the exact IP/hostname and port shown by `sudo gaictl ssh-keys`. In `strict`
  mode, temporarily switch `GAI_SSH_HOST_KEY_MODE=tofu` in `/etc/gai/gai.env` (and run
  `sudo ./install.sh --upgrade`), run one backup to record the verified key, confirm it with
  `sudo gaictl ssh-keys`, then set `GAI_SSH_HOST_KEY_MODE=strict` and upgrade again.

---

## 3. Run your first backup (Portal and CLI)

### Option A: From the GAI portal

1. Sign in to `https://portal.<domain>` as an `Engineer`, `Senior`, `Principal`, or `HOD`
   (`device.backup` permission) and open **Devices → Inventory** (`/devices`).
2. Narrow the list if needed using **Quick search**, the **Site**, **Platform**, and **Role**
   dropdowns, **Unresolved drift only**, or per-column header filters.
3. Choose targets:
   - **Many devices at once:** click **Select all matching (N)** (or tick the **Select all** header
     checkbox — this selects *every* row matching your active filter across the virtualised table,
     not only the visible rows on screen), then click **Back up selected**.
   - **One device:** click **Back up now** in that device's **Actions** column (or open the device's
     page `/devices/<id>` and click **Back up now**).
   - Portal **Back up selected**, **Back up now**, **Retry failed devices**, and schedule **Run now**
     all request `backup_kind="all"` (collecting both `running` and `startup` where supported),
     matching scheduled runs.
4. Follow the **Backup job panel** (also available anytime under **Devices → Backup jobs**
   `/devices/backups`):
   - Live worker lines stream over Server-Sent Events (SSE) alongside a progress percentage and
     per-device statuses (`Queued`, `Running`, `Stored`, `Unchanged`, `Skipped (busy)`,
     `Unsupported`, `Failed` with error details).
   - Click **Cancel job** while active to stop cleanly and close open SSH sessions.
   - Once finished, if any device shows `Failed` or `Skipped (busy)`, click **Retry failed devices (N)**
     to launch a targeted retry job.

### Option B: By hand with `scripts/device-backups-run.py`

Always preview with `--dry-run` first so you can verify which targets matched before opening SSH or
FMC connections:

```bash
# 1. Dry run across all devices (no device logins, no DB writes)
/var/lib/gai-jobs/venv/bin/python scripts/device-backups-run.py --all --dry-run --json

# 2. Back up one named device
/var/lib/gai-jobs/venv/bin/python scripts/device-backups-run.py --devices sw-dc1-acc01 --json

# 3. Back up running configs only for a site + platform selector
/var/lib/gai-jobs/venv/bin/python scripts/device-backups-run.py \
  --select site=DC1,platform=nxos --kind running --json

# 4. Back up the whole fleet (up to 20 concurrent globally, 4 per site)
/var/lib/gai-jobs/venv/bin/python scripts/device-backups-run.py \
  --all --kind all --parallel 20 --json
```

- **Purpose:** runs read-only configuration backups for `--devices`, `--select`, or `--all` using
  the exact same library runner the worker uses (`GAI_BACKUP_PARALLEL=20`, `GAI_BACKUP_PER_SITE=4`).
- **Plain explanation:** `--dry-run` plans without touching devices or PostgreSQL; `--kind` chooses
  `running`, `startup`, or `all` (default); `--json` prints one machine-readable JSON document on
  stdout while per-device progress lines print to stderr.
- **Expected output:** exit code `0` when no device failed (`stored`, `unchanged`, `unsupported`
  and `skipped_busy` all count as success; a busy device is retried at the next run), `2` if some
  devices failed and others worked, `1` if all failed or the arguments were invalid. Each device emits a status line on stderr and a result object in JSON:
  ```json
  {
    "collector": "device-backups-run",
    "results": [
      {
        "device": "sw-dc1-acc01",
        "status": "ok",
        "changes": ["stored (running:stored, startup:stored)"],
        "error": null
      }
    ],
    "cancelled": false
  }
  ```
- **If it fails:**
  - `No managed devices matched the target selection`: run `netbox-device-inventory-export.py --apply`
    or check `--select` spelling.
  - `NotConfiguredError`: see [Troubleshooting](#14-troubleshooting) or [guide 10](10-add-devices-for-backup.md#7-meaning-of-every-not-configured-for-backup-reason-and-how-to-fix-it).

*(Offline rehearsal without live devices: pass `--replay <dir>` with `--devices` or `--all` against
recorded fixture folders, e.g. `tests/fixtures`.)*

---

## 4. Device filters (selectors)

Both the portal (schedules, bulk backups, ZIP downloads) and the API share one selector parser
(`gai/device_selector.py`). Unknown keys and wrong value types are **always refused** (`SelectorError`
or HTTP `422`) so a typo can never accidentally widen a job to every device.

| Key | Type | Matching rule | Example |
| --- | --- | --- | --- |
| `sites` *(or `site`)* | list of strings (or single string) | Case-insensitive exact match on NetBox site | `{"sites": ["DC1", "DC2"]}` |
| `platforms` *(or `platform`)* | list of strings (or single string) | Normalised platform slug (`ios`, `iosxe`, `nxos`, `asa`, `ftd`, `onyx`, `cumulus`, `fmc`) | `{"platforms": ["nxos", "iosxe"]}` |
| `roles` *(or `role`)* | list of strings (or single string) | Case-insensitive match on GAI device role (`switch`, `router`, `perimeter`, `internal`, `vpn`, `other`) | `{"roles": ["switch"]}` |
| `tags` | list of strings | Case-insensitive substring match across device name, role, and site | `{"tags": ["core"]}` |
| `name_glob` | string | Case-insensitive `*` and `?` wildcard match against the full device name | `{"name_glob": "dc1-sw-*" }` |
| `include_unconfigured` | boolean (`false` default) | When `false`, skips devices with `backup_enabled = false` | `{"sites": ["DC1"], "include_unconfigured": false}` |

- **Empty selector (`{}`):** matches every enabled device. Devices with backups turned off are still
  listed in the job and reported as **Not configured**, so you can see what is missing.
- **CLI `--select` shorthand:** `device-backups-run.py` and `device-show-commands-run.py` accept
  comma-separated or repeatable `--select site=..,platform=..,role=..` clauses (for example
  `--select site=DC1,platform=cisco-nxos --select role=switch`).

---

## 5. Schedules

Open **Devices → Schedules** (`/devices/schedules`) to view or manage recurring Temporal-backed
backup and show-command schedules (`gai.backup_schedules`).

### Seeded schedules

Installer migration `0016` creates three active schedules by default (only if not already present,
so your later edits are preserved on upgrade):

| Schedule name | Kind / Command set | Recurrence (`rrule`) | Time zone (`tz`) | Scope |
| --- | --- | --- | --- | --- |
| `daily-config-backup` | `config` (`running` + `startup`) | Daily at `01:00` (`FREQ=DAILY;BYHOUR=1;BYMINUTE=0`) | `site` | All enabled devices |
| `daily-baseline-show` | `show` / `baseline` | Daily at `01:30` (`FREQ=DAILY;BYHOUR=1;BYMINUTE=30`) | `site` | All enabled devices |
| `l2-l3-state-4h` | `show` / `l2-l3-state` | Every 4 hours (`FREQ=HOURLY;INTERVAL=4;BYMINUTE=0`) | `UTC` | All enabled devices |

### How `tz=site`, recurrence, pause, and Run now work

- **Time zones including `tz=site`:** You can pin a schedule to an IANA zone (`UTC`,
  `Asia/Riyadh`, `Asia/Dubai`, `Europe/London`, `America/New_York`, etc.) or set `tz=site`.
  - With `tz=site`, GAI looks up each site's time zone in NetBox (falling back to `GAI_TZ`, default
    `UTC`) and creates Temporal schedules that follow Daylight Saving Time automatically.
  - When a `tz=site` schedule covers sites in multiple time zones, GAI creates **one Temporal
    schedule per time zone** (`gai-backup-schedule-<name>-tz-<zone>`) scoped to **only the chosen
    sites** in that zone (it never pulls in unselected sites). If only one site is chosen, or all
    chosen sites share one time zone, GAI creates a single Temporal schedule.
- **Recurrence (`rrule`):** Supports `HOURLY`, `DAILY`, `WEEKLY` (with `BYDAY`), and `MONTHLY`
  (with `BYMONTHDAY`), `BYHOUR`, `BYMINUTE`, and `INTERVAL`.
- **Create, edit, pause/resume, delete (`Senior`, `Principal`, `HOD`):** Click **New schedule** to
  open the selector builder with a **live matching device count**, choose `Config backup` or
  `Show commands`, set frequency/time/timezone, and save. Use **Pause** / **Resume** or **Edit** on
  any schedule card; Temporal reconciles immediately.
- **Run now (`Engineer` and above):** Click **Run now** on any schedule card to trigger an
  immediate job for that schedule's selector and command set without waiting for the next timer.

---

## 6. Show-command sets

Open **Devices → Command sets** (`/devices/command-sets`) to inspect or manage vetted show-command
sets.

### Seeded command sets (`baseline` and `l2-l3-state`)

Migration `0016` seeds two read-only sets across all six CLI platforms (`ios`, `iosxe`, `nxos`,
`onyx`, `asa`, `ftd`):

- **`baseline`:** OS version, hardware inventory (where supported), interface status and IP brief,
  CDP/LLDP neighbours, VLANs, and spanning-tree summary (or `show failover`, `show nameif`,
  `show network`, `show managers`, `show route` on ASA/FTD).
- **`l2-l3-state`:** Layer 2 and Layer 3 operational snapshot — VLANs, VTP status, trunks,
  spanning-tree, detailed CDP/LLDP neighbours, MAC address table, ARP table, interface status/IPs,
  and routing tables (including VRF routes).

### Create a custom command set in the portal

1. Sign in as `Senior`, `Principal`, or `HOD` (`show_set.manage` permission) and click
   **New command set** on **Devices → Command sets**.
2. Enter a **Command set name**, pick the **Platform**, and type one command per line.
3. As you type, the **Live allowlist check** panel calls `POST /api/v1/command-sets/validate` and
   checks every line against `gai.drivers.readonly.check`:
   - Valid `show` / `dir` commands turn green (**Allowed**).
   - Disallowed commands (such as `configure terminal`, `reload`, `write`, `;`, `>`,
     `| red tftp://…` or `show tech-support file disk0:/x`) show **Refused** with the exact rule
     violated and disable **Save command set**.
   - **If a command you need is refused:** read the reason. Write the filter in full
     (`| include` instead of `| i` if it is refused) or remove the file path. Command sets saved
     before 31 December 2026 that use a refused form now fail when they run; edit the set and
     publish a new version.
4. Click **Save command set**. (Seeded system sets are read-only; custom sets can be edited to
   publish a new version.)

### Run a show-command set by hand (`scripts/device-show-commands-run.py`)

```bash
# Dry run for switches at site DC1 using l2-l3-state
/var/lib/gai-jobs/venv/bin/python scripts/device-show-commands-run.py \
  --select site=DC1,role=switch --command-set l2-l3-state --dry-run --json

# Run baseline across all configured devices
/var/lib/gai-jobs/venv/bin/python scripts/device-show-commands-run.py \
  --all --command-set baseline --parallel 20 --json
```

- **Purpose:** runs the active database command set (`--command-set NAME`, or a command-set file
  path with `--replay`) across matching devices, re-checking every command with `readonly.check`
  before connecting, and stores outputs in `gai.show_outputs` and `$GAI_JOBS/configs/<device>/show/`.
- **Plain explanation:** works just like `device-backups-run.py`, except it collects operational
  show outputs instead of running/startup configurations.
- **Expected output:** exit code `0` (`2` on partial failure) and one `RunResult` JSON object with
  each device's outcome (`stored` or `unchanged`).
- **If it fails:**
  - `Active show command set '...' not found for selected platforms`: check spelling (`baseline`,
    `l2-l3-state`, or your custom set name) and confirm the set exists for the target platform.
  - `ReadOnlyViolation`: a command violates the read-only allowlist.

---

## 7. Compare configurations and show outputs

### Compare two versions of one device (Portal)

1. Open **Devices → Inventory** (`/devices`) and click a device name (`/devices/<id>`).
2. Scroll to **Configuration Versions & 30-day backup timeline**.
3. Click any day square on the **30-day heat strip** or use the **From** and **To** buttons in the
   version table to select two versions.
4. Use the viewer controls:
   - **Side by side** or **Inline** diff view.
   - **Section filter:** narrow the diff to one top-level block (for example `interface Vlan200` or
     `access-list OUTSIDE_IN`) or FMC entity.
   - **Ignore masked values:** tick this box to suppress lines that differ only in their
     `<masked sha256:...>` secret digest (useful when comparing devices or versions with different
     local passwords).
5. Scroll to **Show Command Outputs** on the same page to filter by command set and compare show
   outputs with the same viewer.

### Compare two devices by section (Portal)

1. Open **Devices → Compare** (`/devices/compare`).
2. Pick **Left device**, **Right device**, and **Config kind** (`Running` or `Startup`).
3. Type a **Section filter** (or click one of the **Detected sections** chips, such as
   `interface Vlan200` or `router bgp 65001`) to compare just that section across both devices.
4. Switch between **Side by side** / **Inline** or tick **Ignore masked values**, and click
   **Swap devices** to reverse the comparison.

### Compare two versions by hand (`scripts/device-config-diff.py`)

```bash
# Unified diff between two UTC dates
/var/lib/gai-jobs/venv/bin/python scripts/device-config-diff.py \
  --device sw-core-01 --from 2026-11-01 --to 2026-11-30

# Side-by-side diff between two version IDs
/var/lib/gai-jobs/venv/bin/python scripts/device-config-diff.py \
  --device sw-core-01 --from 12 --to 15 --side-by-side

# Diff two FMC policy exports as JSON
/var/lib/gai-jobs/venv/bin/python scripts/device-config-diff.py \
  --device fmc-dc1 --kind fmc_policy_export --from 2026-11-01 --to 2026-11-30 --json
```

- **Purpose:** resolves `--from` and `--to` by integer version ID or UTC date/ISO-8601 timestamp
  (latest version at or before that date) and renders a section-aware unified or `--side-by-side`
  diff from `$GAI_JOBS/configs`.
- **Plain explanation:** `--from` and `--to` accept either exact version numbers (like `12`) or
  calendar dates (like `2026-11-01`). For CLI configs, each hunk header shows the enclosing
  top-level block (`@@ -40,4 +40,5 @@ interface Vlan200`); for FMC JSON, it groups by rule or
  object ID.
- **Expected output:** prints the unified or two-column side-by-side diff (or `# No differences
  between ...` if identical). With `--json`, prints `ConfigDiffResult` inside `DiffRunResult`.
- **If it fails:**
  - `No running config version found ...`: specify `--kind startup` or `--kind fmc_policy_export`
    when comparing those kinds, or pick an earlier/later date.
  - `Target '...' not found`: verify the exact hostname in NetBox / **Devices → Inventory**.

---

## 8. Drift (unexpected configuration changes)

### What drift means and how 7-day escalation works

When a backup finds changed lines compared to the previous version (including FMC policy exports,
which are checked against FCRs of FTD devices managed by that FMC), GAI checks those lines against
FCR artifacts, `plan_changes` from the preceding 24 hours, and remark matching. If any changed line
does not match an FCR:

- `gai.config_versions.drift` is set to `true` and an audit event (`config.drift_detected`) is written.
- `gai_config_drift_unresolved{device="<name>"}` is updated in `/var/lib/gai-jobs/metrics/config_drift.prom`
  (mounted into `worker` and host-writable by group `gai`, mode `2775`).
- The change appears on **Devices → Reports & Drift** (`/devices/reports`) under **Unexpected
  changes (drift)** (with every unresolved drift listed first, newest first).
- **7-day escalation:** any unresolved drift older than 7 days (`collected_at < now - 7 days`) is
  counted in the KPI summary (`N escalated (unresolved for 7+ days)`) for final-approver follow-up.
- **Reverting an unexpected change:** per WP-20 change governance, reverting a device back to its
  pre-drift configuration without an FCR creates a new version whose changed lines have no matching
  FCR, so that revert version is also flagged `drift=true` and never auto-clears an open drift
  without engineer review. Resolve the original drift as **Reverted on device** (`--reverted-by
  <revert_version_id>`) and resolve the revert version itself as **Expected change** (for example
  `--reason "Reverted drift v<N>"`):

```bash
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-resolve.py \
  --version 44 --reverted-by 45 --json
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-resolve.py \
  --version 45 --expected --reason "Reverted drift v44" --json
```

  - **Purpose:** links the original drift `v44` to the reverting backup `v45` and closes `v45` with
    an audited reason so `gai_config_drift_unresolved` returns to `0`.
  - **Expected output:** exit `0` for both commands, ending with `unresolved_total=0` once no other
    drift is open.
  - **If it fails:** verify `45` is a newer version on the same device and kind as `44`, and pass a
    non-empty `--reason` with `--expected`.

### The three drift resolutions (and who may resolve)

Drift resolutions are **append-only** in `gai.drift_resolutions` and always written to `gai.audit_log`.
Only roles with `fcr.review` (**`Engineer`**, **`Senior`**, **`Principal`**, **`HOD`**) may resolve
drift (`Change manager`, `Auditor`, and `Admin` see the report read-only):

| Resolution | Portal label | When to use | Required input |
| --- | --- | --- | --- |
| `linked_fcr` | **Linked to approved FCR** | Change came from an FCR that wasn't auto-matched (including a retrospective FCR) | Numeric **FCR ID** (`fcr_id`), optional reason |
| `expected` | **Expected change** | Authorised non-FCR operational change (such as a scheduled password rotation) | **Mandatory non-empty reason** (refused if blank) |
| `reverted` | **Reverted on device** | The unexpected change was backed out on the device | **Required:** the ID of the later version on the same device that shows the change undone (portal field, or `--reverted-by VERSION` in the CLI) |

- **In the portal:** open **Devices → Reports & Drift** (`/devices/reports`) or the device's
  version table, click **Resolve drift**, choose the resolution type, fill in the FCR ID / version /
  reason, and click **Confirm resolution**.

### Resolve drift and run evidence reports by hand

```bash
# Link drifted version 42 to FCR ID 17
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-resolve.py \
  --version 42 --linked-fcr 17 --reason "Retrospective FCR approved" --json

# Mark drifted version 43 as expected (--reason is mandatory)
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-resolve.py \
  --version 43 --expected --reason "Scheduled SNMP key rotation" --json

# Mark drifted version 44 as reverted by version 45
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-resolve.py \
  --version 44 --reverted-by 45 --json
```

- **Purpose:** appends an immutable row to `gai.drift_resolutions` via `gai.worker_resolve_drift`,
  writes `config.drift_resolved` to `gai.audit_log`, and refreshes `config_drift.prom`.
- **Plain explanation:** `--version` is the database ID (`v#42`) shown in the version table or
  evidence report.
- **Expected output:** exit `0` and JSON with `"status": "ok"`, `resolution_id=<N>`,
  `type=<resolution>`, and `unresolved_total=<M>`.
- **If it fails:** passing `--expected` without `--reason` is refused by both the script and the
  database; `--reverted-by` must be a different version ID on the same device.

Generate a configuration-integrity evidence report (PCI DSS 4.0 1.2.2 / 1.2.8 evidence):

```bash
# CSV evidence report across all sites
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-evidence-report.py \
  --from 2026-11-01 --to 2026-11-30 --format csv --output /tmp/drift-evidence.csv

# Printable HTML report for site dc1 (open in browser and Print -> Save as PDF if needed)
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-evidence-report.py \
  --from 2026-11-01 --to 2026-11-30 --site dc1 --format html --output /tmp/drift-evidence.html
```

- **Purpose:** lists every changed config version in the date range with its matched `FCR` / `GCR` /
  `GNOC CR` or drift resolution (`unresolved` if still open; `no_fcr_match` if a non-drift version
  has no matched FCRs), backup coverage percentage (`backup_days / total_days`), and `startup` vs
  `running` parity (`match`, `mismatch`, `not_collected`, `n/a`) for IOS, IOS-XE, NX-OS, and ASA.
- **Plain explanation:** `--format` writes either `csv` (for spreadsheets) or self-contained `html`
  (print to PDF from your browser when an auditor asks for PDF).
- **Expected output:** writes the file and prints `Wrote CSV/HTML evidence report (<N> device(s)) to <FILE>`
  on stderr.
- **If it fails:** check `--from <= --to` (`YYYY-MM-DD`), verify `GAI_DATABASE_URL`, and ensure the
  output folder exists and is writable.

---

## 9. Restore a configuration by hand from a stored version

**GAI never pushes configuration to any device in this release.** Restoring a device configuration
is always a manual change performed by an engineer during an approved change window:

> [!CAUTION]
> **Masked secrets must be re-entered by hand.** Stored backups replace passwords, SNMP strings,
> TACACS/RADIUS keys, and pre-shared keys with `<masked sha256:...>` tags (or `*****` on ASA).
> Never paste `<masked sha256:...>` literally onto a switch, router, or firewall — doing so will
> break authentication or replace real keys with literal placeholder text.

1. **Download the version:** Open the device's page (`/devices/<id>`), locate the target version in
   **Configuration Versions & 30-day backup timeline**, and click **Download** (GAI verifies the
   file's SHA-256 hash before serving it). Or fetch a bulk ZIP from **Devices → Inventory**.
2. **Review the diff and restore masked secrets:** Compare the downloaded file against the device's
   current configuration (**Compare**). Replace every `<masked sha256:...>` (and any `*****`) line
   with the real secret from your password vault / OpenBao — or, for partial section recovery, apply
   only the reviewed non-secret section without overwriting working credentials.
3. **Apply by hand in a change window:** Connect to the device over console or SSH in your approved
   change window, apply the reviewed commands carefully, verify traffic and peerings, and save the
   running configuration (`write memory` / `copy running-config startup-config`) as appropriate.
4. **Verify with a fresh backup:** Click **Back up now** on the device (or run
   `device-backups-run.py --devices <name>`) and confirm the new backup matches expectations (and
   resolve drift if needed).

---

## 10. FMC policy export and FMC system backup check

Cisco Firepower Management Center (FMC) has two separate backup mechanisms in GAI:

1. **FMC policy export (`fmc_policy_export`):** Runs automatically inside normal backup jobs
   (`device-backups-run.py` and portal **Back up now** on the FMC manager row). GAI calls
   read-only `GET` endpoints (supporting FMC 6.6.4 and 7.0.x) to export devices, HA pairs, policy
   assignments, expanded access/NAT/prefilter rules, referenced objects, intrusion/file/platform
   settings names, interfaces, and static routes as deterministic canonical JSON so diffs show only
   real policy changes (including single-line diffs when an access/NAT/prefilter rule is renamed).
   If any policy, interface, route, or object `GET` fails or times out, the FMC backup fails
   (`IncompleteFmcExport`) and never stores a partial version.

2. **FMC system backup check (`scripts/fmc-system-backup-check.py`):** GAI **never triggers** an FMC
   system backup (no REST endpoint exists on FMC 6.6/7.0). Instead, configure the FMC itself to push
   its scheduled system backup (`.tar` / `.tar.gz`) to an SFTP target, and let GAI check that SFTP
   directory and archive an encrypted copy.

### Trusting an FMC HTTPS certificate (`GAI_VERIFY_TLS`)

GAI verifies FMC HTTPS certificates by default (`GAI_VERIFY_TLS=true`) and never defaults to
insecure mode.

- **Signed by an internal/enterprise CA (recommended):** copy the CA certificate to
  `/etc/gai-jobs/certs/fmc-ca.pem` (readable by group `gai`), add
  `GAI_VERIFY_TLS=/etc/gai-jobs/certs/fmc-ca.pem` to `/etc/gai/gai.env`, and apply:

  ```bash
  sudo install -d -m 755 /etc/gai-jobs/certs
  sudo install -m 644 /path/to/fmc-ca.pem /etc/gai-jobs/certs/fmc-ca.pem
  echo 'GAI_VERIFY_TLS=/etc/gai-jobs/certs/fmc-ca.pem' | sudo tee -a /etc/gai/gai.env
  sudo ./install.sh --upgrade
  ```

  - **Purpose:** `/etc/gai/gai.env` is read by the `worker` container, so this covers backups
    started from the portal and by schedules.
  - **Scripts you run by hand on the VM** read `/etc/gai-jobs/jobs.env` instead (guide 13,
    section 1). For those, also add the same line there:
    `echo 'GAI_VERIFY_TLS=/etc/gai-jobs/certs/fmc-ca.pem' | sudo tee -a /etc/gai-jobs/jobs.env`,
    or pass `--ca-bundle /etc/gai-jobs/certs/fmc-ca.pem` to the script.
  - **Expected output:** `install.sh --upgrade` finishes with `[ OK ] All checks passed`, and
    portal/scheduled FMC backups verify the certificate without `--insecure`.
  - **If it fails:** if the FMC uses its factory self-signed certificate (CN `firepower`, no IP/SAN)
    and you are in a **lab only**, set `GAI_VERIFY_TLS=0` in `/etc/gai/gai.env` (and in
    `/etc/gai-jobs/jobs.env` for hand-run scripts) and re-run `sudo ./install.sh --upgrade` (or pass `--insecure` to `device-backups-run.py` for one-off CLI
    testing). Do not use `GAI_VERIFY_TLS=0` or `--insecure` in production; install a certificate
    with the FMC's IP/DNS SAN instead.
  - **When checking is off,** every FMC backup writes the warning
    `TLS certificate verification is OFF for FMC <name>` in the worker log
    (`sudo gaictl logs worker`), so it is never silent.

### Required `/etc/gai/gai.env` settings for FMC system backups

```ini
# Global FMC system backup check settings
GAI_FMC_BACKUP_KNOWN_HOSTS=/etc/gai/known_hosts
GAI_FMC_BACKUP_STORE=/var/lib/gai/backups/fmc
GAI_FMC_BACKUP_MAX_GB=20
GAI_BACKUP_AGE_RECIPIENT=age1examplepublicrecipientkeyreplacewithyours

# Per-FMC SFTP target (FMC_DC1 -> --fmc fmc-dc1)
GAI_FMC_BACKUP_FMC_DC1_HOST=sftp.example.com
GAI_FMC_BACKUP_FMC_DC1_PORT=22
GAI_FMC_BACKUP_FMC_DC1_PATH=/backups/fmc-dc1
GAI_FMC_BACKUP_FMC_DC1_CRED_REF=fmc-sftp-dc1
GAI_FMC_BACKUP_FMC_DC1_MAX_AGE_H=26
```

- Store the SFTP username and password in OpenBao: `sudo gaictl cred-put fmc-sftp-dc1`.

### Strict SFTP host-key rule (never TOFU)

`fmc-system-backup-check.py` **always** enforces strict host-key checking (`RejectPolicy`) against
`GAI_FMC_BACKUP_KNOWN_HOSTS` (default `/etc/gai/known_hosts`) and refuses unknown or changed keys:

```bash
ssh-keyscan -p 22 sftp.example.com > /tmp/sftp-hostkey.pub
ssh-keygen -lf /tmp/sftp-hostkey.pub
# Compare the SHA256:... fingerprint out of band against the SFTP server before trusting it:
sudo install -d -m 755 /etc/gai
sudo sh -c 'cat /tmp/sftp-hostkey.pub >> /etc/gai/known_hosts'
sudo chmod 644 /etc/gai/known_hosts
rm -f /tmp/sftp-hostkey.pub
```

- **Purpose:** fetches the SFTP server's public key, displays its `SHA256:...` fingerprint for
  out-of-band verification, and appends it to `/etc/gai/known_hosts` with `0644` permissions so
  non-root jobs can read it.
- **Plain explanation:** unlike device SSH (`tofu` default), FMC backup SFTP checks never auto-trust
  a new host key.
- **Expected output:** `grep sftp.example.com /etc/gai/known_hosts` prints the saved key line.
- **If it fails:** confirm TCP `22` (or `_PORT`) is reachable from the GAI VM.

### What the check copies and where (`scripts/fmc-system-backup-check.py`)

```bash
# Preview without copying files or writing metrics
/var/lib/gai-jobs/venv/bin/python scripts/fmc-system-backup-check.py --fmc fmc-dc1 --dry-run --json

# Run live check and stream-encrypt newest backup
/var/lib/gai-jobs/venv/bin/python scripts/fmc-system-backup-check.py --json
```

- **Purpose:** connects read-only over SFTP, picks the newest `*.tar` / `*.tar.gz` by modification
  time, checks its age against `_MAX_AGE_H` (default `26` hours), streams the archive directly
  through `age` to `GAI_BACKUP_AGE_RECIPIENT` into `${GAI_FMC_BACKUP_STORE}/<fmc>/<filename>.age`
  (plus `<filename>.age.meta.json`) while computing SHA-256, and writes
  `/var/lib/gai-jobs/metrics/fmc_backup.prom` (used by `GaiFmcBackupStale`).
- **Plain explanation:** GAI never writes an unencrypted `.tar` to disk, never opens or parses the
  `.tar`, and skips re-copying if a file with the same name and size is already stored. If
  `GAI_BACKUP_AGE_RECIPIENT` is unset, it checks freshness and records metadata without copying.
- **Expected output:** exit `0` with `"status": "ok"` in JSON (`stale`, `missing`, or `failed`
  otherwise — see [08 – Operate the GAI portal platform](08-operate-the-portal.md#part-q-fmc-system-backup-check-wp-20-t7c)
  for full JSON fields).
- **If it fails:** read `"error"` in the JSON output (missing `/etc/gai/known_hosts` entry, wrong
  OpenBao credential, size over `GAI_FMC_BACKUP_MAX_GB`, or insufficient disk space).

**It also runs by itself every day.** The installer sets up the timer `gai-fmc-backup-check`
(06:30 each day). Put the `GAI_FMC_BACKUP_<FMC>_*` settings in `/etc/gai-jobs/jobs.env` (the
timer reads that file); until at least one `GAI_FMC_BACKUP_<FMC>_HOST` is set there, the timer is
skipped, not failed.

```bash
systemctl list-timers gai-fmc-backup-check.timer
systemctl status gai-fmc-backup-check.service
```

- **Purpose:** the first shows when the check runs next; the second shows how the last run ended.
- **Expected output:** a `NEXT` time tomorrow at 06:30; the status shows `status=0/SUCCESS`, or
  `ExecCondition ... status=1` with "skipped" when no FMC SFTP target is set yet.
- **If it fails:** run `sudo journalctl -u gai-fmc-backup-check.service -n 50` and read the
  `"error"` line, as above.

---

## 11. Retention and ZIP downloads

### Retention policy (`gai.retention_policy`)

The `default` retention policy prunes old backup history while protecting compliance evidence:

- **0–90 days:** keep **every** stored version (`keep_every_days = 90`).
- **91–365 days:** keep **one version per ISO week** (`keep_weekly_days = 365`).
- **Over 365 days:** keep **one version per calendar month** (`keep_monthly = true`).
- **Always protected (never deleted):**
  - The **latest 10 config versions** per `(device, kind)` or `(manager, kind)`.
  - Any config version linked to an FCR (`matched_fcr_ids`).
  - Any config version referenced in `gai.drift_resolutions` (drifted or reverting version).
  - The **latest show output** per `(device, command)`.

Run retention in **dry-run mode first** (dry run is the default unless `--execute` is passed):

```bash
# 1. Dry run (default — evaluates policy without deleting anything)
/var/lib/gai-jobs/venv/bin/python scripts/device-config-retention-apply.py --dry-run --json

# 2. Execute pruning (deletes expired DB rows first, then unreferenced .txt.gz / .raw.txt.gz files)
/var/lib/gai-jobs/venv/bin/python scripts/device-config-retention-apply.py --execute --json
```

- **Purpose:** evaluates `gai.retention_policy` across `gai.config_versions` and `gai.show_outputs`
  and, when `--execute` is passed, deletes expired rows and unreferenced gzip files cleanly.
- **Plain explanation:** database rows are deleted inside a transaction first; files on disk are
  only unlinked after confirming no remaining row points to the same `storage_path`.
- **Expected output:** `"status": "ok"` with `mode=dry-run` (or `executed`),
  `config_versions=<deleted>/<evaluated>`, `show_outputs=<deleted>/<evaluated>`, and
  `files_deleted=<N>`.
- **If it fails:** confirm `GAI_DATABASE_URL` uses `gai_worker` (or owner) and the user running the
  command has write permission on `/var/lib/gai-jobs/configs`.

### Portal ZIP downloads

- **Latest configurations of selected devices:** On **Devices → Inventory**, select devices (or
  click **Select all matching**) and click **Download latest ZIP**. GAI streams
  `gai-device-configs-latest.zip` containing `configs/<device>/<kind>-v<id>.txt` and a
  `manifest.json` with each file's SHA-256 hash.
- **All outputs from one job:** On a **Backup job panel**, click **Download ZIP** to download
  `backup-job-<id>.zip` containing `configs/...`, `outputs/...`, and `manifest.json`.
- **Integrity protection:** Every file is SHA-256 verified against PostgreSQL before being written
  into the ZIP. If a stored file on disk fails verification, GAI omits that file from the ZIP and
  records its verification error inside `manifest.json` rather than serving corrupted bytes.

---

## 12. Monitoring alerts (backups, FMC, worker jobs, and drift)

The table below lists every Prometheus alert rule in `deploy/prometheus/alerts.yml` related to
backups, FMC system backups, and worker backup/SSH jobs:

| Alert | Severity | What it means | What to do |
| --- | --- | --- | --- |
| `GaiBackupStale` | `warning` (`for: 15m`) | Platform encrypted backups are enabled (`gai_backup_enabled == 1`), and the last `gaictl backup` success is > 26h old, the last run failed, or no success was recorded | Run `journalctl -u gai-backup.service` and check free space under `/var/lib/gai/backups`; run `sudo gaictl backup` after fixing |
| `GaiWalArchivingBroken` | `warning` (`for: 5m`) | Platform backups are enabled (`gai_backup_enabled == 1`), and PostgreSQL WAL archiving stopped for > 45 minutes or `pg_stat_archiver` reported an error (15-min RPO at risk) | Run `sudo gaictl backup-wal-check`, check `journalctl -u gai-backup-wal.service`, inspect `sudo gaictl logs postgres`, and verify space under `${GAI_BACKUP_DIR}/pgbackrest` |
| `GaiFmcBackupStale` | `warning` (`for: 30m`) | An FMC's newest scheduled system backup exceeds its max-age threshold (`GAI_FMC_BACKUP_<FMCREF>_MAX_AGE_H`, default 26h), is `missing` on SFTP, or `fmc-system-backup-check.py` stayed `failed` for 30 minutes | Run `scripts/fmc-system-backup-check.py --fmc <ref> --json` (section 10); check FMC scheduler/SFTP reachability or `/etc/gai/known_hosts` |
| `GaiWorkerJobFailed` | `warning` | A Temporal worker script activity completed with `failed`, `interrupted`, or `refused` in the last 15 minutes (includes failed scheduled/portal backup jobs and SSH host-key errors) | Open **Devices → Backup jobs** or **Devices → Reports & Drift** (**Backup failures in the last 24 h**), and inspect `sudo gaictl logs worker` |

> [!NOTE]
> Unresolved device configuration drift is exported as the gauge
> `gai_config_drift_unresolved{device="<name>"}` in `/var/lib/gai-jobs/metrics/config_drift.prom`
> and tracked on **Devices → Reports & Drift** (with 7+ day escalation), and SSH host-key failures
> surface in **Backup job** details and `GaiWorkerJobFailed`. Dedicated `GaiDrift*` / `GaiSsh*`
> Prometheus alert rules are not defined in `deploy/prometheus/alerts.yml` in this release.

---

## 13. Who may do what (Roles × Permissions)

The matrix below comes directly from `ROLE_PERMISSIONS` in `gai/api/rbac.py`:

| Capability (`gai/api/rbac.py` permission) | `gai-engineer` | `gai-senior` | `gai-principal` | `gai-hod` | `gai-change-manager` | `gai-auditor` | `gai-admin` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| View Devices, Backup jobs, Config versions, Show outputs, Compare, Reports, and download files/ZIPs (`device.read`) | Yes | Yes | Yes | Yes | Yes | Yes | **Yes** |
| View backup schedules (`schedule.read`) | Yes | Yes | Yes | Yes | Yes | Yes | **Yes** |
| Trigger **Back up now** / **Back up selected**, cancel/retry backup jobs, **Run now** on config schedules (`device.backup`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| Run show-command sets, cancel/retry show jobs, **Run now** on show schedules (`device.show`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| Resolve unexpected configuration drift (`fcr.review`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| Create, edit, pause/resume, and delete backup schedules (`backup.schedule_manage`) | No | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| Create, edit, disable, and validate custom show-command sets (`show_set.manage`) | No | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| View audit log entries for drift resolutions, schedule edits, and downloads (`audit.read`) | No | No | No | No | No | Yes | **Yes** |

---

## 14. Troubleshooting

| Problem | Portal status / details shown | What it means & how to fix it |
| --- | --- | --- |
| **Wrong credential** | Job row: **`Failed`** (`failed`, `DriverConnectionError` authentication failure, or `FmcError` for FMC) | Verify `gai_cred_ref` / `gai_enable_ref` in NetBox ([guide 10](10-add-devices-for-backup.md#4-store-device-credentials-in-openbao)), save the right username/password with `sudo gaictl cred-put <ref>`, then click **Retry failed devices**. |
| **Device unreachable** | Job row: **`Failed`** (`failed`, `DriverTimeoutError` or `DriverConnectionError`) | Check the device's `Primary IPv4` / `gai_mgmt_host` and `gai_port` in NetBox, verify routing/ACLs from the GAI VM on TCP `22` (or `443` for FMC), and retry. |
| **Platform mismatch** | Job row: **`Failed`** (`failed`, `error_class=platform_mismatch`, e.g. `Expected platform 'ios', detected 'nxos'`) | The OS banner/prompt/`show version` did not match NetBox's platform slug. Fix the device's **Platform** slug in NetBox ([guide 10](10-add-devices-for-backup.md#3-supported-netbox-platforms-and-role-mapping)), run `netbox-device-inventory-export.py --apply`, and retry. |
| **Busy device (lock)** | Job row: **`Skipped (busy)`** (`skipped_busy`, `held by <holder>`) | Another backup, show run, NetBox sync, or FCR job currently holds `gai.locks.device_lock` for this device. Wait for that job to finish and click **Retry failed devices**. |
| **Host key changed (or unknown in strict mode)** | Job row: **`Failed`** (`failed`, `DriverConnectionError` wrapping `HostKeyChangedError` with `SHA256:...` fingerprint, or `UnknownHostKeyError`) | **Check out of band first** on the device console (`show crypto key mypubkey rsa` / `show ssh key`) to confirm this is not spoofing. If legitimately replaced/re-keyed, run `sudo gaictl ssh-key-forget <host> [port]` (section 2) and retry. |
| **"Not configured for backup"** | Devices grid: **`Not configured`** (`not_configured`, action buttons disabled; hover shows `not_configured_reason`), or job row **`Failed`** (`NotConfiguredError`) | NetBox is missing `Primary IPv4` / `gai_mgmt_host` (`missing_mgmt_host`), missing or invalid `gai_cred_ref` (`missing_cred_ref` / `invalid_cred_ref`), or `gai_backup=false` (`backup_disabled`). Fix in NetBox + OpenBao following [guide 10](10-add-devices-for-backup.md#7-meaning-of-every-not-configured-for-backup-reason-and-how-to-fix-it), then run `netbox-device-inventory-export.py --apply`. |
| **Unsupported platform (or kind)** | Job row: **`Unsupported`** (`unsupported`, e.g. `Cumulus Linux: no driver yet`, or `UnsupportedKind` when `startup` is requested on `ftd`, `onyx`, or `fmc`) | Expected for Cumulus Linux devices until a driver exists, and for `startup` on platforms without a separate startup config (`ftd`, `onyx`, `fmc`). Use `running` or `all` for backups. |
