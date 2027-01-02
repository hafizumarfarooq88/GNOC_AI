# Run each GAI script by hand (the script user manual)

Every job GAI does is a small Python script in `scripts/`. The portal, the timers and the AI agent
only call these scripts. This guide is the manual for all of them: what each one does, what it
needs first, the exact commands with real output, every option, the files it writes, and what
every error means. You can follow it with no AI, and most examples work with no devices at all,
because they replay recorded outputs from `tests/fixtures/`.

| | |
| --- | --- |
| **For** | Network engineers who run GAI by hand, on-shift engineers, and anyone checking what GAI does |
| **Changes firewalls, switches or routers** | **No.** No script in this release sends a configuration command. Every device command passes a read-only check (`show` / `dir`, `packet-tracer` on ASA), FMC calls are `GET` only, and GAI prepares changes as text files for an engineer to approve. |
| **Before you start** | A GAI clone with its Python environment (section 1), or a GAI server installed with [guide 01](01-deploy-gai-on-a-new-vm.md). For live devices: the device added to the inventory and its credential stored (sections 1.4 and 1.5). |
| **Last updated** | 2026-12-31 (every replay, dry-run and `--help` example below was run on the lab VM that day; live-device examples are marked **Not run**) |

**How to read the examples.** Each command block is followed by:

- **Purpose (plain words):** what the command does and why you would run it.
- **Expected output:** the real output, shortened (`...` marks removed lines).
- **If it fails:** the message you may see and what to do.

A line that starts with `$` in an output block is a command GAI itself ran. A dash (`-`) in the
`ERROR` column of the table means "no error".

---

## Contents

- [1. Before you start](#1-before-you-start)
- [2. Index of every script, by job](#2-index-of-every-script-by-job)
- [3. The recommended order](#3-the-recommended-order)
- [4. Run a script inside the GAI containers](#4-run-a-script-inside-the-gai-containers)
- [5. Errors every script can print](#5-errors-every-script-can-print)
- [6. Backups: one device at a time](#6-backups-one-device-at-a-time)
- [7. Show commands: one device at a time](#7-show-commands-one-device-at-a-time)
- [8. Backups and show commands across the fleet](#8-backups-and-show-commands-across-the-fleet)
- [9. FMC policy export and FMC system backups](#9-fmc-policy-export-and-fmc-system-backups)
- [10. The FCR flow: from Word document to prepared change](#10-the-fcr-flow-from-word-document-to-prepared-change)
- [11. NetBox and IPAM](#11-netbox-and-ipam)
- [12. Configuration history and drift](#12-configuration-history-and-drift)
- [13. Audit and run history](#13-audit-and-run-history)
- [14. Jira](#14-jira)
- [15. Recording test fixtures](#15-recording-test-fixtures)
- [16. Quick reference: exit codes and where files go](#16-quick-reference-exit-codes-and-where-files-go)

---

## 1. Before you start

### Where to run the scripts

There are two places you can run a script. The commands are the same; only the start differs.

**A. In a GAI clone (your own copy of the repository, for example on the lab VM):**

```bash
cd ~/dev/gnoc_ai
source .venv/bin/activate
scripts/asa-firewall-login-check.py --help
```

- **Purpose (plain words):** `cd` moves into the repository folder. `source .venv/bin/activate`
  switches your shell to GAI's private Python environment (the libraries GAI needs live there, not in
  the system Python). After that, every script runs by its path, for example `scripts/....py`.
- **Expected output:** the prompt starts with `(.venv)`, and `--help` prints the script's manual,
  starting with `usage: asa-firewall-login-check.py [-h] [--dry-run] [--json] ...`.
- **If it fails:** `No such file or directory: .venv/bin/activate` means the environment was never
  created. Create it once: `python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"`.
  `ModuleNotFoundError: No module named 'gai'` means the environment is not active: run the
  `source` line again.

**B. On a GAI server installed with `install.sh`:**

```bash
cd /opt/gai
set -a; source /etc/gai-jobs/jobs.env; set +a
/var/lib/gai-jobs/venv/bin/python scripts/asa-firewall-login-check.py --help
```

- **Purpose (plain words):** `/opt/gai` holds GAI's files. `set -a; source ...; set +a` loads the
  job settings (`NETBOX_URL`, `GAI_DEVICES`, the credentials or the OpenBao settings) into your shell
  without typing any password on the command line. `/var/lib/gai-jobs/venv/bin/python` is the
  Python that has GAI's libraries installed.
- **Expected output:** the same `usage: ...` text as in A.
- **If it fails:** `Permission denied` on `jobs.env` means the file is readable by root only. Run
  the commands in a root shell (`sudo -i`, then the three lines) or use `sudo bash -c '...'` as in
  [guide 10](10-add-devices-for-backup.md#6-run-the-inventory-export-by-hand-dry-run-then---apply).
  For the database scripts, also load the database connection string as shown at the top of
  [guide 11](11-device-backups.md).

In the rest of this guide, commands are written as `scripts/<name>.py ...`, run from the
repository root. On a server, put `/var/lib/gai-jobs/venv/bin/python` in front. The replay
examples use the folders in `tests/fixtures/`. If your server copy has no `tests/` folder, run the
replay examples in a clone.

### Options every script has

Every script accepts these five options, so the per-script tables below list only the script's own
options.

| Option | What it does |
| --- | --- |
| `-h`, `--help` | Prints the script's manual: what it does, whether it changes devices, what must exist first, and examples. Nothing else happens. |
| `--dry-run` | Says what the script would do, without logging in to devices and without writing files or the database. Use it first, every time. A few scripts still read something in a dry run: `netbox-ipam-sync.py` reads NetBox, `fmc-system-backup-check.py` lists the SFTP folder, and `asa-fcr-coverage-check.py` still writes its `--output` file. Each script's section says so. |
| `--json` | Prints exactly one JSON document on the screen (standard output) instead of the table. Progress and error messages go to standard error, so `--json > result.json` saves only the JSON. |
| `--device NAME` | Picks a device from the inventory; repeat it for several. It is used by the per-platform backup and show scripts (sections 6 and 7), `netbox-devices-sync.py`, and `fmc-policy-config-backup.py` (as an FMC name). The other scripts ignore it. |
| `-v`, `--verbose` | More log lines on standard error: `-v` for information, `-vv` for debugging. Passwords are removed from every log line. |

### How to read the result

Without `--json`, every script ends with the same table:

```text
Collector : ios-config-backup
Started   : 2026-12-31T19:25:27.213490+00:00   Finished: 2026-12-31T19:25:27.225639+00:00 (0.01s)

DEVICE                    STATUS     CHANGES                             ERROR
-------------------------------------------------------------------------------------
sw-acc-01.example.com     ok         running:5601ae4f, startup:09b5d4b8, ... -
```

- **DEVICE:** the device, file or FCR the line is about.
- **STATUS:** `ok`, `failed`, `skipped` (not for this script, or nothing to do), `skipped_busy`
  (another job holds the device), or `cancelled`.
- **CHANGES:** what happened, or what would happen in a dry run. Despite the name, nothing on the
  device changed.
- **ERROR:** why the line failed.

With `--json` the same information comes as one JSON document:
`{"collector": ..., "results": [{"device": ..., "status": ..., "changes": [...], "error": ...}], "cancelled": false}`.

If the script stops on an error before it has a result (a missing credential, a folder that does
not exist), it prints a Python traceback on standard error. The **last line** of the traceback is
the message that matters. With `--json`, standard output still gets one JSON document:
`{"collector": "...", "status": "error", "error": "<the message>", ...}`.

**Exit codes** (the number the shell gets back; see it with `echo $?` straight after the command):

| Code | Meaning |
| --- | --- |
| `0` | Success: no device or item failed. `skipped` and `skipped_busy` lines count as success. |
| `1` | Failure: every item failed, the script stopped on an error, a wrong option or value was given (usage error; with `--json` you still get one JSON document), or you pressed Ctrl+C (the table then says `(CANCELLED)`). An input error (for example a credential reference in capitals) prints one line; add `-v` to see the full details. |
| `2` | Partial: some items failed and some worked. |

A check that finds a problem in the network (for example "this flow is denied") is a successful
run: the exit code is `0` and the answer is in the CHANGES column. Section 16 lists the
exceptions.

### Credentials

Scripts never take a password on the command line. You give a **credential reference** (a short
name such as `asa-lab` or `ios-ro`), and GAI looks up the username and password itself:

- **Environment (the default, `GAI_SECRETS_BACKEND=env`):** reference `ios-ro` reads
  `GAI_CRED_IOS_RO_USERNAME` and `GAI_CRED_IOS_RO_PASSWORD`. The reference is written in capitals
  and `-` becomes `_`. A reference may contain only lowercase letters, digits, `-` and `_`.
- **OpenBao (`GAI_SECRETS_BACKEND=openbao`):** the reference is the secret
  `secret/data/gai/creds/<ref>`. Store it with `sudo gaictl cred-put <ref>` (see
  [guide 07, Part E](07-process-fcrs-automatically.md#part-e-keep-the-credentials-in-openbao-instead-of-jobsenv)).

For a lab test in a clone, set the variables in your shell. Use `read -s` so the password is not
saved in your shell history:

```bash
export GAI_CRED_ASA_LAB_USERNAME=gai-ro
read -rs -p "ASA password: " GAI_CRED_ASA_LAB_PASSWORD; echo; export GAI_CRED_ASA_LAB_PASSWORD
```

- **Purpose (plain words):** sets the username, then asks for the password without showing it and
  makes both visible to the scripts you start from this shell. They disappear when you close the
  shell.
- **Expected output:** the prompt `ASA password:`, then nothing.
- **If it fails:** a script that still says `Credential 'asa-lab' not found in environment` was
  started from another shell, or the reference is spelled differently from the variable names.

The enable secret, when a device needs one, is a second reference (`--enable-ref`) whose
**password** is the enable secret; its username can be anything (for example `enable`).

The NetBox API token is the **password** of the reference `netbox` (or `NETBOX_TOKEN_REF`), for
example `GAI_CRED_NETBOX_PASSWORD`. Its username can be anything.

### The device inventory

Scripts that work on "devices by name" read the inventory file: `~/.config/gai/devices.toml`, or
the file in `GAI_DEVICES` (on a server, `/etc/gai-jobs/devices.toml`), or the file you give with
`--inventory`. One `[[device]]` block per device. The format is in `deploy/devices.example.toml`:

```toml
[netbox]
token_ref = "netbox"                 # GAI_CRED_NETBOX_PASSWORD holds the API token

[[device]]
name = "sw-acc-01"                   # optional: the name you use with --device
host = "192.0.2.21"                  # management address GAI logs in to
platform = "cisco-iosxe"             # cisco-asa, cisco-ftd, cisco-ios, cisco-iosxe, cisco-nxos, mellanox-onyx, nvidia-cumulus
site = "DC1"                         # NetBox site (data centre)
cred_ref = "ios-ro"                  # GAI_CRED_IOS_RO_USERNAME / _PASSWORD
# enable_ref = "ios-enable"          # only if the user does not land in privileged mode
# port = 22
# replay = "tests/fixtures/ios/cat9300-access"   # recorded outputs instead of SSH (lab and tests)
```

The file holds real management addresses, so keep it out of git and readable only by you:
`chmod 600 ~/.config/gai/devices.toml`. The fleet scripts (section 8) use GAI's database
(`gai.devices`, filled by `netbox-device-inventory-export.py --apply`) when `GAI_DATABASE_URL` is
set, and the inventory file when it is not.

To try the `--device` examples in this guide with no devices, save the file below as
`~/gai-replay-devices.toml` and run `export GAI_DEVICES=~/gai-replay-devices.toml`. Every device
points at a recorded fixture, and all the addresses are documentation addresses:

```toml
[netbox]
token_ref = "netbox"

[[device]]
name = "sw-acc-01"
host = "192.0.2.21"
platform = "cisco-iosxe"
site = "DC1"
cred_ref = "ios-ro"
replay = "tests/fixtures/ios/cat9300-access"

[[device]]
name = "sw-core-01"
host = "192.0.2.22"
platform = "cisco-iosxe"
site = "DC1"
cred_ref = "ios-ro"
replay = "tests/fixtures/ios/cat-core"

[[device]]
name = "n9k-core-01"
host = "192.0.2.31"
platform = "cisco-nxos"
site = "DC1"
cred_ref = "nxos-ro"
replay = "tests/fixtures/nxos/n9k-core-01"

[[device]]
name = "sn2700-leaf-01"
host = "192.0.2.41"
platform = "mellanox-onyx"
site = "DC1"
cred_ref = "onyx-ro"
replay = "tests/fixtures/onyx/sn2700-leaf-01"

[[device]]
name = "asa-edge-01"
host = "192.0.2.10"
platform = "cisco-asa"
site = "DC1"
cred_ref = "asa-lab"
replay = "tests/fixtures/asa/asa-edge-01"

[[device]]
name = "ftd-dc1-pri"
host = "192.0.2.51"
platform = "cisco-ftd"
site = "DC1"
cred_ref = "ftd-ro"
replay = "tests/fixtures/ftd/ftd-ha-pri"
```

`sw-core-01` is recorded from a classic IOS switch, but the file says `cisco-iosxe`. That is on
purpose: it shows the `platform_mismatch` message in section 6. The `replay` paths are relative,
so run the examples from the repository root.

Run `unset GAI_DEVICES` when you finish, so later runs use your real inventory again.

### The database, NetBox and the SSH host keys

- **Database:** scripts that read or write GAI's history (sections 8, 12, 13, and `--apply` or
  `--fcr-id` elsewhere) need `GAI_DATABASE_URL`, for example
  `postgresql+psycopg://gai_worker:<password>@127.0.0.1:5432/gai`. On a server, load it as shown at
  the top of [guide 11](11-device-backups.md). Use the `gai_worker` account, never a personal one.
- **NetBox:** `NETBOX_URL` (or `--netbox-url`) and the token credential (above). On a server both
  are in `jobs.env`.
- **SSH host keys:** before logging in, GAI checks the device's SSH host key against
  `/var/lib/gai-jobs/ssh/known_hosts` (or `GAI_SSH_KNOWN_HOSTS`). With `GAI_SSH_HOST_KEY_MODE=tofu`
  (the default) the first key seen is saved and every later one must match. With `strict` a key must
  already be in the file. [Guide 11, section 2](11-device-backups.md#2-ssh-host-keys-tofu-vs-strict)
  explains both. In a clone, set `export GAI_SSH_KNOWN_HOSTS=~/.config/gai/known_hosts` if you cannot
  write to `/var/lib/gai-jobs`.
- **Timeouts:** the switch, router and firewall backup and show scripts wait 15 s to connect
  (`GAI_DRIVER_CONNECT_TIMEOUT_S`) and retry once (`GAI_DRIVER_CONNECT_RETRIES`). They wait 120 s
  per command (`GAI_DRIVER_COMMAND_TIMEOUT_S`), 300 s for a running configuration
  (`GAI_DRIVER_RUNNING_CONFIG_TIMEOUT_S`), and 600 s in total per device
  (`GAI_DRIVER_DEVICE_TIMEOUT_S`). The ASA FCR scripts (section 10) wait 30 s to connect and 120 s
  per command.

### The recorded fixtures you can replay

| Folder | What it is | Used by |
| --- | --- | --- |
| `tests/fixtures/asa/demo` | An ASA with 5 interfaces, ACLs, policy routing and packet-tracer answers for the sample FCR's flows | the FCR flow (section 10), `netbox-devices-sync.py` |
| `tests/fixtures/asa/asa-edge-01` | ASA backup outputs, failover pair | `asa-config-backup.py`, `asa-show-commands-run.py` |
| `tests/fixtures/asa/asa-ctx-prod` | ASA security context | the same |
| `tests/fixtures/ftd/ftd-ha-pri`, `ftd-ha-sec` | FTD HA units (CLISH) | `ftd-*` scripts |
| `tests/fixtures/ios/cat9300-access` | IOS-XE access switch | `ios-*` scripts |
| `tests/fixtures/ios/cat-core`, `isr-router` | IOS core switch, ISR router | `ios-*` scripts |
| `tests/fixtures/nxos/n9k-core-01`, `n9k-leaf-01` | NX-OS switches | `nxos-*` scripts |
| `tests/fixtures/onyx/sn2700-leaf-01` | Onyx switch | `onyx-*` scripts |
| `tests/fixtures/onyx/cumulus-unsupported` | A Cumulus Linux switch (no driver yet) | shows the `unsupported` result |
| `tests/fixtures/fmc/7.0/export`, `6.6/export` | Recorded FMC API answers | `fmc-policy-config-backup.py` |
| `tests/fixtures/fcr/FCR-2001-sample.docx` | A sample FCR Word form with 6 rows (one deliberately unreadable) | the FCR flow |
| `tests/fixtures/fcr_runs/fcr_2`, `fcr_3` | Two finished FCR run folders | `gai-run-history-import.py` |

A replay folder holds one text file per command, named after the command (`show version` becomes
`show_version.txt`). A replay run can only answer commands that were recorded. Any other command
fails with `No recorded output for '<command>'`.

---

## 2. Index of every script, by job

All 42 scripts are below. "Changes devices" is **No** for every one in this release.

### Backups

| Script | What it does in one line |
| --- | --- |
| [`ios-config-backup.py`](#ios-config-backuppy) | Backs up one or more IOS / IOS-XE switches or routers into masked files |
| [`nxos-config-backup.py`](#nxos-config-backuppy) | The same for Cisco Nexus (NX-OS), one VDC at a time |
| [`onyx-config-backup.py`](#onyx-config-backuppy) | The same for Mellanox / NVIDIA Onyx switches |
| [`asa-config-backup.py`](#asa-config-backuppy) | The same for Cisco ASA, one context at a time, with failover state |
| [`ftd-config-backup.py`](#ftd-config-backuppy) | The same for Cisco FTD units (CLISH only) |
| [`device-backups-run.py`](#device-backups-runpy) | Backs up many devices at once into GAI's versioned store and database |
| [`fmc-policy-config-backup.py`](#fmc-policy-config-backuppy) | Exports an FMC's devices, policies, objects, interfaces and routes as JSON |
| [`fmc-system-backup-check.py`](#fmc-system-backup-checkpy) | Checks the FMC's own scheduled backup is fresh and keeps an encrypted copy |

### Show commands

| Script | What it does in one line |
| --- | --- |
| [`ios-show-commands-run.py`](#ios-show-commands-runpy) | Runs read-only show commands on IOS / IOS-XE and saves the masked output |
| [`nxos-show-commands-run.py`](#nxos-show-commands-runpy) | The same for NX-OS |
| [`onyx-show-commands-run.py`](#onyx-show-commands-runpy) | The same for Onyx |
| [`asa-show-commands-run.py`](#asa-show-commands-runpy) | The same for ASA (two read-only checks) |
| [`ftd-show-commands-run.py`](#ftd-show-commands-runpy) | The same for FTD CLISH |
| [`device-show-commands-run.py`](#device-show-commands-runpy) | Runs a named command set across many devices into GAI's store |

### The FCR flow (ASA)

| Script | What it does in one line |
| --- | --- |
| [`fcr-word-intent-import.py`](#fcr-word-intent-importpy) | Reads an FCR Word form into an intent file (the request as data) |
| [`fcr-change-items-import.py`](#fcr-change-items-importpy) | Reads a Word or Excel switch/router change table safely into change items |
| [`fcr-change-table-template-export.py`](#fcr-change-table-template-exportpy) | Generates the Excel (or CSV) change-table template with formula-injection protection |
| [`fcr-destinations-check.py`](#fcr-destinations-checkpy) | Resolves DNS names and classifies each destination: internal, our public range, or internet |
| [`fcr-intent-validate.py`](#fcr-intent-validatepy) | Checks an intent file before any firewall is touched |
| [`asa-firewall-login-check.py`](#asa-firewall-login-checkpy) | Logs in to an ASA and reports what it is |
| [`asa-firewall-config-collect.py`](#asa-firewall-config-collectpy) | Reads an ASA's interfaces, routes, ACLs and objects into a discovery file |
| [`asa-fcr-coverage-check.py`](#asa-fcr-coverage-checkpy) | Says whether the ASA already allows a flow and which rule decides (offline) |
| [`asa-packet-tracer-validate.py`](#asa-packet-tracer-validatepy) | Asks the ASA (packet-tracer) and compares its answer with GAI's |
| [`asa-change-commands-generate.py`](#asa-change-commands-generatepy) | Writes the configuration, rollback and checks for the engineer to approve |
| [`fcr-reviewer-pack-export.py`](#fcr-reviewer-pack-exportpy) | Writes the Word evidence report and the review files |
| [`run-all-asa-fcr-steps.py`](#run-all-asa-fcr-stepspy) | Runs all the steps above for one FCR on one ASA |
| [`fcr-inbox-poll.py`](#fcr-inbox-pollpy) | Processes every new FCR dropped in the inbox folder (the timer job) |
| [`fcr-intake-plan.py`](#fcr-intake-planpy) | Analyses one FCR from a portal upload or a stored intake (the portal job) |

### NetBox and IPAM

| Script | What it does in one line |
| --- | --- |
| [`netbox-ipam-sync.py`](#netbox-ipam-syncpy) | Writes a firewall's interfaces, addresses, networks, VLANs and zones into NetBox |
| [`netbox-ip-address-check.py`](#netbox-ip-address-checkpy) | Says which data centre, firewall and DMZ an address lives in |
| [`netbox-devices-sync.py`](#netbox-devices-syncpy) | Reads every inventory device and updates NetBox from it (the timer job) |
| [`netbox-device-inventory-export.py`](#netbox-device-inventory-exportpy) | Builds the backup inventory from NetBox and `devices.toml`; `--apply` loads it into GAI |

### Configuration history and drift

| Script | What it does in one line |
| --- | --- |
| [`device-config-diff.py`](#device-config-diffpy) | Shows what changed between two stored versions of a device's configuration |
| [`device-drift-evidence-report.py`](#device-drift-evidence-reportpy) | Writes the audit report: every change, its FCR or resolution, backup coverage |
| [`device-drift-resolve.py`](#device-drift-resolvepy) | Records why an unexpected change happened (FCR, expected, or reverted) |
| [`device-config-retention-apply.py`](#device-config-retention-applypy) | Removes old stored versions under the retention policy (preview by default) |

### Audit, run history and Jira

| Script | What it does in one line |
| --- | --- |
| [`gai-audit-chain-verify.py`](#gai-audit-chain-verifypy) | Proves the audit log has not been changed or cut short |
| [`gai-run-history-import.py`](#gai-run-history-importpy) | Loads old FCR run folders into the portal's run history |
| [`jira-connection-check.py`](#jira-connection-checkpy) | Tests the Jira Cloud connection, project, fields, JQL and permissions |
| [`jira-fields-collect.py`](#jira-fields-collectpy) | Lists Jira fields, issue types and statuses for the field mapping |

### Recording test fixtures

| Script | What it does in one line |
| --- | --- |
| [`asa-command-outputs-record.py`](#asa-command-outputs-recordpy) | Records sanitized ASA outputs that the `--replay` option can play back |
| [`fmc-api-responses-record.py`](#fmc-api-responses-recordpy) | Records sanitized FMC API answers as test fixtures |

The one-line index with "Run it when" for each script is in
[docs/scripts/README.md](../scripts/README.md).

---

## 3. The recommended order

This order matches [docs/scripts/README.md](../scripts/README.md). Steps marked *(timer)* also run
by themselves on a GAI server.

**Once, when you add devices:**

1. `netbox-device-inventory-export.py`: dry run, then `--apply`
   ([guide 10](10-add-devices-for-backup.md)). This tells GAI which devices to back up.
2. `asa-firewall-login-check.py` (ASA) or a per-platform backup with `--dry-run`, then without it:
   proves the login and the host key work.
3. `netbox-devices-sync.py` *(timer, every 30 minutes)*: fills NetBox with each firewall's networks.
   It calls `asa-firewall-config-collect.py` and `netbox-ipam-sync.py` for you.

**Backups and evidence (daily or on demand):**

4. `device-backups-run.py` *(portal schedules)*, or a per-platform `*-config-backup.py` for one device.
5. `device-show-commands-run.py` for operational snapshots.
6. `fmc-policy-config-backup.py` and `fmc-system-backup-check.py` for FMC.
7. `device-config-diff.py` to see a change, then `device-drift-resolve.py` to close it.
8. `device-drift-evidence-report.py` for auditors.
9. `device-config-retention-apply.py`: preview first, then `--execute`.
10. `gai-audit-chain-verify.py` *(timer, daily 03:15)*.

**An FCR, by hand (the same steps the portal and the inbox run):**

| # | Script | Step |
| --- | --- | --- |
| 1 | `fcr-word-intent-import.py` | Read the Word form into `intent.json` |
| 2 | `fcr-destinations-check.py` | Resolve names; internal, our public range, or internet |
| 3 | `fcr-intent-validate.py` | Check the request |
| 4 | `asa-firewall-login-check.py` | Log in to the ASA |
| 5 | `asa-firewall-config-collect.py` | Read the ASA into a discovery file |
| 6 | `netbox-ipam-sync.py`, `netbox-ip-address-check.py` | Keep NetBox current; find where each address lives |
| 7 | `asa-fcr-coverage-check.py` | Per flow: allowed already? which rule? |
| 8 | `asa-packet-tracer-validate.py` | Per flow: does the ASA agree? |
| 9 | `asa-change-commands-generate.py` | One configuration for the whole FCR, with rollback |
| 10 | `fcr-reviewer-pack-export.py` | The evidence report for the approver |

`run-all-asa-fcr-steps.py` runs steps 1 to 10 for one ASA. `fcr-inbox-poll.py` (timer, every
minute) and `fcr-intake-plan.py` (portal) run it on every ASA on the path. Applying the approved
change is done by an engineer; GAI has no apply script in this release.

---

## 4. Run a script inside the GAI containers

On a GAI server, the portal runs scripts in the **worker** container (`gai-worker-1`). The worker
has the database connection (`gai_worker`), OpenBao, NetBox (`http://netbox:8080`), the inventory
(`/etc/gai-jobs/devices.toml`) and the SSH host keys already set. Running a script there gives
exactly the result the portal would get. Use it when a portal action fails and you want to repeat
it by hand.

```bash
sudo docker exec gai-worker-1 python /app/scripts/ios-config-backup.py --help
```

- **Purpose (plain words):** `docker exec` runs one command inside a container that is already
  running. `gai-worker-1` is the worker container. Inside it, GAI's scripts live in `/app/scripts`
  and its Python is simply `python`. `sudo` is needed because Docker is managed by root.
- **Expected output:** `usage: ios-config-backup.py [-h] [--dry-run] [--json] [--device NAME] [-v] ...`
- **If it fails:** `No such container: gai-worker-1` means the stack is not running or uses
  another name. Run `sudo docker ps --format '{{.Names}}' | grep worker` to see the name, and
  `sudo gaictl status` to check the stack. `permission denied ... docker.sock` means you left out
  `sudo`.

A dry run inside the worker (tested on the lab VM on 2026-12-31):

```bash
sudo docker exec gai-worker-1 python /app/scripts/ios-config-backup.py \
  --host 192.0.2.21 --platform iosxe --cred-ref ios-ro --dry-run --json
```

- **Purpose (plain words):** shows what the worker would run for this switch, without connecting.
- **Expected output:**
  ```json
  {
    "collector": "ios-config-backup",
    "results": [
      {
        "device": "192.0.2.21",
        "status": "ok",
        "changes": [
          "would run `show running-config`",
          "would run `show startup-config`",
          "would run `show version`",
          "would run `show inventory`"
        ],
        "error": null
      }
    ],
    "cancelled": false
  }
  ```
- **If it fails:** see section 5.

Things to know about the container:

- **No test fixtures.** The worker image holds only `gai/`, `scripts/` and `fwexpert/`, so the
  `--replay tests/fixtures/...` examples do not work inside it. Run them in a clone.
- **Credentials come from OpenBao.** Inside the worker, `GAI_SECRETS_BACKEND=openbao`, so
  `--cred-ref ios-ro` reads `secret/data/gai/creds/ios-ro`. Store it with
  `sudo gaictl cred-put ios-ro` first.
- **Where the files go.** `/var/lib/gai-jobs/output`, `/var/lib/gai-jobs/configs` and
  `/var/lib/gai-jobs/ssh` inside the container are the same folders on the server. Write outputs
  there, for example `--output /var/lib/gai-jobs/output/manual/ios-backups`. A path anywhere else
  (`/tmp`, `/app`) is lost when the container restarts.
- **The worker runs as user `gai`.** It can write only to those folders. The inventory and uploads
  are read-only.
- **Use `-i` for scripts that read standard input.** None of the scripts in this guide do, so plain
  `docker exec` is enough.
- **Long runs.** `docker exec` stops when you close the terminal. For a fleet-wide run, start it
  from the portal, or run `sudo docker exec gai-worker-1 ...` inside `tmux` or `screen`.

One more container command exists for a single job: `sudo gaictl run-history-import [--dry-run]`.
It starts a short-lived worker container and runs `gai-run-history-import.py` for you
([guide 08](08-operate-the-portal.md)).

---

## 5. Errors every script can print

These messages come from the shared code, so any script that connects to a device, reads a
credential or opens the database can print them. They are listed once here. Each script's own
troubleshooting table lists only its own messages. Most messages below were produced on the lab VM
on 2026-12-31. The ones marked *(from source)* were read from the code, because producing them
needs a real device or a broken OpenBao.

| Message (last line, or `error` in JSON) | What it means | What to do |
| --- | --- | --- |
| `Credential 'ios-ro' not found in environment (expected GAI_CRED_IOS_RO_USERNAME and GAI_CRED_IOS_RO_PASSWORD)` | The credential reference is not loaded. | Export both variables (section 1), or load `jobs.env`. With OpenBao, store it: `sudo gaictl cred-put ios-ro`. |
| `Credential 'ios-ro' not found in OpenBao` *(from source)* | OpenBao has no secret with that name. | `sudo gaictl cred-list` shows the names stored; store the missing one with `sudo gaictl cred-put ios-ro`. |
| `OpenBao is sealed or down (status 503) when retrieving '...'` *(from source)* | OpenBao is sealed (after a reboot) or stopped. | `sudo gaictl unseal`, then `sudo gaictl status`. |
| `Permission denied (status 403) accessing credential '...' in OpenBao` / `OpenBao token file '...' does not exist or is not a file` *(from source)* | The OpenBao token GAI uses is missing, expired or not allowed to read that path. | `sudo gaictl start` renders the tokens in `/run/gai` again; check `BAO_TOKEN_FILE`. |
| `Invalid credential reference 'Asa Lab': use lowercase letters, digits, '-' and '_' only` | The reference has capitals, spaces or other characters. | Use a name such as `asa-lab`. |
| `Credential reference (cred_ref) is required to connect to 192.0.2.21` / `--cred-ref is required for a live ASA` | No `--cred-ref` was given, and the inventory has none for this device. | Add `--cred-ref`, or `cred_ref = "..."` in the inventory. With `--replay` no credential is needed. |
| `SSH connection to 192.0.2.21:22 failed (NetmikoAuthenticationException): Authentication to device failed. Common causes of this problem are: 1. Invalid username and password ...` *(from source)* | **Wrong username or password** (or the account is locked, or AAA refused it). | Log in by hand with the same user to confirm, fix the credential (`sudo gaictl cred-put <ref>` or the `GAI_CRED_...` variables), and check the device's AAA logs. |
| `SSH connection to 127.0.0.1:22 failed (HostKeyChangedError): SSH host key changed for 127.0.0.1:22 (entry '127.0.0.1'). Server presented ssh-ed25519 key with fingerprint SHA256:... Refusing to connect in case the device address is spoofed. If the device was legitimately replaced or re-keyed, verify SHA256:... on the device console and remove the old key with: sudo gaictl ssh-key-forget 127.0.0.1` | **Host key changed.** The device presents a different SSH key from the one GAI saved. That happens after a device replacement or a new key, or if something is pretending to be the device. | Do **not** just remove the key. Check the fingerprint on the device console (`show crypto key mypubkey rsa` or the platform's equivalent), then run the `gaictl ssh-key-forget` command from the message and connect again ([guide 11](11-device-backups.md#check-before-forgetting-a-changed-host-key)). |
| `... (UnknownHostKeyError): Unknown SSH host key for 127.0.0.1:22 (entry '127.0.0.1') in <file> (mode=strict). Server presented ssh-ed25519 key with fingerprint SHA256:... Compare ... on the device console before trusting it, then record the key in <file> (or temporarily use GAI_SSH_HOST_KEY_MODE=tofu).` | Strict mode is on, and this device's key is not recorded yet. | Compare the fingerprint on the console, then add the key to the file, or connect once with `GAI_SSH_HOST_KEY_MODE=tofu`. |
| `Invalid GAI_SSH_HOST_KEY_MODE 'paranoid': expected 'tofu' or 'strict'` | A typing mistake in the setting. | Set `GAI_SSH_HOST_KEY_MODE=tofu` or `strict`. |
| `SSH connection to 192.0.2.21:22 failed (TimeoutError): timed out` (`DriverTimeoutError`), or `SSH to 192.0.2.10:22 failed: TimeoutError: timed out` (ASA FCR scripts), with `Connect timeout to ... retrying (1/2)` on standard error | **Unreachable or timeout.** Nothing answered within the connect timeout: wrong address, routing, an ACL or firewall in between, or SSH is disabled on the device. | From the same machine, check `ping 192.0.2.21` and `nc -vz 192.0.2.21 22`. Check the management ACL (`ssh` / `ip ssh` / `ssh <net> <nameif>` on ASA) allows the GAI server. For a slow link, raise `GAI_DRIVER_CONNECT_TIMEOUT_S`. |
| `SSH connection to 127.0.0.1:2 failed (ConnectionRefusedError): [Errno 111] Connection refused` | The address answered, but nothing listens on that SSH port. | Check `--port` (default 22), and that SSH is enabled on the device. |
| `Device ... exceeded total per-device timeout of 600s` *(from source)* | The device answered, but the whole session took longer than allowed. | Raise `GAI_DRIVER_DEVICE_TIMEOUT_S` for very large configurations, or check that the device's CPU is not busy. |
| `Refused: 'configure terminal' is not an allowed read-only command for ios` | **Command refused as not read-only.** Only `show ...` and `dir ...` are allowed (plus `more system:running-config` on ASA, and `packet-tracer` in the ASA FCR scripts). GAI refuses before it connects. | Use a show command. This check cannot be turned off. |
| `Refused: forbidden output pipe target 'redirect'` / `Refused: forbidden keyword 'copy' in command` / `Refused: command chaining (;) and file redirection (<, >) are not allowed` | The command starts with `show` but would write a file, or contains a forbidden word (`conf`, `configure`, `write`, `copy`, `delete`, `erase`, `reload`, `debug`, `clear`) anywhere, even in an `include` filter. | Remove the pipe or the word. For example `show running-config \| include copy` is refused; use `show running-config` and search the saved file. |
| `PermissionError: [Errno 13] Permission denied: '<folder>'` | **The output folder is not writable** by your user (or by `gai` inside the worker). | Choose a folder you own (`--output output/...` in a clone), or fix the owner: on a server the GAI folders belong to group `gai` (`ls -ld <folder>`). |
| `GAI_DATABASE_URL is not set` | The script needs the database and has no connection string. | Load it as in [guide 11](11-device-backups.md), or give `--database-url`. |
| `connection failed: connection to server at "127.0.0.1", port 5432 failed: Connection refused ...` | **The database is not reachable.** PostgreSQL is stopped, or the address or port is wrong. | `sudo gaictl status` (is `postgres` healthy?), and check the host and port in `GAI_DATABASE_URL`. |
| `connection failed: ... FATAL:  password authentication failed for user "gai_worker"` | The database password in the URL is wrong. | Load it again with `$(sudo gaictl secret GAI_WORKER_DB_PASSWORD)`. Never type it on the command line. |
| `/home/<you>/x.toml does not exist` (or `... does not exist: copy deploy/devices.example.toml there and list your devices`) / `No inventory found; specify --host/--platform or configure devices.toml` | No inventory file at the path (or `GAI_DEVICES`). | Create it from `deploy/devices.example.toml` (section 1), or use `--host`. |
| `<file> is not valid TOML: Expected ']]' at the end of an array declaration (at line 1, column 9)` / `<file>: device ('site',): Field required` | The inventory file has a typing mistake, or a device block lacks `host`, `site` or `cred_ref`. | Fix the line named. Every `[[device]]` needs `host`, `site` and `cred_ref`. |
| `Device 'sw-acc-01' not found in inventory` | `--device` names a device the inventory does not list (by `name` or `host`). | Check spelling, or `GAI_DEVICES`, which may point at another file. |
| `No recorded output for 'show ip interface brief' (expected .../show_ip_interface_brief.txt)` | A replay run asked for a command the fixture folder does not have. | Use only recorded commands, or record them (section 15). |
| `Recorded-output folder /nonexistent does not exist` | `--replay` points at a missing folder. | Check the path; paths are relative to the folder you run from. |
| `skipped_busy` with `held by ...` | Another backup, show run or FCR job holds this device's lock. | Wait for it to finish and run again for that device. This counts as success for the exit code. |
| `GAI_SECRETS_BACKEND must be 'openbao' or 'env', not 'vault'` | A typing mistake in the setting. | Set `env` or `openbao`. |
| `(CANCELLED)` after the collector name, and `Execution cancelled: Process received SIGINT` | You pressed Ctrl+C, or the job was stopped (SIGTERM). Every session was closed and every lock released. | Run it again when ready. Exit code is `1`. |

---
## 6. Backups: one device at a time

The five `*-config-backup.py` scripts back up a device into plain files in a folder you choose
(`--output`). They are the quickest way to save one device's configuration by hand. For versioned
history in GAI's database (diffs, drift, retention), use `device-backups-run.py` (section 8)
instead. It calls the same code.

What all five have in common:

- **Changes devices:** no. They send only the fixed show commands listed for each platform, plus
  the paging command (`terminal length 0`, `terminal pager 0` or `no cli session paging enable`).
- **Reads:** the device over SSH (or a `--replay` folder), the inventory for `--device`, and the
  credential.
- **Writes:** only under `--output`, one folder per device. Without `--output` the script still
  logs in and reports the SHA-256 of each artefact, but saves nothing.
- **Masking:** passwords, secrets, keys and SNMP communities are replaced **before** anything is
  written, for example `enable secret 9 <masked sha256:e760d04d>`. The short hash lets you see
  that a secret changed without storing it.
- **Database:** none needed. If `GAI_DATABASE_URL` is set and the run is live, the script holds the
  device's lock while it is connected, so two jobs never log in at once.
- **Platform check:** after login the script reads `show version`. If the device is not the
  platform you said (`--platform` or the inventory), the device is `skipped` with
  `platform_mismatch`, and nothing is saved.

What one device folder holds:

| File | What it is |
| --- | --- |
| `running.txt`, `startup.txt`, `version.txt`, `inventory.txt`, `failover.txt` | The masked raw output of each command (which files depends on the platform) |
| `*.normalised.txt` | The same with volatile lines removed (timestamps, `Cryptochecksum`, uptime), so two backups of an unchanged device are identical |
| `manifest.json` | Device, host, platform, detected OS (`os_info`), and per artefact the command, file names, collection time and the SHA-256 of the raw and normalised text. ASA and FTD add the failover state. |

### `ios-config-backup.py`

**What it does:** backs up Cisco IOS and IOS-XE switches and routers: `show running-config`,
`show startup-config`, `show version` and `show inventory`. **Changes devices:** no.

**Before you start:** the device answers SSH from this machine, a read-only user exists on it
(privilege 15 or a role that may run `show running-config`), and its credential is loaded. For
`--device`, the device is in the inventory with platform `cisco-ios` or `cisco-iosxe`.

**Step by step**

1. Try it with no device, from the recorded Catalyst 9300 fixture:

   ```bash
   scripts/ios-config-backup.py --host sw-acc-01.example.com --platform iosxe \
     --replay tests/fixtures/ios/cat9300-access --output output/ios-backups
   ```

   - **Purpose (plain words):** runs the whole backup against recorded outputs instead of a live
     switch and saves the masked files in `output/ios-backups/sw-acc-01.example.com/`.
   - **Expected output:**
     ```text
     Collector : ios-config-backup
     DEVICE                    STATUS     CHANGES                             ERROR
     -------------------------------------------------------------------------------------
     sw-acc-01.example.com     ok         running:5601ae4f, startup:09b5d4b8, version:1c129630, inventory:987b375b, saved <repo>/output/ios-backups/sw-acc-01.example.com -
     ```
     `running:5601ae4f` is the start of the normalised configuration's SHA-256. `<repo>` stands
     for the full path of your clone. Look at the masking with
     `grep -n secret output/ios-backups/sw-acc-01.example.com/running.txt`:
     `enable secret 9 <masked sha256:e760d04d>`.
   - **If it fails:** `Recorded-output folder ... does not exist`: run it from the repository
     root.

2. Plan a live backup of one switch, without connecting:

   ```bash
   scripts/ios-config-backup.py --host 192.0.2.21 --platform iosxe --cred-ref ios-ro --dry-run
   ```

   - **Purpose (plain words):** confirms the options are right and lists the commands that would
     run. No login, no files.
   - **Expected output:**
     ``192.0.2.21  ok  would run `show running-config`, would run `show startup-config`, would run `show version`, would run `show inventory` -``
   - **If it fails:** `--platform (ios or iosxe) is required when using --host`: add
     `--platform`.

3. Back up the switch for real *(Not run for this guide: needs a live switch)*:

   ```bash
   scripts/ios-config-backup.py --host 192.0.2.21 --platform iosxe --cred-ref ios-ro \
     --output output/ios-backups --json
   ```

   - **Purpose (plain words):** logs in with the `ios-ro` credential, runs the four commands,
     masks the secrets and saves the files. `--json` prints the result as JSON.
   - **Expected output:** one result with `"status": "ok"` and `"changes": ["running:...",
     "startup:...", "version:...", "inventory:...", "saved .../output/ios-backups/192.0.2.21"]`.
     The first connection to a new device also logs
     `Trusting SSH host key on first use (TOFU) for 192.0.2.21:22 (...)`.
   - **If it fails:** see section 5 (wrong password, host key, timeout).

4. Back up several inventory devices by name (here with the replay inventory from section 1):

   ```bash
   export GAI_DEVICES=~/gai-replay-devices.toml
   scripts/ios-config-backup.py --device sw-acc-01 --device sw-core-01 --device n9k-core-01 \
     --output output/inv-backups
   ```

   - **Purpose (plain words):** backs up each named device with its own address, credential and
     platform from the inventory. A device of another platform is skipped, not failed.
   - **Expected output:**
     ```text
     n9k-core-01               skipped    not an IOS/IOS-XE device (platform=cisco-nxos) -
     sw-acc-01                 ok         running:5601ae4f, startup:09b5d4b8, version:1c129630, inventory:987b375b, saved <repo>/output/inv-backups/sw-acc-01 -
     sw-core-01                skipped    platform_mismatch: Expected platform 'iosxe', detected 'ios' -
     ```
     Exit code `0`: skipped devices are not failures.
   - **If it fails:** `Device 'sw-acc-01' not found in inventory`: `GAI_DEVICES` is not set in
     this shell.

**Options**

| Option | What it does |
| --- | --- |
| `--host HOST` | The device's management address or DNS name. Use it for one device that may not be in the inventory. |
| `--platform {ios,iosxe}` | Required with `--host`. With `--device` it overrides the inventory's platform. |
| `--port PORT` | SSH port (default 22). |
| `--cred-ref REF` | Credential reference for the SSH login. With `--device`, the inventory's `cred_ref` is used when this is not given. |
| `--transport {ssh,telnet}` | IOS / IOS-XE only. `telnet` for lab switches without SSH: needs `GAI_ALLOW_TELNET=1`, uses port 23 unless `--port` is given, and logs an INSECURE warning. Default: the inventory's `transport`, else `ssh`. See guide 10, 'Telnet-only devices'. |
| `--enable-ref REF` | Credential whose password is the enable secret, only if the user does not land in privileged mode. |
| `--inventory FILE` | Inventory file (default `GAI_DEVICES` or `~/.config/gai/devices.toml`). |
| `--replay DIR` | Answer from recorded outputs in `DIR` instead of SSH. With several `--device`, GAI uses `DIR/<device name>/` when that folder exists. |
| `--output DIR` | Folder to save the files under, one sub-folder per device. |
| `--device NAME` | (Standard option.) Back up this inventory device; repeat it for several. With `--host`, one `--device` only renames the result. |

**Exit codes and files:** `0` all backed up or skipped, `1` all failed, `2` some failed. Files:
`<output>/<device>/` as in the table at the start of this section, masked, UTF-8 text plus
`manifest.json`.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `--platform (ios or iosxe) is required when using --host` | Add `--platform ios` or `--platform iosxe`. |
| `Unsupported platform 'nxos'; expected ios or iosxe` | Use the matching script (`nxos-config-backup.py`). |
| `Cannot pass multiple --device names together with --host` | Use either `--host` for one device, or `--device` (repeatable) for inventory devices. |
| `Specify --host with --platform, or at least one --device NAME` | You gave neither. |
| `not an IOS/IOS-XE device (platform=cisco-nxos)` (skipped) | The inventory says another platform; use that platform's script. |
| `platform_mismatch: Expected platform 'iosxe', detected 'ios'` (skipped) | `show version` says the device runs something else. Correct the inventory (or NetBox) platform, or pass `--platform ios`. |
| `Refused unsafe device output directory for '...'` | The device name would make a folder outside `--output` (for example it contains `/` or `..`). Rename the device. |
| Others | Section 5. |

### `nxos-config-backup.py`

**What it does:** backs up Cisco Nexus switches: `show running-config`, `show startup-config`,
`show version` and `show inventory`. Each VDC is a separate device with its own management
address; the script never runs `switchto vdc`. **Changes devices:** no.

**Before you start:** as for IOS, with inventory platform `cisco-nxos`. `--platform` is optional
(the only choice is `nxos`).

**Step by step**

1. Replay a recorded Nexus core switch:

   ```bash
   scripts/nxos-config-backup.py --host n9k-core-01.example.com --platform nxos \
     --replay tests/fixtures/nxos/n9k-core-01 --output output/nxos-backups
   ```

   - **Purpose (plain words):** a full backup from recorded outputs, saved under
     `output/nxos-backups/n9k-core-01.example.com/`.
   - **Expected output:**
     `n9k-core-01.example.com   ok   running:5665c72e, startup:5665c72e, version:284baceb, inventory:01eb5062, saved <repo>/output/nxos-backups/n9k-core-01.example.com -`.
     The running and startup hashes are the same, which means the startup configuration is saved.
   - **If it fails:** run from the repository root.

2. Dry run by inventory name:

   ```bash
   scripts/nxos-config-backup.py --device n9k-core-01 --dry-run --json
   ```

   - **Purpose (plain words):** lists the commands for the inventory device `n9k-core-01`.
   - **Expected output:** `"status": "ok"`, with ``"would run `show running-config`"`` and the
     other three commands.
   - **If it fails:** `Device 'n9k-core-01' not found in inventory`: set `GAI_DEVICES`.

3. Live *(Not run: needs a live Nexus)*:
   `scripts/nxos-config-backup.py --host 192.0.2.31 --cred-ref nxos-ro --output output/nxos-backups`.
   Expected: as in example 1, with the device's real hashes. If it fails, see section 5.

**Options, exit codes, files and troubleshooting:** as for
[`ios-config-backup.py`](#ios-config-backuppy), except `--platform` accepts only `nxos` and is
optional, and the skip message is `not an NX-OS device (platform=...)`.

### `onyx-config-backup.py`

**What it does:** backs up Mellanox / NVIDIA Onyx switches: `show running-config`,
`show version` and `show inventory`. Onyx has no separate startup configuration in this scope.
A Cumulus Linux switch is detected at login and reported `unsupported` (no driver yet).
**Changes devices:** no. On Onyx, GAI enters `enable` mode after login, because Onyx needs it for
`show running-config`.

**Before you start:** as for IOS, with inventory platform `mellanox-onyx`.

**Step by step**

1. Replay a recorded SN2700 leaf:

   ```bash
   scripts/onyx-config-backup.py --host sn2700-leaf-01.example.com --platform onyx \
     --replay tests/fixtures/onyx/sn2700-leaf-01 --output output/onyx-backups
   ```

   - **Purpose (plain words):** a full Onyx backup from recorded outputs.
   - **Expected output:**
     `sn2700-leaf-01.example.com ok   running:c0d12f8d, version:356e0f4e, inventory:66fba7b8, saved <repo>/output/onyx-backups/sn2700-leaf-01.example.com -`
   - **If it fails:** run from the repository root.

2. See what happens with a Cumulus switch:

   ```bash
   scripts/onyx-config-backup.py --host leaf-cl.example.com \
     --replay tests/fixtures/onyx/cumulus-unsupported --output output/onyx-backups
   ```

   - **Purpose (plain words):** shows that GAI recognises Cumulus Linux and skips it instead of
     saving the wrong thing.
   - **Expected output:**
     `leaf-cl.example.com  skipped  unsupported: Cumulus Linux: no driver yet (expected onyx) -`,
     exit code `0`.
   - **If it fails:** nothing to fix; Cumulus support comes in a later release.

3. Live *(Not run: needs a live Onyx switch)*:
   `scripts/onyx-config-backup.py --host 192.0.2.41 --cred-ref onyx-ro --output output/onyx-backups --json`.

**Options, exit codes, files and troubleshooting:** as for
[`ios-config-backup.py`](#ios-config-backuppy), with `--platform onyx` only. Extra message:
`unsupported: Cumulus Linux: no driver yet` (skipped) means the device is Cumulus.

### `asa-config-backup.py`

**What it does:** backs up a Cisco ASA or one ASA security context: `show running-config`,
`show version` and `show failover`. It records the failover state (`Active` or `Standby`, primary
or secondary, the peer's state) in the manifest. Each context is backed up through its own
management address; the script never runs `changeto`. **Changes devices:** no. Every command
passes two read-only checks.

`show running-config` on an ASA shows passwords as `*****`. To keep the real (then masked) secret
hashes, set `GAI_ASA_BACKUP_UNMASKED=1`. The script then runs `more system:running-config`, and
falls back to `show running-config` if the user may not run it. GAI masks real secrets and leaves
`*****` as it is.

**Before you start:** as for IOS, with inventory platform `cisco-asa`. If the user does not land in
privileged mode, give `--enable-ref`.

**Step by step**

1. Replay a recorded failover pair member:

   ```bash
   scripts/asa-config-backup.py --host fw-edge-01.example.com --platform asa \
     --replay tests/fixtures/asa/asa-edge-01 --output output/asa-backups
   ```

   - **Purpose (plain words):** a full ASA backup from recorded outputs.
   - **Expected output:**
     `fw-edge-01.example.com    ok   running:cf41780d, version:bb9f6b59, failover:d899bfff, saved <repo>/output/asa-backups/fw-edge-01.example.com -`.
     The manifest's `metadata` shows `"failover_state": "Active", "failover_role": "Primary",
     "failover_peer_state": "Standby Ready"` and `"running_config_command": "show running-config"`.
   - **If it fails:** run from the repository root.

2. The same with the unmasked source:

   ```bash
   GAI_ASA_BACKUP_UNMASKED=1 scripts/asa-config-backup.py --host fw-edge-01.example.com \
     --replay tests/fixtures/asa/asa-edge-01 --output output/asa-backups2 --json
   ```

   - **Purpose (plain words):** `GAI_ASA_BACKUP_UNMASKED=1` in front of the command sets the option
     for this one run. The running configuration then comes from `more system:running-config`.
   - **Expected output:** `"running:931898f6"` (a different hash, because the source text differs),
     `"version:bb9f6b59"`, `"failover:d899bfff"`.
   - **If it fails:** on a live ASA, a user without the right privilege falls back to
     `show running-config`. That is not an error.

3. Plan two inventory firewalls *(dry run)*:
   `scripts/asa-config-backup.py --device fw-edge-01 --device fw-ctx-prod --dry-run --json`. With
   your own inventory, the expected output is ``would run `show running-config` ``,
   ``would run `show version` `` and ``would run `show failover` `` for each.

4. Live *(Not run: needs a live ASA)*:
   `scripts/asa-config-backup.py --host 192.0.2.10 --cred-ref asa-lab --enable-ref asa-enable --output output/asa-backups`.

**Options, exit codes, files and troubleshooting:** as for
[`ios-config-backup.py`](#ios-config-backuppy), with `--platform asa` only. Files: `running.txt`,
`version.txt`, `failover.txt`, their `.normalised.txt` copies and `manifest.json`. Extra message:
`not an ASA device (platform=...)` (skipped).

### `ftd-config-backup.py`

**What it does:** backs up a Cisco FTD unit from its CLISH prompt (`>`): `show running-config`,
`show version` and `show failover`, with the failover state in the manifest. Each unit of an HA
pair is a separate device. The script never enters `expert`, `system support`, `configure`,
`diagnostic-cli` or `enable`. **Changes devices:** no. (The FMC's policy is backed up by
`fmc-policy-config-backup.py`, section 9.)

**Before you start:** as for IOS, with inventory platform `cisco-ftd`. FTD has no enable step, so
`--enable-ref` is ignored.

**Step by step**

1. Replay the recorded primary unit:

   ```bash
   scripts/ftd-config-backup.py --host ftd-dc1-pri.example.com --platform ftd \
     --replay tests/fixtures/ftd/ftd-ha-pri --output output/ftd-backups
   ```

   - **Purpose (plain words):** a full FTD backup from recorded CLISH outputs.
   - **Expected output:**
     `ftd-dc1-pri.example.com   ok   running:7334969f, version:b3c9638b, failover:6f1d9b46, saved <repo>/output/ftd-backups/ftd-dc1-pri.example.com -`.
     The manifest shows `"failover_state": "Active", "failover_role": "Primary"`.
   - **If it fails:** run from the repository root.

2. Both units by name *(dry run)*:
   `scripts/ftd-config-backup.py --device ftd-dc1-pri --device ftd-dc1-sec --dry-run --json`.
   With the replay inventory from section 1, only `ftd-dc1-pri` exists, so `ftd-dc1-sec` is
   reported `Device 'ftd-dc1-sec' not found in inventory` and the exit code is `2`.

3. Live *(Not run: needs a live FTD)*:
   `scripts/ftd-config-backup.py --host 192.0.2.51 --cred-ref ftd-ro --output output/ftd-backups --json`.

**Options, exit codes, files and troubleshooting:** as for
[`ios-config-backup.py`](#ios-config-backuppy), with `--platform ftd` only and no enable step.
Files: `running.txt`, `version.txt`, `failover.txt`, their normalised copies and `manifest.json`.

---

## 7. Show commands: one device at a time

The five `*-show-commands-run.py` scripts run show commands you choose and save the masked output.
They are for "collect these outputs from that switch now". For a named set across many devices,
stored in GAI's history, use `device-show-commands-run.py` (section 8).

What all five have in common:

- **Changes devices:** no. Every command is checked **before** the script connects. Only `show ...`
  and `dir ...` are accepted; ASA also accepts `more system:running-config`. Pipes that write
  (`| redirect`, `| tee`, `| append`, `| save`, `| email`), `;`, `<`, `>`, and the words `conf`,
  `configure`, `write`, `copy`, `delete`, `erase`, `reload`, `debug` and `clear` are refused
  anywhere in the command. If one command is refused, nothing runs at all.
- **Where commands come from:** `--command "show version"` (repeatable), and/or `--command-set FILE`.
  The set file is either a text file with one command per line (lines starting with `#` are
  comments), a JSON list (or `{"commands": [...]}`), or the same in YAML.
- **Writes:** under `--output`, one folder per device: one masked text file per command
  (`show version` becomes `show_version.txt`) and `manifest.json` with each command, its file name
  and the SHA-256 of the normalised output. Secrets are masked before anything is written.
- **Database and platform check:** as for the backups (section 6). If a replay folder has no
  `show_version.txt`, the platform check is skipped.

**Command-set files.** The repository has a small example set per platform in
`docs/examples/command-sets/` (`ios-baseline.txt`, `nxos-baseline.txt`, `onyx-baseline.txt`,
`asa-baseline.txt`, `ftd-baseline.txt`); the `--help` examples use them and work with the replay
fixtures. For your own set, write one read-only command per line:

```bash
printf '# my baseline\nshow version\nshow inventory\n' > baseline.txt
```

- **Purpose (plain words):** writes a two-command set file in the current folder.
- **Expected output:** none. `cat baseline.txt` shows the three lines.
- **If it fails:** `Permission denied`: write it in a folder you own, for example your home folder,
  and give its full path.

### `ios-show-commands-run.py`

**What it does:** runs read-only show commands on IOS and IOS-XE devices and saves the masked
outputs. **Changes devices:** no.

**Before you start:** as for [`ios-config-backup.py`](#ios-config-backuppy), plus at least one
`--command` or a `--command-set` file.

**Step by step**

1. Replay a command set:

   ```bash
   scripts/ios-show-commands-run.py --host sw-acc-01.example.com --platform iosxe \
     --replay tests/fixtures/ios/cat9300-access --command-set docs/examples/command-sets/ios-baseline.txt --output output/ios-show
   ```

   - **Purpose (plain words):** runs the two commands from the example set against recorded outputs
     and saves them.
   - **Expected output:**
     `sw-acc-01.example.com   ok   show version (08883b69), show inventory (987b375b), saved <repo>/output/ios-show/sw-acc-01.example.com -`.
     The folder holds `show_version.txt`, `show_inventory.txt` and `manifest.json`.
   - **If it fails:** `Command set file baseline.txt does not exist`: create it first (above), or
     give its full path.

2. See a refused command (nothing connects):

   ```bash
   scripts/ios-show-commands-run.py --host sw-acc-01.example.com --platform iosxe \
     --replay tests/fixtures/ios/cat9300-access --command "configure terminal" --json
   ```

   - **Purpose (plain words):** proves the read-only check. GAI refuses the command before any
     connection.
   - **Expected output:** exit code `1` and
     `"device": "show-commands", "status": "failed", "error": "Refused: 'configure terminal' is not an allowed read-only command for ios"`.
   - **If it fails:** there is nothing to fix; use show commands only.

3. Dry run with two inline commands:

   ```bash
   scripts/ios-show-commands-run.py --host 192.0.2.21 --platform iosxe --cred-ref ios-ro \
     --command "show version" --command "show ip interface brief" --dry-run
   ```

   - **Purpose (plain words):** checks both commands and lists them, without connecting.
   - **Expected output:** ``192.0.2.21  ok  would run `show version`, would run `show ip interface brief` -``.
   - **If it fails:** a `Refused: ...` message names the command that is not allowed.

4. Live *(Not run: needs a live router)*:
   `scripts/ios-show-commands-run.py --host 192.0.2.1 --platform iosxe --cred-ref ios-ro --command "show version" --command "show ip bgp summary" --output output/ios-show --json`.

**Options**

| Option | What it does |
| --- | --- |
| `--command CMD` | One read-only command; repeat for several. Put it in quotes. |
| `--command-set FILE` | A file of commands (text, `.json`, or `.yml`/`.yaml`). Can be combined with `--command`. |
| `--host`, `--platform {ios,iosxe}`, `--port`, `--transport {ssh,telnet}`, `--cred-ref`, `--enable-ref`, `--inventory`, `--replay`, `--output`, `--device` | As for [`ios-config-backup.py`](#ios-config-backuppy). |

**Exit codes and files:** `0`, `1` or `2` as usual; a refused command is `1` and nothing runs.
Files: `<output>/<device>/<command>.txt` (masked) and `manifest.json`.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `Provide at least one command via --command-set FILE or --command CMD` | Add a command. |
| `Command set file baseline.txt does not exist` | Create the file, or give its full path. |
| `Command set <file> must be a list of strings or {'commands': [...]}` / `... entries must be strings` | The JSON or YAML file has the wrong shape. Use `["show version", "show clock"]`. |
| `Refused: ...` | See section 5. |
| `No recorded output for 'show ip interface brief'` | A replay folder can answer only recorded commands. |
| Others | As for [`ios-config-backup.py`](#ios-config-backuppy) and section 5. |

### `nxos-show-commands-run.py`

**What it does:** runs read-only show commands on Cisco Nexus devices. **Changes devices:** no.

1. Replay:

   ```bash
   scripts/nxos-show-commands-run.py --host n9k-leaf-01.example.com \
     --replay tests/fixtures/nxos/n9k-leaf-01 --command-set docs/examples/command-sets/nxos-baseline.txt --output output/nxos-show
   ```

   - **Purpose (plain words):** runs the set against the recorded leaf switch.
   - **Expected output:**
     `n9k-leaf-01.example.com   ok   show version (70445645), show inventory (2f4fe4f4), saved <repo>/output/nxos-show/n9k-leaf-01.example.com -`
   - **If it fails:** create `baseline.txt` first.

2. A refused VDC switch: `--command "switchto vdc two"` gives
   `Refused: 'switchto vdc two' is not an allowed read-only command for nxos`. Back up each VDC
   through its own address instead.

3. Live *(Not run)*:
   `scripts/nxos-show-commands-run.py --host 192.0.2.31 --cred-ref nxos-ro --command "show version" --command "show vpc" --output output/nxos-show --json`.

**Options, exit codes, files and troubleshooting:** as for
[`ios-show-commands-run.py`](#ios-show-commands-runpy), with `--platform nxos` only (optional).

### `onyx-show-commands-run.py`

**What it does:** runs read-only show commands on Mellanox / NVIDIA Onyx switches; Cumulus switches
are reported `unsupported`. **Changes devices:** no.

1. Replay:

   ```bash
   scripts/onyx-show-commands-run.py --host sn2700-leaf-01.example.com \
     --replay tests/fixtures/onyx/sn2700-leaf-01 --command-set docs/examples/command-sets/onyx-baseline.txt --output output/onyx-show
   ```

   - **Purpose (plain words):** runs the set against the recorded Onyx leaf.
   - **Expected output:**
     `sn2700-leaf-01.example.com ok   show version (42c13403), show inventory (66fba7b8), saved <repo>/output/onyx-show/sn2700-leaf-01.example.com -`
   - **If it fails:** create `baseline.txt` first.

2. Live *(Not run)*:
   `scripts/onyx-show-commands-run.py --host 192.0.2.41 --cred-ref onyx-ro --command "show version" --command "show vlan" --output output/onyx-show --json`.

**Options, exit codes, files and troubleshooting:** as for
[`ios-show-commands-run.py`](#ios-show-commands-runpy), with `--platform onyx` only (optional).

### `asa-show-commands-run.py`

**What it does:** runs read-only show commands on an ASA or ASA context. Each command must pass
both the driver check and the ASA session check. **Changes devices:** no.

Create a firewall set first: `printf 'show version\nshow failover\n' > fw-baseline.txt`.

1. Replay against the recorded context:

   ```bash
   scripts/asa-show-commands-run.py --host fw-ctx-prod.example.com --platform asa \
     --replay tests/fixtures/asa/asa-ctx-prod --command-set fw-baseline.txt --output output/asa-show
   ```

   - **Purpose (plain words):** runs the two commands against the recorded context.
   - **Expected output:**
     `fw-ctx-prod.example.com   ok   show version (82dd1d88), show failover (c3f27a85), saved <repo>/output/asa-show/fw-ctx-prod.example.com -`
   - **If it fails:** create `fw-baseline.txt` first.

2. Refused commands: `--command "changeto context admin"` gives
   `Refused: 'changeto context admin' is not an allowed read-only command for asa`.
   `--command "show running-config | redirect disk0:/x"` gives
   `Refused: forbidden output pipe target 'redirect'`.

3. Live *(Not run)*:
   `scripts/asa-show-commands-run.py --host 192.0.2.10 --cred-ref asa-lab --command "show version" --command "show failover" --output output/asa-show --json`.

**Options, exit codes, files and troubleshooting:** as for
[`ios-show-commands-run.py`](#ios-show-commands-runpy), with `--platform asa` only (optional).

### `ftd-show-commands-run.py`

**What it does:** runs read-only CLISH show commands on an FTD unit. `expert`, `system support`,
`configure`, `diagnostic-cli` and `enable` are refused. **Changes devices:** no.

1. Replay against the recorded primary unit:

   ```bash
   scripts/ftd-show-commands-run.py --host ftd-dc1-pri.example.com \
     --replay tests/fixtures/ftd/ftd-ha-pri --command-set fw-baseline.txt --output output/ftd-show
   ```

   - **Purpose (plain words):** runs the set against recorded CLISH outputs.
   - **Expected output:**
     `ftd-dc1-pri.example.com   ok   show version (1a42e2b9), show failover (aecc21d7), saved <repo>/output/ftd-show/ftd-dc1-pri.example.com -`
   - **If it fails:** create `fw-baseline.txt` first.

2. Refused: `--command expert` gives
   `Refused: 'expert' is not an allowed read-only command for ftd`, and
   `--command "system support diagnostic-cli"` is refused the same way.

3. Live *(Not run)*:
   `scripts/ftd-show-commands-run.py --host 192.0.2.51 --cred-ref ftd-ro --command "show version" --command "show failover" --output output/ftd-show --json`.

**Options, exit codes, files and troubleshooting:** as for
[`ios-show-commands-run.py`](#ios-show-commands-runpy), with `--platform ftd` only (optional).

---
## 8. Backups and show commands across the fleet

These two scripts are what the portal and the backup schedules run. They pick devices by name, by
filter or all at once, back up up to 20 devices at a time (`GAI_BACKUP_PARALLEL`) with at most 4
per site (`GAI_BACKUP_PER_SITE`), and keep each version once, by content.

- **With `GAI_DATABASE_URL` set**, devices come from GAI's database (`gai.devices`, filled by
  `netbox-device-inventory-export.py --apply`), and each run writes `gai.backup_jobs`,
  `gai.backup_job_devices`, `gai.config_versions` (or `gai.show_outputs`) and a run in the
  portal's history.
- **Without it**, devices come from the inventory file, and only files are written. Use this for
  replay tests.
- **Files:** `$GAI_JOBS/configs` (default `/var/lib/gai-jobs/configs`, or `--configs-dir`), as
  `<device>/<kind>/<year>/<sha256>.txt.gz` (normalised) and `<sha256>.raw.txt.gz` (masked raw).
  `<kind>` is `running`, `startup`, `fmc_policy_export` or `show`.

### `device-backups-run.py`

**What it does:** backs up the running and startup configurations (and FMC policy exports) of many
devices at once, into GAI's versioned store. A configuration that has not changed is recorded as
`unchanged`, and no new file is written. **Changes devices:** no.

**Before you start:** devices in the database (`netbox-device-inventory-export.py --apply`, section
11) or in the inventory file. For live devices: credentials in OpenBao (or the environment) and SSH
reachability. [Guide 11](11-device-backups.md#3-run-your-first-backup-portal-and-cli) shows the
portal way.

**Step by step**

1. Back up two replay devices from the inventory file (no database):

   ```bash
   export GAI_DEVICES=~/gai-replay-devices.toml
   unset GAI_DATABASE_URL
   scripts/device-backups-run.py --devices sw-acc-01,asa-edge-01 --configs-dir output/configs
   ```

   - **Purpose (plain words):** backs up the two named devices from their recorded outputs and
     saves the gzipped versions under `output/configs/`. `unset GAI_DATABASE_URL` makes sure no
     database is used for this test.
   - **Expected output** (one progress line per device on standard error, then the table):
     ```text
     asa-edge-01 [asa] stored: stored (running:stored)
     sw-acc-01 [iosxe] stored: stored (running:stored, startup:stored)
     DEVICE                    STATUS     CHANGES                             ERROR
     -------------------------------------------------------------------------------------
     sw-acc-01                 ok         stored (running:stored, startup:stored) -
     asa-edge-01               ok         stored (running:stored)             -
     ```
     The files are `output/configs/sw-acc-01/running/2026/5601ae4f...txt.gz` and so on.
   - **If it fails:** `No managed devices matched the target selection`: the inventory does not
     list those names. The `--help` example `--devices sw-acc-01,asa-edge-01 --replay tests/fixtures`
     gives this message unless your inventory names those devices.

2. Plan a run for one site and platform:

   ```bash
   scripts/device-backups-run.py --select site=DC1,platform=nxos --kind running --dry-run
   ```

   - **Purpose (plain words):** lists which devices match the filter and what would be backed
     up, without connecting.
   - **Expected output:** `n9k-core-01   ok   dry-run: would back up (running)   -`
   - **If it fails:** `Unsupported --select key 'colour'; expected one of: platform, role, site`:
     a typing mistake in the filter.

3. Back up everything and keep the job report:

   ```bash
   scripts/device-backups-run.py --all --configs-dir output/configs --output output/backup-job.json
   echo $?
   ```

   - **Purpose (plain words):** backs up every enabled device, writes the full job report as JSON,
     and shows the exit code.
   - **Expected output** (replay inventory):
     ```text
     sw-acc-01                 ok         stored (running:stored, startup:stored) -
     sw-core-01                failed     -                                   platform_mismatch: Expected platform 'iosxe', detected 'ios'
     n9k-core-01               ok         stored (running:stored, startup:stored) -
     sn2700-leaf-01            ok         stored (running:stored)             -
     asa-edge-01               ok         stored (running:stored)             -
     ftd-dc1-pri               ok         stored (running:stored)             -
     2
     ```
     Exit code `2`, because one of six failed. Here a platform mismatch is a **failure** (the
     single-device scripts in section 6 report it as `skipped`). `output/backup-job.json` holds
     `job_id`, `kind`, `status`, `exit_code` and, per device, `status`, `error_class`,
     `error_message`, `version_id` and `summary`.
   - **If it fails:** read the `ERROR` column; section 5 explains each message.

4. With the database (on a server, after loading `GAI_DATABASE_URL` as in
   [guide 11](11-device-backups.md)). *Run on a throwaway test database on 2026-12-31*:

   ```bash
   scripts/device-backups-run.py --devices sw-acc-01,asa-edge-01
   ```

   - **Purpose (plain words):** the same backup, recorded in GAI's history so it appears in the
     portal, in the diffs and in the drift reports.
   - **Expected output:** first run `stored (running:stored, startup:stored)`; a second run with no
     change: `sw-acc-01 [iosxe] unchanged: unchanged (running:unchanged, startup:unchanged)`.
   - **If it fails:** `GAI_DATABASE_URL` errors are in section 5.

**Options**

| Option | What it does |
| --- | --- |
| `--devices A,B` | Device or FMC manager names, separated by commas (repeatable). |
| `--select KEY=VAL` | Filter by `site=`, `platform=` and `role=` (comma-separated or repeatable). Any other key is refused, so a typing mistake can never widen a job. |
| `--all` | Every enabled device and FMC manager. |
| `--kind {running,startup,all}` | Which configuration to store (default `all`). |
| `--parallel N` | Devices at the same time (default `GAI_BACKUP_PARALLEL`, 20). The per-site cap is `GAI_BACKUP_PER_SITE` (4). |
| `--replay DIR` | Recorded outputs instead of logins. For each device GAI uses `DIR/<device name>/` if it exists, else `DIR`. Without `--replay`, a device's own `replay` from the inventory is used. With `--replay`, also give `--configs-dir DIR` (or set `GAI_JOBS`): GAI refuses to store recorded test data in the live store. |
| `--inventory FILE` | Inventory file, used when `GAI_DATABASE_URL` is not set. |
| `--configs-dir DIR` | Store root (default `$GAI_JOBS/configs`). |
| `--output FILE` | Also write the full job report as JSON. |
| `--ca-bundle FILE` | PEM CA bundle for verifying FMC TLS certificates (overrides `GAI_VERIFY_TLS`). |
| `--insecure` | Disable FMC TLS certificate verification (lab use only). |

You must give one of `--devices`, `--select` or `--all`.

**Exit codes and files:** `0` when no device failed (`stored`, `unchanged`, `unsupported` and
`skipped_busy` all count as success), `1` when every device failed or the arguments are wrong,
`2` when some failed. Files under `--configs-dir`, gzipped, normalised and masked raw.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `Specify --select, --devices, or --all` | Add one of them. |
| `No managed devices matched the target selection` | Nothing matched. Check spelling; with the database, run `netbox-device-inventory-export.py --apply`; without it, check `GAI_DEVICES`. |
| `Unsupported --select key '...'; expected one of: platform, role, site` | Fix the filter. |
| `Invalid --select clause 'DC1': expected key=value` / `Empty value for --select site=` | Write the filter as `site=DC1`. |
| `--parallel must be >= 1` | Give a positive number. |
| `platform_mismatch: ...` (failed) | The device runs another OS than recorded. Fix the platform in NetBox, then `--apply` again. |
| `NotConfiguredError` | The device lacks a credential reference or a management address; see [guide 10](10-add-devices-for-backup.md#7-meaning-of-every-not-configured-for-backup-reason-and-how-to-fix-it). |
| Others | Section 5. |

### `device-show-commands-run.py`

**What it does:** runs a named read-only command set (`baseline`, `l2-l3-state` or your own) on many
devices. Each platform gets its own version of the set. The outputs are stored in GAI's history.
**Changes devices:** no. Every command is checked before connecting.

**Before you start:** as for `device-backups-run.py`. With the database, the sets come from
`gai.show_command_sets`. The installer seeds `baseline` and `l2-l3-state` for every platform; you
can edit them in the portal ([guide 11](11-device-backups.md#6-show-command-sets)). Without the
database, give a command-set **file**; the file's name (without `.txt`) becomes the set name.

**Step by step**

1. Run a file set on two replay devices:

   ```bash
   printf 'show version\nshow inventory\n' > sw-baseline.txt
   scripts/device-show-commands-run.py --devices sw-acc-01,n9k-core-01 \
     --command-set sw-baseline.txt --configs-dir output/configs
   ```

   - **Purpose (plain words):** runs the two commands on both switches from their recordings and
     stores the outputs under `output/configs/<device>/show/`.
   - **Expected output:**
     ```text
     sw-acc-01 [iosxe] stored: stored (2 commands, set=sw-baseline)
     n9k-core-01 [nxos] stored: stored (2 commands, set=sw-baseline)
     ...
     sw-acc-01                 ok         stored (2 commands, set=sw-baseline) -
     n9k-core-01               ok         stored (2 commands, set=sw-baseline) -
     ```
   - **If it fails:** `Active show command set 'sw-baseline.txt' not found for selected platforms`:
     the file is not in the current folder (GAI then treats the name as a database set name).

2. Plan the seeded set from the database:

   ```bash
   scripts/device-show-commands-run.py --select site=DC1,role=switch --command-set l2-l3-state --dry-run --json
   ```

   - **Purpose (plain words):** shows which switches would run `l2-l3-state` and how many
     commands each gets.
   - **Expected output:** one line per matching device, such as
     `dry-run: would run 12 commands from l2-l3-state`. (Tested on a throwaway database as
     `--devices sw-acc-01 --command-set baseline --dry-run`, which printed
     `sw-acc-01   ok   dry-run: would run 8 commands from baseline -`.)
   - **If it fails:** `Active show command set 'l2-l3-state' not found for selected platforms`: no
     database (`GAI_DATABASE_URL` not set), or the set is not active for those platforms.

3. Run `baseline` on everything *(Not run: needs live devices)*:
   `scripts/device-show-commands-run.py --all --command-set baseline --parallel 20 --json`.
   Replay folders answer only recorded commands, so a seeded set against the fixtures fails with
   `No recorded output for 'show interfaces status'`. That is expected.

**Options:** as for [`device-backups-run.py`](#device-backups-runpy), without `--kind`, plus:

| Option | What it does |
| --- | --- |
| `--command-set NAME` | Required. A set name in the database, or the path of a set file (text, JSON or YAML, as in section 7). |

**Exit codes and files:** as for `device-backups-run.py`. Outputs go to
`<configs-dir>/<device>/show/<year>/<sha256>.txt.gz`, and with the database to `gai.show_outputs`.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `--command-set NAME is required` | Add it. |
| `Active show command set '<name>' not found for selected platforms` | Wrong name, no database, or the file path is wrong. |
| `Command set file <file> contains no valid commands for any platform` | Every line was refused by the read-only check. |
| `Refused: ...` | Section 5. |
| Others | As for [`device-backups-run.py`](#device-backups-runpy). |

---

## 9. FMC policy export and FMC system backups

### `fmc-policy-config-backup.py`

**What it does:** exports a Cisco FMC's devices, HA pairs, policy assignments, access policies
(with every rule), NAT, prefilter policies, the objects they use, the names of the intrusion, file
and platform settings policies, and each device's interfaces and static routes. Everything is
written as sorted, masked JSON, so two exports of an unchanged FMC are identical. Keys, secrets,
passwords, communities and pre-shared keys are masked; timestamps and links are dropped.
**Changes devices:** no. It sends only `GET` requests (plus the login).

**Before you start:** an FMC API user (read-only role is enough), its credential, and HTTPS from
this machine to the FMC. FMC 6.6.4 and 7.0.x, single domain.

**Step by step**

1. Replay a recorded FMC 7.0:

   ```bash
   scripts/fmc-policy-config-backup.py --fmc fmc-dc1 --replay tests/fixtures/fmc/7.0/export \
     --output output/fmc-exports
   ```

   - **Purpose (plain words):** builds the export from recorded API answers and saves it under
     `output/fmc-exports/fmc-dc1/`.
   - **Expected output:**
     `fmc-dc1   ok   devices.json:e9742371, export.json:af827465, objects.json:906a455f, policies.json:99455b0b, saved <repo>/output/fmc-exports/fmc-dc1 -`.
     The folder holds `devices.json`, `export.json`, `objects.json`, `policies.json` and
     `manifest.json`.
   - **If it fails:** run from the repository root. The same works with
     `tests/fixtures/fmc/6.6/export` for FMC 6.6.

2. Dry run against a live FMC:

   ```bash
   scripts/fmc-policy-config-backup.py --host 192.0.2.80 --cred-ref fmc-ro --dry-run
   ```

   - **Purpose (plain words):** lists what would be read, without connecting.
   - **Expected output:**
     `192.0.2.80   ok   would GET /api/fmc_platform/v1/info/serverversion, would export devices, ha_pairs, access/nat/prefilter/intrusion/file/platform policies, objects, routing, interfaces -`
   - **If it fails:** nothing connects in a dry run, so only option mistakes can fail it.

3. Live *(Not run: needs a live FMC)*:
   `scripts/fmc-policy-config-backup.py --host 192.0.2.80 --cred-ref fmc-ro --output output/fmc-exports --json`.
   Add `--insecure` only in a lab whose FMC has a self-signed certificate.

**Options**

| Option | What it does |
| --- | --- |
| `--fmc NAME` | An FMC from the `[[manager]]` blocks of the inventory, or just a label for `--replay` (repeatable). |
| `--host HOST` | The FMC's address or DNS name. |
| `--port PORT` | HTTPS port (default 443). |
| `--cred-ref REF` | The FMC API credential. |
| `--inventory FILE` | Inventory file for `--fmc`. |
| `--replay DIR` | Recorded API answers instead of HTTPS. |
| `--output DIR` | Folder for the JSON files, one sub-folder per FMC. |
| `--ca-bundle FILE` | PEM CA bundle for verifying the FMC's TLS certificate. |
| `--insecure` | Do not check the FMC's TLS certificate. Lab only. |

**Exit codes and files:** `0`, `1` or `2`. Files: `<output>/<fmc>/*.json` and `manifest.json`.
If any object, rule, interface, or route request fails or times out, the FMC fails and no partial
JSON files are written. Nothing is written to the database; `device-backups-run.py` stores FMC
exports as versions.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `FmcError: Credential reference (--cred-ref) is required to connect to FMC 192.0.2.80` | Add `--cred-ref`. |
| `FmcError: FMC authentication to <host> failed` | The login did not work. This message is printed for a wrong password **and** for an unreachable FMC or wrong port. The `[ERROR] ... FMC authentication failed: <reason>` line just above it on standard error gives the real cause (connection refused, timeout, TLS). |
| `More than one domain returned (...); single domain expected` | GAI supports single-domain FMCs only. |
| `Incomplete FMC policy export (... error(s)...)` | One or more `GET` calls failed or timed out; partial exports are refused so lost objects are never stored as changes. Re-run once the FMC is responsive. |
| TLS certificate errors | Install the FMC's CA certificate under `/etc/gai-jobs/certs/` and set `GAI_VERIFY_TLS=/etc/gai-jobs/certs/<file>.pem` (or pass `--ca-bundle FILE`), or set `GAI_VERIFY_TLS=0` / pass `--insecure` in a lab only. |
| Others | Section 5. |

### `fmc-system-backup-check.py`

**What it does:** checks the FMC's **own** scheduled system backup, which the FMC copies to an SFTP
server. It logs in to that SFTP server, finds the newest `*.tar` or `*.tar.gz`, and checks it is
younger than the limit. It then keeps an `age`-encrypted copy in GAI's store, working out its
SHA-256 as it copies. It never writes the unencrypted archive to disk and never opens it. It
updates the Prometheus metrics file `fmc_backup.prom`. **Changes devices:** no. GAI never starts an
FMC backup.

**Before you start** (details in
[guide 11, section 10](11-device-backups.md#10-fmc-policy-export-and-fmc-system-backup-check)):

- For each FMC, in `/etc/gai/gai.env`: `GAI_FMC_BACKUP_<FMCREF>_HOST`, `_PATH`, `_CRED_REF`, and
  optionally `_PORT` (22) and `_MAX_AGE_H`. `<FMCREF>` is the FMC's name in capitals with `-` as
  `_`; `fmc-dc1` becomes `GAI_FMC_BACKUP_FMC_DC1_HOST`.
- The SFTP server's host key in `/etc/gai/known_hosts` (or `GAI_FMC_BACKUP_KNOWN_HOSTS`). This is
  strict: an unknown key is never trusted automatically.
- `GAI_BACKUP_AGE_RECIPIENT` set to your public `age1...` key, to keep encrypted copies. Without
  it, GAI checks only.

**Step by step**

1. Dry run with nothing configured:

   ```bash
   scripts/fmc-system-backup-check.py --dry-run --metrics-file output/fmc_backup.prom
   ```

   - **Purpose (plain words):** shows whether any FMC backup target is configured.
   - **Expected output:** `fmc-backup   skipped   no GAI_FMC_BACKUP_<FMCREF>_HOST configured -`
     (exit code `0`).
   - **If it fails:** nothing to fix; configure the variables above.

2. Dry run for one configured FMC:

   ```bash
   GAI_FMC_BACKUP_FMC_DC1_HOST=192.0.2.90 GAI_FMC_BACKUP_FMC_DC1_PATH=/backups/fmc \
   GAI_FMC_BACKUP_FMC_DC1_CRED_REF=fmc-sftp \
   scripts/fmc-system-backup-check.py --fmc fmc-dc1 --dry-run --json
   ```

   - **Purpose (plain words):** the three variables in front set the target for this run only. A
     dry run still logs in to the SFTP server and lists the files, but copies nothing.
   - **Expected output** with the credential missing (as tested):
     `fmc-dc1  failed  SecretNotFoundError: Credential 'fmc-sftp' not found in environment (expected GAI_CRED_FMC_SFTP_USERNAME and GAI_CRED_FMC_SFTP_PASSWORD)`.
     With the credential and a reachable server, the note is `dry-run: list only, not copied`.
   - **If it fails:** see the table below.

3. The real check *(Not run: needs an SFTP server with FMC backups)*:
   `scripts/fmc-system-backup-check.py --fmc fmc-dc1 --output output/fmc-backup-check.json --json`.

**Options**

| Option | What it does |
| --- | --- |
| `--fmc REF` | Check only this FMC (repeatable). Default: every `GAI_FMC_BACKUP_*_HOST` found. |
| `--known-hosts FILE` | SFTP host keys (default `GAI_FMC_BACKUP_KNOWN_HOSTS` or `/etc/gai/known_hosts`). |
| `--store DIR` | Where encrypted copies go (default `GAI_FMC_BACKUP_STORE` or `/var/lib/gai/backups/fmc`). |
| `--max-gb N` | Largest archive accepted, in GiB (default `GAI_FMC_BACKUP_MAX_GB` or 20). |
| `--metrics-file FILE` | Prometheus metrics file (default `$GAI_JOBS/metrics/fmc_backup.prom`). |
| `--output FILE` | Also write the full result as JSON. |

**Exit codes and files:** `0`, `1` or `2`. Files: `<store>/<fmc>/<archive>.age` with
`<archive>.age.meta.json` (name, size, SHA-256), and the metrics file. An archive already stored
with the same name and size is not copied again.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `no GAI_FMC_BACKUP_<FMCREF>_HOST configured` | Nothing to check yet. |
| `FMC backup target 'fmc-dc2' is not configured ...` | `--fmc` names an FMC with no variables. |
| `Missing required FMC backup setting(s): GAI_FMC_BACKUP_FMC_DC1_PATH, ...` | Add the variables named. |
| `known_hosts file not found: /etc/gai/known_hosts (add the FMC SFTP host key before checking)` | Record the SFTP server's key first ([guide 11](11-device-backups.md#strict-sftp-host-key-rule-never-tofu)). |
| `No matching *.tar or *.tar.gz backup found in <path>` | The FMC has not copied a backup there. Check the FMC's scheduled backup and remote storage. |
| `Remote backup <name> (<n> bytes) exceeds GAI_FMC_BACKUP_MAX_GB (20 GiB)` | Raise `--max-gb` if the size is expected. |
| `Insufficient free space in <dir>: ...` | Free disk space under the store. |
| `not copied: GAI_BACKUP_AGE_RECIPIENT is not set` | Checked only. Set the recipient to keep copies. |
| `Invalid GAI_BACKUP_AGE_RECIPIENT (expected age1... public recipient key)` | Use the public key (`age1...`), never the private one. |
| `age encryption binary 'age' not found in PATH` | Install `age` (`sudo apt install age`). |
| Others | Section 5. |

---
## 10. The FCR flow: from Word document to prepared change

These scripts turn a firewall change request (FCR) into evidence and a prepared ASA configuration
for an engineer to approve. Each one reads the previous one's file, so you can stop, look and
continue at any step. None of them changes a firewall: the ASA scripts send only `show` and
`packet-tracer`, and the configuration is written to text files.

The examples follow one request. Run them from the repository root, in order; they write under
`output/` (ignored by git). Real FCRs belong in `input/fcr/`, which git also ignores, never in
`tests/`.

### `fcr-word-intent-import.py`

**What it does:** reads an FCR Word form (`.docx`) into the **intent file** GAI works from:
`intent.json`. It reads the header fields (FCR number, title, requester, justification), the
flows table, and the asset table. Each Permit/Add row becomes one flow per source, destination and
service. Deny, Remove and Modify rows, and anything it cannot use (a host name, an address range,
an unknown service), are reported for an engineer. It also reports what it had to assume (TCP when
no protocol is given, "any port"), and addresses written outside the flows table. No AI is used.
**Changes devices:** no.

**Before you start:** the FCR saved as `.docx` (not `.doc` or PDF), with the flows in a table with
a header row (Source, Destination; Port/Service, Protocol, Action are optional).

**Step by step**

1. Import the sample FCR:

   ```bash
   scripts/fcr-word-intent-import.py --input tests/fixtures/fcr/FCR-2001-sample.docx \
     --output output/fcr/FCR-2001/intent.json
   ```

   - **Purpose (plain words):** reads the Word form and writes the request as JSON.
   - **Expected output** (the CHANGES column, one item per line here):
     ```text
     FCR FCR-2001: DMZ application access for the web platform
     requested by Web Platform Team
     flow row 1: 10.10.0.25 -> 10.20.20.30 tcp/8443 (Portal users to the app API)
     flow row 2: 10.10.0.25 -> 10.20.10.10 tcp/443 (Portal users to the web tier)
     flow row 3: 203.0.113.10 -> 10.20.20.30 tcp/8443 (Partner API calls)
     flow row 4: 10.20.10.10 -> 10.50.1.10 tcp/873 (Nightly backup of the web tier)
     flow row 5: 10.10.0.25 -> 10.20.20.50 tcp/1521 (Reporting queries)
     error: row 6 source 'jump-host01': 'jump-host01' is not an IP address, network or DNS name
     warning: row - document '10.10.0.40': mentioned outside the flows table but in no flow: check it isn't a missing flow
     1 note paragraph(s) outside the table: read them, they may ask for more
     saved output/fcr/FCR-2001/intent.json
     ```
     Exit code `0`: the document was read. Row 6 is left out for an engineer.
   - **If it fails:** see the table below.

2. Import a real FCR from the inbox folder (default output location):

   ```bash
   scripts/fcr-word-intent-import.py --input input/fcr/FCR-2002.docx
   ```

   - **Purpose (plain words):** the same, writing to `output/fcr/<FCR number>/intent.json`.
   - **Expected output:** as above, for your document. *(Not run: needs your own FCR.)*
   - **If it fails:** see below.

`intent.json` holds `fcr_id`, `title`, `requester`, `fields`, `flows` (each with `row`, `source`,
`destination`, `protocol`, `port`, `description`, `as_written`), `assets`, `issues`, `notes` and
`read_by`. A person may correct it (for example, put the IP address for `jump-host01`), save it as
`intent-reviewed.json`, and pass that file to the next steps.

**Options**

| Option | What it does |
| --- | --- |
| `--input FILE` | Required. The FCR `.docx`. |
| `--output FILE` | Where to write the intent (default `output/fcr/<FCR>/intent.json`). |

**Exit codes and files:** `0` the document was read (even with row errors), `1` it could not be
read. File: the intent JSON.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `only .docx is supported: open the file in Word and use Save As > Word Document` | The file is `.doc`, PDF or something else. Save it as `.docx`. |
| `<file> does not exist` | Check the path. |
| `error: row N source '...': '...' is not an IP address, network or DNS name` | That row is left out. Ask the requester for the address, or correct `intent-reviewed.json`. |
| `warning: ... mentioned outside the flows table but in no flow` | An address appears in the text but in no flow. Check that the requester did not forget a row. |

### `fcr-change-items-import.py`

**What it does:** safely reads switch and router change tables from an uploaded Word (`.docx`) or
Excel (`.xlsx`) file into GAI's typed change-item format (`vlan_create`, `vlan_remove`,
`trunk_vlan_add`, `trunk_vlan_remove`, `port_mode_set`, `static_route_add`, `static_route_remove`).
Before opening any file, it checks magic bytes, file size (`<= 10 MB`), archive compression ratios
(`<= 100`) and decompressed byte limits (`<= 50 MB`) for both `.xlsx` and `.docx`, resolves the
actual main document / workbook part from `_rels/.rels` and `[Content_Types].xml` (refusing
ambiguous or decoy parts), refuses macros (`vbaProject.bin`, `.xlsm`), embedded OLE/ActiveX
objects, `altChunk` parts, unlisted or nested Word field codes (only a strict allowlist of safe
display fields such as `PAGE`, `TOC`, `REF`, and `http`/`https`/`mailto`/bookmark `HYPERLINK`s is
accepted), external links/hyperlinks, XML entity declarations (XXE / billion laughs in any encoding
and in any XML part detected by extension, content type, or XML content), excessive XML nesting
(`> 200` levels), unevaluated Excel formulas, duplicate sheet names (case-insensitive), and
oversized change-table sheets/rows/columns/cells (`<= 2,000` data rows excluding headers,
`<= 50` columns, `<= 4,096` characters per cell). Any unmapped action word, cached Excel formula,
formula-like text (`=`, `+`, `-`, `@`, tab, carriage return), or row on a `veryHidden` sheet is
kept as raw text in `not_understood` and never guessed; hidden rows/columns (including `ht="0"`,
`zeroHeight="1"`, and `width="0"`) are flagged in `source_ref` with a warning. When `--fcr-id` is
given (without `--dry-run`), it feeds `gai.change_items` idempotently via
`gai.api_add_change_items` (`gai_api`) or `gai.worker_import_change_items` (`gai_worker`).
Idempotency is keyed on `(fcr_id, file_sha256)`: re-importing a file with the same SHA-256 into
the same FCR returns the existing rows without adding duplicates (under `READ COMMITTED`; higher
isolation levels catch `unique_violation` cleanly), and closed FCRs (`cancelled`, `completed`,
`rejected`, `rolled_back`) or batches over `2,000` items / `16 MiB` are refused. **Changes
devices:** no.

**Before you start:** save the spreadsheet as `.xlsx` or the document as `.docx` (`.xls`,
`.xlsm`, and `.doc` are refused). If passing `--fcr-id`, export `GAI_DATABASE_URL` (or pass
`--database-url`) using `gai_worker` or `gai_api`.

**Step by step**

1. Dry-run the sample template spreadsheet:

   ```bash
   scripts/fcr-change-items-import.py --input docs/examples/change-table-template.xlsx --dry-run
   ```

   - **Purpose (plain words):** validates and parses every row without writing any output file or
     database row.
   - **Expected output:**
     ```text
     change-table-template.xlsx:valid ok         row 1: vlan_create on sw-acc-01, row 2: trunk_vlan_add on sw-acc-01, row 3: port_mode_set on sw-acc-01, row 4: port_mode_set on sw-core-01, row 5: static_route_add on rtr-edge-01, row 6: trunk_vlan_remove on sw-acc-01, row 7: vlan_remove on sw-acc-01, row 8: static_route_remove on rtr-edge-01 -
     ```
     Exit code `0`: every row was understood and validated.
   - **If it fails:** see the troubleshooting table below.

2. Save parsed items to JSON (or load into an FCR with `--fcr-id`):

   ```bash
   scripts/fcr-change-items-import.py --input docs/examples/change-table-template.xlsx \
     --output output/fcr/FCR-2201/change-items.json --json
   ```

   - **Purpose (plain words):** writes a JSON document with `rows`, `summary`, and `api_items`
     ready for `gai.api_add_change_items`.
   - **Expected output:** one JSON object on stdout with `results[0].status == "ok"` and
     `output/fcr/FCR-2201/change-items.json` created on disk. If some rows are `not_understood`
     or fail typed validation while others succeed, the script exits `2` (partial).
   - **If it fails:** see below.

**Options**

| Option | What it does |
| --- | --- |
| `--input FILE` | Required. Path to the `.xlsx`/`.docx` file (or a JSON/YAML descriptor with `file`, optional `fcr_id` and `actor`). When using a descriptor, `file` must not contain `..` and must stay inside the descriptor's own directory (or inside the worker's allowed roots when run as a worker job). |
| `--output FILE` | Optional JSON file path for the parsed rows and `api_items` payload. |
| `--fcr-id ID` | Optional FCR ID to populate idempotently via `gai.api_add_change_items` (`gai_api`) or `gai.worker_import_change_items` (`gai_worker`); repeated runs with the same `file_sha256` add 0 new rows (skipped under `--dry-run`). |
| `--actor NAME` | Actor name recorded in `gai.audit_log` when `--fcr-id` is set (default `import`). |
| `--database-url URL` | Optional PostgreSQL connection URL (overrides `GAI_DATABASE_URL`). |

**Exit codes and files:** `0` all rows valid, `1` file refused / missing / no valid rows,
`2` partial (some rows valid, some `not_understood` or `error`). File: optional JSON at `--output`.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `File '...' must be an Excel .xlsx file.` | `.xls`, `.xlsm`, or `.xlsb` was uploaded. Re-save as `.xlsx` without macros. |
| `Excel .xlsx '...' contains macros (...) and is refused.` | Remove VBA macros / `vbaProject.bin` before uploading. |
| `Excel .xlsx '...' contains an external link part (...)` or `external relationship` | Remove external workbook links or external hyperlinks and re-save. |
| `Excel .xlsx '...' contains a formula cell without a cached value` | Replace formulas with plain text values before uploading. |
| `No change table rows found in '...'` | Ensure a table has recognised column headers (see `gai/netchange/table_headers.toml`). |
| `Unrecognised action '...'; review raw cells.` | Row is kept as `not_understood` with raw text (exit `2` if other rows succeeded). |
| `Ambiguous change table headers: ... Keep only one column per role.` | Two columns in the same table map to the same field (for example `Hostname` and `Switch`). Rename or remove the duplicate column. |
| `Sheet '...' is hidden/veryHidden in Excel` / `Sheet '...' contains hidden rows or hidden columns...` | Hidden sheets, hidden rows/columns, or zero-size (`ht="0"`, `zeroHeight="1"`, `width="0"`) rows/columns were detected. Unhide them or verify the flagged rows before confirming. |
| `Invalid YAML descriptor ...` / `Descriptor 'file' path must stay inside the descriptor directory` | Fix the YAML syntax or move the `.xlsx`/`.docx` file into the descriptor's directory (or allowed worker root). |
| `Database error while importing change items: ...` | Check `GAI_DATABASE_URL`, that the FCR exists and is not closed (`cancelled`, `completed`, `rejected`, `rolled_back`), and that the DB role (`gai_worker` or `gai_api`) can connect. |

### `fcr-change-table-template-export.py`

**What it does:** generates the official Excel `.xlsx` change-table template (or CSV with
`--format csv`) from GAI's typed change-item models (`gai.netchange.items`). The workbook includes
drop-down validation lists for `Action` and `Mode`, a `Reference` sheet listing all seven item
kinds, RFC 5737 example rows (`198.51.100.0/24`, `192.0.2.1`), and a formula-injection guard that
prefixes `'` on any exported cell starting with `=`, `+`, `-`, `@`, tab, or carriage return (even
after leading whitespace). A copy is also shipped at
[docs/examples/change-table-template.xlsx](../examples/change-table-template.xlsx). **Changes devices:** no.

**Before you start:** no prerequisites are needed for the default template; optionally pass a
JSON or YAML list of custom row objects via `--input`.

**Step by step**

1. Preview template generation (`--dry-run`):

   ```bash
   scripts/fcr-change-table-template-export.py --dry-run
   ```

   - **Purpose (plain words):** verifies the template builds cleanly without writing a file.
   - **Expected output:**
     ```text
     change-table-template.xlsx ok         would write output/change-table-template.xlsx (xlsx, 8 row(s), 6797 bytes) -
     ```
     Exit code `0`.
   - **If it fails:** see below.

2. Export the Excel template (or CSV) to disk:

   ```bash
   scripts/fcr-change-table-template-export.py --output output/change-table-template.xlsx --json
   ```

   - **Purpose (plain words):** writes the `.xlsx` workbook to `--output` and prints JSON status.
   - **Expected output:** one JSON document on stdout with `results[0].status == "ok"` and the `.xlsx` file
     saved at `output/change-table-template.xlsx`.
   - **If it fails:** see below.

**Options**

| Option | What it does |
| --- | --- |
| `--input FILE` | Optional JSON/YAML file containing custom row objects to populate in the export. |
| `--output FILE` | Destination path (default `output/change-table-template.xlsx` or `.csv`). |
| `--format {xlsx,csv}` | Output format (`xlsx` default, or `csv`). |

**Exit codes and files:** `0` exported cleanly, `1` missing/unreadable `--input` or no valid rows,
`2` partial (some empty/invalid entries in `--input` skipped). File: `--output`.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `Input file not found: ...` | Check the path passed to `--input`. |
| `Input JSON/YAML must be a list of row objects or {'rows': [...]}` | Fix the structure of the JSON/YAML file passed to `--input`. |
| `No valid rows found in input file` | Provide at least one non-empty row dictionary in `--input`. |

### `fcr-destinations-check.py`

**What it does:** older ASAs cannot match DNS names in access lists, so GAI turns each name (or URL
host) in the request into addresses. It asks the GAI server's own DNS servers several times, and
each address seen becomes a flow. It then classifies every destination:

- `internal`: an RFC 1918 address;
- `ours_public`: a public address inside one of our prefixes recorded in NetBox;
- `external`: any other public address (an internet host).

A name that does not exist, a name with both internal and public addresses, or a public source goes
to an engineer. The intent file is rewritten with the resolved flows and the DNS evidence (servers,
aliases, TTL, every address). Several addresses, a CDN or a short TTL are highlighted for the
approver. **Changes devices:** no. It makes DNS queries and NetBox reads only.

**Before you start:** an intent file. The GAI server must use the same DNS servers as the
firewalls (`resolvectl dns` shows them;
[guide 07, Part D4](07-process-fcrs-automatically.md#part-d4-dns-names-urls-and-internet-destinations)).
Optional: NetBox with our public ranges as prefixes. Without it, every public address counts as
`external`.

**Step by step**

1. Classify the sample (it has no names) without NetBox:

   ```bash
   scripts/fcr-destinations-check.py --input output/fcr/FCR-2001/intent.json --no-netbox
   ```

   - **Purpose (plain words):** checks every destination and writes the result back into the same
     file.
   - **Expected output:**
     `NetBox not asked (--no-netbox): every public address counts as external, DNS servers: 192.0.2.53, 5 flow(s): 5 internal, 0 ours_public, 0 external`.
     The DNS server shown is your server's own resolver.
   - **If it fails:** `no DNS server: the VM has none configured; give --dns-server`: add
     `--dns-server <address>`.

2. Resolve names, written to a new file (tested with a request whose rows 7 and 8 name
   `www.example.com` and `host.does-not-exist.invalid`):

   ```bash
   scripts/fcr-destinations-check.py --input output/fcr/FCR-2001/intent-names.json \
     --output output/fcr/FCR-2001/intent-resolved.json --no-netbox --queries 2 --pause 0 --json
   ```

   - **Purpose (plain words):** asks DNS twice per name with no pause, adds one flow per address,
     and saves the result to `intent-resolved.json`, leaving the input as it was.
   - **Expected output:**
     ```text
     "www.example.com -> 203.0.113.154 (external), 203.0.113.243 (external); check: 2 addresses: each one is checked on the firewall; short TTL (155 s): the addresses can change soon",
     "host.does-not-exist.invalid: the name does not exist (NXDOMAIN): an engineer must give the address",
     "3 flow(s): 1 internal, 0 ours_public, 2 external",
     "1 name(s) left for an engineer: host.does-not-exist.invalid"
     ```
     (The real addresses of `www.example.com` are shown here as 203.0.113.x.) Exit code `0`: the
     name that failed is passed to an engineer, and the other flows carry on.
   - **If it fails:** see the table below.

3. With NetBox, on a server (`NETBOX_URL` and the `netbox` token loaded):
   `scripts/fcr-destinations-check.py --input output/fcr/FCR-2001/intent.json`. *(Not run: needs
   NetBox.)* If NetBox cannot be reached, the script carries on and says
   `NetBox not available (<reason>): every public address counts as external`.

**Options**

| Option | What it does |
| --- | --- |
| `--input FILE` | Required. The intent file; rewritten unless `--output` is given. |
| `--output FILE` | Write the resolved intent here instead. |
| `--dns-server ADDR` | DNS server to ask (repeatable; default the server's own). |
| `--queries N` | Queries per name (default 5), to catch rotating addresses. |
| `--pause S` | Seconds between queries (default 2). |
| `--netbox-url URL` | NetBox (default `NETBOX_URL`). |
| `--token-ref REF` | Credential holding the NetBox token (default `NETBOX_TOKEN_REF` or `netbox`). |
| `--no-netbox` | Do not ask NetBox. |

`--dry-run` resolves and prints, but does not write the file.

**Exit codes and files:** `0` when the file was read (names that failed are reported, not fatal),
`1` when it could not be read. File: the intent, rewritten or at `--output`.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `not a readable intent file: ...` | The input is not an intent file. Import the Word form first. |
| `no DNS server: the VM has none configured; give --dns-server` | Add `--dns-server`. |
| `<name>: the name does not exist (NXDOMAIN): an engineer must give the address` | Ask the requester. |
| `<name>: the name has no IPv4 address (no A record): ...` | The name has no IPv4 address. |
| `the source name resolves to a public address: ...` | GAI prepares rules only from internal sources. An engineer handles this row. |
| `NetBox not available (Give --netbox-url or set NETBOX_URL): ...` | Not fatal. Set `NETBOX_URL` so our public ranges are recognised. |

### `fcr-intent-validate.py`

**What it does:** checks an intent file before any firewall is touched: an FCR number, valid IPv4
addresses or network boundaries, protocol `tcp`, `udp`, `icmp` or `ip`, and a port, range or
`any`. It also lists what the import assumed and any duplicate flows. **Changes devices:** no.

**Step by step**

1. Validate the imported sample:

   ```bash
   scripts/fcr-intent-validate.py --input output/fcr/FCR-2001/intent.json
   ```

   - **Purpose (plain words):** confirms GAI can check this request safely.
   - **Expected output:**
     `FCR-2001   ok   FCR FCR-2001: 5 flow(s), read by fcr-word-intent-import.py, from the document: error: row 6 ..., ready: every flow has valid addresses, protocol and port -`
   - **If it fails:** see the next example.

2. Validate a file a person edited badly (row 1 source `10.10.0.300`, row 3 protocol `gre`):

   ```bash
   scripts/fcr-intent-validate.py --input output/fcr/FCR-2001/intent-bad.json --json
   ```

   - **Purpose (plain words):** shows how problems are reported.
   - **Expected output:** exit code `1`, and
     ```text
     "error: row 1 source '10.10.0.300': not an IPv4 address or network boundary",
     "error: row 3 protocol 'gre': protocol must be one of tcp, udp, icmp, ip"
     ...
     "error": "2 problem(s) to fix before GAI can check this request"
     ```
   - **If it fails:** correct the rows named and run it again.

**Options**

| Option | What it does |
| --- | --- |
| `--input FILE` | Required. The intent file. |

**Exit codes:** `0` ready, `1` problems to fix. It writes no files.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `no FCR number` | Put the FCR number in `fcr_id`. |
| `no flows to check` | The file has no flows. |
| `not an IPv4 address or network boundary` | Use `10.1.2.3` or `10.1.2.0/24`, not `10.1.2.5/24`. |
| `protocol must be one of tcp, udp, icmp, ip` | Fix the protocol. |
| `port must be a number, a range like 8000-8080, or any` | Fix the port. Note: the check accepts any 1 to 5 digits, so also check that the port is between 1 and 65535 yourself. |
| `name not resolved yet: run scripts/fcr-destinations-check.py` | A row still has a DNS name. |
| `duplicate flow` (warning) | The same flow is listed twice. |
| `not a readable intent file: ...` | The file is not an intent file. |

### `asa-firewall-login-check.py`

**What it does:** logs in to an ASA over SSH and reports its hostname, version, model and uptime.
It is the first test for a new ASA or a new credential. **Changes devices:** no. It sends only
`show version`.

**Before you start:** the ASA allows SSH from this server (`ssh <net> <mask> <nameif>`), a
read-only GAI user exists, and its credential is loaded (for example `GAI_CRED_ASA_LAB_*`).

**Step by step**

1. Replay the demo ASA:

   ```bash
   scripts/asa-firewall-login-check.py --host fw-dc1-edge01 --replay tests/fixtures/asa/demo
   ```

   - **Purpose (plain words):** proves the script works, without an ASA.
   - **Expected output:**
     `fw-dc1-edge01   ok   logged in to fw-dc1-edge01 (replay), hostname FW-DC1-EDGE01, ASA 9.16(4) on ASAv, up 41 days 3 hours -`
   - **If it fails:** run from the repository root.

2. The same as JSON:

   ```bash
   scripts/asa-firewall-login-check.py --host fw-dc1-edge01 --replay tests/fixtures/asa/demo --json
   ```

   - **Purpose (plain words):** the result for another program to read.
   - **Expected output:**
     ```json
     {
       "collector": "asa-firewall-login-check",
       "results": [
         {
           "device": "fw-dc1-edge01",
           "status": "ok",
           "changes": ["logged in to fw-dc1-edge01 (replay)", "hostname FW-DC1-EDGE01", "ASA 9.16(4) on ASAv", "up 41 days 3 hours"],
           "error": null
         }
       ],
       "cancelled": false
     }
     ```
   - **If it fails:** as above.

3. Dry run, then a live login *(the live login was not run: needs a live ASA)*:

   ```bash
   scripts/asa-firewall-login-check.py --host 192.0.2.10 --cred-ref asa-lab --dry-run
   scripts/asa-firewall-login-check.py --host 192.0.2.10 --cred-ref asa-lab --enable-ref asa-enable
   ```

   - **Purpose (plain words):** the dry run prints
     ``would log in to 192.0.2.10 and run `show version` ``. The second line logs in for real.
     `--enable-ref` is needed only if the user does not land in privileged mode.
   - **Expected output:** the same four facts as example 1, for your ASA.
   - **If it fails:** with no device answering, the tested message is
     `AsaError: SSH to 192.0.2.10:22 failed: TimeoutError: timed out` after 30 seconds. Section 5
     explains this and the other login errors.

**Options** (the same five for every ASA script that connects)

| Option | What it does |
| --- | --- |
| `--host HOST` | Required. The ASA's management address or DNS name. |
| `--cred-ref REF` | The SSH credential. Required unless `--replay` is given. |
| `--enable-ref REF` | Credential whose password is the enable secret. |
| `--port PORT` | SSH port (default 22). |
| `--replay DIR` | Recorded outputs instead of SSH. |

**Exit codes and files:** `0` logged in, `1` not. No files.

**Troubleshooting:** `--cred-ref is required for a live ASA`: add `--cred-ref`. A replay folder from
another platform gives `ok` with `hostname None`; use an ASA folder. Others: section 5.

### `asa-firewall-config-collect.py`

**What it does:** runs `show version`, `show running-config`, `show route` and `show access-list`
(plus `show arp`, `show ospf neighbor`, `show bgp summary` and `show eigrp neighbors` when they
answer). It reads interfaces, routes, ACLs with every object-group expanded, objects and policy
routing, and saves it all as one **discovery file**. The raw outputs are kept next to it for audit.
**Changes devices:** no.

**Before you start:** `asa-firewall-login-check.py` works for this ASA, and the user can run
`show running-config` (privilege 15, or use `--enable-ref`). Connect to each **context** directly; a
multi-context system context is refused.

**Step by step**

1. Replay the demo ASA:

   ```bash
   scripts/asa-firewall-config-collect.py --host fw-dc1-edge01 --replay tests/fixtures/asa/demo \
     --output output/asa/fw-dc1-edge01.json
   ```

   - **Purpose (plain words):** builds the discovery file the coverage check needs.
   - **Expected output** (the CHANGES column, one item per line here):
     ```text
     hostname FW-DC1-EDGE01
     ASA 9.16(4) on ASAv
     5 named interfaces: outside(0), inside(100), dmz-web(50), dmz-app(60), management(100)
     14 routes
     3 inbound and 1 outbound interface ACLs bound
     17 expanded ACL lines in 6 ACLs
     4 network objects
       outside (198.51.100.0/24, security 0): in outside_access_in, out -, policy-route -
       inside (10.10.0.0/24, security 100): in inside_access_in, out -, policy-route -
       dmz-web (10.20.10.0/24, security 50): in dmz-web_access_in, out -, policy-route PBR_DMZ_WEB_BACKUP
       dmz-app (10.20.20.0/24, security 60): in -, out dmz-app_access_out, policy-route -
       management (192.168.255.0/24, security 100): in -, out -, policy-route -
     saved output/asa/fw-dc1-edge01.json
     ```
     The raw outputs are in `output/asa/fw-dc1-edge01.raw/` (`show_running-config.txt` and so on).
     On the ASA, passwords already show as `*****`.
   - **If it fails:** see below.

2. Dry run for a live ASA:

   ```bash
   scripts/asa-firewall-config-collect.py --host 192.0.2.10 --cred-ref asa-lab --dry-run
   ```

   - **Purpose (plain words):** lists the eight commands and the file it would write.
   - **Expected output:**
     ``would run `show version`, would run `show running-config`, would run `show route`, would run `show access-list`, would run `show arp`, ..., would write output/asa/192.0.2.10.json``
   - **If it fails:** only option mistakes can fail a dry run.

3. Live *(Not run: needs a live ASA)*:
   `scripts/asa-firewall-config-collect.py --host 192.0.2.10 --cred-ref asa-lab --output output/asa/fw-dc1-edge01.json`.

**Options:** the five ASA connection options (see
[`asa-firewall-login-check.py`](#asa-firewall-login-checkpy)), plus `--output FILE`: the discovery
JSON to write (default `output/asa/<host>.json`).

**Exit codes and files:** `0` saved, `1` not. Files: the discovery JSON and `<output>.raw/`. Both
contain the firewall's configuration: keep them on the server and never commit them.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `This ASA runs multiple contexts; connect to the context itself.` | Use the context's management address. |
| `PermissionError: ... '<output>.raw'` | The output folder is not writable (section 5). |
| `No recorded output for 'show route'` | The replay folder is a backup fixture, not a discovery fixture. Use `tests/fixtures/asa/demo`. |
| Others | Section 5. |

### `asa-fcr-coverage-check.py`

**What it does:** says whether the ASA already allows one flow, and which rule decides. It works
**offline** on the discovery file. It looks up the route, which gives the ingress and egress
interfaces; a `policy-route` route-map can change the egress. Then it reads the inbound ACL on the
ingress interface (then the global ACL, then the implicit deny) and the outbound ACL on the egress
interface, top to bottom. The verdict is the worse of the two: `permitted`, `denied_implicit`,
`denied_explicit`, `partial`, `not_in_path`, `no_route` or `needs_engineer`. **Changes devices:**
no. It does not connect at all.

**Before you start:** a discovery file. Use real (pre-NAT) addresses, because ASA ACLs match real
IPs.

**Step by step**

1. A flow that is not allowed yet:

   ```bash
   scripts/asa-fcr-coverage-check.py --input output/asa/fw-dc1-edge01.json \
     --src 10.10.0.25 --dst 10.20.20.30 --proto tcp --port 8443 \
     --output output/fcr/FCR-1001/flow1-check.json
   ```

   - **Purpose (plain words):** checks flow 1 and saves the full answer for the next steps.
   - **Expected output:**
     ```text
     10.10.0.25 -> 10.20.20.30 tcp/8443: denied_implicit
     Inbound: No rule allows it; it reaches the catch-all deny at inside_access_in line 4 (inbound ACL on inside). A new permit goes above that line. Outbound on dmz-app: ... A new permit goes above that line.
     path inside -> dmz-app
     inbound rule inside_access_in line 4: deny ip any any
     outbound dmz-app_access_out on dmz-app (denied_implicit) line 3: deny ip any any
     ```
     Exit code `0`. "Denied" is an answer, not a failure.
   - **If it fails:** see below.

2. A flow that is already allowed:

   ```bash
   scripts/asa-fcr-coverage-check.py --input output/asa/fw-dc1-edge01.json \
     --src 10.10.0.25 --dst 10.20.10.10 --port 443 --output output/fcr/FCR-1001/flow2-check.json
   ```

   - **Purpose (plain words):** `--proto` defaults to `tcp`.
   - **Expected output:**
     `10.10.0.25 -> 10.20.10.10 tcp/443: permitted, Already allowed by inside_access_in line 2 (inbound ACL on inside)., path inside -> dmz-web, inbound rule inside_access_in line 2: permit tcp object-group WEB_CLIENTS object-group DMZ_WEB_SERVERS object-group WEB_PORTS, outbound: no ACL on dmz-web`
   - **If it fails:** as above.

3. A third flow for the next steps, and a flow that does not cross this firewall:

   ```bash
   scripts/asa-fcr-coverage-check.py --input output/asa/fw-dc1-edge01.json \
     --src 10.10.0.40 --dst 10.20.10.10 --port 22 --output output/fcr/FCR-1001/flow3-check.json
   scripts/asa-fcr-coverage-check.py --input output/asa/fw-dc1-edge01.json \
     --src 10.10.0.25 --dst 10.10.0.26 --port 443 --json
   ```

   - **Purpose (plain words):** the first command saves flow 3 (`denied_implicit`). The second shows
     a flow between two hosts on the same interface.
   - **Expected output** of the second: `"10.10.0.25 -> 10.10.0.26 tcp/443: not_in_path"`,
     `"Source and destination are both reached through inside; the traffic does not cross this firewall."`
   - **If it fails:** as above.

An internet destination: add `--scope external --name www.example.com`. If the ASA reaches it only
by its default route, the next step writes the internet pattern (a deny to the private ranges, then
a permit to `any4`).

**Options**

| Option | What it does |
| --- | --- |
| `--input FILE` | Required. The discovery JSON. |
| `--src ADDR` | Required. Source IP or network (`10.10.0.25`, `10.10.0.0/24`). |
| `--dst ADDR` | Required. Destination IP or network. |
| `--proto P` | `tcp`, `udp`, `icmp` or `ip` (default `tcp`). Anything else is answered `needs_engineer`. |
| `--port P` | `443`, `https`, `8000-8080` or `any` (default `any`). |
| `--name NAME` | The DNS name the destination came from, shown in the review. |
| `--scope S` | `internal`, `ours_public` or `external` (from `fcr-destinations-check.py`). |
| `--output FILE` | Save the full check as JSON (needed by the next steps). |

**Exit codes and files:** `0` when the check ran, whatever the verdict. `1` when the discovery file
or an address cannot be read. File: the check JSON (`--output`), which is also written in a dry run.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `FileNotFoundError: ... 'output/asa/nope.json'` | Collect the discovery file first. |
| `AddressValueError: Octet 999 (> 255) not permitted in '10.10.0.999'` | Fix the address. |
| `Protocol 'gre' is not checked automatically yet.` (`needs_engineer`) | An engineer checks this flow by hand. |
| `no_route` | The ASA has no route to the destination. Check the address, or that this is the right firewall. |
| `not_in_path` | The traffic does not cross this ASA. No change is needed here. |
| Port text that is not a number or service, for example `banana` | **Not refused.** The check runs and gives a verdict for a port that does not exist. Validate the intent first (`fcr-intent-validate.py`). |

### `asa-packet-tracer-validate.py`

**What it does:** asks the ASA itself, with `packet-tracer` on the ingress interface the check
found, and compares three things with GAI's check: allow or drop, the egress interface (this
catches policy routing or NAT GAI did not follow), and the ACLs and lines applied. Any difference
fails the run, so the request goes to an engineer. The full packet-tracer output is kept as
evidence. **Changes devices:** no. Packet-tracer simulates a packet; nothing is configured or sent.

**Before you start:** a check file from `asa-fcr-coverage-check.py --output`, and a user allowed to
run `packet-tracer` (privilege 15 by default).

**Step by step**

1. Replay flow 1:

   ```bash
   scripts/asa-packet-tracer-validate.py --host fw-dc1-edge01 --replay tests/fixtures/asa/demo \
     --input output/fcr/FCR-1001/flow1-check.json --discovery output/asa/fw-dc1-edge01.json \
     --output output/fcr/FCR-1001/flow1-trace.json
   ```

   - **Purpose (plain words):** runs (here: replays) the packet-tracer for flow 1 and compares.
     `--discovery` makes sure the simulated packet never uses one of the ASA's own addresses.
   - **Expected output:**
     ```text
     `packet-tracer input inside tcp 10.10.0.25 40000 10.20.20.30 8443` -> drop ((acl-drop) Flow is denied by configured rule)
       inside_access_in (in inside): DROP access-list inside_access_in extended deny ip any any
       same as GAI: action drop
       same as GAI: egress interface dmz-app
       same as GAI: inbound ACL inside_access_in drop at line 4
     ASA agrees with GAI's check (denied_implicit)
     ```
   - **If it fails:** see below.

2. Repeat for flows 2 and 3 (change `flow1` to `flow2`, then `flow3`, in both file names). Flow 2
   ends `ASA agrees with GAI's check (permitted)`.

3. Dry run against a live ASA:

   ```bash
   scripts/asa-packet-tracer-validate.py --host 192.0.2.10 --cred-ref asa-lab \
     --input output/fcr/FCR-1001/flow1-check.json --dry-run
   ```

   - **Purpose (plain words):** prints the packet-tracer command without connecting.
   - **Expected output:**
     ``would run `packet-tracer input inside tcp 10.10.0.25 40000 10.20.20.30 8443` ``
   - **If it fails:** only option mistakes can fail a dry run.

**Options:** the five ASA connection options, plus:

| Option | What it does |
| --- | --- |
| `--input FILE` | Required. The check JSON. |
| `--discovery FILE` | The discovery JSON, so the trace never uses the ASA's own addresses. |
| `--output FILE` | Save the trace result as JSON (with the full output, as evidence). |

**Exit codes and files:** `0` the ASA agrees, or the trace was skipped (`not_in_path`,
`no_route`). `1` the ASA disagrees, or the trace could not run. File: the trace JSON.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `The ASA and GAI's check disagree: engineer must investigate. ...` with `DIFFERENT: ...` lines | The ASA decides differently from GAI's reading (NAT, policy routing, a rule GAI does not model). An engineer must look; do not prepare a change from this flow until it is explained. |
| `no trace: <reason>` (skipped) | The flow does not cross this ASA or has no route. Nothing to trace. |
| `No recorded output for 'packet-tracer input ...'` | The replay folder has no recording for this flow. On a live ASA this cannot happen. |
| Others | Section 5. |

### `asa-change-commands-generate.py`

**What it does:** writes one configuration for the whole FCR: a permit in every ACL that blocks each
flow, with flows merged into as few rules as possible without allowing anything extra. It adds a
remark with the FCR number, the exact rollback, and before/after checks. Existing objects and
object-groups are reused when they hold **exactly** the requested addresses or services; one
address or port is written in the rule; several get a new object-group. A flow blocked by an
explicit deny gets its permit just above that deny, with a `! PREVIOUSLY DENIED by <ACL> line <n>:
<rule>` comment for the on-shift engineer. An internet host reached only by the default route gets
the internet pattern. **Changes devices:** no. It writes files for an engineer to approve.

**Before you start:** the discovery file and one check file per flow.

**Step by step**

1. Prepare the whole FCR from three checks:

   ```bash
   scripts/asa-change-commands-generate.py --discovery output/asa/fw-dc1-edge01.json \
     --input output/fcr/FCR-1001/flow1-check.json --input output/fcr/FCR-1001/flow2-check.json \
     --input output/fcr/FCR-1001/flow3-check.json \
     --fcr FCR-1001 --description "App tier access" --output output/fcr/FCR-1001/change.json
   ```

   - **Purpose (plain words):** works out the commands for every flow that is not allowed yet and
     saves them with their rollback.
   - **Expected output:**
     ```text
     ready: 1 of 3 flow(s) need nothing on FW-DC1-EDGE01; 2 need 3 new rule(s) in inside_access_in, dmz-app_access_out.
     flow 1 10.10.0.25 -> 10.20.20.30 tcp/8443: ready (rule 1, 3)
     flow 2 10.10.0.25 -> 10.20.10.10 tcp/443: no_change
     flow 3 10.10.0.40 -> 10.20.10.10 tcp/22: ready (rule 2)
     object: reuse object DMZ_WEB_01 for 10.20.10.10/32: same contents; already used in 1 other ACL(s)
     ```
     `output/fcr/FCR-1001/change.config.txt`:
     ```text
     access-list inside_access_in line 4 remark FCR-1001 App tier access
     access-list inside_access_in line 5 extended permit tcp host 10.10.0.25 host 10.20.20.30 eq 8443
     access-list inside_access_in line 6 extended permit tcp host 10.10.0.40 object DMZ_WEB_01 eq 22
     access-list dmz-app_access_out line 3 remark FCR-1001 App tier access
     access-list dmz-app_access_out line 4 extended permit tcp host 10.10.0.25 host 10.20.20.30 eq 8443
     write memory
     ```
     `change.rollback.txt` holds the matching `no access-list ...` lines and `write memory`.
   - **If it fails:** see below.

2. One flow on its own (the older per-flow format):

   ```bash
   scripts/asa-change-commands-generate.py --discovery output/asa/fw-dc1-edge01.json \
     --input output/fcr/FCR-1001/flow1-check.json --fcr FCR-1001 \
     --output output/fcr/FCR-1001/flow1-change.json --one-flow
   ```

   - **Purpose (plain words):** the commands for flow 1 only.
   - **Expected output:**
     `ready: Add one permit to inside_access_in (interface ACL) above line 4 and one to dmz-app_access_out (outbound ACL on dmz-app) above line 3.`,
     then the four `access-list ...` lines and `write memory`, written to `flow1-change.config.txt`.
   - **If it fails:** `--one-flow takes one --input`: give only one check file.

**Options**

| Option | What it does |
| --- | --- |
| `--discovery FILE` | Required. The discovery JSON. |
| `--input FILE` | Required. A check JSON; repeat once per flow. A file named `flow<N>-check.json` keeps its flow number `N`. |
| `--fcr FCR` | Required. The FCR number, used in the ACL remark. |
| `--description TEXT` | A short purpose for the remark. |
| `--one-flow` | Prepare one flow on its own. |
| `--output FILE` | Write the change as JSON, plus `<name>.config.txt` and `<name>.rollback.txt` beside it. When nothing needs configuring, the two text files are removed. |

**Exit codes and files:** `0` prepared (including "nothing needed"), `1` an input could not be
read. The script never applies anything.

**Troubleshooting:** `--one-flow takes one --input`; a `FileNotFoundError` means a check file is
missing (run the coverage check first). Read every `warning: flow N: ...` line before approving.

### `fcr-reviewer-pack-export.py`

**What it does:** writes the evidence report from a run folder. The report gives the decision, a
summary, the request as read, and for each flow the proof: interfaces, route, ACL bindings, the
lines that decide it with their hit counts, the objects they use, and the full packet-tracer
output. It ends with the configuration, rollback, checks and an approval table. Files are named
with the FCR number and the UTC date and time, so a new run does not overwrite a report already
shared:

- `<FCR>_<YYYY-MM-DD_HHMM>UTC_evidence.docx`: the Word report for management and the approver;
- `..._review.md`: the same in Markdown;
- `..._config.txt` and `..._rollback.txt`: only when something needs configuring.

**Changes devices:** no.

**Before you start:** a run folder with `flow<N>-check.json` files (and, if available, the intent,
discovery, NetBox locations, traces and `change.json`), from `run-all-asa-fcr-steps.py` or the
scripts above.

**Step by step**

1. Write the pack for the folder `run-all-asa-fcr-steps.py` made (next section):

   ```bash
   scripts/fcr-reviewer-pack-export.py --run-dir output/fcr/FCR-2001
   ```

   - **Purpose (plain words):** builds the report from the files in the folder.
   - **Expected output:**
     ```text
     FCR-2001   ok   Configuration prepared for the on-shift engineer's approval. 1 of 5 flow(s) need nothing on FW-DC1-EDGE01; 4 need 5 new rule(s) in dmz-app_access_out, dmz-web_access_in, inside_access_in; flow 5 previously denied by inside_access_in line 3: the new permit goes just above it. ..., 5 flow(s); 5 new rule(s), 12 configuration line(s) for the FCR, flow 5: PREVIOUSLY DENIED by inside_access_in line 3: deny tcp any object DMZ_APP_DB eq sqlnet (hit count 7; ...), wrote output/fcr/FCR-2001/FCR-2001_2026-12-31_1929UTC_evidence.docx, wrote output/fcr/FCR-2001/FCR-2001_2026-12-31_1929UTC_review.md, wrote ..._config.txt, wrote ..._rollback.txt -
     ```
   - **If it fails:** see below.

2. For the folder you built by hand (above), with the FCR number given:

   ```bash
   scripts/fcr-reviewer-pack-export.py --run-dir output/fcr/FCR-1001 --fcr FCR-1001
   ```

   - **Purpose (plain words):** that folder has no intent file, so the number is given on the
     command line.
   - **Expected output:** `FCR-1001  ok  Configuration prepared ... wrote output/fcr/FCR-1001/FCR-1001_<date>_<time>UTC_evidence.docx ...`
   - **If it fails:** see below.

3. Preview the file names only: add `--dry-run`. The output says `would write ...` for each file.

**Options**

| Option | What it does |
| --- | --- |
| `--run-dir DIR` | Required. The run folder. |
| `--fcr FCR` | FCR number (default: from the intent file, else the folder name). |
| `--description TEXT` | One-line purpose (default: the FCR title). |
| `--output FILE` | The Word file to write (default `<run-dir>/<FCR>_<date>_<time>UTC_evidence.docx`). |

**Exit codes and files:** `0` written, `1` not. Two runs in the same minute produce the same file
names, so the second replaces the first.

**Troubleshooting:** `no flow<N>-check.json files in <dir>: run the coverage check first`: the
folder is wrong or empty.

### `run-all-asa-fcr-steps.py`

**What it does:** runs every ASA step for one FCR, in order, by calling the scripts above: import,
destinations, validate, login, discovery, NetBox, then for each flow coverage and packet-tracer,
then one configuration and the evidence report. It prints the exact command of every step, so an
engineer can repeat any step by hand. This is what the GAI agent does for an ASA FCR, without any
AI. **Changes devices:** no.

**Before you start:** for a live ASA, SSH works with a read-only user
([`asa-firewall-login-check.py`](#asa-firewall-login-checkpy)). For the NetBox steps: `NETBOX_URL` and
the token, or `--skip-netbox`.

**Step by step**

1. The sample Word FCR against the demo ASA:

   ```bash
   scripts/run-all-asa-fcr-steps.py --fcr-file tests/fixtures/fcr/FCR-2001-sample.docx \
     --host fw-dc1-edge01 --replay tests/fixtures/asa/demo --skip-netbox
   ```

   - **Purpose (plain words):** the whole FCR flow from a Word document, with no devices. It takes
     about 10 seconds.
   - **Expected output:** every step on standard error, for example
     ```text
     === Step 1: Read the FCR Word document
         $ scripts/fcr-word-intent-import.py --input tests/fixtures/fcr/FCR-2001-sample.docx --output output/fcr/_intake/FCR-2001-sample.json
         ...
         -> OK
     === Step 4: Log in to the firewall
         $ scripts/asa-firewall-login-check.py --host fw-dc1-edge01 --port 22 --replay tests/fixtures/asa/demo
         ...
     ```
     then the summary table, one line per flow:
     ```text
     10.10.0.25 -> 10.20.20.30 tcp/8443 ok         Not allowed - new rule prepared     -
     10.10.0.25 -> 10.20.10.10 tcp/443 ok         Already allowed - no change needed  -
     203.0.113.10 -> 10.20.20.30 tcp/8443 ok         Not allowed - new rule prepared     -
     10.20.10.10 -> 10.50.1.10 tcp/873 ok         Not allowed - new rule prepared     -
     10.10.0.25 -> 10.20.20.50 tcp/1521 ok         Previously denied by an explicit rule - new rule prepared above it -
     ```
     `output/fcr/FCR-2001/` now holds `intent.json`, `discovery-fw-dc1-edge01.json`,
     `flow1-check.json` to `flow5-trace.json`, `change.json`, `change.config.txt`,
     `change.rollback.txt`, and the four `FCR-2001_<date>_<time>UTC_*` files.
   - **If it fails:** a step that fails prints `ERROR: ...` and `-> FAILED`; read that step.

2. Flows typed on the command line instead of a Word file, as JSON:

   ```bash
   scripts/run-all-asa-fcr-steps.py --fcr FCR-1001 --host fw-dc1-edge01 \
     --replay tests/fixtures/asa/demo --skip-netbox --flow 10.10.0.25,10.20.20.30,tcp,8443 --json
   ```

   - **Purpose (plain words):** `--flow SRC,DST,PROTO,PORT` adds a flow (repeatable).
   - **Expected output:**
     `{"collector": "run-all-asa-fcr-steps", "results": [{"device": "10.10.0.25 -> 10.20.20.30 tcp/8443", "status": "ok", "changes": ["Not allowed - new rule prepared"], ...}]}`
   - **If it fails:** `give --fcr-file, or --fcr with at least one --flow`.

3. Live, with NetBox *(Not run: needs a live ASA and NetBox)*:

   ```bash
   scripts/run-all-asa-fcr-steps.py --fcr-file input/fcr/FCR-2002.docx \
     --host 192.0.2.10 --cred-ref asa-lab --enable-ref asa-enable --site DC1
   ```

   - **Purpose (plain words):** the full flow on a real ASA, keeping NetBox current on the way.
   - **Expected output:** as in example 1, plus the NetBox steps.
   - **If it fails:** read the failed step; each step's troubleshooting is above.

**Options**

| Option | What it does |
| --- | --- |
| `--fcr-file FILE` | The FCR `.docx`, or an intent JSON (possibly reviewed). |
| `--fcr FCR` | The FCR number (default: from `--fcr-file`). |
| `--description TEXT` | For the ACL remark (default: the FCR title). |
| `--flow SRC,DST,PROTO,PORT` | A flow, for example `10.10.0.25,10.20.20.30,tcp,8443` (repeatable; added to the file's flows). |
| `--out-dir DIR` | Where results go (default `output/fcr/<FCR>`). |
| `--host`, `--cred-ref`, `--enable-ref`, `--port`, `--replay` | The ASA connection (as in [`asa-firewall-login-check.py`](#asa-firewall-login-checkpy)). |
| `--site SITE` | The firewall's data centre in NetBox (default `DC1`). |
| `--netbox-url URL`, `--token-ref REF` | NetBox and its token. |
| `--skip-netbox` | Skip the NetBox steps. |

**Exit codes and files:** `0` every flow prepared, `1` all failed, `2` some failed. Files: the run
folder above.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `give --fcr-file, or --fcr with at least one --flow` | Give the request. |
| A flow line `failed` with an empty `ERROR` column | One of that flow's steps failed. The reason is in the step log on standard error, for example `ERROR: AsaError: No recorded output for 'packet-tracer input inside tcp 10.10.0.25 40000 10.20.20.99 8443'`. The configuration is still prepared from GAI's check, but that flow has no packet-tracer evidence. |
| `--flow 10.10.0.25,10.20.20.30` (no protocol and port) | Taken as `tcp/any`. Give all four parts. |
| Others | The failing step's own table above, and section 5. |

### `fcr-inbox-poll.py`

**What it does:** processes every new FCR `.docx` dropped in the inbox folder. It imports it,
resolves destinations, validates it, and asks NetBox which devices hold its addresses. It then runs
`run-all-asa-fcr-steps.py` on each ASA on the path (a flow between DMZs of two firewalls is checked
on both), and writes `<FCR>_<date>_<time>UTC_summary.md`. Finally it moves the document to
`processed/`, or to `failed/` with a `.reason.txt`. Word lock files (`~$...`) and files changed in
the last `--settle` seconds are left for the next run. A device with no GAI scripts yet (FTD, IOS,
NX-OS) or no login details is reported. **Changes devices:** no.

On a server it runs every minute from the `gai-fcr-inbox.timer`, as the jobs user, in
`/var/lib/gai-jobs` (so the inbox is `/var/lib/gai-jobs/input/fcr`).
[Guide 07](07-process-fcrs-automatically.md) explains the set-up.

**Before you start:** the inventory and one run of `netbox-devices-sync.py`, so NetBox knows every
device's networks. The device and NetBox credentials and `NETBOX_URL`. Only one scheduled job runs at
a time (`output/.gai-jobs.lock`).

**Step by step**

1. Dry run on a scratch inbox:

   ```bash
   mkdir -p input/fcr && cp tests/fixtures/fcr/FCR-2001-sample.docx input/fcr/
   scripts/fcr-inbox-poll.py --inbox input/fcr --settle 0 --dry-run
   ```

   - **Purpose (plain words):** creates the inbox, drops the sample in, and shows what would be
     processed. `--settle 0` takes files that were copied a moment ago.
   - **Expected output:** `FCR-2001-sample.docx   ok   dry run -`, and the file stays in the inbox.
   - **If it fails:** `input/fcr is not a folder`: create it.

2. Process it against the demo ASA, without NetBox:

   ```bash
   cat > ~/gai-asa-demo.toml <<'EOF'
   [netbox]
   token_ref = "netbox"

   [[device]]
   host = "192.0.2.10"
   platform = "cisco-asa"
   site = "DC1"
   cred_ref = "asa-lab"
   replay = "tests/fixtures/asa/demo"
   EOF
   scripts/fcr-inbox-poll.py --inbox input/fcr --settle 0 --inventory ~/gai-asa-demo.toml \
     --all-devices --skip-netbox
   ```

   - **Purpose (plain words):** the first command writes a one-firewall inventory that replays the
     demo ASA. The second processes the inbox. `--all-devices` checks every inventory device instead
     of asking NetBox, and `--skip-netbox` does not update NetBox.
   - **Expected output** (about 15 seconds):
     ```text
     FCR-2001   ok   FW-DC1-EDGE01: Configuration prepared for the on-shift engineer's approval. 1 of 5 flow(s) need nothing on FW-DC1-EDGE01; 4 need 5 new rule(s) ..., summary: output/fcr/FCR-2001/FCR-2001_2026-12-31_1939UTC_summary.md, moved to input/fcr/processed/FCR-2001-sample.docx -
     ```
     The device's report is in `output/fcr/FCR-2001/FW-DC1-EDGE01/`.
   - **If it fails:** see below.

3. A file that is not a Word document:

   ```bash
   echo "not a word file" > input/fcr/FCR-9999.docx
   scripts/fcr-inbox-poll.py --inbox input/fcr --settle 0 --inventory ~/gai-asa-demo.toml --all-devices --skip-netbox
   ```

   - **Purpose (plain words):** shows what happens to a bad file.
   - **Expected output:** exit code `1`,
     `FCR-9999.docx  failed  FCR-9999.docx: GAI reads Word .docx only: open it in Word, Save As > Word Document (.docx), and drop it in the inbox again.`
     The file is moved to `input/fcr/failed/` with `FCR-9999.docx.reason.txt` holding the same
     sentence.
   - **If it fails:** nothing to fix; tell the requester.

4. On a server, run the timer job now: `sudo systemctl start gai-fcr-inbox` (guide 07, A5).

**Options**

| Option | What it does |
| --- | --- |
| `--inbox DIR` | The folder FCRs are dropped in (default `input/fcr`). |
| `--out-dir DIR` | Where each FCR's folder goes (default `output/fcr`). |
| `--inventory FILE` | Device inventory (default `GAI_DEVICES` or `~/.config/gai/devices.toml`). |
| `--settle S` | Seconds a file must be unchanged before it is read (default 15). |
| `--all-devices` | Check every inventory device instead of asking NetBox (NetBox down, or a test). |
| `--skip-netbox` | Do not update NetBox from the devices during the runs. |

**Exit codes and files:** `0` every FCR processed (or none waiting), `1` all failed, `2` some
failed. Files: `output/fcr/<FCR>/` with the summary and one sub-folder per device, plus
`input/fcr/processed/` and `input/fcr/failed/`.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `no new FCR` (skipped) | Nothing waiting, or the file was copied less than `--settle` seconds ago. |
| `netbox-devices-sync pid <n> is running; the next run picks the FCRs up` (skipped) | Another scheduled job holds the lock. Wait a minute. |
| `GAI reads Word .docx only: ...` | Not a `.docx`. |
| `the document could not be read: ...` | The `.docx` is damaged or has no flows table. |
| `the names in the request could not be resolved (see the step above)` | DNS failed; see `fcr-destinations-check.py`. |
| `the request has problems the requester must fix (see the step above)` | Validation failed; see `fcr-intent-validate.py`. |
| `NetBox could not say where the addresses are (see the step above)` | NetBox is unreachable or empty. Run `netbox-devices-sync.py`, or use `--all-devices`. |
| `no device could be checked` / `a device run failed` | Read the device's step log above the table. |
| `<inbox> is not a folder` | Create the folder, or fix `--inbox`. |

### `fcr-intake-plan.py`

**What it does:** analyses one FCR the way the portal does after **Upload FCR** or **Re-run
analysis**. It reads the approval emails' sender, date and subject (`.eml`, `.msg` or `.pdf`), and
reads the Word file (or the intake stored in `gai.fcr_intents` for `--fcr-id`, which works the same
for Word, inbox and Jira). It then resolves destinations, validates, locates devices (NetBox or
`--all-devices`), and runs `run-all-asa-fcr-steps.py` on each ASA. It writes the summary as
Markdown and JSON, and records the coverage verdicts in the database when one is configured.
**Changes devices:** no.

**Before you start:** either `--word-file` or `--fcr-id` (with `GAI_DATABASE_URL`), and the
inventory.

**Step by step**

1. A Word file with an approval email, against the demo ASA:

   ```bash
   scripts/fcr-intake-plan.py --word-file tests/fixtures/fcr/FCR-2001-sample.docx \
     --email-file approval.eml --inventory ~/gai-asa-demo.toml --skip-netbox --all-devices \
     --out-dir output/intake-2001
   ```

   (`approval.eml` is any saved email; the one tested had `From: Approver One <approver1@example.com>`
   and `Subject: Approved: FCR-2001 DMZ application access`.)

   - **Purpose (plain words):** the portal's analysis, by hand, with no devices or database.
   - **Expected output:**
     `FCR-2001   ok   FW-DC1-EDGE01: Configuration prepared for the on-shift engineer's approval. ..., summary: output/intake-2001/FCR-2001_2026-12-31_1941UTC_summary.md -`.
     The folder holds `email_metadata.json` (sender, `sent_at`, subject), `intent.json`,
     `summary.json`, the summary `.md` and `FW-DC1-EDGE01/` with the evidence report.
   - **If it fails:** see below.

2. Re-run a stored intake from the database *(tested only up to the database lookup)*:

   ```bash
   scripts/fcr-intake-plan.py --fcr-id 42 --out-dir /var/lib/gai-jobs/output/fcr-42
   ```

   - **Purpose (plain words):** analyses FCR number 42 from the portal's database.
   - **Expected output:** as in example 1. With no stored intake, the tested message is
     `FCR #42 has no stored intake row in gai.fcr_intents`.
   - **If it fails:** see below.

The `--help` example with `--inventory deploy/devices.example.toml` needs real ASAs at the
example addresses, so offline it ends `failed ... a device analysis failed`. Use a replay
inventory, as in example 1.

**Options**

| Option | What it does |
| --- | --- |
| `--word-file FILE` | The FCR `.docx` to import. |
| `--fcr-id ID` | The FCR's ID in `gai.fcrs`; loads the stored intake. Needs `GAI_DATABASE_URL`. |
| `--email-file FILE` | An approval email (`.msg`, `.eml` or `.pdf`), as `<path>` or `<attachment_id>:<path>` (repeatable). |
| `--inventory FILE` | Device inventory. |
| `--out-dir DIR` | Where results go. |
| `--site SITE` | Site passed to `run-all-asa-fcr-steps.py`. |
| `--netbox-url URL`, `--token-ref REF` | NetBox and its token. |
| `--skip-netbox` | No NetBox queries. |
| `--dns-server ADDR` | DNS server for the destinations check. |
| `--all-devices` | Check every inventory device instead of asking NetBox. |

**Exit codes and files:** `0`, `1` or `2` as usual. Files in `--out-dir`, as above.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `Provide --word-file or --fcr-id` | Give one. |
| `GAI_DATABASE_URL is required with --fcr-id` | Load the database connection. |
| `FCR #42 has no stored intake row in gai.fcr_intents` | Wrong ID, or the FCR was never taken in. |
| `Word file not found: <path>` / `Word import failed: ...` | Check the file (see `fcr-word-intent-import.py`). |
| `Destination resolution failed` / `Intent validation failed; needs clarification` / `NetBox IP location check failed` | The step of that name failed. Its output is above the table. |
| `no device could be checked` / `a device analysis failed` | Read the device's step log. |

---
## 11. NetBox and IPAM

GAI keeps NetBox as the map of which networks sit behind which firewall interface. The FCR flow
uses that map to send each request to the right firewalls. These scripts read and write NetBox
only; they never change a device.

All four need `NETBOX_URL` (or `--netbox-url`, or `[netbox] url` in the inventory) and the NetBox
API token as the password of credential `netbox` (`GAI_CRED_NETBOX_PASSWORD`, or OpenBao). On a
server, `jobs.env` has both. Inside the worker container, NetBox is `http://netbox:8080`.

### `netbox-ipam-sync.py`

**What it does:** puts each firewall's site, interfaces (label = nameif, the zone such as
`dmz-web`), its addresses (and the failover standby address), each connected network and each
sub-interface VLAN into NetBox. It classifies every segment (Management, Transit / uplink, or Server
segment (DMZ)) and writes the reason on the prefix. It is safe to run again: only differences are
written, and nothing is deleted. What the firewall no longer reports is marked deprecated, and
becomes active again if it comes back. Existing NetBox objects are adopted (tag `gai-managed`).
Conflicts are reported, never overwritten.

**A network another device already uses is held back** ("NEEDS APPROVAL") unless it is clearly a
management or point-to-point network, already tagged `Approved`, or approved with
`--approve-shared`. Its prefix gets the tag `gai-needs-review`; a person approves it in the NetBox
web page by adding the tag `Approved`
([guide 07, Part D3](07-process-fcrs-automatically.md#part-d3-review-and-approve-in-the-netbox-web-page)).
**Changes devices:** no; it writes NetBox only.

**Before you start:** a discovery file per firewall (`asa-firewall-config-collect.py`), and a NetBox
token that may write.

**Step by step** *(the NetBox examples were not run for this guide: they need a NetBox you may
write to; the error messages below were produced on 2026-12-31)*

1. See what would change:

   ```bash
   scripts/netbox-ipam-sync.py --input output/asa/fw-dc1-edge01.json --site DC1 --dry-run
   ```

   - **Purpose (plain words):** compares the firewall with NetBox and lists the differences as
     `would create ...` and `would update ...`, without writing. A dry run still **reads** NetBox, so
     it needs the URL and the token.
   - **Expected output:** `would create ...` and `would update ...` lines for each NetBox object
     (the live run says `created ...`, `updated ...` and `deprecated ...`). Then
     `NEEDS APPROVAL: ...` for shared networks, `<n> objects already up to date`, and `segment: ...`
     for each non-DMZ segment.
   - **If it fails:** `Give --netbox-url or set NETBOX_URL`, or
     `Credential 'netbox' not found in environment (...)`: load the settings (section 1).

2. Add one DMZ at a time while testing:

   ```bash
   scripts/netbox-ipam-sync.py --input output/asa/fw-dc1-edge01.json --site DC1 --interface dmz-web
   ```

   - **Purpose (plain words):** writes only the `dmz-web` segment. Nothing is marked stale in this
     mode.
   - **Expected output:** `created ...` lines for that segment, or `no changes`.
   - **If it fails:** `<firewall> has no interface named dmz-wbe; its interfaces are: outside, inside, ...`:
     fix the name.

3. Approve a network you know is shared (a person's decision):

   ```bash
   scripts/netbox-ipam-sync.py --input output/asa/fw-dc1-edge01.json --site DC1 \
     --interface management --approve-shared 192.168.255.0/24
   ```

   - **Purpose (plain words):** writes the management segment even though another device in NetBox
     uses the same network. The approval is remembered with the `Approved` tag.
   - **Expected output:** a line starting `shared: 192.168.255.0/24 (management): approved with --approve-shared`.
   - **If it fails:** inside Claude Code the script refuses on purpose:
     `--approve-shared is refused inside Claude Code: approving a shared network is a person's decision. Run the command yourself in a normal terminal.`

**Options**

| Option | What it does |
| --- | --- |
| `--input FILE` | Required. A discovery JSON; repeat for several firewalls. |
| `--site SITE` | Required. The data centre the firewalls are in, for example `DC1`. |
| `--netbox-url URL` | NetBox (default `NETBOX_URL`). |
| `--interface NAMEIF` | Sync only this interface (repeatable). Nothing is marked stale. |
| `--approve-shared NETWORK` | Approve sharing this network (repeatable), for example `10.0.0.0/24`. Refused inside Claude Code. |
| `--token-ref REF` | Credential holding the token (default `netbox`). |

**Exit codes:** `0` all firewalls synced, `1` all failed, `2` some failed. Held networks are not
failures. No local files.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `Give --netbox-url or set NETBOX_URL` | Set `NETBOX_URL`. |
| `NetBox not reachable at http://127.0.0.1:9: ConnectionError` | Wrong URL or NetBox is down (`sudo gaictl status`). |
| `NetBox refused the API token (HTTP 401); check the token and that it may write.` | Wrong or read-only token. Make a write token in NetBox and store it (`sudo gaictl cred-put netbox`). |
| `NetBox <method> <path> returned HTTP <code>: ...` | NetBox refused one change; the text says why. |
| `<firewall>: the discovery has no named interfaces; not syncing, as that would deprecate every address GAI recorded for it. Collect the firewall again.` | The discovery file is empty or damaged. Collect again. |
| `cannot read <file>: ...` | The discovery file is missing. |
| `NEEDS APPROVAL: <network> ...: also used in NetBox by ...` | Not an error. Approve it in NetBox (tag `Approved`), or with `--approve-shared`, if the sharing is correct. |
| `conflict: ...` | An address belongs to another device, or a prefix is scoped to another site. GAI leaves it; fix it in NetBox. |
| `'<text>' is not a network such as 10.0.0.0/24` | `--approve-shared` needs a network boundary. |

### `netbox-ip-address-check.py`

**What it does:** says which data centre, firewall and zone (DMZ) an address lives in. It finds the
most specific GAI-managed prefix containing the address, and the firewall interface connected to
it. An address on no firewall-connected network is reported as reached through a router.
**Changes devices:** no; it reads NetBox only.

**Before you start:** `netbox-ipam-sync.py` (or `netbox-devices-sync.py`) has filled NetBox.

**Step by step** *(Not run: needs a filled NetBox)*

1. Locate two addresses:

   ```bash
   scripts/netbox-ip-address-check.py --ip 10.20.20.30 --ip 10.10.0.25 --output output/fcr/locations.json
   ```

   - **Purpose (plain words):** for each address, the site, firewall, interface and zone, saved as
     JSON.
   - **Expected output:** one line per address, with status `ok` when it is found, for example
     `10.20.20.30 is in 10.20.20.0/24, the dmz-app segment of FW-DC1-EDGE01 at DC1.`. An address on
     no firewall network has status `missing`, with
     `... is not on a network directly connected to any firewall GAI knows (no GAI-managed prefix contains it). It is reached through a router; ...`.
     `missing` is not a failure.
   - **If it fails:** see below.

2. JSON for a program: add `--json`.

**Options**

| Option | What it does |
| --- | --- |
| `--ip ADDR` | Required. An address to locate (repeatable). |
| `--netbox-url URL`, `--token-ref REF` | NetBox and its token. |
| `--output FILE` | Save the locations as JSON. |

**Exit codes and files:** `0`, `1` or `2`. File: the locations JSON.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `Give --netbox-url or set NETBOX_URL` / `NetBox not reachable at ...` (both tested) / `NetBox refused the API token (HTTP 401).` | As for `netbox-ipam-sync.py`. |
| `<ip>: NetBox has no GAI data yet: run scripts/netbox-ipam-sync.py for the firewalls first.` | NetBox has never been filled by GAI. Run `netbox-devices-sync.py`. |
| `... It is reached through a router; the firewall route lookup decides the path.` | The address is on no firewall-connected network in NetBox. Either NetBox is not synced yet, or the address really is behind a router. |
| `<ip> is in <prefix>, but no firewall interface address is recorded in it.` | The prefix exists but no firewall address is in it. Sync the firewall again. |
| `'<text>' is not an IP address` | `--ip` takes one address, not a network. |

### `netbox-devices-sync.py`

**What it does:** keeps NetBox in step with every inventory device. For each ASA it runs
`asa-firewall-config-collect.py` and then `netbox-ipam-sync.py`, so a new DMZ is in NetBox after the
next run, and FCRs for it go to the right firewall. One device failing does not stop the others.
Shared networks are held for a person, exactly as with `netbox-ipam-sync.py`; this script never
approves them. Platforms with no collector yet (FTD, IOS, NX-OS, Onyx) are listed and skipped. It
records each device's reported name in `output/inventory/devices.json`. **Changes devices:** no.

On a server it runs every 30 minutes from `gai-netbox-sync.timer`.

**Before you start:** the inventory, the device and NetBox credentials, and `NETBOX_URL`. Only one
scheduled job runs at a time.

**Step by step**

1. Read the demo ASA without writing NetBox:

   ```bash
   scripts/netbox-devices-sync.py --inventory ~/gai-asa-demo.toml --skip-netbox
   ```

   - **Purpose (plain words):** reads every inventory device (here one replay ASA) and records its
     name. `--skip-netbox` leaves NetBox alone.
   - **Expected output:** `FW-DC1-EDGE01   ok   read FW-DC1-EDGE01: 6 interface(s) -`, and
     `output/inventory/devices.json` holds `"192.0.2.10": {"model": "ASAv", "name": "FW-DC1-EDGE01", "platform": "cisco-asa", "site": "DC1", "status": "read", ...}`.
   - **If it fails:** see below.

2. With the mixed replay inventory from section 1, as a dry run:

   ```bash
   scripts/netbox-devices-sync.py --inventory ~/gai-replay-devices.toml --skip-netbox --dry-run
   ```

   - **Purpose (plain words):** shows which devices it would read and which it skips.
   - **Expected output:**
     ```text
     sw-acc-01                 skipped    no GAI collector for Cisco IOS-XE yet: add it to NetBox by hand -
     n9k-core-01               skipped    no GAI collector for Cisco Nexus (NX-OS) yet: add it to NetBox by hand -
     asa-edge-01               ok         dry run                             -
     ftd-dc1-pri               skipped    no GAI collector for Cisco FTD yet: add it to NetBox by hand -
     ```
   - **If it fails:** see below.

3. One device, live, with NetBox *(Not run)*:
   `scripts/netbox-devices-sync.py --device 192.0.2.10`. On a server:
   `sudo systemctl start gai-netbox-sync`.

**Options**

| Option | What it does |
| --- | --- |
| `--inventory FILE` | Device inventory (default `GAI_DEVICES` or `~/.config/gai/devices.toml`). |
| `--skip-netbox` | Read the devices only. |
| `--collector-run-id ID` | Link this run to a `gai.collector_runs` row (used by the portal). |
| `--device NAME` | (Standard option.) Only this device, by host or name. |

**Exit codes and files:** `0` all read (or skipped), `1` all failed, `2` some failed. Files:
`output/inventory/devices.json`, and `output/inventory/discovery-<host>.json` with its `.raw/`
folder.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `<file> does not exist: copy deploy/devices.example.toml there and list your devices` | Create the inventory. |
| `could not read the device: AsaError: ...` | The collect step failed. The step log above the table shows the exact command; repeat it by hand. |
| `no GAI collector for <platform> yet: add it to NetBox by hand` (skipped) | Expected for non-ASA devices in this release. |
| `<job> pid <n> is running; the next run syncs` (skipped) | Another scheduled job holds the lock. |
| NetBox messages | As for `netbox-ipam-sync.py`. |

### `netbox-device-inventory-export.py`

**What it does:** builds the backup inventory. It reads every active network device and FMC manager
from NetBox (every page), maps NetBox platforms and roles to GAI's, applies the `devices.toml`
overrides, and reports any device that is not configured for backup with the exact reason. It never
stores a secret. With `--apply` it writes `gai.devices` and `gai.managers` through the worker's
database functions; without it, it only reports (the default is a dry run). **Changes devices:** no.

[Guide 10](10-add-devices-for-backup.md) is the full walk-through, with every NetBox field and every
"not configured" reason.

**Step by step**

1. Report from `devices.toml` only (no NetBox), to a file:

   ```bash
   scripts/netbox-device-inventory-export.py --inventory ~/gai-replay-devices.toml --skip-netbox \
     --output output/inventory-export.json
   ```

   - **Purpose (plain words):** shows how GAI reads each device, without NetBox or the database.
   - **Expected output:**
     ```text
     sw-acc-01                 ok         platform=iosxe, role=other (default:<none>->other), backup=enabled, dry-run -
     ...
     asa-edge-01               ok         platform=asa, role=perimeter (rule:contains('firewall'):firewall->perimeter), backup=enabled, dry-run -
     ```
     `output/inventory-export.json` lists each device with `platform`, `role`, `role_mapping`,
     `site`, `mgmt_host`, `cred_ref`, `configured_for_backup` and `not_configured_reason`.
   - **If it fails:** see below.

2. Apply to the database *(run on a throwaway test database on 2026-12-31)*:

   ```bash
   scripts/netbox-device-inventory-export.py --inventory ~/gai-replay-devices.toml --skip-netbox --apply --json
   ```

   - **Purpose (plain words):** writes the devices into `gai.devices`, so the fleet scripts and the
     portal know them. `GAI_DATABASE_URL` must point at GAI's database as `gai_worker`.
   - **Expected output:** `"applied to gai.devices"` for each device. In the test, the FTD failed
     with `CheckViolation: new row for relation "devices" violates check constraint "ftd_needs_manager"`,
     because an FTD must belong to an FMC manager (see below). The exit code was `2`.
   - **If it fails:** see below.

3. The normal run on a server, from NetBox: guide 10, section 6.

**Options**

| Option | What it does |
| --- | --- |
| `--netbox-url URL` | NetBox (default `NETBOX_URL` or `[netbox] url` in the inventory). |
| `--token-ref REF` | Token credential (default `NETBOX_TOKEN_REF` or `netbox`). |
| `--inventory FILE` | `devices.toml` with `[role_map]` and lab or replay overrides. |
| `--output FILE` | Write the merged inventory JSON. |
| `--apply` | Write `gai.devices` and `gai.managers` (off by default). |
| `--database-url URL` | Database for `--apply` (default `GAI_DATABASE_URL`). |
| `--allow-mass-disable` | With `--apply`: allow marking more than 20% of the enabled devices as missing from NetBox. Use it only after checking that NetBox really lost them. |
| `--skip-netbox` | Use `devices.toml` only. |

**Exit codes and files:** `0`, `1` or `2`. File: `--output` JSON. With `--apply`, the database.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `Give --netbox-url, set NETBOX_URL...` / `NetBox refused the API token (HTTP 401/403)` | As in [guide 10, section 6](10-add-devices-for-backup.md#6-run-the-inventory-export-by-hand-dry-run-then---apply). |
| `not configured: <reason>` | The device lacks a field; [guide 10, section 7](10-add-devices-for-backup.md#7-meaning-of-every-not-configured-for-backup-reason-and-how-to-fix-it) lists every reason. |
| `CheckViolation: ... check constraint "ftd_needs_manager"` | An FTD must be linked to its FMC manager. Add the FMC in NetBox (platform `cisco-fmc`) and link the FTD to it. An FTD listed only in `devices.toml` cannot be applied. The dry run does not warn about this. |
| `refusing to mark <n> of <m> enabled devices missing (limit 0.2): check NetBox, then re-run with --allow-mass-disable` *(from source)* | NetBox returned far fewer devices than before. Check NetBox first; use `--allow-mass-disable` only if the removal is real. |
| `Invalid role '...' in ...; expected one of: ...` | Fix the `[role_map]` target: `perimeter`, `internal`, `vpn`, `switch`, `router` or `other`. |
| Database messages | Section 5. |

---

## 12. Configuration history and drift

These four scripts work on what `device-backups-run.py` stored. They need `GAI_DATABASE_URL`
(`gai_worker`) and the stored files under `$GAI_JOBS/configs` (or `--configs-dir`). Every example
here was run on a throwaway test database on 2026-12-31. The test stored `sw-acc-01` as version 2,
then stored it again from a copy with one more VLAN as version 4.

### `device-config-diff.py`

**What it does:** compares two stored versions of a device's (or FMC manager's) configuration, by
version number or by UTC date. A date means "the latest version at or before the end of that day".
The output is a unified diff, or side by side, with the section each change is in (the CLI block
header, or the FMC rule or object ID). **Changes devices:** no.

**Step by step**

1. By version number:

   ```bash
   scripts/device-config-diff.py --device sw-acc-01 --from 2 --to 4
   ```

   - **Purpose (plain words):** shows what changed between version 2 and version 4.
   - **Expected output:** a diff that starts `--- sw-acc-01 v2 (...)` / `+++ sw-acc-01 v4 (...)`, and
     shows the added lines with `+`:
     ```text
     +vlan 30
     + name APP-SERVERS
     ```
     **Known problem (2026-12-31):** the text diff can repeat a hunk and show added lines as
     unchanged context in the first hunk. The `--json` output (`added_lines`, `removed_lines`,
     `changed_lines`) is correct; use it to confirm.
   - **If it fails:** see below.

2. By date, as JSON:

   ```bash
   scripts/device-config-diff.py --device sw-acc-01 --from 2026-11-01 --to 2026-11-30 --json
   ```

   - **Purpose (plain words):** compares the last version on or before 1 November with the last one
     on or before 30 November. `--json` gives `"diff": {"changed_lines": 3, "added_lines": [...],
     "removed_lines": [], "hunks": [...]}`.
   - **Expected output:** `"changes": ["from=v2", "to=v4", "changed_lines=3"]` for our test data.
     When there is no version that early:
     `No running config version found for 'sw-acc-01' at or before 2026-11-01T23:59:59.999999+00:00`.
   - **If it fails:** see below.

3. Side by side, saved to a file:

   ```bash
   scripts/device-config-diff.py --device sw-core-01 --from 12 --to 15 --side-by-side --output output/diff.txt
   ```

   - **Purpose (plain words):** two columns, old on the left and new on the right; `>` marks an
     added line.
   - **Expected output:** the columns, written to `output/diff.txt`. *(Not run with these version
     numbers. The side-by-side view was tested with versions 2 and 4, and it has the same
     duplicate-hunk problem.)*
   - **If it fails:** see below.

**Options**

| Option | What it does |
| --- | --- |
| `--device NAME` / `--device-name NAME` | The device or FMC manager (one is required). |
| `--from X`, `--to X` | Required. A version ID, or a UTC date (`2026-11-01`) or time (`2026-11-01T08:00:00Z`). |
| `--kind K` | `running`, `startup`, `fmc_policy_export` or `fmc_system_backup` (default `running`, or `fmc_policy_export` for an FMC). |
| `--side-by-side` | Two columns instead of a unified diff. |
| `--configs-dir DIR` | Store root (default `$GAI_JOBS/configs`). |
| `--database-url URL` | Database (default `GAI_DATABASE_URL`). |
| `--output FILE` | Write the diff (or the JSON with `--json`) to a file. |

**Exit codes:** `0` compared (identical or not), `1` not. Nothing is written except `--output`.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `Specify --device NAME` | Give the device. |
| `Target 'sw-nope' not found in gai.devices or gai.managers` | Check the name (`netbox-device-inventory-export.py --apply` adds devices). |
| `No running config version found for '<device>' at or before <date>` | No backup that early; pick a later date, or use version IDs. |
| `[Errno 2] No such file or directory: '/var/lib/gai-jobs/configs/<device>/running/2026/<sha>.txt.gz'` | The database has the version but the file is missing: wrong `--configs-dir`, or the file was removed by hand. |
| Database messages | Section 5. |

### `device-drift-evidence-report.py`

**What it does:** writes the configuration-integrity report for auditors, per device. It lists every
changed version with its matched FCR (FCR number, GCR, GNOC CR) or drift resolution, and marks open
drift `unresolved` (a non-drift version with no matched FCRs is marked `no_fcr_match`, never
`fcr_matched`). It also gives backup coverage (days with a good backup divided by days in the
period) and, for IOS, NX-OS and ASA, whether startup matches running. **Changes devices:** no; it
reads the database only.

**Step by step**

1. CSV on the screen:

   ```bash
   scripts/device-drift-evidence-report.py --from 2026-12-01 --to 2026-12-31 --format csv
   ```

   - **Purpose (plain words):** the report as comma-separated values, one row per device or
     changed version.
   - **Expected output** (test data, columns shortened):
     ```text
     device,site,platform,backup_days,total_days,backup_coverage_pct,startup_running_status,version_id,...,drift,change_status,...
     asa-edge-01,DC1,asa,1,31,3.23,not_collected,,,...
     sw-acc-01,DC1,iosxe,1,31,3.23,mismatch,4,running,...,3,true,unresolved,...
     ```
     Version 4 shows as `unresolved` drift, until it is resolved (next script).
   - **If it fails:** see below.

2. Printable HTML for one site:

   ```bash
   scripts/device-drift-evidence-report.py --from 2026-12-01 --to 2026-12-31 --site DC1 \
     --format html --output output/drift-evidence.html
   ```

   - **Purpose (plain words):** a page you can open in a browser and print to PDF for an audit.
   - **Expected output:** `Wrote HTML evidence report (5 device(s)) to output/drift-evidence.html`.
   - **If it fails:** the site name must match NetBox exactly, capitals included. `--site dc1` when
     the site is `DC1` gives an **empty** report, not an error.

3. JSON with totals: add `--json`. The result has `"changes": ["devices=5", "changed_versions=1",
   "unresolved_drift=0"]` and the full `"report"`.

**Options**

| Option | What it does |
| --- | --- |
| `--from DATE`, `--to DATE` | Required. UTC dates (`YYYY-MM-DD`) or times. `--to` includes the whole day. |
| `--site SITE` | Only devices at this site (exact match). |
| `--format {csv,html}` | Output format when `--json` is not given (default `csv`). |
| `--database-url URL` | Database (default `GAI_DATABASE_URL`). |
| `--output FILE` | Write the report to a file. |

**Exit codes:** `0` report written, `1` not.

**Troubleshooting:** `--to (...) must be >= --from (...)`: swap the dates.
`Invalid isoformat string: 'yesterday'`: use `YYYY-MM-DD`. Database messages: section 5.

### `device-drift-resolve.py`

**What it does:** records, permanently, why an unexpected change (drift) happened. There are three
kinds: linked to an FCR (`--linked-fcr`), expected with a reason (`--expected --reason`), or
reverted by a later version (`--reverted-by`). The record is appended to `gai.drift_resolutions`; it
is never edited, and a second resolution is added next to the first. It also writes an `audit_log`
row and updates the `gai_config_drift_unresolved{device}` metric. **Changes devices:** no.

**Before you start:** the drifted version ID, from the evidence report (`version_id`) or the portal.

**Step by step**

1. Preview:

   ```bash
   scripts/device-drift-resolve.py --version 4 --expected --reason "Planned VLAN 30 for the app servers" \
     --resolved-by engineer1 --dry-run
   ```

   - **Purpose (plain words):** shows what would be recorded.
   - **Expected output:** `version:4   ok   would resolve v4 as expected by engineer1 -`
   - **If it fails:** see below.

2. Record it:

   ```bash
   scripts/device-drift-resolve.py --version 4 --expected --reason "Planned VLAN 30 for the app servers" \
     --resolved-by engineer1 --metrics-file output/config_drift.prom
   ```

   - **Purpose (plain words):** records the reason, and writes the metric to a file you can read
     (on a server, leave `--metrics-file` out so the default
     `$GAI_JOBS/metrics/config_drift.prom` is used).
   - **Expected output:** `version:4   ok   resolution_id=1, type=expected, unresolved_total=0 -`.
     The metrics file holds `gai_config_drift_unresolved{device="sw-acc-01"} 0`.
   - **If it fails:** see below.

3. The other two kinds:

   ```bash
   scripts/device-drift-resolve.py --version 42 --linked-fcr 17 --reason "Retrospective FCR"
   scripts/device-drift-resolve.py --version 44 --reverted-by 45 --json
   ```

   - **Purpose (plain words):** link the change to FCR 17 (its ID in `gai.fcrs`), or say that
     version 45 undid it.
   - **Expected output:** `resolution_id=<n>, type=linked_fcr, unresolved_total=<n>` and
     `type=reverted`. *(Not run with these numbers; tested with `--version 4 --reverted-by 2`.)*
   - **If it fails:** see below. Note: `--reverted-by` is accepted even when the version you give
     is **older** than the drifted one; check the number yourself.

**Options**

| Option | What it does |
| --- | --- |
| `--version N` | Required. The drifted `gai.config_versions` ID. |
| `--linked-fcr ID` \| `--expected` \| `--reverted-by VERSION` | Exactly one: the kind of resolution. |
| `--reason TEXT` | The explanation; required with `--expected`. |
| `--resolved-by USER` | The engineer recorded (default `GAI_ACTOR`, else your login name). |
| `--metrics-file FILE` | Metrics file (default `$GAI_JOBS/metrics/config_drift.prom`). |
| `--database-url URL` | Database (default `GAI_DATABASE_URL`). |
| `--output FILE` | Write the resolution JSON. |

**Exit codes:** `0` recorded, `1` not.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `Resolution "--expected" requires a non-empty --reason TEXT` | Add `--reason`. |
| `config_versions row 999 does not exist` | Wrong version ID. |
| `... violates foreign key constraint "drift_resolutions_fcr_id_fkey" ... Key (fcr_id)=(17) is not present in table "fcrs"` | `--linked-fcr` needs the FCR's **ID** in GAI (as in the portal URL `/changes/<id>`), not its FCR number. |
| `PermissionError` on the metrics file | Use `--metrics-file` in a folder you can write, or run as the jobs user. |
| Database messages | Section 5. |

### `device-config-retention-apply.py`

**What it does:** applies the retention policy (`gai.retention_policy`) to stored configuration
versions and show outputs. It keeps everything for 90 days, one per week up to a year, and one per
month after that. It always keeps the latest 10 versions per device, versions linked to an FCR or a
drift resolution, and the latest show output per device and command. **It is a preview by
default;** only `--execute` deletes database rows and the `.txt.gz` / `.raw.txt.gz` files no
version uses any more. **Changes devices:** no.

**Step by step**

1. Preview:

   ```bash
   scripts/device-config-retention-apply.py --json
   ```

   - **Purpose (plain words):** lists what would be deleted.
   - **Expected output:** `"changes": ["mode=dry-run", "config_versions=0/4", "show_outputs=0/0", "files_deleted=0"]`
     and a `"retention"` block with the IDs and paths that would go. `0/4` means 0 of 4 versions
     would be deleted.
   - **If it fails:** database messages: section 5.

2. Delete for real, after reading the preview:

   ```bash
   scripts/device-config-retention-apply.py --execute
   ```

   - **Purpose (plain words):** removes what the preview listed.
   - **Expected output:** `retention_policy   ok   mode=executed, config_versions=<n>/<total>, show_outputs=..., files_deleted=<n> -`.
   - **If it fails:** a `PermissionError` on a file means you are not the jobs user; run it as the
     timers do (or from the worker container).

`--execute --dry-run` together is a preview: the dry run wins.

**Options**

| Option | What it does |
| --- | --- |
| `--execute` | Delete expired rows and files (default: preview only). |
| `--configs-dir DIR` | Store root (default `$GAI_JOBS/configs`); must be the folder the backups use. |
| `--database-url URL` | Database (default `GAI_DATABASE_URL`). |
| `--output FILE` | Write the summary JSON. |

**Exit codes:** `0` done, `1` not. Deleted files cannot be recovered except from a GAI backup
(`gaictl backup`).

---

## 13. Audit and run history

### `gai-audit-chain-verify.py`

**What it does:** proves the audit log has not been changed. Every row of `gai.audit_log` carries
the hash of the row before it. The script walks the rows in order, recomputes each hash, and checks
for gaps, broken links and changed rows. It also compares the chain with a saved **anchor** (the
last verified position, in `/var/lib/gai-jobs/audit-chain-anchor.json`), which catches deleted rows
at the end. On success it moves the anchor forward. **Changes devices:** no; it reads the database.

On a server it runs daily at 03:15 (`gai-audit-chain-verify.timer`), through
`sudo gaictl audit-verify`.

**Step by step**

1. Check without moving the anchor (tested on a throwaway database with its own anchor file):

   ```bash
   scripts/gai-audit-chain-verify.py --anchor-file output/anchor.json --dry-run
   ```

   - **Purpose (plain words):** verifies the chain and the anchor, without changing the anchor file.
   - **Expected output:**
     `gai.audit_log   ok   rows=7 head_chain_seq=7 head_row_hash=d91ad89c64831e1041c23251aa1042e338d1d6f5c210efebf422db25382d645f -`
   - **If it fails:** see below.

2. Verify and move the anchor, with metrics and a detail file:

   ```bash
   scripts/gai-audit-chain-verify.py --anchor-file output/anchor.json --metrics-file output/audit.prom \
     --output output/audit.json
   ```

   - **Purpose (plain words):** the daily check. The anchor file then holds `chain_seq`,
     `row_hash`, `row_count` and `verified_at`. The metrics file holds `gai_audit_chain_verify_ok 1`.
   - **Expected output:** as in example 1.
   - **If it fails:** see below.

3. On a server: `sudo gaictl audit-verify --dry-run` (guide 08).

**Warning:** without `--anchor-file`, the script uses `/var/lib/gai-jobs/audit-chain-anchor.json`.
If you point it at another database (a test or a restore), it compares that database with the
production anchor and fails with `anchor hash mismatch`. Give a separate `--anchor-file` when you
test.

**Options**

| Option | What it does |
| --- | --- |
| `--database-url URL` | Database (default `GAI_DATABASE_URL`), at migration 0004 or later. |
| `--anchor-file FILE` | The anchor (default `/var/lib/gai-jobs/audit-chain-anchor.json`). |
| `--output FILE` | Write the detail JSON. |
| `--metrics-file FILE` | Prometheus metrics (default `GAI_AUDIT_METRICS_FILE`; none if unset). |

**Exit codes:** `0` the chain is intact, `1` it is broken (the message names the first bad row) or
cannot be read.

**Troubleshooting**

| Message | Meaning and what to do |
| --- | --- |
| `chain_seq gap before row id=<id> (chain_seq=<n>): missing chain_seq <m>` | Rows were deleted. Treat it as a security incident: keep the database as it is and tell security. Restore from backup only after the investigation. |
| `prev_hash mismatch at row id=<id> ...` / `row_hash mismatch at row id=<id> ... expected ..., found ...` | A row was changed. Same as above. |
| `tail truncation detected: current head chain_seq=<n> is lower than anchored chain_seq=<m> in <file>` | Rows at the end were removed, or the database was restored to an older point. After a planned restore this is expected: see the restore notes in guide 08. |
| `anchor hash mismatch at chain_seq=<n>: anchored ..., found ...` | The anchor belongs to another database (see the warning above), or rows were rewritten. |
| `unreadable anchor file <file>: ...` | The anchor is damaged or not readable. |
| `chain verified but the anchor file <file> could not be written (...)` | The chain is fine, but the anchor was not saved. Fix the folder's permissions. |
| Database messages | Section 5. |

### `gai-run-history-import.py`

**What it does:** loads old FCR run folders (from `output/fcr/`, skipping `_inbox` and `_intake`)
into the portal's run history: `gai.runs`, `gai.run_steps`, `gai.run_step_lines` and
`gai.artifacts`, each with its SHA-256 and size. The runs are marked `recorded=false`. It is safe
to run again: a run already imported is reported `already_imported`. **Changes devices:** no.

On a server, use `sudo gaictl run-history-import [--dry-run]`, which runs it in a worker container
with the output folder read-only (guide 08).

**Step by step** *(run on a throwaway database on 2026-12-31)*

1. Preview the two fixture runs:

   ```bash
   scripts/gai-run-history-import.py --fcr-dir tests/fixtures/fcr_runs --dry-run
   ```

   - **Purpose (plain words):** lists what would be imported.
   - **Expected output:**
     ```text
     fcr_2                     ok         would import run 2b66cf32-8514-5b10-88fc-b18dd5d4e273 (fcr_device, 19 artifacts) -
     fcr_3                     ok         would import run 3da44a87-1e70-5b6d-8596-5bff8dce22c7 (fcr_device, 28 artifacts) -
     ```
   - **If it fails:** see below.

2. Import, then import again:

   ```bash
   scripts/gai-run-history-import.py --fcr-dir tests/fixtures/fcr_runs --output output/import.json
   scripts/gai-run-history-import.py --fcr-dir tests/fixtures/fcr_runs
   ```

   - **Purpose (plain words):** the first command imports; the second proves nothing is
     duplicated.
   - **Expected output:** first `fcr_device 2b66cf32-...: imported (19 artifacts)`, then
     `fcr_device 2b66cf32-...: already_imported (19 artifacts)`.
   - **If it fails:** see below.

3. One FCR folder: `scripts/gai-run-history-import.py --fcr-dir output/fcr/FCR-2001 --json`.

**Options**

| Option | What it does |
| --- | --- |
| `--fcr-dir DIR` | The folder of FCR run folders, or one FCR folder (default `output/fcr`). |
| `--database-url URL` | Database (default `GAI_DATABASE_URL`), at migration 0008 or later. |
| `--output FILE` | Save the result JSON. |

**Exit codes:** `0`, `1` or `2`.

**Troubleshooting:** `<dir> is not a folder`: check `--fcr-dir`. Database messages: section 5.

---

## 14. Jira

Both scripts read Jira Cloud only. They use the settings saved in the portal (**Admin → External
Integrations**), or a settings file you give with `--input`. The Jira API token is the credential
`ticketing-jira-cloud-main` by default (`GAI_CRED_TICKETING_JIRA_CLOUD_MAIN_USERNAME` / `_PASSWORD`,
or OpenBao, where the portal stores it). [Guide 08](08-operate-the-portal.md) explains the portal
side.

A settings file for `--input` (non-secret; tested):

```json
{"site_url": "https://example-tenant.atlassian.net", "token_type": "classic", "account_email": "gai-svc@example.com", "project_key": "FCR"}
```

`site_url` must be `https://<tenant>.atlassian.net` (or a host in `GAI_JIRA_ALLOWED_HOSTS`).
`token_type` is `classic` or `scoped`.

### `jira-connection-check.py`

**What it does:** runs the 8 read-only checks: connection, sign-in, project, request type, mapped
fields, JQL, an optional sample ticket, and permissions. It prints one `STEP {...}` line per check on
standard error, which the portal shows live. With saved settings, it records each step's outcome
(no secrets, no ticket contents) in `gai.integration_checks`. Sample-ticket values are shown only
on standard error and never saved. **Changes devices:** no.

**Step by step**

1. Dry run from a settings file:

   ```bash
   scripts/jira-connection-check.py --input jira.json --dry-run
   ```

   - **Purpose (plain words):** checks the file can be read; no call to Jira.
   - **Expected output:** `https://example-tenant.atlassian.net   ok   dry-run: connection check skipped -`
   - **If it fails:** a JSON error means the file is not valid JSON.

2. A real check without the token loaded (tested):

   ```bash
   scripts/jira-connection-check.py --input jira.json --json
   ```

   - **Purpose (plain words):** the full check. Here it stops at sign-in because no token is
     loaded.
   - **Expected output:**
     `STEP {"id":"auth","label":"Sign-in","status":"fail","summary":"API token not loaded for credential ref 'ticketing-jira-cloud-main'", ..., "hint":"Enter and save the Jira API token via External Integrations."}`
     and exit code `1`.
   - **If it fails:** load the token, or save it in the portal.

3. With the saved settings, from the portal's database *(Not run: needs Jira Cloud)*:
   `scripts/jira-connection-check.py --settings-version 1 --sample-issue FCR-123 --json`.

**Options**

| Option | What it does |
| --- | --- |
| `--provider ID` | Ticketing provider (default `jira_cloud`). |
| `--name NAME` | Connection profile (default `main`). |
| `--settings-version N` | Fail unless the saved settings are this version (so you check what you saved). |
| `--sample-issue KEY` | A ticket to preview (shown on standard error only). |
| `--run-id ID`, `--checked-by NAME` | Used by the portal to link the check to a run and a person (default `system`). |
| `--credential-ref REF` | Token credential with `--input` (default `ticketing-jira-cloud-main`). |
| `--input FILE` | A settings file instead of the database. |
| `--output FILE` | Save the sanitized report JSON. |

**Exit codes:** `0` every check passed, `1` a check failed.

**Troubleshooting**

| Message | Meaning and fix |
| --- | --- |
| `No saved settings found for jira_cloud (main)` | Save the integration in the portal first, or use `--input`. |
| `Settings version mismatch: expected 1, current DB version is 2` | Someone saved newer settings. Re-run with the current version. |
| `API token not loaded for credential ref '...'` | Store the token (portal, or `GAI_CRED_...`). |
| `Jira site URL must use https://` / `... host must be '<tenant>.atlassian.net' or listed in GAI_JIRA_ALLOWED_HOSTS` / `... must be an origin without a path` | Fix `site_url`. |
| `Input should be 'classic' or 'scoped'` | Fix `token_type`. |
| `Request timed out after <n>s calling Jira` / `Network error calling Jira: ...` | Outbound HTTPS is blocked. Check the firewall, DNS and `HTTPS_PROXY`. |
| `TLS verification failed calling Jira: ...` | A TLS-inspecting proxy. Set `GAI_JIRA_CA_BUNDLE` to its CA file. |
| `Jira returned HTTP redirect (...); redirects are not followed` | `site_url` is not the tenant's real address. |
| `Jira rate limit exceeded (HTTP 429) after 3 retries` / `Jira server error (HTTP 5xx) after retries` | Wait and retry; check the Atlassian status page. |
| `Jira returned a non-JSON response` | `site_url` points at a login page. |
| `GAI_DATABASE_URL is not set` | Without `--input`, the database is needed. |

### `jira-fields-collect.py`

**What it does:** lists Jira Cloud fields (custom and standard), the project's issue types and the
workflow statuses, for the field-mapping pickers in the portal (**Refresh fields**). **Changes
devices:** no.

1. Dry run: `scripts/jira-fields-collect.py --input jira.json --dry-run` gives
   `https://example-tenant.atlassian.net   ok   dry-run: field discovery skipped -`.
2. Without the token (tested): `scripts/jira-fields-collect.py --input jira.json --json` gives
   `"error": "Credential 'ticketing-jira-cloud-main' not found in environment (...)"`.
3. Live *(Not run)*: `scripts/jira-fields-collect.py --settings-version 1 --output output/jira-fields.json --json`.

**Options:** `--provider`, `--name`, `--settings-version`, `--credential-ref`, `--input` as for
`jira-connection-check.py`, and `--output FILE` (save the field list JSON).

**Exit codes and troubleshooting:** as for `jira-connection-check.py`.

---

## 15. Recording test fixtures

These scripts make new replay folders from your own lab devices. Every output is sanitized **in
memory** before anything is written: names and addresses are replaced the same way in every file,
the network structure is kept (a subnet still contains its hosts), and descriptions, remarks,
serials and keys are removed. If any output cannot be made safe, **nothing** is written. Read every
file before you commit one: the sanitizer replaces only what it knows about.

### `asa-command-outputs-record.py`

**What it does:** runs read-only commands on an ASA (show and packet-tracer only), sanitizes them,
and writes files named the way `--replay` expects. By default it records the discovery commands and
context. **Changes devices:** no.

**Step by step**

1. Dry run:

   ```bash
   scripts/asa-command-outputs-record.py --host 198.51.100.20 --cred-ref asa-lab --out output/asa-record --dry-run
   ```

   - **Purpose (plain words):** lists the commands it would record.
   - **Expected output:**
     `198.51.100.20   ok   would run show running-config, would run show version, would run show route, would run show access-list, would run show arp, would run show ospf neighbor, would run show bgp summary, would run show eigrp neighbors, would run show failover, would run show nameif, would run show interface ip brief, would run show ip address -`
   - **If it fails:** see below.

2. Record one packet-tracer *(Not run: needs a lab ASA)*:

   ```bash
   scripts/asa-command-outputs-record.py --host 198.51.100.20 --cred-ref asa-lab --out output/trace \
     --command "packet-tracer input inside tcp 10.1.1.5 40000 10.2.2.8 443"
   ```

   - **Purpose (plain words):** records just that trace (the running configuration is read only to
     learn the names to replace).
   - **Expected output:** one sanitized file per command in `output/trace/`.
   - **If it fails:** see below.

**Options:** `--host` (required), `--cred-ref` (required), `--enable-ref`, `--port`, `--out DIR`
(required; the folder to write), and `--command CMD` (record only this show or packet-tracer
command; repeatable).

**Exit codes:** `0` written, `1` not (including "could not be made safe").

**Troubleshooting:** `Refused: 'configure terminal' is not a read-only show or packet-tracer command`
(tested; refused before connecting). Login errors: section 5.

### `fmc-api-responses-record.py`

**What it does:** records sanitized FMC API answers (server version, devices, HA pairs, policy
assignments, security zones, smart licences) as fixtures. **Changes devices:** no.

1. Dry run:

   ```bash
   scripts/fmc-api-responses-record.py --host 198.51.100.10 --cred-ref fmc-lab --out output/fmc-record --dry-run
   ```

   - **Purpose (plain words):** lists what it would record.
   - **Expected output:**
     `198.51.100.10   ok   would record server_version, would record devices, would record ha_pairs, would record policy_assignments, would record security_zones, would record smart_licenses -`
   - **If it fails:** see below.

2. Live *(Not run: needs a lab FMC)*:
   `scripts/fmc-api-responses-record.py --host 198.51.100.10 --cred-ref fmc-lab --out tests/fixtures/fmc/7.0/`.

**Options:** `--host` (required), `--cred-ref` (required), `--out DIR` (required).

**Exit codes:** `0` written, `1` not.

**Troubleshooting:** `FMC authentication to <host> failed`: the login did not work, or the FMC is
unreachable (see `fmc-policy-config-backup.py`). Others: section 5.

---

## 16. Quick reference: exit codes and where files go

| Script | Exit code differs from the normal rule | Writes |
| --- | --- | --- |
| `*-config-backup.py` | platform mismatch is `skipped` (exit `0`) | `--output/<device>/` |
| `*-show-commands-run.py` | a refused command is `1` and nothing runs | `--output/<device>/` |
| `device-backups-run.py`, `device-show-commands-run.py` | platform mismatch is `failed` | `$GAI_JOBS/configs`, database |
| `fmc-policy-config-backup.py` | | `--output/<fmc>/` |
| `fmc-system-backup-check.py` | | `<store>/<fmc>/*.age`, metrics |
| `fcr-word-intent-import.py` | row errors still `0` | `output/fcr/<FCR>/intent.json` |
| `fcr-change-items-import.py` | partial row errors `2` | optional `--output`, or `gai.change_items` with `--fcr-id` |
| `fcr-change-table-template-export.py` | skipped custom rows `2` | `output/change-table-template.xlsx` (or `.csv`) |
| `fcr-destinations-check.py` | unresolved names still `0` | the intent file |
| `fcr-intent-validate.py` | problems are `1` | nothing |
| `asa-firewall-login-check.py` | | nothing |
| `asa-firewall-config-collect.py` | | discovery JSON and `.raw/` |
| `asa-fcr-coverage-check.py` | any verdict is `0` | check JSON |
| `asa-packet-tracer-validate.py` | disagreement is `1` | trace JSON |
| `asa-change-commands-generate.py` | | change JSON, `.config.txt`, `.rollback.txt` |
| `fcr-reviewer-pack-export.py` | | `<FCR>_<date>_<time>UTC_*` |
| `run-all-asa-fcr-steps.py` | per flow | `output/fcr/<FCR>/` |
| `fcr-inbox-poll.py` | per FCR; nothing to do is `0` | `output/fcr/`, `processed/`, `failed/` |
| `fcr-intake-plan.py` | | `--out-dir`, database |
| `netbox-ipam-sync.py` | held networks are not failures | NetBox |
| `netbox-ip-address-check.py` | | locations JSON |
| `netbox-devices-sync.py` | | NetBox, `output/inventory/` |
| `netbox-device-inventory-export.py` | | `--output`, database with `--apply` |
| `device-config-diff.py` | identical versions are `0` | `--output` |
| `device-drift-evidence-report.py` | | `--output` |
| `device-drift-resolve.py` | | database, metrics |
| `device-config-retention-apply.py` | | database and files, only with `--execute` |
| `gai-audit-chain-verify.py` | a broken chain is `1` | anchor, metrics |
| `gai-run-history-import.py` | | database |
| `jira-connection-check.py`, `jira-fields-collect.py` | a failed check is `1` | database (saved settings only) |
| `asa-command-outputs-record.py`, `fmc-api-responses-record.py` | unsafe output is `1` | `--out` |

The normal rule is in section 1: `0` nothing failed, `1` all failed or stopped, `2` some failed.
