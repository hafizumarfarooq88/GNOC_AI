# Add devices in NetBox for backup and management

This guide shows how to prepare switches, routers, and firewalls in **NetBox** so GAI discovers them,
maps their platforms and roles, and registers them in GAI's database without ever putting a password
in NetBox or in the database. Every command is explained for a reader new to Linux and Docker.

| | |
| --- | --- |
| **For** | Network engineers and GAI administrators |
| **Changes firewalls** | **No.** Exporting and applying the inventory only reads NetBox (`GET`) and updates GAI's own device list in PostgreSQL. |
| **Before you start** | GAI is installed (`install.sh`), `sudo gaictl doctor` passes, and you can sign in to NetBox (`https://netbox.<domain>` or via SSH tunnel on `http://127.0.0.1:8000` — see [01 – Deploy GAI on a new VM](01-deploy-gai-on-a-new-vm.md)). |

---

## 1. How NetBox, OpenBao, and GAI work together

GAI keeps **what devices exist** in NetBox, **passwords** in OpenBao (the encrypted secrets vault),
and **GAI's working device list** in PostgreSQL (`gai.devices` and `gai.managers`):

- **NetBox** stores each device's hostname, status (`active`), site (data centre), platform slug,
  device role, management IPv4 address, and five **custom fields** that tell GAI *which* credential
  name to look up (never the password itself).
- **OpenBao** stores the actual username and password under that reference name (for example,
  `iosxe-prod` or `asa-lab`).
- **`scripts/netbox-device-inventory-export.py`** reads every page of active devices from NetBox,
  merges any lab/replay overrides from `devices.toml`, reports any device that is not ready for
  backup with the exact reason, and (when run with `--apply`) updates `gai.devices` and `gai.managers`.
  Devices removed from NetBox are never deleted from GAI's history — they are marked `enabled = false`
  with a reason.

---

## 2. NetBox custom fields (created automatically by the installer)

When `install.sh` finishes setting up the scheduled jobs directory, it runs
`deploy/netbox/ensure_custom_fields.py` to add these six custom fields to **DCIM → Devices** in
NetBox (if they already exist, it leaves them untouched). It uses the NetBox API token GAI's jobs
already use (the `netbox` credential in OpenBao) and never creates or deletes NetBox tokens. If that
credential isn't stored yet, the installer prints
`[WARN] NetBox custom fields not added yet: no 'netbox' API credential` and carries on; run the
commands below once the credential is stored.

| Custom field | Type | Purpose | Example |
| --- | --- | --- | --- |
| `gai_cred_ref` | Text | **Required for backup.** Name of the SSH/API credential stored in OpenBao (lowercase letters, digits, `-`, `_` only — **never** type a password here) | `iosxe-dc1` |
| `gai_enable_ref` | Text | Optional OpenBao reference for a Cisco IOS/ASA `enable` secret, if login does not land directly in privileged mode | `ios-enable` |
| `gai_backup` | Boolean | Whether GAI backs up this device. Defaults to `true` when left blank | `True` / `False` |
| `gai_port` | Integer | Optional TCP port override (`1`–`65535`). Defaults to `22` (SSH) for devices and `443` (HTTPS) for FMC | `2222` |
| `gai_mgmt_host` | Text | Optional management IP or hostname override used instead of NetBox's Primary IPv4 | `198.51.100.40` |
| `gai_transport` | Text | Optional: `ssh` (default) or `telnet`. `telnet` works only for IOS/IOS-XE lab switches without SSH, and only when `GAI_ALLOW_TELNET=1` is set in `/etc/gai/gai.env`; never for firewalls | `telnet` |

### Check or re-create the custom fields by hand (if needed)

If NetBox was unreachable during install or you want to verify the custom fields exist:

```bash
cd /opt/gai
sudo /var/lib/gai-jobs/venv/bin/python deploy/netbox/ensure_custom_fields.py --dry-run
```

- **Purpose:** connects to NetBox using the `netbox` API token and checks whether all six custom
  fields exist, without changing anything (`--dry-run`).
- **Plain explanation:** `/opt/gai` is where GAI's files live; `/var/lib/gai-jobs/venv/bin/python` is
  GAI's private Python environment that already has the required libraries installed.
- **Expected output** (when all five already exist):
  ```text
  NetBox custom fields: created=0 (none), existing=5 (gai_cred_ref, gai_enable_ref, gai_backup, gai_port, gai_mgmt_host)
  ```
- **If it fails:**
  - `Credential 'netbox' not found`: create a NetBox API token under **Admin → API Tokens** in
    NetBox, then load `NETBOX_URL=http://127.0.0.1:8000` and `GAI_CRED_NETBOX_PASSWORD=<token>` (or
    store it with `sudo gaictl cred-put netbox`).
  - `NetBox not reachable`: check `sudo gaictl status` to confirm the `netbox` container is `healthy`.

To create any missing fields for real, run the same command without `--dry-run`:

```bash
sudo /var/lib/gai-jobs/venv/bin/python deploy/netbox/ensure_custom_fields.py
```

---

## 3. Supported NetBox platforms and role mapping

### Platform slugs

GAI recognizes these exact NetBox **Platform** slugs (`DCIM → Platforms → Slug`):

| NetBox platform slug | Stored in GAI | Where stored | Notes |
| --- | --- | --- | --- |
| `cisco-ios` | `ios` | `gai.devices` | Cisco IOS switches and routers |
| `cisco-iosxe` | `iosxe` | `gai.devices` | Cisco IOS-XE Catalyst switches and ISR/ASR routers |
| `cisco-nxos` | `nxos` | `gai.devices` | Cisco Nexus NX-OS |
| `cisco-asa` | `asa` | `gai.devices` | Cisco ASA (single/multi-context) |
| `cisco-ftd` | `ftd` | `gai.devices` | Cisco FTD (requires an FMC manager in `gai.managers`) |
| `mellanox-onyx` | `onyx` | `gai.devices` | Mellanox / NVIDIA Onyx (MLNX-OS) |
| `nvidia-cumulus` | `cumulus` | `gai.devices` | Listed in inventory; backups report `unsupported` until a Cumulus driver is added |
| `cisco-fmc` | `fmc` | `gai.managers` | Stored as a **manager**, not a device |

Devices with any other NetBox status (such as `staged` or `offline`) or any unlisted platform slug
are recorded under `skipped` in the export output.

### Role mapping rules

GAI maps each NetBox **Device Role** (`name` / `slug`) to one of six GAI roles (`switch`, `router`,
`perimeter`, `internal`, `vpn`, `other`) and records the exact rule used on every device (it never
guesses silently):

1. Explicit overrides from `devices.toml` (`[role_map]`) or `GAI_NETBOX_ROLE_MAP` (exact match on
   NetBox role slug or role name, case-insensitive).
2. Default keyword rules:
   - Contains `switch` → `switch`
   - Contains `router` → `router`
   - Contains `firewall` → `perimeter`
   - Anything else (or blank) → `other`

To map a custom NetBox role name (for example `WAN Load Balancer` → `internal`), add it to
`/etc/gai-jobs/devices.toml`:

```toml
[role_map]
"wan-load-balancer" = "internal"
```

Or set `GAI_NETBOX_ROLE_MAP="wan-load-balancer=internal"` in your environment / `/etc/gai-jobs/jobs.env`.

---

## 4. Store device credentials in OpenBao

Store each credential reference **once** in OpenBao on the GAI VM (many devices can share one
reference name such as `iosxe-dc1`).

```bash
sudo gaictl cred-put iosxe-dc1
```

- **Purpose:** prompts securely for the SSH username and password (nothing is echoed to the screen
  and nothing is saved in shell history) and writes them into OpenBao under `secret/gai/creds/iosxe-dc1`.
- **Plain explanation:** `gaictl` is GAI's admin tool. `cred-put` saves the login secret inside
  OpenBao so scripts only ever pass the short label `iosxe-dc1`.
- **Expected output:**
  ```text
  Username for iosxe-dc1: netops
  Password for iosxe-dc1:
  Password again:
  [ OK ] Stored iosxe-dc1 in OpenBao (secret/gai/creds/iosxe-dc1). The scripts read it when GAI_SECRETS_BACKEND=openbao.
  ```
- **If it fails:** if OpenBao is sealed, run `sudo gaictl unseal` first, then retry. If it says
  `The passwords differ; nothing stored.`, run it again and type the same password twice.
- **Where the credential is used:** the portal and its backup jobs read it from OpenBao. The host
  timers (scheduled FCR jobs) read credentials from `/etc/gai-jobs/jobs.env` instead, as
  `GAI_CRED_<REF>_USERNAME` / `_PASSWORD` lines; a credential stored only with `cred-put` is not
  seen by them (their log then says `Credential 'iosxe-dc1' not found in environment`).

If a device needs a separate `enable` password, store it under its own reference name (for example
`sudo gaictl cred-put ios-enable`) and put that name in `gai_enable_ref`.

---

## 5. Fill the NetBox fields for a switch, a router, and a firewall

Open NetBox (`https://netbox.<domain>` or `http://127.0.0.1:8000`) and edit or create the devices:

### A. Switch example (`sw-dc1-acc01`)

1. Go to **Devices → Devices → + Add** (or open an existing switch and click **Edit**).
2. Fill in the standard NetBox fields:
   - **Name:** `sw-dc1-acc01`
   - **Status:** `Active`
   - **Site:** `DC1`
   - **Device Role:** `Access Switch` (slug `access-switch` → GAI maps to `switch`)
   - **Platform:** `Cisco IOS-XE` (ensure its NetBox slug is `cisco-iosxe`)
   - **Primary IPv4:** `192.0.2.11/24` (assigned to the switch's management interface)
3. Scroll to **Custom Fields → GAI**:
   - **`gai_cred_ref`:** `iosxe-dc1`
   - **`gai_enable_ref`:** *(leave blank if SSH lands directly at `#`)*
   - **`gai_backup`:** `True`
   - **`gai_port`:** *(leave blank for default `22`)*
   - **`gai_mgmt_host`:** *(leave blank unless you need an address different from Primary IPv4)*
4. Click **Save**.

### B. Router example (`rtr-dc1-edge01`)

1. **Name:** `rtr-dc1-edge01`, **Status:** `Active`, **Site:** `DC1`.
2. **Device Role:** `Border Router` (slug `border-router` → GAI maps to `router`).
3. **Platform:** `Cisco IOS` (slug `cisco-ios`).
4. **Primary IPv4:** `192.0.2.12/24`.
5. **Custom Fields → GAI:**
   - **`gai_cred_ref`:** `ios-dc1`
   - **`gai_enable_ref`:** `ios-enable` *(if the router lands at `>` prompt)*
   - **`gai_backup`:** `True`
6. Click **Save**.

### C. Firewall example (`fw-dc1-asa01`, or `fw-dc1-ftd01` + `fmc-dc1-01`)

- **For an ASA:**
  - **Name:** `fw-dc1-asa01`, **Status:** `Active`, **Site:** `DC1`.
  - **Device Role:** `Perimeter Firewall` (slug `perimeter-firewall` → GAI maps to `perimeter`).
  - **Platform:** `Cisco ASA` (slug `cisco-asa`).
  - **Primary IPv4:** `192.0.2.13/24`.
  - **Custom Fields → GAI:** `gai_cred_ref = asa-lab`, `gai_enable_ref = asa-enable`, `gai_backup = True`.
- **For an FTD + FMC pair:**
  1. Add the **FMC** first as a device in the **same Site (`DC1`)** with **Platform** slug
     `cisco-fmc`, **Primary IPv4** `192.0.2.101/24`, and `gai_cred_ref = fmc-dc1`. GAI stores it in
     `gai.managers`.
  2. Add the **FTD** in the **same Site (`DC1`)** with **Device Role** `Perimeter Firewall`,
     **Platform** slug `cisco-ftd`, **Primary IPv4** `192.0.2.14/24`, and `gai_cred_ref = ftd-dc1`.
     When there is one FMC at that site, `--apply` automatically links the FTD to it (the database
     refuses any FTD without a manager).

---

## 6. Run the inventory export by hand (dry run, then `--apply`)

Before running the commands below, set your shell environment on the VM (using `jobs.env` or
OpenBao). For a quick manual run using `/etc/gai-jobs/jobs.env`:

```bash
cd /opt/gai
sudo bash -c 'set -a; source /etc/gai-jobs/jobs.env; set +a; \
  /var/lib/gai-jobs/venv/bin/python scripts/netbox-device-inventory-export.py \
  --output /var/lib/gai-jobs/output/inventory-export.json --json'
```

- **Purpose:** runs a **dry run** (default — `--apply` is off), fetches all active NetBox devices
  across every page, merges `/etc/gai-jobs/devices.toml` if present, writes the full JSON report to
  `/var/lib/gai-jobs/output/inventory-export.json`, and prints the JSON summary to your screen.
- **Plain explanation:** `set -a; source /etc/gai-jobs/jobs.env; set +a` loads `NETBOX_URL`,
  `GAI_DEVICES`, and OpenBao/credential settings into the subshell without exposing secrets on the
  command line. Because `--apply` is omitted, **nothing is written to PostgreSQL yet**.
- **Expected output:** a JSON object containing `"collector": "netbox-device-inventory-export"`, a
  `"results"` list (one entry per device showing `platform=...`, `role=... (<mapping rule>)`, and
  `backup=enabled` or `not configured: ...`), and `"inventory"` with `"devices"`, `"managers"`,
  `"skipped"`, and `"summary"`.
- **If it fails:**
  - `"Give --netbox-url, set NETBOX_URL..."`: `NETBOX_URL` is empty in `/etc/gai-jobs/jobs.env`; set
    `NETBOX_URL=http://127.0.0.1:8000`.
  - `"NetBox refused the API token (HTTP 401/403)"`: check `GAI_CRED_NETBOX_PASSWORD` in `jobs.env`
    or `sudo gaictl cred-put netbox` in OpenBao.

### Inspect the output

Check `inventory-export.json` for any devices marked `"configured_for_backup": false`:

```bash
jq '.summary, [.devices[] | select(.configured_for_backup == false) | {name, platform, not_configured_reason}]' \
  /var/lib/gai-jobs/output/inventory-export.json
```

- **Purpose:** uses `jq` (a JSON filter tool) to show the device counts and list every device that
  is not configured for backup alongside its exact reason.
- **Expected output:** summary totals plus a short array of unconfigured devices (empty `[]` if all
  devices are ready).
- **If it fails:** if `jq` is not installed, install it (`sudo apt-get install -y jq`) or open the
  JSON file with `less`.

### Apply the inventory to GAI's database (`--apply`)

Once the dry-run output looks right, run with `--apply` using the `gai_worker` database password
from OpenBao (so only the worker role writes through `gai.worker_upsert_device` /
`gai.worker_upsert_manager`):

```bash
sudo bash -c '
  set -a; source /etc/gai-jobs/jobs.env; set +a
  export GAI_DATABASE_URL="postgresql+psycopg://gai_worker:$(sudo gaictl secret GAI_WORKER_DB_PASSWORD)@127.0.0.1:5432/gai"
  /var/lib/gai-jobs/venv/bin/python scripts/netbox-device-inventory-export.py \
    --apply --output /var/lib/gai-jobs/output/inventory-export.json --json
'
```

- **Purpose:** runs the export again and upserts every manager into `gai.managers` and every device
  into `gai.devices`, disables any previously synced device that disappeared from NetBox (without
  deleting it), and writes an `audit_log` entry.
- **Expected output:** exit code `0`, with each device showing `"applied to gai.devices"` (or exit
  code `2` if one device failed — for example an FTD with no FMC manager at its site — while the rest
  succeeded).
- **If it fails:**
  - `Database apply failed`: ensure PostgreSQL is running (`sudo gaictl status`) and port `5432` is
    reachable from the host (or run inside `gai-tools`: `docker compose ... run --rm tools ...`).
  - One FTD reports `ftd_needs_manager`: add the site's `cisco-fmc` device in NetBox at the same
    site and re-run `--apply`.

---

## 7. Meaning of every "not configured for backup" reason and how to fix it

Devices that are missing required fields are **never silently dropped** — they stay visible in
the export and in GAI's database (`enabled = true`, `backup_enabled = false`) with one of these
reasons in `not_configured_reason`:

| Reason prefix | What it means | How to fix it |
| --- | --- | --- |
| `missing_mgmt_host` | NetBox has neither a **Primary IPv4** nor a **`gai_mgmt_host`** custom field value on this device. | In NetBox, assign a Primary IPv4 on one of the device's interfaces, or set `gai_mgmt_host` under Custom Fields, then re-run `--apply`. |
| `missing_cred_ref` | The **`gai_cred_ref`** custom field is empty in NetBox (so GAI does not know which OpenBao credential to use). | Store the credential in OpenBao (`sudo gaictl cred-put <ref>`), enter `<ref>` in `gai_cred_ref` in NetBox, and re-run `--apply`. |
| `invalid_cred_ref` | `gai_cred_ref` contains invalid characters (spaces, `/`, `=`, uppercase, etc. — e.g. someone pasted a password instead of a reference name). GAI discards the invalid string. | Replace `gai_cred_ref` with a valid reference name using only lowercase letters, digits, `-`, and `_` (matching OpenBao), and rotate the password if a real secret was pasted into NetBox. |
| `invalid_enable_ref` | `gai_enable_ref` contains invalid characters. | Fix `gai_enable_ref` to use only lowercase letters, digits, `-`, and `_` (or leave it blank). |
| `invalid_port` | `gai_port` is not an integer between `1` and `65535`. | Set `gai_port` to a valid TCP port (e.g. `22` or `2222`), or leave it blank to use the default. |
| `backup_disabled` | `gai_backup` is explicitly set to `false` in NetBox. | Intentional if you do not want backups for this device. To enable backups, set `gai_backup` to `true` in NetBox and re-run `--apply`. |
| `missing_from_netbox` | The device was previously in `gai.devices` (`enabled = true`), but is now missing or inactive (`staged`, `offline`, deleted) in NetBox. GAI sets `enabled = false` without deleting historical backups. | If the device was retired, no action is needed. If it was renamed or deactivated by mistake, set its NetBox status back to `Active` and re-run `--apply`. |
| `refusing to mark N of M enabled devices missing (limit L)` (the `inventory` line of `--apply`, status `failed`) | One run would switch off more than 20% of the enabled devices (at least 5). That usually means NetBox answered with too few devices (a wrong filter, a NetBox restore, a token that can't see some sites), not that the devices were really retired. Nothing was switched off. | Open NetBox and check that the devices are there and `Active`. Only if they really were all retired, run the same command again with `--allow-mass-disable`. |
| `no device came from NetBox in this run, so no device was marked missing` (status `skipped`) | You used `--skip-netbox`, or NetBox returned no devices. GAI never switches devices off unless NetBox itself said they are gone. | Nothing to do with `--skip-netbox`. Otherwise check NetBox and the token, then re-run. |

---

## 8. Lab and replay overrides (`devices.toml`)

If a device in NetBox should be replayed from recorded fixtures in a lab (or needs a local
port/credential override during testing), add a `[[device]]` block to `/etc/gai-jobs/devices.toml`
with the same `host` or `name` (see `deploy/devices.example.toml`). `devices.toml` overrides NetBox
for matching devices, and any extra `[[device]]` blocks in `devices.toml` are included in the
merged export too.

**An untouched example file is emptied for you.** If `/etc/gai-jobs/devices.toml` is still a copy
of the example (the current one or an earlier version), `sudo ./install.sh --upgrade` replaces it
with an empty device list and prints `emptied`. The example's placeholder devices (addresses
`192.0.2.x`) do not exist, so a copy made the NetBox sync fail every 30 minutes. A file you edited
is never changed. To check the sync afterwards: `systemctl status gai-netbox-sync.service`.
Expected: `status=0/SUCCESS` on its last run. If it still fails, open the file with
`sudo nano /etc/gai-jobs/devices.toml` and delete any `[[device]]` block you did not add.

## Telnet-only devices (lab switches without SSH)

Some lab switch images (for example IOS L2 images in PNETLab) cannot do SSH. GAI can reach IOS and
IOS-XE devices over Telnet instead, but only when you ask for it twice: once for the whole
installation and once per device. Telnet sends the username, password and every configuration
line unencrypted, so use it only on lab networks. GAI refuses Telnet for ASA, FTD, FMC, NX-OS and
Onyx, and production devices should always use SSH.

1. Allow Telnet for this installation:

   ```
   echo 'GAI_ALLOW_TELNET=1' | sudo tee -a /etc/gai/gai.env
   sudo ./install.sh --upgrade
   ```

   - **Purpose:** `tee -a` adds the setting to the end of GAI's settings file; the upgrade passes
     it to the worker.
   - **Expected output:** the upgrade ends with `Upgrade complete`, and `sudo gaictl doctor` shows
     `[WARN] Telnet is allowed (GAI_ALLOW_TELNET=1) ...` as a reminder.
   - **If it fails:** run `sudo grep -n GAI_ALLOW_TELNET /etc/gai/gai.env`; the line must read
     exactly `GAI_ALLOW_TELNET=1`, once.

2. Mark the device as a Telnet device. In `devices.toml` add `transport = "telnet"`:

   ```toml
   [[device]]
   name = "lab-sw-01"
   host = "192.0.2.111"
   platform = "cisco-ios"
   site = "Lab"
   cred_ref = "lab-switch"
   enable_ref = "lab-switch-enable"
   transport = "telnet"   # port 23 is used unless you set port = ...
   ```

   For a one-off run by hand, use the option instead (example: a show command):

   ```
   GAI_ALLOW_TELNET=1 scripts/ios-show-commands-run.py --host 192.0.2.111 --platform ios \
       --transport telnet --cred-ref lab-switch --enable-ref lab-switch-enable \
       --command "show vlan brief" --output output/ios-show --json
   ```

   - **Expected output:** `"status": "ok"` for the device, and on the screen a line
     `[WARNING] ... INSECURE transport: Telnet session to 192.0.2.111 (192.0.2.111:23) ...`. The
     backup's `manifest.json` records `"transport": "telnet"`.

**If it fails**

| Message | Meaning | What to do |
|---|---|---|
| `Telnet to <device> refused: ... off unless GAI_ALLOW_TELNET=1 is set` | Step 1 is missing (or, by hand, the variable is not set in your shell). | Do step 1, or put `GAI_ALLOW_TELNET=1` in front of the command for a lab test. |
| `Telnet is allowed only for IOS / IOS-XE devices, not 'asa'` | `transport = "telnet"` on a firewall, FMC, NX-OS or Onyx device. | Remove the line; enable SSH on that device. |
| `Telnet connection to <host>:23 failed (ConnectionRefusedError)` | Nothing listens on port 23 (Telnet is off on the device, or a firewall blocks it). | On the device check `line vty 0 4` has `transport input telnet` (or `all`); check the path with `nc -vz <host> 23`. |
| `Telnet connection ... failed (NetmikoAuthenticationException)` | Wrong username or password, or the device asks only for a password (no `Username:` prompt). | Check the credential with `sudo gaictl cred-put <ref>`; on the device use `login local` on the vty lines. |
| Backup works but `enable` fails | The enable password is wrong or `enable_ref` is missing. | Set `enable_ref` to a credential whose password is the enable secret. |

**Mark the device in NetBox (scheduled and portal backups).** In NetBox open the device, and in the
**GAI** group of custom fields set **GAI transport** (`gai_transport`) to `telnet`. Then run the
inventory export so GAI's database learns it (guide 10, section 6):

```
/var/lib/gai-jobs/venv/bin/python scripts/netbox-device-inventory-export.py --apply --json
```

- **Expected output:** the device is listed with `"transport": "telnet"`; the next scheduled or
  **Back up now** backup of that device uses Telnet and its job line shows `transport=telnet (insecure)`.
- **If it fails:** `gai_transport` must be exactly `ssh` or `telnet` (NetBox refuses anything else);
  for a non-IOS device GAI ignores `telnet` and keeps SSH. The NetBox field is created by
  `sudo ./install.sh --upgrade`; if it is missing, see section 4 (custom fields).
