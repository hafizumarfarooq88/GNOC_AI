# How to process FCRs automatically from an inbox folder

Drop an FCR (Word .docx) into the inbox folder and GAI does the rest, **without any AI**:

1. reads the document and checks the request;
2. asks NetBox where each address lives: which firewall, which DMZ;
3. picks every device on the flows' paths. A flow between DMZs of two firewalls is checked on
   both. A flow to an address behind a router is checked on the firewall of the other end;
4. on each ASA, runs the same scripts as how-to 06: discovery, the coverage check,
   packet-tracer, the configuration for the on-shift engineer and the evidence report;
5. writes one summary page for the FCR listing every device, its decision and its report;
6. moves the document to `processed/` (or `failed/`, with the reason), so the inbox only ever
   shows what is waiting.

A second job keeps NetBox up to date from every device every 30 minutes, so a new DMZ on a
firewall is known before the next FCR for it arrives.

**Nothing is changed on any firewall.** Every step is read-only; the configuration is prepared
for the on-shift engineer, not applied.

| | |
| --- | --- |
| **Applies to** | A GAI server installed with `install.sh` (office VM), or the lab VM (Part B) |
| **Time needed** | 20 minutes to set up; 3–4 minutes per FCR per firewall |
| **You need** | GAI installed (how-to 01); the device logins and the NetBox API token |
| **Changes firewalls** | No |
| **Last updated** | 2026-10-21 |

**Conventions:** `<something>` means "replace with your own value". Lines starting with `#` are
comments.

## How the pieces fit

```
<inbox>/*.docx ──(every minute)──> fcr-inbox-poll.py
                                     ├─ fcr-word-intent-import.py, fcr-destinations-check.py,
                                     │  fcr-intent-validate.py       read, resolve names, check
                                     ├─ netbox-ip-address-check.py   which device, which DMZ
                                     └─ run-all-asa-fcr-steps.py     once per ASA on the path
                                   output/fcr/<FCR>/<FCR>_<date>_<time>UTC_summary.md
                                   output/fcr/<FCR>/<device>/..._evidence.docx, _config.txt ...

devices.toml ──(every 30 minutes)──> netbox-devices-sync.py
                                       ├─ asa-firewall-config-collect.py   per device
                                       └─ netbox-ipam-sync.py              DMZs, VLANs, addresses
```

Both jobs are scripts you can run by hand; two systemd **timers** (Linux's built-in scheduler)
run them on their own. Only one runs at a time (a lock file, `output/.gai-jobs.lock`), so a
device never gets two GAI logins at once.

| | GAI server (`install.sh`) | Lab VM (your own user) |
| --- | --- | --- |
| Inbox | `/var/lib/gai-jobs/input/fcr/` | `input/fcr/` in the repository |
| Results | `/var/lib/gai-jobs/output/fcr/` | `output/fcr/` in the repository |
| Devices | `/etc/gai-jobs/devices.toml` | `~/.config/gai/devices.toml` |
| Credentials | `/etc/gai-jobs/jobs.env` (root only), later OpenBao (Part E) | `~/.config/gai/lab.env` |
| Timers | `systemctl ... gai-fcr-inbox` (installed by `install.sh`) | `systemctl --user ...` (Part B) |
| Job logs | `journalctl -u gai-fcr-inbox -f` | `journalctl --user -u gai-fcr-inbox -f` |

## Part A. On a GAI server installed with install.sh

`install.sh` already created everything and turned the timers on (how-to 01, stage 7). Fill in
two files, then check it works.

### A1. List your devices

```bash
sudo nano /etc/gai-jobs/devices.toml
```

- **What it does:** opens the device list in the `nano` editor (save with Ctrl+O, Enter; exit
  with Ctrl+X). The list starts empty: the example blocks at the bottom are commented out with
  `#`, and until you add a device the NetBox sync reports "nothing to sync" (not a failure). Add
  one `[[device]]` block per device (without the leading `#`):

  ```toml
  [[device]]
  host = "192.0.2.10"        # the address GAI logs in to
  platform = "cisco-asa"
  site = "DC1"               # the NetBox site (data centre), exactly as in NetBox
  cred_ref = "asa-lab"       # the credential's name (A2)
  enable_ref = "asa-enable"  # the enable secret's name; omit if not needed
  ```
- **No passwords in this file.** `cred_ref` only names the credential.
- `platform` can also be `cisco-ftd`, `cisco-ios` or `cisco-nxos`. GAI has no FCR scripts for
  those yet: it lists them, and an FCR NetBox places on one is reported for an engineer.

### A2. Give the credentials

```bash
sudo nano /etc/gai-jobs/jobs.env
```

- **What it does:** opens the jobs' settings. Only root can read this file; systemd hands it to
  the jobs.
- For each `cred_ref` in `devices.toml`, fill in `GAI_CRED_<REF>_USERNAME=` and
  `GAI_CRED_<REF>_PASSWORD=` (the reference in capitals, `-` becomes `_`: `asa-lab` is
  `GAI_CRED_ASA_LAB_...`), and the NetBox API token in `GAI_CRED_NETBOX_PASSWORD=`.
- If a password contains spaces, quotes, `$`, `#` or `\`, put it in single quotes:
  `GAI_CRED_ASA_LAB_PASSWORD='p@ss w#rd'`.
- **Nothing to restart:** the next run reads the file.

### A3. Fill NetBox from every device now

```bash
sudo systemctl start gai-netbox-sync
journalctl -u gai-netbox-sync -n 40 --no-pager
```

- **What it does:** runs the NetBox sync at once instead of waiting up to 30 minutes, then shows
  its last 40 lines. It logs in to each device, reads its interfaces, routes and ACLs, and
  writes its interfaces, addresses, connected networks (the DMZs) and VLANs into NetBox. It also
  records each device's name, which is how GAI matches the device NetBox names to its login.
- **Expected:** `systemctl start` waits until the sync finishes (1–2 minutes per device). The
  log shows a block per device ending `-> OK`, then a table with `ok` per device.
- **If a device shows `failed`:** `could not read the device` is a login problem (check `host`
  and the credentials in A2); `NetBox update failed` is NetBox (check `NETBOX_URL` and the token
  in `jobs.env`).
- **If it shows `NEEDS APPROVAL`:** another device already uses that network in NetBox. The sync
  never approves it; a person does (how-to 05 D5).

### A4. Drop an FCR in the inbox

```bash
cp <your FCR>.docx /var/lib/gai-jobs/input/fcr/
journalctl -u gai-fcr-inbox -f
```

- **What it does:** puts the FCR in the inbox, then follows the inbox job's log (Ctrl+C stops
  watching, not the job).
- **If `cp` says "Permission denied":** `install.sh` added you to the `gai` group, which takes
  effect at your next login. Log out and in again (or run `newgrp gai`), then copy again.
- **Expected:** within a minute and 15 seconds, `########## <file>` and the steps (Part C), and
  the document moves to `/var/lib/gai-jobs/input/fcr/processed/`. The results are in
  `/var/lib/gai-jobs/output/fcr/<FCR>/`.
- **It takes about 5 minutes per firewall.** Each firewall's steps (collect, coverage check,
  packet-tracer, prepare, report) show in the log as they run, indented with `|`. The FCR's
  folder fills in as it goes; the configuration, the evidence report and the
  `<FCR>_..._summary.md` come last. If the folder has only `intent.json` and `locations.json`,
  the run is not finished yet: watch the log, it ends with `-> OK` and the summary path.

### A5. Run a job now, or pause the timers

```bash
sudo systemctl start gai-fcr-inbox                # look at the inbox now
systemctl list-timers 'gai-*'                     # when each job runs next
sudo systemctl disable --now gai-fcr-inbox.timer  # pause the inbox (enable --now to resume)
```

## Part B. On the lab VM, as your own user

On a lab VM where you work from a checkout with its own `.venv` (how-to 05 Part B), the same
jobs can run as your own user, with `~/.config/gai/lab.env` for the credentials. Run these from
the repository folder (`cd ~/dev/gnoc_ai`). If the VM was also installed with `install.sh`, use
**either** Part A or this part, not both (two inboxes would log in to the devices separately).

### B1. List your devices

```bash
cp deploy/devices.example.toml ~/.config/gai/devices.toml
chmod 600 ~/.config/gai/devices.toml
nano ~/.config/gai/devices.toml
```

- **What it does:** copies the example, makes it readable by you only, and opens it. Fill it in
  as in A1. The credentials stay in `~/.config/gai/lab.env` (how-to 05 Part B).

### B2. Fill NetBox and try the inbox by hand

```bash
source .venv/bin/activate
set -a; source ~/.config/gai/lab.env; set +a
scripts/netbox-devices-sync.py
cp <your FCR>.docx input/fcr/
scripts/fcr-inbox-poll.py --settle 0
```

- **What it does:** loads the Python environment and the credentials (`set -a` exports every
  variable the file sets), syncs NetBox from every device (as A3), then processes the inbox at
  once (`--settle 0`; normally a file must be unchanged for 15 seconds first, so a document still
  being copied is never read half-written). Word's lock files (`~$...`) are always left alone.
- **Expected:** as A3, then the steps in Part C and the document in `input/fcr/processed/`.

### B3. Turn the timers on

```bash
deploy/systemd/user/install-timers.sh
```

- **What it does:** installs the two timers for your user (no sudo needed) and starts them. Each
  run loads `~/.config/gai/lab.env` itself (another file: `--env <file>`). Safe to run again.
- **Expected:** a table listing `gai-fcr-inbox.timer` and `gai-netbox-sync.timer`.
- **If it says the timers stop when you log out:** run once `sudo loginctl enable-linger "$USER"`.
  `loginctl show-user "$USER" -p Linger` then prints `Linger=yes`.
- Watch: `journalctl --user -u gai-fcr-inbox -f`. Run now: `systemctl --user start
  gai-netbox-sync`. Remove: `deploy/systemd/user/install-timers.sh --remove`.
- **On a server that also has the system timers:** `sudo ./install.sh --upgrade` prints
  `[WARN] <you> also has the lab's own gai-fcr-inbox timer enabled` while one of your user timers is
  **enabled**, because two inboxes would pick up the same FCRs. Run
  `deploy/systemd/user/install-timers.sh --remove` as yourself (not root). Expected: `GAI timers
  removed.` A disabled timer whose files are left behind no longer causes the warning.

### B4. After the portal stack upgrade (WP-10 T1): point lab.env at 127.0.0.1

Since WP-10 T1, NetBox listens only on the VM itself. `install.sh --upgrade` fixes
`/etc/gai-jobs/jobs.env`, but it doesn't change your own `~/.config/gai/lab.env`. Check it:

```bash
grep NETBOX_URL ~/.config/gai/lab.env
sed -i 's#NETBOX_URL=http://[0-9.]*:8000#NETBOX_URL=http://127.0.0.1:8000#' ~/.config/gai/lab.env
grep NETBOX_URL ~/.config/gai/lab.env
```

- **What it does:** shows the NetBox address your jobs use. If it is the VM's LAN address
  (`http://<vm-ip>:8000`), the `sed` command changes it to `http://127.0.0.1:8000`. The second
  `grep` shows the result.
- **Expected:** `NETBOX_URL=http://127.0.0.1:8000`.
- **If it fails:** a `NETBOX_URL` with a name (for example `https://netbox.gai.internal`) is
  left as it is, which is fine when the VM trusts `/etc/gai/caddy-root.crt` (how-to 01 D3). If
  the sync then fails with `NetBox update failed`, open the file with `nano ~/.config/gai/lab.env`
  and set the line by hand.

## Part C. What each FCR produces

- **The steps** (in the job log): `Read the FCR Word document`, `Resolve names and classify
  destinations (internal or internet)`, `Check the request`, `Where NetBox places each address`, then one `Check and prepare the FCR on <device>` per device, and a
  table with `ok` and the decision per device.
- **`output/fcr/<FCR>/<FCR>_<date>_<time>UTC_summary.md`:** every device checked, the flows on its
  path, its decision and its evidence report; why each device was picked; anything for an
  engineer (a device with no login details, a platform GAI has no scripts for, a flow NetBox
  can't place).
- **`output/fcr/<FCR>/<device>/`:** that device's evidence report, reviewer pack, configuration
  and rollback (exactly as in how-to 06), and `<date>_<time>UTC_steps.log` with every step.
- **If the job reports `failed`:** the document is in `failed/` with a `.reason.txt` next to
  it. Fix the cause and copy the document into the inbox again.

## Part D. Add a device (e.g. a second ASA)

1. Add a `[[device]]` block for it to `devices.toml` (A1 or B1). If it uses other credentials,
   give it its own `cred_ref` and add `GAI_CRED_<REF>_USERNAME` / `_PASSWORD` (A2, or lab.env),
   or store it in OpenBao (Part E).
2. Sync NetBox now: `sudo systemctl start gai-netbox-sync` (lab: `scripts/netbox-devices-sync.py
   --device <host>`).
   - **Expected:** its block ends `-> OK`, and NetBox shows the new device with its DMZs.
3. From now on, an FCR with an address in one of its DMZs is checked on it; an FCR between its
   DMZs and another firewall's is checked on both.

## Part D2. When a DMZ is shut down, removed or moved

The sync reads each firewall's configuration and writes what it finds. In NetBox, a **status**
says how a network stands: **Active** (in use), **Shut down** (configured but shut down) and
**Deprecated** (removed). Nothing is ever deleted, so you can always see where a network was.

**Shut down** is a status GAI adds to NetBox (NetBox itself has none for this). Until it is
turned on (below), GAI writes **Reserved** instead, which works the same way; turning it on
changes those to Shut down at the next sync.

### Turn on the Shut down status (once)

The file `deploy/netbox/gai_choices.py` adds it; `install.sh` mounts it into NetBox. A NetBox
installed before this change needs its two containers re-created once to load it:

```
sudo gaictl start netbox netbox-worker
```

- **Why:** re-creates the NetBox containers with the new file (data is kept: it lives in
  Postgres). NetBox is unavailable for about a minute.
- **Expected:** `GAI started: netbox netbox-worker`. Then in NetBox open any prefix, click
  **Edit**: the **Status** list now has **Shut down**.
- **Check from the VM:** `docker exec gai-netbox-1 ls /etc/netbox/config/` lists `gai_choices.py`.
- **If NetBox does not come back:** `sudo gaictl logs netbox`. An error naming `gai_choices.py`
  means the file was edited by hand: `git checkout deploy/netbox/gai_choices.py` and run the
  command again.
- **To remove it later:** only once no object uses the status any more (filter Status: Shut down
  shows nothing), or NetBox shows those objects with an unknown status.

| On the firewall | What the next sync writes in NetBox |
| --- | --- |
| `shutdown` on a DMZ interface or SVI, or on the physical interface its sub-interfaces use | The interface becomes `enabled: false`; its addresses, network (prefix) and VLAN become **Shut down**, and the prefix comments say `Shut down on <firewall>`. FCRs for that DMZ still go to that firewall, which reports the segment is shut down (decision: needs an engineer). |
| `no shutdown` | Everything goes back to `active`. |
| The DMZ is removed (`no nameif`, or the sub-interface deleted) | Its addresses, prefix and VLAN become `deprecated`; the interface is listed as `stale`. FCRs for it are no longer sent to that firewall. |
| Moved to another firewall (same or another site): removed or shut down on the old one, configured on the new one | The new firewall takes the prefix (and its site), the VLAN and, when the gateway address moved too, that address: the change line says `moved from <old firewall>`. No approval is needed. The old firewall's shut interface keeps its address as **Shut down** (or, if the address moved, the sync notes it is in use on the new one). |
| Configured on the new firewall **before** it is shut down or removed on the old one | Both firewalls have it up, so the new one shows `NEEDS APPROVAL` until the old one is shut down or removed; the next sync after that moves it on its own. |
| Moved from a core switch to a firewall | GAI does not read switches. If NetBox still shows the switch's address (for example its SVI `Vlan220`) as `active`, the DMZ waits with `NEEDS APPROVAL ... also used in NetBox by <switch>`. After the cut-over, open that address in NetBox and set its **Status** to `Deprecated` (or remove it from the switch interface); the next sync puts the DMZ on the firewall. If the firewall uses the same gateway address, also clear its **Interface assignment** so GAI can attach it to the firewall. |
| Moved from a firewall to a core switch | The firewall's sync marks it `deprecated`. FCRs for it are then decided by the firewalls' routes. Record the switch's SVI in NetBox by hand if you want NetBox to show where it lives now. |
| The firewall's hostname changed, or its device was deleted in NetBox | Its prefixes name a device NetBox no longer has; the firewall's next sync takes them over (`moved from <old name>, no longer in NetBox`). |

**See it without waiting for the timer:**

```
scripts/netbox-devices-sync.py --device <host>
```

- **Why:** runs the sync for one device now (lab: load the credentials first, B2).
- **Expected:** lines like `updated prefix 10.20.20.0/24 (dmz-app) (comments, status)` for a
  shut-down DMZ, or `... (moved from FW-OLD)` for a move, and the block ends `-> OK`.
- **To check in NetBox:** **IPAM > Prefixes**, filter **Status: Shut down** (Reserved before it
  is turned on) shows every shut-down DMZ; **Status: Deprecated** shows removed ones.
- **If a DMZ stays `active` after `shutdown`:** the sync has not run since (check
  `systemctl --user list-timers gai-netbox-sync.timer`), or the device failed to log in (its
  block ends `-> FAILED`: read the error).

## Part D3. Review and approve in the NetBox web page

Anything GAI needs a person for is tagged **`gai-needs-review`** in NetBox (orange), and its
**Journal** tab says why and what to do. Nobody needs a terminal for this.

| What waits | What you do in NetBox |
| --- | --- |
| A **prefix**: GAI found the network on a firewall, but another device in NetBox uses it too, so GAI wrote nothing for it | If both devices really use it: add the tag **`Approved`**. If it moved to this firewall: set the old address to **Deprecated** (Part D2). If NetBox is wrong: fix the other device's record. |
| An **interface**: no longer named on the firewall | If it was removed for good, delete the interface in NetBox. If it is coming back, leave it: the tag clears by itself. |

**See what is waiting:** in NetBox, open **Customization > Tags**, then click **gai-needs-review**:
it lists every tagged object. (Or **IPAM > Prefixes**, **Filters** tab, **Tags: gai-needs-review**,
**Search**.) Open one and read its **Journal** tab.

**Approve one network:**
1. Open the prefix, for example `10.20.20.0/24`.
2. Click **Edit**.
3. In **Tags**, add **Approved**. You can leave `gai-needs-review`: GAI removes it.
4. Click **Save**.

**Approve several at once:** **IPAM > Prefixes**, filter **Tags: gai-needs-review**, tick the
networks, click **Edit Selected**, in **Add tags** choose **Approved**, click **Apply**.

**What happens next:** the next sync (within 30 minutes; or run `scripts/netbox-devices-sync.py
--device <host>` now) writes the network, removes `gai-needs-review` and adds a green journal entry
`GAI (<firewall>): approved by <your NetBox user> in NetBox; synced`. The `Approved` tag stays, so
the question is not asked again. If the other use goes away before anyone approves, the tag
clears by itself (journal: `no longer waiting`).

- **Who approved is recorded** from NetBox's change log, so give each GNOC engineer their own
  NetBox user (**Admin > Users**) with permission to change prefixes. If everyone uses `admin`,
  the journal says `approved by admin`.
- **To withdraw an approval**, remove the `Approved` tag; the next sync holds the network again.
- **Management and point-to-point networks** are expected to be shared and are never held, so
  they never need the tag.
- Tags `gai-needs-review` and `Approved` are created by the first sync. `gai-shared`, used by
  earlier versions, counts as approved and is replaced with `Approved` on the next sync.

## Part D4. DNS names, URLs and internet destinations

FCRs may name a destination (`api.vendor.example`) or give a URL. The ASAs can't match names, so
GAI resolves each name with the VM's DNS, makes one flow per address, and decides per
destination: an internal (private) address gets a normal rule to that address; a public address
the ASA reaches only by its default route is an internet host and gets GNOC's internet pattern
(deny the source to the private ranges, then permit any on the port); a public address a specific
route or a policy route-map sends somewhere gets a rule to that exact address. How-to 06, "DNS
names and URLs", explains the address classes and the rules. Three things make it work.

### The VM uses the same DNS servers as the firewalls

```bash
resolvectl dns
```

- **Purpose:** lists the DNS servers the VM asks. GAI asks these (not the `127.0.0.53` stub),
  so a name resolves for GAI as it does for the firewalls and users.
- **Expected:** the company DNS servers, the same as `show running-config dns` on the ASAs.
- **If they differ:** set the VM's DNS servers (how-to 01, D2a). Public resolvers (Cloudflare's
  or Google's) can't resolve internal names, which then go to an engineer as
  `the name does not exist`.

### Our public ranges are in NetBox

A public address inside one of our own ranges is not the internet: GAI gives it a normal rule and
a note to check NAT. GAI knows our ranges from NetBox: any prefix recorded there counts (the
firewalls' outside networks already are, from the sync). To add the other ranges once:

1. In NetBox: **IPAM › Prefixes › Add**.
2. **Prefix:** the range, for example `203.0.113.0/24`. **Status:** Active. **Description:**
   "Our public range" (optional: add the tag `our-public-range` so people can filter on it).
3. **Create.**

Check it: `scripts/fcr-destinations-check.py` reports such an address as `ours_public`.

### Each ASA has the private-ranges object-group

The deny in the internet pattern uses the object-group already on the ASA that holds exactly
`10.0.0.0 255.0.0.0`, `172.16.0.0 255.240.0.0` and `192.168.0.0 255.255.0.0`, whatever its
name. GAI never creates or changes it. If an ASA has none, internet flows on that ASA go to an
engineer with `no object-group with exactly the private ranges`.

### What the approver sees

- **Names resolved (DNS)** in the report: the servers asked, the time, aliases, TTL and every
  address with its class. **check** marks several or changing addresses, a CDN or a short TTL.
- A red **INTERNET** note on each internet rule: the source can reach any internet host on that
  port, not only the named one.

## Part E. Keep the credentials in OpenBao instead of jobs.env

OpenBao is the vault `install.sh` already runs for GAI's own passwords. Keeping the device
credentials there means no file holds them in plain text, and one command changes a password.

### How the scripts get a credential from OpenBao

- `devices.toml` and every command only ever name a credential (`--cred-ref asa-lab`). The
  script that logs in asks `gai/secrets.py` for it.
- With `GAI_SECRETS_BACKEND=openbao`, `gai/secrets.py` reads
  `secret/gai/creds/<ref>` (the fields `username` and `password`) from OpenBao's API on
  `http://127.0.0.1:8200`, using the token in `BAO_TOKEN_FILE`.
- That token (`/etc/gai-jobs/bao-jobs.token`, created by `install.sh`, readable only by the job
  user) may **only read** `secret/gai/creds/*`: it can't read GAI's own passwords or change
  anything. Every job run renews it, so it stays valid while the timers run (if the VM was off
  for over 30 days, `sudo ./install.sh --upgrade` makes a new one).
- The password stays in the script's memory: it is never printed, written to a file or put in a
  result, and the logs blank it out wherever it would appear.
- **The AI agent never sees a password.** Agents only run the scripts and pass the reference
  name; the script fetches the credential itself. That is the same with `jobs.env` and OpenBao.

### E1. Store each credential

```bash
sudo gaictl cred-put asa-lab
```

- **What it does:** asks for the username and the password (twice; nothing is shown as you type)
  and stores them in OpenBao as `secret/gai/creds/asa-lab`. Do it for every `cred_ref` and
  `enable_ref` in `devices.toml` (for the enable secret, any username, e.g. `enable`) and for
  `netbox` (any username, e.g. `api`; the password is the NetBox API token).
- **Expected:** `[ OK ] Stored asa-lab in OpenBao (secret/gai/creds/asa-lab) ...`
- **If it says OpenBao is sealed:** `sudo gaictl unseal` first.
- To change a password later: run the same command again.

```bash
sudo gaictl cred-list
```

- **Expected:** the stored names, one per line (`asa-enable`, `asa-lab`, `netbox`). Never the
  passwords.

### E2. Switch the jobs to OpenBao

```bash
sudo nano /etc/gai-jobs/jobs.env
```

- Uncomment the three lines at the end (remove the leading `# `):

  ```bash
  GAI_SECRETS_BACKEND=openbao
  BAO_ADDR=http://127.0.0.1:8200
  BAO_TOKEN_FILE=/etc/gai-jobs/bao-jobs.token
  ```
- Delete the `GAI_SECRETS_BACKEND=env` line and every `GAI_CRED_...` line, so no password is
  left in the file.

### E3. Check it

```bash
sudo systemctl start gai-netbox-sync
journalctl -u gai-netbox-sync -n 20 --no-pager
```

- **Expected:** the table with `ok` per device, as in A3: the logins now came from OpenBao.
- **If a device shows `Credential '<ref>' not found in OpenBao`:** store it (E1) under exactly
  the name `devices.toml` uses.
- **If it shows `OpenBao is sealed or down`:** after a reboot in manual-unseal mode, OpenBao
  stays sealed until `sudo gaictl unseal`; the jobs fail until then.
- **If it shows `Permission denied (status 403)`:** the token lapsed: `sudo ./install.sh
  --upgrade` makes a new one.

## Part F. Daily audit-log hash-chain verification

Every row in `gai.audit_log` carries a sequence number (`chain_seq`), the SHA-256 hash of the row
before it (`prev_hash`), and its own hash (`row_hash`). A daily systemd timer
(`gai-audit-chain-verify.timer`, running at 03:15 local time) checks every row from the start of
the table to the latest head and saves the verified head in
`/var/lib/gai-jobs/audit-chain-anchor.json`. If any row was edited, deleted from the middle, or
deleted from the end (tail truncation), the script stops with exit code `1` and names the broken
row.

The check runs as root through `gaictl audit-verify`, on the lab VM too. The GAI database is
reachable only on Docker's internal network, so `gaictl` runs the script inside the `gai-tools`
container, with the database password from the stack secrets. The anchor file stays on the VM in
`/var/lib/gai-jobs/`, so it survives the container. (Before this fix the timer ran the script
directly on the VM and failed every day with `GAI_DATABASE_URL is not set`; the lab's per-user
timers no longer include this check.)

### F1. Run the verification by hand

```bash
sudo gaictl audit-verify
```

- **Purpose:** starts a short-lived `gai-tools` container that walks `gai.audit_log` in
  `chain_seq` order, recomputes every row's canonical JSON and SHA-256 hash, compares the result
  with the saved anchor file, and updates the anchor file when the chain is intact. Add
  `--dry-run` to check without updating the anchor file, or `--json` for machine-readable output:
  `sudo gaictl audit-verify --dry-run`.
- **Expected output:** exit code `0` and a summary table showing `ok` with the row count, head
  `chain_seq`, and head `row_hash`:
  ```text
  DEVICE                    STATUS     CHANGES                             ERROR
  -------------------------------------------------------------------------------------
  gai.audit_log             ok         rows=42 head_chain_seq=42 head_row_hash=... -
  ```
- **If it fails (exit code `1`):**
  - `row_hash mismatch at row id=<id> (chain_seq=<n>)`: a row's columns were modified after insert.
  - `prev_hash mismatch at row id=<id> (chain_seq=<n>)`: the chain link before row `<id>` was
    altered.
  - `chain_seq gap before row id=<id> (chain_seq=<n>): missing chain_seq <m>`: one or more rows
    were deleted from the middle of `gai.audit_log`.
  - `tail truncation detected: current head chain_seq=<n> is lower than anchored chain_seq=<m>`:
    rows at the end of `gai.audit_log` were deleted (or an older database backup was restored
    without updating the anchor).
  - `anchor hash mismatch at chain_seq=<m>`: the row at the previously anchored sequence number no
    longer has the hash recorded during the last verification.
  - `unreadable anchor file <path>`: the anchor file is damaged or isn't GAI's format. Treat it
    like the errors above, because an edited anchor can hide deleted rows.
  - `chain verified but the anchor file <path> could not be written`: the chain is intact, but the
    job user can't write the anchor file, so deleted rows at the end would go unnoticed. When you
    run it by hand as your own user, add `--dry-run` (checks without saving) or
    `--anchor-file <a path you can write>`. Check the folder with `ls -ld /var/lib/gai-jobs`;
    `sudo ./install.sh --upgrade` sets it back.
  - `Stack secrets are not rendered (is OpenBao sealed?)`: the VM rebooted in manual-unseal mode.
    Run `sudo gaictl unseal`, then `sudo gaictl start`, then try again.
  - `No module named 'pydantic'`: the `gai-tools` image is older than this fix. Run
    `sudo ./install.sh --upgrade`, which rebuilds it.
  - **What to do if it fails** (all the other messages): treat it as a security or data-integrity incident. Do **not**
    delete `/var/lib/gai-jobs/audit-chain-anchor.json` to silence the error. Save a support bundle
    (`sudo gaictl support-bundle`), compare `gai.audit_log` against the latest database backup in
    `/var/lib/gai/backups/`, and report the named `id` and `chain_seq` to the GNOC lead and
    Security. (Only after an intentional, authorised database restore to an earlier point in time
    should an administrator remove the old anchor file and re-run `gai-audit-chain-verify.py`.)

### F2. Check or trigger the daily timer

The timer is a system timer on every GAI server, the lab VM included (no `--user`):

```bash
systemctl list-timers gai-audit-chain-verify.timer
sudo systemctl start gai-audit-chain-verify.service
journalctl -u gai-audit-chain-verify.service -n 25 --no-pager
```

- **Purpose:**
  1. `systemctl list-timers gai-audit-chain-verify.timer` shows when the daily verification last
     ran and when it will run next.
  2. `sudo systemctl start gai-audit-chain-verify.service` runs the verification job immediately.
  3. `journalctl -u gai-audit-chain-verify.service -n 25 --no-pager` prints the output of the most
     recent run.
- **Expected output:** `list-timers` shows the next `03:15:00` trigger; `systemctl start` finishes
  with no error; `journalctl` shows `gai.audit_log` with status `ok` and `Deactivated successfully`.
  `sudo gaictl doctor` then shows
  `[ OK ] Audit-log chain verified in the last 26 h (gai-audit-chain-verify)`.
- **If `systemctl start` fails:** run `journalctl -u gai-audit-chain-verify.service -n 50 --no-pager`
  and match the message to the list in F1. `postgres` must be healthy (`sudo gaictl status`).
  A tampered or missing row is a security incident (F1, "What to do if it fails").
- **If doctor shows the audit-log check as `FAILED`:** either the last run failed (read the journal
  as above) or no check succeeded in the last 26 hours (for example, the VM was off at 03:15).
  Run `sudo systemctl start gai-audit-chain-verify.service`, then `sudo gaictl doctor` again.

## Troubleshooting

| What you see | What to do |
| --- | --- |
| `... devices.toml does not exist` | A1 (server) or B1 (lab). Or point to another file: `GAI_DEVICES=<file>` or `--inventory <file>`. |
| `NetBox places FCR addresses on <name>, but it is not in the device inventory` | NetBox knows that device but GAI has no login for it. Add it to the inventory (Part D). If it is in the inventory, run the sync once so GAI learns its name. |
| `<name> is a Cisco Nexus (NX-OS): GAI has no FCR scripts for it yet` | Expected: an engineer checks that device by hand. The other devices are still checked. |
| `NetBox places neither address on a network connected to a device it knows` | Both ends are behind routers, or NetBox is missing a device. Sync every device (A3); if it still happens, an engineer says which firewall to check and runs how-to 06 B8 with `--host`. |
| `... is running; the next run picks the FCRs up` | The other job (usually the NetBox sync) is running. Nothing to do: the FCR waits a minute or two. |
| A document stays in the inbox | It changed in the last 15 seconds (still copying), or it is a Word lock file `~$...`. Wait a minute. |
| `GAI reads Word .docx only` (in `failed/`) | Open it in Word, Save As > Word Document (.docx), copy it to the inbox again. |
| `no device could be checked` | Read the summary's "For an engineer" section: it lists why for each device. |
| NetBox is down | Run `scripts/fcr-inbox-poll.py --all-devices` by hand: every inventory device is checked; a firewall the flows don't cross reports "does not cross this firewall". |
| `gai-job: cannot read ...lab.env` in the journal | The credentials file moved or lost its permissions: `ls -l ~/.config/gai/`, then `deploy/systemd/user/install-timers.sh --env <file>`. |
| `Credential '<ref>' not found in environment` | `jobs.env` (A2) or `lab.env` has no `GAI_CRED_<REF>_USERNAME` / `_PASSWORD` for that `cred_ref`. |
| `NEEDS APPROVAL ... also used in NetBox by ...` after moving a DMZ | The old place still has it up in NetBox. Shut it down or remove it there (or set the switch's address to Deprecated): Part D2. |
| `NEEDS APPROVAL ...` for a network both devices really use | Approve it in NetBox: add the tag `Approved` to the prefix (Part D3). |
| A prefix still has `gai-needs-review` after you added `Approved` | The sync has not run since, or the device failed to log in. Run `scripts/netbox-devices-sync.py --device <host>` and read its block. |
| Nothing happens after `install.sh` | The device list starts empty, so the sync has nothing to do ("nothing to sync"): do A1 and A2. |
| The NetBox sync fails every 30 minutes on `192.0.2.10` and `192.0.2.20` | Your `devices.toml` still holds the old example's placeholder devices (installs before this fix). `sudo ./install.sh --upgrade` empties the list if you never edited it; otherwise delete those two `[[device]]` blocks yourself (A1). |
