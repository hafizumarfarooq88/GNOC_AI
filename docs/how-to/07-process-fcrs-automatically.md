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
| **Applies to** | Lab VM |
| **Time needed** | 20 minutes to set up; 3–4 minutes per FCR per firewall |
| **You need** | Everything from how-to 05 Part B (virtual environment, ASA login, NetBox token) |
| **Changes firewalls** | No |
| **Last updated** | 2026-10-21 |

**Conventions:** `<something>` means "replace with your own value". Lines starting with `#` are
comments. Run every command from the repository folder (`cd ~/dev/gnoc_ai`).

## How the pieces fit

```
input/fcr/*.docx ──(every minute)──> fcr-inbox-poll.py
                                       ├─ fcr-word-intent-import.py, fcr-intent-validate.py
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

## Part A. List your devices (the inventory)

GAI needs to know which devices to log in to. That list is a small text file kept **outside
git**, because it holds real management addresses.

### A1. Create the inventory

```bash
cp deploy/devices.example.toml ~/.config/gai/devices.toml
chmod 600 ~/.config/gai/devices.toml
nano ~/.config/gai/devices.toml
```

- **What it does:** copies the example, makes it readable by you only, and opens it in the
  `nano` editor (save with Ctrl+O, Enter; exit with Ctrl+X).
- Keep one `[[device]]` block per device and delete the example's second block if you have one
  device:

  ```toml
  [[device]]
  host = "192.0.2.10"        # the address GAI logs in to
  platform = "cisco-asa"
  site = "DC1"               # the NetBox site (data centre), exactly as in NetBox
  cred_ref = "asa-lab"       # reads GAI_CRED_ASA_LAB_USERNAME / _PASSWORD
  enable_ref = "asa-enable"  # reads GAI_CRED_ASA_ENABLE_PASSWORD (the enable secret)
  ```
- **Passwords never go in this file.** `cred_ref` only names the credential; the values stay in
  `~/.config/gai/lab.env` (how-to 05 Part B).
- `platform` can also be `cisco-ftd`, `cisco-ios` or `cisco-nxos`. GAI has no FCR scripts for
  those yet: it lists them, and an FCR NetBox places on one is reported for an engineer.

### A2. Load the credentials

```bash
source .venv/bin/activate
set -a; source ~/.config/gai/lab.env; set +a
```

- **What it does:** activates GAI's Python environment, then loads the device and NetBox
  credentials into this terminal (`set -a` exports every variable the file sets).
- **Expected:** no output.

## Part B. Fill NetBox from every device

```bash
scripts/netbox-devices-sync.py
```

- **What it does:** logs in to each device in the inventory, reads its interfaces, routes and
  ACLs, and writes its interfaces, addresses, connected networks (the DMZs) and VLANs into
  NetBox. It also records each device's name (its hostname) in `output/inventory/devices.json`;
  that is how GAI matches the device NetBox names to the login in the inventory.
- **Expected:** a block per device (`##### <name> (Cisco ASA, <site>)`, the discovery summary,
  then `Update NetBox from <name>` with `no changes` or the `created ...`/`updated ...` lines),
  then a table with `ok` per device. 1–2 minutes per device.
- **If a device shows `failed`:** the error says why. `could not read the device` is a login
  problem: check `host` and the credentials, then try `scripts/asa-firewall-login-check.py
  --host <host> --cred-ref <ref> --enable-ref <ref>`. `NetBox update failed` is NetBox: check
  `NETBOX_URL` and the token.
- **If it shows `NEEDS APPROVAL`:** another device already uses that network in NetBox. The sync
  never approves it; a person does, in a normal terminal (how-to 05 D5).

## Part C. Process an FCR by hand once

Before turning the timers on, run the inbox job yourself and watch every step.

```bash
cp <your FCR>.docx input/fcr/
scripts/fcr-inbox-poll.py --settle 0
```

- **What it does:** processes every .docx in `input/fcr/`. `--settle 0` reads a file at once;
  without it, a file must be unchanged for 15 seconds first, so a document still being copied is
  never read half-written. Word's lock files (`~$...`) are always left alone.
- **Expected:** the steps `Read the FCR Word document`, `Check the request`, `Where NetBox places
  each address`, then one `Check and prepare the FCR on <device>` per device, and a table with
  `ok` and the decision per device. The document is now in `input/fcr/processed/`.
- **The results**, in `output/fcr/<FCR>/`:
  - `<FCR>_<date>_<time>UTC_summary.md`: every device checked, the flows on its path, its
    decision and its evidence report; why each device was picked; anything for an engineer.
  - `<device>/`: that device's evidence report, reviewer pack, configuration and rollback
    (exactly as in how-to 06), and `<date>_<time>UTC_steps.log` with every step of its run.
- **If it shows `failed`:** the document is in `input/fcr/failed/` with a `.reason.txt` next to
  it. Fix the cause and copy the document into `input/fcr/` again.

## Part D. Turn the timers on

```bash
deploy/systemd/user/install-timers.sh
```

- **What it does:** installs two timers for your user (no sudo needed): the inbox every minute
  and the NetBox sync every 30 minutes, and starts them. Each run loads
  `~/.config/gai/lab.env` itself (another file: `--env <file>`). Safe to run again.
- **Expected:** a table listing `gai-fcr-inbox.timer` and `gai-netbox-sync.timer` with their
  next run time.
- **If it says the timers stop when you log out:** run this once (it needs your sudo password):

  ```bash
  sudo loginctl enable-linger "$USER"
  ```
  - **What it does:** lets your user's services keep running when you are not logged in.
  - **Expected:** no output. `loginctl show-user "$USER" -p Linger` now prints `Linger=yes`.

### D1. Watch the jobs

```bash
journalctl --user -u gai-fcr-inbox -f
```

- **What it does:** shows the inbox job's output as it happens (`-f` follows; Ctrl+C stops
  watching, not the job). For the NetBox sync: `-u gai-netbox-sync`.
- **Expected:** every minute either `no new FCR`, or the steps of an FCR being processed.

### D2. Run a job now, or stop the timers

```bash
systemctl --user start gai-netbox-sync      # sync NetBox now (e.g. after adding a device)
systemctl --user list-timers 'gai-*'        # when each job runs next
deploy/systemd/user/install-timers.sh --remove
```

- `--remove` stops and removes both timers. Nothing else is touched.

## Part E. Add a device (e.g. a second ASA)

1. Add a `[[device]]` block for it to `~/.config/gai/devices.toml` (Part A1). If it uses other
   credentials, give it its own `cred_ref` and add `GAI_CRED_<REF>_USERNAME` and
   `GAI_CRED_<REF>_PASSWORD` to `~/.config/gai/lab.env`.
2. Sync NetBox now instead of waiting up to 30 minutes:

   ```bash
   scripts/netbox-devices-sync.py --device <host>
   ```
   - **Expected:** its block ends `-> OK`, and NetBox shows the new device with its DMZs.
3. From now on, an FCR with an address in one of its DMZs is checked on it; an FCR between its
   DMZs and the first firewall's is checked on both.

## Troubleshooting

| What you see | What to do |
| --- | --- |
| `... devices.toml does not exist` | Part A1. Or point to another file: `GAI_DEVICES=<file>` or `--inventory <file>`. |
| `NetBox places FCR addresses on <name>, but it is not in the device inventory` | NetBox knows that device but GAI has no login for it. Add it to the inventory (Part E). If it is in the inventory, run the sync once so GAI learns its name. |
| `<name> is a Cisco Nexus (NX-OS): GAI has no FCR scripts for it yet` | Expected: an engineer checks that device by hand. The other devices are still checked. |
| `NetBox places neither address on a network connected to a device it knows` | Both ends are behind routers, or NetBox is missing a device. Sync every device (Part B); if it still happens, an engineer says which firewall to check and runs how-to 06 B8 with `--host`. |
| `... is running; the next run picks the FCRs up` | The other job (usually the NetBox sync) is running. Nothing to do: the FCR waits a minute or two. |
| A document stays in `input/fcr/` | It changed in the last 15 seconds (still copying), or it is a Word lock file `~$...`. Wait a minute. |
| `GAI reads Word .docx only` (in `failed/`) | Open it in Word, Save As > Word Document (.docx), copy it to `input/fcr/` again. |
| `no device could be checked` | Read the summary's "For an engineer" section: it lists why for each device. |
| NetBox is down | Run `scripts/fcr-inbox-poll.py --all-devices` by hand: every inventory device is checked; a firewall the flows don't cross reports "does not cross this firewall". |
| `gai-job: cannot read ...lab.env` in the journal | The credentials file moved or lost its permissions: `ls -l ~/.config/gai/`, then `deploy/systemd/user/install-timers.sh --env <file>`. |
