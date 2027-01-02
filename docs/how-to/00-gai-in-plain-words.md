# GAI in plain words

This guide explains what GAI is, what each of its tools does, and how to use them by hand for
every job GAI can do today. No networking or programming background is needed to follow it.

| | |
| --- | --- |
| **For** | Anyone who runs GAI, or wants to understand what it does |
| **Changes firewalls, switches or routers** | No. Nothing in GAI changes any device today. GAI only reads devices and prepares text for an engineer |
| **Last updated** | 2027-01-02 |
| **Word copy** | `00-gai-in-plain-words.docx` in this folder. After editing this guide, rebuild it: `.venv/bin/python tools/docs/md_to_docx.py docs/how-to/00-gai-in-plain-words.md docs/how-to/00-gai-in-plain-words.docx` |
| **Step by step** | [13 – Run each GAI script by hand](13-run-each-script.md) is the full manual for every script. Backups are in guides [10](10-add-devices-for-backup.md) and [11](11-device-backups.md) |

## 1. What GAI is

GAI is network automation for the GNOC team. It works with firewalls (Cisco ASA, and Cisco FTD
managed by an FMC), switches and routers (Cisco IOS and IOS-XE, Cisco Nexus NX-OS, and Mellanox
Onyx). Today it does two big jobs for the team.

**Job one: firewall change requests.** A **firewall change request (FCR)** is a form where someone
asks: "please let computer A talk to computer B on port X". An engineer then has to work out which
firewall is in the way, whether the traffic is already allowed, and if not, write the exact
firewall commands to allow it, plus a way to undo them and proof that it all works. GAI does that
groundwork for the engineer, on Cisco ASA firewalls.

**Job two: a safe history of every device's configuration.** Every night, and whenever someone
asks, GAI logs in to each firewall, switch and router, reads its settings (its **configuration**)
and keeps a copy. It keeps a new copy only when something really changed. It can compare any two
copies, spot a change nobody asked for (**drift**), and write an evidence report for auditors.

**GAI is a toolbox of small programs called scripts.** Each script does one job, like a single
tool in a toolbox: one reads the FCR form, one backs up a switch, one compares two backups, one
writes the report. You can run any of them by hand, one after another, or let GAI run them for
you on a timer or from the portal.

**Coming next:** planning switch and router changes (VLANs, trunks, ports and routes). It is
planned (work package WP-22) but **not built yet**. See section 9.

Four promises hold for every script:

- **No AI is needed.** The scripts follow fixed rules, so the same input always gives the same
  answer. An AI assistant can run them for you, but it only presses the same buttons you would.
- **Nothing is changed on any device.** GAI only *reads* firewalls, switches and routers, and
  *prepares* commands as text. An engineer reviews them and applies them by hand. A built-in guard
  refuses any device command that is not a read-only one (section 8).
- **Passwords are never stored.** Before GAI saves anything, it replaces every password, key and
  secret it finds with a harmless tag (section 8).
- **Every step can be checked.** Each script prints the exact command it ran and saves what it
  found, so anyone can repeat or audit a step.

## 2. Words you will see

| Word | What it means |
| --- | --- |
| **FCR** | Firewall change request: the Word form asking for access. Each has a number (the "Unique ID") |
| **Flow** | One line of an FCR: from this address, to that address, on this protocol (TCP or UDP) and port. "10.1.1.5 to 10.2.2.8 on TCP 443" is one flow |
| **ASA** | Cisco's older firewall model. GAI checks FCRs on ASA firewalls and backs them up |
| **FTD and FMC** | Cisco's newer firewall (FTD) and the central manager that controls it (FMC). GAI backs them up and exports the FMC's policies. FCR checks on FTD are not built yet |
| **Switch, router** | The devices that carry traffic inside the network. GAI backs up Cisco IOS and IOS-XE (Catalyst switches, ISR and ASR routers), Cisco Nexus (NX-OS) and Mellanox Onyx switches |
| **Configuration (config)** | A device's settings, as text. The **running** configuration is what the device uses now; the **startup** configuration is what it loads after a restart |
| **Backup (config version)** | A copy of a device's configuration that GAI keeps. A new version is kept only when something really changed |
| **Show command** | A read-only question to a device, such as `show version` or `show vlan brief`. It never changes anything |
| **Command set** | A named list of show commands that GAI runs together. Two come ready: `baseline` (the basics) and `l2-l3-state` (VLANs, trunks, neighbours, MAC and ARP tables, routes) |
| **Compare (diff)** | Two versions side by side, with the added and removed lines marked |
| **Drift** | A change on a device that no approved FCR explains. GAI flags it until a person records why it happened |
| **Drift resolution** | The reason a person records for a drift: "linked to an FCR", "expected change", or "reverted on the device". It can never be edited or deleted later |
| **Masked secret** | A password or key that GAI replaced with a tag such as `<masked sha256:3f9a01c2>` before saving. The same secret always gets the same tag, so a changed password still shows as a change |
| **Masking key** | A secret key that only this GAI installation knows. GAI uses it to make the tags, so nobody holding a backup file can guess a password from its tag |
| **Read-only guard** | The check inside GAI that refuses any device command except read-only ones, before anything is sent |
| **SSH and Telnet** | Two ways to log in to a device from far away. SSH is encrypted and is what GAI uses. Telnet is not encrypted; GAI allows it only for lab switches that have no SSH, and only when switched on twice (section 8) |
| **Host key** | A device's SSH "fingerprint". GAI remembers it and refuses to connect if it suddenly changes, in case something is pretending to be the device |
| **Retention** | How long GAI keeps old backups: every version for 90 days, then one a week for a year, then one a month. Versions linked to an FCR or a drift resolution are always kept |
| **Discovery** | A snapshot of a firewall's settings (its interfaces, routes and rules), saved as a file so the other FCR scripts can study it without logging in again |
| **Rule (ACL line)** | One line in a firewall's list of what to allow or block. The firewall reads the list top to bottom and the first matching line decides |
| **Deny rule** | A rule that blocks traffic on purpose |
| **Object / object-group** | A named list of addresses or ports a firewall uses inside rules, so a rule can say "WEB_SERVERS" instead of listing ten addresses |
| **DMZ (zone)** | A separate network segment behind a firewall, for example the network of the web servers |
| **NetBox** | GAI's address book of the network: which devices exist, which networks exist, which firewall each network is behind, which DMZ it is. GAI keeps the firewall networks up to date itself |
| **packet-tracer** | A test built into the ASA: it pretends to send one packet and reports whether the firewall would let it through. Nothing is really sent |
| **Evidence report** | A document GAI writes as proof. For an FCR: the decision, the proof for every flow, and the commands to approve. For backups: every change per device, its FCR or drift resolution, and how many days had a backup |
| **Inventory** | The list of devices GAI may log in to. For backups it comes from NetBox (guide 10). The FCR jobs and lab overrides use the file `devices.toml` |
| **Credential reference** | The *name* of a username and password, for example `asa-lab`. Scripts are given the name; the password itself is kept elsewhere and never printed |
| **OpenBao** | GAI's encrypted vault for passwords, tokens and keys |
| **Inbox** | A folder: drop an FCR in it and GAI processes it on its own |
| **Timer, schedule** | Run on their own at set times. Linux **timers** run the FCR inbox every minute and the NetBox sync every 30 minutes; portal **schedules** run backups and command sets (for example every night at 01:00) |
| **Caddy** | The HTTPS front door for the GAI portal, sign-in page, and NetBox (`portal.<domain>`, `auth.<domain>`, `netbox.<domain>`). It hides internal ports and blocks public admin URLs |
| **Keycloak** | GAI's login and multi-factor authentication (MFA) server. It checks passwords and authenticator codes and issues short-lived login tokens with each engineer's role |
| **Temporal** | The workflow engine that runs long multi-step GAI jobs (such as a backup of the whole fleet) reliably and remembers where each job reached across restarts |
| **OPA** | Open Policy Agent: a dedicated rule checker that enforces who is allowed to review, final-approve, or second-approve an emergency change |
| **Portal** | GAI's secure website (`portal.<domain>`) where staff sign in to view firewall requests, device backups and drift, check network records, and manage connections |
| **Role** | The job title on a user account (`Engineer`, `Senior`, `Principal`, `HOD`, `Change manager`, `Auditor`, or `Admin`) that decides which pages and buttons that person can see and use |
| **Multi-factor authentication (MFA)** | Signing in with both your password and a 6-digit one-time code from an authenticator app on your phone |
| **Step-up confirmation** | Asking an administrator for a fresh authenticator code right before saving sensitive settings or enabling an external system connection |
| **Audit log** | GAI's tamper-evident history of every sign-in, settings change, drift resolution and check, chained row by row so edits are caught |
| **External Integrations** | The admin page in the portal where an administrator sets up and checks connections to outside tools (such as Jira Cloud) without storing passwords in GAI's database |
| **Grafana** | The health-monitoring website (`grafana.<domain>`) where administrators and auditors can read charts, service status, and alerts |
| **`gaictl doctor`** | One command an administrator runs on the GAI server to check that every part of GAI is healthy. Each line says `OK` or `WARN` |

## 3. The portal

The **portal** is GAI's secure website (`portal.<domain>`). Instead of opening Linux servers or
reading output folders by hand, GNOC staff sign in with **Keycloak** (password and 6-digit **MFA**
authenticator code) over HTTPS (**Caddy**). When two-factor sign-in is set up, it takes two pages.
The first asks for the username and password. The second still says **Sign In** and keeps the username
filled in, but its box asks for the **6-digit code from your authenticator app (this is not your
password)**; with a security key, it asks you to touch the key instead. The second page is not the
password page reloading, so do not type the password there.

In **Release 1**, the portal gives the team full visibility and read-only checks in one place:

- **Home dashboard:** shows FCRs received this week and open now, the share already allowed, median
  time from request to plan, failed runs in the last 24 hours, the next NetBox sync, recent
  activity, and your own FCRs.
- **Unified FCR queue and FCR page:** find any FCR by number, SD ticket, GCR, GNOC CR, firewall, or
  IP address, whether it entered from a Word upload, the inbox folder, or Jira. Open any FCR to see
  its network path diagram, flow-by-flow verdicts (`already allowed`, `denied`, `needs a rule`) with
  `packet-tracer` proof, generated firewall commands and rollback, and download all evidence in one
  `.zip` bundle.
- **Upload an approved FCR:** engineers upload an approved Word FCR and its approval emails directly
  in the portal (with automatic duplicate and safety checks), starting analysis at once. Requesters do
  **not** sign in during Release 1: business approval still happens by email first.
- **Live run console:** watch an FCR check, single-flow test, or NetBox sync run step by step in
  your browser as lines arrive.
- **Firewalls and Time Machine:** inspect each firewall's NetBox DMZs and VLANs, trigger a NetBox
  sync or single-flow check, and compare any two saved firewall snapshots side by side with added
  rules linked back to the FCR that created them.
- **Devices (backups, show commands, compare and drift):** the **Devices** pages cover every
  firewall, switch, router and FMC in the inventory.
  - **Inventory:** every device, its last backup, and a **Back up now** button. Select several
    devices to back them up together or download their latest configurations as one `.zip`.
  - **Backup jobs:** each backup or show-command run, device by device, with any errors.
  - **Schedules:** three come ready: a configuration backup every night at 01:00, the `baseline`
    command set at 01:30, and the `l2-l3-state` command set every 4 hours.
  - **Command sets:** the vetted lists of read-only show commands. A new set is checked by the
    read-only guard before it can be saved.
  - **Compare:** two dates of one device, or one section (for example one interface) across two
    devices.
  - **Reports & Drift:** every unexpected change, newest first, with a **Resolve drift** button,
    and the evidence report for auditors.

  To restore a device, an engineer downloads a stored configuration and applies it by hand in a
  change window. See [11 – Manage device backups, show commands, compare, and drift](11-device-backups.md).

Who signs in: **Engineers** (`gai-engineer`) and **Approvers** (`gai-senior`, `gai-principal`,
`gai-hod`, mandatory MFA) view requests, upload approved FCRs, re-run checks, inspect firewalls,
back up devices, run command sets and resolve drift; approvers also create and change schedules
and command sets. **Change managers** (`gai-change-manager`) and **Auditors** (`gai-auditor`) have
read-only visibility across requests, runs, devices and reports; **Admins** (`gai-admin`) can do
everything any other role can, and also manage users, settings and **External Integrations**
(such as Jira Cloud, with step-up MFA).

GAI's core promise does not change: **nothing in the portal changes a firewall, switch or router
in Release 1.** Every portal action only reads devices, updates NetBox or GAI's own records, or
prepares commands for an engineer to review. See [09 – Use the GAI portal](09-use-the-portal.md)
for the step-by-step guide.

## 4. The big picture

GAI does four jobs today. Each is a chain of scripts.

```mermaid
flowchart LR
  subgraph keep["1. Keep NetBox up to date"]
    D1[Firewalls] --> D2[Read each firewall] --> D3[Update NetBox]
  end
  subgraph fcr["2. Process an FCR"]
    F1[FCR Word form] --> F2[Read the form] --> F3[Ask NetBox which firewall] --> F4[Check each flow on that firewall]
    F4 --> F5[Prepare the commands]
  end
  subgraph proof["3. Prove it"]
    P1[Ask the firewall itself: packet-tracer] --> P2[Evidence report]
  end
  subgraph history["4. Keep every device's history"]
    H1[Firewalls, switches, routers, FMC] --> H2[Back up: read only, secrets masked] --> H3[Keep only real changes]
    H3 --> H4[Explained by an FCR? If not: drift] --> H5[Engineer records why] --> H6[Evidence report for auditors]
  end
  F4 --> P1
  F5 --> P2
```

1. **Keep NetBox up to date.** Every 30 minutes GAI logs in to each ASA firewall in the inventory,
   reads its networks and puts them in NetBox. So when a new DMZ is added to a firewall, GAI
   knows about it before the first FCR for it arrives.
2. **Process an FCR.** GAI reads the form, looks up any names, asks NetBox which firewall each
   address is behind, reads that firewall, and checks every flow: already allowed? blocked by a
   rule on purpose? simply not allowed yet? For flows that need it, it prepares the commands.
3. **Prove it.** For every flow, GAI asks the firewall itself (packet-tracer) whether it agrees,
   then writes the evidence report with the decision, the proof and the commands.
4. **Keep every device's history.** On a schedule, or when someone clicks **Back up now**, GAI
   reads each device's configuration with read-only commands, masks every secret, and stores a new
   version only if something really changed. It checks each change against the FCRs. A change no
   FCR explains is **drift**: it stays on the **Reports & Drift** page until an engineer records why
   it happened. Auditors get one report per period with every change and its reason.

**Coming next (planned, not built):** switch and router change planning (work package WP-22). GAI
will check the whole path of a flow, not only the firewall: is the VLAN on every switch, is it
allowed on every trunk, is the server port set up right, do the routers have the routes they need.
Then it will write the VLAN, trunk, port and route commands for an engineer to approve, together
with the firewall rule. An engineer will still apply them by hand.

## 5. Each script in plain words

All 40 scripts live in the `scripts/` folder, grouped below by job, the same way as
[guide 13](13-run-each-script.md#2-index-of-every-script-by-job). Every script explains itself:
`scripts/<name>.py --help`. Every one accepts `--dry-run` (show what would happen, do nothing) and
`--json` (print the result for another program). For the exact steps, every option and every error
message, see [guide 13](13-run-each-script.md).

**How to read a name:** `<what it works with>-<what on>-<what it does>`. For example
`asa-firewall-login-check` = ASA, the firewall login, check it. `ios-config-backup` = IOS, the
configuration, back it up.

**Touches a device?** Every entry says what the script does to devices. In this release the answer
is always "reads only" or "no": no script changes a device.

**Examples marked "replay"** use recorded device answers from `tests/fixtures/`, so you can try them
with no device at all. Run them from the GAI folder (section 6).

### 5.1 The FCR flow (ASA)

These twelve scripts take an FCR from the Word form to a prepared change and its evidence report.

#### `fcr-word-intent-import.py`: read the FCR form

- **In plain words:** opens the FCR Word document and copies out what matters: the FCR number,
  who asked, the reason, and every flow (from, to, protocol, port). It turns the form into a
  tidy list GAI can work with, saved as `intent.json`.
- **It also tells you** what it could not use (a short computer name with no dot, a "deny"
  or "remove" row) and what it had to assume (no protocol given, so TCP).
- **Names and web addresses** (`api.vendor.com`, `https://api.vendor.com/login`) are kept for
  the next tool to look up.
- **Touches a device?** No.
- **Example:** `scripts/fcr-word-intent-import.py --input input/fcr/FCR-1234.docx`

#### `fcr-destinations-check.py`: look up names, and say what is inside and what is the internet

- **In plain words:** the older firewalls (ASA) only understand addresses, not names. This tool
  looks each name up in DNS (the internet's phone book), using the same DNS servers as the
  firewalls, several times in a row, because big websites answer with different addresses each
  time. Every address it gets becomes its own flow.
- **Then it sorts every destination** into one of three: **internal** (our private networks),
  **ours_public** (our own public addresses, from NetBox) or **external** (somewhere on the
  internet).
- **Why it matters:** for an internet destination, GNOC's ASA rule is "block this source from all
  internal networks on that port, then allow it to anywhere on the internet on that port". The
  report flags this in red (**INTERNET**), because it allows more than the one website.
- **It hands to an engineer** a name that doesn't exist, or one that gives both internal and
  internet addresses.
- **Touches a device?** No. It asks DNS and reads NetBox.
- **Example:** `scripts/fcr-destinations-check.py --input output/fcr/1234/intent.json`

#### `fcr-intent-validate.py`: check the request makes sense

- **In plain words:** reads that tidy list and checks every flow has a real address, a protocol
  and a valid port before any firewall is touched. Like checking a form is filled in before
  you file it.
- **Touches a device?** No.
- **Example:** `scripts/fcr-intent-validate.py --input output/fcr/1234/intent.json`

#### `asa-firewall-login-check.py`: can GAI log in?

- **In plain words:** logs in to the firewall and asks only "who are you?" (name, software
  version, model). The first thing to try with a new firewall or new password.
- **Touches a device?** It logs in and reads one thing. Changes nothing.
- **Example:** `scripts/asa-firewall-login-check.py --host 192.0.2.10 --cred-ref asa-lab --enable-ref asa-enable`

#### `asa-firewall-config-collect.py`: take a snapshot of the firewall

- **In plain words:** logs in and reads the firewall's settings: its interfaces and networks, its
  routes (which way traffic goes), its rules and its named lists. Saves it all in one
  **discovery** file. The other scripts study this file instead of logging in again and again.
- **Touches a device?** Reads only ("show" commands).
- **Example:** `scripts/asa-firewall-config-collect.py --host 192.0.2.10 --cred-ref asa-lab --enable-ref asa-enable --output output/asa/fw1.json`

#### `asa-fcr-coverage-check.py`: is this flow already allowed?

- **In plain words:** studies the snapshot for one flow. It follows the path the traffic would
  take through the firewall and reads the rules in order, exactly as the firewall would, then
  answers:
  - **Already allowed**, and by which rule (with that rule as proof);
  - **Not allowed yet** (no rule allows it), and where a new rule must go;
  - **Blocked on purpose** by a deny rule, and which one;
  - **Does not cross this firewall** at all.
- **Touches a device?** No. It only reads the discovery file.
- **Example:** `scripts/asa-fcr-coverage-check.py --input output/asa/fw1.json --src 10.1.1.5 --dst 10.2.2.8 --proto tcp --port 443 --output output/fcr/check.json`

#### `asa-packet-tracer-validate.py`: ask the firewall itself

- **In plain words:** GAI has worked out its own answer from the snapshot. This script asks the
  firewall the same question with its built-in packet-tracer test, then compares: same verdict?
  same rule? If the two disagree, the report says so loudly and an engineer must look.
- **Touches a device?** Runs a simulated test. Nothing is configured and no traffic is sent.
- **Example:** `scripts/asa-packet-tracer-validate.py --host 192.0.2.10 --cred-ref asa-lab --enable-ref asa-enable --input output/fcr/check.json --discovery output/asa/fw1.json --output output/fcr/trace.json`

#### `asa-change-commands-generate.py`: write the commands

- **In plain words:** for every flow that is not allowed yet, writes the exact firewall commands
  to allow it, the commands to undo them (rollback) and the checks to run before and after.
  It is careful and thrifty:
  - it **reuses** a named list the firewall already has, if one holds exactly what is needed;
  - it writes a single address or port **straight into the rule**, and makes a new list only
    when there are several;
  - it **combines** flows into as few rules as possible, never allowing anything extra;
  - it puts each new rule **in the right place**, above the line that would block it;
  - if a deny rule blocked the flow on purpose, it **quotes that rule** above the new one
    (`! PREVIOUSLY DENIED by ...`), so the on-shift engineer sees it before approving.
- **Touches a device?** No. It writes text files only.
- **Example:** `scripts/asa-change-commands-generate.py --discovery output/asa/fw1.json --input output/fcr/check.json --fcr 1234 --output output/fcr/change.json`

#### `fcr-reviewer-pack-export.py`: write the evidence report

- **In plain words:** gathers everything the other scripts found for one FCR and writes the
  report, named with the FCR number and the time (UTC):
  - `<FCR>_<date>_<time>UTC_evidence.docx`: the Word report for management and the approving
    engineer: the decision, a summary table, the proof for each flow, the commands, the rollback,
    the checks and an approval table;
  - `..._review.md`: the same as a text page;
  - `..._config.txt` and `..._rollback.txt`: just the commands, ready to attach to the ticket
    (only when something needs configuring).
- **Touches a device?** No.
- **Example:** `scripts/fcr-reviewer-pack-export.py --run-dir output/fcr/1234`

#### `run-all-asa-fcr-steps.py`: the whole FCR on one firewall

- **In plain words:** runs every step above, in order, for one FCR on one firewall: read the
  form, look up names, check it, log in, take the snapshot, update NetBox, check each flow, ask
  packet-tracer, write the commands, write the report. It prints each step and the exact command
  it ran, so you can repeat any single step by hand.
- **Touches a device?** Reads only.
- **Example:** `scripts/run-all-asa-fcr-steps.py --fcr-file input/fcr/FCR-1234.docx --host 192.0.2.10 --cred-ref asa-lab --enable-ref asa-enable --site "DC1"`

#### `fcr-inbox-poll.py`: process whatever is in the inbox

- **In plain words:** looks in the inbox folder. For each new FCR it reads the form, asks NetBox
  which firewall(s) each address is behind, runs `run-all-asa-fcr-steps.py` on **each** of those
  firewalls, writes one summary page for the FCR, and moves the form to `processed/` (or to
  `failed/` with a note saying why). This is the job that runs every minute on its own.
- **It is careful with files:** it ignores Word's temporary `~$` files and waits until a file has
  stopped changing for 15 seconds, so a half-copied form is never read.
- **A device it cannot check yet** (an FTD, a switch or a router on the path) is listed in the
  summary for an engineer.
- **Touches a device?** Reads only.
- **Example:** `scripts/fcr-inbox-poll.py`

#### `fcr-intake-plan.py`: process one FCR for the portal

- **In plain words:** the portal's version of the inbox job, for one FCR. It takes an FCR uploaded
  in the portal (the Word form and its approval emails) or one GAI has already stored, and runs the
  same steps: read it, look up names, check it, find the firewalls, run the checks on each ASA, and
  write the summary. It also reads who sent each approval email and when. The portal runs it after
  an upload and when someone clicks **Re-run analysis**.
- **Touches a device?** Reads only.
- **Example (replay, no devices):** `scripts/fcr-intake-plan.py --word-file tests/fixtures/fcr/FCR-2001-sample.docx --inventory deploy/devices.example.toml --skip-netbox --all-devices --dry-run`

### 5.2 NetBox and IPAM

**IPAM** means "IP address management": the record of which networks and addresses exist and where.

#### `netbox-ipam-sync.py`: put one firewall's networks into NetBox

- **In plain words:** takes a discovery file and writes that firewall's interfaces, addresses,
  networks (DMZs) and VLANs into NetBox. Only differences are written, and nothing is ever
  deleted: what has gone is marked "deprecated" for a person to review, and a DMZ that is shut
  down is marked "Shut down" (it goes back to "active" after `no shutdown`).
- **When a DMZ moves** to another firewall, NetBox follows it once the old place has it shut
  down or removed (how-to 07, Part D2).
- **It asks before sharing:** if another device in NetBox already uses the same network, it
  holds that network back ("NEEDS APPROVAL") until a person approves it. In NetBox the network
  is tagged `gai-needs-review` and its Journal tab says why; to approve, open it, click Edit,
  add the tag `Approved` and Save. No terminal needed (how-to 07, Part D3).
- **Touches a device?** No. It reads the file and writes NetBox.
- **Example:** `scripts/netbox-ipam-sync.py --input output/asa/fw1.json --site "DC1"`

#### `netbox-devices-sync.py`: update NetBox from every firewall

- **In plain words:** does the two steps above (snapshot, then NetBox) for **every** ASA in the
  inventory, one after another. If one device fails, the others still go ahead. This is the job
  that runs every 30 minutes on its own. FTD firewalls, switches and routers are listed and
  skipped: GAI does not read their networks into NetBox yet.
- **Touches a device?** Reads only.
- **Example:** `scripts/netbox-devices-sync.py` (all devices) or `scripts/netbox-devices-sync.py --device 192.0.2.10` (one)

#### `netbox-ip-address-check.py`: where does this address live?

- **In plain words:** asks NetBox about an address and answers in one sentence: which data
  centre, which firewall, which DMZ and VLAN. "10.2.2.8 is in 10.2.2.0/24, the dmz-web segment
  of FW1 at DC1 (VLAN 20)."
- **Touches a device?** No. It reads NetBox only.
- **Example:** `scripts/netbox-ip-address-check.py --ip 10.2.2.8 --ip 10.1.1.5`

#### `netbox-device-inventory-export.py`: tell GAI which devices to back up

- **In plain words:** reads every active firewall, switch, router and FMC from NetBox, adds any
  lab overrides from `devices.toml`, and says for each one whether it is ready for backup, or the
  exact reason it is not (for example "no credential reference"). With `--apply` it loads the list
  into GAI, so the portal and the schedules know the devices. Passwords are never in NetBox: only
  the *name* of the credential is. Run it after adding or changing devices in NetBox
  ([guide 10](10-add-devices-for-backup.md)).
- **Touches a device?** No. It reads NetBox and, with `--apply`, writes GAI's own device list.
- **Example (no NetBox needed):** `scripts/netbox-device-inventory-export.py --inventory deploy/devices.example.toml --skip-netbox --output output/inventory-export.json`

### 5.3 Backups

Each backup script reads a device's configuration with read-only commands, replaces every secret
with a masked tag, and saves the result. The five per-platform scripts save to a folder you choose;
`device-backups-run.py` saves into GAI's versioned store, which is what the portal shows. More in
[guide 11](11-device-backups.md).

#### `ios-config-backup.py`: back up a Cisco IOS or IOS-XE switch or router

- **In plain words:** reads the running and startup configuration, the software version and the
  hardware list, masks the secrets, and saves them in a folder. Covers Catalyst switches and ISR
  and ASR routers. For a lab switch with no SSH, it can use Telnet if allowed (section 8).
- **Touches a device?** Reads only.
- **Example (replay):** `scripts/ios-config-backup.py --host sw-acc-01.example.com --platform iosxe --replay tests/fixtures/ios/cat9300-access --output output/ios-backups`

#### `nxos-config-backup.py`: back up a Cisco Nexus switch

- **In plain words:** the same for Nexus (NX-OS) switches. A Nexus can be split into several
  virtual switches (VDCs); each one is backed up on its own, through its own address.
- **Touches a device?** Reads only.
- **Example (replay):** `scripts/nxos-config-backup.py --host n9k-core-01.example.com --platform nxos --replay tests/fixtures/nxos/n9k-core-01 --output output/nxos-backups`

#### `onyx-config-backup.py`: back up a Mellanox Onyx switch

- **In plain words:** the same for Mellanox / NVIDIA Onyx switches (running configuration, version
  and hardware; Onyx has no separate startup configuration). A switch running Cumulus Linux is
  reported as "unsupported" and skipped.
- **Touches a device?** Reads only.
- **Example (replay):** `scripts/onyx-config-backup.py --host sn2700-leaf-01.example.com --platform onyx --replay tests/fixtures/onyx/sn2700-leaf-01 --output output/onyx-backups`

#### `asa-config-backup.py`: back up a Cisco ASA firewall

- **In plain words:** the same for ASA firewalls. It also records whether the firewall is the
  active or the standby unit of its pair. An ASA split into several virtual firewalls (contexts)
  has each context backed up on its own.
- **Touches a device?** Reads only.
- **Example (replay):** `scripts/asa-config-backup.py --host fw-edge-01.example.com --platform asa --replay tests/fixtures/asa/asa-edge-01 --output output/asa-backups`

#### `ftd-config-backup.py`: back up a Cisco FTD firewall

- **In plain words:** the same for FTD firewalls, from their basic command line only. It never
  enters the FTD's deeper "expert" or configuration modes. Each unit of a pair is backed up on its
  own.
- **Touches a device?** Reads only.
- **Example (replay):** `scripts/ftd-config-backup.py --host ftd-dc1-pri.example.com --platform ftd --replay tests/fixtures/ftd/ftd-ha-pri --output output/ftd-backups`

#### `device-backups-run.py`: back up many devices at once

- **In plain words:** the backup the portal and the schedules run. Pick devices by name, by a
  filter (site, platform, role) or all of them. It backs up up to 20 devices at the same time (at
  most 4 per site), stores each new version in GAI's history, checks each change against the FCRs
  and flags drift. One failing device never stops the others. It also exports each FMC's policies.
- **Touches a device?** Reads only.
- **Example (plan only, needs GAI's device list):** `scripts/device-backups-run.py --select site=DC1,platform=nxos --kind running --dry-run`

#### `fmc-policy-config-backup.py`: export an FMC's policies

- **In plain words:** asks the FMC (the manager of the FTD firewalls) for its devices, access
  rules, NAT rules, objects, interfaces and routes, and saves them as tidy files that compare well.
  It only asks questions (read-only web requests); it never changes the FMC.
- **Touches a device?** Reads only.
- **Example (replay):** `scripts/fmc-policy-config-backup.py --fmc fmc-dc1 --replay tests/fixtures/fmc/7.0/export --output output/fmc-exports`

#### `fmc-system-backup-check.py`: check the FMC's own backup is fresh

- **In plain words:** the FMC makes its own full backup on a schedule and sends it to a file server.
  This script checks that the newest one is recent enough, and keeps an encrypted copy. It never
  starts an FMC backup itself and never opens the backup file. If the backup is too old, an alert
  fires.
- **Touches a device?** It reads the file server only. It does not log in to the FMC.
- **Example (plan only):** `scripts/fmc-system-backup-check.py --dry-run --metrics-file output/fmc_backup.prom`

### 5.4 Show commands

Each script runs read-only show commands and saves the answers, with secrets masked. Every command
passes the read-only guard first; anything else is refused before GAI connects.

#### `ios-show-commands-run.py`: run show commands on IOS or IOS-XE

- **In plain words:** runs the show commands you name (or a command-set file) on one or more IOS or
  IOS-XE devices and saves each answer in a file. Useful to capture the state of a switch before and
  after a change.
- **Touches a device?** Reads only.
- **Example (replay):** `scripts/ios-show-commands-run.py --host sw-acc-01.example.com --platform iosxe --replay tests/fixtures/ios/cat9300-access --command "show version" --output output/ios-show`

#### `nxos-show-commands-run.py`: run show commands on NX-OS

- **In plain words:** the same for Nexus switches.
- **Touches a device?** Reads only.
- **Example (replay):** `scripts/nxos-show-commands-run.py --host n9k-leaf-01.example.com --replay tests/fixtures/nxos/n9k-leaf-01 --command "show version" --output output/nxos-show`

#### `onyx-show-commands-run.py`: run show commands on Onyx

- **In plain words:** the same for Mellanox Onyx switches.
- **Touches a device?** Reads only.
- **Example (replay):** `scripts/onyx-show-commands-run.py --host sn2700-leaf-01.example.com --replay tests/fixtures/onyx/sn2700-leaf-01 --command "show version" --output output/onyx-show`

#### `asa-show-commands-run.py`: run show commands on an ASA

- **In plain words:** the same for ASA firewalls. Each command passes two separate read-only checks.
- **Touches a device?** Reads only.
- **Example (replay):** `scripts/asa-show-commands-run.py --host fw-ctx-prod.example.com --platform asa --replay tests/fixtures/asa/asa-ctx-prod --command "show version" --output output/asa-show`

#### `ftd-show-commands-run.py`: run show commands on an FTD

- **In plain words:** the same for FTD firewalls, on their basic command line. Commands that would
  open the FTD's deeper modes are refused.
- **Touches a device?** Reads only.
- **Example (replay):** `scripts/ftd-show-commands-run.py --host ftd-dc1-pri.example.com --replay tests/fixtures/ftd/ftd-ha-pri --command "show version" --output output/ftd-show`

#### `device-show-commands-run.py`: run a command set across many devices

- **In plain words:** the show-command run the portal and the schedules use. It runs a named
  command set (such as `baseline` or `l2-l3-state`) on many devices at once, picking the right
  commands for each platform, and stores the answers in GAI's history so the portal can show and
  compare them.
- **Touches a device?** Reads only.
- **Example (plan only, needs GAI's device list):** `scripts/device-show-commands-run.py --select site=DC1,role=switch --command-set l2-l3-state --dry-run`

### 5.5 Configuration history and drift

These scripts work on GAI's stored history. They never log in to a device. They need the GAI
database, so on a server you run them as shown in [guide 11](11-device-backups.md) or inside the
GAI worker container ([guide 13, section 4](13-run-each-script.md#4-run-a-script-inside-the-gai-containers)).

#### `device-config-diff.py`: what changed between two backups?

- **In plain words:** shows the lines added and removed between two stored versions of one device,
  picked by version number or by date. It groups the lines by section (for example by interface),
  so a change is easy to read. It can also print the two versions side by side.
- **Touches a device?** No. It reads GAI's history only.
- **Example (plan only):** `scripts/device-config-diff.py --device sw-acc-01 --from 2 --to 4 --dry-run`

#### `device-drift-evidence-report.py`: the audit report

- **In plain words:** writes one report for a date range (and a site, if you want): every change on
  every device, with the FCR that explains it or the drift resolution an engineer recorded
  ("unresolved" if nobody has yet), the share of days each device had a backup, and whether the
  running and startup configurations match. It writes a spreadsheet file (CSV) or a web page you
  can print to PDF.
- **Touches a device?** No. It reads GAI's history only.
- **Example (plan only):** `scripts/device-drift-evidence-report.py --from 2026-12-01 --to 2026-12-31 --format csv --dry-run`

#### `device-drift-resolve.py`: record why a change happened

- **In plain words:** closes one drift with a reason: **linked to an FCR** (give the FCR's number),
  **expected** (a reason is required, for example a planned password change), or **reverted** (give
  the later version that shows the change undone). The record is written to the audit log and can
  never be edited. The portal's **Resolve drift** button does the same.
- **Touches a device?** No. It writes GAI's own records only.
- **Example (plan only):** `scripts/device-drift-resolve.py --version 4 --expected --reason "Planned VLAN 30 for the app servers" --dry-run`

#### `device-config-retention-apply.py`: tidy away old backups

- **In plain words:** removes old stored versions under the retention rule (every version for 90
  days, then one a week for a year, then one a month). The newest 10 versions of each device, and
  every version linked to an FCR or a drift resolution, are always kept. By default it only shows
  what it would remove; it deletes only with `--execute`.
- **Touches a device?** No. It deletes only GAI's own old copies.
- **Example (preview only):** `scripts/device-config-retention-apply.py --dry-run`

### 5.6 Audit, run history and Jira

#### `gai-audit-chain-verify.py`: check that the audit log has not been tampered with

- **In plain words:** every action in GAI's database audit log is chained to the row before it
  with a digital fingerprint (SHA-256 hash). This script checks the whole chain from start to
  finish, compares it against the last saved head (`/var/lib/gai-jobs/audit-chain-anchor.json`),
  and fails with the row number if any row was edited or deleted. A timer runs it once a day.
- **Touches a device?** No. It reads the GAI database only.
- **Example:** `sudo gaictl audit-verify` (runs the script in the `gai-tools` container, where the
  database is reachable; how-to 07 Part F)

#### `gai-run-history-import.py`: load old FCR runs into the portal

- **In plain words:** FCRs processed before the portal existed left their results in folders. This
  script reads those folders and adds them to the portal's run history, so old FCRs can be found
  there too. Running it twice adds nothing twice.
- **Touches a device?** No. It reads folders and writes GAI's database.
- **Example (replay, plan only):** `scripts/gai-run-history-import.py --fcr-dir tests/fixtures/fcr_runs --dry-run`. On a server: `sudo gaictl run-history-import --dry-run` ([guide 08](08-operate-the-portal.md)).

#### `jira-connection-check.py`: test the Jira Cloud connection

- **In plain words:** runs eight read-only checks against Jira Cloud: can GAI reach it, is the token
  valid, does the project exist, are the fields there, does the search work, does GAI have the
  permissions it needs. The portal's **External Integrations** page runs it when an administrator
  tests the connection. It never changes a Jira ticket.
- **Touches a device?** No. It reads Jira and writes the check result to GAI's database.
- **Example (needs the GAI database; not run for this guide):** `scripts/jira-connection-check.py --settings-version 1 --json`

#### `jira-fields-collect.py`: list Jira's fields for the mapping page

- **In plain words:** reads the list of fields, ticket types and statuses from Jira, so an
  administrator can pick which Jira field holds which part of an FCR.
- **Touches a device?** No. It reads Jira only.
- **Example (needs the GAI database; not run for this guide):** `scripts/jira-fields-collect.py --settings-version 1 --json`

### 5.7 Recording test fixtures (for developers)

#### `asa-command-outputs-record.py` and `fmc-api-responses-record.py`

- **In plain words:** record what a firewall (ASA) or a firewall manager (FMC) answers, with
  addresses and names scrubbed, so GAI's tests and offline demos can replay a real device
  without logging in to it. Not needed for day-to-day work.
- **Touches a device?** Reads only.
- **Example (lab only; not run for this guide):** `scripts/asa-command-outputs-record.py --host 198.51.100.20 --cred-ref asa-lab --out output/asa-record --dry-run`

## 6. Before running anything by hand

Open a terminal on the GAI VM (for example with SSH from your laptop) and run these three
lines. You need them once per terminal window.

```bash
cd ~/dev/gnoc_ai
source .venv/bin/activate
set -a; source ~/.config/gai/lab.env; set +a
```

- **Line 1** goes to the GAI folder.
- **Line 2** switches on GAI's own Python, with the exact versions it needs. Your prompt now
  starts with `(.venv)`.
- **Line 3** loads the usernames and passwords for the firewalls and NetBox into this window only.
  They are not shown on screen.

On a server installed with `install.sh`, the folder is `/opt/gai` and the steps are a little
different: see [guide 13, section 1](13-run-each-script.md#where-to-run-the-scripts). The easiest
way there is to use the portal, which runs the same scripts for you.

**Want to practise first?** Every device script can work against a **recorded demo device** instead
of a real one: add `--replay <folder>` instead of `--cred-ref ...`, and `--skip-netbox` where
offered. Nothing real is touched. For example, a whole FCR on a demo firewall:

```bash
scripts/run-all-asa-fcr-steps.py --fcr-file tests/fixtures/fcr/FCR-2001-sample.docx \
    --host fw-dc1-edge01 --replay tests/fixtures/asa/demo --skip-netbox
```

It ends with a table, one line per flow: "Already allowed - no change needed", "Not allowed - new
rule prepared", or "Previously denied by an explicit rule - new rule prepared above it", and the
path of the Word evidence report.

A backup of a demo switch:

```bash
scripts/ios-config-backup.py --host sw-acc-01.example.com --platform iosxe \
    --replay tests/fixtures/ios/cat9300-access --output output/ios-backups
grep -n secret output/ios-backups/sw-acc-01.example.com/running.txt
```

- **What you should see:** a table with `ok` for `sw-acc-01.example.com`, then lines such as
  `enable secret 9 <masked sha256:e760d04d>`: the password was replaced before the file was saved.
- **A warning `GAI_MASK_KEY is not set`** is normal on a lab copy: the tag is then made without the
  installation's key. On a GAI server the key is set for you (section 8).
- **If it fails:** `Recorded-output folder ... does not exist` means you are not in the GAI folder:
  run line 1 again.

And proof that GAI refuses a command that is not read-only:

```bash
scripts/ios-show-commands-run.py --host sw-acc-01.example.com --platform iosxe \
    --replay tests/fixtures/ios/cat9300-access --command "configure terminal"
```

- **What you should see:** `failed` with `Refused: 'configure terminal' is not an allowed read-only
  command for ios`. GAI refused before connecting. This is the expected result.

## 7. How to: everyday tasks

### 7.1 Check GAI can log in to a firewall

```bash
scripts/asa-firewall-login-check.py --host <firewall address> --cred-ref asa-lab --enable-ref asa-enable
```

You should see the firewall's name, version and model with status `ok`. If not, the message says
why: wrong address, wrong password, or the firewall cannot be reached.

### 7.2 Keep NetBox up to date

**Usually you do nothing:** the 30-minute job does it. To do it now:

```bash
scripts/netbox-devices-sync.py                         # every firewall in the inventory
scripts/netbox-devices-sync.py --device <address>      # just one
```

Each firewall's block ends with `-> OK`, then a table with `ok` per firewall. `no changes` means
NetBox was already right.

If you see **`NEEDS APPROVAL`**: another device in NetBox already uses that network. GAI never
decides that on its own. A person checks it in NetBox and, if it is genuinely shared (for
example a management network), approves it once (how-to 05, D5).

### 7.3 Find out where an address lives

```bash
scripts/netbox-ip-address-check.py --ip <address>
```

The answer names the data centre, the firewall, the DMZ and the VLAN. "Not on a network directly
connected to any firewall GAI knows" means the address is further away, behind a router.

### 7.4 Process an FCR: the easy way (inbox or portal)

**In the portal:** upload the approved Word FCR and its approval emails on the upload page
([guide 09](09-use-the-portal.md)). The analysis starts at once, and you can watch it live.

**With the inbox folder:** copy the FCR Word document into the inbox and wait a minute or two:

| On | Inbox | Results |
| --- | --- | --- |
| A server installed with `install.sh` | `/var/lib/gai-jobs/input/fcr/` | `/var/lib/gai-jobs/output/fcr/<FCR>/` |
| The lab VM | `input/fcr/` in the GAI folder | `output/fcr/<FCR>/` in the GAI folder |

When the form has moved to `processed/`, open the results folder:

- `<FCR>_<date>_<time>UTC_summary.md`: one page: which firewalls were checked and why, the
  decision for each, and anything that needs an engineer.
- One folder per firewall, with its evidence report, commands and rollback.

If the form went to `failed/`, read the `.reason.txt` next to it, fix the form, and copy it into
the inbox again.

To process the inbox right now instead of waiting: `scripts/fcr-inbox-poll.py --settle 0`.

It takes about 5 minutes per firewall, and the commands, the evidence report and the summary are
written last. To watch it work, see 7.10.

### 7.5 Process an FCR: one command, one firewall

When you already know which firewall to check:

```bash
scripts/run-all-asa-fcr-steps.py --fcr-file <path to the FCR .docx> \
    --host <firewall address> --cred-ref asa-lab --enable-ref asa-enable --site "<NetBox site>"
```

It takes 3 to 4 minutes. At the end it prints a table (one line per flow) and where the
evidence report, the commands and the rollback are.

### 7.6 Process an FCR: step by step, by hand

The same as 7.5, one tool at a time. Useful to understand GAI, or to redo one step. Replace
`1234` with the FCR number and `fw1` with any short name for the firewall.

```bash
# 1. Read the form, look up any names, and check it
scripts/fcr-word-intent-import.py --input input/fcr/FCR-1234.docx --output output/fcr/1234/intent.json
scripts/fcr-destinations-check.py --input output/fcr/1234/intent.json
scripts/fcr-intent-validate.py --input output/fcr/1234/intent.json

# 2. Where do the addresses live? (which firewall)
scripts/netbox-ip-address-check.py --ip <source address> --ip <destination address> \
    --output output/fcr/1234/locations.json

# 3. Take the firewall's snapshot
scripts/asa-firewall-config-collect.py --host <firewall> --cred-ref asa-lab --enable-ref asa-enable \
    --output output/fcr/1234/discovery-fw1.json

# 4. For each flow (number them 1, 2, 3 ...): is it allowed? does the firewall agree?
scripts/asa-fcr-coverage-check.py --input output/fcr/1234/discovery-fw1.json \
    --src <source> --dst <destination> --proto tcp --port <port> --output output/fcr/1234/flow1-check.json
scripts/asa-packet-tracer-validate.py --host <firewall> --cred-ref asa-lab --enable-ref asa-enable \
    --input output/fcr/1234/flow1-check.json --discovery output/fcr/1234/discovery-fw1.json \
    --output output/fcr/1234/flow1-trace.json

# 5. Write the commands for all flows together
scripts/asa-change-commands-generate.py --discovery output/fcr/1234/discovery-fw1.json \
    --input output/fcr/1234/flow1-check.json --input output/fcr/1234/flow2-check.json \
    --fcr 1234 --output output/fcr/1234/change.json

# 6. Write the evidence report
scripts/fcr-reviewer-pack-export.py --run-dir output/fcr/1234 --fcr 1234
```

Keep the file names `flow<number>-check.json` and `flow<number>-trace.json`: the report uses the
number to match each flow to the form.

### 7.7 Check one flow without an FCR form

Someone asks "is 10.1.1.5 allowed to reach 10.2.2.8 on TCP 443?":

```bash
scripts/run-all-asa-fcr-steps.py --fcr CHECK-1 --flow 10.1.1.5,10.2.2.8,tcp,443 \
    --host <firewall> --cred-ref asa-lab --enable-ref asa-enable --site "<NetBox site>"
```

Add more `--flow` lines for more flows. The answer and its proof are in the report under
`output/fcr/CHECK-1/`. The portal has the same check on each firewall's page (**Check one flow**).

### 7.8 Read the results

| File | What it is | Who reads it |
| --- | --- | --- |
| `..._evidence.docx` | The full report: decision, proof per flow, commands, rollback, checks, approval table | Management, the approving engineer |
| `..._review.md` | The same as a plain text page | Engineers |
| `..._config.txt` | Only the commands to apply | The engineer applying the change |
| `..._rollback.txt` | Only the commands that undo it | The engineer applying the change |
| `..._summary.md` | One page per FCR from the inbox: every firewall checked and its decision | Everyone |

The report starts with the **decision**, in one sentence:

- **"Nothing to configure"**: every flow is already allowed. The report is the proof (the rule
  that allows each flow, and the firewall's own packet-tracer agreeing).
- **"Configuration prepared for the on-shift engineer's approval"**: some flows need new rules.
  The commands are in section 4. A line starting `! PREVIOUSLY DENIED` means a rule blocked that
  traffic on purpose; read it before approving.
- **"Packet-tracer disagrees"** or **"An engineer must decide"**: GAI found something it will not
  guess about. The report says what.

### 7.9 Add a new firewall for FCR checks

1. Add it to the inventory: open `~/.config/gai/devices.toml` (server:
   `sudo nano /etc/gai-jobs/devices.toml`) and copy an existing `[[device]]` block, changing
   `host` and `site`.
2. If it has its own username and password, give it its own `cred_ref` name and store the
   password: on a server with `sudo gaictl cred-put <name>`, in the lab as
   `GAI_CRED_<NAME>_USERNAME` and `GAI_CRED_<NAME>_PASSWORD` lines in `~/.config/gai/lab.env`.
3. Check the login (7.1), then fill NetBox from it (7.2, `--device <address>`).

From then on, FCRs whose addresses are behind it are checked on it automatically, and an FCR
that crosses two firewalls is checked on both. To back the firewall up as well, also add it in
NetBox (7.14).

### 7.10 See what the automatic jobs are doing

Every job prints each step as it happens: a `=== Step` line, then the exact script command,
then what it found, then `-> OK` or `-> FAILED`. A firewall's own steps are indented with `|`.
These commands are for a server installed with `install.sh`. **On the lab VM, add `--user`
after `journalctl` and `systemctl`.** Backups and show-command runs are easier to follow in the
portal, on **Devices → Backup jobs**.

**Watch it live** (Ctrl+C stops watching; the job carries on):

```bash
journalctl -u gai-fcr-inbox -f -o cat      # the FCR inbox, step by step
journalctl -u gai-netbox-sync -f -o cat    # the NetBox sync, step by step
```

Start one of these before dropping an FCR in the inbox, and you see it picked up within a
minute. An FCR takes about 5 minutes per firewall. It is finished when the log shows `-> OK`
and the path of the summary; until then its results folder is still filling in.

**See which script is running right now:**

```bash
systemctl status gai-fcr-inbox             # or gai-netbox-sync
watch -n2 'ps -u gai -o pid,etime,args --forest | grep "[s]cripts/.*\.py"'
```

- `systemctl status`: while the job runs, its **CGroup** part lists the main script and the
  script it is running at that moment (for example `netbox-devices-sync.py` with
  `asa-firewall-config-collect.py` under it).
- `watch ps ...`: the same as a tree, with how long each script has been running (`etime`),
  refreshed every 2 seconds. On the lab VM use `-u $USER` instead of `-u gai`.

**Look back at earlier runs:**

```bash
systemctl list-timers 'gai-*'                                   # when each job last ran, when next
journalctl -u gai-netbox-sync -n 60 -o cat                      # the last NetBox sync in full
journalctl -u gai-fcr-inbox --since today -o cat | grep -v "no new FCR"   # today's FCRs only
```

The inbox job runs every minute and mostly finds nothing; `grep -v "no new FCR"` hides those runs.

**Kept with each FCR, for good:** `output/fcr/<FCR>/<firewall>/<date>_<time>UTC_steps.log` has
every step of that firewall's run, and `<FCR>_<date>_<time>UTC_summary.md` the one-page result.

When you run a script by hand (`scripts/fcr-inbox-poll.py`, `scripts/netbox-devices-sync.py`),
the same steps print in your terminal. To keep a copy, add `2>&1 | tee run.log` to the command.

**Which scripts each job runs:**

| Job | Runs, in order |
| --- | --- |
| NetBox sync (`netbox-devices-sync.py`) | for each ASA: `asa-firewall-config-collect.py`, then `netbox-ipam-sync.py` |
| FCR inbox (`fcr-inbox-poll.py`) | `fcr-word-intent-import.py`, `fcr-destinations-check.py`, `fcr-intent-validate.py`, `netbox-ip-address-check.py`, then `run-all-asa-fcr-steps.py` on each ASA involved |
| Portal FCR analysis (`fcr-intake-plan.py`) | the same steps as the inbox, for one uploaded or stored FCR |
| One firewall (`run-all-asa-fcr-steps.py`) | `asa-firewall-login-check.py`, `asa-firewall-config-collect.py`, `netbox-ipam-sync.py`, `netbox-ip-address-check.py`, `asa-fcr-coverage-check.py`, `asa-packet-tracer-validate.py`, `asa-change-commands-generate.py`, `fcr-reviewer-pack-export.py` |
| Scheduled or portal backup | `device-backups-run.py` |
| Scheduled or portal command set | `device-show-commands-run.py` |
| Daily audit check (03:15) | `gai-audit-chain-verify.py` |

### 7.11 Passwords: where they are kept

- **On a GAI server:** in **OpenBao**, GAI's encrypted vault. `sudo gaictl cred-put <name>` stores
  one; the portal, the schedules and the jobs fetch it themselves (how-to 07, Part E). The timer
  jobs can still use a credentials file readable only by root (`/etc/gai-jobs/jobs.env`) instead.
- **On the lab VM:** in a credentials file only its owner can read: `~/.config/gai/lab.env`.
- Either way, scripts are only ever given the **name** (`--cred-ref asa-lab`), never the
  password, and the AI assistant never sees a password.
- **NetBox never holds a password,** only the credential's name (guide 10).
- **Passwords found inside a device's configuration** are masked before anything is saved
  (section 8).
- To look inside OpenBao in a browser (status, secrets, access rules), see how-to 01, D3a.

### 7.12 Back up a device now

**In the portal:** open **Devices → Inventory**, find the device and click **Back up now** (or
select several and click **Back up selected**). The job appears on **Devices → Backup jobs**, with
one line per device. Engineers and approvers can do this.

**Usually you do nothing:** the nightly schedule backs up every device at 01:00.

**By hand:** use `device-backups-run.py` on the server (guide 11, section 3), or a per-platform
script such as `ios-config-backup.py` for one device into a folder of your choice (guide 13,
section 6).

A device that failed shows the reason in the job line, for example a wrong password, a changed
host key or a device that does not answer. Section 10 says what to do.

### 7.13 See what changed on a device, and handle drift

1. Open the device's page in the portal. Its version table lists every stored backup. Pick two
   and click **Compare** to see the lines added and removed.
2. Open **Devices → Reports & Drift**. Every change that no FCR explains is listed first, newest
   first. A drift older than 7 days is counted as **escalated**.
3. Click **Resolve drift** and choose why it happened: **Linked to approved FCR** (give the FCR
   number), **Expected change** (write a reason), or **Reverted on device** (pick the later
   version that shows the change undone).
4. For an auditor, download the evidence report for the period from the same page.

By hand, the same jobs are `device-config-diff.py`, `device-drift-resolve.py` and
`device-drift-evidence-report.py` (section 5.5, and guide 11, sections 7 and 8).

### 7.14 Add a switch, router or firewall for backup

GAI learns which devices to back up from NetBox. In short ([guide 10](10-add-devices-for-backup.md)
has every step):

1. In NetBox, make sure the device exists, is **active**, and has its site, platform (for example
   `cisco-iosxe`), role and management address.
2. In the device's **GAI** custom fields, enter the **name** of its credential (for example
   `ios-ro`). Never the password.
3. Store the password under that name: `sudo gaictl cred-put ios-ro`.
4. Run the inventory export, first as a dry run, then with `--apply`
   (`netbox-device-inventory-export.py`). It lists any device that is not ready and says why.
5. Click **Back up now** on the device to check the login works.

### 7.15 A lab switch that has no SSH (Telnet)

Some lab switch images cannot do SSH. GAI can reach IOS and IOS-XE switches over **Telnet**
instead, but only when an administrator switches it on twice: once for the whole installation
(`GAI_ALLOW_TELNET=1`), and once for the device (the **GAI transport** field in NetBox set to
`telnet`, or `transport = "telnet"` in `devices.toml`). Telnet sends the password unencrypted, so
it is for lab networks only. GAI refuses Telnet for firewalls, FMC, Nexus and Onyx, and every
Telnet session prints an **INSECURE transport** warning. Steps:
[guide 10, Telnet-only devices](10-add-devices-for-backup.md#telnet-only-devices-lab-switches-without-ssh).

### 7.16 The portal stopped answering after the VM restarted

The most common cause is that the VM got a new network address, and GAI's front door still
listens on the old one. An administrator checks it with one command on the VM:

```bash
sudo gaictl doctor
```

- **What it means:** the first line says whether the portal address is on this VM. `[WARN] Portal
  address GAI_BIND_ADDR=... is NOT on this VM ... <-- FAILED` means the address changed.
- **What to do:** the administrator puts the new address in GAI's settings and runs the upgrade
  ([guide 08, Part U](08-operate-the-portal.md#part-u-the-vms-address-changed)). The upgrade itself
  also stops, before changing anything, when the address is wrong. Then give the VM a fixed address
  so it does not happen again.

## 8. How GAI keeps devices and secrets safe

- **Read-only commands only.** Before GAI sends any command to a switch, router or firewall, a guard
  checks it. Only commands that start with `show` or `dir` pass (plus one fixed command for ASA
  backups). Words that change or erase things (`configure`, `write`, `copy`, `delete`, `erase`,
  `reload`, `debug`, `clear`) are refused anywhere in the command. After a `|` sign, only
  read-only filters such as `include`, `exclude`, `begin` or `section` are allowed. A command that
  would save its answer to a file or send it to a server (`redirect`, `tftp://`, `flash:`) is
  refused. The guard runs before GAI connects, and it cannot be switched off. The database repeats
  the same check for every saved command set.
- **Secrets are masked before anything is stored.** Passwords, keys and SNMP communities in a
  configuration are replaced with a tag such as `<masked sha256:3f9a01c2>` in memory, before any
  file or database row is written. The same secret always gets the same tag, so a changed password
  still shows up as a change. Since 31 December 2026 the tag is made with a key that only this
  installation knows (the **masking key**, kept in OpenBao), so nobody holding a backup file can
  test guesses such as `public` against a tag
  ([guide 08, Part W](08-operate-the-portal.md#part-w-masked-secrets-and-the-masking-key)). On ASA
  firewalls the device's own `*****` placeholders are kept as they are. When you restore a device by
  hand, the real secrets must be typed back in from the vault: never paste a tag onto a device.
- **SSH host keys are checked.** GAI remembers each device's SSH fingerprint. If it changes, GAI
  refuses to connect until an engineer has checked the new fingerprint on the device's console
  ([guide 11, section 2](11-device-backups.md#2-ssh-host-keys-tofu-vs-strict)).
- **Telnet is off unless switched on twice,** and then only for IOS and IOS-XE lab switches (7.15).
  `gaictl doctor` shows a warning while it is allowed.
- **Locked-down containers.** GAI's own programs run as an ordinary user with every special Linux
  permission removed, and neither they nor the core services (vault, database, sign-in, front door)
  can raise their own permissions. Internal passwords
  are not visible in the list of running programs
  ([guide 08, Part V](08-operate-the-portal.md#part-v-container-hardening-what-is-locked-down-and-how-to-check-it)).
- **Other security settings** (from the upgrade of 31 December 2026): error pages keep their
  security headers, a sign-in refresh token works only once, and hidden values in the logs read
  `password=[REDACTED]`
  ([guide 08, Part X](08-operate-the-portal.md#part-x-security-settings-applied-by-the-upgrade-of-31-december-2026)).
- **A changed VM address is caught.** `gaictl doctor` and the installer both check that the portal
  address is really on the VM (7.16).
- **Old program versions are spotted.** `gaictl doctor` warns when a container still runs a program
  version that an upgrade replaced, and says to run the upgrade again
  ([guide 08, Part Y](08-operate-the-portal.md#part-y-containers-running-a-removed-or-replaced-image)).
- **A tamper-evident audit log.** Every sign-in, settings change and drift resolution is chained to
  the one before it, and a daily check proves nothing was edited or removed (section 5.6).

## 9. What GAI does not do (yet)

- **It does not apply changes.** It prepares them; an engineer applies them. Restoring a backup is
  also done by hand, in a change window.
- **FCR checks are for Cisco ASA only.** FTD firewalls, switches and routers are backed up, but GAI
  does not check FCR flows on them yet. When an FCR crosses one, GAI says "an engineer checks this
  one".
- **Switch and router change planning is coming next, not built.** Work package WP-22 is planned:
  path checks for VLANs, trunks and ports on every switch of a flow, the VLAN, trunk, port and
  route commands to prepare, and route analysis on every router on the way there and back. Until it
  is built, engineers do this part by hand.
- **It only adds permits.** FCR rows that ask to deny, remove or change a rule are listed for an
  engineer to do by hand.
- **Short names.** A full DNS name or web address is looked up, but a short computer name with no
  dot (`jump-host01`) is reported back to the requester.
- **Website names on the ASA.** The ASA can't limit a rule to one website: an internet rule allows
  any internet host on that port. Limiting by web address is for the edge firewall (FTD), later.
- **Automatic Jira ticket intake is not live yet.** Administrators can set up and test the Jira
  Cloud connection in the portal (**External Integrations**), while FCRs still come in as Word
  documents (portal upload or the inbox).
- **Other vendors later.** Cumulus Linux switches are recognised and skipped. Fortinet and MikroTik
  are planned for later.

## 10. When something goes wrong

| You see | It means | Do this |
| --- | --- | --- |
| `Credential '<name>' not found` | The username/password for that name is not loaded | Run the three lines in section 6 again; check the names in the credentials file. On a server: `sudo gaictl cred-put <name>` |
| Login fails, `could not read the device`, or `Authentication to device failed` | Wrong address or password, or the device cannot be reached | Try 7.1 and read its message; check the password stored under that name |
| `SSH host key changed` | The device shows a different SSH fingerprint from the one GAI saved: a replaced device, or something pretending to be it | Do not just remove the old key. An engineer checks the fingerprint on the device console first (guide 11, section 2) |
| `timed out` | Nothing answered: wrong address, or a firewall or access list in between | Ask an engineer to check the path from the GAI server to the device |
| `Refused: ... is not an allowed read-only command` | Someone asked GAI to run a command that is not read-only | Nothing is wrong: GAI protected the device. Use a `show` command |
| `Telnet to <device> refused` | Telnet is not switched on for this installation, or the device is not an IOS switch | See 7.15; production devices should use SSH |
| `skipped_busy` | Another job is working on this device right now | Wait for it to finish and try again |
| `GAI_MASK_KEY is not set` (a warning) | A script was run by hand without the installation's masking key | Fine for practice. To store real backups by hand, load the key first (guide 11, Conventions) |
| The portal does not answer after a restart | The VM's address probably changed | See 7.16 |
| `NEEDS APPROVAL` | A network is used by two devices in NetBox | A person decides (7.2) |
| `not an IP address, network or DNS name` | The form has a short computer name instead of an address | Ask the requester for the full name or the address |
| `the name does not exist (NXDOMAIN)` | DNS doesn't know the name: a typo, or the VM uses the wrong DNS servers | Check the spelling; ask an admin to check `resolvectl dns` (how-to 01, D2a) |
| A red **INTERNET** note in the report | The rule allows the source to any internet host on that port | Approve only if that is fine for this source |
| `NetBox places neither address on a network ...` | GAI can't tell which firewall to check | Tell it: run 7.5 with `--host` |
| The form stays in the inbox | It is still being copied, or it is Word's `~$` file | Wait a minute |
| The form went to `failed/` | Read the `.reason.txt` next to it | Fix the form and copy it in again |
| The results folder has only `intent.json` and `locations.json` | The firewall steps are still running (about 5 minutes per firewall) | Watch the log (7.10); it is done at `-> OK` |
| `fcr-inbox-poll pid ... is running; the next run ...` | Only one GAI job runs at a time; that one goes first | Nothing: the next run picks it up. By hand: wait and run again |
| `Packet-tracer DISAGREES` | The firewall's own test and GAI's answer differ | An engineer investigates before anything is approved |

The detailed guides: how-to 05 (the ASA steps), 06 (FCRs from Word), 07 (the automatic inbox),
[08](08-operate-the-portal.md) (running the GAI server), [09](09-use-the-portal.md) (the portal),
[10](10-add-devices-for-backup.md) (adding devices for backup), [11](11-device-backups.md)
(backups, show commands, compare and drift), [13](13-run-each-script.md) (every script, step by
step, with every error message), and `docs/scripts/README.md` (a one-line index of every script).
