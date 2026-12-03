# GAI in plain words

This guide explains what GAI is, what each of its tools does, and how to use them by hand for
every job GAI can do today. No networking or programming background is needed to follow it.

| | |
| --- | --- |
| **For** | Anyone who runs GAI, or wants to understand what it does |
| **Changes firewalls** | No. Nothing in GAI changes a firewall today |
| **Last updated** | 2026-12-01 |
| **Word copy** | `00-gai-in-plain-words.docx` in this folder. After editing this guide, rebuild it: `.venv/bin/python tools/docs/md_to_docx.py docs/how-to/00-gai-in-plain-words.md docs/how-to/00-gai-in-plain-words.docx` |

## 1. What GAI is

A **firewall change request (FCR)** is a form where someone asks: "please let computer A talk to
computer B on port X". An engineer then has to work out which firewall is in the way, whether the
traffic is already allowed, and if not, write the exact firewall commands to allow it, plus a way
to undo them and proof that it all works.

**GAI does that groundwork for the engineer.** It is a toolbox of small programs called
**scripts**. Each script does one job, like a single tool in a toolbox: one reads the FCR form,
one logs in to a firewall and reads its settings, one checks whether the traffic is allowed, one
writes the commands, one writes the report. You can run any of them by hand, one after another,
or let GAI run them all for you.

Three promises hold for every script:

- **No AI is needed.** The scripts follow fixed rules, so the same input always gives the same
  answer. An AI assistant can run them for you, but it only presses the same buttons you would.
- **Nothing is changed on any firewall.** GAI only *reads* firewalls and *prepares* the commands.
  An engineer reviews them and applies them by hand.
- **Every step can be checked.** Each script prints the exact command it ran and saves what it
  found, so anyone can repeat or audit a step.

## 2. Words you will see

| Word | What it means |
| --- | --- |
| **FCR** | Firewall change request: the Word form asking for access. Each has a number (the "Unique ID") |
| **Flow** | One line of an FCR: from this address, to that address, on this protocol (TCP or UDP) and port. "10.1.1.5 to 10.2.2.8 on TCP 443" is one flow |
| **ASA** | Cisco's firewall model that GAI works with today |
| **Discovery** | A snapshot of a firewall's settings (its interfaces, routes and rules), saved as a file so the other scripts can study it without logging in again |
| **Rule (ACL line)** | One line in a firewall's list of what to allow or block. The firewall reads the list top to bottom and the first matching line decides |
| **Deny rule** | A rule that blocks traffic on purpose |
| **Object / object-group** | A named list of addresses or ports a firewall uses inside rules, so a rule can say "WEB_SERVERS" instead of listing ten addresses |
| **DMZ (zone)** | A separate network segment behind a firewall, for example the network of the web servers |
| **NetBox** | GAI's address book of the network: which networks exist, which firewall each one is behind, which DMZ it is. GAI keeps it up to date from the firewalls themselves |
| **packet-tracer** | A test built into the ASA: it pretends to send one packet and reports whether the firewall would let it through. Nothing is really sent |
| **Evidence report** | The Word document GAI writes for each FCR: the decision, the proof for every flow, and the commands to approve |
| **Inventory** | The list of devices GAI may log in to (`devices.toml`) |
| **Credential reference** | The *name* of a username and password, for example `asa-lab`. Scripts are given the name; the password itself is kept elsewhere and never printed |
| **Inbox** | A folder: drop an FCR in it and GAI processes it on its own |
| **Timer** | Linux's built-in scheduler. It runs GAI's automatic jobs every minute or every 30 minutes |
| **Caddy** | The HTTPS front door for the GAI portal, sign-in page, and NetBox (`portal.<domain>`, `auth.<domain>`, `netbox.<domain>`). It hides internal ports and blocks public admin URLs |
| **Keycloak** | GAI's login and multi-factor authentication (MFA) server. It checks passwords and authenticator codes and issues short-lived login tokens with each engineer's role |
| **Temporal** | The workflow engine that runs long multi-step GAI jobs reliably and remembers where each job reached across restarts |
| **OPA** | Open Policy Agent: a dedicated rule checker that enforces who is allowed to review, final-approve, or second-approve an emergency change |
| **Portal** | GAI's secure website (`portal.<domain>`) where staff sign in to view firewall requests, check network records, and manage connections |
| **Role** | The job title on a user account (`Engineer`, `Senior`, `Principal`, `HOD`, `Change manager`, `Auditor`, or `Admin`) that decides which pages and buttons that person can see and use |
| **Multi-factor authentication (MFA)** | Signing in with both your password and a 6-digit one-time code from an authenticator app on your phone |
| **Step-up confirmation** | Asking an administrator for a fresh authenticator code right before saving sensitive settings or enabling an external system connection |
| **Audit log** | GAI's tamper-evident history of every sign-in, settings change, and check, chained row by row so edits are caught |
| **External Integrations** | The admin page in the portal where an administrator sets up and checks connections to outside tools (such as Jira Cloud) without storing passwords in GAI's database |
| **Grafana** | The health-monitoring website (`grafana.<domain>`) where administrators and auditors can read charts, service status, and alerts |

## 3. The portal

The **portal** is GAI's secure website (`portal.<domain>`). Instead of opening Linux servers or
reading output folders by hand, GNOC staff sign in with **Keycloak** (password and 6-digit **MFA**
authenticator code) over HTTPS (**Caddy**).

In **Release 1**, the portal gives the team full visibility and read-only checks in one place:

- **Home dashboard:** shows FCRs received this week and open now, the share already allowed, median
  time from request to plan, failed runs in the last 24 hours, the next NetBox sync, recent
  activity, and your own FCRs.
- **Unified FCR queue and FCR page:** find any FCR by number, SD ticket, GCR, GNOC CR, firewall, or
  IP address—whether it entered from a Word upload, the inbox folder, or Jira. Open any FCR to see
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
- **Device backups, show commands, compare, and drift:** back up Cisco IOS, IOS-XE, NX-OS, ASA,
  FTD, Mellanox Onyx, and FMC policies on a schedule or on demand using strictly read-only commands
  with passwords masked before storage. Engineers can run vetted show-command sets (`baseline` and
  `l2-l3-state`), compare two dates of one device or one section across two devices, download
  configurations to restore by hand in a change window, and review or resolve unexpected changes
  (drift) that do not match an approved FCR. See
  [11 – Manage device backups, show commands, compare, and drift](11-device-backups.md).

Who signs in: **Engineers** (`gai-engineer`) and **Approvers** (`gai-senior`, `gai-principal`,
`gai-hod` — mandatory MFA) view requests, upload approved FCRs, re-run checks, and inspect
firewalls; **Change managers** (`gai-change-manager`) and **Auditors** (`gai-auditor`) have
read-only visibility across requests, runs, and firewalls; **Admins** (`gai-admin`) configure
**External Integrations** (such as Jira Cloud) with step-up MFA.

GAI's core promise does not change: **nothing in the portal changes a firewall in Release 1.**
Every portal action only reads firewalls, updates NetBox, or prepares commands for an engineer to
review. See [09 – Use the GAI portal](09-use-the-portal.md) for the step-by-step guide.

## 4. The big picture

GAI does three jobs. Each is a chain of scripts.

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
  F4 --> P1
  F5 --> P2
```

1. **Keep NetBox up to date.** Every 30 minutes GAI logs in to each firewall in the inventory,
   reads its networks and puts them in NetBox. So when a new DMZ is added to a firewall, GAI
   knows about it before the first FCR for it arrives.
2. **Process an FCR.** GAI reads the form, asks NetBox which firewall each address is behind,
   reads that firewall, and checks every flow: already allowed? blocked by a rule on purpose?
   simply not allowed yet? For flows that need it, it prepares the commands.
3. **Prove it.** For every flow, GAI asks the firewall itself (packet-tracer) whether it agrees,
   then writes the evidence report with the decision, the proof and the commands.

## 5. Each script in plain words

All scripts live in the `scripts/` folder. Every one of them explains itself:
`scripts/<name>.py --help`. Most accept `--dry-run` (show what would happen, do nothing) and
`--json` (print the result for another program).

**How to read a name:** `<what it works with>-<what on>-<what it does>`. For example
`asa-firewall-login-check` = ASA, the firewall login, check it.

### Reading the request

#### `fcr-word-intent-import.py`: read the FCR form

- **In plain words:** opens the FCR Word document and copies out what matters: the FCR number,
  who asked, the reason, and every flow (from, to, protocol, port). It turns the form into a
  tidy list GAI can work with, saved as `intent.json`.
- **It also tells you** what it could not use (a short computer name with no dot, a "deny"
  or "remove" row) and what it had to assume (no protocol given, so TCP).
- **Names and web addresses** (`api.vendor.com`, `https://api.vendor.com/login`) are kept for
  the next tool to look up.
- **Touches a firewall?** No.
- **Example:** `scripts/fcr-word-intent-import.py --input input/fcr/FCR-1234.docx`

#### `fcr-destinations-check.py`: look up names, and say what is inside and what is the internet

- **In plain words:** the older firewalls (ASA) only understand addresses, not names. This tool
  looks each name up in DNS (the internet's phone book), using the same DNS servers as the
  firewalls, five times in a row, because big websites answer with different addresses each
  time. Every address it gets becomes its own flow.
- **Then it sorts every destination** into one of three: **internal** (our private networks),
  **ours_public** (our own public addresses, from NetBox) or **external** (somewhere on the
  internet).
- **Why it matters:** for an internet destination, GNOC's ASA rule is "block this source from all
  internal networks on that port, then allow it to anywhere on the internet on that port". The
  report flags this in red (**INTERNET**), because it allows more than the one website.
- **It hands to an engineer** a name that doesn't exist, or one that gives both internal and
  internet addresses.
- **Touches a firewall?** No.
- **Example:** `scripts/fcr-destinations-check.py --input output/fcr/1234/intent.json`

#### `fcr-intent-validate.py`: check the request makes sense

- **In plain words:** reads that tidy list and checks every flow has a real address, a protocol
  and a valid port before any firewall is touched. Like checking a form is filled in before
  you file it.
- **Touches a firewall?** No.
- **Example:** `scripts/fcr-intent-validate.py --input output/fcr/1234/intent.json`

### Talking to a firewall

#### `asa-firewall-login-check.py`: can GAI log in?

- **In plain words:** logs in to the firewall and asks only "who are you?" (name, software
  version, model). The first thing to try with a new firewall or new password.
- **Touches a firewall?** It logs in and reads one thing. Changes nothing.
- **Example:** `scripts/asa-firewall-login-check.py --host 192.0.2.10 --cred-ref asa-lab --enable-ref asa-enable`

#### `asa-firewall-config-collect.py`: take a snapshot of the firewall

- **In plain words:** logs in and reads the firewall's settings: its interfaces and networks, its
  routes (which way traffic goes), its rules and its named lists. Saves it all in one
  **discovery** file. The other scripts study this file instead of logging in again and again.
- **Touches a firewall?** Reads only ("show" commands).
- **Example:** `scripts/asa-firewall-config-collect.py --host 192.0.2.10 --cred-ref asa-lab --enable-ref asa-enable --output output/asa/fw1.json`

#### `asa-packet-tracer-validate.py`: ask the firewall itself

- **In plain words:** GAI has worked out its own answer from the snapshot. This script asks the
  firewall the same question with its built-in packet-tracer test, then compares: same verdict?
  same rule? If the two disagree, the report says so loudly and an engineer must look.
- **Touches a firewall?** Runs a simulated test. Nothing is configured and no traffic is sent.
- **Example:** `scripts/asa-packet-tracer-validate.py --host 192.0.2.10 --cred-ref asa-lab --enable-ref asa-enable --input output/fcr/check.json --discovery output/asa/fw1.json --output output/fcr/trace.json`

### Working things out (no firewall contact)

#### `asa-fcr-coverage-check.py`: is this flow already allowed?

- **In plain words:** studies the snapshot for one flow. It follows the path the traffic would
  take through the firewall and reads the rules in order, exactly as the firewall would, then
  answers:
  - **Already allowed**, and by which rule (with that rule as proof);
  - **Not allowed yet** (no rule allows it), and where a new rule must go;
  - **Blocked on purpose** by a deny rule, and which one;
  - **Does not cross this firewall** at all.
- **Touches a firewall?** No. It only reads the discovery file.
- **Example:** `scripts/asa-fcr-coverage-check.py --input output/asa/fw1.json --src 10.1.1.5 --dst 10.2.2.8 --proto tcp --port 443 --output output/fcr/check.json`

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
- **Touches a firewall?** No. It writes text files only.
- **Example:** `scripts/asa-change-commands-generate.py --discovery output/asa/fw1.json --input output/fcr/check.json --fcr 1234 --output output/fcr/change.json`

### Keeping NetBox up to date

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
- **Touches a firewall?** No. It reads the file and writes NetBox.
- **Example:** `scripts/netbox-ipam-sync.py --input output/asa/fw1.json --site "DC1"`

#### `netbox-devices-sync.py`: update NetBox from every firewall

- **In plain words:** does the two steps above (snapshot, then NetBox) for **every** device in
  the inventory, one after another. If one device fails, the others still go ahead. This is the
  job that runs every 30 minutes on its own.
- **Touches a firewall?** Reads only.
- **Example:** `scripts/netbox-devices-sync.py` (all devices) or `scripts/netbox-devices-sync.py --device 192.0.2.10` (one)

#### `netbox-ip-address-check.py`: where does this address live?

- **In plain words:** asks NetBox about an address and answers in one sentence: which data
  centre, which firewall, which DMZ and VLAN. "10.2.2.8 is in 10.2.2.0/24, the dmz-web segment
  of FW1 at DC1 (VLAN 20)."
- **Touches a firewall?** No. It reads NetBox only.
- **Example:** `scripts/netbox-ip-address-check.py --ip 10.2.2.8 --ip 10.1.1.5`

### Reports

#### `fcr-reviewer-pack-export.py`: write the evidence report

- **In plain words:** gathers everything the other scripts found for one FCR and writes the
  report, named with the FCR number and the time (UTC):
  - `<FCR>_<date>_<time>UTC_evidence.docx`: the Word report for management and the approving
    engineer: the decision, a summary table, the proof for each flow, the commands, the rollback,
    the checks and an approval table;
  - `..._review.md`: the same as a text page;
  - `..._config.txt` and `..._rollback.txt`: just the commands, ready to attach to the ticket
    (only when something needs configuring).
- **Touches a firewall?** No.
- **Example:** `scripts/fcr-reviewer-pack-export.py --run-dir output/fcr/1234`

### Doing it all in one go

#### `run-all-asa-fcr-steps.py`: the whole FCR on one firewall

- **In plain words:** runs every step above, in order, for one FCR on one firewall: read the
  form, check it, log in, take the snapshot, update NetBox, check each flow, ask packet-tracer,
  write the commands, write the report. It prints each step and the exact command it ran, so you
  can repeat any single step by hand.
- **Touches a firewall?** Reads only.
- **Example:** `scripts/run-all-asa-fcr-steps.py --fcr-file input/fcr/FCR-1234.docx --host 192.0.2.10 --cred-ref asa-lab --enable-ref asa-enable --site "DC1"`

#### `fcr-inbox-poll.py`: process whatever is in the inbox

- **In plain words:** looks in the inbox folder. For each new FCR it reads the form, asks NetBox
  which firewall(s) each address is behind, runs `run-all-asa-fcr-steps.py` on **each** of those
  firewalls, writes one summary page for the FCR, and moves the form to `processed/` (or to
  `failed/` with a note saying why). This is the job that runs every minute on its own.
- **It is careful with files:** it ignores Word's temporary `~$` files and waits until a file has
  stopped changing for 15 seconds, so a half-copied form is never read.
- **Touches a firewall?** Reads only.
- **Example:** `scripts/fcr-inbox-poll.py`

#### `gai-audit-chain-verify.py`: check that the audit log has not been tampered with

- **In plain words:** every action in GAI's database audit log is chained to the row before it
  with a digital fingerprint (SHA-256 hash). This script checks the whole chain from start to
  finish, compares it against the last saved head (`/var/lib/gai-jobs/audit-chain-anchor.json`),
  and fails with the row number if any row was edited or deleted. A timer runs it once a day.
- **Touches a firewall?** No. It reads the GAI database only.
- **Example:** `sudo gaictl audit-verify` (runs the script in the `gai-tools` container, where the
  database is reachable; how-to 07 Part F)

### For developers and testing

#### `asa-command-outputs-record.py` and `fmc-api-responses-record.py`

- **In plain words:** record what a firewall (ASA) or a firewall manager (FMC) answers, with
  addresses and names scrubbed, so GAI's tests and offline demos can replay a real device
  without logging in to it. Not needed for day-to-day FCR work.
- **Touches a firewall?** Reads only.

## 6. Before running anything by hand

Open a terminal on the GAI VM (for example with SSH from your laptop) and run these three
lines. You need them once per terminal window.

```bash
cd ~/dev/gnoc_ai
source .venv/bin/activate
set -a; source ~/.config/gai/lab.env; set +a
```

- **Line 1** goes to the GAI folder. (On a server installed with `install.sh` it is usually
  `/opt/gai`.)
- **Line 2** switches on GAI's own Python, with the exact versions it needs. Your prompt now
  starts with `(.venv)`.
- **Line 3** loads the usernames and passwords for the firewalls and NetBox into this window only.
  They are not shown on screen.

Want to practise first? Every script can work against a **recorded demo firewall** instead of a
real one: add `--replay tests/fixtures/asa/demo` instead of `--cred-ref ...`, and
`--skip-netbox` where offered. Nothing real is touched. For example:

```bash
scripts/run-all-asa-fcr-steps.py --fcr-file tests/fixtures/fcr/FCR-2001-sample.docx \
    --host fw-dc1-edge01 --replay tests/fixtures/asa/demo --skip-netbox
```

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

### 7.4 Process an FCR: the easy way (inbox)

Copy the FCR Word document into the inbox and wait a minute or two:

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
`output/fcr/CHECK-1/`.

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

### 7.9 Add a new firewall

1. Add it to the inventory: open `~/.config/gai/devices.toml` (server:
   `sudo nano /etc/gai-jobs/devices.toml`) and copy an existing `[[device]]` block, changing
   `host` and `site`.
2. If it has its own username and password, give it its own `cred_ref` name and add the
   matching `GAI_CRED_<NAME>_USERNAME` and `GAI_CRED_<NAME>_PASSWORD` lines to the credentials
   file (lab: `~/.config/gai/lab.env`; server: `/etc/gai-jobs/jobs.env`).
3. Check the login (7.1), then fill NetBox from it (7.2, `--device <address>`).

From then on, FCRs whose addresses are behind it are checked on it automatically, and an FCR
that crosses two firewalls is checked on both.

### 7.10 See what the automatic jobs are doing

Every job prints each step as it happens: a `=== Step` line, then the exact script command,
then what it found, then `-> OK` or `-> FAILED`. A firewall's own steps are indented with `|`.
These commands are for a server installed with `install.sh`. **On the lab VM, add `--user`
after `journalctl` and `systemctl`.**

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
| NetBox sync (`netbox-devices-sync.py`) | for each firewall: `asa-firewall-config-collect.py`, then `netbox-ipam-sync.py` |
| FCR inbox (`fcr-inbox-poll.py`) | `fcr-word-intent-import.py`, `fcr-intent-validate.py`, `netbox-ip-address-check.py`, then `run-all-asa-fcr-steps.py` on each firewall involved |
| One firewall (`run-all-asa-fcr-steps.py`) | `asa-firewall-login-check.py`, `asa-firewall-config-collect.py`, `netbox-ipam-sync.py`, `netbox-ip-address-check.py`, `asa-fcr-coverage-check.py`, `asa-packet-tracer-validate.py`, the commands, `fcr-reviewer-pack-export.py` |

### 7.11 Passwords: where they are kept

- Today: in a credentials file only its owner (or root) can read: `~/.config/gai/lab.env` on the
  lab VM, `/etc/gai-jobs/jobs.env` on a server.
- Later: in **OpenBao**, GAI's vault. `sudo gaictl cred-put <name>` stores one; the jobs then
  fetch it themselves (how-to 07, Part E).
- Either way, scripts are only ever given the **name** (`--cred-ref asa-lab`), never the
  password, and the AI assistant never sees a password.
- To look inside OpenBao in a browser (status, secrets, access rules), see how-to 01, D3a.

## 8. What GAI does not do (yet)

- **It does not apply changes.** It prepares them; an engineer applies them.
- **Cisco ASA only.** FTD (FMC), routers and Nexus switches can be listed in the inventory, and
  GAI then says "an engineer checks this one", but it has no scripts for them yet.
- **It only adds permits.** FCR rows that ask to deny, remove or change a rule are listed for an
  engineer to do by hand.
- **Short names.** A full DNS name or web address is looked up, but a short computer name with no
  dot (`jump-host01`) is reported back to the requester.
- **Website names on the ASA.** The ASA can't limit a rule to one website: an internet rule allows
  any internet host on that port. Limiting by web address is for the edge firewall (FTD), later.
- **Automatic Jira ticket intake is not live yet.** Administrators can set up and test the Jira Cloud connection in the portal (**External Integrations**), while FCR intake still uses Word documents in the inbox for now.

## 9. When something goes wrong

| You see | It means | Do this |
| --- | --- | --- |
| `Credential '<name>' not found` | The username/password for that name is not loaded | Run the three lines in section 6 again; check the names in the credentials file |
| Login fails, `could not read the device` | Wrong address or password, or the firewall cannot be reached | Try 7.1 and read its message |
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
and `docs/scripts/README.md` (every script's options).
