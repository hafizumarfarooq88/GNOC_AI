# How to run the FCR demos from a Word document

Two demos of the same work, for management:

- **Demo 1, scripts without AI:** you give GAI the FCR as a Word document and run its scripts one
  by one. This shows every step is a plain, repeatable script an engineer can run by hand.
- **Demo 2, the AI agent:** you give the same Word document to the GAI agent (Claude Code). It
  reads the request, including free text the scripts can't use, runs the same scripts in order,
  explains each result, and writes the same evidence report.

Both end with **`<FCR>-evidence.docx`**: the request as read, per flow whether it is already
allowed (by which rule) or what must be added, the packet-tracer evidence from the firewall, one
configuration for the whole FCR, the rollback, the checks and an approval table. **Nothing is
changed on any firewall.**

| | |
| --- | --- |
| **Applies to** | Lab VM only |
| **Time needed** | 15 minutes to prepare; about 5 minutes for demo 1 and 5–10 minutes for demo 2 |
| **You need** | Everything from how-to 05 Part B (virtual environment, ASA login, NetBox token); Claude Code signed in (how-to 03) for demo 2 |
| **Changes firewalls** | No |
| **Last updated** | 2026-10-21 |

**Conventions:** `<something>` means "replace with your own value". Lines starting with `#` are
comments.

> **Data warning for demo 2.** The agent runs on your personal Claude Pro subscription, so the
> FCR text and the firewall outputs it reads go to Anthropic under consumer terms. Use the sample
> FCR, or an FCR with made-up addresses, until the company's Claude API account is approved.
> Never give the agent a real customer FCR on a personal account.

---

## Part A: Write the FCR so GAI can read it

### A1. What the Word document must contain

GAI reads two things from the `.docx`:

1. **Header fields**, in a two-column table (label | value) or as `Label: value` lines.
   It recognises the FCR number (`FCR Number`, `FCR No`, `Change Request Number`, `Reference`),
   `Title`, `Requested by` and `Purpose` / `Business justification`. Other fields (dates, data
   centre, change window) are kept and shown in the report.
2. **The flows table**: a table whose header row has a **source** column and a **destination**
   column. Optional columns: **Port / Service**, **Protocol**, **Description**. Columns such as
   `Source Zone` are ignored in favour of `Source IP`.

In the cells:

| Write | GAI reads it as |
| --- | --- |
| `10.1.1.5`, `10.1.1.0/24`, `10.1.1.0 255.255.255.0`, `10.1.1.5 (web01)` | One address or network |
| Several addresses, one per line or separated by commas | One flow per address |
| `TCP 443`, `443/tcp`, `HTTPS`, `TCP 8000-8080`, `Oracle (1521)`, `TCP 443, 8443` | Protocol and port(s) |
| `443` with no protocol | TCP, reported as an assumption |
| A host name (`jump-host01`) or an address range | **Not used**: reported as "needs the requester" |

Every row becomes one flow per source × destination × service.

The sample `tests/fixtures/fcr/FCR-2001-sample.docx` follows this layout. Open it in Word to see
it; `tests/fixtures/fcr/make_sample_fcr.py` rebuilds it.

### A2. Where to put it

```bash
mkdir -p ~/dev/gnoc_ai/input/fcr
# copy your file into it, for example from your laptop:
#   scp FCR-2001.docx <user>@<LAB_VM_IP>:~/dev/gnoc_ai/input/fcr/
```

- **Purpose:** `input/` is ignored by git, so a real FCR (real IPs) is never committed by mistake.
- Save from Word as **Word Document (.docx)**; `.doc` and PDF are not read.

---

## Part B: Demo 1, the scripts step by step (no AI)

Prepare the terminal as in how-to 05 Part B (B1, B2 and B3), then set the names used below.
The commands use the sample FCR and the offline firewall; for the live lab ASA, see B9.

```bash
cd ~/dev/gnoc_ai && source .venv/bin/activate
FCR=tests/fixtures/fcr/FCR-2001-sample.docx
RUN=output/fcr/FCR-2001
DEV="--host fw-dc1-edge01 --replay tests/fixtures/asa/demo"
```

### B1. Read the Word FCR

```bash
scripts/fcr-word-intent-import.py --input $FCR --output $RUN/intent.json
```

- **Expected:** `FCR FCR-2001: DMZ application access for the web platform`, five flows (rows 1–5),
  `error: row 6 source 'jump-host01': ... not an IP address` and `2 note paragraph(s) outside the
  table`. Exit code 0.
- **Say:** the script took the flows from the table exactly; it refused to guess the IP of
  `jump-host01`, and it does not read the free-text note (demo 2 does).

### B2. Check the request

```bash
scripts/fcr-intent-validate.py --input $RUN/intent.json
```

- **Expected:** `ready: every flow has valid addresses, protocol and port`.

### B3. Log in and discover the firewall

```bash
scripts/asa-firewall-login-check.py $DEV
scripts/asa-firewall-config-collect.py $DEV --output $RUN/discovery-fw-dc1-edge01.json
```

- **Expected:** the hostname and version; then the summary with one line per interface: its
  inbound ACL, outbound ACL and policy route.

### B4. NetBox (optional offline)

```bash
scripts/netbox-ipam-sync.py --input $RUN/discovery-fw-dc1-edge01.json --site DC1
scripts/netbox-ip-address-check.py --ip 10.10.0.25 --ip 10.20.20.30 --output $RUN/locations.json
```

- Skip both if NetBox is not set up (how-to 05 B3).

### B5. Check one flow, validate it, prepare it

Flow 1 of the FCR (`10.10.0.25 -> 10.20.20.30 tcp/8443`):

```bash
scripts/asa-fcr-coverage-check.py --input $RUN/discovery-fw-dc1-edge01.json \
  --src 10.10.0.25 --dst 10.20.20.30 --proto tcp --port 8443 --output $RUN/flow1-check.json
scripts/asa-packet-tracer-validate.py $DEV --input $RUN/flow1-check.json \
  --discovery $RUN/discovery-fw-dc1-edge01.json --output $RUN/flow1-trace.json
scripts/asa-change-commands-generate.py --discovery $RUN/discovery-fw-dc1-edge01.json \
  --input $RUN/flow1-check.json --fcr FCR-2001 --description "DMZ application access" \
  --output $RUN/flow1-change.json
```

- **Expected:** not allowed inbound (`inside_access_in` line 4) **or** outbound
  (`dmz-app_access_out` line 3); packet-tracer agrees (`drop`, egress `dmz-app`, same line); two
  rules prepared, one in each ACL.
- Repeat for the other flows with `flow2-…`, `flow3-…` and so on, or let B7 do them all.

### B6. Write the evidence report

```bash
scripts/fcr-reviewer-pack-export.py --run-dir $RUN
```

- **Expected:** `wrote output/fcr/FCR-2001/FCR-2001-evidence.docx` and `review.md`.

### B7. Or everything in one command

```bash
scripts/run-all-asa-fcr-steps.py --fcr-file $FCR $DEV --skip-netbox
```

- **Expected:** 20 numbered steps, each showing the exact command it ran, then a table:
  flow 1 new rules in two ACLs, flow 2 already allowed, flow 3 outbound rule only, flow 4
  policy-routed out `outside` with a new rule, flow 5 explicitly denied (override kept apart for
  separate approval). Then `Evidence report: output/fcr/FCR-2001/FCR-2001-evidence.docx`.

### B8. Open the report

Copy it to your laptop (run this **on the laptop**) and open it in Word:

```bash
scp <user>@<LAB_VM_IP>:~/dev/gnoc_ai/output/fcr/FCR-2001/FCR-2001-evidence.docx .
```

Show: **1. Summary** (one line per flow), **2. The request as read** (what GAI took from the
document and what needs the requester), **3. Evidence per flow** (deciding rules,
packet-tracer agreeing), **4. Configuration to apply**, with the explicit-deny override kept apart.

### B9. The same against the live lab ASA

Replace the device options and use your FCR from `input/fcr/`:

```bash
FCR=input/fcr/<FCR-file>.docx
DEV="--host <ASA_IP> --cred-ref asa-lab"
scripts/run-all-asa-fcr-steps.py --fcr-file $FCR $DEV --site DC1
```

- The flows must be ones that cross the lab ASA (how-to 05 D2 helps you choose them).

---

## Part C: Demo 2, the AI agent

### C1. Start Claude Code in the repository

In a terminal prepared as in how-to 05 Part B (the virtual environment active and the ASA and NetBox
credentials exported: the agent's scripts read them from this shell):

```bash
cd ~/dev/gnoc_ai && source .venv/bin/activate
claude
```

- **Expected:** Claude Code opens. If it asks you to sign in, choose your Claude account (Pro).
- The repository's `.claude/commands/gai-fcr.md` gives Claude Code the `/gai-fcr` command, and
  `.claude/settings.json` blocks `ssh`, `scp`, `sshpass` and `telnet`, so the agent can only reach
  the firewall through GAI's read-only scripts. It may write files only under `output/fcr/`.

### C2. Give it the FCR

Offline (sample FCR, synthetic firewall):

```
/gai-fcr tests/fixtures/fcr/FCR-2001-sample.docx --host fw-dc1-edge01 --replay tests/fixtures/asa/demo --skip-netbox
```

Live lab ASA, with NetBox:

```
/gai-fcr input/fcr/<FCR-file>.docx --host <ASA_IP> --cred-ref asa-lab --site DC1
```

- **What happens:** the agent announces each step, runs the script, and explains the result in
  plain words. The command pre-approves only GAI's scripts; if Claude Code asks permission for
  anything else, read it and normally answer **No**.
- **Expected, with the sample:**
  1. It reads the five table flows, reports that `jump-host01` needs its IP from the requester,
     and **adds a sixth flow from the free-text note**: `10.10.0.40 -> 10.20.10.10 tcp/22`
     (the monitoring server). Its reasoning is in `agent-notes.md`.
  2. It checks the request, logs in, discovers the firewall and lists each DMZ's ACLs and
     policy route.
  3. For each flow: the verdict, the path, packet-tracer agreeing, and what it prepared.
  4. It writes the report into `output/fcr/FCR-2001-agent-<date-time>/` and ends with a table.

### C3. Show the report

As in B8, from the agent's folder. The report says **Prepared by: GAI scripts, driven by the GAI
AI agent** and has a section **How the AI agent read the request**.

---

## What to say (be accurate)

- **The AI reads and explains; the scripts decide.** Every verdict, packet-tracer comparison and
  configuration line comes from the same deterministic scripts as demo 1. The agent can't log in
  to a firewall itself or change a verdict.
- **The AI adds value where the request is messy:** free-text notes, assumptions to confirm,
  questions for the requester.
- **Nothing is applied.** Applying after engineer approval is a separate, later step.
- **For production**, the agent moves to GAI's own agent layer (LangGraph) on the company's Claude
  API account, reading FCRs from Jira; the scripts stay the same.

## If something goes wrong

| You see | Do this |
| --- | --- |
| `only .docx is supported` | Open the file in Word, **Save As › Word Document (.docx)**. |
| `no flows table found` | The flows must be in a Word table whose header row has Source and Destination columns (A1). |
| A row reported as `not an IP address` | Expected for host names: put the IP in the document, or let the agent list it as "needs the requester". |
| `fcr-intent-validate.py` fails | Read the listed rows; fix the document (or `intent-reviewed.json`) and run again. |
| The agent asks permission for a command that is not a GAI script | Answer **No**; it must only run `scripts/...`. |
| The agent says a script is not found or `No module named gai` | You started `claude` without activating the virtual environment: exit, run `source .venv/bin/activate`, start `claude` again. |
| The NetBox step shows `NEEDS APPROVAL` | Another device already uses that network in NetBox. The agent only reports it; approve it yourself in a normal terminal (how-to 05 D5). |
| Login fails in either demo | Use the offline commands (`--replay`), as in how-to 05. |
