# How to run the FCR demos from a Word document

Two demos of the same work, for management:

- **Demo 1, scripts without AI:** you give GAI the FCR as a Word document and run its scripts one
  by one. This shows every step is a plain, repeatable script an engineer can run by hand.
- **Demo 2, the AI agent:** you give the same Word document to the GAI agent (Claude Code). It
  reads the request, including free text the scripts can't use, runs the same scripts in order,
  explains each result, and writes the same evidence report.

Both end with the **evidence report**, named with the FCR number and the date and time it was
prepared (UTC), for example `FCR-2001_2026-10-21_1238UTC_evidence.docx`, so a later run never
overwrites a report you have already shared. It opens with the decision:

- **Already allowed:** for each such flow, the proof. That is the configuration that allows it (the
  interfaces, the route, the `access-group` binding, the deciding ACL line as configured with its
  hit count and the expanded line that matched, and the definition of every object and
  object-group it uses), plus the ASA's own packet-tracer output in full (appendix A).
- **Needs a change:** one configuration for the whole FCR, for your approval. It reuses existing
  objects and object-groups wherever one holds exactly the requested addresses or services, and
  merges flows into as few rules as possible without allowing anything that wasn't asked for. It
  comes with the rollback, the before and after checks, and an approval table.

**Nothing is changed on any firewall.**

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

GAI reads the company **Firewall Change Request Form** as it is, and other layouts too:

1. **Header fields**, in a two-column table (label | value), in a table with the labels in the
   first row and the values under them (the form's top table), or as `Label: value` lines.
   It recognises the FCR number (`Unique ID`, `FCR Number`, `FCR No`, `Change Request Number`,
   `Reference`), `Title`, the requester (`Requester's Name`, `Requested by`) and the purpose
   (`Business justification`, `Purpose`). A heading such as `BUSINESS JUSTIFICATION:` or
   `PROJECT SUMMARY (...):` takes its value from the box or paragraphs under it; the hint printed
   on the form is not taken as a value. Other fields (phone, department, request type, change
   category, dates, scope) are kept and shown in the report.
2. **The flows table**: a table whose header row has a **source** column and a **destination**
   column. Optional columns: **Destination Port** / **Port / Service**, **Protocol**,
   **Action** (Deny/Permit), **Rule** (Add/Remove/Modify) and **Description**. Columns such as
   `Source Zone` are ignored in favour of `Source IP`. The form's empty numbered rows are skipped.
3. **The asset table** (`FIREWALL BASELINE SECURITY`, any table with an `IP Address` column): kept
   and shown in the report, and checked against the flows (see below).

GAI stops reading at "The following section is to be completed by GNOC/IT Security staff": that
part is for the reviewers.

What GAI does **not** turn into a new rule, and reports instead:

| In the form | GAI reports |
| --- | --- |
| Action `Deny` | error: an engineer handles deny requests |
| Rule `Remove` or `Modify`, or Request Type `Delete` | error: removing or changing rules is not automated |
| A source port | error: not supported |
| Action left blank | warning: taken as Permit |
| Change Category `Temporary` | warning, with the dates: GAI does not remove the rule on expiry |
| An IP address in the summary, justification or notes that no flow covers | warning: check it isn't a missing flow |
| A host in a flow with no row in the asset table, or an asset with a NAT IP | warning |
| No Unique ID yet (the service desk fills it in) | warning: the file name is used as the FCR number |

In the cells:

| Write | GAI reads it as |
| --- | --- |
| `10.1.1.5`, `10.1.1.0/24`, `10.1.1.0 255.255.255.0`, `10.1.1.5 (web01)` | One address or network |
| Several addresses, one per line or separated by commas | One flow per address |
| `TCP 443`, `443/tcp`, `HTTPS`, `TCP 8000-8080`, `Oracle (1521)`, `TCP 443, 8443` | Protocol and port(s) |
| `443` with no protocol | TCP, reported as an assumption |
| `TCP/UDP`, or `TCP` and `UDP` on two lines, in the Protocol column (or `TCP/UDP 53`) | One flow for TCP and one for UDP |
| A Protocol (`TCP`) but no port | Every port of that protocol, reported as an assumption |
| A DNS name (`api.vendor.example`) or a URL (`https://api.vendor.example/login`) | Resolved with the GAI VM's DNS (see "DNS names and URLs" below) |
| A URL with no service written | The URL's port: `https` is TCP 443, `http` TCP 80, `https://host:8443` TCP 8443 (reported as an assumption) |
| A short host name with no dot (`jump-host01`), a wildcard (`*.vendor.example`) or an address range | **Not used**: reported as "needs the requester" |

Every row becomes one flow per source × destination × service.

#### DNS names and URLs

The ASAs are legacy firewalls: their access lists can't match a name or a URL, only addresses.
So `fcr-destinations-check.py` does this before anything else:

1. **Resolve the name** with the GAI VM's own DNS servers (the same as the firewalls'). The host of
   a URL is resolved; the path (`/login`) is dropped and reported, because the ASA can't filter on
   it. Each name is asked 5 times, 2 seconds apart: SaaS and CDN names answer with different
   addresses each time, and every address seen becomes its own flow.
2. **Classify every destination**, whether it came from a name or was written as an address:

   | Destination | Means | ASA rule GAI prepares |
   | --- | --- | --- |
   GAI first reads the address **class**, then the private range of that class (RFC 1918):

   | Class | Addresses | Private range | The rest of the class |
   | --- | --- | --- | --- |
   | A | 0.0.0.0 – 127.255.255.255 | 10.0.0.0/8 | public |
   | B | 128.0.0.0 – 191.255.255.255 | 172.16.0.0/12 | public |
   | C | 192.0.0.0 – 223.255.255.255 | 192.168.0.0/16 | public |
   | D, E | 224.0.0.0 and above | — | multicast / reserved: not a host |

   Loopback (127/8), link-local (169.254/16), "this network" (0/8), the carrier-grade NAT space
   (100.64/10), class D and E, and a network that is partly private and partly public (for
   example 172.0.0.0/8) are no hosts: GAI prepares no rule for them, and the row goes to an
   engineer. Every other destination is classified:

   | Destination | Means | ASA rule GAI prepares |
   | --- | --- | --- |
   | `internal` | Private: inside the private range of its class | A normal rule to the exact address |
   | `ours_public` | A public address inside one of our prefixes in NetBox | A normal rule, with a note to check NAT |
   | `external`, reached only by the ASA's **default route** | An internet host | The **internet pattern** (below) |
   | `external`, reached by a **specific route** or a **policy route-map** | For example a client's public network over MPLS or VPN | A normal rule to the exact address, through that route |

   For a public address GAI looks up the ASA's route to it, as the ASA does: a policy route-map on
   the source interface first, then the longest matching route. When a specific route or the
   route-map sends it somewhere, GAI follows it. Only when nothing but the default route
   (`0.0.0.0 0.0.0.0`) matches is the address an internet host. The review says which: "class C,
   public (outside 192.168.0.0/16) that the specific route 192.0.2.0/24 sends through inside", or
   a red **INTERNET** note naming the default route.

3. **The internet pattern** is GNOC's standard for internet access on the ASA, in this order:

   ```
   access-list <ACL> extended deny tcp <source> object-group <private ranges group> eq <port>
   access-list <ACL> extended permit tcp <source> any4 eq <port>
   ```

   The deny keeps the source away from every internal address on that port; the permit then
   allows **any** internet host on it, because the ASA can't limit it to the name. GAI uses the
   object-group already on the ASA that holds **exactly** 10.0.0.0/8, 172.16.0.0/12 and
   192.168.0.0/16 (whatever it is called). If the ASA has no such group, GAI does not create one:
   the flow goes to an engineer. If the source already has this pair for that port, the flow is
   reported as already allowed and nothing is added.

The report shows the DNS evidence in **Names resolved (DNS)**: the servers asked, the time, the
alias chain, the TTL and every address with its class. It marks **check** where the answer needs
a look: several addresses, answers that changed between queries, a CDN, or a short TTL. Each
internet rule carries a red **INTERNET** note so the approver knows it opens the port to any
internet host.

Sent to an engineer instead (an error on that row; the other rows carry on):

| The name | Why |
| --- | --- |
| Does not exist, or no DNS server answers | GAI has no address to use |
| Resolves to both internal and public addresses | GAI can't tell which rule applies |
| Is a source and resolves to a public address | GAI only prepares rules from internal sources |
| Is internal with more than 8 addresses | Unusual: check it is the right name |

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
The commands use the sample FCR and the offline firewall; for the live lab ASA, see B10.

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

### B2. Resolve names, then check the request

```bash
scripts/fcr-destinations-check.py --input $RUN/intent.json --no-netbox
scripts/fcr-intent-validate.py --input $RUN/intent.json
```

- **Purpose:** the first command resolves any DNS name or URL in the flows (with the VM's DNS) and
  marks each destination internal, ours_public or external; it rewrites `intent.json` with the
  addresses and the DNS evidence. `--no-netbox` keeps the demo offline (every public address then
  counts as external). The second checks the result.
- **Expected:** the first prints `DNS servers: ...` and `5 flow(s): 5 internal, 0 ours_public,
  0 external` (the sample has no names). The second prints `ready: every flow has valid
  addresses, protocol and port`.
- **If it fails** with `no DNS server`: the VM has no DNS configured; give one with
  `--dns-server <IP>`, or fix the VM's DNS (how-to 01, D2a).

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

### B5. Check each flow and validate it

Flow 1 of the FCR (`10.10.0.25 -> 10.20.20.30 tcp/8443`):

```bash
scripts/asa-fcr-coverage-check.py --input $RUN/discovery-fw-dc1-edge01.json \
  --src 10.10.0.25 --dst 10.20.20.30 --proto tcp --port 8443 --output $RUN/flow1-check.json
scripts/asa-packet-tracer-validate.py $DEV --input $RUN/flow1-check.json \
  --discovery $RUN/discovery-fw-dc1-edge01.json --output $RUN/flow1-trace.json
```

- **Expected:** not allowed inbound (`inside_access_in` line 4) **or** outbound
  (`dmz-app_access_out` line 3); packet-tracer agrees (`drop`, egress `dmz-app`, same line).
- Repeat for the other flows with `flow2-…`, `flow3-…` and so on, or let B8 do them all.

### B6. Prepare one configuration for the whole FCR

Give the script every flow's check file:

```bash
scripts/asa-change-commands-generate.py --discovery $RUN/discovery-fw-dc1-edge01.json \
  $(for f in $RUN/flow*-check.json; do echo --input $f; done) \
  --fcr FCR-2001 --description "DMZ application access" --output $RUN/change.json
```

- **What it does:** for every flow that isn't allowed, a permit in each ACL that blocks it, placed
  above the deny that would drop it. Flows that share the same ACL position are merged: one rule
  for several ports between the same hosts, then for several destinations, then for several
  sources. A merged rule only ever allows exactly what its flows asked for.
- **One place per ACL:** when an FCR needs rules at two places in the same ACL (for example
  above an explicit deny and at the end), GAI puts them all at the higher place, under one remark
  and merged where possible, as long as no deny in between touches the moved traffic. A permit
  only matches the requested traffic, so placing it higher changes nothing else. If a deny in
  between does touch it, that rule stays where it was.
- **Objects:** an existing object or object-group is reused when it holds **exactly** the
  addresses (or services) needed, never more: one the ACL already uses comes first, then the most
  widely used. Otherwise nothing new is defined for a single item: one host is written in the rule
  (`host 10.10.0.25`), one network too (`10.10.0.0 255.255.255.0`), and one port (`eq 443`). A
  single-address object would only add lines (objects matter for NAT, which GAI does not prepare).
  Only several addresses or several services get a new object-group: `GAI_<FCR>_SRC` / `_DST` /
  `_SVC`. A new group's members point at existing objects where those exist.
- **Expected:** `ready: 1 of 5 flow(s) need nothing ...; 4 need 5 new rule(s) ...; flow 5 previously
  denied by inside_access_in line 3: the new permit goes just above it`, then one line per flow, one `object:` line per object (`reuse ...` or
  `new ...`, with the reason), and the commands. It writes `change.json`, `change.config.txt`
  (what to paste after approval) and `change.rollback.txt`.
- A flow that an existing **deny** rule blocks on purpose is prepared like the others: an approved
  FCR has already been through Enterprise Security. Its permit goes just above that deny, and the
  line above it in the configuration quotes the deny exactly, for the on-shift engineer:
  `! PREVIOUSLY DENIED by inside_access_in line 3: deny tcp any object DMZ_APP_DB eq sqlnet (hit
  count 7; packet-tracer tests count too). Approved in FCR FCR-2001; ...`. The ASA ignores lines
  starting with `!`, so the block can still be pasted as it is. The report shows the same line,
  highlighted, in section 4. The hit count includes GAI's own packet-tracer tests, so a small
  number does not prove real traffic was blocked.
- If a name GAI wants is already taken by an object with other contents, it adds `_2` and never
  touches the existing object.

### B7. Write the evidence report

```bash
scripts/fcr-reviewer-pack-export.py --run-dir $RUN
```

- **Expected:** `wrote output/fcr/FCR-2001/FCR-2001_<date>_<time>UTC_evidence.docx`, then the
  same name ending `_review.md`, and (because this FCR needs a change) `_config.txt` and
  `_rollback.txt`: the commands to approve and their rollback, ready to attach to the ticket.
  Each run writes new files with its own time; older ones stay in the folder.

### B8. Or everything in one command

```bash
scripts/run-all-asa-fcr-steps.py --fcr-file $FCR $DEV --skip-netbox
```

- **Expected:** 17 numbered steps, each showing the exact command it ran: reading, resolving and checking
  the request, login, discovery, two steps per flow, the configuration for the whole FCR, and the
  report. Then a table: flow 1 new rules in two ACLs, flow 2 already allowed, flow 3 outbound
  rule only (shared with flow 1 in `dmz-app_access_out`, through a new group of both sources),
  flow 4 policy-routed out `outside` with a new rule that reuses the object `DMZ_WEB_01`, flow 5
  previously denied by `inside_access_in` line 3 (permit prepared above it, the deny quoted). Then
  `Evidence report: output/fcr/FCR-2001/FCR-2001_<date>_<time>UTC_evidence.docx`, the reviewer
  pack and the configuration file with the same name.

### B9. Open the report

Copy it to your laptop (run this **on the laptop**) and open it in Word:

```bash
scp '<user>@<LAB_VM_IP>:~/dev/gnoc_ai/output/fcr/FCR-2001/FCR-2001_*_evidence.docx' .
```

- **Purpose:** the `*` matches the date and time; the quotes let the lab VM expand it. If there
  are several runs you get all of them; the latest has the latest time in its name.

Show:

- **The decision**, in bold under the first table: nothing to configure (every flow already
  allowed, or not crossing this firewall), or a configuration waiting for approval.
- **1. Summary:** one line per flow, with its outcome.
- **2. The request as read:** what GAI took from the document and what needs the requester.
- **3. Evidence and proof per flow:** for an allowed flow, the configuration that allows it and
  packet-tracer agreeing; for the others, what drops them.
- **4. Configuration to approve:** the new rules (which flows each covers), the objects reused or
  created and why, any explicit deny a new permit goes above (highlighted), and the commands.
  Then 5. Rollback, 6. Checks and 7. Approval (by the on-shift engineer).
- **Appendix A:** the full packet-tracer output for every flow.

If every flow is already allowed, sections 5 to 7 are left out: the report is the proof.

### B10. The same against the live lab ASA

Replace the device options and use your FCR from `input/fcr/`:

```bash
FCR=input/fcr/<FCR-file>.docx
DEV="--host <ASA_IP> --cred-ref asa-lab"
scripts/run-all-asa-fcr-steps.py --fcr-file $FCR $DEV --site "Ashburn DC"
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
/gai-fcr input/fcr/<FCR-file>.docx --host <ASA_IP> --cred-ref asa-lab --site "Ashburn DC"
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
  3. For each flow: the verdict, the path and packet-tracer agreeing; then one configuration
     for the whole FCR, saying which existing objects it reused and which it created.
  4. It writes the report into `output/fcr/FCR-2001-agent-<date-time>/` and ends with a table.

### C3. Show the report

As in B9, from the agent's folder. The report says **Prepared by: GAI scripts, driven by the GAI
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
| `no flows could be read` on the company form | The rule request table is empty, or every row is a Deny, Remove or Modify (A1). |
| `not a permit` or `removing or changing a rule is not automated` | Expected: GAI prepares only new permits. An engineer handles that row by hand. |
| `mentioned outside the flows table but in no flow` | The summary or justification names an address that is not in the rule table. Ask the requester whether a row is missing. |
| `holds a run of <other file> (same FCR number): this run goes to ...` | Two documents carry the same Unique ID. GAI keeps the first run's evidence and writes this one to `output/fcr/<FCR>_<file name>/`. Ask the service desk for the correct number if they are different requests. |
| `using the file name` as the FCR number | The Unique ID is empty. Name the file after the ticket (`FCR-1234.docx`), or give `--fcr FCR-1234` to `run-all-asa-fcr-steps.py`. |
| A row reported as `not an IP address, network or DNS name` | Expected for short host names with no dot (`jump-host01`): write the full DNS name or the IP in the document, or let the agent list it as "needs the requester". |
| `the name does not exist (NXDOMAIN)` | The name is misspelt, or the VM's DNS isn't the company's (how-to 01, D2a). Check with `resolvectl query <name>`. |
| `resolves to external and internal addresses` | Split DNS, or the name points at a load balancer with both. An engineer decides which address the rule uses. |
| `no object-group with exactly the private ranges` | That ASA has no group holding exactly 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16, so GAI can't write the internet pattern. An engineer adds the rule (and may create the group). |
| An **INTERNET** note on a rule | Expected for internet hosts: the rule allows the source to any internet host on that port. Approve only if that is acceptable; the edge firewall limits it by URL. |
| `fcr-intent-validate.py` fails | Read the listed rows; fix the document (or `intent-reviewed.json`) and run again. |
| The agent asks permission for a command that is not a GAI script | Answer **No**; it must only run `scripts/...`. |
| A new object-group is named `..._2` | An object-group with GAI's name already exists with other contents; GAI never changes it. Approve as is, or rename before applying. |
| GAI created a group, but you know one that should have been used | GAI reuses a group only if it holds **exactly** the requested addresses or services. A group with extra members would open more than was asked; adding members to an existing group changes every rule that uses it, so that is an engineer's decision. |
| `object: reuse ...; identical: X, Y` | Several groups hold the same contents; GAI picked the one the ACL already uses, else the most widely used. Any of them gives the same result. |
| `change.json` missing when writing the report | The report works out the same configuration from the discovery and the check files; run B6 to get `change.config.txt` too. |
| The agent says a script is not found or `No module named gai` | You started `claude` without activating the virtual environment: exit, run `source .venv/bin/activate`, start `claude` again. |
| The NetBox step shows `NEEDS APPROVAL` | Another device already uses that network in NetBox. The agent only reports it; approve it yourself in a normal terminal (how-to 05 D5). |
| Login fails in either demo | Use the offline commands (`--replay`), as in how-to 05. |
