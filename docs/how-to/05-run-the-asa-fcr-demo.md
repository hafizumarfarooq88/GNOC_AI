# How to run the ASA FCR demo

This shows GAI handling an ASA firewall change request end to end: it logs in to the firewall,
reads its configuration, keeps NetBox (IPAM) up to date, finds which data centre, firewall and
DMZ each endpoint lives in, decides whether each requested flow is already allowed (and by which
rule) or needs a new rule, confirms that with the ASA's own packet-tracer, and prepares the
configuration with its rollback for an engineer to approve. **Nothing is changed on the
firewall.**

| | |
| --- | --- |
| **Applies to** | Lab VM and lab ASA only |
| **Time needed** | 30 minutes to prepare, 10 minutes to present |
| **You need** | The repository in `~/dev/gnoc_ai` with its virtual environment, a lab ASA reachable over SSH, NetBox running (how-to 01) |
| **Changes firewalls** | No. Only `show` and `packet-tracer` commands are sent; anything else is refused in code. |
| **Last updated** | 2026-10-21 |

**What each step proves, in management's terms**

| Management asked | Step | Script |
| --- | --- | --- |
| GAI logs in to the firewalls | 1 | `asa-firewall-login-check.py` |
| GAI discovers the firewall configuration | 2 | `asa-firewall-config-collect.py` |
| NetBox is populated and kept up to date by GAI | 3 | `netbox-ipam-sync.py` |
| GAI knows which DMZ is on which firewall in which DC | 3 | `netbox-ip-address-check.py` |
| GAI finds whether the flow is already whitelisted, and by which rule | 4 | `asa-fcr-coverage-check.py` |
| GAI validates with packet-tracer | 5 | `asa-packet-tracer-validate.py` |
| GAI prepares one configuration for the FCR, reusing existing objects | 6 | `asa-change-commands-generate.py` |

`scripts/run-all-asa-fcr-steps.py` runs all of them in order: this is what the GAI agent does,
and every step prints the exact command it ran, so an engineer can repeat it by hand.

**Conventions:** `<something>` means "replace with your own value". Lines starting with `#` are
comments.

---

## Part A: Prepare the lab ASA (once)

### A1. Let the lab VM reach the ASA over SSH

On the ASA console (as an admin), allow SSH from the lab VM on the interface it connects to, and
create GAI's user:

```
configure terminal
 aaa authentication ssh console LOCAL
 ssh <LAB_VM_IP> 255.255.255.255 <nameif-facing-the-VM>
 username gai-ro password <long-random-password> privilege 15
end
write memory
```

- **Purpose:** GAI needs SSH and a user that can run `show running-config` and `packet-tracer`.
  Both need privilege 15 by default. For the lab that is acceptable; in production GAI gets a
  custom privilege level allowing only those commands.
- GAI itself refuses to send anything but `show` and `packet-tracer` (tested in
  `tests/unit/test_asa_flow.py`).

### A2. Check the path from the lab VM

```bash
timeout 5 bash -c 'echo > /dev/tcp/<ASA_IP>/22' && echo "SSH port open" || echo "not reachable"
```

- **Expected:** `SSH port open`.
- **If `not reachable` / `No route to host`:** the ASA is down, the IP is wrong, or routing from
  the VM is missing. Fix this first; until then use the offline demo (Part C) as the fallback.

---

## Part B: Prepare this terminal (before every demo)

### B1. Activate the virtual environment

```bash
cd ~/dev/gnoc_ai
git switch demo/asa-fcr
source .venv/bin/activate
```

- **Expected:** your prompt starts with `(.venv)`.

### B2. Load the ASA login without saving it

```bash
read -rp 'ASA user: ' GAI_CRED_ASA_LAB_USERNAME
read -rsp 'ASA password: ' GAI_CRED_ASA_LAB_PASSWORD; echo
export GAI_CRED_ASA_LAB_USERNAME GAI_CRED_ASA_LAB_PASSWORD
```

- **Purpose:** GAI reads credential `asa-lab` from these two variables. Nothing is shown or saved
  in your shell history.

### B3. Create a NetBox API token and load it

1. Open NetBox in a browser at `https://netbox.<domain>` (default `https://netbox.gai.internal`, or
   via `ssh -L 8000:127.0.0.1:8000 <user>@<vm-ip>` and `http://localhost:8000`), sign in as `admin`
   (password: `sudo gaictl secret NETBOX_ADMIN_PASSWORD`).
2. **Admin › API Tokens › Add**, user `admin`, **Write enabled** ticked, **Create**. Copy the
   token now; NetBox shows it once.
3. In the terminal on the VM:

```bash
export NETBOX_URL=http://127.0.0.1:8000
export GAI_CRED_NETBOX_USERNAME=api
read -rsp 'NetBox token: ' GAI_CRED_NETBOX_PASSWORD; echo
export GAI_CRED_NETBOX_PASSWORD
```

- **Purpose:** GAI's NetBox scripts run on the VM, where NetBox is bound on loopback `127.0.0.1:8000`
  (or use `https://netbox.gai.internal` after trusting `/etc/gai/caddy-root.crt`). The scripts read
  the URL and the token (stored as the "password" of credential `netbox`).

---

## Part C: Rehearse offline (also your fallback if the lab fails)

GAI ships a synthetic ASA, `FW-DC1-EDGE01`, with inside, two DMZs (`dmz-web`, `dmz-app`),
outside and management (`tests/fixtures/asa/demo/README.md`). `dmz-app` has an **outbound** ACL
and `dmz-web` has a **policy route** (PBR) that sends backup traffic out a different interface
than the routing table would. `--replay` answers every command from recorded outputs instead of
SSH.

```bash
scripts/run-all-asa-fcr-steps.py --fcr FCR-1001 --description "App tier access for web team" \
  --host fw-dc1-edge01 --replay tests/fixtures/asa/demo --site DC1 \
  --flow 10.10.0.25,10.20.10.10,tcp,443 \
  --flow 10.10.0.25,10.20.20.30,tcp,8443 \
  --flow 10.10.0.25,10.20.20.50,tcp,1521 \
  --flow 203.0.113.10,10.20.20.30,tcp,8443 \
  --flow 10.20.10.10,10.50.1.10,tcp,873 \
  --flow 10.40.5.5,10.10.0.30,tcp,22
```

- **Expected:** step 2 lists every interface with its inbound ACL, outbound ACL and policy
  route. Then the two NetBox steps, two steps per flow, one step that prepares the configuration
  for the whole FCR, and the report, ending with a table:
  1. `10.10.0.25 -> 10.20.10.10 tcp/443`: **Already allowed** by `inside_access_in` line 2 (an
     object-group rule); packet-tracer `allow`, same egress and same line.
  2. `-> 10.20.20.30 tcp/8443`: **Not allowed, new rules prepared**: one in `inside_access_in`
     (it reaches the catch-all deny at line 4) **and** one in `dmz-app_access_out`, the outbound
     ACL on the DMZ, above its line 3. Without the second rule the change would not work. In
     `inside_access_in` it goes above line 3 with flow 3's rule, under one remark: the deny at
     line 3 does not touch it.
  3. `-> 10.20.20.50 tcp/1521`: **Previously denied** by an explicit rule at line 3. The FCR
     approves it, so the permit is prepared just above line 3, and the configuration quotes the
     deny in a `! PREVIOUSLY DENIED by ...` line for the on-shift engineer.
  4. `203.0.113.10 -> 10.20.20.30 tcp/8443`: allowed **in** on `outside`, dropped **out** on
     `dmz-app`. Only the outbound rule is prepared; packet-tracer shows both ACL phases.
  5. `10.20.10.10 -> 10.50.1.10 tcp/873`: the routing table says `inside`, but route-map
     `PBR_DMZ_WEB_BACKUP` sends it out `outside`. GAI follows the policy route, and
     packet-tracer confirms the same egress.
  6. `10.40.5.5 -> 10.10.0.30`: **Does not cross this firewall** (both reached via `inside`).
- The configuration step merges flows 2 and 4: both need a permit in `dmz-app_access_out` to the
  same server on the same port, so they share one rule whose source is a new object-group holding
  both sources. Flow 5's rule reuses the existing object `DMZ_WEB_01` for `10.20.10.10`.
- The NetBox steps write the synthetic firewall into your lab NetBox under site `DC1`. Add
  `--skip-netbox` if you don't want that.
- **The reviewer pack** is in `output/fcr/FCR-1001/FCR-1001_<date>_<time>UTC_review.md`: open
  it to show what the approving engineer sees.

---

## Part D: The live demo on the lab ASA

### D1. Log in

```bash
scripts/asa-firewall-login-check.py --host <ASA_IP> --cred-ref asa-lab
```

- **Expected:** `logged in to <ASA_IP>`, the hostname, version, model and uptime; exit code 0.
- **If it fails** with `SSH ... failed: NetmikoAuthenticationException`: wrong user/password
  (redo B2). With `NetmikoTimeoutException`: the path (A2). With `% Invalid input` on `show
  running-config` later: the user is not privilege 15 (A1), or add `--enable-ref asa-enable`
  after loading `GAI_CRED_ASA_ENABLE_USERNAME`/`_PASSWORD` with the enable secret.

### D2. Discover, and pick the demo flows

```bash
scripts/asa-firewall-config-collect.py --host <ASA_IP> --cred-ref asa-lab --output output/asa/lab-asa.json
less output/asa/lab-asa.raw/show_access-list.txt
```

- **Expected:** the summary (interfaces with security levels, routes, ACLs, objects) and
  `saved output/asa/lab-asa.json`.
- From the access lists, pick **one flow that an existing rule allows** and **one that no rule
  allows**, between two different interfaces (for example inside → a DMZ). Use real (pre-NAT)
  IPs.

### D3. Run the whole FCR

```bash
scripts/run-all-asa-fcr-steps.py --fcr FCR-2001 --description "<what the requester needs>" \
  --host <ASA_IP> --cred-ref asa-lab --site <DC name, e.g. DC1> \
  --flow <src>,<dst>,tcp,<port-allowed> \
  --flow <src>,<dst>,tcp,<port-not-allowed>
```

- **Expected:** as in Part C, against the real ASA. For the flow GAI says is allowed, the
  packet-tracer line shows `allow` and the same rule; for the other, `drop` and the prepared
  configuration.
- **If packet-tracer disagrees with GAI's check**, the step fails on purpose and the reviewer
  pack says an engineer must investigate. That's the safety net working; say so.

### D4. Show NetBox

In the browser: **Devices** (the firewall, site, role Firewall, primary IPv4 = the address GAI
logged in to), the device's **Interfaces** (label = nameif = the zone), **IPAM › IP Addresses**
(the firewall's address, and its failover standby address, on each interface), **IPAM › Prefixes**
(each connected network, described as `<nameif> on <firewall>`, linked to its VLAN) and
**IPAM › VLANs** (each sub-interface VLAN, named after the nameif). Everything GAI manages carries
the tag `gai-managed`. Then in the terminal:

```bash
scripts/netbox-ip-address-check.py --ip <an IP in a DMZ> --ip <an IP behind a router>
```

- **Expected:** the DMZ address answers "`<ip>` is in `<prefix>`, the `<dmz>` segment of
  `<firewall>` at `<DC>`"; the routed one says it is reached through a router.
- Run `scripts/netbox-ipam-sync.py --input output/asa/lab-asa.json --site <DC>` again: it
  reports `no changes`. Change an interface description on the ASA, collect again and sync: it
  reports exactly that update. That is how NetBox stays current.
- What sync does with what it finds:

  | In NetBox | Sync |
  | --- | --- |
  | Missing | Creates it. |
  | Already there, created by a person | Adopts it (adds the tag), fixes a wrong mask or missing site; keeps the person's description. |
  | Different from the firewall | Updates only the fields that differ and lists them. |
  | No longer on the firewall | Address, prefix, VLAN: marked **Deprecated** (active again if it comes back). Interface: listed as `stale`. Nothing is ever deleted. |
  | Address held by another device, prefix scoped to another site | Reported as `conflict` and left as is: a person decides. |
  | A network another device already uses | Held back as `NEEDS APPROVAL` unless it is a management or P2P network (D5). |

### D5. Fill NetBox one DMZ at a time, then everything

Use this the first time GAI writes into a NetBox, or after changing GAI's NetBox code. Each
step is safe to repeat.

**What GAI checks before it writes a network.** For each interface, GAI looks in NetBox for
other devices already using that network: an address on another device's interface or a
virtual machine, or a more specific network inside it. If it finds one, it writes **nothing**
for that interface and prints `NEEDS APPROVAL` with what it found. Two kinds of network are
shared by design and go ahead without asking, because GAI recognises them from the firewall
itself:

| GAI calls it | Because the firewall shows | Shared without asking? |
| --- | --- | --- |
| **Management** | Two or more of: `management-only`, a name like `mgmt`/`management`, the address GAI logged in to, `ssh`/`http`/`snmp-server`/`logging`/`ntp`/`aaa-server` lines naming the interface | Yes |
| **Transit / uplink** (strong) | A /30 or /31; or a small subnet with routes or a routing neighbour through it | Yes, and the other end's address is recorded |
| **Transit / uplink** (weak) | A larger segment that routes lead through (e.g. the default route) | No: approval if another device uses it |
| **Server segment (DMZ)** | Anything else | No: approval if another device uses it |

The class and its evidence are written on the prefix: **Role** and **Comments**
(`GAI: Transit / uplink (strong: /30 point-to-point subnet; ...)`).

1. **Preview one DMZ** (nothing is written):

   ```bash
   scripts/netbox-ipam-sync.py --input output/asa/lab-asa.json --site <DC> --interface <one DMZ nameif> --dry-run
   ```

   - **Purpose:** `--interface` limits the sync to that interface (repeat it for several).
     Nothing is marked stale in this mode, so the other DMZs are untouched.
   - **Expected:** `would create ...` lines for the device, that interface, its VLAN, prefix and
     the firewall's addresses, and a `segment:` line with GAI's classification.
2. **Write it:** the same command without `--dry-run`. Then check it in NetBox: IPAM › Prefixes,
   IPAM › VLANs, IPAM › IP Addresses, and the firewall's Interfaces tab.
3. **Run it again:** it must say `no changes`.
4. **The management interface and P2P links:** run step 1 and 2 with `--interface <management
   nameif> --interface <P2P nameif>`. Expected: `shared: ... Management (strong: ...): expected
   to be shared` (no approval needed, so no tag), and for a P2P link a line `created IP <x>
   (other end of ...)`.
5. **Repeat** for the other DMZs you want to check one by one.
6. **Everything:** run without `--interface`, first with `--dry-run`, then for real; then for
   each other firewall. From then on a plain sync keeps NetBox current, including marking what
   the firewall no longer has as deprecated.

**When you see `NEEDS APPROVAL`:**

```
NEEDS APPROVAL: 10.20.20.0/24 (dmz-app, Server segment (DMZ) ...): also used in NetBox by
dmz-sw01 Vlan220 (10.20.20.5). Nothing written for it. If that is correct, approve it: in
NetBox open the prefix, click Edit, add the tag Approved and Save ...
```

- In NetBox the prefix is tagged `gai-needs-review`, and its **Journal** tab says why.
- Check in NetBox whether the other device really is on that network. If it is wrong, fix it in
  NetBox and sync again.
- If it is right, approve it **in the NetBox web page**: add the tag `Approved` to the prefix
  (how-to 07, Part D3). Or **in your own terminal** (not inside Claude Code: the script refuses
  approvals there, so the AI agent can never approve one):

  ```bash
  scripts/netbox-ipam-sync.py --input output/asa/lab-asa.json --site <DC> --approve-shared 10.20.20.0/24
  ```

  The prefix is tagged `Approved`, so it is not asked again for this or any other firewall.
  You can also pre-approve a network by adding the tag `Approved` to its prefix in NetBox.
  (Earlier versions used the tag `gai-shared`; it still counts and is replaced with `Approved`.)

---

## How GAI checks each DMZ's ACLs and route-maps

If you are asked how GAI checks the ACLs and route-maps on each DMZ:

| Question | How GAI answers it | Where |
| --- | --- | --- |
| Which ACL filters traffic **into** a DMZ interface? | `access-group <acl> in interface <nameif>` in `show running-config` | Discovery summary, per interface |
| Which ACL filters traffic **out of** it? | `access-group <acl> out interface <nameif>` | Same |
| Is there a global ACL? | `access-group <acl> global` (read after the interface ACL, before the implicit deny) | Same |
| Does a route-map steer the DMZ's traffic? | `policy-route route-map <name>` under the interface, then that `route-map` (its `match ip address` ACLs and `set ip next-hop` / `set interface` / `default` forms) | Same; each flow shows the entry that matched |
| Other route-maps (OSPF/BGP redistribution)? | Listed as "not policy routing": they only change which routes exist, and GAI reads the resulting `show route` | Discovery summary |

For each flow GAI:

1. finds the ingress interface (route to the source) and the egress interface (route to the
   destination, unless a policy route on the ingress interface overrides it);
2. reads the ingress interface's inbound ACL (then the global ACL) **and** the egress
   interface's outbound ACL, each top to bottom. The verdict is the worse of the two;
3. prepares one permit in **each** ACL that blocks the flow.

**The safety net:** packet-tracer on the real ASA must agree with GAI on **allow or drop**, on
the **egress interface**, and on **which ACL and line** decided in each direction. Policy
routing or NAT that GAI didn't follow shows up as a different egress interface; a rule GAI
missed shows up as a different line. Any difference fails the step, and the reviewer pack says
exactly what differs.

**What GAI won't guess:** a route-map entry that matches only part of a flow (split the
request), `match` clauses other than `match ip address <acl>`, `set` clauses other than next-hop
and interface, and policy routes to `Null0`. All of these give `needs_engineer` with the reason.

## What to say about what's next (be accurate)

- **Built and tested tonight:** the read-only ASA path above, on the `demo/asa-fcr` branch.
  It has not been through the normal Antigravity build and Claude audit yet; it will be before
  it reaches `main`.
- **By design, GAI does not apply the change here.** Applying is a separate script that only
  runs after an engineer approves the reviewer pack.
- **Not yet:** reading the FCR from Jira (WP-01 T9), the LLM agent that reads a free-text FCR
  and calls these scripts (Hafiz's LangGraph layer), FMC/FTD (the read-only FMC client is
  built; the checks come next), NAT analysis in GAI's own check (if NAT changes the path,
  packet-tracer's egress interface differs and the step fails safely), and choosing the
  firewall automatically across many firewalls (today: NetBox says where each endpoint lives;
  GAI runs the check on each firewall in the path).

## If something goes wrong during the demo

| You see | Do this |
| --- | --- |
| Login fails or hangs | Switch to the offline run (Part C); explain it is the same code on recorded outputs. |
| `NetBox refused the API token` | Redo B3 (token must be write-enabled), or add `--skip-netbox`. |
| `conflict: ... already assigned to ...` | Another device holds that address in NetBox. Check which one is right and fix it in NetBox; sync again. |
| `the discovery has no named interfaces` | The discovery file is empty or broken: collect the firewall again before syncing. |
| `NEEDS APPROVAL: <network> ...` | Another device already uses that network in NetBox. Follow "When you see NEEDS APPROVAL" in D5. |
| `--approve-shared is refused inside Claude Code` | Approvals are a person's decision: run the command in a normal terminal, not in Claude Code or with `!`. |
| `has no interface named <x>` (with `--interface`) | Use the nameif exactly as the list in the message shows it (case does not matter). |
| `SSH ... failed: ... Incompatible ssh peer (no acceptable host key)` | The ASA offers only the old `ssh-rsa` host key. GAI pins paramiko 4.0.0, which still accepts it: run `pip install -e '.[dev]'` again in the virtual environment. |
| Packet-tracer `drop` with `(no-adjacency) No valid adjacency`, but `ASA agrees` and a `note:` | Every policy phase allowed the packet; the destination host does not answer ARP (it is down or doesn't exist yet). The policy result is allow: expected for lab VMs that are off. |
| `needs_engineer`: `... is in <DMZ> ..., which is shut down on this firewall` | The segment is configured but the interface is shut down. An engineer decides whether to bring it up. |
| `NetBox not reachable` | Check `NETBOX_URL`; `sudo gaictl status` shows whether NetBox runs. |
| `needs_engineer` verdict | GAI found something it won't guess about (no ACL on the interface, time-ranges, user rules, a policy route it can't follow). Read the reason aloud; that's the intended behaviour. |
| Packet-tracer step `FAILED` with `DIFFERENT: The ASA sends it out X, GAI expected Y` | The ASA routed the flow differently: usually NAT or a policy route GAI doesn't model. Open the trace JSON (`output/fcr/<FCR>/flowN-trace.json`, `phases`) to see which phase did it. That's the safety net working; say so. |
| `DIFFERENT: ... the ASA matched ..., GAI expected line N` | The ASA printed the rule differently from `show access-list` (or GAI chose a different line). Compare the two lines in the reviewer pack; an engineer decides. |
| `This ASA runs multiple contexts` | Point `--host` at the context's own management address. |
