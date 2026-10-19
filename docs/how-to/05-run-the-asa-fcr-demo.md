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
| **Last updated** | 2026-10-19 |

**What each step proves, in management's terms**

| Management asked | Step | Script |
| --- | --- | --- |
| GAI logs in to the firewalls | 1 | `asa-firewall-login-check.py` |
| GAI discovers the firewall configuration | 2 | `asa-firewall-config-collect.py` |
| NetBox is populated and kept up to date by GAI | 3 | `netbox-ipam-sync.py` |
| GAI knows which DMZ is on which firewall in which DC | 3 | `netbox-ip-address-check.py` |
| GAI finds whether the flow is already whitelisted, and by which rule | 4 | `asa-fcr-coverage-check.py` |
| GAI validates with packet-tracer | 5 | `asa-packet-tracer-validate.py` |
| GAI prepares the configuration | 6 | `asa-change-commands-generate.py` |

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

1. Open NetBox in a browser: `http://<LAB_VM_IP>:8000`, sign in as `admin` (password:
   `sudo gaictl secret NETBOX_ADMIN_PASSWORD`).
2. **Admin › API Tokens › Add**, user `admin`, **Write enabled** ticked, **Create**. Copy the
   token now; NetBox shows it once.
3. In the terminal:

```bash
export NETBOX_URL=http://<LAB_VM_IP>:8000
export GAI_CRED_NETBOX_USERNAME=api
read -rsp 'NetBox token: ' GAI_CRED_NETBOX_PASSWORD; echo
export GAI_CRED_NETBOX_PASSWORD
```

- **Purpose:** GAI's NetBox scripts read the URL and the token (stored as the "password" of
  credential `netbox`).

---

## Part C: Rehearse offline (also your fallback if the lab fails)

GAI ships a synthetic ASA, `FW-DC1-EDGE01`, with inside, two DMZs (`dmz-web`, `dmz-app`),
outside and management (`tests/fixtures/asa/demo/README.md`). `--replay` answers every command
from recorded outputs instead of SSH.

```bash
scripts/run-all-asa-fcr-steps.py --fcr FCR-1001 --description "App tier access for web team" \
  --host fw-dc1-edge01 --replay tests/fixtures/asa/demo --site DC1 \
  --flow 10.10.0.25,10.20.10.10,tcp,443 \
  --flow 10.10.0.25,10.20.20.30,tcp,8443 \
  --flow 10.10.0.25,10.20.20.50,tcp,1521 \
  --flow 10.40.5.5,10.10.0.30,tcp,22
```

- **Expected:** steps 1–2, the two NetBox steps, then three steps per flow, ending with a table:
  1. `10.10.0.25 -> 10.20.10.10 tcp/443`: **Already allowed** by `inside_access_in` line 2 (an
     object-group rule); packet-tracer `allow`.
  2. `-> 10.20.20.30 tcp/8443`: **Not allowed, new rule prepared** above the catch-all deny at
     line 4; packet-tracer `drop`; config and rollback printed.
  3. `-> 10.20.20.50 tcp/1521`: **Explicitly denied** at line 3; config prepared but flagged:
     overriding an intentional deny needs engineer approval.
  4. `10.40.5.5 -> 10.10.0.30`: **Does not cross this firewall** (both reached via `inside`).
- The NetBox steps write the synthetic firewall into your lab NetBox under site `DC1`. Add
  `--skip-netbox` if you don't want that.
- **The reviewer pack** is in `output/fcr/FCR-1001/review.md`: open it to show what the
  approving engineer sees.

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

In the browser: **Devices** (the firewall, site, role Firewall), the device's **Interfaces**
(label = nameif = the zone), **IPAM › Prefixes** (each connected network, described as
`<nameif> on <firewall>`). Then in the terminal:

```bash
scripts/netbox-ip-address-check.py --ip <an IP in a DMZ> --ip <an IP behind a router>
```

- **Expected:** the DMZ address answers "`<ip>` is in `<prefix>`, the `<dmz>` segment of
  `<firewall>` at `<DC>`"; the routed one says it is reached through a router.
- Run `scripts/netbox-ipam-sync.py --input output/asa/lab-asa.json --site <DC>` again: it
  reports `no changes`. Change an interface description on the ASA, collect again and sync: it
  reports exactly that update. That is how NetBox stays current.

---

## What to say about what's next (be accurate)

- **Built and tested tonight:** the read-only ASA path above, on the `demo/asa-fcr` branch.
  It has not been through the normal Antigravity build and Claude audit yet; it will be before
  it reaches `main`.
- **By design, GAI does not apply the change here.** Applying is a separate script that only
  runs after an engineer approves the reviewer pack.
- **Not yet:** reading the FCR from Jira (WP-01 T9), the LLM agent that reads a free-text FCR
  and calls these scripts (Hafiz's LangGraph layer), FMC/FTD (the read-only FMC client is
  built; the checks come next), NAT analysis in GAI's own check (packet-tracer already shows the
  NAT phases), and choosing the firewall automatically across many firewalls (today: NetBox
  says where each endpoint lives; GAI runs the check on each firewall in the path).

## If something goes wrong during the demo

| You see | Do this |
| --- | --- |
| Login fails or hangs | Switch to the offline run (Part C); explain it is the same code on recorded outputs. |
| `NetBox refused the API token` | Redo B3 (token must be write-enabled), or add `--skip-netbox`. |
| `NetBox not reachable` | Check `NETBOX_URL`; `sudo gaictl status` shows whether NetBox runs. |
| `needs_engineer` verdict | GAI found something it won't guess about (no ACL on the interface, time-ranges, user rules). Read the reason aloud; that's the intended behaviour. |
| `This ASA runs multiple contexts` | Point `--host` at the context's own management address. |
