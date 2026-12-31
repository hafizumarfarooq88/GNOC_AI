# WP-22 research — switch and router changes (Claude, independent, step 1)

| | |
| --- | --- |
| Brief | `docs/research/wp-22-switch-router-changes/BRIEF.md` |
| Author | Claude (market-research-analyst role) |
| Date | 2026-12-31 (every web source below was accessed on this date) |
| Did not read | `agy-research.md` (WORKFLOW step 2 is independent) |
| Evidence key | **[Sn]** = source in the list at the end. "(snippet)" in the source list means I read the search-engine extract, not the whole page. **[repo]** = a file and line in this repository. **UNVERIFIED** = I could not confirm it; treat it as a hypothesis for the lab |

## 0. The brief in one paragraph

A GNOC engineer receives a request (email body, Word or Excel, no fixed form) to open a flow, create
a VLAN, add or remove VLANs on a trunk, set a port to access or trunk, or add a route. Today the
engineer checks every switch, trunk, port and routing table on the path by hand, then writes the
commands. GAI must do that analysis deterministically from stored state: find where the hosts are,
walk the L2 and L3 path, say exactly what is missing and where (and nothing else), write the
per-device commands, back-out and checks, prove the plan on a model before anyone approves it, and
prove it on the devices after an engineer applies it. "Done" means: for a request, the engineer
gets a plan they would have written themselves (two engineers sign that in the lab), with every
check backed by a quoted config or show line, and after the manual apply a post-check that passes
or names the failure. Platforms now: IOS/IOS-XE, NX-OS, ASA, FTD/FMC, Onyx. Later: FortiOS and
RouterOS, as modules.

---

## 1. Summary (one page)

1. **Nobody in the market does exactly this job for a GNOC that runs Cisco plus Onyx.** The
   NSPM vendors (Tufin, AlgoSec) compute L3 paths through firewalls but do not plan switch VLAN or
   trunk changes; Tufin marks devices without routing data as black holes in the path, and AlgoSec
   asks you to place L2 devices on its map by hand [S31][S32]. The network-model vendors (Forward,
   IP Fabric, NetBrain) verify paths and intent very well, but Forward Predict's own datasheet lists
   routing, ACL, NAT, firewall and segmentation changes, not VLAN/trunk/port changes [S1]; they
   verify, they do not write the switch change from an email. The automation platforms (Itential,
   Gluware, Nautobot Golden Config, Ansible) write and push config, but the analysis of *what* to
   change is left to the engineer or to a template [S12][S17][S20]. The fabric controllers
   (Catalyst Center, NDFC, Apstra, CloudVision) are the best at pair-aware, previewed, rolled-back
   change, but each is tied to its own vendor or fabric model [S21][S23][S24][S26].
2. **GAI's opening is the combination:** one request that covers firewall rule + VLANs + trunks +
   ports + routes, analysed deterministically from stored state, with every check quoting its
   evidence line, and one approval bound to the plan hash. No product I found does all of that in
   one record. That is where GAI can be top 1%.
3. **GAI today has the collection layer and nothing above it.** WP-20 drivers, backups and the
   `l2-l3-state` show-command set exist [repo: `db/migrations/versions/0016_backup_schedules_and_api_writes.py:664-692`].
   There is no parser, topology, host locator, path check, planner, change table or screen
   (`gai/netstate/`, `gai/netchange/`, `gai/ipam/` and `web/src/features/changes/` do not exist).
   WP-21 (device facts, which WP-22 T3 "extends") and WP-12 (implementation pack and post-check,
   which WP-22 relies on) are **not built**: no migration for `device_facts`, `change_windows` or
   `implementation_status_events` exists [repo: grep of `db/migrations/versions/`, 0 hits].
4. **The WP-22 plan is directionally right but has five concrete gaps:** (a) the `l2-l3-state` set
   cannot support what T4/T5 promise (no port-channel, vPC, MLAG, per-VLAN STP, FHRP, VRF-aware ARP
   on IOS); (b) vPC/MLAG pairs are not modelled at all, and a VLAN change on one vPC peer only is
   exactly the change that suspends traffic [S44][S45]; (c) ECMP is not handled in the route walk;
   (d) the vendor contract is closed in code today (`PlatformId` is a fixed `Literal` and the
   registry is a hard-coded list) [repo: `gai/drivers/base.py:27`, `gai/drivers/registry.py:61-78`],
   so FortiOS and RouterOS would be core edits, not modules; (e) rendered commands take values
   from untrusted Excel cells (VLAN names, descriptions) and the plan has no injection guard.
5. **Batfish is a second opinion for L3 only, not the engine.** It supports IOS, IOS-XE, NX-OS,
   ASA and Fortinet, but not Onyx or MikroTik [S28], and its docs do not describe VLAN/trunk
   modelling (I found only an open issue about trunks [S30]). GAI needs its own L2 model anyway.
   Batfish's pattern worth copying is *differential* checking: compare base and change snapshots
   and show only what changed [S27].
6. **Release 1 should stay "plan only, engineer applies by hand".** The research supports it
   strongly: safe-apply primitives differ per platform and some are unreliable or new (IOS-XE
   revert timer reports of not firing [S48]; NX-OS configuration sessions on all Nexus 9000 only
   from 10.6(3) [S47]; FortiOS workspace mode CLI-only from 7.4 with a 5-minute timeout [S51];
   MikroTik lock-outs on VLAN filtering [S50]). PCI DSS 6.5.1 is fully met by a manual apply with
   approval, testing and back-out [S36]. What GAI must add is the closed loop: a fresh-state
   post-check and a "nothing else changed" diff after the manual apply.
7. **Scope versus the date is the biggest risk.** Release 1 goes live on 29 January 2027, 29 days
   from today, and WP-12, WP-21 and WP-22 are all unbuilt. My recommendation (section 7): put
   the L2 path check and the VLAN/trunk/port planner for IOS/IOS-XE and NX-OS (vPC-aware) in
   Release 1, plus a read-only route analysis that names the devices missing a route; move the route
   command planner, Batfish cross-check, Onyx planning, ASA routes and FTD steps to Release 1.1.
   This is a product decision for Hafiz; the research only says the full WP-22 will not fit with
   the quality bar below.

---

## 2. What GAI has today (evidence)

| Area | State | Evidence |
| --- | --- | --- |
| Drivers for IOS, IOS-XE, NX-OS, ASA, FTD, Onyx; read-only guard | Built (WP-20) | `gai/drivers/*.py`; capabilities declared as `{"show","backup"}` only [repo: `gai/drivers/registry.py:74`] |
| Platform contract | Closed: `PlatformId = Literal["ios","iosxe","nxos","asa","ftd","onyx"]`, registry is a fixed tuple | [repo: `gai/drivers/base.py:27`, `gai/drivers/registry.py:61-68`] |
| Read-only allowlist | Prefixes `show `, `dir `, `more ` (WP-20 T3). RouterOS (`/interface print`) and FortiOS (`get ...`, `diagnose ...`) commands would not pass | WP-20 T3; `gai/drivers/readonly.py` |
| `l2-l3-state` command set | Seeded for 6 platforms, scheduled every 4 h | [repo: `0016_...py:664-692`, `:719-730`] |
| Config store, diff, drift, evidence report | Built (WP-20 T8) | `gai/configstore/` |
| Batfish | Container pinned and running, **no code uses it** | [repo: `deploy/versions.env:8`, `deploy/compose/docker-compose.yml:155-163`]; no import in `gai/` |
| Device facts (WP-21 T2) | Not built | no `gai/ipam/`; no `device_facts` migration |
| Review, approval, implementation pack, post-check (WP-12) | Not built | no `change_windows` / `implementation_status_events` migration |
| Parsers, topology, host locator, L2 path, planners, change table, screens | Not built | no `gai/netstate/`, `gai/netchange/`, `web/src/features/changes/` |
| Path drawing component | Exists for firewall paths | `web/src/features/fcrs/PathDiagram.tsx` |

**What is missing from the `l2-l3-state` set** (compared with what WP-22 T3–T5 promise):

| Needed for | IOS / IOS-XE | NX-OS | Onyx | ASA |
| --- | --- | --- | --- | --- |
| Port-channels as one link (T4) | `show etherchannel summary` | `show port-channel summary` | `show interfaces port-channel summary` (UNVERIFIED syntax) | — |
| vPC / MLAG pairs | — | `show vpc`, `show vpc consistency-parameters global`, `show vpc brief` | `show mlag`, `show mlag-vip` (UNVERIFIED syntax) | — |
| STP-blocked links on the path (T5 says "skipped and noted") | `show spanning-tree` (per VLAN); `summary` only gives counts | same | `show spanning-tree` is in the set | — |
| Host location inside VRFs | `show ip arp vrf <name>` per VRF (`show ip arp` is the global table only) | `show ip arp vrf all` (set has `show ip arp`) | `show ip arp vrf all` (UNVERIFIED) | `show arp` OK |
| Gateway = FHRP VIP (T5 check 4) | `show standby brief`, `show vrrp brief` | `show hsrp brief`, `show vrrp` | `show magp` (UNVERIFIED) | — |
| Switchport detail (mode, native, voice, negotiation) | `show interfaces switchport` | `show interface switchport` | in set | — |
| Redistribution context (T7 warnings) | config is enough (`router ospf/bgp ... redistribute static`) | same | same | same |

The 4-hour schedule is also too old for a pre-change check on its own: a plan must refresh state
for the devices on the path at plan time (R-M2 below).

---

## 3. How the leaders do it

### 3.1 Per product (only what I could cite)

| Product | Intake | Pre-change verification | Change generation | Apply | Post-change | Notes / operator view |
| --- | --- | --- | --- | --- | --- | --- |
| **Forward Enterprise / Predict** | API or UI; no request intake | Digital twin; intent checks; regression tests; "effect analysis" [S1]. Older NFD13 deck lists *VLAN existence* and *trunk whitelist* checks [S2] | None (verifies proposed config) | None natively; pairs with CloudVision etc. | Pre/post snapshot compare report [S3] | PeerSpot 8.0/10, "price is really high", per-device licensing gets expensive [S4]; NQE "steep learning curve" [S5] |
| **IP Fabric** | None | Unicast path lookup and **host-to-gateway** lookup (you give only the host IP; VRF auto-detected) [S6][S7]; MAC/STP/ARP simulation, 150+ intent rules [S9]; saved paths verified continuously, **including whether forward and return paths are symmetric** [S8] | None | None | Snapshot compare, continuous path checks [S8] | Least intrusive twin (WWT) [S56]. Path lookup host mode limited to 255 hosts [S6] |
| **NetBrain** | Runbook per change | Golden Config rules + "intents" run before the change; batch ping baseline [S10] | Runbook step | Runbook step (little detail in docs) [S10] | Same intents re-run after; drift rules updated [S10] | PeerSpot: costly; every device must be prepared for polling, slow on large networks [S11] |
| **Itential** | Workflows, ServiceNow | Command templates as pre-checks; "analytic templates" compare pre/post outputs against rules without re-running commands [S12][S13] | Golden config templates, Jinja | Yes, multi-vendor via adapters | Command-template diff pre vs post [S12] | Says "no device or node pricing" [S14]; small Gartner sample (4–5 reviews) [S15] |
| **Gluware** | Portal | Snapshots/drift baseline [S16] | Config Modeling (intent to CLI) | Yes | Drift audit | 40+ vendor OSes claimed (marketplace) [S16]; no independent review found |
| **Nautobot Golden Config** | Jobs | Compliance vs intended config | Config plans: *intended, missing, remediation, manual*; each tied to one device, with change-control ID and URL; **the command set cannot be edited after generation** (delete and regenerate) [S17]. Remediation through hier_config [S18] | Deploy via nornir dispatchers when `enable_deploy` is set [S18] | Re-run compliance | hier_config supports IOS, NX-OS, IOS-XR, EOS, FortiOS fully; **no Onyx, no RouterOS, no ASA** [S19] |
| **Ansible (AAP), cisco.ios** | Playbook vars | `--check --diff` (module support UNVERIFIED) | Resource modules with `merged / replaced / overridden / deleted`, plus **`rendered` (offline commands from data) and `parsed` (offline config to data)** [S20] | Yes | `gathered` state | The doc's own `merged` example renders the **bare** `switchport trunk allowed vlan 10-20,40` [S20]; whether it uses `add` on an existing list is not shown (UNVERIFIED). GAI's add/remove-only rule must not depend on a library |
| **Cisco Catalyst Center** | Templates (Jinja/Velocity) | Template simulation and preview API [S21]; path trace with optional ACL trace [S22] | Day-N templates | Provision step | Assurance | Catalyst only; the Ansible preview module has no check mode [S21] |
| **Cisco NDFC** | Fabric intent | Pending config per switch, preview before deploy [S23] | Generated from fabric intent, vPC pair-aware | Deploy | Out-of-sync detection | Nexus fabrics only; users struggle to remove unwanted pending config [S23] |
| **Juniper Apstra** | Blueprint | Uncommitted view: logical diff, full nodes diff, build errors, warnings; Commit Check (Junos, 6.1+) [S24] | From blueprint intent | Commit | Time Voyager rollback; keeps 5 revisions by default, up to 100 [S24] | Qualified for Junos, NX-OS 10.2–10.4, EOS, SONiC [S25] — DC fabrics, not campus access |
| **Arista CloudVision** | Change control | Pre/post snapshots as stages [S26] | Studios/configlets | Staged change control | One-click rollback change control when actions are revertible [S26] | Arista only |
| **Batfish** | Config files | Snapshots; traceroute, bidirectional reachability, **differentialReachability** between base and change snapshot [S27] | None | None | None | IOS/IOS-XE/NX-OS/ASA/Fortinet supported, **Onyx and MikroTik not listed** [S28]; L2/VLAN modelling undocumented [S29][S30] |
| **Tufin SecureTrack/Change** | SecureChange tickets | Path analysis from collected routing tables and interfaces, refreshed once a day; devices with missing routing data shown black [S31] | Firewall rules only | Firewall provisioning | Verifier (firewall) | Generic devices need uploaded routing files [S31] |
| **AlgoSec AFA/FireFlow** | FireFlow | Traffic simulation over its network map; routing query ignores NAT; **L2 devices must be placed on the map by hand**; dead-ends fixed by merging stub routers [S32] | Firewall rules only | Firewall | — | — |
| **SolarWinds NCM** | — | — | Config change templates (scripts with loops/conditions) | Push, optional 1- or 2-level approval; off by default, and **enabling it without changing defaults changes nothing** [S33] | — | Approval is a gate, not an analysis |
| **BackBox** | — | IntelliChecks (scheduled health/compliance tests) [S34] | 3000+ pre-built automations, 180+ vendors claimed [S34] | Yes | — | Native pre/post framework UNVERIFIED |
| **NetBox Assurance** | — | Deviations between NetBox intent and discovered state; apply / ignore / rediff [S35] | — | — | — | Public preview in NetBox Cloud [S35]. Same idea as WP-22 `topology_drift` |

### 3.2 What the leaders agree on (table stakes)

- **Pre and post evidence for every change**: snapshot or command-output compare (Forward, NetBrain,
  Itential, CloudVision) [S3][S10][S12][S26].
- **A preview of exact device commands before approval**, and a plan you cannot edit after it is
  generated (Nautobot config plans, NDFC pending config, Apstra uncommitted diff) [S17][S23][S24].
  GAI already has the stronger form of this (approval bound to the plan sha256).
- **Path analysis from routing tables** (Tufin, AlgoSec, IP Fabric, Forward) [S31][S32][S6].
- **Change-control ID on every plan** (Nautobot) [S17].

### 3.3 What differentiates

- **Host-to-gateway L2 lookup from just an IP** (IP Fabric) [S7].
- **Forward/return symmetry check** (IP Fabric continuous verification) [S8].
- **Differential analysis: only the intended flows changed** (Batfish, Forward) [S27][S1].
- **Pair-aware fabric changes and transactional rollback** (NDFC, Apstra, CloudVision) [S23][S24][S26].

### 3.4 Where nobody leads (GAI's opening)

- Turning a messy Word/Excel/email request into confirmed, typed change items.
- Writing the switch change *from the analysis*: "VLAN 120 missing on access-sw-2; not allowed on
  Po1 at the core end only" → exact `add` commands on exactly those two places, and nothing else.
- One record that spans firewall rule + switch + route, one approval, one post-check.
- Every check showing its evidence line (config line + show output + stored version hash), not a
  model's verdict. This is the switch equivalent of GAI's packet-tracer proof (PORTAL-PLAN D1).
- On-prem, no per-device licence, every step a script that runs without the portal (PORTAL-PLAN D3).

---

## 4. Capability matrix

Legend: **Y** yes, **P** partial, **N** no, **?** not verified. Tag: **TS** table stakes,
**D** differentiator, **L** where GAI can lead. "GAI plan" = WP-22 as written on 2026-12-02.
"GAI rec." = with the changes in section 7.

| Capability | Tag | Forward | IP Fabric | NetBrain | Itential | Nautobot GC | Ansible | Cat. Ctr / NDFC | Apstra / CVP | Batfish | Tufin / AlgoSec | GAI today | GAI plan | GAI rec. |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Free-form intake (Word/Excel/email) to typed items | L | N | N | N | P (forms) | N | N | N | N | N | P (forms) | N | Y | Y |
| Fresh state at plan time (targeted refresh) | D | P (snapshots) | P (snapshots) | Y (live) | Y (live) | P | Y | Y | Y | N | P (daily) [S31] | P (4 h schedule) | P (24 h max age) | Y |
| Host location from IP (ARP→MAC→edge port) | D | Y | Y [S7] | Y | N | N | N | P | P | N | N [S32] | N | Y | Y |
| L2 path check: VLAN exists, allowed both ends, port mode | TS for twins | Y [S2] | Y [S9] | Y | P | P | N | Y (own fabric) | Y (own fabric) | ? [S30] | N | N | Y | Y |
| Port-channel / vPC / MLAG pair awareness | D | ? | ? | ? | P | N | P | Y (NDFC) | Y | ? | N | N | P (port-channel only) | Y |
| STP state on the path | D | ? | Y [S9] | ? | N | N | N | Y | Y | N | N | N | P (summary only) | Y |
| VTP / native VLAN / DTP hygiene guards | L | ? | P (intent rules) | P | N | P (compliance) | N | P | N/A | N | N | N | P (VTP only) | Y |
| L3 route walk per VRF, both directions | TS | Y | Y | Y | N | N | N | P | Y | Y [S27] | Y [S31] | N | Y | Y |
| ECMP in the walk | D | Y | ? | ? | N | N | N | ? | Y | Y | ? | N | N | Y |
| Asymmetric return through stateful firewall | D | ? | Y [S8] | ? | N | N | N | N | N | Y (bidirectional) [S27] | P | N | Y (warning) | Y |
| Change *generation* from the analysis (only where needed) | L | N | N | P | N | P (missing config) | N | Y (own fabric) | Y (own fabric) | N | firewall only | N | Y | Y |
| Safe trunk edits (add/remove only) enforced by test | L | N/A | N/A | ? | ? | ? | ? [S20] | Y (generated) | Y | N/A | N/A | N | Y | Y |
| Simulate plan on a model before approval | D | Y [S1] | N | P | N | N | P (check mode) | Y | Y [S24] | Y [S27] | P | N | Y (own model) | Y + differential |
| Differential "nothing else changed" | D | Y [S1] | N | N | P [S13] | N | N | N | P | Y [S27] | N | N | N | Y |
| Approval bound to exact plan | L | N | N | Y (locked runbook) | P | P (immutable set) [S17] | N | P | P | N | P | Y (schema) | Y | Y |
| Apply (push) | TS for automation | N | N | Y | Y | Y | Y | Y | Y | N | Y (firewalls) | N | N (Phase 7) | N in R1 |
| Transactional rollback | D | N | N | ? | P | N | N | ? | Y [S24][S26] | N | ? | N | N | Later |
| Post-change verification on fresh state | TS | Y [S3] | Y | Y [S10] | Y [S12] | P | P | Y | Y | N | Y (firewall) | N | Y (via WP-12 T7) | Y, owned by WP-22 |
| Evidence pack mapped to PCI/NIST | L | P | P | P | P | N | N | N | N | N | Y | P (drift report) | P | Y |
| Multi-vendor incl. Onyx | — | ? | ? | ? | Y | P (no Onyx in hier_config) [S19] | P | N | N | N (no Onyx) [S28] | P | Y (backup) | Y | Y (R1.1) |
| Add a vendor as a module | D | vendor | vendor | vendor | adapters | Y (plugins) | Y (collections) | N | N | N | vendor | N (closed Literal) | P | Y (entry points) |
| On-prem, no per-device licence | L | N [S4] | N | N [S11] | ? [S14] | Y (OSS) | P | N | N | Y (OSS) | N | Y | Y | Y |
| Runs by hand without the UI | L | N | N | N | N | P | Y | N | N | Y | N | Y | Y | Y |

**Blunt reading:** on analysis depth GAI's plan is behind Forward and IP Fabric (no vPC/MLAG,
no ECMP, STP from summary only, no differential check). On change generation from a free-form
request, the "only where needed" rule, evidence and approval binding, GAI's plan is ahead of every
product I found. The changes in section 7 close the analysis gaps that matter for this GNOC and
leave the rest (multicast, VXLAN/EVPN, cloud) out on purpose.

---

## 5. The hard problems and how GAI should solve them

### 5.1 Topology and host location

- **Links:** NetBox cables first, CDP/LLDP second, as WP-22 T4 says. Add **port-channel and vPC/MLAG
  collapse**: a port-channel is one logical link, and a vPC port-channel on two NX-OS peers (or an
  MLAG port-channel on two Onyx peers) is **one logical link to two devices**. Without this, the
  shortest-path walk will pick one peer and miss the other.
- **Host locator** (IP Fabric sets the bar with host-to-gateway from only an IP and auto VRF [S7]):
  1. NetBox IP assigned to a device interface → done.
  2. Find the gateway: the SVI/sub-interface/FHRP group whose subnet holds the IP, **in the right
     VRF** (needs VRF-aware ARP collection, section 2).
  3. ARP → MAC (on both FHRP peers; the standby may hold the entry).
  4. MAC table walk: follow the port where the MAC is learned; stop at a port that is not a trunk
     to a known switch, not a port-channel to a known switch, and not a vPC peer-link. A MAC learned
     on a vPC peer-link or an MLAG IPL is **not** an edge (it means "look on the peer").
  5. If not in ARP (new server): `subnet only` confidence, and the path check runs from the gateway
     to every access switch that carries the VLAN, flagged as such.
- **Bar:** 100% correct location on the fixture set (§6 R-M3), including host behind a vPC.

### 5.2 L2 path through port-channels, vPC and MLAG

- vPC rules from Cisco: Type-1 mismatches suspend the vPC; with graceful consistency check (default)
  the secondary brings its side down, without it both peers suspend VLANs on vPC ports [S45]. Per-VLAN
  consistency is checked on STP changes [S45]; `show vpc` reports configuration and per-VLAN
  consistency status [S44]. Whether an allowed-VLAN mismatch on the peer-link itself is Type-1 is
  **UNVERIFIED** — test in the lab.
- **Rule for GAI:** a VLAN create, trunk add/remove or port-mode change on a vPC port-channel, a vPC
  VLAN, or the peer-link is planned **on both peers in one plan**, with the peer-link allowed list
  included, and the post-check reads `show vpc consistency-parameters`. A plan that touches one peer
  only is refused. Same for Onyx MLAG: the IPL VLAN must never be used as a data VLAN, only IPL ID 1
  is supported [S49].
- **Port-channel members are never changed one by one** (already in WP-22 T6) — keep it.

### 5.3 STP, VTP, native VLAN, DTP

- **STP:** `show spanning-tree summary` gives counts only; to "skip blocked links and say so" GAI
  needs per-VLAN port states (`show spanning-tree vlan N` or full `show spanning-tree`). Add a
  **root safety rule**: when a VLAN is created on several switches, order the steps core first,
  then distribution, then access, and warn if the access switch's bridge priority for that VLAN
  would make it root (priority lower than or equal to the core's). Removal runs in the reverse order.
- **VTP:** a switch with a higher configuration revision can overwrite the VLAN database of the
  domain; even a client can do it; VTPv3 does not erase in that way [S43] (community source, not
  Cisco docs: UNVERIFIED against Cisco guide). Rule: detect VTP version, mode and revision per switch;
  plan VLAN create only on the server (or transparent/off switches); list every switch in the
  domain; warn when two servers' revisions differ.
- **Native VLAN and DTP** (DISA STIG): native VLAN must not be VLAN 1, must match on both ends,
  trunks must be static with `switchport nonegotiate` [S41]. GAI should **warn** (not block) on
  any trunk it touches that breaks these, and never generate a trunk without explicit
  `switchport mode trunk`.
- **Trunk list replacement:** forgetting `add` replaces the whole allowed list, which forum users
  call "a very common error" [S42]. Keep the WP-22 add/remove-only rule as a guard test.

### 5.4 VRFs, ECMP, asymmetric return

- **VRF:** every lookup, ARP read and interface is keyed by (device, VRF). Route leaking
  (`import/export` route targets, static routes into another VRF) is reported as "leak, not
  modelled" in Release 1 rather than guessed.
- **ECMP:** when a lookup returns several next hops, walk **all** of them. A route is needed if
  any branch fails; the plan lists which branch. WP-22 T7 currently walks one path — a real gap.
- **Asymmetric return through stateful firewalls:** Cisco's guidance is to fix the routing, and use
  TCP state bypass only as a selective last resort, because it disables stateful checks; on FTD the
  symptom is `tcp-not-syn` drops [S52]. Rule: for each flow, compute the forward and return walks;
  if the set of stateful firewalls (an HA pair counts as one) differs between the two directions,
  the plan is **not ready** (warning with both paths), never "OK". IP Fabric checks symmetry
  continuously [S8]; Batfish has bidirectional reachability [S27].

### 5.5 "Routes only on the devices that need them"

The WP-22 algorithm stops at the first device that fails and proposes a next hop from neighbours
that do have a route. That misses the common case where **no** neighbour has a route yet (a new
subnet). Better:

1. Find the **anchor**: the device(s) where the destination is connected (interface subnet), or
   the NetBox prefix's site/device when it isn't configured yet.
2. Build the L3 adjacency graph from interface subnets per VRF (plus NetBox cables).
3. Walk forward and return (with ECMP). For each failing device, propose a route whose next hop is
   the adjacent device on the shortest L3 path toward the anchor; re-walk; repeat, capped at the
   path length.
4. Prefer the device that already redistributes statics into the IGP (one route, IGP carries it) over
   statics on every hop, and show both options when they differ. Warn on every redistribution
   point the new route would reach.
5. A default route that leads toward the anchor counts as "already routes correctly".
6. Every device on either path gets one line: needs route / routes correctly via X / not on path.

### 5.6 Parsing and config modelling

| Library | Fit | Licence |
| --- | --- | --- |
| ntc-templates (TextFSM) | Broad show-command coverage incl. NX-OS, FortiOS, RouterOS; Onyx and NX-OS `show vpc` not confirmed [S53] | Apache-2.0 (UNVERIFIED in this pass) |
| Genie (pyATS) | Large parser set for IOS/IOS-XE/NX-OS/ASA [S54]; heavy dependency | Apache-2.0 (UNVERIFIED) |
| ttp | Template parser for configs and shows | MIT (UNVERIFIED) |
| hier_config | Hierarchical diff/remediation for IOS, NX-OS, FortiOS; no Onyx/RouterOS/ASA [S19] | MIT (UNVERIFIED) |
| ciscoconfparse2 | Config tree queries | **GPLv3 [S55] — do not use** (AGENTS.md copyleft rule) |

Recommendation: **own the model** (`gai/netstate/model.py`), parse running configs with a small
section-tree parser per platform (GAI already has section-aware diff in `gai/configstore/diff.py`),
and use TextFSM templates (vendored, pinned, with fixtures) only for show outputs. Each parser
is tested against sanitised lab captures. Do not take Genie in Release 1 (size and the Cisco-only
scope). Licences must be checked by the CI licence gate before any library is added.

---

## 6. Requirements

Each requirement: what the user can do, the measurable bar, and which product sets the bar. All
"fixture" tests use sanitised lab captures with RFC 5737 / RFC 1918 addresses.

### MUST (Release 1, or the module is not credible)

| ID | Requirement | Measurable bar | Bar set by |
| --- | --- | --- | --- |
| R-M1 | Engineer turns a Word/Excel request into change-table rows, confirms them, and sees unread rows raw | On a set of 20 fixture requests with 5 header layouts, ≥ 95% of rows map to the right item kind; 0 rows guessed (unmapped rows shown raw in red); template round-trips exactly | No leader does this; GAI leads |
| R-M2 | Plan uses fresh state for every device on the path | Before planning, GAI re-collects `l2-l3-state` + running config for the path devices; ≤ 10 devices in ≤ 90 s at parallel 10 (lab); the plan records each device's state age; a device older than 4 h blocks "ready" unless an engineer overrides with a reason (audited) | NetBrain/Itential read live; Forward/IP Fabric snapshots. GAI beats snapshots with targeted refresh |
| R-M3 | Engineer locates any host by IP | On the fixture set (access, core pair with vPC, router, ASA, two VRFs): 100% correct switch/port/VLAN/gateway for NetBox, ARP+MAC and subnet-only cases; MAC seen on a trunk, peer-link or IPL is never the edge; ≤ 2 s per lookup on stored state | IP Fabric host-to-gateway [S7] |
| R-M4 | Engineer sees "Switch path OK" or exactly what is missing, per hop, with evidence | Each check shows the config line or show line and the config version id; verdict `ok / needs_change / unknown`; `unknown` is never rendered as OK (UI test); a path of 8 switches checks in ≤ 5 s | Forward VLAN-existence and trunk-whitelist checks [S2]; IP Fabric [S9] |
| R-M5 | vPC/MLAG pair safety | Any change touching a vPC/MLAG member, VLAN or peer-link is planned on both peers in one plan (peer-link included) or refused; post-check reads `show vpc consistency-parameters`; fixture per case | NDFC pair-aware deploy [S23]; Cisco Type-1 rules [S45] |
| R-M6 | Trunk edits never replace the list | Only `allowed vlan add/remove` (Onyx `allowed-vlan add/remove` [S49]) is ever rendered; property test over 10,000 random lists: plan then back-out returns the original set; `all`/`none` lists force an engineer choice | Forum evidence of outages [S42]; GAI leads |
| R-M7 | VTP-safe VLAN creation | VLAN create planned only on VTP server/transparent/off; on a client the plan names the server; domain members listed; revision mismatch between servers is a warning; VLAN 1, 1002–1005 and NX-OS 3968–4094 refused | Cisco VTP behaviour [S43] |
| R-M8 | STP-aware ordering | Per-VLAN STP state collected; blocked links skipped and named; multi-switch VLAN create ordered core → access (removal reversed); warning when the new VLAN's root would move to an access switch | IP Fabric STP simulation [S9]; NDFC/Apstra generate this order internally (UNVERIFIED) |
| R-M9 | Port-mode safety | Uplink detection (neighbour is a switch/router/firewall, or > 5 MACs) refuses unless marked "uplink change, reviewed" with a reason; trunk→access lists every VLAN and MAC that will stop | GAI leads (WP-22 T6 rule, keep) |
| R-M10 | Plan simulated before it is shown | Commands applied to a copy of the parsed model; the item's check re-runs and must pass; a plan whose re-check fails is never "ready" | Apstra uncommitted diff/build errors [S24]; Batfish change snapshot [S27] |
| R-M11 | "Nothing else changed" check on the model | The model diff between base and simulated state touches only the planned (device, interface, VLAN) tuples; any extra is a blocking finding | Batfish `differentialReachability` [S27]; Forward effect analysis [S1] |
| R-M12 | Rendered commands are injection-proof | VLAN names `[A-Za-z0-9_-]{1,32}`, descriptions printable ASCII without newline, `;`, `|` or control characters, interfaces resolved against the stored config; a guard test feeds 200 hostile cell values and every one is refused before rendering | GAI's own read-only guard (WP-20 T3); none of the leaders publish this |
| R-M13 | Per-device implementation pack | Ordered steps per device (core first), commands, back-out, pre-check commands whose output the engineer pastes or GAI collects, post-check; pack hash recorded; regenerated only from an approved plan | Nautobot config plan with change-control ID [S17]; WP-12 T7 |
| R-M14 | Post-check after the manual apply | Fresh collection of the plan's devices; re-run of the path check / route analysis; config diff between pre and post backups limited to planned lines — any other changed line is flagged as drift; ≤ 2 min for ≤ 10 devices | Forward pre/post compare [S3]; CloudVision snapshots [S26]; NetBrain re-run intents [S10] |
| R-M15 | Change record for audit | Every switch/route item appears in the WP-12 T14 record with: reason, description, security impact, approval, testing (simulation + post-check), back-out — one field per PCI DSS 6.5.1 element [S36]; NIST CM-3(2) "test, validate, and document changes ... before finalizing" [S39] and CM-4(2) "verify that the impacted controls are implemented correctly" [S38] mapped | PCI DSS 4.0.1 6.5.1 [S36] |
| R-M16 | Read-only route analysis | For a destination and VRF, every device on the forward and return paths gets one line (needs route / routes correctly via X / not on path), ECMP branches walked, asymmetric firewall crossing flagged; seven-device fixture with two VRFs gives the exact expected lines | Tufin path analysis [S31]; IP Fabric symmetry [S8] |
| R-M17 | No LLM anywhere in `gai/netstate/`, `gai/netchange/`, parsers or scripts | Guard test extended | CLAUDE.md rule |

### SHOULD (Release 1 if time allows, else Release 1.1)

| ID | Requirement | Measurable bar | Bar set by |
| --- | --- | --- | --- |
| R-S1 | Route command planner on required devices only (section 5.5) | Fixture: missing on one router → exactly one route; needed both directions → two; reachable → none with every hop explained; new subnet with no neighbour route → anchor-based routes; redistribution, recursion, ECMP and asymmetric warnings each have a fixture | Tufin/IP Fabric analyse paths but do not write routes; GAI leads |
| R-S2 | Batfish L3 cross-check | For IOS/IOS-XE/NX-OS/ASA fixtures, Batfish traceroute before and after agrees with GAI's walk or the disagreement is shown with both results; Onyx hops marked "not cross-checked" [S28]; runs in CI ≤ 120 s on the fixture | Batfish [S27] |
| R-S3 | Onyx L2 planning | Golden command files for every item kind incl. `mlag-port-channel` and hybrid/trunk modes [S49]; lab capture fixtures | NVIDIA Onyx docs [S49] |
| R-S4 | FHRP-aware gateway check | Gateway check passes only when the SVI exists and is up on every FHRP member and the VIP is in the subnet | IP Fabric host-to-gateway [S7] |
| R-S5 | Native VLAN / DTP / VLAN 1 hygiene warnings on every touched trunk | One warning per STIG rule broken, with the rule ID [S41] | DISA STIG [S41] |
| R-S6 | Topology drift NetBox vs CDP/LLDP | Drift view lists both directions; path check states which source it used | NetBox Assurance deviations [S35] |
| R-S7 | Scale | Topology build for a 500-switch site ≤ 60 s; parse of a 50,000-line NX-OS config ≤ 2 s; route walk over 50 devices with 100,000 routes each ≤ 3 s (CI benchmark with generated fixtures) | Forward/IP Fabric operate at this scale (no public number found; bar is GAI's own) |
| R-S8 | Observability | Metrics: state age per device, parser failures per platform/command, share of `unknown` verdicts, plan-vs-engineer agreement (WP-12 T15 findings extended to switch plans); alert when `unknown` share > 10% for a day | Itential/Forward dashboards (no specific bar found) |
| R-S9 | Standard-change candidates | Item kinds marked as "standard change candidate" (e.g. access-port VLAN change on a non-uplink edge port) so a later pre-approval policy can use them | ITIL 4 change enablement: standard changes are pre-authorised and the authority scales with risk [S40] |

### LATER (Phase 7 and beyond)

| ID | Requirement | Why later |
| --- | --- | --- |
| R-L1 | Automated apply with confirmed-commit per platform: IOS-XE `configure terminal revert timer` + `configure confirm`; NX-OS checkpoint + `rollback running-config checkpoint ... atomic` (and configuration sessions where 10.6(3)+) [S46][S47]; FortiOS workspace mode or `cfg-save revert` [S51]; RouterOS safe mode [S50]; staged per device with the post-check as the gate | Primitives differ and some are reported unreliable [S48]; needs the Phase 5 fault-injection gate first |
| R-L2 | FortiOS and RouterOS modules | Need per-platform allowlists (their read commands are not `show `), parsers and lab images |
| R-L3 | FTD routes through the FMC API | Release 1 doesn't write to FMC; Phase 6 |
| R-L4 | Dynamic routing changes (OSPF/BGP neighbours, filters) | Much larger blast radius; Forward Predict-class modelling needed [S1] |
| R-L5 | Continuous verification of saved critical flows | IP Fabric-style [S8]; valuable once the model is trusted |
| R-L6 | Agent help for email free text (`GAI_AGENT_ASSIST`) | Already optional and off by default; it only proposes rows |

### What to leave out, and why

- **VXLAN/EVPN fabric provisioning, multicast, PBR, QoS, wireless:** NDFC/Apstra/Catalyst Center own
  these and the GNOC's request types don't need them.
- **A general-purpose digital twin:** IP Fabric itself argues a full twin is "prohibitive and
  unnecessary" for many organisations [S56 context]; GAI needs a purpose-built model for the
  checks above, plus Batfish for L3.
- **Cumulus:** reported unsupported, as WP-20 does.
- **Route leaking between VRFs in planning:** report it, don't plan it, in Release 1.
- **Auto-remediation of drift:** detection and resolution exist (WP-20 T8); automatic revert is
  an apply feature.

---

## 7. Recommended changes to the WP-22 plan

### 7.1 Scope for Release 1 versus later

**Keep plan-only in Release 1.** Reasons, in order:
1. PCI DSS 6.5.1 asks for approval, testing and failure procedures, not for automation [S36];
   the manual apply plus GAI's simulation and post-check meets it.
2. Safe-apply primitives are inconsistent across GAI's platforms (section R-L1) and some field
   reports show them failing [S48]; Onyx has none I could verify.
3. Even the apply-capable leaders put approval and pre/post checks around every push
   (NetBrain runbooks locked after approval [S10], CloudVision staged change control [S26]).
4. GAI's switch model is unproven. The firewall side earned trust through packet-tracer proof
   and a shadow period; the switch side should do the same before it writes.

**Recommended Release 1 cut (29 days):**

| In Release 1 | Moves to Release 1.1 (after 29 Jan 2027) |
| --- | --- |
| T1 migration; T2 change table, Excel import and template (Word tables if the parser is ready), confirm flow | Email body import and agent assist |
| T3 parsers for IOS/IOS-XE and NX-OS (incl. port-channel, vPC, STP per VLAN, VRF ARP, FHRP) | Onyx and ASA parsers (ASA as gateway only stays in R1 if the fixture exists) |
| T4 topology (NetBox + CDP/LLDP, port-channel/vPC collapse) and host locator | NetBox vs CDP/LLDP drift view |
| T5 L2 path check for every flow | — |
| T6 switch planner (VLAN create/remove, trunk add/remove, port mode) with all safety guards, vPC pairing, simulation and the "nothing else changed" check | Onyx rendering |
| T7a **read-only route analysis** (R-M16) | T7b route command planner (R-S1), Batfish cross-check (R-S2), ASA `route` lines, FTD UI steps |
| Minimal implementation pack + post-check inside WP-22 if WP-12 T7 is not merged first | Merge into WP-12 T7 when it lands |
| T8 screens for the above; T9 how-to 12; T10 lab gate scenarios 1–3, 5 | Lab scenario 4 (routes + Batfish) |

If Hafiz keeps the full scope in Release 1, the quality bars above cannot all be met by 29 January;
the research does not support cutting the safety rules (R-M5 to R-M12) to save time.

### 7.2 Task-level changes

1. **Reverse the WP-21 dependency.** WP-22 T3 owns the parsers in `gai/netstate/parsers/`; WP-21 T2
   consumes them. One parser per platform, as WP-22 already intends, but built where the richer
   model lives.
2. **Extend the `l2-l3-state` set** with the commands in section 2 (new command-set version through
   a new migration, never an edit of 0016). Every command still passes the read-only allowlist.
3. **Add "refresh path state" (R-M2)** as the first step of every plan and post-check, using the
   WP-20 run-now path; drop the 24-hour `GAI_NETSTATE_MAX_AGE_H` default to 4 h, with an audited
   override.
4. **Model vPC/MLAG pairs (R-M5)** in T3/T4/T6: `gai.topology_links` gets a `logical_group`
   (port-channel id, vPC id, MLAG id) and a pair table for vPC/MLAG domains.
5. **ECMP and anchor-based route planning** in T7 (section 5.4–5.5).
6. **Add the differential check (R-M11)** to `gai/netchange/simulate.py` and the post-check diff
   filter (R-M14).
7. **Add the injection guard (R-M12)** as `tests/guards/test_switch_plan_inputs.py`.
8. **Open the vendor contract (section 8).**
9. **Change the `topology_links.source` enum** to include `lag`, `vpc`, `mlag` derivations, and
   record the config/show version used for every link, as already planned.
10. **Post-check owned by WP-22** (fresh collection, path re-check, route analysis, config diff
    filter), so the module is complete even if WP-12 T7 slips; WP-12 T7 then embeds it.

---

## 8. Vendor-module design (adding FortiOS or RouterOS without a rewrite)

Today's contract blocks this: the `PlatformId` and `DetectedOsId` `Literal`s and the fixed
registry tuple must be edited for every vendor [repo: `gai/drivers/base.py:27-28`,
`gai/drivers/registry.py:61-68`], and the read-only allowlist assumes `show ` prefixes.

Proposed contract (deterministic Python, one package per vendor, e.g. `gai/vendors/fortios/`):

| Piece | Responsibility |
| --- | --- |
| `driver` | Connect, detect, run read commands (existing WP-20 protocol) |
| `readonly` | The vendor's own read allowlist (FortiOS `get`/`show`; RouterOS `/... print` and `export`), shared by the driver, scripts and the SQL trigger |
| `commandsets` | The vendor's `l2-l3-state` and `baseline` commands |
| `parse` | `(running_config, show_outputs) -> NetState` (the shared model: interfaces, VLANs, L2 membership, LAG/pairs, neighbours, MAC, ARP, VRFs, routes, FHRP) |
| `render` | `(ChangeItem, NetState) -> DevicePlan` (commands, back-out, pre/post checks), plus `apply_to_model` for simulation |
| `rules` | Vendor safety rules (e.g. RouterOS: management access must survive enabling `vlan-filtering`; PVID must match [S50]) |
| `capabilities` | Which item kinds and checks it supports; the portal shows only those |
| `fixtures` | Sanitised captures + golden plans; a shared contract test suite runs against every vendor |

Registration through Python entry points (`gai.vendors`), so a new vendor is a new package plus
fixtures. **Bar:** a dummy vendor package registered by entry point passes the full contract test
suite and shows up in the portal with **zero edits** to `gai/netstate/model.py`, the planners or the
API (guard test). The model must already express RouterOS's bridge-VLAN-table style (VLAN membership
on the bridge, PVID per port) and FortiOS's VLAN-as-interface style, so the L2 checks are written once.

---

## 9. Pre-change simulation and post-change evidence

- **Primary engine: GAI's own model** (needed for L2 and Onyx regardless). Simulation = apply the
  plan to a copy of `NetState`, re-run the item's check, and diff base vs change state (R-M10, R-M11).
- **Batfish: L3 second opinion** for IOS/IOS-XE/NX-OS/ASA (and Fortinet later) [S28], using
  `traceroute`/`bidirectionalReachability` and `differentialReachability` between the stored-config
  snapshot and the snapshot with the planned route lines [S27]. Disagreements are warnings showing
  both answers. Onyx and MikroTik are "not cross-checked". The pinned image
  (`batfish/batfish:2025.07.07.2423`) should be re-checked for a newer tag before T7b.
- **Lab, not twin, for proving the renderers:** every golden command file is applied to the PNETLab
  IOS/IOS-XE/NX-OS images once, the device output is captured, and the parser must produce the same
  model as the simulation predicted. This is the switch equivalent of the ASA candidate tests in
  WP-12 T15.
- **Post-change evidence pack per device:** state age at plan and at post-check, the pre and post
  config versions, the planned-lines-only diff, the path check and route analysis results with
  evidence lines, and the vPC consistency output where relevant. Mapped to PCI 6.5.1, 6.5.2 (confirm
  applicable requirements after significant change [S37]), NIST CM-3(2), CM-4, CM-4(2) [S38][S39].

---

## 10. Where GAI can beat the leaders for this GNOC

1. **One request, whole path.** Firewall rule, VLANs, trunks, ports and routes in one FCR, one plan
   hash, one approval, one post-check. Tufin/AlgoSec stop at the firewall; Forward/IP Fabric stop at
   verification; Itential/Nautobot need the engineer to decide the change.
2. **"Only where needed, and why not elsewhere."** Every device on the path gets a line with the
   evidence. No leader publishes this for switch and route changes.
3. **Evidence lines, not model verdicts.** Each check quotes the config or show line and the stored
   version hash.
4. **Safety rules as guard tests**, including the ones that cause real outages: bare trunk lists,
   VTP overwrites, one-sided vPC changes, trunk-to-access on an uplink.
5. **Messy intake.** Word, Excel and (later) email into confirmed rows, never guessed.
6. **Cost and control.** On-prem, no per-device licence (Forward and NetBrain reviewers call price
   their main complaint [S4][S11]), scripts runnable without the portal.

Where GAI is behind and will stay behind in Release 1: network-wide continuous intent verification
(Forward, IP Fabric), fabric-level transactional rollback (Apstra, CloudVision), breadth of vendors
(BackBox, Gluware claims), and automated push. Say so in the product material.

---

## 11. Risks

| Risk | Effect | Mitigation |
| --- | --- | --- |
| Scope vs 29 Jan 2027 with WP-12, WP-21, WP-22 unbuilt | Late or weak release | The Release 1 cut in 7.1; safety rules are not cut |
| Parser errors on real outputs (versions, line wraps, Onyx) | Wrong verdicts | Fixture per platform and OS version from the lab; parser failure → `unknown`, never OK; metric R-S8 |
| Stale state | Plan wrong by apply time | R-M2 refresh; post-check re-collects; WP-20 drift on unplanned changes |
| vPC/MLAG one-sided change | Suspended VLANs / outage | R-M5 refusal; lab test of each vPC scenario |
| VTP overwrite | Domain-wide VLAN loss | R-M7; warn on revision mismatch |
| Host not in ARP (new server) | Path partly unknown | `subnet only` with explicit scope; never OK |
| Untrusted Excel values in commands | Config injection by a requester | R-M12 guard |
| Batfish disagrees or doesn't model a device | Confusing second opinion | Warnings only; GAI's walk is the plan; marked per hop |
| Engineers stop trusting GAI after one bad plan | Module ignored | WP-12 T15 findings register extended to switch plans; two-engineer sign-off in T10 |
| Closed vendor contract | FortiOS/RouterOS become rewrites | Section 8 entry-point contract with a guard test |
| Licence of parser libraries | Copyleft exposure | ciscoconfparse2 is GPLv3 [S55]: excluded; CI licence gate on every addition |

---

## 12. What I did not verify

- Whether an allowed-VLAN mismatch on a vPC peer-link is a Type-1 parameter on the GNOC's NX-OS
  versions (lab test needed).
- Whether `cisco.ios.ios_l2_interfaces` `merged` emits `add` on an existing allowed list.
- Batfish L2/VLAN modelling behaviour (docs silent; one issue title only [S30]).
- Exact Onyx command syntax for port-channel summary, MLAG and MAGP show commands, and Onyx ARP per VRF.
- Forward's current VLAN/trunk checks (the NFD13 source is from 2016 and was read as a snippet).
- IP Fabric's L2 handling inside path lookup (the how-to page does not describe it [S6]).
- Licences of ntc-templates, Genie, ttp and hier_config (believed permissive; confirm in CI).
- Whether the `l2-l3-state-4h` schedule, which stores the IOS-XE command-set id
  [repo: `0016_...py:722`], runs the right set on non-IOS-XE devices; the runner appears to resolve
  sets by name per platform (`gai/backups/runner.py:637-648`, in-memory store) but I did not confirm
  the database path. Claude QA should check this.
- Reddit/r/networking operator opinions specific to these products for this job: my searches
  returned none worth citing.

---

## 13. Sources (all accessed 2026-12-31)

| ID | Source |
| --- | --- |
| S1 | Forward Networks, *Forward Predict datasheet V04* (full PDF read): https://www.forwardnetworks.com/wp-content/uploads/2026/05/Forward-Predict-Datasheet-V04.pdf |
| S2 | Forward Networks, Networking Field Day 13 deck (snippet; dated): https://www.slideshare.net/slideshow/forward-networks-networking-field-day-13-presentation/69301747 |
| S3 | Forward Networks, *CloudVision and Forward solution brief* (snippet): https://www.forwardnetworks.com/wp-content/uploads/2023/10/CloudVision-Forward-Solution-Brief.pdf |
| S4 | PeerSpot, Forward Enterprise pros and cons (snippet): https://www.peerspot.com/products/forward-enterprise-pros-and-cons |
| S5 | G2, Forward Enterprise reviews (snippet): https://www.g2.com/products/forward-enterprise/reviews |
| S6 | IP Fabric docs 7.5, *How to use path lookup* (page read): https://docs.ipfabric.io/7.5/IP_Fabric_GUI/diagrams/how_to_use_path-lookup/ |
| S7 | IP Fabric docs 7.5, *Host-to-gateway path lookup API* (snippet): https://docs.ipfabric.io/7.5/IP_Fabric_API/Path_Lookup/host_to_gateway_path_lookup/ |
| S8 | IP Fabric, *2.2.9 continuous path verifications* (snippet): https://ipfabric.io/blog/ip-fabric-2-2-9-continuous-path-verifications/ |
| S9 | IP Fabric datasheet (snippet): https://www.checkpoint.com/wp-content/uploads/IP-Fabric-Datasheet.pdf |
| S10 | NetBrain R12.1 help, *Safeguard network change* (page read): https://www.netbrain.com/docs/12ac1ue0to/help/HTML/safeguard-network-change.html |
| S11 | PeerSpot, NetBrain reviews (snippet): https://www.peerspot.com/products/netbrain-reviews |
| S12 | Itential docs, *Command templates overview* (snippet): https://docs.itential.com/itential-platform/studio/command-templates/overview |
| S13 | Itential docs, *Analytic templates* (snippet): https://docs.itential.com/itential-cloud/studio/templates/analytic-templates |
| S14 | Itential, *Pricing* (snippet): https://www.itential.com/pricing |
| S15 | Gartner Peer Insights, Itential Automation Platform (snippet): https://www.gartner.com/reviews/product/itential-automation-platform |
| S16 | Gluware, *Config Drift & Audit* (snippet): https://gluware.com/apps/config-drift-audit/ ; Cisco Marketplace listing (snippet): https://marketplace.cisco.com/en-US/apps/427365/gluware-intelligent-network-automation |
| S17 | Nautobot Golden Config, *Config plans* (page read): https://docs.nautobot.com/projects/golden-config/en/latest/user/app_feature_config_plans/ |
| S18 | Nautobot Golden Config, *Remediation* (snippet): https://docs.nautobot.com/projects/golden-config/en/latest/user/app_feature_remediation/ |
| S19 | hier_config, *Platforms* (page read): https://hier-config.readthedocs.io/en/latest/admin/platforms/ |
| S20 | Ansible docs, `cisco.ios.ios_l2_interfaces` (collection 11.7.1) (page read): https://docs.ansible.com/ansible/latest/collections/cisco/ios/ios_l2_interfaces_module.html |
| S21 | Cisco DevNet, Catalyst Center *Preview template* (snippet): https://developer.cisco.com/docs/dna-center/preview-template ; Ansible `template_preview` module (snippet): https://cisco-en-programmability.github.io/catalystcenter-ansible/main/plugins/template_preview_module.html |
| S22 | Cisco DevNet, Catalyst Center release 2.3.7 (patch 4) *Path trace guide* (snippet): https://developer.cisco.com/docs/catalyst-center/2-3-7-4/path-trace/ |
| S23 | Cisco DevNet, NDFC 12.1.3 *API changelog (LAN)* (snippet): https://developer.cisco.com/docs/nexus-dashboard-fabric-controller/12-1-3/api-changelog-lan ; Cisco Community pending-config thread (snippet): https://community.cisco.com/t5/nexus-dashboard/how-can-i-edit-or-remove-pending-config-from-ndfc/td-p/5125517 |
| S24 | Juniper Apstra 6.1, *Uncommitted* (snippet): https://www.juniper.net/documentation/us/en/software/apstra6.1/apstra-user-guide/topics/concept/uncommitted.html ; *Time Voyager* (snippet): https://www.juniper.net/documentation/us/en/software/apstra6.2/apstra-user-guide/topics/concept/time-voyager.html |
| S25 | Juniper Apstra 6.2, *Devices qualified* (snippet): https://www.juniper.net/documentation/us/en/software/apstra6.2/apstra-user-guide/topics/topic-map/devices-qualified.html |
| S26 | Arista, *Using the Change Control module* (snippet): https://arista.com/cg-cv/cv-using-the-change-control-module ; Arista lab guide (snippet): https://labguides.testdrive.arista.com/2025.1/cloudvision_portal/cvp_adv_cc/ |
| S27 | Batfish, *Introduction to forwarding change validation* (page read): https://batfish.readthedocs.io/en/latest/notebooks/linked/introduction-to-forwarding-change-validation.html |
| S28 | Batfish, *Supported devices* (page read): https://batfish.readthedocs.io/en/latest/supported_devices.html |
| S29 | Batfish, *Topology* notebook (page read): https://batfish.readthedocs.io/en/latest/notebooks/topology.html |
| S30 | Batfish GitHub issue on trunk membership (title/snippet only): https://www.github.com/batfish/batfish/issues/8926 |
| S31 | Tufin TOS knowledge centre, *Path Analysis* (snippet): https://forum.tufin.com/support/kc/tos5/Content/Suite/7781.htm |
| S32 | AlgoSec TechDocs A33.20, *Troubleshoot traffic simulation queries* (snippet): https://techdocs.algosec.com/en/asms/a33.20/asms-help/content/afa-admin/troubleshooting-traffic-simulation.htm |
| S33 | SolarWinds NCM, *Set up config change approval* (snippet): https://documentation.solarwinds.com/en/success_center/ncm/content/ncm-setting-up-config-change-approval.htm |
| S34 | SoftwareReviews, *Technical overview of BackBox* (snippet): https://www.softwarereviews.com/research/pioneering-network-automation-and-infrastructure-integrity-a-technical-overview-of-backbox |
| S35 | NetBox Labs, *NetBox Assurance* (snippet): https://netboxlabs.com/docs/assurance/ |
| S36 | PCI DSS v4.0.1 requirement 6.5.1 text, via WithPCI (page read): https://withpci.pages.dev/requirements/6/6.5/6.5.1 |
| S37 | PCI DSS v4.0.1 requirement 6.5.2, via WithPCI (snippet): https://withpci.pages.dev/requirements/6/6.5/6.5.2 |
| S38 | NIST SP 800-53 r5 CM-4(2), via CSF Tools (page read): https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-4/cm-4-2/ |
| S39 | NIST SP 800-53 r5 CM-3(2), via CSF Tools (page read): https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-3/cm-3-2/ |
| S40 | AWS Well-Architected, *Change enablement in ITIL 4* (snippet): https://docs.aws.amazon.com/it_it/wellarchitected/latest/change-enablement-in-the-cloud/change-enablement-in-itil4.html ; ITSM.tools, *Change enablement in ITIL 4* (snippet): https://itsm.tools/change-enablement/ |
| S41 | DISA STIG Cisco IOS Switch L2S, V-220646 native VLAN (snippet): https://trial.stigviewer.com/stigs/cisco_ios_switch_l2s/2024-06-06/finding/V-220646 ; V-220640 (snippet): https://www.stigviewer.com/stigs/cisco_ios_switch_l2s/2024-06-06/finding/V-220640 |
| S42 | Cisco Community, *The switchport trunk allowed vlan command* (snippet): https://community.cisco.com/t5/switching/the-switch-port-trunk-allowed-vlan-command/m-p/4868443 |
| S43 | Cisco Community, *VTP client and revision numbers* (snippet): https://community.cisco.com/t5/other-network-architecture/vtp-client-and-revision-numbers/m-p/4139867 |
| S44 | Cisco, *Troubleshoot vPC inconsistency issues* (snippet): https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/nx-os-software/217989-troubleshoot-vpc-inconsistency-issues-on.html |
| S45 | Cisco, *Nexus 5000 vPC operations* (snippet): https://www.cisco.com/en/US/docs/switches/datacenter/nexus5000/sw/operations/n5k_vpc_ops.html |
| S46 | Cisco DevNet, NX-API REST *Configuring checkpoints and rollback* (snippet): https://developer.cisco.com/docs/cisco-nexus-3000-and-9000-series-nx-api-rest-sdk-user-guide-and-api-reference/latest/configuring-checkpoints-and-rollback |
| S47 | Cisco Live NX-OS DevOps lab, *Configuration session* (snippet): https://nxos-devops.ciscolive.com/lab/pod1/config-session/overview |
| S48 | Cisco Community, *Config revert command?* (snippet): https://community.cisco.com/t5/routing/config-revert-command/td-p/3371872 ; *Revert timer will not complete* (snippet): https://community.cisco.com/t5/routing/revert-timer-will-not-complete-and-leaves-a-configuration-lock/td-p/3824757 |
| S49 | NVIDIA Onyx 3.10.4006 user manual, *VLANs* (snippet): https://docs.nvidia.com/networking/display/onyxv3104006/VLANs ; Onyx 3.10.4206 *MLAG* (snippet): https://docs.nvidia.com/networking/display/Onyxv3104206/MLAG |
| S50 | MikroTik, *Bridge VLAN table* (snippet): https://help.mikrotik.com/docs/spaces/ROS/pages/28606465/Bridge%20VLAN%20Table ; MikroTik forum, *Locked out due to VLAN filtering* (snippet): https://forum.mikrotik.com/t/locked-out-due-to-vlan-filtering/150694 |
| S51 | Fortinet FortiOS 7.6.4 admin guide, *Workspace mode* (snippet): https://docs.fortinet.com/document/fortigate/7.6.4/administration-guide/530847 ; Fortinet community, *Workspace mode commit, abort and timeout* (snippet): https://community.fortinet.com/fortigate-3/technical-tip-fortigate-workspace-mode-commit-abort-and-timeout-behavior-226126 |
| S52 | Cisco, *ASA TCP state bypass configuration* (snippet): https://www.cisco.com/c/en/us/support/docs/security/asa-5500-x-series-next-generation-firewalls/118995-configure-asa-00.html ; Cisco, *Troubleshoot FTD asymmetric routing* (snippet): https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-threat-defense/226543-troubleshoot-ftd-asymmetric-routing.html |
| S53 | networktocode, *ntc-templates* (snippet): https://github.com/networktocode/ntc-templates |
| S54 | Cisco DevNet, *pyATS device output parsing* (snippet): https://developer.cisco.com/docs/pyats/parsing-device-output/ |
| S55 | PyPI, *ciscoconfparse2* (snippet, GPLv3): https://pypi.org/project/ciscoconfparse2/ |
| S56 | WWT, *Network digital twin tools comparison* (snippet): https://www.wwt.com/blog/network-digital-twin-tools-comparison ; IP Fabric, *Maximizing network digital twins with assurance* (snippet): https://ipfabric.io/blog/maximizing-network-digital-twins-with-assurance/ |
