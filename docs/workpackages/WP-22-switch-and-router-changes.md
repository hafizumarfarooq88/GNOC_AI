# WP-22 — Portal Phase 3c: switch and router changes (VLANs, trunks, ports, routes), plan only

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 3c (added 2026-12-02) |
| Status | **Final plan, WORKFLOW step 5 done (2026-12-31).** Step 4 plan amended with Antigravity's final review (see [Step 5 review](#step-5-review-antigravitys-changes)). Next: step 6 (summary to Hafiz) |
| Inputs | [BRIEF](../research/wp-22-switch-router-changes/BRIEF.md), [Claude research](../research/wp-22-switch-router-changes/claude-research.md), [Antigravity research](../research/wp-22-switch-router-changes/agy-research.md), [Claude plan](../research/wp-22-switch-router-changes/claude-plan.md), [Antigravity plan](../research/wp-22-switch-router-changes/agy-plan.md), [Antigravity final review](../research/wp-22-switch-router-changes/agy-final-review.md), and the code cited below |
| Depends on | WP-20 merged (stored configs, `l2-l3-state` show outputs, driver layer, fan-out runner). WP-12 is **not** a build dependency: see the scope decision |
| Planned by | Claude (final plan, from both agents' research and plans) |
| Built by | **Antigravity, every task (T1–T23 in Release 1, with T17 split into T17a and T17b, so 24 PRs; T24–T32 in Release 1.1)** |
| Audited by | Claude, against `docs/qa/QA_AUDIT.md`; Claude fixes code errors and bugs |
| Escalated to Claude | None |
| Exit gate | **T23 lab gate on PNETLab, run by Antigravity and re-run independently by Claude**; two GNOC engineers sign the result check |
| Release | 1 (live 2027-01-29) for the scope marked R1; 1.1 (February 2027) for R1.1 |
| Changes devices | **No.** GAI reads devices (show commands through the WP-20 read-only guard) and plans. An engineer applies the commands by hand. Automated apply is Phase 7 (WP-17) |

Evidence key: **[code: path:line]** = read in this repository on 2026-12-31. **UNVERIFIED** = not
confirmed; the task named next to it must confirm it. Facts reported only by Antigravity's research
(whose citations are search-redirect links) are treated as UNVERIFIED unless confirmed here.

## Why

GAI is end-to-end network automation, not a firewall tool. A firewall rule alone often does not
open a flow: the VLAN must exist on every switch on the path, be allowed on both ends of every
trunk, the server port must be in the right mode with the right VLAN, and routes must exist on the
devices that need them, and only on those. Engineers check this by hand today. Requesters also ask
for switch and router changes directly, in an email body or an attached Word or Excel file, with no
fixed form.

GAI today has none of this. Every driver declares only `{"show", "backup"}`
[code: gai/drivers/registry.py:61-78]; the FCR device picker selects firewalls only and ignores the
switches and routers on the path [code: gai/fcr/devices.py:61-63]; the intake contract refuses a
request without a flow [code: gai/fcr/intake.py:175-176].

What a top-1% product does, and what GAI will do better for a GNOC team (both research reports):
IP Fabric and Forward Networks analyse L2/L3 paths on snapshots but do not write the change;
NetBrain and Itential run live checks but need heavy engineering; Tufin and AlgoSec are weak on
pure L2. **No product takes an unstructured Word or Excel request, checks every hop with quoted
evidence on fresh state, writes the minimum per-device commands with back-out, proves the plan on
a copy of the model, and proves the result on the devices after a manual apply, inside the same
hashed plan and approval as the firewall rule.** That is WP-22.

## What this work package delivers

1. **One request model for every change type.** An FCR holds flow items (as today) and new change
   items: `vlan_create`, `vlan_remove`, `trunk_vlan_add`, `trunk_vlan_remove`, `port_mode_set`,
   `static_route_add`, `static_route_remove`. Every source (typed, Word, Excel, Jira, later email)
   produces the same rows through the one intake contract.
2. **An editable change table** on the FCR page, filled by hand or from an uploaded Word or Excel
   file, with a downloadable Excel template. Every row starts *unconfirmed*; only confirmed rows are
   planned. Rows GAI could not read are shown raw, never guessed.
3. **Fresh state.** Before a check or plan, GAI re-reads the path devices (running config and the
   `l2-l3-state` show commands) through the WP-20 read-only runner; state older than 4 hours makes
   a verdict *unknown* unless an engineer overrides with a reason (audited).
4. **Host locator and topology**: NetBox first, then ARP and MAC tables, collapsing port-channels
   and NX-OS vPC pairs; VRF-aware; FHRP-aware.
5. **L2 path check for every flow**: per hop, *ok*, *needs change* or *unknown*, each with the
   quoted config or show line, its source and hash. *Unknown* is never shown as OK.
6. **Switch change planner** for IOS/IOS-XE and NX-OS (vPC-aware) with 18 safety rules, each a guard
   test; commands, back-out, pre-checks and post-checks per device, in a safe order; a simulated
   re-check and a "nothing else changed" check before the plan is shown.
7. **Route analysis**: for a destination and VRF, every device on the forward and return paths gets
   one line: needs a route (with the proposed next hop), routes correctly via X, or not on the path;
   ECMP branches, FHRP members and asymmetric firewall paths checked. Rendering the route line for
   the single-gap case ships if merged by 20 January (line B).
8. **One hashed plan and implementation pack**: switch and route steps live inside the canonical
   plan (`gai.plans`, one `plan_sha256`), with a deterministic impact summary, so one approval
   covers the firewall rule, VLANs, trunks, ports and routes together.
9. **Post-check after the manual apply**: fresh collection, every check re-run, config diff limited
   to the planned lines (anything else is named), running equals startup, vPC consistency.
10. **A vendor module contract** so FortiOS and RouterOS are new packages, not a rewrite.

Release 1.1 (February 2027) adds Onyx (with MLAG), FTD routes from the FMC export, the multi-gap
route planner, the Batfish cross-check, email-body intake with the optional agent hook, hygiene
checks, and the open driver layer for non-Cisco vendors.

## Platforms

| Platform | Release 1 | Release 1.1 | Later |
| --- | --- | --- | --- |
| Cisco IOS / IOS-XE (Catalyst, ISR/ASR) | Parse, L2 check, switch plan, route analysis (+ route line, line B) | Multi-gap route planner, Batfish cross-check | Automated apply (WP-17) |
| Cisco NX-OS (incl. vPC) | Same as IOS, plus vPC pair rules | Same as IOS | Automated apply |
| Cisco ASA | Gateway (sub-interfaces, `nameif`), ARP, routes, failover pair; route analysis hop (+ route line, line B) | Multi-gap route lines, Batfish | Apply through the existing ASA path |
| Cisco FTD / FMC | Hop shown as *unknown: not modelled in Release 1* | Interfaces and routes from the FMC policy export; route steps as FMC screen steps | FMC API write (WP-16/17) |
| NVIDIA / Mellanox Onyx | Hop shown as *unknown: not modelled in Release 1* | Parsers (own TextFSM templates), L2 check, planner with `allowed-vlan add/remove`, MLAG/IPL rules | Apply |
| Fortinet FortiOS, MikroTik RouterOS | Vendor contract proves they fit (dummy vendor test) | Open driver layer (T30) | Vendor packages |
| Cumulus | Unsupported, as in WP-20 | — | — |

Onyx and FTD move to Release 1.1 because ntc-templates 9.3.0 has no Onyx template at all (checked:
the installed template list has no `mlnx`, `mellanox` or `onyx` file), the Onyx lab image may not
exist [code: docs/qa/lab/WP-20-T12-checklist.md:47-52], and no code parses the FMC export into
interfaces and routes today. A hop on either platform in Release 1 is *unknown* with that reason,
never OK.

## Schedule and the scope decision for the product owner

Today is 31 December 2026; Release 1 is live on Friday 29 January 2027.

**What the evidence says about pace.** WP-20's eleven build PRs merged on 2 and 3 December
(`git log --merges`), so Antigravity builds fast. The slow parts were the lab gate (the WP-20 T12
checklist is still open four weeks later) and the fixes after real use (PRs #55 to #61). WP-22 is
logic-heavy (path walks, planner, safety rules), so Claude's audit depth and real-device fixtures,
not typing speed, set the pace. Release 1 is **38 agent-days in 24 PRs** (the step 4 plan had
32.5 days of task estimates in 23 PRs; Antigravity's step 5 review added 5 days of real fixes and
splitting T17 added half a day). With **three Antigravity streams** (stream 1, stream 2, and the
lab stream, which builds between its two lab sessions) the critical path is **16 days (2 to 17
January)**, leaving **two days of slack** before the 20 January freeze. With only two streams the
same work would end on 20 January with no slack, so the third stream is part of the plan, not an
option. Claude audits up to three PRs at a time (parallel audit subagents).

**WP-12 (portal approvals) is not built** (no approval routes exist under `gai/api/routes/`), and
no code writes `gai.plans` today (only `gai/api/read_store.py` reads it). Both WP-22 and WP-12 were
in the Release 1 scope agreed on 2026-11-15.

### The decision (plain words, for Hafiz)

> WP-22 and WP-12 together are too much to finish safely by 29 January with one team. Pick one:
>
> **A. Both.** Build WP-22 and the core of WP-12 (review and final approval in the portal,
> scheduling, implementation status) at the same time, from 4 January. WP-22 alone now needs three
> build streams, so A means a fourth stream for WP-12.
> On 29 January engineers approve switch, router and firewall plans in the portal.
> Risk: Claude must check about 31 pull requests and two lab gates in three weeks, with no slack;
> if anything slips, both slip, and the lab week is shared.
>
> **B. WP-22 first, portal approvals in February.** Build WP-22 only. On 29 January engineers get
> the switch and router checks, plans and post-checks in the portal, and approve the plan **by email
> as today**, quoting the plan's fingerprint (its sha256, printed on every pack). GAI checks that the
> approval email attached to the request quotes that fingerprint and says so in the post-check.
> Portal approvals (WP-12) follow in February with Release 1.1.
> Risk: approvals stay outside GAI for about four more weeks.

**Recommendation: B.** The safety rules and the lab gate are what make engineers trust the module.
After Antigravity's review WP-22 is five days bigger; B still keeps two days of slack (with three
build streams), while A has none. Email approval is what the team does today, and the pack's printed
sha256 binds the email to the exact plan. The safety rules are not cut in either option.

### Calendar (option B; option A adds a fourth stream for WP-12 with the same dates)

| Date | What |
| --- | --- |
| 31 Dec | Step 5 done: Antigravity's final review merged into this plan |
| 1 Jan | Step 6: summary to Hafiz; A or B |
| 2–3 Jan | T1 lab capture (lab stream); T2, T3 (stream 2); T4, T7 (stream 1) |
| 4–6 Jan | T9 (stream 1); T10, T5 (stream 2); T8, T17a (lab stream) |
| by 9 Jan | T2–T10 and T17a merged (model, intake, parsers, plan writer) |
| by 10 Jan | T11 (stream 1); T6, T12 (stream 2); T19 (lab stream) |
| **14 Jan** | **Cut checkpoint 1:** if T13 (L2 path check) is not merged, T15 (route analysis) moves to Release 1.1. Plan: T13 merged 10 Jan, T14 13 Jan, T15 12 Jan |
| by 17 Jan | T16 (line B), T17b, T18, T20 merged; critical path ends |
| 18–19 Jan | Slack (two days); T21, T22 finish (streams 2 and 3) |
| **20 Jan** | **Cut checkpoint 2 and freeze:** T16 (line B) ships only if merged; after today, fixes only |
| 20–24 Jan | T23 lab gate (Antigravity runs, Claude re-runs independently); WORKFLOW step 9 (Antigravity security scans and pen test of the WP-22 surface) and step 10 (Claude security review) in parallel |
| 25–27 Jan | Fixes, re-run of failed scenarios, two-engineer result check |
| 28 Jan | Go/no-go: each feature's mode set from the lab result (see Rollout) |
| 29 Jan | Live |

## Order and dependencies

```
Lab stream:  T1 (lab capture + fixtures, 2–3 Jan) ─ T8 (IOS/IOS-XE, after T7) ─ T17a (plan writer, after T3)
                 │ (fixtures feed T8–T10)          ─ T19 (portal: change table, after T6)
                 │                                 ─ T16 (route line, line B) ─ T20 (portal: checks, plans) ─ T22 (docs) ... T23 (lab gate)
Stream 1:    T4 (items, VLAN sets, input safety, guards) ─ T7 (model + vendor contract) ─ T9 (NX-OS + vPC)
             T8, T9, T10 ─ T11 (topology + host locator) ─ T13 (L2 path check) ─ T14 (switch planner)
             T14 + T15 + T17a ─ T17b (network plan record, impact, pack, drift matching) ─ T18 (post-check + its screen)
Stream 2:    T2 (migration A) ─ T3 (migration B) ─ T10 (ASA) ─ T5 (upload safety, tables, template) ─ T6 (API, intake)
             T3 + T11 ─ T12 (refresh, state age) ─ T15 (route analysis)
             T21 (observability) after T18
```

Critical path: T4 (1) → T7 (1) → T9 (2) → T11 (2) → T13 (2.5) → T14 (3.5) → T17b (1.5) → T18 (2.5)
= **16 agent-days (2 to 17 January)**. T20 (1.5 days) runs beside T18 because the post-check screen
moved into T18. Splitting T17 took the canonical writer (T17a) off the critical path: it needs only
T3. Slack to the 20 January freeze: two days. Stream 2 has about four free days after T15, which
absorb audit fixes from the other streams.
Migrations are numbered at merge time (`<next>`): each migration PR rebases on `main` before merge,
and G7 fails on two Alembic heads. No fixed number is reserved, so a parallel WP-12 stream cannot
collide.

---

## Design

### Layers

```
intake: change table, Word/Excel, template      (gai/netchange/items.py, tables.py, template.py)
   │ confirmed rows in gai.change_items
state: stored running config + l2-l3-state outputs (WP-20), refreshed at plan time   (gai/netstate/refresh.py)
   │ NetState per device (vendor-neutral, every fact with Evidence)      (gai/vendors/<vendor>/parse.py)
topology + host locator: NetBox cables, CDP/LLDP, LAG and vPC collapse    (gai/netstate/topology.py, locate.py)
checks: L2 path, route analysis → ok / needs_change / unknown per hop     (gai/netchange/l2path.py, routepath.py)
planner: render → simulate → differential check                           (gai/netchange/switch_plan.py, simulate.py, differential.py)
plan record: gai.plans + gai.plan_changes, one plan_sha256 → pack → manual apply → post-check
```

Vendor-specific code lives only in `gai/vendors/<vendor>/`. `gai/netstate/` and `gai/netchange/`
never import a vendor module directly and never import Netmiko, paramiko or `gai.drivers` (AST
guard, T4); the only bridge to devices is `gai/netstate/refresh.py`, which may import
`gai.backups.runner` and exactly one driver module, `gai.drivers.readonly` (by that full name, for
`check()`), so it can check the per-VRF ARP commands it generates before handing them to the runner.
`gai.drivers.readonly` imports only `re` [code: gai/drivers/readonly.py:6-8], so it opens no
transport; the runner checks every command again before sending it
[code: gai/backups/runner.py:50-51, 1378]. Importing the `gai.drivers` package itself,
`gai.drivers.ssh`, `gai.drivers.registry`, `create_driver`, `BaseSshDriver`, Netmiko or paramiko
stays refused everywhere in the new packages (step 5, item 5). `gai/api` may not import
`gai.drivers` (existing guard [code: tests/guards/test_drivers_readonly.py:7-8]), so every refresh
runs in the worker.

Every script the worker runs must be registered in the code-defined allowlist with its parser
[code: gai/worker/allowlist.py:37-47, 193-216]; each WP-22 task that adds a worker-dispatched script
registers it in the same PR (rule G-8).

### Vendor module contract

Each vendor is a package `gai/vendors/<vendor>/`, registered through the entry-point group
`gai.vendors` in `pyproject.toml` and loaded with `importlib.metadata.entry_points`.

```python
class VendorModule(Protocol):
    vendor_id: str                                  # "ios", "nxos", "asa"; later "onyx", "fortios", "routeros"
    platforms: frozenset[str]                       # driver platform ids, e.g. {"ios", "iosxe"}
    capabilities: frozenset[VendorCapability]       # "parse", "l2_check", "switch_plan", "route_check", "route_plan"
    item_kinds: frozenset[ChangeItemKind]           # what the planner may render for it
    def command_set(self, name: str) -> list[str]: ...
    def parse(self, inputs: StateInputs) -> NetState: ...
    def render(self, step: PlannedStep, state: NetState) -> DeviceCommands: ...
    def apply_to_model(self, step: PlannedStep, state: NetState) -> NetState: ...
    def rules(self) -> list[SafetyRule]: ...
    def reserved_vlans(self, state: NetState) -> VlanSet: ...
```

- The model's `L2Membership(port, vlan, tagged | untagged)` expresses Cisco switchport membership,
  FortiOS VLAN interfaces and the RouterOS bridge VLAN table with PVID (T7 proves it with three
  fixture states).
- Scripts are platform-neutral (`device-*`, `fcr-*`), so a new vendor needs no new script and no
  change to the script-name guard [code: tests/guards/test_scripts.py:18-22].
- **What still needs a core change, and when it is fixed.** The driver layer is closed:
  `PlatformId` and `DetectedOsId` are fixed `Literal`s [code: gai/drivers/base.py:27-28], the
  read-only guard has a fixed platform set and a `show `/`dir ` prefix rule
  [code: gai/drivers/readonly.py:10, 67-78], and the SQL twin mirrors it. Opening it is
  security-critical and no new vendor arrives in Release 1, so it is **T30 in Release 1.1**, before
  the first non-Cisco vendor: read rules become rows shared by Python and SQL, OS detection becomes
  a registry, and a vendor package may ship its driver class, Netmiko type and paging commands.

### Parsers (licences checked)

| Need | Tool | Licence and status |
| --- | --- | --- |
| Show outputs with an existing template | ntc-templates 9.3.0 + TextFSM 2.1.0 | Apache-2.0; already installed as Netmiko dependencies (`pip show`); T4 pins both in `pyproject.toml` |
| Show outputs without a template: IOS and NX-OS `show interfaces trunk` / `show interface trunk`, NX-OS `show spanning-tree`, `show vpc consistency-parameters global`, ASA `show nameif` | GAI-owned TextFSM templates in `gai/vendors/<vendor>/templates/`, each with a sanitised lab fixture | GAI's own |
| Running config | Own section-tree parser per vendor (indent and `!` sections), reusing the section idea in `gai/configstore/diff.py` | GAI's own |
| Excel | `openpyxl==3.1.5` + `defusedxml==0.7.1` | MIT; PSF. openpyxl is in the venv but **not declared** in `pyproject.toml` today; defusedxml is not installed. openpyxl's docs say it does not guard against billion-laughs attacks unless defusedxml is installed |
| Word | `python-docx==1.2.0` | MIT; already pinned [code: pyproject.toml:20] |
| Not used | ttp (MIT), hier_config (MIT), Genie, ciscoconfparse2 (GPLv3) | See final decision FD-4 |

Commands chosen to match existing templates: NX-OS `show hsrp all` (template exists; there is none
for `show hsrp brief`) and `show ip arp detail vrf all` (template
`cisco_nxos_show_ip_arp_detail_vrf_all.textfsm` exists).

Rules: a parse failure marks only the facts that need that output *unknown* and increments
`gai_netstate_parse_failures_total`. Every fact carries `Evidence(source_kind, config_version_id |
show_output_id | artifact_id, line_no, text, sha256)`. Parsers read the **masked** config, so no
secret reaches the model, the UI or the evidence.

### Topology and host locator

- Links: NetBox cables first, CDP/LLDP second; a disagreement is a drift row, and each check says
  which source it used.
- Port-channel members collapse into one logical link (`kind='lag'`). A vPC port-channel on two
  NX-OS peers is **one logical link to a pair** (`kind='vpc'`, `logical_group='vpc:<domain>:<id>'`);
  the peer-link is `kind='peer_link'`. A host dual-homed by vPC resolves to both edge interfaces.
- Host locator: (1) NetBox IP on a device interface; (2) gateway = SVI, router 802.1Q
  sub-interface (IOS/IOS-XE `encapsulation dot1Q <vlan>`, NX-OS `encapsulation dot1q <vlan>`, ASA
  `vlan <n>`), or FHRP group holding the IP **in the right VRF**; (3) ARP read on **every** FHRP member; (4) MAC walk across
  trunks and LAGs to the edge; a MAC on a trunk, LAG, peer-link or IPL is never the edge;
  (5) not in ARP (new server): `subnet_only`; the check covers every access switch carrying the
  VLAN and says so; never OK on its own.
- IOS has no all-VRF ARP command in the seeded set; the refresh runs `show ip arp vrf <name>` per VRF
  found in the config (each through `readonly.check`) and stores the outputs as run artifacts with
  sha256. T1 checks on the lab image whether an all-VRF form exists.

### L2 path check

Per flow and endpoint: locate, then walk the shortest STP-forwarding path to the gateway (or to the
other edge in the same VLAN), skipping and naming links STP blocks for that VLAN, treating a vPC
link as reaching both peers. Per hop, each with its evidence line:

1. VLAN exists and is active (VTP mode and domain noted).
2. VLAN allowed on the outgoing trunk **and** the neighbour's incoming trunk, and "allowed and
   active" (not pruned).
3. Edge port in access mode on that VLAN, or trunk with the VLAN allowed; native and voice VLAN noted.
4. Gateway SVI or 802.1Q sub-interface exists, is up, holds the subnet, on every FHRP member.
5. vPC: VLAN on both peers' member port-channels and on the peer-link; consistency status read.
   **Pre-existing asymmetry** on a vPC port-channel or peer-link the flow crosses (allowed-VLAN
   sets differ between the two peers' running configs, `show vpc brief` reports the vPC
   inconsistent, or `show vpc consistency-parameters vlans` lists the VLAN as inconsistent or
   suspended) is reported as its own finding with both peers' lines, and SR-18 applies to any plan
   that touches it (step 5, item 7).
6. Native VLAN mismatch across a link: warning.
7. Policy routing (`ip policy route-map`) on a gateway interface: hop *unknown: policy routing not
   modelled*.

Verdict per flow: `ok`, `needs_change` (each missing piece becomes a proposed change item with one
click, from a mapping table in code with a test per row), or `unknown` with the reason.

### Switch change planner

Input: confirmed items or `needs_change` results. Output per device: ordered steps, commands,
back-out (exact inverse from the current lines), pre- and post-check commands, warnings, the
simulated re-check and the differential result. The 18 safety rules are in the section
[Safety rules and their guard tests](#safety-rules-and-their-guard-tests). Simulation applies the
steps to a copy of `NetState` with the vendor's `apply_to_model` and re-runs the item's check; a plan
whose re-check fails is never *ready*.

**Optional safety nets in the pack** (each verified on the lab images in T1 and T23; GAI never adds
configuration the engineer did not ask for):

- NX-OS: `checkpoint gai-fcr-<id>` before; `show diff rollback-patch checkpoint gai-fcr-<id>
  running-config` after (syntax matches Cisco's Nexus 9000 10.1(x) rollback guide, see Sources; T1
  confirms it on the lab image); alternative back-out `rollback running-config checkpoint
  gai-fcr-<id>` (atomic by default, same guide); `no checkpoint gai-fcr-<id>` after a passing
  post-check. The same guide allows at most ten named checkpoints, so the pack states the limit and
  always removes its own checkpoint.
- IOS/IOS-XE: `configure terminal revert timer <n>` and `configure confirm` **only** when the stored
  config already has an `archive` block (Cisco's IOS XE 16.6 guide: "You must configure a
  configuration archive before performing this procedure"); otherwise not offered. Field reports say the revert timer
  can fail to fire (Cisco Community threads listed in Sources), so the pack states that the back-out
  commands are the primary rollback.
- Every pack ends with `copy running-config startup-config` and the post-check.

### Route analysis (Release 1) and planner (Release 1.1)

- **T15, read-only analysis:** for a destination prefix and VRF, walk forward and return over the
  parsed RIBs (IOS `show ip route` and `vrf *`, NX-OS `show ip route vrf all`, ASA `show route`):
  longest-prefix match, **all ECMP next hops**, next hop resolved per VRF; stop on no match, a
  default leading away from the anchor, or a loop. The anchor is the device where the destination is
  connected, or the NetBox prefix's site when it is not configured yet. Every device on either path
  gets one line: `needs_route (proposed next hop X)`, `routes_correctly via X`, `not_on_path`, or
  `unknown (reason)`. Live RIBs, not configs, so routes learned from peers outside GAI's inventory
  count. Warnings: different stateful firewalls forward and back (an HA pair counts once) → **not
  ready**; FHRP members disagree on the route (standby parity); `redistribute static` without a
  route-map; overlapping more- or less-specific routes; floating static; recursive next hop.
- **T16 (line B), single-gap rendering:** exactly one device needs a route and the next hop is
  directly connected: render the line for IOS/IOS-XE, NX-OS (under `vrf context`) or ASA, add it to a
  copy of the RIB and re-walk both directions.
- **T25 (R1.1):** several gaps, anchor-based; prefer one route where statics are already
  redistributed (show both options); `tag` with redistribution; removal impact.
- **T26 (R1.1) Batfish:** second opinion for L3 on IOS/IOS-XE/NX-OS/ASA (differential reachability
  on the stored configs plus planned lines); a disagreement shows both answers. Never used for L2;
  Onyx hops "not cross-checked".

### The plan record (one hash for the whole request)

No code writes `gai.plans` today, and a plan row needs an intent row (`intent_id NOT NULL`)
[code: db/migrations/versions/0001_initial_schema.py:165-184]; every FCR gets one from intake
[code: gai/fcr/intake.py:187-199, 312]. T17a creates the **shared canonical plan writer**
`gai/plans/canonical.py`: a Pydantic model with named sections, canonical JSON (sorted keys, no
timestamps), `plan_sha256`, and the writer for `gai.plans` and `gai.plan_changes`. WP-22 fills the
`network` section (per-device steps, commands, back-out, checks, warnings, safety nets, impact,
state ages and evidence hashes). WP-12 T12 adds the `firewall` section, impact and back-out to the
same writer, so one `plan_sha256` and one approval cover the whole request; approvals already bind
to `(plan_id, plan_sha256)` [code: db/migrations/versions/0001_initial_schema.py:204-214]. The pack is
also stored as run artifacts, which the drift matcher already reads
[code: gai/configstore/drift.py:37-48].

**Writing the plan (step 5, item 1).** `gai_worker` has no privilege on `gai.plans` or
`gai.plan_changes` today: migration 0006 revokes everything and grants only the idempotency and
audit tables [code: db/migrations/versions/0006_worker_role_grants.py:51-55], and no later migration
grants them. The repository's pattern is a narrow `SECURITY DEFINER` helper instead of table grants
[code: db/migrations/versions/0011_actions_and_email_meta.py:32;
db/migrations/versions/0015_configstore_worker_helpers.py:580-600]. Migration B therefore adds
`gai.worker_write_plan(p_fcr_id, p_plan jsonb, p_plan_sha256, p_changes jsonb, p_run_id)`, granted to
`gai_worker` only, which in one transaction: takes the FCR's intent, sets `version = max + 1`, inserts
the plan as `draft`, inserts its `plan_changes`, moves it to `proposed`, moves the FCR's previous
`proposed` plan to `superseded`, and writes one audit row. The order matters: `plan_changes_freeze`
refuses an insert unless the parent plan is `draft`, and `plans_guard` allows only the listed status
moves [code: db/migrations/versions/0003_approval_integrity.py:33-91]. WP-12 reuses the same helper.

**Matching applied lines to the FCR (step 5, item 4).** Two defects in the WP-20 drift matcher
would mark planned switch lines wrongly, both reproduced on 2026-12-31 with
`match_changed_lines_to_fcrs`:
- *Loose matching.* `vlan (\d+)` makes a bare number such as `120` an "object name"
  [code: gai/configstore/drift.py:31], and any changed line holding that number as a separate token
  then matches: `description rack 120` and a static route with distance `120` were attributed to
  the FCR. The corpus check is a substring test on the whole artifact collapsed to one line
  [code: gai/configstore/drift.py:125, 141, 151], so a planned `switchport trunk allowed vlan
  add 120` also matched a changed `switchport trunk allowed vlan add 12`. (Antigravity's example of
  an address octet does not match, because the pattern excludes a neighbouring dot.) T17b makes
  network payloads match by **exact (section, line) pairs** (the interface or `vlan` section from
  the diff's section map [code: gai/configstore/diff.py:93-131] and the whole collapsed line),
  never by substring or bare number; numeric-only tokens stop being object names for every payload.
- *Time window.* Plan changes are read only when `plans.updated_at` falls between the previous
  collection minus 24 hours and the current one [code: gai/configstore/drift.py:245-253;
  db/migrations/versions/0015_configstore_worker_helpers.py:411-427]. With the 4-hourly collection,
  a plan made on Monday and applied on Wednesday is outside the window and its lines become
  unexpected drift. Migration B replaces `gai.worker_fcr_changes_for_device` (a new migration, 0015
  untouched) so that `switch_cli_block` and `route_cli_block` rows of `proposed` or `approved` plans
  younger than `netchange.plan_match_days` (default 14) are always candidates; firewall change types
  keep today's window. A passing post-check also records a `linked_fcr` drift resolution for the
  lines it verified, through the existing `gai.worker_resolve_drift`.

### Intake

- **Change table** per FCR. Rows come from typing, a Word table or an Excel sheet (R1), the email
  body (R1.1). Header synonyms in `gai/netchange/table_headers.toml` (switch / device / hostname; ip;
  port / interface; vlan / vlans / tag; mode; action; native vlan; destination / subnet; next hop /
  gateway; vrf; current config; note). Action words map to kinds through a table in code; anything
  else is `not_understood` with the raw cells shown as text.
- **Excel template** generated from the item models (data-validation lists, example rows with
  RFC 5737 values such as `198.51.100.0/24` via `192.0.2.1`); re-importing it unchanged gives exactly
  the example rows. The file is generated by `scripts/fcr-change-table-template-export.py` and
  committed as a package asset (`gai/netchange/assets/change-table-template.xlsx`); the API serves
  the stored bytes and never imports `openpyxl` (step 5, item 3). A test regenerates the template
  and compares its *content* (headers, validation lists, example rows) with the committed file, so
  it cannot drift from the item models; a byte comparison would be flaky because XLSX files carry
  ZIP timestamps.
- **File safety:** the API checks the bytes (extending `gai/fcr/upload_check.py`, which already
  checks `.docx` size, ZIP structure, macros, external relationships and entity declarations
  [code: gai/fcr/upload_check.py:65-140]) and stores the file; **parsing runs in a worker job** that
  calls `scripts/fcr-change-items-import.py`, never in the API process. Limits: `.xlsx` and `.docx`
  only (`.xls`, `.doc`, `.xlsm` refused); ≤ 10 MB; ZIP members checked before opening (total
  uncompressed ≤ 50 MB, ratio ≤ 100); no `vbaProject.bin`, no external links; ≤ 20 sheets and ≤ 2,000
  data rows; `load_workbook(read_only=True, data_only=True)` so formulas are never evaluated (a
  formula cell without a cached value is `not_understood`). Every exported cell whose value, after
  leading spaces, tabs and line breaks are stripped, starts with `=`, `+`, `-`, `@`, tab or carriage
  return is prefixed with `'`. On import such a cell is kept as plain text, never trusted: it fails
  typed validation and is shown raw. Every `.rels` member, including
  `xl/worksheets/_rels/*.rels` (hyperlinks) and `xl/externalLinks/`, is checked, and any
  `TargetMode="External"` refuses the file (the `.docx` check already scans every `.rels` member
  [code: gai/fcr/upload_check.py:136-139]).
- **One intake path:** `FcrIntake` gains `change_items: list[ChangeItemIn]`, and its validator changes
  from "at least one flow" to "at least one flow **or** one change item"
  [code: gai/fcr/intake.py:175-176]. `gai.fcrs.source` gains `portal_form` and `excel_upload`
  (today `word_upload`, `inbox`, `jira` [code: db/migrations/versions/0008_runs_and_intake.py:222]).
  A portal form asks for summary, GCR and GNOC CR numbers (required by
  `fcrs_cr_numbers_req_chk` [code: db/migrations/versions/0008_runs_and_intake.py:266-270]) **and
  business reason and rule owner** (required for every non-Jira source by
  `fcrs_rule_metadata_req_chk` and by `FcrIntake` [code: db/migrations/versions/0008_runs_and_intake.py:271-279;
  gai/fcr/intake.py:160-164]), and opens an empty table. `excel_upload` rows carry the same service
  desk ticket and email subject as `word_upload` (a mirrored CHECK). The closed source lists in code
  grow in the same PR: `FcrSource` [code: gai/fcr/intake.py:22], the queue filter
  [code: gai/api/routes/fcrs.py:38], `FcrSummary.source` [code: gai/api/read_store.py:63], and the
  web types and labels [code: web/src/features/fcrs/SavedViews.ts:5, api.ts:21,
  FcrQueuePage.tsx:129, 598, verdicts.ts:148-158] (step 5, item 2).

### Portal screens

- Queue title **Change requests** with a *type* filter (firewall flow, VLAN, trunk, port, route).
- FCR page tabs: **Change table** (editable grid, row status as icon and word, live cell checks,
  Upload Word or Excel, Download Excel template, Confirm selected or all valid); **Network checks**
  (state-freshness banner with the oldest state age and a **Refresh state** button, per-flow L2 hop
  table with an evidence drawer showing the quoted line, source, hash and age, path drawing extending
  `web/src/features/fcrs/PathDiagram.tsx`, route lines per direction with ECMP branches);
  **Device plans** (warnings first, steps, commands, back-out, checks, copy buttons, simulated and
  differential results, impact level, the plan sha256 in large type); **Post-check** (button, result
  per device, unplanned changed lines).
- *Unknown* is grey with the word "Unknown" and the reason, never green. Nothing on these screens
  writes to a device.

### Data model and migrations (new revisions only)

**Migration A (T2): change items.**
- `gai.change_items`: id, fcr_id, item_no, kind CHECK (seven kinds), params jsonb (object),
  params_schema_version, source CHECK (`portal_form`, `word_table`, `excel_table`, `jira`,
  `email_agent`, `path_suggestion`), source_ref jsonb (file sha256, sheet or table, row), status
  CHECK (`unconfirmed`, `confirmed`, `not_understood`, `error`, `withdrawn`), raw_cells jsonb,
  error text, `uplink_reviewed bool NOT NULL DEFAULT false`, `uplink_review_reason text`
  (CHECK: reviewed needs a non-blank reason), confirmed_by, confirmed_at, row_version, created_by,
  created_at, updated_at; UNIQUE (fcr_id, item_no).
- Trigger: changing `kind` or `params` resets `status='unconfirmed'`, clears `confirmed_*` and
  `uplink_reviewed`.
- `gai.fcrs.source` CHECK extended with `portal_form`, `excel_upload`; new CHECK
  `fcrs_excel_upload_refs_chk` mirrors `fcrs_word_upload_refs_chk` (service desk ticket and email
  subject required for `excel_upload`).
- `SECURITY DEFINER` functions, each writing one hash-chained `audit_log` row with before and after:
  `gai.api_add_change_items`, `gai.api_update_change_item`, `gai.api_withdraw_change_item`,
  `gai.api_confirm_change_items` (only `unconfirmed` → `confirmed`),
  `gai.api_mark_uplink_reviewed` (reason required). **Optimistic locking (step 5, item 6):** update,
  withdraw, confirm and uplink-reviewed take the row's `expected_row_version` (confirm takes one per
  row) and raise a distinct error when it differs, which the API returns as 409; every successful
  write increments `row_version`.
- Grants: `gai_api` SELECT + EXECUTE on the functions, no direct INSERT/UPDATE/DELETE; `gai_worker`
  SELECT, INSERT (import job), UPDATE of status. `EXPECTED_GAI_API_TABLE_PRIVILEGES` in
  `tests/db/test_api_role.py` updated.

**Migration B (T3): state, topology, checks, plan change types, `l2-l3-state` v2, settings.**
- `gai.netstate_snapshots`: id, device_id, vendor_id, parser_version, config_version_id,
  show_output_ids bigint[], artifact_ids bigint[], oldest_input_at, state jsonb, state_sha256,
  parse_errors jsonb, built_at, run_id.
- `gai.topology_links`: id, topology_run_id, a_device_id, a_if, b_device_id, b_if, kind CHECK
  (`physical`, `lag`, `vpc`, `mlag`, `peer_link`), logical_group, source CHECK (`netbox_cable`,
  `cdp`, `lldp`, `derived`), evidence jsonb, seen_at.
- `gai.multichassis_pairs`: id, topology_run_id, kind (`vpc`, `mlag`), domain_id, device_a_id,
  device_b_id, peer_link_a, peer_link_b, role_a, role_b, evidence jsonb.
- View `gai.topology_drift` (CDP/LLDP links missing in NetBox, and the reverse).
- `gai.network_check_results`: id, fcr_id, change_item_id, flow_no, kind CHECK (`l2_path`,
  `route_path`, `postcheck`), plan_id, plan_sha256 (post-check), run_id, verdict CHECK (`ok`,
  `needs_change`, `unknown`, `pass`, `fail`), result jsonb, snapshot_ids bigint[],
  max_state_age_s, override_reason, override_by, created_at. Append-only (trigger refuses UPDATE
  and DELETE). CHECK `(override_reason IS NULL) = (override_by IS NULL)` and, when set,
  `btrim(override_reason) <> ''` (step 5, item 6). The worker writes `override_by` only from a
  principal the API checked for `fcr.review`.
- `gai.plan_changes.change_type` CHECK extended with `switch_cli_block`, `route_cli_block`
  (today a closed firewall list [code: db/migrations/versions/0001_initial_schema.py:187-202]).
  Trigger: a row of a network type may reference (in `payload.change_item_ids`) only `confirmed`
  items of the same FCR.
- **Freeze after planning (step 5, item 6):** a trigger on `gai.change_items` checks whether a
  non-final plan references the row. If the plan is `proposed`, an edit or withdrawal moves that plan
  to `superseded` in the same transaction (audited, and the API tells the user "plan N superseded;
  plan again"); if it is `approved`, the edit is refused. So an item can never change under a plan
  whose sha256 someone already quoted.
- `gai.worker_write_plan(...)`: see [The plan record](#the-plan-record-one-hash-for-the-whole-request);
  `SECURITY DEFINER`, `EXECUTE` granted to `gai_worker` only, revoked from `PUBLIC`. No direct table
  grant on `gai.plans` or `gai.plan_changes` to `gai_worker`.
- `gai.worker_fcr_changes_for_device` replaced (new migration; downgrade restores the 0015 body):
  network change types of `proposed` or `approved` plans younger than `netchange.plan_match_days`
  are always returned; firewall types keep today's window.
- **`l2-l3-state` v2** for `ios`, `iosxe`, `nxos`: new active version = current active commands ∪
  additions (so an admin's own additions are kept), inserted only if it adds something; the old
  version is deactivated; audit row written. The `l2-l3-state-4h` schedule row is **not** touched:
  it stores the IOS-XE set id [code: db/migrations/versions/0016_backup_schedules_and_api_writes.py:719-730],
  but the worker passes the set name [code: gai/worker/schedules.py:382-387,
  gai/worker/activities.py:677] and the runner resolves name + platform + active
  [code: gai/backups/runner.py:315-350], so every platform gets its own newest set. Additions
  (each must pass `gai.all_show_commands_allowed` and `gai.drivers.readonly.check`):
  - IOS/IOS-XE: `show interfaces switchport`, `show etherchannel summary`, `show spanning-tree`,
    `show standby brief`, `show vrrp brief`.
  - NX-OS: `show interface switchport`, `show port-channel summary`, `show vpc`, `show vpc brief`,
    `show vpc consistency-parameters global`, `show vpc consistency-parameters vlans` (named in
    Cisco's vPC troubleshooting guide, see Sources; feeds SR-18), `show spanning-tree`,
    `show hsrp all`, `show vrrp`, `show ip arp detail vrf all`.
  - ASA: none (the seeded set already has `show nameif`, `show arp`, `show route`, `show failover`).
  - Onyx and FTD: Release 1.1 (T24, T27).
- `gai.settings` rows (the table exists [code: db/migrations/versions/0001_initial_schema.py:299-305]):
  `netstate.max_state_age_h = 4`, `netchange.edge_port_max_macs = 5`,
  `netchange.plan_match_days = 14`, `netchange.l2.mode`, `netchange.route.mode` (each
  `off | shadow | on`, default `off`).
- Grants: `gai_api` SELECT on the new tables and view; `gai_worker` SELECT, INSERT. Test list updated.
- Downgrade: reactivates the previous command-set version and deactivates (never deletes) the new
  one when `show_outputs` reference it.

---

## Tasks — Release 1 (one pull request each; every task built by Antigravity)

Estimates are agent-days: one Antigravity build plus Claude's audit and fix cycle. "Line B" ships only
if merged by 20 January.

### T1 — Lab capture and fixture set (lab stream, 1 day)

**Role:** `network-lab-test-engineer`. **Files:** `tests/fixtures/netstate/{ios,iosxe,nxos,asa}/`
(sanitised with `tools/qa/sanitize_fixture.py`), `tests/lab/conftest.py`, `docs/qa/lab/WP-22-T1-capture.md`.
- On PNETLab: two IOS/IOS-XE access switches (IOSvL2), two NX-OSv 9000 as a vPC pair, one IOS router,
  the lab ASA; two VRFs; one HSRP pair. Back up every device first, restore after.
- Capture every `l2-l3-state` v2 command and the running config, in normal state and in seven variant
  states (VLAN missing, trunk one-sided, port-channel, STP-blocked link, one-sided vPC VLAN, static
  route missing, and the IOS router as gateway on an 802.1Q sub-interface `encapsulation dot1Q
  <vlan>` with `vrf forwarding`; plus an NX-OS L3 sub-interface if the image supports it).
- **vPC fallback (decided by the end of 3 January):** if vPC does not come up on NX-OSv 9000, the
  vPC fixtures for T9, T11, T13 and T14 are built from the single-switch NX-OSv captures plus
  vPC sections written from Cisco's command references, each marked `synthetic: true` in the
  manifest; T23 scenario 4 then runs on fixtures and the release notes say so.
- Record answers to the open questions: does vPC come up on NX-OSv 9000; what `show vpc
  consistency-parameters` reports for a one-sided allowed-VLAN change (Type-1, Type-2 or neither;
  Cisco's Nexus 5000 guide says Type-2, see Sources); is there an all-VRF ARP form on the IOS-XE image;
  does `show diff rollback-patch` behave as Cisco's guide documents; does the IOS revert timer fire
  with `archive` configured; does the image enforce the documented ten-checkpoint limit; what `show
  vpc consistency-parameters vlans` prints for a one-sided allowed VLAN, and whether the VLAN is
  suspended.

**Acceptance:** (1) one fixture directory per platform and state, each file with its sha256 in a
manifest; (2) `tools/qa/sanitize_fixture.py` output contains no address outside RFC 5737 / RFC 1918
and no secret (gitleaks clean); (3) each open question has a yes/no/value answer in the capture
report, or "not possible on this image" with the reason; (4) every device's config after the session
equals its pre-session backup (diff attached).

### T2 — Migration A: change items and intake sources (1 day; was 0.5)

**Files:** `db/migrations/versions/<next>_network_change_items.py`, `tests/db/test_network_change_items.py`,
`tests/db/test_api_role.py`, `docs/database.md`.
**Acceptance:** (1) up/down/up; (2) `gai_api` cannot INSERT/UPDATE/DELETE `change_items` directly
(permission error) and can call the five functions; (3) editing `params` of a confirmed row leaves it
`unconfirmed` with `confirmed_by` and `uplink_reviewed` cleared; (4) each function writes one
`audit_log` row with before and after; (5) `uplink_reviewed=true` with a blank reason is refused;
(6) `fcrs.source='portal_form'` accepted, `'other'` refused; (7) the privileges test passes;
(8) update, withdraw, confirm and uplink-reviewed with a stale `expected_row_version` raise the
version-conflict error and change nothing; a matching version increments `row_version`; (9) an
`excel_upload` FCR without a service desk ticket or email subject is refused; a `portal_form` FCR
without `business_reason` or `rule_owner` is refused by `fcrs_rule_metadata_req_chk`.

### T3 — Migration B: state, topology, check results, plan change types, plan writer helper, drift candidates, `l2-l3-state` v2, settings (1.5 days; was 1)

**Files:** `db/migrations/versions/<next>_network_state_and_checks.py`,
`tests/db/test_network_state_and_checks.py`, `tests/db/test_l2l3_schedule_platform_resolution.py`,
`tests/db/test_worker_write_plan.py`, `tests/db/test_worker_fcr_changes_window.py`,
`tests/db/test_worker_role.py` (existing worker-privilege test, extended),
`tests/fixtures/show_command_vectors.json` (new commands as allowed vectors), `tests/db/test_api_role.py`,
`docs/database.md`.
**Acceptance:** (1) up/down/up; (2) a `switch_cli_block` row naming an unconfirmed item is refused;
(3) `network_check_results` refuses UPDATE and DELETE; (4) after upgrade each of `ios`, `iosxe`,
`nxos` has exactly one active `l2-l3-state` set containing every old command and every addition, and
an admin-added command present before the upgrade is still there; (5) downgrade reactivates the
previous version; (6) every added command passes both the SQL and the Python guard; (7) **mixed-platform
schedule test:** a scheduled `l2-l3-state-4h` run over one ios, one nxos, one onyx and one asa replay
target stores each device's outputs under its own platform's set id (no test covers this today; the
only DB test checks that the schedule exists [code: tests/db/test_backup_schedules_and_api_writes.py:173-175]);
(8) the five settings rows exist with their defaults;
(9) as `gai_worker`, `gai.worker_write_plan` creates a `proposed` plan with its `plan_changes`, the
FCR's previous `proposed` plan becomes `superseded`, and one audit row is written; a direct
`INSERT` into `gai.plans` or `gai.plan_changes` as `gai_worker` fails with a permission error;
`PUBLIC` and `gai_api` cannot execute the helper;
(10) editing or withdrawing a change item referenced by a `proposed` plan supersedes that plan in the
same transaction; the same edit under an `approved` plan (set up with a matching `gai.approvals`
row) is refused;
(11) a `network_check_results` row with `override_reason` but no `override_by`, or the reverse, or a
blank reason, is refused;
(12) `gai.worker_fcr_changes_for_device` returns a `switch_cli_block` row of a `proposed` plan whose
`updated_at` is 3 days before the window, does not return it after `netchange.plan_match_days`, and
returns firewall change types exactly as migration 0015 did (same fixtures, same rows).

### T4 — Item model, VLAN sets, interface names, input safety, guards, dependency pins (1 day)

**Files:** `gai/netchange/items.py`, `gai/netstate/vlanset.py`, `gai/netstate/ifnames.py`,
`gai/netchange/validate.py`, `pyproject.toml` and `deploy/worker/requirements.in` (pin
`textfsm==2.1.0`, `ntc-templates==9.3.0`, `openpyxl==3.1.5`, `defusedxml==0.7.1`; hashed
`deploy/worker/requirements.txt` regenerated; **not** added to `deploy/api/requirements.in`, which
today has none of the four [code: deploy/api/requirements.in:1-13]), `tests/guards/test_repo_guards.py`
(add `gai/netstate`, `gai/netchange`, `gai/vendors`, `gai/plans` to `DETERMINISTIC_DIRS`
[code: tests/guards/test_repo_guards.py:21-22]), `tests/guards/test_switch_plan_inputs.py` (new),
`tests/guards/test_netchange_no_device_io.py` (new), `tests/unit/test_items.py`, `tests/unit/test_vlanset.py`.
**Interface:** Pydantic v2 model per kind (e.g. `TrunkVlanAdd(device: DeviceRef, interface: str,
vlans: VlanSet)`); a kind registry with `standard_change_candidate: bool`; JSON Schema via
`model_json_schema()`.
**Acceptance:** (1) Hypothesis: `VlanSet.parse(x.compress()) == x`, `all`, `none`, `except` and
continuation lines handled; (2) every spelling in the fixture table (`Gi1/0/1`, `GigabitEthernet1/0/1`,
`Eth1/1`, `Ethernet1/1`, `Po10`, `port-channel10`) normalises to one canonical name; (3) ≥ 200 hostile
values refused with a reason; (4) the guards pass on the tree and fail on a planted `import openai`
and a planted `import netmiko` in `gai/netchange/` (test of the test); (5) G14 licence gate passes;
(6) `test_netchange_no_device_io.py` allows `from gai.drivers.readonly import check` in
`gai/netstate/refresh.py` only, and fails on a planted `import gai.drivers`,
`from gai.drivers import create_driver`, `from gai.drivers.ssh import BaseSshDriver`,
`gai.drivers.registry`, `import paramiko` or `from gai.drivers.readonly import check` in any other
new-package file; (7) a test fails if `deploy/api/requirements.in` contains `openpyxl`, `defusedxml`,
`textfsm` or `ntc-templates`.

### T5 — Upload safety, Word/Excel table reader, Excel template, import and template scripts (2 days; was 1.5)

**Files:** `gai/fcr/upload_check.py` (`validate_xlsx_bytes`), `gai/netchange/tables.py`,
`gai/netchange/table_headers.toml`, `gai/netchange/template.py`, `scripts/fcr-change-items-import.py`,
`scripts/fcr-change-table-template-export.py`, `gai/netchange/assets/change-table-template.xlsx`
(generated, committed; package data in `pyproject.toml`), `gai/worker/allowlist.py`
(`fcr-change-items-import.py`), `tests/unit/test_template_asset.py`, `tests/unit/test_change_tables.py`,
`tests/unit/test_change_tables_hostile.py`, `tests/unit/test_upload_check.py`,
`tests/fixtures/change_tables/` (20 requests, 5 header layouts, merged cells, blank leading rows),
`docs/scripts/README.md`.
**Acceptance:** (1) ≥ 95% of fixture rows map to the right kind and **0** are guessed; (2) the five
layouts give the exact expected rows; (3) the template re-imports to exactly its example rows;
(4) each hostile file (zip bomb, XXE, billion laughs, `.xlsm`, `vbaProject.bin` renamed to `.xlsx`,
external link, external hyperlink in `xl/worksheets/_rels/sheet1.xml.rels`, a part under
`xl/externalLinks/`, formula without cache, 2,001 rows, 21 sheets, 11 MB) is refused with a plain
message and no traceback; (5) exported cells starting with `= + - @`, tab or CR are escaped, also
when preceded by spaces, tabs or line breaks (fixtures `"  =1+1"`, `"\n@SUM(A1)"`); an imported cell
`" =HYPERLINK(...)"` is stored as raw text and its row is `not_understood` or fails validation,
never confirmed as typed; (6) both scripts pass `tests/guards/test_scripts.py` and support
`--dry-run`, `--json`, `--input`, `--output` and exit codes 0/1/2; (7) the committed template's
headers, validation lists and example rows equal a freshly generated one (content comparison);
(8) the worker allowlist accepts `fcr-change-items-import.py` with its parser and refuses an unknown
flag.

### T6 — Change-table API and intake contract (1.5 days; was 1)

**Files:** `gai/api/routes/change_items.py`, `gai/fcr/intake.py` (`FcrSource` gains `portal_form`,
`excel_upload`), `gai/api/read_store.py` (`FcrSummary.source`), `gai/api/routes/fcrs.py` (queue
`source` filter), `gai/api/app.py`, `tests/api/test_change_items_api.py`,
`tests/unit/test_intake_change_items.py`, `web/src/api/schema.d.ts` (regenerated).
**Interface (under `/api/v1`):** `GET/POST /fcrs/{id}/change-items`, `PATCH/DELETE
/fcrs/{id}/change-items/{n}`, `POST /fcrs/{id}/change-items/confirm`, `POST
/fcrs/{id}/change-items/{n}/uplink-reviewed`, `POST /fcrs/{id}/change-items/import` (202, starts the
worker job), `POST /change-items/validate`, `GET /fcrs/change-table-template.xlsx`, `POST /fcrs/new`.
Permissions: `fcr.submit` add, edit, import; `fcr.review` confirm and uplink-reviewed; `fcr.read` read.
`POST /fcrs/new` takes summary, GCR and GNOC CR numbers, **business reason and rule owner**
(all required, non-blank), and creates a `portal_form` FCR through `FcrIntake`. `PATCH`, `DELETE`,
`confirm` and `uplink-reviewed` require `row_version` (per row for confirm). The template route
returns the committed asset (`FileResponse`, `Content-Disposition: attachment`, sha256 in an
`ETag`).
**Acceptance:** (1) 403 for each wrong role; (2) planning an unconfirmed row returns 409; (3) a
Jira-sourced and a Word-sourced FCR with the same items store identical rows apart from `source`;
(4) an intake with change items and no flow is accepted, one with neither is refused; (5) import adds
rows and never deletes; (6) validate returns "interface not on that device" for a fixture device;
(7) `gai/api` still does not import `gai.drivers`, `openpyxl`, `defusedxml` or `textfsm`, and `docx`
parsing stays limited to `upload_check` (AST test); (8) `POST /fcrs/new` without `business_reason`
or `rule_owner` returns 422 with a field message and never reaches the database; with them it
returns 201; (9) `GET /fcrs?source=portal_form` and `?source=excel_upload` return 200 and the
matching rows; (10) two `PATCH` calls with the same `row_version`: the second returns 409 and the
row holds the first edit; (11) an edit to an item under a `proposed` plan returns 200 with the
"plan N superseded" notice; under an `approved` plan it returns 409; (12) the template download's
bytes equal the committed asset.

### T7 — NetState model, evidence and vendor contract (1 day)

**Files:** `gai/netstate/model.py`, `gai/netstate/evidence.py`, `gai/vendors/__init__.py`,
`gai/vendors/contract.py`, `pyproject.toml` (entry-point group), `tests/contract/test_vendor_contract.py`,
`tests/contract/dummy_vendor/`, `gai/api/routes/network.py` (`GET /network/capabilities`).
Each vendor package exposes its id, platforms, capabilities and item kinds in a light
`gai/vendors/<vendor>/meta.py` that imports no parser; the API's capabilities route reads only the
`meta` objects, so `textfsm` and `ntc-templates` never load in `gai-api` (found while checking step 5
optional item 1).
**Acceptance:** (1) a dummy vendor registered only by a test entry point passes the contract suite
and appears in `/network/capabilities` with zero edits to `gai/netstate`, `gai/netchange`, `gai/api`,
`web/` (file hashes compared before and after); (2) importing a vendor module from `gai/netchange` is
refused by an AST guard; (3) Cisco switchport, FortiOS VLAN-interface and RouterOS bridge-VLAN
fixture states give the same `L2Membership` set; (4) no secret pattern in any fixture `NetState` JSON;
(5) calling `GET /network/capabilities` leaves `textfsm`, `ntc_templates` and `openpyxl` absent
from `sys.modules` (subprocess test).

### T8 — IOS/IOS-XE vendor module: parsers (2 days)

**Files:** `gai/vendors/ios/` (`__init__.py`, `parse.py`, `config.py`,
`templates/cisco_ios_show_interfaces_trunk.textfsm`), `tests/unit/test_vendor_ios_parse.py`.
**Acceptance:** (1) each T1 fixture yields the exact expected `NetState`; (2) every fact has evidence
with line number and sha256; (3) a corrupted output marks only dependent facts *unknown* and
increments the parse-failure counter; (4) a 50,000-line config parses in ≤ 2 s (`bench` marker);
(5) a 5 MB hostile output finishes in ≤ 5 s; (6) the refresh rule for IOS ARP follows T1's answer;
(7) the T1 router-on-a-stick fixture yields each 802.1Q sub-interface with its VLAN, VRF, address
and state as a gateway candidate.

### T9 — NX-OS vendor module: parsers including vPC (2 days)

**Files:** `gai/vendors/nxos/` (templates for `show interface trunk`, `show spanning-tree`,
`show vpc consistency-parameters global`, `show vpc consistency-parameters vlans`),
`tests/unit/test_vendor_nxos_parse.py`.
**Acceptance:** T8 (1)–(5), plus (6) the vPC pair fixture yields domain, roles, peer-link and vPC id
per port-channel, and each vPC's consistency status from `show vpc brief`; (7) the reserved VLAN
range comes from `system vlan ... reserve` when set, else 3968–4094; (8) the one-sided vPC VLAN
fixture yields the per-VLAN consistency result (and suspended VLANs, if the image reports them);
(9) an L3 sub-interface with `encapsulation dot1q` parses as a gateway candidate (fixture from T1,
or a sanitised synthetic one if the image lacks it).

### T10 — ASA vendor module: gateway and route parsers (0.5 day)

**Files:** `gai/vendors/asa/` (`parse.py`, `templates/cisco_asa_show_nameif.textfsm`),
`tests/unit/test_vendor_asa_parse.py`.
**Acceptance:** (1) sub-interfaces with `vlan N`, `nameif`, security level and address; routes; ARP;
failover pair membership; exact model on T1 fixtures; (2) capabilities are `{"parse","route_check"}`
only, so the planner never renders switch commands for an ASA.

### T11 — Topology and host locator (2 days)

**Files:** `gai/netstate/topology.py`, `gai/netstate/locate.py`, `scripts/device-topology-snapshot.py`,
`scripts/device-host-location-check.py`, `gai/worker/allowlist.py`, `tests/unit/test_topology.py`,
`tests/unit/test_locate.py`, `docs/scripts/README.md`.
**Acceptance:** on the T1 fixture set: (1) 100% correct switch, port, VLAN and gateway for the NetBox,
ARP+MAC and subnet-only cases; (2) a MAC on a trunk, LAG or peer-link is never the edge; (3) a host
behind a vPC port-channel resolves to the pair and both edge interfaces; (4) a CDP link missing in
NetBox is a drift row; (5) ARP is read on every FHRP member; (6) ≤ 2 s per lookup on stored state.

### T12 — Path state refresh and state-age policy (1.5 days; was 1)

**Files:** `gai/netstate/refresh.py`, `scripts/device-network-state-collect.py`,
`gai/worker/allowlist.py` (`device-network-state-collect.py`),
`gai/worker/activities.py`, `gai/worker/workflows.py`, `gai/api/routes/network.py` (`POST
/fcrs/{id}/network/refresh`, `device.show`, starts a worker job; optional `state_age_override`
with a reason, accepted only from `fcr.review`), `tests/unit/test_refresh.py`,
`tests/worker/test_refresh_workflow.py`, `tests/api/test_network_refresh_api.py`.
**Acceptance:** (1) refresh of 10 replay devices at parallel 10 finishes in ≤ 90 s; (2) a device
older than `netstate.max_state_age_h` makes the verdict *unknown* unless an override with a reason
exists, stored in `network_check_results.override_*` and audited; (3) one failing device does not stop
the others and is reported; (4) the device lock is held per device as for any WP-20 run; (5) every
command sent passes `readonly.check` (mock transport); a VRF name with a space, `;`, `|` or a newline
is refused before any command is built; (6) a state-age override from a principal with
`fcr.submit` or `fcr.analyse` but not `fcr.review` returns 403; a blank reason returns 422; a valid
override writes `override_by` (the reviewer's user name) and one `audit_log` row; (7) the worker
allowlist accepts `device-network-state-collect.py` and refuses an unknown flag.

### T13 — L2 path check (2.5 days; was 2)

**Files:** `gai/netchange/l2path.py`, `gai/netchange/fix_items.py`, `scripts/fcr-switch-path-check.py`,
`scripts/fcr-intake-plan.py` (new step, skipped with a reason when `netchange.l2.mode=off`),
`gai/worker/allowlist.py` (`fcr-switch-path-check.py`), `tests/unit/test_l2path.py`,
`docs/scripts/README.md`.
**Acceptance:** fixtures for: all OK; VLAN missing on one access switch; VLAN allowed on one end of a
trunk only; VLAN pruned; edge port on the wrong VLAN; host behind a port-channel; host behind a vPC
with the VLAN missing on the peer-link; STP-blocked link skipped and named; new server
(`subnet_only`); Onyx or FTD hop (*unknown*, "not modelled in Release 1"); PBR on the gateway
(*unknown*); **gateway on an IOS 802.1Q sub-interface (router on a stick), with the sub-interface
missing in one variant**; **pre-existing vPC asymmetry** (allowed VLANs already differ between the
peers on a port-channel the flow crosses, for a VLAN other than the flow's), reported as its own
finding with both peers' quoted lines. Each gives the exact expected hops and verdict; every
`needs_change` maps to an item; a 20-device path checks in ≤ 5 s; the worker allowlist accepts the
script.

### T14 — Switch change planner: render, safety rules, simulation, differential (3.5 days; was 3)

**Files:** `gai/netchange/switch_plan.py`, `gai/netchange/simulate.py`, `gai/netchange/differential.py`,
`gai/vendors/ios/render.py`, `gai/vendors/nxos/render.py`, `scripts/device-switch-changes-plan.py`,
`gai/worker/allowlist.py` (`device-switch-changes-plan.py`),
`tests/guards/test_switch_plan_safety.py`, `tests/unit/test_switch_plan.py`,
`tests/fixtures/golden/{ios,nxos}/`.
**Acceptance:** (1) golden command files for every item kind on both vendors; (2) SR-1 to SR-18 each
have a fixture the planner refuses or warns on exactly as specified; (3) Hypothesis: for **every**
item kind (`vlan_create`, `vlan_remove`, `trunk_vlan_add`, `trunk_vlan_remove`, `port_mode_set`, and
the route kinds once T16 renders them), `apply_to_model(backout, apply_to_model(plan, s)) == s` on
the parsed model (10,000 examples for the trunk kinds, 1,000 for each other kind); (3a) forwarding
preservation: after simulation the L2 check is re-run for **every** VLAN carried on each touched
port, port-channel and peer-link, not only the item's VLAN, and any VLAN that loses forwarding
without being a target of the plan (or listed by SR-5 for a trunk → access change) is a blocking
finding; (4) the bare `switchport trunk allowed
vlan <list>` form never appears in any rendered output; (5) a plan whose simulated re-check fails is
never `ready`; (6) the differential check flags a planted extra change; (7) a conflicting open FCR
gives the SR-12 warning; (8) VLAN create: a NetBox VLAN with the same id at the site but another name,
or no NetBox VLAN, gives a warning (recorded NetBox response, read through the existing
`ReadOnlyNetBoxClient.list` [code: gai/netbox_readonly.py:84]); (9) SR-18: an item touching a vPC
port-channel or peer-link with pre-existing asymmetry is refused unless the same FCR holds a
confirmed repair item for that asymmetry, which the plan orders first; the worker allowlist accepts
the script.

### T15 — Route path analysis, read-only (2 days)

**Files:** `gai/netchange/routepath.py`, `gai/netchange/l3graph.py`, `scripts/device-route-path-check.py`,
`gai/worker/allowlist.py` (`device-route-path-check.py`),
`tests/unit/test_routepath.py`, `tests/fixtures/netstate/route7/`.
**Acceptance:** on a seven-device fixture with two VRFs: (1) route missing on one router only →
exactly one `needs_route` with the proposed next hop; (2) needed both directions → two; (3) already
reachable → none, every hop explained; (4) ECMP with one failing branch of two → that branch named;
(5) asymmetric stateful firewall → not ready, both paths shown; (6) HSRP members disagree → parity
warning; (7) `redistribute static` without a route-map → warning; (8) default toward the anchor
counts as OK; (9) loop detected and named; (10) PBR on a path interface → that hop *unknown*;
(11) 20-device walk ≤ 5 s; (12) a destination behind an 802.1Q sub-interface resolves as connected
on that router in the right VRF; (13) the worker allowlist accepts the script.

### T16 — Route line for the single-gap case (line B, 1 day)

**Files:** `gai/netchange/route_plan.py`, `gai/vendors/{ios,nxos,asa}/render.py` (route lines),
`tests/unit/test_route_plan_single_gap.py`, golden files.
**Acceptance:** (1) golden IOS `ip route`, NX-OS `ip route` under `vrf context`, ASA `route` lines with
RFC 5737 values; (2) after simulation both walks pass; (3) more than one gap or a non-connected next
hop is refused with "multi-hop routing plan arrives in Release 1.1"; (4) the route line's back-out
restores the original RIB in simulation (T14 round-trip property extended to the route kinds).

### T17a — Canonical plan writer and plan lifecycle (1 day; lab stream, after T3)

Split from the step 4 T17 so the writer leaves the critical path (it needs only T3).
**Files:** `gai/plans/canonical.py`, `gai/plans/store.py` (calls `gai.worker_write_plan`),
`tests/unit/test_canonical_plan.py`, `tests/db/test_plan_store.py`.
**Interface:** Pydantic model with named sections, canonical JSON (sorted keys, no timestamps),
`plan_sha256`, `write_plan(conn, fcr_id, plan) -> (plan_id, plan_sha256)`.
**Acceptance:** (1) the canonical writer accepts a second section (a test `firewall` section) without
changing the network section's bytes; (2) the same plan written twice gives the same `plan_sha256`;
(3) `write_plan` as `gai_worker` stores a `proposed` plan whose `plan_changes` were inserted while it
was `draft` (asserted from the audit row order or a test trigger), and the previous `proposed` plan
of the FCR is `superseded`; (4) a failure while inserting changes leaves no plan row (one
transaction); (5) `gai/plans` has no LLM import and no device I/O (guards from T4).

### T17b — Network plan record, impact summary, implementation pack, drift matching (1.5 days)

**Files:** `gai/netchange/plan_record.py`, `gai/netchange/impact.py`,
`gai/netchange/pack.py`, `gai/configstore/drift.py` (exact matching for network payloads),
`scripts/fcr-network-plan-generate.py`, `scripts/fcr-network-implementation-pack-export.py`,
`gai/worker/allowlist.py` (both scripts), `tests/unit/test_network_plan_record.py`,
`tests/unit/test_network_impact.py`, `tests/unit/test_drift_network_matching.py`,
`docs/scripts/README.md`.
**Interface:** impact summary = devices, ports, VLANs, MACs affected, vPC pairs, VTP domain members,
redistribution reach, uplink overrides, state-age overrides; level `high` if any uplink override, vPC
change, VTP-server VLAN create or redistribution reach; `medium` if any trunk change; else `low`
(table in code). Pack per device: ordered steps, commands, back-out, checks, optional safety nets,
`copy running-config startup-config`, checklist; header with FCR, GCR, GNOC CR and `plan_sha256`.
**Acceptance:** (1) changing any command, back-out line, warning, impact field or safety-net text
changes `plan_sha256`; (2) the pack from the script equals the portal download (same hash);
(3) the plan is written through T17a's `write_plan`, never by direct SQL; (4) when WP-12 approvals
exist, a pack for an unapproved plan is refused; before WP-12, the pack is watermarked "Not
approved in GAI: approve by email quoting this sha256"; a pack for a `superseded` or `rejected` plan
is always refused;
(5) the drift matcher marks an applied planned line as matched to the FCR
(`match_changed_lines_to_fcrs`), **and does not match**: `description rack 120` or a static route
with distance `120` when the plan creates VLAN 120; `switchport trunk allowed vlan add 12` when the
plan adds VLAN 120; the planned line under a *different* interface section; existing WP-20 drift
tests pass unchanged (if one depends on a bare-number match, the PR records it and Claude decides);
(6) every impact-level row has a test; (7) **SR-12 at export:** the export re-runs SR-12 and the
state-age check; if another FCR planned an overlapping change after this plan was made, or state is
now older than the limit, the export is refused with "plan again: FCR N now overlaps" (the pack is
never altered after hashing, so G-5 holds); (8) the worker allowlist accepts both scripts.

### T18 — Post-check after the manual apply, with its portal screen (2.5 days; was 1.5)

**Files:** `gai/netchange/postcheck.py`, `scripts/fcr-network-postcheck-validate.py`,
`gai/worker/allowlist.py` (`fcr-network-postcheck-validate.py`),
`gai/worker/workflows.py`, `gai/api/routes/network.py` (`POST /fcrs/{id}/network/postcheck`,
`fcr.status_update`), `web/src/features/changes/PostCheck.tsx` (moved here from T20),
`tests/unit/test_network_postcheck.py`, `tests/api/test_network_postcheck_api.py`,
`web/e2e/network-postcheck.spec.ts`.
**Plan status rule (step 5, item 9).** Before WP-12 merges no route can record an approval, and
`plans_guard` allows `approved` only with a matching `gai.approvals` row
[code: db/migrations/versions/0003_approval_integrity.py:86-93]. So until WP-12 is live the
post-check runs against the FCR's current `proposed` plan; once WP-12's approval route exists
(detected by a setting WP-12 sets, `approvals.portal_enabled = true`), it requires `approved`.
`superseded` and `rejected` plans are always refused. Under option B the post-check also looks for an
`approval_email` attachment on the FCR (the existing upload path
[code: gai/api/routes/actions.py:293-392]) and records, deterministically in the worker, whether
its text contains the checked `plan_sha256`; "no approval email quoting this sha256" is a
finding shown in red, not a silent pass.
**Acceptance:** (1) re-collects the plan's devices (T12), re-runs the L2 check and route analysis,
stores a `postcheck` row with the `plan_sha256` it checked; (2) the pre/post running-config diff is
limited to planned lines; any other changed line is listed as unplanned and fails the check;
(3) running ≠ startup on a touched device is a finding; (4) vPC devices include `show vpc
consistency-parameters` and the per-VLAN consistency output; (5) ≤ 2 min for 10 replay devices;
(6) `postcheck_passed(fcr_id, device_id) -> bool` is documented for WP-12 T7's "Implemented" rule;
(7) with `approvals.portal_enabled` unset, a post-check on a `proposed` plan runs; on a `superseded`
plan it returns 409; with the setting `true`, a `proposed` plan returns 409 and an `approved` one
runs; (8) the approval-email finding is "found" for a fixture `.eml` quoting the sha256, "not
found" for one quoting another hash, and "no approval email" when none is attached; (9) a passing
post-check records `linked_fcr` drift resolutions for the verified lines; (10) without
`fcr.status_update` the API returns 403 and the button is hidden (Playwright); the screen shows the
result per device and the unplanned lines as text; axe clean; (11) the worker allowlist accepts the
script.

### T19 — Portal: new change request form and change table (2 days; was 1.5)

**Files:** `web/src/features/changes/ChangeTable.tsx`, `ItemForm.tsx`, `UploadTable.tsx`,
`web/src/features/changes/NewChangeRequest.tsx` (summary, GCR, GNOC CR, business reason, rule owner),
`web/src/features/fcrs/FcrQueuePage.tsx` (title, type filter, source filter options),
`web/src/features/fcrs/{SavedViews.ts,api.ts,verdicts.ts}` (source types and labels "Portal form",
"Excel upload"), `web/e2e/change-table.spec.ts`.
**Acceptance:** (1) Playwright: add, edit, delete, upload, template download, confirm selected and all
valid, uplink-reviewed with reason; (2) row status visible as text and icon; (3) axe clean at 1280 and
768 px; (4) keyboard-only add → confirm; (5) raw cells of a `not_understood` row render as text (an
`<img onerror>` cell does not execute); (6) no CSP errors in the console; (7) the new-request form
refuses to submit without business reason or rule owner and shows the field message; (8) the queue
source filter offers and applies `portal_form` and `excel_upload`; `npm run typecheck` passes with
the five sources; (9) a 409 on edit (stale `row_version`) shows "someone else changed this row;
reload" and keeps the user's input visible.

### T20 — Portal: network checks and device plans (1.5 days; was 2, the post-check screen moved to T18)

**Files:** `web/src/features/changes/SwitchPath.tsx`, `RouteLines.tsx`, `DevicePlan.tsx`,
`StateFreshness.tsx`, `web/src/features/fcrs/PathDiagram.tsx`,
`web/e2e/network-checks.spec.ts`.
**Acceptance:** (1) Playwright on fixture FCRs from T13–T17b; (2) *unknown* never rendered green (class
and text asserted); (3) the evidence drawer shows quoted line, source, hash and age; (4) Refresh hidden
without `device.show`; the state-age override field shown only with `fcr.review`; (5) axe clean;
keyboard-only items → confirm → plan; (6) a `shadow` mode banner shows on every result when the
feature is in shadow; (7) a pre-existing vPC asymmetry finding and an SR-18 refusal render with both
peers' quoted lines.

### T21 — Observability (0.5 day)

**Files:** `gai/metrics_textfile.py`, `deploy/prometheus/alerts.yml`, `deploy/prometheus/alerts_test.yml`,
`deploy/grafana/dashboards/gai-network-changes.json`, `tests/unit/test_netchange_metrics.py`.
**Acceptance:** (1) the metrics in [Observability](#observability) exist with the stated labels;
(2) `promtool test rules` (gate G9a) covers each new alert; (3) the dashboard loads in the pinned
Grafana; (4) no device name, address or config text in any label.

### T22 — Documentation (1 day)

**Files:** new `docs/how-to/13-plan-switch-and-router-changes.md`; updates to `09-use-the-portal.md`,
`08-operate-the-portal.md` (modes, metrics, alerts), `11-device-backups.md` (new `l2-l3-state`
commands), `00-gai-in-plain-words.md`, `docs/scripts/README.md`, `docs/database.md`.
**Acceptance:** (1) `tests/guards/test_docs_links_and_images.py` passes; (2) every script has a row in
`docs/scripts/README.md`; (3) every warning and refusal string in `gai/netchange/` appears in how-to 13
(a test reads the message catalogue against the guide); (4) each command has its purpose, expected
output and what to do if it fails; (5) no organisation name (existing guard).

### T23 — Lab gate on PNETLab (2 days, plus fixes)

**Role:** `network-lab-test-engineer`. Antigravity writes and runs the lab tests; Claude re-runs them
independently. **Files:** `tests/lab/test_wp22_*.py` (`@pytest.mark.lab`, skipped unless `GAI_LAB=1`),
`docs/qa/lab/WP-22-checklist.md`.
**Acceptance:** scenarios 1–12 of the [lab gate checklist](#lab-gate-checklist-outline-t23) pass;
every device's config after the run equals its pre-run backup (diff attached); results and
unverified points recorded; scenario 13 open until two engineers sign.

## Tasks — Release 1.1 (February 2027)

| Task | What | Days | Acceptance (test-checkable) |
| --- | --- | --- | --- |
| T24 | Onyx vendor module: own TextFSM templates (`show vlan`, `show interfaces switchport`, `show mlag`, port-channel summary, ARP), renderer with `hybrid`/`trunk` `allowed-vlan add/remove`, MLAG/IPL rules (IPL VLAN never a data VLAN), `l2-l3-state` v2 for onyx | 3 | Golden files per kind; IPL fixture refused; contract suite passes; lab run if the image exists, else a sanitised real capture |
| T25 | Route planner: multi-gap, redistribution preference, `tag`, removal impact; `scripts/device-route-changes-plan.py` | 2 | Fixtures for new subnet with no neighbour route, redistribution-preferred and removal impact give the exact lines |
| T26 | Batfish L3 cross-check (`scripts/device-batfish-route-check.py`), re-check the image pin first | 2 | IOS/NX-OS/ASA fixtures: agreement or both answers shown; Onyx "not cross-checked"; CI ≤ 120 s |
| T27 | FTD read side: interfaces and routes from the FMC export; route steps as FMC screen steps | 2 | FMC export fixture → exact model; FTD hop no longer *unknown* |
| T28 | Email-body intake (`.eml`/`.msg` body beside the table) and the `GAI_AGENT_ASSIST` hook (rows proposed with `source='email_agent'`, unconfirmed) | 1.5 | Flag off → no agent call; invalid agent output refused by schema; agent rows cannot be planned unconfirmed |
| T29 | Hygiene warnings with rule IDs (native VLAN 1, DTP `nonegotiate`, BPDU guard, root guard, unused ports) and the topology-drift screen | 2 | One fixture per rule; drift view lists both directions |
| T30 | Open the driver layer: read rules as rows shared by Python and SQL, OS-detector registry, vendor-supplied driver class | 2 | A dummy vendor with non-`show` reads (`get system status`, `/interface print`) passes the read-only vectors in Python and SQL with only a new package and migration; all existing vectors still refused |
| T31 | Device-group batch entry (NetBox role or site → per-device items) | 1 | Fixture group expands deterministically; each item still needs confirm |
| T32 | Scale benchmarks: 500-switch topology ≤ 60 s; 50 devices × 100,000 routes walk ≤ 3 s | 1 | CI `bench` marker on generated fixtures |

## Later (not estimated)

| ID | What | Why later |
| --- | --- | --- |
| L1 | Automated apply (WP-17) with confirmed commit per platform, staged per device, the post-check as gate | Primitives differ and some are reported unreliable; needs a fault-injection gate and a trusted model |
| L2 | FortiOS and RouterOS vendor packages (after T30) | Need lab images and parsers; RouterOS VLAN filtering can lock out management |
| L3 | Dynamic routing changes | Much larger blast radius |
| L4 | Continuous verification of saved critical flows | Valuable once the model is trusted |
| L5 | Standard-change pre-approval for flagged item kinds | Needs shadow-mode data |
| L6 | PBR and VRF route-leak modelling | Reported as *unknown* until then |
| L7 | PCI DSS 1.2.7 six-month configuration review export | An operating report on all configs; belongs with WP-20's evidence report |

---

## Safety rules and their guard tests

Global rules:

| ID | Rule | Guard test |
| --- | --- | --- |
| G-1 | No LLM in `gai/netstate`, `gai/netchange`, `gai/vendors`, `gai/plans`, `scripts/` | `tests/guards/test_repo_guards.py` (`DETERMINISTIC_DIRS` extended, T4) |
| G-2 | No device I/O outside `gai/netstate/refresh.py`; refresh only through the WP-20 runner and `readonly.check`; `gai.drivers.readonly` is the only driver module allowed, in `refresh.py` only | `tests/guards/test_netchange_no_device_io.py` (T4, acceptance 6); existing `tests/guards/test_drivers_readonly.py` |
| G-3 | Only confirmed rows are planned | DB trigger test (T3) and API 409 test (T6) |
| G-4 | *Unknown* is never OK | Unit tests (T13, T15) and Playwright class/text assertion (T20) |
| G-5 | Every command, back-out, warning, impact and safety-net text is inside `plan_sha256` | T17b acceptance (1) |
| G-6 | Stale state (> 4 h) blocks *ready* unless an audited override exists | T12 acceptance (2) |
| G-7 | Rendered values are typed and injection-proof | `tests/guards/test_switch_plan_inputs.py` (≥ 200 hostile values, T4) |
| G-8 | Every worker-dispatched WP-22 script is in the code-defined allowlist with its parser; nothing else runs | Allowlist acceptance in T5, T12, T13, T14, T15, T17b, T18 (T11 already lists it) |
| G-9 | No change item changes under a plan whose sha256 was issued: edit of a `proposed` plan's item supersedes the plan, of an `approved` plan's item is refused; edits need the current `row_version` | DB tests (T2 (8), T3 (10)) and API tests (T6 (10), (11)) |
| G-10 | Parsing and spreadsheet libraries (`openpyxl`, `defusedxml`, `textfsm`, `ntc-templates`) never load in `gai-api` | T4 (7), T6 (7), T7 (5) |

Switch planner rules (`tests/guards/test_switch_plan_safety.py`, T14; one failing fixture each):

| ID | Rule |
| --- | --- |
| SR-1 | Trunk VLAN changes use only `switchport trunk allowed vlan add` or `remove` (Onyx: `allowed-vlan add`/`remove`); the bare form is never rendered. A trunk at `all` already carries the VLAN; removing from `all` or adding to `none` asks the engineer to choose |
| SR-2 | Reserved VLANs refused: 1; IOS 1002–1005; NX-OS reserved range (default 3968–4094, or the configured one); Onyx IPL VLAN (R1.1) |
| SR-3 | VTP: create only on `server`, `transparent` or `off` (VTPv3: only on the primary server); on a client the plan points at the server and lists every domain member that will receive the VLAN; revision mismatch between servers is a warning (in VTPv1/v2 the highest revision number wins and can erase the domain's VLANs, per Cisco's Catalyst 9000 VTP guide) |
| SR-4 | Uplink protection on `port_mode_set`: neighbour is a switch, router or firewall (CDP/LLDP or NetBox role), more than `netchange.edge_port_max_macs` MACs, a LAG or vPC member, or the peer-link → refused unless `uplink_reviewed` with a reason, set by `fcr.review` and audited |
| SR-5 | Trunk → access lists every VLAN and MAC that will stop; access → trunk states the native VLAN and renders explicit `switchport mode trunk` (encapsulation only where the port negotiates it) |
| SR-6 | Removing a VLAN from a trunk that is its only path to the gateway is refused, with the hosts listed |
| SR-7 | Port-channel members are never changed one by one; the plan targets the port-channel |
| SR-8 | vPC: a change to a vPC port-channel, a vPC VLAN or the peer-link is planned on **both peers in one plan**, peer-link first, then primary, then secondary; one-sided is refused, **no override**. Post-check reads `show vpc consistency-parameters` |
| SR-9 | STP order: VLAN create core → distribution → access, removal reversed; when no switch sets a root priority for the new VLAN, warn and offer (engineer-selected) the core priority line |
| SR-10 | Injection-proof rendering: VLAN names `[A-Za-z0-9_-]{1,32}`; descriptions printable ASCII ≤ 80 characters without newline, `;`, `\|`, `!`, `#` or control characters; interfaces only from the parsed model, never the cell text; VLAN ids as `int`; prefixes and next hops through `ipaddress` |
| SR-11 | The requester's "current config" cell is compared with the stored config; a difference is a warning and the stored config wins |
| SR-12 | Another open FCR with a not-yet-implemented `plan_changes` row on the same device and interface, or the same VLAN in the same VTP domain → warning naming that FCR. Checked again at pack export; a new overlap refuses the export ("plan again") instead of altering the hashed pack (T17b (7)) |
| SR-13 | Native VLAN is never changed implicitly; native VLAN 1 on a touched trunk is a warning |
| SR-14 | A shutdown or err-disabled target port is a warning; `no shutdown` only when the item asks for it |
| SR-15 | Voice VLAN and port-security lines on an access port are preserved and listed in the back-out |
| SR-16 | Edge protections (`portfast` / `port type edge`, BPDU guard) are never added implicitly; offered as an engineer-selected option |
| SR-17 | Minimality: the differential check between base and simulated model touches only the planned (device, interface, VLAN) tuples; any extra is a blocking finding. After simulation, every VLAN carried on a touched link still forwards unless the plan targets it (T14 (3a)) |
| SR-18 | vPC pre-existing asymmetry: if a vPC port-channel or peer-link the plan touches already differs between the peers (allowed VLANs in the two running configs, `show vpc brief` inconsistent, or `show vpc consistency-parameters vlans` inconsistent or suspended), the plan is refused unless the same FCR holds a confirmed repair item, which is ordered first. **No override** (as SR-8). Added in step 5 (item 7) |

## Security and threat model

| Threat | Where | Control | Test (task) |
| --- | --- | --- | --- |
| Config injection through a cell (VLAN name with newline, `Gi1/0/1\nreload`) | Renderers | SR-10; typed values only | `test_switch_plan_inputs.py` (T4), golden scan (T14) |
| Malicious upload (zip bomb, XXE, billion laughs, macro, formula, huge sheet) | Upload check, reader | Byte checks in the API; parsing in a worker job; `defusedxml`; `data_only=True`; limits | Hostile fixtures (T5) |
| Formula injection into an engineer's Excel | Template and exports | `'` prefix on `= + - @`, tab, CR, also after leading whitespace; imported formula-like cells kept as raw text | T5 (5) |
| Clickable exfiltration link in an uploaded sheet | Upload check | Every `.rels` member checked, worksheet hyperlinks and `xl/externalLinks/` included; external target refuses the file | T5 (4) |
| Lost update or item changed under an issued plan | DB, API | `row_version` on every write (409); edit supersedes a `proposed` plan, refused under `approved` (G-9) | T2, T3, T6 |
| Requester overrides the 4-hour state limit for their own request | API, DB | Override needs `fcr.review`; reason and reviewer both set or both empty, non-blank (CHECK); audited; counted and alerted | T3 (11), T12 (6), T21 |
| Worker given broad table rights to write plans | DB | No table grant; one `SECURITY DEFINER` helper with a fixed lifecycle (draft, changes, proposed, supersede old) | T3 (9), T17a |
| Unplanned change hidden as "planned" by loose drift matching | Drift matcher | Network lines match only by exact (section, line); bare numbers are not object names | T17b (5) |
| Planned change reported as unexpected drift days later | Drift matcher | Open network plans are candidates for `netchange.plan_match_days`; passing post-check links the lines | T3 (12), T18 (9) |
| Email approval for a different plan than the one applied | Post-check (option B) | Post-check checks that the attached approval email quotes the checked `plan_sha256`; missing is a red finding | T18 (8) |
| Stored XSS through raw cells or evidence lines | Portal | Rendered as text; no `dangerouslySetInnerHTML`; existing CSP | T19 (5), T20 |
| Planning or approving rows nobody confirmed (including agent rows) | DB, API | Trigger on `plan_changes`; API 409; status changes only through `gai.api_*` functions | T2, T3, T6 |
| Requester marks their own uplink change as reviewed | API | `uplink-reviewed` needs `fcr.review`; reason required; audited | T2, T6 |
| Plan changed after approval | Plan record | Everything inside `plan_sha256`; approvals bound to `(plan_id, plan_sha256)`; post-check records the hash it checked; email approval quotes the hash and the post-check checks it (option B) | T17b, T18 |
| A write command reaching a device | Refresh, post-check | WP-20 runner only; `readonly.check` and the SQL allowlist; API never imports drivers; AST guard on the new packages | Existing guards + T4, T12 |
| Device-supplied strings (VRF names in per-VRF ARP commands) | Refresh | Every generated command through `readonly.check`; VRF name pattern-checked | T12 (5) |
| Secrets in the model, UI or evidence | Parsers | Parsers read masked configs only | T7 (4) |
| Stale state hides someone else's change | Checks | 4 h limit, automatic refresh, audited override; post-check re-collects | T12, T18 |
| Override abuse | Checks | Overrides counted (`gai_netchange_overrides_total`), alert on spikes, listed in the impact summary | T17b, T21 |
| Denial of service through path computation or regex | Checks, parsers | Max 32 hops, 16 ECMP branches, per-output 5 MB cap and timeout, templates reviewed for catastrophic backtracking | T8, T9, T13 |
| Supply chain | Dependencies | `==` pins, hashed locks, G14 licence gate; templates are data | `tools/qa/check.sh` |

WORKFLOW steps 9 and 10 run on this surface between 20 and 27 January: Antigravity's pen test
(uploads, API authorisation matrix, injection through every cell, SSE and download endpoints) and
Claude's independent review. Findings at high or critical severity block go-live.

## Observability

Metrics (worker textfile pattern, low cardinality, no device names in labels):
`gai_netstate_parse_failures_total{vendor,command}`, `gai_netstate_state_age_seconds` (histogram),
`gai_netchange_verdicts_total{check,verdict}`, `gai_netchange_plan_duration_seconds` (histogram),
`gai_netchange_refresh_duration_seconds` (histogram), `gai_netchange_safety_refusals_total{rule}`,
`gai_netchange_overrides_total{rule}`, `gai_netchange_postcheck_total{result}`,
`gai_netchange_unplanned_lines_total`.

Alerts (in `deploy/prometheus/alerts.yml`, tests in `alerts_test.yml`): *unknown* share of verdicts
above 10% over 24 h; parse failures for one vendor for 1 h; any post-check failure; refresh failure
rate above 20% over 1 h; `l2-l3-state-4h` not completed in 5 h; more than 5 overrides in 24 h. Logs through
`gai.logging.get_logger()` with run id, FCR id and device id; no config text in logs. Grafana
dashboard "Network changes": verdicts, unknown share, state age, refusals by rule, overrides,
post-check results.

## Lab gate checklist outline (T23)

Topology as in T1. Lab addresses from RFC 1918 only; nothing from the lab is committed except
sanitised captures. Back up each device before a scenario and restore after.

1. Flow whose VLAN is missing on one access switch and not allowed on one uplink end: GAI names both,
   plans both; applied by hand; post-check passes.
2. Typed row "add VLAN 120 to trunk Gi1/0/48 on access-sw-2": the plan uses `allowed vlan add`.
3. Excel sheet with three port changes (access → trunk, trunk → access, an uplink): two planned, the
   uplink refused with the reason; marked reviewed by a reviewer; then planned.
4. vPC: add a VLAN to a vPC port-channel: both peers and the peer-link planned; one-sided item refused;
   after apply, consistency clean. With a VLAN first removed by hand from one peer only, a new plan on
   that port-channel is refused (SR-18) until the repair item is confirmed. (If vPC does not work on
   the image, T1 says so and this runs on fixtures, stated in the release notes.)
5. VTP: VLAN create with one switch as VTP client: the plan points at the server.
6. Stale state: change a trunk by hand after the last collection: the plan-time refresh sees it.
7. Route analysis: new subnet behind the router (gateway on an 802.1Q sub-interface): only the
   devices that need a route are named; an asymmetric path through the ASA is flagged not ready.
8. Route line (line B, if shipped): the single-gap line applied by hand; both walks pass.
9. Post-check drift: one extra unplanned line applied: the post-check names it and fails.
10. Safety nets: NX-OS checkpoint and rollback, IOS revert timer with `archive`, behave as the pack says.
11. Every golden command file applied to the lab images, re-collected and parsed: parsed model equals
    simulated model.
12. Hostile upload set (T5) through the portal: each refused with its message; no worker crash.
13. Two GNOC engineers state that each result matches what they would have done by hand (Hafiz names
    them). Until then the features stay in `shadow`.

## Rollout and rollback

- **Rollout:** migrations are additive. On 28 January each feature's mode is set from the lab result:
  `netchange.l2.mode = on` (L2 check and switch planner) if scenarios 1–6, 9–12 pass and the engineers
  signed, else `shadow`; `netchange.route.mode = on` if scenarios 7–8 pass, else `shadow`. In `shadow`
  the results show with a "shadow, not for approval" banner and are not written into the plan.
- **Rollback:** set the mode to `off` (steps skipped, tabs hidden, data kept). Code: previous image.
  Schema: each migration's `downgrade()` (command-set versions deactivated, never deleted while
  referenced). No device rollback exists because GAI wrote nothing to devices.

## Release 1 vs Release 1.1 vs later

| | Release 1 (29 Jan 2027) | Release 1.1 (Feb 2027) | Later |
| --- | --- | --- | --- |
| Intake | Change table, Word, Excel, template, portal form | Email body, agent hook (off by default), device-group batch | — |
| Platforms | IOS/IOS-XE, NX-OS (vPC), ASA as gateway and route hop | Onyx (MLAG), FTD read side, open driver layer | FortiOS, RouterOS |
| Checks | Fresh state, host locator, L2 path, route analysis, NetBox VLAN warning | Hygiene rules, topology-drift screen, Batfish | Continuous verification |
| Plans | Switch planner with SR-1..18; route line single gap (line B) | Multi-gap route planner | Dynamic routing |
| Approval | Option B: email quoting `plan_sha256`, checked by the post-check; option A: WP-12 portal | WP-12 portal (option B) | Standard-change pre-approval |
| Apply | By hand, with pack and post-check | By hand | Automated (WP-17) |

## Risks

| Risk | Effect | Mitigation |
| --- | --- | --- |
| Schedule (three build streams, 2 days of slack after the step 5 additions) | Late or thin Release 1 | Option B; three Antigravity streams; T17 split so the writer is off the critical path; cut checkpoints 14 and 20 Jan; shadow mode as a safe landing. With two streams the slack is zero |
| WP-20 lab gate still open | WP-22 reads unproven stored data | T1 runs in the same lab session as the remaining WP-20 T12 checks |
| NX-OSv vPC may not work in PNETLab | vPC rules proven only on fixtures | Answered on day 1 (T1), not in the last week |
| Parser errors on real outputs | Wrong verdicts | Fixtures from the lab images (T1); failure → *unknown*; parse-failure alert |
| vPC allowed-VLAN mismatch class differs by platform | Wrong advice on consequences | SR-8 does not depend on it (both peers, one plan, peer-link first); T1 records the real behaviour |
| IOS revert timer unreliable | Engineer relies on a safety net that fails | Offered only with `archive`; back-out commands are primary; T1 and T23 test it |
| Stale state | Wrong plan at apply time | Refresh at plan and post-check; 4 h limit |
| Requester-controlled files | Injection or resource abuse | SR-10, upload limits, worker-side parsing, hostile fixtures |
| One bad plan loses engineers' trust | Module ignored | Shadow first; evidence on every check; engineer sign-off |
| Lab access from Claude's session | Claude cannot re-run the lab gate | SSH from Claude's current session is blocked by its permission settings; Hafiz must allow lab SSH for Claude before 20 January, or Claude's independent re-run is limited to reviewing Antigravity's recorded runs |

## Changes this plan needs in other work packages

Recorded here; Claude updates those files in a follow-up commit after step 6.
- **WP-12 T12** builds on `gai/plans/canonical.py` and `gai.worker_write_plan` (created by WP-22
  T17a and T3) and adds the `firewall` section; WP-12's approval migration sets the setting
  `approvals.portal_enabled = true`, which makes WP-22's post-check require `approved` plans (T18); **WP-12 T7** includes the WP-22 pack and uses `postcheck_passed()`.
- **WP-21 T2** consumes `gai/netstate/` and the vendor parsers instead of writing its own.
- **WP-20 T9** note: the `l2-l3-state` sets for ios, iosxe and nxos are versioned by WP-22 T3.
- **PORTAL-PLAN** Phase 3c: points to this file.

## What is still unverified

Updated in step 5 with the facts Antigravity verified, kept only where Claude could open the primary
source on 2026-12-31 (URLs in Sources).

- vPC on NX-OSv 9000 in PNETLab; Onyx image availability (T1).
- **What a one-sided allowed-VLAN vPC mismatch does on NX-OS 9000.** Antigravity cites Cisco's vPC
  troubleshooting guide for "Nexus 9000 suspends mismatched VLANs" and the message
  `%ETHPORT-3-IF_ERROR_VLANS_SUSPENDED`. Claude opened that guide: it names the check commands
  (including `show vpc consistency-parameters vlans`) and shows "Allowed VLANs" with type "-"
  (neither Type-1 nor Type-2), but says nothing about suspension and does not contain that message.
  Still UNVERIFIED; T1 records the lab behaviour. SR-8 and SR-18 do not depend on the answer.
- An all-VRF ARP form on the lab IOS-XE image (T1). Cisco's IOS-XE VRF-Lite guide documents only
  `show ip arp vrf <vrf-name>`, which matches the plan's per-VRF approach.
- Whether the IOS revert timer fires reliably on the lab images (T1, T23).
- Onyx (R1.1, T24): `show interfaces port-channel summary` is **not** on the NVIDIA MLAG page
  Antigravity cites (that page has `show mlag` and `show interfaces mlag-port-channel summary`);
  T24 confirms the plain port-channel command.
- Task durations: build pace is measured (WP-20 merges); audit and lab pace is an estimate. The
  schedule now assumes three Antigravity build streams.
- No device was touched for this plan. Step 5 ran code only to reproduce the drift-matcher defects
  (`match_changed_lines_to_fcrs` in the project venv) and the script-name regex; all other code facts
  come from reading files, plus `pip show`, the ntc-templates file list and the hier_config 4.0.0
  wheel contents.

**Verified in step 5 (moved out of this list):**
- NX-OS `show diff rollback-patch {checkpoint <src> | running-config | startup-config | file <f>}
  {checkpoint <dst> | running-config | startup-config | file <f>}`, `rollback running-config
  checkpoint <name>` (atomic by default) and `no checkpoint <name>`: Cisco Nexus 9000 10.1(x)
  rollback guide.
- NX-OS checkpoint limit: "You can create up to ten checkpoints of your configuration" (same guide).
- IOS XE confirmed-change rollback needs a configuration archive first (Cisco IOS XE 16.6 guide,
  note in "Performing a Configuration Replace or Configuration Rollback Operation with
  Confirmation").
- VTP: devices use the configuration of the highest revision number, which can erase the domain's
  VLANs; VTPv3 keeps the VLANs and only the primary server's updates are honoured (Cisco Catalyst
  9000 VTP guide).
- Onyx `show mlag`, `show interfaces mlag-port-channel summary`, and `show ip arp [vrf [<name> |
  all]]` (NVIDIA Onyx 3.10 manuals; for T24).
- All 13 WP-22 script names match `tests/guards/test_scripts.py` `NAME_RE` (run on 2026-12-31:
  `True 13`).

---

## Kickoff prompt for Antigravity

Three first tasks start together after step 6 (T1 lab stream, T2 stream 2, T4 stream 1). Each prompt
names one task; swap the task id and branch for the next task in the same stream, following the
stream order in [Order and dependencies](#order-and-dependencies) (the lab stream builds T8, T17a,
T19, T16 and T20 between its lab sessions).

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/WORKFLOW.md`,
> `docs/workpackages/WP-22-switch-and-router-changes.md` and `docs/qa/QA_AUDIT.md`.
> Work on **WP-22 task T2 only**, on branch `wp-22/t02-change-items-migration`. Use the
> `qa-engineer` and `security-hardening-engineer` skills for your own checks. First write your
> implementation plan to `docs/workpackages/plans/WP-22-T02.md`, commit it, then **proceed**: tests
> first from the acceptance criteria, implement, `tools/qa/check.sh` until `RESULT: PASS` (G7 must
> run), open a **draft** pull request with `.github/pull_request_template.md` filled in. Record
> anything the work package cannot resolve under **Blocked** and stop. Do not start another task.

For T1 add: "Use the `network-lab-test-engineer` skill. Log in only to the PNETLab devices named in
this prompt; back up each device before changing it and restore it after; commit only sanitised
captures; no lab address, hostname or credential in the repository."

---

## Step 5 review: Antigravity's changes

Antigravity's verdict was **agree with changes** (9 required changes, 3 optional improvements,
a table of verified facts) in
[agy-final-review.md](../research/wp-22-switch-router-changes/agy-final-review.md). Claude checked
every claim against the code and, for device facts, against the primary source, on 2026-12-31.
Decisions: **accept**, **accept modified** (the problem is real, the fix differs), or **reject**.

| # | Antigravity's item | Decision | Evidence Claude checked | Where it landed |
| --- | --- | --- | --- | --- |
| 1 | `gai_worker` has no rights on `gai.plans` / `gai.plan_changes`; changes must be inserted while the plan is `draft`, then `proposed` | **Accept modified**: a `SECURITY DEFINER` helper `gai.worker_write_plan`, not table grants | 0006 revokes all and grants only idempotency and audit [0006:51-55]; no later migration grants plans (grep); helper pattern [0011:32, 0015:580-600]; freeze and status triggers [0003:33-91] | [Plan record](#the-plan-record-one-hash-for-the-whole-request), Migration B, T3 (9), new T17a |
| 2 | `POST /fcrs/new` must take business reason and rule owner; closed source lists in API and web | **Accept** | `fcrs_rule_metadata_req_chk` [0008:271-279]; `FcrIntake` [intake.py:160-164]; `Literal`s at [intake.py:22], [fcrs.py:38], [read_store.py:63]; web [SavedViews.ts:5, api.ts:21, FcrQueuePage.tsx:129, 598]; Claude added `verdicts.ts` labels and an `excel_upload` refs CHECK mirroring Word | Intake, Migration A, T2 (9), T6 (8)-(9), T19 (7)-(8) |
| 3 | Template route in the API contradicts "no `openpyxl` in `gai/api`" | **Accept modified**: committed template asset served as bytes, content (not byte) comparison test, libraries only in the worker image | `deploy/api/requirements.in` has no `openpyxl` [1-13]; XLSX holds ZIP timestamps, so a byte check would be flaky; the tools image does not run worker scripts, so it gets nothing | Intake, T5 (7), T6 (7), (12), T4 (7), G-10 |
| 4a | Drift matcher false positives on VLAN numbers | **Accept modified**: real, but the cited example is wrong | Reproduced: with a plan creating VLAN 120, `description rack 120` and a route with distance 120 match; the address-octet example does **not** (pattern excludes a dot). Claude found a second defect: substring matching on the collapsed artifact makes planned `... vlan add 120` match a changed `... vlan add 12` [drift.py:31, 125, 141, 151] | Plan record, T17b (5) |
| 4b | 24-hour window misses plans applied days later | **Accept modified**: open network plans are candidates for `netchange.plan_match_days`; firewall types unchanged; passing post-check links the lines | Window = previous collection − 24 h .. current [drift.py:245-253]; SQL filters `p.updated_at` [0015:411-427] | Migration B, T3 (12), T18 (9), settings |
| 5a | Allowlist registration for every worker script | **Accept** | Code-defined allowlist with parser per script [allowlist.py:37-47, 193-216]; step 4 listed it only in T5 and T11 | G-8; T5, T12, T13, T14, T15, T17b, T18 files and acceptance |
| 5b | G-2 forbids `gai.drivers`, yet refresh must call `readonly.check` | **Accept** (allow exactly `gai.drivers.readonly` in `refresh.py`) | `readonly.py` imports only `re` [readonly.py:6-8]; runner re-checks every command [runner.py:50-51, 1378]; G-2's guard is new in T4, so no existing guard is weakened | Layers, G-2, T4 (6) |
| 6a | Optimistic locking; freeze items under a plan | **Accept modified**: `row_version` on every write; an edit **supersedes** a `proposed` plan (audited, user told) and is refused under `approved`, so a requester can still fix a mistake before approval | Step 4 Migration A had `row_version` with no use; `proposed → superseded` is an allowed move [0003:80-82] | Migration A/B, G-9, T2 (8), T3 (10), T6 (10)-(11), T19 (9) |
| 6b | Stale-state override only by `fcr.review`; DB CHECK on reason and reviewer | **Accept** | `fcr.review` exists [rbac.py:33]; step 4 named no permission | Migration B, T3 (11), T12 (6), T20 (4) |
| 6c | Formula injection after leading whitespace; external hyperlinks in worksheet `.rels` | **Accept modified**: escape on export after stripping; on import such cells stay raw text and never validate; refuse any external target in any `.rels` (including `xl/externalLinks/`) | Existing `.docx` check scans every `.rels` member [upload_check.py:139] | Intake, T5 (4)-(5), threat model |
| 7 | Flag pre-existing vPC asymmetry before planning | **Accept modified**: new rule SR-18 (refuse unless a confirmed repair item comes first; no override); evidence for "Nexus 9000 suspends mismatched VLANs" **not** confirmed | The cited Cisco TAC guide names `show vpc consistency-parameters vlans` and shows Allowed VLANs as type "-", but does not mention suspension or `%ETHPORT-3-IF_ERROR_VLANS_SUSPENDED`; the rule is sound engineering regardless | L2 check item 5, SR-18, Migration B (new command), T9 (8), T13, T14 (9), T20 (7), unverified list |
| 8a | 802.1Q sub-interface gateways on routers | **Accept** | Step 4 named sub-interfaces only in the design; no fixture or acceptance | Host locator, T1, T8 (7), T9 (9), T13, T15 (12) |
| 8b | Back-out round trip for every item kind; no untargeted VLAN loses forwarding | **Accept** | Step 4 T14 (3) covered the trunk allowed list only | T14 (3), (3a); SR-17; T16 (4) |
| 9 | Before WP-12, post-check on `proposed` plans | **Accept, extended**: switch to `approved` when WP-12 sets `approvals.portal_enabled`; refuse `superseded`/`rejected`; check that the attached approval email quotes the sha256 | `approved` needs a matching `gai.approvals` row [0003:86-93]; no approval route exists; approval-email upload exists [actions.py:293-392] | T18 (plan status rule, (7)-(8)), T17b (4), option B text, WP-12 note |
| O1 | Dependency pins in the image requirement files, not only `pyproject.toml` | **Accept modified**: `deploy/worker` only; not `deploy/api`, not `deploy/tools` | Requirement files read; Claude also found that T7's capabilities route would load parsers in the API, fixed by `meta.py` | T4 files and (7), T7 (5), G-10 |
| O2 | NX-OSv vPC fallback fixtures | **Accept modified**: no real Nexus hardware exists to capture, so the fallback is synthetic fixtures marked `synthetic: true`, decided by 3 January | Lab scope in T1; WP-20 lab notes | T1 |
| O3 | Re-check SR-12 at pack export | **Accept modified**: refuse the export ("plan again") instead of adding text, because the pack is hashed (G-5) | G-5 | SR-12, T17b (7) |
| V | Verified facts table | **Accepted where the primary source opened**: rollback syntax, ten checkpoints, archive prerequisite, VTP, IOS-XE per-VRF ARP, Onyx `show mlag` and ARP `vrf all`, script names. **Not accepted**: vPC suspension (source silent); Onyx `show interfaces port-channel summary` (not on the cited page) | Pages fetched 2026-12-31; script regex run | [What is still unverified](#what-is-still-unverified), Sources |

**Effect on the schedule.** The accepted changes add 5 agent-days (T2, T3, T5, T6, T12, T13, T14 by
half a day each; the plan-record work, T18 and T19 by half a day each), and splitting T17 adds half a
day: Release 1 goes from 32.5 to **38 agent-days**, from 23 to **24 PRs**. On two streams the
critical path would grow from 16 to 18 days and end on the freeze day with no slack. Three changes
restore two days of slack without cutting any safety rule: a third build stream (the lab stream
builds between its lab sessions), the canonical writer split off as T17a (it needs only T3), and the
post-check screen moved into T18 so T20 runs beside it. Critical path: 16 days, 2 to 17 January.

## Final decisions

Where the two plans (or the reports behind them) differed, or where the code showed both were wrong.
"C" = Claude's plan, "A" = Antigravity's plan.

| # | Point | C | A | Final choice | Reason |
| --- | --- | --- | --- | --- | --- |
| FD-1 | Device writes in Release 1 | None | None | **None** | Both agree; PCI DSS 6.5.1 asks for approval, testing and back-out, not automation; safe-apply primitives differ by platform |
| FD-2 | Release 1 platforms | IOS/IOS-XE, NX-OS; ASA hop; Onyx, FTD later | Plan: same, with Onyx/FTD "where fixtures exist"; research: Onyx and FTD in R1 | **IOS/IOS-XE, NX-OS (vPC), ASA hop; Onyx and FTD in R1.1** | No Onyx template in ntc-templates (checked); Onyx image uncertain; no FMC-export route parser. *Unknown* is honest |
| FD-3 | Route scope in R1 | Read-only analysis; single-gap line as line B | Read-only analysis | **C** | Hafiz named routes; the analysis is the risk, one line is cheap once it is right; line B protects the date |
| FD-4 | Parser stack | TextFSM + own templates; no ttp, hier_config | TextFSM + ttp; own config parser; no hier_config in R1 | **TextFSM + ntc-templates + GAI-owned TextFSM templates; no ttp, no hier_config, no Genie, no ciscoconfparse2** | ntc-templates/TextFSM are already installed (Apache-2.0); every gap ttp would fill can be a TextFSM template, so one engine. ttp 0.10.1 is MIT but a second engine to learn and audit. hier_config 4.0.0 (MIT) supports neither ASA nor Onyx nor RouterOS (its `Platform` enum lists ARISTA_EOS, ARUBA_AOSCX, CISCO_IOS, CISCO_NXOS, CISCO_XR, FORTINET_FORTIOS, GENERIC, HP_COMWARE5, HP_PROCURVE, HUAWEI_VRP, JUNIPER_JUNOS, NOKIA_SRL, RUCKUS_FASTIRON, VYOS), now ships a compiled Rust extension, and has no rule specific to `switchport trunk allowed vlan`; SR-1 must not depend on it. ciscoconfparse2 is GPLv3 |
| FD-5 | NX-OS commands | `show hsrp brief`, `show ip arp vrf all` | Same | **`show hsrp all`, `show ip arp detail vrf all`** | ntc-templates has templates for these two and none for the others (checked) |
| FD-6 | IOS route-map command | — | `show ip route-map` | **Not added** | Not needed: redistribution and route-maps are read from the stored running config. (`show ip route-map` is not a command I could confirm on IOS, which documents `show route-map`; UNVERIFIED) |
| FD-7 | Task size | 22 small PRs | 10 PRs of 2–4 days | **C's granularity, 23 PRs** | Small PRs are auditable in one sitting; a 4-day PR is not |
| FD-8 | Real-device fixtures | Lab at the end (T22) | Lab at the end (T11) | **New T1 lab capture on day 1, lab gate at the end** | Parsers need real captures; open questions (vPC on the image, ARP form, rollback syntax) must be answered before T8–T14, not after |
| FD-9 | Vendor openness in R1 | Contract + dummy vendor in R1; driver layer opened in R1.1 | Open driver layer and per-vendor read-only dispatch in R1 | **C, with A's non-`show` dummy vendor as T30's bar** | Changing the read-only guard and its SQL twin is security-critical and buys nothing in R1 (no new vendor) |
| FD-10 | Where the network plan lives | Inside `gai.plans`, one `plan_sha256` | Own table `change_item_plans` with a hash per row | **Inside `gai.plans`, through a shared canonical writer created by WP-22 (T17a)** | One approval for the whole request; approvals already FK to `(plan_id, plan_sha256)`. Neither plan noticed that **no code writes `gai.plans` today**; WP-22 creates the writer, WP-12 T12 extends it |
| FD-11 | Intake without a flow | Not addressed | Not addressed | **Validator becomes "a flow or a change item"** | Today a VLAN-only request is refused [code: gai/fcr/intake.py:175-176] |
| FD-12 | Upload checks | New limits in the table reader | Extend `gai/fcr/upload_check.py` | **Extend `upload_check.py` with C's limits; parse in a worker job** | Reuse the existing `.docx` checks; keep untrusted parsing out of the API process |
| FD-13 | Check result storage | One `network_check_results` table | Separate path, route, verification tables | **One table with `kind`, plus A's `override_reason` and `plan_sha256`** | One append-only table, one trigger, one grant |
| FD-14 | Uplink override storage | "Marked reviewed with a reason" (no column) | `uplink_reviewed` + reason columns | **A's columns, set only through `gai.api_mark_uplink_reviewed` with `fcr.review`, reset on edit** | Needs a home; separation of duties |
| FD-15 | Feature switch | `netchange.mode` in settings | `GAI_NETCHANGE_ENABLED` in `gai.env` | **Settings rows, one mode per feature (`netchange.l2.mode`, `netchange.route.mode`)** | Changeable without restart and audited; lets the L2 check go `on` while route analysis stays `shadow` |
| FD-16 | Schedule row for `l2-l3-state-4h` | Leave it | Re-point to v2's id | **Leave it; add the mixed-platform DB test** | Resolution is by name + platform + active [code: gai/backups/runner.py:315-350]; schedules are versioned rows |
| FD-17 | Migration numbers | `<next>` | Fixed `0018` | **`<next>`, rebased at merge** | A fixed number collides with a parallel WP-12 stream |
| FD-18 | Fresh state | Automatic refresh + 4 h + audited override | One-click live pre/post-check | **Both** | Same goal; the button starts a worker job because the API may not import drivers |
| FD-19 | Safety nets in the pack | Optional, conditional | Advisory checkpoint/archive + `show diff rollback-patch` + `copy run start` | **C's conditions plus A's `show diff rollback-patch` and `copy run start` step** | Never add unrequested config; the diff step helps the engineer; syntax checked in T1 |
| FD-20 | CIS edge defaults | Warn, offer as option | Emit `portfast` + BPDU guard by default | **Offer, off by default** | Unrequested lines break "only what is needed" and SR-17 |
| FD-21 | vPC one-sided override | None | (Research: "unless marked reviewed") | **None** | A one-sided vPC change is never correct; if the model is wrong, fix the data |
| FD-22 | vPC mismatch severity | UNVERIFIED | Type-1, suspends traffic | **UNVERIFIED; rule unchanged** | Cisco's Nexus 5000 guide classes allowed VLANs as Type-2; T1 records NX-OS 9000 behaviour |
| FD-23 | FHRP in route analysis | Gateway check in R1; parity in R1.1 | Standby parity in R1 | **Parity warning in R1 (T15)** | Both members are on the path anyway; one more walk |
| FD-24 | PBR | Detect → *unknown* | Check route-map before RIB lookup | **Detect → *unknown*** | Modelling PBR is a project; *unknown* is honest |
| FD-25 | NetBox VLAN cross-check | R1.1 with WP-21 | R1 via `ReadOnlyNetBoxClient` | **R1 warning in T14** | `ReadOnlyNetBoxClient.list` already exists [code: gai/netbox_readonly.py:84]; one call, warning only |
| FD-26 | Impact summary | R1 in the hashed plan | R1 (CM-4 blast radius) | **R1 (T17b)** | Agreed |
| FD-27 | Conflicting open changes | R1 warning | R1 | **R1 (SR-12)** | Agreed |
| FD-28 | Hygiene warnings | R1.1 | R1 in the L2 check | **R1: native VLAN 1 and native mismatch only; full rule set R1.1 (T29)** | Protects the date; the two most dangerous ones ship |
| FD-29 | Metrics labels | No device labels | `{device,kind}` on state age | **No device labels** | Cardinality; device names stay in logs |
| FD-30 | Alert file | `deploy/prometheus/rules/netchange.yml` | `deploy/prometheus/alerts.yml` | **A** | C's path does not exist; G9a runs promtool on `alerts.yml` / `alerts_test.yml` |
| FD-31 | Script names | Draft names fail the guard; C renamed | Same finding, other names | **C's names plus `device-network-state-collect.py` and `fcr-network-plan-generate.py`** | All checked against the guard regex [code: tests/guards/test_scripts.py:18-22] |
| FD-32 | How-to number | 13 | 12 | **13** | `12-run-ci-on-your-own-runner.md` exists |
| FD-33 | Performance bars | R1: 20-device path ≤ 5 s, 50k lines ≤ 2 s; scale R1.1 | R1: 50 × 100k routes ≤ 3 s | **C** | Scale bench in R1.1 (T32); R1 bars match R1 size |
| FD-34 | Email body intake | R1.1 | R1 opt-in | **R1.1 (T28)** | Off by default anyway |
| FD-35 | Standard-change flag | Boolean in the kind registry | Metadata flag | **Boolean only, no behaviour** | Policy needs shadow data (L5) |
| FD-36 | WP-12 dependency | Decision for Hafiz | Self-contained pack | **Self-contained pack + options A/B; recommend B** | WP-12 is unbuilt; the pack prints `plan_sha256` for email approval |
| FD-37 | Device group batch | R1.1 | R1.1 | **R1.1 (T31)** | Agreed |
| FD-38 | Batfish | R1.1 | R1.1 | **R1.1 (T26)** | Agreed; live RIBs are authoritative, Batfish the second opinion |

## Requirements coverage

### Product owner's fixed requirements (BRIEF)

| Requirement | Task | Release |
| --- | --- | --- |
| Create VLANs | T4, T14 | 1 |
| Add or remove VLANs on trunks | T14 (SR-1) | 1 |
| Ports to access or trunk mode | T14 (SR-4, SR-5) | 1 |
| Routes only on the devices that need them | T15 (analysis), T16 (line B), T25 (planner) | 1 / 1.1 |
| No fixed form: Word, Excel | T5, T6, T19 | 1 |
| No fixed form: email body | T28 | 1.1 (R1: the engineer types rows from the email) |
| Editable change table, Excel template | T5, T19 | 1 |
| AI help optional and off by default | T28 | 1.1 |
| L2 checks for every flow | T13 | 1 |
| Platforms IOS/IOS-XE, NX-OS, ASA | T8–T10 | 1 |
| Platforms Onyx, FTD/FMC | T24, T27 | 1.1 (R1 shows *unknown*) |
| New vendor = a module | T7 (contract), T30 (driver layer) | 1 / 1.1 |
| Deterministic, no LLM | T4 (G-1) | 1 |
| Engineer approval before any change | T17b (pack refused or watermarked), T18 (approval email quotes the sha256); WP-12 | 1 |
| Manual apply in R1; automated later | Whole WP; L1 | 1 / later. The research supports keeping the split |
| PNETLab live testing | T1, T23 | 1 |

### Claude's research (MUST, SHOULD, LATER)

| ID | Task | Release | Covered |
| --- | --- | --- | --- |
| R-M1 Word/Excel to rows, confirm, raw unread rows | T4, T5, T6, T19 | 1 | Yes |
| R-M2 Fresh state | T12, T18 | 1 | Yes |
| R-M3 Host location | T11 | 1 | Yes (Onyx hosts T24) |
| R-M4 Per-hop verdict with evidence; *unknown* never OK | T13, T20 | 1 | Yes |
| R-M5 vPC/MLAG pair safety | T9, T11, T13, T14 (SR-8, SR-18), T18; T24 | 1 (vPC) / 1.1 (MLAG) | Yes |
| R-M6 Trunk add/remove only | T14 (SR-1) | 1 | Yes |
| R-M7 VTP-safe create, reserved VLANs | T14 (SR-2, SR-3) | 1 | Yes |
| R-M8 STP-aware ordering | T8, T9, T14 (SR-9) | 1 | Yes |
| R-M9 Port-mode safety | T14 (SR-4, SR-5) | 1 | Yes |
| R-M10 Simulate before showing | T14 | 1 | Yes |
| R-M11 Nothing else changed | T14 (SR-17) | 1 | Yes |
| R-M12 Injection-proof rendering | T4, T14 (SR-10) | 1 | Yes |
| R-M13 Implementation pack | T17b | 1 | Yes |
| R-M14 Post-check | T18 | 1 | Yes |
| R-M15 Change record fields (PCI 6.5.1, NIST CM-3(2), CM-4(2)) | T17b (fields in the hashed plan) | 1 | Partly: the export and mapping file are WP-12 T14 |
| R-M16 Read-only route analysis | T15 | 1 | Yes |
| R-M17 No LLM | T4 | 1 | Yes |
| R-S1 Route command planner | T16, T25 | 1 (line B) / 1.1 | Yes |
| R-S2 Batfish cross-check | T26 | 1.1 | Yes |
| R-S3 Onyx L2 planning | T24 | 1.1 | Yes |
| R-S4 FHRP-aware gateway | T11, T13, T15 | 1 | Yes |
| R-S5 Native VLAN / DTP / VLAN 1 hygiene | T13, T14 (SR-13); T29 | 1 / 1.1 | Yes |
| R-S6 Topology drift | T3 (view), T11 (rows), T29 (screen) | 1 / 1.1 | Yes |
| R-S7 Scale | T8, T9, T13, T15; T32 | 1 / 1.1 | Yes |
| R-S8 Observability | T21 | 1 | Yes (plan-vs-engineer agreement needs WP-12 T15) |
| R-S9 Standard-change candidates | T4 (flag) | 1 | Yes (policy L5) |
| R-L1 Automated apply | L1 | later | Not in WP-22 (WP-17) |
| R-L2 FortiOS, RouterOS | T30, L2 | 1.1 / later | Contract now, packages later |
| R-L3 FTD routes through FMC | T27 (read, screen steps); write later | 1.1 / later | Partly |
| R-L4 Dynamic routing | L3 | later | No (non-goal) |
| R-L5 Continuous verification | L4 | later | No |
| R-L6 Agent help for email | T28 | 1.1 | Yes |

### Antigravity's research (MUST, SHOULD, LATER)

| ID | Task | Release | Covered |
| --- | --- | --- | --- |
| R1 Intake, template round trip, 5+ header variants, agent off by default | T5, T6, T19, T28 | 1 / 1.1 | Yes |
| R2 Parsers incl. vPC/MLAG, PBR, VRF RIBs on all platforms; 50k lines ≤ 2 s; no copyleft | T8–T10; T24, T27 | 1 / 1.1 | Yes, with TextFSM instead of ttp + hier_config (FD-4); PBR detected, not modelled (FD-24) |
| R3 vPC/MLAG peer and peer-link consistency | T9, T13, T14 (SR-8, SR-18), T18, T24 | 1 / 1.1 | Yes; no "reviewed" override (FD-21) |
| R4 Bidirectional walk; routes only where needed; asymmetry; redistribution; Batfish; 20 devices < 5 s | T13, T15, T16, T25, T26 | 1 / 1.1 | Yes |
| R5 Guardrails, native safety wrappers, simulated re-check | T14, T17b | 1 | Yes; safety nets optional and conditional (FD-19); simulation on GAI's model |
| R6 Live read-only pre-check and post-check | T12, T18, T20 | 1 | Yes |
| R7 Blast radius, conflict detection, NetBox VLAN cross-check | T17b, T14 (SR-12, NetBox warning) | 1 | Yes |
| R8 CIS hygiene, running = startup, six-month review | T13/T14 (two rules), T29, T18; L7 | 1 / 1.1 / later | Partly: the PCI 1.2.7 review export is L7 (WP-20 follow-up) |
| R9 Device-group batch entry | T31 | 1.1 | Yes |
| LATER Transactional apply, FortiOS, RouterOS | L1, L2 | later | By design |

### Not covered, and why

- Automated apply: Release 1 is plan only by Hafiz's decision; both reports support it (WP-17).
- Dynamic routing changes, PBR modelling, VRF route leaking: large blast radius; reported as
  *unknown*.
- PCI DSS 1.2.7 six-month review export: an operating report on all configs (L7, WP-20 follow-up).
- Change-record export and compliance mapping: WP-12 T14; WP-22 puts every field it needs into the
  hashed plan.

## Decision log (short)

1. Release 1 stays plan only; refresh, simulation, differential check and post-check close the loop.
2. Release 1 plans IOS/IOS-XE and NX-OS with vPC, with ASA as gateway and route hop; Onyx and FTD in
   February.
3. Route analysis ships in Release 1; the single-gap route line ships if merged by 20 January.
4. One parser engine (TextFSM) plus GAI's own templates; ttp and hier_config rejected with evidence.
5. A lab capture on day 1 answers the open device questions before the parsers are built.
6. Switch and route plans live inside the one hashed plan through a shared writer that WP-22 creates.
7. Intake accepts a request with change items and no flow.
8. Uploads are hostile: checked in the API, parsed in the worker.
9. vPC one-sided changes are refused with no override; edge protections and safety nets are offered,
   never forced.
10. Recommend option B: WP-22 on 29 January with email approval quoting the plan hash; portal
    approvals (WP-12) in February.
11. Step 5: all nine of Antigravity's required changes accepted (five as proposed, four with a
    different fix); all three optional items accepted in modified form; one claimed source
    (vPC VLAN suspension) not confirmed and left unverified.
12. The worker writes plans only through one `SECURITY DEFINER` helper with a fixed lifecycle; no
    table grants.
13. Network drift attribution matches exact (section, line) pairs, and open network plans stay
    candidates for 14 days.
14. An item edit supersedes a `proposed` plan and is refused under an `approved` one; every edit
    carries `row_version`.
15. New rule SR-18: a plan never builds on a vPC that is already inconsistent, except to repair it
    first.
16. Release 1 is 38 agent-days in 24 PRs on three Antigravity streams; critical path 16 days, two
    days of slack; option B still recommended.

## Sources (accessed 2026-12-31)

- PyPI JSON for ttp 0.10.1 (MIT), hier-config 4.0.0 (MIT), defusedxml 0.7.1 (PSF), openpyxl 3.1.5
  (MIT): https://pypi.org/pypi/ttp/json, https://pypi.org/pypi/hier-config/json,
  https://pypi.org/pypi/defusedxml/json, https://pypi.org/pypi/openpyxl/json
- hier_config 4.0.0 wheel (`hier_config/models.py`, `Platform` enum), read without running it:
  https://pypi.org/project/hier-config/4.0.0/
- openpyxl documentation, Security section (defusedxml): https://openpyxl.readthedocs.io/en/stable/
- Cisco Nexus 5000 vPC operations guide (allowed VLAN as a Type-2 parameter):
  https://www.cisco.com/en/US/docs/switches/datacenter/nexus5000/sw/operations/n5k_vpc_ops.html
- Cisco, *Troubleshoot vPC inconsistency issues on Nexus*:
  https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/nx-os-software/217989-troubleshoot-vpc-inconsistency-issues-on.html
- Cisco Community, *Revert timer will not complete and leaves a configuration lock*:
  https://community.cisco.com/t5/routing/revert-timer-will-not-complete-and-leaves-a-configuration-lock/td-p/3824757
- Cisco Community, *Config revert command?*: https://community.cisco.com/t5/routing/config-revert-command/td-p/3371872
- Cisco Nexus 9000 NX-OS System Management Configuration Guide 10.1(x), *Configuring Rollback*
  (`show diff rollback-patch`, `rollback running-config checkpoint`, ten checkpoints):
  https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/configuration/system-management/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-101x/m-configuring-rollback.html
- Cisco IOS XE Everest 16.6, *Configuration Rollback Confirmed Change* (archive prerequisite):
  https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/config-mgmt/configuration/xe-16-6/config-mgmt-xe-16-6-book/cm-config-rollback-confirmed-change.pdf
- Cisco Catalyst 9000 VLAN configuration guide, *Configure VTP*:
  https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/lyr2-fwd/vlan/vlan-configuration-guide/configure-vtp.html
- Cisco IE3x00 IP routing guide, VRF-Lite ARP (`show ip arp vrf <vrf-name>`):
  https://www.cisco.com/c/en/us/td/docs/IIOT/switches/ie3x00/config/ip-routing/ip-routing/g_configuring-vrf-lite/configuring_the_user_interface_for_arp.html
- NVIDIA Onyx user manual, MLAG interface configuration and general IP routing commands (for T24):
  https://networking-docs.nvidia.com/onyxum/3.10.4800/mlag-interface-configuration,
  https://networking-docs.nvidia.com/onyxum/3.10.4800/general-ip-routing-commands
- Market and standards sources: see the two research reports (Claude's sources S1–S56 with URLs;
  Antigravity's sources are search-redirect links and are treated as unverified).
