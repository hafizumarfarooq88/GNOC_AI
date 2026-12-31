# WP-22 — Portal Phase 3c: switch and router changes (VLANs, trunks, ports, routes), plan only

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 3c (added 2026-12-02) |
| Status | **Final plan, WORKFLOW step 4 (2026-12-31).** Replaces the draft of 2026-12-02. Next: step 5 (Antigravity final review in `docs/research/wp-22-switch-router-changes/agy-final-review.md`), step 6 (summary to Hafiz) |
| Inputs | [BRIEF](../research/wp-22-switch-router-changes/BRIEF.md), [Claude research](../research/wp-22-switch-router-changes/claude-research.md), [Antigravity research](../research/wp-22-switch-router-changes/agy-research.md), [Claude plan](../research/wp-22-switch-router-changes/claude-plan.md), [Antigravity plan](../research/wp-22-switch-router-changes/agy-plan.md), and the code cited below |
| Depends on | WP-20 merged (stored configs, `l2-l3-state` show outputs, driver layer, fan-out runner). WP-12 is **not** a build dependency: see the scope decision |
| Planned by | Claude (final plan, from both agents' research and plans) |
| Built by | **Antigravity, every task (T1–T23 in Release 1, T24–T32 in Release 1.1)** |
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
6. **Switch change planner** for IOS/IOS-XE and NX-OS (vPC-aware) with 17 safety rules, each a guard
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
not typing speed, set the pace. Release 1 is ≈ 33.5 agent-days in 23 PRs; with two Antigravity
streams the critical path is ≈ 16 days.

**WP-12 (portal approvals) is not built** (no approval routes exist under `gai/api/routes/`), and
no code writes `gai.plans` today (only `gai/api/read_store.py` reads it). Both WP-22 and WP-12 were
in the Release 1 scope agreed on 2026-11-15.

### The decision (plain words, for Hafiz)

> WP-22 and WP-12 together are too much to finish safely by 29 January with one team. Pick one:
>
> **A. Both.** Build WP-22 and the core of WP-12 (review and final approval in the portal,
> scheduling, implementation status) at the same time, from 4 January, as three parallel streams.
> On 29 January engineers approve switch, router and firewall plans in the portal.
> Risk: Claude must check about 30 pull requests and two lab gates in three weeks; if anything slips,
> both slip, and the lab week is shared.
>
> **B. WP-22 first, portal approvals in February.** Build WP-22 only. On 29 January engineers get
> the switch and router checks, plans and post-checks in the portal, and approve the plan **by email
> as today**, quoting the plan's fingerprint (its sha256, printed on every pack). Portal approvals
> (WP-12) follow in February with Release 1.1.
> Risk: approvals stay outside GAI for about four more weeks.

**Recommendation: B.** The safety rules and the lab gate are what make engineers trust the module;
B keeps them intact with two days of slack, while A has none. Email approval is what the team does
today, and the pack's printed sha256 binds the email to the exact plan. The safety rules are not cut
in either option.

### Calendar (option B; option A adds a third stream with the same dates)

| Date | What |
| --- | --- |
| 1 Jan | Step 5: Antigravity final review. Step 6: summary to Hafiz; A or B |
| 2–3 Jan | T1 lab capture (lab stream); T2, T3 (stream 2); T4 (stream 1) |
| by 8 Jan | T2–T10 merged (model, intake, parsers) |
| **14 Jan** | **Cut checkpoint 1:** if T13 (L2 path check) is not merged, T15 (route analysis) moves to Release 1.1 |
| by 18 Jan | T11–T20 merged |
| **20 Jan** | **Cut checkpoint 2 and freeze:** T16 (line B) ships only if merged; after today, fixes only |
| 20–24 Jan | T23 lab gate (Antigravity runs, Claude re-runs independently); WORKFLOW step 9 (Antigravity security scans and pen test of the WP-22 surface) and step 10 (Claude security review) in parallel |
| 25–27 Jan | Fixes, re-run of failed scenarios, two-engineer result check |
| 28 Jan | Go/no-go: each feature's mode set from the lab result (see Rollout) |
| 29 Jan | Live |

## Order and dependencies

```
Lab stream:  T1 (lab capture + fixtures) ───────────────────────────────────────────┐ ... T23 (lab gate)
                 │ (fixtures feed T8–T10)                                            │
Stream 1:    T4 (items, VLAN sets, input safety, guards) ─ T7 (model + vendor contract) ─┬─ T8 (IOS/IOS-XE)
                                                                                    ├─ T9 (NX-OS + vPC)
                                                                                    └─ T10 (ASA) [stream 2]
             T8, T9, T10 ─ T11 (topology + host locator) ─ T13 (L2 path check) ─ T14 (switch planner) ─ T16 (route line, line B)
Stream 2:    T2 (migration A) ─ T3 (migration B) ─ T5 (upload safety, tables, template) ─ T6 (API, intake)
             T3 + T11 ─ T12 (refresh, state age) ─ T15 (route analysis, after T11)
             T14 + T15 ─ T17 (plan record, impact, pack) ─ T18 (post-check)
             T6 ─ T19 (portal: change table)      T13..T18 ─ T20 (portal: checks, plans, post-check)
             T21 (observability) after T18 ─ T22 (docs) ─ T23 (lab gate)
```

Critical path: T4 → T7 → T9 → T11 → T13 → T14 → T17 → T18 → T20 ≈ 16 agent-days (2 to 18 January).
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
guard, T4); the only bridge to devices is `gai/netstate/refresh.py`, which may import only
`gai.backups.runner`. `gai/api` may not import `gai.drivers` (existing guard
[code: tests/guards/test_drivers_readonly.py:7-8]), so every refresh runs in the worker.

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
- Host locator: (1) NetBox IP on a device interface; (2) gateway = SVI, sub-interface or FHRP group
  holding the IP **in the right VRF**; (3) ARP read on **every** FHRP member; (4) MAC walk across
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
4. Gateway SVI or sub-interface exists, is up, holds the subnet, on every FHRP member.
5. vPC: VLAN on both peers' member port-channels and on the peer-link; consistency status read.
6. Native VLAN mismatch across a link: warning.
7. Policy routing (`ip policy route-map`) on a gateway interface: hop *unknown: policy routing not
   modelled*.

Verdict per flow: `ok`, `needs_change` (each missing piece becomes a proposed change item with one
click, from a mapping table in code with a test per row), or `unknown` with the reason.

### Switch change planner

Input: confirmed items or `needs_change` results. Output per device: ordered steps, commands,
back-out (exact inverse from the current lines), pre- and post-check commands, warnings, the
simulated re-check and the differential result. The 17 safety rules are in the section
[Safety rules and their guard tests](#safety-rules-and-their-guard-tests). Simulation applies the
steps to a copy of `NetState` with the vendor's `apply_to_model` and re-runs the item's check; a plan
whose re-check fails is never *ready*.

**Optional safety nets in the pack** (each verified on the lab images in T1 and T23; GAI never adds
configuration the engineer did not ask for):

- NX-OS: `checkpoint gai-fcr-<id>` before; `show diff rollback-patch checkpoint gai-fcr-<id>
  running-config` after (exact syntax UNVERIFIED, T1 checks it); alternative back-out `rollback
  running-config checkpoint gai-fcr-<id>`; `no checkpoint gai-fcr-<id>` after a passing post-check.
- IOS/IOS-XE: `configure terminal revert timer <n>` and `configure confirm` **only** when the stored
  config already has an `archive` block; otherwise not offered. Field reports say the revert timer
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
[code: gai/fcr/intake.py:187-199, 312]. T17 creates the **shared canonical plan writer**
`gai/plans/canonical.py`: a Pydantic model with named sections, canonical JSON (sorted keys, no
timestamps), `plan_sha256`, and the writer for `gai.plans` and `gai.plan_changes`. WP-22 fills the
`network` section (per-device steps, commands, back-out, checks, warnings, safety nets, impact,
state ages and evidence hashes). WP-12 T12 adds the `firewall` section, impact and back-out to the
same writer, so one `plan_sha256` and one approval cover the whole request; approvals already bind
to `(plan_id, plan_sha256)` [code: db/migrations/versions/0001_initial_schema.py:204-214]. The pack is
also stored as run artifacts, which the drift matcher already reads
[code: gai/configstore/drift.py:37-48], so an applied planned line is matched to its FCR from day one.

### Intake

- **Change table** per FCR. Rows come from typing, a Word table or an Excel sheet (R1), the email
  body (R1.1). Header synonyms in `gai/netchange/table_headers.toml` (switch / device / hostname; ip;
  port / interface; vlan / vlans / tag; mode; action; native vlan; destination / subnet; next hop /
  gateway; vrf; current config; note). Action words map to kinds through a table in code; anything
  else is `not_understood` with the raw cells shown as text.
- **Excel template** generated from the item models (data-validation lists, example rows with
  RFC 5737 values such as `198.51.100.0/24` via `192.0.2.1`); re-importing it unchanged gives exactly
  the example rows.
- **File safety:** the API checks the bytes (extending `gai/fcr/upload_check.py`, which already
  checks `.docx` size, ZIP structure, macros, external relationships and entity declarations
  [code: gai/fcr/upload_check.py:65-140]) and stores the file; **parsing runs in a worker job** that
  calls `scripts/fcr-change-items-import.py`, never in the API process. Limits: `.xlsx` and `.docx`
  only (`.xls`, `.doc`, `.xlsm` refused); ≤ 10 MB; ZIP members checked before opening (total
  uncompressed ≤ 50 MB, ratio ≤ 100); no `vbaProject.bin`, no external links; ≤ 20 sheets and ≤ 2,000
  data rows; `load_workbook(read_only=True, data_only=True)` so formulas are never evaluated (a
  formula cell without a cached value is `not_understood`). Every exported cell starting with `=`,
  `+`, `-`, `@`, tab or carriage return is prefixed with `'`.
- **One intake path:** `FcrIntake` gains `change_items: list[ChangeItemIn]`, and its validator changes
  from "at least one flow" to "at least one flow **or** one change item"
  [code: gai/fcr/intake.py:175-176]. `gai.fcrs.source` gains `portal_form` and `excel_upload`
  (today `word_upload`, `inbox`, `jira` [code: db/migrations/versions/0008_runs_and_intake.py:222]).
  A portal form asks for summary, GCR and GNOC CR numbers (required by the existing constraint
  [code: db/migrations/versions/0008_runs_and_intake.py:266-270]) and opens an empty table.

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
- `gai.fcrs.source` CHECK extended with `portal_form`, `excel_upload`.
- `SECURITY DEFINER` functions, each writing one hash-chained `audit_log` row with before and after:
  `gai.api_add_change_items`, `gai.api_update_change_item`, `gai.api_withdraw_change_item`,
  `gai.api_confirm_change_items` (only `unconfirmed` → `confirmed`),
  `gai.api_mark_uplink_reviewed` (reason required).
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
  and DELETE).
- `gai.plan_changes.change_type` CHECK extended with `switch_cli_block`, `route_cli_block`
  (today a closed firewall list [code: db/migrations/versions/0001_initial_schema.py:187-202]).
  Trigger: a row of a network type may reference (in `payload.change_item_ids`) only `confirmed`
  items of the same FCR.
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
    `show vpc consistency-parameters global`, `show spanning-tree`, `show hsrp all`, `show vrrp`,
    `show ip arp detail vrf all`.
  - ASA: none (the seeded set already has `show nameif`, `show arp`, `show route`, `show failover`).
  - Onyx and FTD: Release 1.1 (T24, T27).
- `gai.settings` rows (the table exists [code: db/migrations/versions/0001_initial_schema.py:299-305]):
  `netstate.max_state_age_h = 4`, `netchange.edge_port_max_macs = 5`, `netchange.l2.mode`,
  `netchange.route.mode` (each `off | shadow | on`, default `off`).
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
- Capture every `l2-l3-state` v2 command and the running config, in normal state and in six variant
  states (VLAN missing, trunk one-sided, port-channel, STP-blocked link, one-sided vPC VLAN, static
  route missing).
- Record answers to the open questions: does vPC come up on NX-OSv 9000; what `show vpc
  consistency-parameters` reports for a one-sided allowed-VLAN change (Type-1, Type-2 or neither;
  Cisco's Nexus 5000 guide says Type-2, see Sources); is there an all-VRF ARP form on the IOS-XE image;
  exact `show diff rollback-patch` syntax; does the IOS revert timer fire with `archive` configured;
  NX-OS checkpoint count limit on the image.

**Acceptance:** (1) one fixture directory per platform and state, each file with its sha256 in a
manifest; (2) `tools/qa/sanitize_fixture.py` output contains no address outside RFC 5737 / RFC 1918
and no secret (gitleaks clean); (3) each open question has a yes/no/value answer in the capture
report, or "not possible on this image" with the reason; (4) every device's config after the session
equals its pre-session backup (diff attached).

### T2 — Migration A: change items and intake sources (0.5 day)

**Files:** `db/migrations/versions/<next>_network_change_items.py`, `tests/db/test_network_change_items.py`,
`tests/db/test_api_role.py`, `docs/database.md`.
**Acceptance:** (1) up/down/up; (2) `gai_api` cannot INSERT/UPDATE/DELETE `change_items` directly
(permission error) and can call the five functions; (3) editing `params` of a confirmed row leaves it
`unconfirmed` with `confirmed_by` and `uplink_reviewed` cleared; (4) each function writes one
`audit_log` row with before and after; (5) `uplink_reviewed=true` with a blank reason is refused;
(6) `fcrs.source='portal_form'` accepted, `'other'` refused; (7) the privileges test passes.

### T3 — Migration B: state, topology, check results, plan change types, `l2-l3-state` v2, settings (1 day)

**Files:** `db/migrations/versions/<next>_network_state_and_checks.py`,
`tests/db/test_network_state_and_checks.py`, `tests/db/test_l2l3_schedule_platform_resolution.py`,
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
(8) the four settings rows exist with their defaults.

### T4 — Item model, VLAN sets, interface names, input safety, guards, dependency pins (1 day)

**Files:** `gai/netchange/items.py`, `gai/netstate/vlanset.py`, `gai/netstate/ifnames.py`,
`gai/netchange/validate.py`, `pyproject.toml` (pin `textfsm==2.1.0`, `ntc-templates==9.3.0`,
`openpyxl==3.1.5`, `defusedxml==0.7.1`; lock files regenerated), `tests/guards/test_repo_guards.py`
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
and a planted `import netmiko` in `gai/netchange/` (test of the test); (5) G14 licence gate passes.

### T5 — Upload safety, Word/Excel table reader, Excel template, import and template scripts (1.5 days)

**Files:** `gai/fcr/upload_check.py` (`validate_xlsx_bytes`), `gai/netchange/tables.py`,
`gai/netchange/table_headers.toml`, `gai/netchange/template.py`, `scripts/fcr-change-items-import.py`,
`scripts/fcr-change-table-template-export.py`, `gai/worker/allowlist.py`, `tests/unit/test_change_tables.py`,
`tests/unit/test_change_tables_hostile.py`, `tests/unit/test_upload_check.py`,
`tests/fixtures/change_tables/` (20 requests, 5 header layouts, merged cells, blank leading rows),
`docs/scripts/README.md`.
**Acceptance:** (1) ≥ 95% of fixture rows map to the right kind and **0** are guessed; (2) the five
layouts give the exact expected rows; (3) the template re-imports to exactly its example rows;
(4) each hostile file (zip bomb, XXE, billion laughs, `.xlsm`, `vbaProject.bin` renamed to `.xlsx`,
external link, formula without cache, 2,001 rows, 21 sheets, 11 MB) is refused with a plain message
and no traceback; (5) exported cells starting with `= + - @`, tab or CR are escaped; (6) both scripts
pass `tests/guards/test_scripts.py` and support `--dry-run`, `--json`, `--input`, `--output` and exit
codes 0/1/2.

### T6 — Change-table API and intake contract (1 day)

**Files:** `gai/api/routes/change_items.py`, `gai/fcr/intake.py`, `gai/api/read_store.py`,
`gai/api/app.py`, `tests/api/test_change_items_api.py`, `tests/unit/test_intake_change_items.py`,
`web/src/api/schema.d.ts` (regenerated).
**Interface (under `/api/v1`):** `GET/POST /fcrs/{id}/change-items`, `PATCH/DELETE
/fcrs/{id}/change-items/{n}`, `POST /fcrs/{id}/change-items/confirm`, `POST
/fcrs/{id}/change-items/{n}/uplink-reviewed`, `POST /fcrs/{id}/change-items/import` (202, starts the
worker job), `POST /change-items/validate`, `GET /fcrs/change-table-template.xlsx`, `POST /fcrs/new`.
Permissions: `fcr.submit` add, edit, import; `fcr.review` confirm and uplink-reviewed; `fcr.read` read.
**Acceptance:** (1) 403 for each wrong role; (2) planning an unconfirmed row returns 409; (3) a
Jira-sourced and a Word-sourced FCR with the same items store identical rows apart from `source`;
(4) an intake with change items and no flow is accepted, one with neither is refused; (5) import adds
rows and never deletes; (6) validate returns "interface not on that device" for a fixture device;
(7) `gai/api` still does not import `gai.drivers`, `openpyxl` or `docx` parsing beyond `upload_check`.

### T7 — NetState model, evidence and vendor contract (1 day)

**Files:** `gai/netstate/model.py`, `gai/netstate/evidence.py`, `gai/vendors/__init__.py`,
`gai/vendors/contract.py`, `pyproject.toml` (entry-point group), `tests/contract/test_vendor_contract.py`,
`tests/contract/dummy_vendor/`, `gai/api/routes/network.py` (`GET /network/capabilities`).
**Acceptance:** (1) a dummy vendor registered only by a test entry point passes the contract suite
and appears in `/network/capabilities` with zero edits to `gai/netstate`, `gai/netchange`, `gai/api`,
`web/` (file hashes compared before and after); (2) importing a vendor module from `gai/netchange` is
refused by an AST guard; (3) Cisco switchport, FortiOS VLAN-interface and RouterOS bridge-VLAN
fixture states give the same `L2Membership` set; (4) no secret pattern in any fixture `NetState` JSON.

### T8 — IOS/IOS-XE vendor module: parsers (2 days)

**Files:** `gai/vendors/ios/` (`__init__.py`, `parse.py`, `config.py`,
`templates/cisco_ios_show_interfaces_trunk.textfsm`), `tests/unit/test_vendor_ios_parse.py`.
**Acceptance:** (1) each T1 fixture yields the exact expected `NetState`; (2) every fact has evidence
with line number and sha256; (3) a corrupted output marks only dependent facts *unknown* and
increments the parse-failure counter; (4) a 50,000-line config parses in ≤ 2 s (`bench` marker);
(5) a 5 MB hostile output finishes in ≤ 5 s; (6) the refresh rule for IOS ARP follows T1's answer.

### T9 — NX-OS vendor module: parsers including vPC (2 days)

**Files:** `gai/vendors/nxos/` (templates for `show interface trunk`, `show spanning-tree`,
`show vpc consistency-parameters global`), `tests/unit/test_vendor_nxos_parse.py`.
**Acceptance:** T8 (1)–(5), plus (6) the vPC pair fixture yields domain, roles, peer-link and vPC id
per port-channel; (7) the reserved VLAN range comes from `system vlan ... reserve` when set, else
3968–4094.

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

### T12 — Path state refresh and state-age policy (1 day)

**Files:** `gai/netstate/refresh.py`, `scripts/device-network-state-collect.py`,
`gai/worker/activities.py`, `gai/worker/workflows.py`, `gai/api/routes/network.py` (`POST
/fcrs/{id}/network/refresh`, `device.show`, starts a worker job), `tests/unit/test_refresh.py`,
`tests/worker/test_refresh_workflow.py`.
**Acceptance:** (1) refresh of 10 replay devices at parallel 10 finishes in ≤ 90 s; (2) a device
older than `netstate.max_state_age_h` makes the verdict *unknown* unless an override with a reason
exists, stored in `network_check_results.override_*` and audited; (3) one failing device does not stop
the others and is reported; (4) the device lock is held per device as for any WP-20 run; (5) every
command sent passes `readonly.check` (mock transport).

### T13 — L2 path check (2 days)

**Files:** `gai/netchange/l2path.py`, `gai/netchange/fix_items.py`, `scripts/fcr-switch-path-check.py`,
`scripts/fcr-intake-plan.py` (new step, skipped with a reason when `netchange.l2.mode=off`),
`tests/unit/test_l2path.py`, `docs/scripts/README.md`.
**Acceptance:** fixtures for: all OK; VLAN missing on one access switch; VLAN allowed on one end of a
trunk only; VLAN pruned; edge port on the wrong VLAN; host behind a port-channel; host behind a vPC
with the VLAN missing on the peer-link; STP-blocked link skipped and named; new server
(`subnet_only`); Onyx or FTD hop (*unknown*, "not modelled in Release 1"); PBR on the gateway
(*unknown*). Each gives the exact expected hops and verdict; every `needs_change` maps to an item;
a 20-device path checks in ≤ 5 s.

### T14 — Switch change planner: render, safety rules, simulation, differential (3 days)

**Files:** `gai/netchange/switch_plan.py`, `gai/netchange/simulate.py`, `gai/netchange/differential.py`,
`gai/vendors/ios/render.py`, `gai/vendors/nxos/render.py`, `scripts/device-switch-changes-plan.py`,
`tests/guards/test_switch_plan_safety.py`, `tests/unit/test_switch_plan.py`,
`tests/fixtures/golden/{ios,nxos}/`.
**Acceptance:** (1) golden command files for every item kind on both vendors; (2) SR-1 to SR-17 each
have a fixture the planner refuses or warns on exactly as specified; (3) Hypothesis: plan then
back-out restores the original allowed list (10,000 examples); (4) the bare `switchport trunk allowed
vlan <list>` form never appears in any rendered output; (5) a plan whose simulated re-check fails is
never `ready`; (6) the differential check flags a planted extra change; (7) a conflicting open FCR
gives the SR-12 warning; (8) VLAN create: a NetBox VLAN with the same id at the site but another name,
or no NetBox VLAN, gives a warning (recorded NetBox response, read through the existing
`ReadOnlyNetBoxClient.list` [code: gai/netbox_readonly.py:84]).

### T15 — Route path analysis, read-only (2 days)

**Files:** `gai/netchange/routepath.py`, `gai/netchange/l3graph.py`, `scripts/device-route-path-check.py`,
`tests/unit/test_routepath.py`, `tests/fixtures/netstate/route7/`.
**Acceptance:** on a seven-device fixture with two VRFs: (1) route missing on one router only →
exactly one `needs_route` with the proposed next hop; (2) needed both directions → two; (3) already
reachable → none, every hop explained; (4) ECMP with one failing branch of two → that branch named;
(5) asymmetric stateful firewall → not ready, both paths shown; (6) HSRP members disagree → parity
warning; (7) `redistribute static` without a route-map → warning; (8) default toward the anchor
counts as OK; (9) loop detected and named; (10) PBR on a path interface → that hop *unknown*;
(11) 20-device walk ≤ 5 s.

### T16 — Route line for the single-gap case (line B, 1 day)

**Files:** `gai/netchange/route_plan.py`, `gai/vendors/{ios,nxos,asa}/render.py` (route lines),
`tests/unit/test_route_plan_single_gap.py`, golden files.
**Acceptance:** (1) golden IOS `ip route`, NX-OS `ip route` under `vrf context`, ASA `route` lines with
RFC 5737 values; (2) after simulation both walks pass; (3) more than one gap or a non-connected next
hop is refused with "multi-hop routing plan arrives in Release 1.1".

### T17 — Canonical plan writer, network plan record, impact summary, implementation pack (1.5 days)

**Files:** `gai/plans/canonical.py`, `gai/netchange/plan_record.py`, `gai/netchange/impact.py`,
`gai/netchange/pack.py`, `scripts/fcr-network-plan-generate.py`,
`scripts/fcr-network-implementation-pack-export.py`, `tests/unit/test_canonical_plan.py`,
`tests/unit/test_network_plan_record.py`, `tests/unit/test_network_impact.py`, `docs/scripts/README.md`.
**Interface:** impact summary = devices, ports, VLANs, MACs affected, vPC pairs, VTP domain members,
redistribution reach, uplink overrides, state-age overrides; level `high` if any uplink override, vPC
change, VTP-server VLAN create or redistribution reach; `medium` if any trunk change; else `low`
(table in code). Pack per device: ordered steps, commands, back-out, checks, optional safety nets,
`copy running-config startup-config`, checklist; header with FCR, GCR, GNOC CR and `plan_sha256`.
**Acceptance:** (1) changing any command, back-out line, warning, impact field or safety-net text
changes `plan_sha256`; (2) the pack from the script equals the portal download (same hash); (3) the
canonical writer accepts a second section (a test `firewall` section) without changing the network
section's bytes; (4) when WP-12 approvals exist, a pack for an unapproved plan is refused; before
WP-12, the pack is watermarked "Not approved in GAI: approve by email quoting this sha256";
(5) the drift matcher marks an applied planned line as matched to the FCR
(`match_changed_lines_to_fcrs`); (6) every impact-level row has a test.

### T18 — Post-check after the manual apply (1.5 days)

**Files:** `gai/netchange/postcheck.py`, `scripts/fcr-network-postcheck-validate.py`,
`gai/worker/workflows.py`, `gai/api/routes/network.py` (`POST /fcrs/{id}/network/postcheck`,
`fcr.status_update`), `tests/unit/test_network_postcheck.py`.
**Acceptance:** (1) re-collects the plan's devices (T12), re-runs the L2 check and route analysis,
stores a `postcheck` row with the `plan_sha256` it checked; (2) the pre/post running-config diff is
limited to planned lines; any other changed line is listed as unplanned and fails the check;
(3) running ≠ startup on a touched device is a finding; (4) vPC devices include `show vpc
consistency-parameters`; (5) ≤ 2 min for 10 replay devices; (6) `postcheck_passed(fcr_id, device_id)
-> bool` is documented for WP-12 T7's "Implemented" rule.

### T19 — Portal: change table (1.5 days)

**Files:** `web/src/features/changes/ChangeTable.tsx`, `ItemForm.tsx`, `UploadTable.tsx`,
`web/src/features/fcrs/FcrQueuePage.tsx` (title and type filter), `web/e2e/change-table.spec.ts`.
**Acceptance:** (1) Playwright: add, edit, delete, upload, template download, confirm selected and all
valid, uplink-reviewed with reason; (2) row status visible as text and icon; (3) axe clean at 1280 and
768 px; (4) keyboard-only add → confirm; (5) raw cells of a `not_understood` row render as text (an
`<img onerror>` cell does not execute); (6) no CSP errors in the console.

### T20 — Portal: network checks, device plans, post-check (2 days)

**Files:** `web/src/features/changes/SwitchPath.tsx`, `RouteLines.tsx`, `DevicePlan.tsx`,
`StateFreshness.tsx`, `PostCheck.tsx`, `web/src/features/fcrs/PathDiagram.tsx`,
`web/e2e/network-checks.spec.ts`.
**Acceptance:** (1) Playwright on fixture FCRs from T13–T18; (2) *unknown* never rendered green (class
and text asserted); (3) the evidence drawer shows quoted line, source, hash and age; (4) Refresh hidden
without `device.show`, Post-check hidden without `fcr.status_update`; (5) axe clean; keyboard-only
items → confirm → plan; (6) a `shadow` mode banner shows on every result when the feature is in shadow.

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
| G-2 | No device I/O outside `gai/netstate/refresh.py`; refresh only through the WP-20 runner and `readonly.check` | `tests/guards/test_netchange_no_device_io.py` (T4); existing `tests/guards/test_drivers_readonly.py` |
| G-3 | Only confirmed rows are planned | DB trigger test (T3) and API 409 test (T6) |
| G-4 | *Unknown* is never OK | Unit tests (T13, T15) and Playwright class/text assertion (T20) |
| G-5 | Every command, back-out, warning, impact and safety-net text is inside `plan_sha256` | T17 acceptance (1) |
| G-6 | Stale state (> 4 h) blocks *ready* unless an audited override exists | T12 acceptance (2) |
| G-7 | Rendered values are typed and injection-proof | `tests/guards/test_switch_plan_inputs.py` (≥ 200 hostile values, T4) |

Switch planner rules (`tests/guards/test_switch_plan_safety.py`, T14; one failing fixture each):

| ID | Rule |
| --- | --- |
| SR-1 | Trunk VLAN changes use only `switchport trunk allowed vlan add` or `remove` (Onyx: `allowed-vlan add`/`remove`); the bare form is never rendered. A trunk at `all` already carries the VLAN; removing from `all` or adding to `none` asks the engineer to choose |
| SR-2 | Reserved VLANs refused: 1; IOS 1002–1005; NX-OS reserved range (default 3968–4094, or the configured one); Onyx IPL VLAN (R1.1) |
| SR-3 | VTP: create only on `server`, `transparent` or `off`; on a client the plan points at the server and lists every domain member that will receive the VLAN; revision mismatch between servers is a warning |
| SR-4 | Uplink protection on `port_mode_set`: neighbour is a switch, router or firewall (CDP/LLDP or NetBox role), more than `netchange.edge_port_max_macs` MACs, a LAG or vPC member, or the peer-link → refused unless `uplink_reviewed` with a reason, set by `fcr.review` and audited |
| SR-5 | Trunk → access lists every VLAN and MAC that will stop; access → trunk states the native VLAN and renders explicit `switchport mode trunk` (encapsulation only where the port negotiates it) |
| SR-6 | Removing a VLAN from a trunk that is its only path to the gateway is refused, with the hosts listed |
| SR-7 | Port-channel members are never changed one by one; the plan targets the port-channel |
| SR-8 | vPC: a change to a vPC port-channel, a vPC VLAN or the peer-link is planned on **both peers in one plan**, peer-link first, then primary, then secondary; one-sided is refused, **no override**. Post-check reads `show vpc consistency-parameters` |
| SR-9 | STP order: VLAN create core → distribution → access, removal reversed; when no switch sets a root priority for the new VLAN, warn and offer (engineer-selected) the core priority line |
| SR-10 | Injection-proof rendering: VLAN names `[A-Za-z0-9_-]{1,32}`; descriptions printable ASCII ≤ 80 characters without newline, `;`, `\|`, `!`, `#` or control characters; interfaces only from the parsed model, never the cell text; VLAN ids as `int`; prefixes and next hops through `ipaddress` |
| SR-11 | The requester's "current config" cell is compared with the stored config; a difference is a warning and the stored config wins |
| SR-12 | Another open FCR with a not-yet-implemented `plan_changes` row on the same device and interface, or the same VLAN in the same VTP domain → warning naming that FCR |
| SR-13 | Native VLAN is never changed implicitly; native VLAN 1 on a touched trunk is a warning |
| SR-14 | A shutdown or err-disabled target port is a warning; `no shutdown` only when the item asks for it |
| SR-15 | Voice VLAN and port-security lines on an access port are preserved and listed in the back-out |
| SR-16 | Edge protections (`portfast` / `port type edge`, BPDU guard) are never added implicitly; offered as an engineer-selected option |
| SR-17 | Minimality: the differential check between base and simulated model touches only the planned (device, interface, VLAN) tuples; any extra is a blocking finding |

## Security and threat model

| Threat | Where | Control | Test (task) |
| --- | --- | --- | --- |
| Config injection through a cell (VLAN name with newline, `Gi1/0/1\nreload`) | Renderers | SR-10; typed values only | `test_switch_plan_inputs.py` (T4), golden scan (T14) |
| Malicious upload (zip bomb, XXE, billion laughs, macro, formula, huge sheet) | Upload check, reader | Byte checks in the API; parsing in a worker job; `defusedxml`; `data_only=True`; limits | Hostile fixtures (T5) |
| Formula injection into an engineer's Excel | Template and exports | `'` prefix on `= + - @`, tab, CR | T5 |
| Stored XSS through raw cells or evidence lines | Portal | Rendered as text; no `dangerouslySetInnerHTML`; existing CSP | T19 (5), T20 |
| Planning or approving rows nobody confirmed (including agent rows) | DB, API | Trigger on `plan_changes`; API 409; status changes only through `gai.api_*` functions | T2, T3, T6 |
| Requester marks their own uplink change as reviewed | API | `uplink-reviewed` needs `fcr.review`; reason required; audited | T2, T6 |
| Plan changed after approval | Plan record | Everything inside `plan_sha256`; approvals bound to `(plan_id, plan_sha256)`; post-check records the hash it checked; email approval quotes the hash (option B) | T17, T18 |
| A write command reaching a device | Refresh, post-check | WP-20 runner only; `readonly.check` and the SQL allowlist; API never imports drivers; AST guard on the new packages | Existing guards + T4, T12 |
| Device-supplied strings (VRF names in per-VRF ARP commands) | Refresh | Every generated command through `readonly.check`; VRF name pattern-checked | T12 (5) |
| Secrets in the model, UI or evidence | Parsers | Parsers read masked configs only | T7 (4) |
| Stale state hides someone else's change | Checks | 4 h limit, automatic refresh, audited override; post-check re-collects | T12, T18 |
| Override abuse | Checks | Overrides counted (`gai_netchange_overrides_total`), alert on spikes, listed in the impact summary | T17, T21 |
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
   after apply, consistency clean. (If vPC does not work on the image, T1 says so and this runs on
   fixtures, stated in the release notes.)
5. VTP: VLAN create with one switch as VTP client: the plan points at the server.
6. Stale state: change a trunk by hand after the last collection: the plan-time refresh sees it.
7. Route analysis: new subnet behind the router: only the devices that need a route are named; an
   asymmetric path through the ASA is flagged not ready.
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
| Plans | Switch planner with SR-1..17; route line single gap (line B) | Multi-gap route planner | Dynamic routing |
| Approval | Option B: email quoting `plan_sha256`; option A: WP-12 portal | WP-12 portal (option B) | Standard-change pre-approval |
| Apply | By hand, with pack and post-check | By hand | Automated (WP-17) |

## Risks

| Risk | Effect | Mitigation |
| --- | --- | --- |
| Schedule (two streams, 2 days of slack) | Late or thin Release 1 | Option B; cut checkpoints 14 and 20 Jan; shadow mode as a safe landing |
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
- **WP-12 T12** builds on `gai/plans/canonical.py` (created by WP-22 T17) and adds the `firewall`
  section; **WP-12 T7** includes the WP-22 pack and uses `postcheck_passed()`.
- **WP-21 T2** consumes `gai/netstate/` and the vendor parsers instead of writing its own.
- **WP-20 T9** note: the `l2-l3-state` sets for ios, iosxe and nxos are versioned by WP-22 T3.
- **PORTAL-PLAN** Phase 3c: points to this file.

## What is still unverified

- vPC on NX-OSv 9000 in PNETLab; Onyx image availability (T1).
- The class (Type-1, Type-2 or neither) of a one-sided allowed-VLAN vPC mismatch on NX-OS 9000:
  Cisco's Nexus 5000 guide says Type-2; Antigravity's report says Type-1 (unverified source) (T1).
- An all-VRF ARP command on the lab IOS-XE image; exact `show diff rollback-patch` syntax; NX-OS
  checkpoint count limit (Antigravity's "10", unverified) (T1).
- Whether the IOS revert timer fires reliably on the lab images (T1, T23).
- Task durations: build pace is measured (WP-20 merges); audit and lab pace is an estimate.
- No code was run for this plan; every code fact comes from reading files, plus `pip show`,
  the ntc-templates file list and the hier_config 4.0.0 wheel contents.

---

## Kickoff prompt for Antigravity

Three first tasks start together after step 6 (T1 lab stream, T2 stream 2, T4 stream 1). Each prompt
names one task; swap the task id and branch for the next task in the same stream.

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
| FD-10 | Where the network plan lives | Inside `gai.plans`, one `plan_sha256` | Own table `change_item_plans` with a hash per row | **Inside `gai.plans`, through a shared canonical writer created by WP-22 (T17)** | One approval for the whole request; approvals already FK to `(plan_id, plan_sha256)`. Neither plan noticed that **no code writes `gai.plans` today**; WP-22 creates the writer, WP-12 T12 extends it |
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
| FD-26 | Impact summary | R1 in the hashed plan | R1 (CM-4 blast radius) | **R1 (T17)** | Agreed |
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
| Engineer approval before any change | T17 (pack refused or watermarked); WP-12 | 1 |
| Manual apply in R1; automated later | Whole WP; L1 | 1 / later. The research supports keeping the split |
| PNETLab live testing | T1, T23 | 1 |

### Claude's research (MUST, SHOULD, LATER)

| ID | Task | Release | Covered |
| --- | --- | --- | --- |
| R-M1 Word/Excel to rows, confirm, raw unread rows | T4, T5, T6, T19 | 1 | Yes |
| R-M2 Fresh state | T12, T18 | 1 | Yes |
| R-M3 Host location | T11 | 1 | Yes (Onyx hosts T24) |
| R-M4 Per-hop verdict with evidence; *unknown* never OK | T13, T20 | 1 | Yes |
| R-M5 vPC/MLAG pair safety | T9, T11, T14 (SR-8), T18; T24 | 1 (vPC) / 1.1 (MLAG) | Yes |
| R-M6 Trunk add/remove only | T14 (SR-1) | 1 | Yes |
| R-M7 VTP-safe create, reserved VLANs | T14 (SR-2, SR-3) | 1 | Yes |
| R-M8 STP-aware ordering | T8, T9, T14 (SR-9) | 1 | Yes |
| R-M9 Port-mode safety | T14 (SR-4, SR-5) | 1 | Yes |
| R-M10 Simulate before showing | T14 | 1 | Yes |
| R-M11 Nothing else changed | T14 (SR-17) | 1 | Yes |
| R-M12 Injection-proof rendering | T4, T14 (SR-10) | 1 | Yes |
| R-M13 Implementation pack | T17 | 1 | Yes |
| R-M14 Post-check | T18 | 1 | Yes |
| R-M15 Change record fields (PCI 6.5.1, NIST CM-3(2), CM-4(2)) | T17 (fields in the hashed plan) | 1 | Partly: the export and mapping file are WP-12 T14 |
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
| R3 vPC/MLAG peer and peer-link consistency | T9, T14 (SR-8), T18, T24 | 1 / 1.1 | Yes; no "reviewed" override (FD-21) |
| R4 Bidirectional walk; routes only where needed; asymmetry; redistribution; Batfish; 20 devices < 5 s | T13, T15, T16, T25, T26 | 1 / 1.1 | Yes |
| R5 Guardrails, native safety wrappers, simulated re-check | T14, T17 | 1 | Yes; safety nets optional and conditional (FD-19); simulation on GAI's model |
| R6 Live read-only pre-check and post-check | T12, T18, T20 | 1 | Yes |
| R7 Blast radius, conflict detection, NetBox VLAN cross-check | T17, T14 (SR-12, NetBox warning) | 1 | Yes |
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
- Market and standards sources: see the two research reports (Claude's sources S1–S56 with URLs;
  Antigravity's sources are search-redirect links and are treated as unverified).
