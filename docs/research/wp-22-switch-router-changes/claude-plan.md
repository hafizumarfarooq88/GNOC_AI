> **Superseded by the final plan in WP-22:** [`docs/workpackages/WP-22-switch-and-router-changes.md`](../../workpackages/WP-22-switch-and-router-changes.md) (2026-12-31). This file is kept as the WORKFLOW step 3 record.

# WP-22 combined plan (Claude, WORKFLOW step 3): switch and router changes

| | |
| --- | --- |
| Inputs | `BRIEF.md`, `claude-research.md`, `agy-research.md` (this folder); `docs/workpackages/WP-22-switch-and-router-changes.md` (draft of 2026-12-02); `PORTAL-PLAN.md`; `WP-12`, `WP-20`, `WP-21`; the code under `gai/`, `scripts/`, `db/migrations/versions/`, `web/`, `tests/guards/` |
| Not read | `agy-plan.md` (written at the same time, as WORKFLOW step 3 requires) |
| Author | Claude (solution-architect role) |
| Date | 2026-12-31. Release 1 goes live on 2027-01-29, 29 days from now |
| Output of | WORKFLOW step 3. Step 4 merges this with `agy-plan.md` into `docs/workpackages/WP-22-*.md` |
| Evidence key | **[code: path:line]** = I read that file and line in this repository today. **[CR Sn]** = source Sn in `claude-research.md`. **[AR §n]** = section n of `agy-research.md`. **UNVERIFIED** = not confirmed; the lab gate or a named task must confirm it |

---

## 0. What I checked in the code (facts the plan builds on)

| Fact | Evidence |
| --- | --- |
| Drivers exist for `ios`, `iosxe`, `nxos`, `asa`, `ftd`, `onyx`; each declares only `{"show","backup"}` | [code: gai/drivers/registry.py:61-78] |
| `register_driver()` exists, so the registry itself can take new entries, **but** the platform lists around it are closed: `PlatformId` and `DetectedOsId` are fixed `Literal`s, `NETMIKO_DEVICE_TYPES` is a fixed dict, the read-only guard has a fixed `SUPPORTED_PLATFORMS` set and a `show `/`dir ` prefix rule, and the SQL twin `gai.show_command_allowed` mirrors it | [code: gai/drivers/registry.py:46-48], [code: gai/drivers/base.py:27-37], [code: gai/drivers/readonly.py:10-21, 67-78], docstring [code: gai/drivers/readonly.py:3-4] |
| `gai/api` must never import `gai.drivers` (guard). Any "refresh state now" must run in the worker, not the API | [code: tests/guards/test_drivers_readonly.py:7-8] |
| The `l2-l3-state` set is seeded for six platforms; it has no port-channel, vPC, FHRP, per-VLAN STP, switchport detail on IOS/NX-OS, or VRF ARP | [code: db/migrations/versions/0016_backup_schedules_and_api_writes.py:664-692] |
| The `l2-l3-state-4h` schedule stores the IOS-XE set id | [code: 0016_backup_schedules_and_api_writes.py:719-730], id lookup on line 722 |
| A set update makes a new row (new id, version + 1) and deactivates the old one | [code: 0016_backup_schedules_and_api_writes.py:133-153] |
| ntc-templates 9.3.0 and TextFSM 2.1.0 are already installed as Netmiko dependencies, both Apache-2.0 (`pip show`). They have templates for IOS `show vlan`, `show vtp status`, `show interfaces switchport`, `show etherchannel summary`, `show spanning-tree`, `show cdp/lldp neighbors detail`, `show mac-address-table`, `show ip arp`, `show ip route`, `show standby brief`, `show vrrp brief`; NX-OS `show vlan`, `show interface switchport`, `show port-channel summary`, `show vpc`, `show ip arp` (also `detail vrf all`), `show ip route`, `show hsrp all`; ASA `show route`, `show arp` | `ls .venv/lib/python3.12/site-packages/ntc_templates/templates` (980 files) |
| ntc-templates 9.3.0 has **no** template for IOS or NX-OS `show interfaces trunk`, NX-OS `show spanning-tree` (only `_root`), `show vpc consistency-parameters`, ASA `show nameif`, FTD `show route`, or anything for Mellanox/Onyx | same listing; grep for `mlnx|mellanox|onyx` returns nothing |
| `openpyxl` 3.1.5 (MIT) is in the dev venv but **not** declared in `pyproject.toml`; `hier_config` and `ttp` are not installed | `pip show openpyxl` ("Required-by:" empty); [code: pyproject.toml:11-37] |
| `python-docx` 1.2.0 is pinned and parses with `resolve_entities=False` (no XML entity expansion) | [code: pyproject.toml:20]; `.venv/.../docx/oxml/parser.py:19` |
| Script names are checked by a regex: platform token from `asa-to-fmc|fmc|ftd|asa|ios|nxos|onyx|device|netbox|jira|fcr|gai`, action from a fixed list (no `build`, no `locate`). The draft WP-22 names `network-topology-build.py`, `network-host-locate.py`, `switch-change-commands-generate.py`, `route-change-plan.py` would all **fail** this guard | [code: tests/guards/test_scripts.py:18-22] |
| The LLM import guard covers `fwexpert`, `scripts`, `gai/fmc`, `gai/asa`, `gai/collectors`, `gai/ipam_sync`, `gai/ftd`, `gai/fpa` only; new packages must be added | [code: tests/guards/test_repo_guards.py:21-22] |
| Approvals are bound to `(plan_id, plan_sha256)` by a composite foreign key; one decision per plan version | [code: db/migrations/versions/0001_initial_schema.py:166-184, 204-214] |
| `gai.plan_changes.change_type` is a closed CHECK list of firewall change types | [code: 0001_initial_schema.py:187-202] |
| The drift matcher already reads FCR artifacts and `plan_changes` payloads to decide whether a changed config line belongs to an FCR | [code: gai/configstore/drift.py:37-48, 162] |
| `gai.fcrs.source` allows only `word_upload`, `inbox`, `jira`; `FcrIntake` has `flows` and `intent` but no change items | [code: 0008_runs_and_intake.py:222], [code: gai/fcr/intake.py:22, 77-103] |
| The FCR device picker only selects firewalls; routers and switches on the path are ignored | [code: gai/fcr/devices.py:61-63] |
| API writes go through `SECURITY DEFINER` `gai.api_*` functions with an audit row (39 such functions today); the `gai_api` table grants are pinned by a test | [code: 0016_...py:133-171]; [code: tests/db/test_api_role.py:29-66] |
| RBAC permissions that exist and this plan uses: `fcr.submit`, `fcr.analyse`, `fcr.review`, `device.show`, `device.read` | [code: gai/api/rbac.py:25-60] |
| No `schemas/` folder exists (the draft's `schemas/change_item.json` has no home); no approval API exists yet (WP-12 unbuilt) | `ls schemas` fails; route list of `gai/api/routes/*.py` |
| `docs/how-to/12-*.md` is already taken (`12-run-ci-on-your-own-runner.md`), so the draft's "how-to 12" collides | `ls docs/how-to` |
| Batfish image is pinned and running, `pybatfish` is pinned only in `deploy/tools/requirements.in`; no code under `gai/` uses it | [code: deploy/versions.env:7-8], `deploy/tools/requirements.in` |
| WP-20 lab gate (T12) checklist is still unticked; it says the Onyx image is "only if the image exists" | [code: docs/qa/lab/WP-20-T12-checklist.md:47-52] |
| Build order agreed with Hafiz on 2026-12-02: WP-20, then WP-22, then WP-12, then WP-21 | project memory note "GAI is end-to-end network automation" |

---

## 1. Decision table: where the two reports differ

"Claude" = `claude-research.md`; "agy" = `agy-research.md`. Where agy's point rests only on
its own citations, I note that every agy source is a `vertexaisearch.cloud.google.com/grounding-api-redirect/...`
link [AR §7]: these are search-engine redirect tokens, not stable primary URLs, so I treat
agy-only facts as UNVERIFIED unless Claude's sources or the code confirm them.

| # | Point | Claude | agy | Choice | Reason |
| --- | --- | --- | --- | --- | --- |
| D1 | Release 1 apply | Plan only, engineer applies | Same, keep split | **Keep: no device writes in Release 1** | Both agree. PCI DSS 6.5.1 needs approval, testing and back-out, not automation [CR S36]; safe-apply primitives differ and some are reported unreliable [CR S47, S48] |
| D2 | Release 1 platforms | IOS/IOS-XE + NX-OS (vPC); ASA only if a fixture exists; Onyx, FTD later | IOS/IOS-XE, NX-OS, ASA, FTD routing **and** Onyx | **IOS/IOS-XE + NX-OS (vPC) for planning; ASA as gateway and route hop. Onyx and FTD in Release 1.1 (Feb 2027)** | ntc-templates has nothing for Onyx (verified, §0), so Onyx needs hand-written templates; the Onyx lab image may not exist [code: WP-20-T12-checklist.md:52]; FTD interfaces/routes come from the FMC export, which no parser reads today. ASA stays because most GNOC flows end on an ASA sub-interface gateway and ntc has ASA `show route`/`show arp` templates. An Onyx or FTD hop in Release 1 yields `unknown` with the reason, never OK |
| D3 | Routes in Release 1 | Read-only route analysis in R1; route command planner R1.1 | Basic static route walk and plan in R1 | **R1: read-only route analysis (both directions, ECMP, asymmetric firewall) that names the devices that need a route and the proposed next hop (T14). Rendering the route line for the single-gap case is T15, behind the cut line. Anchor-based multi-hop planner, redistribution preference and Batfish are R1.1** | Hafiz named routes explicitly, so R1 must answer "which devices need a route, and why not the others". Rendering one `ip route` line is easy once the analysis is right; the analysis is the risk. The cut line protects the date |
| D4 | Parser stack | Own model; own config section parser; TextFSM for show outputs; no Genie; ciscoconfparse2 is GPLv3 | ntc-templates + ttp + hier_config | **ntc-templates/TextFSM (already installed; pin explicitly) + GAI-owned TextFSM templates for the gaps; own config section parser; no ttp, no hier_config, no Genie, no ciscoconfparse2** | One template engine, not two: every gap ttp would fill can be a TextFSM template GAI owns. hier_config does not support Onyx or ASA [CR S19] and its remediation is line-oriented; GAI's add/remove-only trunk rule must not depend on how a library treats `switchport trunk allowed vlan` (I found no source on that, UNVERIFIED). Genie is heavy and Cisco-only. ciscoconfparse2 is GPLv3 [CR S55] |
| D5 | Fresh state | Targeted refresh of path devices at plan time; max age 4 h with audited override | One-click live read-only pre-check and post-check | **Both: automatic targeted refresh at plan time and at post-check, plus a "Refresh state" button; runs in the worker; 4 h max age, audited override** | Same idea. The API may not import drivers [code: tests/guards/test_drivers_readonly.py:7-8], so the button starts a worker job through the existing WP-20 run-now path |
| D6 | Device safety nets in the manual pack | Primitives unreliable; automation later | Mandatory IOS `archive` + revert timer, NX-OS `checkpoint` wrapper in every pack | **Optional, per platform, in the pack: NX-OS named `checkpoint` before and `rollback running-config checkpoint` as the alternative back-out (exec commands, no config change); IOS `configure terminal revert timer` only when the stored config already has an `archive` block; GAI never adds `archive` config itself. Each is verified on the lab images in T22** | The revert timer needs an archive path and has field reports of not firing (Cisco community threads, see §7 sources); adding `archive` would be an unrequested config change. agy's "NX-OS keeps at most 10 checkpoints" is UNVERIFIED for Nexus 9000; the pack deletes its own checkpoint after a passing post-check |
| D7 | CIS edge-port defaults | Warn on hygiene; never generate extras | Emit `portfast` + `bpduguard` by default on access ports | **Warn, and offer "add edge protections" as an engineer-selected option, off by default** | Unrequested lines break the "only what is needed" promise and the "nothing else changed" check (R-M11). The option makes them planned lines when the engineer wants them |
| D8 | vPC / MLAG one-sided change | Refused | Refused unless marked reviewed with a reason | **Refused, no override.** Orphan ports (single-attached, not a vPC member) are not covered by the rule | A one-sided change on a vPC member or the peer-link is never correct; if GAI's model is wrong (port is really an orphan), the fix is the data, which the engineer can show with a refresh |
| D9 | WP-21 dependency | Reverse it: WP-22 owns parsers, WP-21 T2 consumes | Same, or sequence WP-21 first | **WP-22 owns `gai/netstate/` and the vendor parsers; WP-21 T2 consumes them** | Agreed build order is WP-22 before WP-21; one parser per platform |
| D10 | Vendor module design | Entry-point vendor packages with a contract test suite | Not designed (TTP fallback for Onyx) | **Claude's design, plus: platform-neutral `device-*` and `fcr-*` scripts (no per-vendor scripts, so the script-name guard needs no change per vendor), and a Release 1.1 task to make the driver read-rules table-driven (T29)** | The registry accepts new entries but the read-only guard, OS detection and SQL allowlist do not (§0) |
| D11 | File safety on upload | Injection guard on rendered values | Not covered | **Both rendered-value injection guard (R-M12) and file-level limits: size, zip expansion ratio, no macros (`.xlsm` refused), `data_only=True` (formulas never evaluated), `defusedxml` installed so openpyxl uses it, row and sheet caps; formula-injection escaping in every exported sheet** | A requester controls the file; GNOC engineers open the exported template in Excel |
| D12 | "Nothing else changed" | Model diff must touch only planned tuples (R-M11); post-check config diff limited to planned lines (R-M14) | Not covered | **Keep Claude's** | Batfish/Forward differential pattern [CR S27, S1]; cheap with GAI's own model |
| D13 | Impact / blast radius | Relies on WP-12 T12 | Deterministic CM-4 blast-radius score in the hashed plan (R7) | **Deterministic impact summary for network items inside the hashed plan in R1 (T16); WP-12 T12 shows it** | NIST CM-4 asks for impact analysis before the change [AR §3.2]; the numbers (devices, ports, VLANs, MACs affected, vPC pairs, VTP domain members, redistribution reach) come straight from the model |
| D14 | Conflicting open changes | Not covered | Detect duplicate/conflicting open items on the same device/port (R7) | **R1 warning in the switch planner (T13)** | One SQL query over open FCRs' planned `plan_changes`; prevents two windows editing the same trunk |
| D15 | NetBox VLAN cross-check | Topology drift NetBox vs CDP/LLDP (R-S6) | Cross-check new VLAN IDs and names against NetBox/WP-21 | **R1.1 (T28), with WP-21's VLAN finder** | WP-21 builds the NetBox VLAN reads; doing it twice wastes R1 time |
| D16 | Device-group batch entry | Not covered | One action expands to per-device items (R9) | **R1.1 (T30)** | Useful, not needed for the named request types |
| D17 | STP | Per-VLAN state; skip blocked links; core→access order; root-move warning (R-M8) | `guard root` check when adding trunks | **Claude's rules in R1; `guard root`/BPDU guard checks as hygiene warnings in R1.1 (T28)** | Ordering and root placement prevent outages; guard checks are hygiene |
| D18 | VTP | Create only on server/transparent/off; revision-mismatch warning | Warn on every switch in a VTP server domain | **Both** | Same goal; listing domain members is part of the impact summary |
| D19 | Route walk depth | ECMP all branches; FHRP gateway check; PBR out of scope | ECMP, FHRP standby parity, PBR | **R1: ECMP all branches; FHRP gateway check on every member; PBR on a path interface makes that hop `unknown: policy routing not modelled`. FHRP static-route parity warning in the R1.1 planner. PBR modelling later** | Detecting PBR is one config match; modelling it is a project. `unknown` is honest |
| D20 | Redistribution | Warn on every redistribution point the route reaches | Recommend route `tag` + route-map | **R1: warning when `redistribute static` exists without a route-map. R1.1 planner offers a tag** | The R1 analysis shows the risk; the tag belongs with route rendering |
| D21 | Batfish | L3 second opinion, differential; not Onyx/MikroTik | Same; anchor on live RIBs because configs miss external routes | **Both, R1.1 (T25)** | No code uses Batfish today (§0); RIB-anchored walk is the plan, Batfish the second opinion |
| D22 | Post-check content | Fresh collection, re-run checks, planned-lines-only diff, vPC consistency | Same plus `running == startup` (PCI 1.2.8) | **Both (T17)** | Startup configs are already a stored kind [code: 0013_device_config_management.py:210] |
| D23 | Intake bar | ≥ 95% rows mapped on 20 fixture requests with 5 layouts; 0 guessed | 5+ header variants, merged cells, blank rows; template round-trips 100% | **Both bars** | They measure different things |
| D24 | Script names | Draft names | Draft names | **Renamed to pass the guard**: e.g. `device-topology-snapshot.py`, `device-host-location-check.py`, `fcr-switch-path-check.py`, `device-switch-changes-plan.py`, `device-route-path-check.py` | [code: tests/guards/test_scripts.py:18-22] |
| D25 | Where switch plans live | Draft: own table `change_item_plans` with its own sha256 per row | Hashed plan, WP-12 T12 | **Inside the canonical plan in `gai.plans` (one `plan_sha256`), with per-device `gai.plan_changes` rows of new types `switch_cli_block`, `route_cli_block`** | One approval covers firewall rule + VLAN + trunk + port + route; approvals already FK to `(plan_id, plan_sha256)`; the drift matcher already reads `plan_changes` payloads (§0) |
| D26 | Max state age | Draft 24 h; Claude 4 h + refresh | 24 h is too stale | **4 h + automatic refresh** | MAC entries age out in minutes; refresh is cheap |
| D27 | Performance bars | 8-switch path ≤ 5 s; 50,000-line parse ≤ 2 s; 500-switch topology ≤ 60 s | 20-device path < 5 s; 50,000-line parse < 2 s | **R1: 20-device L2/L3 path ≤ 5 s, 50,000-line parse ≤ 2 s, refresh of 10 devices ≤ 90 s. R1.1: 500-switch topology ≤ 60 s, 50-device route walk with 100,000 routes each ≤ 3 s** | Take the stricter bar where both exist |
| D28 | Email body intake | R1.1 | Opt-in assist in R1 | **R1.1 (T27)** | Off by default anyway; R1 time goes to the analysis |
| D29 | ITIL standard changes | Mark "standard change candidate" item kinds (R-S9) | Standard only after Phase 7 shadow | **R1: a boolean in the item-kind registry only; no pre-approval behaviour** | Costs one field; the policy comes with Phase 7 |
| D30 | How-to number | 12 | — | **13** (`docs/how-to/13-plan-switch-and-router-changes.md`) | 12 is taken (§0) |

---

## 2. The plan (work package format)

### 2.1 Goal

An engineer gives GAI any switch, router or flow request (typed into a change table, or uploaded
as a Word or Excel file). GAI finds where each host connects, walks the L2 and L3 path on fresh
state, says per hop what is fine and what is missing, quoting the config or show line it used,
writes the exact per-device commands, back-out and checks **only where a change is needed**,
proves the plan on a copy of the model, and after the engineer applies it by hand, proves it on
the devices. All of it is deterministic Python, runnable by hand from `scripts/`, and bound into
the same hashed plan and approval as the firewall rule.

**Done (Release 1)** means: on the PNETLab topology, every lab-gate scenario (T22) gives the
result an experienced engineer would have written, every check shows its evidence line, `unknown`
is never shown as OK, and the post-check after a manual apply passes or names the failure.

### 2.2 Scope and non-goals

**In scope (all releases of WP-22):** change items `vlan_create`, `vlan_remove`, `trunk_vlan_add`,
`trunk_vlan_remove`, `port_mode_set`, `static_route_add`, `static_route_remove`; the change
table with Word/Excel import and an Excel template; L2 path check for every flow; switch change
planner with safety rules; route analysis and planner; implementation pack and post-check for
these items; vendor modules for IOS/IOS-XE, NX-OS, ASA, Onyx, FTD (read side); the vendor
contract for FortiOS and RouterOS.

**Non-goals (and why):**
- Pushing config to any device (Phase 7 / WP-17). Release 1 is plan only (D1).
- VXLAN/EVPN, multicast, QoS, wireless, PBR modelling, dynamic routing changes (OSPF/BGP
  neighbours, filters): the GNOC's request types don't need them, and NDFC/Apstra/Catalyst Center
  own fabric provisioning [CR §6 "What to leave out"].
- A general digital twin: GAI builds a purpose-built model for these checks [CR S56].
- Route leaking between VRFs: reported as "leak, not modelled", not planned.
- Cumulus (unsupported, as in WP-20).
- Any LLM in `gai/netstate/`, `gai/netchange/`, `gai/vendors/` or `scripts/`.

### 2.3 Release 1 versus later, and the calendar

29 calendar days remain. WP-12 (approval, implementation status) and WP-21 are also unbuilt, and
the agreed order puts WP-22 first. Estimates below are **agent-days**: one Antigravity build
plus Claude's audit and fix cycle for one PR, from the pace of WP-20 (eleven task audits written
on 2026-12-02/03 per the audit files' timestamps; timestamps can reflect later edits, so treat
this as rough).

| Release | Tasks | Agent-days | Critical path |
| --- | --- | --- | --- |
| **Release 1, line A (must ship 29 Jan)** | T1–T14, T16–T22 | ≈ 31 | T1 → T3 → T6 → T8 → T10 → T12 → T13 → T16 → T17 → T19 → T22 ≈ 20 days |
| Release 1, line B (ships only if merged by 20 Jan) | T15 | 1 | after T14 |
| **Release 1.1 (February 2027)** | T23–T31 | ≈ 17 | — |
| Later (Phase 7 / WP-17 and vendor packages) | L1–L6 | not estimated | — |

**Calendar (proposed):** 2–20 Jan build in **two parallel Antigravity streams** (stream 1: model,
parsers, analysis, planner; stream 2: migrations, intake, API, screens, docs), freeze 21 Jan, lab
gate 22–26 Jan, fixes 27–28 Jan, live 29 Jan. **WP-12's minimum for Release 1 (approval T1, T2,
T5; implementation status T7) needs a third stream from 6 Jan, or the date moves.** That is a
product decision for Hafiz, in plain words: "WP-22 and WP-12 together don't fit in one stream by
29 January. Run them side by side, or ship WP-22 without approvals in the portal (engineers
approve by email as today) and add approvals in February?"

**Cut rule:** if T12 (L2 path check) is not merged by 15 Jan, T14 (route analysis) moves to
Release 1.1 and Release 1 ships the L2 path check, the switch planner, the pack and the post-check.
Safety rules are never cut to save time.

### 2.4 Design

#### 2.4.1 Layers

```
intake (gai/netchange/items.py, tables.py)        ← change table, Word/Excel, template
   │ confirmed ChangeItem rows (gai.change_items)
   ▼
state (gai/netstate/)  ← stored running config + l2-l3-state show outputs (WP-20), refreshed at plan time
   │ NetState per device (vendor-neutral model, every fact with Evidence)
   ▼
topology + host locator (gai/netstate/topology.py, locate.py)   ← NetBox cables, CDP/LLDP, LAG/vPC/MLAG collapse
   ▼
checks (gai/netchange/l2path.py, routepath.py)  → verdict ok / needs_change / unknown, per hop, with evidence
   ▼
planner (gai/netchange/switch_plan.py, route_plan.py) → vendor render → simulate → differential check
   ▼
plan record (gai.plans + gai.plan_changes, one plan_sha256) → implementation pack → manual apply → post-check
```

Vendor-specific code lives only in `gai/vendors/<vendor>/`. Everything above it is
vendor-neutral and must not import a vendor module directly (guard test, T6).

#### 2.4.2 Vendor module contract (adding Fortinet or MikroTik needs no core edit)

Each vendor is a package `gai/vendors/<vendor>/` registered through a Python entry point in the
group `gai.vendors` (declared in `pyproject.toml` `[project.entry-points."gai.vendors"]`). Core
loads vendors with `importlib.metadata.entry_points(group="gai.vendors")`; a later vendor can
also ship as a separate distribution.

```python
class VendorModule(Protocol):
    vendor_id: str                                   # "ios", "nxos", "asa", "onyx", later "fortios", "routeros"
    platforms: frozenset[str]                        # driver platform ids it covers, e.g. {"ios", "iosxe"}
    capabilities: frozenset[VendorCapability]        # "parse", "l2_check", "switch_plan", "route_check", "route_plan"
    item_kinds: frozenset[ChangeItemKind]            # what the planner may render for it
    def command_set(self, name: str) -> list[str]: ...           # its l2-l3-state commands
    def parse(self, inputs: StateInputs) -> NetState: ...        # config + show outputs -> model, with Evidence
    def render(self, step: PlannedStep, state: NetState) -> DeviceCommands: ...   # commands, back-out, pre/post checks
    def apply_to_model(self, step: PlannedStep, state: NetState) -> NetState: ... # same semantics, for simulation
    def rules(self) -> list[SafetyRule]: ...                     # vendor-only safety rules (e.g. Onyx IPL VLAN)
    def reserved_vlans(self, state: NetState) -> VlanSet: ...
```

- The model (`gai/netstate/model.py`) already expresses the shapes other vendors use: VLAN
  membership on an interface (Cisco), VLAN-as-interface (FortiOS), and bridge VLAN table with PVID
  per port (RouterOS) all map to `L2Membership(port, vlan, tagged|untagged)` [CR §8, S50].
- Scripts are platform-neutral (`device-*`, `fcr-*`), so a new vendor needs no new script and no
  change to the script-name guard.
- **Bar (T6 acceptance):** a dummy vendor package registered by an entry point in the test
  passes the shared contract suite and appears in `GET /network/capabilities` with **zero edits**
  to `gai/netstate/`, `gai/netchange/`, `gai/api/` or `web/` (guard test diffs the import graph).
- **What still needs a core change today, and the fix:** the driver layer's platform lists and the
  SQL read-only allowlist (§0). T29 (Release 1.1, before any new vendor) moves read rules into a
  table `gai.read_command_rules(platform, kind, pattern)` used by both `gai.drivers.readonly.check`
  and `gai.show_command_allowed`, opens `DetectedOsId` to `str` with a registry of detectors, and
  lets a vendor package ship its own driver class, Netmiko type and paging commands. After T29 a
  new vendor = new package + one new migration that inserts its rows + fixtures.

#### 2.4.3 Parsers (licences respected)

| Need | Tool | Licence |
| --- | --- | --- |
| Show outputs with an existing template | ntc-templates 9.3.0 + TextFSM 2.1.0 (already installed via Netmiko; T3 pins both explicitly) | Apache-2.0 (verified with `pip show`) |
| Show outputs with no template (IOS/NX-OS `show interfaces trunk`, NX-OS `show spanning-tree`, `show vpc consistency-parameters`, ASA `show nameif`; Onyx in R1.1) | GAI-owned TextFSM templates in `gai/vendors/<vendor>/templates/`, each with a sanitised fixture | GAI's own |
| Running config | Own section-tree parser per vendor (indentation and `!`/`exit` sections), reusing the section logic idea in `gai/configstore/diff.py` (`_cli_line_sections`) | GAI's own |
| Excel | `openpyxl` (pin `==3.1.5` in `pyproject.toml`) + `defusedxml` (pin) | MIT; PSF (G14 licence gate checks both) |
| Word | `python-docx==1.2.0` (already pinned) | MIT |
| Not used | ttp, hier_config, Genie (D4); ciscoconfparse2 (GPLv3) | — |

Rules: a parser failure for a command marks the facts that need it `unknown` (never OK) and
increments `gai_netstate_parse_failures_total`. Every fact carries `Evidence(source_kind
config|show, config_version_id | show_output_id | artifact_id, line_no, text, sha256)`. Parsers
read the **masked** config (`gai.configstore.store.mask_for_platform`), so no secret ever reaches
the model or the UI.

#### 2.4.4 Topology and host location (port-channel, vPC/MLAG)

- **Links:** NetBox cables first, CDP/LLDP second; disagreements are drift rows and the check
  states which source it used.
- **Collapse:** members of a port-channel become one logical link (`kind='lag'`). A vPC
  port-channel on two NX-OS peers (from `show vpc` + `show port-channel summary`) is **one logical
  link to a pair** (`kind='vpc'`, `logical_group='vpc:<domain>:<id>'`), and the peer-link is
  `kind='peer_link'`. Onyx MLAG (`mlag-port-channel`, IPL) gets the same shape in R1.1.
- **Host locator** (bar set by IP Fabric host-to-gateway [CR S7]):
  1. NetBox IP assigned to a device interface → done (`confidence=netbox`).
  2. Gateway: the SVI, sub-interface or FHRP group whose subnet holds the IP **in the right VRF**.
  3. ARP → MAC on **every** FHRP member (the standby may hold the entry).
  4. MAC walk: follow the learned port; continue across a trunk or LAG to a known switch; a MAC
     learned on a vPC peer-link or MLAG IPL means "look on the peer", never "edge".
  5. Not in ARP (new server): `confidence=subnet_only`, the path check covers every access switch
     that carries the VLAN, and the result says so. Never OK on its own.
- IOS has no all-VRF ARP command in the seeded set; T11's refresh runs `show ip arp vrf <name>`
  per VRF found in the config (each passes `readonly.check`) and stores the outputs as run
  artifacts with sha256 (the `show_outputs` table needs a command-set id). Whether a single
  all-VRF form works on the lab IOS-XE image is UNVERIFIED; T7 checks it.

#### 2.4.5 L2 path check

For each flow, for each endpoint: locate (2.4.4), then find the path from the edge port to the
gateway (or to the other edge when both ends share a VLAN): shortest path over the topology,
skipping links STP blocks for that VLAN (and naming them), treating a vPC/MLAG link as reaching
both peers. Checks per hop, each with its evidence line:

1. VLAN exists and is active (VTP mode and domain noted).
2. VLAN allowed on the outgoing trunk **and** the neighbour's incoming trunk, not pruned
   ("allowed and active" in `show interfaces trunk`).
3. Edge port: access on that VLAN, or trunk with the VLAN allowed; native and voice VLAN noted.
4. Gateway: SVI or sub-interface exists, is up, holds the subnet, on every FHRP member.
5. vPC/MLAG: VLAN on both peers, on the peer-link, and consistency status from `show vpc`.
6. Native VLAN mismatch on a link: warning.
7. PBR on a gateway interface: hop `unknown: policy routing not modelled` (D19).

Verdict per flow: `ok`, `needs_change` (each missing piece converts into a change item with one
click; the mapping is a table in code with a test per row), or `unknown` with the reason (host not
found, device state older than the limit, platform not modelled in this release, parse failure).

#### 2.4.6 Switch change planner and safety rules

Inputs: confirmed items, or `needs_change` results. Output per device: ordered steps, commands,
back-out, pre-check and post-check commands, warnings, the simulated re-check and the differential
result. Every rule below is a guard test in `tests/guards/test_switch_plan_safety.py` with a
failing fixture.

| ID | Rule |
| --- | --- |
| SR-1 | Trunk VLAN changes only ever use `switchport trunk allowed vlan add|remove` (Onyx: `allowed-vlan add|remove`). The bare form is never rendered. A trunk at `all` already carries the VLAN (item reported "already allowed"); removing from `all` or adding to `none` asks the engineer to choose |
| SR-2 | Reserved VLANs refused: 1; IOS 1002–1005; NX-OS reserved range (default 3968–4094, read from `system vlan ... reserve` when configured); Onyx IPL VLAN (R1.1) |
| SR-3 | VTP: create only on `server`, `transparent` or `off`; on a client the plan points at the server and lists every domain member that will receive the VLAN; revision mismatch between servers is a warning |
| SR-4 | Uplink protection on `port_mode_set`: neighbour is a switch/router/firewall (CDP/LLDP capability or NetBox role), more than `netchange.edge_port_max_macs` (default 5) MACs, a LAG member, a vPC member or peer-link → refused unless marked "uplink change, reviewed" with a reason (audited) |
| SR-5 | Trunk → access lists every VLAN and MAC that will stop; access → trunk states the native VLAN and renders explicit `switchport mode trunk` (and `switchport trunk encapsulation dot1q` only where `show interfaces switchport` says the port negotiates encapsulation) |
| SR-6 | Removing a VLAN from a trunk that is its only path to the gateway is refused, with the hosts (MAC table) listed |
| SR-7 | Port-channel members are never changed one by one; the plan targets the port-channel |
| SR-8 | vPC/MLAG: any change to a vPC member port-channel, a vPC VLAN or the peer-link is planned on **both peers in one plan**, peer-link first, then primary, then secondary; one-sided is refused with no override (D8). Post-check reads `show vpc consistency-parameters`. The exact Type-1/Type-2 class of an allowed-VLAN mismatch is UNVERIFIED [CR §12] and is a lab-gate scenario |
| SR-9 | STP order: VLAN create runs core → distribution → access; removal reversed. When no switch has `spanning-tree vlan <range> priority` covering a new VLAN, warn that root will be elected by lowest bridge MAC and offer (engineer-selected) the core priority line |
| SR-10 | Injection-proof rendering: VLAN names `[A-Za-z0-9_-]{1,32}`; descriptions printable ASCII, ≤ 80 characters, no newline, `;`, `|`, `!`, `#` or control characters; interfaces rendered only from the parsed interface name, never from the cell text; VLAN ids as `int`; prefixes and next hops through `ipaddress`. Renderers accept typed values only |
| SR-11 | The requester's "current config" cell is compared with the stored config; a difference is a warning and the stored config wins |
| SR-12 | Conflict: another open FCR has a not-yet-implemented `plan_changes` row on the same device and interface, or the same VLAN on the same VTP domain → warning naming that FCR (D14) |
| SR-13 | Native VLAN is never changed implicitly; native VLAN 1 on a touched trunk is a hygiene warning |
| SR-14 | A shutdown or err-disabled target port is a warning; `no shutdown` is rendered only when the item asks for it |
| SR-15 | Voice VLAN and port security lines on an access port are preserved and listed in the back-out |
| SR-16 | Edge protections (`portfast`/`port type edge`, BPDU guard) are never added implicitly; offered as an option (D7) |
| SR-17 | Minimality: the differential check between base and simulated model touches only the planned (device, interface, VLAN) tuples; any extra is a blocking finding |

Back-out is the exact inverse built from the current config lines (`remove 120`, or the saved
`switchport` block of the port). Simulation applies the steps to a copy of `NetState` with the
vendor's `apply_to_model`, re-runs the item's check (or the flow's L2 check) and requires `pass`;
a plan whose re-check fails is never "ready".

#### 2.4.7 Route analysis and planner

- **Analysis (R1, T14):** for a destination prefix and VRF (from a `static_route_*` item or a
  flow), walk forward and return over the parsed RIB (`show ip route vrf all`/`*`, ASA
  `show route`): longest-prefix match, **all ECMP next hops**, next hop resolved to a neighbour
  through interface subnets per VRF; stop on no match, a default that leads away from the anchor,
  or a loop. The anchor is the device where the destination is connected, or the NetBox prefix's
  site/device when it isn't configured yet. A default route toward the anchor counts as "routes
  correctly". Every device on either path gets one line: `needs_route (proposed next hop X:
  adjacent L3 neighbour on the shortest path to the anchor)`, `routes_correctly via X`,
  `not_on_path`, or `unknown (reason)`. Warnings: the set of stateful firewalls differs between
  forward and return (an HA pair counts as one) → **not ready** [CR S52]; `redistribute static`
  without a route-map reaches the new route; overlapping more/less-specific routes; floating
  static present; recursive next hop.
- **Rendering for the single-gap case (T15, line B):** when exactly one device needs a route and
  the next hop is directly connected, render the route line for IOS/IOS-XE/NX-OS/ASA, simulate by
  adding it to the RIB copy, and re-walk both directions.
- **Planner (R1.1, T24):** anchor-based iterative proposal for several gaps, prefer one route at a
  device that already redistributes statics over statics on every hop (show both options),
  `tag` recommendation with redistribution, FHRP-member parity warning, `static_route_remove`
  impact (what loses its path).

#### 2.4.8 Batfish's role

Second opinion for L3 only, Release 1.1 (T25): load the stored configs for IOS/IOS-XE/NX-OS/ASA
into the pinned container, run `traceroute`/`bidirectionalReachability` and
`differentialReachability` between the base snapshot and the snapshot with planned route lines
[CR S27]. Disagreement is a warning showing both answers. GAI's RIB-anchored walk is the plan,
because config-only snapshots miss routes learned from peers outside GAI's inventory [AR §6].
Onyx and MikroTik hops are "not cross-checked" [CR S28]. Batfish is never used for L2. Re-check
for a newer image tag before T25 (current pin `2025.07.07.2423`).

#### 2.4.9 Intake

- **Change table** per FCR. Rows come from typing, Word table, Excel sheet, or (R1.1) email body
  via the optional agent hook. Every row starts `unconfirmed`; only `confirmed` rows are planned
  (DB trigger). Editing a confirmed row makes it unconfirmed.
- **Header matching** against `gai/netchange/table_headers.toml` (switch / switch name / device /
  hostname; ip / mgmt ip; port / interface / int; vlan / vlans / vlan id / tag; mode; action /
  request; native vlan; destination / network / subnet; next hop / gateway; vrf; current config;
  note). Action words map to kinds through a table in code; anything else is `not_understood` with
  the raw cells shown (escaped), never guessed.
- **Excel template** generated from the Pydantic item models (one sheet per kind group, data
  validation lists for action and mode, example rows with RFC 5737 addresses such as
  `198.51.100.0/24` via `192.0.2.1`). Re-importing it unchanged gives exactly the example rows.
- **File safety (D11):** `.xlsx` and `.docx` only (`.xls`, `.doc`, `.xlsm` refused with the WP-11
  message); ≤ 10 MB; zip members checked before opening (total uncompressed ≤ 50 MB, ratio ≤ 100);
  ≤ 20 sheets, ≤ 2,000 data rows; `load_workbook(read_only=True, data_only=True)` so formulas
  are never evaluated (a formula cell without a cached value is `not_understood`); `defusedxml`
  installed; external links ignored. Every exported cell that starts with `=`, `+`, `-` or `@` is
  prefixed with `'`.
- **Intake contract stays one path:** `FcrIntake` gains `change_items: list[ChangeItemIn]`; a
  Jira-sourced and a Word-sourced FCR with the same items store identical rows apart from `source`.
- **New change request without a Word FCR:** portal form asks for summary, GCR number and GNOC CR
  number (required by `FcrIntake` [code: gai/fcr/intake.py:85-86]) and opens an empty table;
  `fcrs.source` gains `portal_form` and `excel_upload`.

#### 2.4.10 Portal screens

- Queue title **Change requests** with a *type* filter (firewall flow, VLAN, trunk, port, route).
- FCR page tabs:
  - **Change table:** editable grid (add, edit, delete, status per row: unconfirmed / confirmed /
    not understood / error with reason), checks as the engineer types (unknown device, interface
    not on that device, VLAN out of range), **Upload Word or Excel**, **Download Excel template**,
    **Confirm** (selected or all valid rows).
  - **Network checks:** state-freshness banner (oldest state age; **Refresh state** button,
    `device.show`), per flow the L2 hop table (device, in/out interface, VLAN, each check with
    icon + word + evidence drawer showing the quoted line, source and hash, age), path drawing
    (extends `web/src/features/fcrs/PathDiagram.tsx`), and per destination the route lines for both
    directions with ECMP branches.
  - **Device plans:** per device, warnings first, then steps in order, commands, back-out, pre- and
    post-checks, copy buttons, the simulated result, the differential result and the impact level.
  - **Post-check:** button (`fcr.status_update`), result per device, unplanned changed lines.
- `unknown` is never green: grey icon plus the word "Unknown" and the reason.
- Nothing on these screens writes to a device.

#### 2.4.11 Data model and migrations (new revisions only; numbers are the next free at build time)

**Migration A: `<next>_network_change_items.py` (T1)**
- `gai.change_items`: id, fcr_id → fcrs, item_no, kind CHECK (seven kinds), params jsonb,
  params_schema_version, source CHECK (`portal_form`, `word_table`, `excel_table`, `email_agent`,
  `jira`), source_ref jsonb (file sha256, sheet/table, row), status CHECK (`unconfirmed`,
  `confirmed`, `not_understood`, `error`, `withdrawn`), raw_cells jsonb, error text, confirmed_by,
  confirmed_at, row_version, created_by, created_at, updated_at; UNIQUE (fcr_id, item_no).
- `gai.fcrs` source CHECK extended with `portal_form`, `excel_upload`.
- Functions (`SECURITY DEFINER`, each writes an `audit_log` row with before/after):
  `gai.api_add_change_items`, `gai.api_update_change_item` (resets to unconfirmed),
  `gai.api_withdraw_change_item`, `gai.api_confirm_change_items` (only `unconfirmed` → `confirmed`).
- Grants: `gai_api` SELECT on `change_items` + EXECUTE on the functions; `gai_worker` SELECT,
  INSERT (import job), UPDATE of status only. `EXPECTED_GAI_API_TABLE_PRIVILEGES` updated.

**Migration B: `<next>_network_state_and_checks.py` (T2)**
- `gai.netstate_snapshots`: id, device_id, vendor_id, parser_version, config_version_id,
  show_output_ids bigint[], artifact_ids bigint[], oldest_input_at, state jsonb, state_sha256,
  parse_errors jsonb, built_at, run_id.
- `gai.topology_links`: id, topology_run_id, a_device_id, a_if, b_device_id, b_if, kind CHECK
  (`physical`, `lag`, `vpc`, `mlag`, `peer_link`), logical_group, source CHECK (`netbox_cable`,
  `cdp`, `lldp`, `derived`), evidence jsonb, seen_at.
- `gai.mc_pairs`: id, topology_run_id, kind (`vpc`, `mlag`), domain_id, device_a_id, device_b_id,
  peer_link_a, peer_link_b, role_a, role_b, evidence jsonb.
- View `gai.topology_drift` (CDP/LLDP links missing in NetBox and the reverse).
- `gai.network_check_results`: id, fcr_id, change_item_id null, flow_no null, kind CHECK
  (`l2_path`, `route_path`, `postcheck`), run_id, verdict CHECK (`ok`, `needs_change`, `unknown`),
  result jsonb, snapshot_ids bigint[], max_state_age_s, created_at. Append-only (trigger refuses
  UPDATE/DELETE).
- `gai.plan_changes.change_type` CHECK extended with `switch_cli_block`, `route_cli_block`.
- Trigger: a `plan_changes` row of a network type must reference (in `payload.change_item_ids`)
  only `confirmed` items of the same FCR.
- **New `l2-l3-state` versions** for `ios`, `iosxe`, `nxos`, `asa`: for each platform, the new
  active version = current active commands ∪ the additions below (so an admin's own additions are
  kept), inserted only if it adds something, old version deactivated, audit row written. Every
  command must pass `gai.all_show_commands_allowed`. Downgrade reactivates the previous version and
  deactivates (not deletes) the new one when `show_outputs` reference it.
  - IOS/IOS-XE: `show interfaces switchport`, `show etherchannel summary`, `show spanning-tree`,
    `show standby brief`, `show vrrp brief`, `show running-config | include ^archive` is **not**
    needed (config already stored).
  - NX-OS: `show interface switchport`, `show port-channel summary`, `show vpc`, `show vpc brief`,
    `show vpc consistency-parameters global`, `show spanning-tree`, `show hsrp brief`, `show vrrp`,
    `show ip arp vrf all`.
  - ASA: `show route` and `show arp` exist; no addition in R1.
  - Onyx and FTD: in R1.1 (T23, T26).
- Settings rows: `netstate.max_state_age_h = 4`, `netchange.edge_port_max_macs = 5`,
  `netchange.mode = off|shadow|on` (default `off`).
- Grants: `gai_api` SELECT on the new tables and view; `gai_worker` SELECT/INSERT. Test list updated.

### 2.5 Security and threat model

| Threat | Where | Control | Test |
| --- | --- | --- | --- |
| Config injection through a cell (VLAN name with newline, description with `;`, interface `Gi1/0/1\nreload`) | Renderers | SR-10: typed values only, strict patterns, interfaces from the parsed model | `tests/guards/test_switch_plan_inputs.py`: ≥ 200 hostile values, all refused before rendering (T3) |
| Malicious upload (zip bomb, XXE, macro, formula, huge sheet) | Table reader | 2.4.9 file limits; `defusedxml`; `data_only`; `.xlsm` refused; python-docx `resolve_entities=False` (verified §0) | Fixture per attack in `tests/unit/test_change_tables_hostile.py` (T4) |
| Formula injection into an engineer's Excel | Template and exports | `'` prefix on `= + - @` | Unit test on the writer (T4) |
| Planning or approving rows nobody confirmed (incl. agent rows) | DB, API | Trigger on `plan_changes`; API 409; status transitions only through `gai.api_*` functions | DB and API tests (T1, T5, T2) |
| Plan changed after approval | Plan record | Network plans inside `gai.plans.plan` covered by `plan_sha256`; approvals FK `(plan_id, plan_sha256)`; pack hash recorded; pack built only from an approved plan | Changing any command, back-out, warning or impact field changes the hash (T16) |
| A write command reaching a device | Refresh, post-check | Only WP-20 runners; every command through `readonly.check` and the SQL allowlist; API never imports drivers (existing guard); `gai/netstate`, `gai/netchange`, `gai/vendors` have no Netmiko import (new AST guard) | Existing 200-command guard + new AST guard (T3) |
| Secrets leaking into the model, UI or evidence | Parsers | Parsers read masked config only | Guard: no `password|secret|key ... <value>` pattern in any `NetState` JSON fixture (T6) |
| Stale state hides a change by someone else | Checks | 4 h limit, automatic refresh, audited override with reason | T11 tests |
| Spoofed evidence | UI | Evidence quotes come from stored files with sha256 shown | T19 e2e checks hash displayed |
| LLM in the deterministic path | Code | Extend `DETERMINISTIC_DIRS` with `gai/netstate`, `gai/netchange`, `gai/vendors` | Guard (T3) |
| Denial of service via path computation or regex | Checks, parsers | Max 32 hops, max 16 ECMP branches, per-parse output cap (5 MB) and timeout, TextFSM templates reviewed for catastrophic backtracking | Benchmarks and a 5 MB hostile-output test (T7, T8, T12) |
| Unauthorised edits | API | `fcr.submit` add/edit, `fcr.review` confirm, `device.show` refresh, `fcr.status_update` post-check; every action audited in the hash chain | API tests (T5) |
| Supply chain | Dependencies | Pins in `pyproject.toml`; G14 licence gate; vendored templates are data, not code | `tools/qa/check.sh` G14 |

### 2.6 Observability

Metrics (worker textfile pattern of `gai/metrics_textfile.py`, low cardinality):
`gai_netstate_parse_failures_total{vendor,command}`, `gai_netstate_state_age_seconds` (histogram
per plan run), `gai_netchange_verdicts_total{check,verdict}`, `gai_netchange_plan_duration_seconds`
(histogram), `gai_netchange_refresh_duration_seconds`, `gai_netchange_safety_refusals_total{rule}`,
`gai_netchange_overrides_total{rule}`, `gai_netchange_postcheck_total{result}`,
`gai_netchange_unplanned_lines_total`.

Alerts (Prometheus rules): `unknown` share of verdicts > 10% over 24 h; any parse failure for a
vendor for 1 h; post-check failure; refresh failure rate > 20% over 1 h; the `l2-l3-state-4h`
schedule has not completed in 5 h. Logs: through `gai.logging.get_logger()` with run id, FCR id,
device; no config text in logs. Grafana dashboard "Network changes" (verdicts, unknown share, state
age, refusals by rule, post-check results).

### 2.7 Tests and the lab gate

- Unit tests on sanitised lab captures (`tools/qa/sanitize_fixture.py`), RFC 5737 / RFC 1918 only.
- Hypothesis: `VlanSet` expand/compress round-trip; for any allowed list and any add/remove, plan
  then back-out returns the original set (10,000 examples); injection fuzzing.
- Golden command files per vendor and item kind; contract suite run against every vendor module.
- DB tests (Postgres + pgvector): up/down/up, grants, triggers, command-set versioning, and the
  **mixed-platform schedule resolution test** (§4, Q1).
- API tests, Playwright + axe on fixture FCRs, keyboard-only path items → confirm → plan.
- Benchmarks (pytest marker `bench`, CI): bars in D27.
- Lab tests `@pytest.mark.lab` (skipped unless `GAI_LAB=1`).

**Lab gate on PNETLab (T22).** Topology: two IOS/IOS-XE access switches (IOSvL2), two NX-OS
switches as a vPC pair (NX-OSv 9000; whether vPC works on the lab image is UNVERIFIED, so the
first lab step checks `show vpc` and, if it fails, the vPC scenarios run on fixtures and the
result says so), one IOS router, the lab ASA. Lab addressing from RFC 1918; nothing from the lab
is committed except sanitised captures. Each device is backed up before a scenario and restored
after it. Scenarios:

1. Flow with its VLAN missing on one access switch and not allowed on one uplink end: GAI names
   both, plans both, engineer applies by hand, post-check passes.
2. Typed row "add VLAN 120 to trunk Gi1/0/48 on access-sw-2": plan uses `allowed vlan add`.
3. Excel sheet with three port changes (access → trunk, trunk → access, an uplink): two planned,
   the uplink refused with the reason.
4. vPC: add a VLAN to a vPC port-channel: plan covers both peers and the peer-link; a one-sided
   item is refused; after apply, `show vpc consistency-parameters` is clean. Then deliberately
   apply one side only and record the real inconsistency type (answers SR-8's UNVERIFIED point).
5. VTP: create a VLAN with one switch as VTP client: plan points at the server.
6. Stale state: change a trunk by hand after the last collection: the plan-time refresh sees it.
7. Route analysis: new subnet behind the router: the analysis names only the devices that need a
   route; an asymmetric path through the ASA is flagged not ready.
8. Post-check drift: apply one extra unplanned line: the post-check names it.
9. Safety nets: NX-OS checkpoint/rollback and IOS revert timer (with `archive` configured) work as
   the pack describes on the lab images.
10. Every golden command file applied to the lab images, re-collected, and parsed: the parsed model
    equals the simulated model.
11. Two engineers state that each result matches what they would have done by hand (WP-22 draft
    T10.5). Hafiz names the engineers; until then this item is open and the module runs in
    `shadow` mode (2.9).

### 2.8 Documentation

- New `docs/how-to/13-plan-switch-and-router-changes.md`: each item kind, entering a request
  (typed, Word, Excel), reading the switch path and the route lines, every warning and refusal in
  plain words, what `unknown` means and what to do, refreshing state, running the post-check, the
  safety nets in the pack; each command with its purpose, expected output and what to do if it
  fails (CLAUDE.md rule).
- Update `09-use-the-portal.md` (queue title, change table, new uploads), `08-operate-the-portal.md`
  (`netchange.mode`, metrics, alerts), `11-device-backups.md` (new `l2-l3-state` commands),
  `00-gai-in-plain-words.md`, `docs/scripts/README.md` (every new script), `docs/database.md`.

### 2.9 Rollout and rollback

- **Rollout:** migrations are additive. `netchange.mode` starts `off`; after the lab gate set it to
  `shadow` (L2 path check and route analysis run on every FCR and show to engineers marked
  "shadow, not used for approval"); after the engineer sign-off (lab scenario 11) set `on`.
- **Rollback:** set `netchange.mode=off` (steps skipped, tabs hidden, data kept). Code rollback is
  the previous image. Schema rollback uses each migration's `downgrade()` (new command-set versions
  are deactivated and the previous ones reactivated, never deleted while referenced). There is no
  device rollback because GAI wrote nothing to devices.

### 2.10 Tasks (one pull request each; every task: **Built by: Antigravity**)

Estimates are agent-days (2.3). "Line A" = must ship 29 Jan; "Line B" = only if merged by 20 Jan.

#### T1 — Migration A: change items and intake sources (Line A, 0.5 day)
Built by: Antigravity. **Files:** `db/migrations/versions/<next>_network_change_items.py`,
`tests/db/test_network_change_items.py`, `tests/db/test_api_role.py`, `docs/database.md`.
**Interface:** 2.4.11 Migration A.
**Acceptance:** (1) up/down/up passes; (2) `gai_api` cannot INSERT/UPDATE `change_items` directly
(permission error) but can call the four functions; (3) `api_update_change_item` on a confirmed
row leaves it `unconfirmed`; (4) each function writes one `audit_log` row with before/after;
(5) `fcrs.source='portal_form'` is accepted and `'other'` refused; (6) the privileges test passes
with the new entries.

#### T2 — Migration B: state, topology, check results, plan change types, `l2-l3-state` v2 (Line A, 1 day)
Built by: Antigravity. **Files:** `db/migrations/versions/<next>_network_state_and_checks.py`,
`tests/db/test_network_state_and_checks.py`, `tests/db/test_l2l3_schedule_platform_resolution.py`,
`tests/fixtures/show_command_vectors.json` (new commands added as allowed vectors),
`tests/db/test_api_role.py`, `docs/database.md`.
**Acceptance:** (1) up/down/up; (2) a `plan_changes` row of type `switch_cli_block` that names an
unconfirmed item is refused by the trigger; (3) `network_check_results` refuses UPDATE and DELETE;
(4) after upgrade each of ios/iosxe/nxos has exactly one active `l2-l3-state` set that contains
every old command and every addition; an admin-added command present before the upgrade is still
present after it; (5) downgrade reactivates the previous version; (6) every added command passes
both `gai.all_show_commands_allowed` and `gai.drivers.readonly.check`; (7) the mixed-platform
schedule test (Q1) passes: a scheduled `l2-l3-state-4h` run over one ios, one nxos, one onyx and
one asa replay target stores each device's outputs under its own platform's set id.

#### T3 — Item model, VLAN sets, interface names, input safety, guard extension (Line A, 1 day)
Built by: Antigravity. **Files:** `gai/netchange/items.py`, `gai/netstate/vlanset.py`,
`gai/netstate/ifnames.py`, `gai/netchange/validate.py`, `pyproject.toml` (pin `textfsm==2.1.0`,
`ntc-templates==9.3.0`, `openpyxl==3.1.5`, `defusedxml==<current>`), `tests/guards/test_repo_guards.py`
(add `gai/netstate`, `gai/netchange`, `gai/vendors` to `DETERMINISTIC_DIRS`),
`tests/guards/test_switch_plan_inputs.py` (new), `tests/guards/test_netchange_no_device_io.py`
(new AST guard: no Netmiko/paramiko/`gai.drivers` import under `gai/netstate`, `gai/netchange`,
`gai/vendors` except `gai/netstate/refresh.py`, which may import only `gai.backups.runner`),
`tests/unit/test_items.py`, `tests/unit/test_vlanset.py`.
**Interface:** Pydantic v2 models per kind (e.g. `TrunkVlanAdd(device: DeviceRef, interface: str,
vlans: VlanSet)`), a kind registry with `standard_change_candidate: bool` (D29), JSON Schema
export via `model_json_schema()`.
**Acceptance:** (1) Hypothesis: `VlanSet.parse(x.compress()) == x`; `all`, `none`, `except`
handled; (2) every interface spelling in the fixture table (`Gi1/0/1`, `GigabitEthernet1/0/1`,
`Eth1/1`, `Ethernet1/1`, `Po10`, `port-channel10`) normalises to one canonical name; (3) ≥ 200
hostile values are all refused with a reason; (4) the extended guards pass on the tree and fail
on a planted `import openai` and a planted `import netmiko` in `gai/netchange/` (test of the test);
(5) G14 licence gate passes.

#### T4 — Word/Excel table reader, header synonyms, Excel template, import script (Line A, 1.5 days)
Built by: Antigravity. **Files:** `gai/netchange/tables.py`, `gai/netchange/table_headers.toml`,
`gai/netchange/template.py`, `scripts/fcr-change-items-import.py`,
`scripts/fcr-change-table-template-export.py`, `tests/unit/test_change_tables.py`,
`tests/unit/test_change_tables_hostile.py`, `tests/fixtures/change_tables/` (20 requests, 5 header
layouts, merged cells, blank first rows), `docs/scripts/README.md`.
**Acceptance:** (1) ≥ 95% of fixture rows map to the right kind and **0** rows are guessed (every
other row is `not_understood` with raw cells); (2) the five header layouts give the exact expected
rows; (3) the template re-imports to exactly its example rows; (4) each hostile file (zip bomb,
XXE, `.xlsm`, formula without cache, 2,001 rows, 21 sheets, 11 MB) is refused with a plain
message and no exception trace; (5) exported cells starting with `= + - @` are escaped;
(6) both scripts pass `tests/guards/test_scripts.py` and support `--dry-run`, `--json`, exit codes.

#### T5 — Change table API and intake contract (Line A, 1 day)
Built by: Antigravity. **Files:** `gai/api/routes/change_items.py`, `gai/fcr/intake.py`
(`change_items` field), `gai/api/read_store.py`, `tests/api/test_change_items_api.py`,
`tests/unit/test_intake_change_items.py`.
**Interface:** `GET/POST /fcrs/{id}/change-items`, `PATCH/DELETE /fcrs/{id}/change-items/{n}`,
`POST /fcrs/{id}/change-items/confirm`, `POST /fcrs/{id}/change-items/import` (file),
`POST /change-items/validate` (cell checks), `GET /fcrs/change-table-template.xlsx`,
`POST /fcrs/new` (portal form intake).
**Acceptance:** (1) permissions as in 2.5 (403 for each wrong role); (2) planning an unconfirmed
row returns 409; (3) a Jira-sourced and a Word-sourced FCR with the same items store identical rows
apart from `source`; (4) import adds rows and never deletes; (5) validate returns "interface not on
that device" for a fixture device; (6) `gai/api` still does not import `gai.drivers`.

#### T6 — NetState model and vendor contract (Line A, 1 day)
Built by: Antigravity. **Files:** `gai/netstate/model.py`, `gai/netstate/evidence.py`,
`gai/vendors/__init__.py` (entry-point loader), `gai/vendors/contract.py`, `pyproject.toml`
(entry-point group), `tests/contract/test_vendor_contract.py`, `tests/contract/dummy_vendor/`,
`gai/api/routes/network.py` (`GET /network/capabilities`).
**Acceptance:** (1) a dummy vendor registered only through a test entry point passes the contract
suite and appears in `/network/capabilities` with zero edits to `gai/netstate`, `gai/netchange`,
`gai/api`, `web/` (guard compares file hashes before/after registration); (2) importing a vendor
module from `gai/netchange` is refused by an AST guard; (3) the model expresses Cisco interface
membership, FortiOS VLAN interfaces and RouterOS bridge VLAN tables (three fixture states give the
same `L2Membership` set); (4) no secret pattern appears in any fixture `NetState` JSON.

#### T7 — IOS/IOS-XE vendor module: parsers (Line A, 2 days)
Built by: Antigravity. **Files:** `gai/vendors/ios/` (`__init__.py`, `parse.py`, `config.py`,
`templates/cisco_ios_show_interfaces_trunk.textfsm`), `tests/unit/test_vendor_ios_parse.py`,
`tests/fixtures/netstate/ios/`.
**Acceptance:** (1) each fixture (sanitised lab capture) yields the exact expected `NetState`;
(2) every fact has evidence with line number and sha256; (3) a corrupted output marks only the
dependent facts `unknown` and increments the parse-failure metric; (4) a 50,000-line config parses
in ≤ 2 s (bench); (5) a 5 MB hostile output finishes in ≤ 5 s; (6) the lab check of an all-VRF ARP
command is recorded in the PR (yes/no) and the refresh in T11 follows it.

#### T8 — NX-OS vendor module: parsers including vPC (Line A, 2 days)
Built by: Antigravity. **Files:** `gai/vendors/nxos/` (templates for `show interface trunk`,
`show spanning-tree`, `show vpc consistency-parameters global`, `show hsrp brief`),
`tests/unit/test_vendor_nxos_parse.py`, `tests/fixtures/netstate/nxos/` (vPC pair fixture).
**Acceptance:** as T7 (1)–(5), plus (6) the vPC pair fixture yields the domain, roles, peer-link and
vPC id per port-channel; (7) the reserved VLAN range comes from config when `system vlan ...
reserve` is set, else 3968–4094.

#### T9 — ASA vendor module: gateway and route parsers (Line A, 0.5 day)
Built by: Antigravity. **Files:** `gai/vendors/asa/` (`parse.py`, `templates/cisco_asa_show_nameif.textfsm`),
`tests/unit/test_vendor_asa_parse.py`, `tests/fixtures/netstate/asa/`.
**Acceptance:** (1) sub-interfaces with `vlan N`, `nameif`, security level and IP; `show route`;
`show arp`; failover pair membership; exact model on fixtures; (2) capabilities are
`{"parse","route_check"}` only, so the planner never renders switch commands for an ASA.

#### T10 — Topology and host locator (Line A, 2 days)
Built by: Antigravity. **Files:** `gai/netstate/topology.py`, `gai/netstate/locate.py`,
`scripts/device-topology-snapshot.py`, `scripts/device-host-location-check.py`,
`tests/unit/test_topology.py`, `tests/unit/test_locate.py`, `docs/scripts/README.md`.
**Acceptance:** on the fixture set (two access, vPC core pair, router, ASA, two VRFs):
(1) 100% correct switch/port/VLAN/gateway for NetBox, ARP+MAC and subnet-only cases; (2) a MAC on
a trunk, LAG, peer-link or IPL is never the edge; (3) a host behind a vPC port-channel resolves to
the pair; (4) a CDP link missing in NetBox is a drift row; (5) ARP is read on every FHRP member;
(6) ≤ 2 s per lookup on stored state.

#### T11 — Path state refresh and state-age policy (Line A, 1 day)
Built by: Antigravity. **Files:** `gai/netstate/refresh.py`, `gai/worker/activities.py`,
`gai/worker/workflows.py` (refresh activity using the existing run-now runner for `l2-l3-state`
and running config, plus per-VRF ARP as run artifacts), `tests/unit/test_refresh.py`,
`tests/worker/test_refresh_workflow.py`.
**Acceptance:** (1) refresh of 10 replay devices at parallel 10 finishes in ≤ 90 s in the replay
test; (2) a device older than `netstate.max_state_age_h` makes the verdict `unknown` unless an
override with a reason exists (audited); (3) one failing device does not stop the others and is
reported; (4) the device lock is held per device as for any WP-20 run.

#### T12 — L2 path check (Line A, 2 days)
Built by: Antigravity. **Files:** `gai/netchange/l2path.py`, `gai/netchange/fix_items.py`
(needs_change → items), `scripts/fcr-switch-path-check.py`, the new step in
`scripts/fcr-intake-plan.py` (skipped with a reason when `netchange.mode=off`),
`tests/unit/test_l2path.py`, `docs/scripts/README.md`.
**Acceptance:** fixtures for all OK; VLAN missing on one access switch; VLAN allowed on one end of a
trunk only; VLAN pruned; edge port access on the wrong VLAN; host behind a port-channel; host behind
a vPC with the VLAN missing on the peer-link; STP-blocked link skipped and named; new server
(`subnet_only`); Onyx or FTD hop (`unknown`, "not modelled in Release 1"); PBR on the gateway
(`unknown`). Each gives the exact expected hops and verdict; a 20-device path checks in ≤ 5 s.

#### T13 — Switch change planner: render, safety rules, simulation, differential (Line A, 3 days)
Built by: Antigravity. **Files:** `gai/netchange/switch_plan.py`, `gai/netchange/simulate.py`,
`gai/netchange/differential.py`, `gai/vendors/ios/render.py`, `gai/vendors/nxos/render.py`,
`scripts/device-switch-changes-plan.py`, `tests/guards/test_switch_plan_safety.py`,
`tests/unit/test_switch_plan.py`, `tests/fixtures/golden/{ios,nxos}/`.
**Acceptance:** (1) golden command files for every item kind on both vendors; (2) SR-1 to SR-17
each have a failing fixture that the planner refuses or warns on exactly as specified; (3) Hypothesis:
plan then back-out restores the original allowed list (10,000 examples); (4) the bare
`switchport trunk allowed vlan <list>` form never appears in any rendered output (string search over
all golden and generated plans); (5) a plan whose simulated re-check fails is never `ready`;
(6) the differential check flags a planted extra change; (7) a conflicting open FCR produces the
SR-12 warning.

#### T14 — Route path analysis, read-only (Line A, 2 days)
Built by: Antigravity. **Files:** `gai/netchange/routepath.py`, `gai/netchange/l3graph.py`,
`scripts/device-route-path-check.py`, `tests/unit/test_routepath.py`, `tests/fixtures/netstate/route7/`.
**Acceptance:** on a seven-device fixture with two VRFs: (1) a route missing on one router only →
exactly one `needs_route` line with the proposed next hop; (2) needed in both directions → two;
(3) already reachable → none, every hop explained; (4) ECMP: one failing branch of two is named;
(5) asymmetric stateful firewall → not ready with both paths; (6) `redistribute static` without a
route-map → warning; (7) default route toward the anchor counts as OK; (8) loop detected and named;
(9) 20-device walk ≤ 5 s.

#### T15 — Route line rendering for the single-gap case (Line B, 1 day)
Built by: Antigravity. **Files:** `gai/netchange/route_plan.py`, `gai/vendors/{ios,nxos,asa}/render.py`
(route lines), `tests/unit/test_route_plan_single_gap.py`, golden files.
**Acceptance:** (1) golden `ip route` / NX-OS `ip route` under `vrf context` / ASA `route` lines with
RFC 5737 values; (2) after simulation both walks pass; (3) more than one gap or a non-connected next
hop is refused with "multi-hop routing plan arrives in Release 1.1".

#### T16 — Network plan record, impact summary, implementation pack (Line A, 1.5 days)
Built by: Antigravity. **Files:** `gai/netchange/plan_record.py` (writes the network part of the
canonical plan into `gai.plans` and `plan_changes` rows), `gai/netchange/impact.py`,
`gai/netchange/pack.py`, `scripts/fcr-network-implementation-pack-export.py`,
`tests/unit/test_network_plan_record.py`, `tests/unit/test_network_impact.py`.
**Interface:** impact summary = devices, ports, VLANs, MACs affected, vPC pairs, VTP domain members,
redistribution reach, uplink overrides, computed level (`high` if any uplink override, vPC change,
VTP server VLAN create or redistribution reach; `medium` if any trunk change; else `low`; a table
in code with a test per row). Pack per device: ordered steps, commands, back-out, pre/post checks,
optional safety net (D6), `copy running-config startup-config` step, checklist.
**Acceptance:** (1) changing any command, back-out line, warning, impact field or safety-net text
changes `plan_sha256`; (2) the pack built by the script equals the portal download (same hash);
(3) the pack is refused for a plan that is not approved (when WP-12 approvals exist) or, before
WP-12, is watermarked "not approved in GAI"; (4) the drift matcher marks an applied planned line as
matched to the FCR (test with `match_changed_lines_to_fcrs`); (5) every impact-level row has a test.

#### T17 — Post-check after the manual apply (Line A, 1.5 days)
Built by: Antigravity. **Files:** `gai/netchange/postcheck.py`, `scripts/fcr-network-postcheck-validate.py`,
`gai/worker/workflows.py` (post-check workflow), `tests/unit/test_network_postcheck.py`.
**Acceptance:** (1) re-collects the plan's devices (T11), re-runs the L2 path check and route
analysis, and stores a `postcheck` result; (2) the config diff between pre and post running configs
is limited to planned lines; any other changed line is listed as unplanned; (3) running vs startup
differ on a touched device → finding; (4) vPC devices include `show vpc consistency-parameters`
output; (5) ≤ 2 min for 10 replay devices; (6) the result is usable by WP-12 T7's "Implemented"
rule (a documented function `postcheck_passed(fcr_id, device_id) -> bool`).

#### T18 — Portal: change table (Line A, 1.5 days)
Built by: Antigravity. **Files:** `web/src/features/changes/ChangeTable.tsx`, `ItemForm.tsx`,
`UploadTable.tsx`, `web/src/features/fcrs/FcrQueuePage.tsx` (title and type filter),
`web/e2e/change-table.spec.ts`.
**Acceptance:** (1) Playwright: add, edit, delete, upload, template download, confirm selected and
all valid; (2) row status visible as text and icon; (3) axe clean; (4) keyboard-only path through
add → confirm; (5) raw cells of a `not_understood` row render as text (an `<img onerror>` cell does
not execute).

#### T19 — Portal: network checks, device plans, post-check (Line A, 2 days)
Built by: Antigravity. **Files:** `web/src/features/changes/SwitchPath.tsx`, `RouteLines.tsx`,
`DevicePlan.tsx`, `StateFreshness.tsx`, `PostCheck.tsx`, `web/src/features/fcrs/PathDiagram.tsx`
(L2 hops), `web/e2e/network-checks.spec.ts`.
**Acceptance:** (1) Playwright on fixture FCRs from T12–T17; (2) `unknown` never rendered green
(test asserts class and text); (3) evidence drawer shows quoted line, source, hash and age;
(4) Refresh is hidden without `device.show`; (5) axe clean; keyboard-only items → confirm → plan.

#### T20 — Observability (Line A, 0.5 day)
Built by: Antigravity. **Files:** `gai/metrics_textfile.py` (network writers),
`deploy/prometheus/rules/netchange.yml`, `deploy/grafana/dashboards/network-changes.json`,
`tests/unit/test_netchange_metrics.py`, `tests/deploy/test_prometheus_rules.py`.
**Acceptance:** (1) metrics in 2.6 exist with the stated labels; (2) `promtool test rules` covers
each alert; (3) the dashboard JSON loads in the pinned Grafana (CI); (4) no device name or config
text in any label.

#### T21 — Documentation (Line A, 1 day)
Built by: Antigravity (Claude audits). **Files:** 2.8.
**Acceptance:** (1) `tests/guards/test_docs_links_and_images.py` passes; (2) every script has a row
in `docs/scripts/README.md`; (3) every warning and refusal string in `gai/netchange/` appears in
how-to 13 (test greps the message catalogue against the doc); (4) no organisation name (existing
guard).

#### T22 — Lab gate on PNETLab (Line A, 2 days)
Built by: Antigravity (lab test code, scenario runner and sanitised captures; run under the
`network-lab-test-engineer` role); Claude re-runs independently and audits. **Files:**
`tests/lab/test_wp22_*.py`, `docs/qa/lab/WP-22-checklist.md`.
**Acceptance:** scenarios 1–10 in 2.7 pass with `GAI_LAB=1`; every device's config after the run
equals its pre-run backup (restore verified by diff); results recorded in the checklist; scenario
11 recorded as open until the engineers sign.

#### Release 1.1 tasks (February 2027)

| Task | What | Estimate | Acceptance (test-checkable) |
| --- | --- | --- | --- |
| T23 | Onyx vendor module: TextFSM templates for `show vlan`, `show interfaces switchport`, `show mlag`, port-channel summary, ARP; renderer with `hybrid`/`trunk` `allowed-vlan add|remove`; MLAG/IPL rules (IPL VLAN never a data VLAN [CR S49]); `l2-l3-state` v2 for onyx | 3 | Golden files per kind; IPL rule fixture refused; contract suite passes; lab run if the image exists, else fixtures from a real capture |
| T24 | Route planner: anchor-based multi-gap, redistribution preference, `tag`, FHRP parity, `static_route_remove` impact | 2 | Draft WP-22 T7 fixtures plus new-subnet-no-neighbour, redistribution-preferred and removal-impact fixtures give exact lines |
| T25 | Batfish L3 cross-check (differential) | 2 | IOS/NX-OS/ASA fixtures: Batfish agrees with GAI or both answers are shown; Onyx hops "not cross-checked"; CI ≤ 120 s |
| T26 | FTD read side: interfaces and routes from the FMC export; route steps as FMC UI steps | 2 | FMC export fixture → exact model; FTD hop no longer `unknown` |
| T27 | Email body intake (`.eml`/`.msg` body shown next to the table) and the `GAI_AGENT_ASSIST` hook (agent proposes rows, `source='email_agent'`, unconfirmed) | 1.5 | Flag off → no agent call (test); invalid agent output refused by schema; agent rows cannot be planned unconfirmed (existing trigger) |
| T28 | Hygiene and cross-checks: STIG/CIS warnings (native VLAN 1, DTP `nonegotiate`, BPDU/root guard) with rule IDs [CR S41]; NetBox VLAN cross-check (with WP-21); topology drift view | 2 | One fixture per rule; NetBox VLAN name mismatch warning from a recorded response |
| T29 | Open the driver layer: table-driven read rules shared by Python and SQL, open OS detection, vendor-supplied driver class | 2 | A dummy vendor with non-`show` read commands (e.g. `get system status`) passes the read-only guard vectors in Python and SQL with only a new package and a new migration |
| T30 | Device-group batch entry (NetBox role/site → per-device items) | 1 | Fixture group expands deterministically; each item still needs confirm |
| T31 | Scale benchmarks: 500-switch topology ≤ 60 s; 50-device walk with 100,000 routes each ≤ 3 s | 1 | CI `bench` marker on generated fixtures |

#### Later (not estimated)

| ID | What | Why later |
| --- | --- | --- |
| L1 | Automated apply (Phase 7 / WP-17) with confirmed commit per platform (IOS-XE revert timer + `configure confirm`, NX-OS checkpoint + atomic rollback or config sessions on 10.6(3)+), staged per device with the post-check as gate | Primitives differ and some are unreliable [CR S47, S48]; needs a fault-injection gate and a trusted model |
| L2 | FortiOS and RouterOS vendor modules (after T29) | Need read rules beyond `show`, parsers and lab images; RouterOS lock-out risk with VLAN filtering [CR S50] |
| L3 | Dynamic routing changes | Much larger blast radius |
| L4 | Continuous verification of saved critical flows | Valuable once the model is trusted [CR S8] |
| L5 | Standard-change pre-approval policy for flagged item kinds | ITIL standard changes [CR S40]; needs shadow data |
| L6 | PBR and VRF route-leak modelling | Detected and reported as `unknown` until then |

---

## 3. Requirements mapped to tasks

### 3.1 Claude's requirements

| ID | Requirement | Tasks | Release | Covered? |
| --- | --- | --- | --- | --- |
| R-M1 | Word/Excel to rows, confirm, unread rows raw | T3, T4, T5, T18 | 1 | Yes |
| R-M2 | Fresh state for every path device | T11 (+T17) | 1 | Yes |
| R-M3 | Host location by IP | T10 | 1 | Yes (Onyx hosts in R1.1, T23) |
| R-M4 | Per-hop verdict with evidence; `unknown` never OK | T12, T19 | 1 | Yes |
| R-M5 | vPC/MLAG pair safety | T8, T10, T13 (SR-8), T17 | 1 (vPC); 1.1 (MLAG, T23) | Yes |
| R-M6 | Trunk add/remove only | T13 (SR-1) | 1 | Yes |
| R-M7 | VTP-safe VLAN create; reserved VLANs | T13 (SR-2, SR-3) | 1 | Yes |
| R-M8 | STP-aware ordering and root warning | T7, T8, T13 (SR-9) | 1 | Yes |
| R-M9 | Port-mode uplink safety | T13 (SR-4, SR-5) | 1 | Yes |
| R-M10 | Simulate before showing | T13 | 1 | Yes |
| R-M11 | "Nothing else changed" on the model | T13 (SR-17) | 1 | Yes |
| R-M12 | Injection-proof rendering | T3, T13 (SR-10) | 1 | Yes |
| R-M13 | Per-device implementation pack | T16 | 1 | Yes |
| R-M14 | Post-check after manual apply | T17 | 1 | Yes |
| R-M15 | Change record fields for PCI 6.5.1 / NIST CM-3(2), CM-4(2) | T16 (impact, back-out, testing evidence in the hashed plan) | 1 (fields); export in WP-12 T14 | Partly: the export and mapping file are WP-12 T14's job |
| R-M16 | Read-only route analysis | T14 | 1 | Yes |
| R-M17 | No LLM in the new packages and scripts | T3 | 1 | Yes |
| R-S1 | Route command planner | T15 (single gap, line B), T24 | 1 / 1.1 | Yes |
| R-S2 | Batfish L3 cross-check | T25 | 1.1 | Yes |
| R-S3 | Onyx L2 planning | T23 | 1.1 | Yes |
| R-S4 | FHRP-aware gateway check | T7, T8, T10, T12 | 1 | Yes |
| R-S5 | Native VLAN / DTP / VLAN 1 hygiene | T12 (native mismatch), T13 (SR-13), T28 (full set) | 1 / 1.1 | Yes |
| R-S6 | Topology drift NetBox vs CDP/LLDP | T2 (view), T10 (rows), T28 (screen) | 1 / 1.1 | Yes |
| R-S7 | Scale | T7, T8, T12, T14 (R1 bars), T31 | 1 / 1.1 | Yes |
| R-S8 | Observability | T20 | 1 | Yes (plan-vs-engineer agreement metric depends on WP-12 T15 findings) |
| R-S9 | Standard-change candidates | T3 (flag) | 1 | Yes (policy is L5) |
| R-L1 | Automated apply | L1 | later | Not in WP-22 (WP-17) |
| R-L2 | FortiOS and RouterOS modules | T29, L2 | 1.1 / later | Contract in R1; modules later |
| R-L3 | FTD routes through FMC API | T26 (read + UI steps); write later | 1.1 / later | Partly |
| R-L4 | Dynamic routing changes | L3 | later | No (non-goal) |
| R-L5 | Continuous verification | L4 | later | No |
| R-L6 | Agent help for email free text | T27 | 1.1 | Yes |

### 3.2 Antigravity's requirements

| ID | Requirement | Tasks | Release | Covered? |
| --- | --- | --- | --- | --- |
| R1 | Intake and template round trip; 5+ header variants; agent assist off by default | T4, T5, T18, T27 | 1 / 1.1 | Yes |
| R2 | Parsers for interfaces, VLANs, VTP, trunks, STP, CDP/LLDP, MAC, ARP, SVIs/FHRP, vPC/MLAG, PBR, VRF RIBs on IOS, IOS-XE, NX-OS, Onyx, ASA, FTD; 50,000 lines ≤ 2 s; no copyleft | T7, T8, T9 (R1); T23, T26 (R1.1) | 1 / 1.1 | Yes, with two changes: TextFSM instead of ttp + hier_config (D4); PBR detected, not parsed into a model (D19) |
| R3 | vPC/MLAG peer and peer-link consistency | T8, T13 (SR-8), T17, T23 | 1 / 1.1 | Yes; no "reviewed" override (D8) |
| R4 | Bidirectional L2+L3 walk; routes only where needed; FW asymmetry; redistribution; Batfish cross-check; 20 devices < 5 s | T12, T14, T15, T24, T25 | 1 / 1.1 | Yes; PBR is `unknown` (D19); Batfish R1.1 |
| R5 | Guardrails: add/remove only; reserved VLANs; uplink refusal; native safety nets; simulated re-check | T13, T16 (safety nets, D6) | 1 | Yes; safety nets optional and conditional (D6); simulation on GAI's model, not hier_config |
| R6 | Live read-only pre-check and post-check | T11, T17, T19 | 1 | Yes |
| R7 | Blast-radius score; conflict detection; NetBox VLAN cross-check | T16 (impact), T13 (SR-12), T28 (NetBox) | 1 / 1.1 | Yes |
| R8 | CIS hygiene; running vs startup; 6-month review export | T28, T17 | 1.1 / 1 | Partly: the PCI 1.2.7 six-month review export is not in WP-22; WP-20's drift and evidence report (`device-drift-evidence-report.py`) already serves PCI 1.2.8 and is the right home for 1.2.7 |
| R9 | Device-group batch entry | T30 | 1.1 | Yes |
| LATER | Phase 7 transactional execution; FortiOS; RouterOS | L1, L2 | later | Not in WP-22 by design |

### 3.3 Not covered, and why

- **Automated apply** (R-L1, agy LATER): Release 1 is plan only by Hafiz's decision and both
  reports' evidence; it belongs to WP-17.
- **Dynamic routing changes, PBR modelling, VRF route leaking** (R-L4, parts of agy R2/R4): large
  blast radius; GAI reports them as `unknown` rather than guessing.
- **PCI 1.2.7 six-month review export** (agy R8): an operating report on all configs, not a change
  feature; propose it as a WP-20 follow-up.
- **The change-record export and its compliance mapping file** (part of R-M15): WP-12 T14 owns them;
  WP-22 puts every field they need into the hashed plan (T16).

---

## 4. Risks (including the open QA question)

### Q1 — Does `l2-l3-state-4h` run the right command set on NX-OS, Onyx and ASA through the database path?

**Answer: yes, by code reading; no test proves it yet.**

1. The schedule row stores the IOS-XE set id [code: 0016_backup_schedules_and_api_writes.py:719-730,
   line 722].
2. The worker loads active schedules with `LEFT JOIN gai.show_command_sets cs ON cs.id =
   bs.command_set_id` and passes **both** the id and the set's **name** (`l2-l3-state`)
   [code: gai/worker/schedules.py:375-395].
3. Per device, the activity uses the name first: `cmd_lookup = params.command_set_name or
   params.command_set_id` [code: gai/worker/activities.py:677], then `run_single_device_show(...,
   command_set_name=cmd_lookup)` [code: gai/worker/activities.py:692-696], which calls
   `store.resolve_command_set(name, platform)` [code: gai/backups/runner.py:1361-1363].
4. `PostgresBackupJobStore.resolve_command_set` looks up `WHERE name = %s AND platform = %s AND
   active = true ORDER BY version DESC LIMIT 1` [code: gai/backups/runner.py:338-348]. Even when
   given the numeric id, it returns that row only if the platform matches and the row is active,
   and otherwise falls back to the same name + platform lookup [code: gai/backups/runner.py:318-347].
   So an NX-OS device gets the `nxos` set, Onyx the `onyx` set, ASA the `asa` set.
5. Outputs are stored under the per-platform set's id and version
   [code: gai/backups/runner.py:513-568, `command_set.id`, `command_set.version`].
6. The CLI fan-out path (`run_fanout_job`) does the same per device [code: gai/backups/runner.py:1589-1640].

**Residual issues:** (a) `backup_jobs.command_set_id` for the whole job is the IOS-XE id
[code: gai/worker/activities.py:594-625], so a job page that labels the job by that id shows
"iosxe" for a mixed job: cosmetic, and the per-output rows are right. (b) If an admin disables every
version of a platform's `l2-l3-state`, that platform's devices report `unsupported:
CommandSetNotFound` [code: gai/backups/runner.py:1364-1376]: visible, not silent. (c) A set update
creates a new id and deactivates the old one [code: 0016_...py:146-153]; the schedule still points
at the old IOS-XE id, the JOIN still yields the name, and resolution by name still works. (d) **No
test covers a mixed-platform scheduled run against Postgres**: the only DB tests check that the
schedule exists [code: tests/db/test_backup_schedules_and_api_writes.py:173-175]. T2 acceptance
(7) adds `tests/db/test_l2l3_schedule_platform_resolution.py`. I did not execute any code for this
answer.

### Other risks

| Risk | Effect | Mitigation |
| --- | --- | --- |
| WP-22 + WP-12 do not fit one build stream by 29 Jan | Late or thin Release 1 | Two WP-22 streams + a WP-12 stream, or Hafiz chooses the email-approval fallback (2.3); cut rule moves T14 if T12 slips |
| WP-20 lab gate not yet signed | WP-22 reads unproven stored data | Run the WP-20 T12 checklist in the first lab session (it overlaps WP-22's lab needs) |
| NX-OSv vPC may not work in PNETLab | vPC rules proven only on fixtures | First lab step checks `show vpc`; if it fails, vPC scenarios are fixture-only and marked so in the release notes |
| Onyx image may be missing | Onyx parsers untested on a device | Release 1.1; ask for a sanitised real capture |
| Parser errors on real outputs (versions, line wraps) | Wrong verdicts | Fixture per OS version; failure → `unknown`; alert on parse failures |
| vPC allowed-VLAN mismatch class unknown (Type-1 vs Type-2) | Wrong ordering advice | SR-8 orders peer-link first and both peers in one plan; lab scenario 4 records the real behaviour |
| IOS revert timer does not fire on some images | Engineer relies on a safety net that fails | Offered only when `archive` is configured; lab scenario 9; the pack says the back-out commands are the primary rollback |
| Stale state | Wrong plan at apply time | Refresh at plan time and post-check; 4 h limit |
| Requester-controlled files | Injection or resource abuse | SR-10 and 2.4.9 limits with hostile fixtures |
| Engineers lose trust after one bad plan | Module ignored | `shadow` mode first; engineer sign-off; every check shows its evidence |
| New dependency licences | Copyleft exposure | G14 gate; only Apache-2.0 / MIT / PSF added |

### What I did not verify

- How hier_config renders `switchport trunk allowed vlan` changes (no source found; D4 does not
  depend on it).
- NX-OS checkpoint count limit on Nexus 9000 (agy's "10 max", UNVERIFIED).
- Whether an all-VRF ARP command exists on the lab IOS-XE image (T7 checks).
- vPC on NX-OSv 9000 in PNETLab; Onyx image availability.
- `defusedxml` current version and openpyxl's use of it (openpyxl's own docs say it uses defusedxml
  when installed; I did not re-read them today).
- Task durations: from audit-file timestamps, which can reflect later edits.
- I did not run the test suite or any code; every code fact above comes from reading files.

### Sources used in this plan beyond the two reports (accessed 2026-12-31)

- Cisco Community, *Config revert command?*: https://community.cisco.com/t5/routing/config-revert-command/td-p/3371872
- Cisco Community, *Revert timer will not complete and leaves a configuration lock*: https://community.cisco.com/t5/routing/revert-timer-will-not-complete-and-leaves-a-configuration-lock/td-p/3824757
- Cisco Community, *configure replace timer / conf t revert timer*: https://community.cisco.com/t5/network-management/configure-replace-timer-conf-t-revert-timer/m-p/1826425
- Cisco Community, *switchport trunk allowed vlan add statement*: https://community.cisco.com/t5/switching/switchport-trunk-allowed-vlan-add-statement-listed-in-interface/m-p/2365757

---

## 5. Decision log (short)

1. Keep manual apply in Release 1; close the loop with refresh, simulation, differential check and post-check (D1, D5, D12, D22).
2. Release 1 plans for IOS/IOS-XE and NX-OS with vPC; ASA as gateway and route hop; Onyx and FTD in February (D2).
3. Routes in Release 1 = read-only analysis naming the devices that need a route and why the others don't; single-gap rendering only if merged by 20 Jan; full planner and Batfish in February (D3, D21).
4. Parsers: ntc-templates/TextFSM (already installed) plus GAI-owned templates; no ttp, hier_config, Genie or GPL code (D4).
5. Vendors are entry-point packages with a contract suite; scripts are platform-neutral; the driver read rules become table-driven before the first non-Cisco vendor (D10, T29).
6. Switch and route plans live inside the one hashed plan, so one approval covers the whole request (D25).
7. vPC one-sided changes are refused with no override; edge protections and safety nets are offered, never forced (D6, D7, D8).
8. Upload files are treated as hostile: size, zip, macro, formula and XML limits, plus formula escaping on export (D11).
9. The `l2-l3-state-4h` schedule resolves the right set per platform by name; a database test is added (Q1).
10. Ask Hafiz one question: run WP-12 in parallel, or ship WP-22 with email approvals and add portal approvals in February.
