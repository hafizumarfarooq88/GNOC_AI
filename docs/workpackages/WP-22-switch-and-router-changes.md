# WP-22 — Portal Phase 3c: switch and router changes (VLANs, trunks, ports, routes), plan only

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 3c (added 2026-12-02) |
| Depends on | WP-20 T1–T5, T7a, T8, T9 (stored configs and show outputs for IOS/IOS-XE, NX-OS, Onyx, ASA); WP-21 T2 (device facts extractor, which T3 here extends). WP-12 T7 picks up the implementation pack and post-check for these items |
| Planned by | Claude |
| Built by | **Antigravity, every task (T1–T9)** |
| Audited and fixed by | Claude, against `docs/qa/QA_AUDIT.md` (B1–B10); Claude fixes code errors and bugs |
| Escalated to Claude | None |
| Exit gate | T10 (lab), signed by Hafiz |
| Release | **1** (Hafiz, 2026-12-02: "Can we make the switch and router module in current release?") |
| Changes devices | **No.** GAI plans and checks; an engineer applies the commands by hand, as for firewalls in Release 1. Automated apply is Phase 7 (WP-17) |

## Why

GAI is end-to-end network automation, not a firewall tool. Firewalls, servers and routers reach
each other through switches, so a firewall rule alone often doesn't open a flow. Engineers check
by hand today, for every new flow:

- the VLAN exists in the VLAN database of each switch on the path;
- the VLAN is allowed on every uplink and trunk on the path (both ends of each link);
- the server's switch port is in access mode on the right VLAN, or in trunk mode with the VLAN tag
  allowed;
- the routes exist on the devices that need them, and only on those.

Requesters also ask for switch and router changes directly: add or remove a VLAN tag on a trunk,
change a port from access to trunk (or back) with the VLANs to allow, create a VLAN, add a route.
These requests come in the email body, or in an attached Word or Excel file, with the switch name,
IP, port and sometimes the current configuration. **There is no fixed form.**

## What this work package delivers

1. **One request model for every change type.** An FCR (one GCR / GNOC CR) holds *items*. The flow
   items it has today stay as they are; new item kinds are `vlan_create`, `vlan_remove`,
   `trunk_vlan_add`, `trunk_vlan_remove`, `port_mode_set` (access with one VLAN, or trunk with a
   VLAN list), `static_route_add`, `static_route_remove`. The intake contract in
   `gai/fcr/intake.py` stays the one path (decision of 2026-11-30); Jira, Word, Excel, email and
   the portal form all produce the same items.
2. **One change table in the portal, filled by hand or from a file** (Hafiz, 2026-12-02). Each FCR
   has an editable **change table**: one row per change (device, IP, interface, action, VLANs, mode,
   native VLAN, destination, next hop, VRF, current config, note). The engineer types rows in, or
   **uploads a Word or Excel file** and GAI fills the table from it (column names matched against a
   synonym list, so requesters' own layouts work). A **Download Excel template** button gives the
   same columns for requesters who want a ready form. Rows GAI couldn't read are shown in red with
   the raw cells, never guessed. An engineer reviews the table and presses **Confirm**; GAI never
   plans an unconfirmed row. Free text in an email body can optionally be turned into proposed rows
   by the agent layer (Hafiz's `agents/`, flag `GAI_AGENT_ASSIST`, off by default); the rows still
   need the engineer's confirm.
3. **L2 path check for every flow.** For each flow in an FCR, GAI finds where the source and
   destination hosts connect, walks the switches between them and their gateways, and reports per
   hop: VLAN exists, VLAN allowed on the trunk (both ends), port mode and VLAN right, gateway
   interface exists and is up. The FCR page shows "Switch path OK" or exactly what's missing.
4. **Switch change planner.** For a VLAN, trunk or port item, or for what the path check found
   missing, GAI writes the exact commands per device, the back-out commands, and the pre- and
   post-check commands, applies them to a copy of the stored config and re-runs the path check on
   that copy. The plan is shown only if the re-check passes.
5. **Route planner, on the required devices only.** For a destination network, GAI walks the
   forwarding path hop by hop on the stored routing tables (both directions), and proposes a route
   only on a device where the lookup fails or points the wrong way. Every other device on the path
   is listed with the reason it needs nothing. It warns about overlaps, next hops that aren't
   reachable, routes that would be redistributed into OSPF/BGP, and return paths that would miss a
   stateful firewall. Batfish (already in the stack) cross-checks the result.

All planning is deterministic Python under `gai/netchange/` and `gai/netstate/`. No LLM import is
allowed there or in any script (the existing guard is extended).

## Platforms

| Platform | Facts (T3) | L2 path (T5) | Switch plan (T6) | Route plan (T7) |
| --- | --- | --- | --- | --- |
| Cisco IOS / IOS-XE (Catalyst, ISR/ASR) | Yes | Yes | Yes | Yes |
| Cisco Nexus (NX-OS) | Yes | Yes | Yes | Yes |
| Mellanox / NVIDIA Onyx | Yes | Yes | Yes | Yes |
| Cisco ASA | Routes, interfaces, sub-interface VLANs | As a gateway | — | Yes (`route` lines) |
| Cisco FTD (through FMC) | Routes, interfaces from the FMC export | As a gateway | — | Plan as FMC UI steps, no CLI (Release 1) |
| Cumulus | Reported as unsupported (as in WP-20) | — | — | — |

## Order and dependencies

```
T1 (migration) ─ T2 (intake: items, tables, form, email hook)
               └ T3 (state parsers) ─ T4 (topology + host locator) ─┬─ T5 (L2 path check) ─┐
                                                                    ├─ T6 (switch planner)─┼─ T8 (screens) ─ T9 (docs) ─ T10 (lab)
                                                                    └─ T7 (route planner) ─┘
```

WP-20 must be built first: this work package reads its stored configs and show outputs and never
logs in to a device itself. WP-20 gets one more named show command set, `l2-l3-state` (see T3).

---

## T1 — Migration (Antigravity)

**Files:** `db/migrations/versions/<next>_network_change_items.py`, `docs/database.md`,
`tests/db/test_network_change_items.py`.

- `gai.change_items`: id, fcr id, kind (the enum above plus `flow` for the existing flows, which are
  linked, not copied), `params jsonb` (validated by `schemas/change_item.json` per kind), source
  (`jira`, `word_table`, `excel_table`, `email_agent`, `portal_form`), source reference (file
  sha256 + sheet/table/row, or email message id), `confirmed_by`, `confirmed_at`, created at.
  CHECK: an item whose source is `email_agent` has `confirmed_by` before any plan row can point at it
  (enforced by a trigger on `gai.change_item_plans`).
- `gai.change_item_plans`: id, item, plan version, device, commands text, back-out text,
  pre-check and post-check commands, simulated re-check result (`pass`/`fail`), warnings jsonb,
  plan sha256, config version used (→ `gai.config_versions`). Rows never change; a new plan is a
  new row.
- `gai.l2_path_results`: id, fcr, flow, run id, hops jsonb (device, interface in/out, VLAN,
  checks with result and evidence line), verdict (`ok`, `needs_change`, `unknown`), config versions
  used.
- `gai.topology_links`: device a/interface a, device b/interface b, source (`netbox_cable`,
  `cdp`, `lldp`), seen at, config/show version; a view `gai.topology_drift` lists links seen by
  CDP/LLDP but missing in NetBox and the reverse.
- Grants: the worker writes, the API reads; same pattern as migrations 0011/0012.

**Acceptance criteria:** upgrade/downgrade round-trip; a plan row for an unconfirmed `email_agent`
item is refused by the database; `params` that fail the schema are refused by the API (tested in T2).

## T2 — Intake: item schema, change table, Word/Excel import, email hook (Antigravity)

**Files:** `schemas/change_item.json`, `gai/fcr/items.py`, `gai/fcr/tables.py` (Word and Excel
table reader), `scripts/fcr-change-items-import.py`, `gai/api/routes/change_items.py`,
`tests/unit/test_change_items.py`, `tests/unit/test_change_tables.py`, `tests/api/test_change_items_api.py`.

- Schema per kind, for example `trunk_vlan_add {device, interface, vlans: [int|range]}`,
  `port_mode_set {device, interface, mode: access|trunk, access_vlan?, allowed_vlans?, native_vlan?}`,
  `static_route_add {destination: cidr, vrf?, next_hop?, exit_interface?, devices?: [..]}` (devices
  optional: when empty, T7 decides where). A device may be named by NetBox name or management IP;
  an interface by any common spelling (`Gi1/0/1`, `GigabitEthernet1/0/1`, `Eth1/1`, `Ethernet1/1`,
  `1/1` on Onyx), normalised against the stored config. Anything that doesn't resolve is an item
  error shown to the engineer, never a guess.
- **Tables:** `.docx` tables and `.xlsx` sheets (`openpyxl`, MIT). Header row matched against a
  synonym list in `gai/fcr/table_headers.toml` (`switch`, `switch name`, `device`, `hostname`;
  `ip`, `mgmt ip`; `port`, `interface`, `int`; `vlan`, `vlans`, `vlan id`, `tag`; `mode`;
  `action`, `request`; `current config`). Rows with an action word that maps to one kind
  (`add`/`allow` + trunk → `trunk_vlan_add`, `remove` → `trunk_vlan_remove`, `access`/`trunk` →
  `port_mode_set`, `create vlan` → `vlan_create`, `route` → `static_route_add`) become confirmed
  rows in the FCR's change table with their source reference; any other row is shown as
  "not understood" with the raw cells. Importing a file adds rows; it never deletes rows already in
  the table. Every imported row starts unconfirmed, like a typed one.
- **Excel template:** `GET /fcrs/change-table-template.xlsx` is generated from `schemas/change_item.json`
  (one sheet per item kind group, data validation lists for action and mode, an example row with
  RFC 5737 addresses). Re-importing the template unchanged gives exactly the example rows.
  A "current config" cell is kept as the requester's claim and compared with the stored config in
  T6 (a mismatch is a warning, the stored config wins).
- `.xls` (old Excel) and `.doc` are refused with the same plain message as WP-11 uploads.
- **Email body:** when `GAI_AGENT_ASSIST=on`, the body is sent to the agent layer (a Temporal
  activity in `agents/`, the same hook pattern as WP-12 T4), which returns items in the schema
  format. They're stored with `source='email_agent'`, unconfirmed. When the flag is off or the agent
  fails, the FCR page shows the email body next to an empty item form and says so.
- **Change table API:** list, add, edit, delete and confirm rows (`fcr.submit` to add and edit,
  `fcr.review` to confirm; confirm is per row or "confirm all valid rows"). Every change is audited
  (who, before, after). Editing a confirmed row makes it unconfirmed again.
- `fcr-change-items-import.py --fcr N --file X` runs the table reader by hand, without the portal.

**Acceptance criteria**
1. Fixture Word and Excel files (made-up names, RFC 5737 / private IPs) with five header spellings
   produce the exact expected rows; a merged-cell table and a sheet with a blank first row work;
   the downloaded template round-trips.
2. An unconfirmed item can't be planned (API 409 and DB trigger).
3. Invalid agent output is refused by schema validation and reported; the guard confirms no LLM
   import in `gai/fcr/items.py`, `gai/fcr/tables.py`, `gai/netchange/`, `gai/netstate/` or `scripts/`.
4. The intake contract stays one path: a Jira-sourced FCR and a Word-sourced FCR with the same
   items store identical `change_items` rows apart from `source`.

## T3 — Network state parsers (Antigravity)

**Files:** `gai/netstate/` (`model.py`, `parsers/{ios,nxos,onyx,asa,ftd}.py`), extends
`gai/ipam/facts.py` from WP-21 T2 (one parser per platform, not two), WP-20 seed data for the
`l2-l3-state` command set, `tests/unit/test_netstate_*.py`, `tests/fixtures/netstate/`.

- From the latest stored running config and `l2-l3-state` show outputs (no live login), per device:
  - interfaces: mode (access, trunk, routed, port-channel member), access VLAN, voice VLAN,
    allowed VLAN list (expanded), native VLAN, shutdown, port-channel membership, description,
    sub-interface VLAN tags (ASA/routers);
  - VLAN database: id, name, state (active/suspended), from `show vlan brief` (IOS/NX-OS) or
    `show vlan` (Onyx) and the config; VTP mode and domain (`show vtp status`; a VTP client can't
    create VLANs);
  - trunk state: `show interfaces trunk` (allowed, allowed-and-active, forwarding, pruned);
  - spanning tree: per VLAN, blocked ports on the path (`show spanning-tree vlan N` summary), as a
    warning only;
  - neighbours: `show cdp neighbors detail`, `show lldp neighbors detail`;
  - host location: `show mac address-table`, `show ip arp` (IOS/NX-OS/Onyx/ASA);
  - L3: SVIs and routed interfaces with IPs and VRF, HSRP/VRRP VIPs, routing table per VRF
    (`show ip route vrf all` / `show ip route vrf *`, ASA `show route`), static routes from config,
    `redistribute static` under OSPF/BGP/EIGRP.
- `l2-l3-state` command set (added to WP-20's allowlisted sets, read-only, `show` only) per platform.
- Range parsing (`switchport trunk allowed vlan 10-20,30`, continuation lines `allowed vlan add`,
  `none`, `all`, `except`) is property-tested with Hypothesis.

**Acceptance criteria:** a sanitised fixture per platform (`tools/qa/sanitize_fixture.py`) with an
exact expected model; Hypothesis: expanding then compressing a VLAN list returns the same set;
`allowed vlan all` and `none` are handled; NX-OS reserved range 3968–4094 and IOS 1002–1005 are known.

## T4 — Topology and host locator (Antigravity)

**Files:** `gai/netstate/topology.py`, `gai/netstate/locate.py`, `scripts/network-topology-build.py`,
`scripts/network-host-locate.py`, tests.

- Links from NetBox cables first, then CDP/LLDP; both stored in `gai.topology_links`. A port-channel
  is one link (members listed). A disagreement between NetBox and CDP/LLDP is a drift row, and the
  path check (T5) uses the CDP/LLDP view and says so.
- **Host locator** for an IP: NetBox IP → assigned interface when it's a device; otherwise ARP on
  the gateway (the SVI/sub-interface whose subnet holds the IP) → MAC → MAC table walk to the edge
  port (the port whose neighbour isn't a switch and that isn't a trunk to a known switch). Result:
  switch, port, VLAN, gateway device and interface, and how sure (`netbox`, `arp+mac`, `subnet only`
  when the host is not in ARP yet, for a new server).
- `network-host-locate.py --ip 192.0.2.10` and `network-topology-build.py` run by hand.

**Acceptance criteria:** a six-device fixture (two access, two core, one router, one ASA) locates
hosts in all three ways; a CDP link missing in NetBox shows as drift; a MAC seen on a trunk is not
taken as the edge port.

## T5 — L2 path check for FCR flows (Antigravity)

**Files:** `gai/netchange/l2path.py`, `scripts/fcr-switch-path-check.py`, integration in
`fcr-intake-plan.py` as a new step after coverage, tests.

- For each flow: locate source and destination (T4); for each side, walk from the edge port to the
  gateway along trunks (shortest path over `topology_links`, STP-blocked links skipped and noted).
  Per hop, checks with the evidence line from the config or show output:
  1. VLAN exists and is active on the switch (VTP mode noted);
  2. VLAN is allowed on the outgoing trunk **and** on the neighbour's incoming trunk, and not pruned;
  3. edge port: access mode on that VLAN, or trunk with the VLAN allowed (native VLAN noted);
  4. gateway: SVI or sub-interface for the VLAN exists, is not shutdown, and holds the subnet;
  5. native VLAN mismatch on a link is a warning.
- Verdict per flow: `ok`, `needs_change` (with the list of missing pieces, each one convertible
  into an item for T6 with one click), or `unknown` (with the reason: host not found, device not
  backed up, platform unsupported). `unknown` is never shown as OK.
- The step is skipped with a plain reason when WP-20 has no backup newer than
  `GAI_NETSTATE_MAX_AGE_H` (default 24 h) for a device on the path.

**Acceptance criteria:** fixtures for: all OK; VLAN missing on one access switch; VLAN allowed on
one end of a trunk only; server port in access mode on the wrong VLAN; host behind a port-channel;
new server not in ARP (`subnet only`). Each gives the exact expected hops and verdict.

## T6 — Switch change planner (Antigravity)

**Files:** `gai/netchange/switch_plan.py`, `gai/netchange/render/{ios,nxos,onyx}.py`,
`gai/netchange/simulate.py`, `scripts/switch-change-commands-generate.py`, tests,
`tests/guards/test_switch_plan_safety.py`.

- Inputs: confirmed items (T2) or `needs_change` results (T5). Output per device: commands,
  back-out commands, pre-check and post-check show commands, warnings, simulated re-check result.
- **Safety rules (each one a guard test):**
  - A trunk VLAN change always uses `switchport trunk allowed vlan add|remove` (Onyx:
    `switchport hybrid|trunk allowed-vlan add|remove`). The bare form that replaces the whole list
    is never generated. If the trunk currently allows `all` or `none`, the plan says so and
    asks the engineer to choose; GAI doesn't pick.
  - VLAN 1, IOS 1002–1005 and NX-OS 3968–4094 are refused. A VLAN that exists with a different name
    is a warning, not a rename.
  - A VLAN can only be created where VTP mode is `transparent`, `off` or `server`; on a VTP client the
    plan points at the VTP server, and the warning lists every switch in the domain.
  - `port_mode_set` on a port whose neighbour is a switch, router or firewall, or that has more than
    `GAI_EDGE_PORT_MAX_MACS` (default 5) MACs, is refused as "this looks like an uplink". It can only
    go ahead if the engineer marks the item as "uplink change, reviewed" and gives a reason (audited).
  - Changing a port from trunk to access lists every VLAN that will stop on that port and the MACs
    seen on each; from access to trunk, it states the native VLAN.
  - Removing a VLAN from a trunk that carries the only path for that VLAN to a gateway is refused
    with the affected hosts listed (from the MAC table).
  - Port-channel members are never changed one by one; the plan targets the port-channel.
- Back-out is the exact inverse, built from the current config lines (for example `remove 120`, or the
  saved `switchport` block of the port).
- **Simulate:** apply the commands to a copy of the parsed model, re-run T5 (or the item's own check)
  and require `pass`. A plan whose re-check fails is never shown as ready.
- The requester's "current config" (T2) is compared with the stored config; a difference is a warning.

**Acceptance criteria:** golden command files per platform for each item kind; every safety rule has
a failing fixture; property test: for any trunk allowed list and any add/remove, applying the plan
then its back-out returns the original list.

## T7 — Route planner, on the required devices only (Antigravity)

**Files:** `gai/netchange/route_plan.py`, `gai/netchange/render/{ios,nxos,onyx,asa}.py` (route
lines), `gai/netchange/batfish_check.py`, `scripts/route-change-plan.py`, tests.

- Input: `static_route_add` (destination, optional VRF, optional next hop or devices), or a flow
  from T5 whose gateway can't reach the other side.
- **Forwarding walk**, both directions (source → destination and back): at each device, longest
  prefix match in the stored routing table of the right VRF (connected, static, dynamic), then the
  next hop resolved to the neighbour device through interface subnets and the topology. The walk
  stops at the first device where the lookup has no match, matches only a default route that leads
  away from the destination, or loops.
- A route is proposed **only on those devices**, with the next hop chosen from directly connected
  neighbours that do have a route on (the walk is re-run from there). Every device on the path gets a
  line: "needs route", "already routes correctly via …", or "not on the path".
- Checks and warnings: next hop not directly connected (recursive), an existing more- or
  less-specific route that the new one would override, a floating route (AD) already present, the
  new route being redistributed into OSPF/BGP/EIGRP (lists where it would spread), and a return
  path that bypasses a stateful firewall the forward path crosses (asymmetric). When `devices` is
  given by the requester and differs from what the walk needs, both are shown and the engineer
  decides.
- `static_route_remove`: shows what traffic would lose its path (the walk after removal) and
  refuses when a connected host subnet would become unreachable unless reviewed.
- FTD routes are output as FMC UI steps (device, interface, network, gateway, metric), since
  Release 1 doesn't use the FMC write API.
- **Batfish cross-check:** load the stored configs into the pinned Batfish container and run
  `traceroute` for the flow before and after the planned routes; a disagreement with the GAI walk is
  shown as a warning with both results (GAI's walk is the plan, Batfish is the second opinion).
  Onyx isn't modelled by Batfish; its hops are marked "not cross-checked".

**Acceptance criteria:** a seven-device fixture with two VRFs: a route missing on one router only
yields exactly one proposed route; a route needed in both directions yields two; a destination
already reachable yields none with every hop explained; the redistribution, recursion and
asymmetric-firewall warnings each have a fixture; the Batfish step runs in CI against the fixture
configs.

## T8 — Portal screens (Antigravity)

**Files:** `web/src/features/changes/` (`ChangeItems.tsx`, `ItemForm.tsx`, `SwitchPath.tsx`,
`RoutePlan.tsx`, `DevicePlan.tsx`), API routes for plans and path results, `web/e2e/changes.spec.ts`.

- The queue title becomes **Change requests** with a *type* filter (firewall flow, VLAN, trunk,
  port, route); **New change request** opens an FCR with an empty change table, without needing a
  Word FCR form, and "Upload FCR" also takes `.xlsx` and an `.eml`/`.msg` whose body holds the request.
- FCR page: **Change table** tab: an editable grid (add row, edit cell, delete, per-row status:
  unconfirmed / confirmed / not understood / error with the reason), **Upload Word or Excel** (fills
  the table), **Download Excel template**, **Confirm** (selected or all valid rows). Cell checks run
  as the engineer types (unknown device, interface not on that device, VLAN out of range); **Switch path** per flow (hop table: device, in/out
  interface, VLAN, each check with ✓/✗ and its evidence line); **Route plan** (every device on the
  path with its line); per device **commands / back-out / checks**, with warnings above the
  commands and the simulated re-check result.
- Everything is read-only apart from item editing and confirming; nothing is pushed to a device.

**Acceptance criteria:** Playwright on the fixture FCRs from T5–T7; axe clean; keyboard-only path
through items → confirm → plan.

## T9 — Documentation (Antigravity; Claude audits)

- New `docs/how-to/12-plan-switch-and-router-changes.md`: what each item kind means, how to enter
  a request from an email, Word or Excel file, how to read the switch path and the route plan, every
  warning in plain words, and what to do when a result is `unknown`.
- Update how-to 09 (queue title, new upload types) and the plain-words guide.

## T10 — Lab gate (Hafiz; Claude prepares and audits)

In PNETLab, with at least two IOS/IOS-XE access switches, one NX-OS or IOS core, one router and the
lab ASA:

1. A flow whose VLAN is missing on one access switch and not allowed on one uplink: GAI names both,
   plans both, and after the engineer applies them by hand the post-check passes.
2. An engineer types "add VLAN 120 to the trunk Gi1/0/48 on access-sw-2" into the change table,
   confirms it, and the plan uses `allowed vlan add`.
3. An Excel sheet with three port changes (one access → trunk, one trunk → access, one that is an
   uplink): two are planned, the uplink one is refused with the reason.
4. A new subnet behind the router: the route plan proposes routes only on the devices that need
   them, and Batfish agrees.
5. Two engineers sign off that every result matched what they would have done by hand.

---

## Kickoff prompts

Claude writes each task's prompt when the task starts (the build loop of 2026-11-29), from this
file and the code at that time.
