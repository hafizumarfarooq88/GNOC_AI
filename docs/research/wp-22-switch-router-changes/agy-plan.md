> **Superseded by the final plan in WP-22:** [`docs/workpackages/WP-22-switch-and-router-changes.md`](../../workpackages/WP-22-switch-and-router-changes.md) (2026-12-31). This file is kept as the WORKFLOW step 3 record.

# Combined Architecture & Work Package Plan — WP-22: Switch and Router Changes

**Author:** Antigravity (`agy`), Solution Architect  
**Date:** 2026-12-31 (29 days to Release 1 live target: **2027-01-29**)  
**Branch:** `research/wp-22` (`docs/workpackages/WORKFLOW.md` step 3)  
**Inputs:** [`BRIEF.md`](BRIEF.md), [`agy-research.md`](agy-research.md), [`claude-research.md`](claude-research.md), [`WP-22-switch-and-router-changes.md`](../workpackages/WP-22-switch-and-router-changes.md), and inspected repository code cited below.

---

## 1. Decision Table (Merging Both Research Reports + Code Reality)

| # | Difference or Single-Report Point | `agy-research.md` | `claude-research.md` | Decision | Reason |
| --- | --- | --- | --- | --- | --- |
| **D1** | **Config & show parser stack** | `ntc-templates` + `textfsm` + `ttp` for show outputs; `hier-config` (MIT) for hierarchical config diff/remediation (`R2`). | Own `gai/netstate/model.py` + small section-tree config parser (like [`gai/configstore/diff.py`](../../gai/configstore/diff.py)); vendored `textfsm` for show outputs; reject `hier_config` (lacks Onyx/ASA/RouterOS) and `ciscoconfparse2` (GPLv3). | **Use `textfsm` + `ntc-templates` (Apache-2.0) + `ttp` (MIT) for show outputs; own `NetState` model + small config tree parser (defer `hier-config` to Phase 7 if needed).** | `hier_config` does not cover Onyx/ASA/RouterOS, and [`gai/configstore/diff.py`](../../gai/configstore/diff.py) already blocks hierarchical sections. Using `ntc-templates` + `ttp` avoids writing brittle regexes while passing GAI's licence gate cleanly (`openpyxl`, `textfsm`, `ntc-templates`, `ttp` are MIT/Apache-2.0). |
| **D2** | **Release 1 cut vs 29-Jan-2027 deadline** (`WP-12` and `WP-21` unbuilt) | Basic L3 static walk (`T7`) + Onyx in R1; defer Batfish CI & batch groups if tight. | Strict R1 cut: L2 path check + VLAN/trunk/port planner for IOS/IOS-XE & NX-OS (vPC-aware) + **read-only route analysis** (`T7a`); move route CLI planner, Batfish cross-check, Onyx/ASA/FTD routes, and email AI hook to **R1.1**. | **Adopt Claude's harder R1 / R1.1 cut, keeping ASA gateway parsing for flow end-points and building WP-22's minimal manual pack + post-check (`T9`) self-contained.** | Only 29 days remain and neither `gai/ipam/` (`WP-21`) nor `gai.implementation_status_events` (`WP-12`) exists in `db/migrations/versions/` (`0017` is head). Keeping R1 focused on L2 + switch changes + read-only route analysis protects safety bars and avoids blocking on `WP-12`/`WP-21`. |
| **D3** | **Dependency on `WP-21` (`gai/ipam/facts.py`)** | Flagged `gai/ipam/` is absent; share `gai/netstate/` first. | Explicitly reverse direction: `WP-22 T4` owns `gai/netstate/parsers/`; `WP-21` consumes it later. | **Own parsers in `gai/netstate/`; query `ReadOnlyNetBoxClient` directly for VLAN ID/name collisions.** | Eliminates circular/missing-module dependency on unbuilt `WP-21` ([`gai/netbox_readonly.py`](../../gai/netbox_readonly.py) already exists). |
| **D4** | **Open vendor contract (`FortiOS` / `RouterOS` readiness)** | Checked multi-vendor requirements and Batfish vendor support matrix. | Exposed closed `PlatformId` `Literal` ([`gai/drivers/base.py:27`](../../gai/drivers/base.py#L27)), fixed registry ([`gai/drivers/registry.py:61-78`](../../gai/drivers/registry.py#L61-L78)), and `show `-only guard ([`gai/drivers/readonly.py:72-80`](../../gai/drivers/readonly.py#L72-L80)); designed `gai.vendors` entry points. | **Build the open `gai.vendors` entry-point contract in `WP22-T2` before any parser/planner.** | Adding FortiOS (`get`/`diagnose`) or MikroTik (`/interface print`) later must be a standalone package with zero edits to `model.py`, planners, API, or UI (verified by a dummy-vendor guard test). |
| **D5** | **State freshness & live pre/post-check** | 1-click read-only live Pre-Check & Post-Check buttons reusing `gai/drivers/readonly.py`. | Drop 24h stale limit to **4h** + targeted refresh (`l2-l3-state` + config) before planning & post-check + "planned lines only" config diff. | **Combine both:** targeted live read-only refresh (`max_age=4h`, audited override) at plan time + live post-check + planned-lines-only diff in `WP22-T9`. | Catches 300s MAC ageing and out-of-band trunk changes while staying 100% read-only; avoids dependency on unbuilt `WP-12 T7`. |
| **D6** | **Release 1 manual apply safety wrappers** | Wrap manual IOS commands in `archive`/`revert timer 5`/`confirm`, NX-OS in `checkpoint`/`show diff rollback-patch`. | Warned of field reports where IOS-XE `revert timer` failed (`claude S48`) and 10-checkpoint cap on NX-OS (`agy S3`/`cisco.com`); keep manual apply in R1, confirm primitives in Phase 5/7. | **Include advisory pre-change backup hints (`checkpoint pre-fcr-<id>` on NX-OS, `archive config` on IOS) + `show diff` check, without auto-arming `revert timer` by default in R1.** | Gives engineers an instant manual back-out path without risking `revert timer` configuration locks during hand-typed windows; test automated rollback primitives properly in Phase 7. |
| **D7** | **vPC / MLAG peer symmetry** | Both flagged `WP-22` draft missed vPC/MLAG pairs (`show vpc`, `show vpc consistency-parameters`, Onyx `show mlag`). | Proposed `logical_group` + pair domain table + dual-peer plan + `vpc peer-link` check (`R-M5`). | **Adopt full dual-peer vPC/MLAG pair domain modelling in `T1`/`T4`/`T5`/`T7`.** | One-sided vPC VLAN edits trigger NX-OS Type-1 suspensions and immediate traffic loss. |
| **D8** | **Route planner & Batfish limits** | Caught FHRP standby peer parity, PBR `route-map` checks, static `tag` guidance, and live RIB authority for external BGP/OSPF peers missing in Batfish. | Caught ECMP multi-branch walk and anchor-based L3 graph walk for new subnets with no neighbour route (`§5.5`) + `differentialReachability`. | **Merge all in `T8` (R1 read-only analysis) and `T13`/`T14` (R1.1 planner + Batfish).** | Fixes unrouted new-subnet blind spots, ECMP 50% black holes, HSRP failover drops, and Batfish missing ISP peer routes. |
| **D9** | **CLI injection, `.xlsx` hardening & script naming** | Caught `.xlsx` macro/zip-bomb/XXE + CSV/formula injection (`=+-@`) in [`upload_check.py`](../../gai/fcr/upload_check.py), plus cross-FCR open-item conflicts. | Caught CLI value injection into rendered config (`R-M12`, 200 hostile values guard test) & differential model check (`R-M11`). | **Implement both input hardening + CLI rendering guard + cross-FCR conflict detection.** *(Plus repo check: fix invalid WP-22 draft script names to match [`test_scripts.py`](../../tests/guards/test_scripts.py#L18-L22)).* | Eliminates untrusted requester spreadsheet exploits (`vbaproject.bin`, `; \| \n` command injection) and passes CI script guards without edits to `test_scripts.py`. |
| **D10** | **`l2-l3-state-4h` runner resolution check** | Checked [`0016`](../../db/migrations/versions/0016_backup_schedules_and_api_writes.py#L664-L730). | Flagged uncertainty whether numeric `command_set_id` (IOS-XE) in `l2-l3-state-4h` resolves per-platform sets. | **Verified in code ([`gai/backups/runner.py:315-345`](../../gai/backups/runner.py#L315-L345)):** `PostgresJobStore.resolve_command_set` resolves by `set_name` across platforms cleanly. Migration `0018` will insert `l2-l3-state` v2 (`active=true`) and deactivate v1 so schedule resolution stays seamless. | Removes `claude-research.md §12` uncertainty with verified file+line evidence. |

---

## 2. Work Package Plan — WP-22: Switch & Router Changes

### 2.1 Goal, Scope & Non-Goals

- **Goal:** Enable GNOC engineers to intake, validate, path-check, plan (or route-analyse), simulate, approve, manually execute with pre/post live verification, and export audit evidence for L2 switch and L3 router/firewall changes alongside firewall flows inside one GCR/GNOC CR record.
- **Release 1 Scope (target live 2027-01-29, plan-only / zero device writes):**
  - Open `gai.vendors` driver/parser/renderer extension contract (zero core edits for future vendors).
  - Universal `gai.change_items` + editable portal Change Table + `.xlsx`/`.docx` synonym table importer + downloadable schema-validated `.xlsx` template (all intake hardened).
  - Canonical `NetState` + `l2-l3-state` v2 + TextFSM/`ntc-templates`/`ttp` state parsers for **Cisco IOS, IOS-XE, NX-OS**, plus **ASA** interface/route/ARP gateway state (FTD/FMC & Onyx state parsing where fixtures exist; full Onyx planning in R1.1).
  - Topology (`NetBox` + `CDP`/`LLDP` + port-channel + **vPC** domain collapse) and VRF-aware host locator (`NetBox` / `ARP+MAC` / `subnet_only`).
  - Flow L2 path check (VLAN exists, trunk allowed both ends + vPC peer-link, STP per-VLAN blocked detection, FHRP gateway, CIS/DISA hygiene warnings) with quoted evidence lines.
  - Switch change planner (`vlan_create`, `vlan_remove`, `trunk_vlan_add`, `trunk_vlan_remove`, `port_mode_set`) for IOS/IOS-XE & NX-OS with safety guards, core→access ordering, vPC dual-peer output, differential simulation ("nothing else changed"), and CLI injection guard.
  - Bidirectional read-only L3 route analysis (ECMP, FHRP standby parity, PBR, asymmetric firewall check, per-device "routes via X / needs route / not on path").
  - Self-contained WP-22 manual implementation pack + live read-only pre/post-check (`planned lines only` config diff) + Prometheus metrics/alert + PNETLab gate (`IOS`/`IOS-XE`/`NX-OS`/`ASA`).
- **Release 1.1 Scope (immediately post-2027-01-29):**
  - Onyx & ASA CLI planning completion (`WP22-T12`); anchor-based minimal static route CLI generator + FTD FMC UI steps (`WP22-T13`); Batfish L3 differential cross-check (`WP22-T14`); email `.eml`/`.msg` body intake + `GAI_AGENT_ASSIST` flag + `topology_drift` view + device-group batch expansion + `WP-12`/`WP-21` adapter hooks (`WP22-T15`).
- **Non-Goals (explicitly excluded):**
  - Automated push/rollback (`-apply.py`/`-rollback.py` remain **Phase 7 / WP-17**); Fortinet & MikroTik drivers/renderers (**Phase 7 / later**, though supported by the T2 vendor contract); VXLAN/EVPN fabric provisioning, multicast, QoS, dynamic BGP/OSPF neighbour authoring, Cumulus driver (kept `unsupported` per [`registry.py:37`](../../gai/drivers/registry.py#L37)), cloud NSGs, cross-VRF route leak planning (reported as `leak, not modelled`).

### 2.2 Timeline & Task Sizing (29 Days to Release 1 Live)

| Phase | Task | Title | Est. Days | PR Scope |
| --- | --- | --- | --- | --- |
| **R1** | `WP22-T1` | Migration `0018`: change items/plans, L2/L3 state tables, `l2-l3-state` v2, grants | 2.0 | 1 PR |
| **R1** | `WP22-T2` | Open `gai.vendors` entry-point contract & per-vendor `readonly` dispatch | 2.0 | 1 PR |
| **R1** | `WP22-T3` | Change-item schema, `.xlsx`/`.docx` importer, Excel template, hardening, API & CLI | 3.0 | 1 PR |
| **R1** | `WP22-T4` | `gai/netstate/` canonical model & IOS/IOS-XE/NX-OS (+ ASA gateway) parsers | 4.0 | 1 PR |
| **R1** | `WP22-T5` | Topology (port-channel, vPC/MLAG pairs) & VRF host locator + scripts | 3.0 | 1 PR |
| **R1** | `WP22-T6` | L2 path check (STP, FHRP, CIS hygiene, 4h refresh gate) + `fcr-intake-plan.py` hook | 3.0 | 1 PR |
| **R1** | `WP22-T7` | Switch planner (IOS/NX-OS, vPC pairing, VTP/uplink/injection guards, sim diff) | 4.0 | 1 PR |
| **R1** | `WP22-T8` | Read-only L3 route analysis (ECMP, FHRP parity, PBR, FW asymmetry) | 2.5 | 1 PR |
| **R1** | `WP22-T9` | Manual implementation pack, live read-only pre/post-check, planned-line diff & metrics | 2.5 | 1 PR |
| **R1** | `WP22-T10` | Portal Change Table, Switch Path & Route Analysis screens, docs & E2E/axe tests | 3.0 | 1 PR |
| **R1** | `WP22-T11` | PNETLab lab gate (IOS, IOS-XE, NX-OS vPC, ASA; two-engineer sign-off) | *(parallel w/ T10)* | Gate report |
| **Total R1** | | | **29.0 d** | **10 PRs** |
| **R1.1** | `WP22-T12`–`T15` | Onyx/ASA renderers, minimal route CLI planner, Batfish cross-check, email/AI/drift/WP-12 hooks | ~12 d | 4 PRs |

---

### 2.3 Architecture & Design

#### A. Extensible Vendor Module Contract (`gai/vendors/` — `WP22-T2`)
Currently [`gai/drivers/base.py:27-28`](../../gai/drivers/base.py#L27-L28) restricts `PlatformId` and `DetectedOsId` to fixed `Literal[...]` unions, [`gai/drivers/registry.py:61-78`](../../gai/drivers/registry.py#L61-L78) hard-codes six classes, and [`gai/drivers/readonly.py:11`](../../gai/drivers/readonly.py#L11) hard-codes `SUPPORTED_PLATFORMS` with `show `/`dir ` prefixes (which would reject FortiOS `get`/`diagnose` and RouterOS `/... print`).

Replace that closed core with a deterministic plugin contract:
1. Broaden `PlatformId` and `DetectedOsId` aliases to validated lowercase slug strings (`str` + `^[a-z][a-z0-9_-]{1,31}$`).
2. Define `VendorModule` (`Protocol` + dataclass descriptor in `gai/vendors/base.py`) registered via built-ins **plus** `importlib.metadata.entry_points(group="gai.vendors")`:
   - `platform: str`, `netmiko_device_type: str | None`, `capabilities: frozenset[DriverCapability]` (extending `DriverCapability` in `base.py` without removing existing values), `supported_item_kinds: frozenset[str]`.
   - `readonly_checker(command: str) -> str`: vendor-owned read-only allowlist validator called by [`gai/drivers/readonly.py`](../../gai/drivers/readonly.py), scripts, and worker. *(Note: PostgreSQL [`gai.show_command_allowed`](../../db/migrations/versions/0013_device_config_management.py#L46-L102) stays enforced for existing 6 platforms; migration `0018` adds `gai.vendor_read_allowed(platform, cmd)` or future vendor migrations extend the SQL list cleanly while keeping `show_command_vectors.json` parity.)*
   - `driver_cls`, `normaliser`, `secret_masker`, `state_parser` (`(configs, shows) -> NetState`), `switch_renderer` (optional), `route_renderer` (optional), `safety_rules`.
3. `NetState` (`gai/netstate/model.py`) is designed upfront with generic **Bridge/VLAN membership + per-port PVID/untagged/tagged lists** so Catalyst `switchport`, NX-OS `switchport`, Onyx `hybrid/trunk`, future FortiOS VLAN-subinterfaces, and MikroTik `/interface/bridge/vlan` fit one canonical model with **zero core edits**.
4. Portal & API expose `GET /api/v1/platforms/capabilities` derived dynamically from the registry. **Guard test:** a synthetic dummy vendor package registered via a test `EntryPoint` passes the vendor contract test suite (`readonly`, `parse`, `render`, `simulate`, API visibility) with zero modifications to `gai/`.

#### B. Data Model & New Alembic Migration (`0018_network_change_items.py`)
Never edit released migrations (`0001`–`0017`). Migration `0018` (`down_revision = "0017"`) adds:
1. **Enum/table updates & `l2-l3-state` v2:**
   - Insert version `2` (`active=true`, deactivating `version=1` where `active=false`) of `l2-l3-state` into `gai.show_command_sets` for `ios`, `iosxe`, `nxos`, `onyx`, `asa` adding:
     - `ios`/`iosxe`: `show etherchannel summary`, `show interfaces switchport`, `show spanning-tree`, `show standby brief`, `show vrrp brief`, `show ip route-map` (note: per-VRF ARP `show ip arp vrf <name>` is collected dynamically by `T4`/`T6` only for VRFs found in running config via `readonly.check`, since VRF names vary per device!).
     - `nxos`: `show port-channel summary`, `show vpc`, `show vpc brief`, `show vpc consistency-parameters global`, `show interface switchport`, `show spanning-tree`, `show hsrp brief`, `show vrrp`, `show ip arp vrf all`, `show route-map`.
     - Verify every new command passes `gai.all_show_commands_allowed(...)` in DB migration tests! Update `gai.backup_schedules` (`l2-l3-state-4h`) `command_set_id` cleanly to v2's `iosxe` row.
2. **`gai.change_items`:** `id`, `fcr_id` (`REFERENCES gai.fcrs(id)`), `kind` (`flow`, `vlan_create`, `vlan_remove`, `trunk_vlan_add`, `trunk_vlan_remove`, `port_mode_set`, `static_route_add`, `static_route_remove`), `params jsonb` (validated in Python & checked non-null object in SQL), `source` (`jira`, `word_table`, `excel_table`, `email_agent`, `portal_form`, `path_suggestion`), `source_ref jsonb` (file sha256, sheet/table, row index, raw row), `status` (`unconfirmed`, `confirmed`, `error`, `not_understood`), `error_reason text`, `uplink_reviewed boolean NOT NULL DEFAULT false`, `uplink_review_reason text`, `confirmed_by text`, `confirmed_at timestamptz`, `created_at timestamptz`.
   - `CHECK`: `(source <> 'email_agent') OR status <> 'confirmed' OR (confirmed_by IS NOT NULL AND confirmed_at IS NOT NULL)`; `CHECK`: `(NOT uplink_reviewed OR btrim(coalesce(uplink_review_reason, '')) <> '')`.
   - Append-only/edit rule: editing `params` or `kind` clears `confirmed_by`/`confirmed_at` and resets `status='unconfirmed'` via trigger (`guard_change_items_reconfirm`).
3. **`gai.change_item_plans`:** `id`, `fcr_id`, `plan_version integer`, `change_item_id` (`REFERENCES gai.change_items(id)`), `device_id` (`REFERENCES gai.devices(id)`), `exec_order integer`, `commands text`, `backout_commands text`, `pre_check_commands text`, `post_check_commands text`, `simulated_recheck text CHECK (IN ('pass','fail'))`, `diff_scope_ok boolean`, `warnings jsonb`, `impact_summary jsonb`, `plan_sha256 text` (64 hex), `config_version_ids bigint[]`, `created_by text`, `created_at timestamptz`.
   - Trigger `guard_change_item_plans_immutable`: rejects `UPDATE` and `DELETE`; trigger `guard_change_item_plans_confirmed`: refuses insertion unless referenced `change_item_id` has `status = 'confirmed'` and `(source <> 'email_agent' OR confirmed_by IS NOT NULL)`.
4. **`gai.l2_path_results` & `gai.route_check_results`:** per-FCR/flow evaluation rows (`hops jsonb`, `verdict IN ('ok','needs_change','unknown')`, `evidence jsonb`, `state_max_age_seconds int`, `override_reason text`, `config_version_ids bigint[]`, `show_output_ids bigint[]`, `run_id uuid REFERENCES gai.runs(id)`), append-only (reject `UPDATE`/`DELETE`).
5. **`gai.netchange_verifications`:** standalone WP-22 post-check & pre-check records (`fcr_id`, `plan_version`, `plan_sha256`, `phase IN ('pre','post')`, `run_id`, `verdict IN ('pass','fail','unknown')`, `unplanned_diff_lines jsonb`, `details jsonb`, `verified_by`, `verified_at`), immutable.
6. **`gai.topology_links` & `gai.mlag_domains`:**
   - `gai.mlag_domains`: `id`, `domain_kind IN ('vpc','mlag')`, `domain_id text`, `peer_a_device_id`, `peer_b_device_id`, `peer_link_iface_a`, `peer_link_iface_b`, `keepalive_status text`, `collected_at`.
   - `gai.topology_links`: `id`, `device_a_id`, `iface_a`, `device_b_id`, `iface_b`, `logical_group text` (e.g. `Po10` / `vPC10`), `source IN ('netbox_cable','cdp','lldp','lag','vpc','mlag')`, `native_vlan_a int`, `native_vlan_b int`, `config_version_id`, `show_output_id`, `seen_at`. View `gai.topology_drift` surfaces CDP/LLDP links missing from `netbox_cable` and vice versa.
7. **Grants (`gai_api`, `gai_worker`) & `EXPECTED_GAI_API_TABLE_PRIVILEGES`:**
   - `gai_worker`: `SELECT, INSERT, UPDATE` on `gai.change_items` (no `DELETE`—use status/audit or constrained soft removal inside `api_*` / worker only? Check: allow UI row delete **only** while `status IN ('unconfirmed','error','not_understood')` and zero plans reference it, enforced via `SECURITY DEFINER` `gai.api_edit_change_item(...)` or `gai_api` narrow helper just like [`0017` `gai.api_resolve_drift`](../../db/migrations/versions/0017_api_resolve_drift_and_report_indexes.py#L45-L170)!), `SELECT, INSERT` on immutable plan/path/verification/topology tables; `SELECT` on `config_versions`/`show_outputs`/`devices`.
   - `gai_api`: `SELECT` on all WP-22 tables/views + `EXECUTE` on narrow `SECURITY DEFINER` helpers (`gai.api_upsert_change_item`, `gai.api_confirm_change_item`, `gai.api_delete_unconfirmed_change_item`) that verify preconditions and write hash-chained `gai.audit_log` rows in the same transaction. Zero raw table `INSERT/UPDATE/DELETE` grants to `gai_api`, and update `EXPECTED_GAI_API_TABLE_PRIVILEGES` in [`tests/db/test_api_role.py`](../../tests/db/test_api_role.py).

#### C. Parsers (`gai/netstate/`) & Freshness (`WP22-T4`)
- **Running config + Show parsers:** Small deterministic config-block parser per vendor extracting: interfaces (L2/L3, switchport mode, access/voice/native VLAN, expanded `allowed_vlans`, `nonegotiate`, port-channel membership, `bpduguard`/`portfast`/`root guard`, shutdown, sub-interfaces, ingress `ip policy route-map`), VLAN database (`id`, `name`, `state`, VTP mode/domain), static routes (per VRF, next hop, AD, `tag`, `name`), `router ospf/bgp/eigrp ... redistribute static [route-map]`.
- **Operational state via `textfsm` + `ntc-templates` (pinned `==`) + custom `ttp` templates:** parses `show vlan brief`, `show vtp status`, `show interfaces trunk`, `show interfaces switchport`, `show spanning-tree` (per-VLAN port states: `FWD`/`BLK`/`LIS`/`LRN` + root bridge ID & local bridge priority), `show cdp/lldp neighbors detail`, `show etherchannel`/`port-channel summary`, `show vpc` + `show vpc consistency-parameters global`, `show mac address-table`, `show ip arp` / `show ip arp vrf ...`, `show standby/hsrp/vrrp brief`, `show ip route [vrf all]`.
- **Targeted state freshness (`GAI_NETSTATE_MAX_AGE_H`, default `4`):** Before generating a path check or switch plan, if any involved device's `running` config OR `l2-l3-state` show outputs are older than 4 h (or missing), GAI invokes the WP-20 fan-out show/backup runner (`gai/backups/runner.py`) on *just those path devices* (`<= 10 devices` in `<= 90 s` at parallel 10). If stale due to unreachable device, verdict is `unknown` unless an engineer explicitly passes an audited stale-state override reason.

#### D. Topology & Host Locator (`WP22-T5`)
- Links built per site from NetBox cables first, then CDP/LLDP (`gai/netstate/topology.py`).
- **LAG & vPC/MLAG collapse:** Physical members merge into one logical link `device:PoN`; two switches sharing a `vpc` domain (matched via `vpc` domain ID + peer-link CDP/LLDP) attach the same `logical_group` (`vPC:<id>`) to both peer switches.
- **Host locator (`gai/netstate/locate.py`):**
  1. Query NetBox (`ReadOnlyNetBoxClient`) for IP assignment to an active device interface (`confidence = 'netbox'`).
  2. Resolve gateway device(s) (matching subnet SVI/sub-interface/FHRP VIP in that VRF).
  3. Inspect ARP across gateway + FHRP peer(s) (`vrf`-scoped). If missing → `confidence = 'subnet_only'` (walk spans all access switches carrying the VLAN, flagged as unverified host port).
  4. Walk MAC table from gateway across non-edge trunks/port-channels/`vpc peer-link`s until reaching a non-trunk edge port (`is_switch_neighbor=False` and `not is_peer_link`). Note `vPC` dual-homed servers return *both* edge interfaces across Peer A & Peer B!

#### E. L2 Path Check (`WP22-T6`)
For every FCR flow, locate source and destination, walk shortest STP-forwarding paths over `gai.topology_links` to their gateway(s), and record per-hop checks with quoted `line_text`, `config_version_id` / `show_output_id`:
1. VLAN exists and is `active` in VLAN DB (VTP mode/revision noted).
2. VLAN allowed on egress trunk **and** ingress neighbour trunk, not VTP/manual pruned, native VLAN matches across the link.
3. For NX-OS `vPC` hops: VLAN allowed on **both** peers' vPC member ports **and** on the `vpc peer-link`, with `Type-1` consistency `success`.
4. Edge port: `access` with `access_vlan == vlan` OR `trunk`/`hybrid` allowing `vlan`; flag CIS/DISA warnings (`native vlan 1`, missing `nonegotiate` on trunks, missing `bpduguard` on edge access ports, missing `guard root` when applicable, `running != startup`).
5. Gateway: SVI/sub-interface exists, `not shutdown`, holds subnet, FHRP active/standby peers all have SVI up.
- Output `ok`, `needs_change` (one-click "Create missing change item(s)"), or `unknown` (never mapped to green/OK).

#### F. Switch Change Planner & Safety Guardrails (`WP22-T7`)
Each safety rule has a dedicated pytest / guard fixture (`tests/guards/test_switch_plan_inputs.py` & `test_switch_plan_safety.py`):
1. **Strict CLI input sanitization (`R-M12`):** VLAN names match `^[A-Za-z0-9_-]{1,32}$`; descriptions match printable ASCII without `\r`, `\n`, `;`, `|`, `<`, `>`, `!`, or control bytes; interface names must resolve strictly against parsed interfaces of the target `NetState` (supports abbreviation normalisation `Gi1/0/1 -> GigabitEthernet1/0/1`); **200 hostile strings guard test**.
2. **Add/remove-only trunk rule (`R-M6`):** Only `switchport trunk allowed vlan add|remove` (never bare replacement). If current trunk is `all` or `none`, refuse auto-rewrite and prompt engineer to pick explicit VLANs. Property test (Hypothesis): applying plan then inverse back-out returns exact original allowed VLAN set.
3. **Reserved & name-mismatch VLAN guard:** Refuse VLAN `1`, IOS `1002–1005`, NX-OS `3968–4094`; warn (never silently rename) if existing VLAN name differs OR NetBox site VLAN ID maps to a different name.
4. **VTP domain safety (`R-M7`):** Refuse creation on `vtp mode client` (name VTP servers instead); on `vtp mode server`, list every switch in the VTP domain that will receive the VLAN and warn on revision mismatches.
5. **vPC peer symmetry (`R-M5`):** Any change to a vPC port-channel, vPC VLAN, or `vpc peer-link` generates paired blocks for **both peers** in one plan + verifies VLAN is added on the `vpc peer-link`; single-peer partial edits are refused.
6. **STP-safe ordering & root warning (`R-M8`):** Multi-switch `vlan_create` / `trunk_vlan_add` emits **core → distribution → access** order (`remove` reverses access → core); warns if switch bridge priority risks making an access switch STP root.
7. **Uplink & service-loss guard (`R-M9`):** `port_mode_set` on a port with CDP/LLDP switch/router/FW neighbour or `> GAI_EDGE_PORT_MAX_MACS` (default `5`) is blocked unless `uplink_reviewed=true` with audited reason; `trunk -> access` lists every VLAN & active MAC impacted; removing the sole gateway uplink path for a VLAN is blocked unless overridden; port-channel member interfaces are refused individually (target `PoN`).
8. **Differential model simulation (`R-M10` / `R-M11`):** Mutate a copy of `NetState` with planned commands, re-run item/path check (must `pass`), and diff `before` vs `after` `NetState` models to prove **only** `(device, interface, vlan)` tuples targeted by the plan changed.
9. **CIS hygiene + advisory safety wrappers:** Access `port_mode_set` includes `spanning-tree portfast` + `bpduguard enable` (IOS) / `port type edge` (NX-OS) unless disabled in policy; manual implementation pack includes advisory pre-backup snippet (`checkpoint pre-fcr-<id>` / `archive config`) and explicit `copy running-config startup-config` post-step.

#### G. Route Analysis (R1 `WP22-T8`) & Route Planner + Batfish (R1.1 `WP22-T13`/`T14`)
- **R1 `WP22-T8` (`gai/netchange/route_walk.py`):** Bidirectional forwarding walk across all VRFs:
  - Longest-prefix match in live `show ip route [vrf X]` RIBs (not configs alone, so external ISP/WAN BGP routes are present).
  - Checks ingress PBR `route-map` matches before RIB lookup (`warn: PBR overrides routing table`).
  - Recursively walks **every ECMP next-hop leg**; checks HSRP/VRRP **standby peer routing tables** so failover doesn't blackhole.
  - Compares sets of traversed stateful firewalls (`device_role in ('perimeter','internal','vpn')`, HA pair = 1 logical unit) forward vs return; asymmetry is a hard warning ("not ready").
- **R1.1 `WP22-T13` (`route_plan.py`) & `WP22-T14` (`batfish_check.py`):** Anchor-based shortest L3 graph walk proposing `ip route [vrf ...] tag <cr> name FCR-<id>` only on failing hops, listing every non-failing hop with `"already routes correctly via <nh> (<proto>)"`, warning on `redistribute static` without `route-map` or recursive/overlapping routes, FTD FMC UI route steps, plus Batfish `traceroute` / `differentialReachability` second opinion (IOS/IOS-XE/NX-OS/ASA; Onyx/MikroTik explicitly `"not cross-checked by Batfish"`).

#### H. Intake, Excel Hardening & Portal Screens (`WP22-T3`, `WP22-T10`)
- [`gai/fcr/upload_check.py`](../../gai/fcr/upload_check.py) extended for `.xlsx` (refuses `.xlsm`, `.xls`, `.doc`, checks `PK\x03\x04` magic, `< 10 MB`, `< 100 MB` uncompressed, blocks `vbaproject.bin` & external workbook links, **sanitizes cells starting with `=`, `+`, `-`, `@`, `\t`, `\r`** against CSV/spreadsheet formula injection on import and template export).
- Synonym header mapper (`gai/fcr/table_headers.toml`) loads messy Word tables and Excel sheets into `unconfirmed` `gai.change_items`; failed rows stored as `status='not_understood'` with raw JSON cells (never guessed). Detects overlapping pending change items across open FCRs (same device+interface or VLAN).
- Downloadable template (`GET /api/v1/fcrs/change-table-template.xlsx`, `openpyxl`, MIT) with data-validation dropdowns and RFC 5737 (`198.51.100.0/24`, `192.0.2.0/24`) examples.
- Portal screens (`web/src/features/changes/`): AG Grid Community editable Change Table (`Confirm`, `Confirm all valid`, inline error badges, `Upload Word/Excel`, `Download Template`), `@xyflow/react` Switch Path view extending [`PathDiagram.tsx`](../../web/src/features/fcrs/PathDiagram.tsx) with per-hop quoted evidence drawer, Read-only Route Analysis table, Monaco read-only CLI + back-out viewer with **Run Pre-Check (Read-Only)** and **Verify Post-Check** buttons.

#### I. CLI Scripts (`scripts/*.py`) — 100% Compliant with `tests/guards/test_scripts.py`
Notice [`tests/guards/test_scripts.py:18-22`](../../tests/guards/test_scripts.py#L18-L22) enforces `PLATFORMS` (`asa-to-fmc|fmc|ftd|asa|ios|nxos|onyx|device|netbox|jira|fcr|gai`) and `ACTIONS` (`collect|check|snapshot|sync|poll|record|register|plan|generate|validate|apply|rollback|migrate|export|import|verify|backup|run|diff|resolve|report`). Use strictly compliant names:
- `scripts/fcr-change-items-import.py` (`T3`) — Changes firewalls: `no`
- `scripts/device-topology-sync.py` (`T5`) — Changes firewalls: `no`
- `scripts/device-host-resolve.py` (`T5`) — Changes firewalls: `no`
- `scripts/fcr-switch-path-check.py` (`T6`) — Changes firewalls: `no`
- `scripts/device-switch-plan.py` (`T7`) — Changes firewalls: `no`
- `scripts/fcr-route-check.py` (`T8`) / `scripts/device-route-plan.py` (`T13` R1.1) — Changes firewalls: `no`
- `scripts/fcr-netchange-verify.py` (`T9`) — Changes firewalls: `no`
All use `gai.script_common.run()`, `make_parser()`, `--dry-run`, `--json`, `--input`/`--output`, redacted logging, `gai.locks.device_lock` for live refreshes, `gai/worker/allowlist.py` registration, and [`docs/scripts/README.md`](../scripts/README.md) entries.

#### J. Security & Threat Model
| Threat | Control | Test / Guard |
| --- | --- | --- |
| **Untrusted Excel/Word payload → CLI command injection** | Regex allowlists (`VLAN name`, description charset), interface resolved against live/stored `NetState`, formula prefix neutralisation | `tests/guards/test_switch_plan_inputs.py` (200 hostile strings) + `test_upload_check.py` |
| **Excel macro / zip-bomb / XXE** | Reject `.xlsm`/`.xls`, `vbaproject.bin`, external XML refs, `>100 MB` uncompressed | `tests/unit/test_upload_check.py` |
| **Unconfirmed / AI-hallucinated item planned** | DB trigger `guard_change_item_plans_confirmed` + API `409` + zero LLM imports in `gai/netstate/`, `gai/netchange/`, `gai/fcr/`, `gai/vendors/`, `scripts/` | `tests/db/test_network_change_items.py` + `tests/guards/test_repo_guards.py` |
| **Accidental write command on switch/router** | Per-vendor `readonly_checker` before any Netmiko I/O + SQL `all_show_commands_allowed` + manual-only in R1 | `tests/guards/test_drivers_readonly.py` + `tests/db/test_network_change_items.py` |
| **Approval / plan tampering** | `plan_sha256` immutability trigger + RBAC (`fcr.submit` != `fcr.review` where applicable) + append-only `audit_log` hash chain | `tests/api/test_change_items_api.py` + `tests/db/` |

#### K. Observability, Documentation, Rollout & Rollback
- **Metrics (`gai/metrics_textfile.py` + API Prometheus):** `gai_netstate_state_age_seconds{device,kind}`, `gai_netstate_parse_failures_total{platform,command}`, `gai_netchange_path_verdicts_total{verdict}` (`ok`/`needs_change`/`unknown`), `gai_netchange_verify_total{phase,verdict}`. Add `GaiNetstateParseDegraded` alert (`>10%` `unknown` verdicts over 24 h) to [`deploy/prometheus/alerts.yml`](../../deploy/prometheus/alerts.yml) with `promtool` tests in `alerts_test.yml`.
- **Docs (`docs/how-to/`):** New `12-plan-switch-and-router-changes.md` (with plain-word explanations, expected CLI outputs, and `unknown`/vPC troubleshooting), update `09`, `00` plain-words, [`docs/database.md`](../database.md), [`docs/scripts/README.md`](../scripts/README.md).
- **Rollout & Rollback:** Guarded by `GAI_NETCHANGE_ENABLED=on|off` (default `on` in lab, toggled off cleanly in `gai.env` without reinstall). Alembic `0018` includes full tested `downgrade()`. Lab starts with 2-week shadow comparison on PNETLab & non-prod FCRs before engineering sign-off.

---

### 2.4 Task Breakdown (Release 1: `WP22-T1` to `WP22-T11`; Release 1.1: `WP22-T12` to `WP22-T15`)

- **`WP22-T1` — Migration `0018_network_change_items.py`, `l2-l3-state` v2 & grants:**
  - *Files:* `db/migrations/versions/0018_network_change_items.py`, `tests/db/test_network_change_items.py`, `tests/db/test_api_role.py`, `docs/database.md`.
  - *Acceptance:* `alembic upgrade head -> downgrade -> upgrade` round-trip passes; unconfirmed or `email_agent` item plan insertion rejected by trigger; editing a confirmed item resets `confirmed_by=NULL`; `l2-l3-state` v2 passes `gai.all_show_commands_allowed` for every platform; `gai_api` has `SELECT` + `EXECUTE` on narrow `api_*` helpers only.
- **`WP22-T2` — Open `gai.vendors` extension contract & per-vendor `readonly` dispatch:**
  - *Files:* `gai/vendors/` (`__init__.py`, `base.py`, `builtins.py`), updates to `gai/drivers/base.py`, `gai/drivers/registry.py`, `gai/drivers/readonly.py`, `gai/api/routes/devices.py` (`/platforms/capabilities`), `tests/guards/test_vendor_extensibility.py`, `tests/guards/test_drivers_readonly.py`.
  - *Acceptance:* Dummy test vendor (`fakeos` with `/show-x print` read syntax) registered via `EntryPoint` passes shared vendor contract tests and appears in `/api/v1/platforms/capabilities` with zero edits to `gai/netstate/model.py`, planners, or API; all existing 200+ readonly guard vectors still fail.
- **`WP22-T3` — Change-item intake, `.xlsx`/`.docx` reader, template & API:**
  - *Files:* `pyproject.toml` (+ `openpyxl==3.1.5` or pinned latest MIT in locks), `schemas/change_item.json`, `gai/fcr/table_headers.toml`, `gai/fcr/items.py`, `gai/fcr/tables.py`, `gai/fcr/upload_check.py` (`.xlsx` + formula check), `gai/api/routes/change_items.py`, `scripts/fcr-change-items-import.py`, `tests/unit/test_change_items.py`, `tests/unit/test_change_tables.py`, `tests/api/test_change_items_api.py`.
  - *Acceptance:* 20 messy `.xlsx`/`.docx` fixtures across 5 header layouts map `>= 95%` cleanly; unmapped rows stored `not_understood` with raw cells; `.xlsm`/macro/formula payloads refused or sanitized; template `.xlsx` round-trips 100% identically; RBAC matrix (`fcr.submit` vs `fcr.review` vs `fcr.read`) & cross-FCR overlap warning tested; regenerated OpenAPI + `web/src/api/schema.d.ts`.
- **`WP22-T4` — `gai/netstate/` canonical model & IOS/IOS-XE/NX-OS (+ ASA gateway) parsers:**
  - *Files:* `pyproject.toml` (+ `textfsm`, `ntc-templates`, `ttp` pinned in locks), `gai/netstate/model.py`, `gai/netstate/parsers/` (`ios.py`, `nxos.py`, `asa.py`, `common.py`), `gai/netstate/refresh.py`, `tests/unit/test_netstate_parsers.py`, `tests/fixtures/netstate/`.
  - *Acceptance:* Sanitized fixtures per platform produce exact `NetState` dicts; Hypothesis trunk VLAN range expand/compress round-trips (`all`, `none`, `except`, continuation lines); parse + diff of 50,000-line NX-OS fixture completes in `< 2 s`; stale (`> 4 h`) trigger invokes targeted read-only refresh (`--dry-run` tested).
- **`WP22-T5` — Topology (`port-channel`, `vPC/MLAG`) & VRF-aware host locator:**
  - *Files:* `gai/netstate/topology.py`, `gai/netstate/locate.py`, `scripts/device-topology-sync.py`, `scripts/device-host-resolve.py`, `gai/worker/allowlist.py`, `tests/unit/test_topology_locate.py`.
  - *Acceptance:* 6-device fixture (access pair, NX-OS vPC core pair, router, ASA, 2 VRFs) resolves `netbox`, `arp+mac` (including vPC dual-homed server & VRF ARP), and `subnet_only` in `< 2 s`; MAC on trunk or `vpc peer-link` never treated as edge port; `device-topology-sync.py` & `device-host-resolve.py` pass script guards.
- **`WP22-T6` — L2 path check & `fcr-intake-plan.py` hook:**
  - *Files:* `gai/netchange/l2path.py`, `scripts/fcr-switch-path-check.py`, `scripts/fcr-intake-plan.py` (hook after firewall coverage), `tests/unit/test_l2path.py`.
  - *Acceptance:* Fixtures pass for OK, missing VLAN, single-ended trunk, vPC peer mismatch, `vpc peer-link` missing VLAN, STP-blocked link skipped & noted, wrong edge port mode, FHRP VIP check, `subnet_only`, and `unknown` (< 5 s per 8-switch path); CIS warnings emitted; every check quotes exact config/show line + version ID.
- **`WP22-T7` — Switch change planner, safety guards & differential simulation:**
  - *Files:* `gai/netchange/switch_plan.py`, `gai/netchange/render/{ios,nxos}.py`, `gai/netchange/simulate.py`, `scripts/device-switch-plan.py`, `tests/unit/test_switch_plan.py`, `tests/guards/test_switch_plan_inputs.py`, `tests/guards/test_switch_plan_safety.py`, `tests/guards/test_repo_guards.py` (extend `DETERMINISTIC_DIRS` with `gai/netstate`, `gai/netchange`, `gai/vendors`).
  - *Acceptance:* Golden outputs for IOS/IOS-XE & NX-OS; all safety rules have failing fixtures (bare trunk list, reserved VLAN, VTP client, single-peer vPC, uplink port mode, sole-gateway VLAN removal, port-channel member); Hypothesis inverse-backout passes 100%; `simulate.py` proves `before -> after` model diff touches **only** targeted `(device, iface, vlan)` tuples; 200 hostile Excel values fail CLI guard; zero LLM imports.
- **`WP22-T8` — Read-only bidirectional L3 route analysis:**
  - *Files:* `gai/netchange/route_walk.py`, `scripts/fcr-route-check.py`, `tests/unit/test_route_walk.py`.
  - *Acceptance:* 7-device, 2-VRF fixture walks forward & return RIBs + ECMP forks + FHRP standby parity + PBR check + flags firewall asymmetry; benchmark on 50 devices × 100k synthetic routes `< 3 s`.
- **`WP22-T9` — Standalone implementation pack, live read-only pre/post-check & observability:**
  - *Files:* `gai/netchange/verify.py`, `scripts/fcr-netchange-verify.py`, `gai/api/routes/netchange.py`, `gai/metrics_textfile.py`, `deploy/prometheus/alerts.yml`, `deploy/prometheus/alerts_test.yml`, `tests/unit/test_netchange_verify.py`, `tests/api/test_netchange_api.py`.
  - *Acceptance:* Generates ordered per-device pack (core→access, advisory `checkpoint`/`archive`, `plan_sha256`); live post-check re-collects via read-only driver, verifies planned-lines-only config diff + path/route pass + `show vpc consistency-parameters`; out-of-scope config change fails post-check as drift; `promtool test rules` passes new alert.
- **`WP22-T10` — Portal screens, Playwright + axe E2E & user docs:**
  - *Files:* `web/src/features/changes/` (`ChangeTableTab.tsx`, `SwitchPathTab.tsx`, `RouteAnalysisTab.tsx`, `DevicePlanTab.tsx`), router/queue updates (`Change requests` filter), `web/e2e/changes.spec.ts`, `docs/how-to/12-plan-switch-and-router-changes.md`, `09`, `00`, `docs/scripts/README.md`.
  - *Acceptance:* Playwright keyboard walkthrough (upload `.xlsx` → confirm → run path check → review switch plan → inspect pre/post verify); `unknown` never styled green; axe-core 0 violations at `1280px` & `768px`; zero console CSP errors; Lighthouse budget passes; `--quick` & full `check.sh` pass.
- **`WP22-T11` — PNETLab exit gate (IOS, IOS-XE, NX-OS vPC, ASA):**
  - *Acceptance:* Lab scenarios (missing VLAN + core-only trunk, NX-OS vPC trunk add, Excel 3-port change w/ uplink refusal, flow + L3 route analysis) applied by hand & verified by `fcr-netchange-verify.py`; golden configs verified against real switch output parsers; two engineers sign off.
- **Release 1.1 (`WP22-T12`–`T15`, one PR each):** `T12` Onyx + ASA route parsers/renderers (`R-S3`); `T13` anchor-based minimal static route CLI planner + FTD FMC steps (`R-S1`, `scripts/device-route-plan.py`); `T14` Batfish L3 differential cross-check (`R-S2`, live RIB authority for external peers); `T15` email-body intake + `GAI_AGENT_ASSIST` + `topology_drift` UI (`R-S6`) + batch device-group entry (`R-S7`) + `WP-12`/`WP-21` adapter hooks.

---

## 3. Requirements Traceability (Merged from Both Reports)

| Req ID(s) (`agy` / `claude`) | Priority | Summary & Measurable Bar | Mapped Task | Notes / Uncovered Reason |
| --- | --- | --- | --- | --- |
| `R1` / `R-M1` | **MUST** | Excel/Word synonym import (>=95% mapped, 0 guessed) + `.xlsx` template round-trip + upload safety | `WP22-T3`, `T10` | Email body + optional AI hook deferred to `T15` (R1.1) |
| `R6` / `R-M2`, `R-M14` | **MUST** | Targeted state refresh (`<= 4h`, `<= 90s` for `<=10` devs) + live post-check + planned-line diff | `WP22-T4`, `T6`, `T9` | Stays 100% read-only via `gai/drivers/readonly.py` |
| `R2`, `R4` / `R-M3` | **MUST** | `NetState` parsers (`< 2s` for 50k lines) + VRF host locator (`<= 2s`, NetBox / ARP+MAC / subnet-only) | `WP22-T4`, `T5` | Uses `textfsm` + `ntc-templates` + `ttp`; 0 copyleft |
| `R4` / `R-M4` | **MUST** | L2 path check per hop w/ quoted evidence (`<= 5s` for 8 switches), `unknown` never OK | `WP22-T6`, `T10` | Covers IOS, IOS-XE, NX-OS, ASA gateway in R1 |
| `R3` / `R-M5` | **MUST** | vPC/MLAG dual-peer symmetry + `peer-link` check + `show vpc consistency-parameters` post-check | `WP22-T1`, `T5`, `T6`, `T7`, `T9` | Onyx MLAG rendering completes in `T12` (R1.1) |
| `R5` / `R-M6`–`R-M11` | **MUST** | Trunk add/remove property test; VTP safety; STP core→access order; uplink guard; sim + diff "nothing else changed" | `WP22-T7` | Enforced in `test_switch_plan_safety.py` |
| Security / `R-M12`, `R-M17` | **MUST** | 200-string CLI rendering injection guard + zero LLM imports in `netstate`/`netchange`/`vendors`/`scripts` | `WP22-T2`, `T7` | Guard tests block any regression in G1 |
| Compliance / `R-M13`, `R-M15` | **MUST** | Ordered manual implementation pack w/ `plan_sha256` + advisory back-out + PCI 6.5.1 / NIST CM-3/4 fields | `WP22-T9` | Self-contained in R1; merges into `WP-12 T7/T14` in `T15` |
| `R4` / `R-M16` | **MUST** | Read-only bidirectional L3 route analysis w/ ECMP, FHRP standby parity, PBR & FW asymmetry | `WP22-T8` | Meets R1 without risky auto route generation |
| Vendor contract (`claude §8`) | **MUST** | Open `gai.vendors` entry points (`FortiOS`/`RouterOS` zero-core-edit contract test) | `WP22-T2` | Verified via dummy vendor package guard test |
| `R7`, `R-S1`–`R-S9` | **SHOULD** | Route CLI planner (`R-S1`), Batfish (`R-S2`), Onyx (`R-S3`) | `WP22-T12`–`T14` | **Deferred to R1.1** to protect 29-Jan-2027 quality bar |
| `R7`, `R8`, `R-S4`–`R-S8` | **SHOULD** | FHRP check (`R-S4`), CIS/STIG warnings (`R-S5`), CM-4 blast radius (`R7`), scale (`R-S7`), observability (`R-S8`) | `WP22-T4`–`T9` | Topology drift UI (`R-S6`) & batch group entry (`R9`) in `T15` (R1.1) |
| Standard candidates (`R-S9`) | **SHOULD** | Tag access-port edge changes as Standard candidates | `WP22-T3` | Metadata flag stored for Phase 8 OPA policy builder |
| `LATER` / `R-L1`–`R-L6` | **LATER** | Auto-apply + rollback (`WP-17`), FortiOS/RouterOS modules, FTD FMC write (`WP-16`), dynamic routing, continuous twin | Phase 6 / Phase 7 (`WP-17`) | Out of R1 by product decision; architecture keeps paths open |

---

## Decision Log

- **Parser stack chosen (`T4`):** `textfsm` + `ntc-templates` + `ttp` (all Apache-2.0/MIT) over custom regex or heavy `genie` or GPLv3 `ciscoconfparse2`; own config tree parsers without `hier-config` in R1.
- **Release 1 cut chosen (`T1–T11`):** Keep manual apply (augmented with live read-only pre/post-checks + advisory safety wrappers); deliver full L2 path check, IOS/IOS-XE/NX-OS switch planner, and read-only L3 route analysis in 29 days; move Onyx CLI plans, minimal route CLI planner, Batfish cross-check, email AI hook, and drift UI to R1.1 (`T12–T15`).
- **WP-21 / WP-12 independence (`T1`, `T3`, `T9`):** Reversed `WP-21` dependency into `gai/netstate/` and gave WP-22 a self-contained implementation pack + verify endpoint so R1 never stalls waiting on unbuilt WPs.
- **Script guard fix (`T3`–`T9`):** Replaced invalid draft script names (`network-*`, `switch-*`, `route-*`, `*-build`, `*-locate`) with [`tests/guards/test_scripts.py`](../../tests/guards/test_scripts.py)-compliant `fcr-*` and `device-*` names.
