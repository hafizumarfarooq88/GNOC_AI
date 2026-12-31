# Independent Final Review — `docs/workpackages/WP-22-switch-and-router-changes.md`

**Reviewer:** Antigravity (`agy` — `market-research-analyst`, `solution-architect`, `security-pentester`, `qa-engineer`)  
**Date:** 2026-12-31  
**Branch:** `research/wp-22` (`docs/workpackages/WORKFLOW.md` step 5)  
**Target Reviewed:** [`docs/workpackages/WP-22-switch-and-router-changes.md`](../workpackages/WP-22-switch-and-router-changes.md) (Final plan, WORKFLOW step 4, 2026-12-31)

---

## Verdict: **AGREE WITH CHANGES**

Claude's final WP-22 plan is well-structured, realistic for the 29-day Release 1 window (2027-01-29), and accurately grounded in the repository and market landscape. Splitting day-1 PNETLab captures into **T1**, scoping Release 1 to **IOS/IOS-XE + NX-OS (vPC) + ASA gateway/route analysis** with **Option B** (self-contained plan packs quoting `plan_sha256` for email approval while WP-12 lands in February), unifying firewall and switch plans inside **`gai.plans` (`plan_sha256`)**, enforcing **SR-1..SR-17**, and choosing **TextFSM + `ntc-templates` + `defusedxml` + `openpyxl`** cleanly position GAI ahead of Tufin/AlgoSec/Forward/IP Fabric/Itential on GNOC end-to-end change authoring.

However, cross-checking the plan line-by-line against the current repository (`0001`–`0017`, `gai/`, `deploy/`, `web/`) and security threat model reveals **9 concrete defects/gaps** (including **4 build-breaking code/DB mismatches** and **2 high-severity security/integrity holes**) that must be corrected before kickoff.

---

## Required Changes (Ordered by Severity)

### 1. Missing `gai_worker` DB privileges and `draft -> proposed` lifecycle for `gai.plans` / `gai.plan_changes` *(High — Build-Breaking)*
- **What:** Migration B (`T3`) must grant `gai_worker` `SELECT, INSERT, UPDATE` on `gai.plans`, `SELECT, INSERT` on `gai.plan_changes`, and `USAGE` on their sequences (`plans_id_seq`, `plan_changes_id_seq`)—or expose a narrow `SECURITY DEFINER` helper `gai.worker_write_plan(...)`—and **`T17`** (`gai/plans/canonical.py`) must insert `gai.plans` as `status='draft'`, insert `gai.plan_changes` rows, and then `UPDATE gai.plans SET status='proposed'`.
- **Why:** Currently `gai_worker` has **zero grants** on `gai.plans` and `gai.plan_changes`, so `T17` / `fcr-network-plan-generate.py` will fail at runtime with PostgreSQL `permission denied`. In addition, trigger `gai.plan_changes_freeze` rejects any `INSERT` on `gai.plan_changes` unless the parent `gai.plans` row has `status='draft'`, and `plans_insert_status` / `plans_guard` strictly enforce `draft -> proposed`.
- **Evidence:** [`db/migrations/versions/0005_api_role_grants.py:42-43`](../../db/migrations/versions/0005_api_role_grants.py#L42-L43), [`0006_worker_role_grants.py:51-55`](../../db/migrations/versions/0006_worker_role_grants.py#L51-L55), [`0003_approval_integrity.py:33-112`](../../db/migrations/versions/0003_approval_integrity.py#L33-L112) (grep across `db/migrations/versions/` shows zero `gai_worker` grants on `gai.plans` or `gai.plan_changes`).

### 2. Constraint mismatch on `POST /fcrs/new` and missed `source` unions in API & UI *(High — Build-Breaking)*
- **What:**
  1. `POST /fcrs/new` (`T6`) and the portal "New change request" form (`T19`) must also collect **`business_reason` and `rule_owner`** (not only "summary, GCR and GNOC CR numbers").
  2. Update the closed `Literal["word_upload", "inbox", "jira"]` enum in **`gai/api/routes/fcrs.py:38`**, **`gai/api/read_store.py:63`**, **`gai/fcr/intake.py:22`**, and frontend **`web/src/features/fcrs/{SavedViews.ts:5, api.ts:21, FcrQueuePage.tsx:129,598}`** to include `portal_form` and `excel_upload`.
- **Why:** Constraint `fcrs_rule_metadata_req_chk` and `FcrIntake` reject any non-legacy row where `source <> 'jira'` without non-blank `business_reason` and `rule_owner`; omitting them in `POST /fcrs/new` guarantees an HTTP 422 / Postgres `CheckViolation` crash. Leaving `fcrs.py:38` and the React queue types at 3 literals will fail `GET /fcrs?source=portal_form` validation and `npm run typecheck`.
- **Evidence:** [`db/migrations/versions/0008_runs_and_intake.py:272-279`](../../db/migrations/versions/0008_runs_and_intake.py#L272-L279), [`gai/fcr/intake.py:22,160-164`](../../gai/fcr/intake.py#L22), [`gai/api/routes/fcrs.py:38`](../../gai/api/routes/fcrs.py#L38), [`gai/api/read_store.py:63`](../../gai/api/read_store.py#L63), [`web/src/features/fcrs/FcrQueuePage.tsx:129,598`](../../web/src/features/fcrs/FcrQueuePage.tsx#L129).

### 3. Contradiction between `GET /fcrs/change-table-template.xlsx` and `gai/api` No-`openpyxl` rule *(High — Build-Breaking)*
- **What:** Resolve the conflict between `T5`/`T6` (`GET /fcrs/change-table-template.xlsx` dynamically generated from item models) and `T6` Acceptance (7) (`gai/api still does not import openpyxl` and `deploy/api/requirements.in` lacks `openpyxl`). Serve a pre-built deterministic `.xlsx` generated at image build time by `scripts/fcr-change-table-template-export.py` (with a CI check proving the static bytes match item models), keeping `openpyxl`/`defusedxml` exclusively inside `gai-worker` and `gai-tools` (`deploy/worker/requirements.in` + `deploy/tools/requirements.in`).
- **Why:** Generating `.xlsx` inside the API container breaks `T6 (7)` and `deploy/api/requirements.in`; keeping XML/spreadsheet libraries completely out of `gai-api` preserves minimal attack surface.
- **Evidence:** `WP-22` T5, T6 (`GET /fcrs/change-table-template.xlsx`, Acceptance 7); [`deploy/api/requirements.in:1-13`](../../deploy/api/requirements.in#L1-L13).

### 4. Config drift matcher false-positives on VLAN IDs and 24-hour `worker_fcr_changes_for_device` window bug *(High — Security / Operational Integrity)*
- **What:** Fix two defects in `T17`/`T3` before claiming day-1 drift attribution:
  1. [`gai/configstore/drift.py:31`](../../gai/configstore/drift.py#L31) extracts bare numbers from `vlan (\d+)` (e.g., `"120"`) and `_line_matches_candidate` treats **any** changed config line containing word-boundary `"120"` (an IP octet `10.120.1.0`, port, or comment!) as FCR-matched. For `switch_cli_block` / `route_cli_block`, match exact normalized planned CLI lines / blocks rather than bare integer tokens.
  2. [`db/migrations/versions/0015_configstore_worker_helpers.py:423-427`](../../db/migrations/versions/0015_configstore_worker_helpers.py#L423-L427) (`gai.worker_fcr_changes_for_device`) joins `gai.plan_changes` filtered by `p.updated_at BETWEEN p_since AND p_until` (`previous_collected_at - 24h .. current_collected_at`). When an FCR is planned on Day 1 and manually applied in a window on Day 3, `p.updated_at` falls outside the 24h window so `detect_drift_for_device` marks legitimate planned changes as **unexpected drift** unless `fcr-network-implementation-pack-export.py` / `fcr-network-postcheck-validate.py` also records `config`/`rollback` run artifacts during the post-check/window OR `worker_fcr_changes_for_device` checks `netchange_verifications`/`approvals` timestamps.
- **Evidence:** [`gai/configstore/drift.py:31,150-152`](../../gai/configstore/drift.py#L31), [`0015_configstore_worker_helpers.py:410-427`](../../db/migrations/versions/0015_configstore_worker_helpers.py#L410-L427), `WP-22` T17 Acceptance (5).

### 5. Missing `gai/worker/allowlist.py` specs and `gai.drivers.readonly` G-2 import contradiction *(High — Build & Guard Conflict)*
- **What:**
  1. Explicitly add `gai/worker/allowlist.py` parser registrations for **every** worker-dispatched script (`T6`: `fcr-change-items-import.py`; `T12`: `device-network-state-collect.py`; `T13`–`T18`: `fcr-switch-path-check.py`, `device-switch-changes-plan.py`, `device-route-path-check.py`, `fcr-network-plan-generate.py`, `fcr-network-postcheck-validate.py`).
  2. Fix `G-2`: `test_netchange_no_device_io.py` blocks importing `gai.drivers` from `gai/netstate/`, yet `T12`/`T4` expect calling `readonly.check` (`gai/drivers/readonly.py`). Move pure `check()` to a transport-free module or whitelist `gai.drivers.readonly` in `test_netchange_no_device_io.py` while strictly blocking `Netmiko`, `paramiko`, `BaseSshDriver`, and `create_driver`.
- **Evidence:** [`gai/worker/allowlist.py:1-100`](../../gai/worker/allowlist.py#L1-L100), [`gai/drivers/readonly.py`](../../gai/drivers/readonly.py), `WP-22` `G-2`, `T6`, `T12`, `T18`.

### 6. Security & concurrency gaps in Change Table edits, XLSX uploads, and stale-state overrides *(High — Security / ASVS)*
- **What:**
  1. **Optimistic locking & freeze after planning (`T2`/`T6`):** `gai.change_items` has `row_version`, yet `PATCH /fcrs/{id}/change-items/{n}` and `confirm` do not require `row_version` (allowing silent lost updates) and Migration A does not prevent mutating/withdrawing an item already referenced by a non-superseded `gai.plans` row. Enforce `expected_version` (`409 Conflict` on mismatch) and add a DB trigger refusing updates/withdrawals when an active `proposed`/`approved` plan references the item.
  2. **Stale-state override RBAC & DB constraint (`T3`/`T12`):** Require **`fcr.review`** (not any `fcr.read`/`fcr.analyse` submitter) to supply a >4h stale-state override, and enforce `(override_reason IS NULL) = (override_by IS NULL)` plus non-blank check in PostgreSQL on `gai.network_check_results`, audited in `gai.audit_log`.
  3. **XLSX edge-case hardening (`T5`):** Check normalized strings (strip leading spaces/newlines/tabs before `= + - @`) for formula injection both when **exporting** (prefix `'`) and **importing** cell values; also scan worksheet relationship files (`xl/worksheets/_rels/*.rels`) for `TargetMode="External"` hyperlinks so attacker spreadsheets cannot embed clickable external exfiltration links.
- **Evidence:** `WP-22` Migration A, `T5`, `T6`, `T12`; OWASP ASVS concurrency & file upload controls ([`gai/fcr/upload_check.py:65-140`](../../gai/fcr/upload_check.py#L65-L140)).

### 7. Existing vPC peer inconsistency check before planning (`T9` / `T14` SR-8) *(Medium — Safety / Market Parity)*
- **What:** `SR-8` enforces symmetric dual-peer planning for new changes, **and** primary Cisco Nexus 9000 docs prove that pre-existing allowed-VLAN mismatches on vPC member ports or the peer-link suspend mismatched VLANs (`%ETHPORT-3-IF_ERROR_VLANS_SUSPENDED`). Require `T13`/`T14` to flag **pre-existing vPC asymmetry** on touched ports/peer-links as `needs_change` / blocking conflict before appending new VLANs so GAI never builds on top of a broken vPC domain.
- **Evidence:** Cisco TAC Nexus 9000 vPC Troubleshooting Guide (verified below).

### 8. Missing router 802.1Q sub-interface gateway tests (`T8`–`T10`, `T13`) and symmetric back-out verification (`T14`) *(Medium — QA & Functional Completeness)*
- **What:**
  1. Explicitly add IOS/IOS-XE & NX-OS L3 802.1Q sub-interface (`encapsulation dot1Q <vlan>` + `vrf forwarding` / `ip address`) parsing fixtures and gateway tests in `T8`/`T9`/`T13` (not only SVI `interface Vlan<N>` and ASA sub-interfaces).
  2. Extend `T14` simulation checks in two ways: (a) run `apply_to_model(plan)` + `apply_to_model(backout) == original_state` in tests across **all** item kinds (`vlan_create`, `vlan_remove`, `port_mode_set`, not only `trunk_vlan_*`), and (b) assert no **existing active VLAN** on a modified port or peer-link loses L2 forwarding unless targeted for removal (closing Forward Networks regression gap).
- **Evidence:** `WP-22` `T8`, `T9`, `T13` check 4, `T14` acceptance (3)-(6).

### 9. Option B post-check & `gai.plans` status clarity before WP-12 lands (`T17`, `T18`, `T20`) *(Medium — Usability / Integration)*
- **What:** Define explicitly in `T18` (`POST /fcrs/{id}/network/postcheck`) and `T17` Acceptance (4) that before WP-12 merges, `postcheck` records against `status='proposed'` plans (quoting `plan_sha256` verified by email) without requiring `gai.plans.status='approved'` (because no portal approval route exists before WP-12), while setting `fcr.status_update` permission and full audit trail; once WP-12 exists, require `approved`.
- **Evidence:** [`db/migrations/versions/0003_approval_integrity.py:86-93`](../../db/migrations/versions/0003_approval_integrity.py#L86-L93), `WP-22` Option B & `T18`.

---

## Optional Improvements (Not Blocking Release 1)

1. **`pyproject.toml` dependency alignment check (`T4`):** Check explicitly that `textfsm==2.1.0`, `ntc-templates==9.3.0`, `openpyxl==3.1.5`, and `defusedxml==0.7.1` are added to `deploy/worker/requirements.in` and `deploy/tools/requirements.in` (and `pyproject.toml`), omitting `openpyxl`/`defusedxml` from `deploy/api/requirements.in` per C3/C7. Verify `prometheus-client`, `alembic`, and existing lock hashes cleanly in CI (`G13`/`G14`).
2. **`T1` fallback fixture gating:** If `NX-OSv 9000` in PNETLab fails to bring up `vPC` peer-link data-plane/control-plane on Day 1, pre-define exact sanitized Nexus 9000 hardware capture equivalents (`tests/fixtures/netstate/nxos/vpc_*`) so `T9` and `T11` do not slip past 8 January.
3. **Cross-FCR conflict lock/banner (`SR-12`):** Re-evaluate `SR-12` at pack-export time (`T17`), not just initial plan generation, in case a second FCR was planned in the window between planning and implementation.

---

## Primary-Source Verification of Plan Facts (All Accessed 2026-12-31)

| Plan Claim / Unverified Item | Result | Verified Primary Source (Real URL, Accessed 2026-12-31) |
| --- | --- | --- |
| **NX-OS `show diff rollback-patch checkpoint <name> running-config` syntax** | **VERIFIED.** Exact Cisco NX-OS command syntax (`show diff rollback-patch {checkpoint src \| running-config \| ...}`). | Cisco Nexus 9000 10.1(x) & Nexus 5000 System Management Guides: `https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/configuration/system-management/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-101x/m-configuring-rollback.html` and `https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus5000/sw/system_management/503_n1_1/cisco_n5k_system_mgmt_cg_rel_503_n1_1_chapter11.html` |
| **NX-OS checkpoint limit = 10** | **VERIFIED.** Maximum 10 user checkpoints in the internal checkpoint DB (`checkpoint file bootflash:...` avoids the 10-slot limit). | Cisco Nexus 3548 10.6(x) & Nexus 9000 10.1(x) Rollback Guides: `https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus3548/106x/configuration/sys-mgmt/cisco-nexus-3548-switch-nx-os-system-management-configuration-guide-106x/m-configuring-rollback.pdf` and `https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/configuration/system-management/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-101x/m-configuring-rollback.html` |
| **vPC allowed-VLAN mismatch severity (Nexus 9000 Type-1 vs Nexus 5000 Type-2)** | **CLARIFIED (Nexus 9000 suspends mismatched VLANs).** Cisco Nexus 9000 runs per-VLAN consistency checks (`show vpc consistency-parameters interface port-channel <id>` / `show vpc brief`) and **suspends mismatched VLANs** (`%ETHPORT-3-IF_ERROR_VLANS_SUSPENDED`), rather than leaving traffic unimpacted as in older N5K Type-2 tables. | Cisco TAC, *Troubleshoot vPC Inconsistency Issues on Nexus*: `https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/nx-os-software/217989-troubleshoot-vpc-inconsistency-issues-on.html` |
| **IOS-XE VRF ARP syntax (`show ip arp vrf <name>`)** | **VERIFIED.** IOS-XE VRF-Lite guide documents `show ip arp vrf <vrf-name>` per VRF (no `vrf all` or `vrf *` keyword documented for ARP). | Cisco Catalyst IE3x00 IOS-XE VRF-Lite Guide: `https://www.cisco.com/c/en/us/td/docs/IIOT/switches/ie3x00/config/ip-routing/ip-routing/g_configuring-vrf-lite/configuring_the_user_interface_for_arp.html` |
| **IOS-XE `configure terminal revert timer` prerequisite & caveat** | **VERIFIED.** Requires `archive` (`path ...`) + `configure confirm`; field bug reports confirm timer lock issues, supporting WP-22's choice to keep back-out CLI primary and revert timer conditional. | Cisco IOS-XE 16.6 Config Rollback Confirmed Change: `https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/config-mgmt/configuration/xe-16-6/config-mgmt-xe-16-6-book/cm-config-rollback-confirmed-change.pdf`; Cisco Community thread `td-p/3824757`: `https://community.cisco.com/t5/routing/revert-timer-will-not-complete-and-leaves-a-configuration-lock/td-p/3824757` |
| **VTP client overwrite & VTPv3 safety** | **VERIFIED.** Under VTPv1/v2, a client with a higher revision number overwrites the domain VLAN DB; VTPv3 primary-server / hidden controls mitigate this. | Cisco Catalyst 9000 VTP Guide: `https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/lyr2-fwd/vlan/vlan-configuration-guide/configure-vtp.html` |
| **Onyx (R1.1) show commands (`show mlag`, `show interfaces port-channel summary`, `show ip arp vrf all`)** | **VERIFIED.** All three commands and `show interfaces mlag-port-channel` exist in primary NVIDIA Onyx 3.10.4800 documentation. | NVIDIA Onyx 3.10.4800 MLAG & IP Routing Manuals + Support KB: `https://networking-docs.nvidia.com/onyxum/3.10.4800/mlag-interface-configuration`, `https://networking-docs.nvidia.com/onyxum/3.10.4800/general-ip-routing-commands`, `https://enterprise-support.nvidia.com/s/article/howto-configure-lacp-on-mellanox-switches` |
| **`l2-l3-state-4h` mixed-platform resolution** | **VERIFIED IN CODE.** Runner passes `set_name` / `set_id` and `PostgresJobStore.resolve_command_set` resolves the active row per target platform (`gai/backups/runner.py:315-350`), while missing a DB test across platforms (which `T3` adds). | [`gai/backups/runner.py:315-350`](../../gai/backups/runner.py#L315-L350), [`gai/worker/schedules.py:382-387`](../../gai/worker/schedules.py#L382-L387) |
| **All 13 WP-22 script names vs `tests/guards/test_scripts.py`** | **VERIFIED PASSING.** Executed regex `test_scripts.NAME_RE.match()` against all 13 script names; all 13 returned `True`. | [`tests/guards/test_scripts.py:18-22`](../../tests/guards/test_scripts.py#L18-L22) |
| **Packages already in `.venv` (`ntc-templates`, `textfsm`, `openpyxl`, `defusedxml`)** | **VERIFIED.** `ntc-templates==9.3.0` (Apache-2.0), `textfsm==2.1.0` (Apache-2.0), `openpyxl==3.1.5` (MIT) are in `.venv`; `defusedxml` is not installed yet. None are listed in `deploy/api/requirements.in` or `deploy/worker/requirements.in` today. | Output of `pip show ntc-templates textfsm openpyxl defusedxml` (`2026-12-31`); [`deploy/api/requirements.in`](../../deploy/api/requirements.in), [`deploy/worker/requirements.in`](../../deploy/worker/requirements.in) |
| **Still unverified until `T1` lab capture** | **OPEN FOR T1.** Whether `NX-OSv 9000` in PNETLab brings up `vPC` cleanly, whether an Onyx VM image exists in PNETLab, and whether the lab IOSvL2 image triggers any `revert timer` lock. | Deferred cleanly to `T1` (`2–3 Jan`). |
