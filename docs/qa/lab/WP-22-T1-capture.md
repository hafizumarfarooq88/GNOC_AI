# WP-22 T1 — Lab Capture Report and Open Question Answers

**Work package:** [WP-22 — Switch and router changes](../../workpackages/WP-22-switch-and-router-changes.md) (Task T1)  
**Date:** 2026-12-31  
**Role:** `network-lab-test-engineer`  
**Fixture root:** `tests/fixtures/netstate/{ios,iosxe,nxos,asa}/`

---

## 1. Real Lab Inventory vs. Work Package Plan

The live PNETLab inventory (stored outside the repository in `~/.config/gai-lab/inventory.yml`) differs from the nominal WP-22 T1 hardware list:

| Lab Alias | Platform / Image | Access | Session Status |
| --- | --- | --- | --- |
| `lab-rtr1` | Cisco IOS 15.4(2)T4 (`I86BI_LINUX-ADVENTERPRISEK9-M`) | SSH | Reachable; backed up, tested, captured, restored |
| `lab-sw1` | Cisco IOS L2 15.1 (`I86BI_LINUXL2-ADVENTERPRISE-M`, Experimental `15.1(20131216:211730)`) | Telnet + enable | Reachable; backed up, tested, captured, restored |
| `lab-sw2` | Cisco IOS L2 15.1 (`I86BI_LINUXL2-ADVENTERPRISE-M`, CDP neighbour of `lab-sw1`) | Telnet + enable | **Blocked (auth failure):** TCP/23 reachable (`Username:` prompt), returns `% Login invalid` for the inventory and `creds.env` credentials |
| `lab-asa1` | Cisco ASAv 9.12(2) (`ASAv10`) | SSH | Reachable; surveyed read-only |
| `lab-asa2` | Cisco ASAv 9.12(2) (`ASAv10`) | SSH | Reachable; backed up, captured (`normal` + `static_route_missing`), restored |
| `lab-ftd` | Cisco FTDv 7.2.5 (Build 208) | SSH | Reachable; surveyed read-only (FTD route/interface model is R1.1 T27) |
| `lab-fmc` | Cisco FMC 7.2.5 (build 208) | HTTPS | Reachable; token generation, `serverversion` read, and token revocation verified |

### Fallbacks Applied

1. **No NX-OSv 9000 in the lab:** Applied the work package's vPC fallback immediately. `tests/fixtures/netstate/nxos/` contains synthetic NX-OS/vPC fixtures (`normal` and `vpc_one_sided`) built from WP-20 `tests/fixtures/nxos/` baselines and Cisco Nexus 9000 10.x command references, marked `"synthetic": true` in `tests/fixtures/netstate/nxos/manifest.json`.
2. **No IOS-XE Catalyst 9000 in the lab:** Captured real IOS 15.4 and IOS L2 15.1 outputs into `tests/fixtures/netstate/ios/` (`"synthetic": false`), and built synthetic IOS-XE 17.x equivalents in `tests/fixtures/netstate/iosxe/` adapted from WP-20 `tests/fixtures/ios/{cat9300-access,cat-core,isr-router}` baselines and Cisco IOS-XE command references, marked `"synthetic": true` in `tests/fixtures/netstate/iosxe/manifest.json`.
3. **`lab-sw2` Telnet authentication failure:** Did not guess passwords or attempt auth bypass. Recorded `lab-sw2` as blocked and built the IOS L2/L3 variant states on `lab-sw1` + `lab-rtr1` (and ASA gateway states on `lab-asa2`).

---

## 2. Answers to WP-22 T1 Open Questions

| # | Open Question (from WP-22 T1) | Answer | Evidence / Reason |
| --- | --- | --- | --- |
| 1 | Does vPC come up on NX-OSv 9000? | **Not possible on this image** | No NX-OSv 9000 device exists in the PNETLab lab inventory. Applied vPC fallback (`tests/fixtures/netstate/nxos/manifest.json`, `"synthetic": true`). |
| 2 | What does `show vpc consistency-parameters` report for a one-sided allowed-VLAN change (Type-1, Type-2, or neither)? | **Not possible on this image** | No NX-OS image exists in the lab. Synthetic `vpc_one_sided` fixture models the Cisco reference format; SR-8 and SR-18 do not depend on the mismatch classification. |
| 3 | Is there an all-VRF ARP form on the IOS-XE image? | **Not possible on IOS-XE (no IOS-XE image in lab); answered on IOS 15.4 / 15.1: NO** | On `lab-rtr1` (IOS 15.4(2)T4) with `VRF_APP` and `VRF_MGMT` active: `show ip arp vrf ?` prints `WORD  VPN Routing/Forwarding instance name`; `show ip arp vrf *` returns `% VRF * does not exist.`; `show ip arp vrf all` returns `% VRF all does not exist.`; `show ip arp vrf VRF_APP` and `show ip arp vrf VRF_MGMT` succeed. Confirms per-VRF `show ip arp vrf <name>` is required. |
| 4 | Does `show diff rollback-patch` behave as Cisco's guide documents? | **Not possible on this image** | NX-OS-only command; no NX-OS image exists in the lab. |
| 5 | Does the IOS revert timer fire with `archive` configured? | **Yes (on IOS 15.4 and IOS L2 15.1)** | On both `lab-rtr1` and `lab-sw1`, with `archive` (`path unix:archive_test`) configured, `configure terminal revert timer 1` entered rollback-confirmed-change mode, accepted `interface Loopback99` (`description REVERT_TEST`), and automatically rolled back `Loopback99` within 72 seconds. Back-out CLI commands remain primary per WP-22. |
| 6 | Does the image enforce the documented ten-checkpoint limit? | **Not possible on this image** | NX-OS `checkpoint` limit (`10` named checkpoints) cannot be tested without an NX-OS image. (On IOS, `show archive` reports `The maximum archive configurations allowed is 10.` for archive snapshots.) |
| 7 | What does `show vpc consistency-parameters vlans` print for a one-sided allowed VLAN, and is the VLAN suspended? | **Not possible on this image** | No NX-OS image exists in the lab. |

---

## 3. Captured & Synthetic Fixture Matrix

Every committed file is sanitised via `gai.drivers.{ios,asa}.mask_*_secrets` + `tools/qa/sanitize_fixture.py` (`gai.sanitize.Sanitizer`) and indexed with SHA-256 checksums in its platform `manifest.json`:

| Platform | Synthetic | States | Devices |
| --- | --- | --- | --- |
| `ios` | `false` (live) | `normal`, `vlan_missing`, `trunk_one_sided`, `port_channel`, `stp_blocked`, `stp_priorities`, `static_route_missing`, `router_subif_gateway` | `ios-sw-01` (`lab-sw1`), `ios-rtr-01` (`lab-rtr1`) |
| `asa` | `false` (live) | `normal`, `static_route_missing` | `asa-gw-01` (`lab-asa2`) |
| `nxos` | `true` (fallback) | `normal`, `vpc_one_sided` | `n9k-vpc-pri`, `n9k-vpc-sec` |
| `iosxe` | `true` (fallback) | `normal`, `vlan_missing`, `trunk_one_sided`, `port_channel`, `router_subif_gateway`, `static_route_missing` | `sw-acc-01`, `sw-core-01`, `rtr-edge-01` |

### Lab Observations Relevant to Downstream Parsers & Planners (T8–T16)

1. **`l2-l3-state` v2 commands on IOS 15.1 / 15.4:**
   - `show lldp neighbors detail` returns `% LLDP is not enabled` when LLDP is off.
   - `show standby brief` returns empty output (`0` bytes) when no HSRP group is configured, and populates `Interface / Grp / Pri / State / Virtual IP` when HSRP is configured on 802.1Q sub-interfaces (`Et0/3.110`, `Et0/3.120`).
   - `show ip route vrf *` includes the global routing table followed by each `Routing Table: <VRF>` block.
   - `show ip arp vrf <name>` must be issued per VRF (no `*` or `all` keyword exists).
2. **IOL L2 Port-channel deletion quirk (relevant to T14 back-out design):**
   - Once `interface Port-channel1` is instantiated on IOL L2 15.1 (`15.1(20131216:211730)`), `no interface Port-channel1` and `no interface port-channel 1` are rejected with `% Invalid input detected at '^' marker.` (and `configure replace nvram:startup-config force` aborts after 5 passes trying to run `no interface Port-channel1`), even after all member interfaces are defaulted and `show etherchannel summary` reports `0 channel-groups in use` / `0 aggregators`.
3. **STP blocked state note:**
   - During T1 `lab-sw2` was authentication-blocked, so the first `ios/stp_blocked` capture had no blocked port. It is kept as `ios/stp_priorities` (live per-VLAN PVST+ state with custom VLAN priorities, `portfast` and `bpduguard` on `lab-sw1`).
   - **Re-capture for AUDIT-T8-22 (2027-01-01):** `lab-sw2` logs in again. `ios/stp_blocked` is now a live capture of `lab-sw1` with `spanning-tree guard root` on `Et0/3` and `spanning-tree vlan 1 priority 61440`, so `lab-sw2` becomes root and `lab-sw1` blocks `Et0/3` as root-inconsistent: `Et0/3  Desg BKN*100  128.4  Shr *ROOT_Inc` (note `BKN*` glued to the cost). A first attempt with a native VLAN mismatch on the trunk did not block on this IOL image (no PVID inconsistency is raised). Only `lab-sw1` was changed; running-config was backed up first and restored after, with a normalised diff of 0 lines. Sanitised with `mask_ios_secrets` and one `Sanitizer` for all files; the lab domain in CDP device IDs and the sanitiser's substitution of the word `Switch` (the lab hostname) were corrected by hand in every IOS fixture.

---

## 4. Pre-Session Backup vs. Post-Restore Diff Proof

All live sessions were wrapped in `flock ~/.config/gai-lab/lab.lock`, preceded by full `show running-config` / `show startup-config` backups, and restored immediately after capture. Normalised diffs (ignoring transient `! Last configuration change`, `! NVRAM config last updated`, `Current configuration :`, `Building configuration...`, and ASA `: Saved` / `: Written by` / `Configuration last modified by` header timestamps):

| Device | Normalised Diff Lines | Post-Restore Verification |
| --- | --- | --- |
| `lab-rtr1` (IOS 15.4) | `0` | Exact match (`VRFs`, sub-interfaces `Et0/3.110`/`Et0/3.120`, `Loopback110`, static routes, and `archive` all removed; `Et0/3` shut). |
| `lab-asa2` (ASAv 9.12(2)) | `0` | Exact match (test static route removed). |
| `lab-sw1` (IOS L2 15.1) | `2` (empty `interface Port-channel1` stub) | VLANs `110`/`120` deleted (`show vlan brief` shows only VLAN `1` and `1002`–`1005`); `Vlan110` SVI deleted; `Et0/3`, `Et1/2`, `Et1/3`, `spanning-tree vlan 1-1000 priority 4096` restored; `show etherchannel summary` reports `0 channel-groups in use` / `0 aggregators`; `startup-config` unchanged. Only the non-deletable empty `interface Port-channel1` stanza remains in `running-config` until a device reload (avoided per safety rules). |

```diff
--- lab-rtr1:pre-backup
+++ lab-rtr1:post-restore
(no differences)

--- lab-asa2:pre-backup
+++ lab-asa2:post-restore
(no differences)

--- lab-sw1:pre-backup
+++ lab-sw1:post-restore
@@ -39,6 +39,8 @@
 !
 !
 !
+!
+interface Port-channel1
 !
 interface Ethernet0/0
  duplex auto
```
