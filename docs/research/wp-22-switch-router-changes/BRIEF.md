# Research brief — WP-22: switch and router changes

**Workflow:** `docs/workpackages/WORKFLOW.md`, steps 1 and 2. Claude and Antigravity research this
brief **independently**. Do not read the other agent's report until step 3.

## The product question

GAI must plan and check changes on switches and routers (and the routing side of firewalls) as
part of end-to-end network change automation for a GNOC team, so that a flow request is
complete: not just the firewall rule, but every VLAN, trunk, port and route it needs. What would a
top-1% product in this space do, and what should GAI build?

## Current state (read these)

- `docs/workpackages/WP-22-switch-and-router-changes.md`: the existing plan (written 2026-12-02,
  never built). Treat it as a starting point to challenge, not as the answer.
- `docs/workpackages/PORTAL-PLAN.md` (Phase 3c and Phase 7 / WP-17 automated apply), and
  `docs/workpackages/WP-20-device-config-management.md` (stored configs and show outputs, which
  WP-22 reads), `WP-21` (IPAM planner, device facts), `WP-12` (review, approval, scheduling,
  implementation pack, post-check).
- The code GAI already has: `gai/` (drivers, configstore, backups, fcr intake), `scripts/`,
  `db/migrations/`, `web/`.

## Product owner's requirements (fixed)

- Changes named by Hafiz: create VLANs; add or remove VLANs on trunks; set ports to access or
  trunk mode; add routes on firewalls, core switches and routers, **only on the devices that need
  them**, carefully analysed.
- Requests have no fixed form: email body, or an attached Word or Excel file (switch name, IP, port,
  sometimes current config). An editable change table in the portal, filled by hand or from an
  uploaded file, with an Excel template. AI help for free text is optional and off by default.
- Every new flow needs the L2 checks: VLAN in the VLAN database, VLAN allowed on uplinks and trunks,
  server port in access or trunk mode with the right VLAN.
- Platforms now: Cisco IOS/IOS-XE, NX-OS, ASA, FTD/FMC, Mellanox Onyx. Later: Fortinet (FortiOS)
  and MikroTik (RouterOS). The design must make adding a vendor a module, not a rewrite.
- Device logic is deterministic Python (no LLM). Engineer review and approval before any change.
- Release 1 (live 29 January 2027) applies changes by hand; automated apply is planned later.
  Say whether the research supports keeping or changing that split.
- Lab: PNETLab with real Cisco images for live testing.

## What to research

1. The market leaders for this job and exactly how they do it: e.g. Itential, Gluware, NetBrain,
   Forward Networks, IP Fabric, Cisco Catalyst Center (DNA Center) and NDFC, Nautobot and NetBox
   with Golden Config, Ansible Automation Platform, BackBox, SolarWinds NCM, Batfish, Juniper Apstra,
   Arista CloudVision, Tufin and AlgoSec (path analysis), and any strong newer product.
2. For each: intake, pre-change verification (path analysis, digital twin, intent checks),
   change generation (templates, intent, diffs), risk and impact scoring, approval workflow, apply
   (dry run, staged, transactional, rollback), post-change verification, reporting and evidence,
   multi-vendor coverage, observability, security, and how operators rate it (reviews, Reddit,
   PeerSpot, Gartner Peer Insights).
3. Standards and good practice: ITIL 4 change enablement, NIST 800-53 CM family, PCI DSS 4.0
   (1.2.x, 6.5, 10), CIS controls for network devices, and vendor guidance on safe VLAN, trunk,
   STP and routing changes (VTP, pruning, native VLAN, STP root, route redistribution, BFD, etc.).
4. Hard technical problems and how the best products solve them: topology discovery (CDP/LLDP,
   MAC/ARP tables), host location, L2 path through port-channels, vPC and MLAG, VRFs, ECMP,
   asymmetric return paths through stateful firewalls, config modelling and diffing, and parsing
   (TextFSM, Genie, ttp) per platform.
5. What would make GAI stand out for a GNOC team.

## Output

Write your report to this folder:

- Claude: `claude-research.md`
- Antigravity: `agy-research.md`

Use this structure: summary (one page); capability matrix (leaders vs GAI today and as planned);
requirements as MUST / SHOULD / LATER, each testable and naming the product that sets the bar;
recommended changes to the WP-22 plan, including scope and Release 1 vs later; risks; sources
with URL and date. Be specific and blunt. Cite every fact.
