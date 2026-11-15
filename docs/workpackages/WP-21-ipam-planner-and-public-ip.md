# WP-21 — Portal Phase 3b: IPAM planner (VLAN and subnet finder, NetBox reservation) and public IP tracker

| | |
| --- | --- |
| Master plan | [PORTAL-PLAN.md](PORTAL-PLAN.md), Phase 3b |
| Depends on | WP-20 T8 (stored backups, used for the cross-checks). T2 and T3 can start after WP-10 |
| Planned by | Claude |
| Built by | **Antigravity, every task (T1–T8)** |
| Audited and fixed by | Claude, against `docs/qa/QA_AUDIT.md` (B1–B10); Claude fixes code errors and bugs |
| Escalated to Claude | None |
| Exit gate | T9 (lab), signed by Hafiz |
| Changes devices | **No.** Writes **only to NetBox**, and only in the `netbox-*-reserve.py` scripts |

## What this work package delivers

Today an engineer checks each VLAN or subnet on every device by hand. NetBox is GAI's source of
truth, so GAI answers these questions directly and reserves the result:

1. **Free VLANs** per data centre in a range (1–1000, 1–3000 or custom).
2. **Free subnets** of a chosen size inside a chosen range (for example a /27 inside `10.32.0.0/16`
   or `10.25.240.0/24`), each one offered **with the free VLANs of that data centre**.
3. The engineer picks a subnet and a VLAN, and GAI **reserves both in NetBox** (status Reserved),
   linked together and to the GCR / GNOC CR reference.
4. **Public IP tracker:** which public addresses are in use on firewall and router interfaces and
   in NAT rules, which are in NetBox but on no device, which are on a device but missing in NetBox,
   and which are free.

Each answer is checked twice: against NetBox, and against what the devices really have (the
latest WP-20 backups). This catches NetBox drift before anything is reserved.

Model (as `gai/ipam_sync/netbox.py` already uses it): **NetBox site = data centre**; VLANs and
prefixes are scoped to the site.

## Order and dependencies

```
T1 (migration) ─ T2 (device facts extractor) ─┬─ T3 (VLAN finder) ──┐
                                              ├─ T4 (subnet finder) ┼─ T5 (reserve) ─ T7 (portal)
                                              └─ T6 (public IP tracker) ───────────────┘
T8 (docs) ─ T9 (lab gate)
```

---

## T1 — Migration (Antigravity)

**Files:** `db/migrations/versions/<next>_ipam_planner.py`, `docs/database.md`, `tests/db/test_ipam_planner.py`.

- `gai.device_facts`: device, config version id, kind (`vlan`, `interface_ip`, `route`,
  `nat_real`, `nat_mapped`, `nat_pool`, `acl_object`, `vpn_peer`, `fhrp_vip`), value (`inet`/`cidr`
  or `int` for VLANs), context (interface, rule name, line number, VRF), extracted at. Rebuilt from
  each new config version (one transaction per version).
- `gai.ipam_reservations`: id, site, vlan vid, NetBox VLAN id, prefix (`cidr`), NetBox prefix id,
  public IP (`inet`, nullable), name, description, tenant, role, GCR number, GNOC CR number,
  reserved by, reserved at, expires at (nullable), status (`reserved`, `activated`, `released`,
  `expired`), released by/at/reason.
- `gai.public_ip_usage` (materialised per run): address, pool prefix, site, state (`used`,
  `netbox_only`, `device_only`, `free`), where (jsonb list of device + context), last seen, run id.

**Acceptance criteria:** up/down/up; GiST index on prefixes; `device_facts` query "every fact
overlapping 10.32.0.0/16 at site X" uses the index (EXPLAIN in the test).

## T2 — Device facts extractor (Antigravity)

**Files:** `gai/ipam/facts.py`, a parser per platform (`gai/ipam/parsers/{ios,nxos,asa,onyx,ftd,fmc}.py`),
`scripts/device-facts-extract.py`, `tests/unit/test_facts_*.py` (fixtures per platform).

- From the stored (normalised) configs, not from a live login: VLAN IDs (`vlan N`, `vlan N-M`,
  `interface Vlan N`, ASA/FTD sub-interface `vlan N`, Onyx `vlan N`), interface IPs (primary and
  secondary, HSRP/VRRP/GLBP VIPs), static routes and connected networks, NAT (ASA/FTD object NAT and
  twice NAT, real and mapped, pools, PAT; IOS `ip nat inside/outside source static|pool`; FMC NAT
  rules from the policy export), ACL objects (hosts, networks, ranges), crypto peers.
- `scripts/device-facts-extract.py --device X | --all` runs by hand.

**Acceptance criteria:** a fixture for each platform with a known list of facts, compared exactly;
Hypothesis tests for range expansion (`vlan 10-20,30`).

## T3 — VLAN finder (Antigravity)

**Files:** `gai/ipam/vlans.py`, `scripts/netbox-vlan-availability-check.py`, `tests/unit/test_vlans.py`.

- Inputs: one or more sites, a range (`1-1000`, `1-3000`, or custom `a-b`), optional "exclude
  VLAN groups / tags".
- Used = NetBox VLANs at the site (every status, including Reserved and Deprecated) ∪ VLANs found on
  the site's devices (T2) ∪ the excluded list (1, 1002–1005, and an admin list in `gai.settings`).
- **NetBox first** (changed 2026-11-15 after the competitor research: free-VLAN and free-prefix
  lookups are standard in every IPAM, so GAI reuses NetBox's): when the site has a NetBox VLAN group
  whose VID ranges cover the asked range, the NetBox free list comes from
  `GET /api/ipam/vlan-groups/{id}/available-vlans/`; GAI then removes the device VLANs and the
  excluded list. When there's no such group, GAI computes it from the VLAN list (same result,
  tested on the same fixture). GAI's own value is the device cross-check, the drift list and the
  pairing, not the gap arithmetic.
- Output per site: the free VIDs compressed into ranges (`204–219, 301, 340–399`), the count, and a
  **drift list**: VLANs on a device but not in NetBox (with device and line), and NetBox VLANs on no
  device. JSON and plain text (`--format text|json`).

**Acceptance criteria:** property test: free ∩ used = ∅, and free ∪ used = the range; drift found
for a fixture VLAN that's on a switch but not in NetBox; the NetBox `available-vlans` path and the
computed path give the same list on the same fixture (a recorded NetBox response in CI).

## T4 — Subnet finder (Antigravity)

**Files:** `gai/ipam/subnets.py`, `scripts/netbox-subnet-availability-check.py`, `tests/unit/test_subnets.py`.

- Inputs: parent range (any CIDR, for example `10.32.0.0/16` or `10.25.240.0/24`), the wanted prefix
  length (for example `/27`), site, the number of options (default 10), and optionally "prefer the
  lowest" (default) or "keep larger blocks whole" (best fit: pick from the smallest free block
  that fits, so big blocks stay unfragmented).
- Free space = the parent minus NetBox prefixes and IP ranges inside it (every status, at **any**
  site, because addresses are global) minus device facts that overlap (interface networks, routes
  other than default/summary routes, NAT, ACL objects with a /32 host inside the candidate counted
  as "referenced"; each overlap is a reason).
- **NetBox first** (changed 2026-11-15): when the parent exists as a NetBox prefix (usually a
  container), the free blocks come from `GET /api/ipam/prefixes/{id}/available-prefixes/`, split
  into the wanted length; IP ranges inside the parent and prefixes in other VRFs that GAI treats as
  global are then removed with `ipaddress`. When the parent isn't in NetBox, GAI computes the free
  space from the prefix list with `ipaddress`. Both paths give the same candidates on the same
  fixture (a test), and the device-fact subtraction is the same for both.
- Each candidate is returned with **the free VLANs of the site** (T3), the nearest neighbours (the
  prefixes before and after it), and any warning (for example "a route on DC1-CORE01 covers this
  /27 via 10.32.0.0/20"). A candidate with a hard overlap is never offered.
- Validation: the prefix length must be ≥ the parent's, and the parent must be a network address
  (`10.32.1.0/16` is refused with "did you mean 10.32.0.0/16?").

**Acceptance criteria:** property tests: no candidate overlaps any used prefix; candidates are
aligned; best-fit keeps the largest free block; a fixture where NetBox says free but a device route
says used → the candidate is excluded with that reason.

## T5 — Reserve in NetBox (Antigravity)

**Files:** `scripts/netbox-vlan-subnet-reserve.py`, `scripts/netbox-public-ip-reserve.py`,
`scripts/netbox-reservations-expiry-check.py`, `gai/ipam/reserve.py`, `tests/unit/test_reserve.py`,
`tests/guards/test_netbox_writers.py`.

- Inputs: site, VID, prefix, VLAN name, description, tenant, role, GCR number, GNOC CR number,
  expires (optional), `--dry-run`.
- Steps: take a **per-site advisory lock** (Postgres) → **re-check** that the VID and the prefix are
  still free (T3/T4 logic, fresh NetBox read) → create the NetBox VLAN (status `reserved`, site,
  name, tenant, role, tags `gai-reserved`, custom fields `gai_gcr`, `gai_gnoc_cr`,
  `gai_reserved_by`, `gai_reserved_at`) → create the prefix (status `reserved`, site scope, linked
  VLAN, same tags and fields) → record `gai.ipam_reservations` → release the lock. If the prefix step
  fails, the VLAN just created is deleted (compensation) and the error is reported.
- Idempotent: the same request again returns the existing reservation.
- Public IP reserve: creates a NetBox IP address with status `reserved`, the same fields, after the
  same lock and re-check (T6).
- Expiry check (daily schedule): reservations past `expires_at` with no device fact using them are
  listed for release and notified. Release is a portal action with a reason, never automatic.
- Guard: only these scripts (and the existing `netbox-ipam-sync.py`) may call NetBox write
  methods; a test scans the code for write calls.

**Acceptance criteria:** a race test with two concurrent reservers for the same /27: exactly one
succeeds and the other gets "taken by <user> at <time>"; the compensation test leaves no orphan
VLAN; `--dry-run` writes nothing (the mock records no POST).

## T6 — Public IP tracker (Antigravity)

**Files:** `gai/ipam/public_ips.py`, `scripts/device-public-ip-usage-check.py`, `tests/unit/test_public_ips.py`.

- Pools: NetBox aggregates and prefixes with role `public` (or tag `gai-public`), each with a site
  where it's site-scoped.
- For each address in each pool: **used** (found in device facts: interface, NAT real/mapped,
  pool, PAT, ACL object, VPN peer, FHRP VIP; listed with device, context, line, config version
  date), **netbox_only** (an IP record in NetBox but found on no device: a candidate to free up),
  **device_only** (on a device but no NetBox IP record: drift), **free** (on no device and not in
  NetBox). Network and broadcast addresses of the pool's subnets are marked as such, not free.
- Large pools are summarised by range (a /22 isn't printed address by address unless asked).
- Output: JSON, text, and CSV/XLSX export.

**Acceptance criteria:** a fixture with an ASA object NAT, an IOS static NAT, a router interface
and an FMC NAT rule gives exactly the expected states; a public address on no device and not in
NetBox is `free`.

## T7 — Portal screens (Antigravity)

**Files:** `web/src/features/ipam/` (`VlanFinder.tsx`, `SubnetFinder.tsx`, `Reservations.tsx`,
`PublicIps.tsx`), `gai/api/routes/ipam.py`, `tests/api/test_ipam.py`, `web/e2e/ipam.spec.ts`.

- **VLAN finder:** pick sites (multi-select), a range preset (1–1000, 1–3000) or custom; the result
  per data centre (free ranges as chips, a count, a heat strip of the range), a drift warning list,
  and copy/export.
- **Subnet finder:** a parent range input with validation as you type, a prefix length selector
  (/16 to /31, only lengths ≥ the parent's), site, number of options, and the strategy. A result
  table: subnet, usable hosts, neighbours, warnings, and a **VLAN picker** with the site's free VLANs
  (the first free one suggested). **Reserve** opens a form (name, description, tenant, role,
  GCR, GNOC CR, expiry) → step-up MFA → the result shows the NetBox links.
- **Reservations:** list with filters (site, status, owner, expires soon), and release with a reason.
- **Public IPs:** per pool a grid (address, state, where used, last seen), state filters, and an
  export; click a usage to open the config version at that line (WP-20 viewer).
- API: `GET /ipam/vlans/free`, `GET /ipam/subnets/free`, `POST /ipam/reservations`
  (`ipam.reserve`, engineer+, step-up), `POST /ipam/reservations/{id}/release`,
  `GET /ipam/public-ips`. The reads use the latest facts and a fresh NetBox read (cached 60 s; the
  reserve always re-reads).

**Acceptance criteria:** Playwright: VLAN finder 1–3000 for two DCs; subnet finder /27 in
`10.32.0.0/16` → pick a subnet + VLAN → reserve → it appears in NetBox (mock in CI, the lab NetBox
in the lab gate); a second user who tries the same subnet gets the "taken" message; the public IP
grid filters.

## T8 — Documentation (Antigravity; Claude audits)

- New `docs/how-to/11-plan-vlans-subnets-and-public-ips.md`: what each finder does, how to read
  the results and drift warnings, how to reserve and release, how public pools are defined in
  NetBox, and what to do when NetBox and the devices disagree.

## T9 — Lab gate (Hafiz; Claude prepares and audits)

1. Against the lab NetBox and the PNETLab devices: plant a VLAN on a switch that isn't in
   NetBox, and a route covering part of a range; both are detected and excluded.
2. Reserve 10 VLAN + subnet pairs from the portal; check each in the NetBox UI (status, link,
   tags, custom fields); try a duplicate from a second browser at the same time.
3. Public IP report on the lab public pool after adding an ASA NAT and a router interface; compare
   it by hand with `show nat` and `show ip interface brief`.
4. UAT by two engineers.

---

## Kickoff prompt for Antigravity

> Read `AGENTS.md`, `CLAUDE.md`, `docs/workpackages/PORTAL-PLAN.md`,
> `docs/workpackages/WP-21-ipam-planner-and-public-ip.md` and `docs/qa/QA_AUDIT.md` (sections A, B9).
> Work on **WP-21 task T1 only**, on branch `wp-21/t01-ipam-planner-migration`. First write your
> implementation plan to `docs/workpackages/plans/WP-21-T01.md`, commit it, then **proceed**: tests
> first, implement, `tools/qa/check.sh` until `RESULT: PASS` (G7 must run), open a pull request with
> `.github/pull_request_template.md` filled in. Record anything the work package can't resolve
> under **Blocked** and stop. Do not start another task.
