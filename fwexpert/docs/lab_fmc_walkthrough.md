# Lab FMC Walkthrough — ASA to FMC Migration

This is the step-by-step sequence for proving the migration engine (`replicate_config.py`)
against a real, non-production FMC before it is ever pointed at a production FMC/FTD. Every step
here runs against a **lab** FMC only. Nothing in this workspace runs against production, and
nothing in this repo should be pointed at production until every step below has been completed
and reviewed against the actual results (not assumed).

## Object naming behavior

By default, every object and object-group is created on the FMC under its **exact ASA name**,
even if the FMC already has an object with the same or a similar IP address under a different
name — a new object is created rather than reusing the existing one, and NAT rules reference the
newly created, ASA-named object. This is the default (no flag needed).

If you ever want the opposite — reuse an existing FMC object that has the same value under a
different name instead of creating a duplicate — pass `--dedupe-by-value` to
`replicate_config.py` (the wizard does not expose this; it always preserves exact ASA naming).
An object that already exists on the FMC under the **exact same name** as the source ASA object
is always reused rather than duplicated, regardless of this setting — FMC doesn't allow two
objects with an identical name, so there's no way around that one.

## 0. Prerequisites

- A lab FMC reachable from wherever you run these scripts, with API access enabled for the user
  account you'll authenticate as.
- A source ASA running-config text file in `input/` (e.g. `input/asa_running_config.txt`).
- Python 3.8+ and `pip install -r requirements.txt` (see main README).

## 1. Offline reconciliation (no FMC contact yet)

Run this first, every time, against any new or changed source config:

```bash
python scripts/reconcile_migration.py --source input/asa_running_config.txt --output output/reconciliation_report.txt
```

Confirm `RESULT: PASS` and that every category's `source=` count equals its `processed=` count.
If it fails, fix the discrepancy (or understand and accept it — e.g. a genuinely dangling
reference in the source ASA config itself) before continuing. This step does not touch the
network at all.

## 2. Gather target FMC identifiers

You need the UUIDs of the specific NAT policy and Access Control Policy on the **lab** FMC that
you want objects/NAT rules migrated into. Get them from the FMC UI (Objects/Policies pages show
the UUID in the URL), or via the API:

```bash
# NAT policies
curl -k -X GET "https://<lab-fmc>/api/fmc_config/v1/domain/<domainUUID>/policy/ftdnatpolicies" \
  -H "Authorization: Bearer <token>"

# Access Control Policies
curl -k -X GET "https://<lab-fmc>/api/fmc_config/v1/domain/<domainUUID>/policy/accesspolicies" \
  -H "Authorization: Bearer <token>"
```

**This step is required for NAT, not optional.** ASA interface names (nameifs, e.g. `INSIDE`,
`OUTSIDE`) almost never match FMC's security zone naming convention (e.g. `FTD_INSIDE`,
`FTD_OUTSIDE`) — nothing in this tooling can infer that mapping on its own, and it does **not**
prompt you interactively for it. You provide it once, upfront, as a `--zone-map` JSON file
mapping ASA nameif -> the FMC zone name exactly as it's named on the target FMC:

```json
{ "INSIDE": "FTD_INSIDE", "OUTSIDE": "FTD_OUTSIDE", "DMZ": "FTD_DMZ" }
```

The nameif keys should match whatever case your source config actually uses (check with
`grep "^nat (" input/asa_running_config.txt | head` — this dataset uses uppercase `INSIDE`/
`OUTSIDE`). The lookup on both sides (ASA nameif -> zone name, and zone name -> the zone's UUID
on the live FMC) is case-insensitive, so a mismatch in casing alone won't silently drop the zone
— but a zone name that doesn't exist on the FMC at all still will, so double-check the right-hand
side matches an actual zone on your **lab** FMC. If you omit `--zone-map` entirely, or an
interface has no entry, or the mapped zone name doesn't exist on the FMC: the affected NAT rule
is still created, just with **no zone restriction at all** (applies to any zone) instead of being
scoped like the source ASA rule — every such case now logs an explicit `[ZONE]` warning during
the run, so check the console output / migration report for those before trusting the result.

## 3. Dry run against the lab FMC (still no writes)

```bash
python scripts/replicate_config.py --source input/asa_running_config.txt --push \
    --fmc-host <lab-fmc-host> --fmc-user <api-user> \
    --dry-run \
    --nat-policy-uuid <lab-nat-policy-uuid> --acp-uuid <lab-acp-uuid> \
    --zone-map zone_map.json \
    --insecure   # only if the lab FMC uses a self-signed cert; otherwise use --ca-bundle or omit
```
(Omit `--fmc-pass` — you'll be prompted securely.)

`--dry-run` never calls the FMC API — it exercises the full pipeline (parse, sanitize object
names for FMC compatibility, value-based dedup logic, NAT/object translation) and writes
`output/migration_report_<timestamp>.txt`. Review that report:
- Every category should show `[CREATED]` or `[SKIPPED]` entries — no unexplained gaps.
- Check a sample of NAT Rules entries for correct `natType` (STATIC vs DYNAMIC) and that
  identity/exempt rules you expect to see are present.
- `[SKIPPED]` entries mean an object with a matching value already exists on the lab FMC
  (value-based dedup) — confirm that's expected, not a false match.

## 4. Live push against the lab FMC

Once the dry-run report looks correct, drop `--dry-run` and add `--rollback-on-fail` so a failed
step attempts to delete anything it already created on this run:

```bash
python scripts/replicate_config.py --source input/asa_running_config.txt --push \
    --fmc-host <lab-fmc-host> --fmc-user <api-user> \
    --rollback-on-fail \
    --nat-policy-uuid <lab-nat-policy-uuid> --acp-uuid <lab-acp-uuid> \
    --zone-map zone_map.json
```

This will actually create objects/groups/NAT rules on the lab FMC. Do **not** pass `--deploy`
yet — leave the changes staged so you can review them in the FMC UI first.

## 5. Verify in the FMC UI

Open the lab FMC's Objects and NAT policy pages and spot-check:
- A sample of network objects/groups match the source ASA config (name, value, type).
- NAT rules show the correct original/translated source and destination, and the correct
  STATIC vs DYNAMIC type.
- Nothing was auto-enabled that the source ASA config had marked `inactive`.

Cross-reference against `output/migration_report_<timestamp>.txt` from this run — every
`[CREATED]` entry should correspond to something you can find on the FMC.

## 6. Deploy (lab only, when ready)

```bash
python scripts/replicate_config.py --source input/asa_running_config.txt --push \
    --fmc-host <lab-fmc-host> --fmc-user <api-user> \
    --nat-policy-uuid <lab-nat-policy-uuid> --acp-uuid <lab-acp-uuid> \
    --deploy
```
`--deploy` triggers an actual FMC policy deployment to the managed device(s). Only run this on
the lab, and only once you've verified step 5.

## Known gaps to be aware of before relying on this for production

- **Object NAT (Auto-NAT / Section 2) is parsed but not yet migrated.** If your source config
  uses inline `nat (...)` statements under `object network` blocks (a common pattern for dynamic
  PAT to an interface), those rules are read by the parser but never translated or pushed. Check
  `reconcile_migration.py`'s output — it will warn you if `object_nat` count > 0. Confirm whether
  your source config relies on this before trusting a migration is complete.
- **ACP (Access Control Policy) rule migration is a placeholder.** The policy-locking
  infrastructure exists, but no ACL/access-rule payloads are actually built or sent yet — only
  objects, groups, and NAT rules are migrated by `--push` today.
- **Terraform/Ansible output targets are for FMC-facing IaC, not ASA** — they reference FMC
  resource types (`fmc_host_object`, etc.), so they're only useful if you manage the lab/prod FMC
  via Terraform or Ansible separately from this tool's live `--push` path.
