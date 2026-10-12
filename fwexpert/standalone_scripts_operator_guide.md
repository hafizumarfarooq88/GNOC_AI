# Operator's Guide: Standalone Per-Category Migration Scripts

**All nine scripts below are built and in `scripts/` / `scripts/standalone/` in this repo.** They were developed and tested end-to-end in an isolated workspace against a simulated FMC before anything was copied here — full details in **Testing**, below. Steps 1-4 and 7 have also now been run against a real lab FMC. None of your existing scripts (`replicate_config.py`, `migrate_plan.py`, `migrate_apply.py`, `migrate_wizard.py`, `parse_cisco_config.py`, `extract_vpn_config.py`, `reconcile_migration.py`, `run_migration_wizard.bat`) were touched; everything new lives in `scripts/fmc_toolkit.py` (the shared engine) and `scripts/standalone/` (the nine step scripts: step1-step4, step5, step5a, step5b, step6, step7).

Style matches your existing `docs/api_deployment_policy_runbook.md` — same idea, for the new per-category scripts instead of the plan/apply pair.

---

## The sequence at a glance

```
Step 1: step1_migrate_network_objects.py            -->  Host/Network/Range/FQDN objects
Step 2: step2_migrate_network_object_groups.py       -->  network object-groups (needs Step 1 done)
Step 3: step3_migrate_service_objects.py             -->  TCP/UDP/ICMP/protocol port objects
Step 4: step4_migrate_service_object_groups.py       -->  service/port object-groups (needs Step 3 done)
Step 5: step5_migrate_nat_rules.py                   -->  ALL NAT rules, Static + Dynamic together (needs Steps 1-4 done)
   -- or, instead of Step 5, run the two split scripts below --
Step 5a: step5a_migrate_static_nat_rules.py          -->  Static NAT rules only (needs Steps 1-4 done)
Step 5b: step5b_migrate_dynamic_nat_rules.py         -->  Dynamic NAT rules only (needs Steps 1-4 done)
Step 6: step6_migrate_access_control_policy.py       -->  STUB — does nothing yet, see Step 6 below
Step 7: step7_validate_migration.py                  -->  run after any step, as many times as you want
```

Step 3 can run any time before Step 4 — it doesn't depend on Steps 1-2. Everything else follows the order above. Step 5 is a choice: run the single combined script, **or** run Step 5a and Step 5b instead — never both against the same source file (see **Step 5 vs Step 5a/5b**, below, for why you'd pick one over the other).

Every script: parses your source file itself, prompts for FMC host/username/password interactively (never a `--password` flag, never an environment variable — typed fresh each run, never written to disk), then prompts for **batch size** (items per API call — press Enter for the default of 10, or type any value from 1 to 1000, Cisco FMC's own documented max entries per bulk-POST call). It then shows you a dry-run preview automatically, asks one top-level "proceed?" confirmation, then asks you to approve **each individual batch** before it's sent — the batch *count* is now yours to choose per run, but the approve-before-send discipline itself is still non-negotiable, exactly like `migrate_apply.py` today.

---

## Step 0 — One-time setup

Same as today — nothing new to install:
```bash
pip install -r requirements.txt
```

---

## Step 1 — Network objects

```bash
python scripts/standalone/step1_migrate_network_objects.py --source input/your_asa_config.txt
```
Creates every `object network` (host/subnet/range/FQDN) from the source file that doesn't already exist on the target FMC. "Already exists" is checked by value, not name — see **Duplicate prevention**, below. Run this first; everything else references these objects.

## Step 2 — Network object-groups

```bash
python scripts/standalone/step2_migrate_network_object_groups.py --source input/your_asa_config.txt
```
Creates every `object-group network`. Before building each group, checks that its member objects already exist on the live FMC (from Step 1) — if one's missing, it names the exact group and the exact missing member instead of building an incomplete group. Nested groups (`group-object`) are posted in dependency order automatically, and a group is recognized as already-migrated (safe to re-run, even with no state file) whether it nests a plain object, a literal host/subnet, or another group.

## Step 3 — Service objects

```bash
python scripts/standalone/step3_migrate_service_objects.py --source input/your_asa_config.txt
```
Creates every `object service` (TCP/UDP ports, ICMP types, other IP protocols). Independent of Steps 1-2.

## Step 4 — Service object-groups

```bash
python scripts/standalone/step4_migrate_service_object_groups.py --source input/your_asa_config.txt
```
Creates every `object-group service`. Same member-existence check and dependency-ordering as Step 2. Also creates a small number of extra service objects on the fly if the source has inline literal members with no named object behind them (e.g. `service-object tcp destination eq 8000` or `port-object eq 8443`) — these are logged separately under **Synthesized Service Objects**, clearly marked, so they're never confused with Step 3's normal output.

## Step 5 — NAT rules

```bash
python scripts/standalone/step5_migrate_nat_rules.py --source input/your_asa_config.txt
```
Creates Auto/Object NAT and Manual/Twice NAT rules, Static and Dynamic together in one run. Prompts you to pick the target NAT policy and to map ASA interfaces to FMC security zones (same prompts as the wizard's live push today). Needs Steps 1-4 done first — every NAT rule references an object, group, or port, including one created under a completely separate, earlier run of Steps 1-4 (resolved by value + fingerprint, the same way Step 7 does — see **Duplicate prevention**). This is the script that broke on a real 970-rule run when the live FMC rejected one specific Dynamic NAT rule (`"The Dynamic NAT cannot be a bi-directional option"`) — because FMC's bulk-create is atomic per batch, that one bad rule failed the entire 10-rule batch it happened to land in, including good Static rules queued next to it. It has its own resumable state, completely separate from every other category, plus a value-based duplicate check specific to NAT rules (they have no "name" field, so the `DTA_` tagging Steps 1-4 use doesn't apply — every meaningful field of the rule itself is compared instead).

## Step 5a / Step 5b — NAT rules, split by type (recommended for large or first-time live runs)

```bash
python scripts/standalone/step5a_migrate_static_nat_rules.py --source input/your_asa_config.txt
python scripts/standalone/step5b_migrate_dynamic_nat_rules.py --source input/your_asa_config.txt
```

Same translation logic as Step 5, same prompts, same batching and approval — but each script only pushes rules of one `natType` (Static or Dynamic), determined from each rule's own translated payload, not guessed from ASA syntax. Static rules go through Step 5a, Dynamic rules through Step 5b; run both to cover everything Step 5 alone would have covered. Each has its own state file (`standalone_state_step5a_migrate_static_nat_rules_<source>.json` / `standalone_state_step5b_migrate_dynamic_nat_rules_<source>.json`), completely independent of Step 5's and of each other's.

**Why split at all:** because FMC's bulk NAT-rule create is atomic per batch of 10, one Dynamic rule the FMC rejects for a business-rule reason (like the "bi-directional" error above) can fail the whole batch — including unrelated Static rules that happened to be queued in the same batch. Splitting by type means a Dynamic-rule rejection only ever stops Step 5b; every Static rule Step 5a already pushed (or is still pushing) is completely unaffected, and vice versa.

**Switching from Step 5 to Step 5a/5b mid-migration is safe**, in either direction. Step 5a/5b don't read Step 5's state file and Step 5 doesn't read theirs, but all three fall back to the same live value + fingerprint check described in **Resuming a broken or interrupted run** below — so if you started with Step 5, hit a wall, and want to switch to the split scripts, just run Step 5a then Step 5b: anything Step 5 already pushed is recognized as already-existing by value and skipped, nothing is duplicated. The reverse (splitting first, combining later by going back to plain Step 5) works the same way.

**If a batch fails in Step 5b specifically:** the JSON FMC sent back for the failed batch is written to `output/` (same as Step 5 always does) — open it, find the rejected rule by its `bulkPayloadIndex`, and check it against the source ASA config and the FMC UI. The one confirmed real-world cause so far is a live FMC business-rule rejection on a specific Dynamic Manual NAT rule's source/destination combination; this is a target-FMC-side rejection of that rule's content, not a translation bug in this toolkit — if you hit it, save the batch JSON and the source `nat` line for that rule so it can be diagnosed properly.

## Step 6 — Access Control Policy (stub, not yet built)

Flagged honestly: the underlying engine has never actually written ACL/ACP rules (`replicate_config.py:3389-3401` is a placeholder). Running `step6_migrate_access_control_policy.py` prints an explanation and exits (code 3) without touching your source file or the FMC — it does not pretend to migrate anything. Build ACP rules manually in the FMC UI (or with Cisco's own Secure Firewall Migration Tool) using the objects/groups Steps 1-4 already created.

## Step 7 — Validate

```bash
python scripts/standalone/step7_validate_migration.py --source input/your_asa_config.txt
```
Independent of everything above — re-parses the source file and re-reads live FMC from scratch, with **zero dependency on any state file**. Reports every object/group/NAT rule as PASS / WARN / FAIL / INFO and writes a timestamped report to `output/`. Run this after any step, and definitely before telling anyone the migration is done. Exit code: `0` clean, `1` something needs review, `2` something is actually missing or wrong — safe to wire into a "don't deploy" gate later if you want.

If you didn't migrate every category with these scripts, use `--skip-categories` so the ones you know weren't run this way are reported INFO instead of a false FAIL (and, for `nat-rules`, so you're not asked to pick a NAT policy or map zones for nothing):
```bash
python scripts/standalone/step7_validate_migration.py --source input/your_asa_config.txt \
    --skip-categories service-objects,service-groups
```
Valid values: `network-objects`, `network-groups`, `service-objects`, `service-groups`, `nat-rules`.

---

## Resuming a broken or interrupted run

**The short version: re-run the exact same command you used before.** Same script, same `--source` file, same FMC. Nothing to remember, nothing to look up. This applies identically to Step 5, Step 5a, and Step 5b — each is resumed by re-running itself, not by running Step 5 to "cover" a broken Step 5a/5b run or vice versa.

Concretely, say `step5_migrate_nat_rules.py` breaks at NAT rule #120 of 970 (connection drop, session timeout, closed terminal, whatever):

```bash
python scripts/standalone/step5_migrate_nat_rules.py --source input/your_asa_config.txt
```

Or, if you're running the split scripts and `step5b_migrate_dynamic_nat_rules.py` is the one that broke (e.g. on a live FMC rejection of one specific rule):

```bash
python scripts/standalone/step5b_migrate_dynamic_nat_rules.py --source input/your_asa_config.txt
```
Fix the specific rejected rule first (see **Step 5a / Step 5b**, above), then re-run — Step 5a's already-pushed Static rules are never touched by this.

Two independent mechanisms kick in automatically — you don't choose between them, both are always active:

**1. The fast path — its own resumable state file.** Every script writes `output/standalone_state_<script name>_<source file>.json` after **every single batch**, not just at the end. On restart, the script reads it and tells you plainly:
```
Resuming a previous run of this script against this source file:
  12/97 batches (120/970 NAT rules) already pushed — skipping, no FMC contact for them.
  Continuing from batch 13/97.
```
No re-prompting for anything already done, no re-contacting FMC for it.

**2. The safety net — value + fingerprint matching, works even without the state file.** This is the part that actually prevents duplication, and it works even if the state file was lost, deleted, or you're running from a completely different machine. Before creating anything, the script checks the live FMC by **value** (the object's actual IP/CIDR/port — or, for a group, its full member set, resolved to each member's *current* FMC identity rather than its original ASA name, so a group nesting something Step 1-4 renamed is still recognized) **and** the `DTA_` name prefix + `Deployed_Through_API` description this tool tags every one of its own creations with. If both match, it's recognized as already migrated and skipped — never recreated under a suffixed name like `DTA_OBJ_DB01_2`. If only the value matches but not the fingerprint, it's treated as an unrelated, genuinely pre-existing FMC object and left alone (a new object is still created under the ASA name) — this is deliberate, so the tool never silently adopts something it didn't create. NAT rules (Step 5) use the equivalent value-based check on the rule's own content, since they have no name to tag at all.

So even in the worst case — state file gone, wrong machine, weeks later — re-running the same command against the same source file is safe. It re-checks everything already on FMC by value+fingerprint before creating anything, so nothing gets duplicated regardless of what caused the interruption.

If a batch was declined (you typed something other than `yes`) or the FMC actually rejected one, the whole run stops there — nothing after that point was sent, same as `migrate_apply.py` today. Re-running resumes from exactly that batch, not from scratch.

**After resuming, always run Step 7** (`step7_validate_migration.py`) — it doesn't trust the state file either, so it's the independent proof that the resumed run actually left nothing missing or duplicated.

---

## Testing

Every script (including Step 6's stub) was exercised without ever contacting a live FMC, using a fake HTTP layer that stands in for `requests` and a persistent in-memory store standing in for the FMC's actual object/group/NAT-rule database:

- Each script individually, end to end (create, skip-already-existing, batch approval, decline, blocked-on-missing-member).
- The **full pipeline** — Steps 1, 2, 3, 4, 5, then 7 — run back to back against one shared simulated FMC, each step in its own process-equivalent (fresh `FMCToolkit` connection, no in-memory carryover), so nothing is trusted except what a real separate run would actually see on the FMC.
- A **cold-restart** pass: after a full successful migration, every local state file is deleted and Steps 1-5 are re-run from scratch against the same (now populated) simulated FMC — confirmed to create zero duplicate objects, groups, or NAT rules, recognizing everything purely by value + fingerprint.
- Deliberate failure scenarios: a group referencing a member that doesn't exist anywhere (correctly blocked, never built incomplete), a name already claimed by something with a different value (correctly renamed and flagged, never silently overwritten or reused), and a group whose live FMC membership has genuinely drifted from the source config (correctly reported FAIL by Step 7, not masked).

This testing surfaced and fixed a real bug worth knowing about if you're auditing this: earlier in development, a group that nested another named object or group (e.g. `object-group network OG_ALL nests OG_INSIDE`) could be silently recreated on a second run, because the "is this already migrated?" check compared the ASA source names against the FMC's actual (`DTA_`-renamed) member names and never matched. It's fixed now — see the code comments in `fmc_toolkit.py` around `_group_payload_signature_resolved()` if you want the details — and the cold-restart test above specifically covers this exact scenario going forward.

Step 5a/5b went through the same simulated-FMC harness, extended with a fault-injection toggle that reproduces the real "bi-directional" rejection on a specific Dynamic rule: confirmed that Step 5a's already-pushed Static rules are completely untouched by a Step 5b failure, that re-running Step 5b after the underlying issue is resolved creates exactly the missing Dynamic rules with no duplicates, that a cold re-run of both scripts afterward creates zero further duplicates, and that Step 7 reports a clean PASS across both types together.

Steps 1-4 and 7 have since also been run against a real lab FMC. Step 5 (combined) was run against a real lab FMC on a 970-rule migration and hit the live rejection described above at rule/batch level — that run is what prompted building Step 5a/5b. Step 5a/5b themselves have not yet been run against a live FMC — treat that first real run with the same care as any new tool: a small/non-production source file first, `step7_validate_migration.py` immediately after every step.

---

## Quick reference

| What | How |
|---|---|
| Resume after any break | Re-run the exact same command — same script, same `--source`, same FMC |
| Duplicate prevention that survives a lost state file | Value + `DTA_`/`Deployed_Through_API` fingerprint match, checked live against FMC before every create |
| Fast resume (skip already-done batches without re-checking) | `output/standalone_state_<script>_<source>.json`, written after every batch |
| Confirm nothing was missed after resuming | `step7_validate_migration.py --source <same file>` |
| Skip a category Step 7 shouldn't check | `step7_validate_migration.py --source <file> --skip-categories network-objects,...` |
| Batch size / approval | Prompted interactively each run, 1-1000 (default 10) — mandatory approval before every batch regardless of size, not a flag, can't be bypassed on a live push |
| Credentials | Typed fresh each run via a hidden prompt — never a flag, never an env var, never written to disk |
| A Dynamic NAT rule gets rejected by live FMC (e.g. "bi-directional" error) mid-Step-5 | Switch to `step5a_migrate_static_nat_rules.py` + `step5b_migrate_dynamic_nat_rules.py` — a bad Dynamic rule can then never block or get batched with good Static rules again |
| Isolate Static NAT from Dynamic NAT entirely | `step5a_migrate_static_nat_rules.py` (Static only) and `step5b_migrate_dynamic_nat_rules.py` (Dynamic only), instead of `step5_migrate_nat_rules.py` |
