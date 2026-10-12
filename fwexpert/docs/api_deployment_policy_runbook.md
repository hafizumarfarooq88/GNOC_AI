# Manual Operator's Guide: ASA → FMC Migration, Step by Step

This is a step-by-step walkthrough for running this toolkit's FMC migration pipeline **by hand,
one script at a time, from a terminal** — written for the case where you (a human operator) are
typing each command yourself and want a clear description of what each step does, what it
produces, and how to review it before moving on, so a wrong command or a skipped step doesn't
turn into a live change on the wrong firewall.

**A note on scope:** nothing in these scripts technically requires manual execution — there's no
code that detects or blocks an AI agent from running them, and the batch-approval prompts
described below work the same no matter who (or what) answers them. This guide exists because
*you* asked for a manual, mistake-resistant walkthrough for this specific job's workflow, not
because the tool enforces it. If you're running this toolkit elsewhere (e.g. through an agent in
your own projects), none of the "run this by hand" language below applies — the underlying
scripts, batch caps, and review artifacts are identical either way.

---

## The sequence at a glance

```
Step 1: reconcile_migration.py   (optional, recommended)  -->  pass/fail report, no FMC contact
Step 2: migrate_plan.py          (read-only against FMC)   -->  plan.json (includes every
                                                                  ready-to-push batch) + plan.txt
   -- STOP. Review the plan.txt report -- including the "READY-TO-PUSH BATCHES" section, which
      shows every batch that will be sent. Get sign-off. --
Step 3: migrate_apply.py         (writes to FMC)            -->  shows you EACH batch (readable
                                                                  summary + full JSON payload
                                                                  written to a file) and asks for
                                                                  your approval BEFORE sending it
                                                                  -- never after.
   -- Say no to any batch and the ENTIRE run stops right there. Nothing after that point is
      sent. Everything approved and pushed before it stays live and is never undone. --
Step 4: review the apply report + resumable state file, then deploy (or not) from within
        migrate_apply.py. If you stopped partway through, re-run the SAME migrate_apply.py
        command later and it picks up from exactly the batch you stopped at.
```

Only Steps 2 and 3 talk to the FMC. Step 3 is the only one that ever writes anything, and it
never writes a batch without your explicit go-ahead for that exact batch, shown to you first.

---

## Step 0 — One-time setup

```bash
pip install -r requirements.txt
```

Place the source ASA running-config text file somewhere you can reference it (the `input/`
folder is a convenient default, but any path works).

---

## Step 1 — Reconcile (optional, but do this first)

**Command:**
```bash
python scripts/reconcile_migration.py --source input/your_asa_config.txt --output output/reconciliation_report.txt
```

**What it does:** Runs the exact same parsing/translation logic the live migration will use, but
entirely offline — it never contacts any FMC. It counts every object, object-group, and NAT rule
in your source ASA config and checks that each one made it into a "will create" or "will skip"
bucket in the translation pipeline. If anything got silently dropped (a NAT rule referencing an
object that failed to resolve, for example), it's called out individually with the raw source
line, not just a mismatched summary count.

**What it produces:** `output/reconciliation_report.txt`, plus a process exit code (`0` = clean,
`1` = discrepancies found).

**How to review it:** Read the report. If it says clean, move on to Step 2. If it flags
discrepancies, they need to be understood (and usually fixed in the source config or the
parser) before you trust anything downstream — this step exists specifically to catch translation
problems *before* you've spent time getting an FMC plan reviewed and approved.

**Common mistake this prevents:** Skipping straight to `migrate_plan.py`/`migrate_apply.py` and
only discovering a silently-dropped NAT rule after it's already live.

---

## Step 2 — Plan (read-only against the FMC)

**Command:**
```bash
python scripts/migrate_plan.py
```
(It will prompt you to pick the source file, the target FMC, device, zones, and NAT/ACP
policies — no flags or JSON to write by hand. Pass `--source <path>` to skip the file picker.
Pass `--batch-size N` (1–10, default 10) to change how many objects/groups/NAT rules go into
each batch — this is decided here, once, and frozen into the plan; `migrate_apply.py` has no
`--batch-size` of its own anymore, it just replays whatever batching this step computed.)

**What it does:** Connects to the target FMC **read-only** — it authenticates and reads the FMC's
current objects, groups, zones, and policies, but creates, changes, or deletes nothing. Using that
real current state, it computes the *exact* proposed migration: which objects/groups are new
(and what `DTA_`-prefixed name and `Deployed_Through_API` description they'll get), which already
exist on the FMC and will simply be reused untouched, and every rename needed to avoid a naming
collision.

**What it produces**, both in `output/`:
- `migration_plan_<timestamp>.txt` — the human-readable report. It opens with two sections you
  should read first:
  - **"ALREADY ON FMC — WILL BE REUSED, LEFT COMPLETELY UNCHANGED"** — everything this run
    matched against the live FMC by name. These are never touched.
  - **"NEWLY CREATED THIS RUN"** — everything this run will actually create, with the original
    ASA name next to the exact `DTA_`-prefixed FMC name it will get.

  It also includes a **"NAT RULES — REFERENCED OBJECT STATUS"** section (read this one
  carefully — a single NAT rule can reference a mix of new and reused objects) and a
  **"READY-TO-PUSH BATCHES"** section — the complete, batch-by-batch preview of literally
  everything Step 3 will send, in the exact order it will send it, so you can review the whole
  shape of the live push right now instead of discovering it one batch at a time later.
- `migration_plan_<timestamp>.json` — the machine-readable, frozen configuration Step 3 actually
  applies. This is the literal ready-to-push payload for every batch (exact names, exact NAT rule
  definitions, already `DTA_`-tagged) plus a snapshot of the FMC's current state used for drift
  detection in Step 3. **Step 3 replays this frozen payload exactly as computed here — it does not
  recompute anything against the FMC at apply time**, so what you approve in this report is
  byte-for-byte what gets sent later.

**How to review/approve it:** Open and read the `.txt` report. This is the point to get sign-off
from whoever needs to approve the change — everything in it is exactly what Step 3 will do, named
exactly as it will appear on the FMC. Nothing has been written yet; you can re-run this step as
many times as you like with no side effects.

**Common mistake this prevents:** Approving a change based on the ASA config alone, without
seeing how it interacts with what's *already* on the target FMC (naming collisions, objects that
already exist under a different value, etc.) — this step surfaces all of that up front.

---

## Step 3 — Apply (writes to the FMC, ONE batch at a time, with your approval BEFORE each one)

**Command:**
```bash
python scripts/migrate_apply.py --plan output/migration_plan_<timestamp>.json
```
Use the exact plan file path from Step 2's output. Always re-run the SAME command (same
`--plan` path) to continue or retry a run — that's also how resume works, see below.

**What it does, in order:**
1. Loads the plan file and prints a summary (target FMC, any renames, how many batches).
2. Checks for a resumable apply-state file for this exact plan (`output/apply_state_<plan
   name>.json`). If one exists from a previous run, it tells you how many batches were already
   pushed and will be skipped this time — see **Resuming a stopped or interrupted apply**, below.
3. Connects to the FMC for real and **re-checks** that nothing relevant has changed there since
   the plan was made (drift detection). If something drifted, it refuses to proceed unless you
   explicitly pass `--force` after reviewing what changed.
4. Asks for a single top-level "begin reviewing/pushing these batches now?" confirmation.
5. For **every remaining batch**, in order: shows you a readable summary of exactly what's in it,
   writes the complete JSON request body to a file in `output/` (e.g.
   `output/apply_batch_002_network_objects.json`), and asks you to approve it —
   ```
   ---- Ready to push batch 2: 'Network Objects' (7 item(s)) -- NOT SENT YET ----
       [Host] OBJ_DB01  ->  DTA_OBJ_DB01
       [Host] OBJ_DB02  ->  DTA_OBJ_DB02
       ...
   Full JSON payload for this batch (exactly what will be POSTed): output/apply_batch_002_network_objects.json
   Type 'yes' to push this batch to the LIVE FMC now, or anything else to STOP this entire apply run here (nothing in this batch or any later batch will be sent):
   ```
   **Nothing in a batch is ever sent to the FMC before you type `yes` for that specific batch.**
   Typing anything else stops the **entire run right there** — not just that batch, not just that
   category: no later batch, in any category, is sent either. Everything approved and already
   pushed before that point stays real and live on the FMC; it is never undone or rolled back
   automatically.
6. After every batch (pushed, rejected, or skipped on resume), the outcome is written immediately
   to the resumable state file — so a crash, a closed terminal, or Ctrl-C never loses track of
   what was actually sent.
7. Prints a final summary and the paths to `output/apply_report_<timestamp>.txt` (a human-readable
   record of this run) and the resumable state file.
8. Optionally offers to deploy the staged changes to the managed device(s) right then, or leave
   them staged for a manual deploy from the FMC UI later.

**What it produces:** the live FMC objects/groups/NAT rules themselves (only for batches you
actually approved), plus `output/apply_report_<timestamp>.txt` and the resumable
`output/apply_state_<plan name>.json` state file.

**How to review/approve it:** the per-batch prompt described in step 5 above *is* the review
point, and it happens **before** anything is sent — read the readable summary and/or open the
full JSON payload file for that batch, then decide. This is the fix for the earlier version of
this workflow, which used to push a batch first and only ask afterward whether to continue —
that was backwards, and now every batch requires your explicit sign-off before it ever reaches
the FMC.

**Flags:**
- `--force` — apply despite detected drift (only after reviewing what drifted).
- `--yes` — skips *only* the single top-level "begin reviewing/pushing these batches now?"
  confirmation in step 4 above. It does **not** skip the per-batch approval prompt in step 5 —
  every individual batch always requires its own explicit `yes` on a live push. There is no flag
  that skips that.

**Common mistakes this prevents:** applying a stale plan after someone else has changed the FMC
in the meantime (caught by drift detection); accidentally pushing hundreds of objects in one
uninterruptible call (capped at 10 per batch, and every batch needs your sign-off first);
discovering a bad batch only after it's already live (you see it, in full, before it's sent);
losing track of which objects came from this run versus already existed (the
`DTA_`/`Deployed_Through_API` tagging plus the CREATED/REUSED report sections); losing track of
what's already been sent if you stop partway through (the resumable state file, see below).

---

## Resuming a stopped or interrupted apply

If you decline a batch, the FMC rejects/fails one, or the run is interrupted (closed terminal,
crash, Ctrl-C) partway through, just **re-run the exact same command** you used before:
```bash
python scripts/migrate_apply.py --plan output/migration_plan_<timestamp>.json
```
It reads the resumable state file (`output/apply_state_<plan name>.json`, matched to this exact
plan file) and:
- **Skips every batch already marked PUSHED** — no FMC contact for it, no re-prompt. It is never
  recreated, and this resume never relies on matching FMC object names to figure out what's
  already there (that approach doesn't work reliably once objects carry the `DTA_` prefix — this
  is exactly why the state file exists as the source of truth instead).
- **Re-shows and re-asks approval for the batch that was declined or failed**, and every batch
  after it, exactly as if this were the first time you reached them.
- Continues writing to the same state file after every batch, so you can stop and resume as many
  times as you need to.

The state file is refused (with a clear error) if it was ever recorded against a *different* plan
file than the one you're currently applying — this prevents a mix-up where batches from one
migration are silently treated as "already done" for a different one.

---

## If something else goes wrong mid-apply

- **You declined a batch:** covered above — re-run the same command to resume from exactly there.
- **A batch failed (network error, FMC rejected the payload):** the whole run stops immediately,
  the same as declining a batch — nothing after it is sent. The error is in the console output,
  the apply report, and the resumable state file. Fix the underlying problem (a bad reference, an
  FMC-side validation error, connectivity) and re-run the same command to retry from exactly that
  batch.
- **Drift was detected:** re-run `migrate_plan.py` to compute a fresh plan against the FMC's
  current state, rather than forcing the stale one through, unless you've specifically reviewed
  the drift and know it's irrelevant.

---

## Known limitation: NAT rules have no `name` field

Cisco FMC's NAT rule schema (`FTDManualNatRule` / `FTDAutoNatRule`) has no user-settable `name`
property — this is a platform limitation, not something this toolkit can work around. NAT rules
still get `description: Deployed_Through_API`, and the plan/apply reports identify each one by
its source/destination objects plus that description, so it stays traceable on the FMC even
without a name field.

## Quick reference

| What | Where it's implemented |
|---|---|
| ≤ 10 objects/groups/NAT rules per API call, size fixed at plan time | `migrate_plan.py --batch-size`, frozen into `push_batches` by `FMCReplicator.post_objects_bulk()` (plan mode) |
| `DTA_` prefix on created objects/groups | `FMCReplicator._assign_dta_name()` |
| `Deployed_Through_API` description on created objects/groups/NAT rules | `post_objects_bulk()`, applied to every wire payload |
| Reused (pre-existing) objects/groups left untouched | the create-vs-reuse split in `push_to_fmc()` — reused items never reach `post_objects_bulk()` |
| Full ready-to-push config shared for review before any write | `migrate_plan.py`'s `.txt` report ("READY-TO-PUSH BATCHES" section) + `.json` plan file, produced entirely read-only |
| Every batch shown and approved **before** it's sent, readable summary + full JSON file | `FMCReplicator.apply_push_batches()` / `_confirm_batch_before_push()`, used by `migrate_apply.py` and `migrate_wizard.py`'s live push |
| Declining a batch stops the ENTIRE run, not just that batch/category | `apply_push_batches()` sets `apply_aborted` and marks every remaining batch `NOT_ATTEMPTED` |
| Resume picks up from exactly where you stopped, no FMC name-matching involved | `output/apply_state_<plan name>.json`, read/written by `migrate_apply.py` |

**Note:** `replicate_config.py`'s own standalone `--push` CLI (a lower-level, single-command tool
with no separate plan-review step) still uses the older post-push "continue to the next batch?"
prompt (`FMCReplicator.confirm_batches` / `_confirm_next_batch()`) rather than the pre-push
approval described above. For the approve-before-send + resumable workflow this runbook covers,
use `migrate_plan.py` + `migrate_apply.py` (or the wizard), not `replicate_config.py --push`
directly.
