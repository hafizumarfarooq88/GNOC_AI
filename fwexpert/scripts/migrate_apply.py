#!/usr/bin/env python3
"""
migrate_apply.py — Step 2 of 2 in the two-step ASA -> FMC migration workflow: APPLY.

Loads a plan file produced by migrate_plan.py (which is entirely read-only) and, after you give
an explicit final confirmation, pushes EXACTLY that approved configuration to the FMC -- the same
object/group names, the same renames, the same NAT rules computed during planning.

Before pushing anything, this re-connects to the FMC and re-checks the CURRENT state of every
object/group name the plan touches against a snapshot taken at plan time. If anything relevant
has changed on the FMC since the plan was made (an object was added, deleted, or edited by
someone else in the meantime), this refuses to apply the now-stale plan and tells you to re-run
migrate_plan.py -- silently applying a plan computed against out-of-date FMC state is exactly the
kind of silent-corruption risk the whole plan/apply split exists to avoid. Use --force only if you
have verified the drift is irrelevant to this migration.

How to run it:
    python scripts/migrate_apply.py --plan output/migration_plan_2026-08-11_1200.json
"""
import os
import sys
import json
import argparse
from datetime import datetime

sys.path.append(os.path.dirname(__file__))

import replicate_config
from replicate_config import FMCReplicator
from migrate_wizard import ask, ask_yes_no, step_header
import getpass


def load_plan(path):
    if not os.path.isfile(path):
        print(f"Plan file not found: {path}")
        sys.exit(1)
    with open(path, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError as e:
            print(f"Could not parse plan file {path} as JSON: {e}")
            sys.exit(1)


def apply_state_path_for_plan(plan_path):
    """The resumable apply-state file for a given plan lives next to it, named after it -- so the
    exact same `--plan` argument always resumes into the exact same state file, and two different
    plans never share one. This file is the source of truth for "what has already been pushed",
    per requirement #8 -- resume must never re-derive that from matching FMC object names (the
    DTA_ prefix makes that unreliable -- see the reconciliation bug this design replaced).
    """
    plan_id = os.path.splitext(os.path.basename(plan_path))[0]
    out_dir = os.path.dirname(os.path.abspath(plan_path)) or "output"
    return os.path.join(out_dir, f"apply_state_{plan_id}.json")


def load_apply_state(state_path, plan_path):
    """Load a previous apply run's resumable state for THIS exact plan file, if any -- otherwise
    a fresh, empty state. Refuses to reuse a state file recorded against a DIFFERENT plan file:
    resuming against the wrong plan's batches would silently mix up which batches are considered
    already-pushed.
    """
    if os.path.isfile(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                state = json.load(f)
        except json.JSONDecodeError as e:
            print(f"\nWARNING: could not parse existing apply-state file {state_path} ({e}) -- "
                  f"starting a fresh state file. The old one is left on disk untouched in case "
                  f"you need to inspect it.")
            state = None
        if state is not None:
            recorded_plan = state.get("plan_path")
            if recorded_plan and os.path.abspath(recorded_plan) != os.path.abspath(plan_path):
                print(f"\nERROR: the apply-state file {state_path} was recorded against a "
                      f"DIFFERENT plan file ({recorded_plan}), not the one you passed "
                      f"({os.path.abspath(plan_path)}).")
                print("Resuming it against this plan could silently mix up which batches are "
                      "already pushed. Refusing to proceed.")
                print("If this is genuinely intentional, move or delete that state file and re-run.")
                sys.exit(1)
            return state
    return {"schema_version": 1, "plan_path": os.path.abspath(plan_path), "batches": {}}


def save_apply_state(state_path, state):
    """Write the apply-state file to disk -- called after EVERY individual batch (not just at the
    end), so a mid-run crash, Ctrl-C, or FMC-side failure never loses track of exactly what was
    already sent. Written via a temp file + atomic rename so a crash mid-write can never leave a
    half-written, unparseable state file behind.
    """
    out_dir = os.path.dirname(state_path) or "."
    os.makedirs(out_dir, exist_ok=True)
    tmp_path = state_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp_path, state_path)


def write_apply_report(replicator, apply_result, state_path, plan):
    """A human-readable audit trail of this apply run, in the same output/ folder as the
    migration_report_*.txt/migration_plan_*.txt files -- what was pushed, what failed, and what's
    still pending, per requirement #7. The resumable apply-state JSON (state_path) remains the
    machine-readable source of truth resume actually reads; this is for a human to read.
    """
    timestamp = datetime.now().strftime("%Y-%m-%d_%H%M")
    report_path = f"output/apply_report_{timestamp}.txt"
    os.makedirs("output", exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("======================================================================\n")
        f.write("Cisco FMC Apply Report\n")
        f.write(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Target FMC Host: {replicator.host}\n")
        f.write(f"Plan applied: {plan.get('source_path')}\n")
        f.write(f"Resumable apply-state file: {state_path}\n")
        f.write(f"Overall result: {apply_result['status']}\n")
        f.write("======================================================================\n\n")
        for cat, items in replicator.log_summary.items():
            if not items:
                continue
            f.write(f"--- {cat} ---\n")
            for item in items:
                status = item.get("status")
                name = item.get("name") or "UnnamedRule"
                fmc_name = item.get("fmc_name")
                label = f"{name} -> {fmc_name}" if fmc_name and fmc_name != name else str(name)
                f.write(f"[{status}] {label} (Type: {item.get('type') or 'Unknown'}, "
                        f"UUID: {item.get('uuid')}) {item.get('detail') or ''}\n")
            f.write("\n")
        f.write("======================================================================\n")
        f.write("Batch-by-batch status (also recorded in the apply-state file above)\n")
        f.write("======================================================================\n")
        for b in apply_result["batches"]:
            f.write(f"Batch {b.get('batch_index', 0) + 1} [{b.get('category')}]: {b.get('status')}"
                    f"{' -- ' + b['detail'] if b.get('detail') else ''}\n")
    return report_path


def print_plan_summary(plan):
    step_header(1, "Loaded plan")
    print(f"  Source ASA config: {plan.get('source_path')}")
    print(f"  Target FMC:        {plan.get('fmc_host')}")
    device = plan.get("device")
    print(f"  Target device:     {device.get('name') if device else '(not scoped to a specific device)'}")
    print(f"  Created at:        {plan.get('created_at')}")
    print(f"  Full proposed-changes report: {plan.get('plan_report_path')}")
    num_batches = len(plan.get("push_batches") or [])
    print(f"  Ready-to-push batches: {num_batches} (batch size: {plan.get('batch_size', replicate_config.MAX_BATCH_SIZE)}) "
          f"-- you will be shown and asked to approve EACH ONE individually before it is sent.")

    collisions = plan.get("name_collisions") or []
    if collisions:
        print(f"\n  {len(collisions)} object/group name(s) will be renamed on apply:")
        for original, new_name, section, reason in collisions:
            tag = "SAME NAME, DIFFERENT CONTENT on FMC" if reason == "value_mismatch" else "name collision after sanitizing"
            print(f"    '{original}' ({section}) -> '{new_name}'  [{tag}]")
    else:
        print("\n  No object/group names require renaming.")


def connect_for_apply():
    """Note: unlike the old flow, batch SIZE is no longer decided here -- it was already frozen
    into the plan's push_batches when migrate_plan.py computed it (see its --batch-size flag).
    This connection is only used for the drift check and for actually sending each batch that
    apply_push_batches() already built and pre-approved.
    """
    step_header(2, "Connect to the target FMC (for real -- this run WILL write changes)")
    fmc_host = ask("FMC hostname or IP address")
    fmc_user = ask("FMC username")
    fmc_pass = getpass.getpass("FMC password (hidden as you type): ")
    insecure = ask_yes_no("Does this FMC use a self-signed certificate? (lab FMCs usually do)", default_no=False)

    replicator = FMCReplicator(host=fmc_host, username=fmc_user, password=fmc_pass,
                                dry_run=False, verify=(not insecure))
    try:
        authed = replicator.authenticate()
    except Exception as e:
        print(f"\nCould not reach or authenticate to that FMC: {e}")
        sys.exit(1)
    if not authed:
        print("\nAuthentication failed. Double-check the hostname, username, and password and try again.")
        sys.exit(1)
    print(f"Connected. (Domain UUID: {replicator.domain_uuid})")
    return replicator, fmc_host


def check_drift(plan, replicator):
    """Re-fetch the FMC's CURRENT object/group signatures and compare against the snapshot taken
    when the plan was made. Returns a list of human-readable drift descriptions (empty if none).
    See migrate_plan.py's _relevant_names() for what's in the snapshot and why.
    """
    replicator.pre_fetch_existing_objects()

    snapshot = plan.get("existing_object_signatures_snapshot") or {}
    drift = []
    for name, recorded in snapshot.items():
        old_sig = recorded.get("signature")
        new_sig = replicator.existing_object_signatures.get(name)
        if old_sig == new_sig:
            continue
        if old_sig is None:
            drift.append(f"'{name}' did NOT exist on the FMC when the plan was made, but now does "
                         f"(signature: {new_sig!r}) -- the name this plan chose for it may now collide.")
        elif new_sig is None:
            drift.append(f"'{name}' existed on the FMC when the plan was made (signature: "
                         f"{old_sig!r}) but has since been REMOVED.")
        else:
            drift.append(f"'{name}' changed on the FMC since the plan was made: was {old_sig!r}, "
                         f"now {new_sig!r}.")
    return drift


def main():
    parser = argparse.ArgumentParser(
        description="Step 2/2: apply a plan produced by migrate_plan.py to the target FMC, after "
                     "re-checking nothing relevant has changed there since the plan was made."
    )
    parser.add_argument("--plan", required=True, help="Path to the migration_plan_<timestamp>.json file to apply.")
    parser.add_argument("--force", action="store_true",
                         help="Apply the plan even if drift was detected against the FMC's current "
                              "state. Risky -- only use this if you've reviewed the drift and are "
                              "certain it doesn't affect this migration.")
    parser.add_argument("--yes", action="store_true",
                         help="Skip the single top-level 'push the approved plan now?' confirmation "
                              "(for scripted/CI use). The drift check still runs and can still abort "
                              "unless --force is given. This does NOT skip the mandatory, "
                              "per-BATCH approval prompt -- every individual batch is always shown "
                              "to you (a readable summary AND its full JSON payload) and requires "
                              "its own explicit approval BEFORE it is sent, with no way to bypass "
                              "that for a live push.")
    args = parser.parse_args()

    print("=" * 70)
    print("Cisco ASA -> FMC Migration -- Step 2: APPLY")
    print("=" * 70)

    plan = load_plan(args.plan)
    print_plan_summary(plan)

    push_batches = plan.get("push_batches")
    if push_batches is None:
        print("\nThis plan file has no 'push_batches' (it was made with an older version of "
              "migrate_plan.py). Re-run migrate_plan.py to regenerate an up-to-date plan, then "
              "apply that instead.")
        sys.exit(1)
    if not push_batches:
        print("\nThis plan has nothing to push -- every object/group/NAT rule it covers already "
              "exists on the FMC and will simply be reused. Nothing to apply.")
        sys.exit(0)

    # Checked before ever connecting to the FMC -- a pure filesystem/identity check, so a
    # mismatched state file (see load_apply_state()) is refused immediately rather than after an
    # otherwise-wasted connection attempt.
    state_path = apply_state_path_for_plan(args.plan)
    state = load_apply_state(state_path, args.plan)
    already_pushed = [b for b in state.get("batches", {}).values() if b.get("status") == "PUSHED"]
    if already_pushed:
        print(f"\n  Resuming a previous apply run of this exact plan: {len(already_pushed)}/"
              f"{len(push_batches)} batch(es) were already pushed and will be SKIPPED (no FMC "
              f"contact for them) -- picking up from exactly where you stopped last time.")
        print(f"  Resumable state file: {state_path}")

    replicator, fmc_host = connect_for_apply()
    if fmc_host.strip().lower() != str(plan.get("fmc_host", "")).strip().lower():
        print(f"\n  WARNING: this plan was made against FMC host '{plan.get('fmc_host')}', but you "
              f"just connected to '{fmc_host}'. Applying a plan to a DIFFERENT FMC than it was "
              f"planned against is almost certainly a mistake.")
        if not args.force and not ask_yes_no("  Continue anyway?", default_no=True):
            print("Stopping here.")
            sys.exit(1)

    step_header(3, "Re-checking the FMC's current state against the plan (drift check)")
    drift = check_drift(plan, replicator)
    if drift:
        print(f"\n  {len(drift)} relevant change(s) detected on the FMC since this plan was made:")
        for d in drift:
            print(f"    - {d}")
        if not args.force:
            print("\n  Refusing to apply a plan computed against stale FMC state.")
            print("  Re-run migrate_plan.py to recompute the plan against the current state, or")
            print("  re-run this command with --force if you've reviewed the drift and are sure")
            print("  it doesn't affect this migration.")
            sys.exit(1)
        print("\n  --force given: proceeding despite the drift above. This is risky.")
    else:
        print("\n  No drift detected -- the FMC's relevant state matches what the plan was computed against.")

    step_header(4, "Final confirmation")
    if not args.yes:
        remaining = len(push_batches) - len(already_pushed)
        if not ask_yes_no(f"Begin reviewing/pushing the {remaining} remaining batch(es) of this "
                           f"approved plan to {fmc_host} now? (You'll be asked to approve EACH "
                           f"batch individually, right before it's sent.)", default_no=True):
            print("Stopping here — nothing was written to the FMC. Re-run this command whenever you're ready.")
            sys.exit(0)

    step_header(5, "Applying -- batch by batch, with your approval required before EACH one")

    def _persist(record):
        state.setdefault("batches", {})[str(record["batch_index"])] = record
        save_apply_state(state_path, state)

    apply_result = replicator.apply_push_batches(push_batches, resume_state=state, persist_fn=_persist)
    save_apply_state(state_path, state)  # final save, redundant but harmless

    if apply_result["status"] == "STOPPED_BY_OPERATOR":
        print("\nApply STOPPED -- you declined a batch before it was sent to the FMC.")
        print("Everything approved and pushed before that point is real and live on the FMC; "
              "nothing in the declined batch, or any later batch, was sent.")
        print(f"Re-run this exact command (`--plan {args.plan}`) to resume from exactly this batch.")
    elif apply_result["status"] == "FAILED":
        print("\nApply STOPPED -- the live FMC rejected or failed a batch.")
        print("Everything before that batch is real and live on the FMC; nothing from that batch "
              "onward was sent. See the [FAILED] detail above.")
        print(f"Fix the problem, then re-run this exact command (`--plan {args.plan}`) to retry "
              f"from exactly this batch.")
    else:
        print("\nApply complete -- every batch in this plan has been pushed.")

    for cat, items in replicator.log_summary.items():
        created = sum(1 for x in items if x["status"] == "CREATED")
        skipped = sum(1 for x in items if x["status"] == "SKIPPED")
        failed = sum(1 for x in items if x["status"] == "FAILED")
        if created or skipped or failed:
            print(f"  {cat}: {created} created, {skipped} already existed, {failed} failed")
    not_attempted_batches = sum(1 for b in apply_result["batches"] if b.get("status") == "NOT_ATTEMPTED")
    if not_attempted_batches:
        print(f"  {not_attempted_batches} batch(es) not sent (this run stopped before reaching them)")

    apply_report_path = write_apply_report(replicator, apply_result, state_path, plan)
    print(f"\nApply report:        {apply_report_path}")
    print(f"Resumable state file: {state_path}")

    if apply_result["status"] != "COMPLETED":
        print("\nSince this run stopped before finishing, review the report above before deploying "
              "-- deploying now would push only the PARTIAL set of changes already created to the "
              "managed device(s).")
    if ask_yes_no("Deploy these staged changes to the managed device(s) now?", default_no=True):
        try:
            replicator.deploy()
            print("Deployment triggered.")
        except Exception as e:
            print(f"Deployment could not be triggered automatically ({e}). Deploy manually from the FMC UI.")
    else:
        print("Changes are staged on the FMC but not deployed yet. Deploy manually from the FMC UI when ready.")


if __name__ == "__main__":
    main()
