#!/usr/bin/env python3
"""
migrate_plan.py — Step 1 of 2 in the two-step ASA -> FMC migration workflow: PLAN.

This is the read-only half of a plan/apply workflow (the same idea as `terraform plan`). It:
  1. Parses your ASA source config and runs the same offline reconciliation check the wizard uses.
  2. Connects to the target FMC and pulls its CURRENT existing objects, groups, zones, and NAT
     rules -- read-only, nothing is created, changed, or deleted.
  3. Computes exactly what the migration would do against that real state: which objects/groups
     are new, which already exist and will be reused, and -- critically -- every name that has to
     be RENAMED, either because it needs FMC-compatible sanitizing, because a sanitized/truncated
     name collides with something else, or because an ASA object/group shares an EXACT name with
     an existing FMC object/group that has DIFFERENT contents (see replicate_config.py's
     sanitize_parsed_names()/detect_same_name_value_mismatches() for the full detail).
  4. Writes two files to output/:
       migration_plan_<timestamp>.json  -- machine-readable, consumed by migrate_apply.py
       migration_plan_<timestamp>.txt   -- human-readable "Proposed Changes" report for you to
                                            review (and share for approval) before anything is
                                            written to the FMC

Nothing in this script ever creates, modifies, locks, or deploys anything on the FMC.

Once you've reviewed the .txt report and are satisfied, apply it with:
    python scripts/migrate_apply.py --plan output/migration_plan_<timestamp>.json

How to run it:
    python scripts/migrate_plan.py
"""
import os
import sys
import json
import argparse
from datetime import datetime

sys.path.append(os.path.dirname(__file__))

from parse_cisco_config import CiscoConfigParser
import replicate_config
from replicate_config import FMCReplicator, push_to_fmc
from migrate_wizard import (
    choose_source_file, run_reconciliation, connect_to_fmc, choose_target_device,
    build_zone_map, choose_policies, step_header,
)


def _relevant_names(parsed_data, rename_map):
    """Every object/group name this plan actually cares about: anything renamed, every final
    (post-rename) name in the four object/group sections, and every name referenced anywhere in
    a group member list or a NAT rule (including ones that already existed and are just being
    reused, not created). This is the scope migrate_apply.py re-checks for drift before pushing
    -- deliberately wider than just "things we're about to create", because a NAT rule silently
    ending up pointing at a since-changed pre-existing object would be just as wrong.
    """
    names = set(rename_map.keys())
    for section in ("network_objects", "service_objects", "object_groups", "service_groups"):
        names.update(parsed_data.get(section, {}).keys())
    for members in parsed_data.get("object_groups", {}).values():
        for m in members:
            if m.get("type") in ("object", "group") and m.get("value"):
                names.add(m["value"])
    for group in parsed_data.get("service_groups", {}).values():
        for item in group.get("items", []):
            if item.get("type") in ("object", "group") and item.get("value"):
                names.add(item["value"])
    for nat in parsed_data.get("twice_nat", []):
        for f in ("real_src", "mapped_src", "real_dst", "mapped_dst", "service_token_1", "service_token_2"):
            if nat.get(f):
                names.add(nat[f])
    for nat in parsed_data.get("object_nat", []):
        if nat.get("object_name"):
            names.add(nat["object_name"])
        if nat.get("mapped_kind") in ("object", "pat-pool") and nat.get("mapped_address"):
            names.add(nat["mapped_address"])
    return names


def print_proposed_changes_summary(replicator, push_result):
    step_header(8, "Proposed changes (nothing has been written to the FMC)")
    total_created = 0
    for cat, items in replicator.log_summary.items():
        created = [x for x in items if x["status"] == "CREATED"]
        skipped = [x for x in items if x["status"] == "SKIPPED"]
        failed = [x for x in items if x["status"] == "FAILED"]
        total_created += len(created)
        if created or skipped or failed:
            print(f"  {cat}: {len(created)} to create, {len(skipped)} already exist on FMC (reused), {len(failed)} failed")

    num_batches = len(push_result.get("push_batches") or [])
    print(f"\n  Live apply will push at most {replicate_config.MAX_BATCH_SIZE} item(s) per API call "
          f"-- {num_batches} batch(es) total, frozen and ready to replay. migrate_apply.py will "
          f"show you each one individually (a readable summary AND the full JSON payload it's "
          f"about to send) and ask you to approve it BEFORE it's sent -- see the "
          f"'READY-TO-PUSH BATCHES' section of the report below for the complete preview now.")

    reused = [(cat, x) for cat, items in replicator.log_summary.items() for x in items if x["status"] == "SKIPPED"]
    if reused:
        print(f"\n  {len(reused)} object/group(s) ALREADY EXIST on the FMC and will be REUSED AS-IS "
              f"(not renamed, not modified):")
        for cat, x in reused:
            print(f"    [{cat}] '{x.get('name')}' (Type: {x.get('type')}, existing UUID: {x.get('uuid')})")
    else:
        print("\n  No existing FMC objects/groups will be reused -- everything below is newly created.")

    created_named = [(cat, x) for cat, items in replicator.log_summary.items() for x in items
                      if x["status"] == "CREATED" and x.get("fmc_name") and x.get("fmc_name") != x.get("name")]
    if created_named:
        print(f"\n  {len(created_named)} object/group(s) will be NEWLY CREATED, tagged with the "
              f"'{replicate_config.DTA_NAME_PREFIX}' prefix and description "
              f"'{replicate_config.DTA_DESCRIPTION}':")
        for cat, x in created_named:
            print(f"    [{cat}] ASA name '{x.get('name')}' -> will be created on FMC as '{x.get('fmc_name')}'")

    collisions = push_result["name_collisions"]
    if collisions:
        print(f"\n  {len(collisions)} object/group name(s) require renaming -- see the .txt report for full detail:")
        for original, new_name, section, reason in collisions:
            tag = "SAME NAME, DIFFERENT CONTENT on FMC" if reason == "value_mismatch" else "name collision after sanitizing"
            print(f"    '{original}' ({section}) -> '{new_name}'  [{tag}]")
    else:
        print("\n  No object/group names require renaming.")


def write_plan_json(path, *, source_path, fmc_host, domain_uuid, device, zone_map,
                     nat_policy_uuid, acp_uuid, parsed_data, push_result, replicator):
    relevant_names = _relevant_names(parsed_data, push_result["rename_map"])
    snapshot = {
        name: {
            "signature": replicator.existing_object_signatures.get(name),
            "uuid": replicator.uuid_map.get(name),
        }
        for name in relevant_names
    }
    plan = {
        "schema_version": 1,
        "created_at": datetime.now().isoformat(),
        "source_path": os.path.abspath(source_path),
        "fmc_host": fmc_host,
        "domain_uuid": domain_uuid,
        "device": device,
        "zone_map": zone_map,
        "target_nat_policy_uuid": nat_policy_uuid,
        "target_acp_uuid": acp_uuid,
        "batch_size": replicator.batch_size,
        "parsed_data": parsed_data,
        "rename_map": push_result["rename_map"],
        "name_collisions": push_result["name_collisions"],
        "name_collision_nat_refs": push_result["name_collision_nat_refs"],
        "name_collision_fmc_refs": push_result["name_collision_fmc_refs"],
        "existing_object_signatures_snapshot": snapshot,
        "plan_report_path": push_result["report_path"],
        # The exact, frozen, ready-to-push batches migrate_apply.py replays one at a time,
        # showing each one and requiring your approval BEFORE it's sent -- see
        # replicate_config.FMCReplicator.apply_push_batches(). This is the literal request body
        # (already DTA_-tagged) for every object/group/NAT rule this plan will create.
        "push_batches": push_result["push_batches"],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=2)


def main():
    parser = argparse.ArgumentParser(
        description="Step 1/2: connect to the target FMC (read-only) and compute the proposed "
                     "ASA -> FMC migration -- including every object/group/NAT name change -- "
                     "for you to review before anything is applied."
    )
    parser.add_argument("--source", default=None, help="Skip the file picker and use this ASA config path directly.")
    parser.add_argument("--batch-size", type=int, default=replicate_config.MAX_BATCH_SIZE,
                         help=f"Max objects/object-groups/NAT rules per batch/API call this plan "
                              f"computes -- migrate_apply.py replays exactly this batching later, "
                              f"pausing for your approval before EVERY batch. Hard company policy "
                              f"cap of {replicate_config.MAX_BATCH_SIZE} -- values above this are "
                              f"rejected. (default: {replicate_config.MAX_BATCH_SIZE})")
    args = parser.parse_args()

    if not (1 <= args.batch_size <= replicate_config.MAX_BATCH_SIZE):
        print(f"--batch-size must be between 1 and {replicate_config.MAX_BATCH_SIZE} "
              f"(company policy hard cap).")
        sys.exit(1)

    print("=" * 70)
    print("Cisco ASA -> FMC Migration -- Step 1: PLAN")
    print("Read-only: this connects to the FMC to check its current state, but writes")
    print("NOTHING to it. Review the proposed-changes report, then run migrate_apply.py.")
    print("=" * 70)

    source_path = args.source if args.source else choose_source_file()
    if args.source:
        print(f"Using: {source_path}")

    run_reconciliation(source_path)

    with open(source_path, "r", encoding="utf-8", errors="replace") as f:
        source_text = f.read()
    parsed_data = CiscoConfigParser(source_text).parse()

    replicator, fmc_host, fmc_user, fmc_pass = connect_to_fmc(dry_run=True, plan_mode=True,
                                                               batch_size=args.batch_size)
    device = choose_target_device(replicator)
    zone_map, zones = build_zone_map(replicator, parsed_data, device=device)
    nat_policy_uuid, acp_uuid = choose_policies(replicator, device=device)

    step_header(7, "Computing the proposed migration against the FMC's current state")
    push_result = push_to_fmc(parsed_data, replicator, parsed_zone_map=zone_map,
                               target_nat_policy_uuid=nat_policy_uuid, target_acp_uuid=acp_uuid)
    if push_result is None:
        print("\nCould not compute a plan (FMC authentication failed above).")
        sys.exit(1)

    print_proposed_changes_summary(replicator, push_result)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H%M")
    os.makedirs("output", exist_ok=True)
    plan_json_path = f"output/migration_plan_{timestamp}.json"
    write_plan_json(plan_json_path, source_path=source_path, fmc_host=fmc_host,
                     domain_uuid=replicator.domain_uuid, device=device, zone_map=zone_map,
                     nat_policy_uuid=nat_policy_uuid, acp_uuid=acp_uuid, parsed_data=parsed_data,
                     push_result=push_result, replicator=replicator)

    print("\n" + "=" * 70)
    print("Plan complete. Nothing was written to the FMC.")
    print(f"  Proposed-changes report (human-readable): {push_result['report_path']}")
    print(f"  Plan file (for migrate_apply.py):          {plan_json_path}")
    print("\nReview the report above, then apply it with:")
    print(f"    python scripts/migrate_apply.py --plan {plan_json_path}")
    print("=" * 70)


if __name__ == "__main__":
    main()
