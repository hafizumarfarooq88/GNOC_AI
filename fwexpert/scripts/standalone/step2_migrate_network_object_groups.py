#!/usr/bin/env python3
"""
step2_migrate_network_object_groups.py -- Migrate ASA network object-groups to Cisco FMC.

WHAT THIS SCRIPT DOES
    Reads an ASA configuration file, finds every `object-group network ...` definition, and
    creates the ones that don't already exist on the target FMC. Run step1_migrate_network_objects.py
    FIRST -- every group here references objects step1 creates, and this script checks the live
    FMC (not just this run's own memory) to confirm each member actually exists before building
    the group around it.

WHAT "ALREADY EXISTS" MEANS HERE
    A group is recognized as already present -- and skipped, never recreated -- in two independent
    ways, so a re-run is always safe:
      1. Same name AND identical membership (the full member set, not a partial match) as
         something already on the FMC.
      2. A different name, but the SAME full membership as a group this exact toolkit already
         created in an earlier run (recognized by the "DTA_"/"Deployed_Through_API" tag).
    A name that matches an existing FMC group with DIFFERENT membership is never silently reused
    or overwritten -- it's created under a new, clearly-suffixed name instead, reported loudly.

MISSING MEMBERS ARE NEVER SILENTLY DROPPED
    Before building anything, every member object a group references is checked against the live
    FMC (by exact name, and by this toolkit's own value+fingerprint match for something created
    under a different name in an earlier step1 run). Any group with a member that genuinely can't
    be found is named explicitly, along with the exact missing member -- and that ONE group is
    excluded from this run entirely, rather than being created with a member silently missing.
    Everything else still gets migrated normally. Run step1, then re-run this script, to pick up
    anything that was blocked this way.

HOW TO RUN IT
    python step2_migrate_network_object_groups.py --source /path/to/asa_config.txt

RESUMING AFTER A BREAK
    Re-run the exact same command. See step1_migrate_network_objects.py's docstring -- the same
    resumable-state-file + value/fingerprint-safety-net mechanism applies here, under its own
    state file (output/standalone_state_step2_migrate_network_object_groups_<source file>.json).

EXIT CODES
    0  Nothing left to do, or everything that was attempted succeeded, with nothing blocked.
    1  The run stopped early, or at least one group was blocked on a missing member -- re-run
       this same command (after fixing the underlying gap) to pick up where it left off.
"""
import os
import sys
import argparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fmc_toolkit as fmc  # noqa: E402


CATEGORY = "Network Groups"


def main():
    parser = argparse.ArgumentParser(
        description="Migrate ASA network object-groups to Cisco FMC.")
    parser.add_argument("--source", required=True,
                         help="Path to the ASA config file (same file you used for step1).")
    args = parser.parse_args()

    fmc.step_header(1, "Parse source ASA configuration")
    print(f"  Reading: {args.source}")
    parsed_data = fmc.load_source(args.source)
    group_payloads = fmc.translate_network_groups_to_fmc(parsed_data)
    print(f"  Found {len(group_payloads)} network object-group(s) in the source file.")

    if not group_payloads:
        print("\nNothing to migrate -- no `object-group network` definitions were found in this file.")
        sys.exit(0)

    toolkit, fmc_host = fmc.connect_interactive(
        purpose="This run will create network object-groups on the target FMC once you approve each batch.")

    fmc.step_header(3, "Check that every group's members already exist on the FMC")
    toolkit.pre_fetch_existing_objects()

    leaf_names = set()
    nested_names = set()
    for p in group_payloads:
        for o in (p.get("objects") or []):
            if o.get("type") == "NetworkGroup":
                nested_names.add(o.get("name"))
            else:
                leaf_names.add(o.get("name"))

    missing_leaf = fmc.resolve_object_references(toolkit, parsed_data, leaf_names, kinds=("network",))
    group_names_this_run = {p.get("name") for p in group_payloads}
    missing_nested = {n for n in nested_names
                       if n not in toolkit.uuid_map and n not in group_names_this_run}
    all_missing = missing_leaf | missing_nested

    blocked = fmc.find_groups_with_missing_members(group_payloads, all_missing)
    if blocked:
        print(f"\n  {len(blocked)} group(s) reference a member that could not be found on "
              f"{fmc_host} (and isn't being created in this same run) -- these will be SKIPPED, "
              f"not built incomplete:")
        for group_name, missing_members in blocked.items():
            print(f"    - '{group_name}': missing {missing_members}")
            toolkit.log_summary[CATEGORY].append({
                "status": "BLOCKED_MISSING_MEMBER", "name": group_name, "fmc_name": None,
                "type": "NetworkGroup", "uuid": None,
                "detail": f"Not built -- missing member object(s) not found on {fmc_host}: "
                          f"{missing_members}. Run step1_migrate_network_objects.py (or check "
                          f"the source file) and re-run this script.",
            })
        print("  Fix the above (usually: run step1 first) and re-run this script to pick these up.")

    buildable = [p for p in group_payloads if p.get("name") not in blocked]
    if not buildable:
        print("\nNothing left to build -- every group was either already present or blocked above.")
        fmc.print_run_summary(toolkit, [CATEGORY])
        sys.exit(1 if blocked else 0)

    fmc.step_header(4, "Check what already exists on the FMC")
    to_create, skipped = fmc.classify_groups(toolkit, buildable, CATEGORY, "NetworkGroup")
    renamed = [e for e in toolkit.log_summary[CATEGORY] if e["status"] == "RENAMED_DUE_TO_CONFLICT"]

    print(f"  {len(skipped)} already exist on {fmc_host} -- will be skipped, not recreated.")
    if renamed:
        print(f"  {len(renamed)} have a NAME already used by a DIFFERENT-membership FMC group -- "
              f"will be created under a new name instead. Review these:")
        for e in renamed:
            print(f"    - '{e['name']}' -> will be created as '{e['fmc_name']}'")
    print(f"  {len(to_create)} will be created.")

    if not to_create:
        print("\nNothing to create -- every buildable group already exists on the target FMC.")
        fmc.print_run_summary(toolkit, [CATEGORY])
        sys.exit(1 if blocked else 0)

    state_path = fmc.state_path_for("step2_migrate_network_object_groups", args.source)
    state = fmc.load_state(state_path)
    prior_pushed = sum(1 for v in state.get("batches", {}).values() if v.get("status") == "PUSHED")
    if prior_pushed:
        print(f"\nResuming a previous run of this script against this exact source file: "
              f"{prior_pushed} batch(es) already recorded as pushed in {state_path} -- these "
              f"will be skipped automatically (no FMC contact) as the run reaches them below.")

    fmc.step_header(5, "Review and push")
    print(f"  About to create {len(to_create)} network group(s) on {fmc_host}, in batches of up "
          f"to {toolkit.batch_size} (nested-group dependencies are posted in the correct order "
          f"automatically). You will be asked to approve each batch individually before it is sent.")
    if not fmc.ask_yes_no(f"Proceed with creating {len(to_create)} network group(s) on {fmc_host}?",
                           default_no=True):
        print("\nNot proceeding. Nothing was sent.")
        fmc.print_run_summary(toolkit, [CATEGORY])
        sys.exit(1 if blocked else 0)

    persist_fn = fmc.make_persist_fn(state_path, state)
    # By the time this fires (inside _post_groups_in_dependency_order()'s per-layer
    # post_objects_bulk() call), _resolve_group_object_ids() has already rewritten "objects"
    # entries from name-based to id-based -- so the signature can be built directly from the
    # payload's own (real) ids, no separate name->id lookup needed. See
    # _group_payload_signature_from_ids()'s docstring for why this must be id-based rather than
    # name-based: every member this toolkit itself created is DTA_-renamed, so a name-based
    # signature would never recognize this exact group as already-migrated on a resumed run.
    dedup_check_fn = lambda p: toolkit.resolve_existing_group_by_fingerprint(  # noqa: E731
        p.get("type"), fmc._group_payload_signature_from_ids(p))

    domain = toolkit.domain_uuid
    endpoint_path = f"/api/fmc_config/v1/domain/{domain}/object/networkgroups"
    fmc._post_groups_in_dependency_order(toolkit, to_create, endpoint_path, CATEGORY, "NetworkGroup",
                                          resume_state=state, persist_fn=persist_fn,
                                          dedup_check_fn=dedup_check_fn, batch_json_dir="output")

    any_activity = fmc.print_run_summary(toolkit, [CATEGORY])
    if toolkit.apply_aborted:
        print(f"\nThis run stopped early -- re-run this exact same command to resume from where "
              f"it left off:\n  python {os.path.basename(__file__)} --source {args.source}")
        sys.exit(1)
    if blocked:
        print(f"\n{len(blocked)} group(s) were blocked on a missing member -- see above. Fix and "
              f"re-run this same command.")
        sys.exit(1)
    if not any_activity:
        sys.exit(0)
    print("\nDone. Run step7_validate_migration.py to independently confirm nothing was missed.")
    sys.exit(0)


if __name__ == "__main__":
    main()
