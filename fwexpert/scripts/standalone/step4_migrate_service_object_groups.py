#!/usr/bin/env python3
"""
step4_migrate_service_object_groups.py -- Migrate ASA service object-groups to Cisco FMC.

WHAT THIS SCRIPT DOES
    Reads an ASA configuration file, finds every `object-group service ...` definition, and
    creates the ones that don't already exist on the target FMC. Run step3_migrate_service_objects.py
    FIRST -- most groups reference objects step3 creates, and this script checks the live FMC
    (not just this run's own memory) to confirm each member actually exists before building the
    group around it.

SYNTHESIZED SERVICE OBJECTS
    ASA lets a service group contain INLINE literal members (`port-object eq 8000`,
    `service-object tcp destination eq 8000`) with no named `object service` behind them
    anywhere in the source file. FMC has no equivalent -- every group member must reference a
    real, separately-created object. This script creates one small, named service object for
    each such literal automatically, BEFORE building the group around it. These are tracked and
    reported under their own "Synthesized Service Objects" category -- deliberately kept separate
    from step3's normal output, so a synthesized object (created here, on the fly, with no
    corresponding `object service` line in your source file) is never confused with one step3
    created from an actual object definition.

    A handful of ASA constructs genuinely have no FMC equivalent at all (a source-port-only
    clause, for example) -- these are named explicitly and the affected group is still created,
    but with fewer members than the source config. Never silent: see the warnings printed before
    anything is sent, and review them.

MISSING MEMBERS ARE NEVER SILENTLY DROPPED
    Same as step2_migrate_network_object_groups.py -- a group referencing a member that genuinely
    can't be found on the FMC (and isn't being created in this same run) is named explicitly,
    along with the exact missing member, and that ONE group is excluded from this run rather than
    built incomplete. Everything else still migrates normally.

HOW TO RUN IT
    python step4_migrate_service_object_groups.py --source /path/to/asa_config.txt

RESUMING AFTER A BREAK
    Re-run the exact same command. See step1_migrate_network_objects.py's docstring for the full
    explanation of the resumable-state-file + value/fingerprint-safety-net mechanism. This script
    keeps TWO state files (synthesized-object creation and group creation are tracked
    separately): output/standalone_state_step4_migrate_service_object_groups_synth_objects_<source>.json
    and output/standalone_state_step4_migrate_service_object_groups_<source>.json.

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


SYNTH_CATEGORY = "Synthesized Service Objects"
GROUP_CATEGORY = "Service Groups"

SERVICE_TYPE_ENDPOINT_SUFFIX = {
    # STANDALONE FIX: "tcpportobjects"/"udpportobjects" are not real FMC endpoints (confirmed
    # live, both 404) -- TCP and UDP ports are both "ProtocolPortObject" on FMC, see
    # fmc_toolkit.py's translate_service_objects_to_fmc()/_resolve_fmc_service_type().
    "ICMPV4Object": "icmpv4objects",
    "ICMPV6Object": "icmpv6objects",
    "ProtocolPortObject": "protocolportobjects",
}


def main():
    parser = argparse.ArgumentParser(
        description="Migrate ASA service object-groups to Cisco FMC.")
    parser.add_argument("--source", required=True,
                         help="Path to the ASA config file (same file you used for step3).")
    args = parser.parse_args()

    fmc.step_header(1, "Parse source ASA configuration")
    print(f"  Reading: {args.source}")
    parsed_data = fmc.load_source(args.source)

    original_service_object_names = set(parsed_data.get("service_objects", {}).keys())
    unresolved = fmc.expand_literal_service_group_members(parsed_data)
    if unresolved:
        print(f"\n  {len(unresolved)} inline group member(s) across "
              f"{len({g for g, _ in unresolved})} group(s) have NO FMC equivalent at all and will "
              f"NOT be migrated (the group is still created, with fewer members than the source "
              f"config):")
        for group_name, item in unresolved:
            print(f"    - '{group_name}': {item}")

    group_payloads = fmc.translate_service_groups_to_fmc(parsed_data)
    print(f"\n  Found {len(group_payloads)} service object-group(s) in the source file.")

    if not group_payloads:
        print("\nNothing to migrate -- no `object-group service` definitions were found in this file.")
        sys.exit(0)

    synthesized_names = set(parsed_data.get("service_objects", {}).keys()) - original_service_object_names
    if synthesized_names:
        print(f"  {len(synthesized_names)} inline literal member(s) have no named object behind "
              f"them and will be synthesized as new service objects: {sorted(synthesized_names)}")

    toolkit, fmc_host = fmc.connect_interactive(
        purpose="This run will create service object-groups (and any synthesized service objects "
                "they need) on the target FMC once you approve each batch.")
    toolkit.pre_fetch_existing_objects()

    domain = toolkit.domain_uuid
    type_endpoint_map = {
        t: f"/api/fmc_config/v1/domain/{domain}/object/{suffix}"
        for t, suffix in SERVICE_TYPE_ENDPOINT_SUFFIX.items()
    }

    # ---- Phase A: synthesized service objects (must exist before any group references them) ----
    if synthesized_names:
        fmc.step_header(3, "Create synthesized service objects (inline group members with no named object)")
        synth_source = {"service_objects": {n: parsed_data["service_objects"][n] for n in synthesized_names}}
        synth_payloads = fmc.translate_service_objects_to_fmc(synth_source)
        to_create_synth, skipped_synth = fmc.classify_objects(toolkit, synth_payloads, SYNTH_CATEGORY)
        print(f"  {len(skipped_synth)} already exist on {fmc_host} -- will be skipped.")
        print(f"  {len(to_create_synth)} will be created.")

        if to_create_synth:
            synth_state_path = fmc.state_path_for(
                "step4_migrate_service_object_groups_synth_objects", args.source)
            synth_state = fmc.load_state(synth_state_path)
            prior_pushed = sum(1 for v in synth_state.get("batches", {}).values() if v.get("status") == "PUSHED")
            if prior_pushed:
                print(f"  Resuming: {prior_pushed} synthesized-object batch(es) already recorded "
                      f"as pushed in {synth_state_path}.")

            if not fmc.ask_yes_no(f"Proceed with creating {len(to_create_synth)} synthesized service "
                                   f"object(s) on {fmc_host}?", default_no=True):
                print("\nNot proceeding. Nothing was sent.")
                fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, GROUP_CATEGORY])
                sys.exit(0)

            synth_persist_fn = fmc.make_persist_fn(synth_state_path, synth_state)
            synth_dedup_fn = lambda p: toolkit.resolve_existing_by_fingerprint(*fmc._object_value_key(p))  # noqa: E731
            fmc.post_objects_by_type(toolkit, to_create_synth, type_endpoint_map, SYNTH_CATEGORY,
                                      resume_state=synth_state, persist_fn=synth_persist_fn,
                                      dedup_check_fn=synth_dedup_fn, batch_json_dir="output")

            if toolkit.apply_aborted:
                fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, GROUP_CATEGORY])
                print(f"\nThis run stopped early while creating synthesized service objects -- "
                      f"re-run this exact same command to resume:\n  python "
                      f"{os.path.basename(__file__)} --source {args.source}")
                sys.exit(1)

    # ---- Phase B: the service groups themselves ----
    fmc.step_header(4, "Check that every group's members already exist on the FMC")

    leaf_names, nested_names = set(), set()
    for p in group_payloads:
        for o in (p.get("objects") or []):
            if o.get("type") == "PortObjectGroup":
                nested_names.add(o.get("name"))
            else:
                leaf_names.add(o.get("name"))

    missing_leaf = fmc.resolve_object_references(toolkit, parsed_data, leaf_names, kinds=("service",))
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
            toolkit.log_summary[GROUP_CATEGORY].append({
                "status": "BLOCKED_MISSING_MEMBER", "name": group_name, "fmc_name": None,
                "type": "PortObjectGroup", "uuid": None,
                "detail": f"Not built -- missing member object(s) not found on {fmc_host}: "
                          f"{missing_members}. Run step3_migrate_service_objects.py (or check "
                          f"the source file) and re-run this script.",
            })
        print("  Fix the above (usually: run step3 first) and re-run this script to pick these up.")

    buildable = [p for p in group_payloads if p.get("name") not in blocked]
    if not buildable:
        print("\nNothing left to build -- every group was either already present or blocked above.")
        fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, GROUP_CATEGORY])
        sys.exit(1 if blocked else 0)

    fmc.step_header(5, "Check what already exists on the FMC")
    to_create, skipped = fmc.classify_groups(toolkit, buildable, GROUP_CATEGORY, "PortObjectGroup")
    renamed = [e for e in toolkit.log_summary[GROUP_CATEGORY] if e["status"] == "RENAMED_DUE_TO_CONFLICT"]

    print(f"  {len(skipped)} already exist on {fmc_host} -- will be skipped, not recreated.")
    if renamed:
        print(f"  {len(renamed)} have a NAME already used by a DIFFERENT-membership FMC group -- "
              f"will be created under a new name instead. Review these:")
        for e in renamed:
            print(f"    - '{e['name']}' -> will be created as '{e['fmc_name']}'")
    print(f"  {len(to_create)} will be created.")

    if not to_create:
        print("\nNothing to create -- every buildable group already exists on the target FMC.")
        fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, GROUP_CATEGORY])
        sys.exit(1 if blocked else 0)

    state_path = fmc.state_path_for("step4_migrate_service_object_groups", args.source)
    state = fmc.load_state(state_path)
    prior_pushed = sum(1 for v in state.get("batches", {}).values() if v.get("status") == "PUSHED")
    if prior_pushed:
        print(f"\nResuming a previous run of this script against this exact source file: "
              f"{prior_pushed} batch(es) already recorded as pushed in {state_path} -- these "
              f"will be skipped automatically (no FMC contact) as the run reaches them below.")

    fmc.step_header(6, "Review and push")
    print(f"  About to create {len(to_create)} service group(s) on {fmc_host}, in batches of up "
          f"to {toolkit.batch_size} (nested-group dependencies are posted in the correct order "
          f"automatically). You will be asked to approve each batch individually before it is sent.")
    if not fmc.ask_yes_no(f"Proceed with creating {len(to_create)} service group(s) on {fmc_host}?",
                           default_no=True):
        print("\nNot proceeding. Nothing was sent.")
        fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, GROUP_CATEGORY])
        sys.exit(1 if blocked else 0)

    persist_fn = fmc.make_persist_fn(state_path, state)
    # See step2_migrate_network_object_groups.py's matching comment -- by this point
    # _resolve_group_object_ids() has already rewritten "objects" entries to id-based, so the
    # signature is built directly from the payload's own real ids (id-based, not name-based, since
    # every member this toolkit created is DTA_-renamed on FMC).
    dedup_check_fn = lambda p: toolkit.resolve_existing_group_by_fingerprint(  # noqa: E731
        p.get("type"), fmc._group_payload_signature_from_ids(p))

    endpoint_path = f"/api/fmc_config/v1/domain/{domain}/object/portobjectgroups"
    fmc._post_groups_in_dependency_order(toolkit, to_create, endpoint_path, GROUP_CATEGORY, "PortObjectGroup",
                                          resume_state=state, persist_fn=persist_fn,
                                          dedup_check_fn=dedup_check_fn, batch_json_dir="output")

    any_activity = fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, GROUP_CATEGORY])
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
