#!/usr/bin/env python3
"""
step1_migrate_network_objects.py -- Migrate ASA network objects (host / subnet / range / FQDN)
to Cisco FMC.

WHAT THIS SCRIPT DOES
    Reads an ASA configuration file, finds every `object network ...` definition, and creates
    the ones that don't already exist on the target FMC. Nothing else -- no groups, no services,
    no NAT rules. Run this first; every other category script assumes these objects already
    exist on the FMC before it runs.

WHAT "ALREADY EXISTS" MEANS HERE
    An object is recognized as already present -- and skipped, never recreated under a new name
    -- in two independent ways, so a re-run is always safe even with no memory of the last run:
      1. Same name AND same value as something already on the FMC (regardless of who created it).
      2. A different name, but the SAME value as something this exact toolkit already created in
         an earlier run (recognized by the "DTA_" name prefix + "Deployed_Through_API" description
         tag every object this toolkit creates carries).
    A name that matches an existing FMC object of a DIFFERENT value is never silently reused or
    overwritten -- it's created under a new, clearly-suffixed name instead, and reported loudly.

HOW TO RUN IT
    python step1_migrate_network_objects.py --source /path/to/asa_config.txt

    You'll be prompted for the target FMC hostname/IP, username, password (hidden as you type --
    never a command-line flag, never an environment variable), and batch size (objects per API
    call, default 10, up to 1000 -- Cisco FMC's own bulk-POST limit). After that, you'll see a
    preview of exactly what will be created/skipped/renamed, one top-level "proceed?" question,
    and then one more approval before each individual batch is actually sent.

RESUMING AFTER A BREAK
    Re-run the exact same command. This script keeps its own resumable state file under
    output/standalone_state_step1_migrate_network_objects_<source file>.json, written after every
    batch -- already-completed batches are skipped automatically, with no FMC contact. Even
    without that file (a different machine, a deleted file, weeks later), the value+fingerprint
    check above makes re-running the same command safe regardless.

EXIT CODES
    0  Nothing left to do, or everything that was attempted succeeded.
    1  The run stopped early (a batch failed, was rejected by FMC, or the operator declined) --
       re-run this same command to pick up where it left off.
"""
import os
import sys
import argparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fmc_toolkit as fmc  # noqa: E402


CATEGORY = "Network Objects"


def main():
    parser = argparse.ArgumentParser(
        description="Migrate ASA network objects (host/subnet/range/FQDN) to Cisco FMC.")
    parser.add_argument("--source", required=True,
                         help="Path to the ASA config file (a full running-config, or a "
                              "per-peer extract from extract_vpn_config.py -- both work).")
    args = parser.parse_args()

    fmc.step_header(1, "Parse source ASA configuration")
    print(f"  Reading: {args.source}")
    parsed_data = fmc.load_source(args.source)
    all_payloads = fmc.translate_network_objects_to_fmc(parsed_data)
    print(f"  Found {len(all_payloads)} network object(s) in the source file "
          f"(host/subnet/range/FQDN).")

    if not all_payloads:
        print("\nNothing to migrate -- no `object network` definitions were found in this file.")
        sys.exit(0)

    toolkit, fmc_host = fmc.connect_interactive(
        purpose="This run will create network objects on the target FMC once you approve each batch.")

    fmc.step_header(3, "Check what already exists on the FMC")
    toolkit.pre_fetch_existing_objects()
    to_create, skipped = fmc.classify_objects(toolkit, all_payloads, CATEGORY)
    renamed = [e for e in toolkit.log_summary[CATEGORY] if e["status"] == "RENAMED_DUE_TO_CONFLICT"]

    print(f"  {len(skipped)} already exist on {fmc_host} -- will be skipped, not recreated.")
    if renamed:
        print(f"  {len(renamed)} have a NAME already used by a DIFFERENT-valued FMC object -- "
              f"will be created under a new name instead (see the list below). Review these.")
        for e in renamed:
            print(f"    - '{e['name']}' -> will be created as '{e['fmc_name']}'")
    print(f"  {len(to_create)} will be created.")

    if not to_create:
        print("\nNothing to create -- every network object in this file already exists on the "
              "target FMC (matched by value, or by this toolkit's own earlier output).")
        fmc.print_run_summary(toolkit, [CATEGORY])
        sys.exit(0)

    state_path = fmc.state_path_for("step1_migrate_network_objects", args.source)
    state = fmc.load_state(state_path)
    prior_pushed = sum(1 for v in state.get("batches", {}).values() if v.get("status") == "PUSHED")
    if prior_pushed:
        print(f"\nResuming a previous run of this script against this exact source file: "
              f"{prior_pushed} batch(es) already recorded as pushed in {state_path} -- these "
              f"will be skipped automatically (no FMC contact) as the run reaches them below.")

    fmc.step_header(4, "Review and push")
    print(f"  About to create {len(to_create)} network object(s) on {fmc_host}, in batches of "
          f"up to {toolkit.batch_size}. You will be asked to approve each batch individually "
          f"before it is sent.")
    if not fmc.ask_yes_no(f"Proceed with creating {len(to_create)} network object(s) on {fmc_host}?",
                           default_no=True):
        print("\nNot proceeding. Nothing was sent.")
        fmc.print_run_summary(toolkit, [CATEGORY])
        sys.exit(0)

    persist_fn = fmc.make_persist_fn(state_path, state)
    dedup_check_fn = lambda p: toolkit.resolve_existing_by_fingerprint(*fmc._object_value_key(p))  # noqa: E731

    domain = toolkit.domain_uuid
    type_endpoint_map = {
        "Host": f"/api/fmc_config/v1/domain/{domain}/object/hosts",
        "Network": f"/api/fmc_config/v1/domain/{domain}/object/networks",
        "Range": f"/api/fmc_config/v1/domain/{domain}/object/ranges",
        "FQDN": f"/api/fmc_config/v1/domain/{domain}/object/fqdns",
    }
    fmc.post_objects_by_type(toolkit, to_create, type_endpoint_map, CATEGORY,
                              resume_state=state, persist_fn=persist_fn,
                              dedup_check_fn=dedup_check_fn, batch_json_dir="output")

    any_activity = fmc.print_run_summary(toolkit, [CATEGORY])
    if toolkit.apply_aborted:
        print(f"\nThis run stopped early -- re-run this exact same command to resume from where "
              f"it left off:\n  python {os.path.basename(__file__)} --source {args.source}")
        sys.exit(1)
    if not any_activity:
        sys.exit(0)
    print("\nDone. Run step7_validate_migration.py to independently confirm nothing was missed.")
    sys.exit(0)


if __name__ == "__main__":
    main()
