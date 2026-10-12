#!/usr/bin/env python3
"""
step3_migrate_service_objects.py -- Migrate ASA service objects (TCP/UDP ports, ICMP types,
other IP protocols) to Cisco FMC.

WHAT THIS SCRIPT DOES
    Reads an ASA configuration file, finds every `object service ...` definition, and creates
    the ones that don't already exist on the target FMC. Nothing else -- no groups, no NAT rules.
    Independent of step1/step2 (network objects/groups); it's fine to run this before, after, or
    interleaved with those.

WHAT DOESN'T MIGRATE, ON PURPOSE
    A standalone `object service` using protocol `tcp-udp` (as opposed to plain `tcp` or `udp`)
    has no single FMC object equivalent -- FMC would need two separate objects (one TCP, one UDP)
    and every reference to the one ASA name would need to fan out to both, which this tool's
    simple name-to-one-object mapping doesn't support. These are skipped with a clear warning at
    parse time rather than guessed at silently; split them into separate TCP/UDP objects in the
    source config if they're actually needed. (Inside a service object-GROUP, the same tcp-udp
    case IS handled correctly by step4 -- it fans out to two group members automatically.)

WHAT "ALREADY EXISTS" MEANS HERE
    Same value+fingerprint recognition as step1_migrate_network_objects.py -- see that script's
    docstring for the full explanation. Applies identically here, just for TCP/UDP ports, ICMP
    types, and protocol objects instead of hosts/networks.

HOW TO RUN IT
    python step3_migrate_service_objects.py --source /path/to/asa_config.txt

RESUMING AFTER A BREAK
    Re-run the exact same command -- see step1_migrate_network_objects.py's docstring for the
    full explanation of the resumable-state-file + value/fingerprint-safety-net mechanism. This
    script's state file is output/standalone_state_step3_migrate_service_objects_<source file>.json,
    completely separate from every other category's.

EXIT CODES
    0  Nothing left to do, or everything that was attempted succeeded.
    1  The run stopped early -- re-run this same command to pick up where it left off.
"""
import os
import sys
import argparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fmc_toolkit as fmc  # noqa: E402


CATEGORY = "Service Objects"


def main():
    parser = argparse.ArgumentParser(
        description="Migrate ASA service objects (TCP/UDP/ICMP/protocol) to Cisco FMC.")
    parser.add_argument("--source", required=True,
                         help="Path to the ASA config file (a full running-config, or a "
                              "per-peer extract from extract_vpn_config.py -- both work).")
    args = parser.parse_args()

    fmc.step_header(1, "Parse source ASA configuration")
    print(f"  Reading: {args.source}")
    parsed_data = fmc.load_source(args.source)
    all_payloads = fmc.translate_service_objects_to_fmc(parsed_data)
    total_source_objects = len(parsed_data.get("service_objects", {}))
    print(f"  Found {total_source_objects} service object(s) in the source file; "
          f"{len(all_payloads)} translate to a single FMC object "
          f"(see this script's docstring for what's skipped, and why).")

    if not all_payloads:
        print("\nNothing to migrate -- no migratable `object service` definitions were found in "
              "this file.")
        sys.exit(0)

    toolkit, fmc_host = fmc.connect_interactive(
        purpose="This run will create service objects on the target FMC once you approve each batch.")

    fmc.step_header(3, "Check what already exists on the FMC")
    toolkit.pre_fetch_existing_objects()
    to_create, skipped = fmc.classify_objects(toolkit, all_payloads, CATEGORY)
    renamed = [e for e in toolkit.log_summary[CATEGORY] if e["status"] == "RENAMED_DUE_TO_CONFLICT"]

    print(f"  {len(skipped)} already exist on {fmc_host} -- will be skipped, not recreated.")
    if renamed:
        print(f"  {len(renamed)} have a NAME already used by a DIFFERENT-valued FMC object -- "
              f"will be created under a new name instead. Review these:")
        for e in renamed:
            print(f"    - '{e['name']}' -> will be created as '{e['fmc_name']}'")
    print(f"  {len(to_create)} will be created.")

    if not to_create:
        print("\nNothing to create -- every service object in this file already exists on the "
              "target FMC (matched by value, or by this toolkit's own earlier output).")
        fmc.print_run_summary(toolkit, [CATEGORY])
        sys.exit(0)

    state_path = fmc.state_path_for("step3_migrate_service_objects", args.source)
    state = fmc.load_state(state_path)
    prior_pushed = sum(1 for v in state.get("batches", {}).values() if v.get("status") == "PUSHED")
    if prior_pushed:
        print(f"\nResuming a previous run of this script against this exact source file: "
              f"{prior_pushed} batch(es) already recorded as pushed in {state_path} -- these "
              f"will be skipped automatically (no FMC contact) as the run reaches them below.")

    fmc.step_header(4, "Review and push")
    print(f"  About to create {len(to_create)} service object(s) on {fmc_host}, in batches of "
          f"up to {toolkit.batch_size}. You will be asked to approve each batch individually "
          f"before it is sent.")
    if not fmc.ask_yes_no(f"Proceed with creating {len(to_create)} service object(s) on {fmc_host}?",
                           default_no=True):
        print("\nNot proceeding. Nothing was sent.")
        fmc.print_run_summary(toolkit, [CATEGORY])
        sys.exit(0)

    persist_fn = fmc.make_persist_fn(state_path, state)
    dedup_check_fn = lambda p: toolkit.resolve_existing_by_fingerprint(*fmc._object_value_key(p))  # noqa: E731

    domain = toolkit.domain_uuid
    # STANDALONE FIX: "tcpportobjects"/"udpportobjects" are not real FMC endpoints (confirmed
    # live, both 404) -- TCP and UDP ports are both "ProtocolPortObject" on FMC, see
    # fmc_toolkit.py's translate_service_objects_to_fmc()/_resolve_fmc_service_type().
    type_endpoint_map = {
        "ICMPV4Object": f"/api/fmc_config/v1/domain/{domain}/object/icmpv4objects",
        "ICMPV6Object": f"/api/fmc_config/v1/domain/{domain}/object/icmpv6objects",
        "ProtocolPortObject": f"/api/fmc_config/v1/domain/{domain}/object/protocolportobjects",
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
