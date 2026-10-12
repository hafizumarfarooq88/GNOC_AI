#!/usr/bin/env python3
"""
migrate_wizard.py — Guided ASA -> FMC migration wizard. No JSON files, no command-line flags,
no UUIDs to copy/paste.

If you don't want to write a --zone-map JSON file or remember replicate_config.py's flags, run
this instead. It asks plain yes/no or pick-a-number questions, connects to your FMC to show you
the *actual* security zones / NAT policy / Access Control Policy to choose from (so there's
nothing to type incorrectly), always runs a safe dry-run first and shows you what it found, and
only writes anything to the FMC after you type an explicit confirmation.

This is a thin interactive layer over replicate_config.py's push_to_fmc() — the same, tested
migration engine used by the plain CLI tool. It does not reimplement any of the parsing/
translation logic.

How to run it:
    python scripts/migrate_wizard.py

On Windows, you can also just double-click run_migration_wizard.bat in the project folder.
"""
import os
import sys
import copy
import getpass
import argparse

sys.path.append(os.path.dirname(__file__))

from parse_cisco_config import CiscoConfigParser
from reconcile_migration import reconcile
from replicate_config import FMCReplicator, push_to_fmc


def ask(prompt, default=None):
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        val = ""
    return val or default


def ask_yes_no(prompt, default_no=True):
    hint = "y/N" if default_no else "Y/n"
    try:
        val = input(f"{prompt} ({hint}): ").strip().lower()
    except EOFError:
        val = ""
    if not val:
        return not default_no
    return val in ("y", "yes")


def pick_from_list(label, items, name_key="name"):
    """Show a numbered list and return the chosen item (a dict), or None if skipped/empty."""
    if not items:
        print(f"  (No {label} available to choose from.)")
        return None
    print(f"\n  Available {label}:")
    for i, item in enumerate(items, 1):
        print(f"    {i}. {item.get(name_key)}")
    while True:
        choice = input(f"  Pick a number (or press Enter to skip): ").strip()
        if not choice:
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(items):
            return items[int(choice) - 1]
        print("  Please type a number from the list above, or press Enter to skip.")


def step_header(n, title):
    print("\n" + "=" * 70)
    print(f"STEP {n}: {title}")
    print("=" * 70)


def summarize_log(log_summary):
    any_activity = False
    for cat, items in log_summary.items():
        created = sum(1 for x in items if x["status"] == "CREATED")
        skipped = sum(1 for x in items if x["status"] == "SKIPPED")
        failed = sum(1 for x in items if x["status"] == "FAILED")
        not_attempted = sum(1 for x in items if x["status"] == "NOT_ATTEMPTED")
        if created or skipped or failed or not_attempted:
            any_activity = True
            line = f"  {cat}: {created} to create, {skipped} already exist on FMC, {failed} failed"
            if not_attempted:
                line += f", {not_attempted} not sent (stopped early)"
            print(line)
    if not any_activity:
        print("  Nothing to migrate (no objects/groups/NAT rules were found, or a target NAT/ACP policy wasn't selected).")


def choose_source_file():
    step_header(1, "Choose the source ASA configuration file")
    input_dir = os.path.join(os.path.dirname(__file__), "..", "input")
    candidates = []
    if os.path.isdir(input_dir):
        candidates = sorted(f for f in os.listdir(input_dir) if f.lower().endswith(".txt"))

    source_path = None
    if candidates:
        print("Found these files in the input/ folder:")
        for i, f in enumerate(candidates, 1):
            print(f"  {i}. {f}")
        choice = ask("Type a number to pick one, or paste a full path to a different file")
        if choice and choice.isdigit() and 1 <= int(choice) <= len(candidates):
            source_path = os.path.join(input_dir, candidates[int(choice) - 1])
        elif choice:
            source_path = choice
    if not source_path:
        source_path = ask("Enter the full path to your ASA running-config text file")

    if not source_path or not os.path.isfile(source_path):
        print(f"\nCould not find that file: {source_path}")
        sys.exit(1)
    print(f"Using: {source_path}")
    return source_path


def run_reconciliation(source_path):
    step_header(2, "Checking the config translates cleanly (nothing contacts any FMC yet)")
    report_lines, ok = reconcile(source_path)
    print("\n".join(report_lines[-14:]))
    if ok:
        print("\nLooks good — every object/group/NAT rule in the source file was accounted for.")
    else:
        print("\nThe check above found discrepancies.")
        if not ask_yes_no("Continue anyway?", default_no=True):
            print("Stopping here. Fix the issues above (or ask for help) and re-run the wizard.")
            sys.exit(1)


def connect_to_fmc(dry_run=False, plan_mode=False, batch_size=10):
    """Connect to the target FMC and authenticate.

    dry_run/plan_mode default to the normal wizard behavior (a real, live connection). Pass
    dry_run=True, plan_mode=True (see migrate_plan.py) to get a connection that performs real,
    read-only calls -- authenticate, pre-fetch, lookups -- but never writes anything; used by the
    plan step of the plan/apply workflow so it can compute proposed renames against the FMC's
    actual current state without risking any change to it.

    When dry_run is False (the real, live connection used by run_live_push()), every
    object/object-group/NAT rule this tool creates through it is pushed in batches of at most
    batch_size (company policy cap of 10) -- run_live_push() computes the exact batches first
    (toggling this same connection into a read-only plan pass), shows each one to the operator,
    and requires an explicit approval BEFORE it is sent, never after -- see
    FMCReplicator.apply_push_batches().
    """
    step_header(3, "Connect to the target FMC")
    fmc_host = ask("FMC hostname or IP address")
    fmc_user = ask("FMC username")
    fmc_pass = getpass.getpass("FMC password (hidden as you type): ")
    insecure = ask_yes_no("Does this FMC use a self-signed certificate? (lab FMCs usually do)", default_no=False)

    replicator = FMCReplicator(host=fmc_host, username=fmc_user, password=fmc_pass,
                                dry_run=dry_run, plan_mode=plan_mode, verify=(not insecure),
                                batch_size=batch_size, confirm_batches=(not dry_run))
    try:
        authed = replicator.authenticate()
    except Exception as e:
        print(f"\nCould not reach or authenticate to that FMC: {e}")
        sys.exit(1)
    if not authed:
        print("\nAuthentication failed. Double-check the hostname, username, and password and try again.")
        sys.exit(1)
    print(f"Connected. (Domain UUID: {replicator.domain_uuid})")
    try:
        replicator.fmc_version = replicator.get_fmc_version()
    except Exception:
        pass
    return replicator, fmc_host, fmc_user, fmc_pass


def _device_display_label(item):
    if item.get("_kind") == "hapair":
        return f"{item.get('name')} (HA Pair)"
    return f"{item.get('name')} (Standalone Device)"


def choose_target_device(replicator):
    """Ask which FTD device (or HA pair) this migration run targets, when the FMC manages more
    than one. This matters because a single FMC commonly manages many device/HA-pair targets,
    each potentially with its own ASA source config being migrated separately -- picking the
    wrong one means NAT rules could reference the wrong device's interfaces/zones or the chosen
    policy could be assigned to a completely different device than intended.

    Auto-selects (no prompt) when there's exactly one candidate, and skips entirely (device=None,
    no filtering downstream) when none can be listed at all, so this never blocks a single-device
    lab FMC.
    """
    step_header(4, "Choose the target FTD device (or HA pair)")
    try:
        devices = replicator.get_all_items(f"/api/fmc_config/v1/domain/{replicator.domain_uuid}/devices/devicerecords")
    except Exception:
        devices = []
    try:
        ha_pairs = replicator.get_all_items(f"/api/fmc_config/v1/domain/{replicator.domain_uuid}/devicehapairs/ftddevicehapairs")
    except Exception:
        ha_pairs = []

    # An HA pair's two member devices are managed as the pair, not individually -- exclude any
    # devicerecord id that's referenced as a primary/secondary member of an HA pair from the
    # standalone device list, so it isn't offered twice.
    ha_member_ids = set()
    for p in ha_pairs:
        for key in ("primary", "secondary"):
            ref = p.get(key) or {}
            if ref.get("id"):
                ha_member_ids.add(ref["id"])

    candidates = []
    for p in ha_pairs:
        member_ids = [r["id"] for r in (p.get("primary"), p.get("secondary")) if r and r.get("id")]
        candidates.append({"name": p.get("name"), "id": p.get("id"), "_kind": "hapair", "_device_ids": member_ids})
    for d in devices:
        if d.get("id") in ha_member_ids:
            continue
        candidates.append({"name": d.get("name"), "id": d.get("id"), "_kind": "device", "_device_ids": [d.get("id")]})

    if not candidates:
        print("  No managed devices were found on this FMC (or the lookup failed) — continuing "
              "without device-specific interface/zone filtering.")
        return None
    if len(candidates) == 1:
        chosen = candidates[0]
        print(f"  Only one managed device/HA pair found on this FMC — using it: {_device_display_label(chosen)}")
        return chosen

    print("\n  This FMC manages more than one device/HA pair. Pick the one this migration is for")
    print("  (used to scope the zone choices in the next step to that device's actual interfaces,")
    print("  and to check the NAT/ACP policy you pick is actually assigned to it):")
    display_items = [dict(c, name=_device_display_label(c)) for c in candidates]
    chosen = pick_from_list("devices/HA pairs", display_items)
    if not chosen:
        print("  No device selected — continuing without device-specific interface/zone filtering.")
    return chosen


def fetch_device_zone_usage(replicator, device):
    """Best-effort: return the set of FMC security zone names actually assigned to an interface
    on the given device (or an HA pair's member devices), to narrow the zone-mapping picklist
    down to zones that are real candidates for THIS device instead of every zone in the domain.
    Returns None (meaning "couldn't determine, don't filter") if nothing could be fetched.
    """
    if not device:
        return None
    device_ids = device.get("_device_ids") or ([device["id"]] if device.get("id") else [])
    zone_names = set()
    for dev_id in device_ids:
        for endpoint in ("physicalinterfaces", "subinterfaces", "etherchannelinterfaces", "vlaninterfaces"):
            try:
                items = replicator.get_all_items(
                    f"/api/fmc_config/v1/domain/{replicator.domain_uuid}/devices/devicerecords/{dev_id}/{endpoint}")
            except Exception:
                continue
            for it in items:
                zone = it.get("securityZone") or {}
                if zone.get("name"):
                    zone_names.add(zone["name"])
        if zone_names:
            break  # primary device answered; an HA pair's secondary mirrors its zone usage
    return zone_names or None


def build_zone_map(replicator, parsed_data, device=None):
    step_header(5, "Map ASA interfaces to FMC security zones (required before any NAT rule is created)")
    # Every interface referenced by EITHER NAT rule type -- Object NAT (Auto-NAT) rules carry
    # their own src_interface/dst_interface too, and were previously missed here entirely because
    # this only scanned twice_nat, silently leaving Object NAT rules with no zone restriction even
    # when a --zone-map-equivalent mapping existed for the same ASA interface used by a Twice NAT
    # rule elsewhere in the same config.
    interfaces = sorted({
        n.get(k)
        for rule_list in (parsed_data.get("twice_nat", []), parsed_data.get("object_nat", []))
        for n in rule_list
        for k in ("src_interface", "dst_interface")
        if n.get(k) and n.get(k).lower() != "any"
    })
    if not interfaces:
        print("No interfaces referenced by NAT rules were found in the source config — skipping.")
        return {}, []

    try:
        zones = replicator.get_all_items(f"/api/fmc_config/v1/domain/{replicator.domain_uuid}/object/securityzones")
    except Exception as e:
        print(f"Could not fetch security zones from the FMC ({e}) — NAT rules will be created with no zone restriction.")
        return {}, []

    if not zones:
        print("No security zones were found on this FMC — NAT rules will be created with no zone restriction.")
        return {}, []

    device_zone_names = fetch_device_zone_usage(replicator, device)
    zone_choices = zones
    if device_zone_names:
        filtered = [z for z in zones if z.get("name") in device_zone_names]
        if filtered:
            zone_choices = filtered
            print(f"\n  Showing the {len(filtered)} zone(s) actually in use on "
                  f"{device.get('name')} (of {len(zones)} total zones on this FMC).")
        else:
            print(f"\n  Could not narrow zones down to {device.get('name')}'s interfaces (none "
                  f"have a zone assigned yet on the FMC) — showing all {len(zones)} zones instead.")

    print("\nThis mapping is REQUIRED to avoid ASA rules being applied against the wrong FMC zone/DMZ.")
    print("For each ASA interface used in your NAT rules, pick the matching FMC zone.")
    print("(Press Enter to explicitly leave one unmapped — its NAT rules will then apply to any")
    print(" zone rather than the ASA-scoped interface. You'll be asked to confirm before continuing.)")

    zone_map = {}
    while True:
        unresolved = [i for i in interfaces if i not in zone_map]
        for intf in unresolved:
            print(f"\nASA interface: {intf}")
            chosen = pick_from_list("zones", zone_choices)
            zone_map[intf] = chosen.get("name") if chosen else None  # None = explicit "leave unmapped"

        left_unmapped = [i for i, v in zone_map.items() if v is None]
        if not left_unmapped:
            break
        print(f"\n  {len(left_unmapped)} interface(s) still unmapped: {', '.join(left_unmapped)}")
        print("  Any NAT rule using these will be created with NO zone restriction (applies to any zone),")
        print("  instead of being scoped the way the source ASA rule was.")
        if ask_yes_no("  Continue with these left unmapped?", default_no=True):
            break
        for i in left_unmapped:
            del zone_map[i]  # give the user another pass at mapping them

    return {k: v for k, v in zone_map.items() if v is not None}, zones


def _check_policy_assignment(replicator, policy_uuid, policy_label, device):
    """Best-effort warning if the chosen NAT/ACP policy is not currently assigned to the target
    device (or, for an HA pair, either of its member devices). This does NOT block the wizard --
    a policy can legitimately be assigned later from the FMC UI -- but silently proceeding when
    the policy is scoped to a completely different device is exactly the kind of mismatch this
    step exists to catch before any NAT rule is written.
    """
    if not policy_uuid or not device:
        return
    assignment = replicator.get_single_item(
        f"/api/fmc_config/v1/domain/{replicator.domain_uuid}/assignment/policyassignments/{policy_uuid}")
    if assignment is None:
        return  # couldn't verify (dry-run, API error, or not supported) -- don't guess
    target_ids = {t.get("id") for t in assignment.get("targets", []) if t.get("id")}
    device_ids = set(device.get("_device_ids") or [])
    if device.get("id"):
        device_ids.add(device["id"])
    if target_ids and not (target_ids & device_ids):
        print(f"\n  WARNING: '{policy_label}' does not appear to be assigned to "
              f"{_device_display_label(device)} on this FMC. Rules will still be written into "
              f"the policy, but they won't take effect on that device until it's assigned there "
              f"and the changes are deployed.")
        if not ask_yes_no("  Continue anyway?", default_no=True):
            print("Stopping here. Assign the policy to the target device from the FMC UI and re-run the wizard.")
            sys.exit(1)


def choose_policies(replicator, device=None):
    step_header(6, "Choose the target NAT policy and Access Control Policy")
    try:
        nat_policies = replicator.get_all_items(f"/api/fmc_config/v1/domain/{replicator.domain_uuid}/policy/ftdnatpolicies")
    except Exception:
        nat_policies = []
    nat_choice = pick_from_list("NAT policies", nat_policies)
    nat_policy_uuid = nat_choice.get("id") if nat_choice else None
    if not nat_policy_uuid:
        print("  No NAT policy selected — NAT/PAT rules will NOT be migrated in this run (objects/groups still will be).")
    else:
        _check_policy_assignment(replicator, nat_policy_uuid, nat_choice.get("name"), device)

    try:
        acps = replicator.get_all_items(f"/api/fmc_config/v1/domain/{replicator.domain_uuid}/policy/accesspolicies")
    except Exception:
        acps = []
    acp_choice = pick_from_list("Access Control Policies", acps)
    acp_uuid = acp_choice.get("id") if acp_choice else None
    if acp_uuid:
        _check_policy_assignment(replicator, acp_uuid, acp_choice.get("name"), device)

    return nat_policy_uuid, acp_uuid


def run_dry_run(parsed_data, zones, zone_map, nat_policy_uuid, acp_uuid, fmc_host, fmc_user, fmc_pass, domain_uuid):
    step_header(7, "Dry run (simulates everything — writes nothing to the FMC)")
    dry_replicator = FMCReplicator(host=fmc_host, username=fmc_user, password=fmc_pass, dry_run=True)
    dry_replicator.authenticate()
    dry_replicator.domain_uuid = domain_uuid
    dry_replicator.zone_map = {z["name"]: z.get("id") for z in zones} if zones else {}

    dry_parsed = copy.deepcopy(parsed_data)
    push_to_fmc(dry_parsed, dry_replicator, parsed_zone_map=zone_map,
                target_nat_policy_uuid=nat_policy_uuid, target_acp_uuid=acp_uuid)
    print("\nDry-run summary (nothing was actually written):")
    summarize_log(dry_replicator.log_summary)


def run_live_push(parsed_data, replicator, zone_map, nat_policy_uuid, acp_uuid):
    """Compute the exact, ready-to-push configuration against the FMC's REAL current state
    (read-only), show it to the operator batch by batch, and only send each batch after an
    explicit approval -- the same apply_push_batches() engine migrate_apply.py uses for a saved
    plan file, just without any resumable state file (the wizard is a single, uninterrupted
    session, so there's nothing to resume across runs).
    """
    step_header(8, "Live push -- review and approve each batch before it is sent")
    if not ask_yes_no(f"Compute the exact, ready-to-push configuration against {replicator.host} "
                       f"now? (Still nothing written yet -- this only reads the FMC's current "
                       f"state.)", default_no=True):
        print("Stopping here — nothing was written to the FMC. Re-run the wizard whenever you're ready.")
        sys.exit(0)

    # Freeze the proposed batches against the FMC's REAL current state -- plan_mode=True makes
    # every read (auth reuse, pre-fetch, lookups) real, while dry_run=True keeps every WRITE
    # simulated, exactly like migrate_plan.py. Toggled on this already-authenticated connection
    # rather than opening a second one, so the same token/uuid_map/pre-fetch results are reused.
    replicator.dry_run = True
    replicator.plan_mode = True
    try:
        plan_result = push_to_fmc(parsed_data, replicator, parsed_zone_map=zone_map,
                                   target_nat_policy_uuid=nat_policy_uuid, target_acp_uuid=acp_uuid)
    finally:
        replicator.dry_run = False
        replicator.plan_mode = False

    if plan_result is None:
        print("\nCould not compute the proposed configuration (FMC authentication failed above).")
        sys.exit(1)

    push_batches = plan_result["push_batches"]
    if not push_batches:
        print("\nNothing to push -- every object/group/NAT rule this migration touches already "
              "exists on the FMC and will simply be reused as-is.")
        return

    # The computation pass above populated log_summary with the SIMULATED plan-mode preview
    # (placeholder UUIDs) -- clear it now so the summary printed after the real push below
    # reflects only what was actually, really sent, not both passes double-counted together.
    replicator.log_summary = {cat: [] for cat in replicator.log_summary}

    print(f"\n{len(push_batches)} batch(es) computed ({replicator.batch_size} item(s) max per "
          f"batch). You'll be shown each one individually -- a readable summary AND its full "
          f"JSON payload -- and asked to approve it right before it's sent.")
    if not ask_yes_no(f"Begin reviewing/pushing these batches to {replicator.host} now?", default_no=True):
        print("Stopping here — nothing was written to the FMC. Re-run the wizard whenever you're ready.")
        sys.exit(0)

    apply_result = replicator.apply_push_batches(push_batches)

    if apply_result["status"] == "STOPPED_BY_OPERATOR":
        print("\nLive push STOPPED -- you declined a batch before it was sent to the FMC.")
        print("Everything approved and pushed before that point is real and live on the FMC; "
              "nothing in the declined batch, or any later batch, was sent.")
    elif apply_result["status"] == "FAILED":
        print("\nLive push STOPPED -- the live FMC rejected or failed a batch.")
        print("Everything before that batch is real and live on the FMC; nothing from that batch "
              "onward was sent.")
    else:
        print("\nLive push complete.")
    summarize_log(replicator.log_summary)
    print("\nFull details were written to a migration_report_<timestamp>.txt file in the output/ folder.")

    if apply_result["status"] != "COMPLETED":
        print("\nSince this run stopped before finishing, review the summary above before deploying "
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


def main():
    parser = argparse.ArgumentParser(description="Interactive ASA -> FMC migration wizard (no JSON/flags required).")
    parser.add_argument("--source", default=None, help="Skip the file picker and use this ASA config path directly.")
    args = parser.parse_args()

    print("=" * 70)
    print("Cisco ASA -> FMC Migration Wizard")
    print("Nothing is sent to any FMC until you explicitly confirm in Step 7.")
    print("=" * 70)

    source_path = args.source if args.source else choose_source_file()
    if args.source:
        print(f"Using: {source_path}")

    run_reconciliation(source_path)

    with open(source_path, "r", encoding="utf-8", errors="replace") as f:
        source_text = f.read()
    parsed_data = CiscoConfigParser(source_text).parse()

    replicator, fmc_host, fmc_user, fmc_pass = connect_to_fmc()
    device = choose_target_device(replicator)
    zone_map, zones = build_zone_map(replicator, parsed_data, device=device)
    nat_policy_uuid, acp_uuid = choose_policies(replicator, device=device)

    run_dry_run(parsed_data, zones, zone_map, nat_policy_uuid, acp_uuid,
                fmc_host, fmc_user, fmc_pass, replicator.domain_uuid)

    run_live_push(parsed_data, replicator, zone_map, nat_policy_uuid, acp_uuid)


if __name__ == "__main__":
    main()
