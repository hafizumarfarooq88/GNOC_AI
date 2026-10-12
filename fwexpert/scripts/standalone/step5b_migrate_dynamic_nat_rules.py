#!/usr/bin/env python3
"""
step5b_migrate_dynamic_nat_rules.py -- Migrate ASA NAT rules to Cisco FMC, DYNAMIC rules only
(both Auto/Object NAT and Manual/Twice NAT). See step5a_migrate_static_nat_rules.py for the
Static-only sibling, and step5_migrate_nat_rules.py for the original combined script (still
there, untouched, if you'd rather run everything in one pass).

WHY THIS IS SPLIT FROM STATIC NAT RULES
    Found in production: a live FMC rejected one specific Dynamic NAT rule with
    "The Dynamic NAT cannot be a bi-directional option" -- a real business-rule check on that
    rule's own values, not a translation bug (every Static and Dynamic rule around it in the same
    source file translated and pushed correctly). The problem is what that ONE rejection did to
    everything queued behind it: FMC's bulk-create is all-or-nothing per batch of up to 10, and
    when a batch fails, this toolkit stops the whole run right there -- so every rule after it,
    Static or Dynamic, never even got attempted, purely because of where it happened to land in
    the batch order, with no actual relationship to the rule that failed.

    Running Static and Dynamic rules as two fully independent scripts means a rejection like the
    one above only ever blocks other Dynamic rules -- it never holds up your Static rules (usually
    the majority) in a separate run, and it's much faster to isolate exactly which Dynamic rule an
    FMC error is talking about when this script's batches only ever contain Dynamic rules. If
    you've already hit a batch failure using the combined step5_migrate_nat_rules.py, switching to
    step5a/step5b from here is safe -- see "Switching from step5" below.

NEEDS STEPS 1-4 DONE FIRST
    Every NAT rule references objects, groups, and/or ports created by step1-step4. Run those
    first (step3 can run any time before this; step1/step2/step4 too).

WHY NAT RULES ARE HANDLED DIFFERENTLY FROM OBJECTS/GROUPS
    FMC's NAT rule schema has NO "name" field -- there is nothing to tag with the "DTA_" prefix
    this toolkit uses to recognize its own earlier output for objects/groups. Instead, every NAT
    rule this script is about to create is compared, by VALUE (the actual objects/zones/services
    it references, and every flag/option -- not by name, since there is none), against every NAT
    rule already on the target policy. An exact value match means "this rule already exists" and
    it's skipped -- regardless of who or what created it, and regardless of whether a local state
    file exists at all. This gives NAT rules the same cold-restart safety guarantee objects/groups
    get from their name-based fingerprint, adapted to the fact that a NAT rule has no name.

HOW TO RUN IT
    python step5b_migrate_dynamic_nat_rules.py --source /path/to/asa_config.txt

    You'll additionally be prompted to pick the target NAT policy (from what's actually
    configured on the connected FMC -- never typed blind) and, once per distinct ASA interface
    referenced by this file's NAT rules, the matching FMC security zone (also shown against what's
    actually configured -- leaving a prompt blank means no zone restriction for that interface,
    which is always an explicit choice, never a silent default). This script only ever CREATES
    Dynamic rules, but it still needs to know about every interface any NAT rule (Static or
    Dynamic) references, since Static rules sharing the same source file are what determine the
    full interface list you're asked about here too.

IF A BATCH FAILS HERE
    Unlike a translation bug, an FMC rejection like "The Dynamic NAT cannot be a bi-directional
    option" is the live FMC telling you something specific about ONE rule's actual values -- not
    something this script can safely guess how to fix on your behalf. When a batch fails: note
    which rule it was (the batch's JSON is written to output/ before every push, exactly like
    every other step script -- the error message tells you the array index within it), go verify
    that rule's real intent directly against your source ASA config and/or in the FMC UI, fix or
    exclude it there, and then re-run this exact command -- the batches before it stay recorded as
    pushed and won't be resent.

SWITCHING FROM step5_migrate_nat_rules.py MID-MIGRATION
    Safe to do at any point, including right after a batch failure. This script has its own,
    separate resume-state file -- it won't know about batches step5 already pushed -- but that
    only affects the FAST PATH (skip-without-checking). The actual duplicate-prevention safety net
    (the value-based check described above) always re-checks the live FMC directly, so anything
    step5 already created is still correctly recognized and skipped here, never recreated. The
    only cost of switching mid-way is a few extra read-only FMC calls the first time -- nothing
    unsafe about it.

RESUMING AFTER A BREAK
    Re-run the exact same command -- you'll be asked the same NAT-policy and zone-mapping
    questions again (answer the same way), and then both the resumable state file AND the
    value-based duplicate check described above kick in automatically, exactly like every other
    step script. See step1_migrate_network_objects.py's docstring for the full explanation.

EXIT CODES
    0  Nothing left to do, or everything that was attempted succeeded.
    1  The run stopped early -- re-run this same command to pick up where it left off.
"""
import os
import sys
import argparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fmc_toolkit as fmc  # noqa: E402


SYNTH_CATEGORY = "Synthesized NAT Objects"
MANUAL_CATEGORY = "NAT Rules (Dynamic)"
AUTO_CATEGORY = "Object NAT Rules (Dynamic)"


def main():
    parser = argparse.ArgumentParser(
        description="Migrate ASA NAT rules to Cisco FMC -- DYNAMIC rules only.")
    parser.add_argument("--source", required=True,
                         help="Path to the ASA config file (same file you used for steps 1-4).")
    args = parser.parse_args()

    fmc.step_header(1, "Parse source ASA configuration")
    print(f"  Reading: {args.source}")
    parsed_data = fmc.load_source(args.source)

    original_network_object_names = set(parsed_data.get("network_objects", {}).keys())
    fmc.expand_literal_nat_addresses(parsed_data)
    synthesized_names = set(parsed_data.get("network_objects", {}).keys()) - original_network_object_names

    twice_nat_count = len(parsed_data.get("twice_nat", []))
    object_nat_count = len(parsed_data.get("object_nat", []))
    print(f"  Found {twice_nat_count} Manual/Twice NAT rule(s) and {object_nat_count} "
          f"Auto/Object NAT rule(s) in the source file (this run only creates the DYNAMIC ones -- "
          f"run step5a_migrate_static_nat_rules.py separately for Static rules).")
    if synthesized_names:
        print(f"  {len(synthesized_names)} inline IP-literal NAT address(es) have no named object "
              f"behind them and will be synthesized as new Host objects: {sorted(synthesized_names)}")

    if not twice_nat_count and not object_nat_count:
        print("\nNothing to migrate -- no NAT rules were found in this file.")
        sys.exit(0)

    toolkit, fmc_host = fmc.connect_interactive(
        purpose="This run will create DYNAMIC NAT rules (and any synthesized address objects "
                "they need) on the target FMC once you approve each batch.")
    toolkit.pre_fetch_existing_objects()

    nat_policy_uuid, nat_policy_name = fmc.select_nat_policy_interactive(toolkit)
    print(f"  Target NAT policy: {nat_policy_name}")

    asa_interfaces = fmc.collect_asa_nat_interfaces(parsed_data)
    zone_name_map = fmc.build_zone_map_interactive(toolkit, asa_interfaces)
    resolve_zone_uuid = fmc._resolve_zone_uuid_factory(zone_name_map, toolkit)

    domain = toolkit.domain_uuid

    # ---- Phase A: synthesized NAT address objects (must exist before any rule references them) ----
    # Shared by both Static and Dynamic rules -- if step5a already created these, classify_objects()
    # recognizes them by value+fingerprint and skips recreating them here.
    if synthesized_names:
        fmc.step_header(3, "Create synthesized NAT address objects (inline IP literals with no named object)")
        synth_source = {"network_objects": {n: parsed_data["network_objects"][n] for n in synthesized_names}}
        synth_payloads = fmc.translate_network_objects_to_fmc(synth_source)
        to_create_synth, skipped_synth = fmc.classify_objects(toolkit, synth_payloads, SYNTH_CATEGORY)
        print(f"  {len(skipped_synth)} already exist on {fmc_host} -- will be skipped.")
        print(f"  {len(to_create_synth)} will be created.")

        if to_create_synth:
            synth_state_path = fmc.state_path_for("step5b_migrate_dynamic_nat_rules_synth_objects", args.source)
            synth_state = fmc.load_state(synth_state_path)
            prior_pushed = sum(1 for v in synth_state.get("batches", {}).values() if v.get("status") == "PUSHED")
            if prior_pushed:
                print(f"  Resuming: {prior_pushed} synthesized-object batch(es) already recorded "
                      f"as pushed in {synth_state_path}.")

            if not fmc.ask_yes_no(f"Proceed with creating {len(to_create_synth)} synthesized "
                                   f"address object(s) on {fmc_host}?", default_no=True):
                print("\nNot proceeding. Nothing was sent.")
                fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, MANUAL_CATEGORY, AUTO_CATEGORY])
                sys.exit(0)

            synth_type_map = {"Host": f"/api/fmc_config/v1/domain/{domain}/object/hosts"}
            synth_persist_fn = fmc.make_persist_fn(synth_state_path, synth_state)
            synth_dedup_fn = lambda p: toolkit.resolve_existing_by_fingerprint(*fmc._object_value_key(p))  # noqa: E731
            fmc.post_objects_by_type(toolkit, to_create_synth, synth_type_map, SYNTH_CATEGORY,
                                      resume_state=synth_state, persist_fn=synth_persist_fn,
                                      dedup_check_fn=synth_dedup_fn, batch_json_dir="output")
            if toolkit.apply_aborted:
                fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, MANUAL_CATEGORY, AUTO_CATEGORY])
                print(f"\nThis run stopped early while creating synthesized address objects -- "
                      f"re-run this exact same command to resume:\n  python "
                      f"{os.path.basename(__file__)} --source {args.source}")
                sys.exit(1)

    # ---- Phase B: translate NAT rules now that every referenced object/group/port exists ----
    fmc.step_header(4, "Translate NAT rules")
    # STANDALONE FIX: pre_fetch_existing_objects() only populates uuid_map by EXACT ASA name --
    # every object/group step1-step4 create gets a DTA_-prefixed wire name, so a NAT rule
    # referencing one of THOSE by its original ASA name would otherwise be reported as "has no
    # FMC UUID" and skipped, even though the object genuinely exists. This resolves every such
    # reference by value/membership + fingerprint first, exactly like step2/step4 already do for
    # group members.
    referenced_names = fmc.collect_nat_referenced_names(parsed_data)
    fmc.resolve_nat_references(toolkit, parsed_data, referenced_names)
    all_rules_before, all_rules_after, skipped_twice = fmc.translate_twice_nat_to_fmc(parsed_data, toolkit, resolve_zone_uuid)
    all_auto_payloads, skipped_auto = fmc.translate_object_nat_to_fmc(parsed_data, toolkit, resolve_zone_uuid)

    # Split by type -- this script only ever pushes the DYNAMIC subset. Translation runs over the
    # full file either way (skip/reference-resolution reporting below covers everything, not just
    # Dynamic rules, so nothing translatable is ever silently left out of the picture).
    _stat_before, rules_before = fmc.split_nat_rules_by_type(all_rules_before)
    _stat_after, rules_after = fmc.split_nat_rules_by_type(all_rules_after)
    _stat_auto, auto_payloads = fmc.split_nat_rules_by_type(all_auto_payloads)
    static_count = len(_stat_before) + len(_stat_after) + len(_stat_auto)
    if static_count:
        print(f"\n  {static_count} Static NAT rule(s) were also found and translated, but are "
              f"NOT part of this run -- run step5a_migrate_static_nat_rules.py separately for those.")

    all_skipped = skipped_twice + skipped_auto
    if all_skipped:
        print(f"\n  {len(all_skipped)} NAT rule(s) could not be translated and will NOT be sent "
              f"(missing/unresolvable reference -- review and fix the source, or run the earlier "
              f"steps first):")
        for s in all_skipped:
            print(f"    - line {s['index']}: {s['reason']}")
            print(f"      Raw: {s['raw']}")

    total_to_translate = len(rules_before) + len(rules_after) + len(auto_payloads)
    if total_to_translate == 0:
        print(f"\nNothing left to build -- no DYNAMIC NAT rules to create (either none in the "
              f"source, all untranslatable -- see above -- or all already migrated).")
        fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, MANUAL_CATEGORY, AUTO_CATEGORY])
        sys.exit(1 if all_skipped else 0)

    manual_path = f"/api/fmc_config/v1/domain/{domain}/policy/ftdnatpolicies/{nat_policy_uuid}/manualnatrules"
    auto_path = f"/api/fmc_config/v1/domain/{domain}/policy/ftdnatpolicies/{nat_policy_uuid}/autonatrules"

    fmc.step_header(5, "Check what already exists on the FMC")
    existing_manual_sigs = fmc.fetch_existing_nat_rule_signatures(toolkit, manual_path)
    existing_auto_sigs = fmc.fetch_existing_nat_rule_signatures(toolkit, auto_path)
    manual_dedup_fn = fmc.make_nat_dedup_fn(existing_manual_sigs)
    auto_dedup_fn = fmc.make_nat_dedup_fn(existing_auto_sigs)

    manual_new = [r for r in (rules_before + rules_after) if manual_dedup_fn(r) is None]
    auto_new = [r for r in auto_payloads if auto_dedup_fn(r) is None]
    print(f"  {len(rules_before) + len(rules_after) - len(manual_new)} Dynamic Manual/Twice NAT "
          f"rule(s) already exist on {fmc_host} (matched by value) -- will be skipped.")
    print(f"  {len(auto_payloads) - len(auto_new)} Dynamic Auto/Object NAT rule(s) already exist "
          f"on {fmc_host} (matched by value) -- will be skipped.")
    print(f"  {len(manual_new)} Dynamic Manual/Twice NAT rule(s) and {len(auto_new)} Dynamic "
          f"Auto/Object NAT rule(s) will be created.")

    if not manual_new and not auto_new:
        print("\nNothing to create -- every translatable Dynamic NAT rule already exists on the "
              "target FMC.")
        fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, MANUAL_CATEGORY, AUTO_CATEGORY])
        sys.exit(1 if all_skipped else 0)

    state_path = fmc.state_path_for("step5b_migrate_dynamic_nat_rules", args.source)
    state = fmc.load_state(state_path)
    prior_pushed = sum(1 for v in state.get("batches", {}).values() if v.get("status") == "PUSHED")
    if prior_pushed:
        print(f"\nResuming a previous run of this script against this exact source file: "
              f"{prior_pushed} batch(es) already recorded as pushed in {state_path} -- these "
              f"will be skipped automatically (no FMC contact) as the run reaches them below.")

    fmc.step_header(6, "Review and push")
    print(f"  About to create {len(manual_new) + len(auto_new)} Dynamic NAT rule(s) on {fmc_host} "
          f"(policy '{nat_policy_name}'), in batches of up to {toolkit.batch_size}. You will be "
          f"asked to approve each batch individually before it is sent.")
    if not fmc.ask_yes_no(f"Proceed with creating {len(manual_new) + len(auto_new)} Dynamic NAT "
                           f"rule(s) on {fmc_host}?", default_no=True):
        print("\nNot proceeding. Nothing was sent.")
        fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, MANUAL_CATEGORY, AUTO_CATEGORY])
        sys.exit(1 if all_skipped else 0)

    nat_locked = toolkit.lock_policy(nat_policy_uuid, "FTDNatPolicy")
    if not nat_locked and not toolkit.dry_run:
        print("  Could not acquire a lock on the NAT policy -- proceeding without one; a "
              "concurrent GUI edit could conflict with this push.")

    persist_fn = fmc.make_persist_fn(state_path, state)
    try:
        offset = 0
        # Manual/Twice NAT before-auto-section rules (the default section).
        manual_before_new = [r for r in rules_before if manual_dedup_fn(r) is None]
        w_state, w_persist, batches = fmc._window_batch_state(state, persist_fn, offset, manual_before_new, toolkit.batch_size)
        toolkit.post_objects_bulk(manual_path, manual_before_new, MANUAL_CATEGORY,
                                   lock_policy_uuid=nat_policy_uuid, lock_policy_type="FTDNatPolicy",
                                   resume_state=w_state, persist_fn=w_persist,
                                   dedup_check_fn=manual_dedup_fn, batch_json_dir="output")
        offset += batches

        # Manual/Twice NAT after-auto (Section 3) rules -- separate URL (?section=after_auto).
        if not toolkit.apply_aborted:
            manual_after_new = [r for r in rules_after if manual_dedup_fn(r) is None]
            if manual_after_new:
                w_state, w_persist, batches = fmc._window_batch_state(state, persist_fn, offset, manual_after_new, toolkit.batch_size)
                toolkit.post_objects_bulk(f"{manual_path}?section=after_auto", manual_after_new, MANUAL_CATEGORY,
                                           lock_policy_uuid=nat_policy_uuid, lock_policy_type="FTDNatPolicy",
                                           resume_state=w_state, persist_fn=w_persist,
                                           dedup_check_fn=manual_dedup_fn, batch_json_dir="output")
                offset += batches

        # Auto/Object NAT.
        if not toolkit.apply_aborted and auto_new:
            w_state, w_persist, batches = fmc._window_batch_state(state, persist_fn, offset, auto_new, toolkit.batch_size)
            toolkit.post_objects_bulk(auto_path, auto_new, AUTO_CATEGORY,
                                       lock_policy_uuid=nat_policy_uuid, lock_policy_type="FTDNatPolicy",
                                       resume_state=w_state, persist_fn=w_persist,
                                       dedup_check_fn=auto_dedup_fn, batch_json_dir="output")
    finally:
        if nat_locked:
            toolkit.unlock_policy(nat_policy_uuid, "FTDNatPolicy")

    any_activity = fmc.print_run_summary(toolkit, [SYNTH_CATEGORY, MANUAL_CATEGORY, AUTO_CATEGORY])
    if toolkit.apply_aborted:
        print(f"\nThis run stopped early -- re-run this exact same command to resume from where "
              f"it left off:\n  python {os.path.basename(__file__)} --source {args.source}")
        sys.exit(1)
    if all_skipped:
        print(f"\n{len(all_skipped)} NAT rule(s) could not be translated -- see above. Fix and "
              f"re-run this same command.")
        sys.exit(1)
    if not any_activity:
        sys.exit(0)
    print(f"\nDone with Dynamic NAT rules. Run step5a_migrate_static_nat_rules.py if you haven't "
          f"already for Static rules, then step7_validate_migration.py to independently confirm "
          f"nothing was missed.")
    sys.exit(0)


if __name__ == "__main__":
    main()
