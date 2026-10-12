#!/usr/bin/env python3
"""
step7_validate_migration.py -- Independently confirm what a migration actually left on the FMC,
by re-parsing the source file and re-reading the live FMC from scratch. Zero dependency on any
step1-step5 state file -- this never trusts "the last run said it worked," it re-checks
everything itself, in parallel with the human reading its report.

RUN THIS AFTER ANY STEP, AS MANY TIMES AS YOU WANT. It never creates, modifies, or deletes
anything -- every FMC call it makes is a read.

WHAT IT CHECKS, PER CATEGORY
    Network objects, network object-groups, service objects, service object-groups, and NAT
    rules (Manual/Twice + Auto/Object) -- everything step1-step5 are responsible for. Each item
    from the source file gets one of these verdicts:

      PASS  Present on the FMC with the correct value/membership -- either under its original
            ASA name, or under this toolkit's own "DTA_"-tagged name (recognized by value +
            fingerprint, the same mechanism steps 1-5 use to avoid duplicating anything).
      WARN  A value-matching object/group exists on FMC under a DIFFERENT name that does NOT
            carry this toolkit's fingerprint -- functionally present, but not provably from this
            migration. Worth a human glance, not necessarily a problem.
      FAIL  Missing entirely, OR present under the exact expected name but with a DIFFERENT
            value/membership -- something else already owns that name. This is the tier that
            means something is actually wrong, not just unverified.
      INFO  Not checked, either because you excluded this category with --skip-categories, or
            because the item was never translatable in the first place (e.g. a standalone
            `object service ... tcp-udp`, or a NAT rule referencing something that never
            resolved) -- these were already reported loudly by the relevant step script and are
            listed again here for completeness, not re-litigated as a failure.

ACCESS CONTROL POLICY is always reported as INFO -- step6 doesn't exist yet (see its own
docstring), so there is nothing for this script to check there either.

IF YOU DIDN'T MIGRATE EVERY CATEGORY WITH THESE SCRIPTS
    Use --skip-categories to tell this script which categories you know weren't migrated this
    way, so it reports them as INFO instead of a false FAIL:
        python step7_validate_migration.py --source config.txt --skip-categories service-objects,service-groups
    Valid values: network-objects, network-groups, service-objects, service-groups, nat-rules.
    Skipping a category also skips any FMC calls it would have needed (e.g. skipping
    "nat-rules" means you won't be asked to pick a NAT policy or map zones at all).

HOW TO RUN IT
    python step7_validate_migration.py --source /path/to/asa_config.txt [--skip-categories ...]

EXIT CODES (safe to wire into a "don't deploy" gate)
    0  Clean -- every checked item is PASS (or INFO).
    1  At least one WARN -- something needs a human look, but nothing is confirmed wrong.
    2  At least one FAIL -- something is actually missing or incorrect.
"""
import os
import sys
import argparse
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fmc_toolkit as fmc  # noqa: E402


ALL_CATEGORIES = ["network-objects", "network-groups", "service-objects", "service-groups", "nat-rules"]

CATEGORY_LABELS = {
    "network-objects": "Network Objects",
    "network-groups": "Network Groups",
    "service-objects": "Service Objects",
    "service-groups": "Service Groups",
    "nat-rules": "NAT Rules",
}


def main():
    parser = argparse.ArgumentParser(
        description="Independently validate a migration against the live FMC (read-only).")
    parser.add_argument("--source", required=True,
                         help="Path to the ASA config file (same file used for step1-step5).")
    parser.add_argument("--skip-categories", default="",
                         help="Comma-separated categories to report as INFO instead of "
                              "checking: network-objects,network-groups,service-objects,"
                              "service-groups,nat-rules")
    args = parser.parse_args()

    skip = {c.strip() for c in args.skip_categories.split(",") if c.strip()}
    unknown_skip = skip - set(ALL_CATEGORIES)
    if unknown_skip:
        print(f"Unknown --skip-categories value(s): {sorted(unknown_skip)}. Valid values: {ALL_CATEGORIES}")
        sys.exit(1)

    fmc.step_header(1, "Parse source ASA configuration (fresh, independent of any state file)")
    print(f"  Reading: {args.source}")
    parsed_data = fmc.load_source(args.source)
    fmc.expand_literal_service_group_members(parsed_data)
    fmc.expand_literal_nat_addresses(parsed_data)

    toolkit, fmc_host = fmc.connect_interactive(
        purpose="This run is READ-ONLY -- it will not create, modify, or delete anything on the target FMC.",
        ask_batch_size=False)
    toolkit.pre_fetch_existing_objects()

    all_results = {}  # category_key -> list of result dicts

    fmc.step_header(3, "Validate objects and groups")
    for cat in ["network-objects", "network-groups", "service-objects", "service-groups"]:
        if cat in skip:
            all_results[cat] = [{"name": "(entire category)", "type": None, "verdict": "INFO",
                                  "detail": "Not checked -- excluded via --skip-categories."}]
            print(f"  {CATEGORY_LABELS[cat]}: skipped by request.")
            continue

        if cat == "network-objects":
            payloads = fmc.translate_network_objects_to_fmc(parsed_data)
            results = fmc.validate_objects(toolkit, payloads)
        elif cat == "service-objects":
            payloads = fmc.translate_service_objects_to_fmc(parsed_data)
            results = fmc.validate_objects(toolkit, payloads)
        elif cat == "network-groups":
            payloads = fmc.translate_network_groups_to_fmc(parsed_data)
            # STANDALONE FIX: validate_groups() compares each group's member signature by
            # resolved FMC id (see that function's docstring) -- which means every LEAF member
            # (a plain object reference, not a nested group) must already be in toolkit.uuid_map
            # before validate_groups() runs, exactly like step2_migrate_network_object_groups.py
            # resolves them before classify_groups(). Without this, a group referencing a leaf
            # object created under its DTA_-tagged name by a separate, earlier step1 run would be
            # misreported as FAIL even though the object is genuinely present.
            leaf_names = {o.get("name") for p in payloads for o in (p.get("objects") or [])
                          if o.get("type") != "NetworkGroup"}
            fmc.resolve_object_references(toolkit, parsed_data, leaf_names, kinds=("network",))
            results = fmc.validate_groups(toolkit, payloads, "NetworkGroup")
        else:  # service-groups
            payloads = fmc.translate_service_groups_to_fmc(parsed_data)
            leaf_names = {o.get("name") for p in payloads for o in (p.get("objects") or [])
                          if o.get("type") != "PortObjectGroup"}
            fmc.resolve_object_references(toolkit, parsed_data, leaf_names, kinds=("service",))
            results = fmc.validate_groups(toolkit, payloads, "PortObjectGroup")

        all_results[cat] = results
        counts = _tally(results)
        print(f"  {CATEGORY_LABELS[cat]}: {len(results)} item(s) -- {_format_tally(counts)}")

    fmc.step_header(4, "Validate NAT rules")
    if "nat-rules" in skip:
        all_results["nat-rules"] = [{"name": "(entire category)", "type": None, "verdict": "INFO",
                                      "detail": "Not checked -- excluded via --skip-categories."}]
        print("  NAT Rules: skipped by request.")
    elif not parsed_data.get("twice_nat") and not parsed_data.get("object_nat"):
        all_results["nat-rules"] = []
        print("  No NAT rules found in the source file.")
    else:
        nat_policy_uuid, nat_policy_name = fmc.select_nat_policy_interactive(toolkit)
        print(f"  Target NAT policy: {nat_policy_name}")
        asa_interfaces = fmc.collect_asa_nat_interfaces(parsed_data)
        zone_name_map = fmc.build_zone_map_interactive(toolkit, asa_interfaces)
        resolve_zone_uuid = fmc._resolve_zone_uuid_factory(zone_name_map, toolkit)

        # See step5_migrate_nat_rules.py's matching comment -- pre_fetch_existing_objects() only
        # populates uuid_map by exact ASA name, so a NAT rule referencing an object/group step1-
        # step4 created (DTA_-prefixed) under a SEPARATE run would otherwise be misreported as
        # missing here.
        referenced_names = fmc.collect_nat_referenced_names(parsed_data)
        fmc.resolve_nat_references(toolkit, parsed_data, referenced_names)

        rules_before, rules_after, skipped_twice = fmc.translate_twice_nat_to_fmc(parsed_data, toolkit, resolve_zone_uuid)
        auto_payloads, skipped_auto = fmc.translate_object_nat_to_fmc(parsed_data, toolkit, resolve_zone_uuid)

        domain = toolkit.domain_uuid
        manual_path = f"/api/fmc_config/v1/domain/{domain}/policy/ftdnatpolicies/{nat_policy_uuid}/manualnatrules"
        auto_path = f"/api/fmc_config/v1/domain/{domain}/policy/ftdnatpolicies/{nat_policy_uuid}/autonatrules"
        existing_manual_sigs = fmc.fetch_existing_nat_rule_signatures(toolkit, manual_path)
        existing_auto_sigs = fmc.fetch_existing_nat_rule_signatures(toolkit, auto_path)

        results = fmc.validate_nat_rules(rules_before + rules_after, existing_manual_sigs,
                                          "Manual/Twice NAT rule", skipped_twice)
        results += fmc.validate_nat_rules(auto_payloads, existing_auto_sigs,
                                           "Auto/Object NAT rule", skipped_auto)
        all_results["nat-rules"] = results
        counts = _tally(results)
        print(f"  NAT Rules: {len(results)} item(s) -- {_format_tally(counts)}")

    fmc.step_header(5, "Access Control Policy")
    print("  Not checked -- step6_migrate_access_control_policy.py is not yet implemented, so "
          "there is nothing on the FMC this script could compare against. See that script's "
          "docstring.")
    all_results["access-policy"] = [{"name": "(entire category)", "type": None, "verdict": "INFO",
                                      "detail": "step6 is not yet implemented -- nothing to check."}]

    report_path = _write_report(args.source, fmc_host, all_results)

    fmc.step_header(6, "Overall result")
    grand_total = {"PASS": 0, "WARN": 0, "FAIL": 0, "INFO": 0}
    for results in all_results.values():
        t = _tally(results)
        for k in grand_total:
            grand_total[k] += t.get(k, 0)
    print(f"  PASS: {grand_total['PASS']}   WARN: {grand_total['WARN']}   "
          f"FAIL: {grand_total['FAIL']}   INFO: {grand_total['INFO']}")
    print(f"  Full report written to: {report_path}")

    if grand_total["FAIL"] > 0:
        print("\nResult: FAIL -- at least one item is actually missing or incorrect. Review the "
              "report above before considering this migration complete.")
        sys.exit(2)
    if grand_total["WARN"] > 0:
        print("\nResult: WARN -- nothing is confirmed wrong, but at least one item needs a human "
              "look (see the report).")
        sys.exit(1)
    print("\nResult: PASS -- every checked item is present and correct.")
    sys.exit(0)


def _tally(results):
    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    return counts


def _format_tally(counts):
    return ", ".join(f"{v} {k}" for k, v in sorted(counts.items()))


def _write_report(source_path, fmc_host, all_results):
    os.makedirs("output", exist_ok=True)
    base = os.path.splitext(os.path.basename(source_path))[0]
    timestamp = datetime.now().strftime("%Y-%m-%d_%H%M")
    report_path = os.path.join("output", f"validation_report_{base}_{timestamp}.txt")

    lines = []
    lines.append("=" * 70)
    lines.append("Cisco ASA -> FMC Migration Validation Report")
    lines.append(f"Source file: {source_path}")
    lines.append(f"Target FMC: {fmc_host}")
    lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("=" * 70)

    for cat in ALL_CATEGORIES + ["access-policy"]:
        results = all_results.get(cat, [])
        label = CATEGORY_LABELS.get(cat, "Access Control Policy")
        lines.append(f"\n-- {label} --")
        if not results:
            lines.append("  (none found in source file)")
            continue
        for r in results:
            lines.append(f"  [{r['verdict']}] {r['name']} ({r.get('type') or '-'})")
            lines.append(f"      {r['detail']}")

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return report_path


if __name__ == "__main__":
    main()
