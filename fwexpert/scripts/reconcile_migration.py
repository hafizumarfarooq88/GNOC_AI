#!/usr/bin/env python3
"""
reconcile_migration.py — Automated accuracy gate for the ASA -> FMC migration engine.

Purpose
-------
replicate_config.py's --dry-run mode proves the *code path* runs without crashing, but it does
not prove that every object/object-group/NAT-PAT rule in the source ASA config actually made it
through translation. Silent drops are easy to miss by eye: a config with ~2,000 objects and
~6,500 NAT rules cannot be spot-checked line by line with any confidence.

This script runs the exact same in-process pipeline replicate_config.py's --push path uses
(parse -> sanitize -> push_to_fmc in dry-run) and then reconciles, category by category:

    count(source objects/groups/NAT rules)  vs  count(items the pipeline actually processed)

Any discrepancy — an object that didn't make it into a create/skip bucket, a NAT rule that was
silently skipped because a referenced object couldn't be resolved to a UUID, an item that came
back FAILED — is surfaced individually with enough detail (name + raw source line) to investigate,
instead of trusting a summary count.

This does NOT talk to a real FMC (no network calls in dry-run). Use it as a fast, repeatable,
offline gate to run against every new source config BEFORE ever pointing this tooling at a lab
FMC, let alone production. A clean run here does not by itself prove the objects will be *accepted*
by a live FMC (schema quirks, existing-object conflicts, etc. can still only be caught by an actual
lab run) — see the "Prepare end-to-end lab FMC dry-run/push walkthrough" step for that.

Usage
-----
    python scripts/reconcile_migration.py --source input/asa_running_config.txt
    python scripts/reconcile_migration.py --source input/asa_running_config.txt --output output/reconciliation_report.txt

Exit code: 0 if every category reconciles cleanly, 1 if any discrepancy was found.
"""
import argparse
import copy
import sys
import os

sys.path.append(os.path.dirname(__file__))

from parse_cisco_config import CiscoConfigParser
from replicate_config import (
    FMCReplicator,
    push_to_fmc,
    sanitize_parsed_names,
    translate_network_groups_to_fmc,
    translate_service_groups_to_fmc,
    _looks_like_ip_literal,
)


def _count_active_and_inactive(rules):
    active = sum(1 for r in rules if not r.get("inactive"))
    inactive = sum(1 for r in rules if r.get("inactive"))
    return active, inactive


def reconcile(source_path):
    """Run the pipeline and return (report_lines, ok)."""
    report = []
    ok = True

    def line(s=""):
        report.append(s)

    with open(source_path, "r", encoding="utf-8", errors="replace") as f:
        source_text = f.read()

    parser_obj = CiscoConfigParser(source_text)
    parsed_data = parser_obj.parse()

    # Keep an untouched snapshot of counts before sanitize_parsed_names()/push_to_fmc() mutate
    # parsed_data in place (renaming keys, rewriting cross-references).
    source_counts = {
        "network_objects": len(parsed_data.get("network_objects", {})),
        "object_groups": len(parsed_data.get("object_groups", {})),
        "service_objects": len(parsed_data.get("service_objects", {})),
        "service_groups": len(parsed_data.get("service_groups", {})),
        "twice_nat": len(parsed_data.get("twice_nat", [])),
        "object_nat": len(parsed_data.get("object_nat", [])),
    }
    twice_nat_active, twice_nat_inactive = _count_active_and_inactive(parsed_data.get("twice_nat", []))
    twice_nat_snapshot = copy.deepcopy(parsed_data.get("twice_nat", []))
    object_nat_active, object_nat_inactive = _count_active_and_inactive(parsed_data.get("object_nat", []))
    object_nat_snapshot = copy.deepcopy(parsed_data.get("object_nat", []))
    known_names_snapshot = set(parsed_data.get("network_objects", {}).keys()) | set(parsed_data.get("object_groups", {}).keys())

    line("=" * 70)
    line("Migration Reconciliation Report")
    line(f"Source: {source_path}")
    line("=" * 70)
    line()
    line("Source config contents (as parsed):")
    for k, v in source_counts.items():
        line(f"  {k}: {v}")
    line(f"  twice_nat active: {twice_nat_active} | inactive: {twice_nat_inactive}")
    line(f"  object_nat active: {object_nat_active} | inactive: {object_nat_inactive}")
    if object_nat_inactive > 0:
        line()
        line(f"  NOTE: {object_nat_inactive} Object NAT (Auto-NAT / Section 2) rule(s) are marked "
             f"'inactive' in the source config. FMC's AutoNatRules API has no enabled/disabled "
             f"field to mirror this (the rule's mere existence IS its enabled state), so push_to_fmc() "
             f"deliberately OMITS these rather than create an always-on rule that misrepresents a "
             f"disabled ASA rule. They are intentionally excluded from the Object NAT Rules count "
             f"below, not silently dropped.")
    line()

    # Run the exact same in-process pipeline push_to_fmc() uses, in dry-run (no network calls).
    replicator = FMCReplicator(host="reconcile.local", username="reconcile", password="unused", dry_run=True)
    push_to_fmc(
        parsed_data,
        replicator,
        target_nat_policy_uuid="reconcile-nat-policy",
        target_acp_uuid="reconcile-acp",
    )

    # push_to_fmc() calls expand_literal_service_group_members() internally, which ADDS
    # synthesized named service objects to parsed_data["service_objects"] for every literal
    # port-object/service-object member found in a service group (see that function's
    # docstring). That is expected, correct behavior, not a discrepancy — a config with 0 named
    # `object service` objects but several `object-group service` groups full of literal ports
    # (a very common real-world pattern) will legitimately end up with N synthesized objects.
    # The Service Objects category is reconciled against the POST-expansion count for this
    # reason, not the raw source snapshot above (which is what the "Source config contents"
    # section reports, and remains an accurate description of the raw source file).
    synthesized_service_object_count = len(parsed_data.get("service_objects", {})) - source_counts["service_objects"]
    if synthesized_service_object_count > 0:
        line(f"  NOTE: {synthesized_service_object_count} service object(s) were auto-synthesized "
             f"from literal port-object/service-object members inside object-group service "
             f"definitions (no named `object service` existed for them in the source config). "
             f"This is expected — see expand_literal_service_group_members().")
        line()

    # Same idea, but for expand_literal_nat_addresses(): a NAT rule that maps to an inline IP
    # literal instead of a named object (e.g. `nat (inside,outside) static 203.0.113.5`) gets a
    # synthesized named Host object (AUTO_NAT_HOST_<ip>) so FMC's NAT rule schema -- which only
    # ever accepts an {id, type} object reference, never an inline value -- has something to
    # point to. Network Objects is reconciled against the POST-expansion count for the same
    # reason Service Objects is above.
    synthesized_nat_host_count = len(parsed_data.get("network_objects", {})) - source_counts["network_objects"]
    if synthesized_nat_host_count > 0:
        line(f"  NOTE: {synthesized_nat_host_count} network object(s) were auto-synthesized from "
             f"inline IP-literal mapped/real addresses used directly in `nat` commands (no named "
             f"`object network` existed for them in the source config). This is expected — see "
             f"expand_literal_nat_addresses().")
        line()

    def category_totals(category):
        items = replicator.log_summary.get(category, [])
        created = [x for x in items if x["status"] == "CREATED"]
        skipped = [x for x in items if x["status"] == "SKIPPED"]
        failed = [x for x in items if x["status"] == "FAILED"]
        return created, skipped, failed

    def check_category(label, source_count, category):
        nonlocal ok
        created, skipped, failed = category_totals(category)
        processed = len(created) + len(skipped) + len(failed)
        line(f"[{label}] source={source_count}  processed={processed}  "
             f"(created={len(created)}, skipped={len(skipped)}, failed={len(failed)})")
        if failed:
            ok = False
            line(f"  FAIL: {len(failed)} item(s) reported FAILED:")
            for f in failed[:20]:
                line(f"    - {f.get('name')}: {f.get('detail')}")
            if len(failed) > 20:
                line(f"    ... and {len(failed) - 20} more")
        if processed != source_count:
            ok = False
            line(f"  FAIL: processed count ({processed}) != source count ({source_count}) "
                 f"— {source_count - processed} item(s) unaccounted for.")
        return created, skipped, failed

    line("-" * 70)
    line("Category reconciliation:")
    line("-" * 70)
    check_category("Network Objects",
                    source_counts["network_objects"] + synthesized_nat_host_count,
                    "Network Objects")
    check_category("Network Groups", source_counts["object_groups"], "Network Groups")
    check_category("Service Objects",
                    source_counts["service_objects"] + synthesized_service_object_count,
                    "Service Objects")
    check_category("Service Groups", source_counts["service_groups"], "Service Groups")

    # NAT rules: push_to_fmc() attempts every twice_nat rule (active and inactive — inactive
    # ones are pushed with enabled=False, not skipped), so processed should equal the full count,
    # not just the active count.
    nat_created, nat_skipped, nat_failed = check_category("NAT Rules", source_counts["twice_nat"], "NAT Rules")

    # Cross-check: every rule NOT represented in log_summary["NAT Rules"] was silently dropped by
    # the "missing objects in FMC mapping" skip inside push_to_fmc() (which does not add a
    # log_summary entry at all — it only logs a warning). Reconstruct which raw source lines those
    # were by diffing against what we know was processed.
    processed_nat_count = len(nat_created) + len(nat_skipped) + len(nat_failed)
    if processed_nat_count < source_counts["twice_nat"]:
        ok = False
        dropped_count = source_counts["twice_nat"] - processed_nat_count
        line()
        line(f"  Investigating {dropped_count} NAT rule(s) dropped before reaching post_objects_bulk() "
             f"(unresolved object reference — see 'Skipping NAT rule N' warnings above in the run log):")
        # Recompute which indices would be skipped, mirroring push_to_fmc()'s own resolution logic,
        # so we can print the exact source line for investigation. A reference is unresolved
        # either because the parser produced None for it (a parsing gap — see the "dynamic
        # source + static destination" bug this harness was built to catch) or because it names
        # an object/group that simply doesn't exist anywhere in the source config (a real
        # dangling reference in the ASA config itself, not a tooling bug).
        for idx, nat in enumerate(twice_nat_snapshot):
            refs = {}
            # real_src: "any" is a valid, deliberate omission (no originalSource), not a gap.
            real_src = nat.get("real_src")
            if real_src and real_src.lower() != "any":
                refs["real_src"] = real_src
            # mapped_src: only expected to name an object/group when mapped_src_kind is "object"
            # or "pat-pool" -- "interface" kind legitimately has no name to resolve.
            if nat.get("mapped_src_kind") in ("object", "pat-pool") and nat.get("mapped_src"):
                refs["mapped_src"] = nat.get("mapped_src")
            # Destination clause is entirely optional (source-only rules, e.g. for `dns`); only
            # check it when one is actually present.
            if nat.get("real_dst"):
                refs["real_dst"] = nat.get("real_dst")
                if nat.get("mapped_dst_kind") == "object" and nat.get("mapped_dst"):
                    refs["mapped_dst"] = nat.get("mapped_dst")
            # An inline IP literal is not a dangling reference -- expand_literal_nat_addresses()
            # auto-synthesizes a named Host object for it, so it's expected to be absent from the
            # PRE-push known_names_snapshot.
            bad = {k: v for k, v in refs.items()
                   if v is None or (v not in known_names_snapshot and not _looks_like_ip_literal(v))}
            if bad:
                reasons = ", ".join(
                    f"{k}={v!r} ({'not parsed (None)' if v is None else 'no matching object/group in source config'})"
                    for k, v in bad.items()
                )
                line(f"    - rule #{idx + 1}: {reasons} — raw: {nat.get('raw')}")

    # Object NAT (Auto-NAT / Section 2) rules: push_to_fmc() attempts every ACTIVE object_nat
    # rule (inactive ones are intentionally omitted -- see NOTE above -- so the expected count
    # here is object_nat_active, not the raw source_counts["object_nat"] total).
    line()
    obj_nat_created, obj_nat_skipped, obj_nat_failed = check_category(
        "Object NAT Rules", object_nat_active, "Object NAT Rules")

    processed_obj_nat_count = len(obj_nat_created) + len(obj_nat_skipped) + len(obj_nat_failed)
    if processed_obj_nat_count < object_nat_active:
        ok = False
        dropped_count = object_nat_active - processed_obj_nat_count
        line()
        line(f"  Investigating {dropped_count} active Object NAT rule(s) dropped before reaching "
             f"post_objects_bulk() (unresolved object reference — see 'Skipping rule for' warnings "
             f"above in the run log):")
        for idx, nat in enumerate(object_nat_snapshot):
            if nat.get("inactive"):
                continue
            refs = {"object_name": nat.get("object_name")}
            if nat.get("mapped_kind") in ("object", "pat-pool") and nat.get("mapped_address"):
                refs["mapped_address"] = nat.get("mapped_address")
            # An inline IP literal mapped_address (mapped_kind == "object") is NOT a dangling
            # reference -- expand_literal_nat_addresses() auto-synthesizes a named Host object
            # for it before push_to_fmc resolves anything, so it's expected to be absent from
            # the PRE-push known_names_snapshot.
            bad = {k: v for k, v in refs.items()
                   if v is None or (v not in known_names_snapshot and not _looks_like_ip_literal(v))}
            if bad:
                reasons = ", ".join(
                    f"{k}={v!r} ({'not parsed (None)' if v is None else 'no matching object/group in source config'})"
                    for k, v in bad.items()
                )
                line(f"    - rule #{idx + 1}: {reasons} — raw: {nat.get('raw')}")

    # Content-level check for groups: the category counts above only prove that every group
    # NAME made it into a create/skip/fail bucket -- they do NOT prove the group's *members*
    # survived translation. A group that was silently emptied out (e.g. the historical
    # translate_service_groups_to_fmc() bug, where "port"/"service" members were dropped and
    # only "group" members were ever translated) still reconciles cleanly under a name-only
    # count. This re-runs the translation functions directly against the pipeline's own
    # (post-expansion, post-sanitize) parsed_data and compares each group's member count against
    # its resulting FMC payload's "objects" list length -- these must match 1:1 after
    # expand_literal_service_group_members()/sanitize_parsed_names() have already normalized
    # every member to a single named reference.
    line("-" * 70)
    line("Group content reconciliation (member-level, not just name-level):")
    line("-" * 70)

    def check_group_membership(label, groups_dict, translate_fn):
        nonlocal ok
        payloads = {p["name"]: p for p in translate_fn(parsed_data)}
        mismatches = []
        for group_name, group_members in groups_dict.items():
            expected = len(group_members) if isinstance(group_members, list) else len(group_members.get("items", []))
            payload = payloads.get(group_name, {})
            actual = len(payload.get("objects", [])) + len(payload.get("literals", []))
            if actual != expected:
                mismatches.append((group_name, expected, actual))
        if mismatches:
            ok = False
            line(f"  FAIL: {len(mismatches)} {label} group(s) have a member-count mismatch "
                 f"between the source and the translated FMC payload:")
            for name, expected, actual in mismatches[:20]:
                line(f"    - '{name}': source has {expected} member(s), FMC payload has {actual}")
            if len(mismatches) > 20:
                line(f"    ... and {len(mismatches) - 20} more")
        else:
            line(f"  OK: all {len(groups_dict)} {label} group(s) have matching member counts.")

    check_group_membership("Network", parsed_data.get("object_groups", {}), translate_network_groups_to_fmc)
    check_group_membership("Service", parsed_data.get("service_groups", {}), translate_service_groups_to_fmc)

    line()
    line("=" * 70)
    line("RESULT: " + ("PASS — every source object/group/NAT rule was accounted for." if ok
                        else "FAIL — see discrepancies above before trusting this migration."))
    line("=" * 70)

    return report, ok


def main():
    parser = argparse.ArgumentParser(
        description="Reconcile a source ASA config against replicate_config.py's dry-run FMC "
                     "push pipeline, to prove every object/object-group/NAT rule was accounted for."
    )
    parser.add_argument("--source", required=True, help="Path to the raw ASA/FTD running-config text file.")
    parser.add_argument("--output", default=None, help="Path to write the reconciliation report (default: stdout).")
    args = parser.parse_args()

    report_lines, ok = reconcile(args.source)
    report_text = "\n".join(report_lines)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report_text + "\n")
        print(f"Reconciliation report written to {args.output}")
        print("RESULT: " + ("PASS" if ok else "FAIL"))
    else:
        print(report_text)

    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
