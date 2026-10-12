#!/usr/bin/env python3
"""
cleanup_dta_objects.py -- one-off utility to remove everything this toolkit created on a real FMC
during a test/demo-prep run, so a later live demo starts from a clean slate.

SAFETY: only ever deletes an item that carries BOTH the "DTA_" name prefix AND the
"Deployed_Through_API" description -- the exact same fingerprint the toolkit itself uses to
recognize "this is provably something I created, not a pre-existing FMC object" (see
fmc_toolkit.py's resolve_existing_by_fingerprint()/resolve_existing_group_by_fingerprint()). NAT
rules have no name field, so for those the description tag alone is checked. Nothing without this
exact fingerprint is ever touched. Deletion order: NAT rules first (releases every object/group
reference), then groups (dependency-aware retry -- a group nesting another DTA_ group can only be
deleted after its parent), then objects last.

This is a standalone script, not part of the 9 protected/standalone migration scripts -- it does
not create anything, and is not meant to be run against a real environment casually.
"""
import sys
import json
import time
import getpass
import argparse

import requests
import urllib3

DTA_NAME_PREFIX = "DTA_"
DTA_DESCRIPTION = "Deployed_Through_API"


def get_all_items(base_url, headers, verify, path):
    items = []
    url = f"{base_url}{path}"
    sep = "&" if "?" in path else "?"
    url += f"{sep}limit=1000"
    while url:
        r = requests.get(url, headers=headers, verify=verify, timeout=30)
        r.raise_for_status()
        data = r.json()
        items.extend(data.get("items", []))
        next_link = data.get("links", {}).get("next")
        if not next_link:
            paging_next = data.get("paging", {}).get("next")
            if isinstance(paging_next, list) and paging_next:
                next_link = paging_next[0]
        url = next_link if next_link else None
        if url and not url.startswith("http"):
            url = f"{base_url}{url}"
    return items


def is_ours_named(item):
    return (item.get("name") or "").startswith(DTA_NAME_PREFIX) and item.get("description") == DTA_DESCRIPTION


def is_ours_nat(item):
    return item.get("description") == DTA_DESCRIPTION


def delete_many(base_url, headers, verify, path_prefix, items, label):
    """Sequential, one at a time -- this FMC rejects concurrent write/delete operations outright
    ("Parallel add/update/delete operations are blocked"), confirmed live after an earlier
    ThreadPoolExecutor version of this hit a wall of 429s and deleted almost nothing. Retries a
    429 with backoff (a handful still happen even sequentially, e.g. right after a large delete
    burst) before giving up on that one item.
    """
    if not items:
        print(f"  {label}: 0 to delete.")
        return [], []

    ok, failed = [], []
    for i, item in enumerate(items, 1):
        url = f"{base_url}{path_prefix}/{item['id']}"
        last_err = None
        for attempt in range(5):
            try:
                r = requests.delete(url, headers=headers, verify=verify, timeout=30)
                if r.status_code in (200, 202, 204):
                    ok.append(item)
                    last_err = None
                    break
                if r.status_code == 429:
                    last_err = f"429 - {r.text[:200]}"
                    time.sleep(min(2 ** attempt, 15))
                    continue
                last_err = f"{r.status_code} - {r.text[:200]}"
                break
            except Exception as e:
                last_err = str(e)
                time.sleep(min(2 ** attempt, 15))
        if last_err:
            failed.append((item, last_err))
        if i % 100 == 0 or i == len(items):
            print(f"  {label}: {i}/{len(items)} attempted ({len(ok)} deleted so far)...")

    print(f"  {label}: {len(ok)} deleted, {len(failed)} failed.")
    for item, err in failed[:10]:
        print(f"    FAILED: {item.get('name') or item.get('id')} -- {err}")
    return ok, failed


def main():
    parser = argparse.ArgumentParser(description="Delete every DTA_-fingerprinted item from a real FMC.")
    parser.add_argument("--host", required=True)
    parser.add_argument("--username", required=True)
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument("--nat-policy-id", required=True)
    parser.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    args = parser.parse_args()

    if args.insecure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    verify = not args.insecure
    base_url = f"https://{args.host}"
    password = getpass.getpass(f"FMC password for {args.username}@{args.host} (hidden as you type): ")

    resp = requests.post(f"{base_url}/api/fmc_platform/v1/auth/generatetoken",
                          auth=(args.username, password), verify=verify, timeout=20)
    resp.raise_for_status()
    token = resp.headers.get("X-auth-access-token")
    domain = resp.headers.get("DOMAIN_UUID")
    password = None
    if not token or not domain:
        print("Authentication failed.")
        sys.exit(1)
    headers = {"X-auth-access-token": token, "Content-Type": "application/json"}
    print(f"Authenticated. Domain: {domain}")

    nat_pol = args.nat_policy_id
    manual_path = f"/api/fmc_config/v1/domain/{domain}/policy/ftdnatpolicies/{nat_pol}/manualnatrules"
    auto_path = f"/api/fmc_config/v1/domain/{domain}/policy/ftdnatpolicies/{nat_pol}/autonatrules"

    print("\nFetching everything to identify DTA_-fingerprinted items (read-only so far)...")
    manual_rules = [i for i in get_all_items(base_url, headers, verify, f"{manual_path}?expanded=true") if is_ours_nat(i)]
    auto_rules = [i for i in get_all_items(base_url, headers, verify, f"{auto_path}?expanded=true") if is_ours_nat(i)]
    net_groups = [i for i in get_all_items(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/networkgroups?expanded=true") if is_ours_named(i)]
    svc_groups = [i for i in get_all_items(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/portobjectgroups?expanded=true") if is_ours_named(i)]
    hosts = [i for i in get_all_items(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/hosts?expanded=true") if is_ours_named(i)]
    networks = [i for i in get_all_items(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/networks?expanded=true") if is_ours_named(i)]
    ranges = [i for i in get_all_items(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/ranges?expanded=true") if is_ours_named(i)]
    fqdns = [i for i in get_all_items(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/fqdns?expanded=true") if is_ours_named(i)]
    ports = [i for i in get_all_items(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/protocolportobjects?expanded=true") if is_ours_named(i)]

    total = len(manual_rules) + len(auto_rules) + len(net_groups) + len(svc_groups) + \
        len(hosts) + len(networks) + len(ranges) + len(fqdns) + len(ports)
    print(f"\nFound (all DTA_ + Deployed_Through_API fingerprinted, nothing else):")
    print(f"  Manual/Twice NAT rules: {len(manual_rules)}")
    print(f"  Auto/Object NAT rules:  {len(auto_rules)}")
    print(f"  Network groups:         {len(net_groups)}")
    print(f"  Service groups:         {len(svc_groups)}")
    print(f"  Hosts:                  {len(hosts)}")
    print(f"  Networks:               {len(networks)}")
    print(f"  Ranges:                 {len(ranges)}")
    print(f"  FQDNs:                  {len(fqdns)}")
    print(f"  Protocol/port objects:  {len(ports)}")
    print(f"  TOTAL:                  {total}")

    if not args.yes:
        val = input(f"\nType 'yes' to permanently delete all {total} of these from {args.host}: ").strip().lower()
        if val != "yes":
            print("Not proceeding. Nothing was deleted.")
            sys.exit(0)

    print("\n--- Deleting NAT rules ---")
    delete_many(base_url, headers, verify, manual_path, manual_rules, "Manual/Twice NAT rules")
    delete_many(base_url, headers, verify, auto_path, auto_rules, "Auto/Object NAT rules")

    print("\n--- Deleting groups (dependency-aware retry) ---")
    groups_endpoint = {
        "NetworkGroup": (f"/api/fmc_config/v1/domain/{domain}/object/networkgroups", net_groups),
        "PortObjectGroup": (f"/api/fmc_config/v1/domain/{domain}/object/portobjectgroups", svc_groups),
    }
    for label, (path, items) in groups_endpoint.items():
        remaining = list(items)
        for attempt in range(4):
            if not remaining:
                break
            ok, failed = delete_many(base_url, headers, verify, path, remaining, f"{label} (pass {attempt + 1})")
            remaining = [item for item, _ in failed]
        if remaining:
            print(f"  WARNING: {len(remaining)} {label}(s) still could not be deleted after retries: "
                  f"{[i.get('name') for i in remaining]}")

    print("\n--- Deleting objects ---")
    delete_many(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/hosts", hosts, "Hosts")
    delete_many(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/networks", networks, "Networks")
    delete_many(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/ranges", ranges, "Ranges")
    delete_many(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/fqdns", fqdns, "FQDNs")
    delete_many(base_url, headers, verify, f"/api/fmc_config/v1/domain/{domain}/object/protocolportobjects", ports, "Protocol/port objects")

    print("\nDone.")


if __name__ == "__main__":
    main()
