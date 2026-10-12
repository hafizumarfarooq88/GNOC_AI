#!/usr/bin/env python3
import argparse
import sys
import json
import re
import ipaddress
from parse_cisco_config import CiscoConfigParser
from analyze_change_request import ChangeRequestParser, ConfigEvaluator

def get_clean_object_name(net_str):
    # Generates a standard descriptive object name
    net_str = net_str.strip()
    if '/' in net_str:
        ip, cidr = net_str.split('/')
        return f"OBJ_{ip.replace('.', '_')}_{cidr}"
    return f"OBJ_{net_str.replace('.', '_')}_32"

class TargetACLUndetermined(Exception):
    """Raised when the target ACL for a new rule cannot be confidently determined
    from the existing configuration and no --acl-name was supplied explicitly."""
    pass

def generate_asa_commands(flow, config_data=None, acl_name=None, nat_ok=False, acl_ok=False):
    source = flow["source"]
    destination = flow["destination"]
    proto = flow["protocol"].lower()
    port = flow["port"].lower()

    config = config_data or {}
    existing_objects = config.get("network_objects", {})
    existing_acls = config.get("acls", {})
    
    # 1. Determine if we need to create source and destination network objects
    src_obj_name = None
    dst_obj_name = None
    commands = []
    
    # Check if existing object matches the source
    for name, obj in existing_objects.items():
        if obj.get("type") == "host" and obj.get("value") == source:
            src_obj_name = name
            break
        elif obj.get("type") == "subnet" and f"{obj.get('ip')}" == source:
            src_obj_name = name
            break
            
    if not src_obj_name:
        src_obj_name = get_clean_object_name(source)
        commands.append(f"object network {src_obj_name}")
        if '/' in source:
            net = ipaddress.ip_network(source, strict=False)
            commands.append(f"  subnet {net.network_address} {net.netmask}")
        else:
            commands.append(f"  host {source}")
            
    # Check if existing object matches the destination
    for name, obj in existing_objects.items():
        if obj.get("type") == "host" and obj.get("value") == destination:
            dst_obj_name = name
            break
        elif obj.get("type") == "subnet" and f"{obj.get('ip')}" == destination:
            dst_obj_name = name
            break
            
    if not dst_obj_name:
        dst_obj_name = get_clean_object_name(destination)
        commands.append(f"object network {dst_obj_name}")
        if '/' in destination:
            net = ipaddress.ip_network(destination, strict=False)
            commands.append(f"  subnet {net.network_address} {net.netmask}")
        else:
            commands.append(f"  host {destination}")

    # 2. Add ACL rule, unless the flow evaluator already confirmed an existing ACL rule
    # covers this exact source/destination/service (acl_ok). Emitting a redundant permit
    # line isn't incorrect on its own, but it clutters the change and risks the operator
    # pasting a duplicate rule into production.
    if not acl_ok:
        # Determine the target ACL: an explicit --acl-name always wins. Otherwise, only accept
        # an auto-detected name when exactly one existing ACL confidently matches; ASA ACL names
        # are arbitrary, so guessing wrong (or silently defaulting to "inside_access_in") can attach
        # the rule to the wrong interface/ACL entirely. Fail loudly instead of guessing.
        if acl_name:
            target_acl = acl_name
        else:
            candidates = [name for name in existing_acls.keys()
                          if 'inside' in name.lower() and 'access' in name.lower()]
            if len(candidates) == 1:
                target_acl = candidates[0]
            elif len(candidates) > 1:
                raise TargetACLUndetermined(
                    f"Multiple ACLs match the 'inside'/'access' heuristic ({candidates}); "
                    f"cannot confidently determine the target ACL. Re-run with --acl-name to specify it."
                )
            else:
                raise TargetACLUndetermined(
                    "Could not determine the target ACL from the existing configuration "
                    "(no ACL name containing both 'inside' and 'access' was found). "
                    "Re-run with --acl-name to specify it explicitly."
                )

        port_str = ""
        if port != "any" and port != "ip":
            port_str = f" eq {port}"

        commands.append(f"! Access list configuration")
        commands.append(f"access-list {target_acl} extended permit {proto} object {src_obj_name} object {dst_obj_name}{port_str}")
    else:
        commands.append(f"! ACL: an existing rule already permits this flow (acl_ok=True) — no new access-list line generated.")

    # 3. Add NAT Exemption (Twice NAT), unless the flow evaluator already confirmed this flow
    # is NAT-exempt (nat_ok) — either via an existing Twice NAT rule or a static Object NAT
    # (Auto-NAT) identity rule (object mapped to its own real address). Generating a second,
    # redundant Twice NAT exemption for an already-exempt pair is at best clutter and at worst
    # a duplicate/conflicting NAT entry pasted into production — exactly what this tool exists
    # to prevent. See analyze_change_request.py's _object_nat_identity_match() for the same check.
    if not nat_ok:
        commands.append(f"! Twice NAT configuration (VPN NAT Exemption)")
        commands.append(f"nat (inside,outside) source static {src_obj_name} {src_obj_name} destination static {dst_obj_name} {dst_obj_name} no-proxy-arp route-lookup")
    else:
        commands.append(f"! NAT: flow is already NAT-exempt (nat_ok=True, via Twice NAT or Object NAT identity) — no new NAT rule generated.")

    return "\n".join(commands)

def generate_fmc_payloads(flow, config_data=None, domain_uuid=None, policy_uuid=None):
    source = flow["source"]
    destination = flow["destination"]
    proto = flow["protocol"].upper()
    port = flow["port"].upper()
    
    src_name = get_clean_object_name(source)
    dst_name = get_clean_object_name(destination)
    
    # 1. Create network object payload
    src_payload = {
        "name": src_name,
        "type": "Network" if '/' in source else "Host",
        "value": source
    }
    
    dst_payload = {
        "name": dst_name,
        "type": "Network" if '/' in destination else "Host",
        "value": destination
    }
    
    # 2. Access Rule Payload
    # FMC Access rule schema
    access_rule_payload = {
        "type": "AccessRule",
        "name": f"CR_ALLOW_{src_name}_TO_{dst_name}",
        "action": "PERMIT",
        "enabled": True,
        "sendEventsToFMC": True,
        "sourceNetworks": {
            "objects": [
                {
                    "type": "Network" if '/' in source else "Host",
                    "name": src_name
                }
            ]
        },
        "destinationNetworks": {
            "objects": [
                {
                    "type": "Network" if '/' in destination else "Host",
                    "name": dst_name
                }
            ]
        }
    }
    
    # Handle service port mapping
    if port != "ANY":
        # Note: In production FMC, we reference a port object, but this payload provides the model structure
        access_rule_payload["destinationPorts"] = [
            {
                "type": "PortObjectReference",
                "name": f"{proto}_{port}"
            }
        ]
        
    # domainUUID/policyUUID are only known at push time. If the caller supplied real values
    # (via --domain-uuid/--policy-uuid) substitute them so the payload is directly usable by an
    # automation tool. Otherwise, keep the {placeholder} form for the LLM/human to read, but
    # explicitly flag the payload as unresolved so it can't be silently fed into replicate_config.py
    # or another automation tool as if it were a ready-to-send request.
    domain_segment = domain_uuid if domain_uuid else "{domainUUID}"
    policy_segment = policy_uuid if policy_uuid else "{policyUUID}"
    unresolved = []
    if not domain_uuid:
        unresolved.append("domainUUID")
    if not policy_uuid:
        unresolved.append("policyUUID")

    payload = {
        "object_creation": {
            "endpoints": [
                {"method": "POST", "path": f"/api/fmc_config/v1/domain/{domain_segment}/object/networks", "body": src_payload},
                {"method": "POST", "path": f"/api/fmc_config/v1/domain/{domain_segment}/object/networks", "body": dst_payload}
            ]
        },
        "access_rule": {
            "method": "POST",
            "path": f"/api/fmc_config/v1/domain/{domain_segment}/policy/accesspolicies/{policy_segment}/accessrules",
            "body": access_rule_payload
        }
    }

    if unresolved:
        payload["_unresolved_placeholders"] = unresolved
        payload["_warning"] = (
            f"This payload still contains unresolved template placeholder(s): {', '.join(unresolved)}. "
            "It is a model/reference structure, not a ready-to-send request. Re-run with "
            "--domain-uuid/--policy-uuid to produce a payload safe for direct use by automation "
            "tools (e.g. replicate_config.py)."
        )

    return payload

def main():
    parser = argparse.ArgumentParser(description="Generate Cisco ASA commands or FMC API payloads for blocked flows.")
    parser.add_argument("--request", required=True, help="Path to change request document.")
    parser.add_argument("--config", default=None, help="Parsed JSON configuration file path (optional, used to avoid duplicate rules).")
    parser.add_argument("--platform", choices=["asa", "fmc"], default="asa", help="Target platform (default: asa).")
    parser.add_argument("--output", default=None, help="Path to write output commands.")
    parser.add_argument("--acl-name", default=None,
                         help="Target ACL name for generated ASA rules. Required if it cannot be "
                              "confidently auto-detected from the existing configuration.")
    parser.add_argument("--domain-uuid", default=None,
                         help="FMC domain UUID to substitute into generated FMC payloads (platform=fmc).")
    parser.add_argument("--policy-uuid", default=None,
                         help="FMC Access Control Policy UUID to substitute into generated FMC payloads (platform=fmc).")
    args = parser.parse_args()
    
    # Load config if supplied
    config_data = None
    if args.config:
        try:
            with open(args.config, 'r', encoding='utf-8') as f:
                config_data = json.load(f)
        except Exception as e:
            print(f"Warning: Could not read configuration JSON: {e}", file=sys.stderr)
            
    cr_parser = ChangeRequestParser(args.request)
    flows = cr_parser.parse()
    
    if not flows:
        print(f"No traffic flows found in change request: {args.request}", file=sys.stderr)
        sys.exit(1)
        
    evaluator = ConfigEvaluator(config_data or {})
    
    if args.platform == "asa":
        all_commands = []
        for i, flow in enumerate(flows):
            # Evaluate the flow against the existing config (if provided) so we know exactly
            # which pieces (routing/VPN/NAT/ACL) are already satisfied, rather than blindly
            # regenerating everything every time.
            nat_ok = False
            acl_ok = False
            if config_data:
                report = evaluator.evaluate_flow(flow)
                is_ok = report["routing_ok"] and report["vpn_ok"] and report["nat_ok"] and report["acl_ok"]
                if is_ok:
                    print(f"Flow {flow['source']} -> {flow['destination']} is already whitelisted. Skipping.")
                    continue
                nat_ok = report["nat_ok"]
                acl_ok = report["acl_ok"]
                if not report["routing_ok"] or not report["vpn_ok"]:
                    print(
                        f"Warning: flow {flow['source']} -> {flow['destination']} is missing routing "
                        f"and/or VPN encryption-domain coverage (routing_ok={report['routing_ok']}, "
                        f"vpn_ok={report['vpn_ok']}). This script only generates ACL/NAT commands — "
                        f"a route and/or crypto ACL / VTI change is required separately and is NOT "
                        f"included in the generated output below.",
                        file=sys.stderr
                    )

            print(f"Generating ASA commands for flow: {flow['source']} -> {flow['destination']}")
            try:
                commands = generate_asa_commands(flow, config_data, acl_name=args.acl_name,
                                                  nat_ok=nat_ok, acl_ok=acl_ok)
            except TargetACLUndetermined as e:
                print(f"Error: {e}", file=sys.stderr)
                sys.exit(1)
            all_commands.append(commands)
            
        final_output = "\n\n".join(all_commands)
        
    else:  # fmc
        all_payloads = []
        for i, flow in enumerate(flows):
            if config_data:
                report = evaluator.evaluate_flow(flow)
                is_ok = report["routing_ok"] and report["vpn_ok"] and report["nat_ok"] and report["acl_ok"]
                if is_ok:
                    print(f"Flow {flow['source']} -> {flow['destination']} is already whitelisted. Skipping.")
                    continue
                    
            print(f"Generating FMC payloads for flow: {flow['source']} -> {flow['destination']}")
            payloads = generate_fmc_payloads(flow, config_data, domain_uuid=args.domain_uuid, policy_uuid=args.policy_uuid)
            all_payloads.append(payloads)
            
        final_output = json.dumps(all_payloads, indent=4)
        
    if args.output:
        try:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(final_output)
            print(f"Commands successfully written to {args.output}")
        except Exception as e:
            print(f"Error writing output file: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print("\n=== GENERATED CONFIGURATION ===")
        print(final_output)

if __name__ == "__main__":
    main()
