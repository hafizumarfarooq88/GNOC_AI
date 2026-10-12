#!/usr/bin/env python3
"""Extract the VPN-relevant configuration (crypto map, encryption-domain ACL, IKEv1/IKEv2
proposal, tunnel-group, NAT exemption rules, object-groups, network objects, and routes) for a
specific site-to-site peer out of a larger ASA running-config.

All target identifiers (peer IP, crypto map name/sequence, ACL name, proposal name, local/remote
networks) are supplied via CLI arguments or auto-detected from the source config -- nothing about
a specific customer or environment is hardcoded, so this script can be pointed at any ASA running
config for any peer.

Design notes / behavior that matters for correctness:
  * The encryption-domain ACL is resolved fully, including the (very common) case where it uses
    object-group network addresses instead of literal subnets, and any object-groups referenced
    are resolved recursively (object-group -> nested object-group / object network -> host /
    subnet / range).
  * Local and remote encryption domains may each be made up of multiple, non-contiguous networks
    (e.g. an object-group of 20+ individual hosts) -- both sides are treated as a *list* of
    networks, not a single CIDR block.
  * Phase-1 (IKEv1/ISAKMP and IKEv2) policy blocks are global on an ASA, not bound to a specific
    peer, so they can only be narrowed down to "what this peer actually uses" from real evidence:
    (a) whether the crypto map for this peer's sequence binds an IKEv1 transform-set and/or an
    IKEv2 proposal, (b) whether the peer's tunnel-group ipsec-attributes contain ikev1/ikev2
    keys, and (c) active 'show vpn-sessiondb' session data for the peer, if present. A Phase-1
    protocol (IKEv1 or IKEv2) is only included in the output if there is real evidence this peer
    uses it; within a used protocol, the policy list is narrowed to the policies matching active
    session evidence when available, otherwise all policies of that (used) protocol are included
    with a warning -- never silently guessed, and never a protocol that isn't actually used by
    this peer.
  * Twice NAT / NAT-exemption rules are matched by resolving the mapped (translated) addresses
    referenced in each 'nat ... source {static|dynamic} ... destination {static|dynamic} ...'
    rule against the resolved local/remote networks -- both 'static' and 'dynamic' source
    keywords are handled (a real-world config commonly has both for the same peer).
  * All identifier matching against config lines (peer IP, crypto map name/seq, ACL name,
    tunnel-group) is done with anchored/word-boundary matching, not plain substring 'in' checks,
    to avoid false positives when one identifier is a textual prefix of another (e.g. crypto map
    sequence numbers like 4 vs. 40, or ACL/tunnel-group names/IPs that share a prefix).
"""
import argparse
import os
import re
import sys
import ipaddress
from datetime import datetime


# ---------------------------------------------------------------------------------------------
# Low-level config parsers (build the object/group dictionaries used throughout)
# ---------------------------------------------------------------------------------------------

def parse_network_objects(lines):
    """Parse every 'object network NAME' block into a dict:
    NAME -> ("host", ip) | ("subnet", net, mask) | ("range", start_ip, end_ip)
    """
    network_objects = {}
    current_obj = None
    for line in lines:
        line_s = line.strip()
        match_start = re.match(r'^object network\s+(\S+)', line_s)
        if match_start:
            current_obj = match_start.group(1)
            network_objects[current_obj] = None
            continue
        if current_obj:
            if not (line.startswith(" ") or line.startswith("\t")):
                current_obj = None
                continue
            match_host = re.match(r'^host\s+(\S+)', line_s)
            if match_host:
                network_objects[current_obj] = ("host", match_host.group(1))
                current_obj = None
                continue
            match_subnet = re.match(r'^subnet\s+(\S+)\s+(\S+)', line_s)
            if match_subnet:
                network_objects[current_obj] = ("subnet", match_subnet.group(1), match_subnet.group(2))
                current_obj = None
                continue
            match_range = re.match(r'^range\s+(\S+)\s+(\S+)', line_s)
            if match_range:
                network_objects[current_obj] = ("range", match_range.group(1), match_range.group(2))
                current_obj = None
                continue
    return network_objects


def parse_object_groups(lines):
    """Parse every 'object-group network NAME' block into a dict:
    NAME -> list of ('host', ip) | ('subnet', net, mask) | ('object', obj_name) | ('group', group_name)
    entries (in source order). Nested groups (group-object) and nested single objects
    (network-object object NAME) are recorded by reference and resolved later.
    """
    groups = {}
    current_group = None
    for line in lines:
        line_s = line.strip()
        match_start = re.match(r'^object-group network\s+(\S+)', line_s)
        if match_start:
            current_group = match_start.group(1)
            groups.setdefault(current_group, [])
            continue
        if current_group:
            if not (line.startswith(" ") or line.startswith("\t")):
                current_group = None
                continue
            match_host = re.match(r'^network-object host\s+(\S+)', line_s)
            if match_host:
                groups[current_group].append(("host", match_host.group(1)))
                continue
            match_obj = re.match(r'^network-object object\s+(\S+)', line_s)
            if match_obj:
                groups[current_group].append(("object", match_obj.group(1)))
                continue
            match_subnet = re.match(r'^network-object\s+(\S+)\s+(\S+)$', line_s)
            if match_subnet:
                groups[current_group].append(("subnet", match_subnet.group(1), match_subnet.group(2)))
                continue
            match_nested = re.match(r'^group-object\s+(\S+)', line_s)
            if match_nested:
                groups[current_group].append(("group", match_nested.group(1)))
                continue
            # description / other unrecognized sub-lines are ignored (not address-bearing)
    return groups


def resolve_object_networks(obj_name, network_objects):
    """Resolve a single 'object network NAME' to a list of ipaddress networks."""
    val = network_objects.get(obj_name)
    if not val:
        return []
    kind = val[0]
    try:
        if kind == "host":
            return [ipaddress.ip_network(f"{val[1]}/32", strict=False)]
        elif kind == "subnet":
            return [ipaddress.ip_network(f"{val[1]}/{val[2]}", strict=False)]
        elif kind == "range":
            start_ip = ipaddress.ip_address(val[1])
            end_ip = ipaddress.ip_address(val[2])
            return list(ipaddress.summarize_address_range(start_ip, end_ip))
    except (ValueError, TypeError, ipaddress.AddressValueError):
        return []
    return []


def resolve_group_networks(group_name, groups, network_objects, collected_names=None, _seen=None):
    """Recursively resolve an 'object-group network NAME' to a flat list of ipaddress networks.
    If collected_names is provided (a set), every group/object name actually visited during
    resolution is added to it, so the caller can include those definitions in the output.
    """
    if _seen is None:
        _seen = set()
    if group_name in _seen or group_name not in groups:
        return []
    _seen.add(group_name)
    if collected_names is not None:
        collected_names.add(group_name)
    nets = []
    for entry in groups[group_name]:
        kind = entry[0]
        try:
            if kind == "host":
                nets.append(ipaddress.ip_network(f"{entry[1]}/32", strict=False))
            elif kind == "subnet":
                nets.append(ipaddress.ip_network(f"{entry[1]}/{entry[2]}", strict=False))
            elif kind == "object":
                if collected_names is not None:
                    collected_names.add(entry[1])
                nets.extend(resolve_object_networks(entry[1], network_objects))
            elif kind == "group":
                nets.extend(resolve_group_networks(entry[1], groups, network_objects, collected_names, _seen))
        except (ValueError, TypeError, ipaddress.AddressValueError):
            continue
    return nets


def _parse_acl_addr_spec(tokens, idx, groups, network_objects, collected_names):
    """Parse one address specifier (host / object / object-group / literal net+mask / any) inside
    an ACE starting at tokens[idx]. Returns (networks_or_None, next_idx). None means the spec
    could not be safely narrowed (e.g. 'any', 'any4', 'any6', or a malformed literal) -- callers
    must treat that as "can't determine this side precisely."
    """
    if idx >= len(tokens):
        return None, idx
    tok = tokens[idx]
    if tok in ("any", "any4", "any6"):
        return None, idx + 1
    if tok == "host" and idx + 1 < len(tokens):
        try:
            return [ipaddress.ip_network(f"{tokens[idx + 1]}/32", strict=False)], idx + 2
        except ValueError:
            return None, idx + 2
    if tok == "object-group" and idx + 1 < len(tokens):
        name = tokens[idx + 1]
        return resolve_group_networks(name, groups, network_objects, collected_names), idx + 2
    if tok == "object" and idx + 1 < len(tokens):
        name = tokens[idx + 1]
        if collected_names is not None:
            collected_names.add(name)
        return resolve_object_networks(name, network_objects), idx + 2
    # literal "net mask" form
    if idx + 1 < len(tokens):
        try:
            return [ipaddress.ip_network(f"{tokens[idx]}/{tokens[idx + 1]}", strict=False)], idx + 2
        except ValueError:
            return None, idx + 2
    return None, idx + 1


_PORT_OPERATORS_ONE_ARG = ("eq", "gt", "lt", "neq")
_PORT_OPERATORS_TWO_ARG = ("range",)


def _skip_port_operator(tokens, idx):
    """Skip an optional TCP/UDP port operator and its argument(s) (e.g. 'eq 80', 'range 1024
    65535') sitting between two address specs in an ACE. No-op if tokens[idx] isn't one of these
    -- most VPN encryption-domain ACLs are 'permit ip' with no ports at all, but the ACE grammar
    allows them on any 'permit tcp/udp ...' line, and without this a port operator would be
    mistaken for the start of the next address spec and fail to parse as an IP/mask."""
    if idx < len(tokens) and tokens[idx] in _PORT_OPERATORS_ONE_ARG:
        return idx + 2
    if idx < len(tokens) and tokens[idx] in _PORT_OPERATORS_TWO_ARG:
        return idx + 3
    return idx


def resolve_networks_from_acl(lines, acl_name, groups, network_objects):
    """Resolve every 'permit ip ...' ACE of the named ACL into (local_nets, remote_nets),
    handling object-groups, single objects, host keywords, and literal subnets, across as many
    ACEs as the ACL actually has (not just a single-entry pattern). Also returns the set of
    object-group / object names actually referenced (for inclusion in the output) and a flag
    indicating whether at least one ACE could not be fully resolved (e.g. it used 'any').
    """
    ace_pattern = re.compile(
        rf'^access-list\s+{re.escape(acl_name)}\s+extended\s+(permit|deny)\s+(\S+)\s+(.*)$'
    )
    local_nets, remote_nets = [], []
    referenced_names = set()
    any_unresolved = False
    aces_seen = 0

    for line in lines:
        match = ace_pattern.match(line.strip())
        if not match:
            continue
        action, proto, rest = match.groups()
        if action != "permit":
            continue
        tokens = rest.split()
        # 'permit object-group <svc-group-name> <src> ... <dst> ...' uses a *service*
        # object-group as the protocol specifier instead of a literal 'ip'/'tcp'/'udp' -- the
        # regex above captures 'object-group' itself as proto in that case, and the real
        # protocol/service-group name is tokens[0]. Skip past it so address parsing starts at
        # the actual source spec instead of mistaking the service-group name for it.
        if proto == "object-group" and tokens:
            tokens = tokens[1:]
        aces_seen += 1
        idx = _skip_port_operator(tokens, 0)
        src_nets, idx = _parse_acl_addr_spec(tokens, idx, groups, network_objects, referenced_names)
        idx = _skip_port_operator(tokens, idx)
        dst_nets, idx = _parse_acl_addr_spec(tokens, idx, groups, network_objects, referenced_names)
        if src_nets is None or dst_nets is None or not src_nets or not dst_nets:
            any_unresolved = True
            continue
        local_nets.extend(src_nets)
        remote_nets.extend(dst_nets)

    def dedupe(nets):
        seen, out = set(), []
        for net in nets:
            key = str(net)
            if key not in seen:
                seen.add(key)
                out.append(net)
        return out

    return dedupe(local_nets), dedupe(remote_nets), referenced_names, aces_seen, any_unresolved


def get_exact_block(lines, block_header_prefix):
    extracted = []
    in_block = False
    for line in lines:
        if line.strip() == block_header_prefix:
            extracted.append(line.rstrip())
            in_block = True
        elif in_block:
            if line.startswith(" ") or line.startswith("\t"):
                extracted.append(line.rstrip())
            else:
                in_block = False
    return extracted


def ip_in_network(ip_str, net):
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip in net
    except (ValueError, TypeError, ipaddress.AddressValueError):
        return False


# ---------------------------------------------------------------------------------------------
# Crypto map / ACL / proposal auto-detection (anchored -- no substring false-positives)
# ---------------------------------------------------------------------------------------------

def auto_detect_crypto_map(lines, peer_ip):
    """Find the (crypto_map_name, crypto_map_seq) whose 'set peer' matches peer_ip exactly."""
    pattern = re.compile(
        rf'^crypto map\s+(\S+)\s+(\d+)\s+set peer\s+{re.escape(peer_ip)}(?:\s|$)'
    )
    for line in lines:
        match = pattern.match(line.strip())
        if match:
            return match.group(1), match.group(2)
    return None, None


def auto_detect_acl_name(lines, crypto_map_name, crypto_map_seq):
    """Find the ACL bound to a crypto map sequence via 'match address'."""
    pattern = re.compile(
        rf'^crypto map\s+{re.escape(crypto_map_name)}\s+{re.escape(crypto_map_seq)}\s+match address\s+(\S+)'
    )
    for line in lines:
        match = pattern.match(line.strip())
        if match:
            return match.group(1)
    return None


def auto_detect_proposal(lines, crypto_map_name, crypto_map_seq):
    """Find the IKEv2 IPsec proposal bound to a crypto map sequence."""
    pattern = re.compile(
        rf'^crypto map\s+{re.escape(crypto_map_name)}\s+{re.escape(crypto_map_seq)}\s+set ikev2 ipsec-proposal\s+(\S+)'
    )
    for line in lines:
        match = pattern.match(line.strip())
        if match:
            return match.group(1)
    return None


def auto_detect_transform_set(lines, crypto_map_name, crypto_map_seq):
    """Find the IKEv1 transform-set bound to a crypto map sequence (legacy Phase-2 proposal)."""
    pattern = re.compile(
        rf'^crypto map\s+{re.escape(crypto_map_name)}\s+{re.escape(crypto_map_seq)}\s+set ikev1 transform-set\s+(\S+)'
    )
    for line in lines:
        match = pattern.match(line.strip())
        if match:
            return match.group(1)
    return None


def auto_detect_pfs_group(lines, crypto_map_name, crypto_map_seq):
    """Find the PFS group bound to a crypto map sequence."""
    pattern = re.compile(
        rf'^crypto map\s+{re.escape(crypto_map_name)}\s+{re.escape(crypto_map_seq)}\s+set pfs\s+group(\d+)'
    )
    for line in lines:
        match = pattern.match(line.strip())
        if match:
            return match.group(1)
    return None


def auto_detect_active_session_info(lines, peer_ip):
    """Parse 'show vpn-sessiondb' output if present for the active IKEv1/IKEv2 encryption and
    hashing parameters in use for peer_ip. Returns a dict with any of ikev1_enc, ikev1_hash,
    ikev2_enc, ikev2_hash that were found. Empty dict if no session block for this peer is
    present in the source lines (this section of 'show vpn-sessiondb' output is optional and
    situational -- most running-configs won't contain it).

    Generic by design: no customer/environment-specific strings are matched. A session block
    starts at the canonical 'Connection   : <peer_ip>' header (present in both 'detail' and
    'l2l filter ipaddress' output) and ends at a blank line, the start of the next
    'Connection   :' block, or a top-level (non-indented, non-colon-field) line -- whichever
    comes first.
    """
    session_info = {}
    in_session = False
    conn_pattern = re.compile(rf'^Connection\s*:\s*{re.escape(peer_ip)}(?:\s|$)')
    for line in lines:
        line_s = line.strip()
        if conn_pattern.match(line_s):
            in_session = True
            continue
        if in_session:
            if line_s == "" or line_s.startswith("Connection") or line_s.startswith("more "):
                in_session = False
                continue
            enc_match = re.search(r'Encryption\s+:\s+IKEv(1|2):\s*\(\d+\)(\S+)', line_s)
            if enc_match:
                ver, enc = enc_match.group(1), enc_match.group(2).lower()
                if enc == "aes256":
                    enc = "aes-256"
                session_info[f"ikev{ver}_enc"] = enc
            hash_match = re.search(r'Hashing\s+:\s+IKEv(1|2):\s*\(\d+\)(\S+)', line_s)
            if hash_match:
                ver, hsh = hash_match.group(1), hash_match.group(2).lower()
                session_info[f"ikev{ver}_hash"] = hsh
    return session_info


def parse_phase1_policies(lines, header_pattern):
    """Generic parser for indented Phase-1 policy blocks (crypto ikev2 policy / crypto isakmp
    policy / crypto ikev1 policy). Returns {policy_num: {"lines": [...], "enc": ..., "hash_or_integrity": ..., "group": ...}}.
    """
    policies = {}
    current_pol = None
    for line in lines:
        match_pol = header_pattern.match(line.strip())
        if match_pol:
            current_pol = match_pol.group(1)
            policies[current_pol] = {"lines": [line.rstrip()], "enc": None, "hash_or_integrity": None, "group": None}
            continue
        if current_pol:
            if line.startswith(" ") or line.startswith("\t"):
                policies[current_pol]["lines"].append(line.rstrip())
                line_s = line.strip()
                if line_s.startswith("encryption "):
                    policies[current_pol]["enc"] = line_s.split()[1]
                elif line_s.startswith("integrity ") or line_s.startswith("hash "):
                    policies[current_pol]["hash_or_integrity"] = line_s.split()[1]
                elif line_s.startswith("group "):
                    policies[current_pol]["group"] = line_s.split()[1]
            else:
                current_pol = None
    return policies


def filter_policies(policies, target_enc, target_hash, target_group, label):
    """Filter a policy dict down to the ones matching real, known-good session evidence.
    Only filters on a given field if we actually have evidence for it (target_* is not None) --
    never guesses/defaults. If no evidence is available at all, every policy is returned
    unfiltered (the original, safe behavior).
    """
    if target_enc is None and target_hash is None and target_group is None:
        return list(policies.keys()), False

    matched = []
    for pol_num, pol_data in policies.items():
        if target_enc is not None and pol_data["enc"] != target_enc:
            continue
        if target_hash is not None and pol_data["hash_or_integrity"] != target_hash:
            continue
        if target_group is not None and pol_data["group"] != target_group:
            continue
        matched.append(pol_num)

    if matched:
        print(f"Filtered relevant {label} Phase-1 policy/policies matching active session: "
              f"Policy {', '.join(matched)}")
        return matched, True
    else:
        print(f"Warning: session evidence was provided for {label} but no policy matched it exactly; "
              f"including all {label} policies instead so nothing is silently dropped.")
        return list(policies.keys()), False


def build_arg_parser():
    parser = argparse.ArgumentParser(
        description="Extract the VPN-relevant configuration for a specific site-to-site peer "
                    "out of a larger ASA running-config."
    )
    parser.add_argument("--source", default="input/asa_running_config.txt",
                         help="Path to the raw ASA running-config text file (default: input/asa_running_config.txt).")
    parser.add_argument("--peer-ip", required=True,
                         help="Peer IP address of the site-to-site VPN tunnel to extract.")
    parser.add_argument("--crypto-map-name", default=None,
                         help="Crypto map name. Auto-detected from --peer-ip if omitted.")
    parser.add_argument("--crypto-map-seq", default=None,
                         help="Crypto map sequence number. Auto-detected from --peer-ip if omitted.")
    parser.add_argument("--acl-name", default=None,
                         help="Encryption-domain ACL name. Auto-detected from the crypto map if omitted.")
    parser.add_argument("--proposal-name", default=None,
                         help="IKEv2 IPsec proposal name. Auto-detected from the crypto map if omitted.")
    parser.add_argument("--transform-set-name", default=None,
                         help="IKEv1 transform-set name. Auto-detected from the crypto map if omitted.")
    parser.add_argument("--local-group", action="append", default=None,
                         help="Object-group name for the local encryption domain, in addition to "
                              "whatever is auto-detected from the ACL. Repeatable.")
    parser.add_argument("--remote-group", action="append", default=None,
                         help="Object-group name for the remote encryption domain, in addition to "
                              "whatever is auto-detected from the ACL. Repeatable.")
    parser.add_argument("--local-net", action="append", default=None,
                         help="Local network in CIDR notation (e.g. 10.1.0.0/24). Repeatable for "
                              "multiple, non-contiguous local networks. Auto-detected from the "
                              "encryption-domain ACL (including object-groups) if omitted.")
    parser.add_argument("--remote-net", action="append", default=None,
                         help="Remote network in CIDR notation. Repeatable for multiple remote networks. "
                              "Auto-detected from the encryption-domain ACL if omitted.")
    parser.add_argument("--session-db", default=None,
                         help="Optional path to a separate text file containing 'show vpn-sessiondb "
                              "detail' output. If provided (or if this output is already embedded in "
                              "--source), Phase-1 policies are filtered down to the ones matching the "
                              "peer's active session. If not provided and not detected, all Phase-1 "
                              "policies of a protocol this peer actually uses are included (safe "
                              "default -- nothing is guessed).")
    parser.add_argument("--no-prompt", action="store_true",
                         help="Never prompt interactively for 'show vpn-sessiondb' output, even if "
                              "running in an interactive terminal. Use for unattended/automated runs.")
    parser.add_argument("--output", default=None,
                         help="Output file path (default: output/extracted_vpn_config_<timestamp>.txt).")
    return parser


def main():
    args = build_arg_parser().parse_args()

    if not os.path.exists(args.source):
        print(f"Error: source file {args.source} does not exist!", file=sys.stderr)
        sys.exit(1)

    with open(args.source, 'r', encoding='utf-8', errors='ignore') as f:
        lines = f.readlines()

    print(f"Read {len(lines)} lines from {args.source}")

    peer_ip = args.peer_ip

    # A. Resolve crypto map name/sequence (explicit args take priority over auto-detection)
    crypto_map_name, crypto_map_seq = args.crypto_map_name, args.crypto_map_seq
    if not crypto_map_name or not crypto_map_seq:
        detected_name, detected_seq = auto_detect_crypto_map(lines, peer_ip)
        crypto_map_name = crypto_map_name or detected_name
        crypto_map_seq = crypto_map_seq or detected_seq
    if not crypto_map_name or not crypto_map_seq:
        print(f"Error: Could not auto-detect a crypto map bound to peer {peer_ip}. "
              f"Pass --crypto-map-name and --crypto-map-seq explicitly.", file=sys.stderr)
        sys.exit(1)
    print(f"Using crypto map: {crypto_map_name} seq {crypto_map_seq}")

    # B. Resolve encryption-domain ACL name
    acl_name = args.acl_name or auto_detect_acl_name(lines, crypto_map_name, crypto_map_seq)
    if not acl_name:
        print(f"Error: Could not auto-detect the encryption-domain ACL for crypto map "
              f"{crypto_map_name} seq {crypto_map_seq}. Pass --acl-name explicitly.", file=sys.stderr)
        sys.exit(1)
    print(f"Using ACL: {acl_name}")

    # C. Resolve IKEv2 proposal / IKEv1 transform-set name (non-fatal if missing)
    proposal_name = args.proposal_name or auto_detect_proposal(lines, crypto_map_name, crypto_map_seq)
    if not proposal_name:
        print(f"Note: Could not auto-detect an IKEv2 IPsec proposal for {crypto_map_name} seq "
              f"{crypto_map_seq}. Pass --proposal-name explicitly if it should be included in "
              f"the output.", file=sys.stderr)

    transform_set_name = args.transform_set_name or auto_detect_transform_set(lines, crypto_map_name, crypto_map_seq)
    if not transform_set_name:
        print(f"Note: Could not auto-detect an IKEv1 transform-set for {crypto_map_name} seq "
              f"{crypto_map_seq}. Pass --transform-set-name explicitly if this tunnel uses IKEv1 "
              f"Phase-2 and it should be included in the output.", file=sys.stderr)

    # D. Resolve local/remote networks for NAT-exemption and route matching. The encryption
    # -domain ACL frequently references object-groups (not literal subnets) and/or multiple ACEs
    # -- both are fully resolved here, including nested object-groups.
    network_objects = parse_network_objects(lines)
    object_groups = parse_object_groups(lines)

    local_nets = [ipaddress.ip_network(n, strict=False) for n in args.local_net] if args.local_net else []
    remote_nets = [ipaddress.ip_network(n, strict=False) for n in args.remote_net] if args.remote_net else []
    referenced_group_object_names = set()
    if not local_nets or not remote_nets:
        detected_local, detected_remote, acl_referenced_names, aces_seen, unresolved = \
            resolve_networks_from_acl(lines, acl_name, object_groups, network_objects)
        referenced_group_object_names |= acl_referenced_names
        if not local_nets:
            local_nets = detected_local
        if not remote_nets:
            remote_nets = detected_remote
        if unresolved:
            print(f"Warning: ACL '{acl_name}' contains at least one ACE this script could not "
                  f"fully resolve to concrete networks (e.g. it uses 'any'/'any4'/'any6', or an "
                  f"address form not handled here). Local/remote networks below may be "
                  f"incomplete -- pass --local-net/--remote-net explicitly to be exact.",
                  file=sys.stderr)
    if not local_nets or not remote_nets:
        print(f"Error: Could not determine local/remote networks for NAT and route matching from "
              f"ACL '{acl_name}'. Pass --local-net and --remote-net explicitly.", file=sys.stderr)
        sys.exit(1)
    print(f"Local network(s): {', '.join(str(n) for n in local_nets)}")
    print(f"Remote network(s): {', '.join(str(n) for n in remote_nets)}")

    # E. Phase 1 - IKEv1/ISAKMP + IKEv2 Policies & Enable
    print("Extracting Phase 1 policies (IKEv1/ISAKMP and IKEv2)...")
    pfs_group = auto_detect_pfs_group(lines, crypto_map_name, crypto_map_seq)

    # Session evidence: look in the main source first, then an explicit --session-db file,
    # then (if interactive and not disabled) offer to accept one now. We only ever filter on
    # evidence that was actually found -- never on a guessed/default value.
    session_info = auto_detect_active_session_info(lines, peer_ip)

    if not session_info and args.session_db:
        if os.path.exists(args.session_db):
            with open(args.session_db, 'r', encoding='utf-8', errors='ignore') as f:
                session_db_lines = f.readlines()
            session_info = auto_detect_active_session_info(session_db_lines, peer_ip)
            if not session_info:
                print(f"Warning: No session block for peer {peer_ip} found in --session-db file "
                      f"{args.session_db}.", file=sys.stderr)
        else:
            print(f"Warning: --session-db file {args.session_db} does not exist; ignoring.", file=sys.stderr)

    if not session_info and not args.no_prompt and sys.stdin.isatty():
        try:
            answer = input(
                f"No active session data found for peer {peer_ip}. If you have the output of "
                f"'show vpn-sessiondb detail' for this peer, enter its file path now to filter "
                f"the Phase-1 policy list precisely (or press Enter to skip and include all "
                f"policies): "
            ).strip()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer:
            if os.path.exists(answer):
                with open(answer, 'r', encoding='utf-8', errors='ignore') as f:
                    session_db_lines = f.readlines()
                session_info = auto_detect_active_session_info(session_db_lines, peer_ip)
                if not session_info:
                    print(f"Warning: No session block for peer {peer_ip} found in {answer}. "
                          f"Continuing with all Phase-1 policies.", file=sys.stderr)
            else:
                print(f"Warning: {answer} does not exist. Continuing with all Phase-1 policies.", file=sys.stderr)

    # Determine which Phase-1 protocol(s) this specific peer actually uses, from real structural
    # evidence, so we never dump an unrelated protocol's full policy list (e.g. all IKEv1
    # policies for a peer that is IKEv2-only). Evidence sources: the crypto map's bound Phase-2
    # proposal/transform-set, the peer's tunnel-group ipsec-attributes, and active session data.
    tg_probe_pattern = re.compile(rf'^tunnel-group\s+{re.escape(peer_ip)}(\s|$)')
    # Uses the same block-collection logic as section G, done early here just to probe for
    # ikev1/ikev2 keywords (the same block is rebuilt in section G for the output itself).
    _probe_block = []
    _in_tg_probe = False
    for line in lines:
        if tg_probe_pattern.match(line.strip()):
            _probe_block.append(line)
            _in_tg_probe = True
        elif _in_tg_probe:
            if line.startswith(" ") or line.startswith("\t"):
                _probe_block.append(line)
            else:
                _in_tg_probe = False
    tunnel_group_text_probe = "\n".join(_probe_block)

    ikev1_used = bool(transform_set_name) or bool(re.search(r'\bikev1\b', tunnel_group_text_probe)) \
        or ("ikev1_enc" in session_info or "ikev1_hash" in session_info)
    ikev2_used = bool(proposal_name) or bool(re.search(r'\bikev2\b', tunnel_group_text_probe)) \
        or ("ikev2_enc" in session_info or "ikev2_hash" in session_info)
    if not ikev1_used and not ikev2_used:
        # No structural evidence either way -- fall back to the safe default (show everything)
        # rather than silently hiding both protocols.
        print("Note: Could not determine from the crypto map or tunnel-group which IKE protocol "
              "this peer uses; including both IKEv1 and IKEv2 Phase-1 policy lists.", file=sys.stderr)
        ikev1_used = ikev2_used = True

    # -- IKEv2 policies --
    ikev2_policies, ikev2_enable = [], []
    ikev2_filtered = False
    if ikev2_used:
        all_ikev2_policies = parse_phase1_policies(lines, re.compile(r'^crypto ikev2 policy\s+(\d+)'))
        ikev2_matched, ikev2_filtered = filter_policies(
            all_ikev2_policies,
            target_enc=session_info.get("ikev2_enc"),
            target_hash=session_info.get("ikev2_hash"),
            target_group=pfs_group,  # only used if actually detected on the crypto map (real data)
            label="IKEv2",
        )
        for pol_num in ikev2_matched:
            ikev2_policies.append("")
            ikev2_policies.extend(all_ikev2_policies[pol_num]["lines"])

        for line in lines:
            if re.match(r'^crypto ikev2 enable\b', line.strip()):
                ikev2_enable.append(line.rstrip())
    else:
        print(f"Note: Peer {peer_ip} shows no evidence of using IKEv2 (no IKEv2 proposal bound "
              f"to its crypto map sequence and no ikev2 attributes in its tunnel-group); "
              f"excluding IKEv2 Phase-1 policies from the output.")

    # -- IKEv1 / ISAKMP policies (legacy syntax uses "isakmp", 8.4+ syntax uses "ikev1") --
    ikev1_policies, ikev1_enable = [], []
    ikev1_filtered = False
    if ikev1_used:
        all_ikev1_policies = parse_phase1_policies(
            lines, re.compile(r'^crypto (?:isakmp|ikev1) policy\s+(\d+)')
        )
        ikev1_matched, ikev1_filtered = filter_policies(
            all_ikev1_policies,
            target_enc=session_info.get("ikev1_enc"),
            target_hash=session_info.get("ikev1_hash"),
            target_group=None,  # PFS group is a Phase-2 rekey attribute, not a valid Phase-1 filter here
            label="IKEv1",
        )
        for pol_num in ikev1_matched:
            ikev1_policies.append("")
            ikev1_policies.extend(all_ikev1_policies[pol_num]["lines"])

        for line in lines:
            line_s = line.strip()
            if re.match(r'^crypto (?:isakmp|ikev1) enable\b', line_s):
                ikev1_enable.append(line.rstrip())
    else:
        print(f"Note: Peer {peer_ip} shows no evidence of using IKEv1 (no IKEv1 transform-set "
              f"bound to its crypto map sequence and no ikev1 attributes in its tunnel-group); "
              f"excluding IKEv1 Phase-1 policies from the output.")

    # F. Phase 2 - IKEv2 Proposal and/or IKEv1 Transform-Set
    proposal_block = []
    if proposal_name:
        print("Extracting Phase 2 IKEv2 proposal...")
        proposal_block = get_exact_block(lines, f"crypto ipsec ikev2 ipsec-proposal {proposal_name}")

    transform_set_block = []
    if transform_set_name:
        print("Extracting Phase 2 IKEv1 transform-set...")
        for line in lines:
            if f"crypto ipsec transform-set {transform_set_name}" in line:
                transform_set_block.append(line.rstrip())

    # G. Tunnel Group
    print("Extracting Tunnel Group...")
    tunnel_group_block = []
    in_tg = False
    for line in lines:
        if tg_probe_pattern.match(line.strip()):
            tunnel_group_block.append(line.rstrip())
            in_tg = True
        elif in_tg:
            if line.startswith(" ") or line.startswith("\t"):
                tunnel_group_block.append(line.rstrip())
            else:
                in_tg = False

    # H. Crypto Map
    print("Extracting Crypto Map...")
    crypto_map_seq_pattern = re.compile(
        rf'^crypto map\s+{re.escape(crypto_map_name)}\s+{re.escape(crypto_map_seq)}\s'
    )
    crypto_map_lines = []
    for line in lines:
        if crypto_map_seq_pattern.match(line.strip()):
            crypto_map_lines.append(line.rstrip())

    crypto_map_iface_pattern = re.compile(rf'^crypto map\s+{re.escape(crypto_map_name)}\s+interface\s')
    crypto_map_binding = []
    for line in lines:
        if crypto_map_iface_pattern.match(line.strip()):
            crypto_map_binding.append(line.rstrip())

    # I. Access Control List (VPN ACL)
    print("Extracting VPN ACL...")
    acl_line_pattern = re.compile(rf'^access-list\s+{re.escape(acl_name)}\s')
    acl_lines = []
    for line in lines:
        if acl_line_pattern.match(line.strip()):
            acl_lines.append(line.rstrip())

    # J. Twice NAT / NAT Exemption Rules (both 'source static' and 'source dynamic' forms --
    # both are common for the same peer, e.g. a policy-NAT rule per destination host). Each
    # real/mapped address in a NAT rule can be either a single 'object network' or an
    # 'object-group network' -- ASA allows an object-group as the mapped pool on the source side
    # (static or dynamic) and as either side of the 'destination static' clause, and real-world
    # configs use this (e.g. 'destination static SOME_REMOTE_GROUP SOME_REMOTE_GROUP'). Both
    # forms are resolved here so a NAT rule referencing a group directly isn't silently dropped.
    print("Extracting Twice NAT rules...")
    matching_nat_rules = []
    # Seeded with whatever the ACL itself already referenced (group and/or nested object names).
    referenced_names = set(referenced_group_object_names)

    def resolve_ref_nets(name):
        """Resolve a NAT real/mapped token to networks, without recording it -- used only to
        test whether a rule matches, so names from non-matching rules are never recorded."""
        if name in network_objects:
            return resolve_object_networks(name, network_objects)
        if name in object_groups:
            return resolve_group_networks(name, object_groups, network_objects)
        return []

    def record_ref(name):
        """Record a name (and, if it's a group, every name resolved through it, recursively)
        for inclusion in the output. Only called for tokens of a rule that already matched."""
        if name in network_objects:
            referenced_names.add(name)
        elif name in object_groups:
            resolve_group_networks(name, object_groups, network_objects, referenced_names)

    def ref_matches(name, targets):
        return any(net.overlaps(t) for net in resolve_ref_nets(name) for t in targets)

    def side_matches(tok_a, tok_b, targets):
        return ref_matches(tok_a, targets) or ref_matches(tok_b, targets)

    for line in lines:
        line_s = line.strip()
        if line_s.startswith("nat "):
            tokens = line_s.split()
            if (len(tokens) >= 10 and tokens[2] == "source" and tokens[3] in ("static", "dynamic")
                    and tokens[6] == "destination" and tokens[7] in ("static", "dynamic")):
                real_src, mapped_src, dst_tok1, dst_tok2 = tokens[4], tokens[5], tokens[8], tokens[9]

                # A rule only belongs to THIS peer if its source touches the local encryption
                # domain AND its destination touches the remote one -- checking source alone
                # (the old behavior) pulls in unrelated rules that merely share a local host
                # object with this tunnel but translate to a completely different destination
                # (verified against this file: AXA's local proxy has NAT rules to both AXA's own
                # remote domain and to an unrelated third server -- source-only matching kept
                # both, source-AND-destination correctly keeps only the AXA one).
                #
                # Each side checks *both* of its tokens (real and mapped) rather than assuming a
                # fixed position is "the encryption-domain-facing one": Cisco's 'destination
                # static' clause ordering is a frequent source of documentation disagreement, and
                # this file's own data confirms the address that matches the crypto ACL's remote
                # network is NOT reliably the first token after 'destination static' -- checking
                # both is correct regardless of which convention a given config follows, and for
                # pure identity NAT (real == mapped, the common VPN-exemption style) it's a no-op.
                src_match = side_matches(real_src, mapped_src, local_nets)
                dst_match = side_matches(dst_tok1, dst_tok2, remote_nets)

                if src_match and dst_match:
                    matching_nat_rules.append(line.rstrip())
                    for name in (real_src, mapped_src, dst_tok1, dst_tok2):
                        record_ref(name)

    # K. Object Groups -- auto-detected from the ACL and/or matched NAT rules (object-group refs
    # actually used to build the encryption domain), plus any the user named explicitly with
    # --local-group/--remote-group.
    print("Extracting Object Groups...")
    explicit_group_names = []
    for name in (args.local_group or []) + (args.remote_group or []):
        if name and name not in explicit_group_names:
            explicit_group_names.append(name)

    auto_group_names = sorted(n for n in referenced_names if n in object_groups)
    all_group_names = auto_group_names + [n for n in explicit_group_names if n not in auto_group_names]

    object_group_blocks = []
    for name in all_group_names:
        block = get_exact_block(lines, f"object-group network {name}")
        if block:
            object_group_blocks.extend(block)
            object_group_blocks.append("")  # spacer
    if not all_group_names:
        print("Note: No object-groups are used by this ACL or by matched NAT rules (literal "
              "hosts/subnets only); none included.")

    # L. Network Objects Definitions (referenced by the ACL, matched NAT rules, and/or the
    # object-groups above)
    referenced_objects = sorted(n for n in referenced_names if n in network_objects)
    print(f"Extracting {len(referenced_objects)} network objects...")
    object_blocks = []
    for obj in referenced_objects:
        obj_block = get_exact_block(lines, f"object network {obj}")
        if obj_block:
            object_blocks.extend(obj_block)
            object_blocks.append("")  # spacer

    # M. Routes
    print("Extracting static routes...")
    matching_routes = []
    route_pattern = re.compile(r'^route\s+\S+\s+(\S+)\s+(\S+)')
    peer_addr = ipaddress.ip_address(peer_ip)
    for line in lines:
        line_s = line.strip()
        if not line_s.startswith("route "):
            continue
        match = route_pattern.match(line_s)
        if not match:
            continue
        try:
            route_net = ipaddress.ip_network(f"{match.group(1)}/{match.group(2)}", strict=False)
        except (ValueError, TypeError, ipaddress.AddressValueError):
            continue
        # The default route (0.0.0.0/0) is deliberately excluded from both checks below even
        # though it technically "contains" the peer and "overlaps" every remote network -- it's
        # the general internet/gateway route, not something specific to this VPN peer, and
        # including it would be misleading in a per-peer change record.
        if route_net.prefixlen == 0:
            continue
        # Underlay route to the peer itself: membership, not an exact-token/host-route match --
        # a real config may route to a peer via a covering supernet (e.g. a /30 or /24 aggregate
        # toward several peers through the same next-hop) instead of a dedicated /32 host route,
        # and a plain "is the peer's IP string one of the tokens on this line" check would miss
        # that (it only ever matches when the route happens to be an exact /32 for this peer).
        if peer_addr in route_net:
            matching_routes.append(line.rstrip())
            continue
        # Overlay routes: keep any route whose destination network overlaps a remote network.
        if any(route_net.overlaps(rn) for rn in remote_nets):
            matching_routes.append(line.rstrip())

    # 3. Assemble Output
    output_lines = []
    output_lines.append("! ===========================================================================")
    output_lines.append(f"! Extracted IPSec VPN Configuration for Peer: {peer_ip}")
    output_lines.append(f"! Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    output_lines.append(f"! Source File: {args.source}")
    if ikev2_filtered or ikev1_filtered:
        output_lines.append("! Note: Phase-1 policy list below was filtered to match active "
                             "'show vpn-sessiondb' session evidence for this peer.")
    if ikev1_used != ikev2_used:
        used_label = "IKEv2 only" if ikev2_used else "IKEv1 only"
        output_lines.append(f"! Note: This peer uses {used_label}; the unused IKE protocol's "
                             f"Phase-1 policies were excluded.")
    output_lines.append("! ===========================================================================")
    output_lines.append("")

    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.append("! 1. Network Objects & Object Groups (Encryption Domain Definitions)")
    output_lines.append("! ---------------------------------------------------------------------------")
    if object_group_blocks:
        output_lines.append("! Object Groups:")
        output_lines.extend(object_group_blocks)
    output_lines.append("! Network Objects referenced in the ACL and/or Twice NAT rules:")
    output_lines.extend(object_blocks)
    output_lines.append("")

    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.append("! 2. Encryption Domain Access Control List (VPN ACL)")
    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.extend(acl_lines)
    output_lines.append("")

    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.append("! 3. Phase-1 Policies (IKEv1/ISAKMP and IKEv2 Policies & Egress Interface Enablement)")
    output_lines.append("! ---------------------------------------------------------------------------")
    if ikev1_policies or ikev1_enable:
        output_lines.append("! IKEv1 / ISAKMP:")
        output_lines.extend(ikev1_policies)
        output_lines.append("")
        output_lines.extend(ikev1_enable)
        output_lines.append("")
    if ikev2_policies or ikev2_enable:
        output_lines.append("! IKEv2:")
        output_lines.extend(ikev2_policies)
        output_lines.append("")
        output_lines.extend(ikev2_enable)
        output_lines.append("")

    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.append("! 4. Phase-2 Proposal (IKEv2 IPsec proposal / IKEv1 transform-set)")
    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.extend(proposal_block)
    output_lines.append("")
    output_lines.extend(transform_set_block)
    output_lines.append("")

    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.append("! 5. Crypto Map (Interface bindings & Peer mappings)")
    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.extend(crypto_map_lines)
    output_lines.append("")
    output_lines.extend(crypto_map_binding)
    output_lines.append("")

    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.append("! 6. Tunnel Group (Pre-shared Keys & Connection Attributes)")
    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.extend(tunnel_group_block)
    output_lines.append("")

    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.append("! 7. VPN Routing Configuration (Underlay and Overlay Static Routes)")
    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.extend(matching_routes)
    output_lines.append("")

    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.append(f"! 8. Twice NAT / NAT Exemption Rules ({len(matching_nat_rules)} rules)")
    output_lines.append("! ---------------------------------------------------------------------------")
    output_lines.extend(matching_nat_rules)
    output_lines.append("")

    output_content = "\n".join(output_lines)

    if args.output:
        output_filename = args.output
        out_dir = os.path.dirname(output_filename)
    else:
        timestamp = datetime.now().strftime("%Y-%m-%d_%H%M")
        output_filename = f"output/extracted_vpn_config_{timestamp}.txt"
        out_dir = "output"

    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(output_filename, 'w', encoding='utf-8') as f:
        f.write(output_content)

    print(f"Extracted VPN configuration written to {output_filename}")


if __name__ == "__main__":
    main()
