#!/usr/bin/env python3
import re
import json
import argparse
import sys
import os

class CiscoConfigParser:
    def __init__(self, config_text):
        self.config_text = config_text
        self.lines = [line.strip() for line in config_text.split('\n')]
        
        # Parsed structured data
        self.network_objects = {}  # name -> {type: host/subnet/range/fqdn, value: ...}
        self.object_groups = {}     # name -> [items...]
        self.service_objects = {}   # name -> {protocol, port_operator, port_value}
        self.service_groups = {}     # name -> [items...]
        self.ikev1_policies = {}    # priority -> {encryption, hash, group, lifetime}
        self.ikev2_policies = {}    # priority -> {encryption, integrity, group, lifetime}
        self.transform_sets = {}    # name -> [protocols...]
        self.ipsec_proposals = {}   # name -> {encryption, integrity, group, lifetime}
        self.tunnel_groups = {}     # peer -> {type, pre_shared_key}
        self.crypto_maps = {}       # map_name -> {seq -> {acl, peer, transform_set, proposal}}
        self.crypto_map_interfaces = {} # interface -> map_name
        self.tunnel_interfaces = {} # TunnelID -> {ip, source, destination, profile}
        self.ipsec_profiles = {}    # profile_name -> {proposal}
        self.acls = {}              # acl_name -> [rules...]
        self.twice_nat = []         # list of Twice NAT rules
        self.object_nat = []        # list of Object NAT (Section 2 / Auto-NAT) rules
        self.routes = []            # list of routes
        self.route_maps = {}        # name -> {seq -> {permit_deny, match_clauses, set_clauses}}
        self.interface_pbr = {}     # interface -> route_map_name

    def parse(self):
        self._parse_network_objects()
        self._parse_service_objects()
        self._parse_object_groups()
        self._parse_ike_policies()
        self._parse_ipsec_params()
        self._parse_tunnel_groups()
        self._parse_crypto_maps()
        self._parse_interfaces_and_vtis()
        self._parse_acls()
        self._parse_twice_nat()
        self._parse_object_nat()
        self._parse_routes()
        self._parse_route_maps()
        
        return {
            "network_objects": self.network_objects,
            "object_groups": self.object_groups,
            "service_objects": self.service_objects,
            "service_groups": self.service_groups,
            "ikev1_policies": self.ikev1_policies,
            "ikev2_policies": self.ikev2_policies,
            "transform_sets": self.transform_sets,
            "ipsec_proposals": self.ipsec_proposals,
            "tunnel_groups": self.tunnel_groups,
            "crypto_maps": self.crypto_maps,
            "crypto_map_interfaces": self.crypto_map_interfaces,
            "tunnel_interfaces": self.tunnel_interfaces,
            "ipsec_profiles": self.ipsec_profiles,
            "acls": self.acls,
            "twice_nat": self.twice_nat,
            "object_nat": self.object_nat,
            "routes": self.routes,
            "route_maps": self.route_maps,
            "interface_pbr": self.interface_pbr,
            "sa_lifetime_warnings": getattr(self, 'sa_lifetime_warnings', [])
        }

    @staticmethod
    def _is_ipv6(addr):
        """Check if an address string looks like IPv6."""
        return ':' in addr

    def _parse_network_objects(self):
        # Parses:
        # object network OBJ_NAME
        #   host 10.1.1.1              (IPv4)
        #   host 2001:db8::1           (IPv6)
        #   subnet 10.1.1.0 255.255.255.0   (IPv4)
        #   subnet 2001:db8::/48       (IPv6 CIDR)
        #   range 10.1.1.1 10.1.1.10   (IPv4)
        #   range 2001:db8::1 2001:db8::ff  (IPv6)
        #   fqdn v4 www.example.com
        #   fqdn v6 www.example.com
        current_obj = None
        for line in self.lines:
            match_start = re.match(r'^object network\s+(\S+)', line)
            if match_start:
                current_obj = match_start.group(1)
                self.network_objects[current_obj] = {}
                continue

            if current_obj:
                match_host = re.match(r'^host\s+(\S+)', line)
                if match_host:
                    addr = match_host.group(1)
                    obj = {"type": "host", "value": addr}
                    if self._is_ipv6(addr):
                        obj["ip_version"] = 6
                    self.network_objects[current_obj] = obj
                    current_obj = None
                    continue

                # IPv6 subnet uses CIDR: subnet 2001:db8::/48
                match_subnet_v6 = re.match(r'^subnet\s+([0-9a-fA-F:]+/\d+)', line)
                if match_subnet_v6:
                    cidr = match_subnet_v6.group(1)
                    ip_part, prefix_len = cidr.split('/')
                    self.network_objects[current_obj] = {
                        "type": "subnet",
                        "ip": ip_part,
                        "mask": prefix_len,
                        "ip_version": 6
                    }
                    current_obj = None
                    continue

                # IPv4 subnet uses dotted mask: subnet 10.0.0.0 255.255.255.0
                match_subnet = re.match(r'^subnet\s+(\S+)\s+(\S+)', line)
                if match_subnet:
                    self.network_objects[current_obj] = {
                        "type": "subnet",
                        "ip": match_subnet.group(1),
                        "mask": match_subnet.group(2)
                    }
                    current_obj = None
                    continue

                match_range = re.match(r'^range\s+(\S+)\s+(\S+)', line)
                if match_range:
                    start_addr = match_range.group(1)
                    end_addr = match_range.group(2)
                    obj = {
                        "type": "range",
                        "start": start_addr,
                        "end": end_addr
                    }
                    if self._is_ipv6(start_addr):
                        obj["ip_version"] = 6
                    self.network_objects[current_obj] = obj
                    current_obj = None
                    continue

                match_fqdn = re.match(r'^fqdn\s+(?:(v4|v6)\s+)?(\S+)', line)
                if match_fqdn:
                    version_hint = match_fqdn.group(1)
                    fqdn_val = match_fqdn.group(2)
                    obj = {"type": "fqdn", "value": fqdn_val}
                    if version_hint == "v6":
                        obj["ip_version"] = 6
                    self.network_objects[current_obj] = obj
                    current_obj = None
                    continue

    def _parse_service_spec(self, text):
        """Parse the shared ASA grammar used by both `service <spec>` (inside `object service
        NAME`) and `service-object <spec>` (inside `object-group service`), per the ASA command
        reference:
            <protocol>
            {icmp | icmp6} [icmp-type [icmp-code]]
            {tcp | udp | tcp-udp | sctp} [source operator port [port]] [destination operator port [port]]
        Any other named/numbered IP protocol (esp, gre, ah, eigrp, ospf, ip, 50, ...) is accepted
        with no source/destination clause.

        Previously only `<tcp|udp> destination <op> <val>` was recognized; bare protocols (e.g.
        `service esp`), ICMP entries, and source-port clauses were simply never matched, which is
        why an untranslated `object service`/`service-object` line was silently dropped rather
        than producing a partial/best-effort record.

        Returns a dict with keys: protocol, dst_operator, dst_value, src_operator, src_value,
        icmp_type, icmp_code (all None except protocol when absent), or None if unparseable.
        """
        text = text.strip()
        if not text:
            return None
        tokens = text.split()
        protocol = tokens[0].lower()
        spec = {
            "protocol": protocol,
            "dst_operator": None, "dst_value": None,
            "src_operator": None, "src_value": None,
            "icmp_type": None, "icmp_code": None,
        }
        idx = 1
        if protocol in ("icmp", "icmp6"):
            if idx < len(tokens):
                spec["icmp_type"] = tokens[idx]
                idx += 1
            if idx < len(tokens):
                spec["icmp_code"] = tokens[idx]
            return spec

        while idx < len(tokens):
            tok = tokens[idx].lower()
            if tok not in ("source", "destination"):
                break
            if idx + 1 >= len(tokens):
                break
            op = tokens[idx + 1]
            if op == "range":
                if idx + 3 >= len(tokens):
                    break
                val = f"{tokens[idx+2]}-{tokens[idx+3]}"
                idx += 4
            else:
                if idx + 2 >= len(tokens):
                    break
                val = tokens[idx + 2]
                idx += 3
            if tok == "source":
                spec["src_operator"], spec["src_value"] = op, val
            else:
                spec["dst_operator"], spec["dst_value"] = op, val
        return spec

    def _parse_service_objects(self):
        # Parses `object service OBJ_NAME` bodies using the full ASA `service` grammar (see
        # _parse_service_spec), not just the tcp/udp-with-destination-port case:
        #   service tcp destination eq 80
        #   service udp destination range 1000 2000
        #   service tcp source range 1024 65535 destination eq 443
        #   service icmp echo
        #   service esp / service gre / service eigrp / service 50 / service ip
        current_obj = None
        for line in self.lines:
            match_start = re.match(r'^object service\s+(\S+)', line)
            if match_start:
                current_obj = match_start.group(1)
                self.service_objects[current_obj] = {}
                continue

            if current_obj:
                match_service = re.match(r'^service\s+(.+)', line)
                if match_service:
                    spec = self._parse_service_spec(match_service.group(1))
                    if spec:
                        self.service_objects[current_obj] = {
                            "protocol": spec["protocol"],
                            "port_operator": spec["dst_operator"],
                            "port_value": spec["dst_value"],
                            "source_operator": spec["src_operator"],
                            "source_value": spec["src_value"],
                            "icmp_type": spec["icmp_type"],
                            "icmp_code": spec["icmp_code"],
                        }
                    current_obj = None
                    continue
                if line and not line.startswith('description'):
                    # Any other top-level line ends this object's block. Defensive: previously
                    # there was no exit path here at all if the "service" line didn't match.
                    current_obj = None

    def _parse_object_groups(self):
        # Parses:
        # object-group network OG_NAME
        #   network-object host 10.1.1.1
        #   network-object object OBJ_NAME
        #   network-object 10.1.1.0 255.255.255.0
        #   group-object OG_OTHER
        #
        # object-group service OG_NAME tcp/udp/icmp
        #   port-object eq 80
        #   port-object range 8000 8080
        #
        # object-group service OG_NAME
        #   service-object tcp destination eq 80
        #   service-object udp destination eq 53
        #   group-object OG_OTHER
        current_group = None
        group_type = None  # "network" or "service"
        for line in self.lines:
            match_net = re.match(r'^object-group network\s+(\S+)', line)
            if match_net:
                current_group = match_net.group(1)
                group_type = "network"
                self.object_groups[current_group] = []
                continue
            
            match_svc = re.match(r'^object-group service\s+(\S+)(?:\s+(\S+))?', line)
            if match_svc:
                current_group = match_svc.group(1)
                group_type = "service"
                self.service_groups[current_group] = {
                    "protocol": match_svc.group(2) if match_svc.group(2) else "mixed",
                    "items": []
                }
                continue
            
            if current_group:
                # Check if we exited the block
                if line.startswith('object-group') or line.startswith('object network') or line.startswith('object service') or line.startswith('access-list') or line.startswith('crypto') or line.startswith('nat') or line.startswith('route'):
                    current_group = None
                    group_type = None
                    continue
                
                if group_type == "network":
                    match_host = re.match(r'^network-object host\s+(\S+)', line)
                    if match_host:
                        self.object_groups[current_group].append({"type": "host", "value": match_host.group(1)})
                        continue
                    
                    match_obj = re.match(r'^network-object object\s+(\S+)', line)
                    if match_obj:
                        self.object_groups[current_group].append({"type": "object", "value": match_obj.group(1)})
                        continue
                    
                    match_subnet = re.match(r'^network-object\s+(\S+)\s+(\S+)', line)
                    if match_subnet:
                        self.object_groups[current_group].append({
                            "type": "subnet", 
                            "ip": match_subnet.group(1), 
                            "mask": match_subnet.group(2)
                        })
                        continue
                    
                    match_group = re.match(r'^group-object\s+(\S+)', line)
                    if match_group:
                        self.object_groups[current_group].append({"type": "group", "value": match_group.group(1)})
                        continue

                elif group_type == "service":
                    match_port = re.match(r'^port-object\s+(\S+)\s+(.+)', line)
                    if match_port:
                        self.service_groups[current_group]["items"].append({
                            "type": "port",
                            "operator": match_port.group(1),
                            "value": match_port.group(2)
                        })
                        continue
                    
                    # `service-object object <name>` -- a reference to a previously-defined
                    # named `object service` object. Must be checked before the generic spec
                    # parser below, otherwise "object" would be mis-parsed as a protocol name.
                    match_svc_ref = re.match(r'^service-object\s+object\s+(\S+)', line)
                    if match_svc_ref:
                        self.service_groups[current_group]["items"].append({
                            "type": "service_ref",
                            "value": match_svc_ref.group(1)
                        })
                        continue

                    # Full ASA `service-object <spec>` grammar (see _parse_service_spec):
                    # protocol-only (service-object esp), ICMP (service-object icmp echo), and
                    # source+/-destination tcp/udp/tcp-udp/sctp -- not just "<proto> destination
                    # <op> <val>", which was the only form previously recognized.
                    match_svc_obj = re.match(r'^service-object\s+(.+)', line)
                    if match_svc_obj:
                        spec = self._parse_service_spec(match_svc_obj.group(1))
                        if spec:
                            self.service_groups[current_group]["items"].append({
                                "type": "service",
                                "protocol": spec["protocol"],
                                "operator": spec["dst_operator"],
                                "value": spec["dst_value"],
                                "source_operator": spec["src_operator"],
                                "source_value": spec["src_value"],
                                "icmp_type": spec["icmp_type"],
                                "icmp_code": spec["icmp_code"],
                            })
                        continue

                    match_group = re.match(r'^group-object\s+(\S+)', line)
                    if match_group:
                        self.service_groups[current_group]["items"].append({
                            "type": "group",
                            "value": match_group.group(1)
                        })
                        continue

    def _parse_ike_policies(self):
        # Parses crypto ikev1 policy <priority> and crypto ikev2 policy <priority>
        current_ike = None
        current_version = None
        for line in self.lines:
            match_ike1 = re.match(r'^crypto ikev1 policy\s+(\d+)', line)
            if match_ike1:
                current_ike = match_ike1.group(1)
                current_version = 1
                self.ikev1_policies[current_ike] = {}
                continue
            
            match_ike2 = re.match(r'^crypto ikev2 policy\s+(\d+)', line)
            if match_ike2:
                current_ike = match_ike2.group(1)
                current_version = 2
                self.ikev2_policies[current_ike] = {}
                continue
            
            if current_ike:
                if line.startswith('crypto') or line.startswith('access-list') or line.startswith('nat') or line.startswith('route') or line.startswith('object'):
                    current_ike = None
                    current_version = None
                else:
                    # Parse internal details
                    match_enc = re.match(r'^encryption\s+(\S+)', line)
                    if match_enc:
                        policies = self.ikev1_policies if current_version == 1 else self.ikev2_policies
                        policies[current_ike]["encryption"] = match_enc.group(1)
                        continue
                    
                    match_hash = re.match(r'^hash\s+(\S+)', line)
                    if match_hash:
                        self.ikev1_policies[current_ike]["hash"] = match_hash.group(1)
                        continue
                    
                    match_integ = re.match(r'^integrity\s+(\S+)', line)
                    if match_integ:
                        self.ikev2_policies[current_ike]["integrity"] = match_integ.group(1)
                        continue
                    
                    match_grp = re.match(r'^group\s+(\S+)', line)
                    if match_grp:
                        policies = self.ikev1_policies if current_version == 1 else self.ikev2_policies
                        policies[current_ike]["group"] = match_grp.group(1)
                        continue
                    
                    match_life = re.match(r'^lifetime\s+(\d+)', line)
                    if match_life:
                        policies = self.ikev1_policies if current_version == 1 else self.ikev2_policies
                        policies[current_ike]["lifetime"] = match_life.group(1)
                        continue

    def _parse_ipsec_params(self):
        # Parses:
        # crypto ipsec ikev1 transform-set TS_NAME esp-aes-256 esp-sha-hmac
        # crypto ipsec ikev2 ipsec-proposal PROP_NAME
        current_proposal = None
        for line in self.lines:
            match_ts = re.match(r'^crypto ipsec ikev1 transform-set\s+(\S+)\s+(.+)', line)
            if match_ts:
                self.transform_sets[match_ts.group(1)] = match_ts.group(2).split()
                continue
            
            match_prop = re.match(r'^crypto ipsec ikev2 ipsec-proposal\s+(\S+)', line)
            if match_prop:
                current_proposal = match_prop.group(1)
                self.ipsec_proposals[current_proposal] = {}
                continue
            
            if current_proposal:
                if line.startswith('crypto') or line.startswith('access-list') or line.startswith('nat') or line.startswith('route') or line.startswith('object'):
                    current_proposal = None
                else:
                    match_p_enc = re.match(r'^protocol esp encryption\s+(.+)', line)
                    if match_p_enc:
                        self.ipsec_proposals[current_proposal]["encryption"] = match_p_enc.group(1).split()
                        continue
                    match_p_int = re.match(r'^protocol esp integrity\s+(.+)', line)
                    if match_p_int:
                        self.ipsec_proposals[current_proposal]["integrity"] = match_p_int.group(1).split()
                        continue

    def _parse_tunnel_groups(self):
        # Parses:
        # tunnel-group 192.168.2.1 type ipsec-l2l
        # tunnel-group 192.168.2.1 ipsec-attributes
        #   ikev1 pre-shared-key key_value
        #   ikev2 local-key key_value
        current_group = None
        for line in self.lines:
            match_start = re.match(r'^tunnel-group\s+(\S+)\s+type\s+(\S+)', line)
            if match_start:
                peer = match_start.group(1)
                tg_type = match_start.group(2)
                if peer not in self.tunnel_groups:
                    self.tunnel_groups[peer] = {}
                self.tunnel_groups[peer]["type"] = tg_type
                continue
            
            match_attr = re.match(r'^tunnel-group\s+(\S+)\s+ipsec-attributes', line)
            if match_attr:
                current_group = match_attr.group(1)
                if current_group not in self.tunnel_groups:
                    self.tunnel_groups[current_group] = {}
                continue
            
            if current_group:
                if line.startswith('tunnel-group') or line.startswith('crypto') or line.startswith('access-list') or line.startswith('nat') or line.startswith('route') or line.startswith('object'):
                    current_group = None
                else:
                    match_psk1 = re.match(r'^ikev1 pre-shared-key\s+(\S+)', line)
                    if match_psk1:
                        self.tunnel_groups[current_group]["pre_shared_key"] = match_psk1.group(1)
                        continue
                    match_psk2 = re.match(r'^ikev2 (?:local-key|remote-key)\s+(\S+)', line)
                    if match_psk2:
                        self.tunnel_groups[current_group]["pre_shared_key"] = match_psk2.group(1)
                        continue

    def _parse_crypto_maps(self):
        # Parses:
        # crypto map MAP_NAME 10 match address ACL_NAME
        # crypto map MAP_NAME 10 set peer 192.168.2.1
        # crypto map MAP_NAME 10 set ikev1 transform-set TS_NAME
        # crypto map MAP_NAME 10 set ikev2 ipsec-proposal PROP_NAME
        # crypto map MAP_NAME 10 set security-association lifetime seconds 3600
        # crypto map MAP_NAME 10 set security-association lifetime kilobytes 4608000
        # crypto map MAP_NAME 10 set pfs group14
        # crypto map MAP_NAME interface OUTSIDE
        self.sa_lifetime_warnings = []  # Track unsupported SA lifetime kilobytes
        for line in self.lines:
            match_map_attr = re.match(r'^crypto map\s+(\S+)\s+(\d+)\s+(.+)', line)
            if match_map_attr:
                map_name = match_map_attr.group(1)
                seq = match_map_attr.group(2)
                actions = match_map_attr.group(3)

                if map_name not in self.crypto_maps:
                    self.crypto_maps[map_name] = {}
                if seq not in self.crypto_maps[map_name]:
                    self.crypto_maps[map_name][seq] = {}

                match_match = re.match(r'^match address\s+(\S+)', actions)
                if match_match:
                    self.crypto_maps[map_name][seq]["acl"] = match_match.group(1)
                    continue

                match_peer = re.match(r'^set peer\s+(\S+)', actions)
                if match_peer:
                    self.crypto_maps[map_name][seq]["peer"] = match_peer.group(1)
                    continue

                match_ts = re.match(r'^set ikev1 transform-set\s+(\S+)', actions)
                if match_ts:
                    self.crypto_maps[map_name][seq]["transform_set"] = match_ts.group(1)
                    continue

                match_prop = re.match(r'^set ikev2 ipsec-proposal\s+(\S+)', actions)
                if match_prop:
                    self.crypto_maps[map_name][seq]["proposal"] = match_prop.group(1)
                    continue

                # SA lifetime seconds (supported by FMC)
                match_sa_sec = re.match(r'^set security-association lifetime seconds\s+(\d+)', actions)
                if match_sa_sec:
                    self.crypto_maps[map_name][seq]["sa_lifetime_seconds"] = int(match_sa_sec.group(1))
                    continue

                # SA lifetime kilobytes (NOT supported by FMC - parse and warn)
                match_sa_kb = re.match(r'^set security-association lifetime kilobytes\s+(\d+)', actions)
                if match_sa_kb:
                    kb_val = int(match_sa_kb.group(1))
                    self.crypto_maps[map_name][seq]["sa_lifetime_kilobytes"] = kb_val
                    self.sa_lifetime_warnings.append(
                        f"crypto map {map_name} seq {seq}: SA lifetime kilobytes ({kb_val}) "
                        f"is not supported by FMC and will be stripped from output"
                    )
                    continue

                # PFS group
                match_pfs = re.match(r'^set pfs\s+(\S+)', actions)
                if match_pfs:
                    self.crypto_maps[map_name][seq]["pfs"] = match_pfs.group(1)
                    continue
            
            match_interface = re.match(r'^crypto map\s+(\S+)\s+interface\s+(\S+)', line)
            if match_interface:
                map_name = match_interface.group(1)
                interface = match_interface.group(2)
                self.crypto_map_interfaces[interface] = map_name
                continue

    def _parse_interfaces_and_vtis(self):
        # Parses interface Tunnel <ID>
        #   ip address 10.10.10.1 255.255.255.252
        #   tunnel source outside
        #   tunnel destination 192.168.2.1
        #   tunnel protection ipsec profile IPSEC_PROF
        #
        # Parses crypto ipsec profile IPSEC_PROF
        #   set ikev2 ipsec-proposal PROP_NAME
        current_tunnel = None
        current_profile = None
        for line in self.lines:
            match_tunnel = re.match(r'^interface Tunnel\s*(\d+)', line)
            if match_tunnel:
                current_tunnel = match_tunnel.group(1)
                self.tunnel_interfaces[current_tunnel] = {}
                continue
            
            if current_tunnel:
                if line.startswith('interface') or line.startswith('crypto') or line.startswith('access-list') or line.startswith('nat') or line.startswith('route') or line.startswith('object'):
                    current_tunnel = None
                else:
                    match_ip = re.match(r'^ip address\s+(\S+)\s+(\S+)', line)
                    if match_ip:
                        self.tunnel_interfaces[current_tunnel]["ip"] = match_ip.group(1)
                        self.tunnel_interfaces[current_tunnel]["mask"] = match_ip.group(2)
                        continue
                    match_src = re.match(r'^tunnel source\s+(\S+)', line)
                    if match_src:
                        self.tunnel_interfaces[current_tunnel]["source"] = match_src.group(1)
                        continue
                    match_dst = re.match(r'^tunnel destination\s+(\S+)', line)
                    if match_dst:
                        self.tunnel_interfaces[current_tunnel]["destination"] = match_dst.group(1)
                        continue
                    match_prof = re.match(r'^tunnel protection ipsec profile\s+(\S+)', line)
                    if match_prof:
                        self.tunnel_interfaces[current_tunnel]["profile"] = match_prof.group(1)
                        continue
            
            match_prof_start = re.match(r'^crypto ipsec profile\s+(\S+)', line)
            if match_prof_start:
                current_profile = match_prof_start.group(1)
                self.ipsec_profiles[current_profile] = {}
                continue
            
            if current_profile:
                if line.startswith('crypto') or line.startswith('interface') or line.startswith('access-list') or line.startswith('nat') or line.startswith('route') or line.startswith('object'):
                    current_profile = None
                else:
                    match_prop = re.match(r'^set ikev2 ipsec-proposal\s+(\S+)', line)
                    if match_prop:
                        self.ipsec_profiles[current_profile]["proposal"] = match_prop.group(1)
                        continue

    def _parse_acls(self):
        # Parses:
        # access-list ACL_NAME extended permit ip 10.1.1.0 255.255.255.0 10.2.2.0 255.255.255.0
        # access-list ACL_NAME extended permit ip object-group OG_SRC object-group OG_DST
        # access-list ACL_NAME extended permit tcp host 10.1.1.1 host 10.2.2.2 eq 443
        for line in self.lines:
            match_acl = re.match(r'^access-list\s+(\S+)\s+extended\s+(permit|deny)\s+(\S+)\s+(.+)', line)
            if match_acl:
                acl_name = match_acl.group(1)
                action = match_acl.group(2)
                proto = match_acl.group(3)
                rest = match_acl.group(4)
                
                if acl_name not in self.acls:
                    self.acls[acl_name] = []
                
                # Parse source and destination from the rest
                parsed_rule = self._parse_acl_networks_and_ports(action, proto, rest)
                if parsed_rule:
                    self.acls[acl_name].append(parsed_rule)

    def _parse_acl_networks_and_ports(self, action, proto, rest):
        tokens = rest.split()
        idx = 0
        
        # Helper to parse next host/object-group/subnet
        def parse_net(tokens, i):
            if i >= len(tokens):
                return None, i
            if tokens[i] == 'host':
                return {"type": "host", "value": tokens[i+1]}, i+2
            elif tokens[i] == 'any':
                return {"type": "any", "value": "any"}, i+1
            elif tokens[i] == 'object':
                return {"type": "object", "value": tokens[i+1]}, i+2
            elif tokens[i] == 'object-group':
                return {"type": "object-group", "value": tokens[i+1]}, i+2
            else:
                # Subnet: IP and Mask
                if i+1 < len(tokens) and re.match(r'^\d+\.\d+\.\d+\.\d+$', tokens[i+1]):
                    return {"type": "subnet", "ip": tokens[i], "mask": tokens[i+1]}, i+2
                # Single object reference directly (sometimes seen in ASA)
                return {"type": "object", "value": tokens[i]}, i+1

        src_net, idx = parse_net(tokens, idx)
        dst_net, idx = parse_net(tokens, idx)
        
        if not src_net or not dst_net:
            return None
            
        port_operator = None
        port_value = None
        
        # Check for port operators (eq, range, lt, gt)
        if idx < len(tokens):
            if tokens[idx] in ['eq', 'range', 'lt', 'gt']:
                port_operator = tokens[idx]
                if port_operator == 'range':
                    port_value = f"{tokens[idx+1]}-{tokens[idx+2]}"
                    idx += 3
                else:
                    port_value = tokens[idx+1]
                    idx += 2
                    
        return {
            "action": action,
            "protocol": proto,
            "source": src_net,
            "destination": dst_net,
            "port_operator": port_operator,
            "port_value": port_value,
            "raw": f"{action} {proto} {rest}"
        }

    def _parse_nat_mapped_target(self, tokens, idx, dynamic):
        """Shared tokenizer for the "mapped address" portion of an ASA `nat` command, used by
        both Object NAT (_parse_object_nat) and Twice/Manual NAT (_parse_twice_nat). Per the ASA
        NAT command reference, the mapped target can be:
            <inline_ip_or_named_object>
            | interface [ipv6]
            | pat-pool <obj> [round-robin] [extended] [flat [include-reserve]]   (dynamic only)
        and, for a plain object/inline-IP or a pat-pool (dynamic only), optionally followed by a
        trailing "interface [ipv6]" that means interface-PAT-fallback rather than a mapped target
        by itself (e.g. "dynamic MAPPED_IPS interface").

        Returns (kind, value, pat_pool_options, interface_pat_fallback, interface_ipv6, next_idx).
        kind is one of "object" (named object/group OR inline IP -- both are just a string token
        at the parser level), "interface", "pat-pool", or None if nothing could be parsed.
        """
        if idx >= len(tokens):
            return None, None, None, False, False, idx

        pat_pool_options = None
        interface_pat_fallback = False
        interface_ipv6 = False

        if tokens[idx] == "interface":
            kind = "interface"
            idx += 1
            if idx < len(tokens) and tokens[idx] == "ipv6":
                interface_ipv6 = True
                idx += 1
            return kind, None, None, False, interface_ipv6, idx

        if dynamic and tokens[idx] == "pat-pool":
            idx += 1
            value = tokens[idx] if idx < len(tokens) else None
            idx += 1
            opts = {"round_robin": False, "extended": False, "flat": False, "include_reserve": False}
            while idx < len(tokens) and tokens[idx] in ("round-robin", "extended", "flat"):
                if tokens[idx] == "round-robin":
                    opts["round_robin"] = True
                    idx += 1
                elif tokens[idx] == "extended":
                    opts["extended"] = True
                    idx += 1
                elif tokens[idx] == "flat":
                    opts["flat"] = True
                    idx += 1
                    if idx < len(tokens) and tokens[idx] == "include-reserve":
                        opts["include_reserve"] = True
                        idx += 1
            pat_pool_options = opts
            if idx < len(tokens) and tokens[idx] == "interface":
                interface_pat_fallback = True
                idx += 1
                if idx < len(tokens) and tokens[idx] == "ipv6":
                    interface_ipv6 = True
                    idx += 1
            return "pat-pool", value, pat_pool_options, interface_pat_fallback, interface_ipv6, idx

        # Inline IP address or a named network object/group -- indistinguishable at the parser
        # level (both are just a bare token); resolved against parsed network_objects/groups (or
        # treated as a literal IP) at translation time.
        value = tokens[idx]
        idx += 1
        if dynamic and idx < len(tokens) and tokens[idx] == "interface":
            interface_pat_fallback = True
            idx += 1
            if idx < len(tokens) and tokens[idx] == "ipv6":
                interface_ipv6 = True
                idx += 1
        return "object", value, pat_pool_options, interface_pat_fallback, interface_ipv6, idx

    def _parse_twice_nat_line(self, line):
        """Parse one Twice/Manual NAT `nat` command line per the full ASA command reference
        grammar:
            nat [(real_ifc,mapped_ifc)] [line | {after-auto [line]}]
                source {dynamic|static} {real_obj|any} {mapped_target}
                [destination static {real_obj} {mapped_target}]
                [service svc_token_1 svc_token_2]
                [net-to-net] [dns] [unidirectional] [no-proxy-arp] [route-lookup]
                [inactive] [description desc]
        where mapped_target is anything _parse_nat_mapped_target understands (named object,
        inline IP, "interface", or "pat-pool ..."). Both interfaces AND the destination clause
        are optional (a source-only rule, e.g. a plain dynamic-PAT-to-interface twice NAT rule
        with no destination match, is valid ASA syntax). Returns None if the line doesn't match
        at all (not a `nat ... source ...` command).
        """
        m = re.match(
            r'^nat\s*(?:\(([^,]+),([^)]+)\))?\s*'
            r'(?:(\d+)\s+|(after-auto)(?:\s+(\d+))?\s+)?'
            r'source\s+(static|dynamic)\s+(\S+)\s+(.*)$',
            line
        )
        if not m:
            return None
        real_ifc, mapped_ifc, line_no, after_auto_kw, after_auto_line, nat_type, real_src, rest = m.groups()
        tokens = rest.split()
        dynamic = (nat_type == "dynamic")

        src_kind, src_value, src_pat_opts, src_fallback, src_ipv6, idx = \
            self._parse_nat_mapped_target(tokens, 0, dynamic)
        if src_kind is None:
            return None

        result = {
            "src_interface": real_ifc,
            "dst_interface": mapped_ifc,
            "nat_type": nat_type,
            "real_src": real_src,
            "mapped_src": src_value,               # None for interface-kind -- matches prior shape
            "mapped_src_kind": src_kind,            # "object" | "interface" | "pat-pool"
            "src_pat_pool_options": src_pat_opts,
            "src_interface_pat_fallback": src_fallback,
            "src_interface_ipv6": src_ipv6,
            "real_dst": None,
            "mapped_dst": None,
            "mapped_dst_kind": None,                # "object" | "interface" | None (no destination clause)
            "dst_interface_ipv6": False,
            "service_token_1": None,                # raw positional tokens after "service" --
            "service_token_2": None,                # semantic (real/mapped, src/dst port) is
                                                      # resolved at translation time, not here.
            "net_to_net": False,
            "dns": False,
            "unidirectional": False,
            "no_proxy_arp": False,
            "route_lookup": False,
            "section": "after-auto" if after_auto_kw else "auto",
            "line_number": line_no or after_auto_line,
            "description": None,
            "options": "",
            "inactive": False,
        }

        if idx < len(tokens) and tokens[idx] == "destination" and idx + 1 < len(tokens) and tokens[idx + 1] == "static":
            idx += 2
            # Cisco's ASA `nat` command uses the SAME real-then-mapped token order for the
            # destination clause as the source clause: `destination static real_obj
            # mapped_target` (mapped_target = named object | inline IP | "interface" |
            # "pat-pool ..." -- see _parse_nat_mapped_target's docstring; the real side is
            # always a plain object reference, exactly like `source {static|dynamic} real_obj
            # mapped_target` never allows "interface"/pat-pool on its real side either).
            # Confirmed against Cisco's own ASA NAT Examples and Reference guide (versions
            # 9.8-9.20) and a worked destination-translation example with differing real/mapped
            # objects. Previously this was reversed here (first token taken as mapped, second as
            # real), which silently swapped originalDestination/translatedDestination on every
            # Twice NAT rule with a destination clause -- found via a live FMC comparison
            # (step5b-created rules had Original/Translated Destination backwards vs. the source
            # ASA config) after 485 NAT rules were already pushed to a lab FMC with this bug live.
            if idx < len(tokens):
                dst_real_candidate = tokens[idx]
                dst_kind, dst_value, _dst_pat_opts, _dst_fb, dst_ipv6, new_idx = \
                    self._parse_nat_mapped_target(tokens, idx + 1, False)
                if dst_kind is not None:
                    result["real_dst"] = dst_real_candidate
                    result["mapped_dst_kind"] = dst_kind
                    result["mapped_dst"] = dst_value
                    result["dst_interface_ipv6"] = dst_ipv6
                    idx = new_idx

        remainder_start = idx
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "service" and idx + 2 < len(tokens):
                result["service_token_1"] = tokens[idx + 1]
                result["service_token_2"] = tokens[idx + 2]
                idx += 3
            elif tok == "net-to-net":
                result["net_to_net"] = True
                idx += 1
            elif tok == "dns":
                result["dns"] = True
                idx += 1
            elif tok == "unidirectional":
                result["unidirectional"] = True
                idx += 1
            elif tok == "no-proxy-arp":
                result["no_proxy_arp"] = True
                idx += 1
            elif tok == "route-lookup":
                result["route_lookup"] = True
                idx += 1
            elif tok == "inactive":
                result["inactive"] = True
                idx += 1
            elif tok == "description":
                result["description"] = " ".join(tokens[idx + 1:])
                idx = len(tokens)
            else:
                # Unknown trailing token -- stop rather than mis-consume; preserved in "options".
                break
        result["options"] = " ".join(tokens[remainder_start:idx]) if idx > remainder_start else ""
        return result

    def _parse_twice_nat(self):
        # Parses Twice NAT (Section 1/3) rules -- see _parse_twice_nat_line for the full grammar
        # this now covers (source-only rules, pat-pool, interface PAT fallback, static interface
        # NAT-with-port-translation, after-auto/Section 3, service port objects, unidirectional,
        # net-to-net, dns, description). Previously only two fixed shapes were recognized
        # (source static ... destination static ... , and source dynamic ... with an optional
        # destination) with no support for pat-pool, interface-kind mapped addresses, service
        # (port translation), after-auto, or a destination-less rule at all.
        for line in self.lines:
            if not line.startswith('nat'):
                continue
            parsed = self._parse_twice_nat_line(line)
            if parsed:
                parsed["raw"] = line
                self.twice_nat.append(parsed)

    def _parse_object_nat(self):
        # Parses Object NAT (Section 2 / Auto-NAT) -- inline nat under object network blocks:
        #   object network OBJ_WEB_SERVER
        #     host 10.1.1.10
        #     nat (inside,outside) static 203.0.113.10
        #   object network OBJ_INSIDE_PAT
        #     subnet 10.0.0.0 255.255.0.0
        #     nat (inside,outside) dynamic interface
        # Covers the full ASA "object network nat" grammar: dynamic NAT/PAT (object, inline IP,
        # pat-pool with round-robin/extended/flat/include-reserve, or interface, with optional
        # interface-PAT fallback), static NAT / static NAT-with-port-translation (service tcp|udp
        # real_port mapped_port, including "static interface service ..."), identity NAT, dns,
        # net-to-net, no-proxy-arp, route-lookup. Interfaces are optional per the command
        # reference ("nat [(real_ifc,mapped_ifc)] ...") -- previously the interface clause was
        # mandatory in the regex, so any object NAT rule relying on ASA's routed-mode "all
        # interfaces" default (no parens at all) was silently unparsed.
        current_obj = None
        for idx, line in enumerate(self.lines):
            match_obj = re.match(r'^object network\s+(\S+)', line)
            if match_obj:
                current_obj = match_obj.group(1)
                continue

            if current_obj:
                # Since lines are stripped, detect block exit by checking if line
                # starts a new top-level command (not a sub-command like nat/host/subnet)
                if line and not line.startswith('nat') and not line.startswith('host') and not line.startswith('subnet') and not line.startswith('range') and not line.startswith('fqdn') and not line.startswith('description'):
                    current_obj = None
                    # Fall through to check if this line starts a new object
                    match_obj2 = re.match(r'^object network\s+(\S+)', line)
                    if match_obj2:
                        current_obj = match_obj2.group(1)
                    continue

                if not line.startswith('nat'):
                    continue

                m = re.match(r'^nat\s*(?:\(([^,]+),([^)]+)\))?\s+(static|dynamic)\s+(.*)$', line)
                if not m:
                    continue
                real_ifc, mapped_ifc, nat_type, rest = m.groups()
                tokens = rest.split()
                dynamic = (nat_type == "dynamic")
                kind, value, pat_opts, fallback, ipv6, tidx = \
                    self._parse_nat_mapped_target(tokens, 0, dynamic)
                if kind is None:
                    continue

                entry = {
                    "object_name": current_obj,
                    "src_interface": real_ifc,
                    "dst_interface": mapped_ifc,
                    "nat_type": nat_type,
                    "mapped_kind": kind,             # "object" | "interface" | "pat-pool"
                    "mapped_address": value,          # kept name for backward compat; None for interface-kind
                    "pat_pool_options": pat_opts,
                    "interface_pat_fallback": fallback,
                    "interface_ipv6": ipv6,
                    "dns": False,
                    "net_to_net": False,
                    "service_protocol": None,
                    "real_port": None,
                    "mapped_port": None,
                    "no_proxy_arp": False,
                    "route_lookup": False,
                    "description": None,
                    "options": "",
                    "inactive": False,
                    "raw": line,
                }
                remainder_start = tidx
                while tidx < len(tokens):
                    tok = tokens[tidx]
                    if tok == "dns":
                        entry["dns"] = True; tidx += 1
                    elif tok == "net-to-net":
                        entry["net_to_net"] = True; tidx += 1
                    elif tok == "no-proxy-arp":
                        entry["no_proxy_arp"] = True; tidx += 1
                    elif tok == "route-lookup":
                        entry["route_lookup"] = True; tidx += 1
                    elif tok == "inactive":
                        entry["inactive"] = True; tidx += 1
                    elif tok == "service" and tidx + 3 < len(tokens):
                        entry["service_protocol"] = tokens[tidx + 1]
                        entry["real_port"] = tokens[tidx + 2]
                        entry["mapped_port"] = tokens[tidx + 3]
                        tidx += 4
                    elif tok == "description":
                        entry["description"] = " ".join(tokens[tidx + 1:])
                        tidx = len(tokens)
                    else:
                        break
                entry["options"] = " ".join(tokens[remainder_start:tidx]) if tidx > remainder_start else ""
                self.object_nat.append(entry)

    def _parse_routes(self):
        # Parses static routes:
        # route outside 10.2.2.0 255.255.255.0 192.168.1.254 1
        # route Tunnel1 172.16.1.0 255.255.255.0 1
        for line in self.lines:
            match_route = re.match(r'^route\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\d+))?', line)
            if match_route:
                self.routes.append({
                    "interface": match_route.group(1),
                    "network": match_route.group(2),
                    "mask": match_route.group(3),
                    "gateway": match_route.group(4),
                    "metric": match_route.group(5) or "1"
                })
                continue
                
            # Route-based with Tunnel (no gateway ip needed since point-to-point)
            match_route_tunnel = re.match(r'^route\s+(Tunnel\d+)\s+(\S+)\s+(\S+)(?:\s+(\d+))?', line)
            if match_route_tunnel:
                self.routes.append({
                    "interface": match_route_tunnel.group(1),
                    "network": match_route_tunnel.group(2),
                    "mask": match_route_tunnel.group(3),
                    "gateway": match_route_tunnel.group(1), # Gateway is the Tunnel interface itself
                    "metric": match_route_tunnel.group(4) or "1"
                })
        
    def _parse_route_maps(self):
        current_map = None
        current_seq = None
        current_interface = None
        
        for line in self.lines:
            # Match interface block to find policy-route bindings
            match_interface = re.match(r'^interface\s+(\S+)', line)
            if match_interface:
                current_interface = match_interface.group(1)
                continue
                
            if current_interface:
                if line.startswith('interface') or line.startswith('object') or line.startswith('access-list') or line.startswith('nat') or line.startswith('route'):
                    current_interface = None
                else:
                    match_policy_route = re.match(r'^policy-route\s+route-map\s+(\S+)', line)
                    if match_policy_route:
                        self.interface_pbr[current_interface] = match_policy_route.group(1)
                        continue
            
            # Match route-map start
            match_rm = re.match(r'^route-map\s+(\S+)\s+(permit|deny)\s+(\d+)', line)
            if match_rm:
                current_map = match_rm.group(1)
                permit_deny = match_rm.group(2)
                current_seq = match_rm.group(3)
                
                if current_map not in self.route_maps:
                    self.route_maps[current_map] = {}
                self.route_maps[current_map][current_seq] = {
                    "action": permit_deny,
                    "match_clauses": [],
                    "set_clauses": []
                }
                continue
                
            if current_map and current_seq:
                if line.startswith('route-map') or line.startswith('interface') or line.startswith('object') or line.startswith('access-list') or line.startswith('nat') or line.startswith('route'):
                    current_map = None
                    current_seq = None
                else:
                    match_match = re.match(r'^match\s+(.+)', line)
                    if match_match:
                        self.route_maps[current_map][current_seq]["match_clauses"].append(match_match.group(1).strip())
                        continue
                    match_set = re.match(r'^set\s+(.+)', line)
                    if match_set:
                        self.route_maps[current_map][current_seq]["set_clauses"].append(match_set.group(1).strip())
                        continue

def detect_multi_context(config_text):
    """Detect and split ASA multi-context configurations.

    Returns:
        None if config is single-context (no 'mode multiple').
        Otherwise a dict with mode, system lines, and per-context info.
    """
    lines = config_text.split('\n')
    stripped = [l.strip() for l in lines]

    if 'mode multiple' not in stripped:
        return None

    result = {
        "mode": "multiple",
        "system": [],
        "contexts": {}
    }

    # Strategy 1: 'changeto context' blocks (inline multi-context)
    changeto_indices = []
    for i, line in enumerate(stripped):
        match = re.match(r'^changeto context\s+(\S+)', line, re.IGNORECASE)
        if match:
            changeto_indices.append((i, match.group(1)))

    if changeto_indices:
        result["system"] = lines[:changeto_indices[0][0]]
        for idx, (start_line, ctx_name) in enumerate(changeto_indices):
            end_line = changeto_indices[idx + 1][0] if idx + 1 < len(changeto_indices) else len(lines)
            ctx_lines = lines[start_line + 1:end_line]
            result["contexts"][ctx_name] = {
                "config_text": '\n'.join(ctx_lines),
                "allocate_interfaces": []
            }
        return result

    # Strategy 2: 'context <name>' blocks in system config (external config-url)
    current_ctx = None
    system_lines = []
    for i, line in enumerate(stripped):
        match_ctx = re.match(r'^context\s+(\S+)', line)
        if match_ctx and not line.startswith('context-'):
            current_ctx = match_ctx.group(1)
            if current_ctx not in result["contexts"]:
                result["contexts"][current_ctx] = {
                    "config_text": "",
                    "allocate_interfaces": [],
                    "config_url": None
                }
            continue

        if current_ctx:
            match_alloc = re.match(r'^allocate-interface\s+(.+)', line)
            if match_alloc:
                result["contexts"][current_ctx]["allocate_interfaces"].append(match_alloc.group(1).strip())
                continue
            match_url = re.match(r'^config-url\s+(\S+)', line)
            if match_url:
                result["contexts"][current_ctx]["config_url"] = match_url.group(1)
                continue
            if line and not line.startswith(' ') and not line.startswith('allocate') and not line.startswith('config-url') and not line.startswith('description') and not line.startswith('member'):
                current_ctx = None
                system_lines.append(lines[i])
                continue
        else:
            system_lines.append(lines[i])

    result["system"] = system_lines
    return result


def main():
    parser = argparse.ArgumentParser(description="Parse raw Cisco ASA/FTD configuration backups offline.")
    parser.add_argument("--file", required=True, help="Path to raw Cisco configuration text backup.")
    parser.add_argument("--output", default=None, help="Path to write structured JSON output.")
    args = parser.parse_args()

    try:
        with open(args.file, 'r', encoding='utf-8', errors='ignore') as f:
            config_text = f.read()
    except Exception as e:
        print(f"Error reading configuration file: {e}", file=sys.stderr)
        sys.exit(1)

    multi_ctx = detect_multi_context(config_text)

    if multi_ctx:
        print(f"[MULTI-CONTEXT] Detected ASA multi-context mode with {len(multi_ctx['contexts'])} context(s):",
              file=sys.stderr)
        for ctx_name, ctx_info in multi_ctx["contexts"].items():
            ifaces = ", ".join(ctx_info["allocate_interfaces"]) if ctx_info["allocate_interfaces"] else "none"
            print(f"  - {ctx_name} (interfaces: {ifaces})", file=sys.stderr)

        result = {"mode": "multiple", "contexts": {}}
        for ctx_name, ctx_info in multi_ctx["contexts"].items():
            ctx_parser = CiscoConfigParser(ctx_info["config_text"])
            result["contexts"][ctx_name] = ctx_parser.parse()
    else:
        result = CiscoConfigParser(config_text).parse()

    output_json = json.dumps(result, indent=2)

    if args.output:
        out_dir = os.path.dirname(args.output)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(output_json)
        print(f"Parsed configuration written to {args.output}")
    else:
        print(output_json)


if __name__ == "__main__":
    main()
