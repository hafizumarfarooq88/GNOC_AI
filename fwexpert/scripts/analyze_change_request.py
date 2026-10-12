#!/usr/bin/env python3
import argparse
import sys
import json
import re
import ipaddress
import socket
from docx import Document

class ChangeRequestParser:
    def __init__(self, file_path):
        self.file_path = file_path
        self.flows = []

    def parse(self):
        if self.file_path.endswith('.docx'):
            self._parse_docx()
        else:
            self._parse_text()
        return self.flows

    def _parse_docx(self):
        # Open the MS Word document
        doc = Document(self.file_path)

        # 1. First search for tables (most change request forms use tables for flows)
        for table in doc.tables:
            headers = []
            for i, cell in enumerate(table.rows[0].cells):
                # Clean header text
                headers.append(cell.text.strip().lower())

            # Map column index to fields
            src_idx, dst_idx, proto_idx, port_idx = -1, -1, -1, -1
            for idx, h in enumerate(headers):
                if 'source' in h or 'src' in h:
                    src_idx = idx
                elif 'destination' in h or 'dst' in h:
                    dst_idx = idx
                elif 'protocol' in h or 'proto' in h:
                    proto_idx = idx
                elif 'port' in h or 'service' in h:
                    port_idx = idx

            # If we found at least source and destination, extract rows
            if src_idx != -1 and dst_idx != -1:
                # Deduplicate cells across merged rows
                for row_idx in range(1, len(table.rows)):
                    row_cells = table.rows[row_idx].cells

                    # Ensure indices are within bounds of this row's cells
                    if max(src_idx, dst_idx, proto_idx, port_idx) < len(row_cells):
                        src = row_cells[src_idx].text.strip()
                        dst = row_cells[dst_idx].text.strip()
                        proto = row_cells[proto_idx].text.strip() if proto_idx != -1 else 'ip'
                        port = row_cells[port_idx].text.strip() if port_idx != -1 else 'any'

                        # Validate that it looks like a valid IP or subnet (or any)
                        if src and dst and (src.lower() != 'source' or dst.lower() != 'destination'):
                            self.flows.append({
                                "source": src,
                                "destination": dst,
                                "protocol": proto,
                                "port": port
                            })

        # 2. If no flows found in tables, parse paragraphs as fallback
        if not self.flows:
            full_text = []
            for para in doc.paragraphs:
                full_text.append(para.text)
            self._extract_flows_from_text("\n".join(full_text))

    def _parse_text(self):
        try:
            with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            self._extract_flows_from_text(content)
        except Exception as e:
            print(f"Error reading text file: {e}", file=sys.stderr)

    def _extract_flows_from_text(self, text):
        # Fallback regex parsing for text/markdown files
        # Look for blocks containing Source, Destination, Port, Protocol
        src_pattern = r'(?:Source|Src)\s*:\s*(\S+)'
        dst_pattern = r'(?:Destination|Dst)\s*:\s*(\S+)'
        proto_pattern = r'(?:Protocol|Proto)\s*:\s*(\S+)'
        port_pattern = r'(?:Port|Service)\s*:\s*(\S+)'

        sources = re.findall(src_pattern, text, re.IGNORECASE)
        destinations = re.findall(dst_pattern, text, re.IGNORECASE)
        protocols = re.findall(proto_pattern, text, re.IGNORECASE)
        ports = re.findall(port_pattern, text, re.IGNORECASE)

        length = min(len(sources), len(destinations))
        for i in range(length):
            src = sources[i]
            dst = destinations[i]
            proto = protocols[i] if i < len(protocols) else 'ip'
            port = ports[i] if i < len(ports) else 'any'
            self.flows.append({
                "source": src,
                "destination": dst,
                "protocol": proto,
                "port": port
            })


class ConfigEvaluator:
    # Cisco-specific / commonly-aliased service names that either aren't in the platform's
    # /etc/services database at all (e.g. Cisco's "domain" alias, "radius-acct") or that we want
    # resolved deterministically without depending on the host's service database contents.
    # Anything NOT in this dict falls back to socket.getservbyname() in _resolve_port_name(),
    # so obscure-but-valid services (mysql, postgresql, redis, etc.) aren't silently rejected.
    PORT_MAPPING = {
        "https": "443", "http": "80", "ssh": "22", "dns": "53", "smtp": "25", "domain": "53",
        "ftp": "21", "ftp-data": "20", "telnet": "23", "snmp": "161", "snmptrap": "162",
        "ntp": "123", "rdp": "3389", "bgp": "179", "ldap": "389", "ldaps": "636",
        "smtps": "465", "imap4": "143", "imaps": "993", "pop3": "110", "pop3s": "995",
        "syslog": "514", "radius": "1812", "radius-acct": "1813", "tacacs": "49",
        "sip": "5060", "netbios-ns": "137", "netbios-dgm": "138", "netbios-ssn": "139",
        "kerberos": "88", "citrix-ica": "1494", "sqlnet": "1521", "h323": "1720",
    }

    def __init__(self, config_data):
        self.config = config_data

    def _resolve_port_name(self, name, proto=None):
        """Resolve a service name to its port number as a string.

        Checks the local PORT_MAPPING first (covers Cisco-specific aliases and names that
        differ from the host's /etc/services), then falls back to the platform's native
        service database via socket.getservbyname() so services not in our small hardcoded
        dict (mysql, postgresql, redis, etc.) still resolve instead of silently failing to
        match. Returns the original name unchanged if it cannot be resolved by either method
        (e.g. it's already numeric, or genuinely unknown).
        """
        mapped = self.PORT_MAPPING.get(name)
        if mapped is not None:
            return mapped
        try:
            service_proto = proto if proto in ("tcp", "udp") else None
            if service_proto:
                return str(socket.getservbyname(name, service_proto))
            return str(socket.getservbyname(name))
        except (OSError, UnicodeError):
            return name

    def evaluate_flow(self, flow):
        source = flow["source"]
        destination = flow["destination"]
        proto = flow["protocol"].lower()
        port = flow["port"].lower()

        report = {
            "flow": flow,
            "routing_ok": False,
            "vpn_ok": False,
            "nat_ok": False,
            "acl_ok": False,
            "reason": []
        }

        # 1. Resolve source and destination to IP networks (CIDR)
        src_nets = self._resolve_to_networks(source)
        dst_nets = self._resolve_to_networks(destination)

        if not src_nets:
            report["reason"].append(f"Could not resolve source: {source}")
            return report
        if not dst_nets:
            report["reason"].append(f"Could not resolve destination: {destination}")
            return report

        # 2. Check Routing
        # Find if a route covers the destination network
        route_found = False
        vti_interface = None
        for route in self.config.get("routes", []):
            try:
                route_net = ipaddress.ip_network(f"{route['network']}/{route['mask']}", strict=False)
                for dst_net in dst_nets:
                    if dst_net.subnet_of(route_net):
                        route_found = True
                        if "Tunnel" in route["interface"]:
                            vti_interface = route["interface"]
                        break
            except Exception:
                continue

        if route_found:
            report["routing_ok"] = True
            if vti_interface:
                report["reason"].append(f"Route covers destination via VTI interface {vti_interface}")
            else:
                report["reason"].append("Route covers destination via physical gateway")
        else:
            report["reason"].append("No explicit static route found covering the destination network")

        # 3. Check VPN Encryption Domain / Tunnel protection
        # For policy-based VPN (crypto maps)
        vpn_match = False
        matched_crypto_map = None
        for map_name, seqs in self.config.get("crypto_maps", {}).items():
            for seq, details in seqs.items():
                acl_name = details.get("acl")
                peer_ip = details.get("peer")
                if acl_name and acl_name in self.config.get("acls", {}):
                    # Check if the ACL permits source-to-destination
                    for rule in self.config["acls"][acl_name]:
                        if self._rule_matches_flow(rule, src_nets, dst_nets):
                            vpn_match = True
                            matched_crypto_map = f"{map_name} seq {seq} (Peer: {peer_ip})"
                            break

        # For route-based VPN (VTI)
        if not vpn_match and vti_interface:
            # If route went out VTI, the VPN is up if VTI tunnel is configured
            tunnel_id = vti_interface.replace("Tunnel", "")
            if tunnel_id in self.config.get("tunnel_interfaces", {}):
                tunnel = self.config["tunnel_interfaces"][tunnel_id]
                vpn_match = True
                matched_crypto_map = f"VTI interface Tunnel{tunnel_id} (Peer: {tunnel.get('destination')})"

        if vpn_match:
            report["vpn_ok"] = True
            report["reason"].append(f"VPN policy active: {matched_crypto_map}")
        else:
            report["reason"].append("No IPSec VPN policy (Crypto Map ACL or VTI Interface) covers this flow")

        # 4. Check Twice NAT (NAT Exemption)
        # Search for twice NAT rules mapping source to source and destination to destination
        nat_exempt = False
        for nat in self.config.get("twice_nat", []):
            real_src = nat["real_src"]
            real_dst = nat["real_dst"]
            mapped_src = nat["mapped_src"]
            mapped_dst = nat["mapped_dst"]

            # NAT Exemption means real_src == mapped_src and real_dst == mapped_dst (identity NAT)
            if real_src == mapped_src and real_dst == mapped_dst:
                nat_src_nets = self._resolve_name_to_networks(real_src)
                nat_dst_nets = self._resolve_name_to_networks(real_dst)

                # Check if our flow's source falls inside NAT src, and dest falls inside NAT dst
                src_match = any(s.subnet_of(ns) for s in src_nets for ns in nat_src_nets)
                dst_match = any(d.subnet_of(nd) for d in dst_nets for nd in nat_dst_nets)

                if src_match and dst_match:
                    nat_exempt = True
                    report["reason"].append(f"NAT Exemption found: {nat['raw']}")
                    break

        # 4b. Check Object NAT (Section 2 / Auto-NAT) identity translation.
        # A static Object NAT rule whose mapped_address equals the object's own real value acts
        # as a NAT exemption for that host/subnet (a common ASA pattern for VPN traffic). Dynamic
        # PAT (interface or pool) object NAT is a real translation, not an exemption, so it does
        # not satisfy nat_ok here.
        if not nat_exempt:
            src_obj_nat = self._object_nat_identity_match(src_nets)
            dst_obj_nat = self._object_nat_identity_match(dst_nets)
            if src_obj_nat and dst_obj_nat:
                nat_exempt = True
                report["reason"].append(
                    f"NAT Exemption found via Object NAT (Auto-NAT identity): "
                    f"{src_obj_nat['raw']} / {dst_obj_nat['raw']}"
                )

        if nat_exempt:
            report["nat_ok"] = True
        else:
            # If route-based without NAT, it might not need Twice NAT depending on network design,
            # but usually it requires NAT exemption on firewall boundaries
            report["reason"].append("No Twice NAT or Object NAT identity rule (NAT Exemption) matches this flow")

        # 5. Access Control List (ACL) Check
        # Check all user-defined interface ACLs for match
        acl_match = False
        matched_acl_rule = None
        for acl_name, rules in self.config.get("acls", {}).items():
            # Skip crypto map ACLs as they are for encryption domain, not filter
            is_crypto_acl = False
            for map_name, seqs in self.config.get("crypto_maps", {}).items():
                for seq, details in seqs.items():
                    if details.get("acl") == acl_name:
                        is_crypto_acl = True
                        break

            if is_crypto_acl:
                continue

            for rule in rules:
                if self._rule_matches_flow_with_ports(rule, src_nets, dst_nets, proto, port):
                    if rule["action"] == "permit":
                        acl_match = True
                        matched_acl_rule = f"{acl_name} -> {rule['raw']}"
                        break
                    elif rule["action"] == "deny":
                        # Explicit deny hits first
                        acl_match = False
                        matched_acl_rule = f"Explicit Deny: {acl_name} -> {rule['raw']}"
                        break

        if acl_match:
            report["acl_ok"] = True
            report["reason"].append(f"ACL Permit matched: {matched_acl_rule}")
        elif matched_acl_rule and "Explicit Deny" in matched_acl_rule:
            report["reason"].append(matched_acl_rule)
        else:
            report["reason"].append("No interface Access Control List rule permits this flow")

        return report

    @staticmethod
    def _host_prefix(addr_str):
        """Return /32 for IPv4 or /128 for IPv6 host addresses."""
        return 128 if ':' in addr_str else 32

    def _resolve_to_networks(self, address_str):
        # Resolve address string (IP, Subnet, Object Name) into ipaddress network objects
        address_str = address_str.strip()
        # Check if it is already CIDR or IP
        try:
            if '/' in address_str:
                return [ipaddress.ip_network(address_str, strict=False)]
            # If single IP, treat as host (/32 for IPv4, /128 for IPv6)
            prefix = self._host_prefix(address_str)
            return [ipaddress.ip_network(f"{address_str}/{prefix}")]
        except ValueError:
            # Try to resolve object name from config
            return self._resolve_name_to_networks(address_str)

    def _resolve_name_to_networks(self, name):
        nets = []
        # Check Network Objects
        if name in self.config.get("network_objects", {}):
            obj = self.config["network_objects"][name]
            if obj.get("type") == "host":
                prefix = self._host_prefix(obj['value'])
                nets.append(ipaddress.ip_network(f"{obj['value']}/{prefix}"))
            elif obj.get("type") == "subnet":
                nets.append(ipaddress.ip_network(f"{obj['ip']}/{obj['mask']}", strict=False))
            elif obj.get("type") == "range":
                # Convert range to subnets
                nets.extend(self._ip_range_to_networks(obj['start'], obj['end']))

        # Check Object Groups
        elif name in self.config.get("object_groups", {}):
            for item in self.config["object_groups"][name]:
                if item["type"] == "host":
                    prefix = self._host_prefix(item['value'])
                    nets.append(ipaddress.ip_network(f"{item['value']}/{prefix}"))
                elif item["type"] == "subnet":
                    nets.append(ipaddress.ip_network(f"{item['ip']}/{item['mask']}", strict=False))
                elif item["type"] == "object":
                    nets.extend(self._resolve_name_to_networks(item["value"]))
                elif item["type"] == "group":
                    nets.extend(self._resolve_name_to_networks(item["value"]))

        return nets

    def _object_nat_identity_match(self, flow_nets):
        """Return the Object NAT (Auto-NAT) rule that provides identity (untranslated) coverage
        for any of the given networks, or None if none applies.

        Only static Object NAT rules whose mapped_address equals the underlying object's own
        real value count as identity / NAT-exemption; dynamic PAT (interface or pool) rules are
        real translations and are intentionally excluded.
        """
        for nat in self.config.get("object_nat", []):
            if nat.get("inactive"):
                continue
            if nat.get("nat_type") != "static":
                continue

            obj_name = nat.get("object_name")
            obj = self.config.get("network_objects", {}).get(obj_name)
            if not obj:
                continue

            if obj.get("type") == "host":
                real_value = obj.get("value")
            elif obj.get("type") == "subnet":
                real_value = obj.get("ip")
            else:
                continue  # ranges/FQDNs are not valid Object NAT translation targets here

            if not real_value or nat.get("mapped_address") != real_value:
                continue  # mapped address differs from the real value -> a real translation

            obj_nets = self._resolve_name_to_networks(obj_name)
            if any(fn.subnet_of(on) for fn in flow_nets for on in obj_nets if fn.version == on.version):
                return nat
        return None

    def _ip_range_to_networks(self, start, end):
        try:
            start_ip = ipaddress.ip_address(start)
            end_ip = ipaddress.ip_address(end)
            return [net for net in ipaddress.summarize_address_range(start_ip, end_ip)]
        except Exception:
            return []

    def _rule_matches_flow(self, rule, flow_src_nets, flow_dst_nets):
        # Resolves rule's source/dest and checks containment
        rule_src_nets = self._resolve_rule_field(rule["source"])
        rule_dst_nets = self._resolve_rule_field(rule["destination"])

        # Check if flow source matches any rule source and flow dest matches any rule dest
        # Skip version-mismatched comparisons (IPv4 vs IPv6)
        src_match = any(
            fs.subnet_of(rs) for fs in flow_src_nets for rs in rule_src_nets
            if fs.version == rs.version
        )
        dst_match = any(
            fd.subnet_of(rd) for fd in flow_dst_nets for rd in rule_dst_nets
            if fd.version == rd.version
        )

        return src_match and dst_match

    def _rule_matches_flow_with_ports(self, rule, flow_src_nets, flow_dst_nets, flow_proto, flow_port):
        # 1. Check network matching
        if not self._rule_matches_flow(rule, flow_src_nets, flow_dst_nets):
            return False

        # 2. Check protocol matching
        rule_proto = rule["protocol"].lower()
        if rule_proto != 'ip' and rule_proto != flow_proto:
            return False

        # 3. Check port matching
        if not rule.get("port_operator"):
            # No port operator means "any port" is permitted
            return True

        op = rule["port_operator"]
        val = rule["port_value"].lower()

        # Resolve service names to port numbers (e.g. https -> 443). Falls back to
        # socket.getservbyname() for services outside the local mapping (see PORT_MAPPING).
        flow_port_num = self._resolve_port_name(flow_port, rule_proto)
        rule_port_num = self._resolve_port_name(val, rule_proto)

        try:
            fp = int(flow_port_num)
            if op == 'eq':
                return fp == int(rule_port_num)
            elif op == 'range':
                start, end = rule_port_num.split('-')
                return int(start) <= fp <= int(end)
            elif op == 'lt':
                return fp < int(rule_port_num)
            elif op == 'gt':
                return fp > int(rule_port_num)
        except ValueError:
            # Fallback string comparison
            return flow_port == val or val == 'any'

        return False

    def _resolve_rule_field(self, field):
        if field["type"] == "host":
            prefix = self._host_prefix(field['value'])
            return [ipaddress.ip_network(f"{field['value']}/{prefix}")]
        elif field["type"] == "subnet":
            return [ipaddress.ip_network(f"{field['ip']}/{field['mask']}", strict=False)]
        elif field["type"] == "any":
            # Return both IPv4 and IPv6 wildcards so "any" matches either address family
            return [ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")]
        elif field["type"] == "any6":
            return [ipaddress.ip_network("::/0")]
        elif field["type"] == "object" or field["type"] == "object-group":
            return self._resolve_name_to_networks(field["value"])
        return []


def main():
    parser = argparse.ArgumentParser(description="Evaluate a Firewall Change Request against parsed configurations.")
    parser.add_argument("--config", required=True, help="Parsed JSON configuration file path.")
    parser.add_argument("--request", required=True, help="Path to change request document (.docx, .md, .txt).")
    args = parser.parse_args()

    try:
        with open(args.config, 'r', encoding='utf-8') as f:
            config_data = json.load(f)
    except Exception as e:
        print(f"Error reading configuration JSON: {e}", file=sys.stderr)
        sys.exit(1)

    cr_parser = ChangeRequestParser(args.request)
    flows = cr_parser.parse()

    if not flows:
        print(f"No traffic flow requests found in the change request document.", file=sys.stderr)
        sys.exit(1)

    print(f"Found {len(flows)} traffic flow request(s) in the change request.\n")

    analyzer = ConfigEvaluator(config_data)

    all_ok = True
    for i, flow in enumerate(flows, 1):
        print(f"--- Flow {i}: {flow.get('source', '?')} -> {flow.get('destination', '?')} "
              f"({flow.get('protocol', 'ip')}/{flow.get('port', 'any')}) ---")

        report = analyzer.evaluate_flow(flow)

        if report.get("routing_ok"):
            print("  [ROUTING] PASS")
        else:
            print("  [ROUTING] FAIL")
            all_ok = False

        if report.get("vpn_ok"):
            print("  [VPN]  PASS")
        else:
            print("  [VPN]  FAIL")
            all_ok = False

        if report.get("nat_ok"):
            print("  [NAT]  PASS")
        else:
            print("  [NAT]  FAIL")
            all_ok = False

        if report.get("acl_ok"):
            print("  [ACL]  PASS")
        else:
            print("  [ACL]  FAIL")
            all_ok = False

        for reason in report.get("reason", []):
            print(f"  -> {reason}")
        print()

    if all_ok:
        print("Result: All flows are permitted by the current configuration.")
    else:
        print("Result: One or more flows require configuration changes.")


if __name__ == "__main__":
    main()
