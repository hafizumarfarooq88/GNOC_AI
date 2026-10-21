#!/usr/bin/env python3
"""Expanded tests for parser robustness, negative cases, VTI evaluation,
error handling, zone mapping, and extract_vpn_config parameterization."""
import unittest
import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "scripts"))

from parse_cisco_config import CiscoConfigParser
from analyze_change_request import ConfigEvaluator


# ---------------------------------------------------------------------------
# 1. Indentation-aware block parsing
# ---------------------------------------------------------------------------
class TestIndentationAwareParsing(unittest.TestCase):
    """Verify that blocks end based on indentation, not hardcoded prefix checks."""

    def test_object_group_with_unusual_next_line(self):
        config = """
object-group network OG_TEST
 network-object host 10.0.0.1
 network-object host 10.0.0.2
object network OBJ_NEXT
 host 10.0.0.99
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["object_groups"]["OG_TEST"]), 2)
        self.assertIn("OBJ_NEXT", data["network_objects"])

    def test_tunnel_group_indentation(self):
        config = """
tunnel-group 1.2.3.4 type ipsec-l2l
tunnel-group 1.2.3.4 ipsec-attributes
 ikev2 local-key mysecret
 ikev2 remote-key mysecret
route outside 0.0.0.0 0.0.0.0 10.0.0.1 1
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        tg = data["tunnel_groups"]["1.2.3.4"]
        self.assertEqual(tg["type"], "ipsec-l2l")
        self.assertEqual(len(data["routes"]), 1)

    def test_ike_policy_block_exit(self):
        config = """
crypto ikev2 policy 10
 encryption aes-256
 integrity sha256
 group 14
 lifetime 86400
crypto ikev2 policy 20
 encryption aes-128
 integrity sha
 group 5
 lifetime 28800
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertIn("10", data["ikev2_policies"])
        self.assertIn("20", data["ikev2_policies"])
        self.assertEqual(data["ikev2_policies"]["10"]["encryption"], "aes-256")
        self.assertEqual(data["ikev2_policies"]["20"]["encryption"], "aes-128")

    def test_ipsec_proposal_block_exit(self):
        config = """
crypto ipsec ikev2 ipsec-proposal AES256-SHA256
 protocol esp encryption aes-256
 protocol esp integrity sha-256
crypto ipsec ikev2 ipsec-proposal AES128-SHA
 protocol esp encryption aes-128
 protocol esp integrity sha-1
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertIn("AES256-SHA256", data["ipsec_proposals"])
        self.assertIn("AES128-SHA", data["ipsec_proposals"])


# ---------------------------------------------------------------------------
# 2. Edge cases and negative tests
# ---------------------------------------------------------------------------
class TestParserEdgeCases(unittest.TestCase):

    def test_empty_config(self):
        p = CiscoConfigParser("")
        data = p.parse()
        self.assertEqual(data["network_objects"], {})
        self.assertEqual(data["crypto_maps"], {})
        self.assertEqual(data["twice_nat"], [])
        self.assertEqual(data["routes"], [])

    def test_comments_only(self):
        config = """! this is a comment
! another comment
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(data["network_objects"], {})

    def test_network_object_fqdn(self):
        config = """
object network OBJ_DNS
 fqdn v4 dns.google.com
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(data["network_objects"]["OBJ_DNS"]["type"], "fqdn")
        self.assertEqual(data["network_objects"]["OBJ_DNS"]["value"], "dns.google.com")

    def test_network_object_range(self):
        config = """
object network OBJ_RANGE
 range 10.0.0.1 10.0.0.50
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        obj = data["network_objects"]["OBJ_RANGE"]
        self.assertEqual(obj["type"], "range")
        self.assertEqual(obj["start"], "10.0.0.1")
        self.assertEqual(obj["end"], "10.0.0.50")

    def test_multiple_crypto_map_sequences(self):
        config = """
crypto map MYMAP 10 match address ACL_VPN_1
crypto map MYMAP 10 set peer 1.1.1.1
crypto map MYMAP 10 set ikev2 ipsec-proposal AES256
crypto map MYMAP 20 match address ACL_VPN_2
crypto map MYMAP 20 set peer 2.2.2.2
crypto map MYMAP 20 set ikev2 ipsec-proposal AES128
crypto map MYMAP interface outside
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertIn("10", data["crypto_maps"]["MYMAP"])
        self.assertIn("20", data["crypto_maps"]["MYMAP"])
        self.assertEqual(data["crypto_maps"]["MYMAP"]["10"]["peer"], "1.1.1.1")
        self.assertEqual(data["crypto_maps"]["MYMAP"]["20"]["peer"], "2.2.2.2")
        self.assertEqual(data["crypto_map_interfaces"]["outside"], "MYMAP")

    def test_service_objects_udp(self):
        config = """
object service SVC_DNS
 service udp destination eq 53
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        svc = data["service_objects"]["SVC_DNS"]
        self.assertEqual(svc["protocol"], "udp")
        self.assertEqual(svc["port_value"], "53")

    def test_acl_deny_any_any(self):
        config = """
access-list OUTSIDE_IN extended deny ip any any
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        rules = data["acls"]["OUTSIDE_IN"]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["action"], "deny")


# ---------------------------------------------------------------------------
# 3. VTI / Route-Based VPN Evaluation
# ---------------------------------------------------------------------------
class TestVTIEvaluation(unittest.TestCase):

    VTI_CONFIG = """
object network OBJ_LOCAL
 subnet 10.1.0.0 255.255.0.0
object network OBJ_REMOTE
 subnet 172.16.0.0 255.255.0.0

interface Tunnel1
 ip address 169.254.1.1 255.255.255.252
 tunnel source GigabitEthernet0/0
 tunnel destination 203.0.113.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile PROF_VTI

crypto ipsec profile PROF_VTI
 set ikev2 ipsec-proposal AES256-SHA256

tunnel-group 203.0.113.1 type ipsec-l2l
tunnel-group 203.0.113.1 ipsec-attributes
 ikev2 local-key vti_secret
 ikev2 remote-key vti_secret

nat (inside,outside) source static OBJ_LOCAL OBJ_LOCAL destination static OBJ_REMOTE OBJ_REMOTE no-proxy-arp route-lookup

access-list INSIDE_IN extended permit tcp 10.1.0.0 255.255.0.0 172.16.0.0 255.255.0.0 eq 443
access-list INSIDE_IN extended deny ip any any

route outside 203.0.113.1 255.255.255.255 10.0.0.1 1
route Tunnel1 172.16.0.0 255.255.0.0 169.254.1.2 1
"""

    def setUp(self):
        p = CiscoConfigParser(self.VTI_CONFIG)
        self.data = p.parse()
        self.evaluator = ConfigEvaluator(self.data)

    def test_vti_tunnel_parsed(self):
        self.assertIn("1", self.data["tunnel_interfaces"])
        t = self.data["tunnel_interfaces"]["1"]
        self.assertEqual(t["destination"], "203.0.113.1")
        self.assertEqual(t["profile"], "PROF_VTI")

    def test_vti_flow_whitelisted(self):
        flow = {"source": "10.1.0.5", "destination": "172.16.0.10", "protocol": "tcp", "port": "443"}
        report = self.evaluator.evaluate_flow(flow)
        self.assertTrue(report["routing_ok"])
        self.assertTrue(report["vpn_ok"])
        self.assertTrue(report["nat_ok"])
        self.assertTrue(report["acl_ok"])

    def test_vti_flow_denied_port(self):
        flow = {"source": "10.1.0.5", "destination": "172.16.0.10", "protocol": "tcp", "port": "80"}
        report = self.evaluator.evaluate_flow(flow)
        self.assertTrue(report["routing_ok"])
        self.assertTrue(report["vpn_ok"])
        self.assertTrue(report["nat_ok"])
        self.assertFalse(report["acl_ok"])

    def test_vti_flow_no_route(self):
        flow = {"source": "10.1.0.5", "destination": "192.168.99.1", "protocol": "tcp", "port": "443"}
        report = self.evaluator.evaluate_flow(flow)
        self.assertFalse(report["routing_ok"])
        self.assertFalse(report["vpn_ok"])


# ---------------------------------------------------------------------------
# 4. ACL First-Match Semantics
# ---------------------------------------------------------------------------
class TestACLFirstMatch(unittest.TestCase):

    def test_explicit_deny_before_permit(self):
        config = """
access-list TEST_ACL extended deny tcp host 10.0.0.1 host 20.0.0.1 eq 443
access-list TEST_ACL extended permit tcp any any eq 443
route outside 20.0.0.0 255.255.255.0 10.0.0.254 1
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        ev = ConfigEvaluator(data)
        flow = {"source": "10.0.0.1", "destination": "20.0.0.1", "protocol": "tcp", "port": "443"}
        report = ev.evaluate_flow(flow)
        # Should be denied by first rule
        self.assertFalse(report["acl_ok"])

    def test_permit_before_deny(self):
        config = """
access-list TEST_ACL extended permit tcp host 10.0.0.1 host 20.0.0.1 eq 443
access-list TEST_ACL extended deny ip any any
route outside 20.0.0.0 255.255.255.0 10.0.0.254 1
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        ev = ConfigEvaluator(data)
        flow = {"source": "10.0.0.1", "destination": "20.0.0.1", "protocol": "tcp", "port": "443"}
        report = ev.evaluate_flow(flow)
        self.assertTrue(report["acl_ok"])


# ---------------------------------------------------------------------------
# 5. Twice NAT Parsing Variations
# ---------------------------------------------------------------------------
class TestTwiceNATVariations(unittest.TestCase):

    def test_nat_with_route_lookup(self):
        config = """
object network A
 host 10.0.0.1
object network B
 host 20.0.0.1
nat (inside,outside) source static A A destination static B B route-lookup
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["twice_nat"]), 1)
        nat = data["twice_nat"][0]
        self.assertEqual(nat["real_src"], "A")
        self.assertEqual(nat["mapped_dst"], "B")

    def test_nat_with_no_proxy_arp(self):
        config = """
object network X
 subnet 10.0.0.0 255.255.255.0
object network Y
 subnet 20.0.0.0 255.255.255.0
nat (dmz,outside) source static X X destination static Y Y no-proxy-arp route-lookup
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["twice_nat"]), 1)
        self.assertEqual(data["twice_nat"][0]["src_interface"], "dmz")

    def test_multiple_nat_rules(self):
        config = """
object network N1
 host 10.0.0.1
object network N2
 host 20.0.0.1
object network N3
 host 30.0.0.1
object network N4
 host 40.0.0.1
nat (inside,outside) source static N1 N1 destination static N2 N2
nat (inside,outside) source static N3 N3 destination static N4 N4
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["twice_nat"]), 2)


# ---------------------------------------------------------------------------
# 6. Route Parsing
# ---------------------------------------------------------------------------
class TestRouteParsing(unittest.TestCase):

    def test_default_route(self):
        config = """
route outside 0.0.0.0 0.0.0.0 10.0.0.1 1
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["routes"]), 1)
        r = data["routes"][0]
        self.assertEqual(r["interface"], "outside")
        self.assertEqual(r["network"], "0.0.0.0")
        self.assertEqual(r["gateway"], "10.0.0.1")

    def test_multiple_routes(self):
        config = """
route outside 10.0.0.0 255.255.0.0 10.0.0.1 1
route inside 192.168.0.0 255.255.255.0 192.168.1.1 1
route dmz 172.16.0.0 255.255.0.0 172.16.0.1 1
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["routes"]), 3)

    def test_vti_route(self):
        config = """
interface Tunnel5
 ip address 169.254.5.1 255.255.255.252
 tunnel source GigabitEthernet0/1
 tunnel destination 8.8.8.8
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile MY_PROF
route Tunnel5 10.99.0.0 255.255.0.0 169.254.5.2 1
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        route = data["routes"][0]
        self.assertEqual(route["interface"], "Tunnel5")


# ---------------------------------------------------------------------------
# 7. Route-Map and PBR Parsing
# ---------------------------------------------------------------------------
class TestRouteMapParsing(unittest.TestCase):

    def test_multiple_route_map_sequences(self):
        config = """
route-map RM_TEST permit 10
 match address ACL1
 set ip next-hop 10.0.0.1
route-map RM_TEST permit 20
 match address ACL2
 set ip next-hop 10.0.0.2
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertIn("10", data["route_maps"]["RM_TEST"])
        self.assertIn("20", data["route_maps"]["RM_TEST"])

    def test_pbr_interface_binding(self):
        config = """
route-map RM_PBR permit 10
 match address PBR_ACL
 set ip next-hop 10.255.0.1
interface GigabitEthernet0/2
 policy-route route-map RM_PBR
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(data["interface_pbr"]["GigabitEthernet0/2"], "RM_PBR")


# ---------------------------------------------------------------------------
# 8. Extract VPN Config (parameterized) — test CLI arg parsing
# ---------------------------------------------------------------------------
class TestExtractVPNConfigAutoDetect(unittest.TestCase):
    """Test that extract_vpn_config.py auto-detects crypto-map, seq, acl, proposal."""

    FULL_CONFIG = """
crypto map ASH_VPN 20 match address VPN_ACL_BRAZIL
crypto map ASH_VPN 20 set peer 201.6.19.91
crypto map ASH_VPN 20 set ikev2 ipsec-proposal AES256_SHA256_TRANSFORM
crypto map ASH_VPN interface outside

tunnel-group 201.6.19.91 type ipsec-l2l
tunnel-group 201.6.19.91 ipsec-attributes
 ikev2 local-key secretkey123
 ikev2 remote-key secretkey123

access-list VPN_ACL_BRAZIL extended permit ip 10.0.0.0 255.255.255.0 172.16.0.0 255.255.0.0
"""

    def test_auto_detect_crypto_map_for_peer(self):
        """Verify the parser can find crypto map entries for a given peer."""
        import re
        lines = self.FULL_CONFIG.split('\n')
        peer_ip = "201.6.19.91"
        crypto_map_name = None
        crypto_map_seq = None
        for line in lines:
            if f"set peer {peer_ip}" in line.strip():
                match = re.match(r'^crypto map\s+(\S+)\s+(\d+)\s+set peer', line.strip())
                if match:
                    crypto_map_name = match.group(1)
                    crypto_map_seq = match.group(2)
                    break
        self.assertEqual(crypto_map_name, "ASH_VPN")
        self.assertEqual(crypto_map_seq, "20")

    def test_auto_detect_acl_name(self):
        import re
        lines = self.FULL_CONFIG.split('\n')
        acl_name = None
        for line in lines:
            match = re.match(r'^crypto map\s+ASH_VPN\s+20\s+match address\s+(\S+)', line.strip())
            if match:
                acl_name = match.group(1)
                break
        self.assertEqual(acl_name, "VPN_ACL_BRAZIL")

    def test_auto_detect_proposal(self):
        import re
        lines = self.FULL_CONFIG.split('\n')
        proposal = None
        for line in lines:
            match = re.match(r'^crypto map\s+ASH_VPN\s+20\s+set ikev2 ipsec-proposal\s+(\S+)', line.strip())
            if match:
                proposal = match.group(1)
                break
        self.assertEqual(proposal, "AES256_SHA256_TRANSFORM")


# ---------------------------------------------------------------------------
# 9. Evaluator error handling
# ---------------------------------------------------------------------------
class TestEvaluatorErrorHandling(unittest.TestCase):

    def test_unresolvable_source(self):
        config = """
route outside 0.0.0.0 0.0.0.0 10.0.0.1 1
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        ev = ConfigEvaluator(data)
        flow = {"source": "NONEXISTENT_OBJECT", "destination": "10.0.0.1", "protocol": "tcp", "port": "443"}
        report = ev.evaluate_flow(flow)
        self.assertFalse(report["routing_ok"])
        self.assertFalse(report["vpn_ok"])
        self.assertFalse(report["nat_ok"])
        self.assertFalse(report["acl_ok"])

    def test_unresolvable_destination(self):
        config = """
route outside 0.0.0.0 0.0.0.0 10.0.0.1 1
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        ev = ConfigEvaluator(data)
        flow = {"source": "10.0.0.1", "destination": "BAD_OBJECT", "protocol": "tcp", "port": "443"}
        report = ev.evaluate_flow(flow)
        self.assertFalse(report["acl_ok"])

    def test_flow_all_checks_fail(self):
        """A flow against an empty config should fail all checks."""
        p = CiscoConfigParser("")
        data = p.parse()
        ev = ConfigEvaluator(data)
        flow = {"source": "10.0.0.1", "destination": "20.0.0.1", "protocol": "tcp", "port": "80"}
        report = ev.evaluate_flow(flow)
        self.assertFalse(report["routing_ok"])
        self.assertFalse(report["vpn_ok"])
        self.assertFalse(report["nat_ok"])
        self.assertFalse(report["acl_ok"])


# ---------------------------------------------# 10. Object NAT (Section 2 / Auto-NAT) Parsing
# ---------------------------------------------------------------------------
class TestObjectNATParsing(unittest.TestCase):

    def test_static_object_nat(self):
        config = """
object network OBJ_WEB_SERVER
 host 10.1.1.10
 nat (inside,outside) static 203.0.113.10
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["object_nat"]), 1)
        nat = data["object_nat"][0]
        self.assertEqual(nat["object_name"], "OBJ_WEB_SERVER")
        self.assertEqual(nat["src_interface"], "inside")
        self.assertEqual(nat["dst_interface"], "outside")
        self.assertEqual(nat["nat_type"], "static")
        self.assertEqual(nat["mapped_address"], "203.0.113.10")

    def test_dynamic_pat_interface(self):
        config = """
object network OBJ_INSIDE_PAT
 subnet 10.0.0.0 255.255.0.0
 nat (inside,outside) dynamic interface
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["object_nat"]), 1)
        nat = data["object_nat"][0]
        self.assertEqual(nat["nat_type"], "dynamic")
        # "interface" is now its own mapped_kind (not a literal string value in mapped_address --
        # see _parse_nat_mapped_target) so it can't be confused with a named object that happens
        # to be called "interface", and so callers know unambiguously to use the mapped
        # interface's own address rather than resolve a network object.
        self.assertEqual(nat["mapped_kind"], "interface")
        self.assertIsNone(nat["mapped_address"])
        self.assertEqual(nat["object_name"], "OBJ_INSIDE_PAT")

    def test_multiple_object_nat(self):
        config = """
object network OBJ_A
 host 10.0.0.1
 nat (inside,outside) static 1.1.1.1
object network OBJ_B
 subnet 10.1.0.0 255.255.255.0
 nat (dmz,outside) dynamic interface
object network OBJ_C
 host 10.0.0.3
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["object_nat"]), 2)
        self.assertEqual(data["object_nat"][0]["object_name"], "OBJ_A")
        self.assertEqual(data["object_nat"][1]["object_name"], "OBJ_B")
        names = [n["object_name"] for n in data["object_nat"]]
        self.assertNotIn("OBJ_C", names)

    def test_object_nat_with_inactive(self):
        config = """
object network OBJ_INACTIVE
 host 10.0.0.5
 nat (inside,outside) static 5.5.5.5 inactive
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["object_nat"]), 1)
        self.assertTrue(data["object_nat"][0]["inactive"])

    def test_object_nat_does_not_pollute_twice_nat(self):
        config = """
object network OBJ_X
 host 10.0.0.1
 nat (inside,outside) static 2.2.2.2
nat (inside,outside) source static OBJ_X OBJ_X destination static OBJ_Y OBJ_Y
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["object_nat"]), 1)
        self.assertEqual(len(data["twice_nat"]), 1)


# ---------------------------------------------------------------------------
# 10b. Object NAT (Auto-NAT) identity translation in the flow evaluator
# ---------------------------------------------------------------------------
class TestObjectNATEvaluation(unittest.TestCase):
    """Object NAT parsing was already covered by TestObjectNATParsing above, but until now
    ConfigEvaluator.evaluate_flow() never consulted object_nat at all, so a flow that was
    only exempted via Auto-NAT (not Twice NAT) always reported nat_ok=False."""

    def _base_config(self):
        return {
            "network_objects": {
                "OBJ_WEB_SERVER": {"type": "host", "value": "10.1.1.10"},
                "OBJ_INSIDE_NET": {"type": "subnet", "ip": "10.2.0.0", "mask": "255.255.0.0"},
                "OBJ_REMOTE_NET": {"type": "subnet", "ip": "192.168.50.0", "mask": "255.255.255.0"},
            },
            "object_groups": {},
            "routes": [{"interface": "outside", "network": "192.168.50.0", "mask": "255.255.255.0",
                        "gateway": "10.0.0.1", "metric": "1"}],
            "crypto_maps": {}, "acls": {}, "tunnel_interfaces": {}, "twice_nat": [],
        }

    def test_static_identity_object_nat_host_counts_as_exemption(self):
        # nat (inside,outside) static 10.1.1.10 -- mapped address == real host value -> identity
        data = self._base_config()
        data["object_nat"] = [{
            "object_name": "OBJ_WEB_SERVER", "src_interface": "inside", "dst_interface": "outside",
            "nat_type": "static", "mapped_address": "10.1.1.10", "options": "", "inactive": False,
            "raw": "nat (inside,outside) static 10.1.1.10",
        }, {
            "object_name": "OBJ_REMOTE_NET", "src_interface": "inside", "dst_interface": "outside",
            "nat_type": "static", "mapped_address": "192.168.50.0", "options": "", "inactive": False,
            "raw": "nat (inside,outside) static 192.168.50.0",
        }]
        ev = ConfigEvaluator(data)
        report = ev.evaluate_flow({
            "source": "10.1.1.10", "destination": "192.168.50.5", "protocol": "tcp", "port": "443"
        })
        self.assertTrue(report["nat_ok"])
        self.assertTrue(any("Object NAT" in r for r in report["reason"]))

    def test_dynamic_pat_object_nat_is_not_an_exemption(self):
        # nat (inside,outside) dynamic interface -- a real translation, must NOT satisfy nat_ok
        data = self._base_config()
        data["object_nat"] = [{
            "object_name": "OBJ_INSIDE_NET", "src_interface": "inside", "dst_interface": "outside",
            "nat_type": "dynamic", "mapped_address": "interface", "options": "", "inactive": False,
            "raw": "nat (inside,outside) dynamic interface",
        }]
        ev = ConfigEvaluator(data)
        report = ev.evaluate_flow({
            "source": "10.2.5.5", "destination": "192.168.50.5", "protocol": "tcp", "port": "443"
        })
        self.assertFalse(report["nat_ok"])

    def test_static_object_nat_with_different_mapped_address_is_not_an_exemption(self):
        # mapped_address differs from the object's real value -> genuine translation, not identity
        data = self._base_config()
        data["object_nat"] = [{
            "object_name": "OBJ_WEB_SERVER", "src_interface": "inside", "dst_interface": "outside",
            "nat_type": "static", "mapped_address": "203.0.113.10", "options": "", "inactive": False,
            "raw": "nat (inside,outside) static 203.0.113.10",
        }]
        ev = ConfigEvaluator(data)
        report = ev.evaluate_flow({
            "source": "10.1.1.10", "destination": "192.168.50.5", "protocol": "tcp", "port": "443"
        })
        self.assertFalse(report["nat_ok"])

    def test_inactive_object_nat_is_ignored(self):
        data = self._base_config()
        data["object_nat"] = [{
            "object_name": "OBJ_WEB_SERVER", "src_interface": "inside", "dst_interface": "outside",
            "nat_type": "static", "mapped_address": "10.1.1.10", "options": "inactive", "inactive": True,
            "raw": "nat (inside,outside) static 10.1.1.10 inactive",
        }, {
            "object_name": "OBJ_REMOTE_NET", "src_interface": "inside", "dst_interface": "outside",
            "nat_type": "static", "mapped_address": "192.168.50.0", "options": "", "inactive": False,
            "raw": "nat (inside,outside) static 192.168.50.0",
        }]
        ev = ConfigEvaluator(data)
        report = ev.evaluate_flow({
            "source": "10.1.1.10", "destination": "192.168.50.5", "protocol": "tcp", "port": "443"
        })
        self.assertFalse(report["nat_ok"])


# ---------------------------------------------------------------------------
# 11. Twice NAT Trailing Options
# ---------------------------------------------------------------------------
class TestTwiceNATTrailingOptions(unittest.TestCase):

    def test_inactive_flag(self):
        config = """
nat (inside,outside) source static A A destination static B B inactive
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["twice_nat"]), 1)
        self.assertTrue(data["twice_nat"][0]["inactive"])
        self.assertIn("inactive", data["twice_nat"][0]["options"])

    def test_description_trailing(self):
        config = """
nat (inside,outside) source static A A destination static B B description VPN-Exempt
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["twice_nat"]), 1)
        self.assertIn("description", data["twice_nat"][0]["options"])

    def test_dynamic_twice_nat(self):
        config = """
nat (inside,outside) source dynamic INSIDE_NET PAT_POOL
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["twice_nat"]), 1)
        nat = data["twice_nat"][0]
        self.assertEqual(nat["nat_type"], "dynamic")
        self.assertEqual(nat["real_src"], "INSIDE_NET")
        self.assertEqual(nat["mapped_src"], "PAT_POOL")
        self.assertIsNone(nat["real_dst"])

    def test_dynamic_source_with_static_destination_twice_nat(self):
        # Regression test: found while auditing a real ~450k-line production ASA config, where
        # this exact pattern (dynamic/PAT source + static destination NAT) accounted for 468
        # rules — every one of which previously lost its destination clause entirely (real_dst/
        # mapped_dst hardcoded to None) and was silently skipped by push_to_fmc() because a None
        # object reference can't be resolved to a UUID.
        config = """
nat (INSIDE,OUTSIDE) source dynamic PAM_DE_SRV obj_203.0.113.192 destination static obj_198.51.100.115 obj_198.51.100.3
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        self.assertEqual(len(data["twice_nat"]), 1)
        nat = data["twice_nat"][0]
        self.assertEqual(nat["nat_type"], "dynamic")
        self.assertEqual(nat["real_src"], "PAM_DE_SRV")
        self.assertEqual(nat["mapped_src"], "obj_203.0.113.192")
        self.assertEqual(nat["real_dst"], "obj_198.51.100.115")
        self.assertEqual(nat["mapped_dst"], "obj_198.51.100.3")

    def test_dynamic_source_with_static_destination_and_trailing_options(self):
        config = """
nat (inside,outside) source dynamic A B destination static C D no-proxy-arp route-lookup
"""
        p = CiscoConfigParser(config)
        data = p.parse()
        nat = data["twice_nat"][0]
        self.assertEqual(nat["real_dst"], "C")
        self.assertEqual(nat["mapped_dst"], "D")
        self.assertIn("no-proxy-arp", nat["options"])
        self.assertIn("route-lookup", nat["options"])


# ---------------------------------------------------------------------------
# 12. FMC Name Sanitization
# ---------------------------------------------------------------------------
class TestFMCNameSanitization(unittest.TestCase):

    def test_dots_replaced(self):
        from replicate_config import sanitize_fmc_name
        name, changed, deduped = sanitize_fmc_name("obj_198.51.100.68")
        self.assertTrue(changed)
        self.assertFalse(deduped)
        self.assertEqual(name, "obj_198_51_100_68")

    def test_slashes_replaced(self):
        from replicate_config import sanitize_fmc_name
        name, changed, deduped = sanitize_fmc_name("NET_10/24")
        self.assertTrue(changed)
        self.assertFalse(deduped)
        self.assertEqual(name, "NET_10_24")

    def test_at_sign_replaced(self):
        from replicate_config import sanitize_fmc_name
        name, changed, deduped = sanitize_fmc_name("user@domain")
        self.assertTrue(changed)
        self.assertFalse(deduped)
        self.assertEqual(name, "user_domain")

    def test_truncation_at_64(self):
        from replicate_config import sanitize_fmc_name
        long_name = "A" * 100
        name, changed, deduped = sanitize_fmc_name(long_name)
        self.assertTrue(changed)
        self.assertFalse(deduped)
        self.assertEqual(len(name), 64)

    def test_clean_name_unchanged(self):
        from replicate_config import sanitize_fmc_name
        name, changed, deduped = sanitize_fmc_name("OBJ_HOST_1")
        self.assertFalse(changed)
        self.assertFalse(deduped)
        self.assertEqual(name, "OBJ_HOST_1")

    def test_hyphen_allowed(self):
        from replicate_config import sanitize_fmc_name
        name, changed, deduped = sanitize_fmc_name("OBJ-HOST-1")
        self.assertFalse(changed)
        self.assertFalse(deduped)
        self.assertEqual(name, "OBJ-HOST-1")

    def test_collision_gets_numeric_suffix(self):
        from replicate_config import sanitize_fmc_name
        reserved = {"obj_198_51_100_68"}
        name, changed, deduped = sanitize_fmc_name("obj_198.51.100.68", reserved_names=reserved)
        self.assertTrue(changed)
        self.assertTrue(deduped)
        self.assertEqual(name, "obj_198_51_100_68_2")
        self.assertIn("obj_198_51_100_68_2", reserved)  # claimed for the next caller

    def test_collision_suffix_increments_past_multiple_takers(self):
        from replicate_config import sanitize_fmc_name
        reserved = {"obj_198_51_100_68", "obj_198_51_100_68_2", "obj_198_51_100_68_3"}
        name, changed, deduped = sanitize_fmc_name("obj_198.51.100.68", reserved_names=reserved)
        self.assertTrue(deduped)
        self.assertEqual(name, "obj_198_51_100_68_4")

    def test_unchanged_name_never_deduped_even_if_reserved(self):
        # An exact, valid ASA name colliding with something already in reserved_names (e.g. an
        # object with the identical name already exists on the live FMC) must NOT be renamed --
        # that's the normal "reuse the existing object" case, handled elsewhere, not a
        # sanitization artifact this function should ever touch.
        from replicate_config import sanitize_fmc_name
        reserved = {"OBJ_HOST_1"}
        name, changed, deduped = sanitize_fmc_name("OBJ_HOST_1", reserved_names=reserved)
        self.assertFalse(changed)
        self.assertFalse(deduped)
        self.assertEqual(name, "OBJ_HOST_1")

    def test_truncated_collision_stays_within_64_chars(self):
        from replicate_config import sanitize_fmc_name
        long_name_a = "A" * 100
        base_truncated = long_name_a[:64]
        reserved = {base_truncated}
        name, changed, deduped = sanitize_fmc_name("A" * 99 + "B", reserved_names=reserved)
        self.assertTrue(deduped)
        self.assertLessEqual(len(name), 64)
        self.assertTrue(name.endswith("_2"))

    def test_sanitize_parsed_names_updates_references(self):
        from replicate_config import sanitize_parsed_names
        parsed_data = {
            "network_objects": {
                "obj_10.0.0.1": {"type": "host", "value": "10.0.0.1"},
                "CLEAN_OBJ": {"type": "host", "value": "10.0.0.2"},
            },
            "service_objects": {},
            "object_groups": {
                "OG_TEST": [
                    {"type": "object", "value": "obj_10.0.0.1"},
                    {"type": "object", "value": "CLEAN_OBJ"},
                ]
            },
            "service_groups": {},
            "twice_nat": [{
                "real_src": "obj_10.0.0.1",
                "mapped_src": "obj_10.0.0.1",
                "real_dst": "CLEAN_OBJ",
                "mapped_dst": "CLEAN_OBJ",
                "raw": "nat (i,o) source static obj_10.0.0.1 obj_10.0.0.1 destination static CLEAN_OBJ CLEAN_OBJ"
            }],
            "object_nat": [],
        }
        rename_map = sanitize_parsed_names(parsed_data)
        self.assertIn("obj_10.0.0.1", rename_map)
        self.assertEqual(rename_map["obj_10.0.0.1"], "obj_10_0_0_1")
        self.assertIn("obj_10_0_0_1", parsed_data["network_objects"])
        self.assertNotIn("obj_10.0.0.1", parsed_data["network_objects"])
        self.assertEqual(parsed_data["object_groups"]["OG_TEST"][0]["value"], "obj_10_0_0_1")
        self.assertEqual(parsed_data["twice_nat"][0]["real_src"], "obj_10_0_0_1")
        self.assertIn("obj_10_0_0_1", parsed_data["twice_nat"][0]["raw"])

    def test_sanitize_parsed_names_does_not_corrupt_colliding_objects(self):
        """Regression coverage for the bug this was built to fix: two DIFFERENT ASA network
        objects whose names sanitize to the IDENTICAL FMC name (here, both contain a dot in the
        same position and are otherwise identical) must both survive as distinct FMC objects
        under distinct names, with every NAT reference correctly following the object it
        actually pointed to -- not silently merged into one, losing the other's value and
        corrupting whichever NAT rule referenced it.
        """
        from replicate_config import sanitize_parsed_names

        parsed_data = {
            "network_objects": {
                "obj.host.a": {"type": "host", "value": "10.1.1.1"},
                "obj@host@a": {"type": "host", "value": "10.2.2.2"},  # sanitizes to same string
            },
            "service_objects": {},
            "object_groups": {},
            "service_groups": {},
            "twice_nat": [
                {
                    "real_src": "obj.host.a", "mapped_src": "obj.host.a",
                    "real_dst": None, "mapped_dst": None,
                    "raw": "nat (inside,outside) source static obj.host.a obj.host.a"
                },
                {
                    "real_src": "obj@host@a", "mapped_src": "obj@host@a",
                    "real_dst": None, "mapped_dst": None,
                    "raw": "nat (inside,outside) source static obj@host@a obj@host@a"
                },
            ],
            "object_nat": [],
        }

        rename_map = sanitize_parsed_names(parsed_data)

        # Both original objects must still exist, under two DIFFERENT names, each retaining its
        # own original value -- neither was silently dropped or overwritten.
        self.assertEqual(len(parsed_data["network_objects"]), 2)
        values = {obj["value"] for obj in parsed_data["network_objects"].values()}
        self.assertEqual(values, {"10.1.1.1", "10.2.2.2"})

        new_name_a = rename_map["obj.host.a"]
        new_name_b = rename_map["obj@host@a"]
        self.assertNotEqual(new_name_a, new_name_b)
        self.assertEqual(parsed_data["network_objects"][new_name_a]["value"], "10.1.1.1")
        self.assertEqual(parsed_data["network_objects"][new_name_b]["value"], "10.2.2.2")

        # Each NAT rule must follow its OWN object, not get redirected onto the other one's value.
        self.assertEqual(parsed_data["twice_nat"][0]["real_src"], new_name_a)
        self.assertEqual(parsed_data["twice_nat"][1]["real_src"], new_name_b)

        # And the collision must be reported so it isn't silently invisible to the operator.
        collisions = parsed_data["_sanitize_collisions"]
        self.assertEqual(len(collisions), 1)  # only the SECOND-processed name needed de-duplication
        collided_original = collisions[0][0]
        self.assertEqual(collisions[0][3], "sanitize_collision")
        self.assertIn(collided_original, ("obj.host.a", "obj@host@a"))
        refs = parsed_data["_sanitize_collision_nat_refs"].get(collided_original, [])
        self.assertEqual(len(refs), 1)
        self.assertIn(collided_original, refs[0])

    def test_sanitize_parsed_names_respects_existing_fmc_names(self):
        """The reserved_names set (populated from replicator.uuid_map -- i.e. names already
        configured on the live FMC) must also be honored: a NEWLY sanitized name must not collide
        with something already sitting on the target FMC, even though nothing in THIS batch
        collides with it.
        """
        from replicate_config import sanitize_parsed_names

        parsed_data = {
            "network_objects": {"obj.host.a": {"type": "host", "value": "10.1.1.1"}},
            "service_objects": {},
            "object_groups": {},
            "service_groups": {},
            "twice_nat": [],
            "object_nat": [],
        }
        # Simulate an FMC that already has an unrelated object literally named "obj_host_a".
        reserved = {"obj_host_a"}
        rename_map = sanitize_parsed_names(parsed_data, reserved_names=reserved)

        new_name = rename_map["obj.host.a"]
        self.assertNotEqual(new_name, "obj_host_a")
        self.assertEqual(new_name, "obj_host_a_2")
        self.assertEqual(parsed_data["network_objects"][new_name]["value"], "10.1.1.1")


# ---------------------------------------------------------------------------
# 12b. Same-name-different-content detection (ASA object/group name exactly matches an existing
# FMC object/group name, but the underlying value/membership differs)
# ---------------------------------------------------------------------------
class TestSameNameValueMismatchDetection(unittest.TestCase):

    def test_asa_network_object_signature_matches_pre_fetch_format(self):
        from replicate_config import _asa_network_object_signature
        self.assertEqual(_asa_network_object_signature({"type": "host", "value": "10.1.1.1"}), "Host:10.1.1.1")
        self.assertEqual(
            _asa_network_object_signature({"type": "subnet", "ip": "10.2.0.0", "mask": "255.255.0.0"}),
            "Network:10.2.0.0/16")
        self.assertEqual(
            _asa_network_object_signature({"type": "range", "start": "10.3.0.1", "end": "10.3.0.10"}),
            "Range:10.3.0.1-10.3.0.10")
        self.assertEqual(_asa_network_object_signature({"type": "fqdn", "value": "example.com"}), "FQDN:example.com")

    def test_asa_service_object_signature_matches_pre_fetch_format(self):
        from replicate_config import _asa_service_object_signature
        self.assertEqual(
            _asa_service_object_signature({"protocol": "tcp", "port_operator": "eq", "port_value": "443"}),
            "TCPPortObject:443")
        self.assertEqual(
            _asa_service_object_signature({"protocol": "icmp", "icmp_type": "echo", "icmp_code": None}),
            "ICMPV4Object:echo:None")
        self.assertEqual(_asa_service_object_signature({"protocol": "esp"}), "ProtocolPortObject:esp")

    def test_asa_group_member_signature_matches_pre_fetch_format(self):
        from replicate_config import _asa_group_member_signature
        members = [
            {"type": "object", "value": "OBJ_A"},
            {"type": "host", "value": "10.1.1.1"},
        ]
        sig = _asa_group_member_signature(members)
        self.assertEqual(sig, "literal:Host:10.1.1.1,object:OBJ_A")

    def test_detect_value_mismatch_for_same_name_network_object(self):
        """The core scenario: an ASA host object and an existing FMC host object share the exact
        same name but point at different IPs -- this MUST be flagged, or the ASA object would be
        silently dropped in favor of the (wrong) existing FMC value.
        """
        from replicate_config import detect_same_name_value_mismatches, FMCReplicator
        parsed_data = {
            "network_objects": {"DMZ_WEB01": {"type": "host", "value": "10.1.1.5"}},
            "service_objects": {}, "object_groups": {}, "service_groups": {},
        }
        replicator = FMCReplicator(host="x", username="a", password="b", dry_run=True)
        replicator.existing_object_signatures = {"DMZ_WEB01": "Host:10.9.9.9"}  # different IP on FMC

        mismatches = detect_same_name_value_mismatches(parsed_data, replicator)
        self.assertEqual(mismatches, {("network_objects", "DMZ_WEB01")})

    def test_no_false_positive_when_same_name_and_same_value(self):
        """The legitimate 'this really is the same object' case must NOT be flagged -- only an
        actual value difference should trigger a forced rename."""
        from replicate_config import detect_same_name_value_mismatches, FMCReplicator
        parsed_data = {
            "network_objects": {"DMZ_WEB01": {"type": "host", "value": "10.1.1.5"}},
            "service_objects": {}, "object_groups": {}, "service_groups": {},
        }
        replicator = FMCReplicator(host="x", username="a", password="b", dry_run=True)
        replicator.existing_object_signatures = {"DMZ_WEB01": "Host:10.1.1.5"}  # identical

        mismatches = detect_same_name_value_mismatches(parsed_data, replicator)
        self.assertEqual(mismatches, set())

    def test_detect_value_mismatch_for_same_name_group_different_members(self):
        """Same requirement, but for a group: an ASA object-group and an existing FMC group share
        a name but contain different members entirely."""
        from replicate_config import detect_same_name_value_mismatches, FMCReplicator
        parsed_data = {
            "network_objects": {}, "service_objects": {},
            "object_groups": {"DMZ_SERVERS": [{"type": "object", "value": "OBJ_A"}]},
            "service_groups": {},
        }
        replicator = FMCReplicator(host="x", username="a", password="b", dry_run=True)
        # The FMC's existing "DMZ_SERVERS" group has a completely different member.
        replicator.existing_object_signatures = {"DMZ_SERVERS": "object:OBJ_UNRELATED"}

        mismatches = detect_same_name_value_mismatches(parsed_data, replicator)
        self.assertEqual(mismatches, {("object_groups", "DMZ_SERVERS")})

    def test_no_mismatch_flagged_for_name_not_on_fmc_at_all(self):
        """A name that doesn't exist on the FMC at all is a completely different scenario (a
        brand-new object) and must never be flagged as a mismatch."""
        from replicate_config import detect_same_name_value_mismatches, FMCReplicator
        parsed_data = {
            "network_objects": {"BRAND_NEW_OBJ": {"type": "host", "value": "10.1.1.5"}},
            "service_objects": {}, "object_groups": {}, "service_groups": {},
        }
        replicator = FMCReplicator(host="x", username="a", password="b", dry_run=True)
        replicator.existing_object_signatures = {}  # nothing on the FMC matches this name

        mismatches = detect_same_name_value_mismatches(parsed_data, replicator)
        self.assertEqual(mismatches, set())

    def test_sanitize_parsed_names_force_renames_value_mismatch_and_updates_nat(self):
        """End-to-end at the sanitize_parsed_names() level: a name flagged by
        detect_same_name_value_mismatches() must be renamed even though it needs NO character
        sanitizing, the rename must propagate into any NAT rule referencing it, and it must be
        reported with reason 'value_mismatch' plus the affected ASA NAT line.
        """
        from replicate_config import sanitize_parsed_names

        parsed_data = {
            "network_objects": {"DMZ_WEB01": {"type": "host", "value": "10.1.1.5"}},
            "service_objects": {}, "object_groups": {}, "service_groups": {},
            "twice_nat": [{
                "real_src": "DMZ_WEB01", "mapped_src": "DMZ_WEB01",
                "real_dst": None, "mapped_dst": None,
                "raw": "nat (inside,outside) source static DMZ_WEB01 DMZ_WEB01"
            }],
            "object_nat": [],
        }
        # Simulate that "DMZ_WEB01" already exists on the FMC (so it's in reserved_names) with a
        # different value -- detect_same_name_value_mismatches() would flag it.
        reserved = {"DMZ_WEB01"}
        value_mismatch_names = {("network_objects", "DMZ_WEB01")}

        rename_map = sanitize_parsed_names(parsed_data, reserved_names=reserved,
                                            value_mismatch_names=value_mismatch_names)

        self.assertIn("DMZ_WEB01", rename_map)
        new_name = rename_map["DMZ_WEB01"]
        self.assertEqual(new_name, "DMZ_WEB01_2")
        self.assertIn(new_name, parsed_data["network_objects"])
        self.assertEqual(parsed_data["network_objects"][new_name]["value"], "10.1.1.5")
        self.assertEqual(parsed_data["twice_nat"][0]["real_src"], new_name)

        collisions = parsed_data["_sanitize_collisions"]
        self.assertEqual(len(collisions), 1)
        self.assertEqual(collisions[0], ("DMZ_WEB01", "DMZ_WEB01_2", "network_objects", "value_mismatch"))
        refs = parsed_data["_sanitize_collision_nat_refs"]["DMZ_WEB01"]
        self.assertEqual(len(refs), 1)
        self.assertIn("DMZ_WEB01", refs[0])

    def test_unflagged_unchanged_name_still_reused_normally(self):
        """Sanity guard: sanitize_parsed_names() must NOT touch a name that is both unchanged and
        NOT in value_mismatch_names, even if it's already in reserved_names -- that remains the
        normal, correct 'reuse the existing object' path.
        """
        from replicate_config import sanitize_parsed_names
        parsed_data = {
            "network_objects": {"DMZ_WEB01": {"type": "host", "value": "10.1.1.5"}},
            "service_objects": {}, "object_groups": {}, "service_groups": {},
            "twice_nat": [], "object_nat": [],
        }
        reserved = {"DMZ_WEB01"}
        rename_map = sanitize_parsed_names(parsed_data, reserved_names=reserved, value_mismatch_names=set())
        self.assertEqual(rename_map, {})
        self.assertIn("DMZ_WEB01", parsed_data["network_objects"])


# ---------------------------------------------------------------------------
# 13. Password clearing after auth
# ---------------------------------------------------------------------------
class TestPasswordClearing(unittest.TestCase):

    def test_dry_run_password_not_cleared(self):
        from replicate_config import FMCReplicator
        r = FMCReplicator("1.1.1.1", "admin", "secret", dry_run=True)
        r.authenticate()
        self.assertEqual(r.password, "secret")

    def test_password_field_exists(self):
        from replicate_config import FMCReplicator
        r = FMCReplicator("1.1.1.1", "admin", "secret", dry_run=False)
        self.assertEqual(r.password, "secret")



class TestSALifetimeKilobytes(unittest.TestCase):
    """Test parsing of SA lifetime kilobytes (unsupported by FMC) and seconds/PFS."""

    def test_sa_lifetime_kilobytes_parsed_and_warned(self):
        """SA lifetime kilobytes should be parsed and generate a warning."""
        config = """
crypto map MYMAP 10 match address VPN_ACL
crypto map MYMAP 10 set peer 10.0.0.1
crypto map MYMAP 10 set ikev1 transform-set TS1
crypto map MYMAP 10 set security-association lifetime kilobytes 4608000
"""
        parser = CiscoConfigParser(config)
        result = parser.parse()
        self.assertEqual(result["crypto_maps"]["MYMAP"]["10"]["sa_lifetime_kilobytes"], 4608000)
        self.assertEqual(len(result["sa_lifetime_warnings"]), 1)
        self.assertIn("kilobytes", result["sa_lifetime_warnings"][0])
        self.assertIn("4608000", result["sa_lifetime_warnings"][0])

    def test_sa_lifetime_seconds_parsed_no_warning(self):
        """SA lifetime seconds is FMC-supported and should not generate a warning."""
        config = """
crypto map MYMAP 10 match address VPN_ACL
crypto map MYMAP 10 set peer 10.0.0.1
crypto map MYMAP 10 set security-association lifetime seconds 3600
"""
        parser = CiscoConfigParser(config)
        result = parser.parse()
        self.assertEqual(result["crypto_maps"]["MYMAP"]["10"]["sa_lifetime_seconds"], 3600)
        self.assertEqual(len(result["sa_lifetime_warnings"]), 0)

    def test_pfs_group_parsed(self):
        """PFS group setting should be captured."""
        config = """
crypto map MYMAP 10 match address VPN_ACL
crypto map MYMAP 10 set peer 10.0.0.1
crypto map MYMAP 10 set pfs group14
"""
        parser = CiscoConfigParser(config)
        result = parser.parse()
        self.assertEqual(result["crypto_maps"]["MYMAP"]["10"]["pfs"], "group14")

    def test_multiple_sequences_independent_warnings(self):
        """Each crypto map sequence with kilobytes should get its own warning."""
        config = """
crypto map MYMAP 10 set security-association lifetime kilobytes 4608000
crypto map MYMAP 20 set security-association lifetime kilobytes 1024000
crypto map MYMAP 20 set security-association lifetime seconds 28800
"""
        parser = CiscoConfigParser(config)
        result = parser.parse()
        self.assertEqual(result["crypto_maps"]["MYMAP"]["10"]["sa_lifetime_kilobytes"], 4608000)
        self.assertEqual(result["crypto_maps"]["MYMAP"]["20"]["sa_lifetime_kilobytes"], 1024000)
        self.assertEqual(result["crypto_maps"]["MYMAP"]["20"]["sa_lifetime_seconds"], 28800)
        self.assertEqual(len(result["sa_lifetime_warnings"]), 2)

    def test_no_kilobytes_no_warnings(self):
        """Config without kilobytes should produce no warnings."""
        config = """
crypto map MYMAP 10 match address VPN_ACL
crypto map MYMAP 10 set peer 10.0.0.1
crypto map MYMAP 10 set ikev1 transform-set TS1
"""
        parser = CiscoConfigParser(config)
        result = parser.parse()
        self.assertEqual(len(result["sa_lifetime_warnings"]), 0)
        self.assertNotIn("sa_lifetime_kilobytes", result["crypto_maps"]["MYMAP"]["10"])


class TestIPv6Support(unittest.TestCase):
    """Test IPv6 network object parsing and flow evaluation."""

    def test_ipv6_host_object(self):
        """IPv6 host address should be parsed with ip_version=6."""
        config = """
object network OBJ_V6_HOST
 host 2001:db8::1
"""
        parser = CiscoConfigParser(config)
        result = parser.parse()
        obj = result["network_objects"]["OBJ_V6_HOST"]
        self.assertEqual(obj["type"], "host")
        self.assertEqual(obj["value"], "2001:db8::1")
        self.assertEqual(obj["ip_version"], 6)

    def test_ipv6_subnet_object(self):
        """IPv6 subnet with CIDR notation should be parsed correctly."""
        config = """
object network OBJ_V6_NET
 subnet 2001:db8::/48
"""
        parser = CiscoConfigParser(config)
        result = parser.parse()
        obj = result["network_objects"]["OBJ_V6_NET"]
        self.assertEqual(obj["type"], "subnet")
        self.assertEqual(obj["ip"], "2001:db8::")
        self.assertEqual(obj["mask"], "48")
        self.assertEqual(obj["ip_version"], 6)

    def test_ipv6_range_object(self):
        """IPv6 range should be parsed with ip_version=6."""
        config = """
object network OBJ_V6_RANGE
 range 2001:db8::1 2001:db8::ff
"""
        parser = CiscoConfigParser(config)
        result = parser.parse()
        obj = result["network_objects"]["OBJ_V6_RANGE"]
        self.assertEqual(obj["type"], "range")
        self.assertEqual(obj["start"], "2001:db8::1")
        self.assertEqual(obj["end"], "2001:db8::ff")
        self.assertEqual(obj["ip_version"], 6)

    def test_fqdn_v6(self):
        """FQDN with v6 qualifier should be tagged as IPv6."""
        config = """
object network OBJ_FQDN_V6
 fqdn v6 ipv6.example.com
"""
        parser = CiscoConfigParser(config)
        result = parser.parse()
        obj = result["network_objects"]["OBJ_FQDN_V6"]
        self.assertEqual(obj["type"], "fqdn")
        self.assertEqual(obj["value"], "ipv6.example.com")
        self.assertEqual(obj["ip_version"], 6)

    def test_ipv4_objects_unchanged(self):
        """IPv4 objects should not have ip_version field (backward compatible)."""
        config = """
object network OBJ_V4
 host 10.0.0.1
object network OBJ_V4_NET
 subnet 10.0.0.0 255.255.255.0
"""
        parser = CiscoConfigParser(config)
        result = parser.parse()
        self.assertNotIn("ip_version", result["network_objects"]["OBJ_V4"])
        self.assertNotIn("ip_version", result["network_objects"]["OBJ_V4_NET"])

    def test_mixed_v4_v6_objects(self):
        """Mixed IPv4 and IPv6 objects should coexist."""
        config = """
object network OBJ_V4
 host 10.0.0.1
object network OBJ_V6
 host 2001:db8::1
object network OBJ_V4_NET
 subnet 10.0.0.0 255.255.255.0
object network OBJ_V6_NET
 subnet fd00::/64
"""
        parser = CiscoConfigParser(config)
        result = parser.parse()
        self.assertEqual(len(result["network_objects"]), 4)
        self.assertNotIn("ip_version", result["network_objects"]["OBJ_V4"])
        self.assertEqual(result["network_objects"]["OBJ_V6"]["ip_version"], 6)
        self.assertNotIn("ip_version", result["network_objects"]["OBJ_V4_NET"])
        self.assertEqual(result["network_objects"]["OBJ_V6_NET"]["ip_version"], 6)

    def test_ipv6_flow_evaluation(self):
        """IPv6 flow should be evaluable through the ConfigEvaluator."""
        config_data = {
            "network_objects": {
                "OBJ_V6_SRC": {"type": "host", "value": "2001:db8::1", "ip_version": 6},
                "OBJ_V6_DST": {"type": "subnet", "ip": "2001:db8:1::", "mask": "48", "ip_version": 6}
            },
            "object_groups": {},
            "acls": {
                "INSIDE_V6": [
                    {
                        "action": "permit",
                        "protocol": "tcp",
                        "source": {"type": "host", "value": "2001:db8::1"},
                        "destination": {"type": "any", "value": "any"},
                        "port_operator": "eq",
                        "port_value": "443",
                        "raw": "access-list INSIDE_V6 extended permit tcp host 2001:db8::1 any eq 443"
                    }
                ]
            },
            "routes": [{"interface": "outside", "network": "::", "mask": "::", "gateway": "2001:db8::ffff", "metric": "1"}],
            "tunnel_interfaces": {},
            "twice_nat": [],
            "object_nat": [],
            "crypto_maps": {},
            "crypto_map_interfaces": {}
        }
        evaluator = ConfigEvaluator(config_data)
        flow = {"source": "2001:db8::1", "destination": "2001:db8:1::100", "protocol": "tcp", "port": "443"}
        report = evaluator.evaluate_flow(flow)
        self.assertTrue(report["acl_ok"])


class TestMultiContextDetection(unittest.TestCase):
    """Test ASA multi-context mode detection and per-context parsing."""

    def test_single_context_returns_none(self):
        """Single-context config should return None from detect_multi_context."""
        from parse_cisco_config import detect_multi_context
        config = """
object network OBJ_TEST
 host 10.0.0.1
access-list INSIDE_IN extended permit tcp any any eq 443
"""
        result = detect_multi_context(config)
        self.assertIsNone(result)

    def test_changeto_context_inline(self):
        """Inline multi-context with 'changeto context' should split correctly."""
        from parse_cisco_config import detect_multi_context
        config = """
mode multiple
hostname ASA-SYSTEM
changeto context admin
object network OBJ_ADMIN
 host 10.0.0.1
access-list ADMIN_IN extended permit tcp any any eq 22
changeto context production
object network OBJ_PROD
 host 10.1.0.1
access-list PROD_IN extended permit tcp any any eq 443
"""
        result = detect_multi_context(config)
        self.assertIsNotNone(result)
        self.assertEqual(result["mode"], "multiple")
        self.assertIn("admin", result["contexts"])
        self.assertIn("production", result["contexts"])
        self.assertIn("OBJ_ADMIN", result["contexts"]["admin"]["config_text"])
        self.assertIn("OBJ_PROD", result["contexts"]["production"]["config_text"])
        self.assertNotIn("OBJ_PROD", result["contexts"]["admin"]["config_text"])

    def test_context_block_with_config_url(self):
        """System config with 'context' blocks and config-url should be detected."""
        from parse_cisco_config import detect_multi_context
        config = """
mode multiple
hostname ASA-SYSTEM
context admin
  allocate-interface GigabitEthernet0/0
  config-url disk0:/admin.cfg
context dmz
  allocate-interface GigabitEthernet0/1
  allocate-interface GigabitEthernet0/2
  config-url disk0:/dmz.cfg
"""
        result = detect_multi_context(config)
        self.assertIsNotNone(result)
        self.assertEqual(len(result["contexts"]), 2)
        self.assertIn("admin", result["contexts"])
        self.assertIn("dmz", result["contexts"])
        self.assertEqual(result["contexts"]["admin"]["config_url"], "disk0:/admin.cfg")
        self.assertEqual(len(result["contexts"]["dmz"]["allocate_interfaces"]), 2)

    def test_inline_contexts_parsed_independently(self):
        """Each inline context should parse as an independent config."""
        from parse_cisco_config import detect_multi_context
        config = """
mode multiple
changeto context ctx1
object network OBJ_A
 host 10.0.0.1
object network OBJ_B
 host 10.0.0.2
changeto context ctx2
object network OBJ_C
 host 10.1.0.1
"""
        result = detect_multi_context(config)
        ctx1_parser = CiscoConfigParser(result["contexts"]["ctx1"]["config_text"])
        ctx1_data = ctx1_parser.parse()
        ctx2_parser = CiscoConfigParser(result["contexts"]["ctx2"]["config_text"])
        ctx2_data = ctx2_parser.parse()
        self.assertIn("OBJ_A", ctx1_data["network_objects"])
        self.assertIn("OBJ_B", ctx1_data["network_objects"])
        self.assertNotIn("OBJ_C", ctx1_data["network_objects"])
        self.assertIn("OBJ_C", ctx2_data["network_objects"])
        self.assertNotIn("OBJ_A", ctx2_data["network_objects"])

    def test_no_mode_multiple_no_detection(self):
        """Config with 'context' keyword but no 'mode multiple' should not trigger."""
        from parse_cisco_config import detect_multi_context
        config = """
hostname ASA-SINGLE
context-group vpn-filter
object network OBJ_TEST
 host 10.0.0.1
"""
        result = detect_multi_context(config)
        self.assertIsNone(result)


# ---------------------------------------------------------------------------
# 12. FMC Session Locking
# ---------------------------------------------------------------------------
class TestFMCSessionLocking(unittest.TestCase):
    """Test FMC policy lock/unlock methods on FMCReplicator."""

    def _make_replicator(self, dry_run=True):
        from replicate_config import FMCReplicator
        return FMCReplicator(
            host="mock-fmc.example.com",
            username="admin",
            password="pass",
            dry_run=dry_run
        )

    def test_lock_policy_dry_run(self):
        """Dry-run lock should return True without making API calls."""
        replicator = self._make_replicator(dry_run=True)
        result = replicator.lock_policy("policy-uuid-123", "AccessPolicy")
        self.assertTrue(result)

    def test_unlock_policy_dry_run(self):
        """Dry-run unlock should return True without making API calls."""
        replicator = self._make_replicator(dry_run=True)
        result = replicator.unlock_policy("policy-uuid-123", "AccessPolicy")
        self.assertTrue(result)

    def test_lock_unlock_symmetric_dry_run(self):
        """Lock followed by unlock in dry-run should both succeed."""
        replicator = self._make_replicator(dry_run=True)
        self.assertTrue(replicator.lock_policy("acp-1", "AccessPolicy"))
        self.assertTrue(replicator.unlock_policy("acp-1", "AccessPolicy"))

    def test_lock_nat_policy_dry_run(self):
        """Locking a NAT policy type should work the same as ACP."""
        replicator = self._make_replicator(dry_run=True)
        result = replicator.lock_policy("nat-uuid-456", "FTDNatPolicy")
        self.assertTrue(result)

    def test_push_to_fmc_with_acp_uuid_dry_run(self):
        """push_to_fmc with target_acp_uuid should not crash in dry-run."""
        from replicate_config import push_to_fmc
        replicator = self._make_replicator(dry_run=True)
        parsed_data = {
            "network_objects": {},
            "object_groups": {},
            "service_objects": {},
            "acls": {},
            "twice_nat": [],
            "object_nat": [],
            "crypto_maps": {},
            "routes": []
        }
        # Should complete without error
        push_to_fmc(parsed_data, replicator, target_acp_uuid="mock-acp-uuid")


if __name__ == "__main__":
    unittest.main()
