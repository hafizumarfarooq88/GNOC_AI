#!/usr/bin/env python3
import unittest
import sys
import os
from unittest.mock import patch

# Add scripts directory to path to import local modules
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "scripts"))

from parse_cisco_config import CiscoConfigParser
from replicate_config import (
    translate_network_objects_to_fmc,
    translate_service_objects_to_fmc,
    translate_network_groups_to_fmc,
    translate_service_groups_to_fmc,
    generate_asa_replication_cli,
    translate_to_terraform,
    translate_to_ansible,
    optimize_objects,
    map_asa_objects_to_fmc_by_value,
    expand_literal_service_group_members,
    sanitize_parsed_names,
    push_to_fmc,
    _resolve_group_object_ids,
    FMCReplicator
)

SAMPLE_CONFIG = """
object network OBJ_HOST_1
 host 10.1.1.10
object network OBJ_HOST_DUPLICATE
 host 10.1.1.10
object network OBJ_ORPHAN_HOST
 host 172.16.20.20
object network OBJ_NET_1
 subnet 192.168.10.0 255.255.255.0
object network OBJ_RANGE_1
 range 172.16.1.10 172.16.1.20
object network OBJ_FQDN_1
 fqdn v4 www.cisco.com

object service OBJ_SVC_TCP_80
 service tcp destination eq 80
object service OBJ_SVC_UDP_53
 service udp destination eq 53

object-group network OG_NET_MIXED
 network-object host 10.2.2.2
 network-object 10.3.3.0 255.255.255.0
 network-object object OBJ_HOST_1
 network-object object OBJ_HOST_DUPLICATE
 group-object OG_OTHER_GROUP

object-group network OG_ORPHAN_GROUP
 network-object host 10.99.99.99

object-group service OG_SVC_MIXED
 port-object eq 443
 port-object range 8000 8080
 service-object tcp destination eq 22
 group-object OG_OTHER_SVC_GROUP

route-map RM_PBR_TEST permit 10
 match address ACL_PBR
 set ip next-hop 10.255.255.1

interface GigabitEthernet0/0
 policy-route route-map RM_PBR_TEST

access-list ACL_PBR extended permit ip object-group OG_NET_MIXED any

nat (inside,outside) source static OBJ_HOST_1 OBJ_HOST_1 destination static OBJ_NET_1 OBJ_NET_1

route outside 10.50.0.0 255.255.0.0 10.1.1.1 1
"""

USER_SCENARIO_CONFIG = """
object-group network AFI_SKY_NEW_CPE_REMOTE 
 network-object host 198.51.100.68
 network-object host 192.0.2.234

object network obj_198.51.100.54 
 host 198.51.100.54 
object network obj_198.51.100.68 
 host 198.51.100.68

nat (INSIDE,OUTSIDE) source static obj_198.51.100.54 obj_198.51.100.54 destination static obj_198.51.100.68 obj_198.51.100.68 route-lookup
"""

class TestCiscoReplication(unittest.TestCase):
    def setUp(self):
        self.parser = CiscoConfigParser(SAMPLE_CONFIG)
        self.parsed_data = self.parser.parse()

    def test_parse_network_objects(self):
        net_objs = self.parsed_data["network_objects"]
        self.assertIn("OBJ_HOST_1", net_objs)
        self.assertEqual(net_objs["OBJ_HOST_1"]["type"], "host")
        self.assertEqual(net_objs["OBJ_HOST_1"]["value"], "10.1.1.10")

        self.assertIn("OBJ_FQDN_1", net_objs)
        self.assertEqual(net_objs["OBJ_FQDN_1"]["type"], "fqdn")
        self.assertEqual(net_objs["OBJ_FQDN_1"]["value"], "www.cisco.com")

    def test_parse_service_objects(self):
        svc_objs = self.parsed_data["service_objects"]
        self.assertIn("OBJ_SVC_TCP_80", svc_objs)
        self.assertEqual(svc_objs["OBJ_SVC_TCP_80"]["protocol"], "tcp")
        self.assertEqual(svc_objs["OBJ_SVC_TCP_80"]["port_value"], "80")

    def test_parse_object_groups(self):
        net_groups = self.parsed_data["object_groups"]
        self.assertIn("OG_NET_MIXED", net_groups)
        self.assertEqual(len(net_groups["OG_NET_MIXED"]), 5)

        svc_groups = self.parsed_data["service_groups"]
        self.assertIn("OG_SVC_MIXED", svc_groups)
        self.assertEqual(len(svc_groups["OG_SVC_MIXED"]["items"]), 4)

    def test_parse_route_maps_and_pbr(self):
        route_maps = self.parsed_data["route_maps"]
        self.assertIn("RM_PBR_TEST", route_maps)
        self.assertIn("10", route_maps["RM_PBR_TEST"])
        self.assertEqual(route_maps["RM_PBR_TEST"]["10"]["action"], "permit")
        self.assertIn("address ACL_PBR", route_maps["RM_PBR_TEST"]["10"]["match_clauses"])
        self.assertIn("ip next-hop 10.255.255.1", route_maps["RM_PBR_TEST"]["10"]["set_clauses"])

        self.assertIn("GigabitEthernet0/0", self.parsed_data["interface_pbr"])
        self.assertEqual(self.parsed_data["interface_pbr"]["GigabitEthernet0/0"], "RM_PBR_TEST")

    def test_fmc_translation(self):
        fmc_nets = translate_network_objects_to_fmc(self.parsed_data)
        self.assertTrue(any(x["name"] == "OBJ_FQDN_1" and x["type"] == "FQDN" and x["value"] == "www.cisco.com" for x in fmc_nets))
        self.assertTrue(any(x["name"] == "OBJ_NET_1" and x["type"] == "Network" and x["value"] == "192.168.10.0/24" for x in fmc_nets))

        fmc_svcs = translate_service_objects_to_fmc(self.parsed_data)
        self.assertTrue(any(x["name"] == "OBJ_SVC_TCP_80" and x["type"] == "TCPPortObject" and x["port"] == "80" for x in fmc_svcs))

        fmc_groups = translate_network_groups_to_fmc(self.parsed_data)
        self.assertTrue(any(x["name"] == "OG_NET_MIXED" and x["type"] == "NetworkGroup" for x in fmc_groups))

    def test_asa_cli_generation(self):
        cli_output = generate_asa_replication_cli(self.parsed_data)
        self.assertIn("object network OBJ_FQDN_1", cli_output)
        self.assertIn("fqdn v4 www.cisco.com", cli_output)
        self.assertIn("object-group network OG_NET_MIXED", cli_output)
        self.assertIn("route-map RM_PBR_TEST permit 10", cli_output)
        self.assertIn("policy-route route-map RM_PBR_TEST", cli_output)

    def test_terraform_generation(self):
        tf_output = translate_to_terraform(self.parsed_data)
        self.assertIn('provider "fmc"', tf_output)
        self.assertIn('resource "fmc_host_object" "OBJ_HOST_1"', tf_output)
        self.assertIn('resource "fmc_fqdn_object" "OBJ_FQDN_1"', tf_output)
        self.assertIn('resource "fmc_network_group_object" "OG_NET_MIXED"', tf_output)
        self.assertIn('id   = fmc_host_object.OBJ_HOST_1.id', tf_output)

    def test_ansible_generation(self):
        ansible_output = translate_to_ansible(self.parsed_data)
        self.assertIn('hosts: localhost', ansible_output)
        self.assertIn('cisco.fmc.fmc_hosts:', ansible_output)
        self.assertIn('cisco.fmc.fmc_networks:', ansible_output)
        self.assertIn('cisco.fmc.fmc_network_groups:', ansible_output)

    def test_optimization(self):
        optimize_objects(self.parsed_data)
        
        net_objs = self.parsed_data["network_objects"]
        groups = self.parsed_data["object_groups"]
        
        self.assertNotIn("OBJ_HOST_DUPLICATE", net_objs)
        self.assertIn("OBJ_HOST_1", net_objs)
        
        og_members = groups["OG_NET_MIXED"]
        obj_references = [m["value"] for m in og_members if m.get("type") == "object"]
        self.assertNotIn("OBJ_HOST_DUPLICATE", obj_references)
        self.assertEqual(obj_references.count("OBJ_HOST_1"), 2)

        self.assertNotIn("OBJ_ORPHAN_HOST", net_objs)
        self.assertNotIn("OG_ORPHAN_GROUP", groups)

        self.assertIn("OBJ_NET_1", net_objs)
        self.assertIn("OG_NET_MIXED", groups)

    def test_fmc_value_based_deduplication_scenario(self):
        # 1. Parse the user's specific scenario configuration
        parser = CiscoConfigParser(USER_SCENARIO_CONFIG)
        parsed_data = parser.parse()
        
        # 2. Set up a simulated FMC Replicator with pre-existing objects under different names
        replicator = FMCReplicator(
            host="1.1.1.1", username="admin", password="password", dry_run=True
        )
        
        # Manually inject existing FMC objects with different names but matching values
        # Sky_CORE-2 -> 198.51.100.54
        # GNOC_UK-JS -> 198.51.100.68
        # AFI_NEW_CPE_REMOTE -> Group containing 198.51.100.68 and 192.0.2.234
        replicator.value_map["Host:198.51.100.54"] = ("Sky_CORE-2", "uuid-sky-core")
        replicator.value_map["Host:198.51.100.68"] = ("GNOC_UK-JS", "uuid-gnoc-uk")
        replicator.group_value_map["literal:Host:192.0.2.234,literal:Host:198.51.100.68"] = ("AFI_NEW_CPE_REMOTE", "uuid-new-cpe")
        
        # Map objects by value
        map_asa_objects_to_fmc_by_value(parsed_data, replicator)
        
        # 3. Assertions
        net_objs = parsed_data["network_objects"]
        groups = parsed_data["object_groups"]
        twice_nat = parsed_data["twice_nat"]
        
        # The duplicate ASA objects should be skipped (deleted from parsed_data since they are mapped)
        self.assertNotIn("obj_198.51.100.54", net_objs)
        self.assertNotIn("obj_198.51.100.68", net_objs)
        
        # The duplicate ASA group should be skipped
        self.assertNotIn("AFI_SKY_NEW_CPE_REMOTE", groups)
        
        # The UUID map must hold the mapped FMC UUIDs
        self.assertEqual(replicator.uuid_map["obj_198.51.100.54"], "uuid-sky-core")
        self.assertEqual(replicator.uuid_map["obj_198.51.100.68"], "uuid-gnoc-uk")
        self.assertEqual(replicator.uuid_map["AFI_SKY_NEW_CPE_REMOTE"], "uuid-new-cpe")
        
        # The NAT rule must have its references rewritten to use the FMC names
        nat_rule = twice_nat[0]
        self.assertEqual(nat_rule["real_src"], "Sky_CORE-2")
        self.assertEqual(nat_rule["mapped_src"], "Sky_CORE-2")
        self.assertEqual(nat_rule["real_dst"], "GNOC_UK-JS")
        self.assertEqual(nat_rule["mapped_dst"], "GNOC_UK-JS")
        self.assertIn("Sky_CORE-2", nat_rule["raw"])
        self.assertIn("GNOC_UK-JS", nat_rule["raw"])


class TestReplicateConfigCliDispatch(unittest.TestCase):
    """Regression coverage for a bug found while auditing the migration engine: main()'s
    --target-platform branch called generate_asa_replication_cli() (raw ASA CLI text) for
    EVERY target, including "terraform" and "ansible" — marked "Placeholder" in a comment even
    though translate_to_terraform()/translate_to_ansible() were fully implemented and unit-tested
    elsewhere in this same file, just never wired into the CLI entry point. Anyone running
    `--target-platform terraform --output foo.tf` silently got plain ASA CLI commands saved with
    a .tf extension instead of Terraform HCL. This test invokes the actual CLI (subprocess) end
    to end to catch any regression of that wiring, not just the underlying functions in isolation.
    """

    def _run_cli(self, tmpdir, target_platform):
        import subprocess
        source_path = os.path.join(tmpdir, "source.txt")
        output_path = os.path.join(tmpdir, f"out_{target_platform}.txt")
        with open(source_path, "w") as f:
            f.write(SAMPLE_CONFIG)

        script_path = os.path.join(os.path.dirname(__file__), "..", "scripts", "replicate_config.py")
        result = subprocess.run(
            [sys.executable, script_path, "--source", source_path,
             "--target-platform", target_platform, "--output", output_path],
            capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 0, msg=f"CLI failed: {result.stderr}")
        with open(output_path, "r") as f:
            return f.read()

    def test_cli_terraform_target_produces_hcl_not_asa_cli(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            output = self._run_cli(tmpdir, "terraform")
            self.assertIn('provider "fmc"', output)
            self.assertIn('resource "fmc_host_object"', output)
            # Must NOT be raw ASA CLI syntax
            self.assertNotIn("object network OBJ_HOST_1", output)

    def test_cli_ansible_target_produces_playbook_not_asa_cli(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            output = self._run_cli(tmpdir, "ansible")
            self.assertIn("hosts: localhost", output)
            self.assertIn("cisco.fmc.fmc_hosts:", output)
            self.assertNotIn("object network OBJ_HOST_1", output)

    def test_cli_asa_target_still_produces_asa_cli(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            output = self._run_cli(tmpdir, "asa")
            self.assertIn("object network OBJ_HOST_1", output)


SERVICE_GROUP_CONFIG = """
object service OBJ_SVC_NAMED_TCP
 service tcp destination eq 21

object-group service OG_SVC_MIXED_2
 port-object eq 443
 port-object range 8000 8080
 service-object tcp destination eq 22
 service-object udp destination eq 53
 service-object icmp echo
 service-object esp
 service-object object OBJ_SVC_NAMED_TCP
 group-object OG_OTHER_SVC_GROUP_2

object-group service OG_OTHER_SVC_GROUP_2
 service-object tcp destination eq 8443
"""


class TestServiceObjectGroupTranslation(unittest.TestCase):
    """Regression coverage for the bug found auditing translate_service_groups_to_fmc(): it only
    ever handled "group" (nested group-object) members, silently dropping "port" (port-object)
    and "service" (service-object ... destination ...) members -- i.e. the two member types that
    make up the vast majority of real object-group service definitions. A group built from
    literal ports/services was pushed to FMC as an empty PortObjectGroup with no error, and
    OG_SVC_MIXED in TestCiscoReplication (above) was built specifically to exercise this but was
    never actually run through translate_service_groups_to_fmc() by any prior test.

    These tests exercise every ASA object-group service member type end to end: port-object,
    service-object <tcp|udp> destination, service-object icmp, service-object <bare protocol>,
    service-object object <name> (named reference), and group-object (nested group).
    """

    def setUp(self):
        self.parser = CiscoConfigParser(SERVICE_GROUP_CONFIG)
        self.parsed_data = self.parser.parse()

    def test_parser_captures_every_member_type(self):
        items = self.parsed_data["service_groups"]["OG_SVC_MIXED_2"]["items"]
        self.assertEqual(len(items), 8)
        types = [i["type"] for i in items]
        self.assertEqual(types.count("port"), 2)
        self.assertEqual(types.count("service"), 4)  # tcp/22, udp/53, icmp echo, esp
        self.assertIn("service_ref", types)
        self.assertIn("group", types)

    def test_parser_captures_icmp_and_bare_protocol_and_named_ref(self):
        items = self.parsed_data["service_groups"]["OG_SVC_MIXED_2"]["items"]
        icmp_items = [i for i in items if i.get("type") == "service" and i.get("protocol") == "icmp"]
        self.assertEqual(len(icmp_items), 1)
        self.assertEqual(icmp_items[0]["icmp_type"], "echo")

        esp_items = [i for i in items if i.get("type") == "service" and i.get("protocol") == "esp"]
        self.assertEqual(len(esp_items), 1)

        ref_items = [i for i in items if i.get("type") == "service_ref"]
        self.assertEqual(ref_items[0]["value"], "OBJ_SVC_NAMED_TCP")

    def test_expand_literal_service_group_members_leaves_only_object_and_group_types(self):
        expand_literal_service_group_members(self.parsed_data)
        items = self.parsed_data["service_groups"]["OG_SVC_MIXED_2"]["items"]
        self.assertEqual(len(items), 8)
        for item in items:
            self.assertIn(item["type"], ("object", "group"))

        # The named reference must survive unchanged, not get re-synthesized under a new name.
        self.assertTrue(any(i["type"] == "object" and i["value"] == "OBJ_SVC_NAMED_TCP" for i in items))
        # A synthesized object must exist for the literal port/service/icmp/protocol members.
        self.assertGreater(len(self.parsed_data["service_objects"]), 1)  # more than just the named one

    def test_translate_service_groups_to_fmc_includes_every_member(self):
        expand_literal_service_group_members(self.parsed_data)
        payloads = {p["name"]: p for p in translate_service_groups_to_fmc(self.parsed_data)}

        mixed = payloads["OG_SVC_MIXED_2"]
        self.assertEqual(len(mixed.get("objects", [])), 8,
                          "every member (2 port-object + 4 service-object incl. named ref + "
                          "1 group-object) must produce exactly one 'objects' entry")

        member_types = [o["type"] for o in mixed["objects"]]
        self.assertEqual(member_types.count("TCPPortObject"), 4)  # 443, 8000-8080, 22, OBJ_SVC_NAMED_TCP(21)
        self.assertIn("UDPPortObject", member_types)
        self.assertIn("ICMPV4Object", member_types)
        self.assertIn("ProtocolPortObject", member_types)
        self.assertIn("PortObjectGroup", member_types)

        nested = payloads["OG_OTHER_SVC_GROUP_2"]
        self.assertEqual(len(nested.get("objects", [])), 1)
        self.assertEqual(nested["objects"][0]["type"], "TCPPortObject")

    def test_resolve_group_object_ids_converts_name_to_id_and_drops_unresolved(self):
        payloads = [{
            "name": "SOME_GROUP",
            "type": "PortObjectGroup",
            "objects": [
                {"name": "AUTO_SVC_TCP_EQ_443", "type": "TCPPortObject"},
                {"name": "DOES_NOT_EXIST", "type": "TCPPortObject"},
            ]
        }]
        uuid_map = {"AUTO_SVC_TCP_EQ_443": "uuid-1234"}
        _resolve_group_object_ids(payloads, uuid_map, "SERVICE GROUP")
        self.assertEqual(payloads[0]["objects"], [{"id": "uuid-1234", "type": "TCPPortObject"}])

    def test_full_dry_run_push_produces_nonempty_service_group_on_fmc(self):
        """End-to-end: run the exact pipeline push_to_fmc() uses and confirm the service group
        that reaches FMC (i.e. what would actually be POSTed) has real members, not an empty
        PortObjectGroup -- this is the scenario a live --push run hits in practice.
        """
        replicator = FMCReplicator(host="1.1.1.1", username="admin", password="pw", dry_run=True)
        push_to_fmc(self.parsed_data, replicator)

        created_service_groups = [x for x in replicator.log_summary["Service Groups"] if x["status"] == "CREATED"]
        self.assertTrue(any(x["name"] == "OG_SVC_MIXED_2" for x in created_service_groups))

        # Re-derive the final payload the same way push_to_fmc did, post-expansion/sanitize.
        final_payload = next(p for p in translate_service_groups_to_fmc(self.parsed_data)
                              if p["name"] == "OG_SVC_MIXED_2")
        self.assertEqual(len(final_payload.get("objects", [])), 8)


NAT_CONFIG = """
object network OBJ_INSIDE_HOST
 host 10.1.1.5
 nat (inside,outside) static 203.0.113.5

object network OBJ_INSIDE_NET
 subnet 10.1.2.0 255.255.255.0
 nat (inside,outside) dynamic pat-pool OBJ_PAT_POOL round-robin

object network OBJ_DMZ_HOST
 host 10.1.3.5
 nat (dmz,outside) dynamic interface

object network OBJ_PAT_POOL
 range 203.0.113.10 203.0.113.20

object network OBJ_DISABLED_HOST
 host 10.1.4.5
 nat (inside,outside) static 203.0.113.6 inactive

object network OBJ_LITERAL_MAP
 host 10.1.5.5
 nat (inside,outside) static 203.0.113.99

nat (inside,outside) source static OBJ_INSIDE_HOST OBJ_INSIDE_HOST destination static OBJ_DMZ_HOST OBJ_DMZ_HOST
nat (inside,outside) 1 source dynamic OBJ_INSIDE_NET pat-pool OBJ_PAT_POOL round-robin destination static OBJ_DMZ_HOST OBJ_DMZ_HOST
nat (inside,outside) source dynamic OBJ_INSIDE_NET interface
nat (inside,outside) after-auto source dynamic any interface
"""


class TestNatPush(unittest.TestCase):
    """End-to-end coverage (real parser -> push_to_fmc) for the Object NAT (Auto-NAT) push path
    added alongside the Twice/Manual NAT rewrite, plus the harder Twice NAT branches: PAT-pool
    mapped source, interface-kind mapped source, and after-auto (Section 3) placement. Prior to
    this, Object NAT rules were parsed but never sent to FMC at all (push_to_fmc had no code path
    for parsed_data["object_nat"]), and Twice NAT only supported the single
    object-to-object/static-to-static case.
    """

    def setUp(self):
        self.parser = CiscoConfigParser(NAT_CONFIG)
        self.parsed_data = self.parser.parse()

    def _push_and_capture(self, parsed_data):
        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass", dry_run=True)
        captured = {}
        original_post = FMCReplicator.post_objects_bulk

        def capturing_post(self, path, payloads, category, **kwargs):
            captured.setdefault(category, []).append((path, payloads))
            return original_post(self, path, payloads, category, **kwargs)

        with patch.object(FMCReplicator, "post_objects_bulk", capturing_post):
            push_to_fmc(parsed_data, replicator, target_nat_policy_uuid="nat-uuid-456")
        return captured, replicator

    def test_object_nat_static_host_is_pushed(self):
        captured, _ = self._push_and_capture(self.parsed_data)
        self.assertIn("Object NAT Rules", captured)
        all_payloads = [p for _, payloads in captured["Object NAT Rules"] for p in payloads]
        names = {p["originalNetwork"]["id"] for p in all_payloads}
        self.assertTrue(len(all_payloads) >= 3)
        static_rule = next(p for p in all_payloads if p.get("natType") == "STATIC" and "translatedNetwork" in p)
        self.assertEqual(static_rule["type"], "FTDAutoNatRule")

    def test_object_nat_dynamic_interface_sets_interface_flag(self):
        captured, _ = self._push_and_capture(self.parsed_data)
        all_payloads = [p for _, payloads in captured["Object NAT Rules"] for p in payloads]
        interface_rule = next(p for p in all_payloads if p.get("interfaceInTranslatedNetwork"))
        self.assertEqual(interface_rule["natType"], "DYNAMIC")
        self.assertNotIn("translatedNetwork", interface_rule)

    def test_object_nat_pat_pool_sets_pat_options(self):
        captured, _ = self._push_and_capture(self.parsed_data)
        all_payloads = [p for _, payloads in captured["Object NAT Rules"] for p in payloads]
        pat_rule = next(p for p in all_payloads if "patOptions" in p)
        self.assertEqual(pat_rule["natType"], "DYNAMIC")
        self.assertTrue(pat_rule["patOptions"]["roundRobin"])
        self.assertIn("patPoolAddress", pat_rule["patOptions"])

    def test_object_nat_inactive_rule_is_skipped_not_silently_disabled(self):
        captured, _ = self._push_and_capture(self.parsed_data)
        all_payloads = [p for _, payloads in captured["Object NAT Rules"] for p in payloads]
        # OBJ_DISABLED_HOST's rule was "inactive" -- FMC Auto NAT rules have no enable/disable
        # flag, so it must be OMITTED entirely rather than pushed as an always-on rule.
        self.assertEqual(len(all_payloads), 4)  # static, pat-pool, interface, literal-map (not the inactive one)

    def test_object_nat_inline_literal_mapped_ip_gets_synthesized_object(self):
        captured, replicator = self._push_and_capture(self.parsed_data)
        # expand_literal_nat_addresses() must have synthesized a named Host object for the
        # inline "203.0.113.99" mapped address before push_to_fmc ever tries to resolve a
        # translatedNetwork reference for it (FMC's Auto NAT schema has no inline-value field).
        # sanitize_parsed_names() then rewrites the synthesized name's dots to underscores, same
        # as any other FMC object name.
        self.assertIn("AUTO_NAT_HOST_203_0_113_99", self.parsed_data["network_objects"])
        synth_uuid = replicator.uuid_map.get("AUTO_NAT_HOST_203_0_113_99")
        self.assertIsNotNone(synth_uuid)

        all_payloads = [p for _, payloads in captured["Object NAT Rules"] for p in payloads]
        literal_uuid = replicator.uuid_map.get("OBJ_LITERAL_MAP")
        literal_rule = next(p for p in all_payloads if p["originalNetwork"]["id"] == literal_uuid)
        self.assertEqual(literal_rule["translatedNetwork"]["id"], synth_uuid)

    def test_object_nat_static_host_uses_synthesized_object_for_inline_mapped_ip(self):
        # OBJ_INSIDE_HOST's own rule ("nat (inside,outside) static 203.0.113.5") uses an inline
        # literal too -- confirms this isn't limited to a single fixture entry.
        captured, replicator = self._push_and_capture(self.parsed_data)
        self.assertIn("AUTO_NAT_HOST_203_0_113_5", self.parsed_data["network_objects"])
        all_payloads = [p for _, payloads in captured["Object NAT Rules"] for p in payloads]
        host_uuid = replicator.uuid_map.get("OBJ_INSIDE_HOST")
        rule = next(p for p in all_payloads if p["originalNetwork"]["id"] == host_uuid)
        self.assertEqual(rule["translatedNetwork"]["id"],
                          replicator.uuid_map.get("AUTO_NAT_HOST_203_0_113_5"))

    def test_twice_nat_pat_pool_mapped_src(self):
        captured, _ = self._push_and_capture(self.parsed_data)
        nat_payloads = [p for _, payloads in captured["NAT Rules"] for p in payloads]
        pat_rule = next(p for p in nat_payloads if "patOptions" in p)
        self.assertEqual(pat_rule["natType"], "DYNAMIC")
        self.assertTrue(pat_rule["patOptions"]["roundRobin"])
        self.assertNotIn("translatedSource", pat_rule)

    def test_twice_nat_interface_kind_mapped_src_and_after_auto_section(self):
        captured, replicator = self._push_and_capture(self.parsed_data)
        # The plain "source dynamic OBJ_INSIDE_NET interface" rule (default section) and the
        # "after-auto source dynamic any interface" rule (section 3) both use interface-kind
        # translation, and must be split into two separate bulk POST calls -- one to the base
        # manualnatrules endpoint, one with "?section=after_auto".
        nat_calls = captured["NAT Rules"]
        self.assertEqual(len(nat_calls), 2, "before-auto and after-auto rules must be posted separately")
        before_path, before_payloads = nat_calls[0]
        after_path, after_payloads = nat_calls[1]
        self.assertNotIn("section=after_auto", before_path)
        self.assertIn("section=after_auto", after_path)
        self.assertEqual(len(after_payloads), 1)
        after_rule = after_payloads[0]
        self.assertTrue(after_rule.get("interfaceInTranslatedSource"))
        self.assertNotIn("originalSource", after_rule)  # source was "any"

        interface_before_rule = next(p for p in before_payloads if p.get("interfaceInTranslatedSource"))
        self.assertEqual(interface_before_rule["originalSource"]["id"],
                          replicator.uuid_map.get("OBJ_INSIDE_NET"))


if __name__ == "__main__":
    unittest.main()
