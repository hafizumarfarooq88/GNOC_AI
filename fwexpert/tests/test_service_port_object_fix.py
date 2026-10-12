#!/usr/bin/env python3
"""Regression test for a live-FMC bug found during a customer migration: step4's
synthesized TCP/UDP port objects were rejected outright.

Root cause: fmc_toolkit.py invented "TCPPortObject"/"UDPPortObject" as FMC object types with
their own "tcpportobjects"/"udpportobjects" endpoints -- neither exists on a real FMC (confirmed
live against FMC 7.2.5: both GET and POST return 404). TCP and UDP ports are a single unified
"ProtocolPortObject" type on FMC, distinguished by an explicit "protocol" field, and the "port"
field only accepts a numeric value -- a named ASA `eq` token like "https" is rejected with
"Invalid Port ... Enter a valid port value between 0-65535" (confirmed live).
"""
import os
import sys
import unittest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "scripts"))

import fmc_toolkit as fmc  # noqa: E402


class TestServicePortObjectFix(unittest.TestCase):
    def test_named_tcp_port_resolves_to_numeric(self):
        parsed = {"service_objects": {
            "SVC_HTTPS": {"protocol": "tcp", "port_operator": "eq", "port_value": "https"},
        }}
        payloads = fmc.translate_service_objects_to_fmc(parsed)
        self.assertEqual(len(payloads), 1)
        p = payloads[0]
        self.assertEqual(p["type"], "ProtocolPortObject")
        self.assertEqual(p["protocol"], "TCP")
        self.assertEqual(p["port"], "443")

    def test_named_udp_port_resolves_to_numeric(self):
        parsed = {"service_objects": {
            "SVC_DOMAIN": {"protocol": "udp", "port_operator": "eq", "port_value": "domain"},
        }}
        payloads = fmc.translate_service_objects_to_fmc(parsed)
        p = payloads[0]
        self.assertEqual(p["type"], "ProtocolPortObject")
        self.assertEqual(p["protocol"], "UDP")
        self.assertEqual(p["port"], "53")

    def test_already_numeric_port_passes_through(self):
        parsed = {"service_objects": {
            "SVC_8443": {"protocol": "tcp", "port_operator": "eq", "port_value": "8443"},
        }}
        payloads = fmc.translate_service_objects_to_fmc(parsed)
        self.assertEqual(payloads[0]["port"], "8443")

    def test_range_port_is_never_name_resolved(self):
        parsed = {"service_objects": {
            "SVC_RANGE": {"protocol": "tcp", "port_operator": "range", "port_value": "8000 8080"},
        }}
        payloads = fmc.translate_service_objects_to_fmc(parsed)
        self.assertEqual(payloads[0]["port"], "8000-8080")

    def test_unknown_named_port_passes_through_with_warning_not_silently_dropped(self):
        parsed = {"service_objects": {
            "SVC_WEIRD": {"protocol": "tcp", "port_operator": "eq", "port_value": "totally-made-up-service"},
        }}
        payloads = fmc.translate_service_objects_to_fmc(parsed)
        self.assertEqual(len(payloads), 1)  # never silently dropped
        self.assertEqual(payloads[0]["port"], "totally-made-up-service")  # passed through as-is

    def test_resolve_fmc_service_type_returns_protocolportobject_for_tcp_and_udp(self):
        parsed = {"service_objects": {
            "SVC_A": {"protocol": "tcp", "port_operator": "eq", "port_value": "22"},
            "SVC_B": {"protocol": "udp", "port_operator": "eq", "port_value": "53"},
        }}
        self.assertEqual(fmc._resolve_fmc_service_type(parsed, "SVC_A"), "ProtocolPortObject")
        self.assertEqual(fmc._resolve_fmc_service_type(parsed, "SVC_B"), "ProtocolPortObject")

    def test_object_value_key_distinguishes_tcp_and_udp_same_port(self):
        tcp_443 = {"type": "ProtocolPortObject", "protocol": "TCP", "port": "443"}
        udp_443 = {"type": "ProtocolPortObject", "protocol": "UDP", "port": "443"}
        tcp_80 = {"type": "ProtocolPortObject", "protocol": "TCP", "port": "80"}
        key_tcp_443 = fmc._object_value_key(tcp_443)
        key_udp_443 = fmc._object_value_key(udp_443)
        key_tcp_80 = fmc._object_value_key(tcp_80)
        self.assertNotEqual(key_tcp_443, key_udp_443,
                             "TCP port 443 and UDP port 443 must not collide")
        self.assertNotEqual(key_tcp_443, key_tcp_80,
                             "TCP port 443 and TCP port 80 must not collide")

    def test_object_value_key_protocol_only_object_distinct_from_port_object(self):
        # A protocol-only object (e.g. representing "any TCP port") vs an actual TCP port object
        # must never collide, even though both are ProtocolPortObject with protocol=TCP.
        proto_only = {"type": "ProtocolPortObject", "protocol": "TCP"}
        port_obj = {"type": "ProtocolPortObject", "protocol": "TCP", "port": "443"}
        self.assertNotEqual(fmc._object_value_key(proto_only), fmc._object_value_key(port_obj))

    def test_literal_group_member_https_ssh_www_all_resolve_numeric(self):
        # Exact reproduction of the live failure: object-group service UK_PORT containing
        # `service-object tcp destination eq https/ssh/www` with no named object behind them.
        parsed = {
            "service_objects": {},
            "service_groups": {
                "UK_PORT": {"protocol": "", "items": [
                    {"type": "service", "protocol": "tcp", "operator": "eq", "value": "https"},
                    {"type": "service", "protocol": "tcp", "operator": "eq", "value": "ssh"},
                    {"type": "service", "protocol": "tcp", "operator": "eq", "value": "www"},
                ]},
            },
        }
        fmc.expand_literal_service_group_members(parsed)
        payloads = fmc.translate_service_objects_to_fmc(parsed)
        by_port = {p["port"]: p for p in payloads}
        self.assertEqual(set(by_port.keys()), {"443", "22", "80"})
        for p in payloads:
            self.assertEqual(p["type"], "ProtocolPortObject")
            self.assertEqual(p["protocol"], "TCP")


if __name__ == "__main__":
    unittest.main()
