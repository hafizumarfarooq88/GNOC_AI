#!/usr/bin/env python3
"""Tests for reconcile_migration.py — the offline accuracy gate that reconciles a source ASA
config against replicate_config.py's dry-run FMC push pipeline."""
import sys
import os
import unittest
import tempfile

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "scripts"))

from reconcile_migration import reconcile


CLEAN_CONFIG = """
object network OBJ_A
 host 10.1.1.1
object network OBJ_B
 host 10.1.1.2
object network OBJ_C
 subnet 10.2.0.0 255.255.0.0
object-group network OG_TEST
 network-object object OBJ_A
 network-object object OBJ_B
nat (inside,outside) source static OBJ_A OBJ_A destination static OBJ_B OBJ_B
nat (inside,outside) source dynamic OBJ_A OBJ_B destination static OBJ_C OBJ_C
"""

SERVICE_GROUP_CONFIG = """
object network OBJ_A
 host 10.1.1.1
object-group service OG_SVC
 port-object eq 80
 port-object eq 443
 service-object udp destination eq 53
"""

OBJECT_NAT_CONFIG = """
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
"""

BROKEN_OBJECT_NAT_CONFIG = """
object network OBJ_INSIDE_HOST
 host 10.1.1.5
 nat (inside,outside) static OBJ_MISSING_MAP
"""

BROKEN_CONFIG = """
object network OBJ_A
 host 10.1.1.1
object network OBJ_B
 host 10.1.1.2
nat (inside,outside) source static OBJ_A OBJ_A destination static OBJ_B OBJ_B
nat (inside,outside) source static OBJ_A OBJ_A destination static OBJ_MISSING OBJ_MISSING
"""


class TestReconcileMigration(unittest.TestCase):

    def _write_temp_config(self, text):
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
        f.write(text)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_clean_config_reconciles_with_no_discrepancies(self):
        path = self._write_temp_config(CLEAN_CONFIG)
        report, ok = reconcile(path)
        self.assertTrue(ok)
        report_text = "\n".join(report)
        self.assertIn("RESULT: PASS", report_text)
        self.assertIn("[Network Objects] source=3  processed=3", report_text)
        self.assertIn("[NAT Rules] source=2  processed=2", report_text)

    def test_dangling_nat_reference_is_caught_and_reported(self):
        path = self._write_temp_config(BROKEN_CONFIG)
        report, ok = reconcile(path)
        self.assertFalse(ok)
        report_text = "\n".join(report)
        self.assertIn("RESULT: FAIL", report_text)
        self.assertIn("[NAT Rules] source=2  processed=1", report_text)
        self.assertIn("OBJ_MISSING", report_text)
        self.assertIn("no matching object/group in source config", report_text)

    def test_service_group_with_literal_members_reconciles_cleanly(self):
        """Regression coverage: previously translate_service_groups_to_fmc() dropped literal
        port-object/service-object members, so a group like OG_SVC below would reach FMC as an
        empty PortObjectGroup while the OLD reconciliation logic (name/count-only) still reported
        PASS. The content-level 'Group content reconciliation' check added alongside the
        translate fix must catch this class of bug going forward, and a config using nothing but
        literal service-group members (no named `object service` at all) must still reconcile
        cleanly once expand_literal_service_group_members() synthesizes objects for them.
        """
        path = self._write_temp_config(SERVICE_GROUP_CONFIG)
        report, ok = reconcile(path)
        report_text = "\n".join(report)
        self.assertTrue(ok, msg=report_text)
        self.assertIn("RESULT: PASS", report_text)
        self.assertIn("auto-synthesized", report_text)
        self.assertIn("OK: all 1 Service group(s) have matching member counts.", report_text)

    def test_object_nat_config_reconciles_cleanly(self):
        """Regression coverage for the fix to push_to_fmc(): Object NAT (Auto-NAT / Section 2)
        rules were previously parsed but never pushed to FMC at all, and reconcile_migration.py
        only printed a NOTE saying so rather than actually checking anything. Now that
        push_to_fmc() has a real Object NAT push path, this confirms: (1) all 3 active rules
        (static, pat-pool, interface) reconcile as processed, (2) the 1 inactive rule is
        deliberately excluded (not a discrepancy -- FMC's Auto NAT schema has no disabled state),
        and (3) the inline-literal-mapped-IP host object that gets auto-synthesized for the
        static rule doesn't produce a false-positive Network Objects mismatch.
        """
        path = self._write_temp_config(OBJECT_NAT_CONFIG)
        report, ok = reconcile(path)
        report_text = "\n".join(report)
        self.assertTrue(ok, msg=report_text)
        self.assertIn("RESULT: PASS", report_text)
        self.assertIn("object_nat active: 3 | inactive: 1", report_text)
        self.assertIn("[Object NAT Rules] source=3  processed=3", report_text)
        self.assertIn("auto-synthesized from inline IP-literal", report_text)

    def test_object_nat_dangling_mapped_reference_is_caught_and_reported(self):
        path = self._write_temp_config(BROKEN_OBJECT_NAT_CONFIG)
        report, ok = reconcile(path)
        report_text = "\n".join(report)
        self.assertFalse(ok, msg=report_text)
        self.assertIn("RESULT: FAIL", report_text)
        self.assertIn("[Object NAT Rules] source=1  processed=0", report_text)
        self.assertIn("OBJ_MISSING_MAP", report_text)


if __name__ == "__main__":
    unittest.main()
