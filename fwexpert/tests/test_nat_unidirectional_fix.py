#!/usr/bin/env python3
"""Regression test for the live-FMC rejection found during the lab-FMC pre-demo run:

    "The Dynamic NAT cannot be a bi-directional option"

Root cause (confirmed by direct inspection, not guesswork): translate_twice_nat_to_fmc() in
fmc_toolkit.py only set the FTDManualNatRule payload's "unidirectional" field from the ASA source
config's own literal `unidirectional` keyword on the `nat` line. That keyword is vanishingly rare
in real ASA configs -- a sweep of the actual ~6,500-line production source file used for this
migration found 0 of 468 Dynamic Manual/Twice NAT rules had it -- so the payload silently defaulted
to bidirectional (FMC's own default when the field is omitted). FMC hard-rejects that combination
for ANY natType=DYNAMIC Manual NAT rule: a dynamic translation (PAT, a dynamic pool, or an
interface-overload dynamic rule) has no deterministic reverse mapping, so it can never legally be
bidirectional -- this is a per-natType requirement, not a per-rule quirk.

This is a scripts/fmc_toolkit.py-only fix. The identical bug also exists in
scripts/replicate_config.py (the equivalent block a few lines away), but that file is one of the
protected files this project's operating rules forbid editing -- it is intentionally left alone
and flagged separately, not touched here.
"""
import os
import sys
import tempfile
import unittest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "scripts"))

import fmc_toolkit as fmc  # noqa: E402


DYNAMIC_MANUAL_NAT_CONFIG = """
object network PAM_DE_SRV
 subnet 10.25.244.0 255.255.255.0
object network obj_208.54.250.192
 host 208.54.250.192
object network ATT_REMOTE
 subnet 172.20.0.0 255.255.0.0

nat (INSIDE,OUTSIDE) source dynamic PAM_DE_SRV obj_208.54.250.192 destination static ATT_REMOTE ATT_REMOTE
"""

STATIC_MANUAL_NAT_CONFIG = """
object network LOCAL_HOST
 host 10.1.1.5
object network REMOTE_HOST
 host 20.2.2.5

nat (INSIDE,OUTSIDE) source static LOCAL_HOST LOCAL_HOST destination static REMOTE_HOST REMOTE_HOST
"""


class _FakeUuidMap(dict):
    """Stand-in for FMCToolkit.uuid_map: resolves ANY referenced name to a fake uuid, so
    translation never skips a rule for a missing reference -- this test is only about the
    unidirectional flag, not reference resolution."""

    def get(self, key, default=None):
        if key is None or key.lower() == "any":
            return default
        if key not in self:
            self[key] = f"fake-uuid-{len(self)}"
        return dict.get(self, key)


class _FakeToolkit:
    def __init__(self):
        self.uuid_map = _FakeUuidMap()
        self.zone_map = {}


def _translate(config_text):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write(config_text)
        path = f.name
    try:
        parsed = fmc.load_source(path)
        toolkit = _FakeToolkit()
        resolve_zone_uuid = fmc._resolve_zone_uuid_factory({}, toolkit)
        rules_before, rules_after, skipped = fmc.translate_twice_nat_to_fmc(
            parsed, toolkit, resolve_zone_uuid)
        return rules_before + rules_after, skipped
    finally:
        os.unlink(path)


class TestDynamicManualNatIsAlwaysUnidirectional(unittest.TestCase):
    def test_dynamic_manual_nat_rule_gets_unidirectional_true(self):
        rules, skipped = _translate(DYNAMIC_MANUAL_NAT_CONFIG)
        self.assertEqual(skipped, [])
        self.assertEqual(len(rules), 1)
        rule = rules[0]
        self.assertEqual(rule["natType"], "DYNAMIC")
        # This is the exact field FMC's live validation rejected when it was missing/False.
        self.assertTrue(rule.get("unidirectional") is True,
                         "Dynamic Manual NAT rule must always be unidirectional=True, or the "
                         "live FMC rejects it with 'The Dynamic NAT cannot be a bi-directional "
                         "option'")

    def test_static_manual_nat_rule_is_not_forced_unidirectional(self):
        # Static NAT legitimately supports bidirectional initiation -- the fix must not touch
        # Static rules at all (no `unidirectional` key unless the ASA source literally had the
        # `unidirectional` keyword, preserving pre-existing behavior for Static rules).
        rules, skipped = _translate(STATIC_MANUAL_NAT_CONFIG)
        self.assertEqual(skipped, [])
        self.assertEqual(len(rules), 1)
        rule = rules[0]
        self.assertEqual(rule["natType"], "STATIC")
        self.assertNotIn("unidirectional", rule)

    def test_production_source_file_has_zero_dynamic_rules_missing_unidirectional(self):
        # Guards against a regression on real data volume, not just the small fixture above.
        prod_file = os.path.join(os.path.dirname(__file__), "..", "input", "asa_running_config.txt")
        if not os.path.exists(prod_file):
            self.skipTest("production source file not present in this checkout")
        parsed = fmc.load_source(prod_file)
        fmc.expand_literal_nat_addresses(parsed)
        toolkit = _FakeToolkit()
        resolve_zone_uuid = fmc._resolve_zone_uuid_factory({}, toolkit)
        rules_before, rules_after, _skipped = fmc.translate_twice_nat_to_fmc(
            parsed, toolkit, resolve_zone_uuid)
        all_rules = rules_before + rules_after
        dynamic_rules = [r for r in all_rules if r.get("natType") == "DYNAMIC"]
        self.assertGreater(len(dynamic_rules), 0, "expected this fixture to contain Dynamic rules")
        missing_flag = [r for r in dynamic_rules if not r.get("unidirectional")]
        self.assertEqual(missing_flag, [],
                          f"{len(missing_flag)}/{len(dynamic_rules)} Dynamic Manual NAT rules "
                          f"would still trigger the live 'bi-directional' rejection")


if __name__ == "__main__":
    unittest.main()
