#!/usr/bin/env python3
"""Regression tests for two more live-FMC bugs found during a customer migration, both in
step7_validate_migration.py's path (and, for the pagination one, any read of a >1000-item
category by any script):

1. get_all_items() only followed links["next"] (a single string). A real FMC (7.2.5) returns the
   next-page pointer under paging["next"] instead, as a LIST of every remaining page's URL --
   confirmed on both the object and NAT-rule endpoints. This silently truncated any category over
   1000 items to exactly 1000 -- found because a 2,513-rule NAT policy fetch came back as exactly
   1000 items with no error at all.

2. _nat_rule_signature() treated a payload missing an optional boolean flag key (our own
   freshly-built payloads only set netToNet/unidirectional/noProxyArp/routeLookup/dns/fallThrough/
   interfaceIpv6/interfaceInTranslatedSource/interfaceInOriginalDestination when True) as different
   from the same flag present but explicitly False (what a real FMC's GET response always
   includes) -- so EVERY NAT rule looked "missing" to step7 even when it was actually present and
   correct, 2,513 out of 2,513 of them in the live run that found this.
"""
import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "scripts"))

import fmc_toolkit as fmc  # noqa: E402


class TestNextPageUrl(unittest.TestCase):
    def test_links_next_string_still_works(self):
        # The original, already-tested format (see test_fmc_integration.py) -- must keep working.
        data = {"items": [], "links": {"next": "/api/x?offset=1000&limit=1000"}}
        self.assertEqual(fmc.FMCToolkit._next_page_url(data), "/api/x?offset=1000&limit=1000")

    def test_paging_next_list_is_used_when_links_next_absent(self):
        data = {
            "items": [],
            "links": {"self": "https://fmc/x?offset=0&limit=1000"},
            "paging": {"offset": 0, "limit": 1000, "count": 2513, "pages": 3,
                       "next": ["https://fmc/x?offset=1000&limit=1000",
                                "https://fmc/x?offset=2000&limit=513"]},
        }
        self.assertEqual(fmc.FMCToolkit._next_page_url(data), "https://fmc/x?offset=1000&limit=1000")

    def test_no_next_hint_falls_back_to_computed_offset(self):
        data = {
            "items": [],
            "links": {"self": "https://fmc/x?offset=0&limit=1000"},
            "paging": {"offset": 0, "limit": 1000, "count": 2513},  # no "next" key at all
        }
        self.assertEqual(fmc.FMCToolkit._next_page_url(data),
                          "https://fmc/x?offset=1000&limit=1000")

    def test_last_page_returns_none(self):
        data = {
            "items": [],
            "links": {"self": "https://fmc/x?offset=2000&limit=1000"},
            "paging": {"offset": 2000, "limit": 1000, "count": 2513},
        }
        self.assertIsNone(fmc.FMCToolkit._next_page_url(data))

    def test_get_all_items_paginates_past_1000_via_paging_next(self):
        """End-to-end: a 2,513-item category, paginated entirely via paging.next lists (the real
        FMC 7.2.5 shape), must return all 2,513 items, not just the first 1000."""
        toolkit = fmc.FMCToolkit(host="fmc.example.com", username="a", password="b", dry_run=False)
        toolkit.headers = {}
        toolkit.verify = False

        page1 = MagicMock(status_code=200)
        page1.json.return_value = {
            "items": [{"id": f"i{n}"} for n in range(1000)],
            "links": {"self": "https://fmc.example.com/x?offset=0&limit=1000"},
            "paging": {"offset": 0, "limit": 1000, "count": 2513,
                       "next": ["https://fmc.example.com/x?offset=1000&limit=1000",
                                "https://fmc.example.com/x?offset=2000&limit=513"]},
        }
        page2 = MagicMock(status_code=200)
        page2.json.return_value = {
            "items": [{"id": f"i{n}"} for n in range(1000, 2000)],
            "links": {"self": "https://fmc.example.com/x?offset=1000&limit=1000"},
            "paging": {"offset": 1000, "limit": 1000, "count": 2513,
                       "next": ["https://fmc.example.com/x?offset=2000&limit=513"]},
        }
        page3 = MagicMock(status_code=200)
        page3.json.return_value = {
            "items": [{"id": f"i{n}"} for n in range(2000, 2513)],
            "links": {"self": "https://fmc.example.com/x?offset=2000&limit=513"},
            "paging": {"offset": 2000, "limit": 513, "count": 2513},
        }
        toolkit._request_with_retry = MagicMock(side_effect=[page1, page2, page3])

        items = toolkit.get_all_items("/x")
        self.assertEqual(len(items), 2513)
        self.assertEqual({i["id"] for i in items}, {f"i{n}" for n in range(2513)})


class TestNatRuleSignatureBooleanNormalization(unittest.TestCase):
    def test_missing_flag_matches_explicit_false_flag(self):
        # Our own freshly-built payload: optional flags omitted when False.
        built = {
            "type": "FTDManualNatRule", "natType": "STATIC", "enabled": True,
            "originalSource": {"id": "u1", "type": "Host"},
            "originalDestination": {"id": "u2", "type": "Host"},
        }
        # FMC's real GET response: every optional flag echoed back explicitly.
        from_fmc = {
            "type": "FTDManualNatRule", "natType": "STATIC", "enabled": True,
            "originalSource": {"id": "u1", "type": "Host", "name": "OBJ_A", "overridable": False},
            "originalDestination": {"id": "u2", "type": "Host", "name": "OBJ_B", "overridable": False},
            "dns": False, "netToNet": False, "unidirectional": False, "noProxyArp": False,
            "routeLookup": False, "fallThrough": False, "interfaceIpv6": False,
            "interfaceInTranslatedSource": False, "interfaceInOriginalDestination": False,
            "id": "rule-uuid-123", "description": "Deployed_Through_API",
            "metadata": {"section": "BEFORE_AUTO"}, "links": {"self": "https://fmc/x"},
        }
        self.assertEqual(fmc._nat_rule_signature(built), fmc._nat_rule_signature(from_fmc))

    def test_true_flag_still_distinguishes_rules(self):
        base = {"type": "FTDManualNatRule", "natType": "DYNAMIC", "enabled": True,
                "originalSource": {"id": "u1", "type": "Host"}}
        with_flag = dict(base, unidirectional=True)
        without_flag = dict(base)
        self.assertNotEqual(fmc._nat_rule_signature(with_flag), fmc._nat_rule_signature(without_flag))

    def test_validate_nat_rules_passes_when_flags_only_differ_by_omission(self):
        built = [{
            "type": "FTDManualNatRule", "natType": "STATIC", "enabled": True,
            "originalSource": {"id": "u1", "type": "Host"},
        }]
        existing_from_fmc = {fmc._nat_rule_signature({
            "type": "FTDManualNatRule", "natType": "STATIC", "enabled": True,
            "originalSource": {"id": "u1", "type": "Host", "name": "OBJ_A"},
            "dns": False, "netToNet": False, "unidirectional": False, "noProxyArp": False,
            "routeLookup": False, "id": "x", "description": "Deployed_Through_API",
        })}
        results = fmc.validate_nat_rules(built, existing_from_fmc, "Manual/Twice NAT rule")
        self.assertEqual(results[0]["verdict"], "PASS")


if __name__ == "__main__":
    unittest.main()
