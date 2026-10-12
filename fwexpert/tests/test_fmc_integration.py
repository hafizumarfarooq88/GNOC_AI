#!/usr/bin/env python3
"""Integration-style tests against a *mocked* FMC REST API.

Prior to this file, the only FMC-related test coverage exercised FMCReplicator in
--dry-run mode (see test_replication.py), which never calls requests.post/get at all.
That left the real HTTP-facing code paths (authenticate, token refresh, retry/backoff,
pagination, bulk create, and fetch_fmc_vpn's read-only client) completely untested.
These tests use unittest.mock to simulate FMC API responses so that logic is verified
without needing a live FMC appliance.
"""
import sys
import os
import time
import unittest
from unittest.mock import patch, MagicMock

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "scripts"))

import replicate_config
from replicate_config import FMCReplicator
import fetch_fmc_vpn


def _mock_response(status_code=200, json_data=None, headers=None, text=""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.text = text
    resp.json.return_value = json_data if json_data is not None else {}
    if status_code >= 400:
        resp.raise_for_status.side_effect = Exception(f"HTTP {status_code}")
    else:
        resp.raise_for_status.side_effect = None
    return resp


class TestFMCReplicatorAuthentication(unittest.TestCase):
    """FMCReplicator.authenticate() against a mocked /auth/generatetoken endpoint."""

    @patch("replicate_config.requests.post")
    def test_authenticate_success_clears_credentials(self, mock_post):
        mock_post.return_value = _mock_response(
            status_code=200,
            headers={
                "X-auth-access-token": "tok-123",
                "X-auth-refresh-token": "refresh-123",
                "DOMAIN_UUID": "domain-abc",
            },
            json_data={},
        )
        replicator = FMCReplicator(host="fmc.example.com", username="admin", password="s3cr3t")
        ok = replicator.authenticate()

        self.assertTrue(ok)
        self.assertEqual(replicator.token, "tok-123")
        self.assertEqual(replicator.domain_uuid, "domain-abc")
        # Security: credentials must be cleared from memory immediately after a token is issued
        self.assertIsNone(replicator.password)
        self.assertIsNone(replicator.username)

    @patch("replicate_config.requests.post")
    def test_authenticate_failure_returns_false(self, mock_post):
        mock_post.return_value = _mock_response(status_code=401, text="Unauthorized")
        replicator = FMCReplicator(host="fmc.example.com", username="admin", password="wrong")
        ok = replicator.authenticate()
        self.assertFalse(ok)
        self.assertIsNone(replicator.token)

    @patch("replicate_config.requests.post")
    def test_authenticate_missing_token_in_response_fails_gracefully(self, mock_post):
        # 200 OK but no token/domain headers -- should be treated as a failure, not a crash
        mock_post.return_value = _mock_response(status_code=200, headers={}, json_data={"domains": []})
        replicator = FMCReplicator(host="fmc.example.com", username="admin", password="s3cr3t")
        ok = replicator.authenticate()
        self.assertFalse(ok)

    def test_dry_run_does_not_touch_network(self):
        replicator = FMCReplicator(host="fmc.example.com", username="admin", password="s3cr3t", dry_run=True)
        with patch("replicate_config.requests.post") as mock_post:
            ok = replicator.authenticate()
            mock_post.assert_not_called()
        self.assertTrue(ok)
        self.assertEqual(replicator.domain_uuid, "mock-domain-uuid-1234")


class TestFMCReplicatorRetryAndPagination(unittest.TestCase):
    """_request_with_retry / get_all_items against a mocked API with rate limiting and paging."""

    def _authed_replicator(self):
        replicator = FMCReplicator(host="fmc.example.com", username="admin", password="s3cr3t")
        replicator.token = "tok-123"
        replicator.headers = {"X-auth-access-token": "tok-123", "Content-Type": "application/json"}
        replicator.token_time = time.time()
        replicator.domain_uuid = "domain-abc"
        return replicator

    @patch("replicate_config.time.sleep", return_value=None)
    @patch("replicate_config.requests.get")
    def test_retries_on_429_then_succeeds(self, mock_get, mock_sleep):
        rate_limited = _mock_response(status_code=429, headers={"Retry-After": "1"})
        success = _mock_response(status_code=200, json_data={"items": []})
        mock_get.side_effect = [rate_limited, success]

        replicator = self._authed_replicator()
        response = replicator._request_with_retry(
            replicate_config.requests.get, "https://fmc.example.com/api/some/path"
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(mock_get.call_count, 2)
        mock_sleep.assert_called()  # backed off before the retry

    @patch("replicate_config.requests.get")
    def test_get_all_items_follows_pagination_links(self, mock_get):
        page1 = _mock_response(status_code=200, json_data={
            "items": [{"name": "obj1", "id": "uuid-1"}],
            "links": {"next": "/api/fmc_config/v1/domain/d/object/hosts?offset=1000&limit=1000"},
        })
        page2 = _mock_response(status_code=200, json_data={
            "items": [{"name": "obj2", "id": "uuid-2"}],
            "links": {},
        })
        mock_get.side_effect = [page1, page2]

        replicator = self._authed_replicator()
        items = replicator.get_all_items("/api/fmc_config/v1/domain/d/object/hosts")

        self.assertEqual(len(items), 2)
        self.assertEqual(mock_get.call_count, 2)
        self.assertEqual({i["id"] for i in items}, {"uuid-1", "uuid-2"})


class TestFMCReplicatorBulkCreate(unittest.TestCase):
    """post_objects_bulk against a mocked bulk-create endpoint."""

    @patch("replicate_config.requests.post")
    def test_bulk_create_populates_uuid_map(self, mock_post):
        mock_post.return_value = _mock_response(
            status_code=201,
            json_data=[{"name": "OBJ_A", "id": "uuid-a", "type": "Host"}],
        )
        replicator = FMCReplicator(host="fmc.example.com", username="admin", password="s3cr3t")
        replicator.token = "tok-123"
        replicator.headers = {"X-auth-access-token": "tok-123"}
        replicator.token_time = time.time()
        replicator.domain_uuid = "domain-abc"

        replicator.post_objects_bulk(
            "/api/fmc_config/v1/domain/domain-abc/object/hosts",
            [{"name": "OBJ_A", "type": "Host", "value": "10.1.1.1"}],
            "Network Objects",
        )

        self.assertEqual(replicator.uuid_map["OBJ_A"], "uuid-a")
        self.assertEqual(len(replicator.created_objects), 1)
        self.assertTrue(any(x["status"] == "CREATED" for x in replicator.log_summary["Network Objects"]))


class TestSanitizeNameCollisionAgainstLiveFmc(unittest.TestCase):
    """Regression coverage for a bug found auditing name sanitization: FMC rejects object names
    over 64 characters or containing invalid characters, so push_to_fmc() sanitizes them (see
    sanitize_fmc_name()/sanitize_parsed_names()). Previously this sanitization ran with NO
    knowledge of what names already existed on the target FMC (pre_fetch_existing_objects() ran
    AFTER sanitize_parsed_names()) and had no collision detection at all: if the sanitized name
    happened to match an existing FMC object -- or another object in the same migration batch --
    the second one processed would silently overwrite the first's definition in memory before any
    FMC payload was even built, and every NAT/ACL/group reference to the lost object would
    silently end up pointing at the survivor's value instead. This is fixed by (1) moving
    pre_fetch_existing_objects() before sanitize_parsed_names() and (2) making the sanitizer
    de-collide with a numeric suffix instead of silently colliding.
    """

    @patch("replicate_config.requests.post")
    @patch("replicate_config.requests.get")
    def test_object_colliding_with_existing_fmc_object_gets_unique_suffixed_name(self, mock_get, mock_post):
        auth_response = _mock_response(
            status_code=200,
            headers={
                "X-auth-access-token": "tok-123",
                "X-auth-refresh-token": "refresh-123",
                "DOMAIN_UUID": "domain-abc",
            },
        )

        def get_side_effect(url, **kwargs):
            if url.endswith("/auth/generatetoken"):
                return auth_response
            if "object/hosts" in url:
                # The FMC already has a Host object named exactly what our ASA object's name
                # would naively sanitize to.
                return _mock_response(json_data={"items": [{"name": "obj_10_1_1_1", "id": "existing-uuid"}]})
            return _mock_response(json_data={"items": []})

        def post_side_effect(url, **kwargs):
            if url.endswith("/auth/generatetoken"):
                return auth_response
            if "object/hosts" in url:
                payload = kwargs.get("json", [])
                created = [{"name": p["name"], "id": f"new-uuid-{p['name']}", "type": "Host"} for p in payload]
                return _mock_response(status_code=201, json_data=created)
            return _mock_response(status_code=201, json_data=[])

        mock_get.side_effect = get_side_effect
        mock_post.side_effect = post_side_effect

        from replicate_config import push_to_fmc, FMCReplicator

        parsed_data = {
            # This ASA object's name contains a dot in the same position as the pre-existing
            # FMC object's name -- it sanitizes to the IDENTICAL string "obj_10_1_1_1".
            "network_objects": {"obj.10.1.1.1": {"type": "host", "value": "10.9.9.9"}},
            "object_groups": {}, "service_objects": {}, "service_groups": {},
            "acls": {}, "twice_nat": [], "object_nat": [], "crypto_maps": {}, "routes": [],
        }
        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass", dry_run=False)

        push_to_fmc(parsed_data, replicator)

        # The pre-existing FMC object must be untouched (still mapped to its original UUID/value).
        self.assertEqual(replicator.uuid_map["obj_10_1_1_1"], "existing-uuid")
        # The ASA object must have been created under a DIFFERENT, de-collided name -- never
        # silently merged into or skipped in favor of the pre-existing unrelated object.
        self.assertIn("obj_10_1_1_1_2", replicator.uuid_map)
        # The wire name actually sent to (and echoed back by) the FMC carries the mandatory
        # DTA_ prefix -- see FMCReplicator._assign_dta_name()/post_objects_bulk(). Internal
        # bookkeeping (uuid_map, log_summary "name") stays keyed by the ORIGINAL ASA-derived
        # name regardless, so group/NAT reference resolution elsewhere keeps working.
        self.assertEqual(replicator.uuid_map["obj_10_1_1_1_2"], "new-uuid-DTA_obj_10_1_1_1_2")
        created = [x for x in replicator.log_summary["Network Objects"] if x["status"] == "CREATED"]
        created_names = {x["name"] for x in created}
        self.assertIn("obj_10_1_1_1_2", created_names)
        self.assertTrue(any(x["name"] == "obj_10_1_1_1_2" and x["fmc_name"] == "DTA_obj_10_1_1_1_2"
                             for x in created))


class TestPlanModeRealReadsSimulatedWrites(unittest.TestCase):
    """plan_mode=True (always paired with dry_run=True -- see migrate_plan.py) must perform REAL
    reads against the live FMC (authenticate, pre-fetch existing objects, NAT-rule lookups) so
    name sanitization/collision detection can be computed against the FMC's actual state, while
    every WRITE stays fully simulated exactly like a normal dry run -- nothing is ever created,
    locked, or deployed.
    """

    @patch("replicate_config.requests.post")
    @patch("replicate_config.requests.get")
    def test_plan_mode_performs_real_authenticate_and_prefetch_but_simulates_creates(self, mock_get, mock_post):
        auth_response = _mock_response(
            status_code=200,
            headers={
                "X-auth-access-token": "tok-123",
                "X-auth-refresh-token": "refresh-123",
                "DOMAIN_UUID": "domain-abc",
            },
        )

        def get_side_effect(url, **kwargs):
            if "object/hosts" in url:
                return _mock_response(json_data={"items": [{"name": "EXISTING_HOST", "id": "existing-uuid", "value": "10.5.5.5"}]})
            return _mock_response(json_data={"items": []})

        mock_get.side_effect = get_side_effect
        mock_post.return_value = auth_response  # only the auth POST should ever be called

        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass",
                                    dry_run=True, plan_mode=True)

        ok = replicator.authenticate()
        self.assertTrue(ok)
        mock_post.assert_called_once()  # the REAL auth call happened, not the dry-run shortcut
        self.assertEqual(replicator.domain_uuid, "domain-abc")

        replicator.pre_fetch_existing_objects()
        # The real GET must have been made and actually populated uuid_map from the live FMC.
        self.assertEqual(replicator.uuid_map.get("EXISTING_HOST"), "existing-uuid")
        self.assertEqual(replicator.existing_object_signatures.get("EXISTING_HOST"), "Host:10.5.5.5")

        # But creating something must still be fully simulated -- no real POST for object
        # creation, a placeholder uuid, and the object must NOT actually be sent anywhere.
        replicator.post_objects_bulk(
            "/api/fmc_config/v1/domain/domain-abc/object/hosts",
            [{"name": "NEW_HOST", "type": "Host", "value": "10.6.6.6"}],
            "Network Objects",
        )
        self.assertIn("NEW_HOST", replicator.uuid_map)
        self.assertTrue(replicator.uuid_map["NEW_HOST"].startswith("pending-uuid-"))
        # Still only the single auth POST -- post_objects_bulk never called requests.post for real.
        mock_post.assert_called_once()

    def test_plain_dry_run_without_plan_mode_still_skips_all_network_calls(self):
        with patch("replicate_config.requests.get") as mock_get, \
             patch("replicate_config.requests.post") as mock_post:
            replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass",
                                        dry_run=True, plan_mode=False)
            replicator.authenticate()
            replicator.pre_fetch_existing_objects()
            mock_get.assert_not_called()
            mock_post.assert_not_called()


class TestSameNameValueMismatchAgainstLiveFmc(unittest.TestCase):
    """Regression coverage for a follow-up bug: an ASA object/group can have the EXACT SAME name
    as something already configured on the target FMC, while the underlying value/membership is
    completely different (e.g. both have a host object named "DMZ_WEB01", but pointing at
    different IPs). The name-collision fix above only handled names that needed
    character/length sanitizing -- an exact, unmodified name match was (correctly, in the
    genuinely-the-same-object case) always just reused by name. But when the two objects only
    SHARE A NAME and are not actually the same thing, silent reuse would apply the FMC's
    (different) value everywhere the ASA config references that name. This is fixed by
    detect_same_name_value_mismatches() + sanitize_parsed_names()'s value_mismatch_names
    parameter, which force-renames the ASA object instead of reusing the mismatched one, and
    surfaces (in the log and the migration report) both the ASA NAT rule(s) referencing the
    renamed object AND the existing FMC NAT rule(s) already using the object under that name.
    """

    @patch("replicate_config.requests.post")
    @patch("replicate_config.requests.get")
    def test_same_name_different_value_forces_rename_and_reports_both_sides_nat_usage(self, mock_get, mock_post):
        auth_response = _mock_response(
            status_code=200,
            headers={
                "X-auth-access-token": "tok-123",
                "X-auth-refresh-token": "refresh-123",
                "DOMAIN_UUID": "domain-abc",
            },
        )

        def get_side_effect(url, **kwargs):
            if url.endswith("/auth/generatetoken"):
                return auth_response
            if "object/hosts" in url:
                # The FMC already has a Host object literally named "DMZ_WEB01" -- but pointing
                # at a DIFFERENT IP than the ASA source config's "DMZ_WEB01".
                return _mock_response(json_data={"items": [{"name": "DMZ_WEB01", "id": "existing-uuid", "value": "10.9.9.9"}]})
            if "manualnatrules" in url:
                # The existing FMC object is already used by a live NAT rule.
                return _mock_response(json_data={"items": [{
                    "originalSource": {"id": "existing-uuid", "name": "DMZ_WEB01"},
                    "translatedSource": {"id": "existing-uuid", "name": "DMZ_WEB01"},
                }]})
            return _mock_response(json_data={"items": []})

        def post_side_effect(url, **kwargs):
            if url.endswith("/auth/generatetoken"):
                return auth_response
            if "object/hosts" in url:
                payload = kwargs.get("json", [])
                created = [{"name": p["name"], "id": f"new-uuid-{p['name']}", "type": "Host"} for p in payload]
                return _mock_response(status_code=201, json_data=created)
            return _mock_response(status_code=201, json_data=[])

        mock_get.side_effect = get_side_effect
        mock_post.side_effect = post_side_effect

        from replicate_config import push_to_fmc, FMCReplicator

        parsed_data = {
            "network_objects": {"DMZ_WEB01": {"type": "host", "value": "10.1.1.5"}},
            "object_groups": {}, "service_objects": {}, "service_groups": {},
            "acls": {},
            "twice_nat": [{
                "real_src": "DMZ_WEB01", "mapped_src": "DMZ_WEB01",
                "real_dst": None, "mapped_dst": None, "src_interface": "inside", "dst_interface": "outside",
                "inactive": False, "options": "", "nat_type": "static",
                "raw": "nat (inside,outside) source static DMZ_WEB01 DMZ_WEB01",
            }],
            "object_nat": [], "crypto_maps": {}, "routes": [],
        }
        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass", dry_run=False)

        with self.assertLogs("replicate_config", level="WARNING") as cm:
            push_to_fmc(parsed_data, replicator, target_nat_policy_uuid="nat-uuid-456")

        log_text = "\n".join(cm.output)

        # The pre-existing FMC object must be untouched.
        self.assertEqual(replicator.uuid_map["DMZ_WEB01"], "existing-uuid")
        # The ASA object must have been created under a force-renamed, distinct name. The wire
        # name carries the mandatory DTA_ prefix (see FMCReplicator._assign_dta_name()); the
        # uuid_map lookup key itself stays the original (force-renamed, but not DTA_-prefixed)
        # name so downstream group/NAT reference resolution keeps working.
        self.assertIn("DMZ_WEB01_2", replicator.uuid_map)
        self.assertEqual(replicator.uuid_map["DMZ_WEB01_2"], "new-uuid-DTA_DMZ_WEB01_2")

        # Both the ASA-side and FMC-side NAT usage must be called out in writing.
        self.assertIn("SAME NAME", log_text)
        self.assertIn("DMZ_WEB01_2", log_text)
        self.assertIn("nat (inside,outside) source static DMZ_WEB01 DMZ_WEB01", log_text)  # ASA-side
        self.assertIn("Existing FMC Manual NAT rule", log_text)  # FMC-side


class TestPushToFmcNatObjectTyping(unittest.TestCase):
    """Regression coverage for a bug found while auditing NAT/PAT accuracy: push_to_fmc()
    previously typed each NAT rule's originalSource/translatedSource/originalDestination/
    translatedDestination reference as "Host" only if the *object name string* happened to
    contain the substring "host" (e.g. would never match real-world names like
    "obj_10.32.5.199"), so it silently mistyped Host objects as "Network" in nearly every
    real ASA config. It must instead look up each object's actual parsed type via
    _resolve_fmc_object_type().
    """

    def test_nat_rule_object_types_reflect_actual_parsed_type_not_name_substring(self):
        from replicate_config import push_to_fmc, FMCReplicator, _resolve_fmc_object_type

        parsed_data = {
            "network_objects": {
                "obj_10.32.5.199": {"type": "host", "value": "10.32.5.199"},
                "obj_208.54.250.49": {"type": "host", "value": "208.54.250.49"},
                "obj_10.206.0.0_16": {"type": "subnet", "ip": "10.206.0.0", "mask": "255.255.0.0"},
            },
            "object_groups": {},
            "service_objects": {},
            "service_groups": {},
            "acls": {},
            "twice_nat": [{
                "real_src": "obj_10.32.5.199",       # host -> must resolve to "Host"
                "mapped_src": "obj_208.54.250.49",    # host -> must resolve to "Host"
                "real_dst": "obj_10.206.0.0_16",       # subnet -> must resolve to "Network"
                "mapped_dst": "obj_10.206.0.0_16",
                "src_interface": "inside",
                "dst_interface": "outside",
                "inactive": False,
                "options": "",
                "raw": "nat (inside,outside) source static obj_10.32.5.199 obj_208.54.250.49 "
                       "destination static obj_10.206.0.0_16 obj_10.206.0.0_16"
            }],
            "object_nat": [],
            "crypto_maps": {},
            "routes": []
        }

        # Sanity-check the helper directly first.
        self.assertEqual(_resolve_fmc_object_type(parsed_data, "obj_10.32.5.199"), "Host")
        self.assertEqual(_resolve_fmc_object_type(parsed_data, "obj_10.206.0.0_16"), "Network")

        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass", dry_run=True)

        captured = {}
        original_post = FMCReplicator.post_objects_bulk

        def capturing_post(self, path, payloads, category, **kwargs):
            if category == "NAT Rules":
                captured["payloads"] = payloads
            return original_post(self, path, payloads, category, **kwargs)

        with patch.object(FMCReplicator, "post_objects_bulk", capturing_post):
            push_to_fmc(parsed_data, replicator, target_nat_policy_uuid="nat-uuid-456")

        self.assertIn("payloads", captured)
        self.assertEqual(len(captured["payloads"]), 1)
        rule = captured["payloads"][0]
        self.assertEqual(rule["originalSource"]["type"], "Host")
        self.assertEqual(rule["translatedSource"]["type"], "Host")
        self.assertEqual(rule["originalDestination"]["type"], "Network")
        self.assertEqual(rule["translatedDestination"]["type"], "Network")

    def test_nat_rule_type_and_enabled_reflect_source_asa_rule(self):
        # Regression test for two more bugs found in the same audit: natType and "enabled" were
        # hardcoded to "STATIC"/True for every NAT rule regardless of the source ASA rule, which
        # would have silently turned every dynamic/PAT rule into a FMC STATIC rule, and silently
        # re-enabled any rule the source config had deliberately disabled with "inactive".
        from replicate_config import push_to_fmc, FMCReplicator

        parsed_data = {
            "network_objects": {
                "obj_a": {"type": "host", "value": "10.1.1.1"},
                "obj_b": {"type": "host", "value": "203.0.113.1"},
                "obj_c": {"type": "host", "value": "10.2.2.2"},
                "obj_d": {"type": "host", "value": "10.3.3.3"},
            },
            "object_groups": {},
            "service_objects": {},
            "service_groups": {},
            "acls": {},
            "twice_nat": [
                {
                    "real_src": "obj_a", "mapped_src": "obj_b",
                    "real_dst": "obj_c", "mapped_dst": "obj_d",
                    "src_interface": "inside", "dst_interface": "outside",
                    "inactive": False, "options": "", "nat_type": "dynamic",
                    "raw": "nat (inside,outside) source dynamic obj_a obj_b destination static obj_d obj_c"
                },
                {
                    "real_src": "obj_a", "mapped_src": "obj_a",
                    "real_dst": "obj_c", "mapped_dst": "obj_c",
                    "src_interface": "inside", "dst_interface": "outside",
                    "inactive": True, "options": "inactive", "nat_type": "static",
                    "raw": "nat (inside,outside) source static obj_a obj_a destination static obj_c obj_c inactive"
                },
            ],
            "object_nat": [],
            "crypto_maps": {},
            "routes": []
        }

        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass", dry_run=True)
        captured = {}
        original_post = FMCReplicator.post_objects_bulk

        def capturing_post(self, path, payloads, category, **kwargs):
            if category == "NAT Rules":
                captured["payloads"] = payloads
            return original_post(self, path, payloads, category, **kwargs)

        with patch.object(FMCReplicator, "post_objects_bulk", capturing_post):
            push_to_fmc(parsed_data, replicator, target_nat_policy_uuid="nat-uuid-456")

        self.assertEqual(len(captured["payloads"]), 2)
        dynamic_rule, inactive_rule = captured["payloads"]
        self.assertEqual(dynamic_rule["natType"], "DYNAMIC")
        self.assertTrue(dynamic_rule["enabled"])
        self.assertEqual(inactive_rule["natType"], "STATIC")
        self.assertFalse(inactive_rule["enabled"])


def _make_zone_nat_parsed_data(src_intf="INSIDE", dst_intf="OUTSIDE"):
    return {
        "network_objects": {
            "obj_a": {"type": "host", "value": "10.1.1.1"},
            "obj_b": {"type": "host", "value": "203.0.113.1"},
        },
        "object_groups": {},
        "service_objects": {},
        "service_groups": {},
        "acls": {},
        "twice_nat": [{
            "real_src": "obj_a", "mapped_src": "obj_a",
            "real_dst": "obj_b", "mapped_dst": "obj_b",
            "src_interface": src_intf, "dst_interface": dst_intf,
            "inactive": False, "options": "", "nat_type": "static",
            "raw": f"nat ({src_intf},{dst_intf}) source static obj_a obj_a destination static obj_b obj_b"
        }],
        "object_nat": [],
        "crypto_maps": {},
        "routes": []
    }


class TestNatZoneResolution(unittest.TestCase):
    """Regression coverage for a question raised while reviewing the migration engine: ASA
    interface names (e.g. "INSIDE") rarely match the FMC security zone naming convention (e.g.
    "FTD_INSIDE"). --zone-map bridges that gap, but the lookup used to be exact-match,
    case-sensitive, and completely silent on failure — a case mismatch or missing mapping meant
    the NAT rule was still created, just with no zone restriction at all, instead of erroring or
    even warning. These tests confirm: (1) case-insensitive matching on both the ASA-nameif and
    FMC-zone-name sides, and (2) a warning is logged (not swallowed) whenever a zone can't be
    resolved, and the rule is still created (unrestricted) rather than dropped.
    """

    def _capture_nat_payload(self, parsed_data, replicator, parsed_zone_map=None):
        from replicate_config import push_to_fmc, FMCReplicator
        captured = {}
        original_post = FMCReplicator.post_objects_bulk

        def capturing_post(self, path, payloads, category, **kwargs):
            if category == "NAT Rules":
                captured["payloads"] = payloads
            return original_post(self, path, payloads, category, **kwargs)

        with patch.object(FMCReplicator, "post_objects_bulk", capturing_post):
            push_to_fmc(parsed_data, replicator, parsed_zone_map=parsed_zone_map,
                        target_nat_policy_uuid="nat-uuid-456")
        return captured.get("payloads", [{}])[0]

    def test_zone_resolved_despite_case_mismatches_on_both_sides(self):
        parsed_data = _make_zone_nat_parsed_data(src_intf="INSIDE", dst_intf="OUTSIDE")
        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass", dry_run=True)
        # Simulate what pre_fetch_existing_objects() would have populated from a live FMC —
        # exact zone names as FMC returns them.
        replicator.zone_map = {"FTD_INSIDE": "zone-uuid-inside", "FTD_OUTSIDE": "zone-uuid-outside"}
        # User's --zone-map file, written in a different case than either side.
        parsed_zone_map = {"inside": "ftd_inside", "outside": "ftd_outside"}

        rule = self._capture_nat_payload(parsed_data, replicator, parsed_zone_map=parsed_zone_map)

        self.assertEqual(rule["sourceInterface"], {"id": "zone-uuid-inside", "type": "SecurityZone"})
        self.assertEqual(rule["destinationInterface"], {"id": "zone-uuid-outside", "type": "SecurityZone"})

    def test_no_zone_map_creates_unrestricted_rule_and_warns(self):
        parsed_data = _make_zone_nat_parsed_data()
        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass", dry_run=True)
        replicator.zone_map = {"FTD_INSIDE": "zone-uuid-inside", "FTD_OUTSIDE": "zone-uuid-outside"}

        with self.assertLogs("replicate_config", level="WARNING") as cm:
            rule = self._capture_nat_payload(parsed_data, replicator, parsed_zone_map=None)

        self.assertNotIn("sourceInterface", rule)
        self.assertNotIn("destinationInterface", rule)
        self.assertTrue(any("zone" in msg.lower() for msg in cm.output))

    def test_fmc_zone_not_found_creates_unrestricted_rule_and_warns(self):
        parsed_data = _make_zone_nat_parsed_data()
        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass", dry_run=True)
        # FMC has no zone named FTD_INSIDE/FTD_OUTSIDE at all (e.g. typo, or zone not yet created).
        replicator.zone_map = {"SOME_OTHER_ZONE": "zone-uuid-other"}
        parsed_zone_map = {"INSIDE": "FTD_INSIDE", "OUTSIDE": "FTD_OUTSIDE"}

        with self.assertLogs("replicate_config", level="WARNING") as cm:
            rule = self._capture_nat_payload(parsed_data, replicator, parsed_zone_map=parsed_zone_map)

        self.assertNotIn("sourceInterface", rule)
        self.assertNotIn("destinationInterface", rule)
        self.assertTrue(any("FTD_INSIDE" in msg for msg in cm.output))


class TestDedupeByValueDefaultOff(unittest.TestCase):
    """Regression coverage for an explicit user requirement: ASA object/group names must be
    preserved exactly on the target FMC, even if an object with the same value (IP/CIDR) already
    exists there under a different name. push_to_fmc() previously called
    map_asa_objects_to_fmc_by_value() unconditionally, silently renaming ASA objects/groups (and
    every NAT/ACL reference to them) to match a same-value FMC object's existing name. This is
    now gated behind dedupe_by_value=False by default — value-based reuse is opt-in.
    """

    def _parsed_data_with_group(self):
        return {
            "network_objects": {"obj_a": {"type": "host", "value": "10.1.1.1"}},
            "object_groups": {"OG_TEST": [{"type": "object", "value": "obj_a"}]},
            "service_objects": {},
            "service_groups": {},
            "acls": {},
            "twice_nat": [],
            "object_nat": [],
            "crypto_maps": {},
            "routes": []
        }

    def test_default_preserves_asa_name_even_with_value_match_available(self):
        from replicate_config import push_to_fmc, FMCReplicator

        parsed_data = self._parsed_data_with_group()
        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass", dry_run=True)
        # Simulate an existing FMC object with the SAME value but a DIFFERENT name — this is
        # exactly the scenario the user described (different name, same/similar IP).
        replicator.value_map["Host:10.1.1.1"] = ("SomeOtherExistingName", "existing-uuid-1")

        push_to_fmc(parsed_data, replicator)  # dedupe_by_value defaults to False

        # The ASA object must still be present under its OWN name and created fresh, not silently
        # remapped to the existing differently-named FMC object.
        self.assertIn("obj_a", parsed_data["network_objects"])
        net_summary = replicator.log_summary["Network Objects"]
        self.assertTrue(any(x["name"] == "obj_a" and x["status"] == "CREATED" for x in net_summary))
        self.assertFalse(any("SomeOtherExistingName" in str(x.get("detail")) for x in net_summary))
        self.assertNotIn("SomeOtherExistingName", replicator.uuid_map)

    def test_opt_in_flag_restores_value_based_reuse(self):
        from replicate_config import push_to_fmc, FMCReplicator

        parsed_data = self._parsed_data_with_group()
        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass", dry_run=True)
        replicator.value_map["Host:10.1.1.1"] = ("SomeOtherExistingName", "existing-uuid-1")

        push_to_fmc(parsed_data, replicator, dedupe_by_value=True)

        # With the flag explicitly on, the old value-based reuse behavior is available: the ASA
        # object is mapped to the existing differently-named FMC object instead of being created.
        self.assertNotIn("obj_a", parsed_data["network_objects"])
        self.assertEqual(replicator.uuid_map.get("obj_a"), "existing-uuid-1")


class TestFetchFmcVpnClient(unittest.TestCase):
    """fetch_fmc_vpn.FmcClient hardening: token refresh, retry, password clearing."""

    @patch("fetch_fmc_vpn.requests.post")
    def test_authenticate_success_clears_credentials(self, mock_post):
        mock_post.return_value = _mock_response(
            status_code=200,
            headers={
                "X-auth-access-token": "tok-xyz",
                "X-auth-refresh-token": "refresh-xyz",
                "DOMAIN_UUID": "domain-xyz",
            },
        )
        client = fetch_fmc_vpn.FmcClient(host="fmc.example.com", username="admin", password="s3cr3t")
        ok = client.authenticate()

        self.assertTrue(ok)
        self.assertEqual(client.token, "tok-xyz")
        self.assertIsNone(client.password)
        self.assertIsNone(client.username)

    @patch("fetch_fmc_vpn.time.sleep", return_value=None)
    @patch("fetch_fmc_vpn.requests.get")
    def test_get_api_retries_on_503(self, mock_get, mock_sleep):
        unavailable = _mock_response(status_code=503, headers={})
        success = _mock_response(status_code=200, json_data={"items": []})
        mock_get.side_effect = [unavailable, success]

        client = fetch_fmc_vpn.FmcClient(host="fmc.example.com", username="admin", password="s3cr3t")
        client.token = "tok-xyz"
        client.token_time = time.time()
        client.domain_uuid = "domain-xyz"

        result = client.get_api("/api/fmc_config/v1/domain/domain-xyz/policy/ftds2svpns")

        self.assertEqual(result, {"items": []})
        self.assertEqual(mock_get.call_count, 2)

    def test_insecure_verify_false_does_not_raise(self):
        # Just confirms the --insecure path (verify=False) still constructs a usable client
        client = fetch_fmc_vpn.FmcClient(host="fmc.example.com", username="admin", password="s3cr3t", verify=False)
        self.assertFalse(client.verify)


if __name__ == "__main__":
    unittest.main()
