#!/usr/bin/env python3
"""Tests for the company API-deployment policy layered onto FMCReplicator.post_objects_bulk():

  1. Every object/object-group/NAT rule actually CREATED (never anything merely REUSED) is
     tagged with the DTA_ name prefix (objects/groups only) and the "Deployed_Through_API"
     description.
  2. No single bulk-create API call ever carries more than MAX_BATCH_SIZE (10) items, and a live
     (non-dry-run) push with confirm_batches=True pauses for an explicit operator go-ahead
     between batches -- declining stops the ENTIRE apply run (this category and every later one)
     rather than just this one category.
  3. Objects/groups that already exist on the FMC and are merely reused are left completely
     untouched -- no rename, no description change -- and never even reach post_objects_bulk().

See replicate_config.py's DTA_NAME_PREFIX/DTA_DESCRIPTION/MAX_BATCH_SIZE module constants and
FMCReplicator._assign_dta_name()/_confirm_next_batch()/post_objects_bulk().

NOTE on TestPerBatchApproval below: it covers post_objects_bulk()'s confirm_batches mechanism --
pause AFTER a batch is pushed, ask whether to continue to the next one. This is intentionally
still the behavior of replicate_config.py's own standalone `--push` CLI (a lower-level,
single-command power tool with no separate plan-review step). It is NOT what migrate_plan.py /
migrate_apply.py / migrate_wizard.py use for a live push anymore -- those go through
FMCReplicator.apply_push_batches() instead, which shows and asks approval for each batch BEFORE
it is ever sent, never after -- see TestApplyPushBatches below.
"""
import sys
import os
import time
import unittest
from unittest.mock import patch, MagicMock

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "scripts"))

import replicate_config
from replicate_config import (
    FMCReplicator, push_to_fmc, DTA_NAME_PREFIX, DTA_DESCRIPTION, MAX_BATCH_SIZE,
)


def _mock_response(status_code=200, json_data=None, headers=None, text=""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.text = text
    resp.json.return_value = json_data if json_data is not None else {}
    return resp


def _authed_replicator(**kwargs):
    replicator = FMCReplicator(host="fmc.example.com", username="admin", password="s3cr3t", **kwargs)
    replicator.token = "tok-123"
    replicator.headers = {"X-auth-access-token": "tok-123", "Content-Type": "application/json"}
    replicator.token_time = time.time()
    replicator.domain_uuid = "domain-abc"
    return replicator


class TestBatchSizeHardCap(unittest.TestCase):
    def test_constructor_clamps_batch_size_above_the_cap(self):
        replicator = FMCReplicator(host="h", username="u", password="p", batch_size=9999)
        self.assertEqual(replicator.batch_size, MAX_BATCH_SIZE)

    def test_constructor_falls_back_to_the_cap_for_a_falsy_batch_size(self):
        # 0/None are treated as "not specified" and fall back to the policy cap, same as omitting
        # the argument entirely -- see FMCReplicator.__init__().
        replicator = FMCReplicator(host="h", username="u", password="p", batch_size=0)
        self.assertEqual(replicator.batch_size, MAX_BATCH_SIZE)

    def test_constructor_clamps_a_negative_batch_size_up_to_one(self):
        replicator = FMCReplicator(host="h", username="u", password="p", batch_size=-5)
        self.assertEqual(replicator.batch_size, 1)

    def test_default_batch_size_is_the_policy_cap(self):
        replicator = FMCReplicator(host="h", username="u", password="p")
        self.assertEqual(replicator.batch_size, MAX_BATCH_SIZE)
        self.assertEqual(MAX_BATCH_SIZE, 10)

    @patch("replicate_config.requests.post")
    def test_never_more_than_batch_size_items_in_a_single_bulk_call(self, mock_post):
        mock_post.side_effect = lambda url, **kwargs: _mock_response(
            status_code=201,
            json_data=[{"name": p["name"], "id": f"uuid-{p['name']}", "type": "Host"} for p in kwargs["json"]],
        )
        replicator = _authed_replicator(confirm_batches=False)
        payloads = [{"name": f"OBJ_{i}", "type": "Host", "value": f"10.0.0.{i}"} for i in range(25)]

        replicator.post_objects_bulk("/api/fmc_config/v1/domain/domain-abc/object/hosts", payloads, "Network Objects")

        # 25 items at a hard cap of 10/batch -> 3 calls (10, 10, 5), never more than 10 in any one.
        self.assertEqual(mock_post.call_count, 3)
        for call in mock_post.call_args_list:
            self.assertLessEqual(len(call.kwargs["json"]), MAX_BATCH_SIZE)
        self.assertEqual(len(replicator.uuid_map), 25)


class TestDtaTaggingOnlyAppliesToNewlyCreatedItems(unittest.TestCase):
    @patch("replicate_config.requests.post")
    def test_wire_payload_gets_dta_prefix_and_description(self, mock_post):
        captured = {}

        def post_side_effect(url, **kwargs):
            captured["json"] = kwargs["json"]
            return _mock_response(status_code=201, json_data=[
                {"name": p["name"], "id": f"uuid-{p['name']}", "type": "Host"} for p in kwargs["json"]
            ])

        mock_post.side_effect = post_side_effect
        replicator = _authed_replicator(confirm_batches=False)

        replicator.post_objects_bulk(
            "/api/fmc_config/v1/domain/domain-abc/object/hosts",
            [{"name": "OBJ_A", "type": "Host", "value": "10.1.1.1", "description": "Replicated from source configuration"}],
            "Network Objects",
        )

        wire = captured["json"][0]
        self.assertEqual(wire["name"], f"{DTA_NAME_PREFIX}OBJ_A")
        self.assertEqual(wire["description"], DTA_DESCRIPTION)
        # Internal bookkeeping stays keyed by the ORIGINAL name.
        self.assertIn("OBJ_A", replicator.uuid_map)
        self.assertNotIn(f"{DTA_NAME_PREFIX}OBJ_A", replicator.uuid_map)
        created = replicator.log_summary["Network Objects"][0]
        self.assertEqual(created["name"], "OBJ_A")
        self.assertEqual(created["fmc_name"], f"{DTA_NAME_PREFIX}OBJ_A")

    @patch("replicate_config.requests.post")
    def test_nat_rule_gets_description_but_no_name_field(self, mock_post):
        # FMC's NAT-rule schema has no "name" property at all -- only description is tagged.
        captured = {}

        def post_side_effect(url, **kwargs):
            captured["json"] = kwargs["json"]
            return _mock_response(status_code=201, json_data=[])

        mock_post.side_effect = post_side_effect
        replicator = _authed_replicator(confirm_batches=False)

        replicator.post_objects_bulk(
            "/api/fmc_config/v1/domain/domain-abc/policy/ftdnatpolicies/x/manualnatrules",
            [{"type": "FTDManualNatRule", "natType": "STATIC", "enabled": True}],
            "NAT Rules",
        )

        wire = captured["json"][0]
        self.assertNotIn("name", wire)
        self.assertEqual(wire["description"], DTA_DESCRIPTION)

    @patch("replicate_config.requests.post")
    @patch("replicate_config.requests.get")
    def test_reused_object_is_never_dta_tagged_or_sent_to_post_objects_bulk(self, mock_get, mock_post):
        """An object whose name already exists on the FMC must be matched and reused exactly as
        it is -- push_to_fmc() must never call post_objects_bulk() for it at all, so it can never
        pick up a DTA_ prefix or a rewritten description.
        """
        auth = _mock_response(status_code=200, headers={
            "X-auth-access-token": "tok-123", "X-auth-refresh-token": "r", "DOMAIN_UUID": "domain-abc",
        })

        def get_side_effect(url, **kwargs):
            if "object/hosts" in url:
                return _mock_response(json_data={"items": [
                    {"name": "OBJ_A", "id": "existing-uuid", "value": "10.1.1.1"}
                ]})
            return _mock_response(json_data={"items": []})

        mock_get.side_effect = get_side_effect
        mock_post.return_value = auth  # only the auth POST should ever fire

        parsed_data = {
            "network_objects": {"OBJ_A": {"type": "host", "value": "10.1.1.1"}},
            "object_groups": {}, "service_objects": {}, "service_groups": {},
            "acls": {}, "twice_nat": [], "object_nat": [], "crypto_maps": {}, "routes": [],
        }
        replicator = FMCReplicator(host="mock-fmc.example.com", username="admin", password="pass", dry_run=False)

        push_to_fmc(parsed_data, replicator)

        self.assertEqual(replicator.uuid_map["OBJ_A"], "existing-uuid")
        skipped = [x for x in replicator.log_summary["Network Objects"] if x["status"] == "SKIPPED"]
        self.assertTrue(any(x["name"] == "OBJ_A" for x in skipped))
        self.assertNotIn("OBJ_A", replicator.newly_created_names)
        # Only the auth POST happened -- no bulk-create call was ever made for the reused object.
        for call in mock_post.call_args_list:
            self.assertTrue(str(call.args[0]).endswith("/auth/generatetoken"))


class TestPerBatchApproval(unittest.TestCase):
    @patch("replicate_config.requests.post")
    def test_declining_mid_run_marks_remaining_not_attempted_and_aborts_whole_run(self, mock_post):
        mock_post.side_effect = lambda url, **kwargs: _mock_response(
            status_code=201,
            json_data=[{"name": p["name"], "id": f"uuid-{p['name']}", "type": "Host"} for p in kwargs["json"]],
        )
        replicator = _authed_replicator(batch_size=10, confirm_batches=True)
        payloads = [{"name": f"OBJ_{i}", "type": "Host", "value": f"10.0.0.{i}"} for i in range(25)]

        with patch("builtins.input", return_value="stop"):
            replicator.post_objects_bulk(
                "/api/fmc_config/v1/domain/domain-abc/object/hosts", payloads, "Network Objects")

        # Only the first batch (10 items) was ever sent.
        self.assertEqual(mock_post.call_count, 1)
        self.assertEqual(len(mock_post.call_args_list[0].kwargs["json"]), 10)
        self.assertTrue(replicator.apply_aborted)

        created = [x for x in replicator.log_summary["Network Objects"] if x["status"] == "CREATED"]
        not_attempted = [x for x in replicator.log_summary["Network Objects"] if x["status"] == "NOT_ATTEMPTED"]
        self.assertEqual(len(created), 10)
        self.assertEqual(len(not_attempted), 15)

        # A second, unrelated category in the SAME apply run must also be blocked -- the abort is
        # run-wide, not scoped to one category.
        more_payloads = [{"name": "SVC_A", "type": "TCPPortObject", "port": "80"}]
        with patch("builtins.input", return_value=""):
            replicator.post_objects_bulk(
                "/api/fmc_config/v1/domain/domain-abc/object/tcpportobjects", more_payloads, "Service Objects")
        self.assertEqual(mock_post.call_count, 1)  # no new POST calls at all
        svc_not_attempted = [x for x in replicator.log_summary["Service Objects"] if x["status"] == "NOT_ATTEMPTED"]
        self.assertEqual(len(svc_not_attempted), 1)

    @patch("replicate_config.requests.post")
    def test_pressing_enter_continues_to_next_batch(self, mock_post):
        mock_post.side_effect = lambda url, **kwargs: _mock_response(
            status_code=201,
            json_data=[{"name": p["name"], "id": f"uuid-{p['name']}", "type": "Host"} for p in kwargs["json"]],
        )
        replicator = _authed_replicator(batch_size=10, confirm_batches=True)
        payloads = [{"name": f"OBJ_{i}", "type": "Host", "value": f"10.0.0.{i}"} for i in range(15)]

        with patch("builtins.input", return_value=""):  # Enter -> proceed
            replicator.post_objects_bulk(
                "/api/fmc_config/v1/domain/domain-abc/object/hosts", payloads, "Network Objects")

        self.assertEqual(mock_post.call_count, 2)  # 10 then 5
        self.assertFalse(replicator.apply_aborted)
        created = [x for x in replicator.log_summary["Network Objects"] if x["status"] == "CREATED"]
        self.assertEqual(len(created), 15)

    @patch("replicate_config.requests.post")
    def test_no_prompt_at_all_when_everything_fits_in_a_single_batch(self, mock_post):
        """A category with <= MAX_BATCH_SIZE items must never pause for approval -- there's no
        "next batch" to ask about.
        """
        mock_post.side_effect = lambda url, **kwargs: _mock_response(
            status_code=201,
            json_data=[{"name": p["name"], "id": f"uuid-{p['name']}", "type": "Host"} for p in kwargs["json"]],
        )
        replicator = _authed_replicator(batch_size=10, confirm_batches=True)
        payloads = [{"name": "OBJ_A", "type": "Host", "value": "10.1.1.1"}]

        with patch("builtins.input", side_effect=AssertionError("input() must not be called")):
            replicator.post_objects_bulk(
                "/api/fmc_config/v1/domain/domain-abc/object/hosts", payloads, "Network Objects")

        self.assertEqual(mock_post.call_count, 1)


class TestApplyPushBatches(unittest.TestCase):
    """Coverage for FMCReplicator.apply_push_batches() -- the pre-push-approval, resumable replay
    engine migrate_plan.py's frozen plan is actually applied through (via migrate_apply.py and
    migrate_wizard.py). Unlike post_objects_bulk()'s confirm_batches path (see TestPerBatchApproval
    above), approval for a batch is always asked BEFORE it is sent, never after.
    """

    @patch("replicate_config.requests.post")
    def test_placeholder_uuid_resolved_across_batches(self, mock_post):
        """A later batch's wire payload can reference an earlier batch's not-yet-created object
        via a "pending-uuid-<name>" placeholder (see _resolve_placeholders()) -- once the earlier
        batch is actually pushed and its real UUID is known, the later batch's payload must be
        resolved to that real UUID before it is sent, never the raw placeholder string.
        """
        responses = [
            _mock_response(status_code=201, json_data=[
                {"id": "real-uuid-host1", "name": "DTA_HOST1", "type": "Host"}]),
            _mock_response(status_code=201, json_data=[
                {"id": "real-uuid-grp1", "name": "DTA_GRP1", "type": "NetworkGroup"}]),
        ]
        mock_post.side_effect = lambda url, **kwargs: responses.pop(0)

        push_batches = [
            {
                "batch_index": 0, "category": "Network Objects",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
                "wire_batch": [{"name": "DTA_HOST1", "type": "Host", "value": "10.1.1.1"}],
                "orig_names": ["HOST1"], "preview": ["[Host] HOST1 -> DTA_HOST1"],
                "lock_policy_uuid": None, "lock_policy_type": None,
            },
            {
                "batch_index": 1, "category": "Network Groups",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/networkgroups",
                "wire_batch": [{"name": "DTA_GRP1", "type": "NetworkGroup",
                                 "objects": [{"id": "pending-uuid-DTA_HOST1", "type": "Host"}]}],
                "orig_names": ["GRP1"], "preview": ["[NetworkGroup] GRP1 -> DTA_GRP1"],
                "lock_policy_uuid": None, "lock_policy_type": None,
            },
        ]

        replicator = _authed_replicator()
        with patch("builtins.input", return_value="yes"):
            result = replicator.apply_push_batches(push_batches)

        self.assertEqual(result["status"], "COMPLETED")
        second_call_payload = mock_post.call_args_list[1].kwargs["json"]
        self.assertEqual(second_call_payload[0]["objects"][0]["id"], "real-uuid-host1",
                          "the forward-reference placeholder must be resolved to the real UUID")

    @patch("replicate_config.requests.post")
    def test_reject_a_batch_stops_the_entire_run_including_later_batches(self, mock_post):
        mock_post.side_effect = lambda url, **kwargs: _mock_response(
            status_code=201,
            json_data=[{"name": p["name"], "id": f"uuid-{p['name']}", "type": "Host"} for p in kwargs["json"]],
        )
        push_batches = [
            {
                "batch_index": i, "category": "Network Objects",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
                "wire_batch": [{"name": f"DTA_OBJ_{i}", "type": "Host", "value": f"10.0.0.{i}"}],
                "orig_names": [f"OBJ_{i}"], "preview": [f"[Host] OBJ_{i} -> DTA_OBJ_{i}"],
                "lock_policy_uuid": None, "lock_policy_type": None,
            }
            for i in range(3)
        ]
        replicator = _authed_replicator()
        answers = iter(["yes", "no"])  # approve batch 0, REJECT batch 1 -- batch 2 must never be asked
        with patch("builtins.input", side_effect=lambda *_: next(answers)):
            result = replicator.apply_push_batches(push_batches)

        self.assertEqual(result["status"], "STOPPED_BY_OPERATOR")
        self.assertEqual(mock_post.call_count, 1, "only the approved batch should have been sent")
        statuses = [b["status"] for b in result["batches"]]
        self.assertEqual(statuses, ["PUSHED", "REJECTED", "NOT_ATTEMPTED"])

    @patch("replicate_config.requests.post")
    def test_resume_skips_already_pushed_batch_without_recontacting_fmc(self, mock_post):
        mock_post.side_effect = lambda url, **kwargs: _mock_response(
            status_code=201,
            json_data=[{"name": p["name"], "id": f"uuid-{p['name']}", "type": "Host"} for p in kwargs["json"]],
        )
        push_batches = [
            {
                "batch_index": 0, "category": "Network Objects",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
                "wire_batch": [{"name": "DTA_OBJ_A", "type": "Host", "value": "10.0.0.1"}],
                "orig_names": ["OBJ_A"], "preview": ["[Host] OBJ_A -> DTA_OBJ_A"],
                "lock_policy_uuid": None, "lock_policy_type": None,
            },
            {
                "batch_index": 1, "category": "Network Objects",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
                "wire_batch": [{"name": "DTA_OBJ_B", "type": "Host", "value": "10.0.0.2"}],
                "orig_names": ["OBJ_B"], "preview": ["[Host] OBJ_B -> DTA_OBJ_B"],
                "lock_policy_uuid": None, "lock_policy_type": None,
            },
        ]
        resume_state = {"batches": {
            "0": {"batch_index": 0, "category": "Network Objects", "status": "PUSHED",
                  "orig_names": ["OBJ_A"],
                  "created": [{"orig_name": "OBJ_A", "fmc_name": "DTA_OBJ_A", "uuid": "prior-real-uuid"}]}
        }}

        replicator = _authed_replicator()
        with patch("builtins.input", return_value="yes"):
            result = replicator.apply_push_batches(push_batches, resume_state=resume_state)

        self.assertEqual(result["status"], "COMPLETED")
        # Exactly one live POST -- for batch 1 only. Batch 0 must NOT be recontacted.
        self.assertEqual(mock_post.call_count, 1)
        sent_payload = mock_post.call_args_list[0].kwargs["json"]
        self.assertEqual(sent_payload[0]["name"], "DTA_OBJ_B")
        self.assertEqual(result["batches"][0]["status"], "PUSHED")
        self.assertEqual(result["batches"][0]["created"][0]["uuid"], "prior-real-uuid")

    @patch("replicate_config.requests.post")
    def test_persist_fn_called_after_every_batch(self, mock_post):
        mock_post.side_effect = lambda url, **kwargs: _mock_response(
            status_code=201,
            json_data=[{"name": p["name"], "id": f"uuid-{p['name']}", "type": "Host"} for p in kwargs["json"]],
        )
        push_batches = [
            {
                "batch_index": i, "category": "Network Objects",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
                "wire_batch": [{"name": f"DTA_OBJ_{i}", "type": "Host", "value": f"10.0.0.{i}"}],
                "orig_names": [f"OBJ_{i}"], "preview": [f"[Host] OBJ_{i} -> DTA_OBJ_{i}"],
                "lock_policy_uuid": None, "lock_policy_type": None,
            }
            for i in range(2)
        ]
        persisted = []
        replicator = _authed_replicator()
        with patch("builtins.input", return_value="yes"):
            replicator.apply_push_batches(push_batches, persist_fn=persisted.append)

        self.assertEqual(len(persisted), 2)
        self.assertEqual(persisted[0]["status"], "PUSHED")
        self.assertEqual(persisted[1]["status"], "PUSHED")

    @patch("replicate_config.requests.post")
    def test_nat_batch_locks_and_unlocks_only_the_batches_that_declare_a_policy(self, mock_post):
        """lock_policy_uuid/lock_policy_type on a batch must scope a policy lock/unlock around
        JUST that batch's send -- an object-category batch with no lock_policy_uuid must never
        trigger a lock at all.
        """
        mock_post.side_effect = lambda url, **kwargs: _mock_response(
            status_code=201,
            json_data=[{"id": "nat-rule-uuid-1", "type": "FTDManualNatRule"}] if "manualnatrules" in url
            else [{"name": p["name"], "id": f"uuid-{p['name']}", "type": "Host"} for p in kwargs["json"]],
        )
        push_batches = [
            {
                "batch_index": 0, "category": "Network Objects",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
                "wire_batch": [{"name": "DTA_OBJ_A", "type": "Host", "value": "10.0.0.1"}],
                "orig_names": ["OBJ_A"], "preview": ["[Host] OBJ_A -> DTA_OBJ_A"],
                "lock_policy_uuid": None, "lock_policy_type": None,
            },
            {
                "batch_index": 1, "category": "NAT Rules",
                "path": "/api/fmc_config/v1/domain/domain-abc/policy/ftdnatpolicies/nat-uuid-1/manualnatrules",
                "wire_batch": [{"type": "FTDManualNatRule", "natType": "STATIC", "enabled": True}],
                "orig_names": [None], "preview": ["[FTDManualNatRule] NAT Rules rule"],
                "lock_policy_uuid": "nat-uuid-1", "lock_policy_type": "FTDNatPolicy",
            },
        ]

        replicator = _authed_replicator()
        with patch.object(FMCReplicator, "lock_policy", return_value=True) as mock_lock, \
             patch.object(FMCReplicator, "unlock_policy", return_value=True) as mock_unlock, \
             patch("builtins.input", return_value="yes"):
            result = replicator.apply_push_batches(push_batches)

        self.assertEqual(result["status"], "COMPLETED")
        mock_lock.assert_called_once_with("nat-uuid-1", "FTDNatPolicy")
        mock_unlock.assert_called_once_with("nat-uuid-1", "FTDNatPolicy")

    @patch("replicate_config.requests.post")
    def test_fmc_failure_stops_the_run_and_marks_it_failed(self, mock_post):
        mock_post.return_value = _mock_response(status_code=500, text="Internal Server Error")
        push_batches = [
            {
                "batch_index": 0, "category": "Network Objects",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
                "wire_batch": [{"name": "DTA_OBJ_A", "type": "Host", "value": "10.0.0.1"}],
                "orig_names": ["OBJ_A"], "preview": ["[Host] OBJ_A -> DTA_OBJ_A"],
                "lock_policy_uuid": None, "lock_policy_type": None,
            },
        ]
        replicator = _authed_replicator()
        with patch("builtins.input", return_value="yes"):
            result = replicator.apply_push_batches(push_batches)

        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["batches"][0]["status"], "FAILED")
        self.assertTrue(replicator.apply_aborted)

    @patch("replicate_config.requests.post")
    def test_batch_json_preview_file_written_before_approval(self, mock_post):
        mock_post.side_effect = lambda url, **kwargs: _mock_response(
            status_code=201,
            json_data=[{"name": p["name"], "id": f"uuid-{p['name']}", "type": "Host"} for p in kwargs["json"]],
        )
        push_batches = [
            {
                "batch_index": 0, "category": "Network Objects",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
                "wire_batch": [{"name": "DTA_OBJ_A", "type": "Host", "value": "10.0.0.1"}],
                "orig_names": ["OBJ_A"], "preview": ["[Host] OBJ_A -> DTA_OBJ_A"],
                "lock_policy_uuid": None, "lock_policy_type": None,
            },
        ]
        replicator = _authed_replicator()
        seen_before_approval = {}

        def fake_input(prompt):
            # At the moment the approval prompt is shown, the batch must NOT have been sent yet.
            seen_before_approval["post_call_count"] = mock_post.call_count
            expected_path = os.path.join("output", FMCReplicator._batch_json_filename(push_batches[0]))
            seen_before_approval["file_exists"] = os.path.isfile(expected_path)
            return "yes"

        with patch("builtins.input", side_effect=fake_input):
            replicator.apply_push_batches(push_batches)

        self.assertEqual(seen_before_approval["post_call_count"], 0,
                          "the batch must not be sent before the operator approves it")
        self.assertTrue(seen_before_approval["file_exists"],
                         "the full JSON payload must be written to disk before approval is asked")


if __name__ == "__main__":
    unittest.main()
