#!/usr/bin/env python3
"""Regression test for a live-FMC bug found during a customer migration: a resumed
standalone-script run silently skipped 95 of 687 network objects because
post_objects_bulk()'s fast-resume path trusted a state file's "batch index N was PUSHED"
record purely by index, with no check that batch N still referred to the same items.

Reproduced mechanism: run 1 pushes batches computed from payload list A and records them PUSHED
by index. Before run 2, classify_objects() (called upstream of post_objects_bulk(), in every
real step*.py script) removes some already-created items from the front of the list, so run 2's
payload list B is smaller and REINDEXED FROM 0 -- batch index 0 in B is a completely different
set of items than batch index 0 was in A. The old code would see "index 0: PUSHED" in the state
file and skip run 2's batch 0 without ever sending it. The fix (_compute_batch_signature() in
fmc_toolkit.py) makes the fast-skip path verify the batch's actual content before trusting a
PUSHED record, not just its index.
"""
import os
import sys
import time
import unittest
from unittest.mock import patch, MagicMock

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "scripts"))

import fmc_toolkit as fmc  # noqa: E402


def _mock_response(status_code=201, json_data=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_data if json_data is not None else []
    resp.text = ""
    return resp


def _make_toolkit():
    tk = fmc.FMCToolkit(host="fmc.example.com", username="admin", password="s3cr3t",
                         dry_run=False, confirm_batches=False, batch_size=10)
    tk.token = "tok-123"
    tk.headers = {"X-auth-access-token": "tok-123"}
    tk.token_time = time.time()
    tk.domain_uuid = "domain-abc"
    return tk


def _host_payload(n):
    return {"name": f"OBJ_{n}", "type": "Host", "value": f"10.0.0.{n}",
            "description": "Replicated from source configuration"}


class TestResumeBatchSignatureFix(unittest.TestCase):
    def test_batch_signature_stable_for_identical_content_regardless_of_order(self):
        batch_a = [_host_payload(1), _host_payload(2)]
        batch_b = [_host_payload(2), _host_payload(1)]  # same items, different order
        self.assertEqual(fmc._compute_batch_signature(batch_a),
                          fmc._compute_batch_signature(batch_b))

    def test_batch_signature_differs_for_different_content(self):
        batch_a = [_host_payload(1), _host_payload(2)]
        batch_b = [_host_payload(1), _host_payload(3)]
        self.assertNotEqual(fmc._compute_batch_signature(batch_a),
                             fmc._compute_batch_signature(batch_b))

    @patch("fmc_toolkit.requests.post")
    def test_reindexed_batch_after_partial_dedup_is_not_falsely_skipped(self, mock_post):
        """The exact live scenario: run 1 pushes 30 items (3 batches of 10). Run 2's upstream
        classify_objects() has already removed the first 10 (now recognized as existing on FMC),
        leaving 20 items that re-batch into 2 batches, indices 0-1 -- a DIFFERENT set of items
        than occupied those same indices in run 1. Batch 0 in run 2 must actually be sent, not
        silently skipped just because index 0 was PUSHED in run 1.
        """
        state = {"schema_version": 1, "batches": {}}
        persist_fn = lambda record: state.setdefault("batches", {}).__setitem__(  # noqa: E731
            str(record["batch_index"]), record)

        def _fake_create(url, headers=None, verify=None, json=None, timeout=None):
            return _mock_response(201, [{**item, "id": f"uuid-{item['name']}"} for item in json])
        mock_post.side_effect = _fake_create

        # ---- run 1: push all 30 items (items 1-30), 3 batches ----
        toolkit1 = _make_toolkit()
        payloads_run1 = [_host_payload(n) for n in range(1, 31)]
        toolkit1.post_objects_bulk("/api/fmc_config/v1/domain/domain-abc/object/hosts",
                                    payloads_run1, "Network Objects",
                                    resume_state=state, persist_fn=persist_fn)
        self.assertFalse(toolkit1.apply_aborted)
        self.assertEqual(len(state["batches"]), 3)
        for b in state["batches"].values():
            self.assertEqual(b["status"], "PUSHED")
            self.assertIn("batch_signature", b)

        # ---- run 2: items 1-10 are now "already on FMC" (removed by the caller's own upstream
        # classify_objects(), exactly like every real step*.py script does) -- only items 11-30
        # remain, re-batched from index 0. ----
        mock_post.reset_mock()
        mock_post.side_effect = _fake_create
        toolkit2 = _make_toolkit()
        payloads_run2 = [_host_payload(n) for n in range(11, 31)]  # 20 items, 2 batches
        toolkit2.post_objects_bulk("/api/fmc_config/v1/domain/domain-abc/object/hosts",
                                    payloads_run2, "Network Objects",
                                    resume_state=state, persist_fn=persist_fn)

        # The bug: mock_post would never be called at all (both "run 2" batches wrongly matched
        # stale PUSHED records from run 1's unrelated items 1-10/11-20 at the same indices).
        self.assertEqual(mock_post.call_count, 2,
                          "run 2's reindexed batches must actually be sent, not falsely "
                          "skipped via a stale index-only match")
        created_names = {e["name"] for e in toolkit2.log_summary["Network Objects"]
                          if e["status"] == "CREATED"}
        self.assertEqual(created_names, {f"OBJ_{n}" for n in range(11, 31)},
                          "every item in run 2's actual payload list must be recorded created")

    @patch("fmc_toolkit.requests.post")
    def test_genuinely_matching_batch_is_still_fast_skipped(self, mock_post):
        """Sanity check the fix doesn't regress the legitimate fast-resume case: re-running with
        the EXACT SAME payload list must still skip already-pushed batches with no FMC contact."""
        state = {"schema_version": 1, "batches": {}}
        persist_fn = lambda record: state.setdefault("batches", {}).__setitem__(  # noqa: E731
            str(record["batch_index"]), record)

        def _fake_create(url, headers=None, verify=None, json=None, timeout=None):
            return _mock_response(201, [{**item, "id": f"uuid-{item['name']}"} for item in json])
        mock_post.side_effect = _fake_create

        payloads = [_host_payload(n) for n in range(1, 11)]  # 1 batch
        toolkit1 = _make_toolkit()
        toolkit1.post_objects_bulk("/api/fmc_config/v1/domain/domain-abc/object/hosts",
                                    payloads, "Network Objects",
                                    resume_state=state, persist_fn=persist_fn)
        self.assertEqual(mock_post.call_count, 1)

        mock_post.reset_mock()
        toolkit2 = _make_toolkit()
        toolkit2.post_objects_bulk("/api/fmc_config/v1/domain/domain-abc/object/hosts",
                                    payloads, "Network Objects",  # identical list
                                    resume_state=state, persist_fn=persist_fn)
        mock_post.assert_not_called()
        created_names = {e["name"] for e in toolkit2.log_summary["Network Objects"]
                          if e["status"] == "CREATED"}
        self.assertEqual(created_names, {f"OBJ_{n}" for n in range(1, 11)})


if __name__ == "__main__":
    unittest.main()
