#!/usr/bin/env python3
"""End-to-end (mocked) tests for the two-step plan/apply migration workflow
(migrate_plan.py + migrate_apply.py).

migrate_plan.py must be entirely read-only against the FMC (real GETs, but the auth POST is the
only POST it should ever make -- no object/rule creation), and must write out a plan file that
captures exactly what was computed, including a snapshot used later for drift detection.

migrate_apply.py must re-verify that snapshot against the FMC's CURRENT state before pushing
anything for real, and refuse to apply a plan whose relevant FMC state has drifted unless --force
is given.
"""
import sys
import os
import glob
import json
import tempfile
import unittest
from unittest.mock import patch, MagicMock

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "scripts"))

import migrate_plan
import migrate_apply


CLEAN_CONFIG = """
object network OBJ_A
 host 10.1.1.1
object network OBJ_B
 host 10.1.1.2
nat (INSIDE,OUTSIDE) source static OBJ_A OBJ_A destination static OBJ_B OBJ_B
"""

SAME_NAME_CONFIG = """
object network DMZ_WEB01
 host 10.1.1.5
nat (INSIDE,OUTSIDE) source static DMZ_WEB01 DMZ_WEB01
"""


def _mock_response(status_code=200, json_data=None, headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = json_data if json_data is not None else {}
    return resp


def _auth_response():
    return _mock_response(
        status_code=200,
        headers={
            "X-auth-access-token": "tok-123",
            "X-auth-refresh-token": "refresh-123",
            "DOMAIN_UUID": "domain-abc",
        },
    )


def _write_temp_config(text):
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
    f.write(text)
    f.close()
    return f.name


def _latest_plan_json():
    files = sorted(glob.glob("output/migration_plan_*.json"), key=os.path.getmtime)
    return files[-1]


class TestMigratePlanIsReadOnly(unittest.TestCase):

    def test_plan_writes_json_with_no_writes_to_fmc(self):
        source_path = _write_temp_config(CLEAN_CONFIG)
        self.addCleanup(os.unlink, source_path)
        auth = _auth_response()

        def get_side_effect(url, **kwargs):
            return _mock_response(json_data={"items": []})

        answers = iter([
            "fmc.lab.local", "labadmin", "n",  # host, user, self-signed?
            # no device prompt (0 devices), no zone prompt (0 zones)
            "", "",  # NAT policy pick (skip), ACP pick (skip)
        ])

        with patch("replicate_config.requests.post", return_value=auth) as mock_post, \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_wizard.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)):

            sys.argv = ["migrate_plan.py", "--source", source_path]
            migrate_plan.main()

        # The ONLY POST that should ever happen during planning is the auth call -- no object or
        # rule creation, since migrate_plan.py must be entirely read-only.
        for call in mock_post.call_args_list:
            self.assertTrue(str(call.args[0]).endswith("/auth/generatetoken"),
                             f"Unexpected POST during planning: {call.args[0]}")

        # Note: files under output/ are NOT cleaned up here -- this project's output/ directory
        # is a persistent, non-deletable mount in this environment (matches how every other
        # push_to_fmc-driven test in this suite already leaves its migration_report_*.txt behind).
        plan_path = _latest_plan_json()
        with open(plan_path) as f:
            plan = json.load(f)

        self.assertEqual(plan["fmc_host"], "fmc.lab.local")
        self.assertIn("OBJ_A", plan["parsed_data"]["network_objects"])
        self.assertIn("OBJ_B", plan["parsed_data"]["network_objects"])
        self.assertEqual(plan["name_collisions"], [])
        self.assertIn("plan_report_path", plan)
        self.assertTrue(os.path.isfile(plan["plan_report_path"]))

    def test_plan_detects_same_name_different_value_and_still_writes_nothing(self):
        source_path = _write_temp_config(SAME_NAME_CONFIG)
        self.addCleanup(os.unlink, source_path)
        auth = _auth_response()

        def get_side_effect(url, **kwargs):
            if "object/hosts" in url:
                # FMC already has a "DMZ_WEB01" host object -- but a DIFFERENT IP than the ASA
                # source config's "DMZ_WEB01".
                return _mock_response(json_data={"items": [
                    {"name": "DMZ_WEB01", "id": "existing-uuid", "value": "10.9.9.9"}
                ]})
            return _mock_response(json_data={"items": []})

        answers = iter([
            "fmc.lab.local", "labadmin", "n",
            "", "",
        ])

        with patch("replicate_config.requests.post", return_value=auth) as mock_post, \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_wizard.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)):

            sys.argv = ["migrate_plan.py", "--source", source_path]
            migrate_plan.main()

        for call in mock_post.call_args_list:
            self.assertTrue(str(call.args[0]).endswith("/auth/generatetoken"))

        plan_path = _latest_plan_json()
        with open(plan_path) as f:
            plan = json.load(f)

        self.assertEqual(len(plan["name_collisions"]), 1)
        original, new_name, section, reason = plan["name_collisions"][0]
        self.assertEqual(original, "DMZ_WEB01")
        self.assertEqual(new_name, "DMZ_WEB01_2")
        self.assertEqual(reason, "value_mismatch")
        # The renamed object must be the one actually present in the plan's frozen parsed_data.
        self.assertIn("DMZ_WEB01_2", plan["parsed_data"]["network_objects"])
        # And the snapshot used for drift detection must have recorded the FMC's value at plan time.
        self.assertEqual(
            plan["existing_object_signatures_snapshot"]["DMZ_WEB01"]["signature"], "Host:10.9.9.9")


def _minimal_plan(tmp_snapshot_sig="Host:10.9.9.9"):
    """A hand-built plan dict matching write_plan_json()'s schema, for testing migrate_apply.py
    in isolation from migrate_plan.py's own generation logic (covered separately above).

    "push_batches" is the exact, frozen, ready-to-push batch list migrate_apply.py's
    apply_push_batches() replays -- see FMCReplicator.planned_batches / post_objects_bulk()'s
    plan_mode recording. Hand-built here to mirror exactly what a real plan_mode run would have
    computed for the single DMZ_WEB01_2 host object below.
    """
    return {
        "schema_version": 1,
        "created_at": "2026-08-11T12:00:00",
        "source_path": "/tmp/whatever.txt",
        "fmc_host": "fmc.lab.local",
        "domain_uuid": "domain-abc",
        "device": None,
        "zone_map": {},
        "target_nat_policy_uuid": None,
        "target_acp_uuid": None,
        "batch_size": 10,
        "parsed_data": {
            "network_objects": {"DMZ_WEB01_2": {"type": "host", "value": "10.1.1.5"}},
            "object_groups": {}, "service_objects": {}, "service_groups": {},
            "twice_nat": [], "object_nat": [], "acls": {}, "crypto_maps": {}, "routes": [],
        },
        "rename_map": {"DMZ_WEB01": "DMZ_WEB01_2"},
        "name_collisions": [["DMZ_WEB01", "DMZ_WEB01_2", "network_objects", "value_mismatch"]],
        "name_collision_nat_refs": {},
        "name_collision_fmc_refs": {},
        "existing_object_signatures_snapshot": {
            "DMZ_WEB01": {"signature": tmp_snapshot_sig, "uuid": "existing-uuid"},
            "DMZ_WEB01_2": {"signature": None, "uuid": None},
        },
        "plan_report_path": "output/does_not_matter.txt",
        "push_batches": [
            {
                "batch_index": 0,
                "category": "Network Objects",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
                "wire_batch": [{
                    "name": "DTA_DMZ_WEB01_2", "type": "Host", "value": "10.1.1.5",
                    "description": "Deployed_Through_API",
                }],
                "orig_names": ["DMZ_WEB01_2"],
                "preview": ["[Host] DMZ_WEB01_2  ->  DTA_DMZ_WEB01_2"],
                "lock_policy_uuid": None,
                "lock_policy_type": None,
            },
        ],
    }


def _two_batch_plan():
    """A hand-built plan with TWO independent single-item batches (no drift -- empty snapshot),
    used to exercise reject-then-resume: batch 0 approved and pushed, batch 1 rejected, then a
    second migrate_apply.py run against the same plan file must skip batch 0 entirely (no new FMC
    contact for it) and retry only batch 1.
    """
    return {
        "schema_version": 1,
        "created_at": "2026-08-11T12:00:00",
        "source_path": "/tmp/whatever2.txt",
        "fmc_host": "fmc.lab.local",
        "domain_uuid": "domain-abc",
        "device": None,
        "zone_map": {},
        "target_nat_policy_uuid": None,
        "target_acp_uuid": None,
        "batch_size": 1,
        "parsed_data": {
            "network_objects": {
                "OBJ_A": {"type": "host", "value": "10.1.1.1"},
                "OBJ_B": {"type": "host", "value": "10.1.1.2"},
            },
            "object_groups": {}, "service_objects": {}, "service_groups": {},
            "twice_nat": [], "object_nat": [], "acls": {}, "crypto_maps": {}, "routes": [],
        },
        "rename_map": {},
        "name_collisions": [],
        "name_collision_nat_refs": {},
        "name_collision_fmc_refs": {},
        "existing_object_signatures_snapshot": {},
        "plan_report_path": "output/does_not_matter.txt",
        "push_batches": [
            {
                "batch_index": 0,
                "category": "Network Objects",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
                "wire_batch": [{
                    "name": "DTA_OBJ_A", "type": "Host", "value": "10.1.1.1",
                    "description": "Deployed_Through_API",
                }],
                "orig_names": ["OBJ_A"],
                "preview": ["[Host] OBJ_A  ->  DTA_OBJ_A"],
                "lock_policy_uuid": None,
                "lock_policy_type": None,
            },
            {
                "batch_index": 1,
                "category": "Network Objects",
                "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
                "wire_batch": [{
                    "name": "DTA_OBJ_B", "type": "Host", "value": "10.1.1.2",
                    "description": "Deployed_Through_API",
                }],
                "orig_names": ["OBJ_B"],
                "preview": ["[Host] OBJ_B  ->  DTA_OBJ_B"],
                "lock_policy_uuid": None,
                "lock_policy_type": None,
            },
        ],
    }


class TestMigrateApplyDriftDetection(unittest.TestCase):

    def _write_plan_file(self, plan):
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
        json.dump(plan, f)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_apply_pushes_planned_names_when_no_drift(self):
        plan = _minimal_plan()
        plan_path = self._write_plan_file(plan)
        auth = _auth_response()

        def get_side_effect(url, **kwargs):
            if "object/hosts" in url:
                # Same value as when the plan was made -- no drift.
                return _mock_response(json_data={"items": [
                    {"name": "DMZ_WEB01", "id": "existing-uuid", "value": "10.9.9.9"}
                ]})
            return _mock_response(json_data={"items": []})

        def post_side_effect(url, **kwargs):
            if str(url).endswith("/auth/generatetoken"):
                return auth
            if "object/hosts" in url:
                payload = kwargs.get("json", [])
                created = [{"name": p["name"], "id": f"new-uuid-{p['name']}", "type": "Host"} for p in payload]
                return _mock_response(status_code=201, json_data=created)
            return _mock_response(status_code=201, json_data=[])

        answers = iter([
            "fmc.lab.local", "labadmin", "n",  # connect
            "y",     # final confirmation ("begin reviewing/pushing...")
            "yes",   # per-batch approval (batch 1/1) -- must be sent BEFORE the FMC ever sees it
            "n",     # deploy now?
        ])

        with patch("replicate_config.requests.post", side_effect=post_side_effect) as mock_post, \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_apply.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)):

            sys.argv = ["migrate_apply.py", "--plan", plan_path]
            migrate_apply.main()

        create_calls = [c for c in mock_post.call_args_list if "object/hosts" in str(c.args[0])]
        self.assertEqual(len(create_calls), 1)
        created_payload = create_calls[0].kwargs["json"]
        # The wire name carries the mandatory DTA_ prefix (company policy -- see
        # FMCReplicator._assign_dta_name()); this IS "the approved name" now -- and it's the exact
        # frozen payload from the plan's push_batches, not recomputed at apply time.
        self.assertEqual(created_payload[0]["name"], "DTA_DMZ_WEB01_2")
        self.assertEqual(created_payload[0]["description"], "Deployed_Through_API")

        # The resumable apply-state file must record this batch as PUSHED with the real UUID.
        state_path = migrate_apply.apply_state_path_for_plan(plan_path)
        self.addCleanup(lambda: os.path.isfile(state_path) and os.unlink(state_path))
        with open(state_path) as f:
            state = json.load(f)
        self.assertEqual(state["batches"]["0"]["status"], "PUSHED")
        self.assertEqual(state["batches"]["0"]["created"][0]["fmc_name"], "DTA_DMZ_WEB01_2")

    def test_apply_aborts_on_drift_without_force(self):
        plan = _minimal_plan()
        plan_path = self._write_plan_file(plan)
        auth = _auth_response()

        def get_side_effect(url, **kwargs):
            if "object/hosts" in url:
                # DIFFERENT value than when the plan was made -- drift!
                return _mock_response(json_data={"items": [
                    {"name": "DMZ_WEB01", "id": "existing-uuid", "value": "10.7.7.7"}
                ]})
            return _mock_response(json_data={"items": []})

        answers = iter(["fmc.lab.local", "labadmin", "n"])

        with patch("replicate_config.requests.post", return_value=auth) as mock_post, \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_apply.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)):

            sys.argv = ["migrate_apply.py", "--plan", plan_path]
            with self.assertRaises(SystemExit) as cm:
                migrate_apply.main()
            self.assertEqual(cm.exception.code, 1)

        # No object should ever have been created -- only the auth POST happened.
        for call in mock_post.call_args_list:
            self.assertTrue(str(call.args[0]).endswith("/auth/generatetoken"))

    def test_apply_proceeds_with_force_despite_drift(self):
        plan = _minimal_plan()
        plan_path = self._write_plan_file(plan)
        auth = _auth_response()

        def get_side_effect(url, **kwargs):
            if "object/hosts" in url:
                return _mock_response(json_data={"items": [
                    {"name": "DMZ_WEB01", "id": "existing-uuid", "value": "10.7.7.7"}
                ]})
            return _mock_response(json_data={"items": []})

        def post_side_effect(url, **kwargs):
            if str(url).endswith("/auth/generatetoken"):
                return auth
            if "object/hosts" in url:
                payload = kwargs.get("json", [])
                created = [{"name": p["name"], "id": f"new-uuid-{p['name']}", "type": "Host"} for p in payload]
                return _mock_response(status_code=201, json_data=created)
            return _mock_response(status_code=201, json_data=[])

        answers = iter([
            "fmc.lab.local", "labadmin", "n",
            "yes",  # per-batch approval -- --yes only skips the top-level confirmation, never this
            "n",    # deploy now?
        ])

        with patch("replicate_config.requests.post", side_effect=post_side_effect) as mock_post, \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_apply.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)):

            sys.argv = ["migrate_apply.py", "--plan", plan_path, "--force", "--yes"]
            migrate_apply.main()

        create_calls = [c for c in mock_post.call_args_list if "object/hosts" in str(c.args[0])]
        self.assertEqual(len(create_calls), 1)
        state_path = migrate_apply.apply_state_path_for_plan(plan_path)
        self.addCleanup(lambda: os.path.isfile(state_path) and os.unlink(state_path))

    def test_apply_warns_on_fmc_host_mismatch(self):
        plan = _minimal_plan()
        plan_path = self._write_plan_file(plan)
        auth = _auth_response()

        def get_side_effect(url, **kwargs):
            return _mock_response(json_data={"items": []})

        answers = iter([
            "different-fmc.lab.local", "labadmin", "n",  # connects to a DIFFERENT host than the plan
            "n",  # decline "continue anyway?" after the host-mismatch warning
        ])

        with patch("replicate_config.requests.post", return_value=auth), \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_apply.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)):

            sys.argv = ["migrate_apply.py", "--plan", plan_path]
            with self.assertRaises(SystemExit) as cm:
                migrate_apply.main()
            self.assertEqual(cm.exception.code, 1)

    def test_batch_size_default_matches_replicate_config_policy_cap(self):
        # migrate_apply.py no longer has its own --batch-size flag -- batch size is decided once,
        # at plan time (see TestMigratePlanBatchSize below), and frozen into push_batches.
        # migrate_apply.py just replays whatever batching the plan already computed.
        parser_defaults = migrate_apply.replicate_config.MAX_BATCH_SIZE
        self.assertEqual(parser_defaults, 10)

    def test_apply_refuses_a_plan_with_no_push_batches_key(self):
        # A plan file written by an OLDER migrate_plan.py (before push_batches existed) must be
        # rejected with a clear message, not crash deep inside apply_push_batches().
        plan = _minimal_plan()
        del plan["push_batches"]
        plan_path = self._write_plan_file(plan)

        sys.argv = ["migrate_apply.py", "--plan", plan_path]
        with self.assertRaises(SystemExit) as cm:
            migrate_apply.main()
        self.assertEqual(cm.exception.code, 1)

    def test_apply_with_nothing_to_push_exits_cleanly(self):
        plan = _minimal_plan()
        plan["push_batches"] = []
        plan_path = self._write_plan_file(plan)

        sys.argv = ["migrate_apply.py", "--plan", plan_path]
        with self.assertRaises(SystemExit) as cm:
            migrate_apply.main()
        self.assertEqual(cm.exception.code, 0)


class TestMigrateApplyResume(unittest.TestCase):
    """Coverage for the resumable apply-state engine (FMCReplicator.apply_push_batches() +
    migrate_apply.py's state-file plumbing): rejecting a batch must stop the entire run right
    there, record exactly what happened in a resumable state file, and a later re-run against the
    SAME plan file must resume from exactly that point -- skipping the already-pushed batch
    entirely (no FMC contact for it) and retrying only the one that was stopped at.
    """

    def _write_plan_file(self, plan):
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, dir="output")
        json.dump(plan, f)
        f.close()
        self.addCleanup(os.unlink, f.name)
        state_path = migrate_apply.apply_state_path_for_plan(f.name)
        self.addCleanup(lambda: os.path.isfile(state_path) and os.unlink(state_path))
        return f.name, state_path

    def test_reject_second_batch_then_rerun_resumes_without_recontacting_fmc_for_first(self):
        plan = _two_batch_plan()
        plan_path, state_path = self._write_plan_file(plan)
        auth = _auth_response()

        def get_side_effect(url, **kwargs):
            return _mock_response(json_data={"items": []})

        def post_side_effect(url, **kwargs):
            if str(url).endswith("/auth/generatetoken"):
                return auth
            payload = kwargs.get("json", [])
            created = [{"name": p["name"], "id": f"new-uuid-{p['name']}", "type": "Host"} for p in payload]
            return _mock_response(status_code=201, json_data=created)

        # --- First run: approve batch 1, REJECT batch 2 -- must stop the whole run right there.
        answers = iter([
            "fmc.lab.local", "labadmin", "n",  # connect
            "y",     # final confirmation
            "yes",   # approve batch 1/2 (OBJ_A)
            "no",    # REJECT batch 2/2 (OBJ_B) -- stops the entire run
            "n",     # deploy now?
        ])
        with patch("replicate_config.requests.post", side_effect=post_side_effect) as mock_post, \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_apply.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)):

            sys.argv = ["migrate_apply.py", "--plan", plan_path]
            migrate_apply.main()

        create_calls = [c for c in mock_post.call_args_list if "object/hosts" in str(c.args[0])]
        self.assertEqual(len(create_calls), 1, "only the approved batch should have been sent")
        self.assertEqual(create_calls[0].kwargs["json"][0]["name"], "DTA_OBJ_A")

        self.assertTrue(os.path.isfile(state_path))
        with open(state_path) as f:
            state = json.load(f)
        self.assertEqual(state["batches"]["0"]["status"], "PUSHED")
        self.assertEqual(state["batches"]["1"]["status"], "REJECTED")

        # --- Second run (resume): batch 0 must be skipped -- no NEW FMC contact for it -- and
        # batch 1 (previously rejected) must be shown again and, once approved, actually sent.
        answers2 = iter([
            "fmc.lab.local", "labadmin", "n",  # connect (a fresh connection each run)
            "y",     # final confirmation
            "yes",   # approve the one remaining batch (OBJ_B)
            "n",     # deploy now?
        ])
        with patch("replicate_config.requests.post", side_effect=post_side_effect) as mock_post2, \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_apply.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers2)):

            sys.argv = ["migrate_apply.py", "--plan", plan_path]
            migrate_apply.main()

        create_calls2 = [c for c in mock_post2.call_args_list if "object/hosts" in str(c.args[0])]
        self.assertEqual(len(create_calls2), 1,
                          "only the previously-rejected batch should be (re)sent -- the "
                          "already-pushed batch must NOT be recreated")
        self.assertEqual(create_calls2[0].kwargs["json"][0]["name"], "DTA_OBJ_B")

        with open(state_path) as f:
            state2 = json.load(f)
        self.assertEqual(state2["batches"]["0"]["status"], "PUSHED")
        self.assertEqual(state2["batches"]["1"]["status"], "PUSHED")

    def test_state_file_from_a_different_plan_is_refused(self):
        plan_a = _minimal_plan()
        plan_a_path, state_path_a = self._write_plan_file(plan_a)
        # Manually seed a state file recorded against a DIFFERENT plan path than plan_a_path.
        os.makedirs("output", exist_ok=True)
        with open(state_path_a, "w", encoding="utf-8") as f:
            json.dump({"schema_version": 1, "plan_path": "/tmp/some_other_plan.json", "batches": {}}, f)

        sys.argv = ["migrate_apply.py", "--plan", plan_a_path]
        with self.assertRaises(SystemExit) as cm:
            migrate_apply.main()
        self.assertEqual(cm.exception.code, 1)


class TestMigratePlanBatchSize(unittest.TestCase):
    """migrate_plan.py (not migrate_apply.py) is where batch size is actually decided now -- it's
    frozen into push_batches at plan time and simply replayed by migrate_apply.py afterward.
    """

    def test_batch_size_above_company_policy_cap_is_rejected(self):
        source_path = _write_temp_config(CLEAN_CONFIG)
        self.addCleanup(os.unlink, source_path)

        sys.argv = ["migrate_plan.py", "--source", source_path, "--batch-size", "11"]
        with self.assertRaises(SystemExit) as cm:
            migrate_plan.main()
        self.assertEqual(cm.exception.code, 1)

    def test_batch_size_default_matches_replicate_config_policy_cap(self):
        self.assertEqual(migrate_plan.replicate_config.MAX_BATCH_SIZE, 10)


if __name__ == "__main__":
    unittest.main()
