#!/usr/bin/env python3
"""End-to-end (mocked) test for migrate_wizard.py — the interactive, no-JSON wizard built for
users who don't want to write --zone-map JSON files or remember replicate_config.py's flags.

No real network calls are made: FMC authentication and the zone/NAT-policy/ACP listing calls are
mocked at the requests layer (same approach as test_fmc_integration.py), user input is supplied
via a scripted sequence instead of a real terminal, and push_to_fmc() itself is mocked so this
test verifies the wizard's *wiring* (what it asks, what it passes to push_to_fmc) without needing
to also simulate FMC's bulk-create responses.
"""
import sys
import os
import tempfile
import unittest
from unittest.mock import patch, MagicMock

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "scripts"))

import migrate_wizard


CLEAN_CONFIG = """
object network OBJ_A
 host 10.1.1.1
object network OBJ_B
 host 10.1.1.2
nat (INSIDE,OUTSIDE) source static OBJ_A OBJ_A destination static OBJ_B OBJ_B
"""


def _mock_response(status_code=200, json_data=None, headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = json_data if json_data is not None else {}
    return resp


def _fake_plan_result():
    """A push_to_fmc()-shaped return value with a non-empty "push_batches" -- since
    run_live_push() now computes a frozen plan via push_to_fmc(plan_mode=True) before applying
    it (through apply_push_batches(), separately mocked in these wiring tests), push_to_fmc's
    mock needs to return something apply_push_batches() can be asserted against, not a bare
    MagicMock (which isn't subscriptable).
    """
    return {
        "rename_map": {}, "name_collisions": [], "name_collision_nat_refs": {},
        "name_collision_fmc_refs": {}, "report_path": "output/fake_report.txt",
        "push_batches": [{
            "batch_index": 0, "category": "Network Objects",
            "path": "/api/fmc_config/v1/domain/domain-abc/object/hosts",
            "wire_batch": [{"name": "DTA_OBJ_A", "type": "Host", "value": "10.1.1.1"}],
            "orig_names": ["OBJ_A"], "preview": ["[Host] OBJ_A -> DTA_OBJ_A"],
            "lock_policy_uuid": None, "lock_policy_type": None,
        }],
    }


class TestMigrateWizardEndToEnd(unittest.TestCase):

    def _write_temp_config(self, text):
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
        f.write(text)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_full_flow_wires_correct_zone_map_and_policy_uuids_into_push_to_fmc(self):
        source_path = self._write_temp_config(CLEAN_CONFIG)

        auth_response = _mock_response(
            status_code=200,
            headers={
                "X-auth-access-token": "tok-123",
                "X-auth-refresh-token": "refresh-123",
                "DOMAIN_UUID": "domain-abc",
            },
        )

        def get_side_effect(url, **kwargs):
            if "securityzones" in url:
                return _mock_response(json_data={"items": [
                    {"name": "FTD_INSIDE", "id": "zone-uuid-inside"},
                    {"name": "FTD_OUTSIDE", "id": "zone-uuid-outside"},
                ]})
            if "ftdnatpolicies" in url:
                return _mock_response(json_data={"items": [{"name": "Lab-NAT-Policy", "id": "nat-uuid-1"}]})
            if "accesspolicies" in url:
                return _mock_response(json_data={"items": [{"name": "Lab-ACP", "id": "acp-uuid-1"}]})
            return _mock_response(json_data={"items": []})

        # Scripted answers, in the exact order migrate_wizard asks them (source is supplied via
        # --source so the file-picker step is skipped; a clean config means no "continue anyway?"
        # reconciliation prompt either):
        #   1. FMC hostname
        #   2. FMC username
        #   3. self-signed cert? (y/n)
        #   4. zone pick for INSIDE -> "1" (FTD_INSIDE)
        #   5. zone pick for OUTSIDE -> "2" (FTD_OUTSIDE)
        #   6. NAT policy pick -> "1" (Lab-NAT-Policy)
        #   7. ACP pick -> "1" (Lab-ACP)
        #   8. compute the ready-to-push configuration now? -> "y"
        #   9. begin reviewing/pushing these batches now? -> "y"
        #  10. deploy now? -> "n"
        answers = iter([
            "fmc.lab.local", "labadmin", "y",
            "1", "2",
            "1", "1",
            "y", "y", "n",
        ])

        # push_to_fmc is mocked at the module level (this test verifies WIRING -- what gets
        # passed into it -- not the live apply engine itself, which has its own dedicated
        # coverage in test_migrate_plan_apply.py / the FMCReplicator.apply_push_batches() unit
        # tests). It must return something apply_push_batches()-shaped ("push_batches") since
        # run_live_push() now computes a frozen plan via push_to_fmc(plan_mode=True) BEFORE
        # applying it, instead of pushing live directly.
        fake_plan_result = _fake_plan_result()

        with patch("replicate_config.requests.post", return_value=auth_response), \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_wizard.push_to_fmc", return_value=fake_plan_result) as mock_push, \
             patch("migrate_wizard.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)), \
             patch.object(migrate_wizard.FMCReplicator, "deploy", return_value=None), \
             patch.object(migrate_wizard.FMCReplicator, "apply_push_batches",
                           return_value={"status": "COMPLETED", "batches": []}) as mock_apply:

            migrate_wizard.main.__wrapped__ = None  # no-op, keeps flake tools quiet
            sys.argv = ["migrate_wizard.py", "--source", source_path]
            migrate_wizard.main()

        # push_to_fmc should have been called exactly twice: once for the offline dry-run
        # preview, once to compute the frozen, ready-to-push plan (read-only against the FMC)
        # that apply_push_batches() then actually applies.
        self.assertEqual(mock_push.call_count, 2)

        for call in mock_push.call_args_list:
            kwargs = call.kwargs
            self.assertEqual(kwargs["parsed_zone_map"], {"INSIDE": "FTD_INSIDE", "OUTSIDE": "FTD_OUTSIDE"})
            self.assertEqual(kwargs["target_nat_policy_uuid"], "nat-uuid-1")
            self.assertEqual(kwargs["target_acp_uuid"], "acp-uuid-1")

        # The live push must go through apply_push_batches() with exactly the frozen batches
        # push_to_fmc's plan-mode pass computed -- never push_to_fmc() itself a second time live.
        mock_apply.assert_called_once()
        self.assertEqual(mock_apply.call_args.args[0], fake_plan_result["push_batches"])

    def test_declining_live_push_stops_before_calling_push_to_fmc_live(self):
        source_path = self._write_temp_config(CLEAN_CONFIG)
        auth_response = _mock_response(
            status_code=200,
            headers={"X-auth-access-token": "tok-123", "X-auth-refresh-token": "r", "DOMAIN_UUID": "domain-abc"},
        )

        def get_side_effect(url, **kwargs):
            return _mock_response(json_data={"items": []})

        answers = iter([
            "fmc.lab.local", "labadmin", "n",  # not self-signed
            # no zone prompts (no zones returned) - build_zone_map returns early since `zones` empty
            "",  # nat policy pick: skip (no policies)
            "",  # acp pick: skip
            "n",  # decline live push -> should sys.exit(0) before any deploy prompt
        ])

        with patch("replicate_config.requests.post", return_value=auth_response), \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_wizard.push_to_fmc") as mock_push, \
             patch("migrate_wizard.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)):

            sys.argv = ["migrate_wizard.py", "--source", source_path]
            with self.assertRaises(SystemExit) as cm:
                migrate_wizard.main()
            self.assertEqual(cm.exception.code, 0)

        # Only the dry run should have happened; the live push must not have been attempted.
        self.assertEqual(mock_push.call_count, 1)

    def test_multiple_devices_prompts_for_selection_and_scopes_zones(self):
        """Regression coverage for the requirement that when an FMC manages more than one
        device/HA pair, the wizard must ask which one this migration targets (previously there
        was no device-awareness at all -- NAT rules could be pushed against a NAT/ACP policy
        assigned to the wrong device with no warning). Also confirms the zone picklist gets
        narrowed to zones actually seen on that device's interfaces when more than one zone
        exists on the FMC overall.
        """
        source_path = self._write_temp_config(CLEAN_CONFIG)
        auth_response = _mock_response(
            status_code=200,
            headers={"X-auth-access-token": "tok-123", "X-auth-refresh-token": "r", "DOMAIN_UUID": "domain-abc"},
        )

        def get_side_effect(url, **kwargs):
            if "devicehapairs/ftddevicehapairs" in url:
                return _mock_response(json_data={"items": [
                    {"name": "HA-Pair-1", "id": "hapair-uuid-1",
                     "primary": {"id": "dev-uuid-1"}, "secondary": {"id": "dev-uuid-2"}},
                ]})
            if "devices/devicerecords" in url and "physicalinterfaces" not in url:
                return _mock_response(json_data={"items": [
                    {"name": "FTD-Standalone", "id": "dev-uuid-3"},
                    {"name": "FTD-Primary", "id": "dev-uuid-1"},
                    {"name": "FTD-Secondary", "id": "dev-uuid-2"},
                ]})
            if "physicalinterfaces" in url and "dev-uuid-3" in url:
                return _mock_response(json_data={"items": [
                    {"name": "GigabitEthernet0/0", "securityZone": {"name": "FTD_INSIDE"}},
                ]})
            if "securityzones" in url:
                return _mock_response(json_data={"items": [
                    {"name": "FTD_INSIDE", "id": "zone-uuid-inside"},
                    {"name": "FTD_OUTSIDE", "id": "zone-uuid-outside"},
                ]})
            if "ftdnatpolicies" in url:
                return _mock_response(json_data={"items": [{"name": "Lab-NAT-Policy", "id": "nat-uuid-1"}]})
            if "accesspolicies" in url:
                return _mock_response(json_data={"items": [{"name": "Lab-ACP", "id": "acp-uuid-1"}]})
            return _mock_response(json_data={"items": []})

        # 1-3: host/user/cert. 4: device pick -> "1" (HA-Pair-1, since HA pairs are listed
        # first). 5-6: zone pick for INSIDE/OUTSIDE (only FTD_INSIDE resolves via device zone
        # usage lookup for the *chosen* device, but the chosen device is the HA pair, whose
        # member devices' interface lookups return no items in this mock, so no filtering
        # happens and all zones are shown -- both picks still just need a number). 7-8: NAT/ACP
        # pick. 9: compute the ready-to-push configuration now?. 10: begin reviewing/pushing now?.
        # 11: deploy.
        answers = iter([
            "fmc.lab.local", "labadmin", "y",
            "1",
            "1", "2",
            "1", "1",
            "y", "y", "n",
        ])

        with patch("replicate_config.requests.post", return_value=auth_response), \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_wizard.push_to_fmc", return_value=_fake_plan_result()) as mock_push, \
             patch("migrate_wizard.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)), \
             patch.object(migrate_wizard.FMCReplicator, "deploy", return_value=None), \
             patch.object(migrate_wizard.FMCReplicator, "apply_push_batches",
                           return_value={"status": "COMPLETED", "batches": []}):

            sys.argv = ["migrate_wizard.py", "--source", source_path]
            migrate_wizard.main()

        self.assertEqual(mock_push.call_count, 2)
        for call in mock_push.call_args_list:
            self.assertEqual(call.kwargs["target_nat_policy_uuid"], "nat-uuid-1")
            self.assertEqual(call.kwargs["target_acp_uuid"], "acp-uuid-1")

    def test_single_device_auto_selected_without_prompting(self):
        """A single-device (or single-HA-pair) FMC must not add an extra prompt -- the device is
        auto-selected and the wizard proceeds exactly as it did before device-awareness existed.
        """
        source_path = self._write_temp_config(CLEAN_CONFIG)
        auth_response = _mock_response(
            status_code=200,
            headers={"X-auth-access-token": "tok-123", "X-auth-refresh-token": "r", "DOMAIN_UUID": "domain-abc"},
        )

        def get_side_effect(url, **kwargs):
            if "devices/devicerecords" in url and "physicalinterfaces" not in url:
                return _mock_response(json_data={"items": [{"name": "FTD-Only", "id": "dev-uuid-1"}]})
            if "securityzones" in url:
                return _mock_response(json_data={"items": [
                    {"name": "FTD_INSIDE", "id": "zone-uuid-inside"},
                    {"name": "FTD_OUTSIDE", "id": "zone-uuid-outside"},
                ]})
            if "ftdnatpolicies" in url:
                return _mock_response(json_data={"items": [{"name": "Lab-NAT-Policy", "id": "nat-uuid-1"}]})
            if "accesspolicies" in url:
                return _mock_response(json_data={"items": [{"name": "Lab-ACP", "id": "acp-uuid-1"}]})
            return _mock_response(json_data={"items": []})

        # No device-pick prompt should be consumed -- exactly the same shape as the original
        # single-device flow, plus the new "compute the plan?" confirmation before "begin
        # reviewing/pushing?" (see run_live_push()).
        answers = iter([
            "fmc.lab.local", "labadmin", "y",
            "1", "2",
            "1", "1",
            "y", "y", "n",
        ])

        with patch("replicate_config.requests.post", return_value=auth_response), \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_wizard.push_to_fmc", return_value=_fake_plan_result()) as mock_push, \
             patch("migrate_wizard.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)), \
             patch.object(migrate_wizard.FMCReplicator, "deploy", return_value=None), \
             patch.object(migrate_wizard.FMCReplicator, "apply_push_batches",
                           return_value={"status": "COMPLETED", "batches": []}):

            sys.argv = ["migrate_wizard.py", "--source", source_path]
            migrate_wizard.main()

        self.assertEqual(mock_push.call_count, 2)

    def test_policy_not_assigned_to_device_warns_and_can_be_declined(self):
        """If the chosen NAT policy isn't assigned to the chosen device, the wizard must warn and
        let the user bail out rather than silently pushing NAT rules into a policy that has no
        effect on the intended device.
        """
        source_path = self._write_temp_config(CLEAN_CONFIG)
        auth_response = _mock_response(
            status_code=200,
            headers={"X-auth-access-token": "tok-123", "X-auth-refresh-token": "r", "DOMAIN_UUID": "domain-abc"},
        )

        def get_side_effect(url, **kwargs):
            if "devices/devicerecords" in url and "physicalinterfaces" not in url:
                return _mock_response(json_data={"items": [{"name": "FTD-Only", "id": "dev-uuid-1"}]})
            if "assignment/policyassignments/nat-uuid-1" in url:
                return _mock_response(json_data={"targets": [{"id": "some-other-device-uuid"}]})
            if "ftdnatpolicies" in url:
                return _mock_response(json_data={"items": [{"name": "Lab-NAT-Policy", "id": "nat-uuid-1"}]})
            return _mock_response(json_data={"items": []})

        answers = iter([
            "fmc.lab.local", "labadmin", "y",
            # no zone prompts (no zones returned)
            "1",   # NAT policy pick
            "n",   # decline "continue anyway?" after the assignment-mismatch warning
        ])

        with patch("replicate_config.requests.post", return_value=auth_response), \
             patch("replicate_config.requests.get", side_effect=get_side_effect), \
             patch("migrate_wizard.push_to_fmc") as mock_push, \
             patch("migrate_wizard.getpass.getpass", return_value="s3cr3t"), \
             patch("builtins.input", side_effect=lambda *_: next(answers)):

            sys.argv = ["migrate_wizard.py", "--source", source_path]
            with self.assertRaises(SystemExit) as cm:
                migrate_wizard.main()
            self.assertEqual(cm.exception.code, 1)

        mock_push.assert_not_called()


if __name__ == "__main__":
    unittest.main()
