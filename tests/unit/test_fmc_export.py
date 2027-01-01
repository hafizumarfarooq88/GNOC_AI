"""Unit tests for WP-20 T7b: FMC read-only policy export, canonical JSON, masking, CLI, allowlist."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
from typing import Any

import pytest
import requests
import responses

from gai.fmc.export import (
    VERSION_ENDPOINT_DIFFERENCES,
    VOLATILE_FIELDS,
    FmcTarget,
    export_fmc_policy,
    mask_fmc_secrets,
    run_fmc_export_batch,
)
from gai.secrets import Credential
from gai.worker.allowlist import ALLOWED_SCRIPTS, ScriptValidationError, validate_script_call

ROOT = pathlib.Path(__file__).resolve().parents[2]
FMC_FIXTURES = ROOT / "tests" / "fixtures" / "fmc"
DOMAIN_UUID = "00000000-0000-0000-0000-000000000000"


def _expected_mask(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]
    return f"<masked sha256:{digest}>"


def _load_json(path: pathlib.Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _register_fixture_mock(
    rsps: responses.RequestsMock,
    base_url: str,
    fixture_dir: pathlib.Path,
    *,
    reverse_lists: bool = False,
    ts_offset: int = 0,
    last_user: str = "admin",
) -> None:
    """Register mocked FMC GET/auth responses backed by a fixture directory."""
    rsps.add(
        responses.POST,
        f"{base_url}/api/fmc_platform/v1/auth/generatetoken",
        headers={
            "X-auth-access-token": "example-fmc-token",
            "X-auth-refresh-token": "example-fmc-refresh",
            "DOMAIN_UUID": DOMAIN_UUID,
        },
        status=204,
    )
    rsps.add(
        responses.POST,
        f"{base_url}/api/fmc_platform/v1/auth/revokeaccess",
        status=204,
    )

    def _mutate_volatile(payload: dict[str, Any]) -> dict[str, Any]:
        data = json.loads(json.dumps(payload))
        if isinstance(data.get("items"), list):
            if reverse_lists:
                data["items"] = list(reversed(data["items"]))
            for item in data["items"]:
                if isinstance(item, dict):
                    if isinstance(item.get("metadata"), dict):
                        item["metadata"]["timestamp"] = int(item["metadata"].get("timestamp", 1000)) + ts_offset
                        item["metadata"]["lastUser"] = {"name": last_user, "type": "User"}
                    if ts_offset:
                        item["links"] = {"self": f"{base_url}/mutated/{ts_offset}"}
        if isinstance(data.get("metadata"), dict):
            data["metadata"]["timestamp"] = int(data["metadata"].get("timestamp", 1000)) + ts_offset
            data["metadata"]["lastUser"] = {"name": last_user, "type": "User"}
        if ts_offset:
            data["links"] = {"self": f"{base_url}/mutated/{ts_offset}"}
        return data  # type: ignore[no-any-return]

    sv = _mutate_volatile(_load_json(fixture_dir / "serverversion.json"))
    rsps.add(responses.GET, f"{base_url}/api/fmc_platform/v1/info/serverversion", json=sv, status=200)

    api_domain = f"{base_url}/api/fmc_config/v1/domain/{DOMAIN_UUID}"
    static_map = {
        f"{api_domain}/devices/devicerecords": fixture_dir / "devices.json",
        f"{api_domain}/devicehapairs/ftddevicehapairs": fixture_dir / "ha_pairs.json",
        f"{api_domain}/assignment/policyassignments": fixture_dir / "policy_assignments.json",
        f"{api_domain}/object/securityzones": fixture_dir / "security_zones.json",
        f"{api_domain}/policy/accesspolicies": fixture_dir / "access_policies.json",
        f"{api_domain}/policy/ftdnatpolicies": fixture_dir / "nat_policies.json",
        f"{api_domain}/policy/prefilterpolicies": fixture_dir / "prefilter_policies.json",
        f"{api_domain}/policy/intrusionpolicies": fixture_dir / "intrusion_policies.json",
        f"{api_domain}/policy/filepolicies": fixture_dir / "file_policies.json",
        f"{api_domain}/policy/ftdplatformsettingspolicies": fixture_dir / "platform_settings.json",
    }
    for url, fpath in static_map.items():
        rsps.add(responses.GET, url, json=_mutate_volatile(_load_json(fpath)), status=200)

    # Policy rules
    for fpath in sorted(fixture_dir.glob("*_accessrules.json")):
        pol_id = fpath.name.removeprefix("access_policies_").removesuffix("_accessrules.json")
        rsps.add(
            responses.GET,
            f"{api_domain}/policy/accesspolicies/{pol_id}/accessrules",
            json=_mutate_volatile(_load_json(fpath)),
            status=200,
        )
    for fpath in sorted(fixture_dir.glob("*_manualnatrules.json")):
        pol_id = fpath.name.removeprefix("nat_policies_").removesuffix("_manualnatrules.json")
        rsps.add(
            responses.GET,
            f"{api_domain}/policy/ftdnatpolicies/{pol_id}/manualnatrules",
            json=_mutate_volatile(_load_json(fpath)),
            status=200,
        )
    for fpath in sorted(fixture_dir.glob("*_autonatrules.json")):
        pol_id = fpath.name.removeprefix("nat_policies_").removesuffix("_autonatrules.json")
        rsps.add(
            responses.GET,
            f"{api_domain}/policy/ftdnatpolicies/{pol_id}/autonatrules",
            json=_mutate_volatile(_load_json(fpath)),
            status=200,
        )
    for fpath in sorted(fixture_dir.glob("*_prefilterrules.json")):
        pol_id = fpath.name.removeprefix("prefilter_policies_").removesuffix("_prefilterrules.json")
        rsps.add(
            responses.GET,
            f"{api_domain}/policy/prefilterpolicies/{pol_id}/prefilterrules",
            json=_mutate_volatile(_load_json(fpath)),
            status=200,
        )

    # Objects
    objects_dir = fixture_dir / "objects"
    if objects_dir.is_dir():
        for seg_dir in sorted(objects_dir.iterdir()):
            if seg_dir.is_dir():
                for obj_file in sorted(seg_dir.glob("*.json")):
                    obj_id = obj_file.stem
                    rsps.add(
                        responses.GET,
                        f"{api_domain}/object/{seg_dir.name}/{obj_id}",
                        json=_mutate_volatile(_load_json(obj_file)),
                        status=200,
                    )

    # Devices interfaces & routing
    devices_dir = fixture_dir / "devices"
    if devices_dir.is_dir():
        for dev_dir in sorted(devices_dir.iterdir()):
            if dev_dir.is_dir():
                dev_id = dev_dir.name
                for sub in (
                    "physicalinterfaces",
                    "subinterfaces",
                    "etherchannelinterfaces",
                    "redundantinterfaces",
                ):
                    rsps.add(
                        responses.GET,
                        f"{api_domain}/devices/devicerecords/{dev_id}/{sub}",
                        json=_mutate_volatile(_load_json(dev_dir / f"{sub}.json")),
                        status=200,
                    )
                if (dev_dir / "virtualrouters.json").is_file():
                    rsps.add(
                        responses.GET,
                        f"{api_domain}/devices/devicerecords/{dev_id}/routing/virtualrouters",
                        json=_mutate_volatile(_load_json(dev_dir / "virtualrouters.json")),
                        status=200,
                    )
                    for vr_file in sorted(dev_dir.glob("vr_*_ipv4staticroutes.json")):
                        vr_id = vr_file.name.removeprefix("vr_").removesuffix("_ipv4staticroutes.json")
                        rsps.add(
                            responses.GET,
                            f"{api_domain}/devices/devicerecords/{dev_id}/routing/virtualrouters/{vr_id}/ipv4staticroutes",
                            json=_mutate_volatile(_load_json(vr_file)),
                            status=200,
                        )
                    for vr_file in sorted(dev_dir.glob("vr_*_ipv6staticroutes.json")):
                        vr_id = vr_file.name.removeprefix("vr_").removesuffix("_ipv6staticroutes.json")
                        rsps.add(
                            responses.GET,
                            f"{api_domain}/devices/devicerecords/{dev_id}/routing/virtualrouters/{vr_id}/ipv6staticroutes",
                            json=_mutate_volatile(_load_json(vr_file)),
                            status=200,
                        )
                else:
                    for rt in ("ipv4staticroutes", "ipv6staticroutes"):
                        rsps.add(
                            responses.GET,
                            f"{api_domain}/devices/devicerecords/{dev_id}/routing/{rt}",
                            json=_mutate_volatile(_load_json(dev_dir / f"{rt}.json")),
                            status=200,
                        )


# ---------------------------------------------------------------------------
# 1. Full export for FMC 6.6.4 and 7.0.x + read-only GET guarantee
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version_dir", "host", "expected_family", "expected_device"),
    [
        ("6.6", "fmc66.example.com", "6.6", "ftd-branch-66.example.com"),
        ("7.0", "fmc70.example.com", "7.0", "ftd-core-70.example.com"),
    ],
)
def test_fmc_export_66_and_70_uses_get_only_and_exports_all_wp22_and_policy_data(
    version_dir: str,
    host: str,
    expected_family: str,
    expected_device: str,
) -> None:
    assert "6.6" in VERSION_ENDPOINT_DIFFERENCES
    assert "7.0" in VERSION_ENDPOINT_DIFFERENCES

    cred = Credential(username="gai-ro", password="example-fmc-ro-password")
    fixture_dir = FMC_FIXTURES / version_dir / "export"

    with responses.RequestsMock() as rsps:
        _register_fixture_mock(rsps, f"https://{host}", fixture_dir)
        export = export_fmc_policy(host=host, credential=cred, verify=False)

        methods_by_path = [
            (call.request.method, call.request.url or "")
            for call in rsps.calls
        ]

    # Every non-auth request must be GET.
    non_auth = [
        (m, u) for m, u in methods_by_path if "/api/fmc_platform/v1/auth/" not in u
    ]
    assert non_auth
    assert all(m == "GET" for m, _u in non_auth)

    assert export.version_family == expected_family
    assert export.domain_uuid == DOMAIN_UUID
    assert export.errors == []
    assert [d["name"] for d in export.devices] == [expected_device]
    assert len(export.access_policies) == 1
    assert len(export.access_policies[0]["rules"]) >= 1
    assert len(export.nat_policies) == 1
    assert len(export.prefilter_policies) == 1
    assert len(export.intrusion_policies) == 1
    assert len(export.file_policies) == 1
    assert len(export.platform_settings) == 1
    assert len(export.security_zones) >= 2

    # Device interfaces & routing needed by WP-22
    assert len(export.device_states) == 1
    dev_state = export.device_states[0]
    assert dev_state["device_name"] == expected_device
    assert len(dev_state["interfaces"]["physical"]) == 1
    assert dev_state["interfaces"]["subinterfaces"][0]["vlanId"] in (100, 210)
    assert len(dev_state["interfaces"]["etherchannel"]) == 1
    assert len(dev_state["routing"]["ipv4_static_routes"]) >= 1
    assert len(dev_state["routing"]["ipv6_static_routes"]) >= 1

    if expected_family == "6.6":
        # 6.6 nested NetworkGroup -> Host resolved
        obj_types_names = {(o["type"], o["name"]) for o in export.objects}
        assert ("NetworkGroup", "GRP_DMZ_SERVERS") in obj_types_names
        assert ("Host", "HOST_DMZ_WEB") in obj_types_names
        assert ("VlanTag", "VLAN_210") in obj_types_names
        assert ("PortObjectGroup", "SVC_APP") in obj_types_names
        assert ("TCPPortObject", "HTTPS_PORT") in obj_types_names
    else:
        obj_types_names = {(o["type"], o["name"]) for o in export.objects}
        assert ("DynamicObject", "DYN_K8S_NODES") in obj_types_names
        assert len(dev_state["routing"]["virtual_routers"]) == 2
        vr_names = {r.get("virtual_router") for r in dev_state["routing"]["ipv4_static_routes"]}
        assert vr_names == {"Global", "VRF-CORP"}


# ---------------------------------------------------------------------------
# 2. Object resolution cache, pagination & 429 retry
# ---------------------------------------------------------------------------


def test_fmc_export_caches_objects_per_run_and_handles_pagination_and_429(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("gai.fmc.client.time.sleep", lambda _s: None)
    cred = Credential(username="gai-ro", password="example-fmc-ro-password")
    base_url = "https://fmc66.example.com"
    api_domain = f"{base_url}/api/fmc_config/v1/domain/{DOMAIN_UUID}"
    fixture_dir = FMC_FIXTURES / "6.6" / "export"

    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        _register_fixture_mock(rsps, base_url, fixture_dir)
        # Override accessrules with 2 paginated pages and a 429 on page 2.
        # Note HOST_DMZ_WEB is referenced both inside GRP_DMZ_SERVERS and Manual-Static-Web,
        # and HTTPS_PORT is referenced both directly in rule 1 and inside SVC_APP!
        rules_doc = _load_json(fixture_dir / "access_policies_00000000-0000-0000-0000-000000000201_accessrules.json")
        page1 = {
            "items": [rules_doc["items"][0]],
            "paging": {
                "offset": 0,
                "limit": 1,
                "count": 2,
                "pages": 2,
                "next": [f"{api_domain}/policy/accesspolicies/00000000-0000-0000-0000-000000000201/accessrules?expanded=true&offset=1&limit=1"],
            },
        }
        page2 = {
            "items": [rules_doc["items"][1]],
            "paging": {"offset": 1, "limit": 1, "count": 2, "pages": 2},
        }
        rsps.replace(
            responses.GET,
            f"{api_domain}/policy/accesspolicies/00000000-0000-0000-0000-000000000201/accessrules",
            json=page1,
            status=200,
        )
        rsps.add(
            responses.GET,
            f"{api_domain}/policy/accesspolicies/00000000-0000-0000-0000-000000000201/accessrules?expanded=true&offset=1&limit=1",
            status=429,
            headers={"Retry-After": "1"},
        )
        rsps.add(
            responses.GET,
            f"{api_domain}/policy/accesspolicies/00000000-0000-0000-0000-000000000201/accessrules?expanded=true&offset=1&limit=1",
            json=page2,
            status=200,
        )

        export = export_fmc_policy(host="fmc66.example.com", credential=cred, verify=False)
        get_urls = [c.request.url or "" for c in rsps.calls if c.request.method == "GET"]

    assert len(export.access_policies[0]["rules"]) == 2
    # HTTPS_PORT (00000000-...-0803) and HOST_DMZ_WEB (00000000-...-0807) and NET_CORP (0801)
    # are each referenced multiple times across rules/groups/routes, yet fetched only once per run!
    https_gets = [u for u in get_urls if "/object/tcpportobjects/00000000-0000-0000-0000-000000000803" in u]
    host_gets = [u for u in get_urls if "/object/hosts/00000000-0000-0000-0000-000000000807" in u]
    net_gets = [u for u in get_urls if "/object/networks/00000000-0000-0000-0000-000000000801" in u]
    assert len(https_gets) == 1
    assert len(host_gets) == 1
    assert len(net_gets) == 1


# ---------------------------------------------------------------------------
# 3. Canonical JSON byte-identical across reordered responses & volatile fields
# ---------------------------------------------------------------------------


def test_fmc_export_canonical_json_is_byte_identical_across_response_orderings(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_FMC_TEST_USERNAME", "gai-ro")
    monkeypatch.setenv("GAI_CRED_FMC_TEST_PASSWORD", "example-fmc-ro-password")

    assert "links" in VOLATILE_FIELDS
    assert "metadata.timestamp" in VOLATILE_FIELDS
    assert "metadata.lastUser" in VOLATILE_FIELDS

    fixture_dir = FMC_FIXTURES / "6.6" / "export"
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"

    with responses.RequestsMock() as rsps:
        _register_fixture_mock(
            rsps,
            "https://fmc66.example.com",
            fixture_dir,
            reverse_lists=False,
            ts_offset=0,
            last_user="admin-a",
        )
        res_a = run_fmc_export_batch(
            [FmcTarget(name="fmc-dc1", host="fmc66.example.com", cred_ref="fmc-test", verify=False)],
            output_dir=out_a,
        )
    assert res_a.exit_code() == 0

    with responses.RequestsMock() as rsps:
        _register_fixture_mock(
            rsps,
            "https://fmc66.example.com",
            fixture_dir,
            reverse_lists=True,
            ts_offset=999999,
            last_user="admin-b",
        )
        res_b = run_fmc_export_batch(
            [FmcTarget(name="fmc-dc1", host="fmc66.example.com", cred_ref="fmc-test", verify=False)],
            output_dir=out_b,
        )
    assert res_b.exit_code() == 0

    files_a = sorted(p.name for p in (out_a / "fmc-dc1").iterdir())
    files_b = sorted(p.name for p in (out_b / "fmc-dc1").iterdir())
    assert files_a == files_b
    assert set(files_a) == {"devices.json", "export.json", "manifest.json", "objects.json", "policies.json"}

    for fname in files_a:
        bytes_a = (out_a / "fmc-dc1" / fname).read_bytes()
        bytes_b = (out_b / "fmc-dc1" / fname).read_bytes()
        assert bytes_a == bytes_b, f"{fname} was not byte-identical across orderings"

    export_text = (out_a / "fmc-dc1" / "export.json").read_text(encoding="utf-8")
    assert '"links"' not in export_text
    assert '"timestamp"' not in export_text
    assert '"lastUser"' not in export_text
    assert "admin-a" not in export_text
    assert "admin-b" not in export_text

    # Rules sorted by policy id + ruleIndex (rule 1 before rule 2 even when mocked reversed)
    parsed = json.loads(export_text)
    rule_indices = [r["metadata"]["ruleIndex"] for r in parsed["access_policies"][0]["rules"]]
    assert rule_indices == [1, 2]
    # Objects sorted by (type, name, id)
    obj_keys = [(o["type"], o["name"], o["id"]) for o in parsed["objects"]]
    assert obj_keys == sorted(obj_keys)


# ---------------------------------------------------------------------------
# 4. Secret masking in FMC export
# ---------------------------------------------------------------------------


def test_fmc_secret_masking_masks_all_sensitive_keys_before_writing(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_FMC_SEC_USERNAME", "gai-ro")
    monkeypatch.setenv("GAI_CRED_FMC_SEC_PASSWORD", "example-fmc-ro-password")

    sample = {
        "name": "VPN-Settings",
        "snmpCommunity": "example-snmp-val",
        "communityString": "example-comm-val",
        "preSharedKey": "example-psk-val",
        "psk": "example-short-psk",
        "sharedSecret": "example-shared-secret",
        "authPassword": "example-auth-pw",
        "KEY_MATERIAL": "example-upper-key",
        "nested": {
            "tunnelKey": "example-nested-key",
            "communities": ["example-list-comm-1", "example-list-comm-2"],
            "safeField": "keep-this-value",
        },
        "emptyKey": "",
        "noneSecret": None,
        "hasKey": True,
    }
    masked = mask_fmc_secrets(sample)
    assert masked["name"] == "VPN-Settings"
    assert masked["nested"]["safeField"] == "keep-this-value"
    assert masked["emptyKey"] == ""
    assert masked["noneSecret"] is None
    assert masked["hasKey"] is True
    for raw_secret in (
        "example-snmp-val",
        "example-comm-val",
        "example-psk-val",
        "example-short-psk",
        "example-shared-secret",
        "example-auth-pw",
        "example-upper-key",
        "example-nested-key",
        "example-list-comm-1",
        "example-list-comm-2",
    ):
        assert raw_secret not in json.dumps(masked)
        assert _expected_mask(raw_secret) in json.dumps(masked)
    assert mask_fmc_secrets(masked) == masked  # idempotent

    # End-to-end disk write never writes raw secrets from platform_settings.json
    out_dir = tmp_path / "masked_out"
    res = run_fmc_export_batch(
        [FmcTarget(name="fmc-66", host="fmc66.example.com", replay_dir=FMC_FIXTURES / "6.6" / "export")],
        output_dir=out_dir,
    )
    assert res.exit_code() == 0
    for fpath in (out_dir / "fmc-66").glob("*.json"):
        txt = fpath.read_text(encoding="utf-8")
        for leaked in ("example-fmc-community", "example-fmc-ntp-key", "example-fmc-secret"):
            assert leaked not in txt


# ---------------------------------------------------------------------------
# 5. Partial policy failure & FMC auth/unreachable sanitised error reporting
# ---------------------------------------------------------------------------


def test_fmc_export_partial_policy_failure_continues_rest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cred = Credential(username="gai-ro", password="example-fmc-ro-password")
    base_url = "https://fmc66.example.com"
    api_domain = f"{base_url}/api/fmc_config/v1/domain/{DOMAIN_UUID}"
    fixture_dir = FMC_FIXTURES / "6.6" / "export"

    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        _register_fixture_mock(rsps, base_url, fixture_dir)
        # Replace access_policies with TWO policies: pol-bad (500 on accessrules) and pol-good (200)
        pol1 = _load_json(fixture_dir / "access_policies.json")["items"][0]
        pol_bad = {
            "id": "00000000-0000-0000-0000-000000000299",
            "name": "ACP-BROKEN",
            "type": "AccessPolicy",
        }
        rsps.replace(
            responses.GET,
            f"{api_domain}/policy/accesspolicies",
            json={"items": [pol_bad, pol1]},
            status=200,
        )
        rsps.add(
            responses.GET,
            f"{api_domain}/policy/accesspolicies/00000000-0000-0000-0000-000000000299/accessrules",
            status=500,
        )

        export = export_fmc_policy(host="fmc66.example.com", credential=cred, verify=False)

    assert len(export.errors) == 1
    assert export.errors[0].section == "access_policies"
    assert export.errors[0].resource_id == "00000000-0000-0000-0000-000000000299"
    # Good policy, NAT, prefilter, and devices still exported!
    good_pol = next(p for p in export.access_policies if p["id"] == pol1["id"])
    assert len(good_pol["rules"]) == 2
    assert len(export.nat_policies) == 1
    assert len(export.device_states) == 1


def test_fmc_auth_failure_and_unreachable_reported_per_fmc_sanitised(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GAI_CRED_FMC_AUTH_USERNAME", "gai-ro")
    monkeypatch.setenv("GAI_CRED_FMC_AUTH_PASSWORD", "example-secret-pw-1")

    t_auth = FmcTarget(name="fmc-bad-auth", host="fmc-auth.example.com", cred_ref="fmc-auth", verify=False)
    t_down = FmcTarget(name="fmc-down", host="fmc-down.example.com", cred_ref="fmc-auth", verify=False)
    t_good = FmcTarget(
        name="fmc-ok",
        host="fmc66.example.com",
        replay_dir=FMC_FIXTURES / "6.6" / "export",
    )

    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.POST,
            "https://fmc-auth.example.com/api/fmc_platform/v1/auth/generatetoken",
            status=401,
        )
        rsps.add(
            responses.POST,
            "https://fmc-down.example.com/api/fmc_platform/v1/auth/generatetoken",
            body=requests.ConnectionError(
                "Connection failed to https://gai-ro:example-secret-pw-1@fmc-down.example.com/api?token=example-tok"
            ),
        )
        res = run_fmc_export_batch([t_auth, t_down, t_good], output_dir=tmp_path / "out")

    by_fmc = {r.device: r for r in res.results}
    assert by_fmc["fmc-bad-auth"].status == "failed"
    assert by_fmc["fmc-bad-auth"].error is not None
    assert "example-secret-pw-1" not in by_fmc["fmc-bad-auth"].error
    assert "authentication" in by_fmc["fmc-bad-auth"].error.lower()

    assert by_fmc["fmc-down"].status == "failed"
    assert by_fmc["fmc-down"].error is not None
    assert "example-secret-pw-1" not in by_fmc["fmc-down"].error
    assert "gai-ro:example-secret-pw-1@" not in by_fmc["fmc-down"].error

    assert by_fmc["fmc-ok"].status == "ok"
    assert (tmp_path / "out" / "fmc-ok" / "export.json").is_file()
    assert res.exit_code() == 2


# ---------------------------------------------------------------------------
# 6. CLI script & worker allowlist
# ---------------------------------------------------------------------------


def test_fmc_policy_config_backup_script_and_worker_allowlist(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out_dir = tmp_path / "cli_fmc"
    sub_env = {**os.environ, "PYTHONPATH": str(ROOT)}

    dry = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "fmc-policy-config-backup.py"),
            "--fmc",
            "fmc-lab-66",
            "--replay",
            str(FMC_FIXTURES / "6.6" / "export"),
            "--output",
            str(out_dir),
            "--dry-run",
            "--json",
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    assert json.loads(dry.stdout)["results"][0]["status"] == "ok"
    assert not out_dir.exists()

    real = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "fmc-policy-config-backup.py"),
            "--host",
            "fmc70.example.com",
            "--replay",
            str(FMC_FIXTURES / "7.0" / "export"),
            "--output",
            str(out_dir),
            "--json",
        ],
        cwd=ROOT,
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert real.returncode == 0, real.stderr
    doc = json.loads(real.stdout)
    assert doc["results"][0]["status"] == "ok"
    fmc_out = out_dir / "fmc70.example.com"
    assert (fmc_out / "export.json").is_file()
    assert (fmc_out / "devices.json").is_file()
    assert (fmc_out / "policies.json").is_file()
    assert (fmc_out / "objects.json").is_file()
    assert (fmc_out / "manifest.json").is_file()

    # Worker allowlist
    assert "fmc-policy-config-backup.py" in ALLOWED_SCRIPTS
    spec = ALLOWED_SCRIPTS["fmc-policy-config-backup.py"]
    assert spec.path_flags == frozenset({"--output", "--replay", "--inventory"})
    assert "--cred-ref" in spec.ref_flags

    monkeypatch.setenv("GAI_WORKER_ALLOWED_ROOTS", str(tmp_path))
    validate_script_call(
        "fmc-policy-config-backup.py",
        ["--fmc", "fmc-dc1", "--output", str(tmp_path / "jobs"), "--cred-ref", "fmc-ro"],
    )
    with pytest.raises(ScriptValidationError):
        validate_script_call("fmc-policy-config-backup.py", ["--fmc", "fmc-dc1", "--output", "/etc/passwd"])
    with pytest.raises(ScriptValidationError):
        validate_script_call("fmc-policy-config-backup.py", ["--fmc", "fmc-dc1", "--cred-ref", "../bad"])


def test_audit_token_fields_are_masked() -> None:
    """QA WP-20 T7b F1: token / apiToken fields leaked before the fix."""
    import json

    from gai.fmc.export import mask_fmc_secrets

    out = json.dumps(mask_fmc_secrets({"token": "example-token-one", "integration": {"apiToken": "example-token-two"}}))
    assert "example-token-one" not in out
    assert "example-token-two" not in out


def test_d5_incomplete_fmc_export_fails_batch_and_writes_no_files(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D-5: an export with any failed/timed-out object request must fail the FMC and write no files."""
    monkeypatch.setenv("GAI_CRED_FMC_RO_USERNAME", "gai-ro")
    monkeypatch.setenv("GAI_CRED_FMC_RO_PASSWORD", "example-fmc-ro-password")

    base_url = "https://fmc66.example.com"
    api_domain = f"{base_url}/api/fmc_config/v1/domain/{DOMAIN_UUID}"
    fixture_dir = FMC_FIXTURES / "6.6" / "export"
    out_dir = tmp_path / "fmc_out"

    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        _register_fixture_mock(rsps, base_url, fixture_dir)
        # Simulate a ReadTimeout on one referenced Host object.
        host_files = sorted((fixture_dir / "objects" / "hosts").glob("*.json"))
        assert host_files, "fixture must contain at least one Host object"
        timed_out_id = host_files[0].stem
        rsps.replace(
            responses.GET,
            f"{api_domain}/object/hosts/{timed_out_id}",
            body=requests.ReadTimeout("Read timed out. (read timeout=30)"),
        )
        res = run_fmc_export_batch(
            [FmcTarget(name="fmc-66", host="fmc66.example.com", cred_ref="fmc-ro", verify=False)],
            output_dir=out_dir,
        )

    assert len(res.results) == 1
    assert res.results[0].status == "failed"
    assert res.results[0].error is not None
    assert "incomplete" in res.results[0].error.lower() or "readtimeout" in res.results[0].error.lower()
    assert res.exit_code() == 1
    assert not (out_dir / "fmc-66" / "export.json").exists()
    assert not (out_dir / "fmc-66" / "manifest.json").exists()

