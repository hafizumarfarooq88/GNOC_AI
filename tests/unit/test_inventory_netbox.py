"""Unit tests for WP-20 T2: NetBox device inventory export, role mapping, merge, and custom fields."""
from __future__ import annotations

import importlib.util
import json
import pathlib
import subprocess
import sys
from typing import Any
from unittest.mock import MagicMock

import pytest
import responses

from gai.inventory import (
    NETBOX_PLATFORM_SLUGS,
    PLATFORMS,
    SUPPORTED,
    InventoryError,
    export_netbox_inventory,
    load,
    load_role_map,
    map_netbox_role,
)
from gai.ipam_sync.netbox import NetBox
from gai.netbox_readonly import ReadOnlyNetBoxClient

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "netbox"
ENSURE_CF_PATH = ROOT / "deploy" / "netbox" / "ensure_custom_fields.py"


@pytest.fixture(autouse=True)
def _isolate_gai_devices_env(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent host ~/.config/gai/devices.toml from leaking into unit tests."""
    monkeypatch.setenv("GAI_DEVICES", str(tmp_path / "nonexistent-devices.toml"))


def _load_page(n: int) -> dict[str, Any]:
    return json.loads((FIXTURES / f"devices_page_{n}.json").read_text(encoding="utf-8"))


def _register_three_pages(rsps: responses.RequestsMock, base_url: str = "http://netbox.example.com") -> None:
    p1 = _load_page(1)
    p2 = _load_page(2)
    p3 = _load_page(3)
    rsps.add(responses.GET, f"{base_url}/api/dcim/devices/", json=p1, status=200)
    rsps.add(responses.GET, f"{base_url}/api/dcim/devices/?limit=100&offset=100", json=p2, status=200)
    rsps.add(responses.GET, f"{base_url}/api/dcim/devices/?limit=100&offset=200", json=p3, status=200)


def test_platforms_and_supported_mapping() -> None:
    assert SUPPORTED == {"cisco-asa"}
    assert {"cisco-iosxe", "cisco-fmc", "mellanox-onyx", "nvidia-cumulus"} <= set(PLATFORMS.keys())
    assert NETBOX_PLATFORM_SLUGS == {
        "cisco-ios": "ios",
        "cisco-iosxe": "iosxe",
        "cisco-nxos": "nxos",
        "cisco-asa": "asa",
        "cisco-ftd": "ftd",
        "mellanox-onyx": "onyx",
        "nvidia-cumulus": "cumulus",
    }


def test_role_mapping_defaults_overrides_and_reporting() -> None:
    assert map_netbox_role("Access Switch", "access-switch") == (
        "switch",
        "rule:contains('switch'):Access Switch->switch",
    )
    assert map_netbox_role("Border Router", "border-router") == (
        "router",
        "rule:contains('router'):Border Router->router",
    )
    assert map_netbox_role("Perimeter Firewall", "perimeter-firewall") == (
        "perimeter",
        "rule:contains('firewall'):Perimeter Firewall->perimeter",
    )
    assert map_netbox_role("WAN Load Balancer", "wan-load-balancer") == (
        "other",
        "default:WAN Load Balancer->other",
    )
    assert map_netbox_role(None, None) == ("other", "default:<none>->other")

    overrides = load_role_map(
        toml_role_map={"WAN Load Balancer": "internal", "dmz-fw": "internal"},
        env_raw="wan-load-balancer=router,vpn-gw=vpn",
    )
    assert map_netbox_role("WAN Load Balancer", "wan-load-balancer", overrides=overrides) == (
        "router",
        "override:slug=wan-load-balancer->router",
    )
    assert map_netbox_role("DMZ-FW", "dmz-fw", overrides=overrides) == (
        "internal",
        "override:slug=dmz-fw->internal",
    )

    with pytest.raises(InventoryError, match="Invalid role"):
        load_role_map(env_raw="bad-role=not_a_real_role")


@responses.activate
def test_three_page_250_device_export_and_secret_safety(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _register_three_pages(responses)

    # Plant secret env vars for cred_refs to prove the export never resolves or leaks them.
    secret_pw = "SuperSecretDevicePass999!"
    monkeypatch.setenv("GAI_CRED_IOS_LAB_USERNAME", "netops")
    monkeypatch.setenv("GAI_CRED_IOS_LAB_PASSWORD", secret_pw)
    monkeypatch.setenv("GAI_CRED_IOSXE_LAB_USERNAME", "netops")
    monkeypatch.setenv("GAI_CRED_IOSXE_LAB_PASSWORD", secret_pw)

    nb = ReadOnlyNetBoxClient("http://netbox.example.com", "nb-token-dummy")
    export = export_netbox_inventory(nb)

    # All 3 pages read via `next` links.
    assert len(responses.calls) == 3

    # 250 devices exported, 2 cisco-fmc managers separated, 2 skipped (staged + unknown platform).
    assert export.summary.total_devices == 250
    assert len(export.devices) == 250
    assert len(export.managers) == 2
    assert {m.name for m in export.managers} == {"fmc-dc1-01", "fmc-dc2-01"}
    assert all(m.kind == "fmc" for m in export.managers)
    assert len(export.skipped) == 2

    # Every device platform from spec is present.
    platforms_seen = {d.platform for d in export.devices}
    assert {"ios", "iosxe", "nxos", "onyx", "asa", "ftd", "cumulus"} == platforms_seen

    by_name = {d.name: d for d in export.devices}
    assert "fmc-dc1-01" not in by_name

    # Edge cases are kept in the list with explicit reasons, never dropped.
    no_ip = by_name["sw-dc2-no-ip-010"]
    assert no_ip.configured_for_backup is False
    assert no_ip.backup_enabled is False
    assert no_ip.not_configured_reason and "missing_mgmt_host" in no_ip.not_configured_reason

    no_cred = by_name["rtr-dc2-no-cred-020"]
    assert no_cred.configured_for_backup is False
    assert no_cred.backup_enabled is False
    assert no_cred.not_configured_reason and "missing_cred_ref" in no_cred.not_configured_reason

    backup_off = by_name["sw-dc2-backup-off-030"]
    assert backup_off.configured_for_backup is False
    assert backup_off.backup_enabled is False
    assert backup_off.not_configured_reason and "backup_disabled" in backup_off.not_configured_reason

    cf_mgmt = by_name["sw-dc2-mgmt-cf-040"]
    assert cf_mgmt.mgmt_host == "198.51.100.40"
    assert cf_mgmt.configured_for_backup is True

    port_dev = by_name["dev-dc1-005"]
    assert port_dev.port == 2222

    # Every device has an explicit role mapping explanation.
    assert all(d.role_mapping for d in export.devices)

    # Export JSON never holds any secret.
    dumped = export.model_dump_json()
    assert secret_pw not in dumped
    assert "nb-token-dummy" not in dumped


@responses.activate
def test_invalid_cred_ref_is_rejected_and_never_copied_to_export() -> None:
    bad_secret_like_ref = "p@ssword=DoNotLeak!"
    responses.add(
        responses.GET,
        "http://netbox.example.com/api/dcim/devices/",
        json={
            "count": 1,
            "next": None,
            "results": [
                {
                    "id": 901,
                    "name": "sw-bad-ref",
                    "status": {"value": "active"},
                    "role": {"name": "Access Switch", "slug": "access-switch"},
                    "platform": {"name": "Cisco IOS", "slug": "cisco-ios"},
                    "site": {"name": "DC1", "slug": "dc1"},
                    "primary_ip4": {"address": "192.0.2.90/24"},
                    "custom_fields": {
                        "gai_cred_ref": bad_secret_like_ref,
                        "gai_enable_ref": "../bad",
                        "gai_backup": True,
                        "gai_port": 70000,
                    },
                }
            ],
        },
        status=200,
    )
    nb = ReadOnlyNetBoxClient("http://netbox.example.com", "tok")
    export = export_netbox_inventory(nb)
    assert len(export.devices) == 1
    dev = export.devices[0]
    assert dev.cred_ref is None
    assert dev.enable_ref is None
    assert dev.configured_for_backup is False
    assert dev.not_configured_reason is not None
    assert "invalid_cred_ref" in dev.not_configured_reason
    assert "invalid_enable_ref" in dev.not_configured_reason
    assert "invalid_port" in dev.not_configured_reason
    assert bad_secret_like_ref not in export.model_dump_json()


@responses.activate
def test_devices_toml_overrides_netbox_and_role_map(tmp_path: pathlib.Path) -> None:
    _register_three_pages(responses)
    toml_path = tmp_path / "devices.toml"
    toml_path.write_text(
        """
[netbox]
url = "http://netbox.example.com"
token_ref = "netbox"

[role_map]
"WAN Load Balancer" = "internal"

[[device]]
name = "dev-dc1-001"
host = "10.100.1.1"
platform = "cisco-ios"
site = "DC1"
cred_ref = "replay-cred"
port = 2022
replay = "tests/fixtures/ios/demo"

[[device]]
name = "asa-replay-only"
host = "192.0.2.250"
platform = "cisco-asa"
site = "LAB"
cred_ref = "asa-lab"
role = "perimeter"
replay = "tests/fixtures/asa/demo"
""",
        encoding="utf-8",
    )
    nb = ReadOnlyNetBoxClient("http://netbox.example.com", "tok")
    export = export_netbox_inventory(nb, inventory_path=str(toml_path))
    by_name = {d.name: d for d in export.devices}

    overridden = by_name["dev-dc1-001"]
    assert overridden.source == "devices.toml+netbox"
    assert overridden.netbox_id == 1
    assert overridden.cred_ref == "replay-cred"
    assert overridden.port == 2022
    assert overridden.replay == "tests/fixtures/ios/demo"

    toml_only = by_name["asa-replay-only"]
    assert toml_only.source == "devices.toml"
    assert toml_only.netbox_id is None
    assert toml_only.platform == "asa"
    assert toml_only.role == "perimeter"

    # Device #50 in fixture has role "WAN Load Balancer", mapped by [role_map] in devices.toml.
    assert by_name["dev-dc2-050"].role == "internal"
    assert "override:" in by_name["dev-dc2-050"].role_mapping


@responses.activate
def test_cli_export_json_dry_run_and_apply(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _register_three_pages(responses)
    monkeypatch.setenv("NETBOX_URL", "http://netbox.example.com")
    monkeypatch.setenv("GAI_CRED_NETBOX_USERNAME", "api")
    monkeypatch.setenv("GAI_CRED_NETBOX_PASSWORD", "nb-token-dummy")

    out_file = tmp_path / "export.json"
    # (QA WP-20 T2: no subprocess run against a real hostname; the export is tested in-process below.)

    help_proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "netbox-device-inventory-export.py"), "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "--apply" in help_proc.stdout
    assert "--dry-run" in help_proc.stdout

    # Load script module and call main() in-process with responses active + mocked DB.
    spec = importlib.util.spec_from_file_location(
        "netbox_device_inventory_export_mod",
        ROOT / "scripts" / "netbox-device-inventory-export.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # 1. Default run (no --apply): writes --output JSON, does not call DB apply.
    args = mod.make_parser().parse_args(["--output", str(out_file), "--json"])
    res = mod.main(args)
    assert res.exit_code() == 0
    assert out_file.is_file()
    doc = json.loads(out_file.read_text(encoding="utf-8"))
    assert doc["summary"]["total_devices"] == 250
    assert len(doc["devices"]) == 250
    assert len(doc["managers"]) == 2

    # 2. --apply --dry-run does not touch DB.
    _register_three_pages(responses)
    called_db = MagicMock()
    monkeypatch.setattr(mod, "apply_inventory_export", called_db)
    args_dry = mod.make_parser().parse_args(["--apply", "--dry-run", "--json"])
    res_dry = mod.main(args_dry)
    assert res_dry.exit_code() == 0
    called_db.assert_not_called()

    # 3. --apply (without --dry-run) calls apply_inventory_export.
    _register_three_pages(responses)
    called_db.return_value = MagicMock(
        managers_upserted=2,
        devices_upserted=250,
        devices_disabled=0,
        failed_devices=[],
        mark_missing_refused=None,
        mark_missing_skipped=None,
    )
    args_apply = mod.make_parser().parse_args(["--apply", "--json"])
    res_apply = mod.main(args_apply)
    assert res_apply.exit_code() == 0
    called_db.assert_called_once()
    assert called_db.call_args.kwargs["mark_missing"] is True
    assert called_db.call_args.kwargs["allow_mass_disable"] is False

    # 4. QA F1: --skip-netbox never marks devices missing.
    called_db.reset_mock()
    args_skip = mod.make_parser().parse_args(["--apply", "--skip-netbox", "--json"])
    mod.main(args_skip)
    if called_db.called:
        assert called_db.call_args.kwargs["mark_missing"] is False

    # 5. QA F1: a refusal from the database is reported as a failed "inventory" line.
    _register_three_pages(responses)
    called_db.reset_mock()
    called_db.return_value.mark_missing_refused = "refusing to mark 60 of 250 enabled devices missing (limit 50)"
    res_ref = mod.main(mod.make_parser().parse_args(["--apply", "--json"]))
    assert res_ref.exit_code() != 0
    inv = [r for r in res_ref.results if r.device == "inventory"]
    assert inv and inv[0].status == "failed" and "refusing to mark 60" in (inv[0].error or "")


def test_netbox_devices_sync_still_works_for_asa(tmp_path: pathlib.Path) -> None:
    """Prompt #5: keep scripts/netbox-devices-sync.py working unchanged for ASA."""
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "netbox-devices-sync.py"),
            "--inventory",
            str(ROOT / "deploy" / "devices.example.toml"),
            "--dry-run",
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    # Devices in devices.example.toml are unreachable placeholders, so it parses inventory and reports device results.
    doc = json.loads(proc.stdout)
    assert doc["collector"] == "netbox-devices-sync"
    assert len(doc["results"]) == 2


def test_ensure_custom_fields_idempotent_against_mock_netbox() -> None:
    spec = importlib.util.spec_from_file_location("ensure_custom_fields_mod", ENSURE_CF_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _MockNetBox(NetBox):
        def __init__(self) -> None:
            super().__init__("http://netbox.example.com", "nb-token-dummy")
            self.fields: dict[str, dict[str, Any]] = {}
            self.posts = 0
            self.patches = 0
            self.deletes = 0

        def list(self, path: str, **params: Any) -> list[dict[str, Any]]:
            assert path == "extras/custom-fields/"
            return list(self.fields.values())

        def create(self, path: str, data: dict[str, Any]) -> dict[str, Any]:
            assert path == "extras/custom-fields/"
            self.posts += 1
            obj = {**data, "id": self.posts}
            self.fields[data["name"]] = obj
            return obj

        def update(self, path: str, obj_id: int, data: dict[str, Any]) -> dict[str, Any]:
            self.patches += 1
            return data

    nb = _MockNetBox()
    first = mod.ensure_custom_fields(nb)
    assert first.created == [
        "gai_cred_ref",
        "gai_enable_ref",
        "gai_backup",
        "gai_port",
        "gai_transport",
        "gai_mgmt_host",
    ]
    assert first.existing == []
    assert nb.posts == 6
    assert nb.patches == 0

    # Second run: all 6 exist -> zero POSTs/PATCHes, succeeds cleanly.
    second = mod.ensure_custom_fields(nb)
    assert second.created == []
    assert second.existing == [
        "gai_cred_ref",
        "gai_enable_ref",
        "gai_backup",
        "gai_port",
        "gai_transport",
        "gai_mgmt_host",
    ]
    assert nb.posts == 6
    assert nb.patches == 0

    # Partial existing: 2 exist, 4 missing -> creates only the 4 missing fields.
    nb_partial = _MockNetBox()
    nb_partial.fields["gai_cred_ref"] = {"id": 1, "name": "gai_cred_ref"}
    nb_partial.fields["gai_backup"] = {"id": 2, "name": "gai_backup"}
    partial = mod.ensure_custom_fields(nb_partial)
    assert partial.created == ["gai_enable_ref", "gai_port", "gai_transport", "gai_mgmt_host"]
    assert partial.existing == ["gai_cred_ref", "gai_backup"]
    assert nb_partial.posts == 4


def _empty_device_list(tmp_path: pathlib.Path) -> pathlib.Path:
    """The device list a fresh install writes (deploy/lib.sh render_empty_devices_toml)."""
    out = subprocess.run(
        ["bash", "-c", 'source deploy/lib.sh && render_empty_devices_toml deploy/devices.example.toml'],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    dest = tmp_path / "devices.toml"
    dest.write_text(out, encoding="utf-8")
    return dest


def test_netbox_devices_sync_skips_an_empty_device_list(tmp_path: pathlib.Path) -> None:
    """A fresh install's empty device list is "nothing to sync", not a failed run every 30 minutes."""
    inv_path = _empty_device_list(tmp_path)
    assert "[[device]]" not in [line.strip() for line in inv_path.read_text().splitlines()]
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "netbox-devices-sync.py"),
         "--inventory", str(inv_path), "--json"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    assert [r["status"] for r in doc["results"]] == ["skipped"]
    assert "nothing to sync" in doc["results"][0]["changes"][0]


def test_ensure_devices_toml_creates_empties_placeholders_and_keeps_edits(tmp_path: pathlib.Path) -> None:
    """install.sh: a new device list starts empty; an untouched example is emptied; edits are kept."""
    example = ROOT / "deploy" / "devices.example.toml"
    edited = tmp_path / "edited.toml"
    edited.write_text(example.read_text().replace("192.0.2.10", "10.1.1.1"), encoding="utf-8")
    untouched = tmp_path / "untouched.toml"
    untouched.write_bytes(example.read_bytes())
    script = (
        "source deploy/lib.sh; "
        f'echo "new=$(ensure_devices_toml {tmp_path}/new.toml {example})"; '
        f'echo "again=$(ensure_devices_toml {tmp_path}/new.toml {example})"; '
        f'echo "untouched=$(ensure_devices_toml {untouched} {example})"; '
        f'echo "edited=$(ensure_devices_toml {edited} {example})"'
    )
    out = subprocess.run(["bash", "-c", script], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    assert out.split() == ["new=created", "again=", "untouched=emptied", "edited="]
    for p in (tmp_path / "new.toml", untouched):
        assert not [ln for ln in p.read_text().splitlines() if ln.strip() == "[[device]]"]
        assert load(str(p), state=tmp_path / "state.json", allow_empty=True).devices == []
    assert "10.1.1.1" in edited.read_text()
    assert "[[device]]" in edited.read_text()


def test_ensure_devices_toml_empties_a_copy_of_an_earlier_example(tmp_path: pathlib.Path) -> None:
    """T12 lab gate D-10: a copy of an earlier devices.example.toml holds only placeholder devices and
    made the NetBox sync fail every 30 minutes; it is emptied like a copy of the current example."""
    example = ROOT / "deploy" / "devices.example.toml"
    old = subprocess.run(["git", "show", "8035b12:deploy/devices.example.toml"], cwd=ROOT,
                         capture_output=True, check=False)
    if old.returncode != 0:
        pytest.skip("git history for the earlier example is not available (shallow clone)")
    stale = tmp_path / "stale.toml"
    stale.write_bytes(old.stdout)
    script = f'source deploy/lib.sh; echo "stale=$(ensure_devices_toml {stale} {example})"'
    out = subprocess.run(["bash", "-c", script], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    assert out.split() == ["stale=emptied"]
    assert load(str(stale), state=tmp_path / "state.json", allow_empty=True).devices == []


def test_past_example_hashes_are_real_past_versions() -> None:
    """Every hash in GAI_PAST_DEVICE_EXAMPLES is 64 hex characters and not the current example."""
    import hashlib
    import re as _re

    lib = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    block = _re.search(r"GAI_PAST_DEVICE_EXAMPLES=\((.*?)\)", lib, _re.S)
    assert block
    hashes = block.group(1).split()
    current = hashlib.sha256((ROOT / "deploy" / "devices.example.toml").read_bytes()).hexdigest()
    assert hashes and all(_re.fullmatch(r"[0-9a-f]{64}", h) for h in hashes)
    assert current not in hashes
