"""API tests for GET /api/v1/network/capabilities (WP-22 T7)."""
from __future__ import annotations

import pathlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from gai.api.rbac import ROLE_PERMISSIONS, Permission, Role

from .helpers import KeyPair
from .test_rbac import ALL_ROLES_AND_NONE

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DUMMY_VENDOR_ROOT = REPO_ROOT / "tests" / "contract" / "dummy_vendor"


def test_network_capabilities_rbac_matrix(
    api_app: FastAPI,
    primary_keypair: KeyPair,
) -> None:
    """Requires authentication (401) and Permission.DEVICE_READ across all 7 roles + ungrouped."""
    with TestClient(api_app) as tc:
        assert tc.get("/api/v1/network/capabilities").status_code == 401

        for role_label, token_roles in ALL_ROLES_AND_NONE:
            tok = primary_keypair.mint_token(username=f"user.{role_label}", roles=list(token_roles))
            perms = ROLE_PERMISSIONS[Role(token_roles[0])] if token_roles else frozenset()
            resp = tc.get(
                "/api/v1/network/capabilities",
                headers={"Authorization": f"Bearer {tok}"},
            )
            expected = 200 if Permission.DEVICE_READ in perms else 403
            assert resp.status_code == expected, f"role={role_label}: got {resp.status_code}"
            if expected == 200:
                body = resp.json()
                assert "vendors" in body
                assert isinstance(body["vendors"], list)


def test_network_capabilities_discovers_entrypoint_vendor(
    client: TestClient,
    primary_keypair: KeyPair,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    di = tmp_path / "dummy_vendor-0.1.0.dist-info"
    di.mkdir()
    (di / "METADATA").write_text("Metadata-Version: 2.1\nName: dummy-vendor\nVersion: 0.1.0\n")
    (di / "entry_points.txt").write_text("[gai.vendors]\ndummy = dummy_vendor.meta:META\n")

    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.syspath_prepend(str(DUMMY_VENDOR_ROOT))

    tok = primary_keypair.mint_token(roles=["gai-engineer"])
    resp = client.get("/api/v1/network/capabilities", headers={"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 200
    vendors = resp.json()["vendors"]
    by_id = {v["vendor_id"]: v for v in vendors}
    assert "dummy" in by_id
    assert by_id["dummy"] == {
        "vendor_id": "dummy",
        "display_name": "Dummy Reference Vendor",
        "platforms": ["dummy_os"],
        "capabilities": ["l2_check", "parse", "switch_plan"],
        "item_kinds": ["trunk_vlan_add", "vlan_create"],
    }
