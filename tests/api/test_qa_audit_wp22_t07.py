"""QA audit of WP-22 T7 (PR #92): API-side failing tests for AUDIT-T7-3 and AUDIT-T7-4.

See docs/qa/audits/WP-22-T07.md. Each test is ``xfail(strict=True)`` until the defect is fixed.
"""
from __future__ import annotations

import pathlib
import sys

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from gai.vendors import VendorError, get_vendor, list_vendor_metas

from .helpers import KeyPair

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DUMMY_VENDOR_ROOT = REPO_ROOT / "tests" / "contract" / "dummy_vendor"


def _register(tmp_path: pathlib.Path, dist: str, lines: str) -> None:
    di = tmp_path / f"{dist}-0.1.0.dist-info"
    di.mkdir()
    (di / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {dist}\nVersion: 0.1.0\n")
    (di / "entry_points.txt").write_text(f"[gai.vendors]\n{lines}\n")


def test_audit_t7_3_broken_plugin_does_not_take_down_discovery(
    api_app: FastAPI,
    primary_keypair: KeyPair,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _register(tmp_path, "dummy_vendor", "dummy = dummy_vendor.meta:META")
    _register(tmp_path, "broken_vendor", "broken = broken_vendor_missing.meta:META")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.syspath_prepend(str(DUMMY_VENDOR_ROOT))

    tok = primary_keypair.mint_token(roles=["gai-engineer"])
    with TestClient(api_app, raise_server_exceptions=False) as tc:
        resp = tc.get("/api/v1/network/capabilities", headers={"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 200, resp.status_code
    assert "dummy" in {v["vendor_id"] for v in resp.json()["vendors"]}
    assert get_vendor("dummy").vendor_id == "dummy"


def test_audit_t7_4_discovery_refuses_full_module_entry_points(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _register(tmp_path, "dummy_vendor", "dummy = dummy_vendor.vendor:DummyVendor")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.syspath_prepend(str(DUMMY_VENDOR_ROOT))
    for mod in ("dummy_vendor.vendor", "dummy_vendor"):
        monkeypatch.delitem(sys.modules, mod, raising=False)

    try:
        list_vendor_metas()
    except VendorError:
        pass  # refusing the entry point is an acceptable fix
    assert "dummy_vendor.vendor" not in sys.modules
