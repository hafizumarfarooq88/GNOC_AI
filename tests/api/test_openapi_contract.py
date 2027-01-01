"""OpenAPI 3.1 contract tests and deterministic dump verification."""
from __future__ import annotations

import json
import pathlib

from fastapi import FastAPI
from fastapi.testclient import TestClient

from gai.api.app import dump_openapi


def test_openapi_schema_is_3_1_with_expected_paths_and_security(client: TestClient) -> None:
    resp = client.get("/api/v1/openapi.json")
    assert resp.status_code == 200
    spec = resp.json()
    assert spec["openapi"].startswith("3.1.")
    assert set(spec["paths"].keys()) == {
        "/api/v1/health",
        "/api/v1/ready",
        "/api/v1/me",
        "/api/v1/dashboard",
        "/api/v1/fcrs",
        "/api/v1/fcrs/check-duplicate",
        "/api/v1/fcrs/preview-word",
        "/api/v1/fcrs/upload",
        "/api/v1/fcrs/{fcr_id}",
        "/api/v1/fcrs/{fcr_id}/analyse",
        "/api/v1/fcrs/{fcr_id}/attachments/{attachment_id}",
        "/api/v1/fcrs/{fcr_id}/evidence.zip",
        "/api/v1/runs",
        "/api/v1/runs/{run_id}",
        "/api/v1/runs/{run_id}/events",
        "/api/v1/artifacts/{artifact_id}",
        "/api/v1/devices",
        "/api/v1/devices/{device_id}",
        "/api/v1/devices/{device_id}/sync",
        "/api/v1/devices/{device_id}/snapshots",
        "/api/v1/devices/{device_id}/versions",
        "/api/v1/devices/{device_id}/show-outputs",
        "/api/v1/devices/{device_id}/show-outputs/diff",
        "/api/v1/devices/{device_id}/diff",
        "/api/v1/backups",
        "/api/v1/backups/{job_ref}",
        "/api/v1/backups/{job_ref}/cancel",
        "/api/v1/backups/{job_ref}/download",
        "/api/v1/backup-reports",
        "/api/v1/compare",
        "/api/v1/versions/{version_id}/download",
        "/api/v1/versions/{version_id}/drift-resolution",
        "/api/v1/versions/download-zip",
        "/api/v1/show-outputs/{output_id}/download",
        "/api/v1/backup-schedules",
        "/api/v1/backup-schedules/{schedule_id}",
        "/api/v1/backup-schedules/{schedule_id}/pause",
        "/api/v1/backup-schedules/{schedule_id}/resume",
        "/api/v1/command-sets",
        "/api/v1/command-sets/validate",
        "/api/v1/command-sets/{set_id}",
        "/api/v1/flow-check",
        "/api/v1/network/capabilities",
        "/api/v1/search",
        "/api/v1/admin/integrations",
        "/api/v1/admin/integrations/ticketing/{provider}",
        "/api/v1/admin/integrations/ticketing/{provider}/token",
        "/api/v1/admin/integrations/ticketing/{provider}/check",
        "/api/v1/admin/integrations/ticketing/{provider}/fields",
        "/api/v1/admin/integrations/ticketing/{provider}/enabled",
        "/api/v1/admin/integrations/runs/{run_id}/events",
    }
    schemes = spec.get("components", {}).get("securitySchemes", {})
    assert any(s.get("type") == "http" and s.get("scheme") == "bearer" for s in schemes.values())


def test_dump_openapi_writes_deterministic_json(tmp_path: pathlib.Path, api_app: FastAPI) -> None:
    out1 = tmp_path / "openapi1.json"
    out2 = tmp_path / "openapi2.json"
    dump_openapi(out1, app_instance=api_app)
    dump_openapi(out2, app_instance=api_app)
    txt1 = out1.read_text(encoding="utf-8")
    txt2 = out2.read_text(encoding="utf-8")
    assert txt1 == txt2
    parsed = json.loads(txt1)
    assert parsed["openapi"].startswith("3.1.")
