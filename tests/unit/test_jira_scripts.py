"""CLI and worker allowlist unit tests for jira-connection-check.py and jira-fields-collect.py."""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

import pytest
import responses

from gai.integrations.settings import StoredIntegrationSettings
from gai.secrets import Credential
from gai.worker.allowlist import ALLOWED_SCRIPTS

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "jira"


def _load_fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_jira_scripts_allowlisted_retry_safe_in_worker() -> None:
    for script_name in ("jira-connection-check.py", "jira-fields-collect.py"):
        assert script_name in ALLOWED_SCRIPTS
        assert ALLOWED_SCRIPTS[script_name].retry_safe is True
        # Parser factory accepts standard check/collect flags cleanly without crashing.
        parser = ALLOWED_SCRIPTS[script_name].parser_factory()
        ns = parser.parse_args(["--settings-version", "1", "--json"])
        assert ns.settings_version == 1
        assert ns.json is True


def test_jira_connection_check_cli_manual_and_settings_version_modes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    """AC 1 & C3: Check script runs in settings-version mode and manual mode, keeping preview out of JSON stdout."""
    import importlib.util

    script_path = ROOT / "scripts" / "jira-connection-check.py"
    spec = importlib.util.spec_from_file_location("jira_connection_check", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    stored = StoredIntegrationSettings(
        id=7,
        kind="ticketing",
        provider="jira_cloud",
        name="main",
        version=3,
        config={
            "site_url": "https://example.atlassian.net",
            "token_type": "classic",
            "account_email": "gai-bot@example.com",
            "project_key": "SD",
            "request_type_id": "10100",
            "intake_jql": "project = SD",
            "business_approved_status": "Business Approved",
            "field_mapping": {"source": "customfield_10044"},
        },
        credential_ref="ticketing-jira-cloud-main",
        token_set_at=datetime.now(UTC),
        token_set_by="admin",
        token_expires_on=None,
        enabled=False,
        updated_at=datetime.now(UTC),
        updated_by="admin",
    )

    recorded_checks: list[tuple[int, int, str]] = []

    @contextmanager
    def _fake_connect():
        yield object()

    monkeypatch.setattr(mod, "db_connect", _fake_connect)
    monkeypatch.setattr(mod, "load_ticketing_settings", lambda _conn, _provider="jira_cloud", name="main": stored)
    monkeypatch.setattr(
        mod,
        "record_check_outcome",
        lambda _conn, *, integration_id, settings_version, outcome, steps, run_id, checked_by: recorded_checks.append(
            (integration_id, settings_version, outcome)
        ),
    )
    monkeypatch.setattr(mod, "audit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        mod,
        "get_secret",
        lambda _ref: Credential(username="gai-bot@example.com", password="planted-check-secret-999"),
    )
    monkeypatch.setattr(
        "gai.ticketing.jira_cloud.provider.probe_tls_endpoint",
        lambda host, port=443, timeout=10.0, ca_bundle=None: (True, "TLS ok"),
    )

    api_prefix = "https://example.atlassian.net/rest/api/3"
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, f"{api_prefix}/myself", json=_load_fixture("myself.json"), status=200)
        rsps.add(responses.GET, f"{api_prefix}/project/SD", json=_load_fixture("project.json"), status=200)
        rsps.add(responses.GET, f"{api_prefix}/issuetype/project", json=_load_fixture("issuetypes.json"), status=200)
        rsps.add(responses.GET, f"{api_prefix}/field", json=_load_fixture("fields.json"), status=200)
        rsps.add(responses.POST, f"{api_prefix}/jql/parse", json=_load_fixture("jql_parse_ok.json"), status=200)
        rsps.add(
            responses.GET,
            f"{api_prefix}/issue/SD-42",
            json={"key": "SD-42", "fields": {"customfield_10044": "CANARY-TRANSIENT-PREVIEW-TEXT"}},
            status=200,
        )
        rsps.add(responses.GET, f"{api_prefix}/mypermissions", json=_load_fixture("mypermissions_ok.json"), status=200)

        out_file = tmp_path / "check_out.json"
        rc = mod.main_cli(
            [
                "--settings-version",
                "3",
                "--sample-issue",
                "SD-42",
                "--run-id",
                "integration-check-00000000-0000-4000-8000-000000000002",
                "--checked-by",
                "admin-user",
                "--output",
                str(out_file),
                "--json",
            ]
        )
        assert rc == 0
        assert recorded_checks == [(7, 3, "passed")]
        payload = out_file.read_text(encoding="utf-8")
        assert "planted-check-secret-999" not in payload
        assert "CANARY-TRANSIENT-PREVIEW-TEXT" not in payload

    # Manual --input mode dry-run works offline with zero DB required.
    input_file = tmp_path / "manual_cfg.json"
    input_file.write_text(json.dumps(stored.config), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(script_path), "--input", str(input_file), "--dry-run", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    doc = json.loads(proc.stdout)
    assert doc["collector"] == "jira-connection-check"


def test_jira_fields_collect_cli_outputs_pickers(monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path) -> None:
    import importlib.util

    script_path = ROOT / "scripts" / "jira-fields-collect.py"
    spec = importlib.util.spec_from_file_location("jira_fields_collect", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    input_file = tmp_path / "cfg.json"
    input_file.write_text(
        json.dumps(
            {
                "site_url": "https://example.atlassian.net",
                "token_type": "classic",
                "account_email": "gai-bot@example.com",
                "project_key": "SD",
            }
        ),
        encoding="utf-8",
    )
    out_file = tmp_path / "fields.json"
    monkeypatch.setenv("GAI_CRED_TICKETING_JIRA_CLOUD_MAIN_USERNAME", "gai-bot@example.com")
    monkeypatch.setenv("GAI_CRED_TICKETING_JIRA_CLOUD_MAIN_PASSWORD", "synthetic-jira-token-value")

    api_prefix = "https://example.atlassian.net/rest/api/3"
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, f"{api_prefix}/project/SD", json=_load_fixture("project.json"), status=200)
        rsps.add(responses.GET, f"{api_prefix}/field", json=_load_fixture("fields.json"), status=200)
        rsps.add(responses.GET, f"{api_prefix}/issuetype/project", json=_load_fixture("issuetypes.json"), status=200)
        rsps.add(responses.GET, f"{api_prefix}/project/SD/statuses", json=_load_fixture("statuses.json"), status=200)

        rc = mod.main_cli(
            [
                "--input",
                str(input_file),
                "--credential-ref",
                "ticketing-jira-cloud-main",
                "--output",
                str(out_file),
                "--json",
            ]
        )
        assert rc == 0
        data = json.loads(out_file.read_text(encoding="utf-8"))
        assert "fields" in data
        assert "issue_types" in data
        assert "statuses" in data
