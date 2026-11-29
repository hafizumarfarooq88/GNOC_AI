"""Offline unit tests for Jira Cloud URL allowlist (C4), transport, 8-step check, and C3 transient previews."""
from __future__ import annotations

import json
import pathlib
from typing import Any

import pytest
import responses

from gai.secrets import Credential
from gai.ticketing.base import ConnectionCheckStep, SamplePreviewRow
from gai.ticketing.jira_cloud.models import validate_jira_site_url
from gai.ticketing.jira_cloud.provider import JiraCloudProvider

FIXTURES = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "jira"


def _load_fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _base_config(**overrides: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "site_url": "https://example.atlassian.net",
        "token_type": "classic",
        "account_email": "gai-bot@example.com",
        "project_key": "SD",
        "request_type_id": "10100",
        "intake_jql": 'project = SD AND status = "Business Approved"',
        "business_approved_status": "Business Approved",
        "field_mapping": {
            "source": "customfield_10044",
            "destination": "customfield_10045",
            "ports": "customfield_10046",
        },
    }
    cfg.update(overrides)
    return cfg


def _register_happy_jira_endpoints(api_prefix: str = "https://example.atlassian.net/rest/api/3") -> None:
    responses.add(responses.GET, f"{api_prefix}/myself", json=_load_fixture("myself.json"), status=200)
    responses.add(responses.GET, f"{api_prefix}/project/SD", json=_load_fixture("project.json"), status=200)
    responses.add(
        responses.GET,
        f"{api_prefix}/issuetype/project",
        json=_load_fixture("issuetypes.json"),
        status=200,
    )
    responses.add(responses.GET, f"{api_prefix}/field", json=_load_fixture("fields.json"), status=200)
    responses.add(responses.POST, f"{api_prefix}/jql/parse", json=_load_fixture("jql_parse_ok.json"), status=200)
    responses.add(responses.GET, f"{api_prefix}/issue/SD-42", json=_load_fixture("issue_sample.json"), status=200)
    responses.add(responses.GET, f"{api_prefix}/mypermissions", json=_load_fixture("mypermissions_ok.json"), status=200)


@pytest.mark.parametrize(
    ("raw_url", "allowed_hosts", "expected"),
    [
        ("https://example.atlassian.net", (), "https://example.atlassian.net"),
        ("https://my-corp.sandbox.atlassian.net:443", (), "https://my-corp.sandbox.atlassian.net"),
        ("HTTPS://EXAMPLE.ATLASSIAN.NET/", (), "https://example.atlassian.net"),
        ("https://mock-jira.example.com", ("mock-jira.example.com",), "https://mock-jira.example.com"),
        ("https://mock-jira.local:443", ("MOCK-JIRA.LOCAL",), "https://mock-jira.local"),
        ("http://example.atlassian.net", (), None),
        ("https://atlassian.net", (), None),
        ("https://evilatlassian.net", (), None),
        ("https://atlassian.net.evil.example", (), None),
        ("https://example.atlassian.net.", (), None),
        ("https://example.atlassian.net:8443", (), None),
        ("https://user@example.atlassian.net", (), None),
        ("https://user:pass@example.atlassian.net", (), None),
        ("https://example.atlassian.net/jira", (), None),
        ("https://example.atlassian.net?a=1", (), None),
        ("https://example.atlassian.net#frag", (), None),
        ("https://198.51.100.10", (), None),
        ("https://[2001:db8::1]", (), None),
        ("https://198.51.100.10", ("198.51.100.10",), None),
        ("ftp://example.atlassian.net", (), None),
    ],
)
def test_site_url_label_boundary_validation_parametrised(
    raw_url: str,
    allowed_hosts: tuple[str, ...],
    expected: str | None,
) -> None:
    """C4: Enforce exact label-boundary host matching, HTTPS/port 443, and reject tricks/IPs/userinfo."""
    if expected is None:
        with pytest.raises(ValueError):
            validate_jira_site_url(raw_url, allowed_hosts=allowed_hosts)
    else:
        assert validate_jira_site_url(raw_url, allowed_hosts=allowed_hosts) == expected


@responses.activate
def test_classic_and_scoped_token_urls_and_edge_tenant_info(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "gai.ticketing.jira_cloud.provider.probe_tls_endpoint",
        lambda host, port=443, timeout=10.0, ca_bundle=None: (True, "TLS 1.3 certificate verified"),
    )
    provider = JiraCloudProvider()
    cred = Credential(username="gai-bot@example.com", password="synthetic-jira-token-value")

    # Classic URL uses https://example.atlassian.net/rest/api/3/...
    _register_happy_jira_endpoints("https://example.atlassian.net/rest/api/3")
    report_classic = provider.run_check(_base_config(token_type="classic"), cred)
    assert report_classic.outcome == "passed"
    assert [s.id for s in report_classic.steps] == [
        "connectivity",
        "auth",
        "project",
        "issue_type",
        "fields",
        "jql",
        "sample_preview",
        "permissions",
    ]
    assert report_classic.steps[1].status == "pass"
    assert "GAI Service Account (Example)" in report_classic.steps[1].summary

    responses.reset()
    # Scoped token resolves tenant_info -> https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3/...
    tenant = _load_fixture("tenant_info.json")
    responses.add(responses.GET, "https://example.atlassian.net/_edge/tenant_info", json=tenant, status=200)
    _register_happy_jira_endpoints(f"https://api.atlassian.com/ex/jira/{tenant['cloudId']}/rest/api/3")
    report_scoped = provider.run_check(_base_config(token_type="scoped"), cred)
    assert report_scoped.outcome == "passed"
    assert any("/_edge/tenant_info" in c.request.url for c in responses.calls)
    assert any(f"https://api.atlassian.com/ex/jira/{tenant['cloudId']}/rest/api/3/myself" == c.request.url for c in responses.calls)


@responses.activate
def test_rejects_http_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "gai.ticketing.jira_cloud.provider.probe_tls_endpoint",
        lambda host, port=443, timeout=10.0, ca_bundle=None: (True, "TLS ok"),
    )
    responses.add(
        responses.GET,
        "https://example.atlassian.net/rest/api/3/myself",
        status=302,
        headers={"Location": "https://attacker.example/steal"},
    )
    provider = JiraCloudProvider()
    cred = Credential(username="gai-bot@example.com", password="synthetic-jira-token-value")
    report = provider.run_check(_base_config(), cred)
    assert report.outcome == "failed"
    auth_step = next(s for s in report.steps if s.id == "auth")
    assert auth_step.status == "fail"
    assert "redirect" in auth_step.summary.lower()
    assert not any("attacker.example" in c.request.url for c in responses.calls)


@pytest.mark.parametrize(
    ("scenario", "failed_step_id", "expected_hint_substr"),
    [
        ("http_401", "auth", "wrong, revoked, or expired"),
        ("http_403", "auth", "no jira access"),
        ("http_404_project", "project", "project key"),
        ("missing_request_type", "issue_type", "issue type"),
        ("missing_field", "fields", "customfield_99999"),
        ("field_type_mismatch", "fields", "incompatible"),
        ("bad_jql", "jql", "badfield"),
        ("rate_limit_429", "auth", "429"),
        ("server_5xx", "auth", "503"),
        ("tls_error", "connectivity", "tls"),
        ("timeout", "connectivity", "timed out"),
    ],
)
@responses.activate
def test_check_failures_parametrised(
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    failed_step_id: str,
    expected_hint_substr: str,
) -> None:
    """AC 2: Parametrised failure scenarios produce clear actionable errors and fail safely."""
    monkeypatch.setattr("gai.ticketing.jira_cloud.client.time.sleep", lambda _s: None)
    if scenario == "tls_error":
        monkeypatch.setattr(
            "gai.ticketing.jira_cloud.provider.probe_tls_endpoint",
            lambda host, port=443, timeout=10.0, ca_bundle=None: (False, "TLS handshake failed: CERTIFICATE_VERIFY_FAILED"),
        )
    elif scenario == "timeout":
        monkeypatch.setattr(
            "gai.ticketing.jira_cloud.provider.probe_tls_endpoint",
            lambda host, port=443, timeout=10.0, ca_bundle=None: (False, "Connection timed out after 10s"),
        )
    else:
        monkeypatch.setattr(
            "gai.ticketing.jira_cloud.provider.probe_tls_endpoint",
            lambda host, port=443, timeout=10.0, ca_bundle=None: (True, "TLS ok"),
        )

    api_prefix = "https://example.atlassian.net/rest/api/3"
    cfg = _base_config()

    if scenario == "http_401":
        responses.add(responses.GET, f"{api_prefix}/myself", status=401)
    elif scenario == "http_403":
        responses.add(responses.GET, f"{api_prefix}/myself", status=403)
    elif scenario == "rate_limit_429":
        for _ in range(4):
            responses.add(responses.GET, f"{api_prefix}/myself", status=429, headers={"Retry-After": "1"})
    elif scenario == "server_5xx":
        for _ in range(3):
            responses.add(responses.GET, f"{api_prefix}/myself", status=503)
    else:
        responses.add(responses.GET, f"{api_prefix}/myself", json=_load_fixture("myself.json"), status=200)
        if scenario == "http_404_project":
            responses.add(responses.GET, f"{api_prefix}/project/SD", status=404)
        else:
            responses.add(responses.GET, f"{api_prefix}/project/SD", json=_load_fixture("project.json"), status=200)
            if scenario == "missing_request_type":
                responses.add(responses.GET, f"{api_prefix}/issuetype/project", json=[], status=200)
            else:
                responses.add(
                    responses.GET, f"{api_prefix}/issuetype/project", json=_load_fixture("issuetypes.json"), status=200
                )
                if scenario == "missing_field":
                    cfg["field_mapping"]["source"] = "customfield_99999"
                    responses.add(responses.GET, f"{api_prefix}/field", json=_load_fixture("fields.json"), status=200)
                elif scenario == "field_type_mismatch":
                    # customfield_10042 is schema.type == "option" (select list), incompatible with text 'source'.
                    cfg["field_mapping"]["source"] = "customfield_10042"
                    responses.add(responses.GET, f"{api_prefix}/field", json=_load_fixture("fields.json"), status=200)
                elif scenario == "bad_jql":
                    responses.add(responses.GET, f"{api_prefix}/field", json=_load_fixture("fields.json"), status=200)
                    responses.add(
                        responses.POST,
                        f"{api_prefix}/jql/parse",
                        json={"queries": [{"errors": ["Field 'badfield' does not exist or you do not have permission"]}]},
                        status=200,
                    )

    provider = JiraCloudProvider()
    cred = Credential(username="gai-bot@example.com", password="synthetic-jira-token-value")
    report = provider.run_check(cfg, cred)
    assert report.outcome == "failed"
    step = next(s for s in report.steps if s.id == failed_step_id)
    assert step.status == "fail"
    combined = f"{step.summary} {step.detail or ''} {step.hint or ''}".lower()
    assert expected_hint_substr in combined


@responses.activate
def test_permissions_step_missing_is_warning_not_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "gai.ticketing.jira_cloud.provider.probe_tls_endpoint",
        lambda host, port=443, timeout=10.0, ca_bundle=None: (True, "TLS ok"),
    )
    api_prefix = "https://example.atlassian.net/rest/api/3"
    responses.add(responses.GET, f"{api_prefix}/myself", json=_load_fixture("myself.json"), status=200)
    responses.add(responses.GET, f"{api_prefix}/project/SD", json=_load_fixture("project.json"), status=200)
    responses.add(responses.GET, f"{api_prefix}/issuetype/project", json=_load_fixture("issuetypes.json"), status=200)
    responses.add(responses.GET, f"{api_prefix}/field", json=_load_fixture("fields.json"), status=200)
    responses.add(responses.POST, f"{api_prefix}/jql/parse", json=_load_fixture("jql_parse_ok.json"), status=200)
    responses.add(
        responses.GET,
        f"{api_prefix}/mypermissions",
        json={
            "permissions": {
                "BROWSE_PROJECTS": {"havePermission": True},
                "ADD_COMMENTS": {"havePermission": False},
                "TRANSITION_ISSUES": {"havePermission": False},
                "CREATE_ATTACHMENTS": {"havePermission": True},
            }
        },
        status=200,
    )
    provider = JiraCloudProvider()
    cred = Credential(username="gai-bot@example.com", password="synthetic-jira-token-value")
    report = provider.run_check(_base_config(), cred)
    assert report.outcome == "passed"
    perm_step = next(s for s in report.steps if s.id == "permissions")
    assert perm_step.status == "warn"
    assert "ADD_COMMENTS" in (perm_step.detail or "")
    assert "TRANSITION_ISSUES" in (perm_step.detail or "")


@responses.activate
def test_sample_issue_preview_emitted_only_on_stream_never_in_json_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """C3: Sample issue field values travel only via preview_callback, never inside ConnectionCheckReport."""
    monkeypatch.setattr(
        "gai.ticketing.jira_cloud.provider.probe_tls_endpoint",
        lambda host, port=443, timeout=10.0, ca_bundle=None: (True, "TLS ok"),
    )
    api_prefix = "https://example.atlassian.net/rest/api/3"
    _register_happy_jira_endpoints(api_prefix)
    # Plant a distinct canary value inside the synthetic issue fixture.
    responses.replace(
        responses.GET,
        f"{api_prefix}/issue/SD-42",
        json={
            "key": "SD-42",
            "fields": {
                "customfield_10044": "CANARY-SAMPLE-VALUE-198-51-100-77",
                "customfield_10045": "203.0.113.20/32",
                "customfield_10046": "tcp/443",
            },
        },
        status=200,
    )
    streamed_steps: list[ConnectionCheckStep] = []
    streamed_previews: list[SamplePreviewRow] = []

    provider = JiraCloudProvider()
    cred = Credential(username="gai-bot@example.com", password="synthetic-jira-token-value")
    report = provider.run_check(
        _base_config(),
        cred,
        sample_issue_key="SD-42",
        step_callback=streamed_steps.append,
        preview_callback=streamed_previews.extend,
    )
    assert report.outcome == "passed"
    assert len(streamed_steps) == 8
    assert any(p.preview_value == "CANARY-SAMPLE-VALUE-198-51-100-77" for p in streamed_previews)
    serialized = report.model_dump_json()
    assert "CANARY-SAMPLE-VALUE-198-51-100-77" not in serialized
    assert "203.0.113.20/32" not in serialized


@responses.activate
def test_discover_fields_returns_fields_issuetypes_and_statuses() -> None:
    api_prefix = "https://example.atlassian.net/rest/api/3"
    responses.add(responses.GET, f"{api_prefix}/project/SD", json=_load_fixture("project.json"), status=200)
    responses.add(responses.GET, f"{api_prefix}/field", json=_load_fixture("fields.json"), status=200)
    responses.add(responses.GET, f"{api_prefix}/issuetype/project", json=_load_fixture("issuetypes.json"), status=200)
    responses.add(responses.GET, f"{api_prefix}/project/SD/statuses", json=_load_fixture("statuses.json"), status=200)

    provider = JiraCloudProvider()
    cred = Credential(username="gai-bot@example.com", password="synthetic-jira-token-value")
    discovery = provider.discover_fields(_base_config(), cred)
    assert any(f.id == "customfield_10044" and f.compatible_with["source"] is True for f in discovery.fields)
    assert any(f.id == "customfield_10042" and f.compatible_with["source"] is False for f in discovery.fields)
    assert [it.name for it in discovery.issue_types] == ["Firewall Change Request", "General Service Request"]
    assert any(st.name == "Business Approved" for st in discovery.statuses)
