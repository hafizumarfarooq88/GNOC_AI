"""Jira Cloud TicketingProvider implementation (8-step check and field discovery)."""
from __future__ import annotations

import os
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from gai.secrets import Credential
from gai.ticketing.base import (
    ConnectionCheckReport,
    ConnectionCheckStep,
    FieldDiscoveryResult,
    ProviderCapability,
    ProviderFieldInfo,
    ProviderIssueTypeInfo,
    ProviderStatusInfo,
    SamplePreviewRow,
)
from gai.ticketing.fcr_fields import STANDARD_FCR_FIELDS, is_jira_schema_compatible
from gai.ticketing.jira_cloud.client import JiraClient, JiraHttpError, probe_tls_endpoint
from gai.ticketing.jira_cloud.models import (
    JiraCloudSettings,
    build_jira_cloud_json_schema,
    validate_jira_site_url,
)

_WP13_PERMISSIONS = (
    "BROWSE_PROJECTS",
    "ADD_COMMENTS",
    "TRANSITION_ISSUES",
    "CREATE_ATTACHMENTS",
)


def _format_preview_value(raw_val: Any) -> str:
    if raw_val is None:
        return ""
    if isinstance(raw_val, str):
        text = raw_val
    elif isinstance(raw_val, (int, float, bool)):
        text = str(raw_val)
    elif isinstance(raw_val, dict):
        raw_text = raw_val.get("value") or raw_val.get("name") or raw_val.get("displayName")
        text = str(raw_text or "<complex object>")
    elif isinstance(raw_val, list):
        items = [_format_preview_value(item) for item in raw_val[:5]]
        text = ", ".join(item for item in items if item)
    else:
        text = str(raw_val)
    text = text.replace("\n", " ").strip()
    return text[:200]


class JiraCloudProvider:
    """Read-only Jira Cloud REST v3 integration backend (Classic + Scoped tokens)."""

    provider_id = "jira_cloud"
    display_name = "Jira Cloud"
    description = "Connect via Atlassian Cloud REST API v3 using a Classic or Scoped API token."
    capabilities: frozenset[ProviderCapability] = frozenset({"connection_check", "field_discovery"})

    def json_schema(self) -> dict[str, Any]:
        return build_jira_cloud_json_schema()

    def secret_fields(self) -> tuple[str, ...]:
        return ("api_token",)

    def validate_config(self, config: dict[str, Any], *, allowed_hosts: Sequence[str] = ()) -> dict[str, Any]:
        parsed = JiraCloudSettings.model_validate(config)
        normalized_url = validate_jira_site_url(parsed.site_url, allowed_hosts=allowed_hosts)
        dumped = parsed.model_dump(mode="json")
        dumped["site_url"] = normalized_url
        return dumped

    def run_check(
        self,
        config: dict[str, Any],
        credential: Credential,
        *,
        sample_issue_key: str | None = None,
        step_callback: Callable[[ConnectionCheckStep], None] | None = None,
        preview_callback: Callable[[list[SamplePreviewRow]], None] | None = None,
        allowed_hosts: Sequence[str] = (),
        ca_bundle: str | None = None,
    ) -> ConnectionCheckReport:
        normalized = self.validate_config(config, allowed_hosts=allowed_hosts)
        settings = JiraCloudSettings.model_validate(normalized)
        steps: list[ConnectionCheckStep] = []

        def emit(step: ConnectionCheckStep) -> ConnectionCheckStep:
            steps.append(step)
            if step_callback is not None:
                step_callback(step)
            return step

        client = JiraClient(
            site_url=settings.site_url,
            token_type=settings.token_type,
            credential=credential,
            allowed_hosts=allowed_hosts,
            ca_bundle=ca_bundle,
        )
        try:
            host = urlsplit(settings.site_url).hostname or ""
            effective_ca = (
                ca_bundle if ca_bundle is not None else (os.environ.get("GAI_JIRA_CA_BUNDLE") or None)
            )
            tls_ok, tls_msg = probe_tls_endpoint(host, port=443, timeout=10.0, ca_bundle=effective_ca)
            if settings.token_type == "scoped" and tls_ok:  # noqa: S105
                gw_ok, gw_msg = probe_tls_endpoint(
                    "api.atlassian.com",
                    port=443,
                    timeout=10.0,
                    ca_bundle=effective_ca,
                )
                if not gw_ok:
                    tls_ok, tls_msg = False, gw_msg
            if not tls_ok:
                emit(
                    ConnectionCheckStep(
                        id="connectivity",
                        label="Connectivity & TLS",
                        status="fail",
                        summary=tls_msg,
                        hint="Verify HTTPS_PROXY, outbound TCP 443 egress, or GAI_JIRA_CA_BUNDLE.",
                    )
                )
                return self._finish(steps)

            emit(
                ConnectionCheckStep(
                    id="connectivity",
                    label="Connectivity & TLS",
                    status="pass",
                    summary=tls_msg,
                )
            )

            # Step 2: Sign-in (/myself)
            try:
                myself = client.get("myself")
            except JiraHttpError as exc:
                summary = exc.message
                hint = exc.hint
                if exc.status_code == 401:
                    summary = "Token is wrong, revoked, or expired (HTTP 401)"
                    hint = (
                        "Verify account_email matches the token owner and generate a fresh API token."
                    )
                elif exc.status_code == 403:
                    summary = "Account has no Jira access (HTTP 403)"
                    hint = "Ensure the service account has Jira product access and required read scopes."
                emit(
                    ConnectionCheckStep(
                        id="auth",
                        label="Sign-in",
                        status="fail",
                        summary=summary,
                        hint=hint,
                    )
                )
                return self._finish(steps)

            display_name = str(
                myself.get("displayName") or myself.get("emailAddress") or settings.account_email
            )
            emit(
                ConnectionCheckStep(
                    id="auth",
                    label="Sign-in",
                    status="pass",
                    summary=f"Signed in as {display_name}",
                )
            )

            # Step 3: Project
            if not settings.project_key:
                emit(
                    ConnectionCheckStep(
                        id="project",
                        label="Project",
                        status="fail",
                        summary="Project key is required",
                        hint="Enter the Jira project key (e.g. SD) and save settings.",
                    )
                )
                return self._finish(steps)

            try:
                project = client.get(f"project/{settings.project_key}")
            except JiraHttpError as exc:
                summary = (
                    "Project key wrong, or the account can't see it (HTTP 404)"
                    if exc.status_code == 404
                    else exc.message
                )
                emit(
                    ConnectionCheckStep(
                        id="project",
                        label="Project",
                        status="fail",
                        summary=summary,
                        hint=exc.hint or "Check the project key and Browse Projects permission.",
                    )
                )
                return self._finish(steps)

            project_id = str(project.get("id") or "")
            project_name = str(project.get("name") or settings.project_key)
            emit(
                ConnectionCheckStep(
                    id="project",
                    label="Project",
                    status="pass",
                    summary=f"Project {project_name} ({settings.project_key}) visible",
                )
            )

            # Step 4: Request / Issue type
            try:
                issue_types = client.get("issuetype/project", params={"projectId": project_id})
            except JiraHttpError as exc:
                emit(
                    ConnectionCheckStep(
                        id="issue_type",
                        label="Request / issue type",
                        status="fail",
                        summary=f"Could not fetch issue types: {exc.message}",
                        hint=exc.hint,
                    )
                )
                return self._finish(steps)

            it_list = issue_types if isinstance(issue_types, list) else []
            matched_it = next(
                (
                    it
                    for it in it_list
                    if str(it.get("id") or "") == settings.request_type_id
                    or str(it.get("name") or "").lower() == settings.request_type_id.lower()
                ),
                None,
            )
            if not settings.request_type_id or matched_it is None:
                emit(
                    ConnectionCheckStep(
                        id="issue_type",
                        label="Request / issue type",
                        status="fail",
                        summary=(
                            f"Issue type '{settings.request_type_id or '<unset>'}' not found in project "
                            f"{settings.project_key}"
                        ),
                        hint="Use 'Refresh fields' and select a valid project issue type.",
                    )
                )
                return self._finish(steps)

            emit(
                ConnectionCheckStep(
                    id="issue_type",
                    label="Request / issue type",
                    status="pass",
                    summary=f"Issue type '{matched_it.get('name', settings.request_type_id)}' present",
                )
            )

            # Step 5: Mapped fields & type compatibility
            try:
                raw_fields = client.get("field")
            except JiraHttpError as exc:
                emit(
                    ConnectionCheckStep(
                        id="fields",
                        label="Mapped fields",
                        status="fail",
                        summary=f"Failed to list Jira fields: {exc.message}",
                        hint=exc.hint,
                    )
                )
                return self._finish(steps)

            fields_by_id = {
                str(f.get("id")): f
                for f in (raw_fields if isinstance(raw_fields, list) else [])
                if isinstance(f, dict)
            }
            if not settings.field_mapping:
                emit(
                    ConnectionCheckStep(
                        id="fields",
                        label="Mapped fields",
                        status="fail",
                        summary="No FCR fields are mapped yet",
                        hint="Map at least source, destination, and ports using 'Refresh fields'.",
                    )
                )
                return self._finish(steps)

            for fcr_key, jira_field_id in settings.field_mapping.items():
                meta = fields_by_id.get(jira_field_id)
                if meta is None:
                    emit(
                        ConnectionCheckStep(
                            id="fields",
                            label="Mapped fields",
                            status="fail",
                            summary=f"Mapped Jira field '{jira_field_id}' for '{fcr_key}' was not found",
                            hint="Click 'Refresh fields' to pick an existing custom field ID.",
                        )
                    )
                    return self._finish(steps)
                schema_type = (
                    (meta.get("schema") or {}).get("type") if isinstance(meta.get("schema"), dict) else None
                )
                ok_compat, compat_err = is_jira_schema_compatible(fcr_key, schema_type)
                if not ok_compat:
                    emit(
                        ConnectionCheckStep(
                            id="fields",
                            label="Mapped fields",
                            status="fail",
                            summary=(
                                f"Field '{jira_field_id}' is incompatible with '{fcr_key}': {compat_err}"
                            ),
                            hint="Select a Jira text/string or compatible field for this GAI field.",
                        )
                    )
                    return self._finish(steps)

            emit(
                ConnectionCheckStep(
                    id="fields",
                    label="Mapped fields",
                    status="pass",
                    summary=f"All {len(settings.field_mapping)} mapped field(s) verified and type-compatible",
                )
            )

            # Step 6: Intake JQL syntax check
            if not settings.intake_jql:
                emit(
                    ConnectionCheckStep(
                        id="jql",
                        label="Intake JQL",
                        status="fail",
                        summary="Intake JQL filter cannot be empty",
                        hint="Provide a JQL filter such as project = SD.",
                    )
                )
                return self._finish(steps)

            try:
                jql_resp = client.read_post("jql/parse", json_body={"queries": [settings.intake_jql]})
            except JiraHttpError as exc:
                emit(
                    ConnectionCheckStep(
                        id="jql",
                        label="Intake JQL",
                        status="fail",
                        summary=f"JQL validation request failed: {exc.message}",
                        hint=exc.hint,
                    )
                )
                return self._finish(steps)

            queries = jql_resp.get("queries") if isinstance(jql_resp, dict) else None
            first_query = queries[0] if isinstance(queries, list) and queries else {}
            jql_errors = first_query.get("errors") if isinstance(first_query, dict) else []
            if jql_errors:
                emit(
                    ConnectionCheckStep(
                        id="jql",
                        label="Intake JQL",
                        status="fail",
                        summary="; ".join(str(e) for e in jql_errors),
                        hint="Fix the JQL field names, operators, or status values.",
                    )
                )
                return self._finish(steps)

            emit(
                ConnectionCheckStep(
                    id="jql",
                    label="Intake JQL",
                    status="pass",
                    summary="JQL syntax parsed cleanly",
                )
            )

            # Step 7: Optional sample ticket preview (C3: values emitted transiently ONLY).
            if sample_issue_key and sample_issue_key.strip():
                key_clean = sample_issue_key.strip()
                mapped_ids = list(dict.fromkeys(settings.field_mapping.values()))
                try:
                    issue_resp = client.get(f"issue/{key_clean}", params={"fields": ",".join(mapped_ids)})
                except JiraHttpError as exc:
                    emit(
                        ConnectionCheckStep(
                            id="sample_preview",
                            label="Sample ticket preview",
                            status="fail",
                            summary=f"Could not fetch sample ticket '{key_clean}': {exc.message}",
                            hint=exc.hint or "Check the sample issue key or leave it empty.",
                        )
                    )
                    return self._finish(steps)

                issue_fields = issue_resp.get("fields") if isinstance(issue_resp, dict) else {}
                if not isinstance(issue_fields, dict):
                    issue_fields = {}

                preview_rows: list[SamplePreviewRow] = []
                present_names: list[str] = []
                missing_names: list[str] = []
                for fcr_key, jira_field_id in settings.field_mapping.items():
                    raw_val = issue_fields.get(jira_field_id)
                    is_present = raw_val is not None and raw_val != "" and raw_val != []
                    if is_present:
                        present_names.append(fcr_key)
                    else:
                        missing_names.append(fcr_key)
                    preview_rows.append(
                        SamplePreviewRow(
                            field_key=fcr_key,
                            jira_field_id=jira_field_id,
                            present=is_present,
                            preview_value=_format_preview_value(raw_val) if is_present else None,
                        )
                    )

                if preview_callback is not None:
                    preview_callback(preview_rows)

                emit(
                    ConnectionCheckStep(
                        id="sample_preview",
                        label="Sample ticket preview",
                        status="pass" if present_names else "warn",
                        summary=(
                            f"Sample ticket {key_clean}: "
                            f"{len(present_names)}/{len(settings.field_mapping)} mapped fields populated"
                        ),
                        detail=(
                            f"Present: {', '.join(present_names) or 'none'}; "
                            f"Missing: {', '.join(missing_names) or 'none'}"
                        ),
                    )
                )
            else:
                emit(
                    ConnectionCheckStep(
                        id="sample_preview",
                        label="Sample ticket preview",
                        status="skipped",
                        summary="No sample ticket key provided (optional)",
                    )
                )

            # Step 8: WP-13 permissions check (missing write/comment permissions are warnings, NOT failures).
            try:
                perms_resp = client.get(
                    "mypermissions",
                    params={
                        "projectKey": settings.project_key,
                        "permissions": ",".join(_WP13_PERMISSIONS),
                    },
                )
                perms_map = perms_resp.get("permissions") if isinstance(perms_resp, dict) else {}
                missing_perms = [
                    p
                    for p in _WP13_PERMISSIONS
                    if not (
                        isinstance(perms_map, dict)
                        and isinstance(perms_map.get(p), dict)
                        and perms_map[p].get("havePermission")
                    )
                ]
                if missing_perms:
                    emit(
                        ConnectionCheckStep(
                            id="permissions",
                            label="WP-13 permissions",
                            status="warn",
                            summary="Some WP-13 writeback permissions are missing (not blocking T11)",
                            detail=f"Missing: {', '.join(missing_perms)}",
                            hint=(
                                "Grant comment/transition/attachment permissions before WP-13 writeback."
                            ),
                        )
                    )
                else:
                    emit(
                        ConnectionCheckStep(
                            id="permissions",
                            label="WP-13 permissions",
                            status="pass",
                            summary="All read and future WP-13 writeback permissions present",
                        )
                    )
            except JiraHttpError as exc:
                emit(
                    ConnectionCheckStep(
                        id="permissions",
                        label="WP-13 permissions",
                        status="warn",
                        summary=f"Permission probe returned warning ({exc.message})",
                        hint="Verify project permission scheme before WP-13 enablement.",
                    )
                )

            return self._finish(steps)
        finally:
            client.close()

    def _finish(self, steps: list[ConnectionCheckStep]) -> ConnectionCheckReport:
        has_failure = any(s.status == "fail" for s in steps)
        return ConnectionCheckReport(
            provider=self.provider_id,
            outcome="failed" if has_failure else "passed",
            steps=steps,
            checked_at=datetime.now(UTC),
        )

    def discover_fields(
        self,
        config: dict[str, Any],
        credential: Credential,
        *,
        allowed_hosts: Sequence[str] = (),
        ca_bundle: str | None = None,
    ) -> FieldDiscoveryResult:
        normalized = self.validate_config(config, allowed_hosts=allowed_hosts)
        settings = JiraCloudSettings.model_validate(normalized)
        client = JiraClient(
            site_url=settings.site_url,
            token_type=settings.token_type,
            credential=credential,
            allowed_hosts=allowed_hosts,
            ca_bundle=ca_bundle,
        )
        try:
            project_id = ""
            if settings.project_key:
                project = client.get(f"project/{settings.project_key}")
                project_id = str(project.get("id") or "")

            raw_fields = client.get("field")
            fields_out: list[ProviderFieldInfo] = []
            for item in raw_fields if isinstance(raw_fields, list) else []:
                if not isinstance(item, dict):
                    continue
                raw_schema = item.get("schema")
                schema: dict[str, Any] = raw_schema if isinstance(raw_schema, dict) else {}
                schema_type = str(schema.get("type")) if schema.get("type") else None
                compat: dict[str, bool] = {}
                reasons: dict[str, str] = {}
                for fcr in STANDARD_FCR_FIELDS:
                    ok, msg = is_jira_schema_compatible(fcr.key, schema_type)
                    compat[fcr.key] = ok
                    if not ok and msg:
                        reasons[fcr.key] = msg
                fields_out.append(
                    ProviderFieldInfo(
                        id=str(item.get("id") or ""),
                        name=str(item.get("name") or item.get("id") or ""),
                        custom=bool(item.get("custom", False)),
                        schema_type=schema_type,
                        compatible_with=compat,
                        incompatible_reason=reasons,
                    )
                )

            issue_types_out: list[ProviderIssueTypeInfo] = []
            if project_id:
                raw_it = client.get("issuetype/project", params={"projectId": project_id})
                for it in raw_it if isinstance(raw_it, list) else []:
                    if isinstance(it, dict):
                        issue_types_out.append(
                            ProviderIssueTypeInfo(
                                id=str(it.get("id") or ""),
                                name=str(it.get("name") or ""),
                                description=str(it.get("description") or ""),
                            )
                        )

            statuses_out: list[ProviderStatusInfo] = []
            seen_statuses: set[str] = set()
            if settings.project_key:
                raw_statuses = client.get(f"project/{settings.project_key}/statuses")
                for group in raw_statuses if isinstance(raw_statuses, list) else []:
                    for st in (group.get("statuses") or []) if isinstance(group, dict) else []:
                        if not isinstance(st, dict):
                            continue
                        st_name = str(st.get("name") or "")
                        if not st_name or st_name in seen_statuses:
                            continue
                        seen_statuses.add(st_name)
                        raw_cat = st.get("statusCategory")
                        cat: dict[str, Any] = raw_cat if isinstance(raw_cat, dict) else {}
                        statuses_out.append(
                            ProviderStatusInfo(
                                id=str(st.get("id") or st_name),
                                name=st_name,
                                category=str(cat.get("key")) if cat.get("key") else None,
                            )
                        )

            return FieldDiscoveryResult(
                provider=self.provider_id,
                fields=fields_out,
                issue_types=issue_types_out,
                statuses=statuses_out,
            )
        finally:
            client.close()
