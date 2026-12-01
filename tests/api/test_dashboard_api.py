"""Offline API tests for WP-11 T8 GET /api/v1/dashboard, RBAC, TZ, and settings."""
from __future__ import annotations

import datetime
import pathlib
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings
from gai.api.rbac import ROLE_PERMISSIONS, Permission, Role
from gai.api.read_store import (
    DashboardActivityItem,
    DashboardAlreadyAllowedMetrics,
    DashboardData,
    DashboardFailedRunsMetrics,
    DashboardFcrMetrics,
    DashboardIntakeToPlanMetrics,
    DashboardNetBoxSyncMetrics,
    FcrSummary,
)

from .helpers import ConfigurableReadinessChecker, KeyPair, RecordingAuditWriter
from .test_read_api import ALL_ROLES_AND_NONE, InMemoryReadStore


class DashboardSpyStore(InMemoryReadStore):
    """Extends InMemoryReadStore to capture dashboard arguments and return controlled payloads."""

    def __init__(self, tmp_root: pathlib.Path) -> None:
        super().__init__(tmp_root)
        self.last_dashboard_call: dict[str, object] = {}
        self.last_list_fcrs_kwargs: dict[str, object] = {}
        self.custom_dashboard: DashboardData | None = None

    def list_fcrs(self, **kwargs: object):  # type: ignore[override]
        self.last_list_fcrs_kwargs = dict(kwargs)
        return super().list_fcrs(**kwargs)  # type: ignore[arg-type]

    def get_dashboard(
        self,
        *,
        username: str,
        email: str | None = None,
        netbox_sync_interval_minutes: int = 30,
        now: datetime.datetime | None = None,
    ) -> DashboardData:
        self.last_dashboard_call = {
            "username": username,
            "email": email,
            "netbox_sync_interval_minutes": netbox_sync_interval_minutes,
            "now": now,
        }
        if self.custom_dashboard is not None:
            return self.custom_dashboard
        return super().get_dashboard(
            username=username,
            email=email,
            netbox_sync_interval_minutes=netbox_sync_interval_minutes,
            now=now,
        )


def _make_dashboard_client(
    *,
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
) -> tuple[TestClient, DashboardSpyStore]:
    store = DashboardSpyStore(tmp_path)
    app: FastAPI = create_app(
        settings=api_settings,
        jwks_client=jwks_client,
        audit_writer=audit_spy,
        readiness_checker=readiness_checker,
        read_store=store,
    )
    return TestClient(app), store


@pytest.mark.parametrize("role_label,token_roles", ALL_ROLES_AND_NONE)
def test_dashboard_rbac_allows_all_fcr_read_roles_and_blocks_ungrouped(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    primary_keypair: KeyPair,
    role_label: str,
    token_roles: tuple[str, ...],
) -> None:
    tc, _ = _make_dashboard_client(
        tmp_path=tmp_path,
        api_settings=api_settings,
        jwks_client=jwks_client,
        audit_spy=audit_spy,
        readiness_checker=readiness_checker,
    )
    tok = primary_keypair.mint_token(username=f"user.{role_label}", roles=list(token_roles))
    allowed = bool(token_roles and Permission.FCR_READ in ROLE_PERMISSIONS[Role(token_roles[0])])
    with tc:
        resp = tc.get("/api/v1/dashboard", headers={"Authorization": f"Bearer {tok}"})
        assert resp.status_code == (200 if allowed else 403)


def test_dashboard_requires_authentication(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
) -> None:
    tc, _ = _make_dashboard_client(
        tmp_path=tmp_path,
        api_settings=api_settings,
        jwks_client=jwks_client,
        audit_spy=audit_spy,
        readiness_checker=readiness_checker,
    )
    with tc:
        assert tc.get("/api/v1/dashboard").status_code == 401


def test_dashboard_passes_principal_and_sync_interval_setting(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    primary_keypair: KeyPair,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GAI_API_NETBOX_SYNC_INTERVAL_MIN", "45")
    custom_settings = ApiSettings.from_env().model_copy(
        update={
            "oidc_issuer": api_settings.oidc_issuer,
            "oidc_jwks_url": api_settings.oidc_jwks_url,
            "oidc_audience": api_settings.oidc_audience,
        }
    )
    assert custom_settings.netbox_sync_interval_minutes == 45

    tc, store = _make_dashboard_client(
        tmp_path=tmp_path,
        api_settings=custom_settings,
        jwks_client=jwks_client,
        audit_spy=audit_spy,
        readiness_checker=readiness_checker,
    )
    tok = primary_keypair.mint_token(
        username="alice.engineer",
        email="alice@example.com",
        roles=["gai-engineer"],
    )
    with tc:
        resp = tc.get("/api/v1/dashboard", headers={"Authorization": f"Bearer {tok}"})
        assert resp.status_code == 200
        body = resp.json()
        assert store.last_dashboard_call["username"] == "alice.engineer"
        assert store.last_dashboard_call["email"] == "alice@example.com"
        assert store.last_dashboard_call["netbox_sync_interval_minutes"] == 45
        assert body["netbox_sync"]["interval_minutes"] == 45
        assert body["failed_runs"]["link"] == "/runs?status=failed"


def test_dashboard_week_start_uses_server_timezone(monkeypatch: pytest.MonkeyPatch) -> None:
    from gai.api.read_store import compute_server_week_start

    monkeypatch.setenv("TZ", "Asia/Karachi")
    if hasattr(time, "tzset"):
        time.tzset()
    try:
        # 2026-12-07 01:00 PKT (Monday) == 2026-12-06 20:00 UTC (Sunday)
        monday_pkt_in_utc = datetime.datetime(2026, 12, 6, 20, 0, tzinfo=datetime.UTC)
        week_start, tz_label = compute_server_week_start(monday_pkt_in_utc)
        assert "Asia/Karachi" in tz_label or "PKT" in tz_label
        # Monday 00:00 PKT == Sunday 19:00 UTC
        assert week_start.astimezone(datetime.UTC) == datetime.datetime(
            2026, 12, 6, 19, 0, tzinfo=datetime.UTC
        )
    finally:
        monkeypatch.delenv("TZ", raising=False)
        if hasattr(time, "tzset"):
            time.tzset()


def test_dashboard_returns_expected_json_shape_including_null_median_and_not_yet(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    primary_keypair: KeyPair,
) -> None:
    tc, store = _make_dashboard_client(
        tmp_path=tmp_path,
        api_settings=api_settings,
        jwks_client=jwks_client,
        audit_spy=audit_spy,
        readiness_checker=readiness_checker,
    )
    now = datetime.datetime(2026, 12, 1, 12, 0, tzinfo=datetime.UTC)
    store.custom_dashboard = DashboardData(
        fcrs=DashboardFcrMetrics(
            received_this_week=3,
            week_start=datetime.datetime(2026, 11, 30, 0, 0, tzinfo=datetime.UTC),
            server_timezone="UTC",
            open_now=5,
            open_now_exact=True,
            this_week_link="/changes?date_from=2026-11-30",
            open_now_link="/changes?open=true",
        ),
        already_allowed=DashboardAlreadyAllowedMetrics(
            numerator=0,
            denominator=0,
            share=None,
            window_days=30,
            link="/changes?status=no_change_needed&date_from=2026-11-01",
        ),
        median_intake_to_plan=DashboardIntakeToPlanMetrics(
            median_seconds=None,
            sample_count=0,
            window_days=30,
            link="/changes?date_from=2026-11-01",
        ),
        failed_runs=DashboardFailedRunsMetrics(
            count_24h=2,
            window_hours=24,
            link="/runs?status=failed",
        ),
        netbox_sync=DashboardNetBoxSyncMetrics(
            status="not_yet",
            interval_minutes=30,
            link="/firewalls",
        ),
        recent_activity=[
            DashboardActivityItem(
                kind="run",
                id="11111111-1111-4111-8111-111111111111",
                occurred_at=now,
                status="failed",
                title="fcr_device",
                subtitle="fw-dc1-edge01",
                fcr_id=1,
                fcr_number="FCR-2001",
                run_id="11111111-1111-4111-8111-111111111111",
                device_name="fw-dc1-edge01",
                actor="alice.engineer",
                link="/runs/11111111-1111-4111-8111-111111111111",
            )
        ],
        my_fcrs=[
            FcrSummary(
                id=1,
                source="word_upload",
                fcr_number="FCR-2001",
                summary="Partner web access",
                status="awaiting_approval",
                received_at=now,
            )
        ],
    )
    tok = primary_keypair.mint_token(username="alice.engineer", roles=["gai-engineer"])
    with tc:
        resp = tc.get("/api/v1/dashboard", headers={"Authorization": f"Bearer {tok}"})
        assert resp.status_code == 200
        payload = resp.json()
        assert payload["median_intake_to_plan"]["median_seconds"] is None
        assert payload["already_allowed"]["share"] is None
        assert payload["netbox_sync"]["status"] == "not_yet"
        assert payload["failed_runs"]["count_24h"] == 2
        assert payload["recent_activity"][0]["link"] == "/runs/11111111-1111-4111-8111-111111111111"
        assert payload["my_fcrs"][0]["fcr_number"] == "FCR-2001"

        # Verify ?open=true forwards open_only=True to list_fcrs
        fcrs_resp = tc.get("/api/v1/fcrs?open=true", headers={"Authorization": f"Bearer {tok}"})
        assert fcrs_resp.status_code == 200
        assert store.last_list_fcrs_kwargs.get("open_only") is True
