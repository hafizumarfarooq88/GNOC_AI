"""Read-only Home Dashboard summary route (WP-11 T8)."""
from __future__ import annotations

from typing import Annotated

import anyio.to_thread
from fastapi import APIRouter, Depends, Request

from gai.api.config import ApiSettings
from gai.api.models import Principal
from gai.api.rbac import Permission, require
from gai.api.read_store import DashboardData, ReadStoreProtocol

router = APIRouter(prefix="/dashboard", tags=["dashboard"])
_REQUIRE_FCR_READ = require(Permission.FCR_READ)


@router.get("", response_model=DashboardData)
async def get_dashboard(
    request: Request,
    principal: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
) -> DashboardData:
    """Return bounded, indexed operational KPIs, recent activity, and user-linked FCRs."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings
    return await anyio.to_thread.run_sync(
        lambda: store.get_dashboard(
            username=principal.username,
            email=principal.email,
            netbox_sync_interval_minutes=settings.netbox_sync_interval_minutes,
        )
    )
