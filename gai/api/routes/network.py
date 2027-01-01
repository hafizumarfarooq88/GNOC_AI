"""Read-only network capabilities API route (WP-22 T7).

Reads only lightweight ``VendorMeta`` descriptors so parser and spreadsheet libraries
(``textfsm``, ``ntc_templates``, ``openpyxl``, ``defusedxml``) never load in ``gai-api``.
"""
from __future__ import annotations

from typing import Annotated

import anyio.to_thread
from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict

from gai.api.models import Principal
from gai.api.rbac import Permission, require
from gai.vendors import list_vendor_metas

router = APIRouter(prefix="/network", tags=["network"])
_REQUIRE_DEVICE_READ = require(Permission.DEVICE_READ)


class VendorCapabilityInfo(BaseModel):
    """Public capability summary for one registered vendor plugin."""

    model_config = ConfigDict(extra="forbid")

    vendor_id: str
    display_name: str
    platforms: list[str]
    capabilities: list[str]
    item_kinds: list[str]


class NetworkCapabilitiesResponse(BaseModel):
    """Registered vendor capabilities returned by ``GET /api/v1/network/capabilities``."""

    model_config = ConfigDict(extra="forbid")

    vendors: list[VendorCapabilityInfo]


@router.get("/capabilities", response_model=NetworkCapabilitiesResponse)
async def get_network_capabilities(
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
) -> NetworkCapabilitiesResponse:
    """List registered network vendors, platforms, capabilities, and supported item kinds."""
    metas = await anyio.to_thread.run_sync(list_vendor_metas)
    return NetworkCapabilitiesResponse(
        vendors=[
            VendorCapabilityInfo(
                vendor_id=meta.vendor_id,
                display_name=meta.display_name,
                platforms=sorted(meta.platforms),
                capabilities=sorted(meta.capabilities),
                item_kinds=sorted(meta.item_kinds),
            )
            for meta in metas
        ]
    )
