"""Read-only portal search endpoint across FCR numbers, Jira/SD/GCR/GNOC CR keys, IPs, rules, and devices."""
from __future__ import annotations

from typing import Annotated

import anyio.to_thread
from fastapi import APIRouter, Depends, Query, Request

from gai.api.models import Principal
from gai.api.rbac import Permission, require
from gai.api.read_store import ReadStoreProtocol, SearchResponse

router = APIRouter(prefix="/search", tags=["search"])
_REQUIRE_FCR_READ = require(Permission.FCR_READ)


@router.get("", response_model=SearchResponse)
async def search_portal(
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
    q: Annotated[str, Query(min_length=1, max_length=128)],
    limit: Annotated[int, Query(ge=1, le=50)] = 25,
) -> SearchResponse:
    """Search FCRs, devices, flow IPs, and rule names with parameterized SQL and strict caps."""
    store: ReadStoreProtocol = request.app.state.read_store
    clean_q = q.strip()
    hits = await anyio.to_thread.run_sync(lambda: store.search(clean_q, limit=limit))
    return SearchResponse(query=clean_q, hits=hits)
