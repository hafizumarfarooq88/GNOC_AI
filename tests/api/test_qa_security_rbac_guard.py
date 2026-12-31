"""QA campaign 2026-12 (Claude, section F01): the route-policy guard test must see every route.

FastAPI 0.165 keeps included routers as ``_IncludedRouter`` objects in ``app.routes``, so the
guard ``test_every_registered_route_declares_auth_policy`` (tests/api/test_rbac.py) only sees the
single ``/api/v1/me`` route that is declared on the app itself. A new unguarded route on any
router would pass it. This file proves the gap (xfail) and separately checks the real 58 routes.
"""
from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.routing import APIRoute

from . import test_rbac as _rbac

_PUBLIC_OR_AUTH_ONLY = {
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/ready"),
    ("GET", "/api/v1/me"),
}


def _walk(routes: Any, prefix: str = "") -> Iterator[tuple[str, APIRoute]]:
    for route in routes:
        if hasattr(route, "original_router"):
            ctx_prefix = str(getattr(getattr(route, "include_context", None), "prefix", "") or "")
            yield from _walk(route.original_router.routes, prefix + ctx_prefix)
        elif isinstance(route, APIRoute):
            yield prefix + route.path, route


def _declared_permissions(dependant: Any) -> list[Any]:
    found: list[Any] = []
    perm = getattr(dependant.call, "_gai_required_permission", None)
    if perm is not None:
        found.append(perm)
    for sub in dependant.dependencies:
        found.extend(_declared_permissions(sub))
    return found


def test_walker_sees_every_route(api_app: FastAPI) -> None:
    routes = {(m, p) for p, r in _walk(api_app.routes) for m in r.methods or ()}
    assert len(routes) >= 58


def test_every_included_route_declares_a_permission(api_app: FastAPI) -> None:
    missing = [
        (method, path)
        for path, route in _walk(api_app.routes)
        for method in route.methods or ()
        if (method, path) not in _PUBLIC_OR_AUTH_ONLY and not _declared_permissions(route.dependant)
    ]
    assert missing == []


@pytest.mark.xfail(
    strict=True,
    reason="QA-H-6: test_every_registered_route_declares_auth_policy ignores routes on included "
    "routers (FastAPI _IncludedRouter), so an unguarded route is not detected",
)
def test_existing_guard_detects_an_unguarded_included_route(api_app: FastAPI) -> None:
    probe = APIRouter()

    @probe.post("/qa-unguarded-probe")
    def _unguarded() -> dict[str, str]:
        return {"ok": "yes"}

    api_app.include_router(probe, prefix="/api/v1")
    with pytest.raises(AssertionError):
        _rbac.test_every_registered_route_declares_auth_policy(api_app)
