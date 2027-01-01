"""RBAC permission matrix and route policy guard tests across all 7 roles."""
from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from gai.api.rbac import ROLE_PERMISSIONS, Permission, Role

from .helpers import KeyPair, mount_rbac_probe_routes

ALL_ROLES_AND_NONE: list[tuple[str, tuple[str, ...]]] = [
    (role.value, (role.value,)) for role in Role
] + [("ungrouped", ())]


def test_rbac_defines_all_seven_portal_plan_roles() -> None:
    expected = {
        "gai-engineer",
        "gai-senior",
        "gai-principal",
        "gai-hod",
        "gai-change-manager",
        "gai-auditor",
        "gai-admin",
    }
    assert {r.value for r in Role} == expected
    assert set(ROLE_PERMISSIONS.keys()) == set(Role)


@pytest.mark.parametrize("role_label,token_roles", ALL_ROLES_AND_NONE)
@pytest.mark.parametrize("perm", list(Permission))
def test_permission_matrix_across_all_seven_roles_and_ungrouped(
    api_app: FastAPI,
    primary_keypair: KeyPair,
    role_label: str,
    token_roles: tuple[str, ...],
    perm: Permission,
) -> None:
    mount_rbac_probe_routes(api_app)
    slug = perm.value.replace(".", "_")
    expected_status = (
        200
        if token_roles and perm in ROLE_PERMISSIONS[Role(token_roles[0])]
        else 403
    )
    tok = primary_keypair.mint_token(username=f"user.{role_label}", roles=list(token_roles))
    with TestClient(api_app) as test_client:
        resp = test_client.get(
            f"/api/v1/_probe/{slug}",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert resp.status_code == expected_status, (
            f"role={role_label} perm={perm.value}: expected {expected_status}, got {resp.status_code}"
        )


def test_auditor_is_strictly_readonly() -> None:
    auditor_perms = ROLE_PERMISSIONS[Role.AUDITOR]
    for p in auditor_perms:
        assert p.value.endswith((".read", "_read")) or p == Permission.AUDIT_EXPORT, (
            f"Auditor must not hold write permission {p}"
        )
    # Decision of 2027-01-01: the admin may approve firewall changes and run device jobs
    # (test_admin_role_has_every_permission); four-eyes still binds it in the OPA policy.


def _walk_routes(routes: Any, prefix: str = "") -> Iterator[tuple[str, APIRoute]]:
    """Every APIRoute, including those inside included routers.

    FastAPI 0.165 keeps included routers as ``_IncludedRouter`` entries in ``app.routes``; a flat
    loop saw only ``/api/v1/me`` (QA-H-6).
    """
    for route in routes:
        if hasattr(route, "original_router"):
            ctx_prefix = str(getattr(getattr(route, "include_context", None), "prefix", "") or "")
            yield from _walk_routes(route.original_router.routes, prefix + ctx_prefix)
        elif isinstance(route, APIRoute):
            yield prefix + route.path, route


def _declares_permission(dependant: Any) -> bool:
    if getattr(dependant.call, "_gai_required_permission", None) is not None:
        return True
    return any(_declares_permission(sub) for sub in dependant.dependencies)


def test_every_registered_route_declares_auth_policy(api_app: FastAPI) -> None:
    # Approved public/auth-only exceptions (Q3): health, ready, me, openapi.json.
    unpermissioned_exceptions = {
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/ready"),
        ("GET", "/api/v1/me"),
        ("GET", "/api/v1/openapi.json"),
    }
    seen = 0
    for path, route in _walk_routes(api_app.routes):
        for method in route.methods or ():
            seen += 1
            key = (method, path)
            if key in unpermissioned_exceptions:
                continue
            assert _declares_permission(route.dependant), f"Route {key} is missing require(<permission>)"
    # The API has 58 operations (2026-12-31); fewer means the walk missed routers again.
    assert seen >= 58, f"only {seen} routes seen: the route walk is broken"


def test_non_gai_keycloak_roles_grant_zero_permissions(
    api_app: FastAPI, primary_keypair: KeyPair
) -> None:
    mount_rbac_probe_routes(api_app)
    tok = primary_keypair.mint_token(
        roles=["default-roles-gai", "offline_access", "uma_authorization", "final-approver"]
    )
    with TestClient(api_app) as tc:
        assert tc.get(
            "/api/v1/_probe/portal_read",
            headers={"Authorization": f"Bearer {tok}"},
        ).status_code == 403


def test_malformed_realm_access_claim_returns_401(
    client: TestClient, primary_keypair: KeyPair
) -> None:
    tok = primary_keypair.mint_token(roles="gai-admin")
    assert client.get("/api/v1/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401


def test_admin_role_has_every_permission() -> None:
    """Decision of 2027-01-01: gai-admin can do every action of every role; a new permission that
    is not granted to the admin fails here."""
    from gai.api.rbac import ROLE_PERMISSIONS, Permission, Role

    assert ROLE_PERMISSIONS[Role.ADMIN] == frozenset(Permission)
    for role, perms in ROLE_PERMISSIONS.items():
        assert perms <= ROLE_PERMISSIONS[Role.ADMIN], role
