"""RBAC permission matrix and route policy guard tests across all 7 roles."""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from gai.api.rbac import ROLE_PERMISSIONS, Permission, Role
from tests.api.conftest import KeyPair, mount_rbac_probe_routes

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


def test_auditor_is_strictly_readonly_and_admin_cannot_approve_firewalls() -> None:
    auditor_perms = ROLE_PERMISSIONS[Role.AUDITOR]
    for p in auditor_perms:
        assert p.value.endswith((".read", "_read")) or p == Permission.AUDIT_EXPORT, (
            f"Auditor must not hold write permission {p}"
        )

    admin_perms = ROLE_PERMISSIONS[Role.ADMIN]
    for forbidden in (
        Permission.FCR_SUBMIT,
        Permission.FCR_REVIEW,
        Permission.FCR_FINAL_APPROVE,
        Permission.FCR_URGENT_APPROVE,
        Permission.DEVICE_BACKUP,
        Permission.IPAM_RESERVE,
    ):
        assert forbidden not in admin_perms


def test_every_registered_route_declares_auth_policy(api_app: FastAPI) -> None:
    # Approved public/auth-only exceptions (Q3): health, ready, me, openapi.json.
    unpermissioned_exceptions = {
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/ready"),
        ("GET", "/api/v1/me"),
        ("GET", "/api/v1/openapi.json"),
    }
    for route in api_app.routes:
        if not isinstance(route, APIRoute):
            continue
        for method in route.methods or ():
            key = (method, route.path)
            if key in unpermissioned_exceptions:
                continue
            deps = [dep.call for dep in route.dependant.dependencies]
            assert any(getattr(d, "_gai_required_permission", None) is not None for d in deps), (
                f"Route {key} is missing require(<permission>)"
            )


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
