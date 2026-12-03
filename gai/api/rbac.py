"""Role-based access control: single canonical role-to-permission table and FastAPI guards."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from enum import StrEnum
from typing import Annotated

from fastapi import Depends, HTTPException, status

from gai.api.auth import get_current_user, require_step_up
from gai.api.models import Principal


class Role(StrEnum):
    """The seven GAI portal roles from PORTAL-PLAN section 3."""

    ENGINEER = "gai-engineer"
    SENIOR = "gai-senior"
    PRINCIPAL = "gai-principal"
    HOD = "gai-hod"
    CHANGE_MANAGER = "gai-change-manager"
    AUDITOR = "gai-auditor"
    ADMIN = "gai-admin"


class Permission(StrEnum):
    """Fine-grained API permissions assigned to roles in ROLE_PERMISSIONS."""

    PORTAL_READ = "portal.read"
    FCR_READ = "fcr.read"
    FCR_SUBMIT = "fcr.submit"
    FCR_ANALYSE = "fcr.analyse"
    FCR_REVIEW = "fcr.review"
    FCR_FINAL_APPROVE = "fcr.final_approve"
    FCR_URGENT_APPROVE = "fcr.urgent_approve"
    FCR_STATUS_UPDATE = "fcr.status_update"
    PIR_SIGN = "pir.sign"
    PIR_URGENT_SIGN = "pir.urgent_sign"
    FLOW_CHECK = "flow.check"
    SCHEDULE_READ = "schedule.read"
    SCHEDULE_RESCHEDULE = "schedule.reschedule"
    WINDOW_MANAGE = "window.manage"
    FREEZE_MANAGE = "freeze.manage"
    DEVICE_READ = "device.read"
    DEVICE_BACKUP = "device.backup"
    DEVICE_SHOW = "device.show"
    BACKUP_SCHEDULE_MANAGE = "backup.schedule_manage"
    SHOW_SET_MANAGE = "show_set.manage"
    NETBOX_SYNC = "netbox.sync"
    IPAM_READ = "ipam.read"
    IPAM_RESERVE = "ipam.reserve"
    AUDIT_READ = "audit.read"
    AUDIT_EXPORT = "audit.export"
    DEFECTS_READ = "defects.read"
    ADMIN_USERS_MANAGE = "admin.users_manage"
    ADMIN_ROLES_MANAGE = "admin.roles_manage"
    ADMIN_SETTINGS_READ = "admin.settings_read"
    ADMIN_SETTINGS_MANAGE = "admin.settings_manage"
    ADMIN_INTEGRATIONS_READ = "admin.integrations_read"
    ADMIN_INTEGRATIONS_MANAGE = "admin.integrations_manage"
    ADMIN_KILL_SWITCH = "admin.kill_switch"


_ENGINEER_PERMS: frozenset[Permission] = frozenset(
    {
        Permission.PORTAL_READ,
        Permission.FCR_READ,
        Permission.FCR_SUBMIT,
        Permission.FCR_ANALYSE,
        Permission.FCR_REVIEW,
        Permission.FCR_STATUS_UPDATE,
        Permission.PIR_SIGN,
        Permission.FLOW_CHECK,
        Permission.SCHEDULE_READ,
        Permission.DEVICE_READ,
        Permission.DEVICE_BACKUP,
        Permission.DEVICE_SHOW,
        Permission.NETBOX_SYNC,
        Permission.IPAM_READ,
        Permission.IPAM_RESERVE,
    }
)

_FINAL_APPROVER_PERMS: frozenset[Permission] = _ENGINEER_PERMS | frozenset(
    {
        Permission.FCR_FINAL_APPROVE,
        Permission.FCR_URGENT_APPROVE,
        Permission.PIR_URGENT_SIGN,
        Permission.BACKUP_SCHEDULE_MANAGE,
        Permission.SHOW_SET_MANAGE,
        Permission.DEFECTS_READ,
    }
)

# Canonical permission-to-role matrix for all seven PORTAL-PLAN roles.
ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ENGINEER: _ENGINEER_PERMS,
    Role.SENIOR: _FINAL_APPROVER_PERMS,
    Role.PRINCIPAL: _FINAL_APPROVER_PERMS,
    Role.HOD: _FINAL_APPROVER_PERMS,
    Role.CHANGE_MANAGER: frozenset(
        {
            Permission.PORTAL_READ,
            Permission.FCR_READ,
            Permission.SCHEDULE_READ,
            Permission.SCHEDULE_RESCHEDULE,
            Permission.WINDOW_MANAGE,
            Permission.FREEZE_MANAGE,
            Permission.DEVICE_READ,
            Permission.IPAM_READ,
        }
    ),
    Role.AUDITOR: frozenset(
        {
            Permission.PORTAL_READ,
            Permission.FCR_READ,
            Permission.SCHEDULE_READ,
            Permission.DEVICE_READ,
            Permission.IPAM_READ,
            Permission.AUDIT_READ,
            Permission.AUDIT_EXPORT,
            Permission.DEFECTS_READ,
            Permission.ADMIN_INTEGRATIONS_READ,
            Permission.ADMIN_SETTINGS_READ,
        }
    ),
    Role.ADMIN: frozenset(
        {
            Permission.PORTAL_READ,
            Permission.FCR_READ,
            Permission.SCHEDULE_READ,
            Permission.DEVICE_READ,
            Permission.IPAM_READ,
            Permission.AUDIT_READ,
            Permission.ADMIN_USERS_MANAGE,
            Permission.ADMIN_ROLES_MANAGE,
            Permission.ADMIN_SETTINGS_READ,
            Permission.ADMIN_SETTINGS_MANAGE,
            Permission.ADMIN_INTEGRATIONS_READ,
            Permission.ADMIN_INTEGRATIONS_MANAGE,
            Permission.ADMIN_KILL_SWITCH,
        }
    ),
}


def permissions_for_roles(roles: Iterable[str]) -> frozenset[Permission]:
    """Return the union of Permissions granted to ``roles``."""
    granted: set[Permission] = set()
    for raw in roles:
        try:
            role = Role(raw)
        except ValueError:
            continue
        granted.update(ROLE_PERMISSIONS[role])
    return frozenset(granted)


class _BasePermissionGuard:
    """Shared permission-check base carrying the Permission marker for route audits."""

    def __init__(self, permission: Permission) -> None:
        self._gai_required_permission = permission

    def _enforce(self, principal: Principal) -> Principal:
        if self._gai_required_permission not in permissions_for_roles(principal.roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission: {self._gai_required_permission.value}",
            )
        return principal


class _PermissionGuard(_BasePermissionGuard):
    def __call__(self, principal: Annotated[Principal, Depends(get_current_user)]) -> Principal:
        return self._enforce(principal)


class _StepUpPermissionGuard(_BasePermissionGuard):
    def __call__(self, principal: Annotated[Principal, Depends(require_step_up)]) -> Principal:
        return self._enforce(principal)


class _AnyPermissionGuard:
    """Permission check succeeding when the principal has at least one required permission."""

    def __init__(self, *permissions: Permission) -> None:
        if not permissions:
            raise ValueError("require_any requires at least one Permission")
        self._permissions = permissions
        self._gai_required_permission = permissions[0]

    def __call__(self, principal: Annotated[Principal, Depends(get_current_user)]) -> Principal:
        granted = permissions_for_roles(principal.roles)
        if not any(perm in granted for perm in self._permissions):
            names = ", ".join(p.value for p in self._permissions)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission (one of: {names})",
            )
        return principal


def require(permission: Permission) -> Callable[..., Principal]:
    """Return a FastAPI dependency that enforces ``permission`` for the current principal."""
    return _PermissionGuard(permission)


def require_any(*permissions: Permission) -> Callable[..., Principal]:
    """Return a FastAPI dependency that enforces any one of ``permissions``."""
    return _AnyPermissionGuard(*permissions)


def require_step_up_permission(permission: Permission) -> Callable[..., Principal]:
    """Require both ``permission`` and a fresh step-up MFA confirmation."""
    return _StepUpPermissionGuard(permission)
