import { describe, expect, it } from "vitest";
import { canAccessRoute, getNavItemsForPermissions, getRoleLabel } from "./rbac";

const ENGINEER_PERMS = [
  "portal.read",
  "fcr.read",
  "fcr.submit",
  "fcr.analyse",
  "fcr.review",
  "fcr.status_update",
  "pir.sign",
  "flow.check",
  "schedule.read",
  "device.read",
  "device.backup",
  "device.show",
  "netbox.sync",
  "ipam.read",
  "ipam.reserve",
];

const SENIOR_PERMS = [
  ...ENGINEER_PERMS,
  "fcr.final_approve",
  "fcr.urgent_approve",
  "pir.urgent_sign",
  "backup.schedule_manage",
  "show_set.manage",
  "defects.read",
];

const CHANGE_MANAGER_PERMS = [
  "portal.read",
  "fcr.read",
  "schedule.read",
  "schedule.reschedule",
  "window.manage",
  "freeze.manage",
  "device.read",
  "ipam.read",
];

const AUDITOR_PERMS = [
  "portal.read",
  "fcr.read",
  "schedule.read",
  "device.read",
  "ipam.read",
  "audit.read",
  "audit.export",
  "defects.read",
  "admin.integrations_read",
  "admin.settings_read",
];

const ADMIN_PERMS = [
  "portal.read",
  "fcr.read",
  "schedule.read",
  "device.read",
  "ipam.read",
  "audit.read",
  "admin.users_manage",
  "admin.roles_manage",
  "admin.settings_read",
  "admin.settings_manage",
  "admin.integrations_read",
  "admin.integrations_manage",
  "admin.kill_switch",
];

describe("portal RBAC navigation and route access", () => {
  it("hides System admin/audit menus from engineers and change managers", () => {
    for (const perms of [ENGINEER_PERMS, SENIOR_PERMS, CHANGE_MANAGER_PERMS]) {
      const ids = getNavItemsForPermissions(perms).map((n) => n.id);
      expect(ids).toContain("home");
      expect(ids).toContain("changes");
      expect(ids).toContain("devices");
      expect(ids).toContain("ipam");
      expect(ids).not.toContain("system");
      expect(canAccessRoute("/devices", perms)).toBe(true);
      expect(canAccessRoute("/devices/1", perms)).toBe(true);
      expect(canAccessRoute("/devices/backups", perms)).toBe(true);
      expect(canAccessRoute("/devices/schedules", perms)).toBe(true);
      expect(canAccessRoute("/devices/command-sets", perms)).toBe(true);
      expect(canAccessRoute("/devices/compare", perms)).toBe(true);
      expect(canAccessRoute("/devices/reports", perms)).toBe(true);
      expect(canAccessRoute("/firewalls", perms)).toBe(true);
      expect(canAccessRoute("/firewalls/1", perms)).toBe(true);
      expect(canAccessRoute("/system/admin", perms)).toBe(false);
    }
    const nav = getNavItemsForPermissions(ENGINEER_PERMS);
    const devicesNav = nav.find((n) => n.id === "devices");
    expect(devicesNav?.path).toBe("/devices");
    expect(devicesNav?.children?.some((c) => c.phaseNote)).toBe(false);
  });

  it("shows System menu (Audit log and Admin) to auditor and admin", () => {
    for (const perms of [AUDITOR_PERMS, ADMIN_PERMS]) {
      const nav = getNavItemsForPermissions(perms);
      const sys = nav.find((n) => n.id === "system");
      expect(sys).toBeDefined();
      expect(sys?.children?.map((c) => c.id)).toContain("audit");
      expect(sys?.children?.map((c) => c.id)).toContain("admin");
      expect(canAccessRoute("/system/admin", perms)).toBe(true);
    }
  });

  it("hides My queue from auditor, admin, and change manager (only FCR action roles)", () => {
    expect(getNavItemsForPermissions(ENGINEER_PERMS).map((n) => n.id)).toContain("queue");
    expect(getNavItemsForPermissions(SENIOR_PERMS).map((n) => n.id)).toContain("queue");
    expect(getNavItemsForPermissions(AUDITOR_PERMS).map((n) => n.id)).not.toContain("queue");
    expect(getNavItemsForPermissions(ADMIN_PERMS).map((n) => n.id)).not.toContain("queue");
  });

  it("grants zero navigation menus and blocks operational routes for ungrouped users", () => {
    expect(getNavItemsForPermissions([])).toEqual([]);
    expect(canAccessRoute("/", [])).toBe(false);
    expect(canAccessRoute("/changes", [])).toBe(false);
    expect(canAccessRoute("/about", [])).toBe(true);
  });

  it("formats display labels for all seven GAI roles", () => {
    expect(getRoleLabel(["gai-engineer"])).toBe("Engineer");
    expect(getRoleLabel(["gai-senior"])).toBe("Senior");
    expect(getRoleLabel(["gai-principal"])).toBe("Principal");
    expect(getRoleLabel(["gai-hod"])).toBe("HOD");
    expect(getRoleLabel(["gai-change-manager"])).toBe("Change manager");
    expect(getRoleLabel(["gai-auditor"])).toBe("Auditor");
    expect(getRoleLabel(["gai-admin"])).toBe("Admin");
    expect(getRoleLabel([])).toBe("No role");
  });
});
