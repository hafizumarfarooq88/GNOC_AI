export interface NavChildItem {
  id: string;
  label: string;
  path: string;
  phaseNote?: string;
  requiredAnyPermissions: readonly string[];
}

export interface NavItem {
  id: string;
  label: string;
  path: string;
  requiredAnyPermissions: readonly string[];
  children?: readonly NavChildItem[];
}

const ROLE_DISPLAY_NAMES = new Map<string, string>([
  ["gai-engineer", "Engineer"],
  ["gai-senior", "Senior"],
  ["gai-principal", "Principal"],
  ["gai-hod", "HOD"],
  ["gai-change-manager", "Change manager"],
  ["gai-auditor", "Auditor"],
  ["gai-admin", "Admin"],
]);

const MENU_DEFINITIONS: readonly NavItem[] = [
  {
    id: "home",
    label: "Home",
    path: "/",
    requiredAnyPermissions: ["portal.read"],
  },
  {
    id: "queue",
    label: "My queue",
    path: "/queue",
    requiredAnyPermissions: ["fcr.review", "fcr.final_approve", "fcr.submit"],
  },
  {
    id: "changes",
    label: "Changes",
    path: "/changes",
    requiredAnyPermissions: ["fcr.read", "schedule.read"],
    children: [
      {
        id: "fcrs",
        label: "FCRs",
        path: "/changes",
        requiredAnyPermissions: ["fcr.read"],
      },
      {
        id: "upload-fcr",
        label: "Upload FCR",
        path: "/changes/upload",
        requiredAnyPermissions: ["fcr.submit"],
      },
      {
        id: "calendar",
        label: "Change calendar",
        path: "/changes/calendar",
        phaseNote: "coming in phase 2",
        requiredAnyPermissions: ["schedule.read"],
      },
      {
        id: "impl-status",
        label: "Implementation status",
        path: "/changes/implementation",
        phaseNote: "coming in phase 2",
        requiredAnyPermissions: ["fcr.read"],
      },
      {
        id: "defects",
        label: "GAI defects",
        path: "/changes/defects",
        phaseNote: "coming in phase 2",
        requiredAnyPermissions: ["defects.read"],
      },
    ],
  },
  {
    id: "devices",
    label: "Devices",
    path: "/devices",
    requiredAnyPermissions: ["device.read"],
    children: [
      {
        id: "devices-inventory",
        label: "All devices",
        path: "/devices",
        requiredAnyPermissions: ["device.read"],
      },
      {
        id: "devices-backups",
        label: "Backup jobs",
        path: "/devices/backups",
        requiredAnyPermissions: ["device.read"],
      },
      {
        id: "devices-schedules",
        label: "Schedules",
        path: "/devices/schedules",
        requiredAnyPermissions: ["device.read"],
      },
      {
        id: "devices-command-sets",
        label: "Command sets",
        path: "/devices/command-sets",
        requiredAnyPermissions: ["device.read"],
      },
      {
        id: "devices-compare",
        label: "Compare",
        path: "/devices/compare",
        requiredAnyPermissions: ["device.read"],
      },
      {
        id: "devices-reports",
        label: "Reports & Drift",
        path: "/devices/reports",
        requiredAnyPermissions: ["device.read"],
      },
    ],
  },
  {
    id: "ipam",
    label: "IPAM",
    path: "/ipam",
    requiredAnyPermissions: ["ipam.read"],
    children: [
      {
        id: "planner",
        label: "VLAN and subnet planner",
        path: "/ipam/planner",
        phaseNote: "coming in phase 3b",
        requiredAnyPermissions: ["ipam.read"],
      },
      {
        id: "public-ip",
        label: "Public IP tracker",
        path: "/ipam/public-ips",
        phaseNote: "coming in phase 3b",
        requiredAnyPermissions: ["ipam.read"],
      },
    ],
  },
  {
    id: "system",
    label: "System",
    path: "/system",
    requiredAnyPermissions: [
      "audit.read",
      "admin.integrations_read",
      "admin.settings_read",
      "admin.users_manage",
    ],
    children: [
      {
        id: "runs",
        label: "Runs and logs",
        path: "/system/runs",
        requiredAnyPermissions: ["audit.read"],
      },
      {
        id: "audit",
        label: "Audit log",
        path: "/system/audit",
        phaseNote: "coming in phase 1",
        requiredAnyPermissions: ["audit.read"],
      },
      {
        id: "admin",
        label: "Admin",
        path: "/system/admin",
        requiredAnyPermissions: [
          "admin.integrations_read",
          "admin.settings_read",
          "admin.users_manage",
        ],
      },
    ],
  },
];

export function hasPermission(userPermissions: readonly string[], required: string): boolean {
  return userPermissions.includes(required);
}

export function hasAnyPermission(
  userPermissions: readonly string[],
  required: readonly string[],
): boolean {
  if (required.length === 0) {
    return true;
  }
  const set = new Set(userPermissions);
  return required.some((perm) => set.has(perm));
}

export function getNavItemsForPermissions(permissions: readonly string[]): NavItem[] {
  return MENU_DEFINITIONS.filter((item) => hasAnyPermission(permissions, item.requiredAnyPermissions))
    .map((item) => {
      if (!item.children) {
        return item;
      }
      const visibleChildren = item.children.filter((c) =>
        hasAnyPermission(permissions, c.requiredAnyPermissions),
      );
      return { ...item, children: visibleChildren };
    })
    .filter((item) => !item.children || item.children.length > 0);
}

const ROUTE_PERMISSION_MAP: ReadonlyArray<{ prefix: string; perms: readonly string[] }> = [
  { prefix: "/queue", perms: ["fcr.review", "fcr.final_approve", "fcr.submit"] },
  { prefix: "/changes/defects", perms: ["defects.read"] },
  { prefix: "/changes/upload", perms: ["fcr.submit"] },
  { prefix: "/changes/calendar", perms: ["schedule.read"] },
  { prefix: "/changes", perms: ["fcr.read", "schedule.read"] },
  { prefix: "/runs", perms: ["fcr.read"] },
  { prefix: "/firewalls", perms: ["device.read"] },
  { prefix: "/devices", perms: ["device.read"] },
  { prefix: "/ipam", perms: ["ipam.read"] },
  {
    prefix: "/system/admin",
    perms: ["admin.integrations_read", "admin.settings_read", "admin.users_manage"],
  },
  { prefix: "/system", perms: ["audit.read", "admin.integrations_read", "admin.settings_read"] },
];

export function canAccessRoute(pathname: string, permissions: readonly string[]): boolean {
  if (pathname === "/about" || pathname === "/403" || pathname === "/auth/callback") {
    return true;
  }
  if (permissions.length === 0) {
    return false;
  }
  if (pathname === "/") {
    return hasAnyPermission(permissions, ["portal.read"]);
  }
  for (const rule of ROUTE_PERMISSION_MAP) {
    if (pathname === rule.prefix || pathname.startsWith(`${rule.prefix}/`)) {
      return hasAnyPermission(permissions, rule.perms);
    }
  }
  return hasAnyPermission(permissions, ["portal.read"]);
}

export function getRoleLabel(roles: readonly string[]): string {
  for (const role of roles) {
    const label = ROLE_DISPLAY_NAMES.get(role);
    if (label) {
      return label;
    }
  }
  return "No role";
}
