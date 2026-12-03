import { Suspense, lazy, useCallback, useEffect, useState } from "react";
import {
  Outlet,
  createRootRoute,
  createRoute,
  createRouter,
  redirect,
  type RouterHistory,
  useNavigate,
  useRouterState,
} from "@tanstack/react-router";
import { useAuth } from "@/auth/AuthProvider";
import { canAccessRoute, getNavItemsForPermissions } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { ErrorState, LoadingState } from "@/components/StateViews";
import { ErrorPage } from "@/pages/ErrorPage";
import { ForbiddenPage } from "@/pages/ForbiddenPage";
import { SignInPage } from "@/pages/SignInPage";

const TopBar = lazy(() =>
  import("@/components/layout/TopBar").then((m) => ({ default: m.TopBar })),
);

const CommandPalette = lazy(() =>
  import("@/components/CommandPalette").then((m) => ({ default: m.CommandPalette })),
);
const KeyboardShortcutsDialog = lazy(() =>
  import("@/components/KeyboardShortcutsDialog").then((m) => ({
    default: m.KeyboardShortcutsDialog,
  })),
);
const HomePage = lazy(() => import("@/pages/HomePage").then((m) => ({ default: m.HomePage })));
const AboutPage = lazy(() => import("@/pages/AboutPage").then((m) => ({ default: m.AboutPage })));
const ComingSoonPage = lazy(() =>
  import("@/pages/ComingSoonPage").then((m) => ({ default: m.ComingSoonPage })),
);
const AdminLayout = lazy(() =>
  import("@/features/admin/AdminLayout").then((m) => ({ default: m.AdminLayout })),
);
const ExternalIntegrationsPage = lazy(() =>
  import("@/features/admin/ExternalIntegrationsPage").then((m) => ({
    default: m.ExternalIntegrationsPage,
  })),
);
const TicketingConnectionPage = lazy(() =>
  import("@/features/admin/TicketingConnectionPage").then((m) => ({
    default: m.TicketingConnectionPage,
  })),
);
const FcrQueuePage = lazy(() =>
  import("@/features/fcrs/FcrQueuePage").then((m) => ({ default: m.FcrQueuePage })),
);
const FcrDetailPage = lazy(() =>
  import("@/features/fcrs/FcrDetailPage").then((m) => ({ default: m.FcrDetailPage })),
);
const FcrUploadPage = lazy(() =>
  import("@/features/actions/FcrUploadPage").then((m) => ({ default: m.FcrUploadPage })),
);
const RunConsolePage = lazy(() =>
  import("@/features/runs/RunConsolePage").then((m) => ({ default: m.RunConsolePage })),
);
const RunsListPage = lazy(() =>
  import("@/features/runs/RunsListPage").then((m) => ({ default: m.RunsListPage })),
);
const DevicesGridPage = lazy(() =>
  import("@/features/backups/DevicesGridPage").then((m) => ({ default: m.DevicesGridPage })),
);
const FirewallDetailPage = lazy(() =>
  import("@/features/devices/FirewallDetailPage").then((m) => ({ default: m.FirewallDetailPage })),
);
const JobsPage = lazy(() =>
  import("@/features/backups/JobsPage").then((m) => ({ default: m.JobsPage })),
);
const SchedulesPage = lazy(() =>
  import("@/features/backups/SchedulesPage").then((m) => ({ default: m.SchedulesPage })),
);
const CommandSetsPage = lazy(() =>
  import("@/features/showcommands/CommandSetsPage").then((m) => ({ default: m.CommandSetsPage })),
);
const CompareDevicesPage = lazy(() =>
  import("@/features/compare/CompareDevicesPage").then((m) => ({ default: m.CompareDevicesPage })),
);
const ReportsPage = lazy(() =>
  import("@/features/backups/ReportsPage").then((m) => ({ default: m.ReportsPage })),
);

function FcrQueueRouteView() {
  const navigate = useNavigate();
  return (
    <FcrQueuePage
      onSelectFcr={(id) => void navigate({ to: `/changes/${id}` })}
      onSelectRun={(runId) => void navigate({ to: `/runs/${runId}` })}
      onSelectDevice={(deviceId) => void navigate({ to: `/devices/${deviceId}` })}
      onUploadFcr={() => void navigate({ to: "/changes/upload" })}
    />
  );
}

function FcrUploadRouteView() {
  const navigate = useNavigate();
  return (
    <FcrUploadPage
      onBack={() => void navigate({ to: "/changes" })}
      onRunStarted={(_fcrId, runId) => void navigate({ to: `/runs/${runId}` })}
      onSelectFcr={(id) => void navigate({ to: `/changes/${id}` })}
    />
  );
}

function FcrDetailRouteView() {
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const parts = pathname.split("/").filter(Boolean);
  if ((parts[0] !== "changes" && parts[0] !== "fcrs") || !parts[1] || !/^\d+$/.test(parts[1])) {
    return null;
  }
  const fcrId = Number(parts[1]);
  return (
    <FcrDetailPage
      fcrId={fcrId}
      onBack={() => void navigate({ to: "/changes" })}
      onSelectRun={(runId) => void navigate({ to: `/runs/${runId}` })}
      onSelectDevice={(deviceId) => void navigate({ to: `/devices/${deviceId}` })}
    />
  );
}

function DevicesGridRouteView() {
  const navigate = useNavigate();
  return (
    <DevicesGridPage
      onSelectDevice={(deviceId, targetType) =>
        void navigate({
          to: targetType === "manager" ? `/devices/manager/${deviceId}` : `/devices/${deviceId}`,
        })
      }
      onNavigate={(path) => void navigate({ to: path })}
      onOpenJob={(jobRef) => void navigate({ to: `/devices/backups/${jobRef}` })}
    />
  );
}

function DeviceDetailRouteView() {
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const parts = pathname.split("/").filter(Boolean);
  if (parts[0] !== "devices" || !parts[1] || !/^\d+$/.test(parts[1])) {
    return null;
  }
  const deviceId = Number(parts[1]);
  return (
    <FirewallDetailPage
      key={`device-${deviceId}`}
      deviceId={deviceId}
      targetType="device"
      onBack={() => void navigate({ to: "/devices" })}
      onSelectFcr={(id) => void navigate({ to: `/changes/${id}` })}
      onSelectRun={(runId) => void navigate({ to: `/runs/${runId}` })}
      onCompareDevice={() => void navigate({ to: "/devices/compare" })}
    />
  );
}

function ManagerDetailRouteView() {
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const parts = pathname.split("/").filter(Boolean);
  if (parts[0] !== "devices" || parts[1] !== "manager" || !parts[2] || !/^\d+$/.test(parts[2])) {
    return null;
  }
  const managerId = Number(parts[2]);
  return (
    <FirewallDetailPage
      key={`manager-${managerId}`}
      deviceId={managerId}
      targetType="manager"
      onBack={() => void navigate({ to: "/devices" })}
      onSelectFcr={(id) => void navigate({ to: `/changes/${id}` })}
      onSelectRun={(runId) => void navigate({ to: `/runs/${runId}` })}
      onCompareDevice={() => void navigate({ to: "/devices/compare" })}
    />
  );
}

function JobsRouteView() {
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const parts = pathname.split("/").filter(Boolean);
  const initialJobRef = parts[0] === "devices" && parts[1] === "backups" && parts[2] ? parts[2] : null;
  return (
    <JobsPage
      initialJobRef={initialJobRef}
      onNavigate={(path) => void navigate({ to: path })}
      onSelectJob={(jobRef) =>
        void navigate({ to: jobRef ? `/devices/backups/${jobRef}` : "/devices/backups" })
      }
    />
  );
}

function SchedulesRouteView() {
  const navigate = useNavigate();
  return (
    <SchedulesPage
      onNavigate={(path) => void navigate({ to: path })}
      onJobStarted={(jobRef) => void navigate({ to: `/devices/backups/${jobRef}` })}
    />
  );
}

function CommandSetsRouteView() {
  const navigate = useNavigate();
  return <CommandSetsPage onNavigate={(path) => void navigate({ to: path })} />;
}

function CompareDevicesRouteView() {
  const navigate = useNavigate();
  return <CompareDevicesPage onNavigate={(path) => void navigate({ to: path })} />;
}

function ReportsRouteView({ initialFocus = "all" }: { initialFocus?: "all" | "drift" }) {
  const navigate = useNavigate();
  return (
    <ReportsPage
      initialFocus={initialFocus}
      onNavigate={(path) => void navigate({ to: path })}
      onSelectDevice={(deviceId, targetType) =>
        void navigate({
          to: targetType === "manager" ? `/devices/manager/${deviceId}` : `/devices/${deviceId}`,
        })
      }
      onSelectFcr={(id) => void navigate({ to: `/changes/${id}` })}
    />
  );
}

function RunsListRouteView() {
  const navigate = useNavigate();
  return (
    <RunsListPage
      onSelectRun={(runId) => void navigate({ to: `/runs/${runId}` })}
      onSelectFcr={(id) => void navigate({ to: `/changes/${id}` })}
    />
  );
}

function RunConsoleRouteView() {
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const parts = pathname.split("/").filter(Boolean);
  if (parts[0] !== "runs" || !parts[1]) {
    return null;
  }
  const runId = decodeURIComponent(parts[1]);
  return (
    <RunConsolePage
      key={runId}
      runId={runId}
      onBack={() => void navigate({ to: "/runs" })}
      onSelectFcr={(id) => void navigate({ to: `/changes/${id}` })}
    />
  );
}

function ExternalIntegrationsRouteView() {
  const navigate = useNavigate();
  return (
    <AdminLayout onNavigateIntegrations={() => void navigate({ to: "/system/admin/integrations" })}>
      <ExternalIntegrationsPage
        onConfigureTicketing={(provider) =>
          void navigate({ to: `/system/admin/integrations/ticketing/${encodeURIComponent(provider)}` })
        }
      />
    </AdminLayout>
  );
}

function TicketingConnectionRouteView() {
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const prefix = "/system/admin/integrations/ticketing/";
  const provider = decodeURIComponent(
    pathname.startsWith(prefix) ? pathname.slice(prefix.length).split("/")[0] || "jira_cloud" : "jira_cloud",
  );
  return (
    <AdminLayout onNavigateIntegrations={() => void navigate({ to: "/system/admin/integrations" })}>
      <TicketingConnectionPage
        provider={provider}
        onBack={() => void navigate({ to: "/system/admin/integrations" })}
      />
    </AdminLayout>
  );
}

function ShellRoot() {
  const { status, config, me, errorMessage, signIn, signOut, refreshProfile } = useAuth();
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const [commandOpen, setCommandOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandOpen((prev) => !prev);
        return;
      }
      const target = e.target as HTMLElement | null;
      const inInput =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target?.isContentEditable;
      if (!inInput && e.key === "?") {
        e.preventDefault();
        setShortcutsOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const handleNavigate = useCallback(
    (to: string) => {
      void navigate({ to });
    },
    [navigate],
  );

  if (status === "loading" || pathname === "/auth/callback") {
    return (
      <div className="min-h-screen bg-background text-foreground">
        <PageContainer>
          <LoadingState label="Signing in to GAI Portal..." />
        </PageContainer>
      </div>
    );
  }

  if (status === "unauthenticated") {
    return (
      <SignInPage
        envLabel={config?.envLabel ?? "LAB"}
        onSignIn={() => void signIn()}
      />
    );
  }

  if (status === "error" || !me) {
    return (
      <div className="min-h-screen bg-background text-foreground">
        <PageContainer>
          <ErrorState
            title="Authentication or API error"
            description={errorMessage ?? "Unable to reach the GAI API."}
            onRetry={() => void refreshProfile()}
          />
        </PageContainer>
      </div>
    );
  }

  const navItems = getNavItemsForPermissions(me.permissions);
  const allowed = canAccessRoute(pathname, me.permissions);

  return (
    <div className="min-h-screen flex flex-col bg-background text-foreground">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-primary focus:px-3 focus:py-2 focus:text-sm focus:font-semibold focus:text-primary-foreground"
      >
        Skip to content
      </a>

      <Suspense fallback={<div className="h-14 bg-brand-charcoal" />}>
        <TopBar
          envLabel={config?.envLabel ?? "LAB"}
          username={me.username}
          roles={me.roles}
          permissions={me.permissions}
          currentPath={pathname}
          onNavigate={handleNavigate}
          onOpenCommandPalette={() => setCommandOpen(true)}
          onOpenShortcuts={() => setShortcutsOpen(true)}
          onSignOut={() => void signOut()}
        />
      </Suspense>

      {commandOpen ? (
        <Suspense fallback={null}>
          <CommandPalette
            open={commandOpen}
            onOpenChange={setCommandOpen}
            navItems={navItems}
            onNavigate={handleNavigate}
            onOpenShortcuts={() => setShortcutsOpen(true)}
            onSignOut={() => void signOut()}
          />
        </Suspense>
      ) : null}

      {shortcutsOpen ? (
        <Suspense fallback={null}>
          <KeyboardShortcutsDialog open={shortcutsOpen} onOpenChange={setShortcutsOpen} />
        </Suspense>
      ) : null}

      {me.roles.length === 0 || !allowed ? (
        <ForbiddenPage
          onGoHome={me.roles.length > 0 ? () => handleNavigate("/") : undefined}
        />
      ) : (
        <Suspense
          fallback={
            <PageContainer>
              <LoadingState label="Loading page..." />
            </PageContainer>
          }
        >
          <Outlet />
        </Suspense>
      )}
    </div>
  );
}

function HomeRouteView() {
  const navigate = useNavigate();
  const handleNavigate = (to: string) => {
    const qIdx = to.indexOf("?");
    if (qIdx >= 0) {
      const pathname = to.slice(0, qIdx) || "/";
      const pairs = Array.from(new URLSearchParams(to.slice(qIdx + 1)), ([k, v]): [string, string | boolean] => [
        k,
        v === "true" ? true : v,
      ]);
      const search = Object.fromEntries(pairs);
      void navigate({ to: pathname, search: search as Record<string, unknown> });
      return;
    }
    void navigate({ to });
  };
  return <HomePage onNavigate={handleNavigate} />;
}

function makeComingSoonRoute(title: string, phaseLabel: string, description: string) {
  return function ComingSoonView() {
    const navigate = useNavigate();
    return (
      <ComingSoonPage
        title={title}
        phaseLabel={phaseLabel}
        description={description}
        onGoHome={() => void navigate({ to: "/" })}
      />
    );
  };
}

function ForbiddenRouteView() {
  const navigate = useNavigate();
  return <ForbiddenPage onGoHome={() => void navigate({ to: "/" })} />;
}

function NotFoundRouteView() {
  const navigate = useNavigate();
  return <ErrorPage onGoHome={() => void navigate({ to: "/" })} />;
}

const rootRoute = createRootRoute({
  component: ShellRoot,
  notFoundComponent: NotFoundRouteView,
});

const routes = [
  createRoute({ getParentRoute: () => rootRoute, path: "/", component: HomeRouteView }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/auth/callback",
    component: () => null,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/queue",
    component: makeComingSoonRoute(
      "My queue",
      "Coming in Phase 1 (WP-11)",
      "Your assigned FCRs, pending reviews, and runs appear here once Phase 1 intake is deployed.",
    ),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/changes",
    component: FcrQueueRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/changes/$fcrId",
    component: FcrDetailRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/fcrs",
    component: FcrQueueRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/fcrs/$fcrId",
    component: FcrDetailRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/runs",
    component: RunsListRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/runs/$runId",
    component: RunConsoleRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/firewalls",
    beforeLoad: () => redirect({ to: "/devices", replace: true }),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/firewalls/$deviceId",
    beforeLoad: ({ params }) =>
      redirect({
        to: "/devices/$deviceId",
        params: { deviceId: params.deviceId },
        replace: true,
      }),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/changes/upload",
    component: FcrUploadRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/changes/calendar",
    component: makeComingSoonRoute(
      "Change calendar",
      "Coming in Phase 2 (WP-12)",
      "Manage maintenance windows, freezes, and scheduled firewall changes in Phase 2.",
    ),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/changes/implementation",
    component: makeComingSoonRoute(
      "Implementation status",
      "Coming in Phase 2 (WP-12)",
      "Track per-device implementation status and post-check verification in Phase 2.",
    ),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/changes/defects",
    component: makeComingSoonRoute(
      "GAI defects",
      "Coming in Phase 2 (WP-12)",
      "Review engineer findings and GAI plan corrections in Phase 2.",
    ),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/devices",
    component: DevicesGridRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/devices/$deviceId",
    component: DeviceDetailRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/devices/manager/$managerId",
    component: ManagerDetailRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/devices/backups",
    component: JobsRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/devices/backups/$jobRef",
    component: JobsRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/devices/schedules",
    component: SchedulesRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/devices/command-sets",
    component: CommandSetsRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/devices/show",
    beforeLoad: () => redirect({ to: "/devices/command-sets", replace: true }),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/devices/compare",
    component: CompareDevicesRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/devices/reports",
    component: () => <ReportsRouteView initialFocus="all" />,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/devices/drift",
    component: () => <ReportsRouteView initialFocus="drift" />,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/ipam",
    component: makeComingSoonRoute(
      "IPAM Planner",
      "Coming in Phase 3b (WP-21)",
      "Free VLAN/subnet planning and public IP tracking arrive in Phase 3b.",
    ),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/ipam/planner",
    component: makeComingSoonRoute(
      "VLAN and subnet planner",
      "Coming in Phase 3b (WP-21)",
      "NetBox free VLAN and subnet reservation workflows arrive in Phase 3b.",
    ),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/ipam/public-ips",
    component: makeComingSoonRoute(
      "Public IP tracker",
      "Coming in Phase 3b (WP-21)",
      "Public IP usage across firewall interfaces and NAT rules arrives in Phase 3b.",
    ),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/system",
    component: makeComingSoonRoute(
      "System",
      "Coming in Phase 1 / WP-10 T11",
      "Runs, audit log viewer, and external integrations console.",
    ),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/system/runs",
    component: RunsListRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/system/audit",
    component: makeComingSoonRoute(
      "Audit log",
      "Coming in Phase 1 (WP-11)",
      "Tamper-evident hash-chained audit log viewer and export arrive in Phase 1.",
    ),
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/system/admin",
    component: ExternalIntegrationsRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/system/admin/integrations",
    component: ExternalIntegrationsRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/system/admin/integrations/ticketing/$provider",
    component: TicketingConnectionRouteView,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/about",
    component: AboutPage,
  }),
  createRoute({
    getParentRoute: () => rootRoute,
    path: "/403",
    component: ForbiddenRouteView,
  }),
];

const routeTree = rootRoute.addChildren(routes);

export function createPortalRouter(history?: RouterHistory) {
  return createRouter({ routeTree, history });
}

export const router = createPortalRouter();

export type PortalRouter = typeof router;

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
