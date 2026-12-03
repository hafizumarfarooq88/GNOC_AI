import type { ReactNode } from "react";
import { createMemoryHistory } from "@tanstack/react-router";
import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { createPortalRouter } from "./routes/router";

const mockAuthState = {
  status: "unauthenticated" as "loading" | "unauthenticated" | "authenticated" | "error",
  config: {
    authHost: "auth.example.com",
    apiHost: "api.example.com",
    clientId: "gai-portal",
    envLabel: "LAB" as const,
    version: "0.1.0",
  },
  me: null as null | {
    username: string;
    subject: string;
    email: string | null;
    roles: string[];
    permissions: string[];
    acr: string | null;
    step_up_valid: boolean;
  },
  errorMessage: null as string | null,
  signIn: vi.fn(() => Promise.resolve()),
  signOut: vi.fn(() => Promise.resolve()),
  requestStepUp: vi.fn(() => Promise.resolve()),
  refreshProfile: vi.fn(() => Promise.resolve()),
  apiClient: {
    GET: vi.fn((path: string) => {
      if (path === "/api/v1/dashboard") {
        return Promise.resolve({
          data: {
            fcrs: {
              received_this_week: 0,
              week_start: "2026-11-30T00:00:00Z",
              server_timezone: "UTC",
              open_now: 0,
              open_now_exact: true,
              this_week_link: "/changes?date_from=2026-11-30",
              open_now_link: "/changes?open=true",
            },
            already_allowed: {
              numerator: 0,
              denominator: 0,
              share: null,
              window_days: 30,
              link: "/changes?status=no_change_needed&date_from=2026-11-01",
            },
            median_intake_to_plan: {
              median_seconds: null,
              sample_count: 0,
              window_days: 30,
              link: "/changes?date_from=2026-11-01",
            },
            failed_runs: { count_24h: 0, window_hours: 24, link: "/runs?status=failed" },
            netbox_sync: {
              status: "not_yet",
              interval_minutes: 30,
              last_run_id: null,
              last_status: null,
              last_finished_at: null,
              next_sync_at: null,
              running_run_id: null,
              link: "/firewalls",
            },
            recent_activity: [],
            my_fcrs: [],
          },
          response: new Response(null, { status: 200 }),
        });
      }
      return Promise.resolve({
        data: { status: "ok", checks: { database: "ok", keycloak: "ok", temporal: "ok" } },
        response: new Response(null, { status: 200 }),
      });
    }),
  },
};

vi.mock("@/auth/AuthProvider", () => ({
  AuthProvider: ({ children }: { children: ReactNode }) => <>{children}</>,
  useAuth: () => mockAuthState,
}));

describe("App and router", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders SignInPage when unauthenticated", async () => {
    mockAuthState.status = "unauthenticated";
    mockAuthState.me = null;
    const appRouter = createPortalRouter(createMemoryHistory({ initialEntries: ["/"] }));
    render(<App appRouter={appRouter} />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /sign in with keycloak/i })).toBeInTheDocument();
    });
  });

  it("renders HomePage when authenticated as engineer and blocks /system/admin with 403", async () => {
    mockAuthState.status = "authenticated";
    mockAuthState.me = {
      username: "alice.eng",
      subject: "u-1",
      email: "alice@example.com",
      roles: ["gai-engineer"],
      permissions: ["portal.read", "fcr.read", "fcr.review", "device.read", "ipam.read", "schedule.read"],
      acr: "loa-1",
      step_up_valid: false,
    };

    const homeRouter = createPortalRouter(createMemoryHistory({ initialEntries: ["/"] }));
    const { unmount } = render(<App appRouter={homeRouter} />);
    await waitFor(() => {
      expect(screen.getByText("GNOC Firewall Change Portal")).toBeInTheDocument();
    });
    unmount();

    const adminRouter = createPortalRouter(createMemoryHistory({ initialEntries: ["/system/admin"] }));
    render(<App appRouter={adminRouter} />);
    await waitFor(() => {
      expect(screen.getByText(/403 — Access denied/)).toBeInTheDocument();
    });
  });

  it("renders AboutPage, ComingSoonPage, and ErrorPage for unknown routes", async () => {
    mockAuthState.status = "authenticated";
    mockAuthState.me = {
      username: "admin.user",
      subject: "u-admin",
      email: "admin@example.com",
      roles: ["gai-admin"],
      permissions: ["portal.read", "fcr.read", "schedule.read", "admin.integrations_read"],
      acr: "loa-1",
      step_up_valid: false,
    };

    const aboutRouter = createPortalRouter(createMemoryHistory({ initialEntries: ["/about"] }));
    const r1 = render(<App appRouter={aboutRouter} />);
    await waitFor(() => {
      expect(screen.getByText("About GAI Portal")).toBeInTheDocument();
    });
    r1.unmount();

    const calRouter = createPortalRouter(createMemoryHistory({ initialEntries: ["/changes/calendar"] }));
    const r2 = render(<App appRouter={calRouter} />);
    await waitFor(() => {
      expect(screen.getByText("Change calendar")).toBeInTheDocument();
    });
    r2.unmount();

    const errRouter = createPortalRouter(createMemoryHistory({ initialEntries: ["/nonexistent-route"] }));
    const r3 = render(<App appRouter={errRouter} />);
    await waitFor(() => {
      expect(screen.getByText("Page not found")).toBeInTheDocument();
    });
    r3.unmount();
  });

  it("redirects legacy /firewalls routes cleanly to /devices", async () => {
    mockAuthState.status = "authenticated";
    mockAuthState.me = {
      username: "alice.eng",
      subject: "u-1",
      email: "alice@example.com",
      roles: ["gai-engineer"],
      permissions: ["portal.read", "fcr.read", "device.read"],
      acr: "loa-1",
      step_up_valid: false,
    };
    const mem = createMemoryHistory({ initialEntries: ["/firewalls"] });
    const redirRouter = createPortalRouter(mem);
    const r1 = render(<App appRouter={redirRouter} />);
    await waitFor(() => {
      expect(mem.location.pathname).toBe("/devices");
    });
    r1.unmount();

    const memDetail = createMemoryHistory({ initialEntries: ["/firewalls/1"] });
    const redirDetailRouter = createPortalRouter(memDetail);
    render(<App appRouter={redirDetailRouter} />);
    await waitFor(() => {
      expect(memDetail.location.pathname).toBe("/devices/1");
    });
  });
});
