import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AuthProvider } from "@/auth/AuthProvider";
import { AboutPage } from "@/pages/AboutPage";
import { ComingSoonPage } from "@/pages/ComingSoonPage";
import { ErrorPage } from "@/pages/ErrorPage";
import { ForbiddenPage } from "@/pages/ForbiddenPage";
import { HomePage } from "@/pages/HomePage";
import { SignInPage } from "@/pages/SignInPage";

vi.mock("@/auth/AuthProvider", async () => {
  const actual = await vi.importActual<typeof import("@/auth/AuthProvider")>("@/auth/AuthProvider");
  return {
    ...actual,
    useAuth: () => ({
      status: "authenticated" as const,
      config: {
        authHost: "auth.example.com",
        apiHost: "api.example.com",
        clientId: "gai-portal",
        envLabel: "LAB" as const,
        version: "0.1.0-test",
      },
      me: {
        username: "alice.engineer",
        subject: "sub-1",
        email: "alice@example.com",
        roles: ["gai-engineer"],
        permissions: ["portal.read", "fcr.read"],
        acr: "loa-1",
        step_up_valid: false,
      },
      errorMessage: null,
      signIn: vi.fn(),
      signOut: vi.fn(),
      requestStepUp: vi.fn(),
      refreshProfile: vi.fn(),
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
            data: {
              status: "ok",
              checks: { database: "ok", keycloak: "ok", temporal: "ok" },
            },
            response: new Response(null, { status: 200 }),
          });
        }),
      },
    }),
  };
});

describe("Portal shell pages", () => {
  it("renders SignInPage and triggers onSignIn", () => {
    const onSignIn = vi.fn();
    render(<SignInPage envLabel="PROD" onSignIn={onSignIn} />);
    expect(screen.getByText("PROD")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /sign in with keycloak/i }));
    expect(onSignIn).toHaveBeenCalledTimes(1);
  });

  it("renders HomePage KPI strip and navigates to /about", () => {
    const onNavigate = vi.fn();
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <HomePage onNavigate={onNavigate} />
      </QueryClientProvider>,
    );
    expect(screen.getByText("GNOC Firewall Change Portal")).toBeInTheDocument();
    expect(screen.getByText("alice.engineer")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /system status/i }));
    expect(onNavigate).toHaveBeenCalledWith("/about");
  });

  it("renders ComingSoonPage, ForbiddenPage, ErrorPage, and AboutPage", async () => {
    const onGoHome = vi.fn();
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <div>
          <ComingSoonPage
            title="Devices"
            phaseLabel="Coming in Phase 3"
            description="Config backups arrive in Phase 3."
            onGoHome={onGoHome}
          />
          <ForbiddenPage onGoHome={onGoHome} />
          <ErrorPage onGoHome={onGoHome} />
          <AboutPage />
        </div>
      </QueryClientProvider>,
    );

    expect(screen.getByText("Devices")).toBeInTheDocument();
    expect(screen.getByText("Page not found")).toBeInTheDocument();
    expect(screen.getByText("0.1.0-test")).toBeInTheDocument();
    expect(await screen.findByText("Platform Readiness")).toBeInTheDocument();
    expect(screen.getAllByText("OK").length).toBeGreaterThanOrEqual(4);
  });

  it("keeps AuthProvider exported cleanly", () => {
    expect(AuthProvider).toBeDefined();
  });
});
