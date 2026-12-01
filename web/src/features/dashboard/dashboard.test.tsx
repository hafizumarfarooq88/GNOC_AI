import type { ReactNode } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  formatDurationSeconds,
  formatNextSyncTime,
  formatSharePercent,
  type DashboardData,
} from "./api";
import { HomePage } from "@/pages/HomePage";

const mockAuthState = {
  username: "alice.engineer",
  permissions: ["portal.read", "fcr.read"],
  apiGet: vi.fn(),
};

vi.mock("@/auth/AuthProvider", () => ({
  AuthProvider: ({ children }: { children: ReactNode }) => <>{children}</>,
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
      username: mockAuthState.username,
      subject: "sub-alice",
      email: "alice@example.com",
      roles: ["gai-engineer"],
      permissions: mockAuthState.permissions,
      acr: "loa-1",
      step_up_valid: false,
    },
    errorMessage: null,
    signIn: vi.fn(),
    signOut: vi.fn(),
    requestStepUp: vi.fn(),
    refreshProfile: vi.fn(),
    apiClient: { GET: mockAuthState.apiGet },
  }),
}));

function renderHome(onNavigate = vi.fn()) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return {
    onNavigate,
    ...render(
      <QueryClientProvider client={qc}>
        <HomePage onNavigate={onNavigate} />
      </QueryClientProvider>,
    ),
  };
}

const SAMPLE_DASHBOARD: DashboardData = {
  fcrs: {
    received_this_week: 7,
    week_start: "2026-11-30T00:00:00Z",
    server_timezone: "UTC",
    open_now: 12,
    open_now_exact: true,
    this_week_link: "/changes?date_from=2026-11-30",
    open_now_link: "/changes?open=true",
  },
  already_allowed: {
    numerator: 3,
    denominator: 10,
    share: 0.3,
    window_days: 30,
    link: "/changes?status=no_change_needed&date_from=2026-11-01",
  },
  median_intake_to_plan: {
    median_seconds: 900,
    sample_count: 8,
    window_days: 30,
    link: "/changes?date_from=2026-11-01",
  },
  failed_runs: {
    count_24h: 2,
    window_hours: 24,
    link: "/runs?status=failed",
  },
  netbox_sync: {
    status: "scheduled",
    interval_minutes: 30,
    last_run_id: "000009a1-0000-4000-8000-000000000010",
    last_status: "ok",
    last_finished_at: "2026-12-01T18:10:00Z",
    next_sync_at: "2026-12-01T18:40:00Z",
    running_run_id: null,
    link: "/firewalls",
  },
  recent_activity: [
    {
      kind: "run",
      id: "000009a1-0000-4000-8000-000000000004",
      occurred_at: "2026-12-01T18:30:00Z",
      status: "running",
      title: "fcr_device",
      subtitle: "host-443.example.com",
      fcr_id: 4,
      fcr_number: "09004",
      run_id: "000009a1-0000-4000-8000-000000000004",
      device_name: "host-443.example.com",
      actor: "alice.engineer",
      link: "/runs/000009a1-0000-4000-8000-000000000004",
    },
    {
      kind: "fcr_status",
      id: "fcr-4",
      occurred_at: "2026-12-01T18:20:00Z",
      status: "awaiting_approval",
      title: "FCR-09004",
      subtitle: "Partner web access",
      fcr_id: 4,
      fcr_number: "09004",
      run_id: null,
      device_name: null,
      actor: "alice.engineer",
      link: "/changes/4",
    },
  ],
  my_fcrs: [
    {
      id: 4,
      source: "word_upload",
      jira_key: null,
      jira_url: null,
      sd_ticket: "SD-9004",
      email_subject: "Approved",
      gcr_number: "GCR-9004",
      gnoc_cr_number: "GNOC-CR-9004",
      uploaded_by: "alice.engineer",
      fcr_number: "09004",
      summary: "Partner web access",
      requester: "alice@example.com",
      status: "awaiting_approval",
      priority: null,
      business_reason: "Customer portal",
      rule_owner: "Web Team",
      access_until: null,
      notes: null,
      received_at: "2026-12-01T18:00:00Z",
      closed_at: null,
      devices: ["host-443.example.com"],
      sites: ["DC1"],
      flow_count: 2,
      has_running_run: true,
      active_run_id: "000009a1-0000-4000-8000-000000000004",
    },
  ],
};

describe("dashboard helpers", () => {
  it("formats durations, shares, and next NetBox sync cleanly in plain words", () => {
    expect(formatDurationSeconds(null)).toBe("—");
    expect(formatDurationSeconds(45)).toBe("< 1 min");
    expect(formatDurationSeconds(900)).toBe("15 min");
    expect(formatDurationSeconds(5400)).toBe("1.5 h");
    expect(formatDurationSeconds(172800)).toBe("2.0 d");

    expect(formatSharePercent(0, 0, null)).toBe("—");
    expect(formatSharePercent(3, 10, 0.3)).toBe("30%");

    expect(formatNextSyncTime("not_yet", null)).toBe("Not yet");
    expect(formatNextSyncTime("running", null)).toBe("Running now");
    expect(formatNextSyncTime("scheduled", "2026-12-01T18:40:00Z")).toContain("18:40");
  });
});

describe("HomePage dashboard tiles, lists, states, and links", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockAuthState.permissions = ["portal.read", "fcr.read"];
  });

  it("shows loading state initially and then renders all KPI tiles, recent activity, and my FCRs", async () => {
    let resolveFetch: (v: unknown) => void = () => undefined;
    mockAuthState.apiGet.mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveFetch = resolve;
        }),
    );

    const { onNavigate } = renderHome();
    expect(screen.getByText(/Loading dashboard/i)).toBeInTheDocument();

    resolveFetch({
      data: SAMPLE_DASHBOARD,
      response: new Response(null, { status: 200 }),
    });

    expect(await screen.findByTestId("tile-fcrs-week")).toHaveTextContent("7");
    expect(screen.getByTestId("tile-fcrs-week")).toHaveTextContent("12 open now");
    expect(screen.getByTestId("tile-fcrs-week")).toHaveTextContent("UTC");
    expect(screen.getByTestId("tile-already-allowed")).toHaveTextContent("30%");
    expect(screen.getByTestId("tile-already-allowed")).toHaveTextContent("3 of 10");
    expect(screen.getByTestId("tile-median-plan")).toHaveTextContent("15 min");
    expect(screen.getByTestId("tile-failed-runs")).toHaveTextContent("2");
    expect(screen.getByTestId("tile-next-sync")).toHaveTextContent("18:40");

    expect(screen.getByText(/Recent Activity/i)).toBeInTheDocument();
    expect(screen.getByText(/Recent & Running Runs/i)).toBeInTheDocument();
    expect(screen.getByText(/My FCRs/i)).toBeInTheDocument();
    expect(screen.getAllByText(/09004/).length).toBeGreaterThanOrEqual(1);

    // Tile links navigate to the matching filtered views
    fireEvent.click(screen.getByRole("link", { name: /FCRs this week/i }));
    expect(onNavigate).toHaveBeenCalledWith("/changes?date_from=2026-11-30");

    fireEvent.click(screen.getByRole("link", { name: /12 open now/i }));
    expect(onNavigate).toHaveBeenCalledWith("/changes?open=true");

    fireEvent.click(screen.getByRole("link", { name: /Already allowed/i }));
    expect(onNavigate).toHaveBeenCalledWith("/changes?status=no_change_needed&date_from=2026-11-01");

    fireEvent.click(screen.getByRole("link", { name: /Runs failed \(24 h\)/i }));
    expect(onNavigate).toHaveBeenCalledWith("/runs?status=failed");

    fireEvent.click(screen.getByRole("link", { name: /Next NetBox sync/i }));
    expect(onNavigate).toHaveBeenCalledWith("/firewalls");
  });

  it("renders empty states, null median, 0/0 share, and Not yet NetBox sync", async () => {
    mockAuthState.apiGet.mockResolvedValue({
      data: {
        ...SAMPLE_DASHBOARD,
        fcrs: { ...SAMPLE_DASHBOARD.fcrs, received_this_week: 0, open_now: 0 },
        already_allowed: { ...SAMPLE_DASHBOARD.already_allowed, numerator: 0, denominator: 0, share: null },
        median_intake_to_plan: { ...SAMPLE_DASHBOARD.median_intake_to_plan, median_seconds: null, sample_count: 0 },
        failed_runs: { ...SAMPLE_DASHBOARD.failed_runs, count_24h: 0 },
        netbox_sync: { status: "not_yet", interval_minutes: 30, last_run_id: null, last_status: null, last_finished_at: null, next_sync_at: null, running_run_id: null, link: "/firewalls" },
        recent_activity: [],
        my_fcrs: [],
      } satisfies DashboardData,
      response: new Response(null, { status: 200 }),
    });

    renderHome();
    expect(await screen.findByTestId("tile-already-allowed")).toHaveTextContent("—");
    expect(screen.getByTestId("tile-median-plan")).toHaveTextContent("—");
    expect(screen.getByTestId("tile-next-sync")).toHaveTextContent("Not yet");
    expect(screen.getByText(/No recent runs or FCR status changes recorded yet/i)).toBeInTheDocument();
    expect(screen.getByText(/No FCRs linked to your account yet/i)).toBeInTheDocument();
  });

  it("renders error state with retry when dashboard fetch fails", async () => {
    mockAuthState.apiGet.mockResolvedValue({
      data: undefined,
      error: { detail: "Database temporarily unavailable" },
      response: new Response(null, { status: 503 }),
    });

    renderHome();
    expect(await screen.findByText(/Unable to load dashboard/i)).toBeInTheDocument();
    expect(screen.getByText(/Database temporarily unavailable/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Retry/i })).toBeInTheDocument();
  });
});
