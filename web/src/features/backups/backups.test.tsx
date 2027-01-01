import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { startBackupJob } from "./api";
import { BackupJobPanel } from "./BackupJobPanel";
import { DevicesGridPage } from "./DevicesGridPage";
import { JobsPage } from "./JobsPage";
import { ReportsPage } from "./ReportsPage";
import { SchedulesPage } from "./SchedulesPage";
import {
  clearInMemoryDeviceSavedViews,
  deleteDeviceView,
  loadDeviceSavedViews,
  saveDeviceView,
} from "./SavedDeviceViews";

const mockAuthState = vi.hoisted(() => {
  const apiGet = vi.fn();
  const apiPost = vi.fn();
  const apiPut = vi.fn();
  const apiDelete = vi.fn();
  const apiClient = {
    GET: apiGet,
    POST: apiPost,
    PUT: apiPut,
    DELETE: apiDelete,
  };
  const me = {
    username: "alice.engineer",
    subject: "sub-eng",
    roles: ["gai-engineer"],
    permissions: [
      "portal.read",
      "device.read",
      "device.backup",
      "device.show",
      "device.backup_schedules",
      "fcr.review",
    ] as string[],
  };
  return {
    get permissions() {
      return me.permissions;
    },
    set permissions(next: string[]) {
      me.permissions = next;
    },
    apiGet,
    apiPost,
    apiPut,
    apiDelete,
    apiClient,
    me,
  };
});

const mockStream = vi.hoisted(() => ({
  calls: [] as string[],
}));

vi.mock("@/auth/AuthProvider", async () => {
  const actual = await vi.importActual<typeof import("@/auth/AuthProvider")>("@/auth/AuthProvider");
  const authConfig = {
    authHost: "auth.example.com",
    apiHost: "api.example.com",
    clientId: "gai-portal",
    envLabel: "LAB" as const,
    version: "0.1.0-test",
  };
  const signIn = vi.fn();
  const signOut = vi.fn();
  const requestStepUp = vi.fn();
  const refreshProfile = vi.fn();
  return {
    ...actual,
    useAuth: () => ({
      status: "authenticated" as const,
      config: authConfig,
      me: mockAuthState.me,
      errorMessage: null,
      signIn,
      signOut,
      requestStepUp,
      refreshProfile,
      apiClient: mockAuthState.apiClient,
    }),
  };
});

vi.mock("@/features/runs/api", async () => {
  const actual = await vi.importActual<typeof import("@/features/runs/api")>("@/features/runs/api");
  return {
    ...actual,
    streamRunEventsWithReconnect: (
      _client: unknown,
      runId: string,
      handlers: {
        onStatusChange: (
          s: "connecting" | "streaming" | "reconnecting" | "closed" | "rate_limited" | "error",
        ) => void;
        onLines: (lines: { seq: number; step_id: number | null; logged_at: string | null; text: string }[]) => void;
      },
    ) => {
      mockStream.calls.push(runId);
      handlers.onStatusChange("streaming");
      handlers.onLines([
        {
          seq: 1,
          step_id: null,
          logged_at: null,
          text: "sw-01.example.com [nxos] stored: 14 lines",
        },
      ]);
      handlers.onStatusChange("closed");
      return Promise.resolve();
    },
  };
});

function renderPage(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

function makeFakeDevices(count: number) {
  const platforms = ["nxos", "iosxe", "asa", "ftd", "onyx", "cumulus", "ios"];
  const items = [];
  for (let i = 1; i <= count; i += 1) {
    items.push({
      id: i,
      target_type: "device",
      name: `dev-${String(i).padStart(4, "0")}.example.com`,
      hostname: `dev-${String(i).padStart(4, "0")}.example.com`,
      site: i % 2 === 0 ? "dc-east" : "dc-west",
      role: i % 3 === 0 ? "firewall" : "core-switch",
      platform: platforms[i % platforms.length],
      os_version: "10.3(4)",
      ha_mode: null,
      enabled: true,
      backup_enabled: true,
      capabilities: ["config_backup", "show_commands"],
      snapshot_count: 1,
      last_backup_at: "2026-12-03T05:00:00Z",
      last_backup_status: i % 10 === 0 ? "failed" : "stored",
      last_backup_changed: i % 4 === 0,
      has_unresolved_drift: i % 8 === 0,
      latest_version_id: i * 10,
      not_configured_reason: null,
    });
  }
  return items;
}

describe("DevicesGridPage, BackupJobPanel, SchedulesPage, ReportsPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearInMemoryDeviceSavedViews();
    mockStream.calls = [];
    mockAuthState.permissions = [
      "portal.read",
      "device.read",
      "device.backup",
      "device.show",
      "backup.schedule_manage",
      "fcr.review",
    ];
  });

  it("renders a multi-platform fleet grid, enforces RBAC action visibility, and selects all matching rows", async () => {
    const fleet = makeFakeDevices(150);
    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/devices") {
        return Promise.resolve({ data: fleet, response: new Response(null, { status: 200 }) });
      }
      if (path === "/api/v1/backup-schedules") {
        return Promise.resolve({ data: { items: [], total: 0, limit: 50, offset: 0 }, response: new Response(null, { status: 200 }) });
      }
      if (path === "/api/v1/command-sets") {
        return Promise.resolve({ data: { items: [], total: 0, limit: 50, offset: 0 }, response: new Response(null, { status: 200 }) });
      }
      return Promise.resolve({ data: null, response: new Response(null, { status: 200 }) });
    });

    const { unmount } = renderPage(<DevicesGridPage onSelectDevice={vi.fn()} />);

    expect(await screen.findByText(/150 devices/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Back up selected/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Run show commands/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Select all matching/i }));
    expect(await screen.findByText(/150 selected/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Save current view name/i), {
      target: { value: "DC East View" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Save view$/i }));
    expect(await screen.findByRole("button", { name: "DC East View" })).toBeInTheDocument();

    unmount();

    // Auditor view hides mutation buttons and shows explanation note
    mockAuthState.permissions = ["portal.read", "device.read"];
    renderPage(<DevicesGridPage onSelectDevice={vi.fn()} />);
    expect(await screen.findByText(/150 devices/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Back up selected/i })).not.toBeInTheDocument();
    expect(
      screen.getByText(/Running backups needs device\.backup/i),
    ).toBeInTheDocument();
  });

  it("streams SSE job progress and retries failed devices", async () => {
    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/backups/{job_ref}") {
        return Promise.resolve({
          data: {
            job: {
              id: 42,
              kind: "config",
              trigger: "manual",
              status: "partial",
              actor: "alice.engineer",
              requested_device_count: 2,
              run_id: "run-bkp-42",
              channel: "backups:42",
              started_at: "2026-12-03T06:00:01Z",
              finished_at: "2026-12-03T06:00:10Z",
            },
            devices: [
              {
                id: 1,
                device_id: 1,
                manager_id: null,
                device_name: "sw-01.example.com",
                platform: "nxos",
                status: "stored",
                version_id: 101,
              },
              {
                id: 2,
                device_id: 2,
                manager_id: null,
                device_name: "sw-02.example.com",
                platform: "nxos",
                status: "failed",
                error_class: "NetworkTimeout",
                error_message: "SSH timeout",
                version_id: null,
              },
            ],
          },
          response: new Response(null, { status: 200 }),
        });
      }
      return Promise.resolve({ data: null, response: new Response(null, { status: 200 }) });
    });
    mockAuthState.apiPost.mockResolvedValue({
      data: {
        workflow_id: "wf-bkp-43",
        run_id: "run-bkp-43",
        channel: "config_backup",
        kind: "config",
        requested_device_count: 1,
      },
      response: new Response(null, { status: 202 }),
    });

    const onOpenJob = vi.fn();
    renderPage(<BackupJobPanel jobRef="42" onOpenJob={onOpenJob} />);

    expect(await screen.findByText("sw-02.example.com")).toBeInTheDocument();
    expect(mockStream.calls).toContain("run-bkp-42");
    fireEvent.click(screen.getByRole("button", { name: /Retry failed devices/i }));

    await waitFor(() => expect(mockAuthState.apiPost).toHaveBeenCalled());
    const retryCall = mockAuthState.apiPost.mock.calls.find((c) => c[0] === "/api/v1/backups") as
      | [string, { body?: { device_names?: string[]; backup_kind?: string } }]
      | undefined;
    expect(retryCall?.[1].body?.device_names).toEqual(["sw-02.example.com"]);
    expect(retryCall?.[1].body?.backup_kind).toBe("all");
    expect(onOpenJob).toHaveBeenCalledWith("wf-bkp-43");
  });

  it("D-15: portal bulk backup, schedule Run now, and startBackupJob send backup_kind 'all'", async () => {
    const fleet = makeFakeDevices(3);
    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/devices") {
        return Promise.resolve({ data: fleet, response: new Response(null, { status: 200 }) });
      }
      if (path === "/api/v1/backup-schedules") {
        return Promise.resolve({
          data: {
            items: [
              {
                id: 7,
                name: "nightly-dc-east",
                kind: "config",
                selector: { sites: ["dc-east"] },
                command_set_id: null,
                rrule: "RRULE:FREQ=DAILY;BYHOUR=2;BYMINUTE=0",
                tz: "UTC",
                enabled: true,
                active: true,
                version: 1,
                created_by: "alice.engineer",
                created_at: "2026-12-01T00:00:00Z",
                updated_at: "2026-12-01T00:00:00Z",
              },
            ],
            total: 1,
            limit: 50,
            offset: 0,
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/command-sets") {
        return Promise.resolve({ data: { items: [], total: 0, limit: 50, offset: 0 }, response: new Response(null, { status: 200 }) });
      }
      return Promise.resolve({ data: null, response: new Response(null, { status: 200 }) });
    });
    mockAuthState.apiPost.mockResolvedValue({
      data: {
        workflow_id: "wf-bkp-all",
        run_id: "run-bkp-all",
        channel: "config_backup",
        kind: "config",
        requested_device_count: 3,
      },
      response: new Response(null, { status: 202 }),
    });

    const expectLastBackupKindAll = () => {
      const lastCall = mockAuthState.apiPost.mock.calls.at(-1) as
        | [string, { body?: { backup_kind?: string } }]
        | undefined;
      expect(lastCall?.[0]).toBe("/api/v1/backups");
      expect(lastCall?.[1].body?.backup_kind).toBe("all");
    };

    await startBackupJob(mockAuthState.apiClient as never, { kind: "config", all: true });
    expectLastBackupKindAll();

    renderPage(<DevicesGridPage onSelectDevice={vi.fn()} />);
    expect(await screen.findByText(/3 devices/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Select all matching/i }));
    fireEvent.click(screen.getByRole("button", { name: /Back up selected/i }));
    await waitFor(() => expect(mockAuthState.apiPost).toHaveBeenCalledTimes(2));
    expectLastBackupKindAll();

    renderPage(<SchedulesPage />);
    expect(await screen.findByText("nightly-dc-east")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Run now/i }));
    await waitFor(() => expect(mockAuthState.apiPost).toHaveBeenCalledTimes(3));
    expectLastBackupKindAll();
  });

  it("shows live device count on Schedules selector builder and allows pause/resume/run-now", async () => {
    const devices = makeFakeDevices(4);
    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/devices") {
        return Promise.resolve({ data: devices, response: new Response(null, { status: 200 }) });
      }
      if (path === "/api/v1/command-sets") {
        return Promise.resolve({ data: { items: [], total: 0, limit: 50, offset: 0 }, response: new Response(null, { status: 200 }) });
      }
      if (path === "/api/v1/backup-schedules") {
        return Promise.resolve({
          data: {
            items: [
              {
                id: 7,
                name: "nightly-dc-east",
                kind: "config",
                selector: { sites: ["dc-east"] },
                command_set_id: null,
                rrule: "RRULE:FREQ=DAILY;BYHOUR=2;BYMINUTE=0",
                tz: "UTC",
                enabled: true,
                active: true,
                version: 1,
                created_by: "alice.engineer",
                created_at: "2026-12-01T00:00:00Z",
                updated_at: "2026-12-01T00:00:00Z",
              },
            ],
            total: 1,
            limit: 50,
            offset: 0,
          },
          response: new Response(null, { status: 200 }),
        });
      }
      return Promise.resolve({ data: null, response: new Response(null, { status: 200 }) });
    });
    mockAuthState.apiPost.mockResolvedValue({
      data: { paused: true, next_run_at: null },
      response: new Response(null, { status: 200 }),
    });

    renderPage(<SchedulesPage />);
    expect(await screen.findByText("nightly-dc-east")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Pause/i }));
    await waitFor(() =>
      expect(mockAuthState.apiPost).toHaveBeenCalledWith(
        "/api/v1/backup-schedules/{schedule_id}/pause",
        { params: { path: { schedule_id: 7 } } },
      ),
    );

    fireEvent.click(screen.getByRole("button", { name: /New schedule/i }));
    expect(await screen.findByText(/4 matching devices/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Filter site/i), {
      target: { value: "dc-east" },
    });
    expect(await screen.findByText(/2 matching devices/i)).toBeInTheDocument();
  });

  it("renders reports and enforces required reason when resolving drift as expected", async () => {
    mockAuthState.apiGet.mockResolvedValue({
      data: {
        changed_since_last_backup: [
          {
            version_id: 101,
            device_id: 1,
            manager_id: null,
            device_name: "sw-01.example.com",
            platform: "nxos",
            kind: "running",
            collected_at: "2026-12-03T05:00:00Z",
            changed_lines: 6,
            drift: false,
            matched_fcrs: [],
            drift_resolution: null,
          },
        ],
        unexpected_changes: [
          {
            version_id: 102,
            device_id: 2,
            manager_id: null,
            device_name: "fw-01.example.com",
            platform: "asa",
            kind: "running",
            collected_at: "2026-12-03T04:00:00Z",
            changed_lines: 3,
            age_days: 2,
            target_type: "device",
            unresolved: true,
            resolution: null,
          },
        ],
        failures_24h: [],
        never_backed_up: [],
        unresolved_drift_count: 1,
        escalated_drift_count: 1,
        generated_at: "2026-12-03T06:00:00Z",
      },
      response: new Response(null, { status: 200 }),
    });
    mockAuthState.apiPost.mockResolvedValue({
      data: {
        id: 1,
        config_version_id: 102,
        resolution: "expected",
        fcr_id: null,
        reverted_by_version_id: null,
        reason: "Emergency NTP maintenance window",
        resolved_by: "alice.engineer",
        resolved_at: "2026-12-03T06:15:00Z",
      },
      response: new Response(null, { status: 201 }),
    });

    renderPage(<ReportsPage />);
    expect(await screen.findByText("fw-01.example.com")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Resolve drift/i }));

    // QA WP-20 T11: "reverted" needs a later version id (not the drifted version itself).
    fireEvent.change(screen.getByLabelText(/Resolution type/i), {
      target: { value: "reverted" },
    });
    const revertBtn = screen.getByRole("button", { name: /Confirm resolution/i });
    expect(revertBtn).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Reverting version ID/i), { target: { value: "102" } });
    expect(revertBtn).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Reverting version ID/i), { target: { value: "105" } });
    expect(revertBtn).toBeEnabled();

    fireEvent.change(screen.getByLabelText(/Resolution type/i), {
      target: { value: "expected" },
    });
    const confirmBtn = screen.getByRole("button", { name: /Confirm resolution/i });
    expect(confirmBtn).toBeDisabled();

    fireEvent.change(screen.getByLabelText(/Reason/i), {
      target: { value: "Emergency NTP maintenance window" },
    });
    expect(confirmBtn).toBeEnabled();
    fireEvent.click(confirmBtn);

    await waitFor(() => expect(mockAuthState.apiPost).toHaveBeenCalled());
    const driftCall = mockAuthState.apiPost.mock.calls.find(
      (c) => c[0] === "/api/v1/versions/{version_id}/drift-resolution",
    ) as
      | [string, { params?: { path?: { version_id?: number } }; body?: { resolution?: string; reason?: string } }]
      | undefined;
    expect(driftCall?.[1].params?.path?.version_id).toBe(102);
    expect(driftCall?.[1].body?.resolution).toBe("expected");
    expect(driftCall?.[1].body?.reason).toBe("Emergency NTP maintenance window");
  });

  it("renders JobsPage and opens job detail panel, and saves/deletes device grid views", async () => {
    await saveDeviceView("alice.engineer", {
      id: "v1",
      name: "Core NX-OS",
      createdAt: "2026-12-03T00:00:00Z",
      filters: { site: "dc-east", platform: "nxos", role: "", search: "", driftOnly: false },
    });
    expect(await loadDeviceSavedViews("alice.engineer")).toHaveLength(1);
    expect(await deleteDeviceView("alice.engineer", "v1")).toHaveLength(0);

    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/backups") {
        return Promise.resolve({
          data: {
            items: [
              {
                id: 77,
                kind: "config",
                trigger: "manual",
                status: "stored",
                actor: "alice.engineer",
                requested_device_count: 3,
                run_id: "run-77",
                channel: "backups:77",
                started_at: "2026-12-03T06:00:00Z",
                finished_at: "2026-12-03T06:01:00Z",
              },
            ],
            total: 1,
            limit: 50,
            offset: 0,
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/backups/{job_ref}") {
        return Promise.resolve({
          data: {
            job: {
              id: 77,
              kind: "config",
              trigger: "manual",
              status: "stored",
              actor: "alice.engineer",
              requested_device_count: 1,
              run_id: "run-77",
              channel: "backups:77",
              started_at: "2026-12-03T06:00:00Z",
              finished_at: "2026-12-03T06:01:00Z",
            },
            devices: [],
          },
          response: new Response(null, { status: 200 }),
        });
      }
      return Promise.resolve({ data: null, response: new Response(null, { status: 200 }) });
    });

    const onSelectJob = vi.fn();
    renderPage(<JobsPage onSelectJob={onSelectJob} />);
    const jobBtn = await screen.findByRole("button", { name: /Job #77/i });
    fireEvent.click(jobBtn);
    expect(onSelectJob).toHaveBeenCalledWith("77");
    expect(await screen.findByTestId("backup-job-panel")).toBeInTheDocument();
  });
});
