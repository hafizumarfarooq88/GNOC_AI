import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { FirewallDetailPage } from "./FirewallDetailPage";
import { FirewallListPage } from "./FirewallListPage";
import { buildNetBoxSegments, formatDiffLineSummary, pickSnapshotOnOrBeforeDate } from "./timeMachine";

const mockAuthState = vi.hoisted(() => ({
  username: "alice.engineer",
  permissions: ["portal.read", "fcr.read", "device.read"] as string[],
  apiGet: vi.fn(),
  apiPost: vi.fn(),
}));

const mockNavigate = vi.hoisted(() => vi.fn());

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
        username: mockAuthState.username,
        subject: "sub-eng",
        email: `${mockAuthState.username}@example.com`,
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
      apiClient: {
        GET: mockAuthState.apiGet,
        POST: mockAuthState.apiPost,
      },
    }),
  };
});

vi.mock("monaco-editor", () => ({
  languages: {
    register: vi.fn(),
    setMonarchTokensProvider: vi.fn(),
  },
  editor: {
    EditorOption: { ariaLabel: 8 },
    defineTheme: vi.fn(),
    setTheme: vi.fn(),
    createModel: vi.fn((val: string) => ({
      getValue: () => val,
      dispose: vi.fn(),
    })),
    createDiffEditor: vi.fn(() => ({
      setModel: vi.fn(),
      getOriginalEditor: () => ({
        getOption: () => "",
        updateOptions: vi.fn(),
        onDidChangeConfiguration: () => ({ dispose: vi.fn() }),
      }),
      getModifiedEditor: () => ({
        getOption: () => "",
        updateOptions: vi.fn(),
        onDidChangeConfiguration: () => ({ dispose: vi.fn() }),
      }),
      dispose: vi.fn(),
    })),
  },
}));

vi.mock("monaco-editor/editor/editor.worker?worker", () => ({
  default: class FakeWorker {
    terminate() {}
  },
}));

function renderWithQuery(ui: React.ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

const SAMPLE_SNAPSHOTS = [
  {
    id: 11,
    device_id: 1,
    source: "asa_cli",
    taken_at: "2026-10-21T20:00:00Z",
    storage_path: "after.cfg",
    sha256: "b".repeat(64),
    size_bytes: 900,
    versions: { asa: "9.16(4)" },
    created_at: "2026-10-21T20:00:00Z",
  },
  {
    id: 10,
    device_id: 1,
    source: "asa_cli",
    taken_at: "2026-10-20T10:00:00Z",
    storage_path: "before.cfg",
    sha256: "a".repeat(64),
    size_bytes: 800,
    versions: { asa: "9.16(4)" },
    created_at: "2026-10-20T10:00:00Z",
  },
  {
    id: 9,
    device_id: 1,
    source: "asa_cli",
    taken_at: "2026-10-20T06:00:00Z",
    storage_path: "early.cfg",
    sha256: "9".repeat(64),
    size_bytes: 790,
    versions: { asa: "9.16(4)" },
    created_at: "2026-10-20T06:00:00Z",
  },
];

describe("timeMachine date picker and attribution helpers", () => {
  it("picks the latest snapshot taken on or before a UTC date and returns null before earliest", () => {
    expect(pickSnapshotOnOrBeforeDate(SAMPLE_SNAPSHOTS, "2026-10-20")?.id).toBe(10);
    expect(pickSnapshotOnOrBeforeDate(SAMPLE_SNAPSHOTS, "2026-10-21")?.id).toBe(11);
    expect(pickSnapshotOnOrBeforeDate(SAMPLE_SNAPSHOTS, "2026-10-25")?.id).toBe(11);
    expect(pickSnapshotOnOrBeforeDate(SAMPLE_SNAPSHOTS, "2026-10-19")).toBeNull();
    expect(pickSnapshotOnOrBeforeDate(SAMPLE_SNAPSHOTS, "")).toBeNull();
  });

  it("maps NetBox interfaces and prefixes cleanly and uses 'not classified' when missing", () => {
    const rows = buildNetBoxSegments(
      {
        available: true,
        interfaces: [
          {
            id: 1,
            name: "GigabitEthernet0/2.225",
            label: "ZONE_622531",
            enabled: true,
            description: "nameif ZONE_622531, security-level 5",
            ip_addresses: ["10.64.222.65/26"],
          },
          {
            id: 2,
            name: "GigabitEthernet0/0",
            label: "outside",
            enabled: true,
            description: "nameif outside, security-level 0",
            ip_addresses: ["198.51.100.2/24"],
          },
        ],
        prefixes: [
          {
            id: 10,
            prefix: "10.64.222.64/26",
            status: "active",
            description: "ZONE_622531 on host-443.example.com (security-level 5)",
            vlan: 225,
            vlan_name: "ZONE_622531",
            classification: "Server segment (DMZ)",
            evidence: "strong: 4 host(s) in ARP",
          },
          {
            id: 11,
            prefix: "198.51.100.0/24",
            status: "active",
            description: "outside on host-443.example.com (security-level 0)",
            vlan: null,
            classification: null,
            evidence: null,
          },
        ],
      },
      "host-443.example.com",
    );

    expect(rows).toHaveLength(2);
    expect(rows[0]!.prefix).toBe("10.64.222.64/26");
    expect(rows[0]!.classification).toBe("Server segment (DMZ)");
    expect(rows[0]!.evidence).toBe("strong: 4 host(s) in ARP");
    expect(rows[0]!.vlanLabel).toContain("225");

    expect(rows[1]!.prefix).toBe("198.51.100.0/24");
    expect(rows[1]!.classification).toBeNull();
    expect(rows[1]!.evidence).toBeNull();
  });

  it("attaches FCR links only to attributed added lines and leaves manual lines unlinked", () => {
    const summary = formatDiffLineSummary({
      device_id: 1,
      from_snapshot: SAMPLE_SNAPSHOTS[1]!,
      to_snapshot: SAMPLE_SNAPSHOTS[0]!,
      added_lines: 2,
      removed_lines: 0,
      diff: [
        "--- snapshot-10",
        "+++ snapshot-11",
        "@@ -1,2 +1,4 @@",
        " hostname host-443.example.com",
        "+access-list ACL_4cc7ce remark 01234 Telemetry",
        "+access-list ACL_b5e743 extended permit tcp host 10.64.222.50 host 10.64.216.50 eq 8443",
        " : end",
      ].join("\n"),
      from_content: "",
      to_content: "",
      attributions: [
        {
          line_no: 2,
          line_text: "access-list ACL_4cc7ce remark 01234 Telemetry",
          fcr_id: 2,
          fcr_number: "01234",
          reason: "GAI ACL remark in ACL_4cc7ce",
        },
      ],
    });
    expect(summary.addedLines).toBe(2);
    expect(summary.removedLines).toBe(0);
    expect(summary.changedEntries[0]!.attribution?.fcr_id).toBe(2);
    expect(summary.changedEntries[1]!.attribution).toBeNull();
  });
});

describe("FirewallListPage and FirewallDetailPage", () => {
  beforeEach(() => {
    mockAuthState.permissions = ["portal.read", "fcr.read", "device.read"];
    mockAuthState.apiGet.mockReset();
    mockNavigate.mockReset();
  });

  it("lists firewalls and navigates to the selected firewall", async () => {
    mockAuthState.apiGet.mockResolvedValueOnce({
      data: [
        {
          id: 1,
          name: "host-443.example.com",
          platform: "asa",
          role: "perimeter",
          site: "DC1",
          mgmt_host: "192.0.2.10",
          manager_id: null,
          manager_name: null,
          ha_mode: "ha_pair",
          netbox_id: 42,
          enabled: true,
          smart_status: "AUTHORIZED",
          capabilities: ["BASE"],
          last_collected_at: "2026-10-21T20:00:00Z",
        },
      ],
      response: new Response(null, { status: 200 }),
    });

    renderWithQuery(<FirewallListPage onSelectDevice={mockNavigate} />);
    const link = await screen.findByRole("link", { name: "host-443.example.com" });
    expect(link).toHaveAttribute("href", "/devices/1");
    fireEvent.click(link);
    expect(mockNavigate).toHaveBeenCalledWith(1);
  });

  it("renders firewall header, NetBox-down message, disabled Sync now, attribution links, and 413 alert", async () => {
    let diffCalls = 0;
    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/devices/{device_id}") {
        return Promise.resolve({
          data: {
            device: {
              id: 1,
              name: "host-443.example.com",
              platform: "asa",
              role: "perimeter",
              site: "DC1",
              mgmt_host: "192.0.2.10",
              manager_id: null,
              manager_name: null,
              ha_mode: "ha_pair",
              netbox_id: 42,
              enabled: true,
              smart_status: "AUTHORIZED",
              capabilities: ["BASE"],
              last_collected_at: "2026-10-21T20:00:00Z",
            },
            snapshots: SAMPLE_SNAPSHOTS.slice(0, 2),
            netbox: {
              available: false,
              interfaces: [],
              prefixes: [],
              error: "NetBox not reachable at https://netbox.example.com: ConnectError",
            },
            last_netbox_sync: {
              run_id: "000009a1-0000-4000-8000-000000000005",
              collector_run_id: 7,
              status: "ok",
              started_at: "2026-10-21T20:05:00Z",
              finished_at: "2026-10-21T20:06:00Z",
              device_status: "ok",
              summary: "read host-443.example.com: 4 interface(s)",
            },
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/fcrs") {
        return Promise.resolve({
          data: {
            items: [
              {
                id: 2,
                source: "word_upload",
                fcr_number: "01234",
                summary: "Telemetry access",
                status: "awaiting_approval",
                received_at: "2026-10-21T19:30:00Z",
                devices: ["host-443.example.com"],
                sites: ["DC1"],
                flow_count: 8,
              },
            ],
            total: 1,
            total_exact: true,
            limit: 10,
            offset: 0,
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/devices/{device_id}/diff") {
        diffCalls += 1;
        if (diffCalls === 2) {
          return Promise.resolve({
            error: { detail: "Snapshot 11 is too large to diff (6291456 bytes exceeds the 5242880 byte limit)." },
            response: new Response(
              JSON.stringify({
                detail: "Snapshot 11 is too large to diff (6291456 bytes exceeds the 5242880 byte limit).",
              }),
              { status: 413 },
            ),
          });
        }
        return Promise.resolve({
          data: {
            device_id: 1,
            from_snapshot: SAMPLE_SNAPSHOTS[1],
            to_snapshot: SAMPLE_SNAPSHOTS[0],
            added_lines: 2,
            removed_lines: 0,
            diff: [
              "--- snapshot-10",
              "+++ snapshot-11",
              "@@ -1,1 +1,3 @@",
              " hostname host-443.example.com",
              "+access-list ACL_4cc7ce remark 01234 Telemetry TCP access in DC1 lab",
              "+access-list ACL_b5e743 extended permit tcp host 10.64.222.50 host 10.64.216.50 eq 8443",
            ].join("\n"),
            from_content: "hostname host-443.example.com\n",
            to_content:
              "hostname host-443.example.com\naccess-list ACL_4cc7ce remark 01234 Telemetry TCP access in DC1 lab\naccess-list ACL_b5e743 extended permit tcp host 10.64.222.50 host 10.64.216.50 eq 8443\n",
            attributions: [
              {
                line_no: 2,
                line_text: "access-list ACL_4cc7ce remark 01234 Telemetry TCP access in DC1 lab",
                fcr_id: 2,
                fcr_number: "01234",
                reason: "GAI ACL remark in ACL_4cc7ce",
              },
            ],
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/devices/{device_id}/versions") {
        return Promise.resolve({
          data: { items: [], total: 0, limit: 60, offset: 0 },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/devices/{device_id}/show-outputs") {
        return Promise.resolve({
          data: { items: [], total: 0, limit: 60, offset: 0 },
          response: new Response(null, { status: 200 }),
        });
      }
      return Promise.resolve({ data: null, response: new Response(null, { status: 404 }) });
    });

    renderWithQuery(
      <FirewallDetailPage deviceId={1} onBack={mockNavigate} onSelectFcr={mockNavigate} />,
    );

    expect(await screen.findByRole("heading", { name: "host-443.example.com" })).toBeInTheDocument();
    expect(screen.getByText(/NetBox not reachable/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Sync now/i })).toBeDisabled();
    expect(screen.getByText(/Requires netbox\.sync permission/i)).toBeInTheDocument();

    // Recent FCR links to /changes/2
    const recentFcrLink = await screen.findByRole("link", { name: /^01234$/i });
    expect(recentFcrLink).toHaveAttribute("href", "/changes/2");

    // Diff section shows attribution link for GAI line and no link for manual line
    const changedSection = await screen.findByTestId("time-machine-changed-lines");
    await waitFor(() => {
      expect(within(changedSection).getByRole("link", { name: /FCR 01234/i })).toHaveAttribute(
        "href",
        "/changes/2",
      );
    });
    expect(within(changedSection).getByText(/Manual \/ not linked/i)).toBeInTheDocument();

    // Switch to Date mode and verify picked snapshot labels
    fireEvent.click(screen.getByRole("button", { name: /Pick dates/i }));
    fireEvent.change(screen.getByLabelText(/From date/i), { target: { value: "2026-10-20" } });
    fireEvent.change(screen.getByLabelText(/To date/i), { target: { value: "2026-10-21" } });
    expect(screen.getByText(/Picked snapshot #10/i)).toBeInTheDocument();
    expect(screen.getByText(/Picked snapshot #11/i)).toBeInTheDocument();

    // Swap from/to triggers second diff call which returns 413 -> shows plain alert
    fireEvent.click(screen.getByRole("button", { name: /Swap from\/to/i }));
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByText(/too large to diff/i)).toBeInTheDocument();
  });

  it("renders config versions timeline, linked FCRs, compare toggles, and show outputs", async () => {
    mockAuthState.permissions = ["portal.read", "fcr.read", "device.read", "device.backup", "device.show"];
    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/devices/{device_id}") {
        return Promise.resolve({
          data: {
            device: {
              id: 5,
              target_type: "device",
              name: "core-sw-05.example.com",
              hostname: "core-sw-05.example.com",
              platform: "nxos",
              role: "core-switch",
              site: "dc-east",
              mgmt_host: "198.51.100.5",
              os_version: "10.3(4)",
              enabled: true,
              backup_enabled: true,
              capabilities: ["config_backup", "show_commands"],
              snapshot_count: 0,
            },
            snapshots: [],
            netbox: { available: false, interfaces: [], prefixes: [], error: "Not queried" },
            last_netbox_sync: null,
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/devices/{device_id}/versions") {
        return Promise.resolve({
          data: {
            items: [
              {
                id: 501,
                device_id: 5,
                manager_id: null,
                kind: "running",
                collected_at: "2026-12-02T05:00:00Z",
                sha256: "aaaa",
                size_bytes: 512,
                changed: false,
                changed_lines: 0,
                drift: false,
                drift_resolution: null,
                matched_fcrs: [],
                masked_secret_count: 1,
              },
              {
                id: 502,
                device_id: 5,
                manager_id: null,
                kind: "running",
                collected_at: "2026-12-03T05:00:00Z",
                sha256: "bbbb",
                size_bytes: 600,
                changed: true,
                changed_lines: 2,
                drift: false,
                drift_resolution: null,
                matched_fcrs: [{ fcr_id: 77, fcr_number: "09977", title: "Allow App" }],
                masked_secret_count: 1,
              },
            ],
            total: 2,
            limit: 60,
            offset: 0,
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/devices/{device_id}/diff") {
        return Promise.resolve({
          data: {
            device_id: 5,
            from_snapshot: {
              id: 501,
              device_id: 5,
              kind: "running",
              taken_at: "2026-12-02T05:00:00Z",
              size_bytes: 512,
              sha256: "aaaa",
              source: "backup",
            },
            to_snapshot: {
              id: 502,
              device_id: 5,
              kind: "running",
              taken_at: "2026-12-03T05:00:00Z",
              size_bytes: 600,
              sha256: "bbbb",
              source: "backup",
            },
            from_content: "username ops secret 5 <masked sha256:1111>\ninterface Vlan200\n no shutdown",
            to_content: "username ops secret 5 <masked sha256:2222>\ninterface Vlan200\n shutdown",
            added_lines: 1,
            removed_lines: 1,
            diff: "--- a\n+++ b\n- no shutdown\n+ shutdown",
            attributions: [],
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/devices/{device_id}/show-outputs") {
        return Promise.resolve({
          data: {
            items: [
              {
                id: 801,
                device_id: 5,
                job_id: 1,
                command_set_id: 1,
                command_set_name: "baseline",
                command_set_version: 1,
                command: "show version",
                collected_at: "2026-12-03T05:05:00Z",
                sha256: "cccc",
                changed: false,
              },
            ],
            total: 1,
            limit: 60,
            offset: 0,
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/show-outputs/{output_id}/download") {
        return Promise.resolve({
          data: "Cisco NX-OS 10.3(4)",
          response: new Response("Cisco NX-OS 10.3(4)", { status: 200 }),
        });
      }
      if (path === "/api/v1/command-sets") {
        return Promise.resolve({ data: { items: [], total: 0, limit: 50, offset: 0 }, response: new Response(null, { status: 200 }) });
      }
      if (path === "/api/v1/devices/{device_id}/fcrs") {
        return Promise.resolve({
          data: { items: [], total: 0, total_exact: true, limit: 25, offset: 0 },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/devices/{device_id}/versions") {
        return Promise.resolve({
          data: { items: [], total: 0, limit: 60, offset: 0 },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/devices/{device_id}/show-outputs") {
        return Promise.resolve({
          data: { items: [], total: 0, limit: 60, offset: 0 },
          response: new Response(null, { status: 200 }),
        });
      }
      return Promise.resolve({ data: null, response: new Response(null, { status: 404 }) });
    });

    renderWithQuery(
      <FirewallDetailPage deviceId={5} onBack={mockNavigate} onSelectFcr={mockNavigate} />,
    );

    expect(await screen.findByRole("heading", { name: "core-sw-05.example.com" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Back up now/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Run commands/i })).toBeInTheDocument();
    expect(await screen.findByText(/30-day backup timeline/i)).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /FCR 09977/i })).toHaveAttribute("href", "/changes/77");

    fireEvent.click(screen.getByLabelText(/Ignore masked values/i));
    expect(await screen.findByText(/Ignoring masked hash-only lines/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Show outputs/i }));
    expect(await screen.findByText("Cisco NX-OS 10.3(4)")).toBeInTheDocument();

    mockAuthState.apiPost.mockResolvedValue({
      data: {
        workflow_id: "wf-dev-5",
        run_id: "run-dev-5",
        channel: "config_backup",
        kind: "config",
        requested_device_count: 1,
      },
      response: new Response(null, { status: 202 }),
    });
    fireEvent.click(screen.getByRole("button", { name: /Back up now/i }));
    await waitFor(() => expect(mockAuthState.apiPost).toHaveBeenCalled());
    const backupCall = mockAuthState.apiPost.mock.calls.find((c) => c[0] === "/api/v1/backups") as
      | [string, { body?: { backup_kind?: string } }]
      | undefined;
    expect(backupCall?.[1].body?.backup_kind).toBe("all");
  });
});
