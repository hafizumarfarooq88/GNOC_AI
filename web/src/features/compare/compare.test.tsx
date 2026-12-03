import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { CompareDevicesPage } from "./CompareDevicesPage";

const mockAuthState = vi.hoisted(() => ({
  apiGet: vi.fn(),
}));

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
        subject: "sub-eng",
        roles: ["gai-engineer"],
        permissions: ["portal.read", "device.read"],
      },
      errorMessage: null,
      signIn: vi.fn(),
      signOut: vi.fn(),
      requestStepUp: vi.fn(),
      refreshProfile: vi.fn(),
      apiClient: {
        GET: mockAuthState.apiGet,
      },
    }),
  };
});

vi.mock("@/features/devices/MonacoDiffViewer", () => ({
  MonacoDiffViewer: ({
    title,
    original,
    modified,
    renderSideBySide,
  }: {
    title: string;
    original: string;
    modified: string;
    renderSideBySide?: boolean;
  }) => (
    <div
      data-testid="mock-monaco-diff"
      data-side-by-side={String(renderSideBySide ?? true)}
    >
      <h3>{title}</h3>
      <pre data-testid="diff-left">{original}</pre>
      <pre data-testid="diff-right">{modified}</pre>
    </div>
  ),
}));

function renderPage(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

describe("CompareDevicesPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/devices") {
        return Promise.resolve({
          data: [
            {
              id: 1,
              target_type: "device",
              name: "sw-core-01.example.com",
              hostname: "sw-core-01.example.com",
              site: "dc-east",
              role: "core-switch",
              platform: "nxos",
              enabled: true,
              backup_enabled: true,
              capabilities: ["config_backup"],
              snapshot_count: 2,
            },
            {
              id: 2,
              target_type: "device",
              name: "sw-core-02.example.com",
              hostname: "sw-core-02.example.com",
              site: "dc-east",
              role: "core-switch",
              platform: "nxos",
              enabled: true,
              backup_enabled: true,
              capabilities: ["config_backup"],
              snapshot_count: 2,
            },
          ],
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/compare") {
        return Promise.resolve({
          data: {
            left_device_id: 1,
            left_device_name: "sw-core-01.example.com",
            left_version_id: 101,
            left_kind: "running",
            left_collected_at: "2026-12-03T06:00:00Z",
            left_content:
              "username ops secret 5 <masked sha256:1111aaaa>\ninterface Vlan200\n ip address 192.0.2.1 255.255.255.0",
            right_device_id: 2,
            right_device_name: "sw-core-02.example.com",
            right_version_id: 202,
            right_kind: "running",
            right_collected_at: "2026-12-03T06:00:00Z",
            right_content:
              "username ops secret 5 <masked sha256:2222bbbb>\ninterface Vlan200\n ip address 192.0.2.2 255.255.255.0",
            section: "interface Vlan200",
            available_sections: ["interface Vlan200", "router bgp 65001"],
            config_diff: {
              changed: true,
              added_lines: 1,
              removed_lines: 1,
              unified_diff: "--- a\n+++ b\n- ip address 192.0.2.1 255.255.255.0\n+ ip address 192.0.2.2 255.255.255.0",
            },
          },
          response: new Response(null, { status: 200 }),
        });
      }
      return Promise.resolve({ data: null, response: new Response(null, { status: 404 }) });
    });
  });

  it("compares two devices, switches side-by-side/inline, and ignores masked values", async () => {
    renderPage(<CompareDevicesPage initialLeft="sw-core-01.example.com" initialRight="sw-core-02.example.com" />);

    await waitFor(() => expect(screen.getByTestId("mock-monaco-diff")).toBeInTheDocument());
    expect(screen.getByTestId("mock-monaco-diff")).toHaveAttribute("data-side-by-side", "true");

    fireEvent.click(screen.getByRole("button", { name: /Inline/i }));
    expect(screen.getByTestId("mock-monaco-diff")).toHaveAttribute("data-side-by-side", "false");

    fireEvent.click(screen.getByLabelText(/Ignore masked values/i));
    expect(screen.getByTestId("diff-left").textContent).toContain("<masked sha256:ignored>");
    expect(screen.getByTestId("diff-right").textContent).toContain("<masked sha256:ignored>");
  });
});
