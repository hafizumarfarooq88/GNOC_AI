import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { CommandSetsPage } from "./CommandSetsPage";

const mockAuthState = vi.hoisted(() => ({
  permissions: ["portal.read", "device.read", "show_set.manage"] as string[],
  apiGet: vi.fn(),
  apiPost: vi.fn(),
  apiPut: vi.fn(),
  apiDelete: vi.fn(),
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
        username: "sam.senior",
        subject: "sub-sen",
        roles: ["gai-senior"],
        permissions: mockAuthState.permissions,
      },
      errorMessage: null,
      signIn: vi.fn(),
      signOut: vi.fn(),
      requestStepUp: vi.fn(),
      refreshProfile: vi.fn(),
      apiClient: {
        GET: mockAuthState.apiGet,
        POST: mockAuthState.apiPost,
        PUT: mockAuthState.apiPut,
        DELETE: mockAuthState.apiDelete,
      },
    }),
  };
});

function renderPage(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

describe("CommandSetsPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockAuthState.permissions = ["portal.read", "device.read", "show_set.manage"];
    mockAuthState.apiGet.mockResolvedValue({
      data: {
        items: [
          {
            id: 1,
            name: "baseline",
            platform: "nxos",
            commands: ["show version", "show ip interface brief"],
            active: true,
            version: 1,
            created_by: "system",
            created_at: "2026-11-01T00:00:00Z",
            updated_at: "2026-11-01T00:00:00Z",
          },
        ],
        total: 1,
        limit: 50,
        offset: 0,
      },
      response: new Response(null, { status: 200 }),
    });
    mockAuthState.apiPost.mockImplementation((path: string, opts?: { body?: { commands?: string[] } }) => {
      if (path === "/api/v1/command-sets/validate") {
        const cmds = opts?.body?.commands ?? [];
        const results = cmds.map((cmd) =>
          cmd.toLowerCase().includes("configure")
            ? {
                command: cmd,
                allowed: false,
                normalised: null,
                reason: "Command must stay read-only; configuration mode is refused.",
              }
            : { command: cmd, allowed: true, normalised: cmd, reason: null },
        );
        return Promise.resolve({
          data: {
            platform: "nxos",
            all_allowed: results.every((r) => r.allowed),
            results,
          },
          response: new Response(null, { status: 200 }),
        });
      }
      return Promise.resolve({
        data: {
          id: 9,
          name: "bgp-health",
          platform: "nxos",
          description: "BGP checks",
          commands: ["show bgp summary"],
          seeded: false,
          version: 1,
          created_by: "sam.senior",
          created_at: "2026-12-03T06:00:00Z",
          updated_at: "2026-12-03T06:00:00Z",
        },
        response: new Response(null, { status: 201 }),
      });
    });
  });

  it("validates commands live via API and shows refusal reason for disallowed commands", async () => {
    renderPage(<CommandSetsPage />);

    expect(await screen.findByText("baseline")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /New command set/i }));

    fireEvent.change(screen.getByLabelText(/Command set name/i), {
      target: { value: "bgp-health" },
    });
    fireEvent.change(screen.getByLabelText(/Commands \(one per line\)/i), {
      target: { value: "show version\nconfigure terminal" },
    });

    await waitFor(() => {
      const validateCall = mockAuthState.apiPost.mock.calls.find(
        (c) => c[0] === "/api/v1/command-sets/validate",
      ) as [string, { body?: { commands?: string[] } }] | undefined;
      expect(validateCall?.[1].body?.commands).toEqual(["show version", "configure terminal"]);
    });
    expect(
      await screen.findByText(/Command must stay read-only; configuration mode is refused/i),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Save command set/i })).toBeDisabled();

    fireEvent.change(screen.getByLabelText(/Commands \(one per line\)/i), {
      target: { value: "show bgp summary" },
    });
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Save command set/i })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole("button", { name: /Save command set/i }));
    await waitFor(() => {
      const saveCall = mockAuthState.apiPost.mock.calls.find(
        (c) => c[0] === "/api/v1/command-sets",
      );
      expect(saveCall).toBeDefined();
    });
  });

  it("explains why edit controls are hidden when lacking device.show_sets_manage", async () => {
    mockAuthState.permissions = ["portal.read", "device.read"];
    renderPage(<CommandSetsPage />);

    expect(await screen.findByText("baseline")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /New command set/i })).not.toBeInTheDocument();
    expect(
      screen.getByText(/Managing command sets requires show_set\.manage/i),
    ).toBeInTheDocument();
  });
});
