import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AuthProvider, useAuth } from "./AuthProvider";

const mockUserManager = {
  events: {
    addUserLoaded: vi.fn(),
    addUserUnloaded: vi.fn(),
    addSilentRenewError: vi.fn(),
    addAccessTokenExpired: vi.fn(),
  },
  getUser: vi.fn(),
  signinRedirect: vi.fn(),
  signinRedirectCallback: vi.fn(),
  removeUser: vi.fn(),
  signoutRedirect: vi.fn(),
  stopSilentRenew: vi.fn(),
};

vi.mock("./config", () => ({
  loadRuntimeConfig: vi.fn(() =>
    Promise.resolve({
      authHost: "auth.example.com",
      apiHost: "api.example.com",
      clientId: "gai-portal",
      envLabel: "LAB",
      version: "0.1.0",
    }),
  ),
  getApiBaseUrl: () => "https://api.example.com",
  getOidcAuthority: () => "https://auth.example.com/realms/gai",
}));

vi.mock("./oidc", () => ({
  createOidcUserManager: vi.fn(() => mockUserManager),
}));

function Probe() {
  const { status, me, signIn, signOut } = useAuth();
  return (
    <div>
      <span data-testid="status">{status}</span>
      <span data-testid="user">{me?.username ?? "none"}</span>
      <button type="button" onClick={() => void signIn()}>
        go-in
      </button>
      <button type="button" onClick={() => void signOut()}>
        go-out
      </button>
    </div>
  );
}

describe("AuthProvider", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("transitions to unauthenticated when no user is in memory", async () => {
    mockUserManager.getUser.mockResolvedValueOnce(null);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <Probe />
        </AuthProvider>
      </QueryClientProvider>,
    );
    await waitFor(() => {
      expect(screen.getByTestId("status").textContent).toBe("unauthenticated");
    });
  });

  it("hydrates /api/v1/me when an active in-memory user is present", async () => {
    mockUserManager.getUser.mockResolvedValueOnce({
      access_token: "test-jwt",
      expired: false,
      profile: { sub: "u-1" },
    });
    const origFetch = globalThis.fetch;
    globalThis.fetch = vi.fn<typeof fetch>(() =>
      Promise.resolve(
        new Response(
          JSON.stringify({
            username: "bob.senior",
            subject: "u-1",
            email: "bob@example.com",
            roles: ["gai-senior"],
            permissions: ["portal.read", "fcr.final_approve"],
            acr: "loa-1",
            step_up_valid: false,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      ),
    );

    try {
      const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      render(
        <QueryClientProvider client={qc}>
          <AuthProvider>
            <Probe />
          </AuthProvider>
        </QueryClientProvider>,
      );
      await waitFor(() => {
        expect(screen.getByTestId("status").textContent).toBe("authenticated");
      });
      expect(screen.getByTestId("user")).toHaveTextContent("bob.senior");

      fireEvent.click(screen.getByRole("button", { name: "go-in" }));
      await waitFor(() => {
        expect(mockUserManager.signinRedirect).toHaveBeenCalledTimes(1);
      });

      fireEvent.click(screen.getByRole("button", { name: "go-out" }));
      await waitFor(() => {
        expect(mockUserManager.removeUser).toHaveBeenCalledTimes(1);
        expect(mockUserManager.signoutRedirect).toHaveBeenCalledTimes(1);
      });
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
