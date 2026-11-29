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
    GET: vi.fn(() =>
      Promise.resolve({
        data: { status: "ok", checks: { database: "ok", keycloak: "ok", temporal: "ok" } },
        response: new Response(null, { status: 200 }),
      }),
    ),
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
    render(<App appRouter={errRouter} />);
    await waitFor(() => {
      expect(screen.getByText("Page not found")).toBeInTheDocument();
    });
  });
});
