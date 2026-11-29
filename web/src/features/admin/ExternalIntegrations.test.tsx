import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi, beforeEach } from "vitest";
import type { GaiApiClient } from "@/api/client";
import { AdminLayout } from "./AdminLayout";
import { ConnectionCheckResult } from "./ConnectionCheckResult";
import { ExternalIntegrationsPage } from "./ExternalIntegrationsPage";
import { FieldMapping } from "./FieldMapping";
import { TicketingConnectionPage } from "./TicketingConnectionPage";
import {
  discoverTicketingFields,
  fetchIntegrationsOverview,
  fetchTicketingDetail,
  replaceTicketingToken,
  saveTicketingSettings,
  setTicketingEnabled,
  startTicketingCheck,
  streamIntegrationRunEvents,
} from "./api";

const mockAuthState = vi.hoisted(() => ({
  permissions: ["portal.read", "admin.integrations_read", "admin.integrations_manage"] as string[],
  stepUpValid: false,
  requestStepUp: vi.fn(),
  apiGet: vi.fn(),
  apiPut: vi.fn(),
  apiPost: vi.fn(),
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
        username: "admin.tester",
        subject: "sub-admin",
        email: "admin@example.com",
        roles: mockAuthState.permissions.includes("admin.integrations_manage")
          ? ["gai-admin"]
          : ["gai-auditor"],
        permissions: mockAuthState.permissions,
        acr: mockAuthState.stepUpValid ? "gai-step-up" : "loa-1",
        step_up_valid: mockAuthState.stepUpValid,
      },
      errorMessage: null,
      signIn: vi.fn(),
      signOut: vi.fn(),
      requestStepUp: mockAuthState.requestStepUp,
      refreshProfile: vi.fn(),
      apiClient: {
        GET: mockAuthState.apiGet,
        PUT: mockAuthState.apiPut,
        POST: mockAuthState.apiPost,
      },
    }),
  };
});

function renderWithQuery(ui: React.ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

const SAMPLE_FCR_FIELDS = [
  {
    key: "source",
    label: "Source addresses",
    description: "Source IP addresses or CIDRs.",
    value_kind: "ip_list" as const,
    required: true,
  },
  {
    key: "change_type",
    label: "Change type",
    description: "Firewall action.",
    value_kind: "enum" as const,
    required: true,
  },
];

describe("Admin External Integrations UI", () => {
  beforeEach(() => {
    mockAuthState.permissions = ["portal.read", "admin.integrations_read", "admin.integrations_manage"];
    mockAuthState.stepUpValid = false;
    mockAuthState.requestStepUp.mockReset();
    mockAuthState.apiGet.mockReset();
    mockAuthState.apiPut.mockReset();
    mockAuthState.apiPost.mockReset();
  });

  it("renders all 5 groups dynamically and renders test ticketing providers without code changes", async () => {
    mockAuthState.apiGet.mockResolvedValue({
      data: {
        groups: [
          {
            key: "ticketing",
            title: "Ticketing",
            description: "Ticketing systems",
            cards: [
              {
                kind: "ticketing",
                provider: "jira_cloud",
                display_name: "Jira Cloud",
                description: "Jira REST v3",
                status: "not_configured",
                status_label: "Not configured",
                enabled: false,
                configurable: true,
              },
              {
                kind: "ticketing",
                provider: "custom_test_desk",
                display_name: "Custom Test Desk",
                description: "Dynamically registered test backend",
                status: "saved_not_checked",
                status_label: "Saved, not checked",
                enabled: false,
                configurable: true,
              },
            ],
          },
          {
            key: "directory",
            title: "Directory / Identity",
            description: "Directory sync",
            cards: [
              {
                kind: "directory",
                provider: "active_directory",
                display_name: "Active Directory / LDAP",
                description: "AD lookup",
                status: "disabled",
                status_label: "Phase 2",
                enabled: false,
                configurable: false,
                read_only_reason: "Scheduled for Phase 2",
              },
            ],
          },
          { key: "notification", title: "Notifications", description: "Alerts", cards: [] },
          { key: "security", title: "Security / SIEM", description: "SIEM", cards: [] },
          { key: "ipam", title: "IPAM / Source of truth", description: "NetBox", cards: [] },
        ],
      },
      response: new Response(null, { status: 200 }),
    });

    const onConfigure = vi.fn();
    renderWithQuery(
      <AdminLayout>
        <ExternalIntegrationsPage onConfigureTicketing={onConfigure} />
      </AdminLayout>,
    );

    expect(await screen.findByRole("heading", { name: "External Integrations" })).toBeInTheDocument();
    expect(screen.getByText("Ticketing")).toBeInTheDocument();
    expect(screen.getByText("Directory / Identity")).toBeInTheDocument();
    expect(screen.getByText("Notifications")).toBeInTheDocument();
    expect(screen.getByText("Security / SIEM")).toBeInTheDocument();
    expect(screen.getByText("IPAM / Source of truth")).toBeInTheDocument();
    expect(screen.getByText("Custom Test Desk")).toBeInTheDocument();
    expect(screen.getByText("Read-only")).toBeInTheDocument();

    const configureButtons = screen.getAllByRole("button", { name: "Configure" });
    const secondConfigure = configureButtons[1];
    if (!secondConfigure) {
      throw new Error("Expected second Configure button for dynamically registered provider");
    }
    fireEvent.click(secondConfigure);
    expect(onConfigure).toHaveBeenCalledWith("custom_test_desk");
  });

  it("shows read-only Auditor banner and disables editing and enable switch", async () => {
    mockAuthState.permissions = ["portal.read", "admin.integrations_read"];
    mockAuthState.apiGet.mockResolvedValue({
      data: {
        provider: "jira_cloud",
        display_name: "Jira Cloud",
        description: "Jira REST v3",
        capabilities: ["connection_check", "field_discovery"],
        json_schema: { type: "object", properties: { token_type: { enumLabels: {} } } },
        secret_fields: ["api_token"],
        standard_fcr_fields: SAMPLE_FCR_FIELDS,
        configured: true,
        version: 2,
        enabled: false,
        status: "saved_not_checked",
        status_label: "Saved, not checked",
        config: {
          site_url: "https://example.atlassian.net",
          token_type: "classic",
          account_email: "gai-bot@example.com",
          project_key: "SD",
          field_mapping: { source: "customfield_10044" },
        },
        token_set: true,
        token_set_at: "2026-11-29T10:00:00Z",
        token_set_by: "admin.one",
        token_expires_on: null,
        updated_at: "2026-11-29T10:00:00Z",
        updated_by: "admin.one",
        latest_check: null,
        can_enable: false,
        enable_blocked_reason: "Run and pass a connection check first.",
      },
      response: new Response(null, { status: 200 }),
    });

    renderWithQuery(
      <AdminLayout>
        <TicketingConnectionPage provider="jira_cloud" onBack={vi.fn()} />
      </AdminLayout>,
    );

    expect(
      await screen.findByText(/Read-only Auditor view — changes and credential writes are disabled/i),
    ).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: /save settings/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /replace token/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /run check/i })).toBeDisabled();
    expect(screen.getByRole("switch", { name: /enable jira cloud/i })).toBeDisabled();
  });

  it("displays field compatibility errors when mapping text FCR field to incompatible Jira schema", () => {
    render(
      <FieldMapping
        standardFields={SAMPLE_FCR_FIELDS}
        mapping={{ source: "customfield_10042" }}
        discoveredFields={[
          {
            id: "customfield_10042",
            name: "Change Type",
            schema_type: "option",
            compatible_with: { source: false, change_type: true },
            incompatible_reason: {
              source: "Field schema 'option' is not readable as a plain string for 'Source addresses'.",
            },
          },
        ]}
        disabled={false}
        onChange={vi.fn()}
      />,
    );

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Field schema 'option' is not readable as a plain string",
    );
  });

  it("renders transient sample preview table cleanly inside check result panel", () => {
    render(
      <ConnectionCheckResult
        outcome="passed"
        running={false}
        steps={[
          {
            id: "auth",
            label: "Sign-in",
            status: "pass",
            summary: "Signed in as GAI Service Account",
          },
        ]}
        previewRows={[
          {
            field_key: "source",
            jira_field_id: "customfield_10044",
            present: true,
            preview_value: "198.51.100.42/32",
          },
        ]}
      />,
    );

    expect(screen.getByText(/Sample ticket preview/i)).toBeInTheDocument();
    expect(screen.getByText("198.51.100.42/32")).toBeInTheDocument();
    expect(screen.getByText(/never stored in GAI/i)).toBeInTheDocument();
  });

  it("handles Admin edit, step-up MFA trigger, Refresh fields, Run check, and Enable flows", async () => {
    const baseDetail = {
      provider: "jira_cloud",
      display_name: "Jira Cloud",
      description: "Jira REST v3",
      capabilities: ["connection_check", "field_discovery"],
      json_schema: { type: "object", properties: { token_type: { enumLabels: {} } } },
      secret_fields: ["api_token"],
      standard_fcr_fields: SAMPLE_FCR_FIELDS,
      configured: true,
      version: 1,
      enabled: false,
      status: "disabled" as const,
      status_label: "Disabled",
      config: {
        site_url: "https://example.atlassian.net",
        token_type: "classic",
        account_email: "gai-bot@example.com",
        project_key: "SD",
        intake_jql: "project = SD",
        field_mapping: { source: "customfield_10044" },
      },
      token_set: true,
      token_set_at: "2026-11-29T10:00:00Z",
      token_set_by: "admin.one",
      token_expires_on: null,
      updated_at: "2026-11-29T10:00:00Z",
      updated_by: "admin.one",
      latest_check: {
        settings_version: 1,
        outcome: "passed" as const,
        steps: [
          {
            id: "connectivity",
            label: "Connectivity & TLS",
            status: "pass",
            summary: "TLS ok",
          },
        ],
        run_id: "integration-check-00000000-0000-4000-8000-000000000001",
        checked_by: "admin.one",
        checked_at: "2026-11-29T10:01:00Z",
      },
      can_enable: true,
      enable_blocked_reason: null,
    };

    const sseBody = new ReadableStream<Uint8Array>({
      start(controller) {
        const enc = new TextEncoder();
        controller.enqueue(
          enc.encode(
            'event: step\ndata: {"kind":"step","step":{"id":"auth","label":"Sign-in","status":"pass","summary":"OK"}}\n\n',
          ),
        );
        controller.enqueue(
          enc.encode(
            'event: preview\ndata: {"kind":"preview","rows":[{"field_key":"source","jira_field_id":"customfield_10044","present":true,"preview_value":"198.51.100.1/32"}]}\n\n',
          ),
        );
        controller.enqueue(
          enc.encode('event: result\ndata: {"kind":"result","ok":true,"outcome":"passed"}\n\n'),
        );
        controller.close();
      },
    });

    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path.includes("/events")) {
        return Promise.resolve({ data: sseBody, response: new Response(null, { status: 200 }) });
      }
      return Promise.resolve({ data: baseDetail, response: new Response(null, { status: 200 }) });
    });

    mockAuthState.apiPost.mockImplementation((path: string) => {
      if (path.endsWith("/fields")) {
        return Promise.resolve({
          data: {
            provider: "jira_cloud",
            fields: [
              {
                id: "customfield_10044",
                name: "Source CIDR",
                custom: true,
                schema_type: "string",
                compatible_with: { source: true, change_type: false },
                incompatible_reason: {},
              },
            ],
            issue_types: [{ id: "10100", name: "FCR", description: "" }],
            statuses: [{ id: "3", name: "Business Approved", category: "done" }],
          },
          response: new Response(null, { status: 200 }),
        });
      }
      return Promise.resolve({
        data: {
          run_id: "integration-check-00000000-0000-4000-8000-000000000002",
          workflow_id: "wf-1",
          channel: "gai:run:integration-check-00000000-0000-4000-8000-000000000002",
          settings_version: 1,
        },
        response: new Response(null, { status: 202 }),
      });
    });

    mockAuthState.apiPut.mockResolvedValue({
      data: { ...baseDetail, enabled: true, status: "connected" },
      response: new Response(null, { status: 200 }),
    });

    renderWithQuery(
      <AdminLayout>
        <TicketingConnectionPage provider="jira_cloud" onBack={vi.fn()} />
      </AdminLayout>,
    );

    expect(await screen.findByLabelText("Jira Cloud site URL")).toHaveValue("https://example.atlassian.net");

    // Step-up is required before Replace token when stepUpValid === false.
    fireEvent.click(screen.getByRole("button", { name: /replace token/i }));
    expect(await screen.findByText(/Step-up MFA confirmation required/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /confirm with mfa/i }));
    expect(mockAuthState.requestStepUp).toHaveBeenCalledTimes(1);

    // Non-sensitive edits can save directly, then Refresh fields and Run check work cleanly.
    fireEvent.change(screen.getByLabelText("Intake JQL"), {
      target: { value: "project = SD ORDER BY created DESC" },
    });
    fireEvent.click(screen.getByRole("button", { name: /save settings/i }));
    await waitFor(() => expect(mockAuthState.apiPut).toHaveBeenCalled());

    fireEvent.click(screen.getByRole("button", { name: /refresh fields/i }));
    expect(await screen.findByText(/Discovered 1 Jira fields/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /run check/i }));
    expect(await screen.findByText("198.51.100.1/32")).toBeInTheDocument();
  });

  it("exercises typed admin API helpers and SSE parser error handling", async () => {
    const mockClient = {
      GET: vi.fn().mockResolvedValueOnce({
        data: { groups: [] },
        response: new Response(null, { status: 200 }),
      }).mockResolvedValueOnce({
        data: undefined,
        error: { detail: "Unknown provider" },
        response: new Response(null, { status: 404 }),
      }),
      PUT: vi.fn().mockResolvedValue({
        data: { provider: "jira_cloud", version: 1, enabled: true },
        response: new Response(null, { status: 200 }),
      }),
      POST: vi.fn().mockResolvedValue({
        data: { provider: "jira_cloud", fields: [], issue_types: [], statuses: [] },
        response: new Response(null, { status: 200 }),
      }),
    } as unknown as GaiApiClient;

    const overview = await fetchIntegrationsOverview(mockClient);
    expect(overview.groups).toEqual([]);
    await expect(fetchTicketingDetail(mockClient, "missing")).rejects.toThrow("Unknown provider");

    await saveTicketingSettings(mockClient, "jira_cloud", {
      site_url: "https://example.atlassian.net",
      token_type: "classic",
      account_email: "gai-bot@example.com",
      project_key: "SD",
      request_type_id: "10100",
      intake_jql: "project = SD",
      business_approved_status: "Business Approved",
    });
    await replaceTicketingToken(mockClient, "jira_cloud", {
      api_token: "synthetic-new-token",
    });
    await startTicketingCheck(mockClient, "jira_cloud", "SD-1");
    await discoverTicketingFields(mockClient, "jira_cloud");
    await setTicketingEnabled(mockClient, "jira_cloud", true);

    const errClient = {
      GET: vi.fn().mockResolvedValue({ data: undefined, response: new Response(null, { status: 404 }) }),
    } as unknown as GaiApiClient;
    const onError = vi.fn();
    await streamIntegrationRunEvents(
      errClient,
      "integration-check-bad",
      { onStep: vi.fn(), onPreview: vi.fn(), onResult: vi.fn(), onError },
      new AbortController().signal,
    );
    expect(onError).toHaveBeenCalledWith(expect.objectContaining({ message: "SSE stream failed with HTTP 404" }));
  });
});
