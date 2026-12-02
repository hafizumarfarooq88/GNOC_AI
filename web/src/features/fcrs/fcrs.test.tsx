import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { FcrDetailPage } from "./FcrDetailPage";
import { FcrQueuePage } from "./FcrQueuePage";
import {
  clearInMemorySavedViews,
  deleteSavedView,
  loadSavedViews,
  saveView,
} from "./SavedViews";
import {
  formatAgeLabel,
  formatFcrTotalLabel,
  formatFlowVerdict,
  summariseFlowVerdicts,
  formatSourceLabel,
  safeExternalHttpUrl,
} from "./verdicts";

const mockAuthState = vi.hoisted(() => ({
  username: "alice.engineer",
  permissions: ["portal.read", "fcr.read", "device.read"] as string[],
  apiGet: vi.fn(),
  apiRequest: vi.fn(),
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
    defineTheme: vi.fn(),
    setTheme: vi.fn(),
    create: vi.fn(() => ({
      setValue: vi.fn(),
      dispose: vi.fn(),
      updateOptions: vi.fn(),
    })),
  },
}));

vi.mock("monaco-editor/esm/vs/editor/editor.worker?worker", () => ({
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

describe("verdict, source, total, and URL helpers", () => {
  it("formats exact T4 verdict strings for permitted, denied_explicit, and needs_rule", () => {
    const allowed = formatFlowVerdict({
      device_name: "host-443.example.com",
      engine: "asa_engine",
      verdict: "covered",
      result: {
        verdict: "permitted",
        matched_rule: { acl: "ACL_b5e743", line: 9, text: "permit tcp host 10.64.222.99 host 10.64.216.241" },
      },
    });
    expect(allowed.label).toBe("already allowed by ACL_b5e743 line 9");
    expect(allowed.kind).toBe("allowed");
    expect(allowed.tone).toBe("healthy");

    const denied = formatFlowVerdict({
      device_name: "host-190.example.com",
      engine: "asa_engine",
      verdict: "blocked",
      result: {
        verdict: "denied_explicit",
        matched_rule: {
          acl: "ACL_8575f8",
          line: 47,
          text: "deny tcp object-group ZONE_b874de 10.213.0.0 255.0.0.0 eq https",
        },
      },
    });
    expect(denied.label).toBe(
      "denied by ACL_8575f8 line 47: deny tcp object-group ZONE_b874de 10.213.0.0 255.0.0.0 eq https",
    );
    expect(denied.kind).toBe("denied");
    expect(denied.tone).toBe("critical");

    const needsRule = formatFlowVerdict({
      device_name: "host-190.example.com",
      engine: "asa_engine",
      verdict: "uncovered",
      result: { verdict: "denied_implicit", matched_rule: null },
    });
    expect(needsRule.label).toBe("needs a rule");
    expect(needsRule.kind).toBe("needs_rule");
    expect(needsRule.tone).toBe("info");
  });

  it("never shows an engine error or partial coverage as 'needs a rule' (QA F2)", () => {
    const cases: Array<[string, string]> = [
      ["error", "not checked: the coverage check failed"],
      ["partially_covered", "partly allowed: needs a rule for the rest"],
      ["conditional", "allowed only under conditions: see the review"],
      ["not_enforceable", "cannot be enforced on this firewall"],
    ];
    for (const [dbVerdict, label] of cases) {
      const v = formatFlowVerdict({
        device_name: "host-190.example.com",
        engine: "asa_engine",
        verdict: dbVerdict,
        result: { verdict: "denied_implicit", matched_rule: null },
      });
      expect(v.label).toBe(label);
      expect(v.kind).toBe("check_needed");
      expect(v.tone).toBe("warning");
    }
  });

  it("lets the worst firewall decide the row and names each firewall (QA F3)", () => {
    const summary = summariseFlowVerdicts([
      {
        device_name: "fw-a.example.com",
        verdict: "covered",
        result: { verdict: "permitted", matched_rule: { acl: "ACL_A", line: 3 } },
      },
      {
        device_name: "fw-b.example.com",
        verdict: "blocked",
        result: { verdict: "denied_explicit", matched_rule: { acl: "ACL_B", line: 7, text: "deny ip any any" } },
      },
    ]);
    expect(summary.primary.kind).toBe("denied");
    expect(summary.lines).toEqual([
      "fw-a.example.com: already allowed by ACL_A line 3",
      "fw-b.example.com: denied by ACL_B line 7: deny ip any any",
    ]);

    const none = summariseFlowVerdicts([]);
    expect(none.lines).toEqual(["not checked yet"]);
    expect(none.primary.kind).toBe("check_needed");
  });

  it("maps source codes, age, external URLs, and F4 approximate totals", () => {
    expect(formatSourceLabel("word_upload")).toBe("Word upload");
    expect(formatSourceLabel("inbox")).toBe("Inbox");
    expect(formatSourceLabel("jira")).toBe("Jira");

    expect(formatFcrTotalLabel(42, true)).toBe("42");
    expect(formatFcrTotalLabel(10000, false)).toBe("10,000+");
    expect(formatFcrTotalLabel(100000, false)).toBe("about 100,000");

    expect(safeExternalHttpUrl("https://jira.example.com/browse/GNOC-12")).toBe(
      "https://jira.example.com/browse/GNOC-12",
    );
    expect(safeExternalHttpUrl("javascript:alert(1)")).toBeNull();
    expect(safeExternalHttpUrl(null)).toBeNull();
    expect(formatAgeLabel("2026-11-29T12:00:00Z", new Date("2026-11-30T12:00:00Z"))).toBe("1d");
  });
});

describe("SavedViews per-user browser storage", () => {
  beforeEach(() => {
    clearInMemorySavedViews();
  });

  it("stores and isolates views per signed-in username without localStorage", async () => {
    await saveView("alice.engineer", {
      id: "v1",
      name: "Word uploads in review",
      filters: { source: "word_upload", status: "awaiting_approval" },
    });
    await saveView("bob.senior", {
      id: "v2",
      name: "Jira received",
      filters: { source: "jira", status: "received" },
    });

    const aliceViews = await loadSavedViews("alice.engineer");
    const bobViews = await loadSavedViews("bob.senior");
    expect(aliceViews.map((v) => v.name)).toEqual(["Word uploads in review"]);
    expect(bobViews.map((v) => v.name)).toEqual(["Jira received"]);

    await deleteSavedView("alice.engineer", "v1");
    expect(await loadSavedViews("alice.engineer")).toEqual([]);
    expect(await loadSavedViews("bob.senior")).toHaveLength(1);
  });
});

describe("FcrQueuePage", () => {
  beforeEach(() => {
    clearInMemorySavedViews();
    mockAuthState.username = "alice.engineer";
    mockAuthState.apiGet.mockReset();
    mockNavigate.mockReset();
  });

  it("renders source column, status badges, firewall links, and 'about 100,000' / '10,000+' non-exact counts", async () => {
    let fcrCall = 0;
    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/devices") {
        return Promise.resolve({
          data: [{ id: 1, name: "host-443.example.com", platform: "asa", enabled: true, capabilities: [] }],
          response: new Response(null, { status: 200 }),
        });
      }
      fcrCall += 1;
      if (fcrCall === 1) {
        return Promise.resolve({
          data: {
            items: [
              {
                id: 2,
                source: "word_upload",
                jira_key: null,
                jira_url: null,
                sd_ticket: "SD-10002",
                email_subject: "Approval thread",
                gcr_number: "GCR-01234",
                gnoc_cr_number: "GNOC-CR-01234",
                uploaded_by: "alice.engineer",
                fcr_number: "01234",
                summary: "Telemetry lab FCR",
                requester: "Alex Morgan",
                status: "awaiting_approval",
                priority: "Normal",
                business_reason: "Lab",
                rule_owner: "Platform Owner",
                access_until: null,
                received_at: "2026-10-21T19:30:00Z",
                closed_at: null,
                devices: ["host-443.example.com"],
                sites: ["DC1"],
                flow_count: 8,
              },
              {
                id: 4,
                source: "jira",
                jira_key: "GNOC-9004",
                jira_url: "https://jira.example.com/browse/GNOC-9004",
                sd_ticket: null,
                email_subject: null,
                gcr_number: "GCR-09004",
                gnoc_cr_number: "GNOC-CR-09004",
                uploaded_by: null,
                fcr_number: "09004",
                summary: "Jira FCR",
                requester: "Ops",
                status: "received",
                priority: "High",
                business_reason: "API",
                rule_owner: "Integration Owner",
                access_until: null,
                received_at: "2026-11-28T09:00:00Z",
                closed_at: null,
                devices: ["host-443.example.com"],
                sites: ["DC1"],
                flow_count: 1,
                has_running_run: true,
                active_run_id: "000009a1-0000-4000-8000-000000000004",
              },
            ],
            total: 100000,
            total_exact: false,
            limit: 50,
            offset: 0,
          },
          response: new Response(null, { status: 200 }),
        });
      }
      return Promise.resolve({
        data: {
          items: [],
          total: 10000,
          total_exact: false,
          limit: 50,
          offset: 0,
        },
        response: new Response(null, { status: 200 }),
      });
    });

    renderWithQuery(<FcrQueuePage onSelectFcr={mockNavigate} />);

    expect((await screen.findAllByText(/Total: about 100,000/i)).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Word upload").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Jira").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("Telemetry lab FCR")).toBeInTheDocument();
    expect(screen.getByText("Platform Owner")).toBeInTheDocument();
    expect(await screen.findByText("Live run in progress")).toBeInTheDocument();
    expect(
      (await screen.findAllByRole("link", { name: "host-443.example.com" }))[0],
    ).toHaveAttribute("href", "/firewalls/1");

    // Filtered cap response -> "10,000+"
    fireEvent.change(screen.getByLabelText(/Filter by status/i), {
      target: { value: "received" },
    });
    expect((await screen.findAllByText(/Total: 10,000\+/i)).length).toBeGreaterThanOrEqual(1);
  });

  it("tells an account without fcr.submit why there is no Upload button, and shows the button otherwise", async () => {
    mockAuthState.apiGet.mockImplementation(() =>
      Promise.resolve({
        data: { items: [], total: 0, total_exact: true, limit: 50, offset: 0 },
        response: new Response(null, { status: 200 }),
      }),
    );
    const onUpload = vi.fn();
    const { unmount } = renderWithQuery(
      <FcrQueuePage onSelectFcr={mockNavigate} onUploadFcr={onUpload} />,
    );
    expect(await screen.findByText(/Uploading FCRs needs an engineer account/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Upload FCR/i })).not.toBeInTheDocument();
    unmount();

    const previous = mockAuthState.permissions;
    mockAuthState.permissions = [...previous, "fcr.submit"];
    try {
      renderWithQuery(<FcrQueuePage onSelectFcr={mockNavigate} onUploadFcr={onUpload} />);
      fireEvent.click(await screen.findByRole("button", { name: /Upload FCR/i }));
      expect(onUpload).toHaveBeenCalledTimes(1);
      expect(screen.queryByText(/Uploading FCRs needs an engineer account/i)).not.toBeInTheDocument();
    } finally {
      mockAuthState.permissions = previous;
    }
  });
});

describe("FcrDetailPage", () => {
  beforeEach(() => {
    mockAuthState.username = "alice.engineer";
    mockAuthState.apiGet.mockReset();
    mockNavigate.mockReset();
  });

  const baseDetail = {
    fcr: {
      id: 2,
      source: "word_upload" as const,
      jira_key: null,
      jira_url: null,
      sd_ticket: "SD-10002",
      email_subject: "Approval email",
      gcr_number: "GCR-01234",
      gnoc_cr_number: "GNOC-CR-01234",
      uploaded_by: "alice.engineer",
      fcr_number: "01234",
      summary: "Telemetry access",
      requester: "Alex Morgan",
      status: "awaiting_approval",
      priority: "Normal",
      business_reason: "Allow lab telemetry services",
      rule_owner: "Platform Owner",
      access_until: null,
      received_at: "2026-10-21T19:30:00Z",
      closed_at: null,
      devices: ["host-443.example.com"],
      sites: ["DC1"],
      flow_count: 2,
    },
    intents: [
      {
        id: 21,
        version: 1,
        schema_version: "1",
        status: "final",
        created_by: "alice.engineer",
        created_at: "2026-10-21T19:31:00Z",
        intent: { flows: [] },
      },
    ],
    flows_with_verdicts: [
      {
        row: 1,
        source: "10.64.222.99",
        destination: "10.64.216.241",
        protocol: "tcp",
        port: "3100",
        description: "Telemetry UI",
        verdicts: [
          {
            coverage_id: 1,
            device_id: 1,
            device_name: "host-443.example.com",
            engine: "asa_engine",
            verdict: "covered",
            result: {
              verdict: "permitted",
              ingress_interface: "ZONE_622531",
              egress_interface: "ZONE_01659e",
              matched_rule: { acl: "ACL_b5e743", line: 9, text: "permit tcp any any" },
              trace: {
                command: "packet-tracer input ZONE_622531 tcp 10.64.222.99 40000 10.64.216.241 3100",
                action: "drop",
                drop_reason: "(no-adjacency) No valid adjacency",
                phases: [{ phase: 1, type: "ROUTE-LOOKUP", result: "ALLOW" }],
              },
            },
          },
        ],
      },
      {
        row: 2,
        source: "10.64.222.99",
        destination: "10.64.216.241",
        protocol: "udp",
        port: "4317",
        description: "OTLP UDP",
        verdicts: [
          {
            coverage_id: 2,
            device_id: 1,
            device_name: "host-443.example.com",
            engine: "asa_engine",
            verdict: "blocked",
            result: {
              verdict: "denied_explicit",
              ingress_interface: "ZONE_622531",
              egress_interface: "ZONE_01659e",
              matched_rule: {
                acl: "ACL_b5e743",
                line: 51,
                text: "deny object-group OBJ_6b65cc object-group ZONE_622531 10.21.0.0 255.0.0.0",
              },
            },
          },
        ],
      },
    ],
    plans: [],
    runs: [
      {
        id: "000009a1-0000-4000-8000-000000000002",
        kind: "fcr_device",
        parent_run_id: null,
        device_id: 1,
        device_name: "host-443.example.com",
        status: "ok",
        trigger: "portal",
        actor: "alex.morgan",
        started_at: "2026-10-21T19:35:00Z",
        finished_at: "2026-10-21T19:38:00Z",
        summary: {},
        recorded: true,
      },
    ],
    attachments: [
      {
        id: 21,
        kind: "fcr_word" as const,
        original_name: "FCR-01234-request.docx",
        media_type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        size: 1200,
        sha256: "a".repeat(64),
        uploaded_by: "alice.engineer",
        uploaded_at: "2026-10-21T19:30:00Z",
      },
    ],
  };

  it("renders source links, exact verdicts, expandable packet-tracer, and plain-word 409 error alert", async () => {
    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/fcrs/{fcr_id}") {
        return Promise.resolve({ data: baseDetail, response: new Response(null, { status: 200 }) });
      }
      if (path === "/api/v1/runs/{run_id}") {
        return Promise.resolve({
          data: {
            id: "000009a1-0000-4000-8000-000000000002",
            kind: "fcr_device",
            device_name: "host-443.example.com",
            status: "ok",
            trigger: "portal",
            actor: "alex.morgan",
            started_at: "2026-10-21T19:35:00Z",
            finished_at: "2026-10-21T19:38:00Z",
            steps: [],
            artifacts: [
              {
                id: 201,
                run_id: "000009a1-0000-4000-8000-000000000002",
                kind: "config",
                path: "fcr/01234/config.txt",
                sha256: "c".repeat(64),
                size: 120,
                created_at: "2026-10-21T19:38:00Z",
              },
              {
                id: 204,
                run_id: "000009a1-0000-4000-8000-000000000002",
                kind: "evidence",
                path: "fcr/01234/evidence.docx",
                sha256: "d".repeat(64),
                size: 500,
                created_at: "2026-10-21T19:38:00Z",
              },
            ],
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/artifacts/{artifact_id}") {
        return Promise.resolve({
          error: { detail: "Artifact file changed since it was recorded (SHA-256 mismatch)" },
          response: new Response(
            JSON.stringify({ detail: "Artifact file changed since it was recorded (SHA-256 mismatch)" }),
            { status: 409 },
          ),
        });
      }
      return Promise.resolve({ data: null, response: new Response(null, { status: 404 }) });
    });

    renderWithQuery(<FcrDetailPage fcrId={2} onBack={() => { mockNavigate(); }} />);

    expect(await screen.findByText(/FCR 01234/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /FCR-01234-request\.docx/i })).toBeInTheDocument();
    expect(screen.getByText("already allowed by ACL_b5e743 line 9")).toBeInTheDocument();
    expect(
      screen.getByText(
        "denied by ACL_b5e743 line 51: deny object-group OBJ_6b65cc object-group ZONE_622531 10.21.0.0 255.0.0.0",
      ),
    ).toBeInTheDocument();

    // Expand packet-tracer
    const traceBtns = screen.getAllByRole("button", { name: /Packet-tracer/i });
    fireEvent.click(traceBtns[0]!);
    expect(
      (await screen.findAllByText(/packet-tracer input ZONE_622531 tcp 10\.64\.222\.99/i)).length,
    ).toBeGreaterThanOrEqual(1);

    // Download evidence triggers 409 -> shows plain error alert, does not crash
    const evidenceBtn = await screen.findByRole("button", { name: /Download evidence/i });
    fireEvent.click(evidenceBtn);
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByText(/changed since it was recorded/i)).toBeInTheDocument();

    // Timeline links each run directly to its live run console
    const consoleLink = screen.getByRole("link", { name: /Open run console/i });
    expect(consoleLink).toHaveAttribute(
      "href",
      "/runs/000009a1-0000-4000-8000-000000000002",
    );
  });

  it("renders external Jira ticket link in the unified header when source is jira", async () => {
    const jiraDetail = {
      ...baseDetail,
      fcr: {
        ...baseDetail.fcr,
        id: 4,
        source: "jira" as const,
        jira_key: "GNOC-9004",
        jira_url: "https://jira.example.com/browse/GNOC-9004",
      },
      attachments: [],
    };
    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/fcrs/{fcr_id}") {
        return Promise.resolve({ data: jiraDetail, response: new Response(null, { status: 200 }) });
      }
      return Promise.resolve({
        data: {
          id: baseDetail.runs[0]!.id,
          kind: "fcr_device",
          status: "ok",
          trigger: "portal",
          actor: "alex.morgan",
          started_at: "2026-10-21T19:35:00Z",
          finished_at: "2026-10-21T19:38:00Z",
          steps: [],
          artifacts: [],
        },
        response: new Response(null, { status: 200 }),
      });
    });

    renderWithQuery(<FcrDetailPage fcrId={4} onBack={() => { mockNavigate(); }} />);
    const jiraLink = await screen.findByRole("link", { name: /GNOC-9004/i });
    expect(jiraLink).toHaveAttribute("href", "https://jira.example.com/browse/GNOC-9004");
    expect(jiraLink).toHaveAttribute("rel", "noopener noreferrer");

    await waitFor(() => {
      expect(screen.getByText(/Path diagram legend/i)).toBeInTheDocument();
    });
  });
});
