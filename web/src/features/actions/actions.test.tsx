import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { FcrUploadPage } from "./FcrUploadPage";
import { FlowCheckDialog } from "./FlowCheckDialog";

const mockAuthState = vi.hoisted(() => ({
  username: "alice.engineer",
  permissions: ["portal.read", "fcr.read", "fcr.submit", "fcr.analyse", "netbox.sync", "flow.check"],
  apiGet: vi.fn(),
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
        username: mockAuthState.username,
        subject: "sub-eng",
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
      apiClient: {
        GET: mockAuthState.apiGet,
        POST: mockAuthState.apiPost,
      },
    }),
  };
});

function renderWithQuery(ui: React.ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

describe("FcrUploadPage and FlowCheckDialog", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockAuthState.permissions = [
      "portal.read",
      "fcr.read",
      "fcr.submit",
      "fcr.analyse",
      "netbox.sync",
      "flow.check",
    ];
    mockAuthState.apiGet.mockResolvedValue({
      data: { duplicate: false },
      response: new Response(JSON.stringify({ duplicate: false }), { status: 200 }),
    });
  });

  it("prefills from Word preview, blocks duplicate GNOC CR, refuses bad files, and submits upload", async () => {
    mockAuthState.apiPost.mockImplementation((path: string) => {
      if (path === "/api/v1/fcrs/preview-word") {
        return Promise.resolve({
          data: {
            fcr_number: "FCR-5050",
            summary: "Partner Rule",
            requester: "App Team",
            business_reason: "Customer onboarding API",
            rule_owner: "Jane Owner",
            access_until: "2027-09-15",
            flow_count: 2,
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/fcrs/upload") {
        return Promise.resolve({
          data: {
            run_id: "55555555-5555-4555-8555-555555555555",
            workflow_id: "script-5555",
            channel: "gai:run:5555",
            fcr_id: 77,
          },
          response: new Response(null, { status: 202 }),
        });
      }
      return Promise.resolve({ data: null, response: new Response(null, { status: 404 }) });
    });

    const onRunStarted = vi.fn();
    const onSelectFcr = vi.fn();

    renderWithQuery(
      <FcrUploadPage onBack={vi.fn()} onRunStarted={onRunStarted} onSelectFcr={onSelectFcr} />,
    );

    // Refuses non-.docx file client-side
    const wordInput = screen.getByLabelText<HTMLInputElement>(/Word FCR \(\.docx\)/i);
    const badFile = new File(["not-docx"], "evil.exe", { type: "application/octet-stream" });
    fireEvent.change(wordInput, { target: { files: [badFile] } });
    expect(await screen.findByText(/must be a Word \.docx document/i)).toBeInTheDocument();

    // Accepts .docx file and triggers preview prefill
    const goodWord = new File(["PK\x03\x04dummy"], "FCR-5050.docx", {
      type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    });
    fireEvent.change(wordInput, { target: { files: [goodWord] } });

    await waitFor(() => {
      expect(screen.getByLabelText<HTMLInputElement>(/Business reason/i).value).toBe(
        "Customer onboarding API",
      );
      expect(screen.getByLabelText<HTMLInputElement>(/Rule owner/i).value).toBe("Jane Owner");
    });

    // Live duplicate check shows existing FCR link
    mockAuthState.apiGet.mockResolvedValueOnce({
      data: {
        duplicate: true,
        existing_fcr_id: 12,
        existing_source: "jira",
        existing_gnoc_cr_number: "GNOC-CR-12",
      },
      response: new Response(null, { status: 200 }),
    });
    fireEvent.change(screen.getByLabelText(/GNOC CR number/i), {
      target: { value: "GNOC-CR-12" },
    });
    expect(await screen.findByText(/Duplicate GNOC CR \(GNOC-CR-12\)/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Open existing FCR #12/i })).toBeInTheDocument();

    // Clear duplicate with a unique CR number and attach an approval email
    mockAuthState.apiGet.mockResolvedValueOnce({
      data: { duplicate: false },
      response: new Response(null, { status: 200 }),
    });
    fireEvent.change(screen.getByLabelText(/GNOC CR number/i), {
      target: { value: "GNOC-CR-5050" },
    });
    await waitFor(() => {
      expect(screen.queryByText(/Duplicate GNOC CR/i)).not.toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText(/Service Desk ticket/i), { target: { value: "SD-5050" } });
    fireEvent.change(screen.getByLabelText(/GCR number/i), { target: { value: "GCR-5050" } });
    fireEvent.change(screen.getByLabelText(/Approval email subject/i), {
      target: { value: "Approved FCR-5050" },
    });

    const emailInput = screen.getByLabelText<HTMLInputElement>(/Approval emails/i);
    const emailFile = new File(["From: hod@example.com\r\nSubject: OK\r\n\r\nOK"], "approval.eml", {
      type: "message/rfc822",
    });
    fireEvent.change(emailInput, { target: { files: [emailFile] } });
    expect(await screen.findByText(/approval\.eml/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Submit and run analysis/i }));
    await waitFor(() => {
      expect(onRunStarted).toHaveBeenCalledWith(77, "55555555-5555-4555-8555-555555555555");
    });
  });

  it("submits single flow check and shows conflict error when busy", async () => {
    mockAuthState.apiPost.mockResolvedValueOnce({
      error: { detail: "Device 'fw-dc1-edge01' is busy (held by bob.senior)." },
      response: new Response(
        JSON.stringify({ detail: "Device 'fw-dc1-edge01' is busy (held by bob.senior)." }),
        { status: 409 },
      ),
    });

    const onRunStarted = vi.fn();
    renderWithQuery(
      <FlowCheckDialog deviceId={1} deviceName="fw-dc1-edge01" onRunStarted={onRunStarted} />,
    );

    fireEvent.change(screen.getByLabelText(/Source IP/i), { target: { value: "192.0.2.10" } });
    fireEvent.change(screen.getByLabelText(/Destination IP/i), {
      target: { value: "198.51.100.20" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Run flow check/i }));

    expect(await screen.findByText(/held by bob\.senior/i)).toBeInTheDocument();
    expect(onRunStarted).not.toHaveBeenCalled();

    mockAuthState.apiPost.mockResolvedValueOnce({
      data: {
        run_id: "66666666-6666-4666-8666-666666666666",
        workflow_id: "script-6666",
        channel: "gai:run:6666",
        device_id: 1,
      },
      response: new Response(null, { status: 202 }),
    });
    fireEvent.click(screen.getByRole("button", { name: /Run flow check/i }));
    await waitFor(() => {
      expect(onRunStarted).toHaveBeenCalledWith("66666666-6666-4666-8666-666666666666");
    });
  });
});
