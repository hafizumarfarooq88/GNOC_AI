import type { ReactNode } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  extractRunSummaryText,
  formatRunLogText,
  formatStepElapsed,
  createLineBatcher,
  mergeDeduplicatedLines,
  mergeRunningFirst,
  streamRunEventsWithReconnect,
  type RunSummary,
  type RunLineEvent,
  type RunResultEvent,
  type RunStreamState,
} from "./api";
import { RunConsolePage } from "./RunConsolePage";
import { RunsListPage } from "./RunsListPage";
import { VirtualizedLogView } from "./VirtualizedLogView";

const mockNavigate = vi.fn();

const mockAuthState = {
  username: "alice.engineer",
  permissions: ["portal.read", "fcr.read"],
  apiGet: vi.fn(),
};
const mockApiClient = { GET: mockAuthState.apiGet };

vi.mock("@/auth/AuthProvider", () => ({
  AuthProvider: ({ children }: { children: ReactNode }) => <>{children}</>,
  useAuth: () => ({
    status: "authenticated",
    me: {
      username: mockAuthState.username,
      subject: "sub-alice",
      email: "alice@example.com",
      roles: ["gai-engineer"],
      permissions: mockAuthState.permissions,
      acr: "loa-1",
      step_up_valid: false,
    },
    apiClient: mockApiClient,
  }),
}));

function renderWithQuery(ui: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

function makeSseStream(chunks: string[], keepOpen = false): ReadableStream<Uint8Array> {
  const enc = new TextEncoder();
  let idx = 0;
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      const chunk = chunks.at(idx);
      if (chunk !== undefined) {
        controller.enqueue(enc.encode(chunk));
        idx += 1;
        return;
      }
      if (!keepOpen) {
        controller.close();
      }
    },
  });
}

describe("runs helpers (deduplication, formatting, summary)", () => {
  it("deduplicates lines by seq cleanly and keeps ascending seq order", () => {
    const existing: RunLineEvent[] = [
      { seq: 1, step_id: 1, logged_at: "2026-11-30T10:00:01Z", text: "first" },
      { seq: 2, step_id: 1, logged_at: "2026-11-30T10:00:02Z", text: "second" },
    ];
    const incoming: RunLineEvent[] = [
      { seq: 2, step_id: 1, logged_at: "2026-11-30T10:00:02Z", text: "second-dup" },
      { seq: 4, step_id: 1, logged_at: "2026-11-30T10:00:04Z", text: "fourth" },
      { seq: 3, step_id: 1, logged_at: "2026-11-30T10:00:03Z", text: "third" },
    ];
    const merged = mergeDeduplicatedLines(existing, incoming);
    expect(merged.map((l) => [l.seq, l.text])).toEqual([
      [1, "first"],
      [2, "second"],
      [3, "third"],
      [4, "fourth"],
    ]);
  });

  it("hands 50,000 one-at-a-time live lines to the log in a few batches, never once per line", () => {
    // QA T5 F2: copying the shown log for every streamed line froze the page on long runs.
    vi.useFakeTimers();
    try {
      let lines: RunLineEvent[] = [];
      let deliveries = 0;
      const batcher = createLineBatcher((batch) => {
        deliveries += 1;
        lines = mergeDeduplicatedLines(lines, batch);
      }, 100);
      for (let seq = 1; seq <= 50_000; seq += 1) {
        batcher.push([{ seq, step_id: 1, logged_at: null, text: `line ${seq}` }]);
        if (seq % 10_000 === 0) {
          batcher.push([{ seq, step_id: 1, logged_at: null, text: "dup" }]);
          vi.advanceTimersByTime(100);
        }
      }
      expect(deliveries).toBe(5);
      batcher.push([{ seq: 50_001, step_id: 1, logged_at: null, text: "last" }]);
      batcher.flush();
      expect(deliveries).toBe(6);
      expect(lines).toHaveLength(50_001);
      expect(lines.some((l) => l.text === "dup")).toBe(false);
      expect(lines.at(-1)?.text).toBe("last");
      batcher.dispose();
    } finally {
      vi.useRealTimers();
    }
  });

  it("puts running runs first on the home page even when they started before recent ones", () => {
    const mk = (id: string, status: string): RunSummary =>
      ({ id, status, kind: "fcr_device", started_at: "2026-11-30T10:00:00Z", trigger: "portal", actor: "a" }) as RunSummary;
    const merged = mergeRunningFirst(
      [mk("old-running", "running")],
      [mk("new-ok", "ok"), mk("old-running", "running"), mk("new-failed", "failed")],
      2,
    );
    expect(merged.map((r) => r.id)).toEqual(["old-running", "new-ok"]);
  });

  it("formats step elapsed time, download text, and verbatim stale failure summaries", () => {
    expect(
      formatStepElapsed(
        { status: "waiting", started_at: "2026-11-30T10:00:00Z", finished_at: null },
        Date.parse("2026-11-30T10:00:42Z"),
      ),
    ).toBe("—");
    expect(
      formatStepElapsed(
        { status: "running", started_at: "2026-11-30T10:00:00Z", finished_at: null },
        Date.parse("2026-11-30T10:02:05Z"),
      ),
    ).toBe("2m 05s");
    expect(
      formatStepElapsed(
        { status: "ok", started_at: "2026-11-30T10:00:00Z", finished_at: "2026-11-30T10:00:12Z" },
        Date.parse("2026-11-30T10:05:00Z"),
      ),
    ).toBe("12s");

    const plain = formatRunLogText([
      { seq: 1, step_id: 1, logged_at: "2026-11-30T10:00:01Z", text: "line a" },
      { seq: 2, step_id: 1, logged_at: null, text: "line b" },
    ]);
    expect(plain).toBe("[2026-11-30T10:00:01Z] line a\nline b\n");

    const staleSummary = {
      error: "The job stopped without finishing (no new output for 4 hours); marked failed by gai-recorder.",
    };
    expect(extractRunSummaryText(staleSummary)).toBe(staleSummary.error);
  });
});

describe("streamRunEventsWithReconnect", () => {
  it("reconnects after drop sending Last-Event-ID, deduplicates overlapping seqs, and stops on result", async () => {
    const sentHeaders: Array<string | undefined> = [];
    let attempt = 0;
    const mockClient = {
      GET: vi.fn((_path: string, init?: { headers?: Record<string, string> }) => {
        attempt += 1;
        sentHeaders.push(init?.headers?.["Last-Event-ID"]);
        if (attempt === 1) {
          // Sends seq 1 and seq 2 then abruptly closes without a result event.
          return Promise.resolve({
            data: makeSseStream([
              'id: 1\nevent: line\ndata: {"kind":"line","seq":1,"logged_at":"2026-11-30T10:00:01Z","text":"one"}\n\n',
              'id: 2\nevent: line\ndata: {"kind":"line","seq":2,"logged_at":"2026-11-30T10:00:02Z","text":"two"}\n\n',
            ]),
            response: new Response(null, { status: 200 }),
          });
        }
        // Reconnect replays seq 2 (must be dropped) + seq 3 + result.
        return Promise.resolve({
          data: makeSseStream([
            'id: 2\nevent: line\ndata: {"kind":"line","seq":2,"logged_at":"2026-11-30T10:00:02Z","text":"two-dup"}\n\n',
            'id: 3\nevent: line\ndata: {"kind":"line","seq":3,"logged_at":"2026-11-30T10:00:03Z","text":"three"}\n\n',
            'id: 4\nevent: result\ndata: {"kind":"result","status":"ok","ok":true,"summary":{"flows":8}}\n\n',
          ]),
          response: new Response(null, { status: 200 }),
        });
      }),
    };

    const lines: RunLineEvent[] = [];
    const results: RunResultEvent[] = [];
    const states: RunStreamState[] = [];
    const ac = new AbortController();

    await streamRunEventsWithReconnect(
      mockClient as unknown as Parameters<typeof streamRunEventsWithReconnect>[0],
      "000009a1-0000-4000-8000-000000000004",
      {
        onLines: (batch) => lines.push(...batch),
        onResult: (res) => results.push(res),
        onStatusChange: (s) => states.push(s),
      },
      ac.signal,
      { reconnectDelayMs: 5 },
    );

    expect(sentHeaders).toEqual([undefined, "2"]);
    expect(lines.map((l) => [l.seq, l.text])).toEqual([
      [1, "one"],
      [2, "two"],
      [3, "three"],
    ]);
    expect(results).toHaveLength(1);
    expect(results[0]?.status).toBe("ok");
    expect(states).toContain("reconnecting");
    expect(states.at(-1)).toBe("closed");
    expect(mockClient.GET).toHaveBeenCalledTimes(2);
  });

  it("handles HTTP 429 per-user SSE cap with a plain message and stops reconnecting", async () => {
    const mockClient = {
      GET: vi.fn(() =>
        Promise.resolve({
          data: undefined,
          response: new Response(JSON.stringify({ detail: "Too many concurrent SSE connections" }), {
            status: 429,
          }),
        }),
      ),
    };
    const states: Array<{ state: RunStreamState; detail?: string }> = [];
    const ac = new AbortController();

    await streamRunEventsWithReconnect(
      mockClient as unknown as Parameters<typeof streamRunEventsWithReconnect>[0],
      "000009a1-0000-4000-8000-000000000004",
      {
        onLines: () => undefined,
        onResult: () => undefined,
        onStatusChange: (state, detail) => states.push({ state, detail }),
      },
      ac.signal,
      { reconnectDelayMs: 5 },
    );

    expect(mockClient.GET).toHaveBeenCalledTimes(1);
    expect(states.some((s) => s.state === "rate_limited")).toBe(true);
  });
});

describe("VirtualizedLogView", () => {
  it("virtualizes 50,000 log lines so the DOM renders only a small window", () => {
    const lines: RunLineEvent[] = Array.from({ length: 50_000 }, (_, i) => ({
      seq: i + 1,
      step_id: 1,
      logged_at: "2026-11-30T10:00:00Z",
      text: `line ${i + 1}: permit tcp 192.0.2.10 eq 443`,
    }));

    render(
      <VirtualizedLogView
        lines={lines}
        autoScroll={true}
        searchQuery=""
        matchedIndices={[]}
        activeMatchCursor={0}
        onPauseAutoScroll={vi.fn()}
      />,
    );

    const renderedRows = screen.getAllByTestId("run-log-line");
    expect(renderedRows.length).toBeLessThan(120);
    expect(renderedRows.length).toBeGreaterThan(0);
    expect(screen.getByText(/line 50000:/)).toBeInTheDocument();
  });
});

describe("RunConsolePage", () => {
  beforeEach(() => {
    mockAuthState.apiGet.mockReset();
    mockNavigate.mockReset();
  });

  it("renders step tracker, streaming log, search Next/Prev, pause on scroll, jump to latest, log download, and stale failure summary", async () => {
    const staleMsg =
      "The job stopped without finishing (no new output for 4 hours); marked failed by gai-recorder.";

    mockAuthState.apiGet.mockImplementation((path: string) => {
      if (path === "/api/v1/runs/{run_id}") {
        return Promise.resolve({
          data: {
            id: "000009a1-0000-4000-8000-000000000099",
            workflow_id: null,
            kind: "fcr_device",
            parent_run_id: null,
            fcr_id: 2,
            device_id: 1,
            device_name: "host-443.example.com",
            started_at: "2026-11-30T10:00:00Z",
            finished_at: "2026-11-30T14:00:00Z",
            status: "failed",
            trigger: "timer",
            actor: "fcr-inbox-poll",
            summary: { error: staleMsg },
            collector_run_id: null,
            recorded: true,
            steps: [
              {
                id: 1,
                step_no: 1,
                title: "Collect ASA config",
                script: "asa-firewall-config-collect.py",
                command_line: "scripts/asa-firewall-config-collect.py",
                started_at: "2026-11-30T10:00:00Z",
                finished_at: "2026-11-30T10:00:15Z",
                status: "ok",
                result: null,
              },
              {
                id: 2,
                step_no: 2,
                title: "Check flows",
                script: "asa-fcr-coverage-check.py",
                command_line: "scripts/asa-fcr-coverage-check.py",
                started_at: "2026-11-30T10:00:16Z",
                finished_at: null,
                status: "waiting",
                result: null,
              },
            ],
            artifacts: [],
          },
          response: new Response(null, { status: 200 }),
        });
      }
      if (path === "/api/v1/runs/{run_id}/events") {
        return Promise.resolve({
          data: makeSseStream([
            'id: 1\nevent: line\ndata: {"kind":"line","seq":1,"logged_at":"2026-11-30T10:00:01Z","text":"MATCH alpha start"}\n\n',
            'id: 2\nevent: line\ndata: {"kind":"line","seq":2,"logged_at":"2026-11-30T10:00:02Z","text":"middle output"}\n\n',
            'id: 3\nevent: line\ndata: {"kind":"line","seq":3,"logged_at":"2026-11-30T10:00:03Z","text":"MATCH omega end"}\n\n',
            `id: 4\nevent: result\ndata: {"kind":"result","status":"failed","ok":false,"summary":{"error":"${staleMsg}"}}\n\n`,
          ]),
          response: new Response(null, { status: 200 }),
        });
      }
      return Promise.resolve({ data: null, response: new Response(null, { status: 404 }) });
    });

    const originalCreateObjectURL = Object.getOwnPropertyDescriptor(URL, "createObjectURL");
    const originalRevokeObjectURL = Object.getOwnPropertyDescriptor(URL, "revokeObjectURL");
    const createUrlMock = vi.fn(() => "blob:run-log");
    const revokeUrlMock = vi.fn();
    Object.defineProperty(URL, "createObjectURL", {
      value: createUrlMock,
      configurable: true,
      writable: true,
    });
    Object.defineProperty(URL, "revokeObjectURL", {
      value: revokeUrlMock,
      configurable: true,
      writable: true,
    });
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => undefined);

    renderWithQuery(
      <RunConsolePage
        runId="000009a1-0000-4000-8000-000000000099"
        onBack={() => {
          mockNavigate();
        }}
      />,
    );

    expect(await screen.findByText(/Collect ASA config/)).toBeInTheDocument();
    expect(screen.getByText(/Check flows/)).toBeInTheDocument();
    expect(await screen.findByText(staleMsg)).toBeInTheDocument();
    expect(await screen.findByText(/middle output/i)).toBeInTheDocument();

    // Search in log + Next / Previous
    const searchInput = screen.getByLabelText(/Search in log/i);
    fireEvent.change(searchInput, { target: { value: "MATCH" } });
    await waitFor(() => {
      expect(screen.getByText("1 / 2")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: /Next match/i }));
    expect(screen.getByText("2 / 2")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Previous match/i }));
    expect(screen.getByText("1 / 2")).toBeInTheDocument();

    // Pause on upward scroll + Jump to latest resume
    const logViewport = screen.getByTestId("run-log-viewport");
    Object.defineProperty(logViewport, "scrollHeight", { value: 2000, configurable: true });
    Object.defineProperty(logViewport, "clientHeight", { value: 400, configurable: true });
    Object.defineProperty(logViewport, "scrollTop", { value: 100, writable: true, configurable: true });
    fireEvent.scroll(logViewport);
    expect(await screen.findByText(/Paused/i)).toBeInTheDocument();

    const jumpBtn = screen.getByRole("button", { name: /Jump to latest/i });
    act(() => {
      fireEvent.click(jumpBtn);
    });
    expect(screen.queryByRole("button", { name: /Jump to latest/i })).not.toBeInTheDocument();

    // Download log creates plain-text Blob
    fireEvent.click(screen.getByRole("button", { name: /Download log/i }));
    expect(createUrlMock).toHaveBeenCalledTimes(1);
    const blobArg = (createUrlMock.mock.calls[0] as unknown[] | undefined)?.[0] as Blob;
    expect(blobArg.type).toContain("text/plain");
    expect(await blobArg.text()).toContain("MATCH omega end");

    if (originalCreateObjectURL) {
      Object.defineProperty(URL, "createObjectURL", originalCreateObjectURL);
    }
    if (originalRevokeObjectURL) {
      Object.defineProperty(URL, "revokeObjectURL", originalRevokeObjectURL);
    }
    clickSpy.mockRestore();
  });
});

describe("RunsListPage", () => {
  beforeEach(() => {
    mockAuthState.apiGet.mockReset();
    mockNavigate.mockReset();
  });

  it("renders running and recent runs with screen-reader live indicator and filters by status", async () => {
    mockAuthState.apiGet.mockResolvedValue({
      data: {
        items: [
          {
            id: "000009a1-0000-4000-8000-000000000004",
            kind: "fcr_device",
            parent_run_id: null,
            fcr_id: 4,
            fcr_number: "09004",
            device_id: 1,
            device_name: "host-443.example.com",
            started_at: "2026-11-30T10:00:00Z",
            finished_at: null,
            status: "running",
            trigger: "portal",
            actor: "alice.engineer",
            summary: {},
            recorded: true,
          },
          {
            id: "000009a1-0000-4000-8000-000000000002",
            kind: "fcr_device",
            parent_run_id: null,
            fcr_id: 2,
            fcr_number: "01234",
            device_id: 1,
            device_name: "host-443.example.com",
            started_at: "2026-10-21T19:35:00Z",
            finished_at: "2026-10-21T19:38:00Z",
            status: "ok",
            trigger: "portal",
            actor: "alex.morgan",
            summary: { ok: true },
            recorded: true,
          },
        ],
        total: 2,
        limit: 50,
        offset: 0,
      },
      response: new Response(null, { status: 200 }),
    });

    const onSelectRun = vi.fn();
    renderWithQuery(<RunsListPage onSelectRun={onSelectRun} onSelectFcr={mockNavigate} />);

    expect(await screen.findByText("Live run in progress")).toBeInTheDocument();
    expect(screen.getByText("09004")).toBeInTheDocument();
    expect(screen.getByText("01234")).toBeInTheDocument();

    const openBtns = screen.getAllByRole("button", { name: /Open run console/i });
    fireEvent.click(openBtns[0]!);
    expect(onSelectRun).toHaveBeenCalledWith("000009a1-0000-4000-8000-000000000004");

    fireEvent.change(screen.getByLabelText(/Filter runs by status/i), {
      target: { value: "running" },
    });
    await waitFor(() => {
      expect(mockAuthState.apiGet).toHaveBeenLastCalledWith("/api/v1/runs", {
        params: { query: { status: "running", kind: undefined, fcr_id: undefined, limit: 50, offset: 0 } },
      });
    });
  });
});
