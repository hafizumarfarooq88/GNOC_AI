import type { GaiApiClient } from "@/api/client";
import type { components } from "@/api/schema";

export type IntegrationsOverview = components["schemas"]["IntegrationsOverviewResponse"];
export type IntegrationGroupView = components["schemas"]["IntegrationGroupView"];
export type IntegrationCardView = components["schemas"]["IntegrationCardView"];
export type TicketingProviderDetail = components["schemas"]["TicketingProviderDetailResponse"];
export type SaveTicketingSettingsPayload = components["schemas"]["SaveTicketingSettingsRequest"];
export type ReplaceTokenPayload = components["schemas"]["ReplaceTokenRequest"];
export type StartCheckResponse = components["schemas"]["StartCheckResponse"];
export type DiscoverFieldsResponse = components["schemas"]["DiscoverFieldsResponse"];
export type FcrFieldSpec = components["schemas"]["FcrFieldSpec"];

export interface ConnectionCheckStepView {
  id: string;
  label: string;
  status: string;
  summary: string;
  detail?: string | null;
  hint?: string | null;
}

export interface SamplePreviewRowView {
  field_key: string;
  jira_field_id: string;
  present: boolean;
  preview_value?: string | null;
}

export interface SseRunHandlers {
  onStep: (step: ConnectionCheckStepView) => void;
  onPreview: (rows: SamplePreviewRowView[]) => void;
  onResult: (outcome: "passed" | "failed", text?: string) => void;
  onError: (err: Error) => void;
}

function extractApiError(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "detail" in error) {
    const detail = (error as { detail?: unknown }).detail;
    if (typeof detail === "string" && detail.trim()) {
      return detail;
    }
    if (Array.isArray(detail)) {
      return detail
        .map((d) =>
          d && typeof d === "object" && "msg" in d ? String((d as { msg?: unknown }).msg) : String(d),
        )
        .join("; ");
    }
  }
  return fallback;
}

export async function fetchIntegrationsOverview(client: GaiApiClient): Promise<IntegrationsOverview> {
  const { data, error, response } = await client.GET("/api/v1/admin/integrations");
  if (!response.ok || !data) {
    throw new Error(extractApiError(error, `Failed to load integrations (${response.status})`));
  }
  return data;
}

export async function fetchTicketingDetail(
  client: GaiApiClient,
  provider: string,
): Promise<TicketingProviderDetail> {
  const { data, error, response } = await client.GET(
    "/api/v1/admin/integrations/ticketing/{provider}",
    {
      params: { path: { provider } },
    },
  );
  if (!response.ok || !data) {
    throw new Error(extractApiError(error, `Failed to load ${provider} settings (${response.status})`));
  }
  return data;
}

export async function saveTicketingSettings(
  client: GaiApiClient,
  provider: string,
  body: SaveTicketingSettingsPayload,
): Promise<TicketingProviderDetail> {
  const { data, error, response } = await client.PUT(
    "/api/v1/admin/integrations/ticketing/{provider}",
    {
      params: { path: { provider } },
      body,
    },
  );
  if (!response.ok || !data) {
    throw new Error(extractApiError(error, `Failed to save settings (${response.status})`));
  }
  return data;
}

export async function replaceTicketingToken(
  client: GaiApiClient,
  provider: string,
  body: ReplaceTokenPayload,
): Promise<TicketingProviderDetail> {
  const { data, error, response } = await client.POST(
    "/api/v1/admin/integrations/ticketing/{provider}/token",
    {
      params: { path: { provider } },
      body,
    },
  );
  if (!response.ok || !data) {
    throw new Error(extractApiError(error, `Failed to replace token (${response.status})`));
  }
  return data;
}

export async function startTicketingCheck(
  client: GaiApiClient,
  provider: string,
  sampleIssueKey: string | null,
): Promise<StartCheckResponse> {
  const { data, error, response } = await client.POST(
    "/api/v1/admin/integrations/ticketing/{provider}/check",
    {
      params: { path: { provider } },
      body: { sample_issue_key: sampleIssueKey?.trim() || null },
    },
  );
  if (!response.ok || !data) {
    throw new Error(extractApiError(error, `Failed to start connection check (${response.status})`));
  }
  return data;
}

export async function discoverTicketingFields(
  client: GaiApiClient,
  provider: string,
): Promise<DiscoverFieldsResponse> {
  const { data, error, response } = await client.POST(
    "/api/v1/admin/integrations/ticketing/{provider}/fields",
    {
      params: { path: { provider } },
    },
  );
  if (!response.ok || !data) {
    throw new Error(extractApiError(error, `Failed to refresh Jira fields (${response.status})`));
  }
  return data;
}

export async function setTicketingEnabled(
  client: GaiApiClient,
  provider: string,
  enabled: boolean,
): Promise<TicketingProviderDetail> {
  const { data, error, response } = await client.PUT(
    "/api/v1/admin/integrations/ticketing/{provider}/enabled",
    {
      params: { path: { provider } },
      body: { enabled },
    },
  );
  if (!response.ok || !data) {
    throw new Error(extractApiError(error, `Failed to update integration state (${response.status})`));
  }
  return data;
}

/**
 * Connect to authenticated SSE endpoint using `fetch` + Authorization Bearer header
 * via the shared openapi-fetch client (`parseAs: "stream"`). Never puts tokens in query params.
 */
export async function streamIntegrationRunEvents(
  client: GaiApiClient,
  runId: string,
  handlers: SseRunHandlers,
  signal: AbortSignal,
): Promise<void> {
  const { data, response } = await client.GET("/api/v1/admin/integrations/runs/{run_id}/events", {
    params: { path: { run_id: runId } },
    parseAs: "stream",
    signal,
  });

  if (!response.ok || !data) {
    handlers.onError(new Error(`SSE stream failed with HTTP ${response.status}`));
    return;
  }

  const reader = (data as ReadableStream<Uint8Array>).getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let currentEvent = "message";
  let currentData = "";

  const flushEvent = () => {
    const trimmed = currentData.trim();
    if (!trimmed) {
      currentEvent = "message";
      currentData = "";
      return;
    }
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      const kind = typeof parsed.kind === "string" ? parsed.kind : currentEvent;
      if (kind === "step" && parsed.step) {
        handlers.onStep(parsed.step as ConnectionCheckStepView);
      } else if (kind === "preview" && Array.isArray(parsed.rows)) {
        handlers.onPreview(parsed.rows as SamplePreviewRowView[]);
      } else if (kind === "result") {
        const outcome = parsed.outcome === "passed" || parsed.ok === true ? "passed" : "failed";
        handlers.onResult(outcome, typeof parsed.text === "string" ? parsed.text : undefined);
      }
    } catch {
      // Ignore non-JSON keepalive or comment chunks.
    }
    currentEvent = "message";
    currentData = "";
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        flushEvent();
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        if (line === "") {
          flushEvent();
        } else if (line.startsWith("event:")) {
          currentEvent = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          const piece = line.slice(5).trim();
          currentData = currentData ? `${currentData}\n${piece}` : piece;
        }
      }
    }
  } catch (err) {
    if (!signal.aborted) {
      handlers.onError(err instanceof Error ? err : new Error("SSE stream interrupted"));
    }
  }
}
