import type { GaiApiClient } from "@/api/client";
import type { components } from "@/api/schema";

export type FcrSummary = components["schemas"]["FcrSummary"];
export type FcrListPage = components["schemas"]["FcrListPage"];
export type FcrDetailData = components["schemas"]["FcrDetailData"];
export type FcrAttachmentMeta = components["schemas"]["FcrAttachmentMeta"];
export type RunDetailData = components["schemas"]["RunDetailData"];
export type ArtifactRecord = components["schemas"]["ArtifactRecord"];
export type SearchResponse = components["schemas"]["SearchResponse"];
export type FcrSortOrder =
  | "received_at_desc"
  | "received_at_asc"
  | "status_asc"
  | "status_desc"
  | "id_desc"
  | "id_asc";

export interface FcrListQueryParams {
  status?: string;
  source?: "word_upload" | "inbox" | "jira" | "";
  device?: string;
  site?: string;
  requester?: string;
  date_from?: string;
  date_to?: string;
  open?: boolean;
  sort?: FcrSortOrder;
  limit?: number;
  offset?: number;
}

export class IntegrityDownloadError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "IntegrityDownloadError";
    this.status = status;
  }
}

async function parseDownloadError(response: Response, errorBody: unknown): Promise<string> {
  if (errorBody && typeof errorBody === "object" && "detail" in errorBody) {
    const detailVal = errorBody.detail;
    if (typeof detailVal === "string") {
      return detailVal;
    }
  }
  try {
    const raw = await response.text();
    if (raw) {
      const parsed = JSON.parse(raw) as { detail?: unknown };
      if (typeof parsed.detail === "string") {
        return parsed.detail;
      }
    }
  } catch {
    // Ignore non-JSON error body
  }
  return `Download refused (HTTP ${response.status})`;
}

export async function fetchFcrList(
  client: GaiApiClient,
  params: FcrListQueryParams,
): Promise<FcrListPage> {
  const safeLimit = Math.min(200, Math.max(1, params.limit ?? 50));
  const safeOffset = Math.max(0, params.offset ?? 0);
  const query: Record<string, string | number | boolean> = {
    sort: params.sort ?? "received_at_desc",
    limit: safeLimit,
    offset: safeOffset,
  };
  if (params.status) query.status = params.status;
  if (params.source) query.source = params.source;
  if (params.device) query.device = params.device;
  if (params.site) query.site = params.site;
  if (params.requester) query.requester = params.requester;
  if (params.date_from) query.date_from = params.date_from;
  if (params.date_to) query.date_to = params.date_to;
  if (params.open) query.open = true;

  const { data, error, response } = await client.GET("/api/v1/fcrs", {
    params: { query },
  });
  if (!response.ok || !data) {
    const msg = await parseDownloadError(response, error);
    throw new Error(msg || `Failed to load FCR queue (HTTP ${response.status})`);
  }
  return data;
}

export async function fetchFcrDetail(client: GaiApiClient, fcrId: number): Promise<FcrDetailData> {
  const { data, error, response } = await client.GET("/api/v1/fcrs/{fcr_id}", {
    params: { path: { fcr_id: fcrId } },
  });
  if (!response.ok || !data) {
    const msg = await parseDownloadError(response, error);
    throw new Error(msg || `Failed to load FCR ${fcrId} (HTTP ${response.status})`);
  }
  return data;
}

export async function fetchRunDetail(client: GaiApiClient, runId: string): Promise<RunDetailData> {
  const { data, error, response } = await client.GET("/api/v1/runs/{run_id}", {
    params: { path: { run_id: runId } },
  });
  if (!response.ok || !data) {
    const msg = await parseDownloadError(response, error);
    throw new Error(msg || `Failed to load run ${runId} (HTTP ${response.status})`);
  }
  return data;
}

export async function searchPortal(client: GaiApiClient, q: string): Promise<SearchResponse> {
  const { data, error, response } = await client.GET("/api/v1/search", {
    params: { query: { q, limit: 25 } },
  });
  if (!response.ok || !data) {
    const msg = await parseDownloadError(response, error);
    throw new Error(msg || `Search failed (HTTP ${response.status})`);
  }
  return data;
}

export async function downloadArtifactText(client: GaiApiClient, artifactId: number): Promise<string> {
  const { data, error, response } = await client.GET("/api/v1/artifacts/{artifact_id}", {
    params: { path: { artifact_id: artifactId } },
    parseAs: "text",
  });
  if (!response.ok || typeof data !== "string") {
    const msg = await parseDownloadError(response, error);
    throw new IntegrityDownloadError(msg, response.status);
  }
  return data;
}

export async function downloadArtifactBlob(client: GaiApiClient, artifactId: number): Promise<Blob> {
  const { data, error, response } = await client.GET("/api/v1/artifacts/{artifact_id}", {
    params: { path: { artifact_id: artifactId } },
    parseAs: "blob",
  });
  if (!response.ok || !(data instanceof Blob)) {
    const msg = await parseDownloadError(response, error);
    throw new IntegrityDownloadError(msg, response.status);
  }
  return data;
}

export async function downloadFcrAttachmentBlob(
  client: GaiApiClient,
  fcrId: number,
  attachmentId: number,
): Promise<Blob> {
  const { data, error, response } = await client.GET(
    "/api/v1/fcrs/{fcr_id}/attachments/{attachment_id}",
    {
      params: { path: { fcr_id: fcrId, attachment_id: attachmentId } },
      parseAs: "blob",
    },
  );
  if (!response.ok || !(data instanceof Blob)) {
    const msg = await parseDownloadError(response, error);
    throw new IntegrityDownloadError(msg, response.status);
  }
  return data;
}

export async function downloadFcrEvidenceZipBlob(
  client: GaiApiClient,
  fcrId: number,
): Promise<Blob> {
  const { data, error, response } = await client.GET("/api/v1/fcrs/{fcr_id}/evidence.zip", {
    params: { path: { fcr_id: fcrId } },
    parseAs: "blob",
  });
  if (!response.ok || !(data instanceof Blob)) {
    const msg = await parseDownloadError(response, error);
    throw new IntegrityDownloadError(msg, response.status);
  }
  return data;
}

export function triggerBrowserDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
