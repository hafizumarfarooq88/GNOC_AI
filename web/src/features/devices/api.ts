import type { GaiApiClient } from "@/api/client";
import type { components } from "@/api/schema";

export type DeviceSummary = components["schemas"]["DeviceSummary"];
export type DeviceDetailData = components["schemas"]["DeviceDetailData"];
export type SnapshotItem = components["schemas"]["SnapshotItem"];
export type SnapshotDiffData = components["schemas"]["SnapshotDiffData"];
export type DiffLineAttribution = components["schemas"]["DiffLineAttribution"];
export type NetBoxDeviceIpam = components["schemas"]["NetBoxDeviceIpam"];
export type NetBoxSyncSummary = components["schemas"]["NetBoxSyncSummary"];

export class SnapshotDiffError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "SnapshotDiffError";
    this.status = status;
  }
}

async function parseApiError(response: Response, errorBody: unknown, fallback: string): Promise<string> {
  if (errorBody && typeof errorBody === "object" && "detail" in errorBody) {
    const detail = (errorBody as { detail?: unknown }).detail;
    if (typeof detail === "string" && detail.trim()) {
      return detail;
    }
  }
  try {
    const raw = await response.text();
    if (raw) {
      const parsed = JSON.parse(raw) as { detail?: unknown };
      if (typeof parsed.detail === "string" && parsed.detail.trim()) {
        return parsed.detail;
      }
    }
  } catch {
    // Ignore non-JSON bodies
  }
  return fallback;
}

export async function fetchDevicesList(
  client: GaiApiClient,
  params?: { site?: string; platform?: string; limit?: number },
): Promise<DeviceSummary[]> {
  const query: { site?: string; platform?: string; limit?: number } = {
    limit: Math.min(200, Math.max(1, params?.limit ?? 100)),
  };
  if (params?.site) query.site = params.site;
  if (params?.platform) query.platform = params.platform;

  const { data, error, response } = await client.GET("/api/v1/devices", {
    params: { query },
  });
  if (!response.ok || !Array.isArray(data)) {
    const msg = await parseApiError(response, error, `Failed to load firewalls (HTTP ${response.status})`);
    throw new Error(msg);
  }
  return data;
}

export async function fetchDeviceDetail(
  client: GaiApiClient,
  deviceId: number,
  targetType: "device" | "manager" = "device",
): Promise<DeviceDetailData> {
  const { data, error, response } = await client.GET("/api/v1/devices/{device_id}", {
    params: {
      path: { device_id: deviceId },
      query: targetType === "manager" ? { target_type: "manager" } : undefined,
    },
  });
  if (!response.ok || !data) {
    const msg = await parseApiError(
      response,
      error,
      `Failed to load device ${deviceId} (HTTP ${response.status})`,
    );
    throw new Error(msg);
  }
  return data;
}

export async function fetchSnapshotDiff(
  client: GaiApiClient,
  deviceId: number,
  fromId: number,
  toId: number,
): Promise<SnapshotDiffData> {
  const { data, error, response } = await client.GET("/api/v1/devices/{device_id}/diff", {
    params: {
      path: { device_id: deviceId },
      query: { from: fromId, to: toId },
    },
  });
  if (!response.ok || !data) {
    const msg = await parseApiError(
      response,
      error,
      response.status === 413
        ? "One of the snapshots is too large to diff."
        : `Failed to compute snapshot diff (HTTP ${response.status})`,
    );
    throw new SnapshotDiffError(msg, response.status);
  }
  return data;
}
