import type { GaiApiClient } from "@/api/client";
import type { components } from "@/api/schema";

export type DashboardData = components["schemas"]["DashboardData"];
export type DashboardFcrMetrics = components["schemas"]["DashboardFcrMetrics"];
export type DashboardAlreadyAllowedMetrics = components["schemas"]["DashboardAlreadyAllowedMetrics"];
export type DashboardIntakeToPlanMetrics = components["schemas"]["DashboardIntakeToPlanMetrics"];
export type DashboardFailedRunsMetrics = components["schemas"]["DashboardFailedRunsMetrics"];
export type DashboardNetBoxSyncMetrics = components["schemas"]["DashboardNetBoxSyncMetrics"];
export type DashboardActivityItem = components["schemas"]["DashboardActivityItem"];

function extractApiError(err: unknown, fallback: string): string {
  if (err && typeof err === "object" && "detail" in err) {
    const detail = (err as { detail?: unknown }).detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  return fallback;
}

export async function fetchDashboard(client: GaiApiClient): Promise<DashboardData> {
  const { data, error, response } = await client.GET("/api/v1/dashboard");
  if (!response.ok || !data) {
    throw new Error(extractApiError(error, `Failed to load dashboard (${response.status})`));
  }
  return data;
}

export function formatDurationSeconds(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return "—";
  if (seconds < 60) return "< 1 min";
  const minutes = seconds / 60;
  if (minutes < 60) return `${Math.round(minutes)} min`;
  const hours = minutes / 60;
  if (hours < 24) return `${hours.toFixed(1)} h`;
  const days = hours / 24;
  return `${days.toFixed(1)} d`;
}

export function formatSharePercent(
  numerator: number,
  denominator: number,
  share: number | null | undefined,
): string {
  if (denominator <= 0 || share == null || !Number.isFinite(share)) return "—";
  void numerator;
  return `${Math.round(share * 100)}%`;
}

export function formatNextSyncTime(
  status: "scheduled" | "running" | "not_yet",
  nextSyncAt: string | null | undefined,
): string {
  if (status === "running") return "Running now";
  if (status === "not_yet" || !nextSyncAt) return "Not yet";
  const parsed = new Date(nextSyncAt);
  if (Number.isNaN(parsed.getTime())) return nextSyncAt;
  return parsed.toISOString().slice(11, 16) + " UTC";
}

export function formatShortTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return `${parsed.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}
