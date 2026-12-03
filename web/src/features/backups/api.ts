import type { GaiApiClient } from "@/api/client";
import type { components } from "@/api/schema";

export type DeviceSummary = components["schemas"]["DeviceSummary"];
export type DeviceDetailData = components["schemas"]["DeviceDetailData"];
export type SnapshotDiffData = components["schemas"]["SnapshotDiffData"];
export type ConfigVersionItem = components["schemas"]["ConfigVersionItem"];
export type ConfigVersionListPage = components["schemas"]["ConfigVersionListPage"];
export type ShowOutputItem = components["schemas"]["ShowOutputItem"];
export type ShowOutputListPage = components["schemas"]["ShowOutputListPage"];
export type BackupJobSummary = components["schemas"]["BackupJobSummary"];
export type BackupJobListPage = components["schemas"]["BackupJobListPage"];
export type BackupJobDetail = components["schemas"]["BackupJobDetailData"];
export type BackupJobDeviceItem = components["schemas"]["BackupJobDeviceItem"];
export type BackupStartRequest = components["schemas"]["BackupStartRequest"];
export type BackupStartedResponse = components["schemas"]["BackupStartedResponse"];
export type BackupScheduleItem = components["schemas"]["BackupScheduleItem"];
export type BackupScheduleCreateRequest = components["schemas"]["BackupScheduleCreateRequest"];
export type BackupScheduleUpdateRequest = components["schemas"]["BackupScheduleUpdateRequest"];
export type CommandSetItem = components["schemas"]["ShowCommandSetItem"];
export type CommandSetCreateRequest = components["schemas"]["ShowCommandSetCreateRequest"];
export type CommandSetUpdateRequest = components["schemas"]["ShowCommandSetUpdateRequest"];
export type CommandValidateResponse = components["schemas"]["ShowCommandValidationResponse"];
export type CompareConfigsData = components["schemas"]["CompareConfigsData"];
export type BackupReportsData = components["schemas"]["BackupReportsData"];
export type DriftResolutionRequest = components["schemas"]["DriftResolutionRequest"];
export type DriftResolutionSummary = components["schemas"]["DriftResolutionSummary"];
export type LinkedFcrRef = components["schemas"]["LinkedFcrRef"];
export type ConfigChangeReportItem = components["schemas"]["ConfigChangeReportItem"];
export type DriftReportItem = components["schemas"]["DriftReportItem"];
export type BackupFailureReportItem = components["schemas"]["BackupFailureReportItem"];
export type VersionsZipRequest = components["schemas"]["VersionsDownloadZipRequest"];

export interface DeviceSelectorInput {
  [key: string]: unknown;
  sites?: string[];
  platforms?: string[];
  roles?: string[];
  tags?: string[];
  name_glob?: string;
  include_unconfigured?: boolean;
}

export type ConfigVersionKind = "running" | "startup" | "fmc_policy_export" | "fmc_system_backup";

export class BackupApiError extends Error {
  readonly status: number;

  constructor(message: string, status = 500) {
    super(message);
    this.name = "BackupApiError";
    this.status = status;
  }
}

function extractErrorDetail(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "detail" in error) {
    const detail = (error as { detail?: unknown }).detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  return fallback;
}

export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function fetchAllDevices(
  client: GaiApiClient,
  opts: { site?: string; platform?: string; role?: string; limit?: number } = {},
): Promise<DeviceSummary[]> {
  const { data, error, response } = await client.GET("/api/v1/devices", {
    params: {
      query: {
        site: opts.site || undefined,
        platform: opts.platform || undefined,
        role: opts.role || undefined,
        limit: opts.limit ?? 5000,
        include_managers: true,
      },
    },
  });
  if (!response.ok || !Array.isArray(data)) {
    throw new BackupApiError(extractErrorDetail(error, `Device load failed (${response.status})`), response.status);
  }
  return data;
}

export async function fetchDeviceVersions(
  client: GaiApiClient,
  deviceId: number,
  opts: { targetType?: "device" | "manager"; kind?: ConfigVersionKind; limit?: number; offset?: number } = {},
): Promise<ConfigVersionListPage> {
  const { data, error, response } = await client.GET("/api/v1/devices/{device_id}/versions", {
    params: {
      path: { device_id: deviceId },
      query: {
        target_type: opts.targetType,
        kind: opts.kind,
        limit: opts.limit ?? 60,
        offset: opts.offset ?? 0,
      },
    },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Failed to load versions (${response.status})`), response.status);
  }
  return data;
}

export async function fetchDeviceVersionDiff(
  client: GaiApiClient,
  deviceId: number,
  opts: {
    fromId: number;
    toId: number;
    kind?: ConfigVersionKind;
    source?: "auto" | "snapshots" | "versions";
    targetType?: "device" | "manager";
  },
): Promise<SnapshotDiffData> {
  const { data, error, response } = await client.GET("/api/v1/devices/{device_id}/diff", {
    params: {
      path: { device_id: deviceId },
      query: {
        from: opts.fromId,
        to: opts.toId,
        kind: opts.kind,
        source: opts.source ?? "versions",
        target_type: opts.targetType,
      },
    },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Diff failed (${response.status})`), response.status);
  }
  return data;
}

export async function fetchDeviceShowOutputs(
  client: GaiApiClient,
  deviceId: number,
  opts: { commandSetId?: number; command?: string; limit?: number; offset?: number } = {},
): Promise<ShowOutputListPage> {
  const { data, error, response } = await client.GET("/api/v1/devices/{device_id}/show-outputs", {
    params: {
      path: { device_id: deviceId },
      query: {
        command_set_id: opts.commandSetId,
        command: opts.command || undefined,
        limit: opts.limit ?? 60,
        offset: opts.offset ?? 0,
      },
    },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Failed to load show outputs (${response.status})`), response.status);
  }
  return data;
}

export async function fetchShowOutputText(
  client: GaiApiClient,
  outputId: number,
): Promise<string> {
  const { data, error, response } = await client.GET("/api/v1/show-outputs/{output_id}/download", {
    params: { path: { output_id: outputId } },
    parseAs: "text",
  });
  if (!response.ok || typeof data !== "string") {
    throw new BackupApiError(extractErrorDetail(error, `Failed to read output (${response.status})`), response.status);
  }
  return data;
}

export async function fetchShowOutputDiff(
  client: GaiApiClient,
  deviceId: number,
  fromId: number,
  toId: number,
): Promise<SnapshotDiffData> {
  const { data, error, response } = await client.GET("/api/v1/devices/{device_id}/show-outputs/diff", {
    params: {
      path: { device_id: deviceId },
      query: { from: fromId, to: toId },
    },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Show diff failed (${response.status})`), response.status);
  }
  return data;
}

export async function downloadConfigVersion(
  client: GaiApiClient,
  versionId: number,
  filename: string,
): Promise<void> {
  const { data, error, response } = await client.GET("/api/v1/versions/{version_id}/download", {
    params: { path: { version_id: versionId } },
    parseAs: "blob",
  });
  if (!response.ok || !(data instanceof Blob)) {
    throw new BackupApiError(extractErrorDetail(error, `Download failed (${response.status})`), response.status);
  }
  triggerBlobDownload(data, filename);
}

export async function downloadShowOutput(
  client: GaiApiClient,
  outputId: number,
  filename: string,
): Promise<void> {
  const { data, error, response } = await client.GET("/api/v1/show-outputs/{output_id}/download", {
    params: { path: { output_id: outputId } },
    parseAs: "blob",
  });
  if (!response.ok || !(data instanceof Blob)) {
    throw new BackupApiError(extractErrorDetail(error, `Download failed (${response.status})`), response.status);
  }
  triggerBlobDownload(data, filename);
}

export async function downloadVersionsZip(
  client: GaiApiClient,
  body: Partial<VersionsZipRequest>,
  filename = "device-configs.zip",
): Promise<void> {
  const { data, error, response } = await client.POST("/api/v1/versions/download-zip", {
    body: {
      all: body.all ?? false,
      device_ids: body.device_ids,
      device_names: body.device_names,
      selector: body.selector,
      version_ids: body.version_ids,
      kind: body.kind,
    },
    parseAs: "blob",
  });
  if (!response.ok || !(data instanceof Blob)) {
    throw new BackupApiError(extractErrorDetail(error, `ZIP download failed (${response.status})`), response.status);
  }
  triggerBlobDownload(data, filename);
}

export async function startBackupJob(
  client: GaiApiClient,
  body: Omit<Partial<BackupStartRequest>, "kind"> & { kind: "config" | "show" },
): Promise<BackupStartedResponse> {
  const { data, error, response } = await client.POST("/api/v1/backups", {
    body: {
      kind: body.kind,
      backup_kind: body.backup_kind ?? "running",
      all: body.all ?? false,
      parallel: body.parallel ?? 20,
      command_set_id: body.command_set_id,
      device_ids: body.device_ids,
      device_names: body.device_names,
      selector: body.selector,
    },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Backup start failed (${response.status})`), response.status);
  }
  return data;
}

export async function fetchBackupJobs(
  client: GaiApiClient,
  opts: { kind?: "config" | "show"; status?: string; limit?: number; offset?: number } = {},
): Promise<BackupJobListPage> {
  const { data, error, response } = await client.GET("/api/v1/backups", {
    params: {
      query: {
        kind: opts.kind,
        status: opts.status || undefined,
        limit: opts.limit ?? 50,
        offset: opts.offset ?? 0,
      },
    },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Failed to list jobs (${response.status})`), response.status);
  }
  return data;
}

export async function fetchBackupJobDetail(
  client: GaiApiClient,
  jobRef: string,
): Promise<BackupJobDetail> {
  const { data, error, response } = await client.GET("/api/v1/backups/{job_ref}", {
    params: { path: { job_ref: jobRef } },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Failed to load job (${response.status})`), response.status);
  }
  return data;
}

export async function cancelBackupJob(client: GaiApiClient, jobRef: string): Promise<void> {
  const { error, response } = await client.POST("/api/v1/backups/{job_ref}/cancel", {
    params: { path: { job_ref: jobRef } },
  });
  if (!response.ok) {
    throw new BackupApiError(extractErrorDetail(error, `Cancel failed (${response.status})`), response.status);
  }
}

export async function downloadJobZip(
  client: GaiApiClient,
  jobRef: string,
  filename = `backup-${jobRef}.zip`,
): Promise<void> {
  const { data, error, response } = await client.POST("/api/v1/backups/{job_ref}/download", {
    params: { path: { job_ref: jobRef } },
    body: {},
    parseAs: "blob",
  });
  if (!response.ok || !(data instanceof Blob)) {
    throw new BackupApiError(extractErrorDetail(error, `ZIP download failed (${response.status})`), response.status);
  }
  triggerBlobDownload(data, filename);
}

export async function fetchBackupSchedules(client: GaiApiClient): Promise<BackupScheduleItem[]> {
  const { data, error, response } = await client.GET("/api/v1/backup-schedules");
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Failed to load schedules (${response.status})`), response.status);
  }
  return data.items ?? [];
}

export async function createBackupSchedule(
  client: GaiApiClient,
  body: Omit<BackupScheduleCreateRequest, "enabled"> & { enabled?: boolean },
): Promise<BackupScheduleItem> {
  const { data, error, response } = await client.POST("/api/v1/backup-schedules", {
    body: {
      name: body.name,
      kind: body.kind,
      selector: body.selector ?? {},
      command_set_id: body.command_set_id,
      rrule: body.rrule,
      tz: body.tz || "UTC",
      enabled: body.enabled ?? true,
    },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Create schedule failed (${response.status})`), response.status);
  }
  return data;
}

export async function updateBackupSchedule(
  client: GaiApiClient,
  scheduleId: number,
  body: BackupScheduleUpdateRequest,
): Promise<BackupScheduleItem> {
  const { data, error, response } = await client.PUT("/api/v1/backup-schedules/{schedule_id}", {
    params: { path: { schedule_id: scheduleId } },
    body,
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Update schedule failed (${response.status})`), response.status);
  }
  return data;
}

export async function pauseBackupSchedule(client: GaiApiClient, scheduleId: number): Promise<void> {
  const { error, response } = await client.POST("/api/v1/backup-schedules/{schedule_id}/pause", {
    params: { path: { schedule_id: scheduleId } },
  });
  if (!response.ok) {
    throw new BackupApiError(extractErrorDetail(error, `Pause failed (${response.status})`), response.status);
  }
}

export async function resumeBackupSchedule(client: GaiApiClient, scheduleId: number): Promise<void> {
  const { error, response } = await client.POST("/api/v1/backup-schedules/{schedule_id}/resume", {
    params: { path: { schedule_id: scheduleId } },
  });
  if (!response.ok) {
    throw new BackupApiError(extractErrorDetail(error, `Resume failed (${response.status})`), response.status);
  }
}

export async function deleteBackupSchedule(client: GaiApiClient, scheduleId: number): Promise<void> {
  const { error, response } = await client.DELETE("/api/v1/backup-schedules/{schedule_id}", {
    params: { path: { schedule_id: scheduleId } },
  });
  if (!response.ok) {
    throw new BackupApiError(extractErrorDetail(error, `Delete failed (${response.status})`), response.status);
  }
}

export async function fetchCommandSets(
  client: GaiApiClient,
  platform?: CommandSetCreateRequest["platform"],
): Promise<CommandSetItem[]> {
  const { data, error, response } = await client.GET("/api/v1/command-sets", {
    params: { query: { platform } },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Failed to load command sets (${response.status})`), response.status);
  }
  return data.items ?? [];
}

export async function validateCommands(
  client: GaiApiClient,
  platform: CommandSetCreateRequest["platform"],
  commands: string[],
): Promise<CommandValidateResponse> {
  const { data, error, response } = await client.POST("/api/v1/command-sets/validate", {
    body: { platform, commands },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Validation failed (${response.status})`), response.status);
  }
  return data;
}

export async function createCommandSet(
  client: GaiApiClient,
  body: CommandSetCreateRequest,
): Promise<CommandSetItem> {
  const { data, error, response } = await client.POST("/api/v1/command-sets", { body });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Create command set failed (${response.status})`), response.status);
  }
  return data;
}

export async function updateCommandSet(
  client: GaiApiClient,
  commandSetId: number,
  body: CommandSetUpdateRequest,
): Promise<CommandSetItem> {
  const { data, error, response } = await client.PUT("/api/v1/command-sets/{set_id}", {
    params: { path: { set_id: commandSetId } },
    body,
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Update command set failed (${response.status})`), response.status);
  }
  return data;
}

export async function compareConfigs(
  client: GaiApiClient,
  opts: {
    left: string;
    right: string;
    section?: string;
    kind?: ConfigVersionKind;
    leftVersionId?: number;
    rightVersionId?: number;
  },
): Promise<CompareConfigsData> {
  const { data, error, response } = await client.GET("/api/v1/compare", {
    params: {
      query: {
        left: opts.left,
        right: opts.right,
        section: opts.section || undefined,
        kind: opts.kind ?? "running",
        left_version_id: opts.leftVersionId,
        right_version_id: opts.rightVersionId,
      },
    },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Compare failed (${response.status})`), response.status);
  }
  return data;
}

export async function fetchBackupReports(
  client: GaiApiClient,
  opts: { limit?: number; days?: number } = {},
): Promise<BackupReportsData> {
  const { data, error, response } = await client.GET("/api/v1/backup-reports", {
    params: {
      query: {
        limit: opts.limit ?? 200,
        days: opts.days ?? 30,
      },
    },
  });
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Failed to load reports (${response.status})`), response.status);
  }
  return data;
}

export async function resolveDrift(
  client: GaiApiClient,
  versionId: number,
  body: DriftResolutionRequest,
): Promise<DriftResolutionSummary> {
  const { data, error, response } = await client.POST(
    "/api/v1/versions/{version_id}/drift-resolution",
    {
      params: { path: { version_id: versionId } },
      body,
    },
  );
  if (!response.ok || !data) {
    throw new BackupApiError(extractErrorDetail(error, `Drift resolution failed (${response.status})`), response.status);
  }
  return data;
}
