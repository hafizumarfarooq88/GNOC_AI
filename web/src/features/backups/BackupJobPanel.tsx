import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, Download, Lock, RotateCcw, Terminal, X } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { ErrorState, LoadingState } from "@/components/StateViews";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  mergeDeduplicatedLines,
  streamRunEventsWithReconnect,
  type RunLineEvent,
  type RunStreamState,
} from "@/features/runs/api";
import {
  cancelBackupJob,
  downloadJobZip,
  fetchBackupJobDetail,
  startBackupJob,
} from "./api";

const TERMINAL_JOB_STATUSES = new Set([
  "ok",
  "succeeded",
  "failed",
  "partial",
  "cancelled",
  "canceled",
]);

export interface BackupJobPanelProps {
  jobRef: string;
  onOpenJob?: (jobRef: string) => void;
  onClose?: () => void;
}

export function BackupJobPanel({ jobRef, onOpenJob, onClose }: BackupJobPanelProps) {
  const { apiClient, me } = useAuth();
  const queryClient = useQueryClient();
  const perms = me?.permissions ?? [];
  const canBackup = hasPermission(perms, "device.backup");
  const canShow = hasPermission(perms, "device.show");

  const [streamData, setStreamData] = useState<{
    runId: string;
    lines: RunLineEvent[];
    state: RunStreamState;
  }>({ runId: "", lines: [], state: "connecting" });
  const [busyAction, setBusyAction] = useState<"cancel" | "retry" | "zip" | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const jobQuery = useQuery({
    queryKey: ["backups", "detail", jobRef],
    enabled: Boolean(apiClient) && jobRef.trim().length > 0,
    refetchInterval: (query) => {
      const status = query.state.data?.job.status;
      return status && !TERMINAL_JOB_STATUSES.has(status) ? 2500 : false;
    },
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchBackupJobDetail(apiClient, jobRef);
    },
  });

  const detail = jobQuery.data;
  const job = detail?.job;
  const runId = job?.run_id ?? "";
  const lines = streamData.runId === runId ? streamData.lines : [];
  const streamState = streamData.runId === runId ? streamData.state : "connecting";

  useEffect(() => {
    if (!apiClient || !runId) return;
    const ctrl = new AbortController();
    void streamRunEventsWithReconnect(
      apiClient,
      runId,
      {
        onStatusChange: (next) =>
          setStreamData((prev) => ({
            runId,
            lines: prev.runId === runId ? prev.lines : [],
            state: next,
          })),
        onLines: (batch) => {
          setStreamData((prev) => ({
            runId,
            lines: mergeDeduplicatedLines(prev.runId === runId ? prev.lines : [], batch),
            state: prev.runId === runId ? prev.state : "streaming",
          }));
        },
        onResult: () => {
          void queryClient.invalidateQueries({ queryKey: ["backups", "detail", jobRef] });
          void queryClient.invalidateQueries({ queryKey: ["devices"] });
        },
      },
      ctrl.signal,
    );
    return () => ctrl.abort();
  }, [apiClient, jobRef, queryClient, runId]);

  if (jobQuery.isLoading) {
    return <LoadingState label={`Loading backup job ${jobRef}...`} />;
  }
  if (jobQuery.error || !detail || !job) {
    return (
      <ErrorState
        title={`Could not load job ${jobRef}`}
        description={jobQuery.error instanceof Error ? jobQuery.error.message : "Job not found."}
        onRetry={() => void jobQuery.refetch()}
      />
    );
  }

  const devices = detail.devices ?? [];
  const succeededCount = devices.filter(
    (d) => d.status === "stored" || d.status === "unchanged" || d.status === "ok",
  ).length;
  const failedCount = devices.filter((d) => d.status === "failed").length;
  const retryableDevices = devices.filter(
    (d) => d.status === "failed" || d.status === "skipped_busy",
  );
  const canRetryThisKind = job.kind === "show" ? canShow : canBackup;
  const isActive = !TERMINAL_JOB_STATUSES.has(job.status);
  const totalCount = Math.max(job.requested_device_count, devices.length);
  const finishedDevices = devices.filter((d) => d.finished_at != null || TERMINAL_JOB_STATUSES.has(d.status)).length;
  const pct =
    totalCount > 0 ? Math.min(100, Math.round((finishedDevices / totalCount) * 100)) : isActive ? 0 : 100;

  async function handleCancel() {
    if (!apiClient || !job) return;
    setBusyAction("cancel");
    setActionError(null);
    try {
      await cancelBackupJob(apiClient, String(job.id));
      await queryClient.invalidateQueries({ queryKey: ["backups", "detail", jobRef] });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Cancel failed");
    } finally {
      setBusyAction(null);
    }
  }

  async function handleRetryFailed() {
    if (!apiClient || !job || retryableDevices.length === 0) return;
    setBusyAction("retry");
    setActionError(null);
    try {
      const started = await startBackupJob(apiClient, {
        kind: job.kind,
        backup_kind: "running",
        command_set_id: job.command_set_id ?? undefined,
        device_names: retryableDevices.map((d) => d.device_name),
      });
      await queryClient.invalidateQueries({ queryKey: ["backups", "list"] });
      onOpenJob?.(started.workflow_id);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Retry failed");
    } finally {
      setBusyAction(null);
    }
  }

  async function handleDownloadZip() {
    if (!apiClient || !job) return;
    setBusyAction("zip");
    setActionError(null);
    try {
      await downloadJobZip(apiClient, String(job.id));
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Download failed");
    } finally {
      setBusyAction(null);
    }
  }

  return (
    <Card data-testid="backup-job-panel">
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle className="text-lg font-mono">Job #{job.id}</CardTitle>
              <StatusBadge status={job.status} />
              <span className="rounded bg-muted px-2 py-0.5 text-xs font-medium text-foreground">
                {job.kind === "show" ? "Show commands" : "Config backup"}
              </span>
              <span className="rounded border px-2 py-0.5 text-xs text-muted-foreground">
                {job.trigger}
              </span>
            </div>
            <CardDescription className="mt-1">
              Requested by {job.actor} · {succeededCount}/{totalCount} succeeded
              {failedCount > 0 ? ` · ${failedCount} failed` : ""}
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {isActive && canRetryThisKind ? (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => void handleCancel()}
                disabled={busyAction !== null}
              >
                <Ban className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                Cancel job
              </Button>
            ) : null}
            {!isActive && retryableDevices.length > 0 && canRetryThisKind ? (
              <Button
                type="button"
                size="sm"
                variant="default"
                onClick={() => void handleRetryFailed()}
                disabled={busyAction !== null}
              >
                <RotateCcw className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                Retry failed devices ({retryableDevices.length})
              </Button>
            ) : null}
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => void handleDownloadZip()}
              disabled={busyAction !== null || succeededCount === 0}
            >
              <Download className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              Download ZIP
            </Button>
            {onClose ? (
              <Button type="button" size="sm" variant="ghost" onClick={onClose} aria-label="Close job panel">
                <X className="h-4 w-4" aria-hidden="true" />
              </Button>
            ) : null}
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {!canRetryThisKind ? (
          <div className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-foreground">
            <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>
              Read-only view — cancelling or retrying requires{" "}
              {job.kind === "show" ? "device.show" : "device.backup"} permission.
            </span>
          </div>
        ) : null}

        {actionError ? (
          <div role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
            {actionError}
          </div>
        ) : null}

        <div className="space-y-1">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>Progress: {pct}%</span>
            {runId ? <span>SSE stream: {streamState}</span> : null}
          </div>
          <div
            role="progressbar"
            aria-valuenow={pct}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label="Backup job progress"
            className="h-2 w-full overflow-hidden rounded-full bg-muted"
          >
            <div className="h-full bg-primary transition-all" style={{ width: `${pct}%` }} />
          </div>
        </div>

        <div className="max-h-64 overflow-auto rounded-md border">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-muted text-foreground">
              <tr>
                <th className="px-3 py-2 font-medium">Device</th>
                <th className="px-3 py-2 font-medium">Platform</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">Version</th>
                <th className="px-3 py-2 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {devices.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-4 text-center text-muted-foreground">
                    Waiting for per-device results...
                  </td>
                </tr>
              ) : (
                devices.map((dev) => (
                  <tr key={dev.id}>
                    <td className="px-3 py-2 font-mono font-medium">{dev.device_name}</td>
                    <td className="px-3 py-2 uppercase">{dev.platform || "—"}</td>
                    <td className="px-3 py-2">
                      <StatusBadge status={dev.status} />
                    </td>
                    <td className="px-3 py-2 font-mono">
                      {dev.version_id ? `v#${dev.version_id}` : "—"}
                    </td>
                    <td className="px-3 py-2 text-muted-foreground">
                      {dev.error_message || dev.error_class || "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {runId ? (
          <div className="rounded-md border bg-muted/30">
            <div className="flex items-center justify-between border-b px-3 py-1.5 text-xs font-medium text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
                Live worker output ({lines.length} lines)
              </span>
              <span className="font-mono">{runId.slice(0, 8)}</span>
            </div>
            <div className="max-h-44 overflow-auto p-3 font-mono text-xs text-foreground" aria-live="polite">
              {lines.length === 0 ? (
                <p className="text-muted-foreground">Listening for live progress events...</p>
              ) : (
                lines.map((line) => (
                  <div key={`${line.seq}-${line.text}`} className="whitespace-pre-wrap leading-5">
                    <span className="mr-2 text-muted-foreground">{String(line.seq).padStart(3, "0")}</span>
                    <span>{line.text}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
