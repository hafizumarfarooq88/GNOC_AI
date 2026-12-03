import { Suspense, lazy, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertCircle,
  ArrowLeft,
  ArrowLeftRight,
  Clock,
  FolderGit2,
  GitCompare,
  History,
  Lock,
  Network,
  Play,
  RefreshCw,
  Search,
  Shield,
  Terminal,
} from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { ErrorState, LoadingState } from "@/components/StateViews";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { FlowCheckDialog } from "@/features/actions/FlowCheckDialog";
import { syncDeviceNow } from "@/features/actions/api";
import { fetchCommandSets, startBackupJob } from "@/features/backups/api";
import { BackupJobPanel } from "@/features/backups/BackupJobPanel";
import { fetchFcrList } from "@/features/fcrs/api";
import { formatFcrStatusLabel } from "@/features/fcrs/verdicts";
import { fetchDeviceDetail, fetchSnapshotDiff } from "./api";
import { DeviceShowOutputsPanel, DeviceVersionsPanel } from "./DeviceBackupPanels";
import {
  buildNetBoxSegments,
  formatDiffLineSummary,
  pickSnapshotOnOrBeforeDate,
} from "./timeMachine";

const LazyMonacoDiffViewer = lazy(() =>
  import("./MonacoDiffViewer").then((m) => ({ default: m.MonacoDiffViewer })),
);

export interface FirewallDetailPageProps {
  deviceId: number;
  targetType?: "device" | "manager";
  onBack: () => void;
  onSelectFcr: (fcrId: number) => void;
  onSelectRun?: (runId: string) => void;
  onCompareDevice?: (deviceName: string) => void;
}

export function FirewallDetailPage({
  deviceId,
  targetType = "device",
  onBack,
  onSelectFcr,
  onSelectRun,
  onCompareDevice,
}: FirewallDetailPageProps) {
  const { apiClient, me } = useAuth();
  const queryClient = useQueryClient();
  const perms = me?.permissions ?? [];
  const canSync = hasPermission(perms, "netbox.sync");
  const canFlowCheck = hasPermission(perms, "flow.check");
  const canRead = hasPermission(perms, "device.read");
  const canReadFcr = hasPermission(perms, "fcr.read");
  const canReviewFcr = hasPermission(perms, "fcr.review");
  const canBackup = hasPermission(perms, "device.backup");
  const canShow = hasPermission(perms, "device.show");

  const [backupSubTab, setBackupSubTab] = useState<"versions" | "show">("versions");
  const [activeJobRef, setActiveJobRef] = useState<string | null>(null);
  const [showCmdDialog, setShowCmdDialog] = useState(false);
  const [selectedCmdSetId, setSelectedCmdSetId] = useState("");
  const [backupBusy, setBackupBusy] = useState(false);

  const [pickMode, setPickMode] = useState<"snapshots" | "dates">("snapshots");
  const [fromSnapshotId, setFromSnapshotId] = useState<number | null>(null);
  const [toSnapshotId, setToSnapshotId] = useState<number | null>(null);
  const [fromDate, setFromDate] = useState("");
  const [toDate, setToDate] = useState("");
  const [syncing, setSyncing] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [showFlowCheck, setShowFlowCheck] = useState(false);

  const detailQuery = useQuery({
    queryKey: ["devices", "detail", targetType, deviceId],
    enabled: Boolean(apiClient) && canRead && deviceId > 0,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchDeviceDetail(apiClient, deviceId, targetType);
    },
  });

  const commandSetsQuery = useQuery({
    queryKey: ["backups", "command-sets"],
    enabled: Boolean(apiClient) && canRead && canShow,
    queryFn: async () => {
      if (!apiClient) return [];
      return fetchCommandSets(apiClient);
    },
  });

  const deviceName = detailQuery.data?.device.name ?? "";
  const recentFcrsQuery = useQuery({
    queryKey: ["fcrs", "by-device", deviceName],
    enabled: Boolean(apiClient) && canRead && canReadFcr && deviceName.length > 0 && targetType === "device",
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchFcrList(apiClient, {
        device: deviceName,
        sort: "received_at_desc",
        limit: 10,
      });
    },
  });

  const snapshots = useMemo(
    () => detailQuery.data?.snapshots ?? [],
    [detailQuery.data?.snapshots],
  );

  const selectedToId =
    toSnapshotId !== null && snapshots.some((s) => s.id === toSnapshotId)
      ? toSnapshotId
      : (snapshots[0]?.id ?? null);
  const selectedFromId =
    fromSnapshotId !== null && snapshots.some((s) => s.id === fromSnapshotId)
      ? fromSnapshotId
      : ((snapshots[1] ?? snapshots[0])?.id ?? null);
  const selectedToDate = toDate || (snapshots[0]?.taken_at.slice(0, 10) ?? "");
  const selectedFromDate = fromDate || ((snapshots[1] ?? snapshots[0])?.taken_at.slice(0, 10) ?? "");

  const datePickedFrom = useMemo(
    () => (pickMode === "dates" ? pickSnapshotOnOrBeforeDate(snapshots, selectedFromDate) : null),
    [pickMode, snapshots, selectedFromDate],
  );
  const datePickedTo = useMemo(
    () => (pickMode === "dates" ? pickSnapshotOnOrBeforeDate(snapshots, selectedToDate) : null),
    [pickMode, snapshots, selectedToDate],
  );

  const effectiveFromId = pickMode === "dates" ? (datePickedFrom?.id ?? null) : selectedFromId;
  const effectiveToId = pickMode === "dates" ? (datePickedTo?.id ?? null) : selectedToId;

  const diffQuery = useQuery({
    queryKey: ["devices", "diff", deviceId, effectiveFromId, effectiveToId],
    enabled:
      Boolean(apiClient) &&
      canRead &&
      deviceId > 0 &&
      effectiveFromId !== null &&
      effectiveToId !== null,
    retry: false,
    queryFn: async () => {
      if (!apiClient || effectiveFromId === null || effectiveToId === null) {
        throw new Error("Select two snapshots to compare");
      }
      return fetchSnapshotDiff(apiClient, deviceId, effectiveFromId, effectiveToId);
    },
  });

  const netboxRows = useMemo(() => {
    if (!detailQuery.data) return [];
    return buildNetBoxSegments(
      detailQuery.data.netbox ?? { available: false },
      detailQuery.data.device.name,
    );
  }, [detailQuery.data]);

  const diffSummary = useMemo(
    () => (diffQuery.data ? formatDiffLineSummary(diffQuery.data) : null),
    [diffQuery.data],
  );

  const handleSwap = () => {
    if (pickMode === "dates") {
      setFromDate(selectedToDate);
      setToDate(selectedFromDate);
    } else {
      setFromSnapshotId(selectedToId);
      setToSnapshotId(selectedFromId);
    }
  };

  const handleSyncNow = async () => {
    if (!apiClient) return;
    setActionError(null);
    setSyncing(true);
    try {
      const started = await syncDeviceNow(apiClient, deviceId);
      if (onSelectRun) {
        onSelectRun(started.run_id);
      } else {
        void detailQuery.refetch();
      }
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Could not start NetBox sync.",
      );
    } finally {
      setSyncing(false);
    }
  };

  if (!canRead) {
    return (
      <PageContainer>
        <ErrorState
          title="Permission denied"
          description="Your role requires device.read permission to view device details."
        />
      </PageContainer>
    );
  }

  if (detailQuery.isLoading) {
    return (
      <PageContainer>
        <LoadingState label="Loading device details..." />
      </PageContainer>
    );
  }

  if (detailQuery.isError || !detailQuery.data) {
    return (
      <PageContainer>
        <ErrorState
          title={`Unable to load device ${deviceId}`}
          description={
            detailQuery.error instanceof Error ? detailQuery.error.message : "Device not found"
          }
          onRetry={() => void detailQuery.refetch()}
        />
      </PageContainer>
    );
  }

  const { device, last_netbox_sync: lastSync } = detailQuery.data;
  const netbox = detailQuery.data.netbox ?? { available: false, interfaces: [], prefixes: [], error: null };
  const cmdSets = commandSetsQuery.data ?? [];
  const isFirewallOrSnapshots =
    device.platform.toLowerCase() === "asa" ||
    device.platform.toLowerCase() === "ftd" ||
    snapshots.length > 0;

  async function handleBackUpNow() {
    if (!apiClient) return;
    setBackupBusy(true);
    setActionError(null);
    try {
      const started = await startBackupJob(apiClient, {
        kind: "config",
        backup_kind: "running",
        ...(targetType === "manager"
          ? { device_names: [device.name] }
          : { device_ids: [device.id] }),
      });
      setActiveJobRef(started.workflow_id);
      void queryClient.invalidateQueries({ queryKey: ["devices", "versions", targetType, deviceId] });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to start backup");
    } finally {
      setBackupBusy(false);
    }
  }

  async function handleRunShowNow() {
    if (!apiClient || !selectedCmdSetId) return;
    setBackupBusy(true);
    setActionError(null);
    try {
      const started = await startBackupJob(apiClient, {
        kind: "show",
        command_set_id: Number(selectedCmdSetId),
        ...(targetType === "manager"
          ? { device_names: [device.name] }
          : { device_ids: [device.id] }),
      });
      setShowCmdDialog(false);
      setActiveJobRef(started.workflow_id);
      void queryClient.invalidateQueries({ queryKey: ["devices", "show-outputs", deviceId] });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to start show commands");
    } finally {
      setBackupBusy(false);
    }
  }

  return (
    <PageContainer>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Button type="button" variant="outline" size="sm" onClick={onBack}>
          <ArrowLeft className="mr-1.5 h-4 w-4" aria-hidden="true" />
          Back to Devices
        </Button>
        <div className="flex flex-wrap items-center gap-2">
          {canBackup ? (
            <Button
              type="button"
              size="sm"
              disabled={backupBusy || device.backup_enabled === false}
              onClick={() => void handleBackUpNow()}
            >
              <Play className="mr-1.5 h-4 w-4" aria-hidden="true" />
              Back up now
            </Button>
          ) : null}
          {canShow && targetType === "device" ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={backupBusy || cmdSets.length === 0 || device.backup_enabled === false}
              onClick={() => {
                const match =
                  cmdSets.find((c) => c.platform.toLowerCase() === device.platform.toLowerCase()) ??
                  cmdSets[0];
                setSelectedCmdSetId(match ? String(match.id) : "");
                setShowCmdDialog(true);
              }}
            >
              <Terminal className="mr-1.5 h-4 w-4" aria-hidden="true" />
              Run commands
            </Button>
          ) : null}
          {onCompareDevice ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => onCompareDevice(device.name)}
            >
              <GitCompare className="mr-1.5 h-4 w-4" aria-hidden="true" />
              Compare device
            </Button>
          ) : null}
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void detailQuery.refetch()}
          >
            <RefreshCw className="mr-1.5 h-4 w-4" aria-hidden="true" />
            Refresh
          </Button>
        </div>
      </div>

      {/* Device Header */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <Shield className="h-5 w-5 text-primary" aria-hidden="true" />
                <h1 className="text-2xl font-bold tracking-tight">{device.name}</h1>
                <span className="inline-flex items-center rounded-full border border-border bg-secondary px-2.5 py-0.5 font-mono text-xs font-semibold uppercase text-secondary-foreground">
                  {device.platform}
                </span>
                <StatusBadge status={device.enabled ? "enabled" : "disabled"} />
              </div>
              <CardDescription>
                {device.role ? `Role: ${device.role}` : "Managed network device"}
                {device.mgmt_host ? ` · Management IP: ${device.mgmt_host}` : ""}
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {!canBackup && !canShow ? (
            <div className="mb-3 flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-foreground">
              <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Running on-demand backups or show commands requires device.backup / device.show permission.</span>
            </div>
          ) : null}
          <dl className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2 lg:grid-cols-6">
            <div>
              <dt className="text-xs font-medium text-muted-foreground">Platform</dt>
              <dd className="font-mono font-semibold uppercase">{device.platform}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">Site</dt>
              <dd className="font-medium">{device.site || "—"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">Manager</dt>
              <dd className="font-medium">{device.manager_name || "Standalone / Direct"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">HA Mode</dt>
              <dd className="font-medium">{device.ha_mode || "—"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">Enabled</dt>
              <dd className="font-medium">{device.enabled ? "Yes" : "No"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">Last Collected (UTC)</dt>
              <dd className="font-mono text-xs">{device.last_collected_at ?? "Never"}</dd>
            </div>
          </dl>
        </CardContent>
      </Card>

      {/* NetBox Sync Status & Interfaces/DMZs */}
      {showFlowCheck && canFlowCheck ? (
        <FlowCheckDialog
          deviceId={deviceId}
          deviceName={device.name}
          onRunStarted={(runId) => {
            if (onSelectRun) onSelectRun(runId);
          }}
          onClose={() => setShowFlowCheck(false)}
        />
      ) : null}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-lg">
              <Clock className="h-5 w-5 text-primary" aria-hidden="true" />
              Last NetBox Sync
            </CardTitle>
            <CardDescription>Latest NetBox inventory and IPAM discovery sync.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {lastSync ? (
              <div className="space-y-2 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge status={lastSync.status} />
                  <span className="font-mono text-xs text-muted-foreground">
                    {lastSync.finished_at ?? lastSync.started_at}
                  </span>
                </div>
                <p className="text-foreground">{lastSync.summary || "Completed."}</p>
                {lastSync.run_id ? (
                  <a
                    href={`/runs/${lastSync.run_id}`}
                    onClick={(ev) => {
                      if (onSelectRun) {
                        ev.preventDefault();
                        onSelectRun(lastSync.run_id);
                      }
                    }}
                    className="inline-block text-xs font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                  >
                    Open sync run log
                  </a>
                ) : null}
              </div>
            ) : (
              <p className="text-sm text-muted-foreground">No NetBox sync runs recorded yet.</p>
            )}

            <div className="flex flex-wrap items-center gap-2 border-t pt-3">
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={!canSync || syncing}
                onClick={() => void handleSyncNow()}
              >
                <RefreshCw className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                {syncing ? "Starting sync..." : "Sync now"}
              </Button>
              {canFlowCheck ? (
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => setShowFlowCheck((v) => !v)}
                >
                  <Search className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                  {showFlowCheck ? "Hide flow check" : "Check one flow"}
                </Button>
              ) : null}
              {!canSync ? (
                <span className="text-xs text-muted-foreground">
                  Requires netbox.sync permission
                </span>
              ) : null}
            </div>
            {actionError ? (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-md border border-destructive bg-card p-2.5 text-xs text-foreground"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-destructive" aria-hidden="true" />
                <p>{actionError}</p>
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-lg">
              <Network className="h-5 w-5 text-primary" aria-hidden="true" />
              Interfaces &amp; DMZs (NetBox)
            </CardTitle>
            <CardDescription>
              Read-only interface segments, prefixes, VLANs, and IPAM classification with evidence.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {!netbox.available ? (
              <div
                role="status"
                className="flex items-start gap-2.5 rounded-md border border-border bg-muted/40 p-3 text-sm text-foreground"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
                <div>
                  <p className="font-semibold">NetBox is unreachable</p>
                  <p className="text-xs text-muted-foreground">
                    {netbox.error ||
                      "NetBox is currently unreachable. Interfaces, DMZs, and prefixes cannot be loaded right now."}
                  </p>
                </div>
              </div>
            ) : netboxRows.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No interfaces or prefixes recorded in NetBox for this firewall yet.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b text-xs uppercase text-muted-foreground">
                      <th scope="col" className="py-2 pr-3">Name</th>
                      <th scope="col" className="py-2 pr-3">Prefix</th>
                      <th scope="col" className="py-2 pr-3">Class &amp; Evidence</th>
                      <th scope="col" className="py-2">VLAN</th>
                    </tr>
                  </thead>
                  <tbody>
                    {netboxRows.map((row) => (
                      <tr key={row.key} className="border-b last:border-b-0 align-top">
                        <td className="py-2 pr-3 font-medium">{row.interfaceName}</td>
                        <td className="py-2 pr-3 font-mono text-xs">{row.prefix}</td>
                        <td className="py-2 pr-3">
                          {row.classification && row.evidence ? (
                            <div className="space-y-0.5">
                              <span className="block font-semibold text-foreground">
                                {row.classification}
                              </span>
                              <span className="block text-xs text-muted-foreground">
                                {row.evidence}
                              </span>
                            </div>
                          ) : (
                            <span className="text-xs text-muted-foreground">not classified</span>
                          )}
                        </td>
                        <td className="py-2 font-mono text-xs">{row.vlanLabel}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Recent FCRs for this firewall */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-lg">
            <FolderGit2 className="h-5 w-5 text-primary" aria-hidden="true" />
            Recent FCRs
          </CardTitle>
          <CardDescription>
            Firewall Change Requests involving {device.name}.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {recentFcrsQuery.isLoading ? (
            <p className="text-sm text-muted-foreground">Loading recent FCRs...</p>
          ) : recentFcrsQuery.isError ? (
            <p className="text-sm text-destructive">
              {recentFcrsQuery.error instanceof Error
                ? recentFcrsQuery.error.message
                : "Unable to load recent FCRs."}
            </p>
          ) : (recentFcrsQuery.data?.items ?? []).length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No FCRs recorded for this firewall yet.
            </p>
          ) : (
            <ul className="space-y-2">
              {(recentFcrsQuery.data?.items ?? []).map((fcr) => {
                const label = fcr.fcr_number || fcr.jira_key || `FCR-${fcr.id}`;
                return (
                  <li
                    key={fcr.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border p-3 text-sm"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <a
                        href={`/changes/${fcr.id}`}
                        onClick={(ev) => {
                          ev.preventDefault();
                          onSelectFcr(fcr.id);
                        }}
                        className="font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                      >
                        {label}
                      </a>
                      <StatusBadge status={formatFcrStatusLabel(fcr.status)} />
                      <span className="text-foreground">{fcr.summary || "(no summary)"}</span>
                    </div>
                    <span className="font-mono text-xs text-muted-foreground">
                      {fcr.received_at}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
        </CardContent>
      </Card>

      {/* Time Machine */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <CardTitle className="flex items-center gap-2 text-lg">
                <History className="h-5 w-5 text-primary" aria-hidden="true" />
                Configuration Time Machine
              </CardTitle>
              <CardDescription>
                Compare any two recorded snapshots or dates. Added GAI lines link directly to the FCR that made them.
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                variant={pickMode === "snapshots" ? "default" : "outline"}
                onClick={() => setPickMode("snapshots")}
              >
                Pick snapshots
              </Button>
              <Button
                type="button"
                size="sm"
                variant={pickMode === "dates" ? "default" : "outline"}
                onClick={() => setPickMode("dates")}
              >
                Pick dates
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={handleSwap}
                disabled={snapshots.length === 0}
              >
                <ArrowLeftRight className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                Swap from/to
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {snapshots.length === 0 && !isFirewallOrSnapshots ? (
            <p className="text-sm text-muted-foreground">
              Configuration Time Machine is used for firewall snapshots (ASA/FTD). Use Config Versions above for ongoing backup history.
            </p>
          ) : snapshots.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No configuration snapshots recorded for this firewall yet.
            </p>
          ) : (
            <>
              {pickMode === "snapshots" ? (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="space-y-1">
                    <Label htmlFor="tm-from-snapshot">From snapshot</Label>
                    <select
                      id="tm-from-snapshot"
                      className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                      value={selectedFromId ?? ""}
                      onChange={(e) => setFromSnapshotId(Number(e.target.value))}
                    >
                      {snapshots.map((s) => (
                        <option key={s.id} value={s.id}>
                          #{s.id} — {s.taken_at} ({s.source})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="tm-to-snapshot">To snapshot</Label>
                    <select
                      id="tm-to-snapshot"
                      className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                      value={selectedToId ?? ""}
                      onChange={(e) => setToSnapshotId(Number(e.target.value))}
                    >
                      {snapshots.map((s) => (
                        <option key={s.id} value={s.id}>
                          #{s.id} — {s.taken_at} ({s.source})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="space-y-1">
                    <Label htmlFor="tm-from-date">From date (UTC)</Label>
                    <Input
                      id="tm-from-date"
                      type="date"
                      value={selectedFromDate}
                      onChange={(e) => setFromDate(e.target.value)}
                    />
                    <p className="text-xs text-muted-foreground">
                      {datePickedFrom
                        ? `Picked snapshot #${datePickedFrom.id} (${datePickedFrom.taken_at})`
                        : `No snapshot taken on or before ${selectedFromDate || "selected date"}`}
                    </p>
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="tm-to-date">To date (UTC)</Label>
                    <Input
                      id="tm-to-date"
                      type="date"
                      value={selectedToDate}
                      onChange={(e) => setToDate(e.target.value)}
                    />
                    <p className="text-xs text-muted-foreground">
                      {datePickedTo
                        ? `Picked snapshot #${datePickedTo.id} (${datePickedTo.taken_at})`
                        : `No snapshot taken on or before ${selectedToDate || "selected date"}`}
                    </p>
                  </div>
                </div>
              )}

              {diffQuery.isLoading ? (
                <LoadingState label="Computing snapshot diff..." />
              ) : null}

              {diffQuery.isError ? (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-md border border-destructive bg-card p-3 text-sm text-foreground"
                >
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" aria-hidden="true" />
                  <div>
                    <p className="font-semibold">Unable to diff snapshots</p>
                    <p>
                      {diffQuery.error instanceof Error
                        ? diffQuery.error.message
                        : "Snapshot diff failed."}
                    </p>
                  </div>
                </div>
              ) : null}

              {diffQuery.data && diffSummary ? (
                <div className="space-y-4">
                  <div
                    data-testid="time-machine-diff-counts"
                    className="flex flex-wrap items-center gap-3 text-xs font-semibold"
                  >
                    <span className="rounded border bg-card px-2.5 py-1">
                      From #{diffQuery.data.from_snapshot.id} ({diffQuery.data.from_snapshot.taken_at})
                    </span>
                    <span className="rounded border bg-card px-2.5 py-1">
                      To #{diffQuery.data.to_snapshot.id} ({diffQuery.data.to_snapshot.taken_at})
                    </span>
                    <span className="rounded border bg-secondary px-2.5 py-1 text-secondary-foreground">
                      +{diffSummary.addedLines} added
                    </span>
                    <span className="rounded border bg-secondary px-2.5 py-1 text-secondary-foreground">
                      -{diffSummary.removedLines} removed
                    </span>
                  </div>

                  <Suspense fallback={<LoadingState label="Loading Monaco diff editor..." />}>
                    <LazyMonacoDiffViewer
                      title={`Snapshot #${diffQuery.data.from_snapshot.id} -> #${diffQuery.data.to_snapshot.id}`}
                      original={diffQuery.data.from_content ?? ""}
                      modified={diffQuery.data.to_content ?? ""}
                      language="cisco-asa"
                    />
                  </Suspense>

                  <div
                    data-testid="time-machine-changed-lines"
                    className="rounded-md border bg-card p-3 space-y-2"
                  >
                    <h3 className="text-sm font-semibold">Changed Lines &amp; FCR Attribution</h3>
                    {diffSummary.changedEntries.length === 0 ? (
                      <p className="text-xs text-muted-foreground">
                        No configuration differences between these snapshots.
                      </p>
                    ) : (
                      <ul className="space-y-1.5 text-xs font-mono">
                        {diffSummary.changedEntries.map((entry, idx) => (
                          <li
                            key={`${entry.kind}-${entry.lineNo ?? "rm"}-${idx}`}
                            className="flex flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5"
                          >
                            <span className="break-all">
                              <span className="font-bold">
                                {entry.kind === "added" ? `+${entry.lineNo ?? ""}` : "-"}
                              </span>{" "}
                              {entry.text}
                            </span>
                            {entry.attribution ? (
                              <span className="flex items-center gap-2 font-sans">
                                <span className="text-muted-foreground">
                                  {entry.attribution.reason}
                                </span>
                                <a
                                  href={`/changes/${entry.attribution.fcr_id}`}
                                  onClick={(ev) => {
                                    ev.preventDefault();
                                    onSelectFcr(entry.attribution!.fcr_id);
                                  }}
                                  className="font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                                >
                                  FCR {entry.attribution.fcr_number}
                                </a>
                              </span>
                            ) : entry.kind === "added" ? (
                              <span className="font-sans text-muted-foreground">
                                Manual / not linked
                              </span>
                            ) : null}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              ) : null}
            </>
          )}
        </CardContent>
      </Card>

      {activeJobRef ? (
        <BackupJobPanel jobRef={activeJobRef} onClose={() => setActiveJobRef(null)} />
      ) : null}

      {/* Config Versions & Show Outputs */}
      <div className="space-y-4">
        <div role="tablist" aria-label="Device backup artifacts" className="flex flex-wrap gap-2">
          <Button
            type="button"
            role="tab"
            aria-selected={backupSubTab === "versions"}
            size="sm"
            variant={backupSubTab === "versions" ? "default" : "outline"}
            onClick={() => setBackupSubTab("versions")}
          >
            Config versions
          </Button>
          {targetType === "device" ? (
            <Button
              type="button"
              role="tab"
              aria-selected={backupSubTab === "show"}
              size="sm"
              variant={backupSubTab === "show" ? "default" : "outline"}
              onClick={() => setBackupSubTab("show")}
            >
              Show outputs
            </Button>
          ) : null}
        </div>

        {backupSubTab === "versions" ? (
          <DeviceVersionsPanel
            deviceId={deviceId}
            deviceName={device.name}
            targetType={targetType}
            onSelectFcr={onSelectFcr}
            canReviewFcr={canReviewFcr}
          />
        ) : (
          <DeviceShowOutputsPanel deviceId={deviceId} deviceName={device.name} />
        )}
      </div>

      <Dialog open={showCmdDialog} onOpenChange={setShowCmdDialog}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Run show commands on {device.name}</DialogTitle>
            <DialogDescription>Choose a read-only command set to collect from this device.</DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="detail-cmd-set">Command set</Label>
            <select
              id="detail-cmd-set"
              className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
              value={selectedCmdSetId}
              onChange={(e) => setSelectedCmdSetId(e.target.value)}
            >
              {cmdSets.map((cs) => (
                <option key={cs.id} value={String(cs.id)}>
                  {cs.name} [{cs.platform.toUpperCase()}]
                </option>
              ))}
            </select>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setShowCmdDialog(false)}>
              Cancel
            </Button>
            <Button
              type="button"
              disabled={!selectedCmdSetId || backupBusy}
              onClick={() => void handleRunShowNow()}
            >
              Start show run
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </PageContainer>
  );
}

export const DeviceDetailPage = FirewallDetailPage;
