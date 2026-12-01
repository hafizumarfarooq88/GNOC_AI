import { Suspense, lazy, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  AlertCircle,
  ArrowLeft,
  ArrowLeftRight,
  Clock,
  FolderGit2,
  History,
  Network,
  RefreshCw,
  Search,
  Shield,
} from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { ErrorState, LoadingState } from "@/components/StateViews";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { FlowCheckDialog } from "@/features/actions/FlowCheckDialog";
import { syncDeviceNow } from "@/features/actions/api";
import { fetchFcrList } from "@/features/fcrs/api";
import { formatFcrStatusLabel } from "@/features/fcrs/verdicts";
import { fetchDeviceDetail, fetchSnapshotDiff } from "./api";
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
  onBack: () => void;
  onSelectFcr: (fcrId: number) => void;
  onSelectRun?: (runId: string) => void;
}

export function FirewallDetailPage({
  deviceId,
  onBack,
  onSelectFcr,
  onSelectRun,
}: FirewallDetailPageProps) {
  const { apiClient, me } = useAuth();
  const canSync = hasPermission(me?.permissions ?? [], "netbox.sync");
  const canFlowCheck = hasPermission(me?.permissions ?? [], "flow.check");
  const canRead =
    hasPermission(me?.permissions ?? [], "device.read") &&
    hasPermission(me?.permissions ?? [], "fcr.read");

  const [pickMode, setPickMode] = useState<"snapshots" | "dates">("snapshots");
  const [fromSnapshotId, setFromSnapshotId] = useState<number | null>(null);
  const [toSnapshotId, setToSnapshotId] = useState<number | null>(null);
  const [fromDate, setFromDate] = useState("");
  const [toDate, setToDate] = useState("");
  const [syncing, setSyncing] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [showFlowCheck, setShowFlowCheck] = useState(false);

  const detailQuery = useQuery({
    queryKey: ["devices", "detail", deviceId],
    enabled: Boolean(apiClient) && canRead && deviceId > 0,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchDeviceDetail(apiClient, deviceId);
    },
  });

  const deviceName = detailQuery.data?.device.name ?? "";
  const recentFcrsQuery = useQuery({
    queryKey: ["fcrs", "by-device", deviceName],
    enabled: Boolean(apiClient) && canRead && deviceName.length > 0,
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
          description="Your role requires device.read and fcr.read permissions to view firewall details."
        />
      </PageContainer>
    );
  }

  if (detailQuery.isLoading) {
    return (
      <PageContainer>
        <LoadingState label="Loading firewall details..." />
      </PageContainer>
    );
  }

  if (detailQuery.isError || !detailQuery.data) {
    return (
      <PageContainer>
        <ErrorState
          title={`Unable to load firewall ${deviceId}`}
          description={
            detailQuery.error instanceof Error ? detailQuery.error.message : "Firewall not found"
          }
          onRetry={() => void detailQuery.refetch()}
        />
      </PageContainer>
    );
  }

  const { device, last_netbox_sync: lastSync } = detailQuery.data;
  const netbox = detailQuery.data.netbox ?? { available: false, interfaces: [], prefixes: [], error: null };

  return (
    <PageContainer>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Button type="button" variant="outline" size="sm" onClick={onBack}>
          <ArrowLeft className="mr-1.5 h-4 w-4" aria-hidden="true" />
          Back to Firewalls
        </Button>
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

      {/* Firewall Header */}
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
                {device.role ? `Role: ${device.role}` : "Managed firewall"}
                {device.mgmt_host ? ` · Management IP: ${device.mgmt_host}` : ""}
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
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
          {snapshots.length === 0 ? (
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
    </PageContainer>
  );
}
