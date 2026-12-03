import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Lock, RefreshCw } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateViews";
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
import { fetchBackupReports, resolveDrift, type DriftReportItem } from "./api";
import { DevicesLayout } from "./DevicesLayout";

export interface ReportsPageProps {
  onNavigate?: (path: string) => void;
  onSelectDevice?: (deviceId: number, targetType?: "device" | "manager") => void;
  onSelectFcr?: (fcrId: number) => void;
  initialFocus?: "all" | "drift" | "changed" | "failures" | "never";
}

export function ReportsPage({
  onNavigate,
  onSelectDevice,
  onSelectFcr,
  initialFocus = "all",
}: ReportsPageProps) {
  const { apiClient, me } = useAuth();
  const queryClient = useQueryClient();
  const perms = me?.permissions ?? [];
  const canRead = hasPermission(perms, "device.read");
  const canResolve = hasPermission(perms, "fcr.review");

  const [focus, setFocus] = useState(initialFocus);
  const [resolvingItem, setResolvingItem] = useState<DriftReportItem | null>(null);
  const [resolutionType, setResolutionType] = useState<"linked_fcr" | "expected" | "reverted">("linked_fcr");
  const [fcrIdText, setFcrIdText] = useState("");
  const [revertedVersionText, setRevertedVersionText] = useState("");
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const reportsQuery = useQuery({
    queryKey: ["backups", "reports"],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchBackupReports(apiClient, { limit: 200, days: 30 });
    },
  });

  function openResolveDialog(item: DriftReportItem) {
    setResolvingItem(item);
    setResolutionType("linked_fcr");
    setFcrIdText("");
    setRevertedVersionText("");
    setReason("");
    setSubmitError(null);
  }

  const canConfirmResolve = (() => {
    if (!resolvingItem || submitting) return false;
    if (resolutionType === "expected") return reason.trim().length > 0;
    if (resolutionType === "linked_fcr") return Number(fcrIdText) > 0;
    // "reverted" needs the later version on the same device that undid the change (the API refuses
    // it otherwise): a positive whole number different from the drifted version.
    const revertedId = Number(revertedVersionText);
    return Number.isInteger(revertedId) && revertedId > 0 && revertedId !== resolvingItem.version_id;
  })();

  async function handleConfirmResolve() {
    if (!apiClient || !resolvingItem || !canConfirmResolve) return;
    setSubmitting(true);
    setSubmitError(null);
    try {
      await resolveDrift(apiClient, resolvingItem.version_id, {
        resolution: resolutionType,
        fcr_id: resolutionType === "linked_fcr" ? Number(fcrIdText) : undefined,
        reverted_by_version_id:
          resolutionType === "reverted" && revertedVersionText.trim()
            ? Number(revertedVersionText)
            : undefined,
        reason: reason.trim() || undefined,
      });
      setResolvingItem(null);
      await queryClient.invalidateQueries({ queryKey: ["backups", "reports"] });
      await queryClient.invalidateQueries({ queryKey: ["devices"] });
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : "Resolution failed");
    } finally {
      setSubmitting(false);
    }
  }

  const data = reportsQuery.data;
  const changedList = data?.changed_since_last_backup ?? [];
  const driftList = data?.unexpected_changes ?? [];
  const failuresList = data?.failures_24h ?? [];
  const neverList = data?.never_backed_up ?? [];

  return (
    <DevicesLayout
      activeTab="reports"
      title="Backup Reports & Drift"
      description="Inspect changed configs, resolve unexpected drift, investigate 24-hour backup failures, and audit unbacked devices."
      onNavigate={onNavigate}
      actions={
        <Button type="button" size="sm" variant="outline" onClick={() => void reportsQuery.refetch()}>
          <RefreshCw className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </Button>
      }
    >
      {reportsQuery.isLoading ? (
        <LoadingState label="Generating device backup reports..." />
      ) : reportsQuery.error || !data ? (
        <ErrorState
          title="Could not load reports"
          description={reportsQuery.error instanceof Error ? reportsQuery.error.message : "Unknown error"}
          onRetry={() => void reportsQuery.refetch()}
        />
      ) : (
        <div className="space-y-6">
          {!canResolve ? (
            <div
              role="status"
              className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-foreground"
            >
              <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Resolving drift requires fcr.review permission (engineer or above).</span>
            </div>
          ) : null}

          {/* Summary KPI strip */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Card>
              <CardHeader className="pb-2">
                <CardDescription>Unexpected changes (drift)</CardDescription>
                <CardTitle className="text-2xl">{data.unresolved_drift_count}</CardTitle>
              </CardHeader>
              <CardContent className="text-xs text-muted-foreground">
                {data.escalated_drift_count} escalated (unresolved for 7+ days)
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardDescription>Changed since last backup</CardDescription>
                <CardTitle className="text-2xl">{changedList.length}</CardTitle>
              </CardHeader>
              <CardContent className="text-xs text-muted-foreground">
                Within the last 30 days
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardDescription>Backup failures (24h)</CardDescription>
                <CardTitle className="text-2xl">{failuresList.length}</CardTitle>
              </CardHeader>
              <CardContent className="text-xs text-muted-foreground">
                Failed or skipped-busy devices
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardDescription>Never backed up</CardDescription>
                <CardTitle className="text-2xl">{neverList.length}</CardTitle>
              </CardHeader>
              <CardContent className="text-xs text-muted-foreground">
                Devices without recorded config versions
              </CardContent>
            </Card>
          </div>

          {/* Section filter buttons */}
          <div className="flex flex-wrap gap-1">
            {(
              [
                ["all", "All reports"],
                ["drift", "Unexpected changes (drift)"],
                ["changed", "Changed since last backup"],
                ["failures", "Backup failures (24h)"],
                ["never", "Devices never backed up"],
              ] as const
            ).map(([id, label]) => (
              <Button
                key={id}
                type="button"
                size="sm"
                variant={focus === id ? "default" : "outline"}
                onClick={() => setFocus(id)}
              >
                {label}
              </Button>
            ))}
          </div>

          {/* 1. Unexpected changes (drift) */}
          {focus === "all" || focus === "drift" ? (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-lg">
                  <AlertTriangle className="h-5 w-5 text-destructive" aria-hidden="true" />
                  Unexpected changes (drift)
                </CardTitle>
                <CardDescription>
                  Configuration changes without an approved FCR. Link an FCR, mark expected with a reason, or confirm reversion.
                </CardDescription>
              </CardHeader>
              <CardContent>
                {driftList.length === 0 ? (
                  <EmptyState
                    title="No unresolved drift"
                    description="Every detected configuration change has an explanation or linked FCR."
                  />
                ) : (
                  <div className="overflow-auto rounded-md border">
                    <table className="w-full text-left text-sm">
                      <thead className="bg-muted text-xs text-foreground">
                        <tr>
                          <th className="px-3 py-2 font-medium">Device</th>
                          <th className="px-3 py-2 font-medium">Platform</th>
                          <th className="px-3 py-2 font-medium">Changed lines</th>
                          <th className="px-3 py-2 font-medium">Detected</th>
                          <th className="px-3 py-2 font-medium">Status</th>
                          <th className="px-3 py-2 font-medium">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y">
                        {driftList.map((item) => (
                          <tr key={item.version_id}>
                            <td className="px-3 py-2 font-medium">
                              {item.device_id != null && onSelectDevice ? (
                                <button
                                  type="button"
                                  onClick={() => onSelectDevice(item.device_id as number, "device")}
                                  className="text-primary underline underline-offset-2 dark:text-sky-300"
                                >
                                  {item.device_name}
                                </button>
                              ) : (
                                item.device_name
                              )}
                            </td>
                            <td className="px-3 py-2 uppercase">{item.platform}</td>
                            <td className="px-3 py-2">{item.changed_lines}</td>
                            <td className="px-3 py-2 font-mono text-xs text-muted-foreground">
                              {item.collected_at.slice(0, 16).replace("T", " ")}
                            </td>
                            <td className="px-3 py-2">
                              <StatusBadge
                                status={
                                  item.resolution
                                    ? item.resolution.resolution
                                    : item.age_days >= 1
                                      ? "unresolved"
                                      : "drift"
                                }
                              />
                            </td>
                            <td className="px-3 py-2">
                              {item.resolution ? (
                                <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                                  <CheckCircle2 className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                                  Resolved by {item.resolution.resolved_by}
                                </span>
                              ) : canResolve ? (
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="outline"
                                  onClick={() => openResolveDialog(item)}
                                >
                                  Resolve drift
                                </Button>
                              ) : (
                                <span className="text-xs text-muted-foreground">FCR review needed</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </CardContent>
            </Card>
          ) : null}

          {/* 2. Changed since last backup */}
          {focus === "all" || focus === "changed" ? (
            <Card>
              <CardHeader>
                <CardTitle className="text-lg">Changed since last backup</CardTitle>
              </CardHeader>
              <CardContent>
                {changedList.length === 0 ? (
                  <p className="text-sm text-muted-foreground">No configuration changes recorded in this period.</p>
                ) : (
                  <div className="overflow-auto rounded-md border">
                    <table className="w-full text-left text-sm">
                      <thead className="bg-muted text-xs text-foreground">
                        <tr>
                          <th className="px-3 py-2 font-medium">Device</th>
                          <th className="px-3 py-2 font-medium">Kind</th>
                          <th className="px-3 py-2 font-medium">Changed lines</th>
                          <th className="px-3 py-2 font-medium">Linked FCRs</th>
                          <th className="px-3 py-2 font-medium">Collected</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y">
                        {changedList.map((c) => (
                          <tr key={c.version_id}>
                            <td className="px-3 py-2 font-medium">{c.device_name}</td>
                            <td className="px-3 py-2">{c.kind}</td>
                            <td className="px-3 py-2">{c.changed_lines}</td>
                            <td className="px-3 py-2">
                              {(c.matched_fcrs ?? []).length > 0
                                ? (c.matched_fcrs ?? []).map((f) => (
                                    <button
                                      key={f.fcr_id}
                                      type="button"
                                      onClick={() => onSelectFcr?.(f.fcr_id)}
                                      className="mr-2 text-primary underline dark:text-sky-300"
                                    >
                                      {f.fcr_number || `FCR-${f.fcr_id}`}
                                    </button>
                                  ))
                                : "None"}
                            </td>
                            <td className="px-3 py-2 font-mono text-xs text-muted-foreground">
                              {c.collected_at.slice(0, 16).replace("T", " ")}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </CardContent>
            </Card>
          ) : null}

          {/* 3. Failures in the last 24h */}
          {focus === "all" || focus === "failures" ? (
            <Card>
              <CardHeader>
                <CardTitle className="text-lg">Backup failures in the last 24 h</CardTitle>
              </CardHeader>
              <CardContent>
                {failuresList.length === 0 ? (
                  <p className="text-sm text-muted-foreground">No backup failures in the last 24 hours.</p>
                ) : (
                  <div className="overflow-auto rounded-md border">
                    <table className="w-full text-left text-sm">
                      <thead className="bg-muted text-xs text-foreground">
                        <tr>
                          <th className="px-3 py-2 font-medium">Job</th>
                          <th className="px-3 py-2 font-medium">Device</th>
                          <th className="px-3 py-2 font-medium">Status</th>
                          <th className="px-3 py-2 font-medium">Error</th>
                          <th className="px-3 py-2 font-medium">Finished</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y">
                        {failuresList.map((f) => (
                          <tr key={`${f.job_id}-${f.device_name}`}>
                            <td className="px-3 py-2 font-mono">Job #{f.job_id}</td>
                            <td className="px-3 py-2 font-medium">{f.device_name}</td>
                            <td className="px-3 py-2">
                              <StatusBadge status={f.status} />
                            </td>
                            <td className="px-3 py-2 text-muted-foreground">
                              {f.error_message || f.error_class || "—"}
                            </td>
                            <td className="px-3 py-2 font-mono text-xs text-muted-foreground">
                              {f.finished_at.slice(0, 16).replace("T", " ")}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </CardContent>
            </Card>
          ) : null}

          {/* 4. Never backed up */}
          {focus === "all" || focus === "never" ? (
            <Card>
              <CardHeader>
                <CardTitle className="text-lg">Devices never backed up</CardTitle>
              </CardHeader>
              <CardContent>
                {neverList.length === 0 ? (
                  <p className="text-sm text-muted-foreground">All active devices have at least one backup.</p>
                ) : (
                  <div className="overflow-auto rounded-md border">
                    <table className="w-full text-left text-sm">
                      <thead className="bg-muted text-xs text-foreground">
                        <tr>
                          <th className="px-3 py-2 font-medium">Device</th>
                          <th className="px-3 py-2 font-medium">Site</th>
                          <th className="px-3 py-2 font-medium">Platform</th>
                          <th className="px-3 py-2 font-medium">Status / Note</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y">
                        {neverList.map((d) => (
                          <tr key={`${d.target_type}:${d.id}`}>
                            <td className="px-3 py-2 font-medium">{d.name}</td>
                            <td className="px-3 py-2">{d.site || "—"}</td>
                            <td className="px-3 py-2 uppercase">{d.platform}</td>
                            <td className="px-3 py-2 text-muted-foreground">
                              {d.not_configured_reason || (d.backup_enabled ? "Pending first backup" : "Disabled")}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </CardContent>
            </Card>
          ) : null}
        </div>
      )}

      {/* Drift resolution modal */}
      <Dialog
        open={resolvingItem !== null}
        onOpenChange={(open) => {
          if (!open) setResolvingItem(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Resolve unexpected drift: {resolvingItem?.device_name}</DialogTitle>
            <DialogDescription>
              Drift resolutions are append-only and audited. Choose why this change happened.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-3 py-2">
            {submitError ? (
              <div role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                {submitError}
              </div>
            ) : null}

            <div className="space-y-1">
              <Label htmlFor="drift-res-type">Resolution type</Label>
              <select
                id="drift-res-type"
                aria-label="Resolution type"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={resolutionType}
                onChange={(e) => {
                  const v = e.target.value;
                  if (v === "expected" || v === "reverted" || v === "linked_fcr") {
                    setResolutionType(v);
                  }
                }}
              >
                <option value="linked_fcr">Linked to approved FCR</option>
                <option value="expected">Expected change (maintenance / pre-authorised)</option>
                <option value="reverted">Reverted on device</option>
              </select>
            </div>

            {resolutionType === "linked_fcr" ? (
              <div className="space-y-1">
                <Label htmlFor="drift-fcr-id">FCR numeric ID</Label>
                <Input
                  id="drift-fcr-id"
                  type="number"
                  min={1}
                  value={fcrIdText}
                  onChange={(e) => setFcrIdText(e.target.value)}
                  placeholder="e.g. 42"
                />
              </div>
            ) : null}

            {resolutionType === "reverted" ? (
              <div className="space-y-1">
                <Label htmlFor="drift-reverted-ver">Reverting version ID (the later version that undid the change)</Label>
                <Input
                  id="drift-reverted-ver"
                  type="number"
                  min={1}
                  value={revertedVersionText}
                  onChange={(e) => setRevertedVersionText(e.target.value)}
                  placeholder="Optional config version ID"
                />
              </div>
            ) : null}

            <div className="space-y-1">
              <Label htmlFor="drift-reason">
                Reason {resolutionType === "expected" ? "(required)" : "(optional)"}
              </Label>
              <Input
                id="drift-reason"
                aria-label="Reason"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Explain why this change occurred"
              />
            </div>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setResolvingItem(null)}>
              Cancel
            </Button>
            <Button
              type="button"
              disabled={!canConfirmResolve}
              onClick={() => void handleConfirmResolve()}
            >
              Confirm resolution
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </DevicesLayout>
  );
}
