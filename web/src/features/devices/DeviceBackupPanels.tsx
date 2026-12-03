import { Suspense, lazy, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Calendar, Download, GitCompare, Terminal } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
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
import {
  downloadConfigVersion,
  downloadShowOutput,
  fetchCommandSets,
  fetchDeviceShowOutputs,
  fetchDeviceVersionDiff,
  fetchDeviceVersions,
  fetchShowOutputDiff,
  fetchShowOutputText,
  resolveDrift,
  type ConfigVersionItem,
} from "@/features/backups/api";
import {
  applyIgnoreMaskedValues,
  buildHeatStripDays,
  filterConfigBySection,
  isVersionChanged,
  listSectionsInConfig,
  type HeatStripTone,
} from "@/features/backups/utils";

const LazyMonacoDiffViewer = lazy(() =>
  import("./MonacoDiffViewer").then((m) => ({ default: m.MonacoDiffViewer })),
);

function heatCellClass(tone: HeatStripTone): string {
  switch (tone) {
    case "drift":
      return "border-destructive bg-destructive/75 text-destructive-foreground";
    case "changed":
      return "border-primary bg-primary text-primary-foreground";
    case "unchanged":
      return "border-border bg-secondary text-secondary-foreground";
    default:
      return "border-border bg-muted/40 text-muted-foreground";
  }
}

export interface DeviceVersionsPanelProps {
  deviceId: number;
  deviceName: string;
  targetType: "device" | "manager";
  onSelectFcr: (fcrId: number) => void;
  canReviewFcr: boolean;
}

export function DeviceVersionsPanel({
  deviceId,
  deviceName,
  targetType,
  onSelectFcr,
  canReviewFcr,
}: DeviceVersionsPanelProps) {
  const { apiClient } = useAuth();
  const queryClient = useQueryClient();

  const [fromId, setFromId] = useState<number | null>(null);
  const [toId, setToId] = useState<number | null>(null);
  const [sectionFilter, setSectionFilter] = useState("");
  const [sideBySide, setSideBySide] = useState(true);
  const [ignoreMasked, setIgnoreMasked] = useState(false);

  const [resolvingVersion, setResolvingVersion] = useState<ConfigVersionItem | null>(null);
  const [resolutionType, setResolutionType] = useState<"linked_fcr" | "expected" | "reverted">("linked_fcr");
  const [fcrIdText, setFcrIdText] = useState("");
  const [reason, setReason] = useState("");
  const [resolvingBusy, setResolvingBusy] = useState(false);

  const versionsQuery = useQuery({
    queryKey: ["devices", "versions", targetType, deviceId],
    enabled: Boolean(apiClient) && deviceId > 0,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchDeviceVersions(apiClient, deviceId, { targetType, limit: 60 });
    },
  });

  const versions = useMemo(() => versionsQuery.data?.items ?? [], [versionsQuery.data?.items]);
  const heatDays = useMemo(() => buildHeatStripDays(versions, 30), [versions]);

  const effectiveToId = toId ?? versions[0]?.id ?? null;
  const effectiveFromId = fromId ?? versions[1]?.id ?? versions[0]?.id ?? null;

  const diffQuery = useQuery({
    queryKey: ["devices", "version-diff", targetType, deviceId, effectiveFromId, effectiveToId],
    enabled: Boolean(apiClient) && deviceId > 0 && effectiveFromId !== null && effectiveToId !== null,
    queryFn: async () => {
      if (!apiClient || effectiveFromId === null || effectiveToId === null) {
        throw new Error("Pick two versions");
      }
      return fetchDeviceVersionDiff(apiClient, deviceId, {
        fromId: effectiveFromId,
        toId: effectiveToId,
        source: "versions",
        targetType,
      });
    },
  });

  const availableSections = useMemo(() => {
    const combined = `${diffQuery.data?.from_content ?? ""}\n${diffQuery.data?.to_content ?? ""}`;
    return listSectionsInConfig(combined);
  }, [diffQuery.data?.from_content, diffQuery.data?.to_content]);

  const preparedDiff = useMemo(() => {
    const rawOrig = diffQuery.data?.from_content ?? "";
    const rawMod = diffQuery.data?.to_content ?? "";
    const sectionedOrig = sectionFilter ? filterConfigBySection(rawOrig, sectionFilter) : rawOrig;
    const sectionedMod = sectionFilter ? filterConfigBySection(rawMod, sectionFilter) : rawMod;
    if (!ignoreMasked) {
      return { original: sectionedOrig, modified: sectionedMod, maskedLinesIgnored: 0 };
    }
    return applyIgnoreMaskedValues(sectionedOrig, sectionedMod);
  }, [diffQuery.data?.from_content, diffQuery.data?.to_content, ignoreMasked, sectionFilter]);

  async function handleResolveDriftSubmit() {
    if (!apiClient || !resolvingVersion) return;
    setResolvingBusy(true);
    try {
      await resolveDrift(apiClient, resolvingVersion.id, {
        resolution: resolutionType,
        fcr_id: resolutionType === "linked_fcr" ? Number(fcrIdText) : undefined,
        reason: reason.trim() || undefined,
      });
      setResolvingVersion(null);
      await queryClient.invalidateQueries({ queryKey: ["devices", "versions", targetType, deviceId] });
      await queryClient.invalidateQueries({ queryKey: ["backups", "reports"] });
    } finally {
      setResolvingBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-lg">
              <Calendar className="h-5 w-5 text-primary" aria-hidden="true" />
              Configuration Versions &amp; 30-day backup timeline
            </CardTitle>
            <CardDescription>
              Inspect collected configuration versions, linked FCRs, drift status, and compare any two versions.
            </CardDescription>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-5">
        {versionsQuery.isLoading ? (
          <LoadingState label="Loading version timeline..." />
        ) : versionsQuery.error ? (
          <ErrorState
            title="Could not load config versions"
            description={versionsQuery.error instanceof Error ? versionsQuery.error.message : "Unknown error"}
            onRetry={() => void versionsQuery.refetch()}
          />
        ) : versions.length === 0 ? (
          <EmptyState
            title="No backed-up config versions yet"
            description="Run Back up now to capture the first configuration baseline for this device."
          />
        ) : (
          <>
            {/* 30-day Heat Strip */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between text-xs text-muted-foreground">
                <span>30-day backup timeline (oldest left -&gt; today right)</span>
                <span>Click a day with backups to inspect its latest version</span>
              </div>
              <div className="flex flex-wrap gap-1" role="group" aria-label="30-day backup heat strip">
                {heatDays.map((day) => (
                  <button
                    key={day.dateKey}
                    type="button"
                    disabled={day.latestVersionId === null}
                    onClick={() => {
                      if (day.latestVersionId !== null) setToId(day.latestVersionId);
                    }}
                    aria-label={`${day.dateKey}: ${day.count} backup(s), ${day.changedCount} changed, ${day.driftCount} drift`}
                    title={`${day.dateKey}: ${day.count} backup(s), ${day.changedCount} changed`}
                    className={`h-6 w-6 rounded border text-[10px] font-mono transition-opacity disabled:cursor-default disabled:opacity-50 ${heatCellClass(day.tone)}`}
                  >
                    {day.count > 0 ? day.count : ""}
                  </button>
                ))}
              </div>
            </div>

            {/* Version Table */}
            <div className="max-h-72 overflow-auto rounded-md border">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-muted text-foreground">
                  <tr>
                    <th className="px-3 py-2 font-medium">Version</th>
                    <th className="px-3 py-2 font-medium">Collected (UTC)</th>
                    <th className="px-3 py-2 font-medium">Kind</th>
                    <th className="px-3 py-2 font-medium">Change / Drift</th>
                    <th className="px-3 py-2 font-medium">Linked FCRs</th>
                    <th className="px-3 py-2 font-medium">Compare / Download</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {versions.map((v) => {
                    const changed = isVersionChanged(v);
                    return (
                    <tr key={v.id} className="hover:bg-accent/40">
                      <td className="px-3 py-2 font-mono font-semibold">v#{v.id}</td>
                      <td className="px-3 py-2 font-mono text-muted-foreground">
                        {v.collected_at.slice(0, 19).replace("T", " ")}
                      </td>
                      <td className="px-3 py-2 uppercase">{v.kind}</td>
                      <td className="px-3 py-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {v.drift && !v.drift_resolution ? (
                            <StatusBadge status="drift" />
                          ) : v.drift_resolution ? (
                            <StatusBadge status={v.drift_resolution.resolution} />
                          ) : changed ? (
                            <StatusBadge status="stored" />
                          ) : (
                            <StatusBadge status="unchanged" />
                          )}
                          {changed ? (
                            <span className="text-muted-foreground">{v.changed_lines} line(s)</span>
                          ) : null}
                        </div>
                      </td>
                      <td className="px-3 py-2">
                        {(v.matched_fcrs ?? []).length > 0 ? (
                          <div className="flex flex-wrap gap-1.5">
                            {(v.matched_fcrs ?? []).map((fcr) => (
                              <a
                                key={fcr.fcr_id}
                                href={`/changes/${fcr.fcr_id}`}
                                onClick={(ev) => {
                                  ev.preventDefault();
                                  onSelectFcr(fcr.fcr_id);
                                }}
                                className="font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                              >
                                FCR {fcr.fcr_number || fcr.fcr_id}
                              </a>
                            ))}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button
                            type="button"
                            size="sm"
                            variant={effectiveFromId === v.id ? "default" : "outline"}
                            className="h-7 px-2 text-xs"
                            onClick={() => setFromId(v.id)}
                          >
                            From
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant={effectiveToId === v.id ? "default" : "outline"}
                            className="h-7 px-2 text-xs"
                            onClick={() => setToId(v.id)}
                          >
                            To
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-xs"
                            onClick={() => {
                              if (!apiClient) return;
                              void downloadConfigVersion(
                                apiClient,
                                v.id,
                                `${deviceName}-v${v.id}-${v.kind}.cfg`,
                              );
                            }}
                          >
                            <Download className="mr-1 h-3 w-3" aria-hidden="true" />
                            Download
                          </Button>
                          {v.drift && !v.drift_resolution && canReviewFcr ? (
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              className="h-7 px-2 text-xs"
                              onClick={() => {
                                setResolvingVersion(v);
                                setResolutionType("linked_fcr");
                                setFcrIdText("");
                                setReason("");
                              }}
                            >
                              Resolve drift
                            </Button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Version Diff Viewer */}
            <div className="space-y-3 rounded-md border p-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Label htmlFor="ver-section-filter" className="text-xs">
                    Section filter
                  </Label>
                  <select
                    id="ver-section-filter"
                    aria-label="Filter diff by section"
                    className="h-8 rounded-md border border-input bg-background px-2 text-xs"
                    value={sectionFilter}
                    onChange={(e) => setSectionFilter(e.target.value)}
                  >
                    <option value="">Entire configuration</option>
                    {availableSections.map((sec) => (
                      <option key={sec} value={sec}>
                        {sec}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <div className="flex items-center gap-1">
                    <Button
                      type="button"
                      size="sm"
                      variant={sideBySide ? "default" : "outline"}
                      onClick={() => setSideBySide(true)}
                    >
                      Side by side
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant={!sideBySide ? "default" : "outline"}
                      onClick={() => setSideBySide(false)}
                    >
                      Inline
                    </Button>
                  </div>

                  <label className="flex cursor-pointer items-center gap-1.5 text-xs">
                    <input
                      type="checkbox"
                      checked={ignoreMasked}
                      onChange={(e) => setIgnoreMasked(e.target.checked)}
                    />
                    <span>Ignore masked values</span>
                  </label>
                </div>
              </div>

              {ignoreMasked ? (
                <p className="text-xs text-muted-foreground">
                  Ignoring masked hash-only lines ({preparedDiff.maskedLinesIgnored} line(s) normalised)
                </p>
              ) : null}

              {diffQuery.isLoading ? (
                <LoadingState label="Computing version comparison..." />
              ) : diffQuery.error ? (
                <ErrorState
                  title="Version diff failed"
                  description={diffQuery.error instanceof Error ? diffQuery.error.message : "Error"}
                />
              ) : diffQuery.data ? (
                <Suspense fallback={<LoadingState label="Loading diff editor..." />}>
                  <LazyMonacoDiffViewer
                    title={`Version #${effectiveFromId ?? ""} -> #${effectiveToId ?? ""}`}
                    original={preparedDiff.original}
                    modified={preparedDiff.modified}
                    renderSideBySide={sideBySide}
                    heightClass="h-[400px]"
                  />
                </Suspense>
              ) : null}
            </div>
          </>
        )}
      </CardContent>

      <Dialog
        open={resolvingVersion !== null}
        onOpenChange={(open) => {
          if (!open) setResolvingVersion(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Resolve drift on version #{resolvingVersion?.id}</DialogTitle>
            <DialogDescription>Record the FCR or operational reason for this config change.</DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <div className="space-y-1">
              <Label htmlFor="dev-drift-type">Resolution type</Label>
              <select
                id="dev-drift-type"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={resolutionType}
                onChange={(e) => {
                  const v = e.target.value;
                  if (v === "expected" || v === "reverted" || v === "linked_fcr") setResolutionType(v);
                }}
              >
                <option value="linked_fcr">Linked FCR</option>
                <option value="expected">Expected (reason required)</option>
                <option value="reverted">Reverted</option>
              </select>
            </div>
            {resolutionType === "linked_fcr" ? (
              <div className="space-y-1">
                <Label htmlFor="dev-drift-fcr">FCR ID</Label>
                <Input
                  id="dev-drift-fcr"
                  type="number"
                  value={fcrIdText}
                  onChange={(e) => setFcrIdText(e.target.value)}
                />
              </div>
            ) : null}
            <div className="space-y-1">
              <Label htmlFor="dev-drift-reason">Reason</Label>
              <Input
                id="dev-drift-reason"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setResolvingVersion(null)}>
              Cancel
            </Button>
            <Button
              type="button"
              disabled={
                resolvingBusy ||
                (resolutionType === "expected" && !reason.trim()) ||
                (resolutionType === "linked_fcr" && !(Number(fcrIdText) > 0))
              }
              onClick={() => void handleResolveDriftSubmit()}
            >
              Confirm resolution
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

export interface DeviceShowOutputsPanelProps {
  deviceId: number;
  deviceName: string;
}

export function DeviceShowOutputsPanel({ deviceId, deviceName }: DeviceShowOutputsPanelProps) {
  const { apiClient } = useAuth();
  const [commandSetFilter, setCommandSetFilter] = useState<string>("");
  const [fromOutputId, setFromOutputId] = useState<number | null>(null);
  const [toOutputId, setToOutputId] = useState<number | null>(null);
  const [sideBySide, setSideBySide] = useState(true);
  const [ignoreMasked, setIgnoreMasked] = useState(false);

  const commandSetsQuery = useQuery({
    queryKey: ["backups", "command-sets"],
    enabled: Boolean(apiClient),
    queryFn: async () => {
      if (!apiClient) return [];
      return fetchCommandSets(apiClient);
    },
  });

  const outputsQuery = useQuery({
    queryKey: ["devices", "show-outputs", deviceId, commandSetFilter],
    enabled: Boolean(apiClient) && deviceId > 0,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchDeviceShowOutputs(apiClient, deviceId, {
        commandSetId: commandSetFilter ? Number(commandSetFilter) : undefined,
        limit: 60,
      });
    },
  });

  const outputs = useMemo(() => outputsQuery.data?.items ?? [], [outputsQuery.data?.items]);
  const latestOutputId = outputs[0]?.id ?? null;
  const effectiveToOutputId = toOutputId ?? outputs[0]?.id ?? null;
  const effectiveFromOutputId = fromOutputId ?? outputs[1]?.id ?? outputs[0]?.id ?? null;

  const latestTextQuery = useQuery({
    queryKey: ["devices", "show-output-text", latestOutputId],
    enabled: Boolean(apiClient) && latestOutputId !== null,
    queryFn: async () => {
      if (!apiClient || latestOutputId === null) return "";
      return fetchShowOutputText(apiClient, latestOutputId);
    },
  });

  const diffQuery = useQuery({
    queryKey: ["devices", "show-output-diff", deviceId, effectiveFromOutputId, effectiveToOutputId],
    enabled:
      Boolean(apiClient) &&
      deviceId > 0 &&
      effectiveFromOutputId !== null &&
      effectiveToOutputId !== null,
    queryFn: async () => {
      if (!apiClient || effectiveFromOutputId === null || effectiveToOutputId === null) {
        throw new Error("Pick two outputs");
      }
      return fetchShowOutputDiff(apiClient, deviceId, effectiveFromOutputId, effectiveToOutputId);
    },
  });

  const preparedShowDiff = useMemo(() => {
    const rawOrig = diffQuery.data?.from_content ?? "";
    const rawMod = diffQuery.data?.to_content ?? "";
    return ignoreMasked
      ? applyIgnoreMaskedValues(rawOrig, rawMod)
      : { original: rawOrig, modified: rawMod, maskedLinesIgnored: 0 };
  }, [diffQuery.data?.from_content, diffQuery.data?.to_content, ignoreMasked]);

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-lg">
              <Terminal className="h-5 w-5 text-primary" aria-hidden="true" />
              Show Command Outputs
            </CardTitle>
            <CardDescription>
              Collected verification outputs grouped by command set, with download and diff comparison.
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Label htmlFor="show-set-filter" className="text-xs">
              Command set
            </Label>
            <select
              id="show-set-filter"
              className="h-8 rounded-md border border-input bg-background px-2 text-xs"
              value={commandSetFilter}
              onChange={(e) => setCommandSetFilter(e.target.value)}
            >
              <option value="">All command sets</option>
              {(commandSetsQuery.data ?? []).map((cs) => (
                <option key={cs.id} value={String(cs.id)}>
                  {cs.name} ({cs.platform})
                </option>
              ))}
            </select>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {outputsQuery.isLoading ? (
          <LoadingState label="Loading show command outputs..." />
        ) : outputs.length === 0 ? (
          <EmptyState
            title="No show outputs collected"
            description="Run a show command set against this device to collect verification output."
          />
        ) : (
          <>
            <div className="max-h-60 overflow-auto rounded-md border">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-muted text-foreground">
                  <tr>
                    <th className="px-3 py-2 font-medium">Command</th>
                    <th className="px-3 py-2 font-medium">Command set</th>
                    <th className="px-3 py-2 font-medium">Collected</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 font-medium">Compare / Download</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {outputs.map((o) => (
                    <tr key={o.id}>
                      <td className="px-3 py-2 font-mono font-semibold">{o.command}</td>
                      <td className="px-3 py-2">{o.command_set_name || `#${o.command_set_id}`}</td>
                      <td className="px-3 py-2 font-mono text-muted-foreground">
                        {o.collected_at.slice(0, 16).replace("T", " ")}
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge status={o.changed ? "stored" : "unchanged"} />
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex items-center gap-1.5">
                          <Button
                            type="button"
                            size="sm"
                            variant={effectiveFromOutputId === o.id ? "default" : "outline"}
                            className="h-7 px-2 text-xs"
                            onClick={() => setFromOutputId(o.id)}
                          >
                            From
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant={effectiveToOutputId === o.id ? "default" : "outline"}
                            className="h-7 px-2 text-xs"
                            onClick={() => setToOutputId(o.id)}
                          >
                            To
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-xs"
                            onClick={() => {
                              if (!apiClient) return;
                              void downloadShowOutput(
                                apiClient,
                                o.id,
                                `${deviceName}-show-${o.id}.txt`,
                              );
                            }}
                          >
                            <Download className="mr-1 h-3 w-3" aria-hidden="true" />
                            Download
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1">
                <Button
                  type="button"
                  size="sm"
                  variant={sideBySide ? "default" : "outline"}
                  onClick={() => setSideBySide(true)}
                >
                  Side by side
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant={!sideBySide ? "default" : "outline"}
                  onClick={() => setSideBySide(false)}
                >
                  Inline
                </Button>
              </div>
              <label className="flex cursor-pointer items-center gap-1.5 text-xs">
                <input
                  type="checkbox"
                  checked={ignoreMasked}
                  onChange={(e) => setIgnoreMasked(e.target.checked)}
                />
                <span>Ignore masked values</span>
              </label>
            </div>

            {latestTextQuery.data ? (
              <pre className="max-h-40 overflow-auto rounded border bg-muted/20 p-3 font-mono text-xs text-foreground">
                {latestTextQuery.data}
              </pre>
            ) : null}

            {diffQuery.data ? (
              <Suspense fallback={<LoadingState label="Loading show diff..." />}>
                <LazyMonacoDiffViewer
                  title={`Show output #${effectiveFromOutputId ?? ""} -> #${effectiveToOutputId ?? ""}`}
                  original={preparedShowDiff.original}
                  modified={preparedShowDiff.modified}
                  language="plaintext"
                  renderSideBySide={sideBySide}
                  heightClass="h-72"
                />
              </Suspense>
            ) : (
              <div className="flex items-center gap-2 rounded border bg-muted/20 p-3 text-xs text-muted-foreground">
                <GitCompare className="h-4 w-4" aria-hidden="true" />
                <span>Select two show outputs above to compare them side-by-side or inline.</span>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
