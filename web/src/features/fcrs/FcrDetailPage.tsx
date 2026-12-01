import { Suspense, lazy, useMemo, useState } from "react";
import { useQueries, useQuery } from "@tanstack/react-query";
import {
  AlertCircle,
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  ExternalLink,
  FileCode2,
  Mail,
  RefreshCw,
  Shield,
} from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { ErrorState, LoadingState } from "@/components/StateViews";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { rerunFcrAnalysis } from "@/features/actions/api";
import { fetchDevicesList } from "@/features/devices/api";
import {
  IntegrityDownloadError,
  downloadArtifactBlob,
  downloadArtifactText,
  downloadFcrAttachmentBlob,
  downloadFcrEvidenceZipBlob,
  fetchFcrDetail,
  fetchRunDetail,
  triggerBrowserDownload,
  type ArtifactRecord,
  type RunDetailData,
} from "./api";
import { PathDiagram } from "./PathDiagram";
import {
  asText,
  formatFcrStatusLabel,
  summariseFlowVerdicts,
  formatSourceLabel,
  safeExternalHttpUrl,
  type VerdictRecordLike,
} from "./verdicts";

const LazyMonacoCodeViewer = lazy(() =>
  import("./MonacoCodeViewer").then((m) => ({ default: m.MonacoCodeViewer })),
);

export interface FcrDetailPageProps {
  fcrId: number;
  onBack: () => void;
  onSelectRun?: (runId: string) => void;
  onSelectDevice?: (deviceId: number) => void;
}

interface TimelineEntry {
  timestamp: string;
  title: string;
  actor: string;
  status: string;
  detail: string;
  runId?: string;
}

function artifactBaseName(p: string): string {
  const parts = p.split("/");
  return parts[parts.length - 1] || p;
}

export function FcrDetailPage({ fcrId, onBack, onSelectRun, onSelectDevice }: FcrDetailPageProps) {
  const { apiClient, me } = useAuth();
  const canAnalyse = hasPermission(me?.permissions ?? [], "fcr.analyse");
  const canReadDevices =
    hasPermission(me?.permissions ?? [], "device.read") &&
    hasPermission(me?.permissions ?? [], "fcr.read");
  const [expandedFlowKey, setExpandedFlowKey] = useState<string | null>(null);
  const [activeDeviceTab, setActiveDeviceTab] = useState<string>("");
  const [monacoView, setMonacoView] = useState<{
    artifactId: number;
    title: string;
  } | null>(null);
  const [monacoCode, setMonacoCode] = useState<string>("");
  const [monacoLoading, setMonacoLoading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [zipLoading, setZipLoading] = useState(false);
  const [analysing, setAnalysing] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const detailQuery = useQuery({
    queryKey: ["fcrs", "detail", fcrId],
    enabled: Boolean(apiClient) && fcrId > 0,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchFcrDetail(apiClient, fcrId);
    },
  });

  const runs = detailQuery.data?.runs ?? [];
  const runDetailQueries = useQueries({
    queries: runs.map((r) => {
      const runId = asText(r.id);
      return {
        queryKey: ["runs", "detail", runId],
        enabled: Boolean(apiClient) && runId.length > 0,
        queryFn: async () => {
          if (!apiClient) throw new Error("API client is not ready");
          return fetchRunDetail(apiClient, runId);
        },
      };
    }),
  });

  const runDetails = useMemo(
    () =>
      runDetailQueries
        .map((q) => q.data)
        .filter((d): d is RunDetailData => d !== undefined && d !== null),
    [runDetailQueries],
  );

  const deviceNames = useMemo(() => {
    const names = new Set<string>(detailQuery.data?.fcr.devices ?? []);
    for (const rd of runDetails) {
      if (rd.device_name) names.add(rd.device_name);
    }
    return Array.from(names);
  }, [detailQuery.data, runDetails]);

  const devicesQuery = useQuery({
    queryKey: ["devices", "fcr-detail-links"],
    enabled: Boolean(apiClient) && canReadDevices,
    retry: false,
    queryFn: async () => {
      if (!apiClient) return [];
      try {
        return await fetchDevicesList(apiClient, { limit: 200 });
      } catch {
        return [];
      }
    },
  });

  const deviceIdByName = useMemo(() => {
    const map = new Map<string, number>();
    if (Array.isArray(devicesQuery.data)) {
      for (const d of devicesQuery.data) {
        map.set(d.name, d.id);
      }
    }
    for (const rd of runDetails) {
      if (rd.device_name && typeof rd.device_id === "number") {
        map.set(rd.device_name, rd.device_id);
      }
    }
    for (const fl of detailQuery.data?.flows_with_verdicts ?? []) {
      const verdicts = Array.isArray(fl.verdicts) ? fl.verdicts : [];
      for (const v of verdicts) {
        if (
          v &&
          typeof v === "object" &&
          typeof (v as { device_name?: unknown }).device_name === "string" &&
          typeof (v as { device_id?: unknown }).device_id === "number"
        ) {
          map.set(
            (v as { device_name: string }).device_name,
            (v as { device_id: number }).device_id,
          );
        }
      }
    }
    return map;
  }, [devicesQuery.data, runDetails, detailQuery.data?.flows_with_verdicts]);

  const selectedDeviceTab =
    deviceNames.length > 0
      ? deviceNames.includes(activeDeviceTab)
        ? activeDeviceTab
        : (deviceNames[0] ?? "")
      : "";

  const timeline = useMemo<TimelineEntry[]>(() => {
    const data = detailQuery.data;
    if (!data) return [];
    const entries: TimelineEntry[] = [
      {
        timestamp: data.fcr.received_at,
        title: `FCR received (${formatSourceLabel(data.fcr.source)})`,
        actor: data.fcr.uploaded_by || data.fcr.requester || "intake",
        status: formatFcrStatusLabel(data.fcr.status),
        detail: data.fcr.summary || "FCR intake recorded",
      },
    ];
    for (const intent of data.intents) {
      entries.push({
        timestamp: asText(intent.created_at, data.fcr.received_at),
        title: `Intent v${asText(intent.version, "1")} (${asText(intent.status, "draft")})`,
        actor: asText(intent.created_by, "intake"),
        status: asText(intent.status, "draft"),
        detail: "Parsed firewall flows for analysis",
      });
    }
    for (const rd of runDetails) {
      const runStatus = rd.status || "unknown";
      entries.push({
        timestamp: rd.started_at || data.fcr.received_at,
        title: `Run started (${rd.kind || "run"}${rd.device_name ? ` on ${rd.device_name}` : ""})`,
        actor: rd.actor || "gai",
        status: runStatus,
        detail: `Trigger: ${rd.trigger || "manual"}`,
        runId: rd.id,
      });
      for (const st of rd.steps ?? []) {
        entries.push({
          timestamp: st.started_at || rd.started_at || data.fcr.received_at,
          title: `Step ${st.step_no}: ${st.title}`,
          actor: st.script || "script",
          status: st.status || "unknown",
          detail: st.command_line || "",
        });
      }
      if (rd.finished_at) {
        entries.push({
          timestamp: rd.finished_at,
          title: `Run finished (${runStatus})`,
          actor: rd.actor || "gai",
          status: runStatus,
          detail: `${(rd.artifacts ?? []).length} artifact(s) recorded`,
        });
      }
    }
    for (const plan of data.plans) {
      entries.push({
        timestamp: asText(plan.created_at, data.fcr.received_at),
        title: `Plan v${asText(plan.version, "1")} proposed`,
        actor: "gai-planner",
        status: asText(plan.status, "draft"),
        detail: `SHA-256: ${asText(plan.plan_sha256).slice(0, 12)}...`,
      });
      const appr = plan.approval as { decision?: string; decided_by?: string; decided_at?: string } | null;
      if (appr?.decided_at) {
        entries.push({
          timestamp: appr.decided_at,
          title: `Plan ${appr.decision ?? "reviewed"}`,
          actor: appr.decided_by ?? "reviewer",
          status: appr.decision ?? "reviewed",
          detail: "Reviewer decision recorded",
        });
      }
    }
    if (data.fcr.closed_at) {
      entries.push({
        timestamp: data.fcr.closed_at,
        title: "FCR closed",
        actor: "portal",
        status: "Closed",
        detail: "Lifecycle completed",
      });
    }
    return entries.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
  }, [detailQuery.data, runDetails]);

  const handleOpenMonaco = async (artifact: ArtifactRecord, label: string) => {
    if (!apiClient) return;
    setDownloadError(null);
    setMonacoLoading(true);
    try {
      const txt = await downloadArtifactText(apiClient, artifact.id);
      setMonacoCode(txt);
      setMonacoView({ artifactId: artifact.id, title: label });
    } catch (err) {
      setDownloadError(
        err instanceof IntegrityDownloadError || err instanceof Error
          ? err.message
          : "Unable to verify artifact integrity.",
      );
    } finally {
      setMonacoLoading(false);
    }
  };

  const handleDownloadArtifact = async (artifact: ArtifactRecord) => {
    if (!apiClient) return;
    setDownloadError(null);
    try {
      const blob = await downloadArtifactBlob(apiClient, artifact.id);
      triggerBrowserDownload(blob, artifactBaseName(artifact.path));
    } catch (err) {
      setDownloadError(
        err instanceof IntegrityDownloadError || err instanceof Error
          ? err.message
          : "Artifact download failed integrity check.",
      );
    }
  };

  const handleDownloadAttachment = async (attachmentId: number, originalName: string) => {
    if (!apiClient) return;
    setDownloadError(null);
    try {
      const blob = await downloadFcrAttachmentBlob(apiClient, fcrId, attachmentId);
      triggerBrowserDownload(blob, originalName);
    } catch (err) {
      setDownloadError(
        err instanceof IntegrityDownloadError || err instanceof Error
          ? err.message
          : "Attachment download failed integrity check.",
      );
    }
  };

  const handleDownloadEvidenceZip = async (label: string) => {
    if (!apiClient) return;
    setDownloadError(null);
    setZipLoading(true);
    try {
      const blob = await downloadFcrEvidenceZipBlob(apiClient, fcrId);
      triggerBrowserDownload(blob, `${label}-evidence.zip`);
    } catch (err) {
      setDownloadError(
        err instanceof IntegrityDownloadError || err instanceof Error
          ? err.message
          : "Evidence archive download failed integrity check.",
      );
    } finally {
      setZipLoading(false);
    }
  };

  const handleRerunAnalysis = async () => {
    if (!apiClient) return;
    setActionError(null);
    setAnalysing(true);
    try {
      const started = await rerunFcrAnalysis(apiClient, fcrId);
      if (onSelectRun) {
        onSelectRun(started.run_id);
      } else {
        void detailQuery.refetch();
      }
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Could not start FCR analysis re-run.",
      );
    } finally {
      setAnalysing(false);
    }
  };

  if (detailQuery.isLoading) {
    return (
      <PageContainer>
        <LoadingState label="Loading FCR details..." />
      </PageContainer>
    );
  }

  if (detailQuery.isError || !detailQuery.data) {
    return (
      <PageContainer>
        <ErrorState
          title={`Unable to load FCR ${fcrId}`}
          description={
            detailQuery.error instanceof Error ? detailQuery.error.message : "FCR not found"
          }
          onRetry={() => void detailQuery.refetch()}
        />
      </PageContainer>
    );
  }

  const { fcr, flows_with_verdicts: flows, attachments } = detailQuery.data;
  const jiraHref = safeExternalHttpUrl(fcr.jira_url);
  const wordAttachment = attachments.find((a) => a.kind === "fcr_word") ?? attachments[0];

  const activeArtifacts: ArtifactRecord[] = [];
  for (const rd of runDetails) {
    if (!selectedDeviceTab || rd.device_name === selectedDeviceTab || rd.device_name == null) {
      activeArtifacts.push(...(rd.artifacts ?? []));
    }
  }

  return (
    <PageContainer>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Button type="button" variant="outline" size="sm" onClick={onBack}>
          <ArrowLeft className="mr-1.5 h-4 w-4" aria-hidden="true" />
          Back to FCRs
        </Button>
      </div>

      {downloadError ? (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-destructive bg-card p-3 text-sm text-foreground"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" aria-hidden="true" />
          <div>
            <p className="font-semibold">File verification error</p>
            <p>{downloadError}</p>
          </div>
        </div>
      ) : null}

      {actionError ? (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-destructive bg-card p-3 text-sm text-foreground"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" aria-hidden="true" />
          <div>
            <p className="font-semibold">Action refused</p>
            <p>{actionError}</p>
          </div>
        </div>
      ) : null}

      {/* Unified source-agnostic FCR header */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-2xl font-bold tracking-tight">
                  FCR {fcr.fcr_number || fcr.jira_key || fcr.id}
                </h1>
                <span className="inline-flex items-center rounded-full border border-border bg-secondary px-2.5 py-0.5 text-xs font-medium text-secondary-foreground">
                  {formatSourceLabel(fcr.source)}
                </span>
                <StatusBadge status={formatFcrStatusLabel(fcr.status)} />
              </div>
              <CardDescription>{fcr.summary || "No summary recorded."}</CardDescription>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {canAnalyse ? (
                <Button
                  type="button"
                  size="sm"
                  disabled={analysing}
                  onClick={() => void handleRerunAnalysis()}
                >
                  <RefreshCw className="mr-1.5 h-4 w-4" aria-hidden="true" />
                  {analysing ? "Starting analysis..." : "Re-run analysis"}
                </Button>
              ) : null}

              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={zipLoading}
                onClick={() =>
                  void handleDownloadEvidenceZip(fcr.fcr_number || fcr.jira_key || `fcr-${fcr.id}`)
                }
              >
                <Download className="mr-1.5 h-4 w-4" aria-hidden="true" />
                {zipLoading ? "Building ZIP..." : "Download all (.zip)"}
              </Button>

              {fcr.source === "jira" && jiraHref ? (
                <a
                  href={jiraHref}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex h-9 items-center gap-1.5 rounded-md border border-input bg-background px-3 text-sm font-medium text-primary underline-offset-4 hover:underline dark:text-sky-300"
                >
                  <ExternalLink className="h-4 w-4" aria-hidden="true" />
                  {fcr.jira_key || "Open Jira ticket"}
                </a>
              ) : null}

              {wordAttachment ? (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    void handleDownloadAttachment(wordAttachment.id, wordAttachment.original_name)
                  }
                >
                  <Download className="mr-1.5 h-4 w-4" aria-hidden="true" />
                  {wordAttachment.original_name}
                </Button>
              ) : null}
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <dl className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <dt className="text-xs font-medium text-muted-foreground">SD Ticket</dt>
              <dd className="font-mono font-medium">{fcr.sd_ticket || "—"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">GCR</dt>
              <dd className="font-mono font-medium">{fcr.gcr_number || "—"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">GNOC CR</dt>
              <dd className="font-mono font-medium">{fcr.gnoc_cr_number || "—"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">Jira Key</dt>
              <dd className="font-mono font-medium">{fcr.jira_key || "—"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">Requester</dt>
              <dd className="font-medium">{fcr.requester || "—"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">Rule owner</dt>
              <dd className="font-medium">{fcr.rule_owner || "—"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">Firewalls</dt>
              <dd className="flex flex-wrap items-center gap-1.5 font-medium">
                {deviceNames.length > 0 ? (
                  deviceNames.map((devName, idx) => {
                    const devId = deviceIdByName.get(devName);
                    return (
                      <span key={devName} className="inline-flex items-center gap-1">
                        {devId != null ? (
                          <a
                            href={`/firewalls/${devId}`}
                            onClick={(ev) => {
                              if (onSelectDevice) {
                                ev.preventDefault();
                                onSelectDevice(devId);
                              }
                            }}
                            className="text-primary underline underline-offset-2 dark:text-sky-300"
                          >
                            {devName}
                          </a>
                        ) : (
                          <span>{devName}</span>
                        )}
                        {idx < deviceNames.length - 1 ? <span>,</span> : null}
                      </span>
                    );
                  })
                ) : (
                  "Pending assignment"
                )}
              </dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-xs font-medium text-muted-foreground">Business reason</dt>
              <dd>{fcr.business_reason || "—"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">Access until</dt>
              <dd>{fcr.access_until ?? "Permanent"}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-muted-foreground">Received (UTC)</dt>
              <dd>{fcr.received_at}</dd>
            </div>
            {fcr.notes ? (
              <div className="sm:col-span-2 lg:col-span-4">
                <dt className="text-xs font-medium text-muted-foreground">Notes</dt>
                <dd>{fcr.notes}</dd>
              </div>
            ) : null}
          </dl>
        </CardContent>
      </Card>

      {/* Path diagram (@xyflow/react) */}
      <Card>
        <CardHeader>
          <CardTitle className="text-lg">Network Path</CardTitle>
          <CardDescription>
            Source segment to firewall(s) and destination segment coloured by aggregated verdict.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <PathDiagram
            devices={deviceNames}
            flows={flows}
          />
        </CardContent>
      </Card>

      {/* Flows table with exact verdicts and expandable packet-tracer details */}
      <Card>
        <CardHeader>
          <CardTitle className="text-lg">Flows &amp; Verdicts ({flows.length})</CardTitle>
          <CardDescription>
            Expand any flow row to inspect ASA packet-tracer command, policy phases, and drop reason.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b text-xs uppercase text-muted-foreground">
                  <th className="py-2 pr-3">#</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2 pr-3">Destination</th>
                  <th className="py-2 pr-3">Service</th>
                  <th className="py-2 pr-3">Verdict</th>
                  <th className="py-2 text-right">Details</th>
                </tr>
              </thead>
              <tbody>
                {flows.map((fl, idx) => {
                  const rowKey = `${idx}-${asText(fl.source)}-${asText(fl.destination)}`;
                  const verdicts = Array.isArray(fl.verdicts)
                    ? (fl.verdicts as VerdictRecordLike[])
                    : [];
                  const { primary: primaryVerdict, lines: verdictLines } =
                    summariseFlowVerdicts(verdicts);
                  const isOpen = expandedFlowKey === rowKey;
                  const traceObj = primaryVerdict.trace;
                  const traceText =
                    traceObj && typeof traceObj.output === "string"
                      ? traceObj.output
                      : traceObj
                        ? JSON.stringify(traceObj, null, 2)
                        : null;

                  return (
                    <tr key={rowKey} className="border-b align-top">
                      <td className="py-2.5 pr-3 font-mono text-xs text-muted-foreground">
                        {asText(fl.row, String(idx + 1))}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-xs">{asText(fl.source, "—")}</td>
                      <td className="py-2.5 pr-3 font-mono text-xs">
                        {asText(fl.destination, "—")}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-xs">
                        {`${asText(fl.protocol, "ip")}/${asText(fl.port, "any")}`}
                      </td>
                      <td className="py-2.5 pr-3">
                        <div className="space-y-1">
                          {verdictLines.map((line) => (
                            <span key={line} className="block font-medium text-foreground">
                              {line}
                            </span>
                          ))}
                          {isOpen ? (
                            <div className="mt-2 rounded-md border bg-muted/40 p-3 text-xs space-y-2">
                              {primaryVerdict.reason ? (
                                <p className="text-foreground">{primaryVerdict.reason}</p>
                              ) : null}
                              {traceObj && typeof traceObj.command === "string" ? (
                                <p className="font-mono font-semibold text-primary dark:text-sky-300">
                                  $ {traceObj.command}
                                </p>
                              ) : null}
                              {traceObj && typeof traceObj.drop_reason === "string" ? (
                                <p className="text-muted-foreground">
                                  Action: {asText(traceObj.action)} — {traceObj.drop_reason}
                                </p>
                              ) : null}
                              {traceText ? (
                                <pre className="max-h-56 overflow-auto rounded border bg-background p-2 font-mono text-xs">
                                  {traceText}
                                </pre>
                              ) : (
                                <p className="text-muted-foreground">
                                  No packet-tracer output recorded for this flow.
                                </p>
                              )}
                            </div>
                          ) : null}
                        </div>
                      </td>
                      <td className="py-2.5 text-right">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          aria-expanded={isOpen}
                          onClick={() => setExpandedFlowKey(isOpen ? null : rowKey)}
                        >
                          {isOpen ? (
                            <ChevronDown className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                          ) : (
                            <ChevronRight className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                          )}
                          Packet-tracer
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>

      {attachments.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-lg">
              <Mail className="h-5 w-5 text-primary" aria-hidden="true" />
              Submitted Files &amp; Approval Emails ({attachments.length})
            </CardTitle>
            <CardDescription>
              SHA-256 verified intake attachments and extracted approval email headers.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {attachments.map((att) => (
              <div
                key={att.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-md border p-3 text-sm"
              >
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold">{att.original_name}</span>
                    <span className="rounded-full border border-border bg-secondary px-2 py-0.5 text-xs font-medium text-secondary-foreground">
                      {att.kind === "fcr_word"
                        ? "Word FCR"
                        : att.kind === "approval_email"
                          ? "Approval email"
                          : att.kind}
                    </span>
                  </div>
                  {att.email_metadata ? (
                    <p className="text-xs text-muted-foreground">
                      From: {att.email_metadata.sender || "—"} · Subject:{" "}
                      {att.email_metadata.subject || "—"} · Date:{" "}
                      {att.email_metadata.sent_at || "—"}
                    </p>
                  ) : null}
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => void handleDownloadAttachment(att.id, att.original_name)}
                >
                  <Download className="mr-1.5 h-4 w-4" aria-hidden="true" />
                  Download
                </Button>
              </div>
            ))}
          </CardContent>
        </Card>
      ) : null}

      {/* Per-firewall tabs: Monaco configuration & rollback + Review/Evidence artifact downloads */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-lg">
            <Shield className="h-5 w-5 text-primary" aria-hidden="true" />
            Per-Firewall Deliverables
          </CardTitle>
          <CardDescription>
            Inspect generated CLI configuration and rollback in read-only Monaco, or download SHA-256 verified review and evidence files.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {deviceNames.length > 0 ? (
            <div role="tablist" aria-label="Firewalls" className="flex flex-wrap gap-2 border-b pb-2">
              {deviceNames.map((dev) => {
                const selected = dev === selectedDeviceTab;
                return (
                  <button
                    key={dev}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    className={`rounded-md px-3 py-1.5 text-sm font-medium ${
                      selected
                        ? "bg-primary text-primary-foreground"
                        : "bg-secondary text-secondary-foreground hover:bg-secondary/80"
                    }`}
                    onClick={() => {
                      setActiveDeviceTab(dev);
                      setMonacoView(null);
                    }}
                  >
                    {dev}
                  </button>
                );
              })}
            </div>
          ) : null}

          <div role="tabpanel" className="space-y-4">
            {activeArtifacts.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No recorded run artifacts yet for this firewall.
              </p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {activeArtifacts.map((art) => {
                  const name = artifactBaseName(art.path);
                  const isCode = art.kind === "config" || art.kind === "rollback";
                  return (
                    <div key={art.id} className="flex flex-wrap items-center gap-2 rounded-md border p-2">
                      {isCode ? (
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          disabled={monacoLoading}
                          onClick={() =>
                            void handleOpenMonaco(
                              art,
                              art.kind === "config"
                                ? `Configuration (${name})`
                                : `Rollback (${name})`,
                            )
                          }
                        >
                          <FileCode2 className="mr-1.5 h-4 w-4" aria-hidden="true" />
                          {art.kind === "config"
                            ? "View configuration in Monaco"
                            : "View rollback in Monaco"}
                        </Button>
                      ) : null}
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => void handleDownloadArtifact(art)}
                      >
                        <Download className="mr-1.5 h-4 w-4" aria-hidden="true" />
                        Download {art.kind} ({name})
                      </Button>
                    </div>
                  );
                })}
              </div>
            )}

            {monacoView ? (
              <Suspense fallback={<LoadingState label="Loading Monaco editor..." />}>
                <LazyMonacoCodeViewer
                  title={monacoView.title}
                  code={monacoCode}
                  language="cisco-asa"
                />
              </Suspense>
            ) : null}
          </div>
        </CardContent>
      </Card>

      {/* Event timeline */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-lg">
            <Clock className="h-5 w-5 text-primary" aria-hidden="true" />
            Timeline
          </CardTitle>
        </CardHeader>
        <CardContent>
          <ol className="space-y-3 border-l-2 border-border pl-4">
            {timeline.map((ev, i) => (
              <li key={`${ev.timestamp}-${i}`} className="space-y-0.5 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-muted-foreground">{ev.timestamp}</span>
                  <span className="font-semibold">{ev.title}</span>
                  <StatusBadge status={ev.status || "unknown"} />
                  {ev.runId ? (
                    <a
                      href={`/runs/${ev.runId}`}
                      onClick={(clickEv) => {
                        if (onSelectRun && ev.runId) {
                          clickEv.preventDefault();
                          onSelectRun(ev.runId);
                        }
                      }}
                      className="text-xs font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                    >
                      Open run console
                    </a>
                  ) : null}
                </div>
                <p className="text-xs text-muted-foreground">
                  {ev.actor} — {ev.detail}
                </p>
              </li>
            ))}
          </ol>
        </CardContent>
      </Card>
    </PageContainer>
  );
}
