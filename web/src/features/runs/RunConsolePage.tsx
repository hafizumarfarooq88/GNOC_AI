import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertCircle,
  ArrowDown,
  ArrowLeft,
  ChevronDown,
  ChevronUp,
  Download,
  ExternalLink,
  Pause,
  RefreshCw,
  Search,
  Terminal,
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
import {
  extractRunSummaryText,
  fetchRunDetail,
  formatStepElapsed,
  createLineBatcher,
  mergeDeduplicatedLines,
  streamRunEventsWithReconnect,
  triggerLogDownload,
  type RunLineEvent,
  type RunResultEvent,
  type RunStreamState,
} from "./api";
import { VirtualizedLogView } from "./VirtualizedLogView";

export interface RunConsolePageProps {
  runId: string;
  onBack: () => void;
  onSelectFcr?: (fcrId: number) => void;
}

function streamStateLabel(state: RunStreamState): string {
  switch (state) {
    case "connecting":
      return "Connecting to stream...";
    case "streaming":
      return "Streaming live";
    case "reconnecting":
      return "Reconnecting...";
    case "closed":
      return "Stream completed";
    case "rate_limited":
      return "Stream limit reached (429)";
    case "error":
      return "Stream unavailable";
  }
}

const EMPTY_INDICES: readonly number[] = [];

export function RunConsolePage({ runId, onBack, onSelectFcr }: RunConsolePageProps) {
  const { apiClient, me } = useAuth();
  const queryClient = useQueryClient();
  const canRead = hasPermission(me?.permissions ?? [], "fcr.read");
  const hasApiClient = Boolean(apiClient);
  const apiClientRef = useRef(apiClient);
  useEffect(() => {
    apiClientRef.current = apiClient;
  }, [apiClient]);

  const [lines, setLines] = useState<RunLineEvent[]>([]);
  const [streamState, setStreamState] = useState<RunStreamState>("connecting");
  const [streamDetail, setStreamDetail] = useState<string>("");
  const [streamResult, setStreamResult] = useState<RunResultEvent | null>(null);
  const [reconnectEpoch, setReconnectEpoch] = useState(0);

  const [autoScroll, setAutoScroll] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");
  const [activeMatchCursor, setActiveMatchCursor] = useState(0);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const runQuery = useQuery({
    queryKey: ["runs", "detail", runId],
    enabled: Boolean(apiClient) && canRead && runId.length > 0,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchRunDetail(apiClient, runId);
    },
    refetchInterval: (query) => {
      const st = query.state.data?.status;
      return st === "running" ? 1500 : false;
    },
  });

  const isRunning = (streamResult?.status ?? runQuery.data?.status ?? "running") === "running";

  useEffect(() => {
    if (!isRunning) return;
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, [isRunning]);

  useEffect(() => {
    const client = apiClientRef.current;
    if (!hasApiClient || !client || !canRead || !runId) return;
    const ac = new AbortController();
    // The route is keyed by run id, so a different run always mounts a fresh console.
    const batcher = createLineBatcher((batch) => {
      setLines((prev) => mergeDeduplicatedLines(prev, batch));
    });

    void streamRunEventsWithReconnect(
      client,
      runId,
      {
        onLines: (batch) => batcher.push(batch),
        onResult: (res) => {
          batcher.flush();
          setStreamResult(res);
          void queryClient.invalidateQueries({ queryKey: ["runs", "detail", runId] });
          void queryClient.invalidateQueries({ queryKey: ["runs", "list"] });
          void queryClient.invalidateQueries({ queryKey: ["fcrs"] });
        },
        onStatusChange: (nextState, detail) => {
          setStreamState(nextState);
          setStreamDetail(detail ?? "");
        },
      },
      ac.signal,
    );

    return () => {
      ac.abort();
      batcher.dispose();
    };
  }, [hasApiClient, canRead, runId, reconnectEpoch, queryClient]);

  const matchedIndices = useMemo(() => {
    const needle = searchQuery.trim().toLowerCase();
    if (!needle) return EMPTY_INDICES;
    const matches: number[] = [];
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines.at(i);
      if (line && line.text.toLowerCase().includes(needle)) {
        matches.push(i);
      }
    }
    return matches;
  }, [lines, searchQuery]);

  const clampedMatchCursor =
    matchedIndices.length === 0
      ? 0
      : Math.min(activeMatchCursor, matchedIndices.length - 1);

  const handlePauseAutoScroll = useCallback(() => {
    setAutoScroll(false);
  }, []);

  const handleStepMatch = (delta: number) => {
    if (matchedIndices.length === 0) return;
    setAutoScroll(false);
    setActiveMatchCursor(
      (prev) => (prev + delta + matchedIndices.length) % matchedIndices.length,
    );
  };

  if (!canRead) {
    return (
      <PageContainer>
        <ErrorState
          title="Permission denied"
          description="Missing fcr.read permission to view execution runs."
        />
      </PageContainer>
    );
  }

  if (runQuery.isLoading) {
    return (
      <PageContainer>
        <LoadingState label="Loading run console..." />
      </PageContainer>
    );
  }

  if (runQuery.isError || !runQuery.data) {
    return (
      <PageContainer>
        <ErrorState
          title="Unable to load execution run"
          description={runQuery.error instanceof Error ? runQuery.error.message : "Run not found"}
          onRetry={() => void runQuery.refetch()}
        />
      </PageContainer>
    );
  }

  const run = runQuery.data;
  const steps = run.steps ?? [];
  const effectiveStatus = streamResult?.status ?? run.status;
  const effectiveSummary =
    streamResult?.summary && Object.keys(streamResult.summary).length > 0
      ? streamResult.summary
      : run.summary;
  const summaryText = extractRunSummaryText(effectiveSummary);
  const fcrId = run.fcr_id;

  return (
    <PageContainer>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" size="sm" onClick={onBack}>
            <ArrowLeft className="mr-1.5 h-4 w-4" aria-hidden="true" />
            Back
          </Button>
          {fcrId ? (
            <a
              href={`/changes/${fcrId}`}
              onClick={(ev) => {
                if (onSelectFcr) {
                  ev.preventDefault();
                  onSelectFcr(fcrId);
                }
              }}
              className="inline-flex h-8 items-center gap-1 rounded-md border border-input bg-background px-3 text-xs font-medium text-primary underline-offset-4 hover:underline dark:text-sky-300"
            >
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              Open FCR #{fcrId}
            </a>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge status={effectiveStatus} />
          <span className="rounded-md border bg-card px-2.5 py-1 text-xs font-medium">
            {streamStateLabel(streamState)}
          </span>
          {(streamState === "rate_limited" || streamState === "error") ? (
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => setReconnectEpoch((n) => n + 1)}
            >
              <RefreshCw className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              Reconnect
            </Button>
          ) : null}
        </div>
      </div>

      {streamState === "rate_limited" || streamState === "error" ? (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-destructive bg-card p-3 text-sm text-foreground"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" aria-hidden="true" />
          <div>
            <p className="font-semibold">Live stream connection notice</p>
            <p>{streamDetail || "Unable to connect to live run stream."}</p>
          </div>
        </div>
      ) : null}

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <Terminal className="h-5 w-5 text-primary dark:text-sky-300" aria-hidden="true" />
                <h1 className="text-2xl font-bold tracking-tight">Live Run Console</h1>
                {effectiveStatus === "running" ? (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-sky-300 bg-brand-steelBlue-light px-2.5 py-0.5 text-xs font-semibold text-brand-steelBlue-dark dark:border-blue-800 dark:bg-blue-950 dark:text-blue-300">
                    <span className="h-2 w-2 animate-pulse rounded-full bg-primary dark:bg-sky-300" />
                    Live
                    <span className="sr-only">Live run in progress</span>
                  </span>
                ) : null}
              </div>
              <CardDescription className="font-mono text-xs">
                Run {run.id} · {run.kind}
                {run.device_name ? ` · ${run.device_name}` : ""} · trigger={run.trigger} · actor={run.actor}
              </CardDescription>
            </div>
            <div className="text-right text-xs text-muted-foreground">
              <p>Started: {run.started_at}</p>
              <p>Finished: {run.finished_at ?? "In progress"}</p>
            </div>
          </div>
        </CardHeader>

        {effectiveStatus !== "running" ? (
          <CardContent className="border-t pt-4">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border bg-muted/40 p-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold">Run result:</span>
                  <StatusBadge status={effectiveStatus} />
                </div>
                {summaryText ? (
                  <p className="text-sm text-foreground">{summaryText}</p>
                ) : (
                  <p className="text-xs text-muted-foreground">No additional run summary recorded.</p>
                )}
              </div>
              <span className="font-mono text-xs text-muted-foreground">
                {lines.length.toLocaleString("en-US")} line(s) received
              </span>
            </div>
          </CardContent>
        ) : streamDetail ? (
          <CardContent className="border-t pt-3">
            <p className="text-xs text-muted-foreground">{streamDetail}</p>
          </CardContent>
        ) : null}
      </Card>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Step Tracker beside live log */}
        <Card className="lg:col-span-4">
          <CardHeader>
            <CardTitle className="text-base">Step Tracker ({steps.length})</CardTitle>
            <CardDescription>
              Step status (waiting, running, done, failed) and elapsed duration.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {steps.length === 0 ? (
              <p className="text-sm text-muted-foreground">No steps recorded for this run yet.</p>
            ) : (
              <ol className="space-y-3">
                {steps.map((st) => (
                  <li
                    key={st.id}
                    className="rounded-md border bg-background p-3 text-sm"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold">
                        Step {st.step_no}: {st.title}
                      </span>
                      <StatusBadge status={st.status} />
                    </div>
                    <p className="mt-1 break-all font-mono text-xs text-muted-foreground">
                      {st.command_line}
                    </p>
                    <div className="mt-2 flex items-center justify-between text-xs text-muted-foreground">
                      <span>{st.script}</span>
                      <span className="font-mono font-medium text-foreground">
                        Elapsed: {formatStepElapsed(st, nowMs)}
                      </span>
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </CardContent>
        </Card>

        {/* Streaming virtualized log viewer */}
        <Card className="lg:col-span-8">
          <CardHeader className="pb-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <CardTitle className="text-base">Streaming Log</CardTitle>
                <CardDescription>
                  Auto-scrolling live output · {lines.length.toLocaleString("en-US")} lines buffered
                </CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {autoScroll ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => setAutoScroll(false)}
                  >
                    <Pause className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                    Pause auto-scroll
                  </Button>
                ) : (
                  <div className="flex items-center gap-2">
                    <span className="rounded border px-2 py-0.5 text-xs font-semibold text-foreground">
                      Paused
                    </span>
                    <Button
                      type="button"
                      size="sm"
                      variant="default"
                      onClick={() => setAutoScroll(true)}
                    >
                      <ArrowDown className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                      Jump to latest
                    </Button>
                  </div>
                )}

                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => triggerLogDownload(lines, run.id)}
                >
                  <Download className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                  Download log
                </Button>
              </div>
            </div>

            <div className="mt-3 flex flex-wrap items-center gap-2 border-t pt-3">
              <Label htmlFor="run-log-search" className="sr-only">
                Search in log
              </Label>
              <div className="relative min-w-48 flex-1">
                <Search
                  className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground"
                  aria-hidden="true"
                />
                <Input
                  id="run-log-search"
                  aria-label="Search in log"
                  className="pl-8"
                  placeholder="Search inside received log lines..."
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setActiveMatchCursor(0);
                  }}
                />
              </div>
              <span className="min-w-20 text-center font-mono text-xs text-muted-foreground">
                {searchQuery.trim()
                  ? matchedIndices.length > 0
                    ? `${clampedMatchCursor + 1} / ${matchedIndices.length}`
                    : "0 matches"
                  : `${lines.length} lines`}
              </span>
              <Button
                type="button"
                size="sm"
                variant="outline"
                aria-label="Previous match"
                disabled={matchedIndices.length === 0}
                onClick={() => handleStepMatch(-1)}
              >
                <ChevronUp className="h-4 w-4" aria-hidden="true" />
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                aria-label="Next match"
                disabled={matchedIndices.length === 0}
                onClick={() => handleStepMatch(1)}
              >
                <ChevronDown className="h-4 w-4" aria-hidden="true" />
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            <VirtualizedLogView
              lines={lines}
              autoScroll={autoScroll}
              searchQuery={searchQuery}
              matchedIndices={matchedIndices}
              activeMatchCursor={clampedMatchCursor}
              onPauseAutoScroll={handlePauseAutoScroll}
            />
          </CardContent>
        </Card>
      </div>
    </PageContainer>
  );
}
