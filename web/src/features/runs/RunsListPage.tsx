import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Terminal } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateViews";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { fetchRunsList } from "./api";

export interface RunsListPageProps {
  onSelectRun: (runId: string) => void;
  onSelectFcr?: (fcrId: number) => void;
}

const VALID_RUN_STATUSES = new Set(["running", "ok", "partial", "failed", "cancelled"]);

function readInitialRunStatus(): string {
  if (typeof window === "undefined") return "";
  const raw = new URLSearchParams(window.location.search).get("status") ?? "";
  return VALID_RUN_STATUSES.has(raw) ? raw : "";
}

export function RunsListPage({ onSelectRun, onSelectFcr }: RunsListPageProps) {
  const { apiClient, me } = useAuth();
  const canRead = hasPermission(me?.permissions ?? [], "fcr.read");
  const [statusFilter, setStatusFilter] = useState(readInitialRunStatus);

  const runsQuery = useQuery({
    queryKey: ["runs", "list", statusFilter],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchRunsList(apiClient, { status: statusFilter || undefined, limit: 50 });
    },
    refetchInterval: 5000,
  });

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

  return (
    <PageContainer>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Runs &amp; Live Consoles</h1>
          <p className="text-sm text-muted-foreground">
            Running and recent FCR, device collection, and NetBox sync jobs.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Label htmlFor="runs-status-filter" className="text-xs font-medium">
            Status
          </Label>
          <select
            id="runs-status-filter"
            aria-label="Filter runs by status"
            className="h-9 rounded-md border border-input bg-background px-3 text-sm"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All statuses</option>
            <option value="running">Running</option>
            <option value="ok">OK</option>
            <option value="partial">Partial</option>
            <option value="failed">Failed</option>
            <option value="cancelled">Cancelled</option>
          </select>
        </div>
      </div>

      {runsQuery.isLoading ? <LoadingState label="Loading runs..." /> : null}
      {runsQuery.isError ? (
        <ErrorState
          title="Unable to load runs"
          description={runsQuery.error instanceof Error ? runsQuery.error.message : "Unexpected error"}
          onRetry={() => void runsQuery.refetch()}
        />
      ) : null}

      {runsQuery.data && runsQuery.data.items.length === 0 ? (
        <EmptyState
          title="No runs found"
          description="No recorded execution runs match the selected filter."
        />
      ) : null}

      {runsQuery.data && runsQuery.data.items.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Terminal className="h-4 w-4 text-primary dark:text-sky-300" aria-hidden="true" />
              Execution runs ({runsQuery.data.total_exact === false ? `${runsQuery.data.total.toLocaleString("en-US")}+` : runsQuery.data.total})
            </CardTitle>
            <CardDescription>Open any run to watch live logs or replay recorded output.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {runsQuery.data.items.map((run) => (
              <div
                key={run.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-md border p-3 text-sm"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge status={run.status} />
                    {run.status === "running" ? (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-primary dark:text-sky-300">
                        <span className="h-2 w-2 animate-pulse rounded-full bg-primary dark:bg-sky-300" />
                        Live
                        <span className="sr-only">Live run in progress</span>
                      </span>
                    ) : null}
                    <span className="font-semibold">{run.kind}</span>
                    {run.device_name ? (
                      <span className="font-mono text-xs text-muted-foreground">{run.device_name}</span>
                    ) : null}
                    {run.fcr_id ? (
                      <a
                        href={`/changes/${run.fcr_id}`}
                        onClick={(ev) => {
                          if (onSelectFcr) {
                            ev.preventDefault();
                            onSelectFcr(run.fcr_id!);
                          }
                        }}
                        className="text-xs font-semibold text-primary underline dark:text-sky-300"
                      >
                        {run.fcr_number || `FCR-${run.fcr_id}`}
                      </a>
                    ) : null}
                  </div>
                  <p className="font-mono text-xs text-muted-foreground">
                    {run.id} · started {run.started_at} · by {run.actor}
                  </p>
                </div>

                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => onSelectRun(run.id)}
                >
                  Open run console
                </Button>
              </div>
            ))}
          </CardContent>
        </Card>
      ) : null}
    </PageContainer>
  );
}
