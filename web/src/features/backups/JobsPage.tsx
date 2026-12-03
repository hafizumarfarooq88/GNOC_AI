import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateViews";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { fetchBackupJobs } from "./api";
import { BackupJobPanel } from "./BackupJobPanel";
import { DevicesLayout } from "./DevicesLayout";

export interface JobsPageProps {
  initialJobRef?: string | null;
  onNavigate?: (path: string) => void;
  onSelectJob?: (jobRef: string | null) => void;
}

export function JobsPage({ initialJobRef = null, onNavigate, onSelectJob }: JobsPageProps) {
  const { apiClient, me } = useAuth();
  const canRead = hasPermission(me?.permissions ?? [], "device.read");

  const [kindFilter, setKindFilter] = useState<"" | "config" | "show">("");
  const [selectionState, setSelectionState] = useState<{
    base: string | null;
    value: string | null;
  }>({ base: initialJobRef, value: initialJobRef });

  const selectedJobRef =
    selectionState.base === initialJobRef ? selectionState.value : initialJobRef;

  function setSelectedJobRef(next: string | null) {
    setSelectionState({ base: initialJobRef, value: next });
  }

  const jobsQuery = useQuery({
    queryKey: ["backups", "list", kindFilter],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchBackupJobs(apiClient, {
        kind: kindFilter === "" ? undefined : kindFilter,
        limit: 50,
      });
    },
  });

  const jobs = jobsQuery.data?.items ?? [];

  return (
    <DevicesLayout
      activeTab="backups"
      title="Backup & Show Jobs"
      description="Live progress, per-device statuses, retries, and ZIP exports for configuration backup and show command jobs."
      onNavigate={onNavigate}
      actions={
        <Button type="button" size="sm" variant="outline" onClick={() => void jobsQuery.refetch()}>
          <RefreshCw className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </Button>
      }
    >
      {selectedJobRef ? (
        <BackupJobPanel
          jobRef={selectedJobRef}
          onOpenJob={(ref) => {
            setSelectedJobRef(ref);
            onSelectJob?.(ref);
          }}
          onClose={() => {
            setSelectedJobRef(null);
            onSelectJob?.(null);
          }}
        />
      ) : null}

      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-lg">Recent jobs</CardTitle>
            <div className="flex items-center gap-2">
              <label htmlFor="jobs-kind-filter" className="text-xs font-medium text-muted-foreground">
                Kind
              </label>
              <select
                id="jobs-kind-filter"
                className="flex h-8 rounded-md border border-input bg-background px-2.5 text-xs"
                value={kindFilter}
                onChange={(e) => {
                  const v = e.target.value;
                  setKindFilter(v === "config" || v === "show" ? v : "");
                }}
              >
                <option value="">All</option>
                <option value="config">Config backup</option>
                <option value="show">Show commands</option>
              </select>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {jobsQuery.isLoading ? (
            <LoadingState label="Loading backup jobs..." />
          ) : jobsQuery.error ? (
            <ErrorState
              title="Could not load backup jobs"
              description={jobsQuery.error instanceof Error ? jobsQuery.error.message : "Unknown error"}
              onRetry={() => void jobsQuery.refetch()}
            />
          ) : jobs.length === 0 ? (
            <EmptyState
              title="No backup jobs yet"
              description="Start a backup or show command job from the Devices inventory to track progress here."
            />
          ) : (
            <div className="overflow-auto rounded-md border">
              <table className="w-full text-left text-sm">
                <thead className="bg-muted text-xs text-foreground">
                  <tr>
                    <th className="px-3 py-2 font-medium">Job</th>
                    <th className="px-3 py-2 font-medium">Kind</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 font-medium">Devices</th>
                    <th className="px-3 py-2 font-medium">Trigger</th>
                    <th className="px-3 py-2 font-medium">Requested by</th>
                    <th className="px-3 py-2 font-medium">Started</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {jobs.map((job) => (
                    <tr key={job.id} className="hover:bg-accent/40">
                      <td className="px-3 py-2 font-mono">
                        <button
                          type="button"
                          onClick={() => {
                            const ref = String(job.id);
                            setSelectedJobRef(ref);
                            onSelectJob?.(ref);
                          }}
                          className="font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                        >
                          Job #{job.id}
                        </button>
                      </td>
                      <td className="px-3 py-2">
                        {job.kind === "show" ? "Show commands" : "Config backup"}
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge status={job.status} />
                      </td>
                      <td className="px-3 py-2">{job.requested_device_count}</td>
                      <td className="px-3 py-2">{job.trigger}</td>
                      <td className="px-3 py-2 text-muted-foreground">{job.actor}</td>
                      <td className="px-3 py-2 font-mono text-xs text-muted-foreground">
                        {job.started_at.slice(0, 16).replace("T", " ")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </DevicesLayout>
  );
}
