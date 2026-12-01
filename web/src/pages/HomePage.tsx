import { useEffect, useState } from "react";
import { Activity, Clock, FolderCheck, Network, ShieldCheck, Terminal } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { getRoleLabel, hasPermission } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { fetchRunsList, mergeRunningFirst, type RunSummary } from "@/features/runs/api";

export function HomePage({ onNavigate }: { onNavigate: (path: string) => void }) {
  const { me, config, apiClient } = useAuth();
  const roleLabel = getRoleLabel(me?.roles ?? []);
  const canReadRuns = hasPermission(me?.permissions ?? [], "fcr.read");
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [runsLoaded, setRunsLoaded] = useState(false);

  useEffect(() => {
    if (!apiClient || !canReadRuns) return;
    let active = true;
    const loadRuns = async () => {
      try {
        // Running runs first (they can be older than recent finished ones), then the newest.
        const [running, recent] = await Promise.all([
          fetchRunsList(apiClient, { status: "running", limit: 8 }),
          fetchRunsList(apiClient, { limit: 8 }),
        ]);
        if (active) {
          setRuns(mergeRunningFirst(running.items ?? [], recent.items ?? [], 8));
          setRunsLoaded(true);
        }
      } catch {
        if (active) {
          setRunsLoaded(true);
        }
      }
    };
    void loadRuns();
    const timer = window.setInterval(() => {
      void loadRuns();
    }, 5000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [apiClient, canReadRuns]);

  return (
    <PageContainer>
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-foreground">
            GNOC Firewall Change Portal
          </h1>
          <p className="text-sm text-muted-foreground">
            Signed in as <span className="font-semibold text-foreground">{me?.username}</span> (
            {roleLabel}) in {config?.envLabel ?? "LAB"}.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge status="ok" />
          <Button variant="outline" size="sm" onClick={() => onNavigate("/about")}>
            System status
          </Button>
        </div>
      </div>

      <section aria-label="Changes overview">
        <h2 className="mb-3 text-xs font-bold uppercase tracking-wider text-muted-foreground">
          Changes (Phase 1–2)
        </h2>
        <div className="grid grid-cols-2 gap-3.5 lg:grid-cols-4">
          <Card className="p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                FCRs this week
              </span>
              <span className="rounded-md bg-brand-steelBlue-light p-1.5 text-brand-steelBlue-dark dark:bg-blue-950 dark:text-blue-300">
                <FolderCheck className="h-4 w-4" aria-hidden="true" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-black text-foreground">0</div>
            <p className="mt-1 text-xs text-muted-foreground">Intake arrives in Phase 1</p>
          </Card>

          <Card className="p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                Already allowed
              </span>
              <span className="rounded-md bg-brand-teal-light p-1.5 text-brand-teal-dark dark:bg-teal-950 dark:text-teal-300">
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-black text-foreground">—</div>
            <p className="mt-1 text-xs text-muted-foreground">Packet-tracer proof in Phase 1</p>
          </Card>

          <Card className="p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                Pending review
              </span>
              <span className="rounded-md bg-brand-steelBlue-light p-1.5 text-brand-steelBlue-dark dark:bg-blue-950 dark:text-blue-300">
                <Clock className="h-4 w-4" aria-hidden="true" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-black text-foreground">0</div>
            <p className="mt-1 text-xs text-muted-foreground">Approvals arrive in Phase 2</p>
          </Card>

          <Card className="p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                Devices tracked
              </span>
              <span className="rounded-md bg-brand-teal-light p-1.5 text-brand-teal-dark dark:bg-teal-950 dark:text-teal-300">
                <Network className="h-4 w-4" aria-hidden="true" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-black text-foreground">—</div>
            <p className="mt-1 text-xs text-muted-foreground">Backups & IPAM arrive in Phase 3</p>
          </Card>
        </div>
      </section>

      {canReadRuns ? (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="h-5 w-5 text-brand-deepBlue dark:text-sky-300" aria-hidden="true" />
                <CardTitle className="text-lg">Recent &amp; Running Runs</CardTitle>
              </div>
              <Button variant="outline" size="sm" onClick={() => onNavigate("/runs")}>
                View all runs
              </Button>
            </div>
            <CardDescription>
              Live running FCR analyses and recent execution runs with console links.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {runs.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                {runsLoaded ? "No recent or running runs recorded." : "Loading recent runs..."}
              </p>
            ) : (
              <ul className="space-y-2">
                {runs.map((run) => (
                  <li
                    key={run.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-md border p-3 text-sm"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge status={run.status} />
                      {run.status === "running" ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-sky-300 bg-brand-steelBlue-light px-2 py-0.5 text-xs font-semibold text-brand-steelBlue-dark dark:border-blue-800 dark:bg-blue-950 dark:text-blue-300">
                          <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-primary dark:bg-sky-300" />
                          Live
                          <span className="sr-only">Live run in progress</span>
                        </span>
                      ) : null}
                      {run.fcr_id ? (
                        <a
                          href={`/changes/${run.fcr_id}`}
                          onClick={(ev) => {
                            ev.preventDefault();
                            onNavigate(`/changes/${run.fcr_id}`);
                          }}
                          className="font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                        >
                          {run.fcr_number || `FCR-${run.fcr_id}`}
                        </a>
                      ) : (
                        <span className="font-semibold">{run.kind}</span>
                      )}
                      {run.device_name ? (
                        <span className="font-mono text-xs text-muted-foreground">
                          {run.device_name}
                        </span>
                      ) : null}
                      <span className="text-xs text-muted-foreground">{run.started_at}</span>
                    </div>

                    <a
                      href={`/runs/${run.id}`}
                      onClick={(ev) => {
                        ev.preventDefault();
                        onNavigate(`/runs/${run.id}`);
                      }}
                      className="text-xs font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                    >
                      Open run console
                    </a>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Activity className="h-5 w-5 text-brand-deepBlue dark:text-sky-300" aria-hidden="true" />
            <CardTitle className="text-lg">Platform foundation active (Phase 0)</CardTitle>
          </div>
          <CardDescription>
            Authentication, role-based navigation, dark mode, command palette (Ctrl+K), and design
            system tokens are active. Feature screens populate in Phases 1–3b.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2">
          <StatusBadge status="In review" />
          <StatusBadge status="Scheduled" />
          <StatusBadge status="Implemented" />
          <StatusBadge status="Pending implementation" />
        </CardContent>
      </Card>
    </PageContainer>
  );
}
