import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  Clock,
  FolderCheck,
  Inbox,
  Network,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { getRoleLabel, hasPermission } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { ErrorState, LoadingState } from "@/components/StateViews";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  fetchDashboard,
  formatDurationSeconds,
  formatNextSyncTime,
  formatSharePercent,
  formatShortTimestamp,
} from "@/features/dashboard/api";
import { formatFcrStatusLabel, formatSourceLabel } from "@/features/fcrs/verdicts";

export function HomePage({ onNavigate }: { onNavigate: (path: string) => void }) {
  const { me, config, apiClient } = useAuth();
  const roleLabel = getRoleLabel(me?.roles ?? []);
  const canReadFcr = hasPermission(me?.permissions ?? [], "fcr.read");

  const dashboardQuery = useQuery({
    queryKey: ["dashboard", me?.username ?? ""],
    enabled: Boolean(apiClient) && canReadFcr,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchDashboard(apiClient);
    },
    refetchInterval: 15_000,
  });

  const navigateLink = (ev: React.MouseEvent<HTMLAnchorElement>, path: string) => {
    ev.preventDefault();
    onNavigate(path);
  };

  const data = dashboardQuery.data;
  const recentActivity = data?.recent_activity ?? [];
  const myFcrs = data?.my_fcrs ?? [];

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

      {!canReadFcr ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Portal overview</CardTitle>
            <CardDescription>
              Your role does not include FCR queue access. Use the navigation bar to open your permitted tools.
            </CardDescription>
          </CardHeader>
        </Card>
      ) : null}

      {canReadFcr && dashboardQuery.isLoading ? <LoadingState label="Loading dashboard..." /> : null}

      {canReadFcr && dashboardQuery.isError ? (
        <ErrorState
          title="Unable to load dashboard"
          description={
            dashboardQuery.error instanceof Error
              ? dashboardQuery.error.message
              : "Unexpected dashboard error"
          }
          onRetry={() => void dashboardQuery.refetch()}
        />
      ) : null}

      {canReadFcr && data ? (
        <>
          <section aria-label="Operational overview">
            <h2 className="mb-3 text-xs font-bold uppercase tracking-wider text-muted-foreground">
              Operational Overview
            </h2>
            <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-5">
              {/* Tile 1: FCRs this week & open now */}
              <Card className="flex flex-col justify-between p-5" data-testid="tile-fcrs-week">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <a
                      href={data.fcrs.this_week_link}
                      onClick={(ev) => navigateLink(ev, data.fcrs.this_week_link)}
                      className="text-xs font-bold uppercase tracking-wider text-muted-foreground underline-offset-2 hover:text-primary hover:underline"
                    >
                      FCRs this week
                    </a>
                    <span className="rounded-md bg-brand-steelBlue-light p-1.5 text-brand-steelBlue-dark dark:bg-blue-950 dark:text-sky-300">
                      <FolderCheck className="h-4 w-4" aria-hidden="true" />
                    </span>
                  </div>
                  <div className="mt-2 font-mono text-2xl font-black text-foreground">
                    {data.fcrs.received_this_week}
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    Since Monday 00:00 ({data.fcrs.server_timezone})
                  </p>
                </div>
                <div className="mt-3 border-t pt-2 text-xs">
                  <a
                    href={data.fcrs.open_now_link}
                    onClick={(ev) => navigateLink(ev, data.fcrs.open_now_link)}
                    className="font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                  >
                    {data.fcrs.open_now_exact === false
                      ? `${data.fcrs.open_now.toLocaleString("en-US")}+`
                      : data.fcrs.open_now}{" "}
                    open now
                  </a>
                </div>
              </Card>

              {/* Tile 2: Share already allowed */}
              <Card className="flex flex-col justify-between p-5" data-testid="tile-already-allowed">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <a
                      href={data.already_allowed.link}
                      onClick={(ev) => navigateLink(ev, data.already_allowed.link)}
                      className="text-xs font-bold uppercase tracking-wider text-muted-foreground underline-offset-2 hover:text-primary hover:underline"
                    >
                      Already allowed
                    </a>
                    <span className="rounded-md bg-brand-teal-light p-1.5 text-brand-teal-dark dark:bg-teal-950 dark:text-teal-300">
                      <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                    </span>
                  </div>
                  <div className="mt-2 font-mono text-2xl font-black text-foreground">
                    {formatSharePercent(
                      data.already_allowed.numerator,
                      data.already_allowed.denominator,
                      data.already_allowed.share,
                    )}
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {data.already_allowed.numerator} of {data.already_allowed.denominator} analysed FCRs ({data.already_allowed.window_days} d)
                  </p>
                </div>
                <div className="mt-3 border-t pt-2 text-xs text-muted-foreground">
                  Traffic already permitted
                </div>
              </Card>

              {/* Tile 3: Median time from intake to plan */}
              <Card className="flex flex-col justify-between p-5" data-testid="tile-median-plan">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <a
                      href={data.median_intake_to_plan.link}
                      onClick={(ev) => navigateLink(ev, data.median_intake_to_plan.link)}
                      className="text-xs font-bold uppercase tracking-wider text-muted-foreground underline-offset-2 hover:text-primary hover:underline"
                    >
                      Median time to plan
                    </a>
                    <span className="rounded-md bg-brand-steelBlue-light p-1.5 text-brand-steelBlue-dark dark:bg-blue-950 dark:text-sky-300">
                      <Clock className="h-4 w-4" aria-hidden="true" />
                    </span>
                  </div>
                  <div className="mt-2 font-mono text-2xl font-black text-foreground">
                    {formatDurationSeconds(data.median_intake_to_plan.median_seconds)}
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {data.median_intake_to_plan.sample_count > 0
                      ? `Across ${data.median_intake_to_plan.sample_count} planned FCRs (${data.median_intake_to_plan.window_days} d)`
                      : `No plans created in last ${data.median_intake_to_plan.window_days} days`}
                  </p>
                </div>
                <div className="mt-3 border-t pt-2 text-xs text-muted-foreground">
                  Intake to first plan
                </div>
              </Card>

              {/* Tile 4: Runs failed in 24 h */}
              <Card className="flex flex-col justify-between p-5" data-testid="tile-failed-runs">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <a
                      href={data.failed_runs.link}
                      onClick={(ev) => navigateLink(ev, data.failed_runs.link)}
                      className="text-xs font-bold uppercase tracking-wider text-muted-foreground underline-offset-2 hover:text-primary hover:underline"
                    >
                      Runs failed (24 h)
                    </a>
                    <span className="rounded-md bg-secondary p-1.5 text-foreground">
                      <AlertTriangle className="h-4 w-4" aria-hidden="true" />
                    </span>
                  </div>
                  <div className="mt-2 flex items-center gap-2">
                    <span className="font-mono text-2xl font-black text-foreground">
                      {data.failed_runs.count_24h}
                    </span>
                    <StatusBadge status={data.failed_runs.count_24h > 0 ? "failed" : "ok"} />
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    Execution runs failed in last {data.failed_runs.window_hours} h
                  </p>
                </div>
                <div className="mt-3 border-t pt-2 text-xs">
                  <a
                    href={data.failed_runs.link}
                    onClick={(ev) => navigateLink(ev, data.failed_runs.link)}
                    className="font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                  >
                    Filter failed runs
                  </a>
                </div>
              </Card>

              {/* Tile 5: Next NetBox sync */}
              <Card className="flex flex-col justify-between p-5" data-testid="tile-next-sync">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <a
                      href={data.netbox_sync.link}
                      onClick={(ev) => navigateLink(ev, data.netbox_sync.link)}
                      className="text-xs font-bold uppercase tracking-wider text-muted-foreground underline-offset-2 hover:text-primary hover:underline"
                    >
                      Next NetBox sync
                    </a>
                    <span className="rounded-md bg-brand-teal-light p-1.5 text-brand-teal-dark dark:bg-teal-950 dark:text-teal-300">
                      <Network className="h-4 w-4" aria-hidden="true" />
                    </span>
                  </div>
                  <div className="mt-2 font-mono text-xl font-black text-foreground">
                    {formatNextSyncTime(data.netbox_sync.status, data.netbox_sync.next_sync_at)}
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {data.netbox_sync.last_finished_at
                      ? `Last finished ${formatShortTimestamp(data.netbox_sync.last_finished_at)} (+${data.netbox_sync.interval_minutes} min)`
                      : "No NetBox sync has finished yet"}
                  </p>
                </div>
                <div className="mt-3 flex items-center justify-between border-t pt-2 text-xs">
                  <StatusBadge status={data.netbox_sync.status} />
                  <a
                    href={data.netbox_sync.link}
                    onClick={(ev) => navigateLink(ev, data.netbox_sync.link)}
                    className="font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                  >
                    Firewalls
                  </a>
                </div>
              </Card>
            </div>
          </section>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Recent Activity */}
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Terminal className="h-5 w-5 text-brand-deepBlue dark:text-sky-300" aria-hidden="true" />
                    <h2 className="text-lg font-semibold leading-none tracking-tight">Recent Activity</h2>
                  </div>
                  <Button variant="outline" size="sm" onClick={() => onNavigate("/runs")}>
                    View all runs
                  </Button>
                </div>
                <CardDescription>
                  Recent &amp; Running Runs alongside FCR status changes (last 20, newest first).
                </CardDescription>
              </CardHeader>
              <CardContent>
                {recentActivity.length === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    No recent runs or FCR status changes recorded yet.
                  </p>
                ) : (
                  <ul className="space-y-2">
                    {recentActivity.map((item) => (
                      <li
                        key={`${item.kind}-${item.id}`}
                        className="flex flex-wrap items-center justify-between gap-3 rounded-md border p-3 text-sm"
                      >
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <StatusBadge
                              status={
                                item.kind === "fcr_status"
                                  ? formatFcrStatusLabel(item.status)
                                  : item.status
                              }
                            />
                            {item.kind === "run" && item.status === "running" ? (
                              <span className="inline-flex items-center gap-1 rounded-full border border-sky-300 bg-brand-steelBlue-light px-2 py-0.5 text-xs font-semibold text-brand-steelBlue-dark dark:border-blue-800 dark:bg-blue-950 dark:text-blue-300">
                                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-primary dark:bg-sky-300" />
                                Live
                                <span className="sr-only">Live run in progress</span>
                              </span>
                            ) : null}
                            <span className="font-semibold text-foreground">{item.title}</span>
                            {item.fcr_number && item.kind === "run" ? (
                              <span className="font-mono text-xs text-muted-foreground">
                                {item.fcr_number}
                              </span>
                            ) : null}
                          </div>
                          <p className="truncate text-xs text-muted-foreground">
                            {[
                              item.subtitle,
                              item.actor ? `by ${item.actor}` : "",
                              formatShortTimestamp(item.occurred_at),
                            ]
                              .filter(Boolean)
                              .join(" · ")}
                          </p>
                        </div>

                        <a
                          href={item.link}
                          onClick={(ev) => navigateLink(ev, item.link)}
                          className="shrink-0 text-xs font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                        >
                          {item.kind === "run" ? "Open run console" : "Open FCR"}
                        </a>
                      </li>
                    ))}
                  </ul>
                )}
              </CardContent>
            </Card>

            {/* My FCRs */}
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Inbox className="h-5 w-5 text-brand-deepBlue dark:text-sky-300" aria-hidden="true" />
                    <h2 className="text-lg font-semibold leading-none tracking-tight">My FCRs</h2>
                  </div>
                  <Button variant="outline" size="sm" onClick={() => onNavigate("/changes")}>
                    View FCR queue
                  </Button>
                </div>
                <CardDescription>
                  Last 20 FCRs you uploaded, requested, approved, or ran a check on.
                </CardDescription>
              </CardHeader>
              <CardContent>
                {myFcrs.length === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    No FCRs linked to your account yet.
                  </p>
                ) : (
                  <ul className="space-y-2">
                    {myFcrs.map((fcr) => {
                      const label = fcr.fcr_number || fcr.jira_key || fcr.gnoc_cr_number || `FCR-${fcr.id}`;
                      return (
                        <li
                          key={fcr.id}
                          className="flex flex-wrap items-center justify-between gap-3 rounded-md border p-3 text-sm"
                        >
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <StatusBadge status={formatFcrStatusLabel(fcr.status)} />
                              <a
                                href={`/changes/${fcr.id}`}
                                onClick={(ev) => navigateLink(ev, `/changes/${fcr.id}`)}
                                className="font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                              >
                                {label}
                              </a>
                              <span className="rounded-full border px-2 py-0.5 text-xs text-muted-foreground">
                                {formatSourceLabel(fcr.source)}
                              </span>
                            </div>
                            <p className="truncate text-xs text-muted-foreground">
                              {[
                                fcr.summary || "(no summary)",
                                (fcr.devices ?? []).join(", "),
                                formatShortTimestamp(fcr.received_at),
                              ]
                                .filter(Boolean)
                                .join(" · ")}
                            </p>
                          </div>
                          {fcr.has_running_run && fcr.active_run_id ? (
                            <a
                              href={`/runs/${fcr.active_run_id}`}
                              onClick={(ev) => navigateLink(ev, `/runs/${fcr.active_run_id}`)}
                              className="shrink-0 text-xs font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                            >
                              Live run
                            </a>
                          ) : null}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </CardContent>
            </Card>
          </div>
        </>
      ) : null}
    </PageContainer>
  );
}
