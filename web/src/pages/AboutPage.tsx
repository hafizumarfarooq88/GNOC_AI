import { useQuery } from "@tanstack/react-query";
import { Info } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { getRoleLabel } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { StatusBadge } from "@/components/StatusBadge";
import { ErrorState, LoadingState } from "@/components/StateViews";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export function AboutPage() {
  const { apiClient, config, me } = useAuth();

  const readyQuery = useQuery({
    queryKey: ["gai", "ready"],
    enabled: Boolean(apiClient),
    queryFn: async () => {
      if (!apiClient) {
        throw new Error("API client unavailable");
      }
      const { data, response } = await apiClient.GET("/api/v1/ready");
      if (data) {
        return data;
      }
      if (response.status === 503) {
        return {
          status: "degraded" as const,
          checks: { database: "fail" as const, keycloak: "fail" as const, temporal: "fail" as const },
        };
      }
      throw new Error("Could not fetch API readiness");
    },
  });

  return (
    <PageContainer>
      <div className="flex items-center gap-2.5">
        <Info className="h-6 w-6 text-brand-deepBlue dark:text-sky-300" aria-hidden="true" />
        <h1 className="text-2xl font-bold tracking-tight text-foreground">About GAI Portal</h1>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">Build & Session</CardTitle>
            <CardDescription>Portal runtime metadata and signed-in identity.</CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="divide-y divide-border text-sm">
              <div className="flex justify-between py-2">
                <dt className="text-muted-foreground">Version</dt>
                <dd className="font-mono font-semibold text-foreground">
                  {config?.version ?? "0.1.0"}
                </dd>
              </div>
              <div className="flex justify-between py-2">
                <dt className="text-muted-foreground">Environment</dt>
                <dd className="font-mono font-semibold text-foreground">
                  {config?.envLabel ?? "LAB"}
                </dd>
              </div>
              <div className="flex justify-between py-2">
                <dt className="text-muted-foreground">User</dt>
                <dd className="font-mono font-semibold text-foreground">
                  {me?.username ?? "—"}
                </dd>
              </div>
              <div className="flex justify-between py-2">
                <dt className="text-muted-foreground">Role</dt>
                <dd className="font-semibold text-foreground">
                  {getRoleLabel(me?.roles ?? [])}
                </dd>
              </div>
              <div className="flex justify-between py-2">
                <dt className="text-muted-foreground">Permissions</dt>
                <dd className="font-mono font-semibold text-foreground">
                  {me?.permissions.length ?? 0}
                </dd>
              </div>
            </dl>
          </CardContent>
        </Card>

        {readyQuery.isLoading ? (
          <LoadingState label="Checking platform readiness..." />
        ) : readyQuery.isError ? (
          <ErrorState
            title="Readiness check unavailable"
            description="Could not query /api/v1/ready."
            onRetry={() => void readyQuery.refetch()}
          />
        ) : (
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <CardTitle className="text-lg">Platform Readiness</CardTitle>
                <StatusBadge status={readyQuery.data?.status ?? "degraded"} />
              </div>
              <CardDescription>Live probe from /api/v1/ready.</CardDescription>
            </CardHeader>
            <CardContent>
              <dl className="divide-y divide-border text-sm">
                <div className="flex items-center justify-between py-2">
                  <dt className="text-muted-foreground">Database</dt>
                  <dd>
                    <StatusBadge status={readyQuery.data?.checks.database ?? "fail"} />
                  </dd>
                </div>
                <div className="flex items-center justify-between py-2">
                  <dt className="text-muted-foreground">Keycloak</dt>
                  <dd>
                    <StatusBadge status={readyQuery.data?.checks.keycloak ?? "fail"} />
                  </dd>
                </div>
                <div className="flex items-center justify-between py-2">
                  <dt className="text-muted-foreground">Temporal</dt>
                  <dd>
                    <StatusBadge status={readyQuery.data?.checks.temporal ?? "fail"} />
                  </dd>
                </div>
              </dl>
            </CardContent>
          </Card>
        )}
      </div>
    </PageContainer>
  );
}
