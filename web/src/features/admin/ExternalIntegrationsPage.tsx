import { useQuery } from "@tanstack/react-query";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { ErrorState, LoadingState } from "@/components/StateViews";
import { IntegrationCard } from "./IntegrationCard";
import { fetchIntegrationsOverview } from "./api";

export interface ExternalIntegrationsPageProps {
  onConfigureTicketing: (provider: string) => void;
}

export function ExternalIntegrationsPage({ onConfigureTicketing }: ExternalIntegrationsPageProps) {
  const { apiClient, me } = useAuth();
  const canManage = hasPermission(me?.permissions ?? [], "admin.integrations_manage");

  const overviewQuery = useQuery({
    queryKey: ["admin", "integrations"],
    enabled: Boolean(apiClient),
    queryFn: async () => {
      if (!apiClient) {
        throw new Error("API client is not ready");
      }
      return fetchIntegrationsOverview(apiClient);
    },
  });

  if (overviewQuery.isLoading) {
    return <LoadingState label="Loading external integrations..." />;
  }

  if (overviewQuery.isError || !overviewQuery.data) {
    return (
      <ErrorState
        title="Unable to load external integrations"
        description={
          overviewQuery.error instanceof Error ? overviewQuery.error.message : "Unexpected API error"
        }
        onRetry={() => void overviewQuery.refetch()}
      />
    );
  }

  return (
    <div className="space-y-8">
      <div className="space-y-1">
        <h1 className="text-2xl font-bold tracking-tight">External Integrations</h1>
        <p className="text-sm text-muted-foreground">
          Configure external systems used by GAI workflows. Credentials are saved write-only in OpenBao and never returned to the browser.
        </p>
      </div>

      {overviewQuery.data.groups.map((group) => (
        <section key={group.key} aria-labelledby={`group-heading-${group.key}`} className="space-y-3">
          <div>
            <h2 id={`group-heading-${group.key}`} className="text-lg font-semibold">
              {group.title}
            </h2>
            <p className="text-xs text-muted-foreground">{group.description}</p>
          </div>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {group.cards.map((card) => (
              <IntegrationCard
                key={`${card.kind}-${card.provider}`}
                card={card}
                canManage={canManage}
                onConfigure={onConfigureTicketing}
              />
            ))}
          </div>
        </section>
      ))}
    </div>
  );
}
