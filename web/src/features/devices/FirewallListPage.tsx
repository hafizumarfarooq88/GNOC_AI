import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Search, Shield } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateViews";
import { StatusBadge } from "@/components/StatusBadge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { fetchDevicesList } from "./api";

export interface FirewallListPageProps {
  onSelectDevice: (deviceId: number) => void;
}

export function FirewallListPage({ onSelectDevice }: FirewallListPageProps) {
  const { apiClient, me } = useAuth();
  const canRead =
    hasPermission(me?.permissions ?? [], "device.read") &&
    hasPermission(me?.permissions ?? [], "fcr.read");

  const [searchText, setSearchText] = useState("");
  const [platformFilter, setPlatformFilter] = useState("");
  const [siteFilter, setSiteFilter] = useState("");

  const devicesQuery = useQuery({
    queryKey: ["devices", "list", platformFilter, siteFilter],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchDevicesList(apiClient, {
        platform: platformFilter || undefined,
        site: siteFilter.trim() || undefined,
        limit: 200,
      });
    },
  });

  const filteredDevices = useMemo(() => {
    const items = devicesQuery.data ?? [];
    const needle = searchText.trim().toLowerCase();
    if (!needle) return items;
    return items.filter((d) =>
      [d.name, d.site, d.platform, d.mgmt_host, d.manager_name, d.role]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(needle),
    );
  }, [devicesQuery.data, searchText]);

  if (!canRead) {
    return (
      <PageContainer>
        <ErrorState
          title="Permission denied"
          description="Your role requires device.read and fcr.read permissions to view firewalls."
        />
      </PageContainer>
    );
  }

  return (
    <PageContainer>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-bold tracking-tight">Firewalls</h1>
          <p className="text-sm text-muted-foreground">
            Managed ASA and FTD firewalls with NetBox IPAM context, sync health, and configuration time machine.
          </p>
        </div>
        <span className="rounded-md border bg-card px-3 py-1.5 text-xs font-semibold">
          Total: {filteredDevices.length}
        </span>
      </div>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">Filter Firewalls</CardTitle>
          <CardDescription>Search by firewall name, site, manager, or management IP.</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div className="space-y-1">
            <Label htmlFor="fw-search">Search</Label>
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                id="fw-search"
                className="pl-8"
                placeholder="Name, site, or IP..."
                value={searchText}
                onChange={(e) => setSearchText(e.target.value)}
              />
            </div>
          </div>

          <div className="space-y-1">
            <Label htmlFor="fw-platform">Platform</Label>
            <select
              id="fw-platform"
              className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
              value={platformFilter}
              onChange={(e) => setPlatformFilter(e.target.value)}
            >
              <option value="">All platforms</option>
              <option value="asa">ASA</option>
              <option value="ftd">FTD</option>
            </select>
          </div>

          <div className="space-y-1">
            <Label htmlFor="fw-site">Site</Label>
            <Input
              id="fw-site"
              placeholder="e.g. DC1"
              value={siteFilter}
              onChange={(e) => setSiteFilter(e.target.value)}
            />
          </div>
        </CardContent>
      </Card>

      {devicesQuery.isLoading ? <LoadingState label="Loading firewalls..." /> : null}

      {devicesQuery.isError ? (
        <ErrorState
          title="Unable to load firewalls"
          description={
            devicesQuery.error instanceof Error ? devicesQuery.error.message : "Unexpected error"
          }
          onRetry={() => void devicesQuery.refetch()}
        />
      ) : null}

      {!devicesQuery.isLoading && !devicesQuery.isError && filteredDevices.length === 0 ? (
        <EmptyState
          title="No firewalls found"
          description="No managed firewalls match your current filters."
        />
      ) : null}

      {!devicesQuery.isLoading && !devicesQuery.isError && filteredDevices.length > 0 ? (
        <Card>
          <CardContent className="pt-6">
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b text-xs uppercase text-muted-foreground">
                    <th scope="col" className="py-2 pr-3">Name</th>
                    <th scope="col" className="py-2 pr-3">Platform</th>
                    <th scope="col" className="py-2 pr-3">Site</th>
                    <th scope="col" className="py-2 pr-3">Manager</th>
                    <th scope="col" className="py-2 pr-3">HA Mode</th>
                    <th scope="col" className="py-2 pr-3">State</th>
                    <th scope="col" className="py-2">Last Collected</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredDevices.map((dev) => (
                    <tr key={dev.id} className="border-b last:border-b-0">
                      <td className="py-2.5 pr-3 font-medium">
                        <a
                          href={`/firewalls/${dev.id}`}
                          onClick={(ev) => {
                            ev.preventDefault();
                            onSelectDevice(dev.id);
                          }}
                          className="inline-flex items-center gap-1.5 font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                        >
                          <Shield className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          {dev.name}
                        </a>
                      </td>
                      <td className="py-2.5 pr-3 uppercase font-mono text-xs">{dev.platform}</td>
                      <td className="py-2.5 pr-3">{dev.site || "—"}</td>
                      <td className="py-2.5 pr-3">{dev.manager_name || "Standalone / Direct"}</td>
                      <td className="py-2.5 pr-3">{dev.ha_mode || "—"}</td>
                      <td className="py-2.5 pr-3">
                        <StatusBadge status={dev.enabled ? "enabled" : "disabled"} />
                      </td>
                      <td className="py-2.5 font-mono text-xs text-muted-foreground">
                        {dev.last_collected_at ?? "Never"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      ) : null}
    </PageContainer>
  );
}
