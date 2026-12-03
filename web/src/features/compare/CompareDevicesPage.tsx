import { Suspense, lazy, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeftRight } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { ErrorState, LoadingState } from "@/components/StateViews";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { ConfigVersionKind } from "@/features/backups/api";
import { compareConfigs, fetchAllDevices } from "@/features/backups/api";
import { DevicesLayout } from "@/features/backups/DevicesLayout";
import { applyIgnoreMaskedValues } from "@/features/backups/utils";

const LazyMonacoDiffViewer = lazy(() =>
  import("@/features/devices/MonacoDiffViewer").then((m) => ({ default: m.MonacoDiffViewer })),
);

export interface CompareDevicesPageProps {
  initialLeft?: string;
  initialRight?: string;
  initialSection?: string;
  onNavigate?: (path: string) => void;
}

export function CompareDevicesPage({
  initialLeft = "",
  initialRight = "",
  initialSection = "",
  onNavigate,
}: CompareDevicesPageProps) {
  const { apiClient, me } = useAuth();
  const canRead = hasPermission(me?.permissions ?? [], "device.read");

  const [leftDevice, setLeftDevice] = useState(initialLeft);
  const [rightDevice, setRightDevice] = useState(initialRight);
  const [section, setSection] = useState(initialSection);
  const [kind, setKind] = useState<ConfigVersionKind>("running");
  const [sideBySide, setSideBySide] = useState(true);
  const [ignoreMasked, setIgnoreMasked] = useState(false);

  const devicesQuery = useQuery({
    queryKey: ["devices", "all-fleet"],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) return [];
      return fetchAllDevices(apiClient, { limit: 5000 });
    },
  });

  const devices = useMemo(() => devicesQuery.data ?? [], [devicesQuery.data]);
  const activeLeftDevice = leftDevice || devices[0]?.name || "";
  const activeRightDevice = rightDevice || devices[1]?.name || "";

  const compareQuery = useQuery({
    queryKey: ["backups", "compare", activeLeftDevice, activeRightDevice, section, kind],
    enabled:
      Boolean(apiClient) &&
      canRead &&
      activeLeftDevice.trim().length > 0 &&
      activeRightDevice.trim().length > 0,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return compareConfigs(apiClient, {
        left: activeLeftDevice.trim(),
        right: activeRightDevice.trim(),
        section: section.trim() || undefined,
        kind,
      });
    },
  });

  const diffContents = useMemo(() => {
    const rawLeft = compareQuery.data?.left_content ?? "";
    const rawRight = compareQuery.data?.right_content ?? "";
    if (!ignoreMasked) {
      return { original: rawLeft, modified: rawRight, maskedLinesIgnored: 0 };
    }
    return applyIgnoreMaskedValues(rawLeft, rawRight);
  }, [compareQuery.data?.left_content, compareQuery.data?.right_content, ignoreMasked]);

  return (
    <DevicesLayout
      activeTab="compare"
      title="Compare Across Devices"
      description="Compare full configurations or specific top-level sections (interfaces, ACLs, routing blocks) across two devices."
      onNavigate={onNavigate}
    >
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <CardTitle className="text-base">Comparison controls</CardTitle>
              <CardDescription>
                Pick two devices and an optional section header such as{" "}
                <code className="font-mono">interface Vlan200</code> or an ACL name.
              </CardDescription>
            </div>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => {
                setLeftDevice(activeRightDevice);
                setRightDevice(activeLeftDevice);
              }}
            >
              <ArrowLeftRight className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              Swap devices
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
            <div className="space-y-1">
              <Label htmlFor="cmp-left">Left device</Label>
              <select
                id="cmp-left"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={activeLeftDevice}
                onChange={(e) => setLeftDevice(e.target.value)}
              >
                <option value="">Choose left device...</option>
                {devices.map((d) => (
                  <option key={`${d.target_type}:${d.id}`} value={d.name}>
                    {d.name} ({d.platform})
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <Label htmlFor="cmp-right">Right device</Label>
              <select
                id="cmp-right"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={activeRightDevice}
                onChange={(e) => setRightDevice(e.target.value)}
              >
                <option value="">Choose right device...</option>
                {devices.map((d) => (
                  <option key={`${d.target_type}:${d.id}`} value={d.name}>
                    {d.name} ({d.platform})
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <Label htmlFor="cmp-section">Section filter (optional)</Label>
              <Input
                id="cmp-section"
                placeholder="e.g. interface Vlan200"
                value={section}
                onChange={(e) => setSection(e.target.value)}
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="cmp-kind">Config kind</Label>
              <select
                id="cmp-kind"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={kind}
                onChange={(e) => {
                  const v = e.target.value;
                  setKind(v === "startup" ? "startup" : "running");
                }}
              >
                <option value="running">Running</option>
                <option value="startup">Startup</option>
              </select>
            </div>
          </div>

          {/* Quick section suggestions */}
          {(compareQuery.data?.available_sections ?? []).length > 0 ? (
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-muted-foreground">Detected sections:</span>
              <Button
                type="button"
                size="sm"
                variant={section === "" ? "secondary" : "ghost"}
                onClick={() => setSection("")}
              >
                All
              </Button>
              {(compareQuery.data?.available_sections ?? []).slice(0, 10).map((sec) => (
                <Button
                  key={sec}
                  type="button"
                  size="sm"
                  variant={section === sec ? "secondary" : "outline"}
                  onClick={() => setSection(sec)}
                >
                  {sec}
                </Button>
              ))}
            </div>
          ) : null}

          <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-3">
            <div className="flex items-center gap-2">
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

            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={ignoreMasked}
                onChange={(e) => setIgnoreMasked(e.target.checked)}
              />
              <span>Ignore masked values</span>
            </label>
          </div>
        </CardContent>
      </Card>

      {compareQuery.isLoading ? (
        <LoadingState label="Comparing device configurations..." />
      ) : compareQuery.error ? (
        <ErrorState
          title="Could not compare devices"
          description={compareQuery.error instanceof Error ? compareQuery.error.message : "Compare error"}
          onRetry={() => void compareQuery.refetch()}
        />
      ) : compareQuery.data ? (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">
              {compareQuery.data.left_device_name} vs {compareQuery.data.right_device_name}
              {compareQuery.data.section ? ` (${compareQuery.data.section})` : ""}
            </CardTitle>
            <CardDescription>
              +{compareQuery.data.config_diff.added_lines} / -{compareQuery.data.config_diff.removed_lines} lines
              {ignoreMasked && diffContents.maskedLinesIgnored > 0
                ? ` · ${diffContents.maskedLinesIgnored} masked hash-only line(s) suppressed`
                : ""}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Suspense fallback={<LoadingState label="Loading diff viewer..." />}>
              <LazyMonacoDiffViewer
                title={`${compareQuery.data.left_device_name} -> ${compareQuery.data.right_device_name}`}
                original={diffContents.original}
                modified={diffContents.modified}
                renderSideBySide={sideBySide}
                heightClass="h-[460px]"
              />
            </Suspense>
          </CardContent>
        </Card>
      ) : null}
    </DevicesLayout>
  );
}
