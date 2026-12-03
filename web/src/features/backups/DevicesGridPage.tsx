import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  createGrid,
  type ColDef,
  type GridApi,
  type ICellRendererParams,
} from "ag-grid-community";
import {
  Bookmark,
  CheckSquare,
  Download,
  Lock,
  Play,
  RefreshCw,
  Search,
  Terminal,
  Trash2,
} from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateViews";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { getStatusConfig } from "@/lib/status";
import { createGaiGridTheme, registerAgGridModules } from "./AgGridTheme";
import {
  downloadVersionsZip,
  fetchAllDevices,
  fetchBackupSchedules,
  fetchCommandSets,
  startBackupJob,
  type DeviceSummary,
} from "./api";
import { BackupJobPanel } from "./BackupJobPanel";
import { DevicesLayout } from "./DevicesLayout";
import {
  deleteDeviceView,
  loadDeviceSavedViews,
  saveDeviceView,
  type SavedDeviceView,
} from "./SavedDeviceViews";
import { formatRruleLabel, matchesDeviceSelector, resolveBulkBackupSelection } from "./utils";

registerAgGridModules();

const KNOWN_PLATFORMS = ["nxos", "iosxe", "ios", "onyx", "asa", "ftd", "cumulus", "fmc"] as const;

export interface DevicesGridPageProps {
  onSelectDevice: (deviceId: number, targetType?: "device" | "manager") => void;
  onNavigate?: (path: string) => void;
  onOpenJob?: (jobRef: string) => void;
}

export function DevicesGridPage({
  onSelectDevice,
  onNavigate,
  onOpenJob,
}: DevicesGridPageProps) {
  const { apiClient, me } = useAuth();
  const queryClient = useQueryClient();
  const perms = me?.permissions ?? [];
  const canRead = hasPermission(perms, "device.read");
  const canBackup = hasPermission(perms, "device.backup");
  const canShow = hasPermission(perms, "device.show");
  const username = me?.username ?? "anonymous";

  const [siteFilter, setSiteFilter] = useState("");
  const [platformFilter, setPlatformFilter] = useState("");
  const [roleFilter, setRoleFilter] = useState("");
  const [searchText, setSearchText] = useState("");
  const [driftOnly, setDriftOnly] = useState(false);

  const [savedViews, setSavedViews] = useState<SavedDeviceView[]>([]);
  const [saveViewName, setSaveViewName] = useState("");

  const [selectedDevices, setSelectedDevices] = useState<DeviceSummary[]>([]);
  const [filteredCount, setFilteredCount] = useState(0);
  const [activeJobRef, setActiveJobRef] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const [showCommandTarget, setShowCommandTarget] = useState<DeviceSummary[] | null>(null);
  const [selectedCommandSetId, setSelectedCommandSetId] = useState<string>("");

  const gridHostRef = useRef<HTMLDivElement | null>(null);
  const gridApiRef = useRef<GridApi<DeviceSummary> | null>(null);

  useEffect(() => {
    void loadDeviceSavedViews(username).then(setSavedViews);
  }, [username]);

  const devicesQuery = useQuery({
    queryKey: ["devices", "all-fleet"],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchAllDevices(apiClient, { limit: 5000 });
    },
  });

  const schedulesQuery = useQuery({
    queryKey: ["backups", "schedules"],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) return [];
      return fetchBackupSchedules(apiClient);
    },
  });

  const commandSetsQuery = useQuery({
    queryKey: ["backups", "command-sets"],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) return [];
      return fetchCommandSets(apiClient);
    },
  });

  const allDevices = useMemo(
    () => (Array.isArray(devicesQuery.data) ? devicesQuery.data : []),
    [devicesQuery.data],
  );
  const schedules = useMemo(
    () => (Array.isArray(schedulesQuery.data) ? schedulesQuery.data : []),
    [schedulesQuery.data],
  );
  const commandSets = useMemo(
    () => (Array.isArray(commandSetsQuery.data) ? commandSetsQuery.data : []),
    [commandSetsQuery.data],
  );

  const nextScheduleByDeviceKey = useMemo(() => {
    const map = new Map<string, string>();
    const activeSchedules = schedules.filter((s) => s.enabled);
    for (const dev of allDevices) {
      for (const sch of activeSchedules) {
        if (matchesDeviceSelector(dev, sch.selector ?? {})) {
          map.set(`${dev.target_type ?? "device"}:${dev.id}`, formatRruleLabel(sch.rrule));
          break;
        }
      }
    }
    return map;
  }, [allDevices, schedules]);

  const siteOptions = useMemo(() => {
    const s = new Set<string>();
    for (const d of allDevices) {
      if (d.site) s.add(d.site);
    }
    return [...s].sort();
  }, [allDevices]);

  const roleOptions = useMemo(() => {
    const r = new Set<string>();
    for (const d of allDevices) {
      if (d.role) r.add(d.role);
    }
    return [...r].sort();
  }, [allDevices]);

  const filteredDevices = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    return allDevices.filter((dev) => {
      if (siteFilter && (dev.site ?? "") !== siteFilter) return false;
      if (platformFilter && dev.platform.toLowerCase() !== platformFilter.toLowerCase()) return false;
      if (roleFilter && (dev.role ?? "") !== roleFilter) return false;
      if (driftOnly && !dev.has_unresolved_drift) return false;
      if (q) {
        const hay = `${dev.name} ${dev.mgmt_host ?? ""} ${dev.site ?? ""} ${dev.role ?? ""} ${dev.platform} ${dev.os_version ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [allDevices, driftOnly, platformFilter, roleFilter, searchText, siteFilter]);

  const runBackupForTargets = useCallback(
    async (
      targets: readonly DeviceSummary[],
      useBulkSelector: boolean,
    ) => {
      if (!apiClient || targets.length === 0) return;
      setActionBusy(true);
      setActionError(null);
      try {
        const payload = useBulkSelector
          ? resolveBulkBackupSelection(targets, filteredDevices, allDevices.length, {
              site: siteFilter || undefined,
              platform: platformFilter || undefined,
              role: roleFilter || undefined,
              search: searchText || undefined,
              driftOnly,
            }).request
          : targets.some((t) => t.target_type === "manager")
            ? { device_names: targets.map((t) => t.name) }
            : { device_ids: targets.map((t) => t.id) };

        const started = await startBackupJob(apiClient, {
          kind: "config",
          backup_kind: "running",
          ...payload,
        });
        setActiveJobRef(started.workflow_id);
        void queryClient.invalidateQueries({ queryKey: ["backups", "list"] });
      } catch (err) {
        setActionError(err instanceof Error ? err.message : "Failed to start backup");
      } finally {
        setActionBusy(false);
      }
    },
    [
      allDevices.length,
      apiClient,
      driftOnly,
      filteredDevices,
      platformFilter,
      queryClient,
      roleFilter,
      searchText,
      siteFilter,
    ],
  );

  const openRunCommandsForTargets = useCallback(
    (targets: DeviceSummary[]) => {
      if (targets.length === 0) return;
      setShowCommandTarget(targets);
      const firstPlat = targets[0]?.platform.toLowerCase();
      const matching = commandSets.find((cs) => cs.platform.toLowerCase() === firstPlat) ?? commandSets[0];
      setSelectedCommandSetId(matching ? String(matching.id) : "");
    },
    [commandSets],
  );

  const runShowCommandsForTargets = useCallback(async () => {
    if (!apiClient || !showCommandTarget || showCommandTarget.length === 0 || !selectedCommandSetId) {
      return;
    }
    setActionBusy(true);
    setActionError(null);
    try {
      const hasManager = showCommandTarget.some((d) => d.target_type === "manager");
      const started = await startBackupJob(apiClient, {
        kind: "show",
        command_set_id: Number(selectedCommandSetId),
        ...(hasManager
          ? { device_names: showCommandTarget.map((d) => d.name) }
          : { device_ids: showCommandTarget.map((d) => d.id) }),
      });
      setShowCommandTarget(null);
      setActiveJobRef(started.workflow_id);
      void queryClient.invalidateQueries({ queryKey: ["backups", "list"] });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to start show commands");
    } finally {
      setActionBusy(false);
    }
  }, [apiClient, queryClient, selectedCommandSetId, showCommandTarget]);

  const handleDownloadLatestZip = useCallback(async () => {
    if (!apiClient || selectedDevices.length === 0) return;
    setActionBusy(true);
    setActionError(null);
    try {
      const sel = resolveBulkBackupSelection(
        selectedDevices,
        filteredDevices,
        allDevices.length,
        {
          site: siteFilter || undefined,
          platform: platformFilter || undefined,
          role: roleFilter || undefined,
          search: searchText || undefined,
          driftOnly,
        },
      );
      await downloadVersionsZip(apiClient, {
        ...(sel.request.all ? { all: true } : {}),
        ...(sel.request.selector ? { selector: sel.request.selector } : {}),
        ...(sel.request.device_ids ? { device_ids: sel.request.device_ids } : {}),
        ...(sel.request.device_names ? { device_names: sel.request.device_names } : {}),
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to download ZIP");
    } finally {
      setActionBusy(false);
    }
  }, [
    allDevices.length,
    apiClient,
    driftOnly,
    filteredDevices,
    platformFilter,
    roleFilter,
    searchText,
    selectedDevices,
    siteFilter,
  ]);

  const columnDefs = useMemo<ColDef<DeviceSummary>[]>(() => {
    const cols: ColDef<DeviceSummary>[] = [
      {
        headerName: "Device",
        field: "name",
        minWidth: 210,
        flex: 1.4,
        filter: "agTextColumnFilter",
        sortable: true,
        cellRenderer: (params: ICellRendererParams<DeviceSummary>) => {
          const dev = params.data;
          if (!dev) return "";
          const tType = dev.target_type === "manager" ? "manager" : "device";
          const href = tType === "manager" ? `/devices/manager/${dev.id}` : `/devices/${dev.id}`;
          const link = document.createElement("a");
          link.href = href;
          link.className = "font-medium text-primary underline underline-offset-2 dark:text-sky-300";
          link.textContent = dev.name;
          link.addEventListener("click", (ev) => {
            ev.preventDefault();
            onSelectDevice(dev.id, tType);
          });
          return link;
        },
      },
      {
        headerName: "Site",
        field: "site",
        minWidth: 110,
        flex: 0.7,
        filter: "agTextColumnFilter",
        sortable: true,
        valueFormatter: (p) => String(p.value || "—"),
      },
      {
        headerName: "Role",
        field: "role",
        minWidth: 120,
        flex: 0.8,
        filter: "agTextColumnFilter",
        sortable: true,
        valueFormatter: (p) => String(p.value || "—"),
      },
      {
        headerName: "Platform",
        field: "platform",
        minWidth: 100,
        flex: 0.65,
        filter: "agTextColumnFilter",
        sortable: true,
        valueFormatter: (p) => String(p.value || "").toUpperCase(),
      },
      {
        headerName: "OS version",
        field: "os_version",
        minWidth: 115,
        flex: 0.75,
        filter: "agTextColumnFilter",
        sortable: true,
        valueFormatter: (p) => String(p.value || "—"),
      },
      {
        headerName: "Last backup",
        field: "last_backup_at",
        minWidth: 195,
        flex: 1.15,
        filter: "agTextColumnFilter",
        sortable: true,
        cellRenderer: (params: ICellRendererParams<DeviceSummary>) => {
          const dev = params.data;
          if (!dev) return "";
          const wrap = document.createElement("div");
          wrap.className = "flex items-center gap-2";
          const status = dev.backup_enabled === false
            ? "not_configured"
            : dev.last_backup_status || "never";
          const cfg = getStatusConfig(status);
          const pill = document.createElement("span");
          pill.className = `inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${cfg.className}`;
          pill.textContent = cfg.label;
          wrap.appendChild(pill);
          if (dev.last_backup_at) {
            const ts = document.createElement("span");
            ts.className = "font-mono text-xs text-muted-foreground";
            ts.textContent = dev.last_backup_at.slice(0, 16).replace("T", " ");
            wrap.appendChild(ts);
          }
          return wrap;
        },
      },
      {
        headerName: "Changed?",
        field: "last_backup_changed",
        cellDataType: false,
        minWidth: 95,
        flex: 0.6,
        sortable: true,
        valueFormatter: (p) => (p.value === true ? "Yes" : p.value === false ? "No" : "—"),
      },
      {
        headerName: "Drift?",
        field: "has_unresolved_drift",
        minWidth: 130,
        flex: 0.85,
        sortable: true,
        cellRenderer: (params: ICellRendererParams<DeviceSummary>) => {
          const dev = params.data;
          if (!dev) return "";
          if (!dev.has_unresolved_drift) {
            const clean = document.createElement("span");
            clean.className = "text-xs text-muted-foreground";
            clean.textContent = "Clean";
            return clean;
          }
          const cfg = getStatusConfig("unresolved");
          const pill = document.createElement("span");
          pill.className = `inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${cfg.className}`;
          pill.textContent = cfg.label;
          return pill;
        },
      },
      {
        headerName: "Next schedule",
        minWidth: 145,
        flex: 0.9,
        valueGetter: (p) => {
          const dev = p.data;
          if (!dev) return "—";
          return (
            nextScheduleByDeviceKey.get(`${dev.target_type ?? "device"}:${dev.id}`) ?? "—"
          );
        },
      },
    ];

    if (canBackup || canShow) {
      cols.push({
        headerName: "Actions",
        colId: "row-actions",
        minWidth: 195,
        flex: 1.1,
        sortable: false,
        filter: false,
        cellRenderer: (params: ICellRendererParams<DeviceSummary>) => {
          const dev = params.data;
          if (!dev) return "";
          const wrap = document.createElement("div");
          wrap.className = "flex items-center gap-1.5 py-1";
          if (canBackup) {
            const bBtn = document.createElement("button");
            bBtn.type = "button";
            bBtn.className =
              "rounded border border-border bg-background px-2 py-0.5 text-xs font-medium text-foreground hover:bg-accent disabled:opacity-50";
            bBtn.textContent = "Back up now";
            bBtn.disabled = dev.backup_enabled === false;
            if (dev.not_configured_reason) bBtn.title = dev.not_configured_reason;
            bBtn.addEventListener("click", () => void runBackupForTargets([dev], false));
            wrap.appendChild(bBtn);
          }
          if (canShow) {
            const sBtn = document.createElement("button");
            sBtn.type = "button";
            sBtn.className =
              "rounded border border-border bg-background px-2 py-0.5 text-xs font-medium text-foreground hover:bg-accent disabled:opacity-50";
            sBtn.textContent = "Run commands";
            sBtn.disabled = dev.backup_enabled === false;
            sBtn.addEventListener("click", () => openRunCommandsForTargets([dev]));
            wrap.appendChild(sBtn);
          }
          return wrap;
        },
      });
    }
    return cols;
  }, [canBackup, canShow, nextScheduleByDeviceKey, onSelectDevice, openRunCommandsForTargets, runBackupForTargets]);

  useEffect(() => {
    const el = gridHostRef.current;
    if (!el) return;
    const api = createGrid<DeviceSummary>(el, {
      theme: createGaiGridTheme(),
      columnDefs,
      rowData: filteredDevices,
      getRowId: (p) => `${p.data.target_type ?? "device"}:${p.data.id}`,
      rowSelection: {
        mode: "multiRow",
        checkboxes: true,
        headerCheckbox: true,
        selectAll: "filtered",
        enableClickSelection: false,
      },
      selectionColumnDef: {
        headerName: "Select all",
        width: 48,
        pinned: "left",
        lockPinned: true,
        sortable: false,
      },
      suppressCellFocus: false,
      suppressColumnVirtualisation: false,
      defaultColDef: {
        resizable: true,
      },
      onSelectionChanged: (ev) => {
        const next = ev.api.getSelectedNodes().map((n) => n.data).filter((d): d is DeviceSummary => Boolean(d));
        setSelectedDevices((prev) =>
          prev.length === next.length &&
          prev.every((p, i) => {
            const other = next.at(i);
            return p.id === other?.id && p.target_type === other?.target_type;
          })
            ? prev
            : next,
        );
      },
      onFilterChanged: (ev) => {
        const nextCount = ev.api.getDisplayedRowCount();
        setFilteredCount((prev) => (prev === nextCount ? prev : nextCount));
      },
    });
    gridApiRef.current = api;
    return () => {
      api.destroy();
      gridApiRef.current = null;
    };
    // Create grid once when host mounts (or when grid first appears after load);
    // columnDefs and rowData updates happen via setGridOption below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [Boolean(devicesQuery.data && devicesQuery.data.length > 0)]);

  useEffect(() => {
    const api = gridApiRef.current;
    if (!api) return;
    api.setGridOption("columnDefs", columnDefs);
  }, [columnDefs]);

  useEffect(() => {
    const api = gridApiRef.current;
    if (!api) return;
    api.deselectAll();
    api.setGridOption("rowData", filteredDevices);
  }, [filteredDevices]);

  function handleSelectAllMatching() {
    const api = gridApiRef.current;
    if (api) {
      api.selectAllFiltered();
      setSelectedDevices(api.getSelectedNodes().map((n) => n.data).filter((d): d is DeviceSummary => Boolean(d)));
    } else {
      setSelectedDevices([...filteredDevices]);
    }
  }

  function handleClearSelection() {
    const api = gridApiRef.current;
    if (api) {
      api.deselectAll();
    }
    setSelectedDevices([]);
  }

  async function handleSaveView() {
    const clean = saveViewName.trim();
    if (!clean) return;
    const view: SavedDeviceView = {
      id: `${Date.now()}`,
      name: clean,
      createdAt: new Date().toISOString(),
      filters: {
        site: siteFilter,
        platform: platformFilter,
        role: roleFilter,
        search: searchText,
        driftOnly,
      },
    };
    const next = await saveDeviceView(username, view);
    setSavedViews(next);
    setSaveViewName("");
  }

  function applySavedView(view: SavedDeviceView) {
    setSiteFilter(view.filters.site);
    setPlatformFilter(view.filters.platform);
    setRoleFilter(view.filters.role);
    setSearchText(view.filters.search);
    setDriftOnly(view.filters.driftOnly);
  }

  async function handleDeleteView(id: string) {
    const next = await deleteDeviceView(username, id);
    setSavedViews(next);
  }

  const effectiveFilteredCount = filteredCount || filteredDevices.length;

  return (
    <DevicesLayout
      activeTab="inventory"
      title="Devices"
      description="All switches, routers, firewalls, and management appliances inventoried by GAI across sites and platforms."
      onNavigate={onNavigate}
      actions={
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => void devicesQuery.refetch()}
        >
          <RefreshCw className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </Button>
      }
    >
      {devicesQuery.isLoading ? (
        <LoadingState label="Loading device inventory..." />
      ) : devicesQuery.error ? (
        <ErrorState
          title="Could not load devices"
          description={devicesQuery.error instanceof Error ? devicesQuery.error.message : "Unknown error"}
          onRetry={() => void devicesQuery.refetch()}
        />
      ) : allDevices.length === 0 ? (
        <EmptyState
          title="No devices discovered"
          description="No devices or FMC managers are present in GAI yet."
        />
      ) : (
        <div className="space-y-4">
          {!canBackup && !canShow ? (
            <div
              role="status"
              className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-foreground"
            >
              <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>
                Running backups needs device.backup permission; running show commands needs device.show permission. Config downloads and version diffs remain available.
              </span>
            </div>
          ) : null}

          {actionError ? (
            <div role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
              {actionError}
            </div>
          ) : null}

          {/* Filters & Saved Views */}
          <Card>
            <CardHeader className="pb-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <CardTitle className="text-base">
                  Fleet inventory ({allDevices.length.toLocaleString()} devices)
                </CardTitle>
                <span className="text-xs text-muted-foreground">
                  Showing {effectiveFilteredCount.toLocaleString()} matching · {selectedDevices.length.toLocaleString()} selected
                </span>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
                <div className="space-y-1">
                  <Label htmlFor="devices-quick-search">Quick search</Label>
                  <div className="relative">
                    <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" aria-hidden="true" />
                    <Input
                      id="devices-quick-search"
                      aria-label="Quick search devices"
                      placeholder="Name, IP, site, OS..."
                      className="pl-8"
                      value={searchText}
                      onChange={(e) => setSearchText(e.target.value)}
                    />
                  </div>
                </div>

                <div className="space-y-1">
                  <Label htmlFor="devices-site-filter">Site</Label>
                  <select
                    id="devices-site-filter"
                    aria-label="Filter by site"
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                    value={siteFilter}
                    onChange={(e) => setSiteFilter(e.target.value)}
                  >
                    <option value="">All sites</option>
                    {siteOptions.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1">
                  <Label htmlFor="devices-platform-filter">Platform</Label>
                  <select
                    id="devices-platform-filter"
                    aria-label="Filter by platform"
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                    value={platformFilter}
                    onChange={(e) => setPlatformFilter(e.target.value)}
                  >
                    <option value="">All platforms</option>
                    {KNOWN_PLATFORMS.map((p) => (
                      <option key={p} value={p}>
                        {p.toUpperCase()}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1">
                  <Label htmlFor="devices-role-filter">Role</Label>
                  <select
                    id="devices-role-filter"
                    aria-label="Filter by role"
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                    value={roleFilter}
                    onChange={(e) => setRoleFilter(e.target.value)}
                  >
                    <option value="">All roles</option>
                    {roleOptions.map((r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="flex items-end pb-1.5">
                  <label className="flex cursor-pointer items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={driftOnly}
                      onChange={(e) => setDriftOnly(e.target.checked)}
                    />
                    <span>Unresolved drift only</span>
                  </label>
                </div>
              </div>

              {/* Saved views */}
              <div className="flex flex-wrap items-center gap-2 border-t pt-3">
                <span className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground">
                  <Bookmark className="h-3.5 w-3.5" aria-hidden="true" />
                  Saved views:
                </span>
                {savedViews.map((v) => (
                  <div key={v.id} className="inline-flex items-center rounded-md border bg-muted/40">
                    <button
                      type="button"
                      onClick={() => applySavedView(v)}
                      className="px-2.5 py-1 text-xs font-medium text-foreground hover:bg-accent"
                    >
                      {v.name}
                    </button>
                    <button
                      type="button"
                      aria-label={`Delete view ${v.name}`}
                      onClick={() => void handleDeleteView(v.id)}
                      className="border-l px-1.5 py-1 text-muted-foreground hover:text-destructive"
                    >
                      <Trash2 className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </div>
                ))}
                <div className="ml-auto flex items-center gap-1.5">
                  <Input
                    aria-label="Save current view name"
                    placeholder="View name..."
                    className="h-8 w-40 text-xs"
                    value={saveViewName}
                    onChange={(e) => setSaveViewName(e.target.value)}
                  />
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => void handleSaveView()}
                    disabled={!saveViewName.trim()}
                  >
                    Save view
                  </Button>
                </div>
              </div>

              {/* Selection + Bulk Action Toolbar */}
              <div
                aria-label="Bulk device actions"
                className="flex flex-wrap items-center justify-between gap-2 border-t pt-3"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={handleSelectAllMatching}
                    disabled={filteredDevices.length === 0}
                  >
                    <CheckSquare className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                    Select all matching ({effectiveFilteredCount.toLocaleString()})
                  </Button>
                  {selectedDevices.length > 0 ? (
                    <Button type="button" size="sm" variant="ghost" onClick={handleClearSelection}>
                      Clear ({selectedDevices.length.toLocaleString()})
                    </Button>
                  ) : null}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {canBackup ? (
                    <Button
                      type="button"
                      size="sm"
                      disabled={selectedDevices.length === 0 || actionBusy}
                      onClick={() => void runBackupForTargets(selectedDevices, true)}
                    >
                      <Play className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                      Back up selected
                    </Button>
                  ) : null}
                  {canShow ? (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={selectedDevices.length === 0 || actionBusy || commandSets.length === 0}
                      onClick={() => openRunCommandsForTargets(selectedDevices)}
                    >
                      <Terminal className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                      Run show commands
                    </Button>
                  ) : null}
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={selectedDevices.length === 0 || actionBusy}
                    onClick={() => void handleDownloadLatestZip()}
                  >
                    <Download className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                    Download latest ZIP
                  </Button>
                </div>
              </div>

              {/* AG Grid virtualised table */}
              <div
                ref={gridHostRef}
                data-testid="devices-ag-grid"
                aria-label="Device inventory table"
                className="h-[520px] w-full rounded-md border"
              />
            </CardContent>
          </Card>

          {activeJobRef ? (
            <BackupJobPanel
              jobRef={activeJobRef}
              onOpenJob={(ref) => {
                setActiveJobRef(ref);
                onOpenJob?.(ref);
              }}
              onClose={() => setActiveJobRef(null)}
            />
          ) : null}
        </div>
      )}

      {/* Command set picker dialog */}
      <Dialog
        open={showCommandTarget !== null}
        onOpenChange={(open) => {
          if (!open) setShowCommandTarget(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Run read-only show commands</DialogTitle>
            <DialogDescription>
              Choose a vetted command set to execute across {showCommandTarget?.length ?? 0} selected device(s).
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <div className="space-y-1">
              <Label htmlFor="dialog-command-set">Command set</Label>
              <select
                id="dialog-command-set"
                aria-label="Select command set"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={selectedCommandSetId}
                onChange={(e) => setSelectedCommandSetId(e.target.value)}
              >
                {commandSets.map((cs) => (
                  <option key={cs.id} value={String(cs.id)}>
                    {cs.name} [{cs.platform.toUpperCase()}] ({cs.commands?.length ?? 0} cmds)
                  </option>
                ))}
              </select>
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setShowCommandTarget(null)}>
              Cancel
            </Button>
            <Button
              type="button"
              disabled={!selectedCommandSetId || actionBusy}
              onClick={() => void runShowCommandsForTargets()}
            >
              Start show run
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </DevicesLayout>
  );
}
