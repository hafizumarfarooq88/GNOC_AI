import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  AllCommunityModule,
  ModuleRegistry,
  createGrid,
  themeQuartz,
  type ColDef,
  type GridApi,
} from "ag-grid-community";
import { Bookmark, Download, Plus, Search, Trash2, Upload } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateViews";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { getStatusConfig } from "@/lib/status";
import { fetchDevicesList } from "@/features/devices/api";
import {
  fetchFcrList,
  searchPortal,
  triggerBrowserDownload,
  type FcrSortOrder,
  type FcrSummary,
} from "./api";
import {
  deleteSavedView,
  loadSavedViews,
  saveView,
  type SavedQueueFilters,
  type SavedQueueView,
} from "./SavedViews";
import {
  formatAgeLabel,
  formatFcrStatusLabel,
  formatFcrTotalLabel,
  formatSourceLabel,
} from "./verdicts";

ModuleRegistry.registerModules([AllCommunityModule]);

export interface FcrQueuePageProps {
  onSelectFcr: (fcrId: number) => void;
  onSelectRun?: (runId: string) => void;
  onSelectDevice?: (deviceId: number) => void;
  onUploadFcr?: () => void;
}

function escapeCsvCell(val: string | number | null | undefined): string {
  const s = val == null ? "" : String(val);
  // Prevent CSV formula injection when opened in spreadsheet tools.
  const neutralized = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  if (/[",\n\r]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

function buildQueueCsv(items: readonly FcrSummary[]): string {
  const header = [
    "ID",
    "Number",
    "GNOC CR",
    "GCR",
    "SD Ticket",
    "Source",
    "Summary",
    "Status",
    "Firewalls",
    "Requester",
    "Rule Owner",
    "Flows",
    "Received At",
  ].join(",");
  const rows = items.map((row) =>
    [
      row.id,
      row.fcr_number || row.jira_key || `FCR-${row.id}`,
      row.gnoc_cr_number || "",
      row.gcr_number || "",
      row.sd_ticket || "",
      formatSourceLabel(row.source),
      row.summary || "",
      formatFcrStatusLabel(row.status),
      (row.devices ?? []).join("; "),
      row.requester || "",
      row.rule_owner || "",
      row.flow_count,
      row.received_at,
    ]
      .map(escapeCsvCell)
      .join(","),
  );
  return `${header}\n${rows.join("\n")}\n`;
}

function readInitialQueueSearch() {
  if (typeof window === "undefined") {
    return { status: "", dateFrom: "", openOnly: false };
  }
  const sp = new URLSearchParams(window.location.search);
  const rawOpen = (sp.get("open") ?? "").toLowerCase();
  return {
    status: sp.get("status") ?? "",
    dateFrom: sp.get("date_from") ?? "",
    openOnly: rawOpen === "1" || rawOpen === "true",
  };
}

export function FcrQueuePage({
  onSelectFcr,
  onSelectRun,
  onSelectDevice,
  onUploadFcr,
}: FcrQueuePageProps) {
  const { apiClient, me } = useAuth();
  const canRead = hasPermission(me?.permissions ?? [], "fcr.read");
  const canSubmit = hasPermission(me?.permissions ?? [], "fcr.submit");
  const canReadDevices = canRead && hasPermission(me?.permissions ?? [], "device.read");
  const username = me?.username ?? "anonymous";

  const initialQuery = useMemo(() => readInitialQueueSearch(), []);
  const [statusFilter, setStatusFilter] = useState(initialQuery.status);
  const [openOnlyFilter, setOpenOnlyFilter] = useState(initialQuery.openOnly);
  const [dateFromFilter, setDateFromFilter] = useState(initialQuery.dateFrom);
  const [sourceFilter, setSourceFilter] = useState<"word_upload" | "inbox" | "jira" | "">("");
  const [deviceFilter, setDeviceFilter] = useState("");
  const [siteFilter, setSiteFilter] = useState("");
  const [requesterFilter, setRequesterFilter] = useState("");
  const [sortOrder, setSortOrder] = useState<FcrSortOrder>("received_at_desc");
  const [limit, setLimit] = useState(50);
  const [offset, setOffset] = useState(0);

  const [searchInput, setSearchInput] = useState("");
  const [submittedSearch, setSubmittedSearch] = useState("");

  const [savedViews, setSavedViews] = useState<SavedQueueView[]>([]);
  const [viewName, setViewName] = useState("");

  const gridHostRef = useRef<HTMLDivElement | null>(null);
  const gridApiRef = useRef<GridApi<FcrSummary> | null>(null);

  useEffect(() => {
    let active = true;
    void loadSavedViews(username).then((views) => {
      if (active) setSavedViews(views);
    });
    return () => {
      active = false;
    };
  }, [username]);

  const listQuery = useQuery({
    queryKey: [
      "fcrs",
      "list",
      statusFilter,
      openOnlyFilter,
      dateFromFilter,
      sourceFilter,
      deviceFilter,
      siteFilter,
      requesterFilter,
      sortOrder,
      limit,
      offset,
    ],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchFcrList(apiClient, {
        status: statusFilter || undefined,
        open: openOnlyFilter || undefined,
        date_from: dateFromFilter || undefined,
        source: sourceFilter || undefined,
        device: deviceFilter.trim() || undefined,
        site: siteFilter.trim() || undefined,
        requester: requesterFilter.trim() || undefined,
        sort: sortOrder,
        limit,
        offset,
      });
    },
  });

  const searchQuery = useQuery({
    queryKey: ["fcrs", "search", submittedSearch],
    enabled: Boolean(apiClient) && canRead && submittedSearch.trim().length > 0,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return searchPortal(apiClient, submittedSearch.trim());
    },
  });

  const devicesQuery = useQuery({
    queryKey: ["devices", "queue-links"],
    enabled: Boolean(apiClient) && canReadDevices,
    retry: false,
    queryFn: async () => {
      if (!apiClient) return [];
      try {
        return await fetchDevicesList(apiClient, { limit: 200 });
      } catch {
        return [];
      }
    },
  });

  const deviceIdByName = useMemo(() => {
    const map = new Map<string, number>();
    for (const d of devicesQuery.data ?? []) {
      map.set(d.name, d.id);
    }
    return map;
  }, [devicesQuery.data]);

  const displayedItems = useMemo(() => {
    const items = listQuery.data?.items ?? [];
    if (!submittedSearch.trim() || !searchQuery.data) {
      return items;
    }
    const matchingIds = new Set(
      searchQuery.data.hits
        .filter((h) => h.kind === "fcr" || h.kind === "rule")
        .map((h) => Number(h.id)),
    );
    if (matchingIds.size === 0) {
      const needle = submittedSearch.trim().toLowerCase();
      return items.filter((item) =>
        [
          item.fcr_number,
          item.jira_key,
          item.gnoc_cr_number,
          item.gcr_number,
          item.sd_ticket,
          item.summary,
          item.requester,
          item.rule_owner,
          ...(item.devices ?? []),
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase()
          .includes(needle),
      );
    }
    return items.filter((item) => matchingIds.has(item.id));
  }, [listQuery.data, searchQuery.data, submittedSearch]);

  const columnDefs = useMemo<ColDef<FcrSummary>[]>(
    () => [
      {
        headerName: "FCR / CR",
        field: "fcr_number",
        minWidth: 165,
        valueGetter: (p) => p.data?.fcr_number || p.data?.jira_key || `FCR-${p.data?.id ?? ""}`,
        cellRenderer: (params: { data?: FcrSummary }) => {
          const row = params.data;
          if (!row) return null;
          const wrap = document.createElement("div");
          wrap.className = "flex items-center gap-2";
          const link = document.createElement("a");
          link.href = `/changes/${row.id}`;
          link.className = "font-semibold text-primary underline underline-offset-2 dark:text-sky-300";
          link.textContent = row.fcr_number || row.jira_key || `FCR-${row.id}`;
          link.addEventListener("click", (ev) => {
            ev.preventDefault();
            onSelectFcr(row.id);
          });
          wrap.appendChild(link);
          if (row.gnoc_cr_number) {
            const sub = document.createElement("span");
            sub.className = "text-xs text-muted-foreground";
            sub.textContent = row.gnoc_cr_number;
            wrap.appendChild(sub);
          }
          if (row.has_running_run) {
            const pulseEl = document.createElement(row.active_run_id ? "a" : "span");
            if (row.active_run_id && pulseEl instanceof HTMLAnchorElement) {
              const runTargetId = row.active_run_id;
              pulseEl.href = `/runs/${runTargetId}`;
              pulseEl.addEventListener("click", (ev) => {
                if (onSelectRun) {
                  ev.preventDefault();
                  onSelectRun(runTargetId);
                }
              });
            }
            pulseEl.className =
              "inline-flex items-center gap-1 rounded-full border border-sky-300 bg-brand-steelBlue-light px-1.5 py-0.5 text-[11px] font-semibold text-brand-steelBlue-dark dark:border-blue-800 dark:bg-blue-950 dark:text-blue-300";
            const dot = document.createElement("span");
            dot.className = "h-1.5 w-1.5 animate-pulse rounded-full bg-primary dark:bg-sky-300";
            dot.setAttribute("aria-hidden", "true");
            const txt = document.createElement("span");
            txt.textContent = "Running";
            const sr = document.createElement("span");
            sr.className = "sr-only";
            sr.textContent = "Live run in progress";
            pulseEl.appendChild(dot);
            pulseEl.appendChild(txt);
            pulseEl.appendChild(sr);
            wrap.appendChild(pulseEl);
          }
          return wrap;
        },
      },
      {
        headerName: "Source",
        field: "source",
        minWidth: 120,
        valueGetter: (p) => (p.data ? formatSourceLabel(p.data.source) : ""),
        cellRenderer: (params: { data?: FcrSummary }) => {
          const row = params.data;
          if (!row) return null;
          const badge = document.createElement("span");
          badge.className =
            "inline-flex items-center rounded-full border border-border bg-secondary px-2 py-0.5 text-xs font-medium text-secondary-foreground";
          badge.textContent = formatSourceLabel(row.source);
          return badge;
        },
      },
      {
        headerName: "Status",
        field: "status",
        minWidth: 145,
        valueGetter: (p) => (p.data ? formatFcrStatusLabel(p.data.status) : ""),
        cellRenderer: (params: { data?: FcrSummary }) => {
          const row = params.data;
          if (!row) return null;
          const friendly = formatFcrStatusLabel(row.status);
          const cfg = getStatusConfig(friendly);
          const span = document.createElement("span");
          span.className = `inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-semibold ${cfg.className}`;
          span.textContent = cfg.label;
          return span;
        },
      },
      {
        headerName: "SD Ticket",
        field: "sd_ticket",
        minWidth: 115,
        valueGetter: (p) => p.data?.sd_ticket || "—",
      },
      {
        headerName: "GCR",
        field: "gcr_number",
        minWidth: 120,
        valueGetter: (p) => p.data?.gcr_number || "—",
      },
      {
        headerName: "GNOC CR",
        field: "gnoc_cr_number",
        minWidth: 135,
        valueGetter: (p) => p.data?.gnoc_cr_number || "—",
      },
      {
        headerName: "Summary",
        field: "summary",
        flex: 1,
        minWidth: 220,
        valueGetter: (p) => p.data?.summary || "(no summary)",
      },
      {
        headerName: "Firewalls",
        field: "devices",
        minWidth: 165,
        valueGetter: (p) => (p.data?.devices?.length ? p.data.devices.join(", ") : "Pending"),
        cellRenderer: (params: { data?: FcrSummary }) => {
          const devs = params.data?.devices ?? [];
          if (devs.length === 0) {
            const pending = document.createElement("span");
            pending.className = "text-muted-foreground";
            pending.textContent = "Pending";
            return pending;
          }
          const wrap = document.createElement("div");
          wrap.className = "flex flex-wrap items-center gap-1.5";
          devs.forEach((devName, idx) => {
            const devId = deviceIdByName.get(devName);
            if (devId != null) {
              const link = document.createElement("a");
              link.href = `/firewalls/${devId}`;
              link.className = "font-medium text-primary underline underline-offset-2 dark:text-sky-300";
              link.textContent = devName;
              link.addEventListener("click", (ev) => {
                if (onSelectDevice) {
                  ev.preventDefault();
                  onSelectDevice(devId);
                }
              });
              wrap.appendChild(link);
            } else {
              const txt = document.createElement("span");
              txt.textContent = devName;
              wrap.appendChild(txt);
            }
            if (idx < devs.length - 1) {
              const sep = document.createElement("span");
              sep.textContent = ",";
              wrap.appendChild(sep);
            }
          });
          return wrap;
        },
      },
      {
        headerName: "Owner",
        field: "rule_owner",
        minWidth: 140,
        valueGetter: (p) => p.data?.rule_owner || p.data?.requester || "—",
      },
      {
        headerName: "Age",
        field: "received_at",
        width: 90,
        valueGetter: (p) => (p.data ? formatAgeLabel(p.data.received_at) : "—"),
      },
      {
        headerName: "Flows",
        field: "flow_count",
        width: 85,
      },
    ],
    [onSelectFcr, onSelectRun, onSelectDevice, deviceIdByName],
  );

  useEffect(() => {
    const el = gridHostRef.current;
    if (!el) return;
    const gaiGridTheme = themeQuartz.withParams({
      backgroundColor: "hsl(var(--card))",
      foregroundColor: "hsl(var(--foreground))",
      chromeBackgroundColor: "hsl(var(--muted))",
      headerBackgroundColor: "hsl(var(--muted))",
      headerTextColor: "hsl(var(--foreground))",
      oddRowBackgroundColor: "hsl(var(--card))",
      borderColor: "hsl(var(--border))",
      rowHoverColor: "hsl(var(--accent))",
      fontFamily: "inherit",
    });
    const api = createGrid<FcrSummary>(el, {
      theme: gaiGridTheme,
      columnDefs,
      rowData: [],
      domLayout: "autoHeight",
      suppressCellFocus: false,
      suppressColumnVirtualisation: true,
      defaultColDef: {
        sortable: false,
        resizable: true,
      },
    });
    gridApiRef.current = api;
    return () => {
      api.destroy();
      gridApiRef.current = null;
    };
  }, [columnDefs]);

  useEffect(() => {
    gridApiRef.current?.setGridOption("rowData", displayedItems);
  }, [displayedItems, columnDefs]);

  const handleSaveView = async () => {
    const trimmed = viewName.trim();
    if (!trimmed) return;
    const filters: SavedQueueFilters = {
      status: statusFilter || undefined,
      source: sourceFilter || undefined,
      device: deviceFilter.trim() || undefined,
      site: siteFilter.trim() || undefined,
      requester: requesterFilter.trim() || undefined,
      sort: sortOrder,
      limit,
    };
    const next = await saveView(username, {
      id: `${Date.now()}`,
      name: trimmed,
      filters,
    });
    setSavedViews(next);
    setViewName("");
  };

  const applySavedView = (view: SavedQueueView) => {
    setStatusFilter(view.filters.status ?? "");
    setSourceFilter(view.filters.source ?? "");
    setDeviceFilter(view.filters.device ?? "");
    setSiteFilter(view.filters.site ?? "");
    setRequesterFilter(view.filters.requester ?? "");
    setSortOrder(view.filters.sort ?? "received_at_desc");
    setLimit(Math.min(200, Math.max(1, view.filters.limit ?? 50)));
    setOffset(0);
  };

  const handleRemoveView = async (id: string) => {
    const next = await deleteSavedView(username, id);
    setSavedViews(next);
  };

  const handleExportCsv = () => {
    const csv = buildQueueCsv(displayedItems);
    triggerBrowserDownload(new Blob([csv], { type: "text/csv;charset=utf-8" }), "gai-fcrs.csv");
  };

  if (!canRead) {
    return (
      <PageContainer>
        <ErrorState
          title="Permission denied"
          description="Your role does not include fcr.read permission."
        />
      </PageContainer>
    );
  }

  const totalLabel = listQuery.data
    ? formatFcrTotalLabel(listQuery.data.total, listQuery.data.total_exact)
    : "—";

  const hasNext =
    listQuery.data != null &&
    (listQuery.data.total_exact
      ? offset + limit < listQuery.data.total
      : displayedItems.length === limit);

  return (
    <PageContainer>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-bold tracking-tight">Firewall Change Requests</h1>
          <p className="text-sm text-muted-foreground">
            Unified queue across Word uploads, inbox requests, and Jira tickets.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-md border bg-card px-3 py-1.5 text-xs font-semibold">
            Total: {totalLabel}
          </span>
          {canSubmit && onUploadFcr ? (
            <Button type="button" size="sm" onClick={onUploadFcr}>
              <Upload className="mr-1.5 h-4 w-4" aria-hidden="true" />
              Upload FCR
            </Button>
          ) : (
            <span className="text-xs text-muted-foreground" role="note">
              Uploading FCRs needs an engineer account (or senior, principal or HOD).
            </span>
          )}
          <Button type="button" variant="outline" size="sm" onClick={handleExportCsv}>
            <Download className="mr-1.5 h-4 w-4" aria-hidden="true" />
            Export CSV
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">Filters, Search &amp; Saved Views</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <form
            className="flex flex-wrap items-end gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              setSubmittedSearch(searchInput);
            }}
          >
            <div className="min-w-56 flex-1 space-y-1">
              <Label htmlFor="fcr-quick-search">Quick search</Label>
              <Input
                id="fcr-quick-search"
                placeholder="FCR number, SD ticket, GCR, GNOC CR, IP, firewall, or requester..."
                value={searchInput}
                onChange={(e) => {
                  setSearchInput(e.target.value);
                  if (!e.target.value.trim()) setSubmittedSearch("");
                }}
              />
            </div>
            <Button type="submit" size="sm">
              <Search className="mr-1.5 h-4 w-4" aria-hidden="true" />
              Search
            </Button>
          </form>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
            <div className="space-y-1">
              <Label htmlFor="filter-source">Filter by source</Label>
              <select
                id="filter-source"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={sourceFilter}
                onChange={(e) => {
                  setSourceFilter(e.target.value as "word_upload" | "inbox" | "jira" | "");
                  setOffset(0);
                }}
              >
                <option value="">All sources</option>
                <option value="word_upload">Word upload</option>
                <option value="inbox">Inbox</option>
                <option value="jira">Jira</option>
              </select>
            </div>

            <div className="space-y-1">
              <Label htmlFor="filter-status">Filter by status</Label>
              <select
                id="filter-status"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={statusFilter}
                onChange={(e) => {
                  setStatusFilter(e.target.value);
                  setOffset(0);
                }}
              >
                <option value="">All statuses</option>
                <option value="received">Uploaded</option>
                <option value="analyzing">GAI analysis</option>
                <option value="awaiting_approval">In review</option>
                <option value="no_change_needed">No change</option>
                <option value="completed">Implemented</option>
              </select>
            </div>

            <div className="space-y-1">
              <Label htmlFor="filter-device">Firewall</Label>
              <Input
                id="filter-device"
                placeholder="e.g. host-443.example.com"
                value={deviceFilter}
                onChange={(e) => {
                  setDeviceFilter(e.target.value);
                  setOffset(0);
                }}
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="filter-requester">Requester</Label>
              <Input
                id="filter-requester"
                placeholder="Name or email"
                value={requesterFilter}
                onChange={(e) => {
                  setRequesterFilter(e.target.value);
                  setOffset(0);
                }}
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="filter-sort">Sort order</Label>
              <select
                id="filter-sort"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={sortOrder}
                onChange={(e) => {
                  setSortOrder(e.target.value as FcrSortOrder);
                  setOffset(0);
                }}
              >
                <option value="received_at_desc">Newest first</option>
                <option value="received_at_asc">Oldest first</option>
                <option value="status_asc">Status (A-Z)</option>
                <option value="status_desc">Status (Z-A)</option>
                <option value="id_desc">ID descending</option>
                <option value="id_asc">ID ascending</option>
              </select>
            </div>

            <div className="space-y-1">
              <Label htmlFor="filter-limit">Page size (max 200)</Label>
              <select
                id="filter-limit"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={limit}
                onChange={(e) => {
                  setLimit(Math.min(200, Math.max(1, Number(e.target.value))));
                  setOffset(0);
                }}
              >
                <option value={25}>25</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
                <option value={200}>200</option>
              </select>
            </div>
          </div>

          {openOnlyFilter || dateFromFilter ? (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {openOnlyFilter ? (
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setOpenOnlyFilter(false);
                    setOffset(0);
                  }}
                >
                  Open FCRs only ×
                </Button>
              ) : null}
              {dateFromFilter ? (
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setDateFromFilter("");
                    setOffset(0);
                  }}
                >
                  Since {dateFromFilter} ×
                </Button>
              ) : null}
            </div>
          ) : null}

          <div className="flex flex-wrap items-center gap-2 border-t pt-3">
            <Label htmlFor="save-view-name" className="sr-only">
              Save view name
            </Label>
            <Input
              id="save-view-name"
              aria-label="Save view name"
              className="max-w-52"
              placeholder="Save current filters as view..."
              value={viewName}
              onChange={(e) => setViewName(e.target.value)}
            />
            <Button type="button" size="sm" variant="outline" onClick={() => void handleSaveView()}>
              <Plus className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
              Save current view
            </Button>

            {savedViews.map((v) => (
              <div key={v.id} className="inline-flex items-center rounded-md border bg-secondary/40">
                <button
                  type="button"
                  aria-label={`Apply view: ${v.name}`}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium hover:underline"
                  onClick={() => applySavedView(v)}
                >
                  <Bookmark className="h-3 w-3" aria-hidden="true" />
                  {v.name}
                </button>
                <button
                  type="button"
                  aria-label={`Delete view ${v.name}`}
                  className="px-1.5 py-1 text-xs text-muted-foreground hover:text-destructive"
                  onClick={() => void handleRemoveView(v.id)}
                >
                  <Trash2 className="h-3 w-3" aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {listQuery.isLoading ? <LoadingState label="Loading FCR queue..." /> : null}

      {listQuery.isError ? (
        <ErrorState
          title="Unable to load FCR queue"
          description={listQuery.error instanceof Error ? listQuery.error.message : "Unexpected error"}
          onRetry={() => void listQuery.refetch()}
        />
      ) : null}

      {!listQuery.isLoading && !listQuery.isError && displayedItems.length === 0 ? (
        <EmptyState
          title="No matching FCRs"
          description="Try clearing a filter or searching with a different ticket or IP."
        />
      ) : null}

      <div
        ref={gridHostRef}
        className="ag-theme-gai w-full rounded-lg border"
        data-testid="fcr-ag-grid"
      />

      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
        <span>
          Showing {displayedItems.length} item(s) starting at offset {offset} (Total: {totalLabel})
        </span>
        <div className="flex items-center gap-2">
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - limit))}
          >
            Previous
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={!hasNext}
            onClick={() => setOffset(offset + limit)}
          >
            Next
          </Button>
        </div>
      </div>
    </PageContainer>
  );
}
