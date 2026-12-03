import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CalendarClock,
  Edit3,
  Lock,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateViews";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
import {
  createBackupSchedule,
  deleteBackupSchedule,
  fetchAllDevices,
  fetchBackupSchedules,
  fetchCommandSets,
  pauseBackupSchedule,
  resumeBackupSchedule,
  startBackupJob,
  updateBackupSchedule,
  type BackupScheduleItem,
  type DeviceSelectorInput,
} from "./api";
import { DevicesLayout } from "./DevicesLayout";
import { buildRrule, formatRruleLabel, matchesDeviceSelector } from "./utils";

const ALL_PLATFORMS = ["nxos", "iosxe", "ios", "onyx", "asa", "ftd", "cumulus", "fmc"] as const;
const WEEKDAYS = ["MO", "TU", "WE", "TH", "FR", "SA", "SU"] as const;
const TIMEZONES = [
  "UTC",
  "Asia/Riyadh",
  "Asia/Dubai",
  "Europe/London",
  "America/New_York",
] as const;

export interface SchedulesPageProps {
  onNavigate?: (path: string) => void;
  onJobStarted?: (jobRef: string) => void;
}

export function SchedulesPage({ onNavigate, onJobStarted }: SchedulesPageProps) {
  const { apiClient, me } = useAuth();
  const queryClient = useQueryClient();
  const perms = me?.permissions ?? [];
  const canRead = hasPermission(perms, "device.read");
  const canManage = hasPermission(perms, "backup.schedule_manage");
  const canBackup = hasPermission(perms, "device.backup");
  const canShow = hasPermission(perms, "device.show");

  const [editorOpen, setEditorOpen] = useState(false);
  const [editingSchedule, setEditingSchedule] = useState<BackupScheduleItem | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [kind, setKind] = useState<"config" | "show">("config");
  const [commandSetId, setCommandSetId] = useState("");
  const [site, setSite] = useState("");
  const [platforms, setPlatforms] = useState<string[]>([]);
  const [role, setRole] = useState("");
  const [nameGlob, setNameGlob] = useState("");
  const [includeUnconfigured, setIncludeUnconfigured] = useState(false);
  const [freq, setFreq] = useState<"daily" | "weekly">("daily");
  const [byDay, setByDay] = useState<string[]>(["MO", "WE", "FR"]);
  const [hour, setHour] = useState(2);
  const [minute, setMinute] = useState(0);
  const [timezone, setTimezone] = useState("UTC");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const schedulesQuery = useQuery({
    queryKey: ["backups", "schedules"],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchBackupSchedules(apiClient);
    },
  });

  const devicesQuery = useQuery({
    queryKey: ["devices", "all-fleet"],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) return [];
      return fetchAllDevices(apiClient, { limit: 5000 });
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

  const allDevices = useMemo(() => devicesQuery.data ?? [], [devicesQuery.data]);
  const schedules = useMemo(() => schedulesQuery.data ?? [], [schedulesQuery.data]);
  const commandSets = useMemo(() => commandSetsQuery.data ?? [], [commandSetsQuery.data]);

  const siteOptions = useMemo(() => {
    const s = new Set<string>();
    for (const d of allDevices) {
      if (d.site) s.add(d.site);
    }
    return [...s].sort();
  }, [allDevices]);

  const draftSelector = useMemo<DeviceSelectorInput>(() => {
    const sel: DeviceSelectorInput = {};
    if (site) sel.sites = [site];
    if (platforms.length > 0) sel.platforms = platforms;
    if (role.trim()) sel.roles = [role.trim()];
    if (nameGlob.trim()) sel.name_glob = nameGlob.trim();
    if (includeUnconfigured) sel.include_unconfigured = true;
    return sel;
  }, [includeUnconfigured, nameGlob, platforms, role, site]);

  const matchingDevices = useMemo(
    () => allDevices.filter((dev) => matchesDeviceSelector(dev, draftSelector)),
    [allDevices, draftSelector],
  );

  function openNewDialog() {
    setEditingSchedule(null);
    setName("");
    setDescription("");
    setKind("config");
    setCommandSetId("");
    setSite("");
    setPlatforms([]);
    setRole("");
    setNameGlob("");
    setIncludeUnconfigured(false);
    setFreq("daily");
    setByDay(["MO", "WE", "FR"]);
    setHour(2);
    setMinute(0);
    setTimezone("UTC");
    setActionError(null);
    setEditorOpen(true);
  }

  function openEditDialog(sch: BackupScheduleItem) {
    const sel = (sch.selector ?? {}) as DeviceSelectorInput;
    setEditingSchedule(sch);
    setName(sch.name);
    setDescription("");
    setKind(sch.kind === "show" ? "show" : "config");
    setCommandSetId(sch.command_set_id ? String(sch.command_set_id) : "");
    setSite(sel.sites?.[0] ?? "");
    setPlatforms([...(sel.platforms ?? [])]);
    setRole(sel.roles?.[0] ?? "");
    setNameGlob(sel.name_glob ?? "");
    setIncludeUnconfigured(Boolean(sel.include_unconfigured));
    setFreq(sch.rrule.includes("WEEKLY") ? "weekly" : "daily");
    setTimezone(sch.tz || "UTC");
    setActionError(null);
    setEditorOpen(true);
  }

  function togglePlatform(p: string) {
    setPlatforms((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]));
  }

  function toggleDay(day: string) {
    setByDay((prev) => (prev.includes(day) ? prev.filter((x) => x !== day) : [...prev, day]));
  }

  async function handleSave() {
    if (!apiClient || !name.trim()) return;
    setBusy(true);
    setActionError(null);
    const rrule = buildRrule(freq, hour, minute, byDay);
    try {
      if (editingSchedule) {
        await updateBackupSchedule(apiClient, editingSchedule.id, {
          selector: draftSelector,
          command_set_id: kind === "show" && commandSetId ? Number(commandSetId) : undefined,
          rrule,
          tz: timezone,
        });
      } else {
        await createBackupSchedule(apiClient, {
          name: name.trim(),
          kind,
          selector: draftSelector,
          command_set_id: kind === "show" && commandSetId ? Number(commandSetId) : undefined,
          rrule,
          tz: timezone,
        });
      }
      setEditorOpen(false);
      await queryClient.invalidateQueries({ queryKey: ["backups", "schedules"] });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to save schedule");
    } finally {
      setBusy(false);
    }
  }

  async function handleTogglePause(sch: BackupScheduleItem) {
    if (!apiClient) return;
    setBusy(true);
    setActionError(null);
    try {
      if (sch.enabled) {
        await pauseBackupSchedule(apiClient, sch.id);
      } else {
        await resumeBackupSchedule(apiClient, sch.id);
      }
      await queryClient.invalidateQueries({ queryKey: ["backups", "schedules"] });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Toggle failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleRunNow(sch: BackupScheduleItem) {
    if (!apiClient) return;
    setBusy(true);
    setActionError(null);
    try {
      const started = await startBackupJob(apiClient, {
        kind: sch.kind === "show" ? "show" : "config",
        backup_kind: "running",
        selector: sch.selector,
        command_set_id: sch.command_set_id ?? undefined,
      });
      await queryClient.invalidateQueries({ queryKey: ["backups", "list"] });
      onJobStarted?.(started.workflow_id);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Run failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(sch: BackupScheduleItem) {
    if (!apiClient) return;
    setBusy(true);
    setActionError(null);
    try {
      await deleteBackupSchedule(apiClient, sch.id);
      await queryClient.invalidateQueries({ queryKey: ["backups", "schedules"] });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Delete failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <DevicesLayout
      activeTab="schedules"
      title="Backup & Show Schedules"
      description="Temporal-backed recurring collection schedules with dynamic selector rules and timezone control."
      onNavigate={onNavigate}
      actions={
        <div className="flex items-center gap-2">
          <Button type="button" size="sm" variant="outline" onClick={() => void schedulesQuery.refetch()}>
            <RefreshCw className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </Button>
          {canManage ? (
            <Button type="button" size="sm" onClick={openNewDialog}>
              <Plus className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              New schedule
            </Button>
          ) : null}
        </div>
      }
    >
      {!canManage ? (
        <div
          role="status"
          className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-foreground"
        >
          <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Managing backup schedules needs backup.schedule_manage permission (Senior or above).</span>
        </div>
      ) : null}

      {actionError ? (
        <div role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {actionError}
        </div>
      ) : null}

      {schedulesQuery.isLoading ? (
        <LoadingState label="Loading schedules..." />
      ) : schedulesQuery.error ? (
        <ErrorState
          title="Could not load schedules"
          description={schedulesQuery.error instanceof Error ? schedulesQuery.error.message : "Unknown error"}
          onRetry={() => void schedulesQuery.refetch()}
        />
      ) : schedules.length === 0 ? (
        <EmptyState
          title="No backup schedules configured"
          description="Create a recurring schedule to automatically collect configs or run show commands."
        />
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {schedules.map((sch) => {
            const matchedCount = allDevices.filter((d) =>
              matchesDeviceSelector(d, (sch.selector ?? {}) as DeviceSelectorInput),
            ).length;
            const canTriggerNow = sch.kind === "show" ? canShow : canBackup;
            return (
              <Card key={sch.id}>
                <CardHeader className="pb-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <CalendarClock className="h-4 w-4 text-primary" aria-hidden="true" />
                        <CardTitle className="text-base">{sch.name}</CardTitle>
                        <StatusBadge status={sch.enabled ? "active" : "paused"} />
                        <span className="rounded bg-muted px-2 py-0.5 text-xs font-medium">
                          {sch.kind === "show" ? "Show commands" : "Config backup"}
                        </span>
                      </div>
                      <CardDescription className="mt-1">
                        {formatRruleLabel(sch.rrule)} · {sch.tz} ·{" "}
                        {matchedCount.toLocaleString()} device(s) currently matched
                      </CardDescription>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {canTriggerNow ? (
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={busy}
                          onClick={() => void handleRunNow(sch)}
                        >
                          <Play className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                          Run now
                        </Button>
                      ) : null}
                      {canManage ? (
                        <>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={busy}
                            onClick={() => void handleTogglePause(sch)}
                          >
                            {sch.enabled ? (
                              <>
                                <Pause className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                                Pause
                              </>
                            ) : (
                              <>
                                <Play className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                                Resume
                              </>
                            )}
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => openEditDialog(sch)}
                          >
                            <Edit3 className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                            Edit
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            aria-label={`Delete schedule ${sch.name}`}
                            disabled={busy}
                            onClick={() => void handleDelete(sch)}
                          >
                            <Trash2 className="h-3.5 w-3.5 text-destructive" aria-hidden="true" />
                          </Button>
                        </>
                      ) : null}
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="text-xs text-muted-foreground">
                  <div className="flex flex-wrap gap-4">
                    <span>
                      Rule: <code className="font-mono text-foreground">{sch.rrule}</code>
                    </span>
                    <span>
                      Selector: <code className="font-mono text-foreground">{JSON.stringify(sch.selector)}</code>
                    </span>
                    <span>
                      Status: {sch.enabled && sch.active ? "Active" : "Paused"}
                    </span>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      <Dialog open={editorOpen} onOpenChange={setEditorOpen}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>{editingSchedule ? `Edit schedule: ${editingSchedule.name}` : "New backup schedule"}</DialogTitle>
            <DialogDescription>
              Build a device selector and recurrence rule. Live matching device count updates automatically.
            </DialogDescription>
          </DialogHeader>

          <div className="grid grid-cols-1 gap-4 py-2 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="sch-name">Schedule name</Label>
              <Input
                id="sch-name"
                value={name}
                disabled={Boolean(editingSchedule)}
                onChange={(e) => setName(e.target.value)}
                placeholder="nightly-core-switches"
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="sch-kind">Collection kind</Label>
              <select
                id="sch-kind"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={kind}
                disabled={Boolean(editingSchedule)}
                onChange={(e) => setKind(e.target.value === "show" ? "show" : "config")}
              >
                <option value="config">Config backup</option>
                <option value="show">Show commands</option>
              </select>
            </div>

            {kind === "show" ? (
              <div className="space-y-1 sm:col-span-2">
                <Label htmlFor="sch-cmd-set">Command set</Label>
                <select
                  id="sch-cmd-set"
                  className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                  value={commandSetId}
                  onChange={(e) => setCommandSetId(e.target.value)}
                >
                  <option value="">Select command set...</option>
                  {commandSets.map((cs) => (
                    <option key={cs.id} value={String(cs.id)}>
                      {cs.name} ({cs.platform})
                    </option>
                  ))}
                </select>
              </div>
            ) : null}

            <div className="space-y-1 sm:col-span-2">
              <Label htmlFor="sch-desc">Description</Label>
              <Input
                id="sch-desc"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Nightly configuration backup"
              />
            </div>

            {/* Selector builder */}
            <div className="space-y-2 rounded-md border p-3 sm:col-span-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold">Target selector</span>
                <span className="rounded-full bg-primary/10 px-2.5 py-0.5 text-xs font-semibold text-primary">
                  {matchingDevices.length} matching devices
                </span>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="space-y-1">
                  <Label htmlFor="sch-site">Filter site</Label>
                  <select
                    id="sch-site"
                    aria-label="Filter site"
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                    value={site}
                    onChange={(e) => setSite(e.target.value)}
                  >
                    <option value="">Any site</option>
                    {siteOptions.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1">
                  <Label htmlFor="sch-role">Filter role</Label>
                  <Input
                    id="sch-role"
                    value={role}
                    onChange={(e) => setRole(e.target.value)}
                    placeholder="e.g. core-switch"
                  />
                </div>

                <div className="space-y-1">
                  <Label htmlFor="sch-glob">Name glob</Label>
                  <Input
                    id="sch-glob"
                    value={nameGlob}
                    onChange={(e) => setNameGlob(e.target.value)}
                    placeholder="e.g. dc1-*"
                  />
                </div>
              </div>

              <div className="space-y-1">
                <span className="text-xs font-medium text-muted-foreground">Platforms</span>
                <div className="flex flex-wrap gap-2">
                  {ALL_PLATFORMS.map((p) => (
                    <label key={p} className="inline-flex cursor-pointer items-center gap-1 rounded border px-2 py-1 text-xs">
                      <input
                        type="checkbox"
                        checked={platforms.includes(p)}
                        onChange={() => togglePlatform(p)}
                      />
                      <span>{p.toUpperCase()}</span>
                    </label>
                  ))}
                </div>
              </div>

              <label className="flex cursor-pointer items-center gap-2 pt-1 text-xs">
                <input
                  type="checkbox"
                  checked={includeUnconfigured}
                  onChange={(e) => setIncludeUnconfigured(e.target.checked)}
                />
                <span>Include unconfigured devices</span>
              </label>
            </div>

            {/* Recurrence & TZ */}
            <div className="space-y-1">
              <Label htmlFor="sch-freq">Frequency</Label>
              <select
                id="sch-freq"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={freq}
                onChange={(e) => setFreq(e.target.value === "weekly" ? "weekly" : "daily")}
              >
                <option value="daily">Daily</option>
                <option value="weekly">Weekly</option>
              </select>
            </div>

            <div className="space-y-1">
              <Label htmlFor="sch-tz">Timezone</Label>
              <select
                id="sch-tz"
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
              >
                {TIMEZONES.map((tz) => (
                  <option key={tz} value={tz}>
                    {tz}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <Label htmlFor="sch-hour">Hour (0–23)</Label>
              <Input
                id="sch-hour"
                type="number"
                min={0}
                max={23}
                value={hour}
                onChange={(e) => setHour(Number(e.target.value))}
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="sch-min">Minute (0–59)</Label>
              <Input
                id="sch-min"
                type="number"
                min={0}
                max={59}
                value={minute}
                onChange={(e) => setMinute(Number(e.target.value))}
              />
            </div>

            {freq === "weekly" ? (
              <div className="space-y-1 sm:col-span-2">
                <span className="text-xs font-medium text-muted-foreground">Days of week</span>
                <div className="flex flex-wrap gap-1.5">
                  {WEEKDAYS.map((d) => (
                    <label key={d} className="inline-flex cursor-pointer items-center gap-1 rounded border px-2 py-1 text-xs">
                      <input
                        type="checkbox"
                        checked={byDay.includes(d)}
                        onChange={() => toggleDay(d)}
                      />
                      <span>{d}</span>
                    </label>
                  ))}
                </div>
              </div>
            ) : null}
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setEditorOpen(false)}>
              Cancel
            </Button>
            <Button
              type="button"
              disabled={busy || !name.trim() || (kind === "show" && !commandSetId)}
              onClick={() => void handleSave()}
            >
              {editingSchedule ? "Save changes" : "Create schedule"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </DevicesLayout>
  );
}
