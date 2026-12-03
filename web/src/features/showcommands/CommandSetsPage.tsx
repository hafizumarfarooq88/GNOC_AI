import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, CheckCircle2, Edit3, Lock, Plus, Terminal } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { EmptyState, ErrorState, LoadingState } from "@/components/StateViews";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  createCommandSet,
  fetchCommandSets,
  updateCommandSet,
  validateCommands,
  type CommandSetCreateRequest,
  type CommandSetItem,
  type CommandValidateResponse,
} from "@/features/backups/api";
import { DevicesLayout } from "@/features/backups/DevicesLayout";
import { parseCommandLines } from "@/features/backups/utils";

const PLATFORMS = ["all", "nxos", "iosxe", "ios", "onyx", "asa", "ftd"] as const;
const EDITABLE_PLATFORMS: readonly CommandSetCreateRequest["platform"][] = [
  "nxos",
  "iosxe",
  "ios",
  "onyx",
  "asa",
  "ftd",
];

export interface CommandSetsPageProps {
  onNavigate?: (path: string) => void;
}

export function CommandSetsPage({ onNavigate }: CommandSetsPageProps) {
  const { apiClient, me } = useAuth();
  const queryClient = useQueryClient();
  const perms = me?.permissions ?? [];
  const canRead = hasPermission(perms, "device.read");
  const canManage = hasPermission(perms, "show_set.manage");

  const [platformTab, setPlatformTab] = useState<string>("all");
  const [showEditor, setShowEditor] = useState(false);
  const [editingSet, setEditingSet] = useState<CommandSetItem | null>(null);

  const [name, setName] = useState("");
  const [platform, setPlatform] = useState<CommandSetCreateRequest["platform"]>("nxos");
  const [commandsText, setCommandsText] = useState("show version");
  const [validationState, setValidationState] = useState<{
    key: string;
    res: CommandValidateResponse;
  } | null>(null);
  const [saving, setSaving] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const setsQuery = useQuery({
    queryKey: ["backups", "command-sets", platformTab],
    enabled: Boolean(apiClient) && canRead,
    queryFn: async () => {
      if (!apiClient) throw new Error("API client is not ready");
      return fetchCommandSets(
        apiClient,
        platformTab === "all" ? undefined : toEditablePlatform(platformTab),
      );
    },
  });

  const parsedLines = useMemo(() => parseCommandLines(commandsText), [commandsText]);
  const validationKey = showEditor && parsedLines.length > 0 ? `${platform}:${parsedLines.join("\n")}` : "";
  const validation = validationState && validationState.key === validationKey ? validationState.res : null;
  const validating = Boolean(validationKey) && !validation;

  useEffect(() => {
    if (!showEditor || !apiClient || parsedLines.length === 0) {
      return;
    }
    let active = true;
    const key = `${platform}:${parsedLines.join("\n")}`;
    const timer = window.setTimeout(() => {
      void validateCommands(apiClient, platform, parsedLines)
        .then((res) => {
          if (active) setValidationState({ key, res });
        })
        .catch(() => {
          // Leave validation unset when network check fails
        });
    }, 150);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [apiClient, parsedLines, platform, showEditor]);

  function toEditablePlatform(p: string): CommandSetCreateRequest["platform"] {
    return EDITABLE_PLATFORMS.find((ep) => ep === p) ?? "nxos";
  }

  function openCreate() {
    setEditingSet(null);
    setName("");
    setPlatform(platformTab !== "all" ? toEditablePlatform(platformTab) : "nxos");
    setCommandsText("show version");
    setActionError(null);
    setShowEditor(true);
  }

  function openEdit(cs: CommandSetItem) {
    setEditingSet(cs);
    setName(cs.name);
    setPlatform(toEditablePlatform(cs.platform));
    setCommandsText((cs.commands ?? []).join("\n"));
    setActionError(null);
    setShowEditor(true);
  }

  async function handleSave() {
    if (!apiClient || parsedLines.length === 0 || !validation?.all_allowed) return;
    setSaving(true);
    setActionError(null);
    try {
      if (editingSet) {
        await updateCommandSet(apiClient, editingSet.id, {
          commands: parsedLines,
        });
      } else {
        await createCommandSet(apiClient, {
          name: name.trim(),
          platform,
          commands: parsedLines,
        });
      }
      setShowEditor(false);
      await queryClient.invalidateQueries({ queryKey: ["backups", "command-sets"] });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Save failed");
    } finally {
      setSaving(false);
    }
  }

  const sets = setsQuery.data ?? [];

  return (
    <DevicesLayout
      activeTab="command-sets"
      title="Read-Only Show Command Sets"
      description="Platform-scoped read-only verification command sets validated live against the backend allowlist."
      onNavigate={onNavigate}
      actions={
        canManage ? (
          <Button type="button" size="sm" onClick={openCreate}>
            <Plus className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
            New command set
          </Button>
        ) : undefined
      }
    >
      {!canManage ? (
        <div
          role="status"
          className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-foreground"
        >
          <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Managing command sets requires show_set.manage permission (Senior or above).</span>
        </div>
      ) : null}

      {/* Platform tabs */}
      <div role="tablist" aria-label="Filter command sets by platform" className="flex flex-wrap gap-1">
        {PLATFORMS.map((p) => (
          <Button
            key={p}
            type="button"
            role="tab"
            aria-selected={platformTab === p}
            size="sm"
            variant={platformTab === p ? "default" : "outline"}
            onClick={() => setPlatformTab(p)}
          >
            {p === "all" ? "All platforms" : p.toUpperCase()}
          </Button>
        ))}
      </div>

      {actionError ? (
        <div role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {actionError}
        </div>
      ) : null}

      {showEditor ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">
              {editingSet ? `Edit command set: ${editingSet.name}` : "Create command set"}
            </CardTitle>
            <CardDescription>
              Every command line is checked live against the GAI read-only allowlist before saving.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="space-y-1">
                <Label htmlFor="cs-name">Command set name</Label>
                <Input
                  id="cs-name"
                  aria-label="Command set name"
                  value={name}
                  disabled={Boolean(editingSet)}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="bgp-health"
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="cs-platform">Platform</Label>
                <select
                  id="cs-platform"
                  aria-label="Command set platform"
                  className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                  value={platform}
                  disabled={Boolean(editingSet)}
                  onChange={(e) => setPlatform(toEditablePlatform(e.target.value))}
                >
                  {EDITABLE_PLATFORMS.map((p) => (
                    <option key={p} value={p}>
                      {p.toUpperCase()}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="cs-readonly-note">Policy</Label>
                <Input id="cs-readonly-note" value="Read-only show allowlist" disabled />
              </div>
            </div>

            <div className="space-y-1">
              <Label htmlFor="cs-commands">Commands (one per line)</Label>
              <textarea
                id="cs-commands"
                aria-label="Commands (one per line)"
                rows={5}
                className="w-full rounded-md border border-input bg-background p-3 font-mono text-sm"
                value={commandsText}
                onChange={(e) => setCommandsText(e.target.value)}
              />
            </div>

            {/* Live allowlist validation results */}
            <div className="space-y-1.5 rounded-md border bg-muted/30 p-3">
              <div className="flex items-center justify-between text-xs font-medium text-muted-foreground">
                <span>Live allowlist check ({parsedLines.length} commands)</span>
                {validating ? <span>Checking...</span> : null}
              </div>
              {validation ? (
                <ul className="space-y-1 text-xs">
                  {validation.results.map((r) => (
                    <li
                      key={`${r.command}-${r.allowed}`}
                      className="flex items-start justify-between gap-2 rounded border bg-background px-2.5 py-1.5"
                    >
                      <div className="flex items-center gap-2 font-mono">
                        {r.allowed ? (
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-primary" aria-hidden="true" />
                        ) : (
                          <AlertCircle className="h-3.5 w-3.5 shrink-0 text-destructive" aria-hidden="true" />
                        )}
                        <span>{r.command}</span>
                      </div>
                      <span className={r.allowed ? "text-muted-foreground" : "font-medium text-destructive"}>
                        {r.allowed ? "Allowed" : r.reason || "Refused"}
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-muted-foreground">Enter one or more read-only show commands.</p>
              )}
            </div>

            <div className="flex items-center justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setShowEditor(false)}>
                Cancel
              </Button>
              <Button
                type="button"
                disabled={
                  saving ||
                  validating ||
                  !name.trim() ||
                  parsedLines.length === 0 ||
                  !validation?.all_allowed
                }
                onClick={() => void handleSave()}
              >
                Save command set
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : null}

      {setsQuery.isLoading ? (
        <LoadingState label="Loading command sets..." />
      ) : setsQuery.error ? (
        <ErrorState
          title="Could not load command sets"
          description={setsQuery.error instanceof Error ? setsQuery.error.message : "Unknown error"}
          onRetry={() => void setsQuery.refetch()}
        />
      ) : sets.length === 0 ? (
        <EmptyState
          title="No command sets for this filter"
          description="Select another platform or create a new vetted command set."
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {sets.map((cs) => (
            <Card key={cs.id}>
              <CardHeader className="pb-2">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Terminal className="h-4 w-4 text-primary" aria-hidden="true" />
                      <CardTitle className="text-base">{cs.name}</CardTitle>
                      <span className="rounded bg-muted px-2 py-0.5 text-xs font-medium uppercase">
                        {cs.platform}
                      </span>
                      {cs.created_by === "system" ? (
                        <span className="rounded border px-2 py-0.5 text-[11px] text-muted-foreground">
                          Seeded
                        </span>
                      ) : null}
                    </div>
                    <CardDescription className="mt-1">
                      {cs.commands.length} commands · v{cs.version} · {cs.created_by}
                    </CardDescription>
                  </div>
                  {canManage && cs.created_by !== "system" ? (
                    <div className="flex items-center gap-1">
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        aria-label={`Edit ${cs.name}`}
                        onClick={() => openEdit(cs)}
                      >
                        <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                      </Button>
                    </div>
                  ) : null}
                </div>
              </CardHeader>
              <CardContent>
                <ul className="space-y-1 rounded border bg-muted/20 p-2 font-mono text-xs">
                  {(cs.commands ?? []).map((cmd) => (
                    <li key={cmd}>{cmd}</li>
                  ))}
                </ul>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </DevicesLayout>
  );
}
