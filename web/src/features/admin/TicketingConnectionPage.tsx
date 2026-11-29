import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, KeyRound, RefreshCw, Play, Save } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { StatusBadge } from "@/components/StatusBadge";
import { ErrorState, LoadingState } from "@/components/StateViews";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { ConnectionCheckResult } from "./ConnectionCheckResult";
import { FieldMapping, asDiscoveredFields } from "./FieldMapping";
import {
  type ConnectionCheckStepView,
  type DiscoverFieldsResponse,
  type SamplePreviewRowView,
  type TicketingProviderDetail,
  discoverTicketingFields,
  fetchTicketingDetail,
  replaceTicketingToken,
  saveTicketingSettings,
  setTicketingEnabled,
  startTicketingCheck,
  streamIntegrationRunEvents,
} from "./api";

export interface TicketingConnectionPageProps {
  provider: string;
  onBack: () => void;
}

interface FormDraft {
  siteUrl: string;
  tokenType: "classic" | "scoped";
  accountEmail: string;
  apiToken: string;
  tokenExpiresOn: string;
  projectKey: string;
  requestTypeId: string;
  intakeJql: string;
  businessApprovedStatus: string;
  fieldMapping: Record<string, string>;
}

function draftFromDetail(detail: TicketingProviderDetail): FormDraft {
  const cfg = (detail.config ?? {}) as Record<string, unknown>;
  const rawMapping = (cfg.field_mapping as Record<string, unknown> | undefined) ?? {};
  const cleanMapping = Object.fromEntries(
    Object.entries(rawMapping).filter(
      (pair): pair is [string, string] => typeof pair[1] === "string" && pair[1].trim().length > 0,
    ),
  );
  return {
    siteUrl: typeof cfg.site_url === "string" ? cfg.site_url : "",
    tokenType: cfg.token_type === "scoped" ? "scoped" : "classic",
    accountEmail: typeof cfg.account_email === "string" ? cfg.account_email : "",
    apiToken: "",
    tokenExpiresOn: detail.token_expires_on ?? "",
    projectKey: typeof cfg.project_key === "string" ? cfg.project_key : "",
    requestTypeId: typeof cfg.request_type_id === "string" ? cfg.request_type_id : "",
    intakeJql: typeof cfg.intake_jql === "string" ? cfg.intake_jql : "",
    businessApprovedStatus:
      typeof cfg.business_approved_status === "string" ? cfg.business_approved_status : "",
    fieldMapping: cleanMapping,
  };
}

export function TicketingConnectionPage({ provider, onBack }: TicketingConnectionPageProps) {
  const { apiClient, me, requestStepUp } = useAuth();
  const queryClient = useQueryClient();
  const canManage = hasPermission(me?.permissions ?? [], "admin.integrations_manage");

  const [draftEdits, setDraftEdits] = useState<FormDraft | null>(null);
  const [sampleIssueKey, setSampleIssueKey] = useState("");
  const [discovery, setDiscovery] = useState<DiscoverFieldsResponse | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [stepUpReason, setStepUpReason] = useState<string | null>(null);

  const [replaceModalOpen, setReplaceModalOpen] = useState(false);
  const [replaceEmail, setReplaceEmail] = useState("");
  const [replaceTokenVal, setReplaceTokenVal] = useState("");
  const [replaceExpiry, setReplaceExpiry] = useState("");

  const [checkRunning, setCheckRunning] = useState(false);
  const [liveSteps, setLiveSteps] = useState<ConnectionCheckStepView[]>([]);
  const [livePreview, setLivePreview] = useState<SamplePreviewRowView[]>([]);
  const [liveOutcome, setLiveOutcome] = useState<"passed" | "failed" | null>(null);
  const sseAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      sseAbortRef.current?.abort();
    };
  }, []);

  const detailQuery = useQuery({
    queryKey: ["admin", "integrations", "ticketing", provider],
    enabled: Boolean(apiClient),
    queryFn: async () => {
      if (!apiClient) {
        throw new Error("API client is not ready");
      }
      return fetchTicketingDetail(apiClient, provider);
    },
  });

  const draft = draftEdits ?? (detailQuery.data ? draftFromDetail(detailQuery.data) : null);
  const setDraft = setDraftEdits;

  const invalidateIntegrationQueries = useCallback(async () => {
    await queryClient.invalidateQueries({ queryKey: ["admin", "integrations"] });
  }, [queryClient]);

  const saveMutation = useMutation({
    mutationFn: async (current: FormDraft) => {
      if (!apiClient) {
        throw new Error("API client is not ready");
      }
      return saveTicketingSettings(apiClient, provider, {
        site_url: current.siteUrl.trim(),
        token_type: current.tokenType,
        account_email: current.accountEmail.trim(),
        api_token: current.apiToken.trim() ? current.apiToken.trim() : null,
        token_expires_on: current.tokenExpiresOn.trim() ? current.tokenExpiresOn.trim() : null,
        project_key: current.projectKey.trim(),
        request_type_id: current.requestTypeId.trim(),
        intake_jql: current.intakeJql.trim(),
        business_approved_status: current.businessApprovedStatus.trim(),
        field_mapping: current.fieldMapping,
      });
    },
    onSuccess: (updated) => {
      queryClient.setQueryData(["admin", "integrations", "ticketing", provider], updated);
      setDraftEdits(null);
      setActionError(null);
      setActionSuccess(
        `Saved settings v${updated.version}. Run a connection check before enabling this connection.`,
      );
      void invalidateIntegrationQueries();
    },
    onError: (err) => {
      setActionSuccess(null);
      setActionError(err instanceof Error ? err.message : "Failed to save settings");
    },
  });

  const replaceTokenMutation = useMutation({
    mutationFn: async () => {
      if (!apiClient) {
        throw new Error("API client is not ready");
      }
      return replaceTicketingToken(apiClient, provider, {
        account_email: replaceEmail.trim() || null,
        api_token: replaceTokenVal.trim(),
        token_expires_on: replaceExpiry.trim() || null,
      });
    },
    onSuccess: (updated) => {
      setReplaceModalOpen(false);
      setReplaceTokenVal("");
      queryClient.setQueryData(["admin", "integrations", "ticketing", provider], updated);
      setDraftEdits(null);
      setActionError(null);
      setActionSuccess(
        `API token updated cleanly (settings bumped to v${updated.version}; run connection check to re-enable).`,
      );
      void invalidateIntegrationQueries();
    },
    onError: (err) => {
      setActionError(err instanceof Error ? err.message : "Token replacement failed");
    },
  });

  const discoverMutation = useMutation({
    mutationFn: async () => {
      if (!apiClient) {
        throw new Error("API client is not ready");
      }
      return discoverTicketingFields(apiClient, provider);
    },
    onSuccess: (res) => {
      setDiscovery(res);
      setActionError(null);
      setActionSuccess(
        `Discovered ${res.fields.length} Jira fields, ${res.issue_types.length} issue types, and ${res.statuses.length} statuses.`,
      );
    },
    onError: (err) => {
      setActionSuccess(null);
      setActionError(err instanceof Error ? err.message : "Failed to refresh Jira fields");
    },
  });

  const enableMutation = useMutation({
    mutationFn: async (nextEnabled: boolean) => {
      if (!apiClient) {
        throw new Error("API client is not ready");
      }
      return setTicketingEnabled(apiClient, provider, nextEnabled);
    },
    onSuccess: (updated) => {
      queryClient.setQueryData(["admin", "integrations", "ticketing", provider], updated);
      setDraftEdits(null);
      setActionError(null);
      setActionSuccess(updated.enabled ? "Ticketing integration enabled." : "Ticketing integration disabled.");
      void invalidateIntegrationQueries();
    },
    onError: (err) => {
      setActionSuccess(null);
      setActionError(err instanceof Error ? err.message : "Failed to update connection state");
    },
  });

  const handleSave = () => {
    if (!draft || !detailQuery.data) {
      return;
    }
    const rawSiteUrl = (detailQuery.data.config as Record<string, unknown>)?.site_url;
    const existingUrl = typeof rawSiteUrl === "string" ? rawSiteUrl : "";
    const siteUrlChanged = !detailQuery.data.configured || existingUrl !== draft.siteUrl.trim();
    const settingToken = draft.apiToken.trim().length > 0;
    if ((siteUrlChanged || settingToken) && !me?.step_up_valid) {
      setStepUpReason("Confirm step-up MFA in Keycloak before setting credentials or changing the Jira site URL.");
      return;
    }
    saveMutation.mutate(draft);
  };

  const handleOpenReplaceToken = () => {
    if (!me?.step_up_valid) {
      setStepUpReason("Confirm step-up MFA in Keycloak before replacing an API token.");
      return;
    }
    setReplaceEmail(draft?.accountEmail ?? "");
    setReplaceExpiry(draft?.tokenExpiresOn ?? "");
    setReplaceTokenVal("");
    setReplaceModalOpen(true);
  };

  const handleToggleEnabled = (nextEnabled: boolean) => {
    if (nextEnabled && !me?.step_up_valid) {
      setStepUpReason("Confirm step-up MFA in Keycloak before enabling a ticketing connection.");
      return;
    }
    enableMutation.mutate(nextEnabled);
  };

  const handleRunCheck = async () => {
    if (!apiClient) {
      return;
    }
    setActionError(null);
    setActionSuccess(null);
    setLiveSteps([]);
    setLivePreview([]);
    setLiveOutcome(null);
    setCheckRunning(true);

    sseAbortRef.current?.abort();
    const controller = new AbortController();
    sseAbortRef.current = controller;

    try {
      const started = await startTicketingCheck(apiClient, provider, sampleIssueKey);
      await streamIntegrationRunEvents(
        apiClient,
        started.run_id,
        {
          onStep: (step) => {
            setLiveSteps((prev) =>
              prev.some((s) => s.id === step.id)
                ? prev.map((s) => (s.id === step.id ? step : s))
                : [...prev, step],
            );
          },
          onPreview: (rows) => {
            setLivePreview(rows);
          },
          onResult: (outcome) => {
            setLiveOutcome(outcome);
            setCheckRunning(false);
            void invalidateIntegrationQueries();
          },
          onError: (err) => {
            setCheckRunning(false);
            setActionError(err.message);
            void invalidateIntegrationQueries();
          },
        },
        controller.signal,
      );
      setCheckRunning(false);
      await invalidateIntegrationQueries();
    } catch (err) {
      setCheckRunning(false);
      setActionError(err instanceof Error ? err.message : "Failed to run connection check");
    }
  };

  const discoveredFieldsList = useMemo(() => asDiscoveredFields(discovery), [discovery]);
  const issueTypes = discovery?.issue_types ?? [];
  const statuses = discovery?.statuses ?? [];

  if (detailQuery.isLoading || !draft) {
    return <LoadingState label="Loading ticketing provider settings..." />;
  }

  if (detailQuery.isError || !detailQuery.data) {
    return (
      <ErrorState
        title="Unable to load ticketing integration"
        description={
          detailQuery.error instanceof Error ? detailQuery.error.message : "Unexpected error"
        }
        onRetry={() => void detailQuery.refetch()}
      />
    );
  }

  const detail = detailQuery.data;
  const schemaProps = (detail.json_schema?.properties ?? {}) as Record<string, Record<string, unknown>>;
  const tokenTypeProp = schemaProps.token_type ?? {};
  const tokenTypeLabels = (tokenTypeProp.enumLabels ?? {}) as Record<string, string>;

  const persistedSteps = (detail.latest_check?.steps ?? []) as unknown as ConnectionCheckStepView[];
  const displaySteps = liveSteps.length > 0 ? liveSteps : persistedSteps;
  const displayOutcome = liveOutcome ?? detail.latest_check?.outcome ?? null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <Button type="button" variant="ghost" size="sm" onClick={onBack} className="-ml-2">
            <ArrowLeft className="mr-1.5 h-4 w-4" aria-hidden="true" />
            <span>Back to External Integrations</span>
          </Button>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-2xl font-bold tracking-tight">{detail.display_name}</h1>
            <StatusBadge status={detail.status} />
            {detail.version > 0 && (
              <span className="text-xs font-mono text-muted-foreground">v{detail.version}</span>
            )}
          </div>
          <p className="text-sm text-muted-foreground">{detail.description}</p>
        </div>

        <div className="flex items-center gap-3 rounded-md border border-border bg-card px-4 py-2.5">
          <div className="space-y-0.5 text-right">
            <Label htmlFor="integration-enabled-switch" className="text-sm font-semibold">
              {detail.enabled ? "Enabled" : "Disabled"}
            </Label>
            <p className="text-[11px] text-muted-foreground">
              {detail.can_enable
                ? "Ready to receive approved tickets"
                : (detail.enable_blocked_reason ?? "Pass connection check first")}
            </p>
          </div>
          <Switch
            id="integration-enabled-switch"
            checked={detail.enabled}
            disabled={
              !canManage || enableMutation.isPending || (!detail.enabled && !detail.can_enable)
            }
            onCheckedChange={handleToggleEnabled}
            aria-label={`Enable ${detail.display_name}`}
          />
        </div>
      </div>

      {actionError && (
        <div role="alert" className="rounded-md border border-destructive bg-destructive/10 p-3 text-sm text-destructive">
          {actionError}
        </div>
      )}

      {actionSuccess && (
        <div role="status" className="rounded-md border border-border bg-muted p-3 text-sm text-foreground">
          {actionSuccess}
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Connection & credentials</CardTitle>
          <CardDescription>
            Credentials are stored write-only inside OpenBao; saved passwords are never sent back to the browser.
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-6">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="jira-site-url">Jira Cloud site URL</Label>
              <Input
                id="jira-site-url"
                disabled={!canManage}
                value={draft.siteUrl}
                placeholder="https://example.atlassian.net"
                onChange={(e) => setDraft({ ...draft, siteUrl: e.target.value })}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="jira-token-type">API token type</Label>
              <Select
                disabled={!canManage}
                value={draft.tokenType}
                onValueChange={(v) =>
                  setDraft({ ...draft, tokenType: v === "scoped" ? "scoped" : "classic" })
                }
              >
                <SelectTrigger id="jira-token-type" aria-label="API token type">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="classic">
                    {tokenTypeLabels.classic ?? "Classic API token"}
                  </SelectItem>
                  <SelectItem value="scoped">
                    {tokenTypeLabels.scoped ?? "Scoped API token (Atlassian API Gateway)"}
                  </SelectItem>
                </SelectContent>
              </Select>
              {typeof tokenTypeProp.description === "string" && (
                <p className="text-xs text-muted-foreground">{tokenTypeProp.description}</p>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="jira-account-email">Atlassian account email</Label>
              <Input
                id="jira-account-email"
                type="email"
                disabled={!canManage}
                value={draft.accountEmail}
                placeholder="gai-bot@example.com"
                onChange={(e) => setDraft({ ...draft, accountEmail: e.target.value })}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="jira-token-expires">Token expiry date (optional)</Label>
              <Input
                id="jira-token-expires"
                type="date"
                disabled={!canManage}
                value={draft.tokenExpiresOn}
                onChange={(e) => setDraft({ ...draft, tokenExpiresOn: e.target.value })}
              />
            </div>

            <div className="space-y-1.5 md:col-span-2">
              {detail.token_set ? (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-muted/40 px-3 py-2.5">
                  <div className="space-y-0.5 text-xs">
                    <div className="flex items-center gap-1.5 font-medium text-foreground">
                      <KeyRound className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                      <span>
                        API token: Set · changed{" "}
                        {detail.token_set_at ? detail.token_set_at.slice(0, 10) : "recently"} by{" "}
                        {detail.token_set_by ?? "admin"}
                      </span>
                    </div>
                    <p className="text-muted-foreground">
                      Stored write-only in OpenBao; never readable by GAI Portal API or browser.
                    </p>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={!canManage}
                    onClick={handleOpenReplaceToken}
                  >
                    Replace token
                  </Button>
                </div>
              ) : (
                <>
                  <Label htmlFor="jira-api-token">Jira API token</Label>
                  <Input
                    id="jira-api-token"
                    type="password"
                    autoComplete="new-password"
                    disabled={!canManage}
                    value={draft.apiToken}
                    placeholder="Paste Atlassian API token (write-only)"
                    onChange={(e) => setDraft({ ...draft, apiToken: e.target.value })}
                  />
                </>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="jira-project-key">Project key</Label>
              <Input
                id="jira-project-key"
                disabled={!canManage}
                value={draft.projectKey}
                placeholder="SD"
                onChange={(e) => setDraft({ ...draft, projectKey: e.target.value })}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="jira-request-type">Request / issue type</Label>
              {issueTypes.length > 0 ? (
                <Select
                  disabled={!canManage}
                  value={draft.requestTypeId || "__none__"}
                  onValueChange={(v) =>
                    setDraft({ ...draft, requestTypeId: v === "__none__" ? "" : v })
                  }
                >
                  <SelectTrigger id="jira-request-type" aria-label="Request / issue type">
                    <SelectValue placeholder="Choose issue type" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__none__">Select issue type</SelectItem>
                    {issueTypes.map((it) => (
                      <SelectItem key={String(it.id)} value={String(it.id)}>
                        {String(it.name)} ({String(it.id)})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              ) : (
                <Input
                  id="jira-request-type"
                  disabled={!canManage}
                  value={draft.requestTypeId}
                  placeholder="e.g. 10100 (or click Refresh fields)"
                  onChange={(e) => setDraft({ ...draft, requestTypeId: e.target.value })}
                />
              )}
            </div>

            <div className="space-y-1.5 md:col-span-2">
              <Label htmlFor="jira-intake-jql">Intake JQL</Label>
              <Input
                id="jira-intake-jql"
                disabled={!canManage}
                value={draft.intakeJql}
                placeholder='project = SD AND status = "Business Approved"'
                onChange={(e) => setDraft({ ...draft, intakeJql: e.target.value })}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="jira-approved-status">Business-approved workflow status</Label>
              {statuses.length > 0 ? (
                <Select
                  disabled={!canManage}
                  value={draft.businessApprovedStatus || "__none__"}
                  onValueChange={(v) =>
                    setDraft({ ...draft, businessApprovedStatus: v === "__none__" ? "" : v })
                  }
                >
                  <SelectTrigger
                    id="jira-approved-status"
                    aria-label="Business-approved workflow status"
                  >
                    <SelectValue placeholder="Choose status" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__none__">Select workflow status</SelectItem>
                    {statuses.map((st) => (
                      <SelectItem key={String(st.name)} value={String(st.name)}>
                        {String(st.name)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              ) : (
                <Input
                  id="jira-approved-status"
                  disabled={!canManage}
                  value={draft.businessApprovedStatus}
                  placeholder="Business Approved"
                  onChange={(e) => setDraft({ ...draft, businessApprovedStatus: e.target.value })}
                />
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="jira-sample-issue">Sample ticket key (optional transient preview)</Label>
              <Input
                id="jira-sample-issue"
                disabled={!canManage}
                value={sampleIssueKey}
                placeholder="e.g. SD-42"
                onChange={(e) => setSampleIssueKey(e.target.value)}
              />
            </div>
          </div>

          <FieldMapping
            standardFields={detail.standard_fcr_fields}
            mapping={draft.fieldMapping}
            discoveredFields={discoveredFieldsList}
            disabled={!canManage}
            onChange={(key, jiraFieldId) => {
              const entries = Object.entries(draft.fieldMapping).filter(([k]) => k !== key);
              if (jiraFieldId) {
                entries.push([key, jiraFieldId]);
              }
              setDraft({ ...draft, fieldMapping: Object.fromEntries(entries) });
            }}
          />

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="outline"
                disabled={!canManage || !detail.configured || discoverMutation.isPending}
                onClick={() => discoverMutation.mutate()}
              >
                <RefreshCw className="mr-1.5 h-4 w-4" aria-hidden="true" />
                <span>{discoverMutation.isPending ? "Refreshing..." : "Refresh fields"}</span>
              </Button>

              <Button
                type="button"
                variant="outline"
                disabled={!canManage || !detail.configured || checkRunning}
                onClick={() => void handleRunCheck()}
              >
                <Play className="mr-1.5 h-4 w-4" aria-hidden="true" />
                <span>{checkRunning ? "Checking..." : "Run check"}</span>
              </Button>
            </div>

            <Button
              type="button"
              disabled={!canManage || saveMutation.isPending}
              onClick={handleSave}
            >
              <Save className="mr-1.5 h-4 w-4" aria-hidden="true" />
              <span>{saveMutation.isPending ? "Saving..." : "Save settings"}</span>
            </Button>
          </div>
        </CardContent>
      </Card>

      <ConnectionCheckResult
        outcome={displayOutcome}
        steps={displaySteps}
        previewRows={livePreview}
        running={checkRunning}
        checkedAt={detail.latest_check?.checked_at ?? null}
        checkedBy={detail.latest_check?.checked_by ?? null}
        settingsVersion={detail.latest_check?.settings_version ?? null}
      />

      <AlertDialog open={Boolean(stepUpReason)} onOpenChange={(open) => !open && setStepUpReason(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Step-up MFA confirmation required</AlertDialogTitle>
            <AlertDialogDescription>{stepUpReason}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                setStepUpReason(null);
                void requestStepUp();
              }}
            >
              Confirm with MFA
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={replaceModalOpen} onOpenChange={setReplaceModalOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Replace {detail.display_name} API token</AlertDialogTitle>
            <AlertDialogDescription>
              Replacing the token stores the new secret write-only in OpenBao, bumps settings version, and disables the connection until a fresh connection check passes.
            </AlertDialogDescription>
          </AlertDialogHeader>

          <div className="space-y-3 py-2">
            <div className="space-y-1.5">
              <Label htmlFor="replace-email">Atlassian account email</Label>
              <Input
                id="replace-email"
                type="email"
                value={replaceEmail}
                onChange={(e) => setReplaceEmail(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="replace-api-token">New API token</Label>
              <Input
                id="replace-api-token"
                type="password"
                autoComplete="new-password"
                value={replaceTokenVal}
                onChange={(e) => setReplaceTokenVal(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="replace-expiry">Token expiry date (optional)</Label>
              <Input
                id="replace-expiry"
                type="date"
                value={replaceExpiry}
                onChange={(e) => setReplaceExpiry(e.target.value)}
              />
            </div>
          </div>

          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={!replaceTokenVal.trim() || replaceTokenMutation.isPending}
              onClick={(e) => {
                e.preventDefault();
                replaceTokenMutation.mutate();
              }}
            >
              {replaceTokenMutation.isPending ? "Replacing..." : "Replace token"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
