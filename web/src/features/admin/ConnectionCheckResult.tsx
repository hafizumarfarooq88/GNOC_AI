import { StatusBadge } from "@/components/StatusBadge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { ConnectionCheckStepView, SamplePreviewRowView } from "./api";

export interface ConnectionCheckResultProps {
  outcome: "passed" | "failed" | null;
  steps: readonly ConnectionCheckStepView[];
  previewRows: readonly SamplePreviewRowView[];
  running: boolean;
  checkedAt?: string | null;
  checkedBy?: string | null;
  settingsVersion?: number | null;
}

export function ConnectionCheckResult({
  outcome,
  steps,
  previewRows,
  running,
  checkedAt,
  checkedBy,
  settingsVersion,
}: ConnectionCheckResultProps) {
  if (!running && steps.length === 0 && previewRows.length === 0) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Connection verification</CardTitle>
          <CardDescription>
            Save your configuration, then click Run check to test TLS connectivity, credentials, project access, field mappings, JQL syntax, and permissions.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  return (
    <Card aria-live="polite">
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="text-base">
              {running ? "Running connection check..." : "Connection check results"}
            </CardTitle>
            {(checkedAt || checkedBy || settingsVersion) && (
              <CardDescription className="text-xs">
                {settingsVersion ? `Settings v${settingsVersion}` : ""}
                {checkedBy ? ` · Checked by ${checkedBy}` : ""}
                {checkedAt ? ` · ${checkedAt}` : ""}
              </CardDescription>
            )}
          </div>
          {outcome && <StatusBadge status={outcome} />}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        <ol className="space-y-2">
          {steps.map((step) => (
            <li
              key={step.id}
              className="rounded-md border border-border bg-card p-3 text-sm"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium">{step.label}</span>
                <StatusBadge status={step.status} />
              </div>
              <p className="mt-1 text-xs text-muted-foreground">{step.summary}</p>
              {step.detail && (
                <p className="mt-1 font-mono text-[11px] text-foreground">{step.detail}</p>
              )}
              {step.hint && (
                <p className="mt-1 text-xs font-medium text-foreground">Hint: {step.hint}</p>
              )}
            </li>
          ))}
        </ol>

        {previewRows.length > 0 && (
          <div className="space-y-2 border-t border-border pt-3">
            <div className="space-y-0.5">
              <h4 className="text-sm font-semibold">Sample ticket preview</h4>
              <p className="text-xs text-muted-foreground">
                Transient live preview streamed directly for inspection — sample ticket values are never stored in GAI.
              </p>
            </div>
            <div className="overflow-x-auto rounded-md border border-border">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="bg-muted text-muted-foreground">
                  <tr>
                    <th className="px-3 py-2 font-medium">FCR field</th>
                    <th className="px-3 py-2 font-medium">Jira field</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 font-medium">Value preview</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {previewRows.map((row) => (
                    <tr key={`${row.field_key}-${row.jira_field_id}`}>
                      <td className="px-3 py-2 font-mono">{row.field_key}</td>
                      <td className="px-3 py-2 font-mono">{row.jira_field_id}</td>
                      <td className="px-3 py-2">{row.present ? "Present" : "Missing"}</td>
                      <td className="px-3 py-2 font-mono">
                        {row.present ? (row.preview_value ?? "") : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
