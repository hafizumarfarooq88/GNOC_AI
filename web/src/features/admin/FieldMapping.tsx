import { Label } from "@/components/ui/label";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { DiscoverFieldsResponse, FcrFieldSpec } from "./api";

const UNMAPPED_SENTINEL = "__unmapped__";

export interface DiscoveredFieldItem {
  id: string;
  name: string;
  custom?: boolean;
  schema_type?: string | null;
  compatible_with?: Record<string, boolean>;
  incompatible_reason?: Record<string, string>;
}

export interface FieldMappingProps {
  standardFields: readonly FcrFieldSpec[];
  mapping: Record<string, string>;
  discoveredFields: readonly DiscoveredFieldItem[];
  disabled: boolean;
  onChange: (fieldKey: string, jiraFieldId: string) => void;
}

export function asDiscoveredFields(discovery: DiscoverFieldsResponse | null): DiscoveredFieldItem[] {
  if (!discovery) {
    return [];
  }
  return discovery.fields.map((item) => {
    const id = typeof item.id === "string" ? item.id : "";
    const name = typeof item.name === "string" ? item.name : id;
    return {
      id,
      name,
      custom: Boolean(item.custom),
      schema_type: typeof item.schema_type === "string" ? item.schema_type : null,
      compatible_with:
        item.compatible_with && typeof item.compatible_with === "object"
          ? (item.compatible_with as Record<string, boolean>)
          : {},
      incompatible_reason:
        item.incompatible_reason && typeof item.incompatible_reason === "object"
          ? (item.incompatible_reason as Record<string, string>)
          : {},
    };
  });
}

export function FieldMapping({
  standardFields,
  mapping,
  discoveredFields,
  disabled,
  onChange,
}: FieldMappingProps) {
  const fieldLookup = new Map(discoveredFields.map((f) => [f.id, f]));

  return (
    <div className="space-y-4">
      <div className="space-y-1">
        <h3 className="text-base font-semibold">FCR field mapping</h3>
        <p className="text-xs text-muted-foreground">
          Pair each neutral GAI FCR field with its matching Jira field. Click Refresh fields above to load pickers and schema compatibility.
        </p>
      </div>

      <div className="divide-y divide-border rounded-md border border-border">
        {standardFields.map((spec) => {
          const currentVal = new Map(Object.entries(mapping)).get(spec.key) ?? "";
          const pickedMeta = currentVal ? fieldLookup.get(currentVal) : undefined;
          const compatEntry = pickedMeta?.compatible_with
            ? new Map(Object.entries(pickedMeta.compatible_with)).get(spec.key)
            : undefined;
          const reasonEntry = pickedMeta?.incompatible_reason
            ? new Map(Object.entries(pickedMeta.incompatible_reason)).get(spec.key)
            : undefined;
          const incompatMsg =
            compatEntry === false
              ? (reasonEntry ??
                `Selected Jira field '${currentVal}' is incompatible with '${spec.label}'.`)
              : null;

          const selectId = `field-map-${spec.key}`;
          return (
            <div
              key={spec.key}
              className="grid grid-cols-1 gap-3 p-3 md:grid-cols-[1fr_300px] md:items-start"
            >
              <div className="space-y-0.5">
                <Label htmlFor={selectId} className="text-sm font-medium">
                  {spec.label}
                  {spec.required ? (
                    <span className="ml-1 text-destructive" aria-label="required">
                      *
                    </span>
                  ) : null}
                </Label>
                <p className="text-xs text-muted-foreground">
                  {spec.description} (
                  <code className="font-mono text-[11px]">{spec.key}</code> · {spec.value_kind})
                </p>
                {incompatMsg && (
                  <p role="alert" className="text-xs font-medium text-destructive">
                    {incompatMsg}
                  </p>
                )}
              </div>

              <div>
                {discoveredFields.length > 0 ? (
                  <Select
                    disabled={disabled}
                    value={currentVal || UNMAPPED_SENTINEL}
                    onValueChange={(nextVal) =>
                      onChange(spec.key, nextVal === UNMAPPED_SENTINEL ? "" : nextVal)
                    }
                  >
                    <SelectTrigger id={selectId} aria-label={`${spec.label} Jira field`}>
                      <SelectValue placeholder="Select Jira field" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value={UNMAPPED_SENTINEL}>Not mapped</SelectItem>
                      {discoveredFields.map((df) => {
                        const compat =
                          (df.compatible_with
                            ? new Map(Object.entries(df.compatible_with)).get(spec.key)
                            : undefined) !== false;
                        return (
                          <SelectItem key={df.id} value={df.id}>
                            {df.name} ({df.id}
                            {df.schema_type ? `, ${df.schema_type}` : ""}
                            {!compat ? " — incompatible" : ""})
                          </SelectItem>
                        );
                      })}
                    </SelectContent>
                  </Select>
                ) : (
                  <Input
                    id={selectId}
                    disabled={disabled}
                    value={currentVal}
                    placeholder="e.g. customfield_10044"
                    onChange={(e) => onChange(spec.key, e.target.value)}
                  />
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
