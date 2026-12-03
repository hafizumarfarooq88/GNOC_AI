import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Clock,
  HelpCircle,
  Info,
  MinusCircle,
  RefreshCw,
  Sparkles,
  User,
  XCircle,
  type LucideIcon,
} from "lucide-react";

export type StatusTone =
  | "healthy"
  | "warning"
  | "critical"
  | "neutral"
  | "info"
  | "scheduled"
  | "agent";

export interface StatusConfig {
  label: string;
  tone: StatusTone;
  icon: LucideIcon;
  className: string;
  known: boolean;
}

const TONE_CLASSES: Record<StatusTone, string> = {
  healthy:
    "bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950 dark:text-emerald-300 dark:border-emerald-800",
  warning:
    "bg-amber-50 text-amber-900 border-amber-300 dark:bg-amber-950 dark:text-amber-300 dark:border-amber-800",
  critical:
    "bg-red-50 text-red-800 border-red-300 dark:bg-red-950 dark:text-red-300 dark:border-red-800",
  neutral:
    "bg-zinc-100 text-zinc-600 border-zinc-200 dark:bg-zinc-900 dark:text-zinc-300 dark:border-zinc-700",
  info:
    "bg-brand-steelBlue-light text-brand-steelBlue-dark border-sky-200 dark:bg-blue-950 dark:text-blue-300 dark:border-blue-800",
  scheduled:
    "bg-brand-teal-light text-brand-teal-dark border-teal-200 dark:bg-teal-950 dark:text-teal-300 dark:border-teal-800",
  agent:
    "bg-sky-50 text-[#045081] border-sky-200 dark:bg-sky-950 dark:text-sky-300 dark:border-sky-800",
};

interface StatusEntry {
  label: string;
  tone: StatusTone;
  icon: LucideIcon;
}

function entry(label: string, tone: StatusTone, icon: LucideIcon): StatusEntry {
  return { label, tone, icon };
}

/**
 * Canonical single source of truth for all API enum and GAI domain status badges
 * (docs/design/design-system.md §3). Keys are normalized to lowercase.
 */
export const STATUS_BADGE_MAP: Readonly<Record<string, StatusEntry>> = {
  // OpenAPI HealthResponse / ReadyResponse / ReadyChecks enums & Execution Runs
  ok: entry("OK", "healthy", CheckCircle2),
  running: entry("Running", "info", RefreshCw),
  waiting: entry("Waiting", "neutral", Clock),
  not_yet: entry("Not yet", "neutral", Clock),
  partial: entry("Partial", "warning", AlertTriangle),
  fail: entry("Fail", "critical", XCircle),
  degraded: entry("Degraded", "warning", AlertTriangle),

  // External Integrations & Connection Check states (WP-10 T11)
  not_configured: entry("Not configured", "neutral", MinusCircle),
  saved_not_checked: entry("Saved, not checked", "info", Info),
  connected: entry("Connected", "healthy", CheckCircle2),
  check_failed: entry("Check failed", "critical", XCircle),
  token_expires_soon: entry("Token expires soon", "warning", AlertTriangle),
  disabled: entry("Disabled", "neutral", MinusCircle),
  enabled: entry("Enabled", "healthy", CheckCircle2),
  pass: entry("Pass", "healthy", CheckCircle2),
  passed: entry("Passed", "healthy", CheckCircle2),
  warn: entry("Warning", "warning", AlertTriangle),
  failed: entry("Failed", "critical", XCircle),
  skipped: entry("Skipped", "neutral", MinusCircle),

  // Healthy / verified
  implemented: entry("Implemented", "healthy", CheckCircle2),
  "already allowed": entry("Already allowed", "healthy", CheckCircle2),
  already_allowed: entry("Already allowed", "healthy", CheckCircle2),
  closed: entry("Closed", "healthy", CheckCircle2),
  "backup ok": entry("backup OK", "healthy", CheckCircle2),
  "saved (no change)": entry("Saved (no change)", "healthy", CheckCircle2),
  "not seen on any device": entry("Not seen on any device", "healthy", CheckCircle2),
  "pir as expected": entry("PIR as expected", "healthy", CheckCircle2),

  // Warning
  "pending implementation": entry("Pending implementation", "warning", AlertTriangle),
  "re-work requested": entry("Re-work requested", "warning", AlertTriangle),
  "engineer decides": entry("Engineer decides", "warning", AlertTriangle),
  "window passed": entry("Window passed", "warning", AlertTriangle),
  "pir due": entry("PIR due", "warning", AlertTriangle),
  "drift unresolved < 7 days": entry("Drift unresolved < 7 days", "warning", AlertTriangle),

  // Critical
  "failed / rolled back": entry("Failed / Rolled back", "critical", XCircle),
  rejected: entry("Rejected", "critical", XCircle),
  internet: entry("Internet", "critical", XCircle),
  "drift (no fcr)": entry("Drift (no FCR)", "critical", XCircle),
  "backup failed": entry("backup failed", "critical", XCircle),
  "gai was wrong": entry("GAI was wrong", "critical", XCircle),
  emergency: entry("Emergency", "critical", XCircle),

  // Neutral
  deferred: entry("Deferred", "neutral", MinusCircle),
  cancelled: entry("Cancelled", "neutral", MinusCircle),
  uploaded: entry("Uploaded", "neutral", MinusCircle),
  "no change": entry("No change", "neutral", MinusCircle),
  superseded: entry("Superseded", "neutral", MinusCircle),

  // Info
  "in review": entry("In review", "info", Info),
  "gai analysis": entry("GAI analysis", "info", Info),
  "needs a rule": entry("Needs a rule", "info", Info),
  "partially implemented": entry("Partially implemented", "info", Info),
  "changed (with fcr)": entry("Changed (with FCR)", "info", Info),

  // Scheduled
  scheduled: entry("Scheduled", "scheduled", CalendarClock),
  "final approval": entry("Final approval", "scheduled", CalendarClock),

  // AI / agent & Engineer-authored
  "agent-proposed correction": entry("Agent-proposed correction", "agent", Sparkles),
  "agent explanation": entry("Agent explanation", "agent", Sparkles),
  "engineer-authored": entry("Engineer-authored", "agent", User),

  // Device backups, schedules, and drift resolution (WP-20)
  stored: entry("Stored", "healthy", CheckCircle2),
  active: entry("Active", "healthy", CheckCircle2),
  reverted: entry("Reverted", "healthy", CheckCircle2),
  unchanged: entry("Unchanged", "neutral", MinusCircle),
  skipped_busy: entry("Skipped (busy)", "warning", AlertTriangle),
  unsupported: entry("Unsupported", "neutral", MinusCircle),
  paused: entry("Paused", "warning", AlertTriangle),
  drift: entry("Drift", "warning", AlertTriangle),
  unresolved: entry("Unresolved drift", "critical", XCircle),
  linked_fcr: entry("Linked to FCR", "info", Info),
  expected: entry("Expected change", "info", Info),
};

export const STATUS_BADGE_LOOKUP = new Map<string, StatusEntry>(
  Object.entries(STATUS_BADGE_MAP),
);

export function getStatusConfig(rawStatus: string): StatusConfig {
  const normalized = rawStatus.trim().toLowerCase();
  const hit = STATUS_BADGE_LOOKUP.get(normalized);
  if (!hit) {
    return {
      label: rawStatus.trim() || "Unknown",
      tone: "neutral",
      icon: HelpCircle,
      className: TONE_CLASSES.neutral,
      known: false,
    };
  }
  return {
    label: hit.label,
    tone: hit.tone,
    icon: hit.icon,
    className: TONE_CLASSES[hit.tone],
    known: true,
  };
}
