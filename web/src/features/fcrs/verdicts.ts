import type { StatusTone } from "@/lib/status";

export type FormattedVerdictKind = "allowed" | "denied" | "needs_rule";

export interface FormattedVerdict {
  label: string;
  kind: FormattedVerdictKind;
  tone: StatusTone;
  deviceName: string;
  acl?: string;
  line?: number;
  ruleText?: string;
  ingressZone?: string;
  egressZone?: string;
  reason?: string;
  trace?: Record<string, unknown> | null;
}

export interface VerdictRecordLike {
  coverage_id?: number;
  device_id?: number;
  device_name?: string;
  engine?: string;
  verdict?: string;
  result?: Record<string, unknown> | null;
}

function asMatchedRule(res: Record<string, unknown> | null | undefined): {
  acl?: string;
  line?: number;
  text?: string;
} {
  if (!res || typeof res !== "object") return {};
  const mr = res.matched_rule;
  if (!mr || typeof mr !== "object") {
    return {
      acl: typeof res.acl === "string" ? res.acl : undefined,
      line: typeof res.line === "number" ? res.line : undefined,
      text: typeof res.rule === "string" ? res.rule : undefined,
    };
  }
  const obj = mr as Record<string, unknown>;
  return {
    acl: typeof obj.acl === "string" ? obj.acl : typeof res.acl === "string" ? res.acl : undefined,
    line: typeof obj.line === "number" ? obj.line : undefined,
    text: typeof obj.text === "string" ? obj.text : typeof obj.expanded === "string" ? obj.expanded : undefined,
  };
}

/** Format raw GAI coverage verdict into the exact WP-11 T4 human string. */
export function formatFlowVerdict(v: VerdictRecordLike): FormattedVerdict {
  const res = v.result && typeof v.result === "object" ? v.result : {};
  const innerVerdict = typeof res.verdict === "string" ? res.verdict.toLowerCase() : "";
  const dbVerdict = typeof v.verdict === "string" ? v.verdict.toLowerCase() : "";
  const matched = asMatchedRule(res);
  const deviceName = String(v.device_name || (typeof res.firewall === "string" ? res.firewall : "") || "firewall");
  const ingressZone = typeof res.ingress_interface === "string" ? res.ingress_interface : undefined;
  const egressZone = typeof res.egress_interface === "string" ? res.egress_interface : undefined;
  const reason = typeof res.reason === "string" ? res.reason : undefined;
  const trace = res.trace && typeof res.trace === "object" ? (res.trace as Record<string, unknown>) : null;

  if (innerVerdict === "permitted" || innerVerdict === "already_allowed" || dbVerdict === "covered") {
    const label =
      matched.acl && typeof matched.line === "number"
        ? `already allowed by ${matched.acl} line ${matched.line}`
        : matched.acl
          ? `already allowed by ${matched.acl}`
          : "already allowed";
    return {
      label,
      kind: "allowed",
      tone: "healthy",
      deviceName,
      acl: matched.acl,
      line: matched.line,
      ruleText: matched.text,
      ingressZone,
      egressZone,
      reason,
      trace,
    };
  }

  if (innerVerdict === "denied_explicit" || dbVerdict === "blocked") {
    const aclPart =
      matched.acl && typeof matched.line === "number"
        ? `${matched.acl} line ${matched.line}`
        : matched.acl || "ACL";
    const label = matched.text ? `denied by ${aclPart}: ${matched.text}` : `denied by ${aclPart}`;
    return {
      label,
      kind: "denied",
      tone: "critical",
      deviceName,
      acl: matched.acl,
      line: matched.line,
      ruleText: matched.text,
      ingressZone,
      egressZone,
      reason,
      trace,
    };
  }

  return {
    label: "needs a rule",
    kind: "needs_rule",
    tone: "info",
    deviceName,
    acl: matched.acl,
    line: matched.line,
    ruleText: matched.text,
    ingressZone,
    egressZone,
    reason,
    trace,
  };
}

export function formatSourceLabel(source: string): string {
  switch (source) {
    case "word_upload":
      return "Word upload";
    case "inbox":
      return "Inbox";
    case "jira":
      return "Jira";
    default:
      return source;
  }
}

export function formatFcrStatusLabel(status: string): string {
  switch (status) {
    case "awaiting_approval":
      return "In review";
    case "received":
      return "Uploaded";
    case "analyzing":
      return "GAI analysis";
    case "no_change_needed":
      return "No change";
    case "completed":
      return "Implemented";
    case "approved":
      return "Final approval";
    case "failed":
    case "rolled_back":
      return "Failed / Rolled back";
    case "rejected":
      return "Rejected";
    case "cancelled":
      return "Cancelled";
    default:
      return status;
  }
}

/** Render exact count when exact, "10,000+" when capped at 10,000, or "about N" for estimates. */
export function formatFcrTotalLabel(total: number, totalExact: boolean): string {
  if (totalExact) {
    return total.toLocaleString("en-US");
  }
  if (total === 10_000) {
    return "10,000+";
  }
  return `about ${total.toLocaleString("en-US")}`;
}

export function formatAgeLabel(iso: string, now: Date = new Date()): string {
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return "—";
  const diffMs = Math.max(0, now.getTime() - ts);
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h`;
  const days = Math.floor(hrs / 24);
  return `${days}d`;
}

export function asText(val: unknown, fallback = ""): string {
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  return fallback;
}

export function safeExternalHttpUrl(rawUrl: string | null | undefined): string | null {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}
