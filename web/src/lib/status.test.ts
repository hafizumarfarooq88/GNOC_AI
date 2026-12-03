import { describe, expect, it } from "vitest";
import schemaText from "../api/schema.d.ts?raw";
import { STATUS_BADGE_MAP, getStatusConfig } from "./status";

function extractOpenApiStatusValues(schemaDts: string): string[] {
  const values = new Set<string>();
  const blocks = [
    /HealthResponse:\s*\{[\s\S]*?status\??:\s*([^;]+);/g,
    /ReadyResponse:\s*\{[\s\S]*?status:\s*([^;]+);/g,
    /ReadyChecks:\s*\{([\s\S]*?)\n\s*\};/g,
    /IntegrationCardView:\s*\{[\s\S]*?status:\s*([^;]+);/g,
    /CheckSummaryResponse:\s*\{[\s\S]*?outcome:\s*([^;]+);/g,
  ];
  for (const re of blocks) {
    for (const match of schemaDts.matchAll(re)) {
      const snippet = match[1] ?? "";
      for (const lit of snippet.matchAll(/"([a-zA-Z0-9_ /-]+)"/g)) {
        if (lit[1]) {
          values.add(lit[1]);
        }
      }
    }
  }
  return Array.from(values);
}

describe("status badge mapping (design-system §9.1)", () => {
  it("maps every status/check value in the OpenAPI schema (web/src/api/schema.d.ts)", () => {
    const apiStatuses = extractOpenApiStatusValues(schemaText);
    expect(apiStatuses.length).toBeGreaterThanOrEqual(3);
    for (const raw of apiStatuses) {
      const cfg = getStatusConfig(raw);
      expect(cfg.label.length).toBeGreaterThan(0);
      expect(cfg.icon).toBeDefined();
      expect(cfg.className).toContain("bg-");
      expect(cfg.known).toBe(true);
    }
  });

  it("maps every design-system §3 semantic status with word, icon, and light/dark classes", () => {
    const requiredStatuses = [
      "ok",
      "running",
      "waiting",
      "partial",
      "fail",
      "degraded",
      "not_configured",
      "saved_not_checked",
      "connected",
      "check_failed",
      "token_expires_soon",
      "disabled",
      "pass",
      "warn",
      "skipped",
      "Implemented",
      "Already allowed",
      "Closed",
      "backup OK",
      "Saved (no change)",
      "Not seen on any device",
      "PIR as expected",
      "Pending implementation",
      "Re-work requested",
      "Engineer decides",
      "Window passed",
      "PIR due",
      "Drift unresolved < 7 days",
      "Failed / Rolled back",
      "Rejected",
      "Internet",
      "Drift (no FCR)",
      "backup failed",
      "GAI was wrong",
      "Emergency",
      "Deferred",
      "Cancelled",
      "Uploaded",
      "No change",
      "Superseded",
      "In review",
      "GAI analysis",
      "Needs a rule",
      "Partially implemented",
      "Changed (with FCR)",
      "Scheduled",
      "Final approval",
      "Agent-proposed correction",
      "Engineer-authored",
      "stored",
      "unchanged",
      "skipped_busy",
      "unsupported",
      "paused",
      "partial",
      "linked_fcr",
      "expected",
      "reverted",
      "drift",
      "unresolved",
      "not_configured",
    ];
    for (const status of requiredStatuses) {
      expect(STATUS_BADGE_MAP[status.toLowerCase()]).toBeDefined();
      const cfg = getStatusConfig(status);
      expect(cfg.known).toBe(true);
      expect(cfg.label.length).toBeGreaterThan(0);
      expect(cfg.className).toContain("dark:");
    }
  });

  it("falls back safely to a neutral unknown badge for unrecognized strings", () => {
    const cfg = getStatusConfig("unrecognized_future_value");
    expect(cfg.known).toBe(false);
    expect(cfg.label).toBe("unrecognized_future_value");
    expect(cfg.icon).toBeDefined();
  });
});
