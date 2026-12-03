import type { ConfigVersionItem, DeviceSelectorInput, DeviceSummary } from "./api";

export const MASKED_HASH_PATTERN = /<masked sha256:[0-9a-f]+>/gi;

const SECTION_HEADER_PATTERNS: readonly RegExp[] = [
  /^interface\s+.+/i,
  /^router\s+.+/i,
  /^line\s+.+/i,
  /^policy-map\s+.+/i,
  /^class-map\s+.+/i,
  /^route-map\s+.+/i,
  /^ip\s+access-list\s+(?:standard|extended)\s+\S+/i,
  /^ipv6\s+access-list\s+\S+/i,
  /^object-group\s+\S+\s+\S+/i,
  /^object\s+\S+\s+\S+/i,
  /^crypto\s+\S+.*/i,
  /^vrf\s+context\s+\S+/i,
];

const FLAT_ACCESS_LIST_RE = /^access-list\s+(\S+)\b/i;

export function stripMaskedHashes(text: string): string {
  return text.replace(MASKED_HASH_PATTERN, "<masked sha256:ignored>");
}

export function applyIgnoreMaskedValues(
  original: string,
  modified: string,
): { original: string; modified: string; maskedLinesIgnored: number } {
  const origLines = original.replace(/\r\n/g, "\n").split("\n");
  const modLines = modified.replace(/\r\n/g, "\n").split("\n");
  const origByNorm = new Map<string, Set<string>>();
  for (const line of origLines) {
    const norm = stripMaskedHashes(line);
    if (norm !== line) {
      const bucket = origByNorm.get(norm) ?? new Set<string>();
      bucket.add(line);
      origByNorm.set(norm, bucket);
    }
  }
  let maskedLinesIgnored = 0;
  for (const line of modLines) {
    const norm = stripMaskedHashes(line);
    if (norm !== line) {
      const origBucket = origByNorm.get(norm);
      if (origBucket && !origBucket.has(line)) {
        maskedLinesIgnored += 1;
      }
    }
  }
  return {
    original: stripMaskedHashes(original),
    modified: stripMaskedHashes(modified),
    maskedLinesIgnored,
  };
}

export function listSectionsInConfig(text: string): string[] {
  const trimmed = text.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return Object.keys(parsed);
      }
    } catch {
      // Fall through to CLI parser when incomplete/non-JSON
    }
  }
  const seen = new Set<string>();
  const sections: string[] = [];
  for (const rawLine of text.replace(/\r\n/g, "\n").split("\n")) {
    const line = rawLine.trimEnd();
    if (!line || rawLine.startsWith(" ") || rawLine.startsWith("\t") || line.startsWith("!")) {
      continue;
    }
    const aclMatch = FLAT_ACCESS_LIST_RE.exec(line);
    if (aclMatch) {
      const header = `access-list ${aclMatch[1]}`;
      if (!seen.has(header)) {
        seen.add(header);
        sections.push(header);
      }
      continue;
    }
    if (SECTION_HEADER_PATTERNS.some((re) => re.test(line))) {
      const normalized = line.trim();
      if (!seen.has(normalized)) {
        seen.add(normalized);
        sections.push(normalized);
      }
    }
  }
  return sections;
}

export function filterConfigBySection(text: string, section: string): string {
  const needle = section.trim();
  if (!needle) return text;
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const match = Object.entries(parsed).find(
          ([k]) => k.toLowerCase() === needle.toLowerCase(),
        );
        if (match !== undefined) {
          return JSON.stringify(Object.fromEntries([match]), null, 2);
        }
        return "";
      }
    } catch {
      // Fall back to line scan
    }
  }

  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const lowerNeedle = needle.toLowerCase();
  const flatAclPrefix = lowerNeedle.startsWith("access-list ")
    ? lowerNeedle
    : `access-list ${lowerNeedle}`;
  const out: string[] = [];
  let capturingBlock = false;

  for (const rawLine of lines) {
    const trimmedLine = rawLine.trim();
    const isIndented = rawLine.startsWith(" ") || rawLine.startsWith("\t");

    if (capturingBlock) {
      if (isIndented || trimmedLine === "") {
        out.push(rawLine);
        continue;
      }
      if (trimmedLine === "!") {
        out.push(rawLine);
        capturingBlock = false;
        continue;
      }
      capturingBlock = false;
    }

    const lowerLine = trimmedLine.toLowerCase();
    if (lowerLine === lowerNeedle || lowerLine.startsWith(`${lowerNeedle} `)) {
      out.push(rawLine);
      if (!FLAT_ACCESS_LIST_RE.test(trimmedLine)) {
        capturingBlock = true;
      }
    } else if (
      FLAT_ACCESS_LIST_RE.test(trimmedLine) &&
      lowerLine.startsWith(`${flatAclPrefix} `)
    ) {
      out.push(rawLine);
    }
  }
  return out.join("\n").trimEnd();
}

function matchesGlob(pattern: string, value: string): boolean {
  const p = pattern.toLowerCase();
  const s = value.toLowerCase();
  let pi = 0;
  let si = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (si < s.length) {
    if (pi < p.length && (p.charAt(pi) === "?" || p.charAt(pi) === s.charAt(si))) {
      pi += 1;
      si += 1;
    } else if (pi < p.length && p.charAt(pi) === "*") {
      starIdx = pi;
      matchIdx = si;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      si = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < p.length && p.charAt(pi) === "*") {
    pi += 1;
  }
  return pi === p.length;
}

export function matchesDeviceSelector(
  device: DeviceSummary,
  selector: DeviceSelectorInput,
): boolean {
  const includeUnconfigured = Boolean(selector.include_unconfigured);
  if (!includeUnconfigured && device.backup_enabled === false) {
    return false;
  }
  if (selector.sites && selector.sites.length > 0) {
    const devSite = (device.site ?? "").trim().toLowerCase();
    const ok = selector.sites.some((s) => s.trim().toLowerCase() === devSite);
    if (!ok) return false;
  }
  if (selector.platforms && selector.platforms.length > 0) {
    const devPlat = device.platform.trim().toLowerCase();
    const ok = selector.platforms.some((p) => p.trim().toLowerCase() === devPlat);
    if (!ok) return false;
  }
  if (selector.roles && selector.roles.length > 0) {
    const devRole = (device.role ?? "").trim().toLowerCase();
    const ok = selector.roles.some((r) => r.trim().toLowerCase() === devRole);
    if (!ok) return false;
  }
  if (selector.tags && selector.tags.length > 0) {
    const hay = `${device.name} ${device.role ?? ""} ${device.site ?? ""}`.toLowerCase();
    const ok = selector.tags.some((t) => hay.includes(t.trim().toLowerCase()));
    if (!ok) return false;
  }
  if (selector.name_glob && selector.name_glob.trim().length > 0) {
    if (!matchesGlob(selector.name_glob.trim(), device.name)) return false;
  }
  return true;
}

export interface ActiveGridFilters {
  site?: string;
  platform?: string;
  role?: string;
  search?: string;
  driftOnly?: boolean;
}

export function resolveBulkBackupSelection(
  selectedDevices: readonly DeviceSummary[],
  allFilteredDevices: readonly DeviceSummary[],
  totalDevices: number,
  filters: ActiveGridFilters,
): {
  payloadMode: "all" | "selector" | "ids";
  request: {
    all?: boolean;
    selector?: DeviceSelectorInput;
    device_ids?: number[];
    device_names?: string[];
  };
} {
  const hasManagers = selectedDevices.some((d) => d.target_type === "manager");
  const eligibleFiltered = allFilteredDevices.filter((d) => d.backup_enabled !== false);
  const allFilteredSelected =
    selectedDevices.length > 0 &&
    (selectedDevices.length === allFilteredDevices.length ||
      (eligibleFiltered.length > 0 && selectedDevices.length === eligibleFiltered.length));

  const pureSelectorFilters =
    !filters.search?.trim() && !filters.driftOnly && (filters.site || filters.platform || filters.role);

  if (
    !filters.search?.trim() &&
    !filters.driftOnly &&
    !filters.site &&
    !filters.platform &&
    !filters.role &&
    selectedDevices.length === totalDevices &&
    totalDevices > 0
  ) {
    return { payloadMode: "all", request: { all: true } };
  }

  if (pureSelectorFilters && allFilteredSelected) {
    const selector: DeviceSelectorInput = {};
    if (filters.site) selector.sites = [filters.site];
    if (filters.platform) selector.platforms = [filters.platform];
    if (filters.role) selector.roles = [filters.role];
    return { payloadMode: "selector", request: { selector } };
  }

  if (hasManagers) {
    return {
      payloadMode: "ids",
      request: { device_names: selectedDevices.map((d) => d.name) },
    };
  }
  return {
    payloadMode: "ids",
    request: { device_ids: selectedDevices.map((d) => d.id) },
  };
}

export function buildRrule(
  freq: "daily" | "weekly",
  hour: number,
  minute: number,
  byDay: readonly string[],
): string {
  const h = Math.min(23, Math.max(0, Math.floor(hour)));
  const m = Math.min(59, Math.max(0, Math.floor(minute)));
  if (freq === "weekly") {
    const cleanDays = byDay
      .map((d) => d.trim().toUpperCase())
      .filter((d) => /^(MO|TU|WE|TH|FR|SA|SU)$/.test(d));
    const daysPart = cleanDays.length > 0 ? cleanDays.join(",") : "MO";
    return `RRULE:FREQ=WEEKLY;BYDAY=${daysPart};BYHOUR=${h};BYMINUTE=${m}`;
  }
  return `RRULE:FREQ=DAILY;BYHOUR=${h};BYMINUTE=${m}`;
}

export function formatRruleLabel(rrule: string): string {
  const clean = rrule.replace(/^RRULE:/i, "");
  const parts = new Map<string, string>();
  for (const chunk of clean.split(";")) {
    const [k, v] = chunk.split("=");
    if (k && v) parts.set(k.toUpperCase(), v);
  }
  const freq = parts.get("FREQ") ?? "DAILY";
  const byHour = (parts.get("BYHOUR") ?? "0").padStart(2, "0");
  const byMin = (parts.get("BYMINUTE") ?? "0").padStart(2, "0");
  if (freq === "WEEKLY") {
    const days = (parts.get("BYDAY") ?? "MO").split(",").join(", ");
    return `Weekly (${days}) at ${byHour}:${byMin}`;
  }
  return `Daily at ${byHour}:${byMin}`;
}

export type HeatStripTone = "empty" | "unchanged" | "changed" | "drift";

export interface HeatStripDay {
  dateKey: string;
  count: number;
  changedCount: number;
  driftCount: number;
  tone: HeatStripTone;
  latestVersionId: number | null;
}

export function isVersionChanged(v: ConfigVersionItem): boolean {
  return v.changed_lines > 0 || v.drift;
}

export function buildHeatStripDays(
  versions: readonly ConfigVersionItem[],
  days = 30,
  now: Date = new Date(),
): HeatStripDay[] {
  const endUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const byDate = new Map<
    string,
    { count: number; changedCount: number; driftCount: number; latestVersionId: number | null }
  >();
  for (const v of versions) {
    const key = v.collected_at.slice(0, 10);
    const cur = byDate.get(key) ?? {
      count: 0,
      changedCount: 0,
      driftCount: 0,
      latestVersionId: null,
    };
    cur.count += 1;
    if (isVersionChanged(v)) cur.changedCount += 1;
    if (v.drift && !v.drift_resolution) cur.driftCount += 1;
    if (cur.latestVersionId === null) cur.latestVersionId = v.id;
    byDate.set(key, cur);
  }

  const out: HeatStripDay[] = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const dt = new Date(endUtc - i * 86_400_000);
    const dateKey = dt.toISOString().slice(0, 10);
    const hit = byDate.get(dateKey);
    if (!hit) {
      out.push({
        dateKey,
        count: 0,
        changedCount: 0,
        driftCount: 0,
        tone: "empty",
        latestVersionId: null,
      });
    } else {
      let tone: HeatStripTone = "unchanged";
      if (hit.driftCount > 0) tone = "drift";
      else if (hit.changedCount > 0) tone = "changed";
      out.push({
        dateKey,
        count: hit.count,
        changedCount: hit.changedCount,
        driftCount: hit.driftCount,
        tone,
        latestVersionId: hit.latestVersionId,
      });
    }
  }
  return out;
}

export function parseCommandLines(raw: string): string[] {
  return raw
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));
}
