import type {
  DiffLineAttribution,
  NetBoxDeviceIpam,
  SnapshotDiffData,
  SnapshotItem,
} from "./api";

export interface NetBoxSegmentRow {
  key: string;
  interfaceName: string;
  label: string;
  enabled: boolean | null;
  prefix: string;
  vlanLabel: string;
  classification: string | null;
  evidence: string | null;
}

export interface DiffChangedEntry {
  kind: "added" | "removed";
  lineNo: number | null;
  text: string;
  attribution: DiffLineAttribution | null;
}

function parseIpv4(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    val = (val << 8) | n;
  }
  return val >>> 0;
}

function cidrContainsIp(cidr: string, ipWithMask: string): boolean {
  const [netRaw, lenRaw] = cidr.split("/");
  const [hostRaw] = ipWithMask.split("/");
  if (!netRaw || !lenRaw || !hostRaw) return false;
  const netNum = parseIpv4(netRaw);
  const hostNum = parseIpv4(hostRaw);
  const prefixLen = Number(lenRaw);
  if (netNum === null || hostNum === null || !Number.isInteger(prefixLen) || prefixLen < 0 || prefixLen > 32) {
    return false;
  }
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (netNum & mask) === (hostNum & mask);
}

function extractNameif(iface: Record<string, unknown>): string {
  const label = typeof iface.label === "string" ? iface.label.trim() : "";
  if (label) return label;
  const desc = typeof iface.description === "string" ? iface.description : "";
  const m = desc.match(/nameif\s+([^,\s|]+)/i);
  return m?.[1] ?? "";
}

function formatVlan(prefixObj: Record<string, unknown> | undefined): string {
  if (!prefixObj) return "—";
  const vid = prefixObj.vlan;
  const vname = typeof prefixObj.vlan_name === "string" ? prefixObj.vlan_name.trim() : "";
  if (typeof vid === "number") {
    return vname ? `VLAN ${vid} (${vname})` : `VLAN ${vid}`;
  }
  return "—";
}

function strOrNull(val: unknown): string | null {
  return typeof val === "string" && val.trim() ? val.trim() : null;
}

export function buildNetBoxSegments(
  netbox: NetBoxDeviceIpam,
  deviceName: string,
): NetBoxSegmentRow[] {
  const rawIfaces = (netbox.interfaces ?? []) as Array<Record<string, unknown>>;
  const rawPrefixes = (netbox.prefixes ?? []) as Array<Record<string, unknown>>;
  const usedPrefixIndices = new Set<number>();
  const rows: NetBoxSegmentRow[] = [];

  for (const [i, iface] of rawIfaces.entries()) {
    const ifaceName = typeof iface.name === "string" ? iface.name : `iface-${i + 1}`;
    const nameif = extractNameif(iface);
    const ips = Array.isArray(iface.ip_addresses)
      ? iface.ip_addresses.filter((x): x is string => typeof x === "string")
      : [];

    let matchedIdx = rawPrefixes.findIndex((p, idx) => {
      if (usedPrefixIndices.has(idx)) return false;
      const cidr = typeof p.prefix === "string" ? p.prefix : "";
      return cidr.length > 0 && ips.some((ip) => cidrContainsIp(cidr, ip));
    });

    if (matchedIdx < 0 && nameif) {
      const needle = `${nameif.toLowerCase()} on ${deviceName.toLowerCase()}`;
      matchedIdx = rawPrefixes.findIndex((p, idx) => {
        if (usedPrefixIndices.has(idx)) return false;
        const desc = typeof p.description === "string" ? p.description.toLowerCase() : "";
        return desc.startsWith(needle);
      });
    }

    if (matchedIdx < 0 && rawIfaces.length === 1 && rawPrefixes.length === 1 && !usedPrefixIndices.has(0)) {
      matchedIdx = 0;
    }

    const pfx = matchedIdx >= 0 ? rawPrefixes.at(matchedIdx) : undefined;
    if (matchedIdx >= 0) usedPrefixIndices.add(matchedIdx);

    rows.push({
      key: `iface-${i}-${ifaceName}`,
      interfaceName: nameif && nameif !== ifaceName ? `${ifaceName} (${nameif})` : ifaceName,
      label: nameif,
      enabled: typeof iface.enabled === "boolean" ? iface.enabled : null,
      prefix: typeof pfx?.prefix === "string" ? pfx.prefix : ips[0] ?? "—",
      vlanLabel: formatVlan(pfx),
      classification: strOrNull(pfx?.classification),
      evidence: strOrNull(pfx?.evidence),
    });
  }

  for (const [j, pfx] of rawPrefixes.entries()) {
    if (usedPrefixIndices.has(j)) continue;
    const desc = typeof pfx.description === "string" ? pfx.description : "";
    const ownerMatch = desc.match(/^(\S+)\s+on\s+(\S+)/i);
    if (ownerMatch && ownerMatch[2] && ownerMatch[2].toLowerCase() !== deviceName.toLowerCase()) {
      continue;
    }
    const prefixStr = typeof pfx.prefix === "string" ? pfx.prefix : "—";
    rows.push({
      key: `prefix-${j}-${prefixStr}`,
      interfaceName: ownerMatch?.[1] ?? "—",
      label: ownerMatch?.[1] ?? "",
      enabled: null,
      prefix: prefixStr,
      vlanLabel: formatVlan(pfx),
      classification: strOrNull(pfx.classification),
      evidence: strOrNull(pfx.evidence),
    });
  }

  return rows;
}

export function pickSnapshotOnOrBeforeDate(
  snapshots: readonly SnapshotItem[],
  dateStr: string,
): SnapshotItem | null {
  const clean = dateStr.trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(clean)) return null;
  const cutoffMs = Date.parse(`${clean}T23:59:59.999Z`);
  if (!Number.isFinite(cutoffMs)) return null;

  let best: SnapshotItem | null = null;
  let bestMs = -Infinity;
  for (const snap of snapshots) {
    const tMs = Date.parse(snap.taken_at);
    if (!Number.isFinite(tMs) || tMs > cutoffMs) continue;
    if (tMs > bestMs || (tMs === bestMs && best !== null && snap.id > best.id)) {
      best = snap;
      bestMs = tMs;
    }
  }
  return best;
}

export function formatDiffLineSummary(diff: SnapshotDiffData): {
  addedLines: number;
  removedLines: number;
  changedEntries: DiffChangedEntry[];
} {
  const attrByLine = new Map<number, DiffLineAttribution>();
  for (const attr of diff.attributions ?? []) {
    attrByLine.set(attr.line_no, attr);
  }

  const changedEntries: DiffChangedEntry[] = [];
  let curNew: number | null = null;
  const lines = (diff.diff || "").split("\n");
  for (const raw of lines) {
    if (raw.startsWith("---") || raw.startsWith("+++")) continue;
    if (raw.startsWith("@@")) {
      const plusPart = raw.split(" +")[1] ?? "";
      const numStr = plusPart.split(/[ ,]/)[0] ?? "";
      const parsed = Number.parseInt(numStr, 10);
      curNew = Number.isFinite(parsed) && parsed > 0 ? parsed : null;
      continue;
    }
    if (curNew === null) continue;
    if (raw.startsWith("+")) {
      changedEntries.push({
        kind: "added",
        lineNo: curNew,
        text: raw.slice(1),
        attribution: attrByLine.get(curNew) ?? null,
      });
      curNew += 1;
    } else if (raw.startsWith("-")) {
      changedEntries.push({
        kind: "removed",
        lineNo: null,
        text: raw.slice(1),
        attribution: null,
      });
    } else if (raw.startsWith(" ")) {
      curNew += 1;
    }
  }

  return {
    addedLines: diff.added_lines,
    removedLines: diff.removed_lines,
    changedEntries,
  };
}
