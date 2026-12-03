import { describe, expect, it } from "vitest";
import type { ConfigVersionItem, DeviceSummary } from "./api";
import {
  applyIgnoreMaskedValues,
  buildHeatStripDays,
  buildRrule,
  filterConfigBySection,
  formatRruleLabel,
  listSectionsInConfig,
  matchesDeviceSelector,
  parseCommandLines,
  resolveBulkBackupSelection,
  stripMaskedHashes,
} from "./utils";

function makeDevice(overrides: Partial<DeviceSummary> = {}): DeviceSummary {
  return {
    id: 1,
    target_type: "device",
    name: "core-sw-01.example.com",
    mgmt_host: "192.0.2.10",
    site: "dc-east",
    role: "core-switch",
    platform: "nxos",
    os_version: "10.3(4)",
    ha_mode: null,
    enabled: true,
    backup_enabled: true,
    capabilities: ["config_backup", "show_commands"],
    last_backup_at: "2026-12-01T10:00:00Z",
    last_backup_status: "stored",
    last_backup_changed: false,
    has_unresolved_drift: false,
    latest_version_id: 101,
    not_configured_reason: null,
    ...overrides,
  };
}

describe("backups utils", () => {
  it("normalises masked hashes and counts lines differing only in <masked sha256:...>", () => {
    const left = [
      "hostname sw-01",
      "username ops secret 5 <masked sha256:aaaa1111bbbb2222>",
      "interface Vlan200",
      " ip address 192.0.2.10 255.255.255.0",
    ].join("\n");
    const right = [
      "hostname sw-01",
      "username ops secret 5 <masked sha256:cccc3333dddd4444>",
      "interface Vlan200",
      " ip address 192.0.2.11 255.255.255.0",
    ].join("\n");

    expect(stripMaskedHashes(left)).toContain("<masked sha256:ignored>");
    const filtered = applyIgnoreMaskedValues(left, right);
    expect(filtered.maskedLinesIgnored).toBe(1);
    const origLines = filtered.original.split("\n");
    const modLines = filtered.modified.split("\n");
    expect(origLines[1]).toBe(modLines[1]);
    expect(origLines[3]).not.toBe(modLines[3]);
  });

  it("extracts CLI and JSON config sections accurately", () => {
    const cli = [
      "hostname edge-fw-01",
      "interface Vlan200",
      " description Corp-LAN",
      " ip address 198.51.100.1 255.255.255.0",
      "!",
      "access-list OUTSIDE_IN extended permit tcp any host 203.0.113.10 eq 443",
      "access-list OUTSIDE_IN extended deny ip any any",
      "!",
      "router bgp 65001",
      " neighbor 192.0.2.2 remote-as 65002",
    ].join("\n");

    const sections = listSectionsInConfig(cli);
    expect(sections).toContain("interface Vlan200");
    expect(sections).toContain("access-list OUTSIDE_IN");
    expect(sections).toContain("router bgp 65001");

    const vlan = filterConfigBySection(cli, "interface Vlan200");
    expect(vlan).toContain("description Corp-LAN");
    expect(vlan).not.toContain("router bgp 65001");

    const acl = filterConfigBySection(cli, "access-list OUTSIDE_IN");
    expect(acl).toContain("permit tcp any host 203.0.113.10");
    expect(acl).toContain("deny ip any any");

    const jsonText = JSON.stringify({ accessRules: [{ name: "AllowWeb" }], natRules: [] }, null, 2);
    expect(listSectionsInConfig(jsonText)).toEqual(["accessRules", "natRules"]);
    expect(filterConfigBySection(jsonText, "accessRules")).toContain("AllowWeb");
  });

  it("matches device selectors accurately for live schedule counts", () => {
    const d1 = makeDevice({ id: 1, name: "dc1-sw-01.example.com", site: "dc-east", platform: "nxos", role: "core-switch" });
    const d2 = makeDevice({ id: 2, name: "dc2-fw-01.example.com", site: "dc-west", platform: "asa", role: "perimeter-fw" });
    const d3 = makeDevice({ id: 3, name: "dc1-sw-02.example.com", site: "dc-east", platform: "nxos", role: "access-switch", backup_enabled: false });

    expect(matchesDeviceSelector(d1, { sites: ["dc-east"], platforms: ["nxos"] })).toBe(true);
    expect(matchesDeviceSelector(d2, { sites: ["dc-east"], platforms: ["nxos"] })).toBe(false);
    expect(matchesDeviceSelector(d3, { sites: ["dc-east"], platforms: ["nxos"] })).toBe(false);
    expect(
      matchesDeviceSelector(d3, { sites: ["dc-east"], platforms: ["nxos"], include_unconfigured: true }),
    ).toBe(true);
    expect(matchesDeviceSelector(d2, { name_glob: "dc2-fw-*" })).toBe(true);
  });

  it("picks selector / all / explicit ids or names for bulk backup selection", () => {
    const devices = [
      makeDevice({ id: 1, name: "sw-01.example.com", site: "dc-east", platform: "nxos" }),
      makeDevice({ id: 2, name: "sw-02.example.com", site: "dc-east", platform: "nxos" }),
      makeDevice({ id: 3, name: "fmc-01.example.com", target_type: "manager", platform: "fmc" }),
    ];

    const d0 = devices[0]!;
    const d1 = devices[1]!;
    const d2 = devices[2]!;

    expect(
      resolveBulkBackupSelection(devices, devices, 3, {}).payloadMode,
    ).toBe("all");

    const filteredRes = resolveBulkBackupSelection(
      [d0, d1],
      [d0, d1],
      3,
      { platform: "nxos", site: "dc-east" },
    );
    expect(filteredRes.payloadMode).toBe("selector");
    expect(filteredRes.request.selector).toEqual({ platforms: ["nxos"], sites: ["dc-east"] });

    const withManager = resolveBulkBackupSelection(
      [d0, d2],
      devices,
      3,
      { search: "0" },
    );
    expect(withManager.payloadMode).toBe("ids");
    expect(withManager.request.device_names).toEqual(["sw-01.example.com", "fmc-01.example.com"]);
  });

  it("builds and formats RRULE strings cleanly", () => {
    expect(buildRrule("daily", 2, 15, [])).toBe("RRULE:FREQ=DAILY;BYHOUR=2;BYMINUTE=15");
    expect(buildRrule("weekly", 3, 0, ["MO", "FR"])).toBe(
      "RRULE:FREQ=WEEKLY;BYDAY=MO,FR;BYHOUR=3;BYMINUTE=0",
    );
    expect(formatRruleLabel("RRULE:FREQ=DAILY;BYHOUR=2;BYMINUTE=15")).toContain("Daily");
    expect(formatRruleLabel("RRULE:FREQ=WEEKLY;BYDAY=MO,FR;BYHOUR=3;BYMINUTE=0")).toContain("MO, FR");
  });

  it("buckets config versions into heat strip days and parses show command lines", () => {
    const now = new Date("2026-12-03T12:00:00Z");
    const versions: ConfigVersionItem[] = [
      {
        id: 1,
        device_id: 1,
        manager_id: null,
        kind: "running",
        collected_at: "2026-12-03T06:00:00Z",
        raw_sha256: "abc",
        normalised_sha256: "abc",
        size: 1200,
        changed_lines: 4,
        drift: true,
        drift_resolution: null,
        matched_fcrs: [],
      },
      {
        id: 2,
        device_id: 1,
        manager_id: null,
        kind: "running",
        collected_at: "2026-12-02T06:00:00Z",
        raw_sha256: "def",
        normalised_sha256: "def",
        size: 1180,
        changed_lines: 0,
        drift: false,
        drift_resolution: null,
        matched_fcrs: [],
      },
    ];
    const strip = buildHeatStripDays(versions, 7, now);
    expect(strip).toHaveLength(7);
    expect(strip[strip.length - 1]?.tone).toBe("drift");
    expect(strip[strip.length - 2]?.tone).toBe("unchanged");
    expect(parseCommandLines("show version\n\n# comment\nshow ip route\n")).toEqual([
      "show version",
      "show ip route",
    ]);
  });

  it("handles 5,000-device selector matching and bulk selection fast", () => {
    const fleet = Array.from({ length: 5000 }, (_, idx) =>
      makeDevice({
        id: idx + 1,
        name: `dev-${String(idx + 1).padStart(4, "0")}.example.com`,
        platform: idx % 2 === 0 ? "nxos" : "asa",
        site: idx % 3 === 0 ? "dc-east" : "dc-west",
      }),
    );
    const matched = fleet.filter((d) =>
      matchesDeviceSelector(d, { platforms: ["nxos"], sites: ["dc-east"] }),
    );
    expect(matched.length).toBeGreaterThan(800);
    const res = resolveBulkBackupSelection(matched, matched, fleet.length, {
      platform: "nxos",
      site: "dc-east",
    });
    expect(res.payloadMode).toBe("selector");
    expect(res.request.selector).toEqual({ platforms: ["nxos"], sites: ["dc-east"] });
  });
});
