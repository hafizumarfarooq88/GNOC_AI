import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../..");
const FIXTURES_ROOT = path.join(REPO_ROOT, "tests", "fixtures", "fcr_runs");
const SNAPSHOTS_ROOT = path.join(REPO_ROOT, "tests", "fixtures", "asa", "snapshots");

function readJson(relPath) {
  return JSON.parse(fs.readFileSync(path.join(FIXTURES_ROOT, relPath), "utf8"));
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function loadRunFixture(dirName, count) {
  const intent = readJson(`${dirName}/intent.json`);
  const locations = readJson(`${dirName}/locations.json`);
  const change = readJson(`${dirName}/change.json`);
  const checks = [];
  const traces = [];
  for (let i = 1; i <= count; i += 1) {
    checks.push(readJson(`${dirName}/flow${i}-check.json`));
    traces.push(readJson(`${dirName}/flow${i}-trace.json`));
  }
  const files = {};
  for (const fname of ["config.txt", "rollback.txt", "review.md", "evidence.docx", "request.docx"]) {
    const fullPath = path.join(FIXTURES_ROOT, dirName, fname);
    if (fs.existsSync(fullPath)) {
      const bytes = fs.readFileSync(fullPath);
      files[fname] = { bytes, sha256: sha256Hex(bytes), size: bytes.length };
    }
  }
  return { intent, locations, change, checks, traces, files };
}

export function buildFcrMockFixtures() {
  const fcr2 = loadRunFixture("fcr_2", 8);
  const fcr3 = loadRunFixture("fcr_3", 12);
  const fw2 = fcr2.checks[0]?.firewall || "host-443.example.com";
  const fw3 = fcr3.checks[0]?.firewall || "host-190.example.com";

  const makeFlows = (rawFlows, checks, traces, locations, fwName, devId) =>
    rawFlows.map((fl, idx) => {
      const chk = checks[idx] || checks[0];
      const tr = traces[idx] || null;
      return {
        ...fl,
        verdicts: [
          {
            coverage_id: devId * 100 + idx + 1,
            device_id: devId,
            device_name: fwName,
            engine: "asa_engine",
            verdict: chk.verdict === "permitted" ? "covered" : chk.verdict === "denied_explicit" ? "blocked" : "uncovered",
            result: {
              ...chk,
              trace: tr,
              locations,
            },
          },
        ],
      };
    });

  const run2Id = "000009a1-0000-4000-8000-000000000002";
  const run3Id = "000009a1-0000-4000-8000-000000000003";
  const run4Id = "000009a1-0000-4000-8000-000000000004";

  const artifacts = new Map([
    [
      201,
      {
        record: {
          id: 201,
          run_id: run2Id,
          kind: "config",
          path: "fcr/01234/config.txt",
          sha256: fcr2.files["config.txt"].sha256,
          size: fcr2.files["config.txt"].size,
          created_at: "2026-10-21T19:38:00Z",
        },
        bytes: fcr2.files["config.txt"].bytes,
        filename: "01234_config.txt",
        tampered: false,
      },
    ],
    [
      202,
      {
        record: {
          id: 202,
          run_id: run2Id,
          kind: "rollback",
          path: "fcr/01234/rollback.txt",
          sha256: fcr2.files["rollback.txt"].sha256,
          size: fcr2.files["rollback.txt"].size,
          created_at: "2026-10-21T19:38:00Z",
        },
        bytes: fcr2.files["rollback.txt"].bytes,
        filename: "01234_rollback.txt",
        tampered: false,
      },
    ],
    [
      203,
      {
        record: {
          id: 203,
          run_id: run2Id,
          kind: "review",
          path: "fcr/01234/review.md",
          sha256: fcr2.files["review.md"].sha256,
          size: fcr2.files["review.md"].size,
          created_at: "2026-10-21T19:38:00Z",
        },
        bytes: fcr2.files["review.md"].bytes,
        filename: "01234_review.md",
        tampered: false,
      },
    ],
    [
      204,
      {
        record: {
          id: 204,
          run_id: run2Id,
          kind: "evidence",
          path: "fcr/01234/evidence.docx",
          sha256: fcr2.files["evidence.docx"].sha256,
          size: fcr2.files["evidence.docx"].size,
          created_at: "2026-10-21T19:38:00Z",
        },
        bytes: fcr2.files["evidence.docx"].bytes,
        filename: "01234_evidence.docx",
        tampered: false,
      },
    ],
    [
      299,
      {
        record: {
          id: 299,
          run_id: run2Id,
          kind: "evidence",
          path: "fcr/01234/tampered-evidence.docx",
          sha256: "0".repeat(64),
          size: fcr2.files["evidence.docx"].size,
          created_at: "2026-10-21T19:39:00Z",
        },
        bytes: Buffer.from("tampered-bytes"),
        filename: "01234_tampered_evidence.docx",
        tampered: true,
      },
    ],
    [
      301,
      {
        record: {
          id: 301,
          run_id: run3Id,
          kind: "config",
          path: "fcr/01235/config.txt",
          sha256: fcr3.files["config.txt"].sha256,
          size: fcr3.files["config.txt"].size,
          created_at: "2026-10-22T06:41:00Z",
        },
        bytes: fcr3.files["config.txt"].bytes,
        filename: "01235_config.txt",
        tampered: false,
      },
    ],
    [
      302,
      {
        record: {
          id: 302,
          run_id: run3Id,
          kind: "rollback",
          path: "fcr/01235/rollback.txt",
          sha256: fcr3.files["rollback.txt"].sha256,
          size: fcr3.files["rollback.txt"].size,
          created_at: "2026-10-22T06:41:00Z",
        },
        bytes: fcr3.files["rollback.txt"].bytes,
        filename: "01235_rollback.txt",
        tampered: false,
      },
    ],
    [
      303,
      {
        record: {
          id: 303,
          run_id: run3Id,
          kind: "review",
          path: "fcr/01235/review.md",
          sha256: fcr3.files["review.md"].sha256,
          size: fcr3.files["review.md"].size,
          created_at: "2026-10-22T06:41:00Z",
        },
        bytes: fcr3.files["review.md"].bytes,
        filename: "01235_review.md",
        tampered: false,
      },
    ],
    [
      304,
      {
        record: {
          id: 304,
          run_id: run3Id,
          kind: "evidence",
          path: "fcr/01235/evidence.docx",
          sha256: fcr3.files["evidence.docx"].sha256,
          size: fcr3.files["evidence.docx"].size,
          created_at: "2026-10-22T06:41:00Z",
        },
        bytes: fcr3.files["evidence.docx"].bytes,
        filename: "01235_evidence.docx",
        tampered: false,
      },
    ],
  ]);

  const attachments = new Map([
    [
      21,
      {
        meta: {
          id: 21,
          kind: "fcr_word",
          original_name: "FCR-01234-request.docx",
          media_type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
          size: fcr2.files["request.docx"].size,
          sha256: fcr2.files["request.docx"].sha256,
          uploaded_by: "alex.morgan@example.com",
          uploaded_at: "2026-10-21T19:30:00Z",
        },
        fcr_id: 2,
        bytes: fcr2.files["request.docx"].bytes,
        tampered: false,
      },
    ],
  ]);

  const runs = new Map([
    [
      run2Id,
      {
        id: run2Id,
        workflow_id: null,
        kind: "fcr_device",
        parent_run_id: null,
        fcr_id: 2,
        device_id: 1,
        device_name: fw2,
        started_at: "2026-10-21T19:35:00Z",
        finished_at: "2026-10-21T19:38:00Z",
        status: "ok",
        trigger: "portal",
        actor: "alex.morgan",
        summary: { ok: true, flows: 8 },
        collector_run_id: null,
        recorded: true,
        steps: [
          {
            id: 21,
            step_no: 1,
            title: "Check coverage & packet-tracer",
            script: "asa-fcr-coverage-check.py",
            command_line: "scripts/asa-fcr-coverage-check.py",
            started_at: "2026-10-21T19:35:10Z",
            finished_at: "2026-10-21T19:37:00Z",
            status: "ok",
            result: { change: fcr2.change },
          },
          {
            id: 22,
            step_no: 2,
            title: "Generate reviewer pack",
            script: "fcr-reviewer-pack-export.py",
            command_line: "scripts/fcr-reviewer-pack-export.py",
            started_at: "2026-10-21T19:37:05Z",
            finished_at: "2026-10-21T19:38:00Z",
            status: "ok",
            result: null,
          },
        ],
        artifacts: [201, 202, 203, 204, 299].map((id) => artifacts.get(id).record),
      },
    ],
    [
      run3Id,
      {
        id: run3Id,
        workflow_id: null,
        kind: "fcr_device",
        parent_run_id: null,
        fcr_id: 3,
        device_id: 2,
        device_name: fw3,
        started_at: "2026-10-22T06:36:00Z",
        finished_at: "2026-10-22T06:41:00Z",
        status: "ok",
        trigger: "timer",
        actor: "gai-jobs",
        summary: { ok: true, flows: 12 },
        collector_run_id: null,
        recorded: false,
        steps: [
          {
            id: 31,
            step_no: 1,
            title: "Validate 12 flows against ASA config",
            script: "asa-fcr-coverage-check.py",
            command_line: "scripts/asa-fcr-coverage-check.py",
            started_at: "2026-10-22T06:36:10Z",
            finished_at: "2026-10-22T06:40:00Z",
            status: "ok",
            result: { change: fcr3.change },
          },
          {
            id: 32,
            step_no: 2,
            title: "Build evidence pack",
            script: "fcr-reviewer-pack-export.py",
            command_line: "scripts/fcr-reviewer-pack-export.py",
            started_at: "2026-10-22T06:40:05Z",
            finished_at: "2026-10-22T06:41:00Z",
            status: "ok",
            result: null,
          },
        ],
        artifacts: [301, 302, 303, 304].map((id) => artifacts.get(id).record),
      },
    ],
    [
      run4Id,
      {
        id: run4Id,
        workflow_id: "wf-fcr-4",
        kind: "fcr_device",
        parent_run_id: null,
        fcr_id: 4,
        device_id: 1,
        device_name: fw2,
        started_at: new Date(Date.now() - 8000).toISOString(),
        finished_at: null,
        status: "running",
        trigger: "portal",
        actor: "alice.engineer",
        summary: {},
        collector_run_id: null,
        recorded: true,
        steps: [
          {
            id: 41,
            step_no: 1,
            title: "Collect ASA config & NAT rules",
            script: "asa-firewall-config-collect.py",
            command_line: "scripts/asa-firewall-config-collect.py --device host-443.example.com",
            started_at: new Date(Date.now() - 7000).toISOString(),
            finished_at: null,
            status: "running",
            result: null,
          },
          {
            id: 42,
            step_no: 2,
            title: "Verify flows with Batfish",
            script: "asa-fcr-coverage-check.py",
            command_line: "scripts/asa-fcr-coverage-check.py",
            started_at: new Date(Date.now() - 7000).toISOString(),
            finished_at: null,
            status: "waiting",
            result: null,
          },
        ],
        artifacts: [],
      },
    ],
  ]);

  const fcrSummaries = [
    {
      id: 2,
      source: "word_upload",
      jira_key: null,
      jira_url: null,
      sd_ticket: "SD-10002",
      email_subject: "HOD & InfoSec approval — Lab Telemetry Access (FCR_2)",
      gcr_number: "GCR-01234",
      gnoc_cr_number: "GNOC-CR-01234",
      uploaded_by: "alice.engineer",
      fcr_number: "01234",
      summary: "FCR_2: Telemetry TCP/UDP access in DC1 lab",
      requester: "Alex Morgan",
      status: "awaiting_approval",
      priority: "Normal",
      business_reason: "Allow lab telemetry services between DC1 segments",
      rule_owner: "Platform Owner",
      access_until: null,
      received_at: "2026-10-21T19:30:00Z",
      closed_at: null,
      devices: [fw2],
      sites: ["DC1"],
      flow_count: fcr2.intent.flows.length,
      has_running_run: false,
      active_run_id: null,
    },
    {
      id: 3,
      source: "inbox",
      jira_key: null,
      jira_url: null,
      sd_ticket: "SD-10003",
      email_subject: "Lab SSH/HTTPS/RDP access request (FCR_3)",
      gcr_number: "GCR-01235",
      gnoc_cr_number: "GNOC-CR-01235",
      uploaded_by: null,
      fcr_number: "01235",
      summary: "FCR_3: Admin SSH, HTTPS, and RDP access in DC1 lab",
      requester: "Alex Morgan",
      status: "awaiting_approval",
      priority: "Normal",
      business_reason: "Allow administration ports between DC1 lab segments",
      rule_owner: "Infrastructure Owner",
      access_until: "2027-06-30",
      received_at: "2026-10-22T06:35:00Z",
      closed_at: null,
      devices: [fw3],
      sites: ["DC1"],
      flow_count: fcr3.intent.flows.length,
      has_running_run: false,
      active_run_id: null,
    },
    {
      id: 4,
      source: "jira",
      jira_key: "GNOC-9004",
      jira_url: "https://jira.example.com/browse/GNOC-9004",
      sd_ticket: null,
      email_subject: null,
      gcr_number: "GCR-09004",
      gnoc_cr_number: "GNOC-CR-09004",
      uploaded_by: null,
      fcr_number: "09004",
      summary: "Jira Cloud intake: Partner TLS onboarding",
      requester: "Platform Operations",
      status: "received",
      priority: "High",
      business_reason: "Onboard new B2B HTTPS integration endpoint",
      rule_owner: "Integration Owner",
      access_until: null,
      received_at: "2026-11-28T09:00:00Z",
      closed_at: null,
      devices: [fw2],
      sites: ["DC1"],
      flow_count: fcr2.intent.flows.length,
      has_running_run: true,
      active_run_id: run4Id,
    },
  ];

  const fcrDetails = new Map([
    [
      2,
      {
        fcr: fcrSummaries[0],
        intents: [
          {
            id: 21,
            version: 1,
            schema_version: "1",
            status: "final",
            created_by: "alice.engineer",
            created_at: "2026-10-21T19:31:00Z",
            intent: fcr2.intent,
          },
        ],
        flows_with_verdicts: makeFlows(fcr2.intent.flows, fcr2.checks, fcr2.traces, fcr2.locations, fw2, 1),
        plans: [
          {
            id: 201,
            version: 1,
            status: "proposed",
            schema_version: "1",
            plan_sha256: "a".repeat(64),
            risk_score: 25.0,
            reviewer_pack_path: "fcr/01234/review.md",
            created_at: "2026-10-21T19:38:10Z",
            updated_at: "2026-10-21T19:38:10Z",
            approval: null,
          },
        ],
        runs: [runs.get(run2Id)],
        attachments: [attachments.get(21).meta],
      },
    ],
    [
      3,
      {
        fcr: fcrSummaries[1],
        intents: [
          {
            id: 31,
            version: 1,
            schema_version: "1",
            status: "final",
            created_by: "fcr-inbox-poll",
            created_at: "2026-10-22T06:35:30Z",
            intent: fcr3.intent,
          },
        ],
        flows_with_verdicts: makeFlows(fcr3.intent.flows, fcr3.checks, fcr3.traces, fcr3.locations, fw3, 2),
        plans: [
          {
            id: 301,
            version: 1,
            status: "proposed",
            schema_version: "1",
            plan_sha256: "b".repeat(64),
            risk_score: 40.0,
            reviewer_pack_path: "fcr/01235/review.md",
            created_at: "2026-10-22T06:41:10Z",
            updated_at: "2026-10-22T06:41:10Z",
            approval: null,
          },
        ],
        runs: [runs.get(run3Id)],
        attachments: [],
      },
    ],
    [
      4,
      {
        fcr: fcrSummaries[2],
        intents: [
          {
            id: 41,
            version: 1,
            schema_version: "1",
            status: "draft",
            created_by: "jira-intake",
            created_at: "2026-11-28T09:01:00Z",
            intent: fcr2.intent,
          },
        ],
        flows_with_verdicts: makeFlows(fcr2.intent.flows, fcr2.checks, fcr2.traces, fcr2.locations, fw2, 1),
        plans: [],
        runs: [runs.get(run4Id)],
        attachments: [],
      },
    ],
  ]);

  const runLines = new Map([
    [
      run2Id,
      [
        {
          seq: 1,
          step_id: 21,
          logged_at: "2026-10-21T19:35:11Z",
          text: "[step 1] Checking 8 flows on host-443.example.com",
        },
        {
          seq: 2,
          step_id: 21,
          logged_at: "2026-10-21T19:36:40Z",
          text: "[step 1] Flow check summary: 1 permitted, 1 denied_explicit, 6 needs rule",
        },
        {
          seq: 3,
          step_id: 22,
          logged_at: "2026-10-21T19:37:55Z",
          text: "[step 2] Generated config.txt, rollback.txt, and review.md",
        },
      ],
    ],
    [
      run3Id,
      [
        {
          seq: 1,
          step_id: 31,
          logged_at: "2026-10-22T06:36:12Z",
          text: "[step 1] Validating 12 flows against host-190.example.com",
        },
        {
          seq: 2,
          step_id: 32,
          logged_at: "2026-10-22T06:40:50Z",
          text: "[step 2] Evidence workbook archived cleanly",
        },
      ],
    ],
    [
      run4Id,
      [
        {
          seq: 1,
          step_id: 41,
          logged_at: new Date(Date.now() - 6000).toISOString(),
          text: "[step 1] Connecting read-only SSH session to host-443.example.com",
        },
        {
          seq: 2,
          step_id: 41,
          logged_at: new Date(Date.now() - 4000).toISOString(),
          text: "[step 1] Captured running-config snapshot (421 lines)",
        },
      ],
    ],
  ]);

  const beforeCfg = fs.readFileSync(path.join(SNAPSHOTS_ROOT, "host-443-before.cfg"), "utf8");
  const afterCfg = fs.readFileSync(path.join(SNAPSHOTS_ROOT, "host-443-after.cfg"), "utf8");
  const beforeBytes = Buffer.from(beforeCfg, "utf8");
  const afterBytes = Buffer.from(afterCfg, "utf8");
  const netboxSyncRunId = "000009a1-0000-4000-8000-000000000005";

  const devices = [
    {
      id: 1,
      name: fw2,
      platform: "asa",
      role: "perimeter",
      site: "DC1",
      mgmt_host: "192.0.2.10",
      manager_id: null,
      manager_name: null,
      ha_mode: "ha_pair",
      netbox_id: 42,
      enabled: true,
      smart_status: "AUTHORIZED",
      capabilities: ["BASE"],
      last_collected_at: "2026-10-21T20:00:00Z",
    },
    {
      id: 2,
      name: fw3,
      platform: "asa",
      role: "internal",
      site: "DC1",
      mgmt_host: "192.0.2.11",
      manager_id: null,
      manager_name: null,
      ha_mode: "standalone",
      netbox_id: 43,
      enabled: true,
      smart_status: "AUTHORIZED",
      capabilities: ["BASE"],
      last_collected_at: "2026-10-22T06:40:00Z",
    },
  ];

  const deviceSnapshots = new Map([
    [
      1,
      [
        {
          id: 11,
          device_id: 1,
          source: "asa_cli",
          taken_at: "2026-10-21T20:00:00Z",
          storage_path: "host-443-after.cfg",
          sha256: sha256Hex(afterBytes),
          size_bytes: afterBytes.length,
          versions: { asa: "9.16(4)" },
          created_at: "2026-10-21T20:00:00Z",
          content: afterCfg,
        },
        {
          id: 10,
          device_id: 1,
          source: "asa_cli",
          taken_at: "2026-10-20T10:00:00Z",
          storage_path: "host-443-before.cfg",
          sha256: sha256Hex(beforeBytes),
          size_bytes: beforeBytes.length,
          versions: { asa: "9.16(4)" },
          created_at: "2026-10-20T10:00:00Z",
          content: beforeCfg,
        },
      ],
    ],
    [2, []],
  ]);

  const deviceNetbox = new Map([
    [
      1,
      {
        available: true,
        interfaces: [
          {
            id: 101,
            name: "GigabitEthernet0/2.225",
            label: "ZONE_622531",
            enabled: true,
            description: "nameif ZONE_622531, security-level 5",
            type: "virtual",
            ip_addresses: ["10.64.222.65/26"],
          },
          {
            id: 102,
            name: "GigabitEthernet0/2.430",
            label: "ZONE_01659e",
            enabled: true,
            description: "nameif ZONE_01659e, security-level 16",
            type: "virtual",
            ip_addresses: ["10.64.216.1/24"],
          },
          {
            id: 103,
            name: "GigabitEthernet0/0",
            label: "outside",
            enabled: true,
            description: "nameif outside, security-level 0",
            type: "other",
            ip_addresses: ["198.51.100.2/24"],
          },
          {
            id: 104,
            name: "Management0/0",
            label: "management",
            enabled: true,
            description: "nameif management, security-level 100",
            type: "other",
            ip_addresses: ["192.168.255.10/24"],
          },
        ],
        prefixes: [
          {
            id: 201,
            prefix: "10.64.222.64/26",
            status: "active",
            description: `ZONE_622531 on ${fw2} (security-level 5)`,
            vlan: 225,
            vlan_name: "ZONE_622531",
            role: "Server segment (DMZ)",
            comments: "GAI: Server segment (DMZ) (strong: 4 host(s) in ARP)",
            classification: "Server segment (DMZ)",
            evidence: "strong: 4 host(s) in ARP",
          },
          {
            id: 202,
            prefix: "10.64.216.0/24",
            status: "active",
            description: `ZONE_01659e on ${fw2} (security-level 16)`,
            vlan: 430,
            vlan_name: "ZONE_01659e",
            role: "Server segment (DMZ)",
            comments: "GAI: Server segment (DMZ) (strong: 2 host(s) in ARP)",
            classification: "Server segment (DMZ)",
            evidence: "strong: 2 host(s) in ARP",
          },
          {
            id: 203,
            prefix: "198.51.100.0/24",
            status: "active",
            description: `outside on ${fw2} (security-level 0)`,
            vlan: null,
            vlan_name: null,
            role: null,
            comments: "",
            classification: null,
            evidence: null,
          },
          {
            id: 204,
            prefix: "192.168.255.0/24",
            status: "active",
            description: `management on ${fw2} (security-level 100)`,
            vlan: null,
            vlan_name: null,
            role: "Management",
            comments: "GAI: Management (strong: interface is management-only; name management)",
            classification: "Management",
            evidence: "strong: interface is management-only; name management",
          },
        ],
        error: null,
      },
    ],
    [
      2,
      {
        available: true,
        interfaces: [],
        prefixes: [],
        error: null,
      },
    ],
  ]);

  const deviceLastSync = new Map([
    [
      1,
      {
        run_id: netboxSyncRunId,
        collector_run_id: 7,
        status: "ok",
        started_at: "2026-10-21T20:05:00Z",
        finished_at: "2026-10-21T20:06:00Z",
        device_status: "ok",
        summary: `read ${fw2}: 4 interface(s); updated prefix 10.64.222.64/26`,
      },
    ],
    [2, null],
  ]);

  return {
    fcrSummaries,
    fcrDetails,
    runs,
    runLines,
    artifacts,
    attachments,
    devices,
    deviceSnapshots,
    deviceNetbox,
    deviceLastSync,
  };
}
