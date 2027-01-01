import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import zlib from "node:zlib";
import { buildFcrMockFixtures } from "./fcr-fixtures.mjs";

// The portal CSP exactly as Caddy serves it (deploy/caddy/Caddyfile, first CSP = portal site), so the
// E2E suite runs the bundle under the production policy. Auth and API are same-origin in the mock.
export function portalCspFromCaddyfile(
  caddyfile = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../../deploy/caddy/Caddyfile"),
) {
  const m = fs.readFileSync(caddyfile, "utf8").match(/Content-Security-Policy "([^"]+)"/);
  if (!m) throw new Error(`portal Content-Security-Policy not found in ${caddyfile}`);
  return m[1].replace(/ https:\/\/\{\$GAI_(AUTH|API)_HOST\}/g, "");
}
const PORTAL_CSP = portalCspFromCaddyfile();

const ROLE_PERMISSIONS = {
  "gai-engineer": [
    "portal.read",
    "fcr.read",
    "fcr.submit",
    "fcr.analyse",
    "fcr.review",
    "fcr.status_update",
    "pir.sign",
    "flow.check",
    "schedule.read",
    "device.read",
    "device.backup",
    "device.show",
    "netbox.sync",
    "ipam.read",
    "ipam.reserve",
  ],
  "gai-senior": [
    "portal.read",
    "fcr.read",
    "fcr.submit",
    "fcr.analyse",
    "fcr.review",
    "fcr.status_update",
    "pir.sign",
    "flow.check",
    "schedule.read",
    "device.read",
    "device.backup",
    "device.show",
    "netbox.sync",
    "ipam.read",
    "ipam.reserve",
    "fcr.final_approve",
    "fcr.urgent_approve",
    "pir.urgent_sign",
    "backup.schedule_manage",
    "show_set.manage",
    "defects.read",
  ],
  "gai-principal": [
    "portal.read",
    "fcr.read",
    "fcr.submit",
    "fcr.analyse",
    "fcr.review",
    "fcr.status_update",
    "pir.sign",
    "flow.check",
    "schedule.read",
    "device.read",
    "device.backup",
    "device.show",
    "netbox.sync",
    "ipam.read",
    "ipam.reserve",
    "fcr.final_approve",
    "fcr.urgent_approve",
    "pir.urgent_sign",
    "backup.schedule_manage",
    "show_set.manage",
    "defects.read",
  ],
  "gai-hod": [
    "portal.read",
    "fcr.read",
    "fcr.submit",
    "fcr.analyse",
    "fcr.review",
    "fcr.status_update",
    "pir.sign",
    "flow.check",
    "schedule.read",
    "device.read",
    "device.backup",
    "device.show",
    "netbox.sync",
    "ipam.read",
    "ipam.reserve",
    "fcr.final_approve",
    "fcr.urgent_approve",
    "pir.urgent_sign",
    "backup.schedule_manage",
    "show_set.manage",
    "defects.read",
  ],
  "gai-change-manager": [
    "portal.read",
    "fcr.read",
    "schedule.read",
    "schedule.reschedule",
    "window.manage",
    "freeze.manage",
    "device.read",
    "ipam.read",
  ],
  "gai-auditor": [
    "portal.read",
    "fcr.read",
    "schedule.read",
    "device.read",
    "ipam.read",
    "audit.read",
    "audit.export",
    "defects.read",
    "admin.integrations_read",
    "admin.settings_read",
  ],
};
// Decision of 2027-01-01: gai-admin holds every permission of every role (gai/api/rbac.py), plus
// the admin-only ones.
ROLE_PERMISSIONS["gai-admin"] = [
  ...new Set([
    ...Object.values(ROLE_PERMISSIONS).flat(),
    "admin.users_manage",
    "admin.roles_manage",
    "admin.settings_read",
    "admin.settings_manage",
    "admin.integrations_read",
    "admin.integrations_manage",
    "admin.kill_switch",
    "audit.export",
    "defects.read",
  ]),
];

function b64url(input) {
  return Buffer.from(input).toString("base64url");
}

function createFakeJwt(payload) {
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "e2e-kid" }));
  const body = b64url(JSON.stringify(payload));
  const sig = b64url("e2e-signature");
  return `${header}.${body}.${sig}`;
}

export function startMockOidcApiServer({ distDir, port = 0, portalOrigin } = {}) {
  let activeUser = {
    username: "alice.engineer",
    subject: "user-alice",
    email: "alice.engineer@example.com",
    roles: ["gai-engineer"],
    ttlSeconds: 300,
  };
  let refreshCount = 0;
  let logoutCount = 0;
  let ssoActive = true;
  const authCodes = new Map();
  const refreshTokens = new Map();
  const accessTokens = new Map();
  const integrationRuns = new Map();
  let fcrData = buildFcrMockFixtures();
  let fcrListOverride = null;
  let runRateLimited = false;
  let netboxReachable = true;
  let diffTooLarge = false;
  let busyDeviceLock = null;
  let scaleExtraDevices = 0;
  const activeRunStreams = new Map();
  const runSseRequests = new Map();
  let jiraState = {
    configured: false,
    version: 0,
    enabled: false,
    config: {},
    tokenSetAt: null,
    tokenSetBy: null,
    tokenExpiresOn: null,
    updatedAt: null,
    updatedBy: null,
    latestCheck: null,
  };
  const resetJiraState = () => {
    integrationRuns.clear();
    fcrListOverride = null;
    jiraState = {
      configured: false,
      version: 0,
      enabled: false,
      config: {},
      tokenSetAt: null,
      tokenSetBy: null,
      tokenExpiresOn: null,
      updatedAt: null,
      updatedBy: null,
      latestCheck: null,
    };
  };

  const MIME = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
    ".svg": "image/svg+xml",
    ".png": "image/png",
  };

  let baseUrl = "";

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || "/", baseUrl);
    const pathname = reqUrl.pathname;

    // CORS headers matching Audit F8 (no Access-Control-Allow-Credentials: true).
    const origin = req.headers.origin;
    if (origin) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
    }
    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (pathname === "/config.json") {
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(
        JSON.stringify({
          authHost: portalOrigin ? portalOrigin : baseUrl,
          apiHost: portalOrigin ? portalOrigin : baseUrl,
          clientId: "gai-portal",
          envLabel: "LAB",
          version: "0.1.0-e2e",
        }),
      );
      return;
    }

    if (pathname === "/realms/gai/.well-known/openid-configuration") {
      const originBase = portalOrigin || baseUrl;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          issuer: `${originBase}/realms/gai`,
          authorization_endpoint: `${originBase}/realms/gai/protocol/openid-connect/auth`,
          token_endpoint: `${originBase}/realms/gai/protocol/openid-connect/token`,
          end_session_endpoint: `${originBase}/realms/gai/protocol/openid-connect/logout`,
          jwks_uri: `${originBase}/realms/gai/protocol/openid-connect/certs`,
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        }),
      );
      return;
    }

    if (pathname === "/realms/gai/protocol/openid-connect/certs") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ keys: [] }));
      return;
    }

    if (pathname === "/realms/gai/protocol/openid-connect/auth") {
      const redirectUri = reqUrl.searchParams.get("redirect_uri");
      const state = reqUrl.searchParams.get("state");
      const challenge = reqUrl.searchParams.get("code_challenge");
      const method = reqUrl.searchParams.get("code_challenge_method");
      const acrValues = reqUrl.searchParams.get("acr_values") || "";
      if (!redirectUri || !state || !challenge || method !== "S256") {
        res.writeHead(400, { "Content-Type": "text/plain" });
        res.end("Missing PKCE S256 parameters");
        return;
      }
      ssoActive = true;
      const code = crypto.randomBytes(16).toString("hex");
      const isStepUp = acrValues.split(/\s+/).includes("gai-step-up");
      authCodes.set(code, { challenge, user: { ...activeUser, stepUp: isStepUp } });
      const cb = new URL(redirectUri);
      cb.searchParams.set("code", code);
      cb.searchParams.set("state", state);
      res.writeHead(302, { Location: cb.toString() });
      res.end();
      return;
    }

    if (pathname === "/realms/gai/protocol/openid-connect/token" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => {
        body += c;
      });
      req.on("end", () => {
        const params = new URLSearchParams(body);
        const grantType = params.get("grant_type");
        if (grantType === "authorization_code") {
          const code = params.get("code") || "";
          const verifier = params.get("code_verifier") || "";
          const record = authCodes.get(code);
          authCodes.delete(code);
          if (!record) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "invalid_grant" }));
            return;
          }
          const expectedChallenge = crypto.createHash("sha256").update(verifier).digest("base64url");
          if (expectedChallenge !== record.challenge) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "invalid_grant", error_description: "PKCE mismatch" }));
            return;
          }
          const now = Math.floor(Date.now() / 1000);
          const u = record.user;
          const accessToken = createFakeJwt({
            sub: u.subject,
            preferred_username: u.username,
            email: u.email,
            aud: "gai-api",
            azp: "gai-portal",
            iss: `${portalOrigin || baseUrl}/realms/gai`,
            iat: now,
            exp: now + u.ttlSeconds,
            realm_access: { roles: u.roles },
          });
          const idToken = createFakeJwt({
            sub: u.subject,
            preferred_username: u.username,
            aud: "gai-portal",
            iss: `${portalOrigin || baseUrl}/realms/gai`,
            iat: now,
            exp: now + u.ttlSeconds,
          });
          const refreshToken = crypto.randomBytes(16).toString("hex");
          refreshTokens.set(refreshToken, u);
          accessTokens.set(accessToken, u);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              access_token: accessToken,
              id_token: idToken,
              refresh_token: refreshToken,
              token_type: "Bearer",
              expires_in: u.ttlSeconds,
            }),
          );
          return;
        }
        if (grantType === "refresh_token") {
          const rt = params.get("refresh_token") || "";
          const u = refreshTokens.get(rt);
          if (!u || !ssoActive) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "invalid_grant" }));
            return;
          }
          refreshCount += 1;
          refreshTokens.delete(rt);
          const now = Math.floor(Date.now() / 1000);
          const nextAccess = createFakeJwt({
            sub: u.subject,
            preferred_username: u.username,
            email: u.email,
            aud: "gai-api",
            azp: "gai-portal",
            iss: `${portalOrigin || baseUrl}/realms/gai`,
            iat: now,
            exp: now + u.ttlSeconds,
            realm_access: { roles: u.roles },
          });
          const nextId = createFakeJwt({
            sub: u.subject,
            preferred_username: u.username,
            aud: "gai-portal",
            iss: `${portalOrigin || baseUrl}/realms/gai`,
            iat: now,
            exp: now + u.ttlSeconds,
          });
          const nextRt = crypto.randomBytes(16).toString("hex");
          refreshTokens.set(nextRt, u);
          accessTokens.set(nextAccess, u);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              access_token: nextAccess,
              id_token: nextId,
              refresh_token: nextRt,
              token_type: "Bearer",
              expires_in: u.ttlSeconds,
            }),
          );
          return;
        }
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "unsupported_grant_type" }));
      });
      return;
    }

    if (pathname === "/realms/gai/protocol/openid-connect/logout") {
      logoutCount += 1;
      ssoActive = false;
      refreshTokens.clear();
      const postLogout = reqUrl.searchParams.get("post_logout_redirect_uri") || `${portalOrigin || baseUrl}/`;
      res.writeHead(302, { Location: postLogout });
      res.end();
      return;
    }

    if (pathname === "/api/v1/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok" }));
      return;
    }

    if (pathname === "/api/v1/ready") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "ok",
          checks: { database: "ok", keycloak: "ok", temporal: "ok" },
        }),
      );
      return;
    }

    if (pathname === "/api/v1/me") {
      const auth = req.headers.authorization || "";
      if (!auth.startsWith("Bearer ")) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ detail: "Not authenticated" }));
        return;
      }
      const token = auth.slice(7);
      const u = accessTokens.get(token);
      if (!u) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ detail: "Invalid token" }));
        return;
      }
      const perms = Array.from(
        new Set(u.roles.flatMap((r) => ROLE_PERMISSIONS[r] || [])),
      ).sort();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          username: u.username,
          subject: u.subject,
          email: u.email,
          roles: u.roles,
          permissions: perms,
          acr: u.stepUp ? "gai-step-up" : "loa-1",
          step_up_valid: Boolean(u.stepUp),
        }),
      );
      return;
    }

    // ---- WP-11 T3/T4/T6 Read API mock endpoints ----
    if (
      pathname === "/api/v1/dashboard" ||
      pathname.startsWith("/api/v1/fcrs") ||
      pathname.startsWith("/api/v1/runs") ||
      pathname.startsWith("/api/v1/artifacts") ||
      pathname.startsWith("/api/v1/devices") ||
      pathname.startsWith("/api/v1/backups") ||
      pathname.startsWith("/api/v1/backup-schedules") ||
      pathname.startsWith("/api/v1/command-sets") ||
      pathname.startsWith("/api/v1/versions") ||
      pathname.startsWith("/api/v1/show-outputs") ||
      pathname === "/api/v1/compare" ||
      pathname === "/api/v1/backup-reports" ||
      pathname === "/api/v1/flow-check" ||
      pathname === "/api/v1/search"
    ) {
      const auth = req.headers.authorization || "";
      if (!auth.startsWith("Bearer ")) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ detail: "Not authenticated" }));
        return;
      }
      const u = accessTokens.get(auth.slice(7));
      if (!u) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ detail: "Invalid token" }));
        return;
      }
      const perms = new Set(u.roles.flatMap((r) => ROLE_PERMISSIONS[r] || []));
      if (!perms.has("fcr.read")) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ detail: "Missing fcr.read" }));
        return;
      }
      const sendFcrJson = (code, data) => {
        res.writeHead(code, { "Content-Type": "application/json" });
        res.end(JSON.stringify(data));
      };

      const computeLinesDiff = (leftText, rightText, labelA, labelB) => {
        const aLines = leftText.replace(/\r\n/g, "\n").split("\n");
        const bLines = rightText.replace(/\r\n/g, "\n").split("\n");
        const n = aLines.length;
        const m = bLines.length;
        const dp = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
        for (let i = n - 1; i >= 0; i -= 1) {
          for (let j = m - 1; j >= 0; j -= 1) {
            dp[i][j] =
              aLines[i] === bLines[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
          }
        }
        const diffLines = [`--- ${labelA}`, `+++ ${labelB}`, `@@ -1,${n} +1,${m} @@`];
        let added = 0;
        let removed = 0;
        let i = 0;
        let j = 0;
        while (i < n || j < m) {
          if (i < n && j < m && aLines[i] === bLines[j]) {
            diffLines.push(` ${bLines[j]}`);
            i += 1;
            j += 1;
          } else if (j < m && (i === n || dp[i][j + 1] >= dp[i + 1][j])) {
            added += 1;
            diffLines.push(`+${bLines[j]}`);
            j += 1;
          } else {
            removed += 1;
            diffLines.push(`-${aLines[i]}`);
            i += 1;
          }
        }
        return { added, removed, unified: diffLines.join("\n") };
      };

      const allFleetDevices = () => {
        if (scaleExtraDevices <= 0) return [...fcrData.devices];
        const extra = [];
        const platforms = ["nxos", "iosxe", "asa", "onyx"];
        for (let k = 1; k <= scaleExtraDevices; k += 1) {
          const id = 1000 + k;
          extra.push({
            id,
            target_type: "device",
            name: `scale-sw-${String(k).padStart(4, "0")}.example.com`,
            platform: platforms[k % platforms.length],
            role: "access-switch",
            site: k % 2 === 0 ? "DC1" : "DC2",
            mgmt_host: `192.0.2.${(k % 200) + 1}`,
            os_version: "10.3(4)",
            manager_id: null,
            manager_name: null,
            ha_mode: null,
            netbox_id: 2000 + k,
            enabled: true,
            backup_enabled: true,
            smart_status: null,
            capabilities: ["config_backup", "show_commands"],
            last_collected_at: "2026-12-03T01:00:00Z",
            last_backup_at: "2026-12-03T01:00:00Z",
            last_backup_status: "stored",
            last_backup_changed: false,
            has_unresolved_drift: false,
            latest_version_id: 102,
            not_configured_reason: null,
          });
        }
        return [...fcrData.devices, ...extra];
      };

      const extractMockSection = (text, section) => {
        if (!section) return text;
        const lines = text.replace(/\r\n/g, "\n").split("\n");
        const needle = section.toLowerCase();
        const out = [];
        let cap = false;
        for (const raw of lines) {
          const trimmed = raw.trim();
          const indent = raw.startsWith(" ") || raw.startsWith("\t");
          if (cap) {
            if (indent || trimmed === "") {
              out.push(raw);
              continue;
            }
            if (trimmed === "!") {
              out.push(raw);
              cap = false;
              continue;
            }
            cap = false;
          }
          if (trimmed.toLowerCase() === needle || trimmed.toLowerCase().startsWith(`${needle} `)) {
            out.push(raw);
            if (!/^access-list\s/i.test(trimmed)) cap = true;
          }
        }
        return out.join("\n").trimEnd();
      };

      const buildMockZip = (entries) => {
        // Store-method minimal ZIP archive for real Blob / Playwright download checks
        const chunks = [];
        const centrals = [];
        let offset = 0;
        for (const { name, data } of entries) {
          const nameBuf = Buffer.from(name, "utf8");
          const contentBuf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), "utf8");
          const crc = zlib.crc32(contentBuf) >>> 0;
          const local = Buffer.alloc(30);
          local.writeUInt32LE(0x04034b50, 0);
          local.writeUInt16LE(20, 4);
          local.writeUInt16LE(0, 6);
          local.writeUInt16LE(0, 8);
          local.writeUInt32LE(crc, 14);
          local.writeUInt32LE(contentBuf.length, 18);
          local.writeUInt32LE(contentBuf.length, 22);
          local.writeUInt16LE(nameBuf.length, 26);
          chunks.push(local, nameBuf, contentBuf);

          const cdir = Buffer.alloc(46);
          cdir.writeUInt32LE(0x02014b50, 0);
          cdir.writeUInt16LE(20, 4);
          cdir.writeUInt16LE(20, 6);
          cdir.writeUInt32LE(crc, 16);
          cdir.writeUInt32LE(contentBuf.length, 20);
          cdir.writeUInt32LE(contentBuf.length, 24);
          cdir.writeUInt16LE(nameBuf.length, 28);
          cdir.writeUInt32LE(offset, 42);
          centrals.push(cdir, nameBuf);
          offset += local.length + nameBuf.length + contentBuf.length;
        }
        const cdirBuf = Buffer.concat(centrals);
        const eocd = Buffer.alloc(22);
        eocd.writeUInt32LE(0x06054b50, 0);
        eocd.writeUInt16LE(entries.length, 8);
        eocd.writeUInt16LE(entries.length, 10);
        eocd.writeUInt32LE(cdirBuf.length, 12);
        eocd.writeUInt32LE(offset, 16);
        return Buffer.concat([...chunks, cdirBuf, eocd]);
      };

      const readBodyBuf = () =>
        new Promise((resolve) => {
          const chunks = [];
          req.on("data", (c) => chunks.push(c));
          req.on("end", () => resolve(Buffer.concat(chunks)));
        });

      const registerMockRun = ({ kind, actor, title, fcrId = null, deviceId = null, deviceName = null }) => {
        const runId = crypto.randomUUID();
        const startedAt = new Date().toISOString();
        fcrData.runs.set(runId, {
          id: runId,
          workflow_id: `script-${runId}`,
          kind,
          parent_run_id: null,
          fcr_id: fcrId,
          device_id: deviceId,
          device_name: deviceName,
          started_at: startedAt,
          finished_at: startedAt,
          status: "ok",
          trigger: "portal",
          actor,
          summary: { title, ok: true },
          collector_run_id: null,
          recorded: true,
          steps: [
            {
              id: 901,
              step_no: 1,
              title,
              script: kind === "netbox_sync" ? "netbox-devices-sync.py" : "fcr-intake-plan.py",
              command_line: "mock-worker",
              started_at: startedAt,
              finished_at: startedAt,
              status: "ok",
              result: { ok: true },
            },
          ],
          artifacts: [],
        });
        fcrData.runLines.set(runId, [
          { seq: 1, step_id: 901, logged_at: startedAt, text: `Started ${title}` },
          { seq: 2, step_id: 901, logged_at: startedAt, text: "-> OK" },
        ]);
        return { run_id: runId, workflow_id: `script-${runId}`, channel: `gai:run:${runId}` };
      };

      if (pathname === "/api/v1/dashboard" && req.method === "GET") {
        const closedStatuses = new Set(["completed", "rejected", "cancelled", "rolled_back", "no_change_needed"]);
        const fcrNumById = new Map(
          fcrData.fcrSummaries.map((f) => [f.id, f.fcr_number || f.jira_key || `FCR-${f.id}`]),
        );
        const allRuns = Array.from(fcrData.runs.values());
        const nbFinished = allRuns
          .filter((r) => r.kind === "netbox_sync" && r.finished_at)
          .sort((a, b) => Date.parse(b.started_at) - Date.parse(a.started_at))[0];
        const nbRunning = allRuns.find((r) => r.kind === "netbox_sync" && r.status === "running");
        const nextSyncAt = nbFinished
          ? new Date(Date.parse(nbFinished.finished_at) + 30 * 60_000).toISOString()
          : null;
        const recentActivity = [
          ...allRuns.map((r) => ({
            kind: "run",
            id: r.id,
            occurred_at: r.started_at,
            status: r.status,
            title: r.kind,
            subtitle: [r.fcr_id ? fcrNumById.get(r.fcr_id) : null, r.device_name].filter(Boolean).join(" · "),
            fcr_id: r.fcr_id ?? null,
            fcr_number: r.fcr_id ? (fcrNumById.get(r.fcr_id) ?? null) : null,
            run_id: r.id,
            device_name: r.device_name ?? null,
            actor: r.actor,
            link: `/runs/${r.id}`,
          })),
          ...fcrData.fcrSummaries.map((f) => ({
            kind: "fcr_status",
            id: `fcr-${f.id}`,
            occurred_at: f.received_at,
            status: f.status,
            title: f.fcr_number || f.jira_key || `FCR-${f.id}`,
            subtitle: f.summary || "",
            fcr_id: f.id,
            fcr_number: f.fcr_number ?? null,
            run_id: null,
            device_name: null,
            actor: f.uploaded_by || f.requester || null,
            link: `/changes/${f.id}`,
          })),
        ]
          .sort((a, b) => Date.parse(b.occurred_at) - Date.parse(a.occurred_at))
          .slice(0, 20);
        const userLower = u.username.toLowerCase();
        const emailLower = (u.email || "").toLowerCase();
        const myFcrs = fcrData.fcrSummaries
          .filter(
            (f) =>
              (f.uploaded_by && [userLower, emailLower].includes(f.uploaded_by.toLowerCase())) ||
              (f.requester && [userLower, emailLower].includes(f.requester.toLowerCase())) ||
              allRuns.some((r) => r.fcr_id === f.id && r.actor.toLowerCase() === userLower),
          )
          .slice(0, 20);
        const allowedNum = fcrData.fcrSummaries.filter((f) => f.status === "no_change_needed").length;
        const allowedDen = fcrData.fcrSummaries.length;
        const failed24h = allRuns.filter((r) => r.status === "failed").length;
        return sendFcrJson(200, {
          fcrs: {
            received_this_week: fcrData.fcrSummaries.length,
            week_start: "2026-11-30T00:00:00Z",
            server_timezone: "UTC",
            open_now: fcrData.fcrSummaries.filter((f) => !closedStatuses.has(f.status)).length,
            open_now_exact: true,
            this_week_link: "/changes?date_from=2026-11-30",
            open_now_link: "/changes?open=true",
          },
          already_allowed: {
            numerator: allowedNum,
            denominator: allowedDen,
            share: allowedDen > 0 ? allowedNum / allowedDen : null,
            window_days: 30,
            link: "/changes?status=no_change_needed&date_from=2026-11-01",
          },
          median_intake_to_plan: {
            median_seconds: 900,
            sample_count: 2,
            window_days: 30,
            link: "/changes?date_from=2026-11-01",
          },
          failed_runs: {
            count_24h: failed24h,
            window_hours: 24,
            link: "/runs?status=failed",
          },
          netbox_sync: {
            status: nbRunning ? "running" : nbFinished ? "scheduled" : "not_yet",
            interval_minutes: 30,
            last_run_id: nbFinished ? nbFinished.id : null,
            last_status: nbFinished ? nbFinished.status : null,
            last_finished_at: nbFinished ? nbFinished.finished_at : null,
            next_sync_at: nextSyncAt,
            running_run_id: nbRunning ? nbRunning.id : null,
            link: "/devices",
          },
          recent_activity: recentActivity,
          my_fcrs: myFcrs.length > 0 ? myFcrs : fcrData.fcrSummaries.slice(0, 2),
        });
      }

      if (pathname === "/api/v1/fcrs/check-duplicate" && req.method === "GET") {
        if (!perms.has("fcr.submit")) return sendFcrJson(403, { detail: "Missing fcr.submit" });
        const q = (reqUrl.searchParams.get("gnoc_cr_number") || "").trim().toLowerCase();
        const match = fcrData.fcrSummaries.find(
          (f) => f.gnoc_cr_number && f.gnoc_cr_number.toLowerCase() === q,
        );
        if (!match) return sendFcrJson(200, { duplicate: false });
        return sendFcrJson(200, {
          duplicate: true,
          existing_fcr_id: match.id,
          existing_source: match.source,
          existing_ref: match.fcr_number || match.jira_key || match.gnoc_cr_number,
          existing_fcr_number: match.fcr_number ?? null,
          existing_jira_key: match.jira_key ?? null,
          existing_gnoc_cr_number: match.gnoc_cr_number ?? null,
        });
      }

      if (pathname === "/api/v1/fcrs/preview-word" && req.method === "POST") {
        if (!perms.has("fcr.submit")) return sendFcrJson(403, { detail: "Missing fcr.submit" });
        void readBodyBuf().then((buf) => {
          const text = buf.toString("latin1");
          if (text.includes("vbaProject.bin")) {
            return sendFcrJson(422, { detail: "Word .docx contains macros (vbaProject.bin) and is refused." });
          }
          if (buf.includes(Buffer.from([0x4d, 0x5a, 0x90, 0x00]))) {
            return sendFcrJson(422, { detail: "Word .docx looks like an executable (PE/Windows executable) and is refused." });
          }
          return sendFcrJson(200, {
            fcr_number: "FCR-9100",
            summary: "Uploaded Partner API Access",
            requester: "Platform Team",
            business_reason: "Prefilled business justification",
            rule_owner: "Prefilled App Owner",
            access_until: "2027-09-30",
            flow_count: 2,
          });
        });
        return;
      }

      if (pathname === "/api/v1/fcrs/upload" && req.method === "POST") {
        if (!perms.has("fcr.submit")) return sendFcrJson(403, { detail: "Missing fcr.submit" });
        void readBodyBuf().then((buf) => {
          const raw = buf.toString("utf8");
          if (buf.toString("latin1").includes("vbaProject.bin")) {
            return sendFcrJson(422, { detail: "Word .docx contains macros (vbaProject.bin) and is refused." });
          }
          if (buf.includes(Buffer.from([0x4d, 0x5a, 0x90, 0x00]))) {
            return sendFcrJson(422, { detail: "File looks like an executable and is refused." });
          }
          const getField = (name) => {
            const m = raw.match(new RegExp(`name="${name}"\\r\\n\\r\\n([\\s\\S]*?)\\r\\n--`));
            return m ? m[1].trim() : "";
          };
          const gnocCr = getField("gnoc_cr_number") || "GNOC-CR-9100";
          const dup = fcrData.fcrSummaries.find(
            (f) => f.gnoc_cr_number && f.gnoc_cr_number.toLowerCase() === gnocCr.toLowerCase(),
          );
          if (dup) {
            return sendFcrJson(409, {
              detail: `GNOC CR '${gnocCr}' already exists as FCR #${dup.id}.`,
              duplicate: true,
              existing_fcr_id: dup.id,
              existing_source: dup.source,
              existing_gnoc_cr_number: dup.gnoc_cr_number,
            });
          }
          const newId = Math.max(...fcrData.fcrSummaries.map((f) => f.id)) + 1;
          const sdTicket = getField("sd_ticket") || "SD-9100";
          const gcrNum = getField("gcr_number") || "GCR-9100";
          const summary = {
            id: newId,
            source: "word_upload",
            sd_ticket: sdTicket,
            email_subject: getField("email_subject") || "Approved FCR",
            gcr_number: gcrNum,
            gnoc_cr_number: gnocCr,
            uploaded_by: u.username,
            fcr_number: `FCR-${9000 + newId}`,
            summary: getField("business_reason") || "Uploaded partner rule",
            requester: u.username,
            status: "received",
            business_reason: getField("business_reason") || "Uploaded partner rule",
            rule_owner: getField("rule_owner") || "App Team",
            access_until: getField("access_until") || null,
            notes: getField("notes") || null,
            received_at: new Date().toISOString(),
            devices: [],
            sites: [],
            flow_count: 2,
            has_running_run: false,
            active_run_id: null,
          };
          fcrData.fcrSummaries.unshift(summary);
          const started = registerMockRun({
            kind: "fcr_inbox",
            actor: u.username,
            title: `Analyse uploaded FCR #${newId}`,
            fcrId: newId,
          });
          fcrData.fcrDetails.set(newId, {
            fcr: summary,
            intents: [],
            flows_with_verdicts: [],
            plans: [],
            runs: [fcrData.runs.get(started.run_id)],
            attachments: [],
          });
          return sendFcrJson(202, { ...started, fcr_id: newId });
        });
        return;
      }

      const analyseMatch = pathname.match(/^\/api\/v1\/fcrs\/(\d+)\/analyse$/);
      if (analyseMatch && req.method === "POST") {
        if (!perms.has("fcr.analyse")) return sendFcrJson(403, { detail: "Missing fcr.analyse" });
        const fcrId = Number(analyseMatch[1]);
        const detail = fcrData.fcrDetails.get(fcrId);
        if (!detail) return sendFcrJson(404, { detail: `FCR ${fcrId} not found` });
        if (busyDeviceLock) {
          return sendFcrJson(409, {
            detail: `Cannot re-run analysis: ${busyDeviceLock.deviceName || "device"} is busy (held by ${busyDeviceLock.holder}, run ${busyDeviceLock.runId}).`,
          });
        }
        const started = registerMockRun({
          kind: "fcr_device",
          actor: u.username,
          title: `Re-run analysis FCR #${fcrId}`,
          fcrId,
        });
        return sendFcrJson(202, { ...started, fcr_id: fcrId });
      }

      const zipMatch = pathname.match(/^\/api\/v1\/fcrs\/(\d+)\/evidence\.zip$/);
      if (zipMatch && req.method === "GET") {
        const fcrId = Number(zipMatch[1]);
        const detail = fcrData.fcrDetails.get(fcrId);
        if (!detail) return sendFcrJson(404, { detail: `FCR ${fcrId} not found` });
        const emptyZip = Buffer.from(
          "UEsFBgAAAAAAAAAAAAAAAAAAAAAAAA==",
          "base64",
        );
        res.writeHead(200, {
          "Content-Type": "application/zip",
          "Content-Disposition": `attachment; filename="fcr-${fcrId}-evidence.zip"`,
          "Content-Length": String(emptyZip.length),
          "X-Content-Type-Options": "nosniff",
        });
        res.end(emptyZip);
        return;
      }

      const devSyncMatch = pathname.match(/^\/api\/v1\/devices\/(\d+)\/sync$/);
      if (devSyncMatch && req.method === "POST") {
        if (!perms.has("netbox.sync")) return sendFcrJson(403, { detail: "Missing netbox.sync" });
        const deviceId = Number(devSyncMatch[1]);
        const dev = fcrData.devices.find((d) => d.id === deviceId);
        if (!dev) return sendFcrJson(404, { detail: `Device ${deviceId} not found` });
        if (busyDeviceLock && (!busyDeviceLock.deviceId || busyDeviceLock.deviceId === deviceId)) {
          return sendFcrJson(409, {
            detail: `Device '${dev.name}' is busy (held by ${busyDeviceLock.holder}, run ${busyDeviceLock.runId}).`,
          });
        }
        const started = registerMockRun({
          kind: "netbox_sync",
          actor: u.username,
          title: `Sync ${dev.name} with NetBox`,
          deviceId,
          deviceName: dev.name,
        });
        return sendFcrJson(202, { ...started, device_id: deviceId });
      }

      if (pathname === "/api/v1/flow-check" && req.method === "POST") {
        if (!perms.has("flow.check")) return sendFcrJson(403, { detail: "Missing flow.check" });
        void readBodyBuf().then((buf) => {
          const payload = JSON.parse(buf.toString("utf8") || "{}");
          const dev = fcrData.devices.find((d) => d.id === payload.device_id);
          if (!dev) return sendFcrJson(404, { detail: `Device ${payload.device_id} not found` });
          if (busyDeviceLock && (!busyDeviceLock.deviceId || busyDeviceLock.deviceId === dev.id)) {
            return sendFcrJson(409, {
              detail: `Device '${dev.name}' is busy (held by ${busyDeviceLock.holder}, run ${busyDeviceLock.runId}).`,
            });
          }
          const started = registerMockRun({
            kind: "fcr_device",
            actor: u.username,
            title: `Check flow ${payload.source} -> ${payload.destination} on ${dev.name}`,
            deviceId: dev.id,
            deviceName: dev.name,
          });
          return sendFcrJson(202, { ...started, device_id: dev.id });
        });
        return;
      }

      if (pathname === "/api/v1/fcrs" && req.method === "GET") {
        let rows = [...fcrData.fcrSummaries];
        const statusQ = reqUrl.searchParams.get("status");
        const openQ = reqUrl.searchParams.get("open");
        const sourceQ = reqUrl.searchParams.get("source");
        const deviceQ = reqUrl.searchParams.get("device");
        const requesterQ = reqUrl.searchParams.get("requester");
        const limit = Math.min(200, Math.max(1, Number(reqUrl.searchParams.get("limit") || "50")));
        const offset = Math.max(0, Number(reqUrl.searchParams.get("offset") || "0"));
        if (statusQ) rows = rows.filter((r) => r.status === statusQ);
        if (openQ === "true" || openQ === "1") {
          const closed = new Set(["completed", "rejected", "cancelled", "rolled_back", "no_change_needed"]);
          rows = rows.filter((r) => !closed.has(r.status));
        }
        if (sourceQ) rows = rows.filter((r) => r.source === sourceQ);
        if (deviceQ) rows = rows.filter((r) => r.devices.includes(deviceQ));
        if (requesterQ) rows = rows.filter((r) => (r.requester || "").toLowerCase().includes(requesterQ.toLowerCase()));
        if (fcrListOverride && fcrListOverride.total_exact === false) {
          return sendFcrJson(200, {
            items: rows.slice(offset, offset + limit),
            total: fcrListOverride.total,
            total_exact: false,
            limit,
            offset,
          });
        }
        return sendFcrJson(200, {
          items: rows.slice(offset, offset + limit),
          total: rows.length,
          total_exact: true,
          limit,
          offset,
        });
      }

      const attMatch = pathname.match(/^\/api\/v1\/fcrs\/(\d+)\/attachments\/(\d+)$/);
      if (attMatch && req.method === "GET") {
        const fcrId = Number(attMatch[1]);
        const attId = Number(attMatch[2]);
        const att = fcrData.attachments.get(attId);
        if (!att || att.fcr_id !== fcrId) {
          return sendFcrJson(404, { detail: `Attachment ${attId} not found` });
        }
        if (att.tampered) {
          return sendFcrJson(409, { detail: "Artifact file changed since it was recorded (SHA-256 mismatch)" });
        }
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Disposition": `attachment; filename="${att.meta.original_name}"`,
          "Content-Length": String(att.bytes.length),
          "X-Content-Type-Options": "nosniff",
        });
        res.end(att.bytes);
        return;
      }

      const fcrMatch = pathname.match(/^\/api\/v1\/fcrs\/(\d+)$/);
      if (fcrMatch && req.method === "GET") {
        const detail = fcrData.fcrDetails.get(Number(fcrMatch[1]));
        if (!detail) return sendFcrJson(404, { detail: "FCR not found" });
        return sendFcrJson(200, detail);
      }

      if (pathname === "/api/v1/runs" && req.method === "GET") {
        const fcrNumberById = new Map(
          fcrData.fcrSummaries.map((f) => [f.id, f.fcr_number || f.jira_key || `FCR-${f.id}`]),
        );
        const statusQ = reqUrl.searchParams.get("status");
        const kindQ = reqUrl.searchParams.get("kind");
        const fcrIdQ = reqUrl.searchParams.get("fcr_id");
        const limit = Math.min(200, Math.max(1, Number(reqUrl.searchParams.get("limit") || "25")));
        const offset = Math.max(0, Number(reqUrl.searchParams.get("offset") || "0"));
        let rows = Array.from(fcrData.runs.values()).map((r) => ({
          id: r.id,
          kind: r.kind,
          parent_run_id: r.parent_run_id,
          fcr_id: r.fcr_id,
          fcr_number: r.fcr_id ? fcrNumberById.get(r.fcr_id) ?? null : null,
          device_id: r.device_id,
          device_name: r.device_name,
          started_at: r.started_at,
          finished_at: r.finished_at,
          status: r.status,
          trigger: r.trigger,
          actor: r.actor,
          summary: r.summary,
          recorded: r.recorded,
        }));
        rows.sort((a, b) => {
          if (a.status === "running" && b.status !== "running") return -1;
          if (a.status !== "running" && b.status === "running") return 1;
          return Date.parse(b.started_at) - Date.parse(a.started_at);
        });
        if (statusQ) rows = rows.filter((r) => r.status === statusQ);
        if (kindQ) rows = rows.filter((r) => r.kind === kindQ);
        if (fcrIdQ) rows = rows.filter((r) => String(r.fcr_id) === fcrIdQ);
        return sendFcrJson(200, {
          items: rows.slice(offset, offset + limit),
          total: rows.length,
          limit,
          offset,
        });
      }

      const runEventsMatch = pathname.match(/^\/api\/v1\/runs\/([0-9a-f-]+)\/events$/);
      if (runEventsMatch && req.method === "GET") {
        const runId = runEventsMatch[1];
        const run = fcrData.runs.get(runId);
        if (!run) return sendFcrJson(404, { detail: "Run not found" });
        if (runRateLimited) {
          return sendFcrJson(429, { detail: "Too many concurrent SSE connections for this user" });
        }
        const rawLast = req.headers["last-event-id"];
        const lastIdNum = rawLast ? Math.max(0, Number.parseInt(String(rawLast), 10) || 0) : 0;
        if (!runSseRequests.has(runId)) runSseRequests.set(runId, []);
        runSseRequests.get(runId).push({ lastEventId: rawLast ? String(rawLast) : null });

        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        });

        const existingLines = (fcrData.runLines.get(runId) || []).filter((ln) => ln.seq > lastIdNum);
        let maxSeq = lastIdNum;
        for (const ln of existingLines) {
          res.write(
            `id: ${ln.seq}\nevent: line\ndata: ${JSON.stringify({
              kind: "line",
              seq: ln.seq,
              step_id: ln.step_id,
              logged_at: ln.logged_at,
              text: ln.text,
            })}\n\n`,
          );
          maxSeq = Math.max(maxSeq, ln.seq);
        }

        if (run.status !== "running") {
          res.write(
            `id: ${maxSeq + 1}\nevent: result\ndata: ${JSON.stringify({
              kind: "result",
              status: run.status,
              ok: run.status === "ok" || run.status === "partial",
              summary: run.summary,
            })}\n\n`,
          );
          res.end();
          return;
        }

        if (!activeRunStreams.has(runId)) activeRunStreams.set(runId, new Set());
        activeRunStreams.get(runId).add(res);
        req.on("close", () => {
          activeRunStreams.get(runId)?.delete(res);
        });
        return;
      }

      const runMatch = pathname.match(/^\/api\/v1\/runs\/([0-9a-f-]+)$/);
      if (runMatch && req.method === "GET") {
        const run = fcrData.runs.get(runMatch[1]);
        if (!run) return sendFcrJson(404, { detail: "Run not found" });
        return sendFcrJson(200, run);
      }

      const artMatch = pathname.match(/^\/api\/v1\/artifacts\/(\d+)$/);
      if (artMatch && req.method === "GET") {
        const art = fcrData.artifacts.get(Number(artMatch[1]));
        if (!art) return sendFcrJson(404, { detail: "Artifact not found" });
        if (art.tampered) {
          return sendFcrJson(409, { detail: "Artifact file changed since it was recorded (SHA-256 mismatch)" });
        }
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Disposition": `attachment; filename="${art.filename}"`,
          "Content-Length": String(art.bytes.length),
          "X-Content-Type-Options": "nosniff",
        });
        res.end(art.bytes);
        return;
      }

      if (pathname === "/api/v1/devices" && req.method === "GET") {
        if (!perms.has("device.read")) {
          return sendFcrJson(403, { detail: "Missing device.read" });
        }
        const siteQ = reqUrl.searchParams.get("site");
        const platformQ = reqUrl.searchParams.get("platform");
        const roleQ = reqUrl.searchParams.get("role");
        const includeManagers = reqUrl.searchParams.get("include_managers") === "true";
        let devs = allFleetDevices();
        if (!includeManagers) devs = devs.filter((d) => d.target_type !== "manager");
        if (siteQ) devs = devs.filter((d) => (d.site || "").toLowerCase() === siteQ.toLowerCase());
        if (platformQ) devs = devs.filter((d) => d.platform === platformQ);
        if (roleQ) devs = devs.filter((d) => (d.role || "") === roleQ);
        return sendFcrJson(200, devs);
      }

      const devVersionsMatch = pathname.match(/^\/api\/v1\/devices\/(\d+)\/versions$/);
      if (devVersionsMatch && req.method === "GET") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const devId = Number(devVersionsMatch[1]);
        const targetType = reqUrl.searchParams.get("target_type") || "device";
        const items = fcrData.configVersions
          .filter((v) => (targetType === "manager" ? v.manager_id === devId : v.device_id === devId))
          .map(({ content, ...rest }) => {
            void content;
            return rest;
          });
        return sendFcrJson(200, { items, total: items.length, limit: 60, offset: 0 });
      }

      const devShowMatch = pathname.match(/^\/api\/v1\/devices\/(\d+)\/show-outputs$/);
      if (devShowMatch && req.method === "GET") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const devId = Number(devShowMatch[1]);
        const cmdSetId = reqUrl.searchParams.get("command_set_id");
        let items = fcrData.showOutputs.filter((o) => o.device_id === devId);
        if (cmdSetId) items = items.filter((o) => String(o.command_set_id) === cmdSetId);
        return sendFcrJson(200, {
          items: items.map(({ content, ...rest }) => {
            void content;
            return rest;
          }),
          total: items.length,
          limit: 60,
          offset: 0,
        });
      }

      const devShowDiffMatch = pathname.match(/^\/api\/v1\/devices\/(\d+)\/show-outputs\/diff$/);
      if (devShowDiffMatch && req.method === "GET") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const devId = Number(devShowDiffMatch[1]);
        const fromId = Number(reqUrl.searchParams.get("from") || "0");
        const toId = Number(reqUrl.searchParams.get("to") || "0");
        const o1 = fcrData.showOutputs.find((o) => o.id === fromId);
        const o2 = fcrData.showOutputs.find((o) => o.id === toId);
        if (!o1 || !o2) return sendFcrJson(404, { detail: "Show outputs not found" });
        const diff = computeLinesDiff(o1.content, o2.content, `show-${o1.id}`, `show-${o2.id}`);
        return sendFcrJson(200, {
          device_id: devId,
          from_snapshot: { id: o1.id, device_id: devId, kind: "show", taken_at: o1.collected_at, sha256: o1.sha256, size_bytes: o1.content.length },
          to_snapshot: { id: o2.id, device_id: devId, kind: "show", taken_at: o2.collected_at, sha256: o2.sha256, size_bytes: o2.content.length },
          added_lines: diff.added,
          removed_lines: diff.removed,
          diff: diff.unified,
          from_content: o1.content,
          to_content: o2.content,
          attributions: [],
        });
      }

      const showDlMatch = pathname.match(/^\/api\/v1\/show-outputs\/(\d+)\/download$/);
      if (showDlMatch && req.method === "GET") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const out = fcrData.showOutputs.find((o) => o.id === Number(showDlMatch[1]));
        if (!out) return sendFcrJson(404, { detail: "Show output not found" });
        res.writeHead(200, {
          "Content-Type": "text/plain; charset=utf-8",
          "Content-Disposition": `attachment; filename="show-${out.id}.txt"`,
        });
        res.end(out.content);
        return;
      }

      const verDlMatch = pathname.match(/^\/api\/v1\/versions\/(\d+)\/download$/);
      if (verDlMatch && req.method === "GET") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const ver = fcrData.configVersions.find((v) => v.id === Number(verDlMatch[1]));
        if (!ver) return sendFcrJson(404, { detail: "Config version not found" });
        res.writeHead(200, {
          "Content-Type": "text/plain; charset=utf-8",
          "Content-Disposition": `attachment; filename="version-${ver.id}.cfg"`,
        });
        res.end(ver.content);
        return;
      }

      if (pathname === "/api/v1/versions/download-zip" && req.method === "POST") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        await readBodyBuf();
        const zip = buildMockZip([
          { name: "manifest.json", data: JSON.stringify({ versions: fcrData.configVersions.length }) },
          ...fcrData.configVersions.slice(0, 3).map((v) => ({
            name: `v${v.id}-${v.kind}.cfg`,
            data: v.content,
          })),
        ]);
        res.writeHead(200, {
          "Content-Type": "application/zip",
          "Content-Disposition": 'attachment; filename="device-configs.zip"',
        });
        res.end(zip);
        return;
      }

      const driftResMatch = pathname.match(/^\/api\/v1\/versions\/(\d+)\/drift-resolution$/);
      if (driftResMatch && req.method === "POST") {
        if (!perms.has("fcr.review")) return sendFcrJson(403, { detail: "Missing fcr.review" });
        const vid = Number(driftResMatch[1]);
        const body = JSON.parse((await readBodyBuf()).toString("utf8") || "{}");
        const ver = fcrData.configVersions.find((v) => v.id === vid);
        if (!ver) return sendFcrJson(404, { detail: "Version not found" });
        if (body.resolution === "expected" && !String(body.reason || "").trim()) {
          return sendFcrJson(422, { detail: "reason is required when resolution='expected'" });
        }
        const summary = {
          id: Math.floor(Math.random() * 1000) + 1,
          config_version_id: vid,
          resolution: body.resolution,
          fcr_id: body.fcr_id ?? null,
          reverted_by_version_id: body.reverted_by_version_id ?? null,
          reason: body.reason ?? null,
          resolved_by: u.username,
          resolved_at: new Date().toISOString(),
        };
        ver.drift_resolution = summary;
        const dev = fcrData.devices.find((d) => d.id === ver.device_id);
        if (dev) dev.has_unresolved_drift = false;
        return sendFcrJson(201, summary);
      }

      if (pathname === "/api/v1/compare" && req.method === "GET") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const leftName = reqUrl.searchParams.get("left") || "";
        const rightName = reqUrl.searchParams.get("right") || "";
        const section = reqUrl.searchParams.get("section") || "";
        const leftDev = allFleetDevices().find((d) => d.name === leftName);
        const rightDev = allFleetDevices().find((d) => d.name === rightName);
        if (!leftDev || !rightDev) return sendFcrJson(404, { detail: "Device not found" });
        const leftVer = fcrData.configVersions.find((v) => v.device_id === leftDev.id) || fcrData.configVersions[3];
        const rightVer = fcrData.configVersions.find((v) => v.device_id === rightDev.id) || fcrData.configVersions[5];
        const leftContent = extractMockSection(leftVer.content, section);
        const rightContent = extractMockSection(rightVer.content, section);
        const diff = computeLinesDiff(leftContent, rightContent, leftDev.name, rightDev.name);
        return sendFcrJson(200, {
          left_device_id: leftDev.id,
          left_device_name: leftDev.name,
          left_version_id: leftVer.id,
          left_kind: leftVer.kind,
          left_collected_at: leftVer.collected_at,
          left_content: leftContent,
          right_device_id: rightDev.id,
          right_device_name: rightDev.name,
          right_version_id: rightVer.id,
          right_kind: rightVer.kind,
          right_collected_at: rightVer.collected_at,
          right_content: rightContent,
          section: section || null,
          available_sections: ["interface Vlan200", "router bgp 65001"],
          config_diff: {
            added_lines: diff.added,
            removed_lines: diff.removed,
            hunks: [],
            side_by_side: [],
          },
        });
      }

      if (pathname === "/api/v1/backup-reports" && req.method === "GET") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const fleet = allFleetDevices();
        const changed = fcrData.configVersions
          .filter((v) => v.changed_lines > 0)
          .map((v) => {
            const dev = fleet.find((d) => d.id === v.device_id);
            return {
              version_id: v.id,
              device_id: v.device_id,
              manager_id: v.manager_id,
              target_type: v.manager_id ? "manager" : "device",
              device_name: dev?.name || `device-${v.device_id}`,
              platform: dev?.platform || "nxos",
              site: dev?.site || null,
              kind: v.kind,
              collected_at: v.collected_at,
              changed_lines: v.changed_lines,
              drift: v.drift,
              matched_fcrs: v.matched_fcrs,
            };
          });
        const unexpected = fcrData.configVersions
          .filter((v) => v.drift)
          .map((v) => {
            const dev = fleet.find((d) => d.id === v.device_id);
            return {
              version_id: v.id,
              device_id: v.device_id,
              manager_id: v.manager_id,
              target_type: v.manager_id ? "manager" : "device",
              device_name: dev?.name || `device-${v.device_id}`,
              platform: dev?.platform || "nxos",
              site: dev?.site || null,
              kind: v.kind,
              collected_at: v.collected_at,
              previous_version_id: v.previous_version_id,
              changed_lines: v.changed_lines,
              age_days: 2,
              unresolved: !v.drift_resolution,
              resolution: v.drift_resolution,
            };
          });
        const failures = fcrData.backupJobs.flatMap((entry) =>
          entry.devices
            .filter((d) => d.status === "failed" || d.status === "skipped_busy")
            .map((d) => ({
              job_id: entry.job.id,
              job_kind: entry.job.kind,
              device_id: d.device_id,
              manager_id: d.manager_id,
              target_type: d.manager_id ? "manager" : "device",
              device_name: d.device_name,
              platform: d.platform || "nxos",
              site: d.site || null,
              status: d.status,
              error_class: d.error_class,
              error_message: d.error_message,
              finished_at: d.finished_at || entry.job.finished_at || new Date().toISOString(),
            })),
        );
        const neverBacked = fleet.filter((d) => !d.last_backup_at && d.target_type === "device");
        return sendFcrJson(200, {
          changed_since_last_backup: changed,
          unexpected_changes: unexpected,
          failures_24h: failures,
          never_backed_up: neverBacked,
          unresolved_drift_count: unexpected.filter((u2) => u2.unresolved).length,
          escalated_drift_count: unexpected.filter((u2) => u2.unresolved && u2.age_days >= 1).length,
          generated_at: new Date().toISOString(),
        });
      }

      if (pathname === "/api/v1/backup-schedules" && req.method === "GET") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        return sendFcrJson(200, {
          items: fcrData.backupSchedules.filter((s) => s.active),
          total: fcrData.backupSchedules.filter((s) => s.active).length,
          limit: 50,
          offset: 0,
        });
      }

      if (pathname === "/api/v1/backup-schedules" && req.method === "POST") {
        if (!perms.has("backup.schedule_manage")) return sendFcrJson(403, { detail: "Missing backup.schedule_manage" });
        const body = JSON.parse((await readBodyBuf()).toString("utf8") || "{}");
        const nextId = Math.max(0, ...fcrData.backupSchedules.map((s) => s.id)) + 1;
        const now = new Date().toISOString();
        const created = {
          id: nextId,
          name: body.name,
          kind: body.kind || "config",
          selector: body.selector || {},
          command_set_id: body.command_set_id ?? null,
          rrule: body.rrule,
          tz: body.tz || "UTC",
          enabled: body.enabled ?? true,
          active: true,
          version: 1,
          created_by: u.username,
          created_at: now,
          updated_at: now,
        };
        fcrData.backupSchedules.unshift(created);
        return sendFcrJson(201, created);
      }

      const schActionMatch = pathname.match(/^\/api\/v1\/backup-schedules\/(\d+)\/(pause|resume)$/);
      if (schActionMatch && req.method === "POST") {
        if (!perms.has("backup.schedule_manage")) return sendFcrJson(403, { detail: "Missing backup.schedule_manage" });
        const sch = fcrData.backupSchedules.find((s) => s.id === Number(schActionMatch[1]));
        if (!sch) return sendFcrJson(404, { detail: "Schedule not found" });
        sch.enabled = schActionMatch[2] === "resume";
        sch.updated_at = new Date().toISOString();
        return sendFcrJson(200, sch);
      }

      const schMatch = pathname.match(/^\/api\/v1\/backup-schedules\/(\d+)$/);
      if (schMatch && (req.method === "PUT" || req.method === "DELETE")) {
        if (!perms.has("backup.schedule_manage")) return sendFcrJson(403, { detail: "Missing backup.schedule_manage" });
        const sch = fcrData.backupSchedules.find((s) => s.id === Number(schMatch[1]));
        if (!sch) return sendFcrJson(404, { detail: "Schedule not found" });
        if (req.method === "DELETE") {
          sch.active = false;
          return sendFcrJson(200, sch);
        }
        const body = JSON.parse((await readBodyBuf()).toString("utf8") || "{}");
        Object.assign(sch, body, { version: sch.version + 1, updated_at: new Date().toISOString() });
        return sendFcrJson(200, sch);
      }

      if (pathname === "/api/v1/command-sets/validate" && req.method === "POST") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const body = JSON.parse((await readBodyBuf()).toString("utf8") || "{}");
        const results = (body.commands || []).map((raw) => {
          const cmd = String(raw).trim();
          const low = cmd.toLowerCase();
          const bad =
            !low.startsWith("show ") ||
            /\b(configure|conf\s+t|write|reload|clear|erase|delete)\b/.test(low);
          return bad
            ? {
                command: cmd,
                allowed: false,
                normalised: null,
                reason: "Only read-only show commands are allowed; configuration or disruptive verbs are refused.",
              }
            : { command: cmd, allowed: true, normalised: cmd, reason: null };
        });
        return sendFcrJson(200, {
          platform: body.platform || "nxos",
          all_allowed: results.every((r) => r.allowed),
          results,
        });
      }

      if (pathname === "/api/v1/command-sets" && req.method === "GET") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const platQ = reqUrl.searchParams.get("platform");
        const items = platQ
          ? fcrData.commandSets.filter((c) => c.platform === platQ)
          : fcrData.commandSets;
        return sendFcrJson(200, { items, total: items.length, limit: 50, offset: 0 });
      }

      if (pathname === "/api/v1/command-sets" && req.method === "POST") {
        if (!perms.has("show_set.manage")) return sendFcrJson(403, { detail: "Missing show_set.manage" });
        const body = JSON.parse((await readBodyBuf()).toString("utf8") || "{}");
        const nextId = Math.max(0, ...fcrData.commandSets.map((c) => c.id)) + 1;
        const now = new Date().toISOString();
        const created = {
          id: nextId,
          name: body.name,
          platform: body.platform,
          commands: body.commands || [],
          active: true,
          version: 1,
          created_by: u.username,
          created_at: now,
          updated_at: now,
        };
        fcrData.commandSets.unshift(created);
        return sendFcrJson(201, created);
      }

      const csMatch = pathname.match(/^\/api\/v1\/command-sets\/(\d+)$/);
      if (csMatch && req.method === "PUT") {
        if (!perms.has("show_set.manage")) return sendFcrJson(403, { detail: "Missing show_set.manage" });
        const cs = fcrData.commandSets.find((c) => c.id === Number(csMatch[1]));
        if (!cs) return sendFcrJson(404, { detail: "Command set not found" });
        const body = JSON.parse((await readBodyBuf()).toString("utf8") || "{}");
        cs.commands = body.commands || cs.commands;
        cs.version += 1;
        cs.updated_at = new Date().toISOString();
        return sendFcrJson(200, cs);
      }

      if (pathname === "/api/v1/backups" && req.method === "GET") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const kindQ = reqUrl.searchParams.get("kind");
        const items = fcrData.backupJobs
          .map((e) => e.job)
          .filter((j) => !kindQ || j.kind === kindQ);
        return sendFcrJson(200, { items, total: items.length, limit: 50, offset: 0 });
      }

      if (pathname === "/api/v1/backups" && req.method === "POST") {
        const body = JSON.parse((await readBodyBuf()).toString("utf8") || "{}");
        const kind = body.kind === "show" ? "show" : "config";
        const reqPerm = kind === "show" ? "device.show" : "device.backup";
        if (!perms.has(reqPerm)) return sendFcrJson(403, { detail: `Missing ${reqPerm}` });
        const fleet = allFleetDevices();
        let targets = fleet;
        if (Array.isArray(body.device_names) && body.device_names.length > 0) {
          const wanted = new Set(body.device_names);
          targets = fleet.filter((d) => wanted.has(d.name));
        } else if (Array.isArray(body.device_ids) && body.device_ids.length > 0) {
          const wanted = new Set(body.device_ids);
          targets = fleet.filter((d) => d.target_type !== "manager" && wanted.has(d.id));
        } else if (body.selector) {
          const sel = body.selector;
          targets = fleet.filter((d) => {
            if (sel.sites?.length && !sel.sites.includes(d.site)) return false;
            if (sel.platforms?.length && !sel.platforms.includes(d.platform)) return false;
            return true;
          });
        }
        const runId = crypto.randomUUID();
        const nextJobId = Math.max(50, ...fcrData.backupJobs.map((j) => j.job.id)) + 1;
        const wfId = `backup-${nextJobId}`;
        const startedAt = new Date().toISOString();
        const firstSample = targets.slice(0, 10);
        const jobEntry = {
          job: {
            id: nextJobId,
            kind,
            trigger: "manual",
            status: "ok",
            actor: u.username,
            requested_device_count: targets.length,
            run_id: runId,
            channel: kind === "show" ? "show_commands" : "config_backup",
            started_at: startedAt,
            finished_at: new Date().toISOString(),
          },
          devices: firstSample.map((t, idx) => ({
            id: idx + 1,
            device_id: t.target_type === "manager" ? null : t.id,
            manager_id: t.target_type === "manager" ? t.id : null,
            device_name: t.name,
            platform: t.platform,
            site: t.site,
            status: "stored",
            error_class: null,
            error_message: null,
            started_at: startedAt,
            finished_at: new Date().toISOString(),
            version_id: t.latest_version_id ?? 102,
          })),
        };
        fcrData.backupJobs.unshift(jobEntry);
        fcrData.runs.set(runId, {
          id: runId,
          workflow_id: wfId,
          kind: kind === "show" ? "show_commands" : "config_backup",
          parent_run_id: null,
          fcr_id: null,
          device_id: null,
          device_name: null,
          started_at: startedAt,
          finished_at: new Date().toISOString(),
          status: "ok",
          title: `${kind} backup (${targets.length} devices)`,
          triggered_by: u.username,
          summary: { ok: true, count: targets.length },
          steps: [],
        });
        fcrData.runLines.set(
          runId,
          firstSample.map((t, idx) => ({
            seq: idx + 1,
            step_id: 1,
            logged_at: startedAt,
            text: `${t.name} [${t.platform}] stored`,
          })),
        );
        return sendFcrJson(202, {
          workflow_id: wfId,
          run_id: runId,
          channel: kind === "show" ? "show_commands" : "config_backup",
          kind,
          requested_device_count: targets.length,
        });
      }

      const jobDownloadMatch = pathname.match(/^\/api\/v1\/backups\/([^/]+)\/download$/);
      if (jobDownloadMatch && req.method === "POST") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const ref = jobDownloadMatch[1];
        const zip = buildMockZip([
          { name: "manifest.json", data: JSON.stringify({ job_ref: ref }) },
          { name: "sw-core-01-running.cfg", data: fcrData.configVersions[3].content },
        ]);
        res.writeHead(200, {
          "Content-Type": "application/zip",
          "Content-Disposition": `attachment; filename="backup-${ref}.zip"`,
        });
        res.end(zip);
        return;
      }

      const jobCancelMatch = pathname.match(/^\/api\/v1\/backups\/([^/]+)\/cancel$/);
      if (jobCancelMatch && req.method === "POST") {
        if (!perms.has("device.backup")) return sendFcrJson(403, { detail: "Missing device.backup" });
        return sendFcrJson(200, { status: "cancelled", workflow_id: `backup-${jobCancelMatch[1]}` });
      }

      const jobDetailMatch = pathname.match(/^\/api\/v1\/backups\/([^/]+)$/);
      if (jobDetailMatch && req.method === "GET") {
        if (!perms.has("device.read")) return sendFcrJson(403, { detail: "Missing device.read" });
        const ref = jobDetailMatch[1];
        const hit = fcrData.backupJobs.find(
          (e) => String(e.job.id) === ref || `backup-${e.job.id}` === ref,
        );
        if (!hit) return sendFcrJson(404, { detail: `Backup job ${ref} not found` });
        return sendFcrJson(200, hit);
      }

      const devDiffMatch = pathname.match(/^\/api\/v1\/devices\/(\d+)\/diff$/);
      if (devDiffMatch && req.method === "GET") {
        if (!perms.has("device.read")) {
          return sendFcrJson(403, { detail: "Missing device.read" });
        }
        const deviceId = Number(devDiffMatch[1]);
        const fromId = Number(reqUrl.searchParams.get("from") || "0");
        const toId = Number(reqUrl.searchParams.get("to") || "0");
        const source = reqUrl.searchParams.get("source") || "auto";
        if (source === "versions") {
          const v1 = fcrData.configVersions.find((v) => v.id === fromId);
          const v2 = fcrData.configVersions.find((v) => v.id === toId);
          if (!v1 || !v2) {
            return sendFcrJson(404, { detail: `Versions (${fromId}, ${toId}) not found` });
          }
          const d = computeLinesDiff(v1.content, v2.content, `v${v1.id}`, `v${v2.id}`);
          return sendFcrJson(200, {
            device_id: deviceId,
            from_snapshot: {
              id: v1.id,
              device_id: deviceId,
              kind: v1.kind,
              taken_at: v1.collected_at,
              sha256: v1.raw_sha256,
              size_bytes: v1.size,
            },
            to_snapshot: {
              id: v2.id,
              device_id: deviceId,
              kind: v2.kind,
              taken_at: v2.collected_at,
              sha256: v2.raw_sha256,
              size_bytes: v2.size,
            },
            added_lines: d.added,
            removed_lines: d.removed,
            diff: d.unified,
            from_content: v1.content,
            to_content: v2.content,
            attributions: [],
          });
        }
        const list = fcrData.deviceSnapshots.get(deviceId) || [];
        const s1 = list.find((s) => s.id === fromId);
        const s2 = list.find((s) => s.id === toId);
        if (!s1 || !s2) {
          return sendFcrJson(404, { detail: `Snapshots (${fromId}, ${toId}) not found for device ${deviceId}` });
        }
        if (diffTooLarge) {
          return sendFcrJson(413, {
            detail: `Snapshot ${s2.id} is too large to diff (6291456 bytes exceeds the 5242880 byte limit).`,
          });
        }
        const stripContent = (s) => {
          const { content, ...rest } = s;
          void content;
          return rest;
        };
        const t1Lines = s1.content.split("\n");
        const t2Lines = s2.content.split("\n");
        // Compute simple LCS line diff for fixture snapshots
        const n = t1Lines.length;
        const m = t2Lines.length;
        const dp = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
        for (let i = n - 1; i >= 0; i -= 1) {
          for (let j = m - 1; j >= 0; j -= 1) {
            dp[i][j] = t1Lines[i] === t2Lines[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
          }
        }
        const addedMap = new Map();
        const diffLines = [
          `--- snapshot-${s1.id}`,
          `+++ snapshot-${s2.id}`,
          `@@ -1,${n} +1,${m} @@`,
        ];
        let addedCount = 0;
        let removedCount = 0;
        let i = 0;
        let j = 0;
        while (i < n || j < m) {
          if (i < n && j < m && t1Lines[i] === t2Lines[j]) {
            diffLines.push(` ${t2Lines[j]}`);
            i += 1;
            j += 1;
          } else if (j < m && (i === n || dp[i][j + 1] >= dp[i + 1][j])) {
            addedCount += 1;
            addedMap.set(j + 1, t2Lines[j]);
            diffLines.push(`+${t2Lines[j]}`);
            j += 1;
          } else {
            removedCount += 1;
            diffLines.push(`-${t1Lines[i]}`);
            i += 1;
          }
        }
        const fcrByTok = new Map();
        for (const f of fcrData.fcrSummaries) {
          const num = f.fcr_number || f.jira_key || `FCR-${f.id}`;
          if (f.fcr_number) fcrByTok.set(f.fcr_number.toUpperCase(), { id: f.id, num });
          if (f.jira_key) fcrByTok.set(f.jira_key.toUpperCase(), { id: f.id, num });
        }
        const attributions = [];
        let activeRemark = null;
        let activeObject = null;
        for (let idx = 0; idx < t2Lines.length; idx += 1) {
          const lineNo = idx + 1;
          const line = t2Lines[idx];
          const isAdded = addedMap.has(lineNo);
          let entry = null;
          if (!/^[ \t]/.test(line)) {
            const objMatch = line.match(/^object(?:-group)?\s+\S+\s+(GAI_([A-Za-z0-9_-]+?)_(?:SRC|DST|SVC)(?:_\d+)?)\b/);
            if (objMatch && isAdded && fcrByTok.has(objMatch[2].toUpperCase())) {
              const hit = fcrByTok.get(objMatch[2].toUpperCase());
              activeObject = { ...hit, name: objMatch[1] };
            } else {
              activeObject = null;
            }
          } else if (activeObject && isAdded) {
            entry = {
              line_no: lineNo,
              line_text: line,
              fcr_id: activeObject.id,
              fcr_number: activeObject.num,
              reason: `Member of ${activeObject.name}`,
            };
          }
          const remMatch = line.match(/^\s*access-list\s+(\S+)\s+(?:line\s+\d+\s+)?remark\s+(.+)$/i);
          const ruleMatch = !remMatch && line.match(/^\s*access-list\s+(\S+)\s+/i);
          if (remMatch) {
            const tok = remMatch[2].trim().split(/\s+/)[0].replace(/[:,.]+$/, "").toUpperCase();
            if (isAdded && fcrByTok.has(tok)) {
              const hit = fcrByTok.get(tok);
              activeRemark = { acl: remMatch[1], ...hit };
              entry = {
                line_no: lineNo,
                line_text: line,
                fcr_id: hit.id,
                fcr_number: hit.num,
                reason: `GAI ACL remark in ${remMatch[1]}`,
              };
            } else {
              activeRemark = null;
            }
          } else if (ruleMatch) {
            if (isAdded && activeRemark && activeRemark.acl === ruleMatch[1]) {
              entry = {
                line_no: lineNo,
                line_text: line,
                fcr_id: activeRemark.id,
                fcr_number: activeRemark.num,
                reason: `Below GAI ACL remark in ${ruleMatch[1]}`,
              };
            } else {
              activeRemark = null;
            }
          } else {
            activeRemark = null;
          }
          if (isAdded) {
            const refMatch = line.match(/\b(GAI_([A-Za-z0-9_-]+?)_(?:SRC|DST|SVC)(?:_\d+)?)\b/);
            if (refMatch && fcrByTok.has(refMatch[2].toUpperCase())) {
              const hit = fcrByTok.get(refMatch[2].toUpperCase());
              if (entry && entry.fcr_id === hit.id) {
                entry.reason = `${entry.reason} and object ${refMatch[1]}`;
              } else {
                entry = {
                  line_no: lineNo,
                  line_text: line,
                  fcr_id: hit.id,
                  fcr_number: hit.num,
                  reason: `GAI object ${refMatch[1]}`,
                };
              }
            }
          }
          if (entry) attributions.push(entry);
        }

        return sendFcrJson(200, {
          device_id: deviceId,
          from_snapshot: stripContent(s1),
          to_snapshot: stripContent(s2),
          added_lines: addedCount,
          removed_lines: removedCount,
          diff: diffLines.join("\n"),
          from_content: s1.content,
          to_content: s2.content,
          attributions,
        });
      }

      const devSnapsMatch = pathname.match(/^\/api\/v1\/devices\/(\d+)\/snapshots$/);
      if (devSnapsMatch && req.method === "GET") {
        if (!perms.has("device.read")) {
          return sendFcrJson(403, { detail: "Missing device.read" });
        }
        const deviceId = Number(devSnapsMatch[1]);
        const list = fcrData.deviceSnapshots.get(deviceId);
        if (!list) return sendFcrJson(404, { detail: `Device ${deviceId} not found` });
        return sendFcrJson(
          200,
          list.map(({ content, ...rest }) => {
            void content;
            return rest;
          }),
        );
      }

      const devDetailMatch = pathname.match(/^\/api\/v1\/devices\/(\d+)$/);
      if (devDetailMatch && req.method === "GET") {
        if (!perms.has("device.read")) {
          return sendFcrJson(403, { detail: "Missing device.read" });
        }
        const deviceId = Number(devDetailMatch[1]);
        const targetType = reqUrl.searchParams.get("target_type") || "device";
        const dev = allFleetDevices().find(
          (d) => d.id === deviceId && (targetType === "manager" ? d.target_type === "manager" : d.target_type !== "manager"),
        );
        if (!dev) return sendFcrJson(404, { detail: `Device ${deviceId} not found` });
        const snaps = (fcrData.deviceSnapshots.get(deviceId) || []).map(({ content, ...rest }) => {
          void content;
          return rest;
        });
        const netbox = netboxReachable
          ? fcrData.deviceNetbox.get(deviceId) || { available: false, interfaces: [], prefixes: [], error: null }
          : {
              available: false,
              interfaces: [],
              prefixes: [],
              error: "NetBox not reachable at https://netbox.example.com: ConnectError",
            };
        const lastSync = fcrData.deviceLastSync.get(deviceId) ?? null;
        return sendFcrJson(200, {
          device: dev,
          snapshots: snaps,
          netbox,
          last_netbox_sync: lastSync,
        });
      }

      if (pathname === "/api/v1/search" && req.method === "GET") {
        const q = (reqUrl.searchParams.get("q") || "").trim().toLowerCase();
        const limit = Math.min(50, Math.max(1, Number(reqUrl.searchParams.get("limit") || "25")));
        const hits = [];
        for (const f of fcrData.fcrSummaries) {
          const hay = [f.fcr_number, f.jira_key, f.sd_ticket, f.gcr_number, f.gnoc_cr_number, f.summary, f.requester]
            .filter(Boolean)
            .join(" ")
            .toLowerCase();
          if (hay.includes(q)) {
            hits.push({
              kind: "fcr",
              id: String(f.id),
              title: f.fcr_number || f.jira_key || `FCR-${f.id}`,
              subtitle: f.summary || "",
              source: f.source,
            });
          }
        }
        return sendFcrJson(200, { query: q, hits: hits.slice(0, limit) });
      }
      return sendFcrJson(404, { detail: "Not found" });
    }

    // ---- External Integrations mock endpoints (WP-10 T11) ----
    if (pathname.startsWith("/api/v1/admin/integrations")) {
      const auth = req.headers.authorization || "";
      if (!auth.startsWith("Bearer ")) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ detail: "Not authenticated" }));
        return;
      }
      const token = auth.slice(7);
      const u = accessTokens.get(token);
      if (!u) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ detail: "Invalid token" }));
        return;
      }
      const perms = new Set(u.roles.flatMap((r) => ROLE_PERMISSIONS[r] || []));
      if (!perms.has("admin.integrations_read")) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ detail: "Missing admin.integrations_read" }));
        return;
      }

      const sendJson = (code, data) => {
        res.writeHead(code, { "Content-Type": "application/json" });
        res.end(JSON.stringify(data));
      };

      const buildDetail = () => {
        const j = jiraState;
        let statusCode = "not_configured";
        let statusLabel = "Not configured";
        if (j.configured) {
          const curCheck = j.latestCheck && j.latestCheck.settings_version === j.version ? j.latestCheck : null;
          if (curCheck && curCheck.outcome === "failed") {
            statusCode = "check_failed";
            statusLabel = "Check failed";
          } else if (j.enabled) {
            statusCode = "connected";
            statusLabel = "Connected";
          } else if (curCheck && curCheck.outcome === "passed") {
            statusCode = "disabled";
            statusLabel = "Disabled";
          } else {
            statusCode = "saved_not_checked";
            statusLabel = "Saved, not checked";
          }
        }
        const canEnable = Boolean(
          j.configured &&
            (j.enabled || (j.latestCheck && j.latestCheck.settings_version === j.version && j.latestCheck.outcome === "passed")),
        );
        return {
          provider: "jira_cloud",
          display_name: "Jira Cloud",
          description: "Connect via Atlassian Cloud REST API v3 using a Classic or Scoped API token.",
          capabilities: ["connection_check", "field_discovery"],
          json_schema: {
            type: "object",
            properties: {
              token_type: {
                type: "string",
                enum: ["classic", "scoped"],
                enumLabels: {
                  classic: "Classic API token (calls site URL directly)",
                  scoped: "Scoped API token (uses api.atlassian.com gateway with read scopes)",
                },
                description: "Scoped tokens resolve cloudId via /_edge/tenant_info.",
              },
            },
          },
          secret_fields: ["api_token"],
          standard_fcr_fields: [
            { key: "source", label: "Source addresses", description: "Source IP CIDRs", value_kind: "ip_list", required: true },
            { key: "destination", label: "Destination addresses", description: "Destination IP CIDRs", value_kind: "ip_list", required: true },
            { key: "ports", label: "Ports / services", description: "TCP/UDP ports", value_kind: "port_list", required: true },
          ],
          configured: j.configured,
          version: j.version,
          enabled: j.enabled,
          status: statusCode,
          status_label: statusLabel,
          config: j.config,
          token_set: Boolean(j.tokenSetAt),
          token_set_at: j.tokenSetAt,
          token_set_by: j.tokenSetBy,
          token_expires_on: j.tokenExpiresOn,
          updated_at: j.updatedAt,
          updated_by: j.updatedBy,
          latest_check: j.latestCheck,
          can_enable: canEnable,
          enable_blocked_reason: canEnable ? null : "Run and pass a connection check on the current settings version before enabling.",
        };
      };

      if (pathname === "/api/v1/admin/integrations" && req.method === "GET") {
        const detail = buildDetail();
        return sendJson(200, {
          groups: [
            {
              key: "ticketing",
              title: "Ticketing",
              description: "Service desk systems for Firewall Change Requests.",
              cards: [
                {
                  kind: "ticketing",
                  provider: "jira_cloud",
                  display_name: "Jira Cloud",
                  description: detail.description,
                  status: detail.status,
                  status_label: detail.status_label,
                  enabled: detail.enabled,
                  configurable: true,
                  version: detail.version || null,
                  last_checked_at: detail.latest_check ? detail.latest_check.checked_at : null,
                  token_expires_on: detail.token_expires_on,
                  summary: detail.config.site_url || null,
                },
              ],
            },
            {
              key: "directory",
              title: "Directory / Identity",
              description: "Enterprise directory sync.",
              cards: [
                {
                  kind: "directory",
                  provider: "active_directory",
                  display_name: "Active Directory / LDAP",
                  description: "Group and owner directory enrichment.",
                  status: "disabled",
                  status_label: "Phase 2",
                  enabled: false,
                  configurable: false,
                  read_only_reason: "Scheduled for Phase 2",
                  phase_note: "Coming in Phase 2",
                },
              ],
            },
            {
              key: "notification",
              title: "Notifications",
              description: "Outbound approval and execution alerts.",
              cards: [
                {
                  kind: "notification",
                  provider: "email_teams",
                  display_name: "Email / MS Teams",
                  description: "Notify change owners.",
                  status: "disabled",
                  status_label: "Phase 2",
                  enabled: false,
                  configurable: false,
                  read_only_reason: "Scheduled for Phase 2",
                },
              ],
            },
            {
              key: "security",
              title: "Security / SIEM",
              description: "Audit log forwarding.",
              cards: [
                {
                  kind: "siem",
                  provider: "siem_syslog",
                  display_name: "SIEM Syslog / Webhook",
                  description: "Forward audit logs to SIEM.",
                  status: "disabled",
                  status_label: "Phase 2",
                  enabled: false,
                  configurable: false,
                  read_only_reason: "Scheduled for Phase 2",
                },
              ],
            },
            {
              key: "ipam",
              title: "IPAM / Source of truth",
              description: "Network prefix and segment truth.",
              cards: [
                {
                  kind: "ipam",
                  provider: "netbox",
                  display_name: "NetBox IPAM",
                  description: "Self-hosted NetBox instance synced into GAI.",
                  status: "connected",
                  status_label: "Connected",
                  enabled: true,
                  configurable: false,
                  read_only_reason: "Configured at deploy time via gai.env and gaictl",
                  summary: "Internal NetBox stack",
                },
              ],
            },
          ],
        });
      }

      if (pathname === "/api/v1/admin/integrations/ticketing/jira_cloud" && req.method === "GET") {
        return sendJson(200, buildDetail());
      }

      if (pathname.startsWith("/api/v1/admin/integrations/runs/") && pathname.endsWith("/events") && req.method === "GET") {
        const runId = pathname.slice("/api/v1/admin/integrations/runs/".length, -"/events".length);
        const run = integrationRuns.get(runId);
        if (!run) {
          return sendJson(404, { detail: "Integration run not found" });
        }
        res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
        for (const step of run.steps) {
          res.write(`event: step\ndata: ${JSON.stringify({ kind: "step", step })}\n\n`);
        }
        if (run.previewRows.length > 0) {
          res.write(`event: preview\ndata: ${JSON.stringify({ kind: "preview", rows: run.previewRows })}\n\n`);
        }
        res.write(`event: result\ndata: ${JSON.stringify({ kind: "result", ok: true, outcome: "passed" })}\n\n`);
        res.end();
        return;
      }

      if (!perms.has("admin.integrations_manage")) {
        return sendJson(403, { detail: "Missing permission admin.integrations_manage" });
      }

      let bodyStr = "";
      req.on("data", (c) => {
        bodyStr += c;
      });
      req.on("end", () => {
        const body = bodyStr ? JSON.parse(bodyStr) : {};
        if (pathname === "/api/v1/admin/integrations/ticketing/jira_cloud" && req.method === "PUT") {
          if ((body.api_token || !jiraState.configured || body.site_url !== jiraState.config.site_url) && !u.stepUp) {
            return sendJson(403, { detail: "Step-up MFA confirmation required" });
          }
          if (!String(body.site_url || "").startsWith("https://")) {
            return sendJson(422, { detail: "Jira site URL must use https://" });
          }
          jiraState.configured = true;
          jiraState.version += 1;
          jiraState.enabled = false;
          jiraState.config = {
            site_url: String(body.site_url).trim(),
            token_type: body.token_type || "classic",
            account_email: String(body.account_email || "").trim(),
            project_key: String(body.project_key || "").trim(),
            request_type_id: String(body.request_type_id || "").trim(),
            intake_jql: String(body.intake_jql || "").trim(),
            business_approved_status: String(body.business_approved_status || "").trim(),
            field_mapping: body.field_mapping || {},
          };
          if (body.api_token) {
            jiraState.tokenSetAt = "2026-11-29T12:00:00Z";
            jiraState.tokenSetBy = u.username;
          }
          jiraState.tokenExpiresOn = body.token_expires_on || jiraState.tokenExpiresOn;
          jiraState.updatedAt = "2026-11-29T12:00:00Z";
          jiraState.updatedBy = u.username;
          return sendJson(200, buildDetail());
        }

        if (pathname === "/api/v1/admin/integrations/ticketing/jira_cloud/fields" && req.method === "POST") {
          return sendJson(200, {
            provider: "jira_cloud",
            fields: [
              { id: "customfield_10044", name: "Source IP / CIDR", custom: true, schema_type: "string", compatible_with: { source: true, destination: true, ports: true }, incompatible_reason: {} },
              { id: "customfield_10045", name: "Destination IP / CIDR", custom: true, schema_type: "string", compatible_with: { source: true, destination: true, ports: true }, incompatible_reason: {} },
              { id: "customfield_10046", name: "Ports", custom: true, schema_type: "string", compatible_with: { source: true, destination: true, ports: true }, incompatible_reason: {} },
              { id: "customfield_10042", name: "Change Type", custom: true, schema_type: "option", compatible_with: { source: false, destination: false, ports: false }, incompatible_reason: { source: "Field schema 'option' is not readable as a plain string" } },
            ],
            issue_types: [{ id: "10100", name: "Firewall Change Request", description: "FCR" }],
            statuses: [{ id: "3", name: "Business Approved", category: "indeterminate" }],
          });
        }

        if (pathname === "/api/v1/admin/integrations/ticketing/jira_cloud/check" && req.method === "POST") {
          const runId = `integration-check-${crypto.randomUUID()}`;
          const steps = [
            { id: "connectivity", label: "Connectivity & TLS", status: "pass", summary: "TLS verified" },
            { id: "auth", label: "Sign-in", status: "pass", summary: "Signed in as GAI Service Account" },
            { id: "project", label: "Project", status: "pass", summary: `Project ${jiraState.config.project_key || "SD"} visible` },
            { id: "issue_type", label: "Request / issue type", status: "pass", summary: "Issue type Firewall Change Request present" },
            { id: "fields", label: "Mapped fields", status: "pass", summary: "Mapped fields compatible" },
            { id: "jql", label: "Intake JQL", status: "pass", summary: "JQL syntax parsed cleanly" },
            { id: "sample_preview", label: "Sample ticket preview", status: body.sample_issue_key ? "pass" : "skipped", summary: body.sample_issue_key ? "Preview streamed" : "No sample key provided" },
            { id: "permissions", label: "WP-13 permissions", status: "warn", summary: "ADD_COMMENTS missing (warning only)" },
          ];
          const previewRows = body.sample_issue_key
            ? [{ field_key: "source", jira_field_id: "customfield_10044", present: true, preview_value: "198.51.100.42/32" }]
            : [];
          integrationRuns.set(runId, { steps, previewRows });
          jiraState.latestCheck = {
            settings_version: jiraState.version,
            outcome: "passed",
            steps,
            run_id: runId,
            checked_by: u.username,
            checked_at: "2026-11-29T12:01:00Z",
          };
          return sendJson(202, {
            run_id: runId,
            workflow_id: `script-${runId}`,
            channel: `gai:run:${runId}`,
            settings_version: jiraState.version,
          });
        }

        if (pathname === "/api/v1/admin/integrations/ticketing/jira_cloud/enabled" && req.method === "PUT") {
          if (body.enabled && !u.stepUp) {
            return sendJson(403, { detail: "Step-up MFA confirmation required" });
          }
          if (
            body.enabled &&
            (!jiraState.latestCheck ||
              jiraState.latestCheck.settings_version !== jiraState.version ||
              jiraState.latestCheck.outcome !== "passed")
          ) {
            return sendJson(409, { detail: "Run and pass a connection check first." });
          }
          jiraState.enabled = Boolean(body.enabled);
          return sendJson(200, buildDetail());
        }

        return sendJson(404, { detail: "Not found" });
      });
      return;
    }

    if (distDir) {
      let filePath = path.join(distDir, pathname === "/" ? "index.html" : pathname);
      if (!filePath.startsWith(distDir) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(distDir, "index.html");
      }
      const ext = path.extname(filePath);
      const mime = MIME[ext] || "application/octet-stream";
      const acceptEnc = String(req.headers["accept-encoding"] || "");
      const headers = {
        "Content-Type": mime,
        "Content-Security-Policy": PORTAL_CSP,
        "Cache-Control": filePath.includes(`${path.sep}assets${path.sep}`)
          ? "public, max-age=31536000, immutable"
          : "no-cache",
      };
      if (acceptEnc.includes("gzip") && (ext === ".html" || ext === ".js" || ext === ".css")) {
        const raw = fs.readFileSync(filePath);
        const gz = zlib.gzipSync(raw);
        res.writeHead(200, { ...headers, "Content-Encoding": "gzip" });
        res.end(gz);
      } else {
        res.writeHead(200, headers);
        fs.createReadStream(filePath).pipe(res);
      }
      return;
    }

    res.writeHead(404);
    res.end("Not found");
  });

  return new Promise((resolve) => {
    server.listen(port, "127.0.0.1", () => {
      const addr = server.address();
      baseUrl = `http://127.0.0.1:${addr.port}`;
      if (!portalOrigin) {
        portalOrigin = baseUrl;
      }
      resolve({
        url: baseUrl,
        setUser(u) {
          activeUser = { ttlSeconds: 300, ...u };
        },
        setFcrListOverride(ovr) {
          fcrListOverride = ovr;
        },
        setRunRateLimited(limited) {
          runRateLimited = Boolean(limited);
        },
        setNetboxReachable(reachable) {
          netboxReachable = Boolean(reachable);
        },
        setDiffTooLarge(tooLarge) {
          diffTooLarge = Boolean(tooLarge);
        },
        setBusyDeviceLock(lock) {
          busyDeviceLock = lock;
        },
        setScaleDevices(extraCount) {
          scaleExtraDevices = Math.max(0, Number(extraCount) || 0);
        },
        emitRunLine(runId, text, stepId = 41) {
          const list = fcrData.runLines.get(runId) || [];
          const nextSeq = (list.at(-1)?.seq || 0) + 1;
          const item = {
            seq: nextSeq,
            step_id: stepId,
            logged_at: new Date().toISOString(),
            text,
          };
          list.push(item);
          fcrData.runLines.set(runId, list);
          const clients = activeRunStreams.get(runId);
          if (clients) {
            const frame = `id: ${nextSeq}\nevent: line\ndata: ${JSON.stringify({
              kind: "line",
              seq: nextSeq,
              step_id: stepId,
              logged_at: item.logged_at,
              text,
            })}\n\n`;
            for (const clientRes of clients) {
              clientRes.write(frame);
            }
          }
          return nextSeq;
        },
        dropRunSseConnections(runId) {
          const clients = activeRunStreams.get(runId);
          if (!clients) return;
          for (const clientRes of Array.from(clients)) {
            clients.delete(clientRes);
            if (clientRes.socket && !clientRes.socket.destroyed) {
              clientRes.socket.destroy();
            } else {
              clientRes.end();
            }
          }
        },
        finishRun(runId, status = "ok", summary = { ok: status === "ok" }) {
          const run = fcrData.runs.get(runId);
          if (run) {
            run.status = status;
            run.finished_at = new Date().toISOString();
            run.summary = summary;
            for (const st of run.steps || []) {
              if (st.status === "running" || st.status === "waiting") {
                st.status = status;
                st.finished_at = run.finished_at;
              }
            }
            for (const fcrSummary of fcrData.fcrSummaries) {
              if (fcrSummary.active_run_id === runId) {
                fcrSummary.has_running_run = false;
                fcrSummary.active_run_id = null;
              }
            }
          }
          const list = fcrData.runLines.get(runId) || [];
          const nextSeq = (list.at(-1)?.seq || 0) + 1;
          const clients = activeRunStreams.get(runId);
          if (clients) {
            const frame = `id: ${nextSeq}\nevent: result\ndata: ${JSON.stringify({
              kind: "result",
              status,
              ok: status === "ok" || status === "partial",
              summary,
            })}\n\n`;
            for (const clientRes of Array.from(clients)) {
              clients.delete(clientRes);
              clientRes.write(frame);
              clientRes.end();
            }
          }
        },
        getRunSseRequests(runId) {
          return [...(runSseRequests.get(runId) || [])];
        },
        getMetrics() {
          return { refreshCount, logoutCount };
        },
        resetMetrics() {
          refreshCount = 0;
          logoutCount = 0;
          runRateLimited = false;
          netboxReachable = true;
          diffTooLarge = false;
          busyDeviceLock = null;
          scaleExtraDevices = 0;
          for (const clients of activeRunStreams.values()) {
            for (const clientRes of clients) {
              if (!clientRes.writableEnded) clientRes.end();
            }
          }
          activeRunStreams.clear();
          runSseRequests.clear();
          fcrData = buildFcrMockFixtures();
          resetJiraState();
        },
        close() {
          return new Promise((r) => server.close(() => r()));
        },
      });
    });
  });
}
