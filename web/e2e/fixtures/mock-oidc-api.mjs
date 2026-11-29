import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import zlib from "node:zlib";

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
  "gai-admin": [
    "portal.read",
    "fcr.read",
    "schedule.read",
    "device.read",
    "ipam.read",
    "audit.read",
    "admin.users_manage",
    "admin.roles_manage",
    "admin.settings_read",
    "admin.settings_manage",
    "admin.integrations_read",
    "admin.integrations_manage",
    "admin.kill_switch",
  ],
};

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

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", baseUrl);
    const pathname = reqUrl.pathname;

    // CORS headers matching Audit F8 (no Access-Control-Allow-Credentials: true).
    const origin = req.headers.origin;
    if (origin) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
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
      if (!redirectUri || !state || !challenge || method !== "S256") {
        res.writeHead(400, { "Content-Type": "text/plain" });
        res.end("Missing PKCE S256 parameters");
        return;
      }
      ssoActive = true;
      const code = crypto.randomBytes(16).toString("hex");
      authCodes.set(code, { challenge, user: { ...activeUser } });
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
          acr: "loa-1",
          step_up_valid: false,
        }),
      );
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
        getMetrics() {
          return { refreshCount, logoutCount };
        },
        resetMetrics() {
          refreshCount = 0;
          logoutCount = 0;
        },
        close() {
          return new Promise((r) => server.close(() => r()));
        },
      });
    });
  });
}
