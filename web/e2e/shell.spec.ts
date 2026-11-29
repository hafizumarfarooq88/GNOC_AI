import path from "node:path";
import { expect, test } from "@playwright/test";
import {
  portalCspFromCaddyfile,
  startMockOidcApiServer,
  type MockOidcServerHandle,
} from "./fixtures/mock-oidc-api.mjs";

const DIST_DIR = path.resolve(process.cwd(), "dist");

let mockServer: MockOidcServerHandle;

test.beforeAll(async () => {
  mockServer = await startMockOidcApiServer({ distDir: DIST_DIR });
});

test.afterAll(async () => {
  await mockServer.close();
});

test.beforeEach(() => {
  mockServer.resetMetrics();
});

test("signs in via OIDC PKCE and hydrates /api/v1/me without storing tokens in localStorage", async ({ page }) => {
  mockServer.setUser({
    username: "alice.engineer",
    subject: "u-eng",
    email: "alice@example.com",
    roles: ["gai-engineer"],
  });

  await page.goto(mockServer.url);
  await expect(page.getByRole("button", { name: /sign in with keycloak/i })).toBeVisible();
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();

  await expect(page.getByRole("button", { name: /alice\.engineer/i })).toBeVisible();
  await expect(page.getByText("Engineer", { exact: true })).toBeVisible();
  await expect(page.getByText("LAB", { exact: true })).toBeVisible();

  const localStorageKeys = await page.evaluate(() => Object.keys(window.localStorage));
  expect(localStorageKeys.filter((k) => k !== "gai-theme")).toEqual([]);
});

test("silently refreshes expiring access token via refresh_token grant", async ({ page }) => {
  // Set token lifetime to 62s so oidc-client-ts (expiring window 60s) immediately refreshes silently.
  mockServer.setUser({
    username: "alice.engineer",
    subject: "u-eng",
    email: "alice@example.com",
    roles: ["gai-engineer"],
    ttlSeconds: 62,
  });

  await page.goto(mockServer.url);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("button", { name: /alice\.engineer/i })).toBeVisible();

  await expect.poll(() => mockServer.getMetrics().refreshCount, { timeout: 10_000 }).toBeGreaterThanOrEqual(1);
});

test("signs out through Keycloak end_session_endpoint and clears session", async ({ page }) => {
  mockServer.setUser({
    username: "alice.engineer",
    subject: "u-eng",
    email: "alice@example.com",
    roles: ["gai-engineer"],
  });

  await page.goto(mockServer.url);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("button", { name: /alice\.engineer/i })).toBeVisible();

  await page.getByRole("button", { name: /alice\.engineer/i }).click();
  await page.getByRole("menuitem", { name: /sign out/i }).click();

  await expect(page.getByRole("button", { name: /sign in with keycloak/i })).toBeVisible();
  expect(mockServer.getMetrics().logoutCount).toBe(1);
});

test("shows exact role-based navigation across all seven GAI roles", async ({ page }) => {
  const cases = [
    { role: "gai-engineer", pill: "Engineer", hasQueue: true, hasSystem: false },
    { role: "gai-senior", pill: "Senior", hasQueue: true, hasSystem: false },
    { role: "gai-principal", pill: "Principal", hasQueue: true, hasSystem: false },
    { role: "gai-hod", pill: "HOD", hasQueue: true, hasSystem: false },
    { role: "gai-change-manager", pill: "Change manager", hasQueue: false, hasSystem: false },
    { role: "gai-auditor", pill: "Auditor", hasQueue: false, hasSystem: true },
    { role: "gai-admin", pill: "Admin", hasQueue: false, hasSystem: true },
  ];

  for (const c of cases) {
    mockServer.setUser({
      username: `user.${c.role}`,
      subject: `sub-${c.role}`,
      email: `${c.role}@example.com`,
      roles: [c.role],
    });
    await page.goto(mockServer.url);
    const signInBtn = page.getByRole("button", { name: /sign in with keycloak/i });
    if (await signInBtn.isVisible()) {
      await signInBtn.click();
    }
    await expect(page.getByText(c.pill, { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Home$/i })).toBeVisible();
    if (c.hasQueue) {
      await expect(page.getByRole("button", { name: /My queue/i })).toBeVisible();
    } else {
      await expect(page.getByRole("button", { name: /My queue/i })).toHaveCount(0);
    }
    if (c.hasSystem) {
      await expect(page.getByRole("button", { name: /^System$/i })).toBeVisible();
    } else {
      await expect(page.getByRole("button", { name: /^System$/i })).toHaveCount(0);
    }
  }
});

test("renders 403 Forbidden page for ungrouped user and unauthorized routes", async ({ page }) => {
  mockServer.setUser({
    username: "ungrouped.user",
    subject: "sub-none",
    email: "none@example.com",
    roles: [],
  });
  await page.goto(mockServer.url);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("heading", { name: /403/i })).toBeVisible();
  await expect(page.locator("#main-content").getByText(/ungrouped\.user/)).toBeVisible();

  // Engineer hitting /system/admin directly gets 403 Forbidden page.
  mockServer.setUser({
    username: "alice.engineer",
    subject: "sub-eng",
    email: "alice@example.com",
    roles: ["gai-engineer"],
  });
  await page.goto(`${mockServer.url}/system/admin`);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("heading", { name: /403/i })).toBeVisible();
});

test("supports dark mode toggle, Ctrl+K command palette, ? shortcuts, About page, and 768px tablet Sheet navigation", async ({ page }) => {
  mockServer.setUser({
    username: "alice.admin",
    subject: "sub-admin",
    email: "admin@example.com",
    roles: ["gai-admin"],
  });

  await page.goto(mockServer.url);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("button", { name: /alice\.admin/i })).toBeVisible();

  // Dark mode toggle persists on html.dark
  await page.getByRole("button", { name: /switch to dark mode/i }).click();
  await expect(page.locator("html")).toHaveClass(/dark/);

  // Ctrl+K command palette navigates to About page
  await page.keyboard.press("Control+k");
  await expect(page.getByPlaceholder(/type a command or page/i)).toBeVisible();
  await page.getByRole("option", { name: /about/i }).click();
  await expect(page.getByRole("heading", { name: /about gai portal/i })).toBeVisible();
  await expect(page.getByText("0.1.0-e2e")).toBeVisible();

  // ? keyboard shortcut help dialog
  await page.keyboard.press("Shift+?");
  await expect(page.getByRole("dialog", { name: /keyboard shortcuts/i })).toBeVisible();
  await page.keyboard.press("Escape");

  // Tablet width (< 1024px) collapses top menus into a Sheet
  await page.setViewportSize({ width: 768, height: 900 });
  const menuBtn = page.getByRole("button", { name: /open navigation menu/i });
  await expect(menuBtn).toBeVisible();
  await menuBtn.click();
  await expect(page.getByRole("dialog", { name: /navigation/i })).toBeVisible();
});

test("runs under the production Caddy CSP with no violations (sign-in, dialogs, sheet)", async ({ page }) => {
  expect(portalCspFromCaddyfile()).toMatch(/script-src 'self';/);
  const violations: string[] = [];
  page.on("console", (msg) => {
    if (/content security policy/i.test(msg.text())) violations.push(msg.text());
  });
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) => {
      console.error(`Content Security Policy violation: ${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  mockServer.setUser({
    username: "alice.admin",
    subject: "sub-admin",
    email: "admin@example.com",
    roles: ["gai-admin"],
  });

  const resp = await page.goto(mockServer.url);
  expect(resp?.headers()["content-security-policy"]).toContain("script-src 'self'");
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("button", { name: /alice\.admin/i })).toBeVisible();
  await page.keyboard.press("Control+k");
  await expect(page.getByPlaceholder(/type a command or page/i)).toBeVisible();
  await page.keyboard.press("Escape");
  await page.keyboard.press("Shift+?");
  await expect(page.getByRole("dialog", { name: /keyboard shortcuts/i })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.setViewportSize({ width: 768, height: 900 });
  await page.getByRole("button", { name: /open navigation menu/i }).click();
  await expect(page.getByRole("dialog", { name: /navigation/i })).toBeVisible();

  expect(violations).toEqual([]);
});
