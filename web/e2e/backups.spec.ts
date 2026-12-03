import path from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { assertNoSeriousAxeViolations } from "./fixtures/axe";
import { startMockOidcApiServer, type MockOidcServerHandle } from "./fixtures/mock-oidc-api.mjs";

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

function attachConsoleGuards(page: Page, bucket: string[]) {
  page.on("pageerror", (err) => bucket.push(`pageerror:${err.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error" || /content security policy|csp/i.test(msg.text())) {
      bucket.push(`console.${msg.type()}:${msg.text()}`);
    }
  });
}

async function signInAs(page: Page, username: string, role: string) {
  mockServer.setUser({
    username,
    subject: `sub-${role}`,
    email: `${username}@example.com`,
    roles: [role],
  });
  await page.goto(mockServer.url);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("button", { name: new RegExp(username, "i") })).toBeVisible();
}

test("filter -> select all -> back up selected -> progress -> compare versions -> download ZIP", async ({
  page,
}) => {
  const consoleIssues: string[] = [];
  attachConsoleGuards(page, consoleIssues);
  await page.setViewportSize({ width: 1280, height: 800 });
  await signInAs(page, "alice.engineer", "gai-engineer");

  await page.getByRole("button", { name: /^Devices$/i }).click();
  await page.getByRole("menuitem", { name: /^All devices$/i }).click();
  await expect(page).toHaveURL(/\/devices$/);
  await expect(page.getByText(/7 devices/i)).toBeVisible();

  // Filter by NX-OS platform -> Select all matching -> Back up selected -> SSE panel
  await page.getByLabel("Filter by platform").selectOption("nxos");
  await expect(page.getByText(/Showing 2 matching/i)).toBeVisible();
  await page.getByRole("button", { name: /Select all matching/i }).click();
  await expect(page.getByText(/2 selected/i)).toBeVisible();

  // Download latest ZIP
  const [zipDownload] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: /Download latest ZIP/i }).click(),
  ]);
  expect(zipDownload.suggestedFilename()).toContain(".zip");

  await page.getByRole("button", { name: /Back up selected/i }).click();
  const jobPanel = page.getByTestId("backup-job-panel");
  await expect(jobPanel).toBeVisible();
  await expect(jobPanel.getByRole("cell", { name: "sw-core-01.example.com" })).toBeVisible();

  // Navigate to sw-core-01 device detail -> version timeline -> compare -> ignore masked values -> show outputs
  await page.getByRole("link", { name: "sw-core-01.example.com" }).first().click();
  await expect(page).toHaveURL(/\/devices\/3$/);
  await expect(page.getByText(/30-day backup timeline/i).first()).toBeVisible();
  await expect(page.getByTestId("monaco-diff-viewer").first()).toBeVisible();

  await page.getByRole("button", { name: /^Inline$/i }).click();
  await page.getByLabel(/Ignore masked values/i).check();
  await expect(page.getByText(/Ignoring masked hash-only lines/i)).toBeVisible();

  await page.getByLabel("Filter diff by section").selectOption("interface Vlan200");
  await page.getByRole("tab", { name: /Show outputs/i }).click();
  await expect(page.getByText(/Cisco NX-OS Software/i)).toBeVisible();

  await assertNoSeriousAxeViolations(page, "device-detail backups 1280 light");
  await page.getByRole("button", { name: /switch to dark mode/i }).click();
  await assertNoSeriousAxeViolations(page, "device-detail backups 1280 dark");
  await page.getByRole("button", { name: /switch to light mode/i }).click();

  expect(consoleIssues).toEqual([]);
});

test("5,000-device grid virtualises smoothly and selects all matching rows", async ({
  page,
}) => {
  test.setTimeout(60_000);
  const consoleIssues: string[] = [];
  attachConsoleGuards(page, consoleIssues);
  await page.setViewportSize({ width: 1280, height: 800 });

  mockServer.setScaleDevices(4993);
  await signInAs(page, "sam.senior", "gai-senior");
  await page.getByRole("button", { name: /^Devices$/i }).click();
  await page.getByRole("menuitem", { name: /^All devices$/i }).click();
  await expect(page).toHaveURL(/\/devices$/);
  await expect(page.getByText(/5,000 devices/i)).toBeVisible();
  const scrollTarget = page.locator(".ag-body-vertical-scroll-viewport, .ag-body-viewport").first();
  await expect(scrollTarget).toBeVisible();
  await scrollTarget.evaluate((el) => {
    el.scrollTop = 25000;
  });
  await page.getByRole("button", { name: /Select all matching/i }).click();
  await expect(page.getByText(/5,000 selected/i)).toBeVisible();

  // Keyboard Tab reaches bulk action buttons cleanly
  await page.getByRole("button", { name: /Select all matching/i }).focus();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("button", { name: /Clear \(5,000\)/i })).toBeFocused();

  expect(consoleIssues).toEqual([]);
});

test("cross-device compare, schedules, command sets live validation, and drift resolution", async ({
  page,
}) => {
  test.setTimeout(60_000);
  const consoleIssues: string[] = [];
  attachConsoleGuards(page, consoleIssues);
  await page.setViewportSize({ width: 1280, height: 800 });
  await signInAs(page, "sam.senior", "gai-senior");

  await page.getByRole("button", { name: /^Devices$/i }).click();
  await page.getByRole("menuitem", { name: /^All devices$/i }).click();

  // 1. Cross-device compare with section
  await page.getByRole("link", { name: /^Compare$/i }).click();
  await expect(page).toHaveURL(/\/devices\/compare$/);
  await page.getByLabel(/Left device/i).selectOption("sw-core-01.example.com");
  await page.getByLabel(/Right device/i).selectOption("sw-core-02.example.com");
  await page.getByLabel(/Section filter/i).fill("interface Vlan200");
  await expect(page.getByTestId("monaco-diff-viewer")).toBeVisible();
  await assertNoSeriousAxeViolations(page, "compare devices 1280 light");

  // 2. Schedules tab with selector live device count
  await page.getByRole("link", { name: /^Schedules$/i }).click();
  await expect(page).toHaveURL(/\/devices\/schedules$/);
  await expect(page.getByText("nightly-dc1-switches")).toBeVisible();
  await page.getByRole("button", { name: /New schedule/i }).click();
  await page.getByLabel("Filter site").selectOption("DC1");
  await expect(page.getByText(/matching devices/i)).toBeVisible();
  await page.getByRole("button", { name: /^Cancel$/i }).click();

  // 3. Command sets tab with live allowlist validation
  await page.getByRole("link", { name: /^Command sets$/i }).click();
  await expect(page).toHaveURL(/\/devices\/command-sets$/);
  await page.getByRole("button", { name: /New command set/i }).click();
  await page.getByLabel(/Command set name/i).fill("bgp-checks");
  await page.getByLabel(/Commands \(one per line\)/i).fill("show version\nconfigure terminal");
  await expect(page.getByText(/Only read-only show commands are allowed/i)).toBeVisible();
  await expect(page.getByRole("button", { name: /Save command set/i })).toBeDisabled();
  await page.getByLabel(/Commands \(one per line\)/i).fill("show ip bgp summary");
  await expect(page.getByRole("button", { name: /Save command set/i })).toBeEnabled();
  await page.getByRole("button", { name: /Save command set/i }).click();
  await expect(page.getByText("bgp-checks")).toBeVisible();

  // 4. Reports & drift resolution
  await page.getByRole("link", { name: /Reports & Drift/i }).click();
  await expect(page).toHaveURL(/\/devices\/reports$/);
  await expect(page.getByText("sw-core-01.example.com").first()).toBeVisible();
  await page.getByRole("button", { name: /Resolve drift/i }).click();
  await page.getByLabel(/Resolution type/i).selectOption("expected");
  await expect(page.getByRole("button", { name: /Confirm resolution/i })).toBeDisabled();
  await page.getByLabel(/Reason/i).fill("Planned VLAN description standardization");
  await page.getByRole("button", { name: /Confirm resolution/i }).click();
  await expect(page.getByText(/Resolved by sam\.senior/i)).toBeVisible();
  await assertNoSeriousAxeViolations(page, "reports and drift 1280 light");

  expect(consoleIssues).toEqual([]);
});

test("read-only auditor sees permission explanations instead of backup/show/resolve buttons", async ({
  page,
}) => {
  const consoleIssues: string[] = [];
  attachConsoleGuards(page, consoleIssues);
  await page.setViewportSize({ width: 1280, height: 800 });
  await signInAs(page, "olivia.auditor", "gai-auditor");

  await page.getByRole("button", { name: /^Devices$/i }).click();
  await page.getByRole("menuitem", { name: /^All devices$/i }).click();
  await expect(page.getByText(/Running backups needs device\.backup/i)).toBeVisible();
  await expect(page.getByRole("button", { name: /Back up selected/i })).toHaveCount(0);
  await page.setViewportSize({ width: 768, height: 1024 });
  await assertNoSeriousAxeViolations(page, "devices auditor 768 tablet");

  await page.getByRole("link", { name: /Reports & Drift/i }).click();
  await expect(page.getByText(/Resolving drift requires fcr\.review/i)).toBeVisible();
  await expect(page.getByRole("button", { name: /Resolve drift/i })).toHaveCount(0);

  expect(consoleIssues).toEqual([]);
});
