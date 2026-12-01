import fs from "node:fs";
import path from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { startMockOidcApiServer, type MockOidcServerHandle } from "./fixtures/mock-oidc-api.mjs";

const DIST_DIR = path.resolve(process.cwd(), "dist");
const SNAPSHOTS_ROOT = path.resolve(process.cwd(), "..", "tests", "fixtures", "asa", "snapshots");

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

function attachCspAndConsoleGuards(page: Page, bucket: string[]) {
  page.on("pageerror", (err) => bucket.push(`pageerror:${err.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error" || /content security policy|csp/i.test(msg.text())) {
      bucket.push(`console.${msg.type()}:${msg.text()}`);
    }
  });
}

async function assertNoSeriousAxeViolations(page: Page, label: string) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  const seriousOrCritical = results.violations.filter(
    (v) => v.impact === "serious" || v.impact === "critical",
  );
  expect(
    seriousOrCritical,
    `axe-core violations on ${label}: ${JSON.stringify(seriousOrCritical, null, 2)}`,
  ).toEqual([]);
}

async function signInAsEngineer(page: Page) {
  mockServer.setUser({
    username: "alice.engineer",
    subject: "u-eng",
    email: "alice@example.com",
    roles: ["gai-engineer"],
  });
  await page.goto(mockServer.url);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("button", { name: /alice\.engineer/i })).toBeVisible();
}

test("Firewall page, NetBox interfaces/DMZs, time machine diff with FCR links, NetBox-down, lazy Monaco, axe at 1280px & 768px", async ({
  page,
}) => {
  const consoleIssues: string[] = [];
  const requestedUrls: string[] = [];
  attachCspAndConsoleGuards(page, consoleIssues);
  page.on("request", (req) => requestedUrls.push(req.url()));

  await page.setViewportSize({ width: 1280, height: 800 });
  await signInAsEngineer(page);

  // Navigate to FCR queue and follow firewall link -> /firewalls/1
  await page.getByRole("button", { name: /^Changes$/i }).click();
  await page.getByRole("menuitem", { name: /^FCRs/i }).click();
  await expect(page.getByRole("heading", { name: "Firewall Change Requests" })).toBeVisible();

  // Monaco must NOT be in the initial bundle / queue page
  expect(requestedUrls.some((u) => /monaco|editor\.worker/i.test(u))).toBe(false);

  const queueFwLink = page.getByTestId("fcr-ag-grid").getByRole("link", { name: "host-443.example.com" }).first();
  await expect(queueFwLink).toBeVisible();
  await queueFwLink.click();

  await expect(page.getByRole("heading", { name: "host-443.example.com" })).toBeVisible();

  // Header fields + NetBox IPAM classes & evidence + unclassified fallback + last sync + disabled Sync now
  await expect(page.getByText("Server segment (DMZ)").first()).toBeVisible();
  await expect(page.getByText("strong: 4 host(s) in ARP")).toBeVisible();
  await expect(page.getByText("not classified").first()).toBeVisible();
  await expect(page.getByText(/read host-443\.example\.com: 4 interface\(s\)/i)).toBeVisible();
  const syncBtn = page.getByRole("button", { name: /Sync now/i });
  await expect(syncBtn).toBeDisabled();
  await expect(page.getByText(/available in a later update/i)).toBeVisible();

  // Time Machine diff between fixture before/after snapshots
  const beforeLines = fs.readFileSync(path.join(SNAPSHOTS_ROOT, "host-443-before.cfg"), "utf8").split("\n");
  const afterLines = fs.readFileSync(path.join(SNAPSHOTS_ROOT, "host-443-after.cfg"), "utf8").split("\n");
  expect(afterLines.length - beforeLines.length).toBe(6);

  await expect(page.getByTestId("time-machine-diff-counts")).toContainText("+6 added");
  await expect(page.getByTestId("time-machine-diff-counts")).toContainText("-0 removed");

  // Lazy-loaded Monaco diff editor mounted with zero CSP issues
  await expect(page.locator(".monaco-diff-editor")).toBeVisible();
  expect(requestedUrls.some((u) => /monaco|editor\.worker/i.test(u))).toBe(true);

  const changedBox = page.getByTestId("time-machine-changed-lines");
  await expect(changedBox).toContainText("object-group network GAI_01234_SRC");
  await expect(changedBox).toContainText("access-list ACL_4cc7ce remark 01234 Telemetry TCP access in DC1 lab");
  await expect(changedBox).toContainText(
    "access-list ACL_4cc7ce extended permit tcp object-group GAI_01234_SRC host 10.64.216.241 eq 3100",
  );
  await expect(changedBox).toContainText(
    "access-list ACL_b5e743 extended permit tcp host 10.64.222.50 host 10.64.216.50 eq 8443",
  );

  // Swap from/to shows 0 added, 6 removed and zero GAI FCR attribution links
  await page.getByRole("button", { name: /Swap from\/to/i }).click();
  await expect(page.getByTestId("time-machine-diff-counts")).toContainText("+0 added");
  await expect(page.getByTestId("time-machine-diff-counts")).toContainText("-6 removed");
  await expect(changedBox.getByRole("link")).toHaveCount(0);

  // Swap back and follow the GAI FCR attribution link to /changes/2
  await page.getByRole("button", { name: /Swap from\/to/i }).click();
  await expect(page.getByTestId("time-machine-diff-counts")).toContainText("+6 added");
  const fcrLink = changedBox.getByRole("link", { name: /FCR 01234/i }).first();
  await expect(fcrLink).toHaveAttribute("href", "/changes/2");

  // Light, dark, and 768px tablet axe checks on firewall page
  await assertNoSeriousAxeViolations(page, "firewall-detail 1280 light");
  await page.getByRole("button", { name: /switch to dark mode/i }).click();
  await assertNoSeriousAxeViolations(page, "firewall-detail 1280 dark");
  await page.getByRole("button", { name: /switch to light mode/i }).click();

  await page.setViewportSize({ width: 768, height: 1024 });
  await assertNoSeriousAxeViolations(page, "firewall-detail 768 tablet");

  // NetBox unreachable shows plain-word message while keeping the rest of the page visible
  await page.setViewportSize({ width: 1280, height: 800 });
  mockServer.setNetboxReachable(false);
  await page.getByRole("button", { name: /^Refresh$/i }).click();
  await expect(page.getByText(/NetBox not reachable/i)).toBeVisible();
  await expect(page.getByTestId("time-machine-diff-counts")).toContainText("+6 added");

  // Follow attribution link to FCR page and verify FCR page firewall link back
  await page.getByTestId("time-machine-changed-lines").getByRole("link", { name: /FCR 01234/i }).first().click();
  await expect(page.getByRole("heading", { name: /FCR 01234/i })).toBeVisible();
  await expect(page.getByRole("link", { name: "host-443.example.com" }).first()).toHaveAttribute(
    "href",
    "/firewalls/1",
  );

  // Also test /firewalls list route
  await page.getByRole("button", { name: /^Devices$/i }).click();
  await page.getByRole("menuitem", { name: /^Firewalls$/i }).click();
  await expect(page.getByRole("heading", { name: "Firewalls" })).toBeVisible();
  await assertNoSeriousAxeViolations(page, "firewall-list 1280 light");

  expect(consoleIssues).toEqual([]);
});
