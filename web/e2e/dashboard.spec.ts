import path from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { startMockOidcApiServer, type MockOidcServerHandle } from "./fixtures/mock-oidc-api.mjs";
import { assertNoSeriousAxeViolations } from "./fixtures/axe";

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

function attachCspAndConsoleGuards(page: Page, bucket: string[]) {
  page.on("pageerror", (err) => bucket.push(`pageerror:${err.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error" || /content security policy|csp/i.test(msg.text())) {
      bucket.push(`console.${msg.type()}:${msg.text()}`);
    }
  });
}

async function signInAsEngineer(page: Page) {
  mockServer.setUser({
    username: "alice.engineer",
    subject: "sub-eng",
    email: "alice@example.com",
    roles: ["gai-engineer"],
  });
  await page.goto(mockServer.url);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByText("GNOC Firewall Change Portal")).toBeVisible();
}

test("home dashboard shows KPI tiles, recent activity, my FCRs, filtered links, and passes axe at 1280px & 768px", async ({
  page,
}) => {
  const consoleIssues: string[] = [];
  attachCspAndConsoleGuards(page, consoleIssues);

  await page.setViewportSize({ width: 1280, height: 800 });
  await signInAsEngineer(page);

  await expect(page.getByTestId("tile-fcrs-week")).toBeVisible();
  await expect(page.getByTestId("tile-already-allowed")).toBeVisible();
  await expect(page.getByTestId("tile-median-plan")).toBeVisible();
  await expect(page.getByTestId("tile-failed-runs")).toBeVisible();
  await expect(page.getByTestId("tile-next-sync")).toBeVisible();

  await expect(page.getByRole("heading", { name: /Recent Activity/i })).toBeVisible();
  await expect(page.getByRole("heading", { name: /My FCRs/i })).toBeVisible();

  // Axe WCAG 2.2 AA clean at 1280px light & dark
  await assertNoSeriousAxeViolations(page, "dashboard 1280 light");
  await page.getByRole("button", { name: /switch to dark mode/i }).click();
  await assertNoSeriousAxeViolations(page, "dashboard 1280 dark");
  await page.getByRole("button", { name: /switch to light mode/i }).click();

  // Axe clean at 768px tablet
  await page.setViewportSize({ width: 768, height: 1024 });
  await assertNoSeriousAxeViolations(page, "dashboard 768 tablet");
  await page.setViewportSize({ width: 1280, height: 800 });

  // Tile link: failed runs -> /runs?status=failed with Failed pre-selected
  await page.getByRole("link", { name: /Runs failed \(24 h\)/i }).click();
  await expect(page).toHaveURL(/\/runs\?status=failed/);
  await expect(page.getByLabel(/Filter runs by status/i)).toHaveValue("failed");

  // Back home, click open now -> /changes?open=true
  await page.getByRole("button", { name: /^Home$/i }).click();
  await expect(page.getByTestId("tile-fcrs-week")).toBeVisible();
  await page.getByRole("link", { name: /open now/i }).click();
  await expect(page).toHaveURL(/\/changes\?open=true/);
  await expect(page.getByRole("heading", { name: "Firewall Change Requests" })).toBeVisible();

  // Back home, click Next NetBox sync -> /firewalls
  await page.getByRole("button", { name: /^Home$/i }).click();
  await expect(page.getByTestId("tile-next-sync")).toBeVisible();
  await page.getByRole("link", { name: /Next NetBox sync/i }).click();
  await expect(page).toHaveURL(/\/firewalls/);
  await expect(page.getByRole("heading", { name: "Firewalls" })).toBeVisible();

  expect(consoleIssues).toEqual([]);
});
