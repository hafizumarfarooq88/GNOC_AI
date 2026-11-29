import path from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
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

test("admin configures Jira Cloud, runs live SSE check, enables connection, and passes axe + CSP", async ({ page }) => {
  const cspViolations: string[] = [];
  page.on("pageerror", (err) => cspViolations.push(`pageerror:${err.message}`));

  mockServer.setUser({
    username: "admin.portal",
    subject: "sub-admin",
    email: "admin.portal@example.com",
    roles: ["gai-admin"],
  });

  await page.goto(mockServer.url);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("button", { name: /admin\.portal/i })).toBeVisible();

  await page.getByRole("button", { name: /^System$/i }).click();
  await page.getByRole("menuitem", { name: /Admin/i }).click();
  await expect(page.getByRole("heading", { name: "External Integrations" })).toBeVisible();

  // Verify all 5 groups and only Jira Cloud under Ticketing.
  for (const heading of [
    "Ticketing",
    "Directory / Identity",
    "Notifications",
    "Security / SIEM",
    "IPAM / Source of truth",
  ]) {
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
  }
  await expect(page.getByText("Jira Cloud")).toBeVisible();

  await page.getByRole("button", { name: "Configure" }).click();
  await expect(page.getByRole("heading", { name: "Jira Cloud" })).toBeVisible();

  // Enable switch must be disabled before a passing check.
  const enableSwitch = page.getByRole("switch", { name: /enable jira cloud/i });
  await expect(enableSwitch).toBeDisabled();

  // Light and dark axe checks on setup page.
  await assertNoSeriousAxeViolations(page, "jira-setup light");
  await page.getByRole("button", { name: /switch to dark mode/i }).click();
  await expect(page.locator("html")).toHaveClass(/dark/);
  await assertNoSeriousAxeViolations(page, "jira-setup dark");
  await page.getByRole("button", { name: /switch to light mode/i }).click();

  await page.getByLabel("Jira Cloud site URL").fill("https://example.atlassian.net");
  await page.getByLabel("Atlassian account email").fill("gai-bot@example.com");
  await page.getByLabel("Jira API token").fill("synthetic-e2e-token-999");
  await page.getByLabel("Project key").fill("SD");
  await page.getByLabel("Intake JQL").fill('project = SD AND status = "Business Approved"');

  // Trigger step-up MFA dialog, confirm with Keycloak step-up, then save.
  await page.getByRole("button", { name: /save settings/i }).click();
  await expect(page.getByText(/Step-up MFA confirmation required/i)).toBeVisible();
  await page.getByRole("button", { name: /confirm with mfa/i }).click();
  await expect(page.getByLabel("Jira Cloud site URL")).toBeVisible();

  await page.getByLabel("Jira Cloud site URL").fill("https://example.atlassian.net");
  await page.getByLabel("Atlassian account email").fill("gai-bot@example.com");
  await page.getByLabel("Jira API token").fill("synthetic-e2e-token-999");
  await page.getByLabel("Project key").fill("SD");
  await page.getByLabel("Intake JQL").fill('project = SD AND status = "Business Approved"');
  await page.getByRole("button", { name: /save settings/i }).click();

  await expect(page.getByText(/Saved settings v1/i)).toBeVisible();
  await expect(page.getByText(/API token: Set/i)).toBeVisible();
  await expect(page.locator("body")).not.toContainText("synthetic-e2e-token-999");

  // Refresh fields and verify discovered Jira pickers appear.
  await page.getByRole("button", { name: /refresh fields/i }).click();
  await expect(page.getByText(/Discovered 4 Jira fields/i)).toBeVisible();

  // Optional sample key triggers transient SSE preview + all 8 steps.
  await page.getByLabel(/Sample ticket key/i).fill("SD-42");
  await page.getByRole("button", { name: /run check/i }).click();
  await expect(page.getByText(/Signed in as GAI Service Account/i)).toBeVisible();
  await expect(page.getByText("198.51.100.42/32")).toBeVisible();

  // Now enable the connection cleanly.
  await expect(enableSwitch).toBeEnabled();
  await enableSwitch.click();
  await expect(page.getByText(/Ticketing integration enabled/i)).toBeVisible();
  expect(cspViolations).toEqual([]);
});

test("auditor sees read-only External Integrations without credential write controls", async ({ page }) => {
  mockServer.setUser({
    username: "auditor.user",
    subject: "sub-aud",
    email: "auditor@example.com",
    roles: ["gai-auditor"],
  });

  await page.goto(mockServer.url);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await page.getByRole("button", { name: /^System$/i }).click();
  await page.getByRole("menuitem", { name: /Admin/i }).click();

  await expect(page.getByText(/Read-only Auditor view/i)).toBeVisible();
  await page.getByRole("button", { name: "View settings" }).click();
  await expect(page.getByRole("button", { name: /save settings/i })).toBeDisabled();
  await expect(page.getByRole("button", { name: /run check/i })).toBeDisabled();
});
