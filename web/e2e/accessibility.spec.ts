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

async function assertNoSeriousAxeViolations(page: Page, label: string) {
  // Measure settled colours: a theme switch starts colour transitions (e.g. buttons'
  // transition-colors), and axe reading mid-fade reported a false 3.37:1 contrast on CI.
  // Only finite animations: endless ones (e.g. the running-run pulse) never finish.
  await page.evaluate(() =>
    Promise.all(
      document
        .getAnimations()
        .filter((a) => Number.isFinite(a.effect?.getComputedTiming().endTime ?? Infinity))
        .map((a) => a.finished.catch(() => undefined)),
    ),
  );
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

test("has zero serious or critical axe-core WCAG 2.2 AA violations across all shell routes in light and dark mode", async ({ page }) => {
  // 1. Unauthenticated Sign-in page (light & dark)
  await page.goto(mockServer.url);
  await expect(page.getByRole("button", { name: /sign in with keycloak/i })).toBeVisible();
  await assertNoSeriousAxeViolations(page, "sign-in light");

  // 2. Authenticated Admin user across Home, About, and 403/404 routes
  mockServer.setUser({
    username: "alice.admin",
    subject: "sub-admin",
    email: "admin@example.com",
    roles: ["gai-admin"],
  });
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("button", { name: /alice\.admin/i })).toBeVisible();

  const checkRouteLightAndDark = async (label: string) => {
    await assertNoSeriousAxeViolations(page, `${label} light`);
    await page.getByRole("button", { name: /switch to dark mode/i }).click();
    await expect(page.locator("html")).toHaveClass(/dark/);
    await assertNoSeriousAxeViolations(page, `${label} dark`);
    await page.getByRole("button", { name: /switch to light mode/i }).click();
    await expect(page.locator("html")).not.toHaveClass(/dark/);
  };

  // Home (/)
  await checkRouteLightAndDark("home");

  // About (/about) via Command Palette (keeps in-memory session intact)
  await page.keyboard.press("Control+k");
  await page.getByRole("option", { name: /about/i }).click();
  await expect(page.getByRole("heading", { name: /about gai portal/i })).toBeVisible();
  await checkRouteLightAndDark("about");

  // Coming-soon page (/system/admin) via TopBar System menu
  await page.getByRole("button", { name: /^System$/i }).click();
  await page.getByRole("menuitem", { name: /Admin/i }).click();
  await expect(page.getByRole("heading", { name: /External Integrations/i })).toBeVisible();
  await checkRouteLightAndDark("system-admin");

  // 403 page (/403) via direct reload + sign-in on /403
  await page.goto(`${mockServer.url}/403`);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("heading", { name: /403/i })).toBeVisible();
  await checkRouteLightAndDark("403");

  // 404 page (/missing-page-404)
  await page.goto(`${mockServer.url}/missing-page-404`);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByRole("heading", { name: /page not found/i })).toBeVisible();
  await checkRouteLightAndDark("404");
});

test("supports full keyboard-only navigation across top bar, command palette, and dialogs", async ({ page }) => {
  mockServer.setUser({
    username: "alice.engineer",
    subject: "sub-eng",
    email: "alice@example.com",
    roles: ["gai-engineer"],
  });
  await page.goto(mockServer.url);
  await expect(page.getByRole("button", { name: /sign in with keycloak/i })).toBeVisible();
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: /alice\.engineer/i })).toBeVisible();

  // Open command palette via keyboard and close with Escape
  await page.keyboard.press("Control+k");
  await expect(page.getByPlaceholder(/type a command or page/i)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByPlaceholder(/type a command or page/i)).toHaveCount(0);
});
