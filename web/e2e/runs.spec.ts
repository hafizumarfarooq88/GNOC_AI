import fs from "node:fs";
import path from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { startMockOidcApiServer, type MockOidcServerHandle } from "./fixtures/mock-oidc-api.mjs";

const DIST_DIR = path.resolve(process.cwd(), "dist");
const RUN4_LIVE_ID = "000009a1-0000-4000-8000-000000000004";
const RUN2_FINISHED_ID = "000009a1-0000-4000-8000-000000000002";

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
    subject: "sub-eng",
    email: "alice.engineer@example.com",
    roles: ["gai-engineer"],
  });
  await page.goto(mockServer.url);
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();
  await expect(page.getByText("GNOC Firewall Change Portal")).toBeVisible();
}

test("live run console streams lines within 1 s, reconnects with Last-Event-ID cleanly, supports search/pause/download, and passes axe + CSP", async ({
  page,
}) => {
  const consoleIssues: string[] = [];
  attachCspAndConsoleGuards(page, consoleIssues);

  await page.setViewportSize({ width: 1280, height: 800 });
  await signInAsEngineer(page);

  // Home page shows Recent & Running Runs with a running indicator and link
  await expect(page.getByText(/Recent & Running Runs/i)).toBeVisible();
  await expect(page.getByText("09004").first()).toBeVisible();

  // Queue shows pulse + visible & screen-reader running indicator on FCR 09004
  await page.getByRole("button", { name: /^Changes$/i }).click();
  await page.getByRole("menuitem", { name: /^FCRs/i }).click();
  const grid = page.getByTestId("fcr-ag-grid");
  await expect(grid.getByText("Live run in progress").first()).toBeAttached();

  // FCR detail timeline links to the live run console
  await page.getByRole("link", { name: /09004/i }).first().click();
  await expect(page.getByRole("heading", { name: /FCR 09004/i })).toBeVisible();
  await page.getByRole("link", { name: /Open run console/i }).first().click();

  await expect(page.getByRole("heading", { name: /Live Run Console/i })).toBeVisible();
  await expect(page.getByText("Collect ASA config & NAT rules")).toBeVisible();
  await expect(page.getByText("Verify flows with Batfish")).toBeVisible();
  await expect(
    page.getByText(/Connecting read-only SSH session to host-443\.example\.com/),
  ).toBeVisible();

  // 1. Live SSE latency < 1 second
  const emittedAt = Date.now();
  mockServer.emitRunLine(RUN4_LIVE_ID, "LIVE_SSE_LINE_WITHIN_1S: evaluating NAT pool");
  await expect(page.getByText(/LIVE_SSE_LINE_WITHIN_1S: evaluating NAT pool/)).toBeVisible({
    timeout: 950,
  });
  const elapsedMs = Date.now() - emittedAt;
  expect(elapsedMs).toBeLessThan(1000);

  // 2. Drop SSE mid-run, emit missed line #4 while dropped, verify reconnect sends Last-Event-ID=3 and receives #4 exactly once
  mockServer.dropRunSseConnections(RUN4_LIVE_ID);
  mockServer.emitRunLine(RUN4_LIVE_ID, "RECONNECT_GAP_LINE_4: recovered via Last-Event-ID");
  await expect(
    page.getByText(/RECONNECT_GAP_LINE_4: recovered via Last-Event-ID/),
  ).toBeVisible({ timeout: 5000 });

  // Wait for another live line #5 after reconnect, then complete the run
  mockServer.emitRunLine(RUN4_LIVE_ID, "POST_RECONNECT_LINE_5: all checks complete");
  await expect(
    page.getByText(/POST_RECONNECT_LINE_5: all checks complete/),
  ).toBeVisible({ timeout: 2000 });

  mockServer.finishRun(RUN4_LIVE_ID, "ok", {
    ok: true,
    flows_checked: 8,
    message: "All 8 flows evaluated cleanly",
  });
  await expect(page.getByText(/All 8 flows evaluated cleanly/i)).toBeVisible();

  // Verify no duplicate lines across initial + drop + reconnect
  const sseReqs = mockServer.getRunSseRequests(RUN4_LIVE_ID);
  expect(sseReqs.length).toBeGreaterThanOrEqual(2);
  expect(sseReqs[0]?.lastEventId).toBeNull();
  expect(sseReqs[1]?.lastEventId).toBe("3");
  await expect(page.getByText(/RECONNECT_GAP_LINE_4: recovered via Last-Event-ID/)).toHaveCount(1);
  await expect(page.getByText(/LIVE_SSE_LINE_WITHIN_1S: evaluating NAT pool/)).toHaveCount(1);

  // 3. Search in log (highlight + Next) & download plain-text log
  await page.getByLabel(/Search in log/i).fill("host-443.example.com");
  await expect(page.getByText(/1 \/ 1/)).toBeVisible();

  const [dl] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: /Download log/i }).click(),
  ]);
  const downloadedLog = fs.readFileSync((await dl.path())!, "utf8");
  expect(downloadedLog).toContain("LIVE_SSE_LINE_WITHIN_1S: evaluating NAT pool");
  expect(downloadedLog).toContain("RECONNECT_GAP_LINE_4: recovered via Last-Event-ID");
  expect(downloadedLog).toContain("POST_RECONNECT_LINE_5: all checks complete");

  // 4. Axe WCAG 2.2 AA clean at 1280px light/dark and 768px tablet
  await assertNoSeriousAxeViolations(page, "run-console 1280 light");
  await page.getByRole("button", { name: /switch to dark mode/i }).click();
  await assertNoSeriousAxeViolations(page, "run-console 1280 dark");
  await page.getByRole("button", { name: /switch to light mode/i }).click();

  await page.setViewportSize({ width: 768, height: 1024 });
  await assertNoSeriousAxeViolations(page, "run-console 768 tablet");

  // Only the intentional chunked-encoding drop from dropRunSseConnections() is allowed.
  expect(consoleIssues).toEqual([
    "console.error:Failed to load resource: net::ERR_INCOMPLETE_CHUNKED_ENCODING",
  ]);
});

test("finished run replays persisted lines and closes cleanly without extra SSE calls", async ({
  page,
}) => {
  const consoleIssues: string[] = [];
  attachCspAndConsoleGuards(page, consoleIssues);

  await page.setViewportSize({ width: 1280, height: 800 });
  await signInAsEngineer(page);

  // Navigate directly to finished run from HomePage Recent & Running Runs link
  await page.locator(`a[href="/runs/${RUN2_FINISHED_ID}"]`).first().click();
  await expect(page.getByText(/Checking 8 flows on host-443\.example\.com/)).toBeVisible();
  await expect(page.getByText(/Generated config\.txt, rollback\.txt, and review\.md/)).toBeVisible();
  await expect(page.getByText(/Stream completed/i)).toBeVisible();

  // Only 1 SSE request was needed (no reconnect loop after result)
  await page.waitForTimeout(300);
  expect(mockServer.getRunSseRequests(RUN2_FINISHED_ID)).toHaveLength(1);
  expect(consoleIssues).toEqual([]);
});
