import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { startMockOidcApiServer, type MockOidcServerHandle } from "./fixtures/mock-oidc-api.mjs";

const DIST_DIR = path.resolve(process.cwd(), "dist");
const FIXTURES_ROOT = path.resolve(process.cwd(), "..", "tests", "fixtures", "fcr_runs");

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

function sha256(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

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

test("FCR queue shows source column, saved views, CSV export, and non-exact totals without CSP errors", async ({
  page,
}) => {
  const consoleIssues: string[] = [];
  const requestedUrls: string[] = [];
  attachCspAndConsoleGuards(page, consoleIssues);
  page.on("request", (req) => requestedUrls.push(req.url()));

  await signInAsEngineer(page);
  await page.getByRole("button", { name: /^Changes$/i }).click();
  await page.getByRole("menuitem", { name: /^FCRs/i }).click();

  await expect(page.getByRole("heading", { name: "Firewall Change Requests" })).toBeVisible();
  const grid = page.getByTestId("fcr-ag-grid");
  await expect(grid.getByText("Word upload").first()).toBeVisible();
  await expect(grid.getByText("Inbox").first()).toBeVisible();
  await expect(grid.getByText("Jira").first()).toBeVisible();

  // Monaco must NOT load on the queue route or initial shell.
  expect(requestedUrls.some((u) => /monaco|editor\.worker/i.test(u))).toBe(false);

  // Saved view persistence via browser IndexedDB (never localStorage)
  await page.getByLabel(/Save view name/i).fill("Word only");
  await page.getByLabel(/Filter by source/i).selectOption("word_upload");
  await page.getByRole("button", { name: /Save current view/i }).click();
  await expect(page.getByRole("button", { name: /Apply view: Word only/i })).toBeVisible();

  // Non-exact large-table count display ("about 100,000" and "10,000+")
  mockServer.setFcrListOverride({ total: 100000, total_exact: false });
  await page.getByLabel(/Filter by source/i).selectOption("");
  await page.getByLabel("Page size (max 200)").selectOption("25");
  await expect(page.getByText(/about 100,000/i).first()).toBeVisible();

  mockServer.setFcrListOverride({ total: 10000, total_exact: false });
  await page.getByLabel(/Filter by status/i).selectOption("received");
  await expect(page.getByText(/10,000\+/i).first()).toBeVisible();
  mockServer.setFcrListOverride(null);
  await page.getByLabel(/Filter by status/i).selectOption("");
  await page.getByLabel("Page size (max 200)").selectOption("50");

  // CSV export triggers valid CSV file download
  const [csvDl] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: /Export CSV/i }).click(),
  ]);
  const csvPath = await csvDl.path();
  expect(csvPath).toBeTruthy();
  const csvText = fs.readFileSync(csvPath!, "utf8");
  expect(csvText).toContain("01234");
  expect(csvText).toContain("Word upload");

  // Accessibility at desktop (1280px) and tablet (768px) in light & dark mode
  await page.setViewportSize({ width: 1280, height: 800 });
  await assertNoSeriousAxeViolations(page, "fcr-queue 1280 light");
  await page.getByRole("button", { name: /switch to dark mode/i }).click();
  await assertNoSeriousAxeViolations(page, "fcr-queue 1280 dark");
  await page.getByRole("button", { name: /switch to light mode/i }).click();

  await page.setViewportSize({ width: 768, height: 1024 });
  await expect(page.getByRole("heading", { name: "Firewall Change Requests" })).toBeVisible();
  await assertNoSeriousAxeViolations(page, "fcr-queue 768 tablet");

  expect(consoleIssues).toEqual([]);
});

test("FCR_2 and FCR_3 render exact verdicts, lazy Monaco, byte-exact downloads, 409 error, and clean axe at 1280px & 768px", async ({
  page,
}) => {
  const consoleIssues: string[] = [];
  const requestedUrls: string[] = [];
  attachCspAndConsoleGuards(page, consoleIssues);
  page.on("request", (req) => requestedUrls.push(req.url()));

  await page.setViewportSize({ width: 1280, height: 800 });
  await signInAsEngineer(page);
  await page.getByRole("button", { name: /^Changes$/i }).click();
  await page.getByRole("menuitem", { name: /^FCRs/i }).click();

  // Open FCR_2 (01234)
  await page.getByRole("link", { name: /01234/i }).first().click();
  await expect(page.getByRole("heading", { name: /FCR 01234/i })).toBeVisible();

  // Monaco still not loaded before opening Configuration/Rollback viewer
  expect(requestedUrls.some((u) => /monaco|editor\.worker/i.test(u))).toBe(false);

  // Download Word source file from header and verify exact bytes match fixture on disk
  const [wordDl] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: /FCR-01234-request\.docx/i }).click(),
  ]);
  const expectedWord = fs.readFileSync(path.join(FIXTURES_ROOT, "fcr_2", "request.docx"));
  const gotWord = fs.readFileSync((await wordDl.path())!);
  expect(sha256(gotWord)).toBe(sha256(expectedWord));

  // Verify FCR_2 verdicts on screen match sanitized fixture files
  const flow1 = JSON.parse(fs.readFileSync(path.join(FIXTURES_ROOT, "fcr_2", "flow1-check.json"), "utf8"));
  const flow2 = JSON.parse(fs.readFileSync(path.join(FIXTURES_ROOT, "fcr_2", "flow2-check.json"), "utf8"));
  const flow6 = JSON.parse(fs.readFileSync(path.join(FIXTURES_ROOT, "fcr_2", "flow6-check.json"), "utf8"));

  await expect(
    page.getByText(`already allowed by ${flow1.matched_rule.acl} line ${flow1.matched_rule.line}`).first(),
  ).toBeVisible();
  expect(flow2.verdict).toBe("denied_implicit");
  await expect(page.getByText("needs a rule").first()).toBeVisible();
  await expect(
    page
      .getByText(`denied by ${flow6.matched_rule.acl} line ${flow6.matched_rule.line}: ${flow6.matched_rule.text}`)
      .first(),
  ).toBeVisible();

  // Path diagram + text legend visible
  await expect(page.getByText(/Path diagram legend/i)).toBeVisible();

  // Open Config viewer -> lazy loads Monaco cleanly with zero CSP errors
  await page.getByRole("button", { name: /View configuration in Monaco/i }).click();
  await expect(page.locator(".monaco-editor")).toBeVisible();
  expect(requestedUrls.some((u) => /editor\.worker|monaco/i.test(u))).toBe(true);

  // Download config, rollback, review, and evidence artifacts -> exact disk bytes match
  const checks: Array<[RegExp, string]> = [
    [/Download config/i, "config.txt"],
    [/Download rollback/i, "rollback.txt"],
    [/Download review/i, "review.md"],
    [/Download evidence \(evidence\.docx\)/i, "evidence.docx"],
  ];
  for (const [btnName, fixtureName] of checks) {
    const [dl] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: btnName }).first().click(),
    ]);
    const gotBytes = fs.readFileSync((await dl.path())!);
    const diskBytes = fs.readFileSync(path.join(FIXTURES_ROOT, "fcr_2", fixtureName));
    expect(sha256(gotBytes), `SHA-256 mismatch on downloaded ${fixtureName}`).toBe(sha256(diskBytes));
  }

  // Tampered artifact download returns 409 -> plain-word alert shown, no crash
  await page.getByRole("button", { name: /tampered-evidence\.docx/i }).click();
  await expect(
    page.getByRole("alert").filter({ hasText: /changed since it was recorded/i }),
  ).toBeVisible();

  // Light, dark, and tablet 768px axe checks
  await assertNoSeriousAxeViolations(page, "fcr-detail 1280 light");
  await page.getByRole("button", { name: /switch to dark mode/i }).click();
  await assertNoSeriousAxeViolations(page, "fcr-detail 1280 dark");
  await page.getByRole("button", { name: /switch to light mode/i }).click();

  await page.setViewportSize({ width: 768, height: 1024 });
  await assertNoSeriousAxeViolations(page, "fcr-detail 768 tablet");

  // Also navigate back and inspect FCR_3 (01235)
  await page.getByRole("button", { name: /Back to FCRs/i }).click();
  await page.getByRole("link", { name: /01235/i }).first().click();
  await expect(page.getByRole("heading", { name: /FCR 01235/i })).toBeVisible();
  const f3Flow3 = JSON.parse(fs.readFileSync(path.join(FIXTURES_ROOT, "fcr_3", "flow3-check.json"), "utf8"));
  await expect(
    page
      .getByText(
        `denied by ${f3Flow3.matched_rule.acl} line ${f3Flow3.matched_rule.line}: ${f3Flow3.matched_rule.text}`,
      )
      .first(),
  ).toBeVisible();

  const [f3Rev] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: /Download review/i }).first().click(),
  ]);
  expect(sha256(fs.readFileSync((await f3Rev.path())!))).toBe(
    sha256(fs.readFileSync(path.join(FIXTURES_ROOT, "fcr_3", "review.md"))),
  );

  // Only the intentional 409 fetch log from testing the tampered artifact is allowed.
  expect(consoleIssues).toEqual([
    "console.error:Failed to load resource: the server responded with a status of 409 (Conflict)",
  ]);
});
