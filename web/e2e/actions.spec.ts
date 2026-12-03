import fs from "node:fs";
import path from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { startMockOidcApiServer, type MockOidcServerHandle } from "./fixtures/mock-oidc-api.mjs";
import { assertNoSeriousAxeViolations } from "./fixtures/axe";

const DIST_DIR = path.resolve(process.cwd(), "dist");
const SAMPLE_DOCX = path.resolve(process.cwd(), "..", "tests", "fixtures", "fcr", "FCR-2001-sample.docx");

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

function attachCspAndConsoleGuards(page: Page, bucket: string[], errUrls: string[]) {
  page.on("pageerror", (err) => bucket.push(`pageerror:${err.message}`));
  page.on("response", (resp) => {
    if (resp.status() >= 400) errUrls.push(`${resp.status()} ${resp.url()}`);
  });
  page.on("console", (msg) => {
    if (msg.type() === "error" || /content security policy|csp/i.test(msg.text())) {
      bucket.push(`console.${msg.type()}:${msg.text()}`);
    }
  });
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

test("WP-11 T7 actions (upload, refusals, duplicate, sync busy, flow check, download ZIP, re-run) at 1280px & 768px", async ({
  page,
}) => {
  const consoleIssues: string[] = [];
  const errUrls: string[] = [];
  attachCspAndConsoleGuards(page, consoleIssues, errUrls);

  await page.setViewportSize({ width: 1280, height: 800 });
  await signInAsEngineer(page);

  // 1. Open Upload FCR form from the FCR queue (which also shows SD Ticket, GCR, GNOC CR columns)
  await page.getByRole("button", { name: /^Changes$/i }).click();
  await page.getByRole("menuitem", { name: /^FCRs/i }).click();
  await expect(page.getByRole("heading", { name: "Firewall Change Requests" })).toBeVisible();
  await expect(page.getByText("SD Ticket").first()).toBeVisible();
  await expect(page.getByText("GNOC CR").first()).toBeVisible();

  await page.getByRole("button", { name: /Upload FCR/i }).click();
  await expect(page.getByRole("heading", { name: "Upload Approved FCR" })).toBeVisible();
  await assertNoSeriousAxeViolations(page, "/changes/upload (1280px)");

  // 2. Test refusals: renamed .exe & duplicate GNOC CR
  const wordInput = page.getByLabel(/Word FCR \(\.docx\)/i);
  await wordInput.setInputFiles({
    name: "renamed.docx",
    mimeType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    buffer: Buffer.from("MZ\x90\x00evil-exe", "latin1"),
  });
  await expect(page.getByText(/executable/i)).toBeVisible();

  // Bad email extension refusal
  const emailInput = page.getByLabel(/Approval emails/i);
  await emailInput.setInputFiles({
    name: "bad.exe",
    mimeType: "application/octet-stream",
    buffer: Buffer.from("MZ"),
  });
  await expect(page.getByText(/must be a \.msg, \.eml, or \.pdf/i)).toBeVisible();

  // Valid Word .docx prefill + live duplicate GNOC CR check
  await wordInput.setInputFiles({
    name: "FCR-2001.docx",
    mimeType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    buffer: fs.readFileSync(SAMPLE_DOCX),
  });
  await expect(page.getByLabel(/Business reason/i)).toHaveValue("Prefilled business justification");
  await expect(page.getByLabel(/Rule owner/i)).toHaveValue("Prefilled App Owner");

  await page.getByLabel(/GNOC CR number/i).fill("GNOC-CR-01234");
  await expect(page.getByText(/Duplicate GNOC CR/i)).toBeVisible();
  await expect(page.getByRole("link", { name: /Open existing FCR #2/i })).toBeVisible();

  // 3. Switch to unique GNOC CR, attach valid .eml, submit -> opens Run console
  await page.getByLabel(/GNOC CR number/i).fill("GNOC-CR-9901");
  await expect(page.getByText(/Duplicate GNOC CR/i)).toBeHidden();
  await page.getByLabel(/Service Desk ticket/i).fill("SD-9901");
  await page.getByLabel(/GCR number/i).fill("GCR-9901");
  await page.getByLabel(/Approval email subject/i).fill("RE: Approved Partner Portal");
  await emailInput.setInputFiles({
    name: "hod-approval.eml",
    mimeType: "message/rfc822",
    buffer: Buffer.from("From: hod@example.com\r\nSubject: Approved\r\nDate: Mon, 30 Nov 2026 10:00:00 +0000\r\n\r\nOK\r\n"),
  });
  await expect(page.getByText(/hod-approval\.eml/i)).toBeVisible();

  await page.getByRole("button", { name: /Submit and run analysis/i }).click();
  await expect(page).toHaveURL(/\/runs\/[0-9a-f-]+$/);
  await expect(page.getByText(/Started Analyse uploaded FCR/i)).toBeVisible();

  // 4. Open existing FCR #2 via in-app navigation, test Re-run analysis & Download all (.zip)
  await page.getByRole("button", { name: /^Changes$/i }).click();
  await page.getByRole("menuitem", { name: /^FCRs/i }).click();
  await page.getByTestId("fcr-ag-grid").getByRole("link", { name: /^01234$/i }).click();
  await expect(page.getByRole("heading", { name: /FCR 01234/i })).toBeVisible();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: /Download all \(\.zip\)/i }).click(),
  ]);
  expect(download.suggestedFilename()).toContain(".zip");

  await page.getByRole("button", { name: /Re-run analysis/i }).click();
  await expect(page).toHaveURL(/\/runs\/[0-9a-f-]+$/);
  await expect(page.getByText(/Started Re-run analysis FCR #2/i)).toBeVisible();

  // 5. Also run axe on /changes/upload at 768px, then open firewall page, test Sync now busy refusal and Flow check happy path at 768px
  await page.getByRole("button", { name: /^Changes$/i }).click();
  await page.getByRole("menuitem", { name: /Upload FCR/i }).click();
  await page.setViewportSize({ width: 768, height: 900 });
  await expect(page.getByRole("heading", { name: "Upload Approved FCR" })).toBeVisible();
  await assertNoSeriousAxeViolations(page, "/changes/upload (768px)");

  await page.setViewportSize({ width: 1280, height: 800 });
  mockServer.setBusyDeviceLock({
    deviceId: 1,
    deviceName: "host-443.example.com",
    holder: "bob.senior",
    runId: "99999999-9999-4999-8999-999999999999",
  });
  await page.getByRole("button", { name: /^Devices$/i }).click();
  await page.getByRole("menuitem", { name: /^All devices/i }).click();
  await page.getByRole("link", { name: "host-443.example.com" }).first().click();
  await page.setViewportSize({ width: 768, height: 900 });
  await expect(page.getByRole("heading", { name: "host-443.example.com" })).toBeVisible();
  await assertNoSeriousAxeViolations(page, "/devices/1 actions (768px)");

  await page.getByRole("button", { name: /Sync now/i }).click();
  await expect(page.getByText(/held by bob\.senior/i)).toBeVisible();

  // Clear lock and submit Flow Check -> opens Run console
  mockServer.setBusyDeviceLock(null);
  await page.getByRole("button", { name: /Check one flow/i }).click();
  await page.getByLabel(/Source IP/i).fill("192.0.2.10");
  await page.getByLabel(/Destination IP/i).fill("198.51.100.20");
  await page.getByLabel(/Service \/ port/i).fill("HTTPS");
  await page.getByRole("button", { name: /Run flow check/i }).click();
  await expect(page).toHaveURL(/\/runs\/[0-9a-f-]+$/);
  await expect(page.getByText(/Started Check flow 192\.0\.2\.10 -> 198\.51\.100\.20/i)).toBeVisible();

  // Only the two intentional negative refusal checks (422 renamed .exe preview, 409 busy device sync) may return >= 400.
  expect(errUrls.map((u) => u.replace(/^(\d+)\s+https?:\/\/[^/]+/, "$1 "))).toEqual([
    "422 /api/v1/fcrs/preview-word",
    "409 /api/v1/devices/1/sync",
  ]);
  expect(
    consoleIssues.filter((m) => !/status of (422 \(Unprocessable Entity\)|409 \(Conflict\))/.test(m)),
  ).toEqual([]);
});
