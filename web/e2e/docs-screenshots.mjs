import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "@playwright/test";
import { startMockOidcApiServer } from "./fixtures/mock-oidc-api.mjs";

const WEB_ROOT = process.cwd();
const REPO_ROOT = path.resolve(WEB_ROOT, "..");
const DIST_DIR = path.join(WEB_ROOT, "dist");
const OUT_DIR = path.join(REPO_ROOT, "docs", "how-to", "img", "09");
const SAMPLE_DOCX = path.join(REPO_ROOT, "tests", "fixtures", "fcr", "FCR-2001-sample.docx");
const MAX_BYTES = 300 * 1024;
const RUN4_LIVE_ID = "000009a1-0000-4000-8000-000000000004";

function ensureDistBuilt() {
  if (!fs.existsSync(path.join(DIST_DIR, "index.html"))) {
    console.log("Building web/dist before taking screenshots...");
    execFileSync("npm", ["run", "build"], { cwd: WEB_ROOT, stdio: "inherit" });
  }
}

async function saveScreenshot(target, outPath, options = {}) {
  await target.screenshot({ path: outPath, type: "png", ...options });
  const stat = fs.statSync(outPath);
  const kb = (stat.size / 1024).toFixed(1);
  if (stat.size > MAX_BYTES) {
    throw new Error(`Screenshot ${path.basename(outPath)} is ${stat.size} bytes (exceeds ${MAX_BYTES})`);
  }
  console.log(`Captured ${path.relative(REPO_ROOT, outPath)} (${kb} KB)`);
}

async function main() {
  ensureDistBuilt();
  fs.mkdirSync(OUT_DIR, { recursive: true });

  const mockServer = await startMockOidcApiServer({ distDir: DIST_DIR });
  mockServer.setUser({
    username: "alice.engineer",
    subject: "sub-eng",
    email: "alice.engineer@example.com",
    roles: ["gai-engineer"],
  });

  const browser = await chromium.launch({ headless: true });
  try {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      colorScheme: "light",
      deviceScaleFactor: 1,
    });
    const page = await context.newPage();

    // 1. Sign-in screen
    await page.goto(mockServer.url, { waitUntil: "networkidle" });
    await page.getByRole("button", { name: /sign in with keycloak/i }).waitFor({ state: "visible" });
    await saveScreenshot(page, path.join(OUT_DIR, "01-sign-in.png"));

    // 2. Home dashboard
    await page.getByRole("button", { name: /sign in with keycloak/i }).click();
    await page.getByText("GNOC Firewall Change Portal").waitFor({ state: "visible" });
    await page.getByTestId("tile-next-sync").waitFor({ state: "visible" });
    await page.getByRole("heading", { name: /Recent Activity/i }).waitFor({ state: "visible" });
    await page.getByRole("heading", { name: /My FCRs/i }).waitFor({ state: "visible" });
    await page.waitForTimeout(250);
    await saveScreenshot(page, path.join(OUT_DIR, "02-home-dashboard.png"), { fullPage: true });

    // 3. FCR queue
    await page.getByRole("button", { name: /^Changes$/i }).click();
    await page.getByRole("menuitem", { name: /^FCRs/i }).click();
    await page.getByRole("heading", { name: "Firewall Change Requests" }).waitFor({ state: "visible" });
    await page.getByTestId("fcr-ag-grid").getByRole("link", { name: /^01234$/i }).waitFor({ state: "visible" });
    await page.waitForTimeout(250);
    await saveScreenshot(page, path.join(OUT_DIR, "03-fcr-queue.png"), { fullPage: true });

    // 4. FCR page: header, network path, and flows with expanded packet-tracer
    await page.getByTestId("fcr-ag-grid").getByRole("link", { name: /^01234$/i }).click();
    await page.getByRole("heading", { name: /FCR 01234/i }).waitFor({ state: "visible" });
    await page.getByText(/Path diagram legend/i).waitFor({ state: "visible" });
    await page.getByRole("button", { name: /Packet-tracer/i }).first().click();
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(300);
    await saveScreenshot(page, path.join(OUT_DIR, "04-fcr-page-flows.png"), {
      clip: { x: 0, y: 0, width: 1280, height: 1220 },
      fullPage: true,
    });

    // 5. FCR page: deliverables with Monaco viewer + timeline
    await page.getByRole("button", { name: /View configuration in Monaco/i }).click();
    await page.locator(".monaco-editor .view-lines").first().waitFor({ state: "visible" });
    await page.waitForTimeout(350);
    await page.evaluate(() => {
      const el = Array.from(window.document.querySelectorAll("div")).find(
        (d) => d.textContent?.trim() === "Per-Firewall Deliverables",
      );
      if (el) {
        const y = el.getBoundingClientRect().top + window.scrollY - 96;
        window.scrollTo(0, Math.max(0, y));
      }
    });
    await page.waitForTimeout(200);
    await saveScreenshot(page, path.join(OUT_DIR, "05-fcr-page-deliverables.png"));

    // 6. Upload approved FCR form (prefilled with sanitized sample)
    await page.getByRole("button", { name: /^Changes$/i }).click();
    await page.getByRole("menuitem", { name: /Upload FCR/i }).click();
    await page.getByRole("heading", { name: "Upload Approved FCR" }).waitFor({ state: "visible" });
    await page.getByLabel(/Word FCR \(\.docx\)/i).setInputFiles({
      name: "FCR-9100-partner-access.docx",
      mimeType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      buffer: fs.readFileSync(SAMPLE_DOCX),
    });
    await page.getByLabel(/Business reason/i).waitFor({ state: "visible" });
    await page.getByLabel(/Service Desk ticket/i).fill("SD-9100");
    await page.getByLabel(/GCR number/i).fill("GCR-2026-9100");
    await page.getByLabel(/GNOC CR number/i).fill("GNOC-CR-2026-9100");
    await page.getByLabel(/Approval email subject/i).fill("RE: Approved firewall access for partner API");
    await page.getByLabel(/Approval emails/i).setInputFiles({
      name: "hod-and-infosec-approval.eml",
      mimeType: "message/rfc822",
      buffer: Buffer.from(
        "From: hod@example.com\r\nSubject: Approved firewall access for partner API\r\nDate: Mon, 30 Nov 2026 10:00:00 +0000\r\n\r\nApproved.\r\n",
      ),
    });
    await page.waitForTimeout(300);
    await saveScreenshot(page, path.join(OUT_DIR, "06-upload-fcr.png"), { fullPage: true });

    // 7. Live run console (navigate in-app so in-memory OIDC session stays active)
    await page.getByRole("button", { name: /^Home$/i }).click();
    await page.locator(`a[href="/runs/${RUN4_LIVE_ID}"]`).first().click();
    await page.getByRole("heading", { name: /Live Run Console/i }).waitFor({ state: "visible" });
    await page.getByText(/Captured running-config snapshot/i).waitFor({ state: "visible" });
    mockServer.emitRunLine(RUN4_LIVE_ID, "[step 1] Evaluating NAT pool and ACL coverage for 8 flows");
    await page.getByText(/Evaluating NAT pool and ACL coverage/i).waitFor({ state: "visible" });
    await page.waitForTimeout(250);
    await saveScreenshot(page, path.join(OUT_DIR, "07-live-run-console.png"));

    // 8. Device page (firewall): header, Last NetBox Sync, Interfaces & DMZs
    await page.getByRole("button", { name: /^Devices$/i }).click();
    await page.getByRole("menuitem", { name: /^All devices$/i }).click();
    await page.getByRole("heading", { name: "Devices" }).waitFor({ state: "visible" });
    await page.getByText("sw-core-01.example.com").first().waitFor({ state: "visible" });
    await page.waitForTimeout(300);
    await saveScreenshot(page, path.join(OUT_DIR, "10-devices-grid.png"));

    await page.getByRole("link", { name: "host-443.example.com" }).first().click();
    await page.getByRole("heading", { name: "host-443.example.com" }).waitFor({ state: "visible" });
    await page.getByText("Server segment (DMZ)").first().waitFor({ state: "visible" });
    await page.locator(".monaco-diff-editor .view-lines").first().waitFor({ state: "visible" });
    await page.waitForTimeout(300);
    await saveScreenshot(page, path.join(OUT_DIR, "08-firewall-page.png"));

    // 9. Configuration Time Machine (scroll so diff + Changed Lines & FCR Attribution are both visible)
    await page.getByTestId("time-machine-changed-lines").getByRole("link", { name: /FCR 01234/i }).first().waitFor({ state: "visible" });
    await page.evaluate(() => {
      const el = window.document.querySelector('[data-testid="time-machine-diff-counts"]');
      if (el) {
        const y = el.getBoundingClientRect().top + window.scrollY - 88;
        window.scrollTo(0, Math.max(0, y));
      }
    });
    await page.waitForTimeout(300);
    await saveScreenshot(page, path.join(OUT_DIR, "09-time-machine.png"));

    // 11. Switch device config versions timeline + compare
    await page.getByRole("button", { name: /Back to Devices/i }).click();
    await page.getByRole("link", { name: "sw-core-01.example.com" }).first().click();
    await page.getByRole("heading", { name: "sw-core-01.example.com" }).waitFor({ state: "visible" });
    await page.locator(".monaco-diff-editor .view-lines").first().waitFor({ state: "visible" });
    await page.evaluate(() => {
      window.scrollTo(0, 420);
    });
    await page.waitForTimeout(300);
    await saveScreenshot(page, path.join(OUT_DIR, "11-device-versions-compare.png"));

    // 12. Cross-device compare
    await page.getByRole("button", { name: /^Devices$/i }).click();
    await page.getByRole("menuitem", { name: /^Compare$/i }).click();
    await page.getByLabel(/Section filter/i).fill("interface Vlan200");
    await page.locator(".monaco-diff-editor .view-lines").first().waitFor({ state: "visible" });
    await page.waitForTimeout(300);
    await saveScreenshot(page, path.join(OUT_DIR, "12-compare-devices.png"));

    // 13. Schedules
    await page.getByRole("link", { name: /^Schedules$/i }).click();
    await page.getByText("nightly-dc1-switches").waitFor({ state: "visible" });
    await page.waitForTimeout(200);
    await saveScreenshot(page, path.join(OUT_DIR, "13-backup-schedules.png"));

    // 14. Command sets (sign in as senior so New command set & live validation are shown)
    await page.getByRole("button", { name: /alice\.engineer/i }).click();
    await page.getByRole("menuitem", { name: /Sign out/i }).click();
    mockServer.setUser({
      username: "sam.senior",
      subject: "u-sen",
      email: "sam@example.com",
      roles: ["gai-senior"],
    });
    await page.getByRole("button", { name: /sign in with keycloak/i }).click();
    await page.getByRole("button", { name: /^Devices$/i }).click();
    await page.getByRole("menuitem", { name: /^Command sets$/i }).click();
    await page.getByRole("button", { name: /New command set/i }).click();
    await page.getByLabel(/Command set name/i).fill("bgp-checks");
    await page.getByLabel(/Commands \(one per line\)/i).fill("show version\nconfigure terminal");
    await page.getByText(/Only read-only show commands are allowed/i).waitFor({ state: "visible" });
    await page.waitForTimeout(200);
    await saveScreenshot(page, path.join(OUT_DIR, "14-command-sets.png"));

    // 15. Reports & drift
    await page.getByRole("link", { name: /Reports & Drift/i }).click();
    await page.getByRole("button", { name: /Resolve drift/i }).first().waitFor({ state: "visible" });
    await page.waitForTimeout(200);
    await saveScreenshot(page, path.join(OUT_DIR, "15-reports-and-drift.png"));

    await context.close();
  } finally {
    await browser.close();
    await mockServer.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
