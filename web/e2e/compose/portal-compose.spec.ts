import crypto from "node:crypto";
import { expect, test, type Page } from "@playwright/test";

const PORTAL_URL = process.env.GAI_E2E_PORTAL_URL ?? "https://portal.gai.internal";
const E2E_USERNAME = process.env.GAI_E2E_USERNAME ?? "e2e-admin";
const E2E_PASSWORD = process.env.GAI_E2E_PASSWORD ?? "";
const E2E_TOTP_SECRET = process.env.GAI_E2E_TOTP_SECRET ?? "";

let lastTotpStep: number | null = null;

/** Compute an RFC 6238 6-digit TOTP code for a fresh 30s step (Keycloak rejects code reuse within one window). */
async function generateFreshTotp(secretAscii: string): Promise<string> {
  let step = Math.floor(Date.now() / 1000 / 30);
  if (lastTotpStep !== null && step <= lastTotpStep) {
    const nextWindowMs = (lastTotpStep + 1) * 30_000 - Date.now() + 300;
    if (nextWindowMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, nextWindowMs));
    }
    step = Math.floor(Date.now() / 1000 / 30);
  }
  lastTotpStep = step;
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac("sha1", Buffer.from(secretAscii, "utf-8")).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1_000_000;
  return String(code).padStart(6, "0");
}

async function completeKeycloakLoginOrStepUp(
  page: Page,
  label: string,
  debugLogs: string[],
): Promise<void> {
  // Wait for Keycloak auth host navigation before inspecting form fields.
  await page.waitForURL(/\/realms\/gai\//, { timeout: 15_000 });

  const userInput = page.locator("#username");
  const pwInput = page.locator("#password");
  const otpInput = page.locator("#otp, input[name='otp']");
  const signInBtn = page.getByRole("button", { name: /^Sign In$/i });

  for (let stepIdx = 0; stepIdx < 5; stepIdx++) {
    if (!page.url().includes("/realms/gai/")) {
      debugLogs.push(`[${label}] step=${stepIdx} returned to portal -> ${page.url()}`);
      return;
    }

    await userInput.or(pwInput).or(otpInput).first().waitFor({ state: "visible", timeout: 15_000 });
    const hasUser = await userInput.isVisible().catch(() => false);
    const hasPw = await pwInput.isVisible().catch(() => false);
    const hasOtp = await otpInput.isVisible().catch(() => false);
    debugLogs.push(`[${label}] step=${stepIdx} url=${page.url()} user=${hasUser} pw=${hasPw} otp=${hasOtp}`);

    if (hasUser && hasPw) {
      await userInput.fill(E2E_USERNAME);
      await pwInput.fill(E2E_PASSWORD);
      await Promise.all([
        page.waitForNavigation({ waitUntil: "domcontentloaded", timeout: 15_000 }),
        signInBtn.click(),
      ]);
    } else if (hasPw) {
      await pwInput.fill(E2E_PASSWORD);
      await Promise.all([
        page.waitForNavigation({ waitUntil: "domcontentloaded", timeout: 15_000 }),
        signInBtn.click(),
      ]);
    } else if (hasOtp) {
      await otpInput.fill(await generateFreshTotp(E2E_TOTP_SECRET));
      await Promise.all([
        page.waitForNavigation({ waitUntil: "domcontentloaded", timeout: 15_000 }),
        page.locator("#kc-login").click(),
      ]);
    } else {
      throw new Error(`[${label}] Unknown Keycloak form at ${page.url()}`);
    }
  }

  if (page.url().includes("/realms/gai/")) {
    throw new Error(`[${label}] Still on Keycloak after 5 auth steps: ${page.url()}`);
  }
}

test("compose stack: signs in via real Keycloak + Caddy and configures/checks/enables Jira Cloud", async ({
  page,
}) => {
  test.setTimeout(180_000);
  expect(E2E_PASSWORD, "GAI_E2E_PASSWORD must be provided by ci-compose-e2e.sh").not.toEqual("");
  expect(E2E_TOTP_SECRET, "GAI_E2E_TOTP_SECRET must be provided by ci-compose-e2e.sh").not.toEqual("");

  const debugLogs: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" || msg.type() === "warning") {
      debugLogs.push(`console.${msg.type()}: ${msg.text()}`);
    }
  });
  page.on("pageerror", (err) => debugLogs.push(`pageerror: ${err.message}`));
  page.on("response", async (resp) => {
    if (resp.status() >= 400 && !resp.url().includes("favicon")) {
      const body = await resp.text().catch(() => "");
      debugLogs.push(`http ${resp.status()} ${resp.url()} body=${body.slice(0, 300)}`);
    }
  });

  try {
  // 1. Sign-in smoke through Caddy -> Keycloak -> API /api/v1/me.
  await page.goto(PORTAL_URL);
  await expect(page.getByRole("button", { name: /sign in with keycloak/i })).toBeVisible();
  await page.getByRole("button", { name: /sign in with keycloak/i }).click();

  await completeKeycloakLoginOrStepUp(page, "initial", debugLogs);

  await expect(page.getByRole("button", { name: new RegExp(E2E_USERNAME, "i") })).toBeVisible({
    timeout: 20_000,
  });
  await expect(page.getByText("Admin", { exact: true })).toBeVisible();

  const localStorageKeys = await page.evaluate(() => Object.keys(window.localStorage));
  expect(localStorageKeys.filter((k) => k !== "gai-theme")).toEqual([]);

  // 2. Navigate to System -> Admin -> External Integrations -> Jira Cloud.
  await page.getByRole("button", { name: /^System$/i }).click();
  await page.getByRole("menuitem", { name: /Admin/i }).click();
  await expect(page.getByRole("heading", { name: "External Integrations" })).toBeVisible();
  await expect(page.getByText("Jira Cloud")).toBeVisible();

  await page.getByRole("button", { name: "Configure" }).click();
  await expect(page.getByRole("heading", { name: "Jira Cloud" })).toBeVisible();

  const enableSwitch = page.getByRole("switch", { name: /enable jira cloud/i });
  await expect(enableSwitch).toBeDisabled();

  const fillForm = async () => {
    await page.getByLabel("Jira Cloud site URL").fill("https://mock-jira.example.com");
    await page.getByLabel("Atlassian account email").fill("gai-bot@example.com");
    await page.getByLabel("Jira API token").fill("synthetic-compose-e2e-token-01");
    await page.getByLabel("Project key").fill("SD");
    await page.getByLabel("Intake JQL").fill('project = SD AND status = "Business Approved"');
    await page.locator("#field-map-source").fill("customfield_10010");
    await page.locator("#field-map-destination").fill("customfield_10011");
    await page.locator("#field-map-ports").fill("customfield_10012");
  };

  await fillForm();
  await page.getByRole("button", { name: /save settings/i }).click();

  // Handle step-up MFA dialog if current session lacks fresh gai-step-up claim.
  if (await page.getByText(/Step-up MFA confirmation required/i).isVisible({ timeout: 3_000 }).catch(() => false)) {
    await page.getByRole("button", { name: /confirm with mfa/i }).click();
    await completeKeycloakLoginOrStepUp(page, "stepup", debugLogs);
    await expect(page.getByLabel("Jira Cloud site URL")).toBeVisible({ timeout: 20_000 });
    await fillForm();
    await page.getByRole("button", { name: /save settings/i }).click();
  }

  await expect(page.getByText(/Saved settings v1/i)).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText(/API token: Set/i)).toBeVisible();
  await expect(page.locator("body")).not.toContainText("synthetic-compose-e2e-token-01");

  // 3. Refresh fields via real Temporal worker + mock-jira HTTPS, select issue type & status, and save v2.
  await page.getByRole("button", { name: /refresh fields/i }).click();
  await expect(page.getByText(/Discovered 4 Jira fields/i)).toBeVisible({ timeout: 30_000 });

  await page.getByRole("combobox", { name: "Request / issue type" }).click();
  await page.getByRole("option", { name: /Change/i }).click();
  await page.getByRole("combobox", { name: "Business-approved workflow status" }).click();
  await page.getByRole("option", { name: "Business Approved" }).click();
  await page.getByRole("button", { name: /save settings/i }).click();
  await expect(page.getByText(/Saved settings v2/i)).toBeVisible({ timeout: 15_000 });

  // 4. Run live connection check through real worker + Valkey SSE stream.
  await page.getByLabel(/Sample ticket key/i).fill("SD-42");
  await page.getByRole("button", { name: /run check/i }).click();
  await expect(page.getByText(/Signed in as GAI Service Account/i)).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText("198.51.100.42/32")).toBeVisible({ timeout: 15_000 });

  // 5. Enable connection cleanly (triggers DB check trigger & persists).
  await expect(enableSwitch).toBeEnabled({ timeout: 10_000 });
  await enableSwitch.click();
  await expect(page.getByText(/Ticketing integration enabled/i)).toBeVisible({ timeout: 15_000 });
  } catch (err) {
    console.error("COMPOSE E2E DEBUG LOGS:\n" + debugLogs.join("\n"));
    throw err;
  }
});
