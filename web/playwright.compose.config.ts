import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e/compose",
  outputDir: "/tmp/gai-pw-results",
  testMatch: "**/*.spec.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 60_000,
  expect: {
    timeout: 15_000,
  },
  use: {
    baseURL: process.env.GAI_E2E_PORTAL_URL ?? "https://portal.gai.internal",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        launchOptions: process.env.GAI_E2E_SPKI_LIST
          ? { args: [`--ignore-certificate-errors-spki-list=${process.env.GAI_E2E_SPKI_LIST}`] }
          : undefined,
      },
    },
  ],
});
