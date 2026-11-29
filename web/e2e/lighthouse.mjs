import path from "node:path";
import * as chromeLauncher from "chrome-launcher";
import lighthouse from "lighthouse";
import { chromium } from "playwright";
import { startMockOidcApiServer } from "./fixtures/mock-oidc-api.mjs";

const DIST_DIR = path.resolve(process.cwd(), "dist");
const MIN_PERFORMANCE_SCORE = 0.9;

async function main() {
  const mockServer = await startMockOidcApiServer({ distDir: DIST_DIR });
  const chromePath = chromium.executablePath();
  let chrome;
  try {
    chrome = await chromeLauncher.launch({
      chromePath,
      chromeFlags: [
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
      ],
    });
    const result = await lighthouse(mockServer.url, {
      port: chrome.port,
      output: "json",
      onlyCategories: ["performance", "accessibility"],
      formFactor: "desktop",
      screenEmulation: {
        mobile: false,
        width: 1350,
        height: 940,
        deviceScaleFactor: 1,
        disabled: false,
      },
      throttling: {
        rttMs: 40,
        throughputKbps: 10240,
        cpuSlowdownMultiplier: 1,
      },
      logLevel: "error",
    });
    const perf = result?.lhr?.categories?.performance?.score ?? 0;
    const a11y = result?.lhr?.categories?.accessibility?.score ?? 0;
    console.log(
      `Lighthouse scores on shell: performance=${(perf * 100).toFixed(0)} accessibility=${(a11y * 100).toFixed(0)}`,
    );
    if (perf < MIN_PERFORMANCE_SCORE) {
      throw new Error(
        `Lighthouse performance score ${(perf * 100).toFixed(1)} is below required ${MIN_PERFORMANCE_SCORE * 100}`,
      );
    }
  } finally {
    if (chrome) {
      await chrome.kill();
    }
    await mockServer.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
