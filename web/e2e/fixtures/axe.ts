import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";

/**
 * Run axe (WCAG 2.2 AA) on the settled page and fail on any serious or critical violation.
 *
 * "Settled" means what a user sees once the screen stops moving, not a frame in between:
 * - no menu is open or still closing (Radix hides the rest of the page with aria-hidden until a
 *   menu's exit animation ends; axe reading then reported a false aria-hidden-focus on CI);
 * - finite animations have finished (colours fade after a theme switch; axe reading mid-fade
 *   reported a false 3.37:1 contrast on CI). Endless ones, such as the running-run pulse, never
 *   finish and are skipped.
 */
export async function assertNoSeriousAxeViolations(page: Page, label: string): Promise<void> {
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(page.locator("[data-aria-hidden='true']")).toHaveCount(0);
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
