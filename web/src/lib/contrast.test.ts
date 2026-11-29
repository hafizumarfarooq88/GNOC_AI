import { describe, expect, it } from "vitest";
import { DESIGN_CONTRAST_CHECKS, contrastRatio } from "./contrast";

describe("WCAG 2.2 AA contrast verification (design-system §3, §7, §9.2)", () => {
  it("computes exact known WCAG contrast ratios", () => {
    expect(contrastRatio("#045081", "#FFFFFF")).toBeGreaterThan(8.0);
    expect(contrastRatio("#211E1F", "#F8F9FA")).toBeGreaterThan(15.0);
    expect(contrastRatio("#FFFFFF", "#FFFFFF")).toBeCloseTo(1.0, 2);
  });

  it("passes >= 4.5:1 for all text pairs and >= 3:1 for all non-text pairs (light and dark)", () => {
    for (const item of DESIGN_CONTRAST_CHECKS) {
      const ratio = contrastRatio(item.fg, item.bg);
      const min = item.kind === "text" ? 4.5 : 3.0;
      expect(
        ratio,
        `${item.theme} ${item.name} (${item.fg} on ${item.bg}) ratio=${ratio.toFixed(2)} < ${min}`,
      ).toBeGreaterThanOrEqual(min);
    }
  });
});
