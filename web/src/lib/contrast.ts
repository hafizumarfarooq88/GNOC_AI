export interface ContrastCheckPair {
  theme: "light" | "dark";
  name: string;
  fg: string;
  bg: string;
  kind: "text" | "non-text";
}

function linearizeChannel(channelByte: number): number {
  const srgb = channelByte / 255;
  return srgb <= 0.03928 ? srgb / 12.92 : Math.pow((srgb + 0.055) / 1.055, 2.4);
}

export function relativeLuminance(hex: string): number {
  const clean = hex.replace(/^#/, "");
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) {
    throw new Error(`Invalid 6-digit hex colour: ${hex}`);
  }
  const r = linearizeChannel(parseInt(clean.slice(0, 2), 16));
  const g = linearizeChannel(parseInt(clean.slice(2, 4), 16));
  const b = linearizeChannel(parseInt(clean.slice(4, 6), 16));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

/**
 * Every colour pair declared in docs/design/design-system.md §2, §3, and §7.
 */
export const DESIGN_CONTRAST_CHECKS: readonly ContrastCheckPair[] = [
  // Light mode core tokens (§2)
  { theme: "light", name: "charcoal on canvas", fg: "#211E1F", bg: "#F8F9FA", kind: "text" },
  { theme: "light", name: "charcoal on card", fg: "#211E1F", bg: "#FFFFFF", kind: "text" },
  { theme: "light", name: "deep blue on white", fg: "#045081", bg: "#FFFFFF", kind: "text" },
  { theme: "light", name: "white on deep blue primary button", fg: "#FFFFFF", bg: "#045081", kind: "text" },
  { theme: "light", name: "white on charcoal top bar", fg: "#FFFFFF", bg: "#211E1F", kind: "text" },
  { theme: "light", name: "warm grey on white", fg: "#766E65", bg: "#FFFFFF", kind: "text" },
  { theme: "light", name: "warm grey on canvas", fg: "#766E65", bg: "#F8F9FA", kind: "text" },
  { theme: "light", name: "destructive on white", fg: "#B91C1C", bg: "#FFFFFF", kind: "text" },
  { theme: "light", name: "brand red underline on charcoal", fg: "#D92429", bg: "#211E1F", kind: "non-text" },
  { theme: "light", name: "deep blue focus ring on canvas", fg: "#045081", bg: "#F8F9FA", kind: "non-text" },
  // Light mode status badges (§3)
  { theme: "light", name: "healthy badge", fg: "#047857", bg: "#ECFDF5", kind: "text" },
  { theme: "light", name: "warning badge", fg: "#78350F", bg: "#FFFBEB", kind: "text" },
  { theme: "light", name: "critical badge", fg: "#991B1B", bg: "#FEF2F2", kind: "text" },
  { theme: "light", name: "neutral badge", fg: "#52525B", bg: "#F4F4F5", kind: "text" },
  { theme: "light", name: "info badge (steelBlue-dark)", fg: "#3B699C", bg: "#EDF3FA", kind: "text" },
  { theme: "light", name: "scheduled badge (teal-dark)", fg: "#026262", bg: "#E6F3F3", kind: "text" },
  { theme: "light", name: "AI / agent badge", fg: "#045081", bg: "#F0F9FF", kind: "text" },
  // Dark mode core tokens (§7)
  { theme: "dark", name: "foreground on canvas", fg: "#F8F9FA", bg: "#171516", kind: "text" },
  { theme: "dark", name: "foreground on card", fg: "#F8F9FA", bg: "#211E1F", kind: "text" },
  { theme: "dark", name: "muted foreground on card", fg: "#C8C4C0", bg: "#211E1F", kind: "text" },
  { theme: "dark", name: "white on primary button", fg: "#FFFFFF", bg: "#3B699C", kind: "text" },
  { theme: "dark", name: "primary accent link on canvas", fg: "#7DD3FC", bg: "#171516", kind: "text" },
  { theme: "dark", name: "primary accent link on card", fg: "#7DD3FC", bg: "#211E1F", kind: "text" },
  { theme: "dark", name: "steel blue ring on canvas", fg: "#4D81BD", bg: "#171516", kind: "non-text" },
  { theme: "dark", name: "steel blue ring on card", fg: "#4D81BD", bg: "#211E1F", kind: "non-text" },
  // Dark mode status badges (§7)
  { theme: "dark", name: "healthy badge dark", fg: "#6EE7B7", bg: "#022C22", kind: "text" },
  { theme: "dark", name: "warning badge dark", fg: "#FCD34D", bg: "#451A03", kind: "text" },
  { theme: "dark", name: "critical badge dark", fg: "#FCA5A5", bg: "#450A0A", kind: "text" },
  { theme: "dark", name: "neutral badge dark", fg: "#D4D4D8", bg: "#18181B", kind: "text" },
  { theme: "dark", name: "info badge dark", fg: "#93C5FD", bg: "#172554", kind: "text" },
  { theme: "dark", name: "scheduled badge dark", fg: "#5EEAD4", bg: "#042F2E", kind: "text" },
  { theme: "dark", name: "AI / agent badge dark", fg: "#7DD3FC", bg: "#082F49", kind: "text" },
];
