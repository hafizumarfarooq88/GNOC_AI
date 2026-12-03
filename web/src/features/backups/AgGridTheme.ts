import { AllCommunityModule, ModuleRegistry, themeQuartz } from "ag-grid-community";

let modulesRegistered = false;

export function registerAgGridModules(): void {
  if (!modulesRegistered) {
    ModuleRegistry.registerModules([AllCommunityModule]);
    modulesRegistered = true;
  }
}

export function createGaiGridTheme() {
  return themeQuartz.withParams({
    backgroundColor: "hsl(var(--card))",
    foregroundColor: "hsl(var(--foreground))",
    chromeBackgroundColor: "hsl(var(--muted))",
    headerBackgroundColor: "hsl(var(--muted))",
    headerTextColor: "hsl(var(--foreground))",
    oddRowBackgroundColor: "hsl(var(--card))",
    borderColor: "hsl(var(--border))",
    rowHoverColor: "hsl(var(--accent))",
    fontFamily: "inherit",
  });
}
