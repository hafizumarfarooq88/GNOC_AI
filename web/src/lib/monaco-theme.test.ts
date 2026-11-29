import { describe, expect, it, vi } from "vitest";
import { GAI_MONACO_DARK_THEME, GAI_MONACO_LIGHT_THEME, registerGaiMonacoThemes } from "./monaco-theme";

describe("Monaco themes", () => {
  it("registers gai-light and gai-dark themes mapped to GAI palette", () => {
    const defineTheme = vi.fn();
    registerGaiMonacoThemes({ editor: { defineTheme } });
    expect(defineTheme).toHaveBeenCalledWith("gai-light", GAI_MONACO_LIGHT_THEME);
    expect(defineTheme).toHaveBeenCalledWith("gai-dark", GAI_MONACO_DARK_THEME);
    expect(GAI_MONACO_LIGHT_THEME.colors["editor.background"]).toBe("#FFFFFF");
    expect(GAI_MONACO_DARK_THEME.colors["editor.background"]).toBe("#211E1F");
  });
});
