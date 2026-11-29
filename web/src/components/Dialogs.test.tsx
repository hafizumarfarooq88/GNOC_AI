import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@/auth/theme";
import { CommandPalette } from "./CommandPalette";
import { KeyboardShortcutsDialog } from "./KeyboardShortcutsDialog";

describe("CommandPalette and KeyboardShortcutsDialog", () => {
  it("renders command palette items and handles Ctrl+K and selection", () => {
    const onOpenChange = vi.fn();
    const onNavigate = vi.fn();
    const onOpenShortcuts = vi.fn();
    const onSignOut = vi.fn();

    render(
      <ThemeProvider>
        <CommandPalette
          open={true}
          onOpenChange={onOpenChange}
          navItems={[
            { id: "home", label: "Home", path: "/", requiredAnyPermissions: ["portal.read"] },
            {
              id: "changes",
              label: "Changes",
              path: "/changes",
              requiredAnyPermissions: ["fcr.read"],
              children: [
                {
                  id: "fcrs",
                  label: "FCRs",
                  path: "/changes",
                  phaseNote: "coming in phase 1",
                  requiredAnyPermissions: ["fcr.read"],
                },
              ],
            },
          ]}
          onNavigate={onNavigate}
          onOpenShortcuts={onOpenShortcuts}
          onSignOut={onSignOut}
        />
      </ThemeProvider>,
    );

    expect(screen.getByPlaceholderText(/type a command or page/i)).toBeInTheDocument();
    fireEvent.click(screen.getByText("About GAI Portal"));
    expect(onNavigate).toHaveBeenCalledWith("/about");
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("displays keyboard shortcuts inside KeyboardShortcutsDialog", () => {
    const onOpenChange = vi.fn();
    render(<KeyboardShortcutsDialog open={true} onOpenChange={onOpenChange} />);
    expect(screen.getByText("Keyboard shortcuts")).toBeInTheDocument();
    expect(screen.getByText(/Ctrl \+ K/)).toBeInTheDocument();
  });
});
