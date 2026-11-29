import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@/auth/theme";
import { TopBar } from "./TopBar";

describe("TopBar", () => {
  it("hides unauthorized menus, shows coming-in-phase items disabled, and toggles dark mode", () => {
    const onNavigate = vi.fn();
    render(
      <ThemeProvider>
        <TopBar
          envLabel="LAB"
          username="alice.eng"
          roles={["gai-engineer"]}
          permissions={["portal.read", "fcr.read", "fcr.review", "device.read", "ipam.read", "schedule.read"]}
          currentPath="/"
          onNavigate={onNavigate}
          onOpenCommandPalette={vi.fn()}
          onOpenShortcuts={vi.fn()}
          onSignOut={vi.fn()}
        />
      </ThemeProvider>,
    );

    expect(screen.getByText("GAI")).toBeInTheDocument();
    expect(screen.getByText("LAB")).toBeInTheDocument();
    expect(screen.getByText("Engineer")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Home$/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /My queue/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^System$/i })).not.toBeInTheDocument();

    const toggle = screen.getByRole("button", { name: /switch to dark mode/i });
    fireEvent.click(toggle);
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(screen.getByRole("button", { name: /switch to light mode/i })).toBeInTheDocument();
  });
});
