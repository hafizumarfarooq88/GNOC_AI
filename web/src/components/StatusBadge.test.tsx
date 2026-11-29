import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { StatusBadge } from "./StatusBadge";

describe("StatusBadge", () => {
  it("renders both text label and an SVG icon (never colour alone)", () => {
    const { container } = render(<StatusBadge status="Implemented" />);
    expect(screen.getByText("Implemented")).toBeInTheDocument();
    const svg = container.querySelector("svg");
    expect(svg).toBeInTheDocument();
    expect(svg).toHaveAttribute("aria-hidden", "true");
  });

  it("maps API health/readiness statuses to clear labels", () => {
    render(
      <div>
        <StatusBadge status="ok" />
        <StatusBadge status="fail" />
        <StatusBadge status="degraded" />
      </div>,
    );
    expect(screen.getByText("OK")).toBeInTheDocument();
    expect(screen.getByText("Fail")).toBeInTheDocument();
    expect(screen.getByText("Degraded")).toBeInTheDocument();
  });
});
