import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { EmptyState, ErrorState, ForbiddenState, LoadingState } from "./StateViews";

describe("StateViews", () => {
  it("renders loading, empty, error, and 403 forbidden views with next steps", () => {
    render(
      <div>
        <LoadingState label="Loading portal profile..." />
        <EmptyState title="No active FCRs" description="Your queue is clear." />
        <ErrorState
          title="Could not reach GAI API"
          description="Verify API readiness."
          onRetry={vi.fn()}
        />
        <ForbiddenState username="alice.ungrouped" roles={[]} onSignOut={vi.fn()} />
      </div>,
    );

    expect(screen.getByText("Loading portal profile...")).toBeInTheDocument();
    expect(screen.getByText("No active FCRs")).toBeInTheDocument();
    expect(screen.getByText("Could not reach GAI API")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /retry/i })).toBeInTheDocument();
    expect(screen.getByText(/403/)).toBeInTheDocument();
    expect(screen.getByText(/alice\.ungrouped/)).toBeInTheDocument();
  });
});
