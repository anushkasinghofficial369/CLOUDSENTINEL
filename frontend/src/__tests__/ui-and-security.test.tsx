import React from "react";
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import {
  EmptyState,
  ErrorBanner,
  PaginationControls,
  RiskScorePill,
  SeverityBadge,
  StatusBadge,
} from "@/components/ui-primitives";
import { getCsrfCookie } from "@/lib/api-client";

describe("CloudSentinel UI Primitives & Security Helpers", () => {
  it("renders severity badges with accessible text", () => {
    render(
      <div>
        <SeverityBadge severity="Critical" />
        <SeverityBadge severity="Medium" />
      </div>
    );
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("Medium")).toBeInTheDocument();
  });

  it("renders finding lifecycle status badges and risk pills", () => {
    render(
      <div>
        <StatusBadge status="Investigating" />
        <RiskScorePill score={92} />
        <RiskScorePill score={28} />
      </div>
    );
    expect(screen.getByText("Investigating")).toBeInTheDocument();
    expect(screen.getByText("92.0")).toBeInTheDocument();
    expect(screen.getByText("28.0")).toBeInTheDocument();
  });

  it("handles empty state and error retry actions cleanly", () => {
    const onRetry = vi.fn();
    render(
      <div>
        <EmptyState
          title="No Telemetry Loaded"
          description="Upload CloudTrail JSON to begin."
        />
        <ErrorBanner message="Temporary API timeout" onRetry={onRetry} />
      </div>
    );
    expect(screen.getByText("No Telemetry Loaded")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /retry/i }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it("handles pagination boundaries accurately", () => {
    const onPageChange = vi.fn();
    render(
      <PaginationControls
        page={2}
        totalPages={3}
        total={55}
        onPageChange={onPageChange}
      />
    );
    expect(screen.getByText(/Page 2 of 3/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /next/i }));
    expect(onPageChange).toHaveBeenCalledWith(3);
    fireEvent.click(screen.getByRole("button", { name: /previous/i }));
    expect(onPageChange).toHaveBeenCalledWith(1);
  });

  it("extracts csrf cookie value safely", () => {
    Object.defineProperty(document, "cookie", {
      writable: true,
      value: "other_cookie=abc; cs_csrf=test-csrf-token-123",
    });
    expect(getCsrfCookie()).toBe("test-csrf-token-123");
  });
});
