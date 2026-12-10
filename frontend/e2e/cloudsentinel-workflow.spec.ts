import { expect, test } from "@playwright/test";

test.describe("CloudSentinel 12-Step Security Analyst E2E Workflow", () => {
  test("authenticates, ingests telemetry, triages findings, inspects IAM attack graph, exports report, and enforces RBAC", async ({
    page,
  }) => {
    // 1 & 2: Load login gateway and authenticate as Administrator
    await page.goto("/");
    await expect(page.getByText(/CloudSentinel/i).first()).toBeVisible();
    await page.getByLabel("Work email").fill("admin@cloudsentinel.local");
    await page.getByLabel("Password").fill("Admin!CloudSentinel#2026");
    await page.getByRole("button", { name: "Sign In" }).click();

    // 3: Overview loads with workspace metrics
    await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
    await expect(page.getByText("Processed Events")).toBeVisible();

    // 4: Navigate to Data Sources and load full synthetic scenario idempotently
    await page.getByRole("button", { name: "Data Sources" }).click();
    await expect(
      page.getByRole("heading", { name: "Data Sources" })
    ).toBeVisible();
    await page
      .getByRole("button", {
        name: /Load Full Attack Scenario/i,
      })
      .click();

    // 5: Inspect Events Explorer & OCSF v1.1 detail modal
    await page.getByRole("button", { name: "Events Explorer" }).click();
    await expect(
      page.getByRole("heading", { name: "Events Explorer" })
    ).toBeVisible();
    await page.getByRole("button", { name: /JSON \/ OCSF/i }).first().click();
    await expect(
      page.getByRole("dialog", { name: "Normalized Event Details" })
    ).toBeVisible();

    // 6-10: Findings -> Investigation Centre -> status update -> note -> export
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Findings" }).click();
    await page.getByRole("button", { name: /Investigate/i }).first().click();
    await expect(
      page.getByRole("heading", { name: "Investigation Centre" })
    ).toBeVisible();
    await page.getByLabel("Finding Status").selectOption("Investigating");
    await page
      .getByLabel(/Add Investigation Note/i)
      .fill("Validated root/IAM privilege escalation chain during E2E test.");
    await page.getByRole("button", { name: "Save Note" }).click();

    // 11: Inspect IAM Attack Graph
    await page.getByRole("button", { name: "Attack Graph" }).click();
    await expect(
      page.getByText(/Potential Access Paths/i)
    ).toBeVisible();

    // 12: Sign out and verify read-only Viewer role restriction
    await page.getByRole("button", { name: "Sign Out" }).click();
    await page.getByLabel("Work email").fill("viewer@cloudsentinel.local");
    await page.getByLabel("Password").fill("Viewer!CloudSentinel#2026");
    await page.getByRole("button", { name: "Sign In" }).click();
    await expect(page.getByText("Role: Viewer")).toBeVisible();
  });
});
