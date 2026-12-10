import React from "react";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { AppProviders } from "@/components/providers";
import { DashboardShell } from "@/components/dashboard-shell";

const PROXY_ORIGIN =
  process.env.LIVE_TEST_ORIGIN || "http://127.0.0.1:3000";

const realFetch = globalThis.fetch;
const cookieJar = new Map<string, string>();

function serializeCookies(): string {
  return Array.from(cookieJar.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

function captureSetCookie(res: Response): void {
  const headersAny = res.headers as unknown as {
    getSetCookie?: () => string[];
  };
  const rawList = headersAny.getSetCookie
    ? headersAny.getSetCookie()
    : res.headers.get("set-cookie")
    ? [res.headers.get("set-cookie") as string]
    : [];

  for (const raw of rawList) {
    const firstPair = raw.split(";")[0];
    const eq = firstPair.indexOf("=");
    if (eq > 0) {
      const name = firstPair.slice(0, eq).trim();
      const val = firstPair.slice(eq + 1).trim();
      if (!val || raw.includes("Max-Age=0")) {
        cookieJar.delete(name);
      } else {
        cookieJar.set(name, val);
      }
    }
  }
  Object.defineProperty(document, "cookie", {
    writable: true,
    value: serializeCookies(),
  });
}

describe("Live Full-Stack 12-Step Analyst Workflow (Next.js Proxy -> FastAPI)", () => {
  beforeEach(() => {
    cookieJar.clear();
    Object.defineProperty(document, "cookie", { writable: true, value: "" });
    // Mock ResizeObserver for Recharts & React Flow in jsdom
    globalThis.ResizeObserver = class ResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
    window.confirm = vi.fn(() => true);

    globalThis.fetch = async (
      input: RequestInfo | URL,
      init?: RequestInit
    ): Promise<Response> => {
      const urlStr =
        typeof input === "string"
          ? input.startsWith("http")
            ? input
            : `${PROXY_ORIGIN}${input}`
          : input.toString();

      const headers = new Headers(init?.headers || {});
      const cookieHeader = serializeCookies();
      if (cookieHeader) {
        headers.set("Cookie", cookieHeader);
      }

      const res = await realFetch(urlStr, {
        ...init,
        headers,
      });
      captureSetCookie(res);
      return res;
    };
  });

  afterAll(() => {
    globalThis.fetch = realFetch;
    cleanup();
  });

  it(
    "executes all 12 steps against the live running Next.js + FastAPI servers",
    async (ctx) => {
      const liveUp = await realFetch(`${PROXY_ORIGIN}/api/v1/health/ready`, {
        signal: AbortSignal.timeout(3000),
      })
        .then((r) => r.ok)
        .catch(() => false);
      if (!liveUp) {
        ctx.skip();
        return;
      }

      render(
        <AppProviders>
          <DashboardShell />
        </AppProviders>
      );

      // Step 1 & 2: Unauthenticated gateway loads -> sign in as Administrator
      const emailInput = await screen.findByLabelText("Work email");
      const passwordInput = screen.getByLabelText("Password");
      fireEvent.change(emailInput, {
        target: { value: "admin@cloudsentinel.local" },
      });
      fireEvent.change(passwordInput, {
        target: { value: "Admin!CloudSentinel#2026" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Sign In" }));

      // Step 3: Overview dashboard loads real persisted metrics
      await waitFor(() => {
        expect(
          screen.getByRole("heading", { name: "Overview" })
        ).toBeInTheDocument();
      });
      expect(await screen.findByText("Processed Events")).toBeInTheDocument();

      // Step 4: Navigate to Data Sources and trigger full synthetic dataset import
      fireEvent.click(screen.getAllByRole("button", { name: "Data Sources" })[0]);
      expect(
        await screen.findByRole("heading", { name: "Data Sources" })
      ).toBeInTheDocument();
      const loadScenarioBtn = await screen.findByRole("button", {
        name: /Load Full Attack Scenario/i,
      });
      fireEvent.click(loadScenarioBtn);
      expect(
        await screen.findByText(/Imported synthetic dataset/i)
      ).toBeInTheDocument();

      // Step 5: Navigate to Events Explorer & inspect normalized OCSF v1.1 modal
      fireEvent.click(
        screen.getAllByRole("button", { name: "Events Explorer" })[0]
      );
      expect(
        await screen.findByRole("heading", { name: "Events Explorer" })
      ).toBeInTheDocument();
      const inspectBtns = await screen.findAllByRole("button", {
        name: /JSON \/ OCSF/i,
      });
      expect(inspectBtns.length).toBeGreaterThan(0);
      fireEvent.click(inspectBtns[0]);
      expect(
        await screen.findByRole("dialog", { name: "Normalized Event Details" })
      ).toBeInTheDocument();
      expect(
        await screen.findByText(/OCSF v1\.1\.0 Mapped Representation/i)
      ).toBeInTheDocument();

      // Step 6 & 7: Navigate to Findings -> open Investigation Centre
      fireEvent.click(screen.getAllByRole("button", { name: "Findings" })[0]);
      expect(
        await screen.findByRole("heading", { name: "Findings" })
      ).toBeInTheDocument();
      const investigateBtns = await screen.findAllByRole("button", {
        name: /Investigate/i,
      });
      expect(investigateBtns.length).toBeGreaterThan(0);
      fireEvent.click(investigateBtns[0]);

      expect(
        await screen.findByRole("heading", { name: "Investigation Centre" })
      ).toBeInTheDocument();

      // Step 8: Update finding status to Investigating
      const statusSelect = await screen.findByLabelText("Finding Status");
      fireEvent.change(statusSelect, { target: { value: "Investigating" } });
      expect(
        await screen.findByText(/Finding status updated/i)
      ).toBeInTheDocument();

      // Step 9: Persist an investigation note
      const uniqueNote = `Confirmed unauthorized CreateAccessKey + PassRole escalation (${Date.now()}).`;
      const noteInput = screen.getByLabelText(/Add Investigation Note/i);
      fireEvent.change(noteInput, {
        target: {
          value: uniqueNote,
        },
      });
      fireEvent.click(screen.getByRole("button", { name: "Save Note" }));
      expect(await screen.findByText(uniqueNote)).toBeInTheDocument();

      // Step 10: Verify JSON & CSV report export endpoints return real payloads via proxy
      const findingExportCheck = await globalThis.fetch(
        "/api/v1/findings?page=1&page_size=1"
      );
      const findingListJson = (await findingExportCheck.json()) as {
        items: Array<{ id: string }>;
      };
      const fid = findingListJson.items[0].id;
      const jsonExportRes = await globalThis.fetch(
        `/api/v1/reports/findings/${fid}?format=json`
      );
      expect(jsonExportRes.status).toBe(200);
      const reportBody = (await jsonExportRes.json()) as {
        report_schema: string;
      };
      expect(reportBody.report_schema).toBe(
        "cloudsentinel.investigation.report/v1"
      );

      const csvExportRes = await globalThis.fetch(
        `/api/v1/reports/findings/${fid}?format=csv`
      );
      expect(csvExportRes.status).toBe(200);
      const csvText = await csvExportRes.text();
      expect(csvText).toContain("SECTION,FIELD,VALUE");

      // Step 11: Inspect Identity Centre & Attack Graph
      fireEvent.click(
        screen.getAllByRole("button", { name: "Identity Centre" })[0]
      );
      expect(
        await screen.findByText(/IAM Principals & Sensitive Assets/i)
      ).toBeInTheDocument();

      fireEvent.click(
        screen.getAllByRole("button", { name: "Attack Graph" })[0]
      );
      expect(
        await screen.findByText(/Potential Access Paths/i)
      ).toBeInTheDocument();

      // Step 12: Sign out -> sign in as read-only Viewer -> verify RBAC enforcement
      fireEvent.click(screen.getByRole("button", { name: "Sign Out" }));
      const viewerEmail = await screen.findByLabelText("Work email");
      const viewerPass = screen.getByLabelText("Password");
      fireEvent.change(viewerEmail, {
        target: { value: "viewer@cloudsentinel.local" },
      });
      fireEvent.change(viewerPass, {
        target: { value: "Viewer!CloudSentinel#2026" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Sign In" }));

      expect(await screen.findByText("Role: Viewer")).toBeInTheDocument();
      // Backend must also reject Viewer write attempt with 403
      const csrf = cookieJar.get("cs_csrf") || "";
      const forbiddenWrite = await globalThis.fetch(
        `/api/v1/findings/${fid}/notes`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf,
          },
          body: JSON.stringify({
            body: "Should be blocked",
            note_type: "analyst_note",
          }),
        }
      );
      expect(forbiddenWrite.status).toBe(403);
    },
    30_000
  );
});
