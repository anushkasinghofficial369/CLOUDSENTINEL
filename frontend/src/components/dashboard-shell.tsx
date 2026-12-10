"use client";

import React, { useState } from "react";
import {
  Activity,
  AlertTriangle,
  Database,
  FileSearch,
  GitBranch,
  LayoutDashboard,
  LogOut,
  Moon,
  Settings,
  Shield,
  Sun,
  Users,
} from "lucide-react";
import { apiRequest } from "@/lib/api-client";
import { useAuth } from "@/components/providers";
import { LoginGateway } from "@/components/login-gateway";
import { LoadingPanel } from "@/components/ui-primitives";
import { ConsoleErrorBoundary } from "@/components/error-boundary";
import { OverviewView } from "@/features/overview-view";
import { EventsExplorerView } from "@/features/events-explorer-view";
import {
  FindingsView,
  InvestigationCentreView,
} from "@/features/findings-and-investigation";
import { AttackGraphView } from "@/features/attack-graph-view";
import {
  DataSourcesView,
  DetectionRulesView,
  IdentityCentreView,
  SettingsAndAuditView,
} from "@/features/intelligence-and-admin";
import { useDashboardNavigation } from "@/hooks/use-dashboard-navigation";
import type { SessionProfile } from "@/types/api";

export type NavSectionId =
  | "overview"
  | "events"
  | "findings"
  | "identities"
  | "graph"
  | "rules"
  | "sources"
  | "investigations"
  | "settings";

const NAV_ITEMS: Array<{
  id: NavSectionId;
  label: string;
  group: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    id: "overview",
    label: "Overview",
    group: "Operations",
    icon: LayoutDashboard,
  },
  {
    id: "events",
    label: "Events Explorer",
    group: "Operations",
    icon: Activity,
  },
  {
    id: "findings",
    label: "Findings",
    group: "Operations",
    icon: AlertTriangle,
  },
  {
    id: "investigations",
    label: "Investigation Centre",
    group: "Operations",
    icon: FileSearch,
  },
  {
    id: "identities",
    label: "Identity Centre",
    group: "Intelligence",
    icon: Users,
  },
  {
    id: "graph",
    label: "Attack Graph",
    group: "Intelligence",
    icon: GitBranch,
  },
  {
    id: "rules",
    label: "Detection Rules",
    group: "Intelligence",
    icon: Shield,
  },
  {
    id: "sources",
    label: "Data Sources",
    group: "Administration",
    icon: Database,
  },
  {
    id: "settings",
    label: "Settings & Audit",
    group: "Administration",
    icon: Settings,
  },
];

export function DashboardShell() {
  const { session, loading, theme, toggleTheme, setSessionDirect } = useAuth();
  const { activePage, setActivePage } = useDashboardNavigation();
  const [activeFindingId, setActiveFindingId] = useState<string | null>(null);

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-[#080d16]">
        <LoadingPanel label="Initializing CloudSentinel session..." />
      </div>
    );
  }

  if (!session) {
    return <LoginGateway />;
  }

  const handleLogout = async () => {
    try {
      await apiRequest("/auth/logout", { method: "POST" });
    } finally {
      setSessionDirect(null);
    }
  };

  const handleWorkspaceChange = async (workspaceId: string) => {
    const updated = await apiRequest<SessionProfile>("/auth/switch-workspace", {
      method: "POST",
      body: JSON.stringify({ workspace_id: workspaceId }),
    });
    setSessionDirect(updated);
    setActiveFindingId(null);
  };

  const openInvestigation = (findingId: string) => {
    setActiveFindingId(findingId);
    setActivePage("investigations");
  };

  const activeNavMeta =
    NAV_ITEMS.find((n) => n.id === activePage) || NAV_ITEMS[0];

  const groups = ["Operations", "Intelligence", "Administration"];

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#080d16] text-slate-900 dark:text-slate-100">
      <aside
        aria-label="Primary navigation"
        className="w-64 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1220] flex flex-col justify-between p-4 hidden md:flex"
      >
        <div className="space-y-6">
          <div className="flex items-center gap-2.5 px-2 pt-1">
            <div className="h-8 w-8 rounded-lg bg-teal-600 text-white flex items-center justify-center font-bold">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <div className="font-bold text-sm tracking-tight">
                CLOUDSENTINEL
              </div>
              <div className="text-[10px] text-slate-500 uppercase tracking-wider">
                Identity &amp; Threat Defense
              </div>
            </div>
          </div>

          <div className="px-2">
            <label
              htmlFor="workspace-switcher"
              className="block text-[10px] uppercase tracking-wider text-slate-500 font-semibold mb-1"
            >
              Isolated Workspace
            </label>
            <select
              id="workspace-switcher"
              value={session.active_workspace.id}
              onChange={(e) => void handleWorkspaceChange(e.target.value)}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-2.5 py-1.5 text-xs font-medium"
            >
              {session.workspaces.map((ws) => (
                <option key={ws.id} value={ws.id}>
                  {ws.name}
                </option>
              ))}
            </select>
          </div>

          <nav className="space-y-4">
            {groups.map((grp) => (
              <div key={grp}>
                <div className="px-2.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                  {grp}
                </div>
                <div className="space-y-0.5">
                  {NAV_ITEMS.filter((i) => i.group === grp).map((item) => {
                    const Icon = item.icon;
                    const isCurrent = activePage === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => setActivePage(item.id)}
                        className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium transition ${
                          isCurrent
                            ? "bg-teal-600/15 text-teal-700 dark:text-teal-300 font-semibold"
                            : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60"
                        }`}
                      >
                        <Icon className="h-4 w-4 shrink-0" />
                        <span>{item.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </nav>
        </div>

        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5 text-xs">
          <div className="px-2">
            <div className="font-semibold truncate">{session.full_name}</div>
            <div className="text-[11px] text-slate-500 truncate">
              {session.email}
            </div>
            <span className="inline-block mt-1 px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[10px] font-semibold">
              Role: {session.role}
            </span>
          </div>
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="w-full flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="border-b border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-[#0b1220]/80 backdrop-blur px-6 py-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-[11px] uppercase tracking-wider text-slate-500">
              {session.active_workspace.name} / {activeNavMeta.group}
            </div>
            <h1 className="text-lg font-bold">{activeNavMeta.label}</h1>
          </div>

          <div className="flex items-center gap-2.5">
            {session.demo_environment && (
              <span className="px-2.5 py-1 rounded-full border border-teal-500/30 bg-teal-500/10 text-teal-700 dark:text-teal-300 text-[11px] font-medium">
                Synthetic Telemetry Mode
              </span>
            )}
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle color theme"
              className="p-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              {theme === "dark" ? (
                <Sun className="h-4 w-4" />
              ) : (
                <Moon className="h-4 w-4" />
              )}
            </button>
          </div>

          <div className="w-full flex md:hidden overflow-x-auto gap-1.5 pt-2">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setActivePage(item.id)}
                className={`px-2.5 py-1 rounded text-xs whitespace-nowrap ${
                  activePage === item.id
                    ? "bg-teal-600 text-white font-semibold"
                    : "border border-slate-300 dark:border-slate-700"
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
        </header>

        <main className="flex-1 p-6 max-w-[1440px] w-full mx-auto">
          <ConsoleErrorBoundary viewKey={`${session.active_workspace.id}:${activePage}`}>
            {activePage === "overview" && (
              <OverviewView
                onNavigate={(p) => setActivePage(p as NavSectionId)}
              />
            )}
            {activePage === "events" && <EventsExplorerView />}
            {activePage === "findings" && (
              <FindingsView onOpenInvestigation={openInvestigation} />
            )}
            {activePage === "investigations" && (
              <InvestigationCentreView
                selectedFindingId={activeFindingId}
                onSelectFinding={setActiveFindingId}
              />
            )}
            {activePage === "identities" && (
              <IdentityCentreView
                onNavigateGraph={() => setActivePage("graph")}
                onNavigateSources={() => setActivePage("sources")}
              />
            )}
            {activePage === "graph" && (
              <AttackGraphView
                onNavigateSources={() => setActivePage("sources")}
              />
            )}
            {activePage === "rules" && <DetectionRulesView />}
            {activePage === "sources" && <DataSourcesView />}
            {activePage === "settings" && <SettingsAndAuditView />}
          </ConsoleErrorBoundary>
        </main>
      </div>
    </div>
  );
}
