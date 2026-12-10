"use client";

import React from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, AlertOctagon, Database, ShieldAlert } from "lucide-react";
import { apiRequest } from "@/lib/api-client";
import {
  EmptyState,
  ErrorBanner,
  LoadingPanel,
  RiskScorePill,
  StatusBadge,
} from "@/components/ui-primitives";
import type { EventSummary } from "@/types/api";

interface OverviewResponse {
  metrics: {
    total_events: number;
    new_findings: number;
    open_findings: number;
    critical_and_high_findings: number;
    enabled_rules: number;
  };
  severity_distribution: Array<{ severity: string; count: number }>;
  risk_distribution: Array<{ bucket: string; count: number }>;
  recent_activity: EventSummary[];
  top_risky_identities: Array<{
    id: string;
    name: string;
    arn: string;
    entity_type: string;
    privilege_level: string;
    risk_score: number;
  }>;
  recent_ingestion_jobs: Array<{
    id: string;
    source_name: string;
    status: string;
    processed_records: number;
    duplicate_records: number;
    failed_records: number;
    findings_generated: number;
    created_at: string;
  }>;
  rule_activity: Array<{ rule_id: string; rule_name: string; triggers: number }>;
}

export function OverviewView({
  onNavigate,
}: {
  onNavigate: (page: string) => void;
}) {
  const { data, isLoading, isError, error, refetch } =
    useQuery<OverviewResponse>({
      queryKey: ["overview"],
      queryFn: () => apiRequest<OverviewResponse>("/overview"),
    });

  if (isLoading) return <LoadingPanel label="Aggregating workspace security posture..." />;
  if (isError || !data)
    return (
      <ErrorBanner
        message={(error as Error)?.message || "Could not load overview."}
        onRetry={() => void refetch()}
      />
    );

  const cards = [
    {
      label: "Processed Events",
      value: data.metrics.total_events,
      sub: "Normalized CloudTrail & OCSF v1.1",
      icon: Database,
      target: "events",
    },
    {
      label: "New Unreviewed Findings",
      value: data.metrics.new_findings,
      sub: `${data.metrics.open_findings} total active alerts`,
      icon: ShieldAlert,
      target: "findings",
    },
    {
      label: "Critical & High Findings",
      value: data.metrics.critical_and_high_findings,
      sub: "Priority analyst triage queue",
      icon: AlertOctagon,
      target: "findings",
    },
    {
      label: "Enabled Detection Rules",
      value: data.metrics.enabled_rules,
      sub: "Deterministic YAML ruleset",
      icon: Activity,
      target: "rules",
    },
  ];

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <button
              key={c.label}
              type="button"
              onClick={() => onNavigate(c.target)}
              className="text-left rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 hover:border-teal-500/60 transition"
            >
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>{c.label}</span>
                <Icon className="h-4 w-4 text-teal-600 dark:text-teal-400" />
              </div>
              <div className="text-3xl font-bold mt-2 tracking-tight">
                {c.value}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1.5">
                {c.sub}
              </div>
            </button>
          );
        })}
      </div>

      {data.metrics.total_events === 0 &&
        data.top_risky_identities.length === 0 && (
          <EmptyState
            title="Workspace Telemetry Empty"
            description="Load the synthetic cloud attack scenario or upload CloudTrail JSON/JSONL and IAM inventory snapshots in Data Sources."
            action={
              <button
                type="button"
                onClick={() => onNavigate("sources")}
                className="px-4 py-2 rounded-lg bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold"
              >
                Import Synthetic Scenario or Telemetry
              </button>
            }
          />
        )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5">
          <h2 className="text-sm font-semibold mb-1">
            Composite Risk Score Distribution
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Open findings bucketed by explainable weighted risk score (0–100)
          </p>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.risk_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="bucket" tick={{ fontSize: 11, fill: "#94a3b8" }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "#94a3b8" }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f1726",
                    borderColor: "#1e293b",
                    color: "#f1f5f9",
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="count" fill="#14b8a6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5">
          <h2 className="text-sm font-semibold mb-1">
            Detection Catalogue Trigger Volume
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Findings generated per deterministic YAML detection rule
          </p>
          {data.rule_activity.length === 0 ? (
            <p className="text-xs text-slate-500 py-16 text-center">
              No detection triggers recorded yet.
            </p>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.rule_activity}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="rule_id" tick={{ fontSize: 10, fill: "#94a3b8" }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "#94a3b8" }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f1726",
                      borderColor: "#1e293b",
                      color: "#f1f5f9",
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="triggers" fill="#0ea5e9" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] overflow-hidden">
          <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold">Recent Normalized Cloud Activity</h2>
            <button
              type="button"
              onClick={() => onNavigate("events")}
              className="text-xs text-teal-600 dark:text-teal-400 font-medium hover:underline"
            >
              Open Events Explorer →
            </button>
          </div>
          {data.recent_activity.length === 0 ? (
            <p className="text-xs text-slate-500 p-8 text-center">
              No normalized events stored in this workspace.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-[11px] uppercase text-slate-500">
                    <th className="p-3">UTC Time</th>
                    <th className="p-3">Operation</th>
                    <th className="p-3">Principal</th>
                    <th className="p-3">Source IP</th>
                    <th className="p-3">Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {data.recent_activity.map((ev) => (
                    <tr
                      key={ev.id}
                      className="border-b border-slate-100 dark:border-slate-800/60"
                    >
                      <td className="p-3 font-mono text-[11px] text-slate-500">
                        {new Date(ev.event_time).toISOString().replace("T", " ").slice(0, 19)}
                      </td>
                      <td className="p-3 font-medium">{ev.event_name}</td>
                      <td className="p-3">{ev.principal_id}</td>
                      <td className="p-3 font-mono text-[11px]">
                        {ev.source_ip || "—"}
                      </td>
                      <td className="p-3">
                        <span
                          className={
                            ev.outcome === "failure"
                              ? "text-red-500 font-medium"
                              : "text-emerald-500 font-medium"
                          }
                        >
                          {ev.outcome}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="space-y-5">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-4">
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-semibold">Top Risky Identities</h2>
              <button
                type="button"
                onClick={() => onNavigate("identities")}
                className="text-xs text-teal-600 dark:text-teal-400 hover:underline"
              >
                Identity Centre →
              </button>
            </div>
            {data.top_risky_identities.length === 0 ? (
              <p className="text-xs text-slate-500 py-4">
                Import an IAM inventory fixture to rank identities.
              </p>
            ) : (
              <div className="space-y-2.5">
                {data.top_risky_identities.map((ident) => (
                  <div
                    key={ident.id}
                    className="flex items-center justify-between text-xs border-b border-slate-100 dark:border-slate-800/60 pb-2 last:border-0"
                  >
                    <div className="min-w-0 pr-2">
                      <div className="font-medium truncate">{ident.name}</div>
                      <div className="text-[11px] text-slate-500 uppercase">
                        {ident.entity_type} · {ident.privilege_level}
                      </div>
                    </div>
                    <RiskScorePill score={ident.risk_score} />
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-4">
            <h2 className="text-sm font-semibold mb-3">Recent Ingestion Jobs</h2>
            {data.recent_ingestion_jobs.length === 0 ? (
              <p className="text-xs text-slate-500 py-3">No imports executed yet.</p>
            ) : (
              <div className="space-y-2.5">
                {data.recent_ingestion_jobs.map((j) => (
                  <div
                    key={j.id}
                    className="flex items-center justify-between text-xs border-b border-slate-100 dark:border-slate-800/60 pb-2 last:border-0"
                  >
                    <div className="min-w-0 pr-2">
                      <div className="font-medium truncate">{j.source_name}</div>
                      <div className="text-[11px] text-slate-500">
                        +{j.processed_records} events · {j.findings_generated} findings
                      </div>
                    </div>
                    <StatusBadge status={j.status} />
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
