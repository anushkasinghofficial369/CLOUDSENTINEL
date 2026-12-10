"use client";

import React, { useMemo, useState } from "react";
import {
  Background,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import { useQuery } from "@tanstack/react-query";
import { Download, Filter, GitBranch, Info } from "lucide-react";
import { apiRequest, downloadReportFile } from "@/lib/api-client";
import {
  EmptyState,
  ErrorBanner,
  LoadingPanel,
  RiskScorePill,
} from "@/components/ui-primitives";
import type { AttackGraphResponse, AttackPathItem } from "@/types/api";

const COLUMN_BY_TYPE: Record<string, number> = {
  external_principal: 0,
  user: 0,
  group: 1,
  role: 1,
  policy: 2,
  resource: 3,
};

export function AttackGraphView({
  onNavigateSources,
}: {
  onNavigateSources: () => void;
}) {
  const [identityFilter, setIdentityFilter] = useState("");
  const [resourceFilter, setResourceFilter] = useState("");
  const [selectedPath, setSelectedPath] = useState<AttackPathItem | null>(null);

  const queryParams = new URLSearchParams();
  if (identityFilter.trim()) queryParams.set("identity", identityFilter.trim());
  if (resourceFilter.trim()) queryParams.set("resource", resourceFilter.trim());
  const qs = queryParams.toString();

  const { data, isLoading, isError, error, refetch } =
    useQuery<AttackGraphResponse>({
      queryKey: ["attack-graph", qs],
      queryFn: () =>
        apiRequest<AttackGraphResponse>(
          `/attack-graph${qs ? `?${qs}` : ""}`
        ),
    });

  const { flowNodes, flowEdges } = useMemo(() => {
    if (!data?.nodes?.length) {
      return { flowNodes: [] as Node[], flowEdges: [] as Edge[] };
    }
    const highlightedIds = new Set(selectedPath?.nodes || []);
    const colCounts: Record<number, number> = { 0: 0, 1: 0, 2: 0, 3: 0 };

    const nodes: Node[] = data.nodes.map((n) => {
      const col = COLUMN_BY_TYPE[n.entity_type] ?? 1;
      const rowIdx = colCounts[col] || 0;
      colCounts[col] = rowIdx + 1;

      const isHighlighted =
        highlightedIds.size === 0 || highlightedIds.has(n.id);
      const borderColor = n.is_high_risk
        ? "#ef4444"
        : n.entity_type === "resource"
        ? "#f59e0b"
        : "#0d9488";

      return {
        id: n.id,
        position: { x: col * 300 + 30, y: rowIdx * 115 + 30 },
        data: {
          label: `${n.entity_type.toUpperCase()}: ${n.label} (Risk ${n.risk_score})`,
        },
        style: {
          border: `2px solid ${borderColor}`,
          borderRadius: "10px",
          padding: "10px 12px",
          fontSize: "11px",
          fontWeight: 600,
          width: 235,
          background: "#0f1726",
          color: "#f1f5f9",
          opacity: isHighlighted ? 1 : 0.3,
        },
      };
    });

    const edges: Edge[] = data.edges.map((e) => {
      const inSelectedPath =
        selectedPath &&
        selectedPath.nodes.includes(e.source) &&
        selectedPath.nodes.includes(e.target);

      const stroke =
        e.certainty === "partial" || e.certainty === "uncertain"
          ? "#f59e0b"
          : "#14b8a6";

      return {
        id: e.id,
        source: e.source,
        target: e.target,
        label: `${e.edge_type} [${e.certainty}]`,
        animated: Boolean(inSelectedPath || e.edge_type === "can_assume_role"),
        style: {
          stroke: inSelectedPath ? "#ef4444" : stroke,
          strokeWidth: inSelectedPath ? 2.6 : 1.6,
        },
        labelStyle: { fill: "#94a3b8", fontSize: 10 },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: inSelectedPath ? "#ef4444" : stroke,
        },
      };
    });

    return { flowNodes: nodes, flowEdges: edges };
  }, [data, selectedPath]);

  if (isLoading) return <LoadingPanel label="Computing IAM attack-path graph..." />;
  if (isError)
    return (
      <ErrorBanner
        message={(error as Error)?.message || "Failed to load attack graph."}
        onRetry={() => void refetch()}
      />
    );

  if (!data?.loaded) {
    return (
      <EmptyState
        title="No IAM Inventory Loaded in Active Workspace"
        description="Import an AWS IAM posture JSON snapshot or load the bundled synthetic scenario in Data Sources to analyze direct and transitive paths to sensitive resources."
        action={
          <button
            type="button"
            onClick={onNavigateSources}
            className="px-4 py-2 rounded-lg bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold"
          >
            Go to Data Sources
          </button>
        }
      />
    );
  }

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <Filter className="h-4 w-4 text-slate-400" />
          <input
            type="text"
            value={identityFilter}
            onChange={(e) => setIdentityFilter(e.target.value)}
            placeholder="Filter source identity (e.g. marcus)..."
            aria-label="Filter graph by identity"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs w-56"
          />
          <input
            type="text"
            value={resourceFilter}
            onChange={(e) => setResourceFilter(e.target.value)}
            placeholder="Filter sensitive resource (e.g. vault)..."
            aria-label="Filter graph by resource"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs w-56"
          />
          {selectedPath && (
            <button
              type="button"
              onClick={() => setSelectedPath(null)}
              className="px-2.5 py-1.5 rounded border border-slate-300 dark:border-slate-700 text-xs hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Clear path highlight
            </button>
          )}
        </div>

        <button
          type="button"
          onClick={() =>
            void downloadReportFile(
              "/attack-graph/export",
              "cloudsentinel-attack-graph.json"
            )
          }
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <Download className="h-3.5 w-3.5" />
          Export Graph JSON
        </button>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-[#080d16] h-[540px] overflow-hidden">
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            fitView
            proOptions={{ hideAttribution: true }}
          >
            <Background color="#1e293b" gap={20} />
            <Controls />
            <MiniMap
              nodeColor="#14b8a6"
              maskColor="rgba(8, 13, 22, 0.7)"
              style={{ backgroundColor: "#0f1726" }}
            />
          </ReactFlow>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-4 flex flex-col h-[540px]">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold flex items-center gap-1.5">
              <GitBranch className="h-4 w-4 text-teal-500" />
              Potential Access Paths ({data.attack_paths.length})
            </h2>
            <span className="text-[11px] text-amber-600 dark:text-amber-400 font-medium">
              Bounded Static Analysis
            </span>
          </div>

          <div className="flex-1 overflow-y-auto space-y-2.5 pr-1">
            {data.attack_paths.length === 0 ? (
              <p className="text-xs text-slate-500 py-8 text-center">
                No potential paths matched current identity/resource filters.
              </p>
            ) : (
              data.attack_paths.map((p) => {
                const active = selectedPath?.path_id === p.path_id;
                return (
                  <div
                    key={p.path_id}
                    onClick={() => setSelectedPath(active ? null : p)}
                    className={`cursor-pointer rounded-lg border p-3 transition text-xs ${
                      active
                        ? "border-teal-500 bg-teal-500/10"
                        : "border-slate-200 dark:border-slate-800 hover:border-slate-400 dark:hover:border-slate-600"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold truncate">
                        {p.source_label} → {p.target_label}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${
                          p.access_mode === "transitive"
                            ? "bg-purple-500/15 text-purple-600 dark:text-purple-300"
                            : "bg-sky-500/15 text-sky-600 dark:text-sky-300"
                        }`}
                      >
                        {p.access_mode} ({p.hop_count} hops)
                      </span>
                    </div>
                    <div className="mt-1.5 flex items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                      <span>Certainty: {p.certainty}</span>
                      <span>·</span>
                      <span className="truncate">
                        Actions:{" "}
                        {p.permissions_involved.slice(0, 3).join(", ") || "via policy"}
                      </span>
                    </div>
                    {active && (
                      <div className="mt-2.5 pt-2.5 border-t border-slate-200 dark:border-slate-700 space-y-1.5 text-[11px]">
                        {p.steps.map((step, idx) => (
                          <div
                            key={idx}
                            className="text-slate-700 dark:text-slate-300"
                          >
                            • {step}
                          </div>
                        ))}
                        <p className="text-[10px] text-amber-600 dark:text-amber-300 pt-1">
                          {p.disclaimer}
                        </p>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-amber-500/25 bg-amber-500/5 p-4 text-xs text-slate-600 dark:text-slate-300 space-y-1">
        <div className="font-semibold text-amber-700 dark:text-amber-300 flex items-center gap-1.5">
          <Info className="h-4 w-4" />
          Analytical Scope &amp; Uncertainty Disclosure
        </div>
        {data.limitations.map((lim, i) => (
          <p key={i}>• {lim}</p>
        ))}
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] overflow-x-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-[11px] uppercase text-slate-500">
              <th className="p-3">Node</th>
              <th className="p-3">Type</th>
              <th className="p-3">Privilege Tier</th>
              <th className="p-3">Risk Score</th>
              <th className="p-3">ARN / Identifier</th>
            </tr>
          </thead>
          <tbody>
            {data.nodes.map((n) => (
              <tr
                key={n.id}
                className="border-b border-slate-100 dark:border-slate-800/60"
              >
                <td className="p-3 font-medium">{n.label}</td>
                <td className="p-3 uppercase text-[11px] text-slate-500">
                  {n.entity_type}
                </td>
                <td className="p-3 capitalize">{n.privilege_level}</td>
                <td className="p-3">
                  <RiskScorePill score={n.risk_score} />
                </td>
                <td className="p-3 font-mono text-[11px] text-slate-500">
                  {n.id}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
