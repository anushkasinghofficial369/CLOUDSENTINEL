"use client";

import React, { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertCircle,
  Cloud,
  Database,
  FolderPlus,
  Play,
  ShieldCheck,
  Sliders,
  Sparkles,
  Upload,
} from "lucide-react";
import { apiRequest } from "@/lib/api-client";
import { useAuth } from "@/components/providers";
import {
  EmptyState,
  ErrorBanner,
  LoadingPanel,
  NoticeToast,
  PaginationControls,
  RiskScorePill,
  SeverityBadge,
  StatusBadge,
} from "@/components/ui-primitives";
import type { DetectionRuleItem, IngestionJobItem } from "@/types/api";

/* ===================== 1. IDENTITY CENTRE ===================== */

interface IdentitiesResponse {
  loaded: boolean;
  entities: Array<{
    id: string;
    entity_type: string;
    name: string;
    arn: string;
    account_id: string;
    privilege_level: string;
    risk_score: number;
    risk_factors: Array<{ factor: string; detail: string }>;
    attached_policies: string[];
    group_memberships: string[];
    permission_boundary_arn: string;
    last_used_at: string | null;
  }>;
  policies: Array<{
    id: string;
    name: string;
    arn: string;
    policy_type: string;
    default_version_id: string;
    is_high_risk: boolean;
    evaluation_summary: {
      has_full_admin_allow?: boolean;
      has_wildcard_actions?: boolean;
      certainty?: string;
      priv_esc_capabilities?: string[];
      warnings?: string[];
    };
  }>;
  limitations: string[];
}

export function IdentityCentreView({
  onNavigateGraph,
  onNavigateSources,
}: {
  onNavigateGraph: () => void;
  onNavigateSources: () => void;
}) {
  const [typeFilter, setTypeFilter] = useState("");
  const [search, setSearch] = useState("");

  const params = new URLSearchParams();
  if (typeFilter) params.set("entity_type", typeFilter);
  if (search.trim()) params.set("search", search.trim());

  const { data, isLoading, isError, error, refetch } =
    useQuery<IdentitiesResponse>({
      queryKey: ["identities", params.toString()],
      queryFn: () =>
        apiRequest<IdentitiesResponse>(`/identities?${params.toString()}`),
    });

  if (isLoading) return <LoadingPanel label="Analyzing IAM posture..." />;
  if (isError || !data)
    return (
      <ErrorBanner
        message={(error as Error)?.message || "Could not load IAM inventory."}
        onRetry={() => void refetch()}
      />
    );

  if (!data.loaded) {
    return (
      <EmptyState
        title="No IAM Inventory Snapshot Loaded"
        description="Import an AWS IAM posture JSON fixture or run the Synthetic Scenario in Data Sources to inspect users, roles, groups, policies, and privilege-escalation indicators."
        action={
          <button
            type="button"
            onClick={onNavigateSources}
            className="px-4 py-2 rounded-lg bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold"
          >
            Open Data Sources
          </button>
        }
      />
    );
  }

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter principals or ARNs..."
            aria-label="Filter IAM entities"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs w-60"
          />
          <select
            value={typeFilter}
            aria-label="Filter entity type"
            onChange={(e) => setTypeFilter(e.target.value)}
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
          >
            <option value="">All entity types</option>
            <option value="user">IAM Users</option>
            <option value="role">IAM Roles</option>
            <option value="group">IAM Groups</option>
            <option value="resource">Sensitive Resources</option>
          </select>
        </div>

        <button
          type="button"
          onClick={onNavigateGraph}
          className="px-3.5 py-1.5 rounded-lg bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold"
        >
          Visualize in Attack Graph →
        </button>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold">
            IAM Principals &amp; Sensitive Assets ({data.entities.length})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-[11px] uppercase text-slate-500">
                <th className="p-3">Entity</th>
                <th className="p-3">Type</th>
                <th className="p-3">Privilege Tier</th>
                <th className="p-3">Risk</th>
                <th className="p-3">Policies / Boundary</th>
                <th className="p-3">Verified Risk Explanations</th>
              </tr>
            </thead>
            <tbody>
              {data.entities.map((e) => (
                <tr
                  key={e.id}
                  className="border-b border-slate-100 dark:border-slate-800/60 align-top"
                >
                  <td className="p-3">
                    <div className="font-semibold">{e.name}</div>
                    <div className="font-mono text-[10px] text-slate-500">
                      {e.arn}
                    </div>
                  </td>
                  <td className="p-3 uppercase text-[11px] font-medium">
                    {e.entity_type}
                  </td>
                  <td className="p-3 capitalize font-medium">
                    {e.privilege_level}
                  </td>
                  <td className="p-3">
                    <RiskScorePill score={e.risk_score} />
                  </td>
                  <td className="p-3 text-[11px]">
                    <div>{e.attached_policies.length} policy(s)</div>
                    {e.permission_boundary_arn && (
                      <div className="text-teal-600 dark:text-teal-400">
                        Boundary attached
                      </div>
                    )}
                    {e.last_used_at && (
                      <div className="text-slate-500">
                        Last used: {e.last_used_at.slice(0, 10)}
                      </div>
                    )}
                  </td>
                  <td className="p-3 max-w-md space-y-1 text-[11px] text-slate-600 dark:text-slate-300">
                    {e.risk_factors.length === 0 ? (
                      <span className="text-slate-400">
                        Scoped least-privilege configuration
                      </span>
                    ) : (
                      e.risk_factors.map((rf, i) => (
                        <div key={i}>• {rf.detail}</div>
                      ))
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold">
            Evaluated IAM Policy Documents ({data.policies.length})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-[11px] uppercase text-slate-500">
                <th className="p-3">Policy Name</th>
                <th className="p-3">Type / Version</th>
                <th className="p-3">Posture</th>
                <th className="p-3">Certainty</th>
                <th className="p-3">Privilege-Escalation Actions</th>
              </tr>
            </thead>
            <tbody>
              {data.policies.map((p) => (
                <tr
                  key={p.id}
                  className="border-b border-slate-100 dark:border-slate-800/60"
                >
                  <td className="p-3">
                    <div className="font-semibold">{p.name}</div>
                    <div className="font-mono text-[10px] text-slate-500">
                      {p.arn}
                    </div>
                  </td>
                  <td className="p-3">
                    {p.policy_type} ({p.default_version_id})
                  </td>
                  <td className="p-3">
                    <SeverityBadge
                      severity={p.is_high_risk ? "High" : "Low"}
                    />
                  </td>
                  <td className="p-3 font-mono text-[11px]">
                    {p.evaluation_summary.certainty || "evaluated_allow"}
                  </td>
                  <td className="p-3 text-[11px] font-mono">
                    {(p.evaluation_summary.priv_esc_capabilities || []).join(
                      ", "
                    ) || "None"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {data.limitations.length > 0 && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4 text-xs space-y-1">
          <div className="font-semibold text-amber-700 dark:text-amber-300">
            Bounded Static IAM Analysis Scope &amp; Assumptions
          </div>
          {data.limitations.map((lim, idx) => (
            <div key={idx} className="text-slate-600 dark:text-slate-300">
              • {lim}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/* ===================== 2. DETECTION RULES ===================== */

export function DetectionRulesView() {
  const { hasPermission } = useAuth();
  const canManageRules = hasPermission("rules:manage");
  const canScan = hasPermission("findings:write");
  const queryClient = useQueryClient();
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [thresholdDraft, setThresholdDraft] = useState<number>(5);
  const [windowDraft, setWindowDraft] = useState<number>(600);
  const [notice, setNotice] = useState<{
    kind: "success" | "error";
    text: string;
  } | null>(null);

  const { data, isLoading, isError, error, refetch } = useQuery<{
    items: DetectionRuleItem[];
  }>({
    queryKey: ["detections"],
    queryFn: () => apiRequest<{ items: DetectionRuleItem[] }>("/detections"),
  });

  const updateRuleMutation = useMutation({
    mutationFn: ({
      ruleId,
      enabled,
      threshold_override,
      window_seconds_override,
    }: {
      ruleId: string;
      enabled: boolean;
      threshold_override?: number | null;
      window_seconds_override?: number | null;
    }) =>
      apiRequest(`/detections/${ruleId}`, {
        method: "PATCH",
        body: JSON.stringify({
          enabled,
          threshold_override,
          window_seconds_override,
        }),
      }),
    onSuccess: () => {
      setEditingRuleId(null);
      setNotice({
        kind: "success",
        text: "Detection rule configuration saved and recorded in audit trail.",
      });
      void queryClient.invalidateQueries({ queryKey: ["detections"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err: Error) => setNotice({ kind: "error", text: err.message }),
  });

  const scanMutation = useMutation({
    mutationFn: () =>
      apiRequest<{ findings_created: number }>("/detections/run", {
        method: "POST",
      }),
    onSuccess: (res) => {
      setNotice({
        kind: "success",
        text: `Deterministic detection scan finished (${res.findings_created} new findings generated).`,
      });
      void queryClient.invalidateQueries({ queryKey: ["detections"] });
      void queryClient.invalidateQueries({ queryKey: ["findings"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err: Error) => setNotice({ kind: "error", text: err.message }),
  });

  if (isLoading) return <LoadingPanel label="Loading YAML detection catalogue..." />;
  if (isError || !data)
    return (
      <ErrorBanner
        message={(error as Error)?.message || "Could not load detection rules."}
        onRetry={() => void refetch()}
      />
    );

  return (
    <div className="space-y-4">
      <NoticeToast notice={notice} onClear={() => setNotice(null)} />

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">
            Versioned YAML Detection Catalogue ({data.items.length} Rules)
          </h2>
          <p className="text-xs text-slate-500">
            100% deterministic, explainable matching over normalized CloudTrail, OCSF v1.1, and IAM policy fixtures.
          </p>
        </div>
        {canScan && (
          <button
            type="button"
            disabled={scanMutation.isPending}
            onClick={() => scanMutation.mutate()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {scanMutation.isPending ? "Running Engine..." : "Re-evaluate Workspace"}
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 gap-4">
        {data.items.map((r) => {
          const isEditing = editingRuleId === r.rule_id;
          return (
            <div
              key={r.id}
              className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 space-y-3"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-bold text-teal-600 dark:text-teal-400">
                      {r.rule_id}
                    </span>
                    <SeverityBadge severity={r.severity} />
                    <span className="text-[11px] text-slate-500">
                      v{r.version} ({r.versions_recorded} revision
                      {r.versions_recorded > 1 ? "s" : ""}) · {r.rule_type}
                    </span>
                  </div>
                  <h3 className="text-sm font-bold mt-1">{r.name}</h3>
                </div>

                <div className="flex items-center gap-2.5">
                  <div className="text-right text-[11px] text-slate-500 mr-1">
                    <div>Triggers: {r.findings_count}</div>
                    <div>
                      Last:{" "}
                      {r.last_triggered_at
                        ? new Date(r.last_triggered_at)
                            .toISOString()
                            .slice(0, 16)
                            .replace("T", " ")
                        : "Never"}
                    </div>
                  </div>

                  {r.default_correlation && canManageRules && (
                    <button
                      type="button"
                      onClick={() => {
                        if (isEditing) {
                          setEditingRuleId(null);
                        } else {
                          setEditingRuleId(r.rule_id);
                          setThresholdDraft(
                            r.threshold_override ||
                              r.default_correlation?.threshold ||
                              5
                          );
                          setWindowDraft(
                            r.window_seconds_override ||
                              r.default_correlation?.window_seconds ||
                              600
                          );
                        }
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <Sliders className="h-3 w-3" />
                      Tune Threshold
                    </button>
                  )}

                  <button
                    type="button"
                    disabled={!canManageRules || updateRuleMutation.isPending}
                    onClick={() => {
                      if (
                        r.enabled &&
                        !window.confirm(
                          `Disable detection rule ${r.rule_id} (${r.name}) in this workspace?`
                        )
                      ) {
                        return;
                      }
                      updateRuleMutation.mutate({
                        ruleId: r.rule_id,
                        enabled: !r.enabled,
                      });
                    }}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition disabled:opacity-50 ${
                      r.enabled
                        ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30"
                        : "bg-slate-500/15 text-slate-500 border-slate-500/30"
                    }`}
                  >
                    {r.enabled ? "Enabled" : "Disabled"}
                  </button>
                </div>
              </div>

              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                {r.description}
              </p>

              <div className="flex flex-wrap items-center gap-2 text-[11px]">
                {r.mitre_mappings.map((m) => (
                  <span
                    key={m.technique_id}
                    className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono"
                  >
                    {m.technique_id} · {m.tactic}
                  </span>
                ))}
                {r.default_correlation && (
                  <span className="px-2 py-0.5 rounded bg-amber-500/10 text-amber-700 dark:text-amber-300">
                    Threshold ≥{" "}
                    {r.threshold_override || r.default_correlation.threshold}{" "}
                    within{" "}
                    {r.window_seconds_override ||
                      r.default_correlation.window_seconds}
                    s
                  </span>
                )}
              </div>

              {isEditing && r.default_correlation && (
                <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-end gap-3 text-xs">
                  <div>
                    <label
                      htmlFor={`thresh-${r.rule_id}`}
                      className="block text-[11px] text-slate-500 mb-1"
                    >
                      Event Count Threshold
                    </label>
                    <input
                      id={`thresh-${r.rule_id}`}
                      type="number"
                      min={2}
                      max={500}
                      value={thresholdDraft}
                      onChange={(e) =>
                        setThresholdDraft(Number(e.target.value))
                      }
                      className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-2.5 py-1 w-28"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor={`win-${r.rule_id}`}
                      className="block text-[11px] text-slate-500 mb-1"
                    >
                      Correlation Window (seconds)
                    </label>
                    <input
                      id={`win-${r.rule_id}`}
                      type="number"
                      min={30}
                      max={86400}
                      value={windowDraft}
                      onChange={(e) => setWindowDraft(Number(e.target.value))}
                      className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-2.5 py-1 w-32"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      updateRuleMutation.mutate({
                        ruleId: r.rule_id,
                        enabled: r.enabled,
                        threshold_override: thresholdDraft,
                        window_seconds_override: windowDraft,
                      })
                    }
                    className="px-3 py-1.5 rounded bg-teal-600 hover:bg-teal-500 text-white font-semibold"
                  >
                    Save Override
                  </button>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ===================== 3. DATA SOURCES & AWS CONNECTOR ===================== */

export function DataSourcesView() {
  const { hasPermission } = useAuth();
  const canWriteSources = hasPermission("sources:write");
  const canManageAws = hasPermission("workspace:manage");
  const queryClient = useQueryClient();

  const eventFileInputRef = useRef<HTMLInputElement | null>(null);
  const iamFileInputRef = useRef<HTMLInputElement | null>(null);

  const [awsRegion, setAwsRegion] = useState("us-east-1");
  const [awsProfile, setAwsProfile] = useState("");
  const [awsRoleArn, setAwsRoleArn] = useState("");
  const [awsExternalId, setAwsExternalId] = useState("");
  const [awsConfirmed, setAwsConfirmed] = useState(false);
  const [awsVerifyState, setAwsVerifyState] = useState<Record<
    string,
    unknown
  > | null>(null);
  const [selectedJobErrors, setSelectedJobErrors] =
    useState<IngestionJobItem | null>(null);
  const [notice, setNotice] = useState<{
    kind: "success" | "error";
    text: string;
  } | null>(null);

  const sourcesQuery = useQuery<{
    items: Array<{
      id: string;
      name: string;
      source_type: string;
      provider: string;
      status: string;
      last_collected_at: string | null;
    }>;
  }>({
    queryKey: ["ingestion-sources"],
    queryFn: () => apiRequest("/ingestion/sources"),
  });

  const jobsQuery = useQuery<{ items: IngestionJobItem[] }>({
    queryKey: ["ingestion-jobs"],
    queryFn: () =>
      apiRequest<{ items: IngestionJobItem[] }>(
        "/ingestion/jobs?page=1&page_size=25"
      ),
  });

  const awsSpecQuery = useQuery<{
    opt_in_enabled_by_server: boolean;
    credential_storage_policy: string;
    required_iam_permissions: string[];
    what_will_be_read: string[];
  }>({
    queryKey: ["aws-spec"],
    queryFn: () => apiRequest("/aws/specification"),
  });

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: ["ingestion-sources"] });
    void queryClient.invalidateQueries({ queryKey: ["ingestion-jobs"] });
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
    void queryClient.invalidateQueries({ queryKey: ["events"] });
    void queryClient.invalidateQueries({ queryKey: ["findings"] });
    void queryClient.invalidateQueries({ queryKey: ["identities"] });
    void queryClient.invalidateQueries({ queryKey: ["attack-graph"] });
  };

  const sampleMutation = useMutation({
    mutationFn: (
      dataset:
        | "normal_cloudtrail"
        | "suspicious_cloudtrail"
        | "ocsf_sample"
        | "iam_inventory"
        | "full_demo_scenario"
    ) =>
      apiRequest("/ingestion/sample-dataset", {
        method: "POST",
        body: JSON.stringify({ dataset }),
      }),
    onSuccess: (_data, dataset) => {
      setNotice({
        kind: "success",
        text: `Imported synthetic dataset '${dataset}'. Idempotent normalization and detection scan completed.`,
      });
      invalidateAll();
    },
    onError: (err: Error) => setNotice({ kind: "error", text: err.message }),
  });

  const handleEventUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    e.target.value = "";
    const form = new FormData();
    form.append("file", file);
    try {
      const job = await apiRequest<IngestionJobItem>("/ingestion/upload", {
        method: "POST",
        body: form,
      });
      setNotice({
        kind: "success",
        text: `Upload '${job.source_name}' ${job.status}: ${job.processed_records} processed, ${job.duplicate_records} duplicates, ${job.failed_records} malformed, ${job.findings_generated} new findings.`,
      });
      invalidateAll();
    } catch (err) {
      setNotice({ kind: "error", text: (err as Error).message });
    }
  };

  const handleIamUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    e.target.value = "";
    const form = new FormData();
    form.append("file", file);
    try {
      const res = await apiRequest<{
        entities_count: number;
        policies_count: number;
        attack_paths_count: number;
      }>("/identities/import", {
        method: "POST",
        body: form,
      });
      setNotice({
        kind: "success",
        text: `IAM inventory analyzed: ${res.entities_count} entities, ${res.policies_count} policies, ${res.attack_paths_count} potential attack paths.`,
      });
      invalidateAll();
    } catch (err) {
      setNotice({ kind: "error", text: (err as Error).message });
    }
  };

  const verifyAws = async () => {
    try {
      const res = await apiRequest<Record<string, unknown>>("/aws/verify", {
        method: "POST",
        body: JSON.stringify({
          profile_name: awsProfile.trim() || null,
          region_name: awsRegion,
          role_arn: awsRoleArn.trim() || null,
          external_id: awsExternalId.trim() || null,
        }),
      });
      setAwsVerifyState(res);
    } catch (err) {
      setNotice({ kind: "error", text: (err as Error).message });
    }
  };

  const collectAwsMutation = useMutation({
    mutationFn: () =>
      apiRequest<{
        account_id: string;
        events_imported: number;
        iam_imported: boolean;
        partial_collection: boolean;
      }>("/aws/collect", {
        method: "POST",
        body: JSON.stringify({
          profile_name: awsProfile.trim() || null,
          region_name: awsRegion,
          role_arn: awsRoleArn.trim() || null,
          external_id: awsExternalId.trim() || null,
          explicit_user_confirmation: awsConfirmed,
          lookback_hours: 24,
          max_events: 250,
          collect_cloudtrail: true,
          collect_iam: true,
          collect_access_analyzer: true,
        }),
      }),
    onSuccess: (res) => {
      setNotice({
        kind: "success",
        text: `Read-only AWS snapshot collected from ${res.account_id}: ${res.events_imported} CloudTrail events${
          res.partial_collection ? " (partial collection — check warnings)" : ""
        }.`,
      });
      invalidateAll();
    },
    onError: (err: Error) => setNotice({ kind: "error", text: err.message }),
  });

  return (
    <div className="space-y-6">
      <NoticeToast notice={notice} onClear={() => setNotice(null)} />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Upload className="h-4 w-4 text-teal-500" />
            <h2 className="text-sm font-bold">
              Local Telemetry &amp; IAM Snapshot Ingestion
            </h2>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Supports AWS CloudTrail JSON (single or Records array), CloudTrail JSONL, OCSF v1.1.0 JSON, and CloudSentinel IAM inventory JSON. Secrets are redacted before storage; stable event fingerprints guarantee idempotency.
          </p>

          <div className="flex flex-wrap gap-3">
            <input
              ref={eventFileInputRef}
              type="file"
              accept=".json,.jsonl,application/json"
              className="hidden"
              onChange={handleEventUpload}
            />
            <button
              type="button"
              disabled={!canWriteSources}
              onClick={() => eventFileInputRef.current?.click()}
              className="px-4 py-2 rounded-lg bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold disabled:opacity-50"
            >
              Upload CloudTrail / OCSF File
            </button>

            <input
              ref={iamFileInputRef}
              type="file"
              accept=".json,application/json"
              className="hidden"
              onChange={handleIamUpload}
            />
            <button
              type="button"
              disabled={!canWriteSources}
              onClick={() => iamFileInputRef.current?.click()}
              className="px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold disabled:opacity-50"
            >
              Upload IAM Posture JSON
            </button>
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-teal-600 dark:text-teal-400">
              <Sparkles className="h-3.5 w-3.5" />
              <span>
                Bundled Synthetic Demonstration Datasets (No AWS Account Required)
              </span>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={!canWriteSources || sampleMutation.isPending}
                onClick={() => sampleMutation.mutate("full_demo_scenario")}
                className="px-3 py-1.5 rounded-md bg-slate-900 dark:bg-teal-500/20 text-white dark:text-teal-200 border border-teal-500/40 text-xs font-semibold hover:opacity-90 disabled:opacity-50"
              >
                Load Full Attack Scenario (Events + OCSF + IAM)
              </button>
              <button
                type="button"
                disabled={!canWriteSources || sampleMutation.isPending}
                onClick={() => sampleMutation.mutate("normal_cloudtrail")}
                className="px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
              >
                Normal Baseline Only
              </button>
              <button
                type="button"
                disabled={!canWriteSources || sampleMutation.isPending}
                onClick={() => sampleMutation.mutate("suspicious_cloudtrail")}
                className="px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
              >
                Suspicious CloudTrail Only
              </button>
              <button
                type="button"
                disabled={!canWriteSources || sampleMutation.isPending}
                onClick={() => sampleMutation.mutate("iam_inventory")}
                className="px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
              >
                IAM Posture Only
              </button>
            </div>
          </div>

          {sourcesQuery.data && sourcesQuery.data.items.length > 0 && (
            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-1.5 text-xs">
              <div className="font-semibold text-slate-500">
                Registered Workspace Sources ({sourcesQuery.data.items.length})
              </div>
              {sourcesQuery.data.items.map((src) => (
                <div
                  key={src.id}
                  className="flex items-center justify-between text-[11px]"
                >
                  <span className="font-medium truncate pr-2">{src.name}</span>
                  <span className="font-mono text-slate-500">
                    {src.source_type} · {src.status}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Cloud className="h-4 w-4 text-sky-500" />
              <h2 className="text-sm font-bold">
                Opt-In Read-Only AWS Connector
              </h2>
            </div>
            <span className="text-[11px] px-2 py-0.5 rounded border border-slate-300 dark:border-slate-700">
              {awsSpecQuery.data?.opt_in_enabled_by_server
                ? "Opt-In Enabled"
                : "Disabled by Default"}
            </span>
          </div>

          <p className="text-xs text-slate-500 dark:text-slate-400">
            {awsSpecQuery.data?.credential_storage_policy ||
              "Uses standard Boto3 credential provider chain (AWS CLI profiles / IAM roles). Cloud credentials are never pasted or stored in CloudSentinel."}
          </p>

          <div className="grid grid-cols-2 gap-3 text-xs">
            <div>
              <label
                htmlFor="aws-profile-input"
                className="block text-[11px] text-slate-500 mb-1"
              >
                Named AWS CLI Profile (optional)
              </label>
              <input
                id="aws-profile-input"
                type="text"
                value={awsProfile}
                onChange={(e) => setAwsProfile(e.target.value)}
                placeholder="secops-readonly"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
              />
            </div>
            <div>
              <label
                htmlFor="aws-region-input"
                className="block text-[11px] text-slate-500 mb-1"
              >
                AWS Region
              </label>
              <input
                id="aws-region-input"
                type="text"
                value={awsRegion}
                onChange={(e) => setAwsRegion(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
              />
            </div>
            <div>
              <label
                htmlFor="aws-role-arn-input"
                className="block text-[11px] text-slate-500 mb-1"
              >
                Read-Only Role ARN (optional)
              </label>
              <input
                id="aws-role-arn-input"
                type="text"
                value={awsRoleArn}
                onChange={(e) => setAwsRoleArn(e.target.value)}
                placeholder="arn:aws:iam::123456789012:role/CloudSentinelReadOnlyCollector"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
              />
            </div>
            <div>
              <label
                htmlFor="aws-external-id-input"
                className="block text-[11px] text-slate-500 mb-1"
              >
                STS ExternalId (optional)
              </label>
              <input
                id="aws-external-id-input"
                type="text"
                value={awsExternalId}
                onChange={(e) => setAwsExternalId(e.target.value)}
                placeholder="external-id-token"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
              />
            </div>
          </div>

          {awsSpecQuery.data?.required_iam_permissions && (
            <details className="text-[11px] rounded-lg border border-slate-200 dark:border-slate-800 p-2.5">
              <summary className="cursor-pointer font-semibold text-slate-600 dark:text-slate-300">
                Preview Allowlisted Read-Only IAM Permissions (
                {awsSpecQuery.data.required_iam_permissions.length} actions)
              </summary>
              <div className="mt-2 font-mono text-[10px] text-slate-500 flex flex-wrap gap-1.5">
                {awsSpecQuery.data.required_iam_permissions.map((perm) => (
                  <span
                    key={perm}
                    className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800"
                  >
                    {perm}
                  </span>
                ))}
              </div>
            </details>
          )}

          <label className="flex items-start gap-2 text-[11px] text-slate-600 dark:text-slate-300 pt-1">
            <input
              type="checkbox"
              checked={awsConfirmed}
              onChange={(e) => setAwsConfirmed(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              I have reviewed the allowlisted read-only IAM permissions and explicitly authorize read-only STS/CloudTrail/IAM collection. Note: CloudTrail LookupEvents is bounded to management-event history (up to 90 days).
            </span>
          </label>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              disabled={!canManageAws}
              onClick={() => void verifyAws()}
              className="px-3.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
            >
              1. Verify Caller Identity (STS)
            </button>

            <button
              type="button"
              disabled={
                !canManageAws ||
                !awsConfirmed ||
                !awsSpecQuery.data?.opt_in_enabled_by_server ||
                collectAwsMutation.isPending
              }
              onClick={() => collectAwsMutation.mutate()}
              className="px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold disabled:opacity-50"
            >
              {collectAwsMutation.isPending
                ? "Collecting Snapshot..."
                : "2. Run Read-Only Collection"}
            </button>
          </div>

          {awsVerifyState && (
            <div className="rounded-lg bg-slate-50 dark:bg-[#080d16] border border-slate-200 dark:border-slate-800 p-3 text-xs space-y-1">
              <div className="font-semibold">
                Status:{" "}
                {awsVerifyState.connected
                  ? `Connected (${String(awsVerifyState.account_id)})`
                  : "Not Connected (Local Mode Active)"}
              </div>
              <p className="text-[11px] text-slate-500">
                {String(
                  awsVerifyState.message ||
                    awsVerifyState.error_message ||
                    awsVerifyState.caller_arn ||
                    ""
                )}
              </p>
            </div>
          )}
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
          <Database className="h-4 w-4 text-teal-500" />
          <h2 className="text-sm font-semibold">Ingestion Job History</h2>
        </div>
        {jobsQuery.isLoading ? (
          <LoadingPanel label="Loading import jobs..." />
        ) : !jobsQuery.data?.items.length ? (
          <p className="text-xs text-slate-500 p-8 text-center">
            No ingestion jobs recorded yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-[11px] uppercase text-slate-500">
                  <th className="p-3">Time (UTC)</th>
                  <th className="p-3">Source File</th>
                  <th className="p-3">Format</th>
                  <th className="p-3">Status</th>
                  <th className="p-3">Processed</th>
                  <th className="p-3">Duplicates</th>
                  <th className="p-3">Malformed</th>
                  <th className="p-3">New Findings</th>
                </tr>
              </thead>
              <tbody>
                {jobsQuery.data.items.map((j) => (
                  <tr
                    key={j.id}
                    className="border-b border-slate-100 dark:border-slate-800/60"
                  >
                    <td className="p-3 font-mono text-[11px] text-slate-500">
                      {new Date(j.created_at)
                        .toISOString()
                        .slice(0, 19)
                        .replace("T", " ")}
                    </td>
                    <td className="p-3 font-medium">{j.source_name}</td>
                    <td className="p-3 font-mono text-[11px]">
                      {j.source_format}
                    </td>
                    <td className="p-3">
                      <StatusBadge status={j.status} />
                    </td>
                    <td className="p-3">{j.processed_records}</td>
                    <td className="p-3">{j.duplicate_records}</td>
                    <td className="p-3">
                      {j.failed_records > 0 ? (
                        <button
                          type="button"
                          onClick={() => setSelectedJobErrors(j)}
                          className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400 font-semibold underline"
                        >
                          <AlertCircle className="h-3 w-3" />
                          {j.failed_records} error(s)
                        </button>
                      ) : (
                        0
                      )}
                    </td>
                    <td className="p-3 font-semibold">{j.findings_generated}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selectedJobErrors && (
        <div
          role="dialog"
          aria-label="Ingestion Job Parse Errors"
          className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
        >
          <div className="max-w-xl w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0f1726] p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-bold text-sm">
                Malformed Record Diagnostics — {selectedJobErrors.source_name}
              </h3>
              <button
                type="button"
                onClick={() => setSelectedJobErrors(null)}
                className="px-2 py-1 rounded border border-slate-300 dark:border-slate-700"
              >
                Close
              </button>
            </div>
            <pre className="rounded bg-[#080d16] text-slate-200 p-3 overflow-x-auto text-[11px] max-h-72">
              {JSON.stringify(selectedJobErrors.error_details, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

/* ===================== 4. SETTINGS, RBAC & AUDIT LOGS ===================== */

export function SettingsAndAuditView() {
  const { session, hasPermission, refreshSession } = useAuth();
  const isAdmin = hasPermission("workspace:manage");
  const canManageMembers = hasPermission("members:manage");
  const queryClient = useQueryClient();

  const [retentionDays, setRetentionDays] = useState<number>(90);
  const [autoRunDetections, setAutoRunDetections] = useState<boolean>(true);
  const [suppressAutomation, setSuppressAutomation] = useState<boolean>(false);

  const [wsName, setWsName] = useState("");
  const [wsDescription, setWsDescription] = useState("");

  const [newEmail, setNewEmail] = useState("");
  const [newName, setNewName] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<
    "Administrator" | "Security Analyst" | "Viewer"
  >("Security Analyst");

  const [auditPage, setAuditPage] = useState(1);
  const [auditActionFilter, setAuditActionFilter] = useState("");

  const [notice, setNotice] = useState<{
    kind: "success" | "error";
    text: string;
  } | null>(null);

  const settingsQuery = useQuery<{
    workspace: {
      id: string;
      name: string;
      slug: string;
      description: string;
      retention_days: number;
    };
    detection_preferences: {
      auto_run_on_ingest?: boolean;
      suppress_known_automation_roles?: boolean;
      default_window_seconds?: number;
    };
    available_roles: Array<{
      name: string;
      description: string;
      permissions: string[];
    }>;
  }>({
    queryKey: ["workspace-settings"],
    queryFn: async () => {
      const res = await apiRequest<{
        workspace: {
          id: string;
          name: string;
          slug: string;
          description: string;
          retention_days: number;
        };
        detection_preferences: {
          auto_run_on_ingest?: boolean;
          suppress_known_automation_roles?: boolean;
          default_window_seconds?: number;
        };
        available_roles: Array<{
          name: string;
          description: string;
          permissions: string[];
        }>;
      }>("/workspaces/current/settings");
      setRetentionDays(res.workspace.retention_days);
      setAutoRunDetections(res.detection_preferences.auto_run_on_ingest ?? true);
      setSuppressAutomation(
        res.detection_preferences.suppress_known_automation_roles ?? false
      );
      return res;
    },
  });

  const membersQuery = useQuery<{
    items: Array<{
      user_id: string;
      email: string;
      full_name: string;
      role: string;
      joined_at: string;
    }>;
  }>({
    queryKey: ["workspace-members"],
    queryFn: () => apiRequest("/users"),
  });

  const auditParams = new URLSearchParams({
    page: String(auditPage),
    page_size: "25",
  });
  if (auditActionFilter.trim()) {
    auditParams.set("action", auditActionFilter.trim());
  }

  const auditQuery = useQuery<{
    items: Array<{
      id: string;
      actor_email: string;
      action: string;
      target_type: string;
      target_id: string;
      ip_address: string;
      created_at: string;
    }>;
    meta: { total: number; page: number; page_size: number; total_pages: number };
  }>({
    queryKey: ["audit-events", auditParams.toString()],
    queryFn: () => apiRequest(`/audit?${auditParams.toString()}`),
  });

  const saveWorkspaceSettings = async () => {
    try {
      await apiRequest("/workspaces/current/settings", {
        method: "PATCH",
        body: JSON.stringify({
          retention_days: retentionDays,
          detection_preferences: {
            auto_run_on_ingest: autoRunDetections,
            suppress_known_automation_roles: suppressAutomation,
            default_window_seconds: 600,
          },
        }),
      });
      setNotice({
        kind: "success",
        text: `Workspace retention (${retentionDays}d) and detection preferences saved.`,
      });
      void queryClient.invalidateQueries({ queryKey: ["audit-events"] });
    } catch (err) {
      setNotice({ kind: "error", text: (err as Error).message });
    }
  };

  const purgeRetention = async () => {
    if (
      !window.confirm(
        `Purge CloudEvents older than ${retentionDays} days in this workspace?`
      )
    )
      return;
    try {
      const res = await apiRequest<{ deleted_events: number }>(
        "/workspaces/current/retention/purge",
        { method: "POST" }
      );
      setNotice({
        kind: "success",
        text: `Retention purge completed: ${res.deleted_events} expired events removed.`,
      });
      void queryClient.invalidateQueries({ queryKey: ["audit-events"] });
      void queryClient.invalidateQueries({ queryKey: ["events"] });
    } catch (err) {
      setNotice({ kind: "error", text: (err as Error).message });
    }
  };

  const createNewWorkspace = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest("/workspaces", {
        method: "POST",
        body: JSON.stringify({
          name: wsName,
          description: wsDescription,
          retention_days: 90,
        }),
      });
      setWsName("");
      setWsDescription("");
      await refreshSession();
      setNotice({
        kind: "success",
        text: "Isolated workspace created and added to your workspace switcher.",
      });
    } catch (err) {
      setNotice({ kind: "error", text: (err as Error).message });
    }
  };

  const createMember = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest("/users", {
        method: "POST",
        body: JSON.stringify({
          email: newEmail,
          full_name: newName,
          password: newPassword,
          role_name: newRole,
        }),
      });
      setNewEmail("");
      setNewName("");
      setNewPassword("");
      setNotice({
        kind: "success",
        text: "Workspace member provisioned and RBAC role assigned.",
      });
      void queryClient.invalidateQueries({ queryKey: ["workspace-members"] });
      void queryClient.invalidateQueries({ queryKey: ["audit-events"] });
    } catch (err) {
      setNotice({ kind: "error", text: (err as Error).message });
    }
  };

  const changeMemberRole = async (
    userId: string,
    roleName: "Administrator" | "Security Analyst" | "Viewer"
  ) => {
    try {
      await apiRequest(`/users/${userId}/role`, {
        method: "PATCH",
        body: JSON.stringify({ role_name: roleName }),
      });
      setNotice({
        kind: "success",
        text: `Updated member role to ${roleName}.`,
      });
      void queryClient.invalidateQueries({ queryKey: ["workspace-members"] });
      void queryClient.invalidateQueries({ queryKey: ["audit-events"] });
    } catch (err) {
      setNotice({ kind: "error", text: (err as Error).message });
    }
  };

  return (
    <div className="space-y-6">
      <NoticeToast notice={notice} onClear={() => setNotice(null)} />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 space-y-4">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-teal-500" />
            <h2 className="text-sm font-bold">
              Workspace Retention &amp; Detection Preferences
            </h2>
          </div>
          {settingsQuery.data && (
            <div className="space-y-3 text-xs">
              <div>
                <span className="text-slate-500 block">Active Workspace</span>
                <span className="font-semibold text-sm">
                  {settingsQuery.data.workspace.name}
                </span>{" "}
                <span className="font-mono text-slate-500">
                  ({settingsQuery.data.workspace.slug})
                </span>
              </div>

              <div>
                <label
                  htmlFor="retention-days-input"
                  className="block text-slate-500 mb-1"
                >
                  Telemetry Retention Window (Days)
                </label>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    id="retention-days-input"
                    type="number"
                    min={7}
                    max={3650}
                    disabled={!isAdmin}
                    value={retentionDays}
                    onChange={(e) => setRetentionDays(Number(e.target.value))}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs w-28"
                  />
                  <button
                    type="button"
                    disabled={!isAdmin}
                    onClick={() => void saveWorkspaceSettings()}
                    className="px-3 py-1.5 rounded-lg bg-teal-600 hover:bg-teal-500 text-white font-semibold disabled:opacity-50"
                  >
                    Save Preferences
                  </button>
                  <button
                    type="button"
                    disabled={!isAdmin}
                    onClick={() => void purgeRetention()}
                    className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium disabled:opacity-50"
                  >
                    Run Retention Purge
                  </button>
                </div>
              </div>

              <div className="space-y-2 pt-1">
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={autoRunDetections}
                    onChange={(e) => setAutoRunDetections(e.target.checked)}
                  />
                  <span>
                    Automatically run YAML detection engine on every telemetry import
                  </span>
                </label>
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={suppressAutomation}
                    onChange={(e) => setSuppressAutomation(e.target.checked)}
                  />
                  <span>
                    Tag known CI/CD automation roles during analyst triage
                  </span>
                </label>
              </div>

              {isAdmin && (
                <form
                  onSubmit={createNewWorkspace}
                  className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2"
                >
                  <div className="font-semibold flex items-center gap-1.5">
                    <FolderPlus className="h-3.5 w-3.5 text-teal-500" />
                    Create Additional Isolated Workspace
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="text"
                      required
                      minLength={3}
                      value={wsName}
                      onChange={(e) => setWsName(e.target.value)}
                      placeholder="AWS Staging Security"
                      className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-2.5 py-1.5"
                    />
                    <input
                      type="text"
                      value={wsDescription}
                      onChange={(e) => setWsDescription(e.target.value)}
                      placeholder="Optional tenant description"
                      className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-2.5 py-1.5"
                    />
                  </div>
                  <button
                    type="submit"
                    className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-semibold"
                  >
                    Create Workspace
                  </button>
                </form>
              )}

              <div className="pt-2 space-y-1.5">
                <span className="text-slate-500 font-semibold block">
                  Enforced Server-Side RBAC Roles
                </span>
                {settingsQuery.data.available_roles.map((r) => (
                  <div
                    key={r.name}
                    className="rounded border border-slate-200 dark:border-slate-800 p-2"
                  >
                    <span className="font-semibold">{r.name}:</span>{" "}
                    <span className="text-slate-500">{r.description}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 space-y-4">
          <h2 className="text-sm font-bold">Workspace Members &amp; RBAC</h2>
          <div className="space-y-2 text-xs">
            {(membersQuery.data?.items || []).map((m) => (
              <div
                key={m.user_id}
                className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800/60 pb-2 gap-2"
              >
                <div>
                  <div className="font-semibold">{m.full_name}</div>
                  <div className="text-[11px] text-slate-500">{m.email}</div>
                </div>
                {canManageMembers && m.user_id !== session?.id ? (
                  <select
                    aria-label={`Role for ${m.email}`}
                    value={m.role}
                    onChange={(e) =>
                      void changeMemberRole(
                        m.user_id,
                        e.target.value as
                          | "Administrator"
                          | "Security Analyst"
                          | "Viewer"
                      )
                    }
                    className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-2 py-1 text-[11px] font-semibold"
                  >
                    <option value="Administrator">Administrator</option>
                    <option value="Security Analyst">Security Analyst</option>
                    <option value="Viewer">Viewer</option>
                  </select>
                ) : (
                  <span className="px-2.5 py-0.5 rounded bg-teal-500/15 text-teal-700 dark:text-teal-300 font-semibold text-[11px]">
                    {m.role}
                  </span>
                )}
              </div>
            ))}
          </div>

          {canManageMembers && (
            <form
              onSubmit={createMember}
              className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5 text-xs"
            >
              <div className="font-semibold">Provision Workspace Member</div>
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="text"
                  required
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="Full name"
                  className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-2.5 py-1.5"
                />
                <input
                  type="email"
                  required
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  placeholder="user@org.example"
                  className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-2.5 py-1.5"
                />
                <input
                  type="password"
                  required
                  minLength={10}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Password (10+ chars)"
                  className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-2.5 py-1.5"
                />
                <select
                  value={newRole}
                  onChange={(e) =>
                    setNewRole(
                      e.target.value as
                        | "Administrator"
                        | "Security Analyst"
                        | "Viewer"
                    )
                  }
                  className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-2.5 py-1.5"
                >
                  <option value="Administrator">Administrator</option>
                  <option value="Security Analyst">Security Analyst</option>
                  <option value="Viewer">Viewer</option>
                </select>
              </div>
              <button
                type="submit"
                className="px-3.5 py-1.5 rounded-lg bg-teal-600 hover:bg-teal-500 text-white font-semibold"
              >
                Add Member
              </button>
            </form>
          )}
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-bold">Immutable Security Audit Trail</h2>
          <input
            type="text"
            value={auditActionFilter}
            onChange={(e) => {
              setAuditActionFilter(e.target.value);
              setAuditPage(1);
            }}
            placeholder="Filter by action (e.g. finding., auth.)..."
            aria-label="Filter audit events by action"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1 text-xs w-64"
          />
        </div>
        {auditQuery.isLoading ? (
          <LoadingPanel label="Loading audit log..." />
        ) : !auditQuery.data?.items.length ? (
          <p className="text-xs text-slate-500 p-6 text-center">
            No workspace audit records matched.
          </p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-[11px] uppercase text-slate-500">
                    <th className="p-3">UTC Timestamp</th>
                    <th className="p-3">Actor</th>
                    <th className="p-3">Action</th>
                    <th className="p-3">Target</th>
                    <th className="p-3">Source IP</th>
                  </tr>
                </thead>
                <tbody>
                  {auditQuery.data.items.map((a) => (
                    <tr
                      key={a.id}
                      className="border-b border-slate-100 dark:border-slate-800/60"
                    >
                      <td className="p-3 font-mono text-[11px] text-slate-500">
                        {new Date(a.created_at)
                          .toISOString()
                          .slice(0, 19)
                          .replace("T", " ")}
                      </td>
                      <td className="p-3">{a.actor_email}</td>
                      <td className="p-3 font-mono font-semibold text-teal-600 dark:text-teal-400">
                        {a.action}
                      </td>
                      <td className="p-3 font-mono text-[11px]">
                        {a.target_type}:{a.target_id.slice(0, 16)}
                      </td>
                      <td className="p-3 font-mono text-[11px]">
                        {a.ip_address || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <PaginationControls
              page={auditQuery.data.meta.page}
              totalPages={auditQuery.data.meta.total_pages}
              total={auditQuery.data.meta.total}
              onPageChange={setAuditPage}
            />
          </>
        )}
      </div>
    </div>
  );
}
