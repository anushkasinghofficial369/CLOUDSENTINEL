"use client";

import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  ExternalLink,
  FileSpreadsheet,
  FileText,
  GitBranch,
  MessageSquarePlus,
  Search,
} from "lucide-react";
import { apiRequest, downloadReportFile } from "@/lib/api-client";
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
import type { FindingRow, InvestigationBundle } from "@/types/api";

interface FindingsListResponse {
  items: FindingRow[];
  meta: { total: number; page: number; page_size: number; total_pages: number };
}

interface WorkspaceMember {
  user_id: string;
  email: string;
  full_name: string;
  role: string;
}

const VALID_STATUSES: Array<FindingRow["status"]> = [
  "New",
  "Acknowledged",
  "Investigating",
  "Resolved",
  "False Positive",
];

export function FindingsView({
  onOpenInvestigation,
}: {
  onOpenInvestigation: (findingId: string) => void;
}) {
  const [severity, setSeverity] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState("risk_score");
  const [page, setPage] = useState(1);

  const params = new URLSearchParams({
    page: String(page),
    page_size: "20",
    sort_by: sortBy,
    sort_order: "desc",
  });
  if (severity) params.set("severity", severity);
  if (statusFilter) params.set("status", statusFilter);
  if (search.trim()) params.set("search", search.trim());

  const { data, isLoading, isError, error, refetch } =
    useQuery<FindingsListResponse>({
      queryKey: ["findings", params.toString()],
      queryFn: () =>
        apiRequest<FindingsListResponse>(`/findings?${params.toString()}`),
    });

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="h-4 w-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search finding title, rule ID, principal, or IP..."
            aria-label="Search findings"
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] pl-9 pr-3 py-1.5 text-xs"
          />
        </div>

        <select
          value={severity}
          aria-label="Filter by severity"
          onChange={(e) => {
            setSeverity(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
        >
          <option value="">All severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <select
          value={statusFilter}
          aria-label="Filter by status"
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
        >
          <option value="">All statuses</option>
          {VALID_STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>

        <select
          value={sortBy}
          aria-label="Sort findings"
          onChange={(e) => setSortBy(e.target.value)}
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
        >
          <option value="risk_score">Sort: Composite Risk Score</option>
          <option value="last_observed_at">Sort: Last Seen</option>
          <option value="first_observed_at">Sort: First Seen</option>
        </select>
      </div>

      {isLoading && <LoadingPanel label="Loading security findings..." />}
      {isError && (
        <ErrorBanner
          message={(error as Error)?.message || "Failed to load findings."}
          onRetry={() => void refetch()}
        />
      )}

      {!isLoading && !isError && data && (
        <>
          {data.items.length === 0 ? (
            <EmptyState
              title="No Findings Match Current Filters"
              description="Import suspicious CloudTrail or IAM posture data in Data Sources to trigger deterministic detections."
            />
          ) : (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-[11px] uppercase text-slate-500">
                      <th className="p-3">Severity</th>
                      <th className="p-3">Risk</th>
                      <th className="p-3">Finding &amp; Rule</th>
                      <th className="p-3">Identity</th>
                      <th className="p-3">Status</th>
                      <th className="p-3">First / Last Seen (UTC)</th>
                      <th className="p-3">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((f) => (
                      <tr
                        key={f.id}
                        className="border-b border-slate-100 dark:border-slate-800/60 hover:bg-slate-50 dark:hover:bg-slate-800/30"
                      >
                        <td className="p-3">
                          <SeverityBadge severity={f.severity} />
                        </td>
                        <td className="p-3">
                          <RiskScorePill score={f.risk_score} />
                        </td>
                        <td className="p-3 max-w-md">
                          <div className="font-semibold text-slate-900 dark:text-slate-100">
                            {f.title}
                          </div>
                          <div className="text-[11px] text-slate-500 mt-0.5">
                            {f.rule_id} · {f.rule_name} · Confidence{" "}
                            {Math.round(f.confidence * 100)}%
                          </div>
                        </td>
                        <td className="p-3 font-mono text-[11px]">
                          {f.associated_principal || "—"}
                        </td>
                        <td className="p-3">
                          <StatusBadge status={f.status} />
                        </td>
                        <td className="p-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                          <div>
                            {new Date(f.first_observed_at)
                              .toISOString()
                              .slice(0, 16)
                              .replace("T", " ")}
                          </div>
                          <div>
                            {new Date(f.last_observed_at)
                              .toISOString()
                              .slice(0, 16)
                              .replace("T", " ")}
                          </div>
                        </td>
                        <td className="p-3">
                          <button
                            type="button"
                            onClick={() => onOpenInvestigation(f.id)}
                            className="px-3 py-1.5 rounded-lg bg-teal-600 hover:bg-teal-500 text-white font-semibold text-xs whitespace-nowrap"
                          >
                            Investigate →
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <PaginationControls
                page={data.meta.page}
                totalPages={data.meta.total_pages}
                total={data.meta.total}
                onPageChange={setPage}
              />
            </div>
          )}
        </>
      )}
    </div>
  );
}

export function InvestigationCentreView({
  selectedFindingId,
  onSelectFinding,
}: {
  selectedFindingId: string | null;
  onSelectFinding: (id: string | null) => void;
}) {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("findings:write");
  const queryClient = useQueryClient();

  const [noteBody, setNoteBody] = useState("");
  const [noteType, setNoteType] = useState<
    "analyst_note" | "triage_hypothesis" | "remediation_step"
  >("analyst_note");
  const [resolutionText, setResolutionText] = useState("");
  const [notice, setNotice] = useState<{
    kind: "success" | "error";
    text: string;
  } | null>(null);

  const listQuery = useQuery<FindingsListResponse>({
    queryKey: ["findings-picker"],
    queryFn: () =>
      apiRequest<FindingsListResponse>("/findings?page=1&page_size=50"),
    enabled: !selectedFindingId,
  });

  const activeId =
    selectedFindingId || listQuery.data?.items?.[0]?.id || null;

  const bundleQuery = useQuery<InvestigationBundle>({
    queryKey: ["investigation", activeId],
    queryFn: () =>
      apiRequest<InvestigationBundle>(`/investigations/${activeId}`),
    enabled: Boolean(activeId),
  });

  const membersQuery = useQuery<{ items: WorkspaceMember[] }>({
    queryKey: ["workspace-members"],
    queryFn: () => apiRequest<{ items: WorkspaceMember[] }>("/users"),
    enabled: Boolean(activeId),
  });

  const statusMutation = useMutation({
    mutationFn: (newStatus: FindingRow["status"]) =>
      apiRequest(`/findings/${activeId}/status`, {
        method: "PATCH",
        body: JSON.stringify({
          status: newStatus,
          resolution_summary: resolutionText,
        }),
      }),
    onSuccess: () => {
      setNotice({
        kind: "success",
        text: "Finding status updated and recorded in workspace audit log.",
      });
      void queryClient.invalidateQueries({ queryKey: ["investigation", activeId] });
      void queryClient.invalidateQueries({ queryKey: ["findings"] });
      void queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err: Error) => {
      setNotice({ kind: "error", text: err.message });
    },
  });

  const assignMutation = useMutation({
    mutationFn: (userId: string | null) =>
      apiRequest(`/findings/${activeId}/assign`, {
        method: "PATCH",
        body: JSON.stringify({ assigned_to_user_id: userId }),
      }),
    onSuccess: () => {
      setNotice({ kind: "success", text: "Finding assignment updated." });
      void queryClient.invalidateQueries({ queryKey: ["investigation", activeId] });
    },
    onError: (err: Error) => setNotice({ kind: "error", text: err.message }),
  });

  const noteMutation = useMutation({
    mutationFn: () =>
      apiRequest(`/findings/${activeId}/notes`, {
        method: "POST",
        body: JSON.stringify({ body: noteBody, note_type: noteType }),
      }),
    onSuccess: () => {
      setNoteBody("");
      setNotice({
        kind: "success",
        text: "Investigation note persisted and audited.",
      });
      void queryClient.invalidateQueries({ queryKey: ["investigation", activeId] });
    },
    onError: (err: Error) => setNotice({ kind: "error", text: err.message }),
  });

  if (!activeId && listQuery.isLoading) {
    return <LoadingPanel label="Loading investigation queue..." />;
  }

  if (!activeId) {
    return (
      <EmptyState
        title="No Security Findings Available for Investigation"
        description="Import telemetry in Data Sources first; detected findings will appear here with correlated timelines, identity risk profiles, and exportable incident reports."
      />
    );
  }

  if (bundleQuery.isLoading) {
    return <LoadingPanel label="Assembling correlated investigation evidence..." />;
  }

  if (bundleQuery.isError || !bundleQuery.data) {
    return (
      <ErrorBanner
        message={
          (bundleQuery.error as Error)?.message ||
          "Could not load investigation workspace."
        }
        onRetry={() => void bundleQuery.refetch()}
      />
    );
  }

  const b = bundleQuery.data;
  const f = b.finding;

  return (
    <div className="space-y-5">
      <NoticeToast notice={notice} onClear={() => setNotice(null)} />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          {selectedFindingId && (
            <button
              type="button"
              onClick={() => onSelectFinding(null)}
              className="inline-flex items-center gap-1 text-xs px-2.5 py-1.5 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Switch Finding
            </button>
          )}
          <div>
            <div className="flex items-center gap-2">
              <SeverityBadge severity={f.severity} />
              <StatusBadge status={f.status} />
              <span className="text-xs font-mono text-slate-500">
                {f.rule_id} (v{f.rule_version})
              </span>
            </div>
            <h2 className="text-lg font-bold mt-1">{f.title}</h2>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() =>
              void downloadReportFile(
                `/reports/findings/${f.id}?format=json`,
                `cloudsentinel-report-${f.id.slice(0, 8)}.json`
              )
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <FileText className="h-3.5 w-3.5 text-teal-500" />
            Export JSON Report
          </button>
          <button
            type="button"
            onClick={() =>
              void downloadReportFile(
                `/reports/findings/${f.id}?format=csv`,
                `cloudsentinel-report-${f.id.slice(0, 8)}.csv`
              )
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" />
            Export CSV Report
          </button>
        </div>
      </div>

      {!selectedFindingId && listQuery.data && listQuery.data.items.length > 1 && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-3 flex items-center gap-3 text-xs">
          <span className="font-medium text-slate-500">Active Finding:</span>
          <select
            aria-label="Select finding to investigate"
            value={activeId}
            onChange={(e) => onSelectFinding(e.target.value)}
            className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
          >
            {listQuery.data.items.map((item) => (
              <option key={item.id} value={item.id}>
                [{item.severity} · Risk {item.risk_score}] {item.title} ({item.status})
              </option>
            ))}
          </select>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 space-y-5">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 space-y-3">
            <h3 className="text-sm font-semibold">Detection Explanation &amp; Evidence</h3>
            <p className="text-xs leading-relaxed text-slate-700 dark:text-slate-300">
              {f.explanation}
            </p>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 text-xs">
              <div className="rounded-lg bg-slate-50 dark:bg-[#080d16] p-2.5 border border-slate-200 dark:border-slate-800">
                <span className="text-slate-500 block text-[11px]">Principal</span>
                <span className="font-mono font-semibold">
                  {f.associated_principal || "—"}
                </span>
              </div>
              <div className="rounded-lg bg-slate-50 dark:bg-[#080d16] p-2.5 border border-slate-200 dark:border-slate-800">
                <span className="text-slate-500 block text-[11px]">Source IP</span>
                <span className="font-mono font-semibold">
                  {f.source_ip || "—"}
                </span>
              </div>
              <div className="rounded-lg bg-slate-50 dark:bg-[#080d16] p-2.5 border border-slate-200 dark:border-slate-800">
                <span className="text-slate-500 block text-[11px]">
                  Rule Confidence
                </span>
                <span className="font-semibold">
                  {Math.round(f.confidence * 100)}%
                </span>
              </div>
              <div className="rounded-lg bg-slate-50 dark:bg-[#080d16] p-2.5 border border-slate-200 dark:border-slate-800">
                <span className="text-slate-500 block text-[11px]">
                  Composite Risk
                </span>
                <RiskScorePill score={f.risk_score} />
              </div>
            </div>

            {f.mitre_techniques.length > 0 && (
              <div className="pt-2">
                <span className="text-[11px] font-semibold uppercase text-slate-500 block mb-1.5">
                  MITRE ATT&amp;CK Cloud Mappings
                </span>
                <div className="flex flex-wrap gap-2">
                  {f.mitre_techniques.map((m) => (
                    <a
                      key={m.technique_id}
                      href={m.url || "https://attack.mitre.org/matrices/enterprise/cloud/"}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-300 dark:border-slate-700 text-xs hover:border-teal-500"
                    >
                      <span className="font-mono font-semibold text-teal-600 dark:text-teal-400">
                        {m.technique_id}
                      </span>
                      <span>
                        {m.technique_name} ({m.tactic})
                      </span>
                      <ExternalLink className="h-3 w-3 opacity-60" />
                    </a>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5">
            <h3 className="text-sm font-semibold mb-3">
              Correlated Activity Timeline ({b.timeline.length || b.triggering_events.length} events)
            </h3>
            {(b.timeline.length || b.triggering_events.length) === 0 ? (
              <p className="text-xs text-slate-500">
                Static IAM policy finding — derived from IAM posture snapshot rather than runtime CloudTrail event.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-[11px] uppercase text-slate-500">
                      <th className="p-2.5">UTC Time</th>
                      <th className="p-2.5">Event</th>
                      <th className="p-2.5">Principal</th>
                      <th className="p-2.5">IP</th>
                      <th className="p-2.5">Outcome</th>
                      <th className="p-2.5">Role</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(b.timeline.length ? b.timeline : b.triggering_events).map(
                      (ev) => (
                        <tr
                          key={ev.id}
                          className={`border-b border-slate-100 dark:border-slate-800/60 ${
                            ev.is_triggering_evidence
                              ? "bg-red-500/5"
                              : ""
                          }`}
                        >
                          <td className="p-2.5 font-mono text-[11px] whitespace-nowrap">
                            {new Date(ev.event_time)
                              .toISOString()
                              .slice(0, 19)
                              .replace("T", " ")}
                          </td>
                          <td className="p-2.5 font-semibold">{ev.event_name}</td>
                          <td className="p-2.5">{ev.principal_id}</td>
                          <td className="p-2.5 font-mono text-[11px]">
                            {ev.source_ip || "—"}
                          </td>
                          <td className="p-2.5">{ev.outcome}</td>
                          <td className="p-2.5">
                            {ev.is_triggering_evidence ? (
                              <span className="px-2 py-0.5 rounded bg-red-500/15 text-red-600 dark:text-red-300 text-[10px] font-semibold">
                                Trigger Evidence
                              </span>
                            ) : (
                              <span className="text-slate-500 text-[10px]">
                                Context (±2h)
                              </span>
                            )}
                          </td>
                        </tr>
                      )
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {b.attack_paths.length > 0 && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 space-y-2.5">
              <h3 className="text-sm font-semibold flex items-center gap-1.5">
                <GitBranch className="h-4 w-4 text-teal-500" />
                Associated Identity Attack-Path Context ({b.attack_paths.length})
              </h3>
              {b.attack_paths.map((p) => (
                <div
                  key={p.path_id}
                  className="rounded-lg border border-slate-200 dark:border-slate-800 p-3 text-xs space-y-1"
                >
                  <div className="font-semibold">
                    {p.source_label} → {p.target_label} ({p.access_mode}, certainty:{" "}
                    {p.certainty})
                  </div>
                  {p.steps.map((s, idx) => (
                    <div key={idx} className="text-[11px] text-slate-500">
                      • {s}
                    </div>
                  ))}
                </div>
              ))}
            </div>
          )}

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 space-y-4">
            <h3 className="text-sm font-semibold">
              Analyst Investigation Notes &amp; Audit Trail ({b.notes.length})
            </h3>
            <div className="space-y-2.5">
              {b.notes.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No analyst notes recorded on this finding yet.
                </p>
              ) : (
                b.notes.map((n) => (
                  <div
                    key={n.id}
                    className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#080d16] p-3 text-xs"
                  >
                    <div className="flex items-center justify-between text-[11px] text-slate-500 mb-1">
                      <span className="font-semibold text-slate-700 dark:text-slate-300">
                        {n.author_name} ({n.author_email}) · {n.note_type}
                      </span>
                      <span>
                        {new Date(n.created_at)
                          .toISOString()
                          .slice(0, 19)
                          .replace("T", " ")}
                      </span>
                    </div>
                    <p className="text-slate-800 dark:text-slate-200 whitespace-pre-wrap">
                      {n.body}
                    </p>
                  </div>
                ))
              )}
            </div>

            {canWrite ? (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (noteBody.trim()) noteMutation.mutate();
                }}
                className="space-y-2.5 pt-2 border-t border-slate-200 dark:border-slate-800"
              >
                <div className="flex items-center justify-between">
                  <label
                    htmlFor="investigation-note-input"
                    className="text-xs font-semibold flex items-center gap-1.5"
                  >
                    <MessageSquarePlus className="h-3.5 w-3.5 text-teal-500" />
                    Add Investigation Note
                  </label>
                  <select
                    aria-label="Note category"
                    value={noteType}
                    onChange={(e) =>
                      setNoteType(
                        e.target.value as
                          | "analyst_note"
                          | "triage_hypothesis"
                          | "remediation_step"
                      )
                    }
                    className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-2 py-1 text-xs"
                  >
                    <option value="analyst_note">Analyst Note</option>
                    <option value="triage_hypothesis">Triage Hypothesis</option>
                    <option value="remediation_step">Remediation Action</option>
                  </select>
                </div>
                <textarea
                  id="investigation-note-input"
                  rows={3}
                  value={noteBody}
                  onChange={(e) => setNoteBody(e.target.value)}
                  placeholder="Document evidence verification, ticket ID, or containment steps..."
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] p-2.5 text-xs"
                />
                <button
                  type="submit"
                  disabled={!noteBody.trim() || noteMutation.isPending}
                  className="px-4 py-2 rounded-lg bg-teal-600 hover:bg-teal-500 text-white text-xs font-semibold disabled:opacity-50"
                >
                  {noteMutation.isPending ? "Saving..." : "Save Note"}
                </button>
              </form>
            ) : (
              <p className="text-xs text-slate-500 italic">
                Read-only Viewer role: status updates and note creation are restricted on the server.
              </p>
            )}
          </div>
        </div>

        <div className="space-y-5">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 space-y-3">
            <h3 className="text-sm font-semibold">Triage Workflow &amp; Assignment</h3>
            <div>
              <label
                htmlFor="finding-status-select"
                className="block text-xs text-slate-500 mb-1"
              >
                Finding Status
              </label>
              <select
                id="finding-status-select"
                disabled={!canWrite || statusMutation.isPending}
                value={f.status}
                onChange={(e) =>
                  statusMutation.mutate(e.target.value as FindingRow["status"])
                }
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-2 text-xs font-medium disabled:opacity-50"
              >
                {VALID_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>

            {canWrite && (
              <div>
                <label
                  htmlFor="resolution-summary-input"
                  className="block text-xs text-slate-500 mb-1"
                >
                  Optional Status Transition Note
                </label>
                <input
                  id="resolution-summary-input"
                  type="text"
                  value={resolutionText}
                  onChange={(e) => setResolutionText(e.target.value)}
                  placeholder="Reason for status change..."
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
                />
              </div>
            )}

            <div>
              <label
                htmlFor="finding-assignee-select"
                className="block text-xs text-slate-500 mb-1"
              >
                Assigned Responder
              </label>
              <select
                id="finding-assignee-select"
                disabled={!canWrite || assignMutation.isPending}
                value={f.assigned_to?.id || ""}
                onChange={(e) =>
                  assignMutation.mutate(e.target.value ? e.target.value : null)
                }
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-2 text-xs disabled:opacity-50"
              >
                <option value="">Unassigned</option>
                {(membersQuery.data?.items || []).map((m) => (
                  <option key={m.user_id} value={m.user_id}>
                    {m.full_name} ({m.role})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 space-y-3">
            <h3 className="text-sm font-semibold">
              Explainable Risk Breakdown ({f.risk_score}/100)
            </h3>
            <div className="space-y-2">
              {(f.risk_breakdown?.factors || []).map((fac) => (
                <div key={fac.factor} className="text-xs">
                  <div className="flex justify-between font-medium">
                    <span>{fac.label}</span>
                    <span className="font-mono">
                      +{fac.contribution} / {fac.weight_max}
                    </span>
                  </div>
                  <div className="w-full h-1.5 bg-slate-200 dark:bg-slate-800 rounded-full overflow-hidden mt-1">
                    <div
                      className="h-full bg-teal-500"
                      style={{
                        width: `${Math.min(
                          100,
                          (fac.contribution / Math.max(1, fac.weight_max)) * 100
                        )}%`,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-5 space-y-2">
            <h3 className="text-sm font-semibold">Recommended Playbook Steps</h3>
            <ol className="list-decimal list-inside space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
              {f.recommended_steps.map((step, idx) => (
                <li key={idx}>{step}</li>
              ))}
            </ol>
          </div>
        </div>
      </div>
    </div>
  );
}
