"use client";

import React, { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Eye, Search, X } from "lucide-react";
import { apiRequest } from "@/lib/api-client";
import {
  EmptyState,
  ErrorBanner,
  LoadingPanel,
  PaginationControls,
} from "@/components/ui-primitives";
import type { EventDetail, EventSummary } from "@/types/api";

interface EventsListResponse {
  items: EventSummary[];
  facets: { regions: string[]; event_sources: string[] };
  meta: { total: number; page: number; page_size: number; total_pages: number };
}

export function EventsExplorerView() {
  const [search, setSearch] = useState("");
  const [outcome, setOutcome] = useState("");
  const [region, setRegion] = useState("");
  const [eventSource, setEventSource] = useState("");
  const [page, setPage] = useState(1);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);

  const params = new URLSearchParams({
    page: String(page),
    page_size: "20",
  });
  if (search.trim()) params.set("search", search.trim());
  if (outcome) params.set("outcome", outcome);
  if (region) params.set("region", region);
  if (eventSource) params.set("event_source", eventSource);

  const { data, isLoading, isError, error, refetch } =
    useQuery<EventsListResponse>({
      queryKey: ["events", params.toString()],
      queryFn: () =>
        apiRequest<EventsListResponse>(`/events?${params.toString()}`),
    });

  const detailQuery = useQuery<EventDetail>({
    queryKey: ["event-detail", selectedEventId],
    queryFn: () => apiRequest<EventDetail>(`/events/${selectedEventId}`),
    enabled: Boolean(selectedEventId),
  });

  useEffect(() => {
    if (!selectedEventId) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") setSelectedEventId(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedEventId]);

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
            placeholder="Search event name, principal, ARN, or source IP..."
            aria-label="Search events"
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] pl-9 pr-3 py-1.5 text-xs"
          />
        </div>

        <select
          value={outcome}
          aria-label="Filter by outcome"
          onChange={(e) => {
            setOutcome(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
        >
          <option value="">All outcomes</option>
          <option value="success">Success</option>
          <option value="failure">Failure</option>
        </select>

        <select
          value={region}
          aria-label="Filter by AWS region"
          onChange={(e) => {
            setRegion(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
        >
          <option value="">All regions</option>
          {(data?.facets.regions || []).map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </select>

        <select
          value={eventSource}
          aria-label="Filter by event source"
          onChange={(e) => {
            setEventSource(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-1.5 text-xs"
        >
          <option value="">All AWS services</option>
          {(data?.facets.event_sources || []).map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>

      {isLoading && <LoadingPanel label="Querying normalized event store..." />}
      {isError && (
        <ErrorBanner
          message={(error as Error)?.message || "Could not load events."}
          onRetry={() => void refetch()}
        />
      )}

      {!isLoading && !isError && data && (
        <>
          {data.items.length === 0 ? (
            <EmptyState
              title="No Matching Events"
              description="No normalized CloudTrail or OCSF records matched the current search criteria."
            />
          ) : (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-[11px] uppercase text-slate-500">
                      <th className="p-3">UTC Timestamp</th>
                      <th className="p-3">Event Name</th>
                      <th className="p-3">Principal</th>
                      <th className="p-3">Source IP</th>
                      <th className="p-3">Region</th>
                      <th className="p-3">Event Source</th>
                      <th className="p-3">OCSF Class</th>
                      <th className="p-3">Outcome</th>
                      <th className="p-3">Inspect</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((ev) => (
                      <tr
                        key={ev.id}
                        className="border-b border-slate-100 dark:border-slate-800/60 hover:bg-slate-50 dark:hover:bg-slate-800/30"
                      >
                        <td className="p-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                          {new Date(ev.event_time)
                            .toISOString()
                            .replace("T", " ")
                            .slice(0, 19)}
                        </td>
                        <td className="p-3 font-semibold">{ev.event_name}</td>
                        <td className="p-3">{ev.principal_id}</td>
                        <td className="p-3 font-mono text-[11px]">
                          {ev.source_ip || "—"}
                        </td>
                        <td className="p-3">{ev.region || "global"}</td>
                        <td className="p-3 text-slate-500">{ev.event_source}</td>
                        <td className="p-3 text-[11px]">
                          {ev.ocsf_class_uid} · {ev.ocsf_class_name}
                        </td>
                        <td className="p-3">
                          <span
                            className={
                              ev.outcome === "failure"
                                ? "text-red-500 font-semibold"
                                : "text-emerald-500 font-semibold"
                            }
                          >
                            {ev.outcome}
                          </span>
                        </td>
                        <td className="p-3">
                          <button
                            type="button"
                            onClick={() => setSelectedEventId(ev.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 hover:border-teal-500 text-[11px]"
                          >
                            <Eye className="h-3 w-3" />
                            JSON / OCSF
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

      {selectedEventId && (
        <div
          role="dialog"
          aria-label="Normalized Event Details"
          className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
        >
          <div className="max-w-3xl w-full max-h-[85vh] overflow-y-auto rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0f1726] p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-3">
              <div>
                <h3 className="text-base font-bold">
                  Normalized Event &amp; OCSF v1.1 Inspector
                </h3>
                <p className="text-xs text-slate-500">
                  Secrets and session tokens are recursively redacted prior to storage.
                </p>
              </div>
              <button
                type="button"
                aria-label="Close event details"
                onClick={() => setSelectedEventId(null)}
                className="p-1.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {detailQuery.isLoading && <LoadingPanel label="Loading event payload..." />}
            {detailQuery.data && (
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 bg-slate-50 dark:bg-[#080d16] p-3.5 rounded-lg border border-slate-200 dark:border-slate-800">
                  <div>
                    <span className="text-slate-500 block">Provider Event ID</span>
                    <span className="font-mono font-medium">
                      {detailQuery.data.provider_event_id}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">Identity Type / MFA</span>
                    <span className="font-medium">
                      {detailQuery.data.identity_type} · MFA:{" "}
                      {detailQuery.data.mfa_authenticated}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">Masked Access Key</span>
                    <span className="font-mono">
                      {detailQuery.data.access_key_id_masked || "—"}
                    </span>
                  </div>
                </div>

                <div>
                  <h4 className="font-semibold mb-1.5">
                    OCSF v1.1.0 Mapped Representation (Class{" "}
                    {detailQuery.data.ocsf_class_uid})
                  </h4>
                  <pre className="rounded-lg bg-[#080d16] text-slate-200 p-3 overflow-x-auto text-[11px] border border-slate-800">
                    {JSON.stringify(detailQuery.data.ocsf_payload, null, 2)}
                  </pre>
                </div>

                <div>
                  <h4 className="font-semibold mb-1.5">
                    Sanitized Source Evidence
                  </h4>
                  <pre className="rounded-lg bg-[#080d16] text-slate-200 p-3 overflow-x-auto text-[11px] border border-slate-800">
                    {JSON.stringify(detailQuery.data.sanitized_raw, null, 2)}
                  </pre>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
